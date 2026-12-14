#!/usr/bin/env python3
"""Mount the DevKit filesystem through the native RDRFP service."""
import argparse
from contextlib import ExitStack, contextmanager, suppress
import errno
from itertools import count
import math
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
from tempfile import TemporaryFile
import time

from app_data import (AppData, CREATE, EXCLUSIVE, OWNER_READ_WRITE, RDRFP, READ_LIMIT, RdrfpError,
                      VITA_UNIX_EPOCH_US, target_time)
from deci4p_client import Pipe
from deci4p_wire import HEADER, encode_packet
from devkit_console import WAIT_STATES
from host_compat import normalize_socket_argv
from tm_network import (PORT, POWER_COMPLETE, POWER_FAILED, POWER_STARTED, NetworkLink,
                        power_notification, read_packet)
from tm_targets import TargetRegistry


RDRFP_OPEN_ACCESS = {os.O_RDONLY: 1, os.O_WRONLY: 2, os.O_RDWR: 3}
RDRFP_OPEN_FLAGS = {os.O_APPEND: 0x100, os.O_CREAT: CREATE, os.O_TRUNC: 0x400, os.O_EXCL: EXCLUSIVE}
RDRFP_ERRNOS = {0x12000 + code: code for code in (
    errno.ENOENT, errno.EIO, errno.EBADF, errno.ENOMEM, errno.EACCES, errno.EBUSY,
    errno.EEXIST, errno.EXDEV, errno.ENOTDIR, errno.EISDIR, errno.EINVAL,
    errno.EMFILE, errno.ENOSPC, errno.EROFS, errno.ENAMETOOLONG, errno.ENOTEMPTY)}
RDRFP_ERRNOS[0x120c0] = errno.EOPNOTSUPP
DIRECTORY_HANDLE = 1 << 63
UTIME_NOW, UTIME_OMIT = (1 << 30) - 1, (1 << 30) - 2
# Fallback for TCP hosts that do not forward the CP's completion notice.
BOOT_SETTLE_SECONDS = 25.0


def filesystem_error(code):
    return OSError(code, os.strerror(code))


def open_flags(flags):
    try:
        native = RDRFP_OPEN_ACCESS[flags & getattr(os, 'O_ACCMODE', 3)]
    except KeyError:
        raise filesystem_error(errno.EINVAL) from None
    if flags & getattr(os, 'O_SYNC', 0):
        raise filesystem_error(errno.EOPNOTSUPP)
    for host_flag, target_flag in RDRFP_OPEN_FLAGS.items():
        if flags & host_flag:
            native |= target_flag
    return native


def unix_time(tick_us):
    return (tick_us - VITA_UNIX_EPOCH_US) * 1000 if tick_us else 0


class NetworkFilePipe:
    """The RDRFP payload stream inside one SDK TCP connection."""

    def __init__(self, link, node):
        self.link = link
        self.node = node & 0xffff
        self.timeout = link.timeout

    def send(self, payload):
        self.link.socket.settimeout(self.timeout)
        self.link.sendall(encode_packet(0, self.node, RDRFP, payload))

    def disconnected(self):
        fd = self.link.socket.fileno()
        if fd < 0:
            return True
        poll = select.poll()
        mask = select.POLLHUP | select.POLLERR | select.POLLNVAL | getattr(select, 'POLLRDHUP', 0)
        poll.register(fd, mask)
        return bool(poll.poll(0))

    def receive(self, deadline):
        while True:
            if self.link.pending:
                frame = self.link.pending.pop(0)
                _, source, _, protocol, _ = HEADER.unpack_from(frame)
                payload = frame[HEADER.size:]
            else:
                _, source, _, protocol, payload = read_packet(self.link.socket, deadline)
            if protocol == RDRFP:
                if source != self.node:
                    raise ValueError('RDRFP reply from an unexpected DevKit node')
                return payload


class PowerOnAccess:
    """Keep any pending boot wait across failed filesystem connection attempts."""

    def __init__(self, timeout):
        self.timeout = timeout
        self.waiting_for_usb = False
        self.settled_at = 0.0
        self.boot_subject = None
        self.boot_started = False
        self.boot_complete = False

    def receive_power_notices(self, link):
        for source, _, protocol, payload in link.notifications(0):
            notice = power_notification(source, protocol, payload)
            if notice is None or notice[0] != self.boot_subject:
                continue
            phase = notice[1]
            if phase == POWER_STARTED:
                self.boot_started = True
            elif self.boot_started:
                if phase == POWER_FAILED:
                    raise OSError(errno.EIO, f'The CP reported a power-on failure ({payload[6]:#x})')
                if phase == POWER_COMPLETE:
                    self.boot_complete = True

    def wait(self, link, unit, deadline):
        powered_on = WAIT_STATES['on']
        state = link.power_state(unit)
        if state in (WAIT_STATES['off'], WAIT_STATES['standby']):
            # Ignore pending notices read before this request.
            for _ in link.notifications(0):
                pass
            self.boot_subject = int(state == WAIT_STATES['standby'])
            self.boot_started = self.boot_complete = False
            self.waiting_for_usb = True
            link.power_on(unit)
        elif state != powered_on:
            raise ValueError(f'The CP reported an unknown DevKit power state {state:#x}')
        while time.monotonic() < deadline:
            state = link.power_state(unit)
            online = state == powered_on and link.usb_info(unit)['direct']['present']
            self.receive_power_notices(link)
            now = time.monotonic()
            if online:
                if self.waiting_for_usb:
                    # RDRFP can announce before VitaOS finishes starting.
                    self.settled_at = now + BOOT_SETTLE_SECONDS
                    self.waiting_for_usb = False
                if now < deadline and (self.boot_complete or self.settled_at <= now):
                    return
            else:
                self.waiting_for_usb = True
                if self.boot_complete and state != powered_on:
                    self.boot_started = self.boot_complete = False
            time.sleep(max(0, min(1.0 if online else .25, deadline - now)))
        raise TimeoutError('DevKit did not bring up and settle its direct USB link in time')


@contextmanager
def network_files(host, port, unit, hardware_id, power):
    with NetworkLink(host, port) as link:
        deadline = None
        if power is not None:
            deadline = time.monotonic() + power.timeout
            unit = link.registered_unit(hardware_id, unit) if hardware_id else link.choose_unit(unit)
            power.wait(link, unit, deadline)
        link.connect(unit, hardware_id=hardware_id)
        node = link.open_protocol_route(RDRFP, deadline=deadline, name='RDRFP')
        yield AppData(NetworkFilePipe(link, node))


class Filesystem:
    """Translate filesystem operations to one serial native RDRFP session."""

    use_ns = True
    supports_fsync = False

    def __init__(self, device, root=None, *, open_device=None, reconnect=False):
        self._device = device
        self.open_device = open_device
        self.session = None
        self.reconnect = reconnect
        self.root = root.rstrip('/') if root is not None else None
        self.handles = {}
        self.file_ids = count(1)
        self.failed = False
        self.generation = 0
        if self.root is not None:
            name, colon, path = self.root.partition(':')
            valid_path = colon and name and ('/' not in name) and (not path or path.startswith('/'))
            if not valid_path or '\0' in self.root or any(part in ('.', '..') for part in path.split('/')):
                raise ValueError('Expected a Vita directory such as ux0:/data')
        if device is not None:
            self.check_root(device)

    def check_root(self, device):
        if self.root is not None:
            try:
                if not stat.S_ISDIR(device.stat(self.root + '/')['mode']):
                    raise filesystem_error(errno.ENOTDIR)
            except RdrfpError as error:
                raise OSError(RDRFP_ERRNOS.get(error.result, errno.EIO), str(error)) from error

    @property
    def device(self):
        self.drop_disconnected()
        if self._device is None:
            try:
                with ExitStack() as startup:
                    device = startup.enter_context(self.open_device())
                    self.check_root(device)
                    self.session = startup.pop_all()
                self._device = device
            except (OSError, ValueError) as error:
                # An unfinished connection owns no filesystem handles. A
                # later access can retry startup with a fresh SDK session.
                if isinstance(error, TimeoutError):
                    code = errno.ETIMEDOUT
                elif isinstance(error, OSError):
                    code = error.errno or errno.EIO
                else:
                    code = errno.EIO
                print(f'pfs_mount: opening RDRFP: {error}', file=sys.stderr)
                raise filesystem_error(code) from error
        return self._device

    def drop_connection(self):
        session, self.session = self.session, None
        self._device = None
        self.handles.clear()
        self.generation += 1
        if session is not None:
            with suppress(OSError, ValueError):
                session.close()

    def drop_disconnected(self):
        if self.reconnect and self._device is not None and self._device.pipe.disconnected():
            self.drop_connection()

    def file(self, fh):
        self.drop_disconnected()
        if fh not in self.handles:
            raise filesystem_error(errno.ESTALE)
        return self._device, self.handles[fh]

    def request(self, method, *args, **kwargs):
        if self.failed:
            raise filesystem_error(errno.EIO)
        try:
            return method(*args, **kwargs)
        except RdrfpError as error:
            raise filesystem_error(RDRFP_ERRNOS.get(error.result, errno.EIO)) from error
        except (OSError, ValueError) as error:
            # A framing or transport error leaves the next reply ambiguous.
            # Fail this operation before permitting any subsequent reopen.
            if self.reconnect:
                self.drop_connection()
            else:
                self.failed = True
            code = errno.ETIMEDOUT if isinstance(error, TimeoutError) else errno.EIO
            raise filesystem_error(code) from error

    def devices(self):
        return {item['name'].removesuffix(':'): item for item in self.request(self.device.devices)}

    def remote(self, path, *, mutable=False):
        if path is None or not path.startswith('/') or any(part in ('.', '..') for part in path.split('/')):
            raise filesystem_error(errno.EINVAL)
        if mutable and path == '/':
            raise filesystem_error(errno.EBUSY)
        if self.root is not None:
            return self.root + path
        if path == '/':
            return None
        volume, slash, rest = path[1:].partition('/')
        device = self.devices().get(volume)
        if device is None:
            raise filesystem_error(errno.EROFS if mutable and not slash else errno.ENOENT)
        if mutable and not slash:
            raise filesystem_error(errno.EBUSY)
        name = device['name']
        return name.rstrip(':') + ':/' + rest

    @staticmethod
    def attributes(info):
        mode = stat.S_IFMT(info['mode']) | (info['mode'] & OWNER_READ_WRITE)
        is_directory = stat.S_ISDIR(mode)
        if not (is_directory or stat.S_ISREG(mode)):
            raise filesystem_error(errno.EIO)
        # RDRFP carries owner read/write bits. Linux also needs search
        # permission to walk a directory accessible to that owner.
        if is_directory and (mode & OWNER_READ_WRITE):
            mode |= stat.S_IXUSR
        return dict(st_mode=mode, st_size=info['size'], st_nlink=2 if is_directory else 1,
                    st_ino=info.get('file_id', 0), st_dev=info.get('device', 0),
                    st_uid=getattr(os, 'getuid', lambda: 0)(), st_gid=getattr(os, 'getgid', lambda: 0)(),
                    st_blksize=4096,
                    st_blocks=(info['size'] + 511) // 512,
                    st_atime=unix_time(info['atime_us']), st_mtime=unix_time(info['mtime_us']),
                    st_ctime=unix_time(info['ctime_us']))

    def getattr(self, path, fh=None):
        if fh is not None and fh != DIRECTORY_HANDLE:
            device, handle = self.file(fh)
            return self.attributes(self.request(device.fstat, handle))
        self.drop_disconnected()
        if path == '/' and (self.root is None or self._device is None):
            mode = 0o500 if self.root is None else 0o700
            return dict(st_mode=stat.S_IFDIR | mode, st_size=0, st_nlink=2,
                        st_uid=getattr(os, 'getuid', lambda: 0)(), st_gid=getattr(os, 'getgid', lambda: 0)())
        native = self.remote(path)
        return self.attributes(self.request(self.device.stat, native))

    def opendir(self, path):
        if not stat.S_ISDIR(self.getattr(path)['st_mode']):
            raise filesystem_error(errno.ENOTDIR)
        return DIRECTORY_HANDLE

    def directory_entries(self, path):
        """Names plus native metadata, retained for NFS READDIRPLUS."""
        native = self.remote(path)
        if native is None:
            return [(name, None) for name in ('.', '..', *sorted(self.devices()))]
        listing = self.request(self.device.listdir, native)
        return [('.', None), ('..', None),
                *((row['name'], row) for row in listing['entries'] if row['name'] not in ('.', '..'))]

    def readdir(self, path, _fh):
        return [name for name, _ in self.directory_entries(path)]

    def releasedir(self, _path, _fh):
        return 0

    def open(self, path, flags, mode=0):
        native = self.remote(path, mutable=bool(flags & os.O_CREAT))
        if native is None:
            raise filesystem_error(errno.EISDIR)
        handle, _ = self.request(self.device.open, native, open_flags(flags), mode & OWNER_READ_WRITE)
        fh = next(self.file_ids)
        self.handles[fh] = handle
        return fh

    def create(self, path, mode, flags):
        return self.open(path, flags | os.O_CREAT, mode)

    def release(self, _path, fh):
        self.drop_disconnected()
        if fh in self.handles:
            self.request(self._device.close, self.handles[fh])
            del self.handles[fh]

    def read(self, _path, size, offset, fh):
        device, handle = self.file(fh)
        result = bytearray()
        while len(result) < size:
            extent = min(READ_LIMIT, size - len(result))
            try:
                data = self.request(device.read, handle, offset + len(result), extent)
            except OSError:
                if result:
                    break
                raise
            result.extend(data)
            if len(data) < extent:
                break
        return bytes(result)

    def write(self, _path, data, offset, fh):
        device, handle = self.file(fh)
        written = 0
        while written < len(data):
            chunk = data[written:written + READ_LIMIT]
            try:
                amount = self.request(device.write, handle, offset + written, chunk)
                if not amount:
                    raise filesystem_error(errno.EIO)
            except OSError:
                if written:
                    break
                raise
            written += amount
            if amount < len(chunk):
                break
        return written

    def truncate(self, path, length, fh=None):
        if fh is not None and fh != DIRECTORY_HANDLE:
            device, handle = self.file(fh)
            self.request(device.ftruncate, handle, length)
        else:
            native = self.remote(path, mutable=True)
            self.request(self.device.truncate, native, length)

    def metadata(self, path, fh=None, **fields):
        if fh is not None and fh != DIRECTORY_HANDLE:
            device, handle = self.file(fh)
            self.request(device.fchstat, handle, **fields)
        else:
            native = self.remote(path)
            if native is None:
                raise filesystem_error(errno.EROFS)
            self.request(self.device.chstat, native, **fields)

    def chmod(self, path, mode, fh=None):
        self.metadata(path, fh, mode=mode & OWNER_READ_WRITE)

    def utimens(self, path, times, fh=None):
        atime, mtime = times
        fields = {key: target_time(ns) for key, ns in (('atime_us', atime), ('mtime_us', mtime)) if ns is not None}
        if fields:
            self.metadata(path, fh, **fields)

    def mkdir(self, path, mode):
        native = self.remote(path, mutable=True)
        self.request(self.device.mkdir, native, mode & OWNER_READ_WRITE)

    def rmdir(self, path):
        native = self.remote(path, mutable=True)
        self.request(self.device.rmdir, native)

    def unlink(self, path):
        native = self.remote(path, mutable=True)
        self.request(self.device.unlink, native)

    def rename(self, old, new):
        old_native = self.remote(old, mutable=True)
        new_native = self.remote(new, mutable=True)
        self.request(self.device.rename, old_native, new_native)

    def statfs(self, path):
        # Linux's unmount utility can ask for space information. A cold
        # mount has no capacity to report until it opens the filesystem.
        self.drop_disconnected()
        native = None if self._device is None else self.remote(path)
        row = {} if native is None else self.devices().get(native.partition(':')[0], {})
        block = 512
        return dict(f_bsize=4096, f_frsize=block, f_blocks=row.get('total_bytes', 0) // block,
                    f_bfree=row.get('free_bytes', 0) // block, f_bavail=row.get('free_bytes', 0) // block,
                    f_namemax=255)

    def fsync(self, _path, _datasync, _fh):
        # RDRFP acknowledges each write and has no separate durable sync operation.
        raise filesystem_error(errno.EOPNOTSUPP)

    def destroy(self, _path):
        self.drop_disconnected()
        for handle in tuple(self.handles.values()):
            try:
                self.request(self._device.close, handle)
            except (OSError, ValueError) as error:
                if self.failed or self._device is None:
                    break
                print(f'pfs_mount: closing handle {handle:#x}: {error}', file=sys.stderr)
        self.handles.clear()
        if self.session is not None:
            session, self.session = self.session, None
            session.close()


def mount_fuse(filesystem, mountpoint, read_only):
    try:
        from mfusepy import FUSE, fuse_version_major
    except (ImportError, OSError) as error:
        if sys.platform == 'darwin':
            hint = ('on macOS omit --backend fuse (or pass --backend nfs) to use the built-in '
                    'NFSv3 backend instead, or install mfusepy 3.x and libfuse3')
        elif sys.platform == 'win32':
            hint = ('PFS mounting is not supported natively on Windows; '
                    'use `vita-devkit files` (`devkit/app_data.py`), or mount inside WSL')
        else:
            hint = ('install mfusepy 3.x and libfuse3 '
                    '(on Debian/Ubuntu: sudo apt install fuse3; or run ./install.sh --fuse)')
        raise ValueError(f'FUSE3 unavailable ({error}); {hint}') from error
    if fuse_version_major != 3:
        raise ValueError('PFS uses libfuse3. Select it with FUSE_LIBRARY_NAME=fuse3')

    class PfsFuse(FUSE):
        # Keep flags and open handles that the high-level binding's
        # default rename, truncate and metadata callbacks discard.
        def rename_fuse_3(self, old, new, flags):
            if flags:
                raise filesystem_error(errno.EINVAL)
            return super().rename_fuse_3(old, new, flags)

        def truncate_fuse_3(self, path, length, fip):
            return self.ftruncate(path, length, fip)

        def chmod_fuse_3(self, path, mode, fip):
            fh = fip.contents.fh if fip else None
            return self.operations.chmod(None if path is None else os.fsdecode(path), mode, fh)

        def utimens_fuse_3(self, path, buf, fip):
            now = time.time_ns()

            def timestamp(stamp):
                if stamp.tv_nsec == UTIME_OMIT:
                    return None
                if stamp.tv_nsec == UTIME_NOW:
                    return now
                return stamp.tv_sec * 10**9 + stamp.tv_nsec

            times = (timestamp(buf.contents.actime), timestamp(buf.contents.modtime)) if buf else (now, now)
            return self.operations.utimens(None if path is None else os.fsdecode(path), times,
                                            fip.contents.fh if fip else None)

    options = dict(foreground=True, nothreads=True, direct_io=True, default_permissions=True,
                   attr_timeout=0, entry_timeout=0, negative_timeout=0, fsname='psp2-rdrfp')
    if read_only:
        options['ro'] = True
    PfsFuse(filesystem, os.fspath(mountpoint), **options)


def mount(filesystem, mountpoint, read_only, backend='auto'):
    if backend == 'auto':
        if sys.platform == 'win32':
            raise ValueError(
                'PFS filesystem mounting requires Linux (FUSE) or macOS (NFSv3); '
                'on Windows use `vita-devkit files` (`devkit/app_data.py`), or mount inside WSL'
            )
        backend = 'nfs' if sys.platform == 'darwin' else 'fuse'
    if backend == 'nfs':
        from pfs_nfs import mount_nfs
        mount_nfs(filesystem, mountpoint, read_only)
    else:
        mount_fuse(filesystem, mountpoint, read_only)


def start_mount(arguments, mountpoint, timeout=30, *, pass_fds=()):
    """Start a background PFS frontend and wait for the host mount."""
    with TemporaryFile() as log:
        process = subprocess.Popen([sys.executable, '-B', str(Path(__file__).resolve()), *arguments],
                                   stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                   start_new_session=True, pass_fds=pass_fds)
        deadline = time.monotonic() + timeout
        try:
            while process.poll() is None:
                if os.path.ismount(mountpoint):
                    return process
                if time.monotonic() >= deadline:
                    raise TimeoutError(f'PFS did not mount at {mountpoint} in time')
                time.sleep(.05)
            log.seek(0)
            detail = log.read().decode('utf-8', 'replace').strip()
            raise ValueError(detail or f'PFS exited before mounting at {mountpoint}')
        except BaseException:
            if process.poll() is None:
                with suppress(ProcessLookupError):
                    process.terminate()
                with suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=5)
            raise


def unmount(mountpoint):
    command = ['/sbin/umount'] if sys.platform == 'darwin' else ['fusermount3', '-u', '--']
    if not os.path.ismount(mountpoint):
        return
    try:
        result = subprocess.run([*command, os.fspath(mountpoint)], capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired as error:
        raise TimeoutError(f'Unmount timed out at {mountpoint}') from error
    if result.returncode:
        raise ValueError(result.stderr.strip() or result.stdout.strip() or f'Could not unmount {mountpoint}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('socket', nargs='?', type=Path, help='deci4p_host.py --control socket')
    parser.add_argument('--socket', '--control', dest='_socket_opt', metavar='SOCKET',
                        help='deci4p_host.py --control socket (alternative to positional SOCKET)')
    parser.add_argument('mountpoint', type=Path, help='local mount directory')
    connection = parser.add_mutually_exclusive_group()
    connection.add_argument('--host', help='SDK TCP host')
    connection.add_argument('--target', nargs='?', const='', metavar='NAME_OR_HWID',
                            help='registered DevKit (omit the value for the default)')
    parser.add_argument('--port', type=int, help='SDK TCP port')
    parser.add_argument('--unit', type=lambda value: int(value, 0), help='unit on the SDK TCP host')
    parser.add_argument('--registry', type=Path, help='target registry for --target')
    parser.add_argument('--power-on', action='store_true', help='power on the DevKit on first filesystem access')
    parser.add_argument('--boot-timeout', type=float, default=60.0, help='seconds to wait for an on-access boot')
    parser.add_argument('--root', metavar='VITA_PATH', help='mount one Vita directory instead of the device list')
    parser.add_argument('--read-only', action='store_true')
    parser.add_argument('--backend', choices=('auto', 'fuse', 'nfs'), default='auto',
                        help='mount frontend (auto: native NFSv3 on macOS, FUSE on other systems)')
    args = parser.parse_args(normalize_socket_argv(parser, allow_trailing=True))

    network = args.host is not None or args.target is not None
    if network == (args.socket is not None):
        parser.error('Supply a control socket, --host, or --target')
    if not network and (args.power_on or args.port is not None or args.unit is not None):
        parser.error('--power-on, --port and --unit require --host or --target')
    if args.registry is not None and args.target is None:
        parser.error('--registry requires --target')
    if not math.isfinite(args.boot_timeout) or args.boot_timeout <= 0:
        parser.error('--boot-timeout must be positive and finite')

    target = TargetRegistry(args.registry).get(args.target or None) if args.target is not None else {}
    host = target.get('host', args.host)
    identity = target.get('hardware_id')
    unit = target.get('unit') if args.unit is None else args.unit
    port = target.get('port', PORT) if args.port is None else args.port
    if not 0 < port < 65536:
        parser.error('Expected a valid TCP port')
    mountpoint = args.mountpoint.resolve(strict=True)
    with ExitStack() as resources:
        if network:
            power = PowerOnAccess(args.boot_timeout) if args.power_on else None
            filesystem = Filesystem(None, args.root, reconnect=args.power_on,
                                    open_device=lambda: network_files(host, port, unit, identity, power))
        else:
            pipe = resources.enter_context(Pipe(args.socket, RDRFP))
            filesystem = Filesystem(AppData(pipe), args.root)
        try:
            if network and not args.power_on:
                filesystem.device
            mount(filesystem, mountpoint, args.read_only, args.backend)
        finally:
            filesystem.destroy('/')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(f'pfs_mount: {error}')
