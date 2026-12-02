"""NFS wire and native macOS mount tests; all storage is temporary host data.

PSP2_NFS_MOUNT_TEST=1 python3 -m unittest discover -s razor/tests -p test_pfs_nfs.py -v
enables the actual macOS kernel-client test. It never opens a DevKit link.
"""
from contextlib import contextmanager
import errno
try:
    import fcntl
except ImportError:
    fcntl = None
import os
from pathlib import Path
import socket
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from app_data import RdrfpError, VITA_UNIX_EPOCH_US
from host_compat import O_BINARY, current_gid, current_uid, pread, pwrite
from pfs_mount import Filesystem, mount
from pfs_nfs import (Export, InvalidXdr, MAX_RECORD, MOUNT, NFS, NfsServer, Xdr,
                     mount_command, mount_nfs, opaque, receive_record, words)


class LocalDevice:
    """RDRFP-shaped device over a temporary host directory, without USB/TCP."""

    def __init__(self, root):
        self.root = Path(root)
        self.pipe = Mock(disconnected=Mock(return_value=False))
        self.births = {}
        self.handles = {}
        self.next_handle = 1
        self.write_calls = 0
        self.stat_calls = 0

    def path(self, native):
        if not native.startswith('ux0:/'):
            raise OSError(errno.ENOENT, native)
        return self.root / native[len('ux0:/'):]

    def info(self, info):
        # Vita ctime is creation time, not POSIX inode-change time.
        birth = self.births.setdefault(info.st_ino, info.st_ctime_ns)
        return dict(mode=info.st_mode, device=1, file_id=info.st_ino, size=info.st_size,
                    atime_us=VITA_UNIX_EPOCH_US + info.st_atime_ns // 1000,
                    mtime_us=VITA_UNIX_EPOCH_US + info.st_mtime_ns // 1000,
                    ctime_us=VITA_UNIX_EPOCH_US + birth // 1000)

    def stat(self, native):
        self.stat_calls += 1
        return self.info(self.path(native).stat())

    def fstat(self, handle):
        return self.info(os.fstat(self.handles[handle]))

    def listdir(self, native):
        return dict(entries=[dict(name=p.name, **self.info(p.stat())) for p in sorted(self.path(native).iterdir())])

    def devices(self):
        return [dict(name='ux0:', total_bytes=1024**3, free_bytes=1024**2)]

    def open(self, native, flags, mode):
        access = {1: os.O_RDONLY, 2: os.O_WRONLY, 3: os.O_RDWR}[flags & 3]
        for bit, host in ((0x100, os.O_APPEND), (0x200, os.O_CREAT), (0x400, os.O_TRUNC), (0x800, os.O_EXCL)):
            if flags & bit:
                access |= host
        descriptor = os.open(self.path(native), access | O_BINARY, mode)
        handle = self.next_handle
        self.next_handle += 1
        self.handles[handle] = descriptor
        return handle, self.info(os.fstat(descriptor))

    def close(self, handle):
        os.close(self.handles.pop(handle))

    def read(self, handle, offset, size):
        return pread(self.handles[handle], size, offset)

    def write(self, handle, offset, data):
        self.write_calls += 1
        return pwrite(self.handles[handle], data, offset)

    def truncate(self, native, size):
        os.truncate(self.path(native), size)

    def ftruncate(self, handle, size):
        os.ftruncate(self.handles[handle], size)

    def chstat(self, native, **fields):
        path = self.path(native)
        if 'mode' in fields:
            path.chmod(fields['mode'] | (0o100 if path.is_dir() else 0))
        if 'atime_us' in fields or 'mtime_us' in fields:
            info = path.stat()
            times = tuple((fields[key] - VITA_UNIX_EPOCH_US) * 1000 if key in fields else value
                          for key, value in (('atime_us', info.st_atime_ns), ('mtime_us', info.st_mtime_ns)))
            os.utime(path, ns=times)

    def mkdir(self, native, mode):
        self.path(native).mkdir(mode | 0o100)

    def rmdir(self, native):
        self.path(native).rmdir()

    def unlink(self, native):
        self.path(native).unlink()

    def rename(self, source, destination):
        src, dst = self.path(source), self.path(destination)
        if os.name == 'nt' and src.is_dir() and dst.is_dir():
            dst.rmdir()
        src.replace(dst)


class SyncFilesystem(Filesystem):
    """Only the local test device can really fsync; RDRFP cannot."""
    supports_fsync = True

    def fsync(self, _path, _datasync, fh):
        device, handle = self.file(fh)
        os.fsync(device.handles[handle])


def native_errors(method):
    def wrapped(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except OSError as error:
            raise RdrfpError(0, 0x12000 + error.errno) from error
    return wrapped


for operation in ('stat', 'fstat', 'listdir', 'open', 'close', 'read', 'write', 'truncate',
                  'ftruncate', 'chstat', 'mkdir', 'rmdir', 'unlink', 'rename'):
    setattr(LocalDevice, operation, native_errors(getattr(LocalDevice, operation)))


@contextmanager
def fixture(sync=False):
    with tempfile.TemporaryDirectory(prefix='psp2-nfs-') as temporary:
        root = Path(temporary)
        device = LocalDevice(root)
        filesystem = (SyncFilesystem if sync else Filesystem)(device, 'ux0:')
        try:
            yield root, device, filesystem
        finally:
            filesystem.destroy('/')


@contextmanager
def running_server(filesystem, read_only=False):
    with NfsServer(filesystem, read_only) as server:
        worker = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01})
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            server.server_close()
            worker.join()


def call_packet(procedure, arguments=b'', *, xid=1, program=NFS, version=3):
    credential = words(1) + opaque('localhost') + words(current_uid(), current_gid(), 0)
    return words(xid, 0, 2, program, version, procedure, 1) + opaque(credential) + words(0, 0) + arguments


def result(export, procedure, arguments=b'', **kwargs):
    response = export.rpc(call_packet(procedure, arguments, **kwargs))
    header = struct.unpack('>6I', response[:24])
    if header[1:] != (1, 0, 0, 0, 0):
        raise AssertionError(header)
    return Xdr(response[24:])


def lookup(export, directory, name):
    reader = result(export, 3, opaque(directory) + opaque(name))
    if reader.uint() != 0:
        raise AssertionError('Lookup failed')
    return reader.opaque(64)


def post(reader):
    return reader.take(84) if reader.boolean() else None


def wcc(reader):
    if reader.boolean():
        reader.take(24)
    return post(reader)


def sattr(**fields):
    out = Xdr()
    for name in ('mode', 'uid', 'gid', 'size'):
        out.put_uint(int(name in fields))
        if name in fields:
            (out.put_hyper if name == 'size' else out.put_uint)(fields[name])
    out.put_uint(0)
    out.put_uint(0)
    return out.bytes()


class NfsTests(unittest.TestCase):
    def test_tcp_fragmentation_and_bounded_frames(self):
        left, right = socket.socketpair()
        with left, right:
            right.sendall(words(4) + b'abcd' + words(0x80000003) + b'efg')
            self.assertEqual(receive_record(left), b'abcdefg')
            right.sendall(words(0x80000000 | (MAX_RECORD + 1)))
            with self.assertRaises(InvalidXdr):
                receive_record(left)

    def test_wire_mount_lookup_large_read_and_reconnect(self):
        with fixture() as (root, device, filesystem), running_server(filesystem) as server:
            data = bytes(range(256)) * 500
            (root / 'file').write_bytes(data)
            with socket.create_connection(server.server_address, timeout=3) as connection:
                def send(procedure, arguments=b'', program=NFS):
                    packet = call_packet(procedure, arguments, program=program)
                    connection.sendall(words(0x80000000 | len(packet)) + packet)
                    return Xdr(receive_record(connection)[24:])

                reply = send(1, opaque('/'), MOUNT)
                self.assertEqual(reply.uint(), 0)
                handle = reply.opaque()
                reply = send(3, opaque(handle) + opaque('file'))
                self.assertEqual(reply.uint(), 0)
                child = reply.opaque()
                received = bytearray()
                for offset in (0, 65536):
                    reply = send(6, opaque(child) + struct.pack('>QI', offset, 65536))
                    self.assertEqual(reply.uint(), 0)
                    post(reply)
                    size, eof = reply.uint(), reply.boolean()
                    chunk = reply.opaque()
                    self.assertEqual(size, len(chunk))
                    received.extend(chunk)
                self.assertTrue(eof)
                self.assertEqual(received, data)
            # A client-side TCP reconnect does not change NFS handles.
            self.assertEqual(result(server.export, 1, opaque(child)).uint(), 0)
            self.assertFalse(device.handles)

    def test_stable_writes_are_rejected_before_mutating_rdrfp(self):
        with fixture() as (root, device, filesystem):
            (root / 'file').write_bytes(b'original')
            export = Export(filesystem)
            child = lookup(export, export.root_handle, 'file')
            for stability in (1, 2):
                reply = result(export, 7, opaque(child) + struct.pack('>QII', 0, 3, stability) + opaque(b'new'))
                self.assertEqual(reply.uint(), 10004)
                wcc(reply)
                reply.done()
            self.assertEqual(device.write_calls, 0)
            self.assertEqual((root / 'file').read_bytes(), b'original')
            reply = result(export, 21, opaque(child) + struct.pack('>QI', 0, 0))
            self.assertEqual(reply.uint(), 10004)

    def test_unstable_write_and_duplicate_request_do_not_double_write(self):
        with fixture() as (root, device, filesystem):
            (root / 'file').write_bytes(b'old')
            export = Export(filesystem)
            child = lookup(export, export.root_handle, 'file')
            arguments = opaque(child) + struct.pack('>QII', 0, 3, 0) + opaque(b'new')
            first = export.rpc(call_packet(7, arguments))
            self.assertEqual(first, export.rpc(call_packet(7, arguments)))
            reply = Xdr(first[24:])
            self.assertEqual(reply.uint(), 0)
            wcc(reply)
            self.assertEqual((reply.uint(), reply.uint()), (3, 0))
            self.assertEqual(device.write_calls, 1)
            self.assertEqual((root / 'file').read_bytes(), b'new')

    def test_rename_preserves_handles_and_replacement_invalidates_them(self):
        with fixture() as (root, device, filesystem):
            (root / 'source').mkdir()
            (root / 'source' / 'file').write_bytes(b'contents')
            (root / 'target').mkdir()
            export = Export(filesystem)
            directory = lookup(export, export.root_handle, 'source')
            child = lookup(export, directory, 'file')
            old_target = lookup(export, export.root_handle, 'target')
            reply = result(export, 14, opaque(export.root_handle) + opaque('source') +
                           opaque(export.root_handle) + opaque('target'))
            self.assertEqual(reply.uint(), 0)
            self.assertEqual(export.path(directory), '/target')
            self.assertEqual(export.path(child), '/target/file')
            self.assertEqual(result(export, 1, opaque(child)).uint(), 0)
            self.assertEqual(result(export, 1, opaque(old_target)).uint(), 70)
            replacement = root / 'replacement'
            replacement.write_bytes(b'different')
            replacement.replace(root / 'target' / 'file')
            self.assertEqual(result(export, 1, opaque(child)).uint(), 70)
            fresh = lookup(export, directory, 'file')
            self.assertNotEqual(child, fresh)
            replacement.write_bytes(b'third incarnation')
            replacement.replace(root / 'target' / 'file')
            newest = lookup(export, directory, 'file')
            self.assertNotEqual(fresh, newest)
            self.assertEqual(result(export, 1, opaque(fresh)).uint(), 70)

    def test_create_setattr_guarded_create_and_remove(self):
        with fixture(sync=True) as (root, device, filesystem):
            export = Export(filesystem)
            parent = export.root_handle
            args = opaque(parent) + opaque('new') + words(1) + sattr(mode=0o600, size=5)
            reply = result(export, 8, args)
            self.assertEqual((reply.uint(), reply.boolean()), (0, True))
            child = reply.opaque()
            self.assertEqual((root / 'new').read_bytes(), b'\0' * 5)
            self.assertEqual(result(export, 8, args, xid=2).uint(), 17)
            before = export.attrs(child)
            guard = struct.pack('>II', *divmod(before['st_ctime'], 10**9))
            self.assertEqual(result(export, 2, opaque(child) + sattr(size=2) + words(1) + guard).uint(), 0)
            self.assertEqual(result(export, 2, opaque(child) + sattr(size=7) + words(1, 0, 0)).uint(), 10002)
            self.assertEqual((root / 'new').stat().st_size, 2)
            self.assertEqual(result(export, 2, opaque(child) + sattr(uid=current_uid() + 1) + words(0)).uint(), 1)
            self.assertEqual(result(export, 12, opaque(parent) + opaque('new')).uint(), 0)
            self.assertEqual(result(export, 1, opaque(child)).uint(), 70)
            self.assertEqual(result(export, 9, opaque(parent) + opaque('dir') + sattr(mode=0o700)).uint(), 0)
            self.assertEqual(result(export, 13, opaque(parent) + opaque('dir')).uint(), 0)

    def test_device_generation_invalidates_only_nonroot_handles(self):
        with fixture() as (root, device, filesystem):
            (root / 'file').write_text('data')
            export = Export(filesystem)
            child = lookup(export, export.root_handle, 'file')
            filesystem.generation += 1
            self.assertEqual(result(export, 1, opaque(child)).uint(), 70)
            self.assertEqual(result(export, 1, opaque(export.root_handle)).uint(), 0)
            self.assertNotEqual(child, lookup(export, export.root_handle, 'file'))

    def test_readdirplus_pagination_and_changed_cookie(self):
        with fixture() as (root, device, filesystem):
            for index in range(12):
                (root / f'file-{index:02}').touch()
            export = Export(filesystem)
            cookie, verifier, names = 0, b'\0' * 8, []
            while True:
                reply = result(export, 17, opaque(export.root_handle) + struct.pack('>Q', cookie) +
                               verifier + words(300, 650))
                self.assertEqual(reply.uint(), 0)
                post(reply)
                verifier = reply.take(8)
                while reply.boolean():
                    reply.hyper()
                    names.append(reply.string())
                    cookie = reply.hyper()
                    post(reply)
                    if reply.boolean():
                        reply.opaque()
                eof = reply.boolean()
                reply.done()
                if eof:
                    break
            self.assertEqual(names, ['.', '..'] + [f'file-{index:02}' for index in range(12)])
            (root / 'new').touch()
            reply = result(export, 16, opaque(export.root_handle) + struct.pack('>Q', cookie) + verifier + words(650))
            self.assertEqual(reply.uint(), 10003)

    def test_readonly_traversal_and_unsupported_operations(self):
        with fixture() as (root, device, filesystem):
            (root / 'file').touch()
            export = Export(filesystem, read_only=True)
            for name in ('../file', '', 'bad\0name'):
                reply = result(export, 3, opaque(export.root_handle) + opaque(name))
                self.assertEqual(reply.uint(), 22)
            for procedure in (12, 13):
                reply = result(export, procedure, opaque(export.root_handle) + opaque('file'))
                self.assertEqual(reply.uint(), 30)
            self.assertTrue((root / 'file').exists())
            write_export = Export(filesystem)
            child = lookup(write_export, write_export.root_handle, 'file')
            reply = result(write_export, 15, opaque(child) + opaque(write_export.root_handle) + opaque('link'))
            self.assertEqual(reply.uint(), 10004)
            post(reply)
            wcc(reply)
            reply.done()
            reply = result(write_export, 8, opaque(write_export.root_handle) + opaque('exclusive') + words(2) + b'12345678')
            self.assertEqual(reply.uint(), 10004)
            self.assertFalse((root / 'exclusive').exists())

    def test_malformed_mutation_is_not_applied_and_rpc_version_errors(self):
        with fixture() as (root, device, filesystem):
            (root / 'file').touch()
            export = Export(filesystem)
            response = export.rpc(call_packet(12, opaque(export.root_handle) + opaque('file') + b'extra'))
            self.assertEqual(struct.unpack('>I', response[20:24])[0], 4)
            self.assertTrue((root / 'file').exists())
            response = export.rpc(call_packet(0, program=123))
            self.assertEqual(struct.unpack('>I', response[20:24])[0], 1)
            response = export.rpc(call_packet(0, version=4))
            self.assertEqual(struct.unpack('>3I', response[20:]), (2, 3, 3))

    def test_cold_mount_metadata_does_not_open_the_device(self):
        opened = Mock(side_effect=AssertionError('Cold metadata woke the device'))
        filesystem = Filesystem(None, 'ux0:/data', open_device=opened)
        export = Export(filesystem)
        for procedure in (1, 4, 18, 19, 20):
            args = opaque(export.root_handle) + (words(63) if procedure == 4 else b'')
            self.assertEqual(result(export, procedure, args).uint(), 0)
        opened.assert_not_called()

    def test_auto_backend_and_native_command(self):
        filesystem = Mock()
        with patch('pfs_mount.sys.platform', 'darwin'), patch('pfs_nfs.mount_nfs') as native:
            mount(filesystem, '/tmp/mount', True)
            native.assert_called_once_with(filesystem, '/tmp/mount', True)
        target = Path('/tmp/a b')
        command = mount_command(30000, target, True, 'darwin')
        self.assertEqual(command[0], '/sbin/mount_nfs')
        self.assertEqual(command[-2:], ['127.0.0.1:/', str(target)])
        self.assertIn('mountport=30000', command[2])
        self.assertIn('locallocks', command[2])
        self.assertTrue(command[2].endswith(',ro'))

    @unittest.skipUnless(sys.platform == 'darwin' and os.environ.get('PSP2_NFS_MOUNT_TEST') == '1',
                         'Set PSP2_NFS_MOUNT_TEST=1 to exercise the macOS kernel client')
    def test_native_macos_mount_against_local_fixture(self):
        with fixture(sync=True) as (root, device, filesystem), tempfile.TemporaryDirectory(prefix='psp2-mount-') as temporary:
            mountpoint = Path(temporary)
            (root / 'readme').write_bytes(bytes(range(256)) * 1000)
            with running_server(filesystem) as server:
                subprocess.run(mount_command(server.server_address[1], mountpoint, False),
                               check=True, capture_output=True, text=True, timeout=20)
                try:
                    self.assertEqual((mountpoint / 'readme').read_bytes(), (root / 'readme').read_bytes())
                    (mountpoint / 'new').mkdir()
                    data = bytes(range(256)) * 2000
                    with (mountpoint / 'new' / 'file').open('wb') as stream:
                        stream.write(data)
                        stream.flush()
                        os.fsync(stream.fileno())
                    # macOS must fall back from unsupported EXCLUSIVE to
                    # GUARDED create while preserving O_EXCL semantics.
                    with (mountpoint / 'exclusive').open('xb') as stream:
                        stream.write(b'exclusive')
                    self.assertEqual((root / 'new' / 'file').read_bytes(), data)
                    (mountpoint / 'new').rename(mountpoint / 'renamed')
                    self.assertEqual((mountpoint / 'renamed' / 'file').read_bytes(), data)
                    os.truncate(mountpoint / 'renamed' / 'file', 8193)
                    self.assertEqual((root / 'renamed' / 'file').stat().st_size, 8193)
                    (mountpoint / 'renamed' / 'file').unlink()
                    (mountpoint / 'renamed').rmdir()
                finally:
                    subprocess.run(['/sbin/umount', os.fspath(mountpoint)], check=True,
                                   capture_output=True, text=True, timeout=20)

    @unittest.skipUnless(sys.platform == 'darwin' and os.environ.get('PSP2_NFS_MOUNT_TEST') == '1',
                         'Set PSP2_NFS_MOUNT_TEST=1 to exercise the macOS kernel client')
    def test_native_readonly_rdrfp_semantics_and_mount_lifecycle(self):
        with fixture() as (root, device, filesystem), tempfile.TemporaryDirectory(prefix='psp2-mount-') as temporary:
            mountpoint = Path(temporary)
            for index in range(220):
                (root / f'file-{index:03}').write_text(str(index))
            (root / 'caf\u00e9').write_text('unicode')
            errors = []

            def mounted():
                try:
                    mount_nfs(filesystem, mountpoint, True)
                except Exception as error:
                    errors.append(error)

            worker = threading.Thread(target=mounted)
            worker.start()
            try:
                deadline = time.monotonic() + 5
                while not os.path.ismount(mountpoint) and worker.is_alive() and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertEqual(errors, [])
                self.assertTrue(os.path.ismount(mountpoint))
                self.assertEqual(set(p.name for p in mountpoint.iterdir()), set(p.name for p in root.iterdir()))
                self.assertEqual((mountpoint / 'caf\u00e9').read_text(), 'unicode')
                with self.assertRaises(OSError) as error:
                    (mountpoint / 'denied').write_text('data')
                self.assertEqual(error.exception.errno, errno.EROFS)
                with (mountpoint / 'file-001').open('rb') as first, (mountpoint / 'file-001').open('rb') as second:
                    fcntl.flock(first, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(second, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertEqual((mountpoint / 'file-002').read_text(), '2')
                (root / 'file-002').write_text('changed directly on the target')
                deadline = time.monotonic() + 3
                while (mountpoint / 'file-002').read_text() != 'changed directly on the target':
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(.1)
            finally:
                if os.path.ismount(mountpoint):
                    subprocess.run(['/sbin/umount', os.fspath(mountpoint)], check=True,
                                   capture_output=True, text=True, timeout=20)
                worker.join(timeout=5)
            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertFalse(device.handles)

    @unittest.skipUnless(sys.platform == 'darwin' and os.environ.get('PSP2_NFS_MOUNT_TEST') == '1',
                         'Set PSP2_NFS_MOUNT_TEST=1 to exercise the macOS kernel client')
    def test_native_rdrfp_write_acknowledgement_and_missing_commit(self):
        with fixture() as (root, device, filesystem), tempfile.TemporaryDirectory(prefix='psp2-mount-') as temporary:
            with running_server(filesystem) as server:
                operations = []
                original = server.export.nfs

                def record(procedure, reader):
                    reply = original(procedure, reader)
                    if procedure in (7, 21):
                        operations.append((procedure, Xdr(reply).uint()))
                    return reply

                server.export.nfs = record
                subprocess.run(mount_command(server.server_address[1], temporary, False),
                               check=True, capture_output=True, text=True, timeout=20)
                try:
                    data = bytes(range(256)) * 500
                    with (Path(temporary) / 'file').open('wb') as stream:
                        stream.write(data)
                        stream.flush()
                        try:
                            os.fsync(stream.fileno())
                        except OSError as error:
                            # Some clients surface NOTSUPP; tested macOS
                            # suppresses it. Neither proves durable storage.
                            self.assertIn(error.errno, (errno.EOPNOTSUPP, errno.EIO, errno.ENOSYS))
                    self.assertEqual((root / 'file').read_bytes(), data)
                    self.assertIn((7, 0), operations)
                    self.assertIn((21, 10004), operations)
                finally:
                    subprocess.run(['/sbin/umount', temporary], check=True,
                                   capture_output=True, text=True, timeout=20)

    @unittest.skipUnless(sys.platform == 'darwin' and os.environ.get('PSP2_NFS_MOUNT_TEST') == '1',
                         'Set PSP2_NFS_MOUNT_TEST=1 to exercise the macOS kernel client')
    def test_native_sigterm_keeps_busy_mount_served_until_retry(self):
        with fixture() as (root, device, filesystem), tempfile.TemporaryDirectory(prefix='psp2-mount-') as temporary:
            (root / 'file').write_bytes(b'still served')
            script = ('import sys; sys.path[:0]=sys.argv[1:3]; '
                      'from test_pfs_nfs import LocalDevice; from pfs_mount import Filesystem; '
                      'from pfs_nfs import mount_nfs; from pathlib import Path; '
                      'fs=Filesystem(LocalDevice(sys.argv[3]), "ux0:"); '
                      'mount_nfs(fs, Path(sys.argv[4]), True); fs.destroy("/")')
            tool_root = Path(__file__).resolve().parents[2]
            child = subprocess.Popen([sys.executable, '-c', script, str(tool_root / 'devkit'),
                                      str(Path(__file__).parent), str(root), temporary],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                deadline = time.monotonic() + 5
                while not os.path.ismount(temporary) and child.poll() is None and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertTrue(os.path.ismount(temporary))
                # Read through the mount before signalling, so the kernel
                # holds its vnode and umount really returns EBUSY.
                with (Path(temporary) / 'file').open('rb', buffering=0) as stream:
                    child.send_signal(signal.SIGTERM)
                    time.sleep(.15)
                    self.assertIsNone(child.poll())
                    self.assertEqual(stream.read(), b'still served')
                child.send_signal(signal.SIGTERM)
                _stdout, stderr = child.communicate(timeout=5)
                self.assertEqual(child.returncode, 0, stderr)
                self.assertIn('unmount failed', stderr)
                self.assertFalse(os.path.ismount(temporary))
            finally:
                if os.path.ismount(temporary):
                    subprocess.run(['/sbin/umount', '-f', temporary], check=True,
                                   capture_output=True, text=True, timeout=20)
                if child.poll() is None:
                    child.terminate()
                child.communicate(timeout=5)


if __name__ == '__main__':
    unittest.main()
