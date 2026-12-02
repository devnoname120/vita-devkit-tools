"""Loopback-only ONC RPC / NFSv3 frontend for the RDRFP filesystem.

RFC 5531 record marking and RPC, RFC 1813 NFSv3, RFC 1813 Appendix I
mount v3. No rpcbind, lock daemon, FUSE binding or third-party module is
required. The mount's local locks belong to this Mac; Vita applications
do not participate in them. All backend access is serialized.

RDRFP has no durable-sync operation. Its writes can be acknowledged as
UNSTABLE only; synchronous WRITE and COMMIT fail with NOTSUPP. Never
advertise FILE_SYNC merely because the remote write/close was acknowledged.
"""
from collections import OrderedDict
from contextlib import suppress
import errno
import hashlib
import os
from pathlib import Path
import secrets
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import threading
import time


NFS, MOUNT = 100003, 100005
MAX_IO = 65536
MAX_RECORD = MAX_IO + 8192
NFS_NOTSUPP, NFS_BAD_COOKIE, NFS_TOO_SMALL = 10004, 10003, 10005
NFS_BADHANDLE, NFS_NOT_SYNC = 10001, 10002
# Host errno numbers differ between macOS, Linux and the NFS wire.
ERRNOS = {getattr(errno, name): number for name, number in (
    ('EPERM', 1), ('ENOENT', 2), ('EIO', 5), ('ENXIO', 6), ('EACCES', 13), ('EEXIST', 17),
    ('EXDEV', 18), ('ENODEV', 19), ('ENOTDIR', 20), ('EISDIR', 21), ('EINVAL', 22), ('EFBIG', 27),
    ('ENOSPC', 28), ('EROFS', 30), ('EMLINK', 31), ('ENAMETOOLONG', 63), ('ENOTEMPTY', 66),
    ('EDQUOT', 69), ('ESTALE', 70), ('EOPNOTSUPP', NFS_NOTSUPP), ('ENOSYS', NFS_NOTSUPP),
    ('EBADF', 70), ('EOVERFLOW', 27), ('ETIMEDOUT', 10008))}
MUTATIONS = {2, 7, 8, 9, 10, 11, 12, 13, 14, 15, 21}


class InvalidXdr(ValueError):
    pass


class NfsError(OSError):
    def __init__(self, code):
        self.code = code
        super().__init__('NFS error', code)


class Xdr:
    """Bounded XDR reader/writer, independent of the removed stdlib xdrlib."""

    def __init__(self, data=b''):
        self.data = data
        self.offset = 0
        self.parts = []

    def take(self, size):
        end = self.offset + size
        if end > len(self.data):
            raise InvalidXdr('Truncated XDR')
        result = self.data[self.offset:end]
        self.offset = end
        return result

    def uint(self):
        return struct.unpack('>I', self.take(4))[0]

    def hyper(self):
        return struct.unpack('>Q', self.take(8))[0]

    def boolean(self):
        value = self.uint()
        if value not in (0, 1):
            raise InvalidXdr('Invalid XDR boolean')
        return bool(value)

    def opaque(self, limit=MAX_IO):
        size = self.uint()
        if size > limit:
            raise InvalidXdr('Oversized XDR field')
        value = self.take(size)
        self.take((-size) & 3)
        return value

    def string(self, limit=1024):
        return self.opaque(limit).decode('utf-8', 'surrogateescape')

    def done(self):
        if self.offset != len(self.data):
            raise InvalidXdr('Trailing XDR data')

    def put_uint(self, value):
        self.parts.append(struct.pack('>I', value))

    def put_hyper(self, value):
        self.parts.append(struct.pack('>Q', value))

    def put_opaque(self, value):
        if isinstance(value, str):
            value = value.encode('utf-8', 'surrogateescape')
        self.put_uint(len(value))
        self.parts.extend((value, b'\0' * ((-len(value)) & 3)))

    def bytes(self):
        return b''.join(self.parts)


def words(*values):
    return struct.pack('>' + 'I' * len(values), *values)


def nfs_time(ns):
    seconds, nanoseconds = divmod(max(0, ns), 10**9)
    return words(min(seconds, 0xffffffff), nanoseconds)


def read_time(reader):
    seconds, nanoseconds = reader.uint(), reader.uint()
    if nanoseconds >= 10**9:
        raise InvalidXdr('Invalid NFS nanoseconds')
    return seconds * 10**9 + nanoseconds


def read_sattr(reader):
    fields = {}
    for name in ('mode', 'uid', 'gid', 'size'):
        if reader.boolean():
            fields[name] = reader.hyper() if name == 'size' else reader.uint()
    for name in ('atime', 'mtime'):
        how = reader.uint()
        if how not in (0, 1, 2):
            raise InvalidXdr('Invalid NFS time mode')
        if how:
            fields[name] = time.time_ns() if how == 1 else read_time(reader)
    return fields


class Export:
    """NFS file identities and RPC procedures over a pfs_mount.Filesystem."""

    def __init__(self, filesystem, read_only=False):
        self.fs = filesystem
        self.read_only = read_only
        self.lock = threading.RLock()
        self.epoch = secrets.token_bytes(8)
        self.verifier = secrets.token_bytes(8)
        self.generation = filesystem.generation
        self.next_id = 2
        self.paths = {1: '/'}
        self.ids = {'/': 1}
        self.identities = {}
        self.duplicates = OrderedDict()

    def refresh(self):
        self.fs.drop_disconnected()
        if self.generation != self.fs.generation:
            self.generation = self.fs.generation
            self.paths = {1: '/'}
            self.ids = {'/': 1}
            self.identities.clear()
            self.duplicates.clear()
            self.verifier = secrets.token_bytes(8)

    @property
    def root_handle(self):
        return self.epoch + struct.pack('>Q', 1)

    def forget(self, path):
        for old in tuple(self.ids):
            if old == path or old.startswith(path + '/'):
                identity = self.ids.pop(old)
                self.paths.pop(identity, None)
                self.identities.pop(identity, None)

    def handle(self, path, attrs=None):
        self.refresh()
        existing = self.ids.get(path)
        if attrs is not None and existing not in (None, 1):
            previous = self.identities.get(existing)
            if previous is not None and previous != self.identity(attrs):
                self.forget(path)
        if path not in self.ids:
            self.ids[path] = self.next_id
            self.paths[self.next_id] = path
            self.next_id += 1
        number = self.ids[path]
        if attrs is not None and number != 1:
            self.identities[number] = self.identity(attrs)
        return self.epoch + struct.pack('>Q', number)

    @staticmethod
    def identity(attrs):
        # Native file IDs can be zero on filesystems without inode support.
        # Creation time supplements a nonzero ID to detect replacement.
        return (attrs.get('st_dev', 0), attrs.get('st_ino', 0), attrs.get('st_ctime', 0),
                stat.S_IFMT(attrs['st_mode']))

    def path(self, handle):
        self.refresh()
        if len(handle) != 16 or handle[:8] != self.epoch:
            raise NfsError(NFS_BADHANDLE)
        number = struct.unpack('>Q', handle[8:])[0]
        try:
            return self.paths[number]
        except KeyError:
            raise OSError(errno.ESTALE, 'Stale NFS file handle') from None

    def attrs(self, handle):
        path = self.path(handle)
        try:
            attrs = self.fs.getattr(path)
        except OSError as error:
            if error.errno == errno.ENOENT:
                self.forget(path)
                raise OSError(errno.ESTALE, 'Removed NFS file') from error
            raise
        # A connection may have failed during the getattr itself.
        self.refresh()
        self.path(handle)
        number = struct.unpack('>Q', handle[8:])[0]
        identity = self.identity(attrs)
        if number != 1 and number in self.identities and self.identities[number] != identity:
            self.forget(path)
            raise OSError(errno.ESTALE, 'Replaced NFS file')
        if number != 1:
            self.identities[number] = identity
        return attrs

    def fattr(self, handle, attrs):
        mode = attrs['st_mode']
        kind = 2 if stat.S_ISDIR(mode) else 1
        permissions = stat.S_IMODE(mode) & (0o555 if self.read_only else 0o777)
        size = max(0, attrs.get('st_size', 0))
        identity = struct.unpack('>Q', handle[8:])[0]
        uid = getattr(os, 'getuid', lambda: 0)()
        gid = getattr(os, 'getgid', lambda: 0)()
        result = words(kind, permissions, attrs.get('st_nlink', 1),
                       attrs.get('st_uid', uid), attrs.get('st_gid', gid))
        result += struct.pack('>QQIIQQ', size, attrs.get('st_blocks', (size + 511) // 512) * 512,
                              0, 0, 1, identity)
        for name in ('st_atime', 'st_mtime', 'st_ctime'):
            result += nfs_time(attrs.get(name, 0))
        return result

    def post(self, handle):
        try:
            return words(1) + self.fattr(handle, self.attrs(handle))
        except OSError:
            return words(0)

    @staticmethod
    def pre(attrs):
        if attrs is None:
            return words(0)
        return (words(1) + struct.pack('>Q', max(0, attrs.get('st_size', 0))) +
                nfs_time(attrs.get('st_mtime', 0)) + nfs_time(attrs.get('st_ctime', 0)))

    def wcc(self, handle, before=None):
        return self.pre(before) + self.post(handle)

    def writable(self):
        if self.read_only:
            raise OSError(errno.EROFS, 'Read-only NFS export')

    def child(self, handle, name, mutable=False):
        directory = self.path(handle)
        if not stat.S_ISDIR(self.attrs(handle)['st_mode']):
            raise OSError(errno.ENOTDIR, 'Not a directory')
        return self.join(directory, name, mutable)

    @staticmethod
    def join(directory, name, mutable=False):
        if not name or '/' in name or '\0' in name:
            raise OSError(errno.EINVAL, 'Invalid NFS filename')
        if name in ('.', '..'):
            if mutable:
                raise OSError(errno.EINVAL, 'Invalid mutation filename')
            return directory if name == '.' else (directory.rsplit('/', 1)[0] or '/')
        return directory.rstrip('/') + '/' + name

    def setattrs(self, path, attrs):
        uid = getattr(os, 'getuid', lambda: 0)()
        gid = getattr(os, 'getgid', lambda: 0)()
        if attrs.get('uid', uid) != uid or attrs.get('gid', gid) != gid:
            raise OSError(errno.EPERM, 'RDRFP does not support changing ownership')
        if 'size' in attrs:
            if attrs['size'] > 0x7fffffffffffffff:
                raise OSError(errno.EFBIG, 'File too large')
            self.fs.truncate(path, attrs['size'])
        if 'mode' in attrs:
            self.fs.chmod(path, attrs['mode'])
        if 'atime' in attrs or 'mtime' in attrs:
            self.fs.utimens(path, (attrs.get('atime'), attrs.get('mtime')))

    @staticmethod
    def error_code(error):
        return error.code if isinstance(error, NfsError) else ERRNOS.get(error.errno, 5)

    def nfs(self, procedure, reader):
        """Parse completely before applying a mutation; return its XDR result."""
        if procedure == 0:
            reader.done()
            return b''
        if procedure > 21:
            raise KeyError(procedure)
        handle = reader.opaque(64)
        before = None
        second = None
        try:
            if procedure in (3, 8, 9, 10, 11, 12, 13):
                name = reader.string(255)
            if procedure == 2:
                fields = read_sattr(reader)
                guard = read_time(reader) if reader.boolean() else None
            elif procedure == 4:
                access = reader.uint()
            elif procedure == 6:
                offset, size = reader.hyper(), min(reader.uint(), MAX_IO)
            elif procedure == 7:
                offset, size, stability = reader.hyper(), reader.uint(), reader.uint()
                data = reader.opaque(MAX_IO)
                if size != len(data) or stability not in (0, 1, 2):
                    raise InvalidXdr('Invalid NFS WRITE')
            elif procedure == 8:
                how = reader.uint()
                if how not in (0, 1, 2):
                    raise InvalidXdr('Invalid NFS CREATE mode')
                fields = read_sattr(reader) if how != 2 else {}
                exclusive = reader.take(8) if how == 2 else None
            elif procedure == 9:
                fields = read_sattr(reader)
            elif procedure == 10:
                fields, link = read_sattr(reader), reader.string()
            elif procedure == 11:
                kind = reader.uint()
                if kind in (3, 4, 6, 7):
                    read_sattr(reader)
                    if kind in (3, 4):
                        reader.uint(), reader.uint()
            elif procedure == 14:
                name, second, destination = reader.string(255), reader.opaque(64), reader.string(255)
            elif procedure == 15:
                second, name = reader.opaque(64), reader.string(255)
            elif procedure in (16, 17):
                cookie, verifier, count = reader.hyper(), reader.take(8), reader.uint()
                maxcount = reader.uint() if procedure == 17 else count
            elif procedure == 21:
                offset, size = reader.hyper(), reader.uint()
            reader.done()

            if procedure in MUTATIONS:
                self.writable()
            path = self.path(handle)
            before = self.attrs(handle)

            if procedure == 1:
                return words(0) + self.fattr(handle, before)
            if procedure == 2:
                if guard is not None and before.get('st_ctime', 0) != guard:
                    raise NfsError(NFS_NOT_SYNC)
                self.setattrs(path, fields)
                return words(0) + self.wcc(handle, before)
            if procedure == 3:
                child = self.child(handle, name)
                attrs = self.fs.getattr(child)
                found = self.handle(child, attrs)
                return words(0) + opaque(found) + words(1) + self.fattr(found, attrs) + self.post(handle)
            if procedure == 4:
                mode = before['st_mode']
                allowed = 0
                if mode & stat.S_IRUSR:
                    allowed |= 1
                if stat.S_ISDIR(mode) and mode & stat.S_IXUSR:
                    allowed |= 2
                if mode & stat.S_IWUSR and not self.read_only:
                    allowed |= 4 | 8 | (16 if path != '/' else 0)
                if mode & stat.S_IXUSR:
                    allowed |= 32
                return words(0) + self.post(handle) + words(access & allowed)
            if procedure in (5, 10, 11, 15):
                raise NfsError(NFS_NOTSUPP)
            if procedure in (6, 7, 21):
                if not stat.S_ISREG(before['st_mode']):
                    raise OSError(errno.EISDIR, 'Not a regular file')
                if offset > 0x7fffffffffffffff:
                    raise OSError(errno.EFBIG, 'File offset too large')
                if procedure in (7, 21) and (procedure == 21 or stability) and not self.fs.supports_fsync:
                    raise NfsError(NFS_NOTSUPP)
                fh = self.fs.open(path, os.O_RDONLY if procedure == 6 else os.O_WRONLY)
                try:
                    if procedure == 6:
                        data = self.fs.read(path, size, offset, fh)
                        eof = offset + len(data) >= before.get('st_size', 0)
                        return words(0) + self.post(handle) + words(len(data), int(eof)) + opaque(data)
                    if procedure == 7:
                        written = self.fs.write(path, data, offset, fh)
                    if procedure == 21 or stability:
                        self.fs.fsync(path, False, fh)
                finally:
                    self.fs.release(path, fh)
                if procedure == 21:
                    return words(0) + self.wcc(handle, before) + self.verifier
                return words(0) + self.wcc(handle, before) + words(written, 2 if stability else 0) + self.verifier
            if procedure in (8, 9):
                child = self.child(handle, name, mutable=True)
                if procedure == 8:
                    # EXCLUSIVE needs a persistent creation verifier; RDRFP
                    # has no place to store one. Clients may retry GUARDED.
                    if exclusive is not None:
                        raise NfsError(NFS_NOTSUPP)
                    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if how == 1 else 0)
                    fh = self.fs.create(child, fields.get('mode', 0o600), flags)
                    self.fs.release(child, fh)
                else:
                    self.fs.mkdir(child, fields.get('mode', 0o700))
                self.setattrs(child, fields)
                attrs = self.fs.getattr(child)
                found = self.handle(child, attrs)
                return words(0, 1) + opaque(found) + words(1) + self.fattr(found, attrs) + self.wcc(handle, before)
            if procedure in (12, 13):
                child = self.child(handle, name, mutable=True)
                (self.fs.unlink if procedure == 12 else self.fs.rmdir)(child)
                self.forget(child)
                return words(0) + self.wcc(handle, before)
            if procedure == 14:
                source = self.child(handle, name, mutable=True)
                target = self.child(second, destination, mutable=True)
                target_before = self.attrs(second)
                self.fs.rename(source, target)
                if source != target:
                    self.forget(target)
                    for old in tuple(self.ids):
                        if old == source or old.startswith(source + '/'):
                            identity = self.ids.pop(old)
                            new = target + old[len(source):]
                            self.ids[new] = identity
                            self.paths[identity] = new
                return words(0) + self.wcc(handle, before) + self.wcc(second, target_before)
            if procedure in (16, 17):
                return self.directory(handle, path, cookie, verifier, count, maxcount, procedure == 17)
            if procedure == 18:
                info = self.fs.statfs(path)
                block = info['f_frsize']
                return (words(0) + self.post(handle) + struct.pack('>QQQQQQI',
                        info['f_blocks'] * block, info['f_bfree'] * block, info['f_bavail'] * block,
                        0, 0, 0, 0))
            if procedure == 19:
                # HOMOGENEOUS | CANSETTIME; no hard links or symlinks.
                return (words(0) + self.post(handle) + words(MAX_IO, MAX_IO, 1, MAX_IO, MAX_IO, 1, MAX_IO) +
                        struct.pack('>Q', 0x7fffffffffffffff) + words(0, 1000, 8 | 16))
            if procedure == 20:
                # linkmax, name_max, no_trunc, chown_restricted,
                # case_insensitive, case_preserving. Do not assume that all
                # exported volumes have the same case-folding behavior.
                return words(0) + self.post(handle) + words(1, 255, 1, 1, 0, 1)
        except OSError as error:
            result = words(self.error_code(error))
            if procedure == 1:
                return result
            if procedure in (2, 7, 8, 9, 10, 11, 12, 13, 21):
                return result + self.wcc(handle, before)
            if procedure == 14:
                return result + self.wcc(handle, before) + (self.wcc(second) if second else words(0, 0))
            if procedure == 15:
                return result + self.post(handle) + (self.wcc(second) if second else words(0, 0))
            return result + self.post(handle)
        raise KeyError(procedure)

    def directory(self, handle, path, cookie, verifier, count, maxcount, plus):
        listing = self.fs.directory_entries(path)
        names = [name for name, _ in listing]
        if len(set(names)) != len(names):
            raise OSError(errno.EIO, 'Duplicate directory entry')
        signature = hashlib.blake2b(digest_size=8)
        signature.update(self.verifier)
        for name in names:
            signature.update(opaque(name))
        current = signature.digest()
        if cookie and (verifier != current or cookie > len(names)):
            raise NfsError(NFS_BAD_COOKIE)
        prefix = words(0) + self.post(handle) + current
        limit = min(maxcount, MAX_IO)
        used, dir_used = len(prefix) + 8, 8
        entries = []
        for index in range(cookie, len(names)):
            name, info = listing[index]
            child = self.join(path, name)
            attrs = self.fs.attributes(info) if info is not None else None
            entry_handle = self.handle(child, attrs)
            row = words(1) + entry_handle[8:] + opaque(name) + struct.pack('>Q', index + 1)
            directory_size = len(row)
            if plus:
                attributes = words(1) + self.fattr(entry_handle, attrs) if attrs is not None else self.post(entry_handle)
                row += attributes + words(1) + opaque(entry_handle)
            if used + len(row) > limit or (plus and dir_used + directory_size > count):
                if not entries:
                    raise NfsError(NFS_TOO_SMALL)
                return prefix + b''.join(entries) + words(0, 0)
            entries.append(row)
            used += len(row)
            dir_used += directory_size
        if used > limit:
            raise NfsError(NFS_TOO_SMALL)
        return prefix + b''.join(entries) + words(0, 1)

    def mount(self, procedure, reader):
        if procedure in (1, 3):
            path = reader.string()
        reader.done()
        if procedure == 1:
            if path != '/':
                return words(13)
            return words(0) + opaque(self.root_handle) + words(1, 1)
        if procedure == 2:
            return words(0)  # Empty mount list.
        if procedure == 5:
            return words(1) + opaque('/') + words(0, 0)
        if procedure in (0, 3, 4):
            return b''
        raise KeyError(procedure)

    def rpc(self, data):
        reader = Xdr(data)
        xid = reader.uint()
        if reader.uint() != 0:
            raise InvalidXdr('Expected an RPC call')
        if reader.uint() != 2:
            return words(xid, 1, 1, 0, 2, 2)
        program, version, procedure = reader.uint(), reader.uint(), reader.uint()
        flavor, credential = reader.uint(), reader.opaque(400)
        reader.uint(), reader.opaque(400)  # Verifier.
        accepted = words(xid, 1, 0, 0, 0)
        if program not in (NFS, MOUNT):
            return accepted + words(1)
        if version != 3:
            return accepted + words(2, 3, 3)
        if flavor == 1:
            try:
                auth = Xdr(credential)
                auth.uint(), auth.string(255)
                uid, _gid, groups = auth.uint(), auth.uint(), auth.uint()
                if groups > 16:
                    raise InvalidXdr('Too many AUTH_SYS groups')
                for _ in range(groups):
                    auth.uint()
                auth.done()
            except InvalidXdr:
                return words(xid, 1, 1, 1, 1)
            if uid not in (0, getattr(os, 'getuid', lambda: 0)()):
                return words(xid, 1, 1, 1, 2)
        elif flavor != 0 or (program == NFS and procedure != 0):
            return words(xid, 1, 1, 1, 5)
        key = hashlib.sha256(data).digest()
        with self.lock:
            self.refresh()
            if key in self.duplicates:
                return self.duplicates[key]
            try:
                result = (self.nfs if program == NFS else self.mount)(procedure, reader)
                reply = accepted + words(0) + result
            except InvalidXdr:
                reply = accepted + words(4)
            except KeyError:
                reply = accepted + words(3)
            if program == NFS and procedure in MUTATIONS:
                self.duplicates[key] = reply
                if len(self.duplicates) > 256:
                    self.duplicates.popitem(last=False)
            return reply


def opaque(value):
    result = Xdr()
    result.put_opaque(value)
    return result.bytes()


def receive_exact(connection, size):
    chunks = bytearray()
    while len(chunks) < size:
        block = connection.recv(size - len(chunks))
        if not block:
            raise EOFError
        chunks.extend(block)
    return bytes(chunks)


def receive_record(connection):
    result = bytearray()
    for _ in range(1024):
        marker = struct.unpack('>I', receive_exact(connection, 4))[0]
        size = marker & 0x7fffffff
        if len(result) + size > MAX_RECORD:
            raise InvalidXdr('Oversized RPC record')
        result.extend(receive_exact(connection, size))
        if marker & 0x80000000:
            return bytes(result)
    raise InvalidXdr('Too many RPC fragments')


class RpcHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(90)
        with self.server.connections_lock:
            if self.server.closing:
                return
            self.server.connections.add(self.request)
        try:
            while True:
                record = receive_record(self.request)
                response = self.server.export.rpc(record)
                self.request.sendall(words(0x80000000 | len(response)) + response)
        except (EOFError, OSError, InvalidXdr):
            pass
        finally:
            with self.server.connections_lock:
                self.server.connections.discard(self.request)


class NfsServer(socketserver.ThreadingTCPServer):
    daemon_threads = False

    def __init__(self, filesystem, read_only=False):
        self.export = Export(filesystem, read_only)
        self.connections = set()
        self.connections_lock = threading.Lock()
        self.closing = False
        super().__init__(('127.0.0.1', 0), RpcHandler)

    def server_close(self):
        with self.connections_lock:
            self.closing = True
            for connection in self.connections:
                with suppress(OSError):
                    connection.shutdown(socket.SHUT_RDWR)
        super().server_close()


def mount_command(port, mountpoint, read_only, platform=None):
    platform = sys.platform if platform is None else platform
    options = (f'vers=3,tcp,port={port},mountport={port},locallocks,'
               'acregmin=0,acregmax=1,acdirmin=0,acdirmax=1,nonegnamecache,nosuid,nodev')
    if read_only:
        options += ',ro'
    if platform == 'darwin':
        return ['/sbin/mount_nfs', '-o', options, '127.0.0.1:/', os.fspath(mountpoint)]
    raise ValueError('Automatic NFS mounting currently supports macOS; use --backend fuse on Linux')


def mount_nfs(filesystem, mountpoint, read_only):
    """Keep the loopback server alive until unmounted, including during cleanup."""
    mountpoint = Path(mountpoint)
    if not mountpoint.is_dir() or os.path.ismount(mountpoint) or any(mountpoint.iterdir()):
        raise ValueError('NFS needs an empty directory that is not already a mount point')
    with NfsServer(filesystem, read_only) as server:
        command = mount_command(server.server_address[1], mountpoint, read_only)
        worker = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .1}, daemon=True)
        worker.start()
        old_term = None
        if threading.current_thread() is threading.main_thread():
            def terminate(_signum, _frame):
                raise KeyboardInterrupt
            old_term = signal.signal(signal.SIGTERM, terminate)

        def request_unmount():
            try:
                result = subprocess.run(['/sbin/umount', os.fspath(mountpoint)],
                                        capture_output=True, text=True, timeout=20)
                if not result.returncode:
                    return True
                detail = result.stderr.strip()
            except (OSError, subprocess.TimeoutExpired) as error:
                detail = str(error)
            print('pfs_mount: unmount failed; close users of the mount and retry Ctrl-C: '
                  + detail, file=sys.stderr)
            return False

        def wait_for_unmount():
            while os.path.ismount(mountpoint):
                try:
                    time.sleep(.25)
                except KeyboardInterrupt:
                    # Keep serving if an open file prevents unmounting.
                    try:
                        if request_unmount():
                            return
                    except KeyboardInterrupt:
                        pass

        try:
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=20)
            except subprocess.TimeoutExpired as error:
                raise RuntimeError('The local NFS mount helper timed out') from error
            if result.returncode:
                raise RuntimeError(f'mount_nfs failed: {result.stderr.strip() or result.stdout.strip()}')
            print(f'pfs_mount: NFSv3 mounted at {mountpoint}; unmount with: diskutil unmount {mountpoint}',
                  file=sys.stderr)
            if not read_only and not filesystem.supports_fsync:
                print('pfs_mount: RDRFP cannot guarantee power-loss durability. Durable-sync RPCs return '
                      'NOTSUPP; macOS may still report fsync success.', file=sys.stderr)
            wait_for_unmount()
        finally:
            try:
                while os.path.ismount(mountpoint):
                    try:
                        if request_unmount():
                            break
                        wait_for_unmount()
                    except KeyboardInterrupt:
                        continue
            finally:
                server.shutdown()
                worker.join()
                if old_term is not None:
                    signal.signal(signal.SIGTERM, old_term)
