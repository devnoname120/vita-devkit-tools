"""Cross-platform host compatibility helpers for Linux, macOS, and Windows."""
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import select
import signal
import socket
import socketserver
import sys
import tempfile
import time

try:
    import fcntl
except ImportError:
    fcntl = None

try:
    import msvcrt
except ImportError:
    msvcrt = None

try:
    import termios
    import tty
except ImportError:
    termios = None
    tty = None

O_BINARY = getattr(os, 'O_BINARY', 0)
O_NONBLOCK = getattr(os, 'O_NONBLOCK', 0)
HAS_UNIX_SOCKET = hasattr(socket, 'AF_UNIX')
_LOCAL_ENDPOINT_HEADER = b'vita-local-endpoint'


def _read_local_endpoint(address):
    path = Path(os.fsdecode(address))
    raw = path.read_bytes().strip().split()
    if len(raw) == 3 and raw[0] == _LOCAL_ENDPOINT_HEADER and raw[1] == b'127.0.0.1':
        try:
            port = int(raw[2])
        except ValueError:
            port = 0
        if 1 <= port <= 65535:
            return ('127.0.0.1', port)
    raise OSError(errno.ECONNREFUSED, f'Invalid local endpoint file: {path}')


class _LocalEndpointSocket(socket.socket):
    """Loopback TCP socket keyed by a local filesystem endpoint file (Windows AF_UNIX fallback)."""

    def __init__(self, family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0, fileno=None):
        self._endpoint_path = None
        super().__init__(family, type, proto, fileno=fileno)

    def bind(self, address):
        if isinstance(address, (str, bytes, os.PathLike)):
            path = Path(os.fsdecode(address))
            super().bind(('127.0.0.1', 0))
            host, port = super().getsockname()
            payload = f'{_LOCAL_ENDPOINT_HEADER.decode("ascii")} {host} {port}\n'.encode('ascii')
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | O_BINARY, 0o600)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
            self._endpoint_path = str(path)
            return
        super().bind(address)

    def connect(self, address):
        if isinstance(address, (str, bytes, os.PathLike)):
            address = _read_local_endpoint(address)
        return super().connect(address)

    def connect_ex(self, address):
        if isinstance(address, (str, bytes, os.PathLike)):
            try:
                address = _read_local_endpoint(address)
            except OSError as error:
                return error.errno or errno.ECONNREFUSED
        return super().connect_ex(address)

    def getsockname(self):
        return self._endpoint_path if self._endpoint_path is not None else super().getsockname()


def local_socket():
    if HAS_UNIX_SOCKET:
        return socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    return _LocalEndpointSocket()


def is_local_endpoint(path):
    target = Path(path)
    if target.is_socket():
        return True
    return not HAS_UNIX_SOCKET and target.is_file()


def runtime_temp_dir():
    return os.environ.get('XDG_RUNTIME_DIR') or (tempfile.gettempdir() if os.name == 'nt' else '/tmp')


if hasattr(socketserver, 'ThreadingUnixStreamServer'):
    ThreadingUnixStreamServer = socketserver.ThreadingUnixStreamServer
elif HAS_UNIX_SOCKET:
    class _UnixStreamServer(socketserver.TCPServer):
        address_family = socket.AF_UNIX

    class ThreadingUnixStreamServer(socketserver.ThreadingMixIn, _UnixStreamServer):
        pass
else:
    class _LocalEndpointStreamServer(socketserver.TCPServer):
        allow_reuse_address = False

        def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True):
            socketserver.BaseServer.__init__(self, server_address, RequestHandlerClass)
            self.socket = _LocalEndpointSocket()
            if bind_and_activate:
                try:
                    self.server_bind()
                    self.server_activate()
                except BaseException:
                    self.server_close()
                    raise

        def server_bind(self):
            self.socket.bind(self.server_address)
            self.server_address = self.socket.getsockname()

    class ThreadingUnixStreamServer(socketserver.ThreadingMixIn, _LocalEndpointStreamServer):
        pass


def current_uid():
    return os.getuid() if hasattr(os, 'getuid') else 0


def current_gid():
    return os.getgid() if hasattr(os, 'getgid') else 0


def same_local_user(client, local_peer_uid):
    if hasattr(os, 'geteuid'):
        return local_peer_uid(client) == os.geteuid()
    return True


def safe_signals(*names):
    return tuple(signum for name in names if (signum := getattr(signal, name, None)) is not None)


def lock_file(fileobj, *, nonblocking=False):
    if fcntl is not None:
        flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0)
        fcntl.flock(fileobj, flags)
        return
    if msvcrt is not None:
        mode = msvcrt.LK_NBLCK if nonblocking else msvcrt.LK_LOCK
        fileobj.seek(0)
        try:
            msvcrt.locking(fileobj.fileno(), mode, 1)
        except OSError as error:
            if nonblocking:
                raise BlockingIOError(str(error)) from error
            raise


@contextmanager
def cbreak_terminal(stream=None):
    source = sys.stdin if stream is None else stream
    if termios is None or tty is None or not source.isatty():
        yield source
        return
    fd = source.fileno()
    saved = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd, termios.TCSANOW)
        yield source
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def read_single_key(prompt=None, output=None):
    if not sys.stdin.isatty():
        if prompt and output is not None:
            print(prompt, file=output, flush=True)
        return sys.stdin.readline()
    if termios is not None and tty is not None:
        fd = sys.stdin.fileno()
        saved = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd, termios.TCSANOW)
            if prompt and output is not None:
                print(prompt, file=output, flush=True)
            return sys.stdin.read(1)
        finally:
            termios.tcsetattr(fd, termios.TCSANOW, saved)
    if msvcrt is not None:
        if prompt and output is not None:
            print(prompt, file=output, flush=True)
        return msvcrt.getwch()
    if prompt and output is not None:
        print(prompt, file=output, flush=True)
    return sys.stdin.readline()


def key_pressed():
    if msvcrt is not None and sys.stdin.isatty():
        if msvcrt.kbhit():
            msvcrt.getwch()
            return True
    return False


def select_readable(readers, timeout):
    if not readers:
        if timeout is not None and timeout > 0:
            time.sleep(timeout)
        return []
    return select.select(readers, [], [], timeout)[0]


def pread(fd, count, offset):
    if hasattr(os, 'pread'):
        return os.pread(fd, count, offset)
    current = os.lseek(fd, 0, os.SEEK_CUR)
    try:
        os.lseek(fd, offset, os.SEEK_SET)
        return os.read(fd, count)
    finally:
        os.lseek(fd, current, os.SEEK_SET)


def pwrite(fd, data, offset):
    if hasattr(os, 'pwrite'):
        return os.pwrite(fd, data, offset)
    current = os.lseek(fd, 0, os.SEEK_CUR)
    try:
        os.lseek(fd, offset, os.SEEK_SET)
        return os.write(fd, data)
    finally:
        os.lseek(fd, current, os.SEEK_SET)


def read_stop_signal(stop_fd):
    if hasattr(stop_fd, 'recv'):
        return stop_fd.recv(1)
    if os.name == 'nt' and isinstance(stop_fd, int):
        try:
            return os.read(stop_fd, 1)
        except OSError:
            sock = socket.socket(fileno=stop_fd)
            try:
                return sock.recv(1)
            finally:
                sock.detach()
    return os.read(stop_fd, 1)


def configure_utf8_stdio():
    if sys.stdin is not None and hasattr(sys.stdin, 'reconfigure'):
        try:
            sys.stdin.reconfigure(encoding='utf-8')
        except (OSError, ValueError):
            pass
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, 'reconfigure'):
            try:
                stream.reconfigure(encoding='utf-8', newline='')
            except (OSError, ValueError):
                pass


def usb_fallback_backend():
    import usb.backend.libusb1

    try:
        import libusb_package

        backend = libusb_package.get_libusb1_backend()
        if backend is not None:
            return backend
    except ImportError:
        pass
    for candidate in ('/opt/homebrew/lib/libusb-1.0.dylib', '/usr/local/lib/libusb-1.0.dylib'):
        if os.path.exists(candidate):
            backend = usb.backend.libusb1.get_backend(find_library=lambda _name, p=candidate: p)
            if backend is not None:
                return backend
    return None


def usb_find(**kwargs):
    import usb.core

    no_backend = getattr(usb.core, 'NoBackendError', ())
    try:
        return usb.core.find(**kwargs)
    except no_backend:
        backend = usb_fallback_backend()
        if backend is None:
            raise
        return usb.core.find(backend=backend, **kwargs)
