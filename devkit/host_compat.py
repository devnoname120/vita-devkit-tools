"""Cross-platform host compatibility helpers for Linux, macOS, and Windows."""
from contextlib import contextmanager
import ctypes
import errno
import os
from pathlib import Path
import queue
import select
import signal
import socket
import socketserver
import sys
import tempfile
import threading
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


VITA_USB_READ_SIZE = 32768


def drain_usb_in(device, endpoint, read_size, *, max_bytes=2 * 1024 * 1024, max_seconds=2.0, max_halts=32):
    """Drain finite stale residue left in a bulk IN FIFO from a prior unclean disconnect."""
    import usb.core

    read_fn = getattr(endpoint, 'read', None)
    if not callable(read_fn):
        return 0
    clear_halt = getattr(device, 'clear_halt', None)
    drained = 0
    halts = 0
    empty_reads = 0
    deadline = time.monotonic() + max_seconds
    while drained < max_bytes and time.monotonic() < deadline:
        try:
            chunk = read_fn(read_size, 20)
        except usb.core.USBTimeoutError:
            break
        except usb.core.USBError:
            if not callable(clear_halt) or halts >= max_halts:
                break
            halts += 1
            try:
                clear_halt(endpoint)
            except Exception:
                break
            continue
        if not chunk:
            empty_reads += 1
            if empty_reads > 8:
                break
            continue
        empty_reads = 0
        drained += len(chunk)
    return drained


class _Timeval(ctypes.Structure):
    _fields_ = [
        ('tv_sec', ctypes.c_long),
        ('tv_usec', ctypes.c_int32 if sys.platform == 'darwin' else ctypes.c_long),
    ]


class AsyncUsbBulkInReader:
    """Async libusb1 bulk-IN reader with timeout=0 (avoids macOS AbortPipe polling timeouts)."""

    def __init__(self, lib, ctx, dev_handle, endpoint_addr, read_size, num_transfers, libusb1):
        self.lib = lib
        self.ctx = ctx
        self.dev_handle = dev_handle
        self.endpoint_addr = endpoint_addr
        self.read_size = read_size
        self.num_transfers = max(1, int(num_transfers))
        self.libusb1 = libusb1
        self._lock = threading.Lock()
        self._transfers = []
        self._freed = False
        self._completed = ctypes.c_int(0)

    @classmethod
    def create(cls, device, endpoint, read_size, *, num_transfers=2):
        """Return an async reader for real pyusb libusb1 devices, or None to use sync reads."""
        if sys.platform == 'win32' and ctypes.sizeof(ctypes.c_void_p) != 8:
            return None
        try:
            import usb.backend.libusb1 as libusb1
        except ImportError:
            return None
        dev_ctx = getattr(device, '_ctx', None)
        backend = getattr(dev_ctx, 'backend', None)
        handle_obj = getattr(dev_ctx, 'handle', None)
        if not isinstance(backend, libusb1._LibUSB) or handle_obj is None:
            return None
        dev_handle = getattr(handle_obj, 'handle', None)
        lib = getattr(backend, 'lib', None)
        lib_ctx = getattr(backend, 'ctx', None)
        ep_addr = getattr(endpoint, 'bEndpointAddress', None)
        if not dev_handle or lib is None or lib_ctx is None or not isinstance(ep_addr, int):
            return None
        required = (
            'libusb_alloc_transfer',
            'libusb_submit_transfer',
            'libusb_cancel_transfer',
            'libusb_handle_events_timeout_completed',
            'libusb_free_transfer',
        )
        if not all(hasattr(lib, name) for name in required):
            return None
        try:
            lib.libusb_cancel_transfer.argtypes = [libusb1._libusb_transfer_p]
            lib.libusb_cancel_transfer.restype = ctypes.c_int
            lib.libusb_handle_events_timeout_completed.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_Timeval),
                ctypes.POINTER(ctypes.c_int),
            ]
            lib.libusb_handle_events_timeout_completed.restype = ctypes.c_int
        except Exception:
            return None
        return cls(lib, lib_ctx, dev_handle, ep_addr, read_size, num_transfers, libusb1)

    def _transfer_error(self, status):
        import usb.core

        libusb1 = self.libusb1
        msg = libusb1._str_transfer_error.get(status, f'USB transfer failed (status {status})')
        if status == libusb1.LIBUSB_TRANSFER_STALL:
            err_no = errno.EPIPE
        else:
            err_no = libusb1._transfer_errno.get(status, errno.EIO)
        return usb.core.USBError(msg, status, err_no)

    def _submit_error(self, rc):
        import usb.core

        libusb1 = self.libusb1
        msg = libusb1._str_error_map.get(rc, f'libusb error {rc}')
        err_no = libusb1._libusb_errno.get(rc, errno.EIO)
        return usb.core.USBError(msg, rc, err_no)

    def cancel(self):
        with self._lock:
            self._completed.value = 1
            if not self._freed:
                for t_ptr in self._transfers:
                    self.lib.libusb_cancel_transfer(t_ptr)

    def run(self, on_data, stopping):
        if stopping.is_set():
            return
        libusb1 = self.libusb1
        ready = queue.SimpleQueue()
        error_box = [None]
        inflight = [0]
        buffers = [ctypes.create_string_buffer(self.read_size) for _ in range(self.num_transfers)]
        allocated = []
        for _ in range(self.num_transfers):
            t_ptr = self.lib.libusb_alloc_transfer(0)
            if not t_ptr:
                for existing in allocated:
                    self.lib.libusb_free_transfer(existing)
                raise MemoryError('libusb_alloc_transfer failed')
            allocated.append(t_ptr)

        def on_complete(t_ptr):
            t = t_ptr.contents
            status = t.status
            if status == libusb1.LIBUSB_TRANSFER_COMPLETED:
                if t.actual_length > 0:
                    ready.put(ctypes.string_at(t.buffer, t.actual_length))
                if not stopping.is_set():
                    rc = self.lib.libusb_submit_transfer(t_ptr)
                    if rc == 0:
                        self._completed.value = 1
                        return
                    if error_box[0] is None:
                        error_box[0] = self._submit_error(rc)
                    stopping.set()
            elif status != libusb1.LIBUSB_TRANSFER_CANCELLED:
                if error_box[0] is None and not stopping.is_set():
                    error_box[0] = self._transfer_error(status)
                stopping.set()
            inflight[0] -= 1
            self._completed.value = 1

        cb = libusb1._libusb_transfer_cb_fn_p(on_complete)
        try:
            for t_ptr, buf in zip(allocated, buffers):
                t = t_ptr.contents
                t.dev_handle = self.dev_handle
                t.flags = 0
                t.endpoint = self.endpoint_addr
                t.type = libusb1._LIBUSB_TRANSFER_TYPE_BULK
                t.timeout = 0
                t.length = self.read_size
                t.buffer = ctypes.addressof(buf)
                t.callback = cb
                with self._lock:
                    if stopping.is_set():
                        break
                    rc = self.lib.libusb_submit_transfer(t_ptr)
                    if rc != 0:
                        if error_box[0] is None:
                            error_box[0] = self._submit_error(rc)
                        stopping.set()
                        break
                    inflight[0] += 1
                    self._transfers.append(t_ptr)

            if stopping.is_set() and inflight[0] > 0:
                self.cancel()

            def drain_ready():
                while True:
                    try:
                        chunk = ready.get_nowait()
                    except queue.Empty:
                        return
                    try:
                        on_data(chunk)
                    except OSError:
                        stopping.set()
                        self.cancel()
                        return

            while inflight[0] > 0:
                drain_ready()
                if stopping.is_set():
                    self.cancel()
                if inflight[0] <= 0:
                    break
                if ready.empty():
                    self._completed.value = 0
                    tv = _Timeval(0, 50000)
                    self.lib.libusb_handle_events_timeout_completed(
                        self.ctx, ctypes.byref(tv), ctypes.byref(self._completed)
                    )
                drain_ready()
            if not stopping.is_set():
                drain_ready()
        finally:
            with self._lock:
                self._freed = True
                self._transfers.clear()
                for t_ptr in allocated:
                    self.lib.libusb_free_transfer(t_ptr)
        if error_box[0] is not None:
            raise error_box[0]


LINUX_UDEV_RULES = (
    'SUBSYSTEM=="usb", ATTR{idVendor}=="054c", ATTR{idProduct}=="0432", MODE="0660", TAG+="uaccess"\n'
    'SUBSYSTEM=="usb", ATTR{idVendor}=="054c", ATTR{idProduct}=="04cd", MODE="0660", TAG+="uaccess"\n'
)


class UsbAccessError(OSError):
    """Human-readable error when a Sony Vita USB interface cannot be opened or claimed."""


def format_usb_error(vendor, product, error, *, platform_name=None):
    plat = sys.platform if platform_name is None else platform_name
    err_no = getattr(error, 'errno', None)
    backend_code = getattr(error, 'backend_error_code', None)
    is_access = err_no in (errno.EACCES, errno.EPERM) or backend_code == -3
    is_busy = err_no == errno.EBUSY or backend_code == -6
    dev = f'{vendor:04x}:{product:04x}'
    if is_busy:
        return (
            f'USB device {dev} is busy: another process (such as vita-devkit console/host/relay '
            f'or Sony Target Manager) already holds this USB interface; stop it or connect through '
            f'its --control socket'
        )
    if is_access:
        if plat == 'darwin':
            return (
                f'cannot claim USB device {dev}: access denied (on macOS this usually means '
                f'another process such as vita-devkit console/host/relay or Target Manager '
                f'already holds the interface; stop it or connect through its --control socket)'
            )
        if plat.startswith('linux'):
            return (
                f'cannot open USB device {dev}: permission denied (install udev rules for '
                f'054c:0432 and 054c:04cd instead of running under sudo; run `vita-devkit doctor --usb` '
                f'for the exact rules)'
            )
        return f'cannot open USB device {dev}: access denied ({error})'
    return f'cannot open USB device {dev}: {error}'


def parse_octal_mode(text):
    try:
        value = int(str(text), 8)
    except ValueError:
        raise ValueError(f'expected an octal permission mode such as 0660, got {text!r}') from None
    if not 0 <= value <= 0o777:
        raise ValueError(f'permission mode must be between 0000 and 0777, got {text!r}')
    return value


def apply_socket_mode(path, mode):
    if mode is not None and HAS_UNIX_SOCKET:
        os.chmod(path, mode)


def normalize_socket_argv(parser, argv=None, *, allow_trailing=False, stop_tokens=()):
    """Accept --socket/--control PATH as an alternative to a positional socket argument.

    Scans options recognized by ``parser`` (and positionals when ``allow_trailing`` is
    True), stopping at ``--`` or any token in ``stop_tokens`` (or the first positional
    when ``allow_trailing`` is False) so trailing command/application flags are untouched.
    """
    tokens = list(sys.argv[1:] if argv is None else argv)
    actions = getattr(parser, '_option_string_actions', {})
    found = []
    cleaned = []
    stop_set = set(stop_tokens)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == '--':
            cleaned.extend(tokens[i:])
            break
        if tok in ('--socket', '--control'):
            if i + 1 >= len(tokens):
                # Preserve missing value so argparse emits its standard error.
                cleaned.append(tok)
                i += 1
                continue
            found.append(tokens[i + 1])
            i += 2
            continue
        if tok.startswith(('--socket=', '--control=')):
            found.append(tok.split('=', 1)[1])
            i += 1
            continue
        if tok.startswith('-') and tok != '-':
            opt_name, has_eq, _ = tok.partition('=')
            action = actions.get(opt_name)
            cleaned.append(tok)
            i += 1
            if action is not None and not has_eq:
                nargs = action.nargs
                if nargs is None:
                    consume = 1
                elif isinstance(nargs, int):
                    consume = nargs
                elif nargs == '?':
                    consume = 1 if (i < len(tokens) and not tokens[i].startswith('-')) else 0
                else:
                    consume = 0
                if consume:
                    cleaned.extend(tokens[i:i + consume])
                    i += consume
            continue
        if tok in stop_set or not allow_trailing:
            cleaned.extend(tokens[i:])
            break
        cleaned.append(tok)
        i += 1
    if len(found) > 1:
        parser.error('specify at most one --socket/--control path')
    if found:
        return [found[0], *cleaned]
    return cleaned
