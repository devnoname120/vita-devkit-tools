"""Cross-platform host compatibility helpers for Linux, macOS, and Windows."""
from contextlib import contextmanager
import os
import select
import signal
import socket
import socketserver
import sys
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

if hasattr(socketserver, 'ThreadingUnixStreamServer'):
    ThreadingUnixStreamServer = socketserver.ThreadingUnixStreamServer
elif HAS_UNIX_SOCKET:
    class _UnixStreamServer(socketserver.TCPServer):
        address_family = socket.AF_UNIX

    class ThreadingUnixStreamServer(socketserver.ThreadingMixIn, _UnixStreamServer):
        pass
else:
    ThreadingUnixStreamServer = None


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


def read_stop_signal(stop_fd):
    if hasattr(stop_fd, 'recv'):
        return stop_fd.recv(1)
    return os.read(stop_fd, 1)
