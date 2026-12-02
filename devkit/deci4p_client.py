"""Clients of the Target Manager control socket."""
import json
import socket
import struct
import time

from host_compat import local_socket


FRAME = struct.Struct('<I')
MAX_PAYLOAD = 0x11000
EVENT_SCHEMA_CACHE_LIMIT = 1 << 18
PA_EVENTS = 'performance-analysis'
EVENT_CHANNELS = ('loading', 'debug', 'console', 'cache', 'run', 'file-serving', 'operations', 'monitor', PA_EVENTS)


class ProtocolUnavailable(ValueError):
    """The target has yet to announce this protocol to the control host."""


def connect(path, command, timeout):
    sock = local_socket()
    sock.settimeout(timeout)
    try:
        sock.connect(str(path))
        sock.sendall(command.encode('utf-8') + b'\n')
        reply = control_reply(sock)
        if command.startswith('pipe ') and reply.startswith('error the Vita has not announced protocol '):
            raise ProtocolUnavailable(reply)
        if not reply.startswith('ok '):
            raise ValueError(reply or 'Empty Target Manager reply')
        return sock, reply
    except BaseException:
        sock.close()
        raise


def control_reply(sock):
    response = bytearray()
    while len(response) < 4096:
        char = sock.recv(1)
        if not char:
            raise ConnectionError('Target Manager closed the control connection')
        if char == b'\n':
            return response.decode('utf-8', 'replace')
        response += char
    raise ValueError('Oversized Target Manager reply')


def subscribe(path, channel, timeout=10, *, from_index=None, lifecycle=False):
    """Open a read-only JSON Lines subscription. Close the socket to unsubscribe."""
    if channel not in EVENT_CHANNELS:
        raise ValueError('Expected event channel ' + '|'.join(EVENT_CHANNELS))
    command = f'events {channel}'
    if lifecycle:
        if channel != 'monitor':
            raise ValueError('Lifecycle advice requires the monitor channel')
        command += ' lifecycle'
    if from_index is not None:
        if channel != 'console' or type(from_index) is not int or from_index < 0:
            raise ValueError('Console history requires a nonnegative console cache index')
        command += f' from {from_index}'
    try:
        sock, _ = connect(path, command, timeout)
    except ValueError as error:
        if not lifecycle or not str(error).startswith('error expected events '):
            raise
        sock, _ = connect(path, 'events monitor', timeout)
    sock.settimeout(None)
    return sock


def subscribe_event_viewer(path, timeout, *, lifecycle=False):
    """Open an owned monitor and read its initial cached advice before live records."""
    try:
        command = 'events monitor event-viewer' + (' lifecycle' if lifecycle else '')
        sock, reply = connect(path, command, timeout)
    except ValueError as error:
        if not str(error).startswith('error expected events '):
            raise
        if lifecycle:
            return subscribe_event_viewer(path, timeout)
        return subscribe(path, 'monitor', timeout), ()
    try:
        prefix = 'ok events monitor '
        if not reply.startswith(prefix):
            raise ValueError('Invalid Event Viewer monitor reply')
        size = int(reply[len(prefix):], 10)
        if not 0 < size <= EVENT_SCHEMA_CACHE_LIMIT + MAX_PAYLOAD:
            raise ValueError('Invalid Event Viewer monitor snapshot size')
        data = bytearray()
        deadline = time.monotonic() + timeout
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('Event Viewer monitor snapshot timed out')
            sock.settimeout(remaining)
            chunk = sock.recv(size - len(data))
            if not chunk:
                raise ConnectionError('Target Manager closed its Event Viewer monitor snapshot')
            data.extend(chunk)
        rows = tuple(json.loads(line) for line in data.splitlines())
        sock.settimeout(None)
        return sock, rows
    except BaseException:
        sock.close()
        raise


class Pipe:
    """Length-prefixed DECI4p payloads, with one owner per protocol."""

    def __init__(self, path, protocol, timeout=10, *, echo=False):
        command = f'pipe {protocol:#x}' + (' echo' if echo else '')
        self.sock, _ = connect(path, command, timeout)
        self.timeout = timeout

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()

    def send(self, payload):
        if not 0 < len(payload) <= MAX_PAYLOAD:
            raise ValueError('Invalid DECI4p pipe payload size')
        self.sock.settimeout(self.timeout)
        self.sock.sendall(FRAME.pack(len(payload)) + payload)

    def receive(self, deadline):
        def read(size):
            data = bytearray()
            while len(data) < size:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('DECI4p response timed out')
                self.sock.settimeout(remaining)
                chunk = self.sock.recv(size - len(data))
                if not chunk:
                    raise ConnectionError('Target Manager closed the DECI4p pipe')
                data += chunk
            return bytes(data)

        size, = FRAME.unpack(read(FRAME.size))
        if not 0 < size <= MAX_PAYLOAD:
            raise ValueError(f'Invalid DECI4p pipe payload size {size}')
        return read(size)
