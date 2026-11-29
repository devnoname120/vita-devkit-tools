"""Target Manager's Ethernet PCAP view of the SDK TCP and UDP transport."""
from contextlib import contextmanager, suppress
import os
from pathlib import Path
import socket
import struct
import sys
from threading import Lock
import time

from app_data import MOUNT, PASSCODE_OFFSET, PASSCODE_SIZE, RDRFP
from deci4p_wire import (CTRLP_BT_LINK_KEY_OFFSET, HEADER, HEADER_MAGIC, WORD, contains_controller_link_key)


PCAP_HEADER = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
PCAP_RECORD = struct.Struct('<4I')
ETHERNET = bytes(12) + b'\x08\x00'
IPV4 = struct.Struct('!BBHHHBBH4s4s')
TCP = struct.Struct('!HHIIBBHHH')
UDP = struct.Struct('!4H')
SDK_SEGMENT = 0x8000


def ip_header(source, destination, protocol, size):
    packet = IPV4.pack(0x45, 0, IPV4.size + size, 0, 0, 128, protocol, 0,
                       socket.inet_aton(source), socket.inet_aton(destination))
    checksum = sum(struct.unpack('!10H', packet))
    checksum = (checksum & 0xffff) + (checksum >> 16)
    checksum = (checksum & 0xffff) + (checksum >> 16)
    return packet[:10] + struct.pack('!H', checksum ^ 0xffff) + packet[12:]


class PacketLog:
    """One in-process capture, with stock two-file rotation when configured."""

    def __init__(self):
        self.lock = Lock()
        self.stream = None
        self.owner = None
        self.paths = ()
        self.created = {}
        self.bytes_in_file = 0
        self.path_index = 0
        self.rotate_at = 0
        self.sequence = {}

    @staticmethod
    def file_identity(stream):
        metadata = os.fstat(stream.fileno())
        return metadata.st_dev, metadata.st_ino

    @classmethod
    def open_file(cls, path, previous=None):
        replacing = False
        if previous is None:
            stream = path.open('xb')
        else:
            try:
                stream = path.open('r+b')
            except FileNotFoundError:
                stream = path.open('xb')
            else:
                replacing = True
        try:
            if replacing:
                if cls.file_identity(stream) != previous:
                    raise FileExistsError(f'Packet log was replaced at {path}')
                stream.truncate(0)
            stream.write(PCAP_HEADER)
            stream.flush()
        except BaseException:
            stream.close()
            raise
        return stream

    def start(self, first, alternate=None, rotate_at=0, *, owner=None):
        paths = (Path(first).resolve(),)
        if alternate is not None:
            paths += (Path(alternate).resolve(),)
        if type(rotate_at) is not int or rotate_at < 0 or bool(rotate_at) != (len(paths) == 2):
            raise ValueError('Two capture files require a positive rotation size')
        if len(set(paths)) != len(paths):
            raise ValueError('The packet log needs distinct capture files')
        with self.lock:
            if owner is not None and self.stream is not None:
                raise ValueError('Another packet capture is already active')
            for path in paths:
                if path.exists():
                    raise FileExistsError(f'Packet log already exists at {path}')
            stream = self.open_file(paths[0])
            try:
                self.close_file()
            except BaseException:
                stream.close()
                raise
            self.stream, self.paths = stream, paths
            self.owner = owner
            self.created = {paths[0]: self.file_identity(stream)}
            self.bytes_in_file = self.path_index = 0
            self.rotate_at = rotate_at
            self.sequence.clear()
            return dict(active=True, files=list(map(str, paths)), rotate_bytes=rotate_at)

    def close_file(self):
        if self.stream is not None:
            stream, self.stream = self.stream, None
            stream.close()

    def stop(self, *, owner=None):
        with self.lock:
            if owner is not None and self.owner is not owner:
                return dict(active=self.stream is not None, files=[])
            self.close_file()
            self.owner = None
            self.sequence.clear()
            return dict(active=False, files=[str(path) for path in self.paths if path in self.created])

    def record(self, frame):
        seconds, millis = divmod(time.time_ns() // 1_000_000, 1000)
        self.stream.write(PCAP_RECORD.pack(seconds, millis * 1000, len(frame), len(frame)))
        self.stream.write(frame)
        self.stream.flush()
        self.bytes_in_file += PCAP_RECORD.size + len(frame)
        if self.rotate_at and self.bytes_in_file > self.rotate_at:
            self.close_file()
            self.path_index ^= 1
            path = self.paths[self.path_index]
            self.stream = self.open_file(path, self.created.get(path))
            self.created[path] = self.file_identity(self.stream)
            self.bytes_in_file = 0

    def packet(self, source, destination, data, *, udp=False):
        if not data:
            return
        with self.lock:
            if self.stream is None:
                return
            try:
                for start in range(0, len(data), SDK_SEGMENT):
                    payload = data[start:start + SDK_SEGMENT]
                    if udp:
                        header = UDP.pack(source[1], destination[1], UDP.size + len(payload), 0)
                    else:
                        track = source, destination
                        sequence = self.sequence.get(track, 0)
                        reply_sequence = self.sequence.get((destination, source), 0)
                        header = TCP.pack(source[1], destination[1], sequence, reply_sequence,
                                          0x50, 0, 0xffff, 0, 0)
                        self.sequence[track] = (sequence + len(payload)) & 0xffffffff
                    ip = ip_header(source[0], destination[0], 17 if udp else 6, len(header) + len(payload))
                    self.record(ETHERNET + ip + header + payload)
            except OSError as error:
                print(f'tm_relay: packet logging stopped ({error})', file=sys.stderr)
                with suppress(OSError):
                    self.close_file()


class CapturedStream:
    """Observe the accepted socket without changing the relay's stream framing."""

    def __init__(self, stream, log):
        self.stream, self.log = stream, log
        self.local, self.peer = stream.getsockname(), stream.getpeername()
        self.request_offset = None
        self.request_prefix = bytearray()
        self.request_is_mount = False

    def __getattr__(self, name):
        return getattr(self.stream, name)

    @contextmanager
    def capture_deci_request(self):
        """Track the actual socket reads belonging to one DECI request."""
        self.request_offset = 0
        self.request_prefix.clear()
        self.request_is_mount = False
        try:
            yield
        finally:
            self.request_offset = None

    def recv(self, size):
        result = self.stream.recv(size)
        logged = result
        if (offset := self.request_offset) is not None:
            self.request_offset += len(result)
            prefix_size = HEADER.size + WORD.size
            if len(self.request_prefix) < prefix_size:
                self.request_prefix.extend(result[:prefix_size - len(self.request_prefix)])
                if len(self.request_prefix) == prefix_size:
                    _, _, _, protocol, _ = HEADER.unpack_from(self.request_prefix)
                    opcode, = WORD.unpack_from(self.request_prefix, HEADER.size)
                    self.request_is_mount = protocol == RDRFP and opcode == MOUNT
            if self.request_is_mount:
                # Offset the passcode within this fragment. Send the actual bytes unchanged.
                start = max(0, HEADER.size + PASSCODE_OFFSET - offset)
                end = min(len(result), HEADER.size + PASSCODE_OFFSET + PASSCODE_SIZE - offset)
                if start < end:
                    logged = result[:start] + bytes(end - start) + result[end:]
        self.log.packet(self.peer, self.local, logged)
        return result

    def sendall(self, data):
        self.stream.sendall(data)
        if len(data) >= HEADER.size:
            word, _, _, protocol, _ = HEADER.unpack_from(data)
            if (word == HEADER_MAGIC << 24 | len(data)
                    and contains_controller_link_key(protocol, data[HEADER.size:])):
                start = HEADER.size + CTRLP_BT_LINK_KEY_OFFSET
                end = min(len(data), start + 16)
                data = data[:start] + bytes(end - start) + data[end:]
        self.log.packet(self.local, self.peer, data)
