#!/usr/bin/env python3
"""Capture a VitaOS framebuffer through its DECI4p VCP service, as a PNG (and a .raw copy).

Two ways to reach VCP: open a DECI4p USB link of its own (--transport vita: the Vita's USB
port, cp: the CP board's mini-USB), or, while deci4p_host.py serves the Vita's USB link
(a session), ask its control socket for a pipe to VCP (--socket).

    devkit/vcp_capture.py screen.png
    devkit/vcp_capture.py --socket RUN/deci4p.sock screen.png
"""

import argparse
from io import BytesIO
import json
import socket
import struct
import sys
import time
import zlib
from pathlib import Path

from devkit_console import HEADER, HEADER_MAGIC, UsbLink, dcmp, packets, png_bytes
from deci4p_wire import PACKET_MAX
from error_names import describe
from host_compat import local_socket

PROTOCOL_VCP = 0x2B000
NODE_PC = 0x4000
TRANSPORTS = {'vita': (0x04CD, 0xA100), 'cp': (0x0432, 0xA000)}
REPLY = {0x10: 0x11, 0x14: 0x15, 0x16: 0x17}
CAPTURE_REPLY = struct.Struct('<7I')
STREAM_REPLY = struct.Struct('<4I')


def check(op, data):
    if len(data) < 8 or struct.unpack_from('<I', data)[0] != REPLY[op]:
        raise ValueError(f'unexpected VCP reply: {data[:32].hex()}')
    status = struct.unpack_from('<I', data, 4)[0]
    if status:
        raise RuntimeError(f'VCP {op:#x} failed: {describe(status, vcp=True)}')
    return data


class UsbVcp:
    """VCP over a DECI4p USB link of its own."""

    def __init__(self, transport, timeout):
        product, self.node = TRANSPORTS[transport]
        self.link = UsbLink(0x054C, product, drain=(transport == 'vita'))
        if not self.link.ok:
            raise RuntimeError(f'USB device 054c:{product:04x} is not attached (or is in use)')
        self.timeout = timeout
        self.deadline = time.monotonic() + timeout
        self.buffer = bytearray()
        self.link.write(dcmp(self.node, 0, 0))
        self.link.write(dcmp(self.node, 0, 4, struct.pack('<I', PROTOCOL_VCP)))

    def start_deadline(self, timeout=None):
        self.deadline = time.monotonic() + (self.timeout if timeout is None else timeout)

    def send(self, payload):
        packet = HEADER.pack(HEADER_MAGIC << 24 | (HEADER.size + len(payload)),
                             NODE_PC, self.node, PROTOCOL_VCP, 0) + payload
        self.link.write(packet)

    def reply(self, op):
        end = getattr(self, 'deadline', None)
        if end is None:
            end = time.monotonic() + self.timeout
        while True:
            for source, _, protocol, data in packets(self.buffer):
                if protocol == PROTOCOL_VCP and source == self.node:
                    if op == 0x10 and len(data) >= 4 and struct.unpack_from('<I', data)[0] in (0x15, 0x17):
                        # Discard leftover strip/stream replies from a previously aborted capture.
                        continue
                    return check(op, data)
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f'VCP {op:#x} did not answer over this DECI interface')
            self.buffer.extend(self.link.read(min(0.5, remaining)))

    def request(self, op, first=0, second=0):
        self.send(struct.pack('<III', op, first, second))
        return self.reply(op)

    def close(self):
        try:
            self.link.write(dcmp(self.node, 0, 5, struct.pack('<I', PROTOCOL_VCP)))
            self.link.write(dcmp(self.node, 0, 1))
        finally:
            self.link.close()


class SocketVcp:
    """VCP through deci4p_host.py's control socket: length-prefixed frames over a pipe."""

    def __init__(self, path, timeout):
        self.timeout = timeout
        self.deadline = time.monotonic() + timeout
        self.sock = local_socket()
        self.sock.settimeout(self._remaining())
        try:
            self.sock.connect(str(path))
            self.sock.sendall(b'pipe 0x2b000\n')
            response = b''
            while not response.endswith(b'\n'):
                response += self.receive(1)
        except socket.timeout:
            self.sock.close()
            raise TimeoutError(f'VCP timed out after {self.timeout:g} s') from None
        except Exception:
            self.sock.close()
            raise
        if not response.startswith(b'ok'):
            self.sock.close()
            raise RuntimeError(response.decode().strip())

    def start_deadline(self, timeout=None):
        self.deadline = time.monotonic() + (self.timeout if timeout is None else timeout)

    def _remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f'VCP timed out after {self.timeout:g} s')
        return remaining

    def receive(self, size):
        data = bytearray()
        while len(data) < size:
            self.sock.settimeout(self._remaining())
            try:
                part = self.sock.recv(size - len(data))
            except socket.timeout:
                raise TimeoutError(f'VCP timed out after {self.timeout:g} s') from None
            if not part:
                raise RuntimeError('deci4p_host disconnected')
            data.extend(part)
        return bytes(data)

    def send(self, payload):
        self.sock.settimeout(self._remaining())
        try:
            self.sock.sendall(struct.pack('<I', len(payload)) + payload)
        except socket.timeout:
            raise TimeoutError(f'VCP timed out after {self.timeout:g} s') from None

    def reply(self, op):
        maximum = PACKET_MAX - HEADER.size if op in (0x10, 0x16) else 1280 * 8 * 4 + 28
        while True:
            size = struct.unpack('<I', self.receive(4))[0]
            if not 8 <= size <= maximum:
                raise RuntimeError(f'invalid VCP response size {size}')
            data = self.receive(size)
            if op == 0x10 and struct.unpack_from('<I', data)[0] in (0x15, 0x17):
                # Discard leftover strip/stream replies from a previously aborted capture.
                continue
            return check(op, data)

    def request(self, op, first=0, second=0):
        self.send(struct.pack('<III', op, first, second))
        return self.reply(op)

    def close(self):
        self.sock.close()


_VCP_CLIENTS = (UsbVcp, SocketVcp)


def stream_pixels(vcp, size):
    vcp.send(struct.pack('<I', 0x16))
    inflater = zlib.decompressobj()
    pixels = bytearray()
    compressed_bytes = 0
    remaining = size
    while True:
        data = vcp.reply(0x16)
        if len(data) < STREAM_REPLY.size:
            raise ValueError('Invalid VCP screenshot stream extent')
        # Only the terminal packet carries the total compressed length.
        _, _, next_remaining, total = STREAM_REPLY.unpack_from(data)
        chunk = data[STREAM_REPLY.size:]
        compressed_bytes += len(chunk)
        if next_remaining > remaining or compressed_bytes > size + PACKET_MAX:
            raise ValueError('Invalid VCP screenshot stream extent')
        remaining = next_remaining
        try:
            pixels.extend(inflater.decompress(chunk, size - len(pixels) + 1))
        except zlib.error as error:
            raise ValueError(f'Invalid compressed VCP screenshot: {error}') from error
        if len(pixels) > size or inflater.unused_data or inflater.unconsumed_tail:
            raise ValueError('Invalid VCP screenshot stream extent')
        if total:
            if total != compressed_bytes or remaining or len(pixels) != size or not inflater.eof:
                raise ValueError('VCP screenshot stream ended before the complete frame')
            return pixels
        if not chunk:
            raise ValueError('Empty nonterminal VCP screenshot stream packet')


def frame_with_metadata(vcp, selectors, *, stream=False):
    if isinstance(vcp, _VCP_CLIENTS):
        vcp.start_deadline()
    for selector in selectors:
        try:
            info = vcp.request(0x10, 1 | selector << 16)
            break
        except RuntimeError as error:
            if 'VCP_RESULT_BUSY' in str(error) or '0x2b011' in str(error):
                # A previous aborted screenshot can leave the capture lock held; clear once and retry.
                try:
                    vcp.request(0x10, selector << 16)
                    info = vcp.request(0x10, 1 | selector << 16)
                    break
                except RuntimeError:
                    pass
            if selector == selectors[-1]:
                raise
    complete = False
    try:
        if len(info) != CAPTURE_REPLY.size:
            raise ValueError(f'VCP capture reply has {len(info)} bytes, expected {CAPTURE_REPLY.size}')
        _, _, pid, vcount, width, height, pixel_format = CAPTURE_REPLY.unpack(info)
        if not 0 < width <= 1280 or not 0 < height <= 736:
            raise ValueError(f'invalid VCP dimensions {width}x{height}')
        if pixel_format != 0:
            raise ValueError(f'unsupported VCP pixel format {pixel_format:#x}')
        if stream:
            pixels = stream_pixels(vcp, width * height * 4)
        else:
            pixels = bytearray(width * height * 4)
            for row in range(0, height, 8):
                count = min(8, height - row)
                data = vcp.request(0x14, row, count)
                if len(data) != 12 + count * width * 4 or struct.unpack_from('<I', data, 8)[0] != count:
                    raise ValueError(f'VCP row {row} returned {len(data)} bytes')
                pixels[row * width * 4:(row + count) * width * 4] = data[12:]
        complete = True
    finally:
        # Stock clears the capture flag on the same display after readback.
        if not complete and isinstance(vcp, _VCP_CLIENTS):
            vcp.start_deadline(min(1.5, vcp.timeout))
        try:
            vcp.request(0x10, selector << 16)
        except (OSError, TimeoutError, ValueError, RuntimeError):
            if complete:
                raise
    report = dict(selector=selector, process_id=pid, vcount=vcount, width=width, height=height,
                  pixel_format=pixel_format, pixel_format_name='A8B8G8R8')
    return report, pixels


def frame(vcp, selectors):
    report, pixels = frame_with_metadata(vcp, selectors)
    return report['selector'], report['width'], report['height'], pixels


def screenshot_bytes(width, height, pixels, suffix, *, sdk_output=False):
    suffix = suffix.lower()
    image_format = {'.bmp': 'BMP', '.jpeg': 'JPEG', '.jpg': 'JPEG'}.get(suffix)
    if image_format is None and (not sdk_output or suffix == '.png'):
        return png_bytes(width, height, width * 4, 'AB24', pixels)
    try:
        from PIL import Image
    except ImportError as error:
        raise ValueError('BMP and JPEG screenshot output requires Pillow') from error
    image = Image.frombytes('RGBA', (width, height), bytes(pixels)).convert('RGB')
    output = BytesIO()
    image.save(output, image_format or 'BMP')
    return output.getvalue()


def sdk_screenshot_suffix(output):
    # Path.GetExtension treats a leading dot as an extension too.
    _, dot, extension = output.name.rpartition('.')
    return dot + extension if dot else ''


def write_screenshot(output, width, height, pixels, *, sdk_output=False):
    suffix = sdk_screenshot_suffix(output) if sdk_output else output.suffix
    data = screenshot_bytes(width, height, pixels, suffix, sdk_output=sdk_output)
    if sdk_output:
        output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('output', type=Path, help='PNG, BMP or JPEG output; a .raw copy is kept beside it')
    parser.add_argument('--transport', choices=TRANSPORTS, default='vita',
                        help='Vita debug USB or CP mini-USB DECI interface')
    parser.add_argument('--socket', '--control', dest='socket', type=Path, help="deci4p_host.py's --control socket instead")
    view = parser.add_mutually_exclusive_group()
    view.add_argument('--selector', type=lambda value: int(value, 0),
                      help='VCP display selector, head << 1 | plane: 0/1 on head 0, 2/3 on head 1 '
                           '(default: try 0, then 1)')
    view.add_argument('--view', choices=('app', 'system'), help='SDK ApplicationView or SystemView on head 0')
    parser.add_argument('--timeout', type=float, default=10.0)
    parser.add_argument('--metadata', type=Path, metavar='JSON', help='save native screenshot metadata')
    parser.add_argument('--sdk-stream', action='store_true', help='read pixels using the SDK streaming command')
    parser.add_argument('--sdk-output', action='store_true',
                        help='follow psp2ctrl output rules: create parent directories, default to BMP and save only the image')
    args = parser.parse_args()
    output_raw = None if args.sdk_output else args.output.with_suffix('.raw')
    outputs = (args.output,) if output_raw is None else (args.output, output_raw)
    if args.metadata is not None and args.metadata.resolve() in {output.resolve() for output in outputs}:
        parser.error('--metadata requires a different path from the screenshot outputs')
    if args.view is not None:
        args.selector = 0 if args.view == 'app' else 1
    if args.selector not in (None, *range(4)) or args.timeout <= 0:
        parser.error('selector must be 0..3 and timeout must be positive')
    try:
        vcp = (SocketVcp(args.socket, args.timeout) if args.socket
               else UsbVcp(args.transport, args.timeout))
        try:
            selectors = (0, 1) if args.selector is None else (args.selector,)
            report, pixels = frame_with_metadata(vcp, selectors, stream=args.sdk_stream)
        finally:
            vcp.close()
        selector, width, height = (report[key] for key in ('selector', 'width', 'height'))
        if output_raw is not None:
            output_raw.write_bytes(pixels)
        write_screenshot(args.output, width, height, pixels, sdk_output=args.sdk_output)
        if args.metadata is not None:
            args.metadata.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    except (OSError, TimeoutError, RuntimeError, ValueError) as error:
        sys.exit(str(error))
    print(f"{width}x{height} (selector {selector}) captured to {' and '.join(map(str, outputs))}")


if __name__ == '__main__':
    from host_compat import configure_utf8_stdio
    configure_utf8_stdio()
    main()
