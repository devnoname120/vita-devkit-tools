"""DECI4p framing shared by the USB and TCP transports."""
import struct


HEADER = struct.Struct('<IHHII')
HEADER_MAGIC = 0x40
PACKET_MAX = 0x11000
WORD = struct.Struct('<I')
CTRLP_BT_LINK_KEY_OFFSET = 20


def contains_controller_link_key(protocol, payload):
    return protocol == 0x2c000 and len(payload) > CTRLP_BT_LINK_KEY_OFFSET and payload[2:4] == b'\x21\x00'


def format_version(word):
    return '.'.join(f'{(word >> shift) & 255:x}' for shift in (24, 16, 8, 0))


def encode_packet(src, dst, protocol, payload, reserved=0):
    size = HEADER.size + len(payload)
    if size > PACKET_MAX:
        raise ValueError(f'DECI4p packet of {size} bytes is too large')
    return HEADER.pack(HEADER_MAGIC << 24 | size, src, dst, protocol, reserved) + payload


def encode_string(text):
    if '\0' in text:
        raise ValueError('A DECI string cannot contain a NUL')
    data = text.encode('utf-8') + b'\0'
    return WORD.pack(len(data)) + data + bytes((-len(data)) & 3)


def read_string(data, start=0):
    if start + WORD.size > len(data):
        raise ValueError('Truncated DECI string length')
    size, = WORD.unpack_from(data, start)
    start += WORD.size
    end = start + ((size + 3) & ~3)
    if not size or end > len(data):
        raise ValueError('Invalid DECI string extent')
    value = data[start:start + size]
    if value[-1] != 0 or b'\0' in value[:-1]:
        raise ValueError('Invalid DECI string terminator')
    return value[:-1].decode('utf-8'), end
