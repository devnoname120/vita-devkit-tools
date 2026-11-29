"""Native PAMP packet framing and asynchronous trace notices."""
import struct


PROTOCOL = 0x28000
HEADER = struct.Struct('<4I')
STARTED, STOPPED, TRACE_DATA = 0x80000000, 0x80000001, 0x80000002
NOTICE_NAMES = {STARTED: 'trace_started', STOPPED: 'trace_stopped', TRACE_DATA: 'trace_data'}


def unpack_packet(packet):
    if len(packet) < HEADER.size:
        raise ValueError('Truncated PAMP packet')
    opcode, sequence, length, result = HEADER.unpack_from(packet)
    if length != len(packet) - HEADER.size:
        raise ValueError('Invalid PAMP response length')
    return opcode, sequence, result, packet[HEADER.size:]


def trace_notice(opcode, sequence, result, payload):
    if opcode not in NOTICE_NAMES:
        return None
    if result or len(payload) < 4 or (opcode != TRACE_DATA and len(payload) != 4):
        raise ValueError(f'Invalid PAMP notification {opcode:#x}')
    word, = struct.unpack_from('<I', payload)
    notice = dict(kind=NOTICE_NAMES[opcode], opcode=opcode, sequence=sequence)
    if opcode == TRACE_DATA:
        notice.update(stream_word=word, data_bytes=len(payload) - 4, data_hex=payload[4:].hex())
    else:
        notice['reason'] = word
    return notice
