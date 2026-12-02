"""Read selected segment extents from an original Vita firmware PUP."""

import struct


PUP_HEADER_SIZE = 128
PUP_SEGMENT = struct.Struct('<4Q')


def pup_segments(stream, size, ids):
    stream.seek(0)
    header = stream.read(PUP_HEADER_SIZE)
    if len(header) != PUP_HEADER_SIZE or header[:7] != b'SCEUF\0\0' or not header[7] & 1:
        raise ValueError('Expected a Vita PUP header')
    count, = struct.unpack_from('<Q', header, 24)
    table_end = PUP_HEADER_SIZE + count * PUP_SEGMENT.size
    if table_end > size:
        raise ValueError('PUP segment table exceeds the file')
    found = {}
    for _ in range(count):
        row = stream.read(PUP_SEGMENT.size)
        if len(row) != PUP_SEGMENT.size:
            raise ValueError('Truncated PUP segment table')
        segment, offset, length, _ = PUP_SEGMENT.unpack(row)
        if segment in ids:
            if segment in found:
                raise ValueError(f'Duplicate PUP segment {segment:#x}')
            if offset < table_end or length > size - offset:
                raise ValueError(f'PUP segment {segment:#x} extent exceeds the PUP payload')
            found[segment] = (offset, length)
    return found
