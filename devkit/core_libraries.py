"""Decode the stock saved and DBGP library export tables."""
import struct


HEADER = struct.Struct('<9I')
PAIR = struct.Struct('<2I')


def decode_libraries(data, *, expected_pid=None):
    """Read named libraries, NID/address pairs and the importing modules.

    A live reply starts with a PID instead of the saved note version and
    carries a size in the first word of every library record.
    """
    at = 8
    if len(data) < at:
        raise ValueError('Truncated library table')
    owner, count = struct.unpack_from('<2I', data)
    if expected_pid is not None and owner != expected_pid:
        raise ValueError('The DBGP library reply names a different process')
    if expected_pid is None and owner != 6:
        raise ValueError('Unsupported LIBRARY_INFO version')
    if count > (len(data) - at) // (HEADER.size + 4):
        raise ValueError('Invalid library record count')
    encoding = 'utf-8' if expected_pid is None else 'latin-1'
    libraries = []
    for _ in range(count):
        start = at
        if at + HEADER.size > len(data):
            raise ValueError('Truncated library record header')
        header = list(HEADER.unpack_from(data, at))
        functions, variables, tls_count, importers = header[5:9]
        at += HEADER.size
        pairs_end = at + PAIR.size * (functions + variables)
        tls_end = pairs_end + 4 * tls_count
        users_end = tls_end + 4 * importers
        name_at = users_end + 4
        if name_at > len(data):
            raise ValueError('Library lists run past the table')
        pairs = list(PAIR.iter_unpack(data[at:pairs_end]))
        tls_offsets = list(struct.unpack_from(f'<{tls_count}I', data, pairs_end))
        users = list(struct.unpack_from(f'<{importers}I', data, tls_end))
        size, = struct.unpack_from('<I', data, users_end)
        at = name_at + ((size + 3) & ~3)
        if at > len(data):
            raise ValueError('Library name runs past the table')
        name = data[name_at:name_at + size]
        if expected_pid is not None and (header[0] != at - start or not size or name.find(b'\0') != size - 1):
            raise ValueError('Invalid DBGP library record extent or name')
        libraries.append(dict(uid=header[1], module=header[2],
                              name=name.split(b'\0', 1)[0].decode(encoding, errors='replace'),
                              attributes=header[3], reference_count=header[4], tls_offsets=tls_offsets,
                              header=header, importers=users,
                              functions=pairs[:functions], variables=pairs[functions:]))
    if (expected_pid is not None and at != len(data)) or any(data[at:]):
        raise ValueError('The library table has bytes after its last record')
    return libraries
