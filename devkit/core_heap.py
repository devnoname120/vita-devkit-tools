"""Read the SDK SceLibc mspace report from captured process memory."""
import re
import struct


STATE_SIZE = 568
STATE_MAGIC = 0x58585858
STATE_NID = 0xc906bbd5
SEGMENT_OFFSET = 480
SEGMENT = struct.Struct('<4I')
ADDRESS_LIMIT = 1 << 32
PREVIOUS_IN_USE = 1
CURRENT_IN_USE = 2
FENCEPOST_HEAD = 7


class MissingMspaceExport(ValueError):
    """A readable library table has no default SceLibc heap export."""


class MissingSegmentDescriptor(ValueError):
    def __init__(self, address):
        super().__init__('A segment descriptor is absent from the memory')
        self.address = address


def mspace_address(text, *, allow_zero=False):
    try:
        address = int(text, 10)
    except ValueError:
        address = int(text, 16)
    minimum = 0 if allow_zero else 1
    if not minimum <= address < ADDRESS_LIMIT:
        extent = 'a 32-bit address' if allow_zero else 'a nonzero 32-bit address'
        raise ValueError(f'The mspace address must be {extent}')
    return address


def stock_mspace_address(text):
    """Accept the command's decimal-first syntax, including an explicit zero."""
    if not (re.fullmatch(r'[+-]?[0-9]+', text.strip(' \t\r\n\v\f'))
            or re.fullmatch(r'\+?(?:0[xX])?[0-9a-fA-F]+', text)):
        raise ValueError(f'Expected a decimal or hexadecimal mspace address, got {text!r}')
    return mspace_address(text, allow_zero=True)


def exported_mspaces(libraries):
    if not isinstance(libraries, list):
        raise ValueError('The dump has no readable library table. Supply the exact mspace address.')
    return sorted({address for library in libraries if library['name'] == 'SceLibc'
                   for nid, address in library['variables'] if nid == STATE_NID and address})


def exported_state(libraries):
    addresses = exported_mspaces(libraries)
    if not addresses:
        raise MissingMspaceExport('The dump has no SceLibc malloc-state export. Supply the exact mspace address.')
    if len(addresses) != 1:
        raise ValueError('The dump has multiple SceLibc malloc-state exports. Supply the exact mspace address.')
    return addresses[0]


def captured_range(segments, address, size):
    """Return zero-copy spans if every byte in the interval is saved."""
    end = address + size
    if address < 0 or size <= 0 or end > ADDRESS_LIMIT:
        return None
    pieces = []
    for segment in segments:
        limit = segment.address + len(segment.data)
        if limit <= address:
            continue
        if segment.address > address:
            break
        count = min(limit, end) - address
        offset = address - segment.address
        pieces.append(memoryview(segment.data)[offset:offset + count])
        address += count
        if address == end:
            return pieces
    return None


def saved_bytes(segments, address, size):
    pieces = captured_range(segments, address, size)
    if pieces:
        return pieces[0] if len(pieces) == 1 else b''.join(pieces)
    return None


def state_top(raw, address):
    if raw is None or len(raw) != STATE_SIZE:
        raise ValueError(f'The memory does not contain the complete mspace state at {address:#x}')
    top, _, magic = struct.unpack_from('<3I', raw, 24)
    if magic != STATE_MAGIC:
        raise ValueError(f'The bytes at {address:#x} are not an SDK SceLibc mspace state')
    return top


def segment_descriptions(raw, address, read, *, stop_at_empty=False):
    descriptor = address + SEGMENT_OFFSET
    record = raw[SEGMENT_OFFSET:SEGMENT_OFFSET + SEGMENT.size]
    seen, ranges = set(), []
    while descriptor:
        if descriptor in seen:
            raise ValueError('The segment descriptor chain repeats')
        seen.add(descriptor)
        if record is None or len(record) != SEGMENT.size:
            raise MissingSegmentDescriptor(descriptor)
        base, size, descriptor, flags = SEGMENT.unpack(record)
        if stop_at_empty and (not base or not size):
            break
        if not base or not size or base + size > ADDRESS_LIMIT:
            raise ValueError('A segment descriptor has an invalid address range')
        if any(base < end and start < base + size for start, end in ranges):
            raise ValueError('The heap segment ranges overlap')
        ranges.append((base, base + size))
        yield base, size, flags
        record = read(descriptor, SEGMENT.size) if descriptor else None


def check_neighbors(current, next_chunk, previous, top, designated, least):
    """Check recorded adjacent chunks without treating allocator links as addresses to read."""
    position, extent, foot, head = current
    next_foot, next_head = next_chunk
    failures = []
    if not head & CURRENT_IN_USE:
        failures.append(('Adjacent non-terminal free chunks are not coalesced',
                         previous is not None and not previous[0] & CURRENT_IN_USE))
    failures.append(('Chunk starts below the allocator lower bound', position < least))
    if head & CURRENT_IN_USE:
        failures.append(('Allocated chunk is followed by a clear previous-in-use flag',
                         not next_head & PREVIOUS_IN_USE))
        if previous is not None and not head & PREVIOUS_IN_USE:
            failures.append(('Previous chunk extent disagrees with the allocated chunk footer',
                             previous[1] != foot))
    else:
        failures.append(('Free chunk is followed by a set previous-in-use flag', bool(next_head & PREVIOUS_IN_USE)))
        if position != designated:
            failures.append(('Free chunk size does not meet the allocator alignment',
                             (extent < 16 and extent != 4) or (extent >= 16 and extent % 16 != 0)))
            if extent >= 16:
                failures.extend((
                    ('Free chunk size disagrees with the following footer', next_foot != extent),
                    ('Free chunk has a clear previous-in-use flag', not head & PREVIOUS_IN_USE),
                    ('Free chunk is followed by another non-terminal free chunk',
                     position + extent != top and not next_head & CURRENT_IN_USE),
                ))
    return [message for message, failed in failures if failed]


def first_chunk_address(base):
    return ((base + 23) & ~15) - 8


def segment_chunks(segments, base, size, top):
    end = base + size
    position = first_chunk_address(base)
    after_top = False
    while position + 16 <= end:
        raw = saved_bytes(segments, position, 16)
        if raw is None:
            raise ValueError('A chunk header is absent from the saved segment')
        head, = struct.unpack_from('<I', raw, 4)
        extent = head & ~3
        ordinary = not after_top and position != top
        if head != FENCEPOST_HEAD and (not extent or position + extent > end or (ordinary and (position + 8) % 16)):
            raise ValueError('A chunk has an invalid extent or alignment')
        yield position, raw, extent, after_top
        if after_top or head == FENCEPOST_HEAD:
            return
        after_top = position == top
        position += extent
    raise ValueError('The segment ends before the heap terminator')


def segment_counts(segments, base, size, top, *, checks=None, chunks=None, stop_after=None):
    end = base + size
    in_use = 8  # Stock counts the lead-in once per segment.
    free = max_in_use = max_free = 0
    previous = None
    for position, raw, extent, after_top in segment_chunks(segments, base, size, top):
        foot, head = struct.unpack_from('<2I', raw)
        if head == FENCEPOST_HEAD:
            return in_use + 24, free, max_in_use, max_free
        ordinary = not after_top and position != top
        if chunks is not None and ordinary:
            chunks[position] = extent, bool(head & CURRENT_IN_USE)
        if checks is not None and ordinary and position + extent + 16 <= end:
            findings, designated, least = checks
            next_header = saved_bytes(segments, position + extent, 16)
            if next_header is None:
                raise ValueError('An adjacent chunk header is absent from the saved segment')
            neighbor = struct.unpack_from('<2I', next_header)
            for message in check_neighbors((position, extent, foot, head), neighbor, previous, top, designated, least):
                findings.append(dict(segment_address=base, offset=position - base, message=message))
        if head & CURRENT_IN_USE or after_top:
            in_use += extent
            max_in_use = max(max_in_use, extent)
        else:
            free += extent
            max_free = max(max_free, extent)
        if position == stop_after:
            break
        previous = head, extent
    return in_use, free, max_in_use, max_free


def heap_report(core, libraries, address=None, *, check=False, bins=False):
    """Report heap accounting and consistency using captured memory only."""
    if address is None:
        address = exported_state(libraries)
    segments = sorted(core.segments, key=lambda segment: segment.address)
    raw = saved_bytes(segments, address, STATE_SIZE)
    top = state_top(raw, address)
    footprint, peak, chunk_sum, peak_chunk_sum, _ = struct.unpack_from('<5I', raw, 428)
    result = dict(address=address, initialized=bool(top), complete=True, footprint_bytes=footprint,
                  peak_footprint_bytes=peak, chunk_sum_bytes=chunk_sum, peak_chunk_sum_bytes=peak_chunk_sum,
                  segments=[], totals=None, layout_issues=[])
    checks = None
    if bins:
        result['free_lists'] = dict(available=False, complete=False, small_chunks=None, tree_chunks=None,
                                    findings=[], stock_first_errors=None, reason='The heap has not been initialized')
    if check or bins:
        findings = []
        least, designated = struct.unpack_from('<2I', raw, 16)
        checks = findings, designated, least
        result['consistency'] = dict(scope='adjacent chunks', complete=bool(top), findings=findings)
    if not top:
        return result

    records = result['segments']
    issues = result['layout_issues']
    chunks = {} if bins else None
    in_use = free = max_in_use = max_free = 0

    def read(start, count):
        return saved_bytes(segments, start, count)

    descriptors = segment_descriptions(raw, address, read)
    try:
        for base, size, flags in descriptors:
            captured = captured_range(segments, base, size) is not None
            records.append(dict(address=base, size=size, flags=flags, captured=captured))
            if not captured:
                issues.append(f'Heap segment at {base:#x} was not fully captured')
                continue
            try:
                used_here, free_here, max_used_here, max_free_here = segment_counts(segments, base, size, top,
                                                                                  checks=checks, chunks=chunks)
            except ValueError as error:
                issues.append(f'Heap segment at {base:#x}: {error}')
            else:
                in_use += used_here
                free += free_here
                max_in_use = max(max_in_use, max_used_here)
                max_free = max(max_free, max_free_here)
    except ValueError as error:
        issues.append(str(error))
    if not issues and not any(item['address'] <= top < item['address'] + item['size'] for item in records):
        issues.append('The top chunk is outside the recorded heap segments')
    result['complete'] = not issues
    if checks is not None:
        result['consistency']['complete'] = result['complete']
    if result['complete']:
        result['totals'] = dict(system_bytes=sum(item['size'] for item in records), in_use_bytes=in_use,
                                free_bytes=free, max_in_use_bytes=max_in_use, max_free_bytes=max_free)
    if bins:
        if result['complete']:
            from core_heap_bins import check_free_lists

            result['free_lists'] = check_free_lists(raw, address, chunks, {top, designated}, read,
                                                   segments=records, adjacent_findings=findings)
        else:
            result['free_lists']['reason'] = 'A complete heap walk is unavailable'
    return result
