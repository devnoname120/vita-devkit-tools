"""Render the stock SDK heap text from a saved, bounded memory snapshot."""
import struct

from core_heap import (CURRENT_IN_USE, FENCEPOST_HEAD, MissingMspaceExport, MissingSegmentDescriptor, PREVIOUS_IN_USE, SEGMENT,
                       SEGMENT_OFFSET, STATE_MAGIC, STATE_SIZE, exported_state, first_chunk_address,
                       heap_report, saved_bytes, segment_chunks, segment_counts, segment_descriptions)
from core_heap_bins import SMALL_BIN_OFFSET, TREE_BIN_OFFSET, check_free_lists


SDK_HEAP_MODES = ('view', 'check', 'both')
STOCK_CHUNK_DIAGNOSTICS = {
    'Allocated chunk is followed by a clear previous-in-use flag': (
        ('[ERROR] PINUSE bit is not set for the next chunk.', 'Next chunk'), True),
    'Free chunk is followed by a set previous-in-use flag': (
        ('[ERROR] PINUSE bit is set for the next chunk.',), True),
    'Chunk starts below the allocator lower bound': (
        ('^^^^^^^^', '[ERROR] Address for this chunk out of range.'), False),
    'An ordinary free chunk is missing from its size-class list': (
        ('[ERROR] This chunk is not found from the free list.',), False),
}
MISSING_MEMBERSHIP = dict(area='membership', message='An ordinary free chunk is missing from its lists')


def state_lines(raw):
    lines = ['MALLOC STATE INFO']
    fields = ('smallmap', 'treemap', 'dvsize', 'topsize', 'least_addr', 'dv', 'top', 'trim_check', 'magic')
    lines.extend(f'{field:<14}: 0x{word:08x}' for field, word in zip(fields, struct.unpack_from('<9I', raw)))
    for name, count, offset in (('smallbins', 66, SMALL_BIN_OFFSET), ('treebins', 32, TREE_BIN_OFFSET)):
        lines.append(f'{name} [00-{count - 1:02d}]')
        words = struct.unpack_from(f'<{count}I', raw, offset)
        lines.extend(' '.join(f'{word:08x}' for word in words[start:start + 8]) for start in range(0, count, 8))
    fields = ('footprint', 'max_footprint', 'chunksum', 'max_chunksum', 'mflags',
              'seg.base', 'seg.size', 'seg.next', 'seg.sflags')
    values = struct.unpack_from('<5I', raw, 428) + struct.unpack_from('<4I', raw, SEGMENT_OFFSET)
    lines.extend(f'{field:<14}: 0x{word:08x}' for field, word in zip(fields, values))
    return lines


def segment_header(index, descriptor):
    base, size, flags = (descriptor[key] for key in ('address', 'size', 'flags'))
    yield f'SEGMENT INFO [{index}]'
    yield f'\tbase address : 0x{base:08x}'
    yield f'\tsize         : 0x{size:08x}'
    yield f'\tsflags       : 0x{flags:08x}'
    yield ''
    yield '=== Chunks'
    yield '----- Basic Info ------ : ----- User Payload ------- : - Management Info -'
    yield 'Address  Size     [C|P] : Forward  Back     Foot     : Head     Next Head'


def chunk_line(position, extent, header, following_foot='--------', management='--------'):
    _, head, forward, back = header
    current = 'C' if head & CURRENT_IN_USE else '-'
    previous = 'P' if head & PREVIOUS_IN_USE else '-'
    return (f'{position + 8:08x} {extent - 4:08x} [{current}|{previous}] : '
            f'{forward:08x} {back:08x} {following_foot} : {head:08x} {management}')


def segment_lines(segments, index, descriptor, top, *, stop_after=None):
    base, size = descriptor['address'], descriptor['size']
    yield from segment_header(index, descriptor)
    following_foot = following_head = 0
    for position, raw, extent, after_top in segment_chunks(segments, base, size, top):
        header = struct.unpack_from('<4I', raw)
        _, head, forward, back = header
        following = position + extent
        # Stock keeps the previous next-chunk record if it cannot read another full header.
        if following + 16 <= base + size:
            following_foot, following_head = struct.unpack_from('<2I', saved_bytes(segments, following, 16))
        if head == FENCEPOST_HEAD:
            payload = f'{forward:08x} {back:08x} {following_foot:08x}'
            yield f'{position + 8:08x} 00000010 [C|P] : {payload} : 0000001b -------- <= FENCEPOST'
            continue
        management = ('-------- <= TOP_FOOT' if after_top else
                      f'{(0x1b if following_head == FENCEPOST_HEAD else following_head):08x}')
        yield chunk_line(position, extent, header, f'{following_foot:08x}', management)
        if position == stop_after:
            return
    yield ''


def summary_lines(totals, errors=0):
    return (
        '-- SUMMARY --',
        f"System size : 0x{totals['system_bytes']:08x}",
        f"Inuse       : 0x{totals['in_use_bytes']:08x} (max continuous : 0x{totals['max_in_use_bytes']:08x})",
        f"Free        : 0x{totals['free_bytes']:08x} (max continuous : 0x{totals['max_free_bytes']:08x})",
        f'Error count : 0x{errors:08x}',
        '',
    )


def segment_totals(descriptors, counts):
    return dict(system_bytes=sum(entry['size'] for entry in descriptors),
                in_use_bytes=sum(used for used, _, _, _ in counts),
                free_bytes=sum(free for _, free, _, _ in counts),
                max_in_use_bytes=max((largest for _, _, largest, _ in counts), default=0),
                max_free_bytes=max((largest for _, _, _, largest in counts), default=0))


def truncated_segments_text(raw, address, top, segments, report, mode):
    descriptors = report['segments']
    unavailable = [index for index, entry in enumerate(descriptors) if not entry['captured']]
    if not any(entry['address'] <= top < entry['address'] + entry['size'] for entry in descriptors):
        return None
    # Stock caches whole regions in descriptor order and stops at the first failed read.
    prefix_count = unavailable[0] if unavailable else len(descriptors)
    cached_ranges = [(entry['address'], entry['address'] + entry['size']) for entry in descriptors[:prefix_count]]
    if not any(base <= address < end for base, end in cached_ranges):
        cached_ranges.append((address, address + STATE_SIZE))

    def cached_read(start, extent):
        if any(base <= start and start + extent <= end for base, end in cached_ranges):
            return saved_bytes(segments, start, extent)
        return None

    missing_descriptor = None
    visible_count = 0
    try:
        # Use the same descriptor validation with the stock cache's visibility.
        for _ in segment_descriptions(raw, address, cached_read):
            visible_count += 1
    except MissingSegmentDescriptor as error:
        missing_descriptor = error.address
    except ValueError:
        return None
    if not unavailable and missing_descriptor is None:
        return None
    raw_link_is_missing = missing_descriptor is not None and saved_bytes(segments, missing_descriptor, SEGMENT.size) is None
    if len(report['layout_issues']) != len(unavailable) + raw_link_is_missing:
        return None

    descriptors = descriptors[:visible_count]
    prefix = descriptors[:prefix_count]
    failures = descriptors[prefix_count:]
    for entry in failures:
        chunk = first_chunk_address(entry['address'])
        if chunk + 16 > entry['address'] + entry['size'] or cached_read(chunk, 16) is not None:
            return None

    counts = []
    findings = []
    chunks = {} if mode != 'view' else None
    least, designated = struct.unpack_from('<2I', raw, 16)
    checks = (findings, designated, least) if chunks is not None else None
    for entry in prefix:
        counts.append(segment_counts(segments, entry['address'], entry['size'], top, checks=checks, chunks=chunks))
    by_segment = {}
    if prefix and checks is not None:
        free_lists = check_free_lists(raw, address, chunks, {top, designated}, cached_read,
                                     segments=prefix, adjacent_findings=findings)
        by_segment = stock_errors_by_segment(free_lists)
        if by_segment is None:
            return None

    lines = []
    if mode != 'check':
        lines.extend([*state_lines(raw), ''])
    for index, entry in enumerate(prefix):
        error = by_segment.get(entry['address'])
        section = stock_segment_text(segments, index, entry, top, mode, error)
        if section is None:
            return None
        section_lines, stop_after = section
        lines.extend(section_lines)
        if stop_after is not None:
            counts[index] = segment_counts(segments, entry['address'], entry['size'], top, stop_after=stop_after)
    for index, entry in enumerate(failures, prefix_count):
        chunk = first_chunk_address(entry['address'])
        if mode != 'check':
            lines.extend(segment_header(index, entry))
        lines.extend(('[ERROR] Invalid address for the chunk.', f'Chunk address 0x{chunk:08x}'))
        if mode != 'check':
            lines.append('')
    if missing_descriptor is not None:
        lines.extend(('[ERROR] Next segment address is invalid.', f'Next segment address 0x{missing_descriptor:08x}'))
    counts.extend([(8, 0, 0, 0)] * len(failures))
    totals = segment_totals(descriptors, counts)
    lines.extend(summary_lines(totals, errors=len(by_segment) + len(failures) + (missing_descriptor is not None)))
    return '\n'.join(lines)


def stock_errors_by_segment(free_lists):
    errors = free_lists['stock_first_errors']
    if errors is None or any(issue != MISSING_MEMBERSHIP for issue in free_lists['findings']):
        return None
    return {row['segment_address']: row for row in errors}


def stock_segment_text(segments, index, descriptor, top, mode, error):
    position = None
    details = []
    if error is not None:
        diagnostic = STOCK_CHUNK_DIAGNOSTICS.get(error['message'])
        if diagnostic is None:
            return None
        messages, include_following = diagnostic
        position = descriptor['address'] + error['offset']
        header = struct.unpack_from('<4I', saved_bytes(segments, position, 16))
        extent = header[1] & ~3
        if mode == 'check':
            details.append(chunk_line(position, extent, header))
        details.extend(messages)
        if include_following:
            following = position + extent
            next_header = struct.unpack_from('<4I', saved_bytes(segments, following, 16))
            next_extent = next_header[1] & ~3
            if next_header[1] == FENCEPOST_HEAD or next_extent < 4:
                return None
            details.extend((chunk_line(following, next_extent, next_header), '                     ^'))
    if mode == 'check':
        return details, position
    lines = list(segment_lines(segments, index, descriptor, top, stop_after=position))
    if error is not None:
        lines.extend(details)
        lines.append('')
    return lines, position


def stock_error_text(raw, segments, report, top, mode):
    descriptors = report['segments']
    by_segment = stock_errors_by_segment(report['free_lists'])
    if not by_segment:
        return None
    lines = []
    counts = []
    if mode == 'both':
        lines.extend([*state_lines(raw), ''])
    for index, descriptor in enumerate(descriptors):
        base, size = descriptor['address'], descriptor['size']
        section = stock_segment_text(segments, index, descriptor, top, mode, by_segment.get(base))
        if section is None:
            return None
        section_lines, position = section
        lines.extend(section_lines)
        # ChunksDump includes the chunk that caused the check failure.
        counts.append(segment_counts(segments, base, size, top, stop_after=position))
    lines.extend(summary_lines(segment_totals(descriptors, counts), errors=len(by_segment)))
    return '\n'.join(lines)


def heap_sdk_text(core, libraries, address=None, *, mode='both'):
    if mode not in SDK_HEAP_MODES:
        raise ValueError(f'Unknown SDK heap report mode: {mode}')
    if address is None:
        try:
            address = exported_state(libraries)
        except MissingMspaceExport:
            raise ValueError('[ERROR] Not found sceLibcMallocState.') from None
    segments = sorted(core.segments, key=lambda segment: segment.address)
    raw = saved_bytes(segments, address, STATE_SIZE)
    if raw is None:
        return '[ERROR] Invalid address for the malloc_state.  Is this a full dump?\n'
    top, _, magic = struct.unpack_from('<3I', raw, 24)
    if magic != STATE_MAGIC:
        return '[ERROR] Invalid malloc_state.\n'
    if not top:
        return '\n'.join([*state_lines(raw), '', 'not initialized.', ''])

    report = heap_report(core, None, address, bins=True)
    if not report['complete'] or not report['free_lists']['complete']:
        partial = truncated_segments_text(raw, address, top, segments, report, mode)
        if partial is not None:
            return partial
        raise ValueError('SDK heap text requires a complete heap layout and list inventory. '
                         'Use the JSON report for diagnostics.')
    if mode != 'view' and report['free_lists']['stock_first_errors'] != []:
        diagnostic = stock_error_text(raw, segments, report, top, mode)
        if diagnostic is not None:
            return diagnostic
        raise ValueError('Exact SDK check text is unavailable for these heap findings. Use the JSON report for diagnostics.')
    lines = []
    if mode != 'check':
        lines.extend(state_lines(raw))
        lines.append('')
        for index, descriptor in enumerate(report['segments']):
            lines.extend(segment_lines(segments, index, descriptor, top))
    lines.extend(summary_lines(report['totals']))
    return '\n'.join(lines)
