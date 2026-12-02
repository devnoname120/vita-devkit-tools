"""Render the stock SDK heap text from a saved, bounded memory snapshot."""
import struct

from core_heap import (ADDRESS_LIMIT, CURRENT_IN_USE, FENCEPOST_HEAD, MissingMspaceExport, MissingSegmentDescriptor,
                       PREVIOUS_IN_USE, SEGMENT_OFFSET, STATE_MAGIC, STATE_SIZE, captured_range, exported_state,
                       first_chunk_address, saved_bytes, segment_descriptions)
from core_heap_bins import BIN_COUNT, SMALL_BIN_OFFSET, TREE_BIN_OFFSET, size_class


SDK_HEAP_MODES = ('view', 'check', 'both')
CHUNK = struct.Struct('<4I')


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


def cached_heap_read(raw, address, segments):
    # Whole regions enter the cache in descriptor order. A failed region
    # read does not expose the saved prefix of that region or later regions.
    def read(start, extent):
        return saved_bytes(segments, start, extent)

    ranges = []
    try:
        for base, size, _ in segment_descriptions(raw, address, read, stop_at_empty=True):
            if captured_range(segments, base, size) is None:
                break
            ranges.append((base, base + size))
    except MissingSegmentDescriptor:
        pass
    if not any(start <= address < end for start, end in ranges):
        ranges.append((address, address + STATE_SIZE))

    def cached_read(start, extent):
        if any(base <= start and start + extent <= end for base, end in ranges):
            return read(start, extent)
        return None

    return cached_read, sum(end - start for start, end in ranges)


def stock_free_members(raw, address, read, cached_bytes):
    """Reconstruct the host reporter's size-class membership on captured bytes."""
    smallmap, treemap = struct.unpack_from('<2I', raw)
    groups = {}
    remaining = cached_bytes // 8 + BIN_COUNT

    def link_record(start, extent):
        nonlocal remaining
        if not remaining:
            raise ValueError('The saved heap free-list traversal exceeds its capture work limit')
        remaining -= 1
        return read(start, extent)

    def ring(anchor):
        members = set()
        cursor = anchor
        while cursor not in members:
            members.add(cursor)
            chunk = link_record(cursor, CHUNK.size)
            if chunk is None:
                return members
            cursor = CHUNK.unpack(chunk)[2]
            if cursor == anchor:
                return members
        raise ValueError('The saved heap free-list ring does not return to its head')

    for index in range(BIN_COUNT):
        if smallmap & (1 << index):
            groups['small', index, None] = ring(address + SMALL_BIN_OFFSET + 8 * index)
        if not treemap & (1 << index):
            continue
        root, = struct.unpack_from('<I', raw, TREE_BIN_OFFSET + 4 * index)
        pending = [root] if root else []
        seen = set()
        while pending:
            node = pending.pop()
            if node in seen:
                raise ValueError('The saved heap free-list tree repeats a node')
            seen.add(node)
            record = link_record(node, 32)
            if record is None:
                break
            _, head, _, _, left, right, _, _ = struct.unpack('<8I', record)
            extent = head & ~3
            key = 'tree', index, extent
            if key in groups:
                raise ValueError('The saved heap tree has ambiguous same-size representatives')
            groups[key] = ring(node)
            pending.extend(child for child in (right, left) if child)

    def listed(position, extent):
        area, index = size_class(extent)
        return position in groups.get((area, index, extent if area == 'tree' else None), ())

    return listed


def diagnostic_chunk_line(position, header):
    if header[1] == FENCEPOST_HEAD:
        return (f'{position + 8:08x} 00000010 [C|P] : {header[2]:08x} {header[3]:08x} -------- : '
                '0000001b -------- <= FENCEPOST')
    return chunk_line(position, header[1] & ~3, header)


def stock_chunk_error(read, listed, position, header, previous, top, designated, least):
    """Return the first applicable diagnostic, or None if the chunk passes."""
    foot, head, forward, back = header
    extent = head & ~3
    used = bool(head & CURRENT_IN_USE)
    if used and listed(position, extent):
        return ('[ERROR] This chunk is found from the free list.',)
    if not used:
        if position != designated and not listed(position, extent):
            return ('[ERROR] This chunk is not found from the free list.',)
        if previous is not None and not previous & CURRENT_IN_USE:
            # This branch increments the summary without a chunk diagnostic.
            return ()
    if (position + 8) % 16:
        return ('^^^^^^^^', '[ERROR] This address is incorrect alignment.')
    if position < least:
        return ('^^^^^^^^', '[ERROR] Address for this chunk out of range.')

    following = position + extent
    record = read(following, CHUNK.size)
    if record is None:
        return ('[ERROR] Invalid address for the next chunk.', f'Next chunk address 0x{following:08x}')
    following_header = CHUNK.unpack(record)
    next_foot, next_head = following_header[:2]
    if bool(next_head & PREVIOUS_IN_USE) != used:
        message = ('[ERROR] PINUSE bit is not set for the next chunk.' if used else
                   '[ERROR] PINUSE bit is set for the next chunk.')
        label = ('Next chunk',) if used else ()
        return (message, *label, diagnostic_chunk_line(following, following_header), '                     ^')
    if used:
        if not head & PREVIOUS_IN_USE:
            prior = (position - foot) % ADDRESS_LIMIT
            record = read(prior, CHUNK.size)
            if record is None:
                return ('[ERROR] Invalid address for the prev chunk.', f'Prev chunk address 0x{prior:08x}')
            _, prior_head, _, _ = CHUNK.unpack(record)
            if (prior + (prior_head & ~3)) % ADDRESS_LIMIT != position:
                return ('[ERROR] The address of this chunk is mismatched with the address of the next chunk of the prev chunk.',)
        return None
    if position == designated:
        return None
    if extent != 4 and extent % 16:
        return ('         ^^^^^^^^', '[ERROR] The size of this chunk is incorrect.')
    if extent == 4:
        return None
    if next_foot != extent:
        return ('         ^^^^^^^^                         ^^^^^^^^',
                '[ERROR] Foot size is mismatched with the size of this chunk.')
    if not head & PREVIOUS_IN_USE:
        return ('                     ^', '[ERROR] PINUSE bit is not set for this chunk.')
    if following != top and not next_head & CURRENT_IN_USE:
        return ('                   ^', '[ERROR] CINUSE bit is not set for the next chunk.')
    for target, word, label, opposite, column, opposite_column in (
        (forward, 3, 'Forward', 'Back', '                          ^^^^^^^^', '                                   ^^^^^^^^'),
        (back, 2, 'Back', 'Forward', '                                   ^^^^^^^^', '                          ^^^^^^^^'),
    ):
        record = read(target, CHUNK.size)
        if record is None:
            return (column, f'[ERROR] Invalid address for the {label}.')
        linked = CHUNK.unpack(record)
        if linked[word] != position:
            return ('^^^^^^^^', f'[ERROR] The address of this chunk is mismatched with {opposite} of the {label} chunk.',
                    f'{label} chunk', diagnostic_chunk_line(target, linked), opposite_column)
    return None


def stock_segment_report(read, listed, index, descriptor, top, designated, least, mode):
    view = mode != 'check'
    lines = list(segment_header(index, descriptor)) if view else []
    base, end = descriptor['address'], descriptor['address'] + descriptor['size']
    position = first_chunk_address(base)
    in_use, free = 8, 0
    max_in_use = max_free = 0
    previous = None
    after_top = False
    next_foot = next_head = 0
    failed = False

    while True:
        record = read(position, CHUNK.size) if position + CHUNK.size <= end else None
        if record is None:
            lines.extend(('[ERROR] Invalid address for the chunk.', f'Chunk address 0x{position:08x}'))
            failed = True
            break
        header = CHUNK.unpack(record)
        _, head, forward, back = header
        extent = head & ~3
        following = position + extent
        if not extent or following > end:
            raise ValueError('A saved heap chunk has an invalid extent. Use the JSON report for diagnostics.')
        if view and following < end:
            next_record = read(following, CHUNK.size)
            if next_record is not None:
                next_foot, next_head = struct.unpack_from('<2I', next_record)
        if head == FENCEPOST_HEAD:
            if view:
                payload = f'{forward:08x} {back:08x} {next_foot:08x}'
                lines.append(f'{position + 8:08x} 00000010 [C|P] : {payload} : 0000001b -------- <= FENCEPOST')
            in_use += 24
            break
        if view:
            management = ('-------- <= TOP_FOOT' if after_top else
                          f'{(0x1b if next_head == FENCEPOST_HEAD else next_head):08x}')
            lines.append(chunk_line(position, extent, header, f'{next_foot:08x}', management))
        if head & CURRENT_IN_USE or after_top:
            in_use += extent
            max_in_use = max(max_in_use, extent)
        else:
            free += extent
            max_free = max(max_free, extent)
        if after_top:
            break
        if listed is not None and position != top:
            detail = stock_chunk_error(read, listed, position, header, previous, top, designated, least)
            if detail is not None:
                if not view and detail:
                    lines.append(diagnostic_chunk_line(position, header))
                lines.extend(detail)
                failed = True
                break
        previous = head
        after_top = position == top
        position = following

    if view:
        lines.append('')
    return lines, (in_use, free, max_in_use, max_free), failed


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
    least, designated, top, _, magic = struct.unpack_from('<5I', raw, 16)
    if magic != STATE_MAGIC:
        return '[ERROR] Invalid malloc_state.\n'
    if not top:
        return '\n'.join([*state_lines(raw), '', 'not initialized.', ''])

    read, cached_bytes = cached_heap_read(raw, address, segments)
    listed = stock_free_members(raw, address, read, cached_bytes) if mode != 'view' else None
    lines = [*state_lines(raw), ''] if mode != 'check' else []
    descriptors, counts = [], []
    errors = 0
    try:
        for index, (base, size, flags) in enumerate(segment_descriptions(raw, address, read, stop_at_empty=True)):
            descriptor = dict(address=base, size=size, flags=flags)
            content, accounting, failed = stock_segment_report(read, listed, index, descriptor,
                                                                top, designated, least, mode)
            descriptors.append(descriptor)
            counts.append(accounting)
            lines.extend(content)
            errors += failed
    except MissingSegmentDescriptor as error:
        lines.extend(('[ERROR] Next segment address is invalid.', f'Next segment address 0x{error.address:08x}'))
        errors += 1
    lines.extend(summary_lines(segment_totals(descriptors, counts), errors))
    return '\n'.join(lines)
