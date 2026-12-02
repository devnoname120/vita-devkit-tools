"""Query the saved forward trees and build Occam-style reverse rollups."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from itertools import islice
import json
from pathlib import Path
from struct import unpack_from
from tempfile import TemporaryDirectory

from cpu_archive import CODE_ARM, CODE_DATA, CODE_THUMB
from cpu_summary import reverse_hierarchy, thread_filter
from rzr import CPU


SCOPE_TYPES = (3, 4, 5)  # Thread, Fiber, ULT.


class PftWindow:
    """Prove membership of complete calls using native slice bounds and PTM anchors."""

    def __init__(self, capture, tables, window, segments=None, *, visible_thread=None, logical_game=None):
        cpu = capture.find(CPU)
        targets = capture.find(0x01203000, cpu)
        target = capture.find(0x01203001, targets) if targets else None
        if target is None:
            raise ValueError('PFT range selection requires a native capture timebase')
        self.base, _, _, _ = capture.fields(target, 0x81203002, '<QQII')
        self.start, self.stop = (self.base + tick for tick in window)
        self.visible_thread = visible_thread
        self.bounds = {}
        self.complete_segments = set()
        self.segment_scopes = {}
        self.segment_sizes = {}
        self.segment_owners = {}
        self.anchor_points = defaultdict(list)
        self.anchor_index = {}
        self.logical_game = logical_game
        self.logical_bars = None
        self.logical_runs = {}
        if visible_thread is not None and logical_game is not None:
            self.logical_bars = _logical_hierarchy_bars(tables, logical_game)
            if self.logical_bars is not None:
                _, _, logical = self.logical_bars
                spans = defaultdict(list)
                for scope, runs in logical.items():
                    for owner, start, stop in runs:
                        spans[scope, owner].append((self.base + start, self.base + stop))
                self.logical_runs = {key: tuple(zip(*ranges)) for key, ranges in spans.items()}
        bars = defaultdict(list)
        for row in tables.get('ThreadBar', ()):
            bars[row['ProcessThreadId'], row['CpuCoreId']].append(
                (self.base + row['Start'], self.base + row['Stop']))
        for index, (info, _) in enumerate(capture.pft()):
            if segments is not None and index not in segments:
                continue
            self.segment_sizes[index] = info['bytes']
            if info['pid'] is not None and info['tid'] is not None:
                owner = (info['pid'] << 32 | info['tid'], info['source'])
                begin, arm = info['timebase_words']
                records = [(begin, end) for start, end in bars[owner] if start <= begin <= arm <= end]
                if len(records) == 1:
                    self.bounds[index] = records[0]
                    if self.logical_bars is not None:
                        self.segment_owners[index] = owner[0]
                    if info.get('segment_flag') == 0:
                        self.complete_segments.add(index)
                        configuration = info.get('configuration_words', ())
                        if len(configuration) >= 6:
                            self.segment_scopes[index] = (*owner, *configuration[4:6])

    def endpoints(self, entry, result):
        if result.get('elapsed_pa_source') != 'ptm_endpoint_anchors':
            return None
        start = self.bounds.get(entry.get('source_segment', entry['segment']))
        stop = self.bounds.get(result['segment'])
        left, right = result.get('elapsed_start_pa_ticks'), result.get('elapsed_stop_pa_ticks')
        if (start is not None and stop is not None and type(left) is int and type(right) is int
                and start[0] <= left <= start[1] and stop[0] <= right <= stop[1]
                and left <= right and result.get('elapsed_pa_ticks') == right - left):
            return left, right
        return None

    def endpoint_ranges(self, entry, result):
        if result.get('elapsed_pa_source') != 'ptm_endpoint_bounds':
            return None
        entry_tick, return_tick = (result.get(field) for field in
                                   ('elapsed_pa_entry_tick_range', 'elapsed_pa_return_tick_range'))
        for ticks, segment in ((entry_tick, entry.get('source_segment', entry['segment'])),
                               (return_tick, result['segment'])):
            bounds = self.bounds.get(segment)
            if (bounds is None or not isinstance(ticks, (list, tuple)) or len(ticks) != 2
                    or any(type(tick) is not int for tick in ticks)
                    or not bounds[0] <= ticks[0] <= ticks[1] <= bounds[1]):
                return None
        earliest, latest = entry_tick[0], return_tick[1]
        expected = [max(0, return_tick[0] - entry_tick[1]), latest - earliest]
        if earliest <= latest and result.get('elapsed_pa_tick_range') == expected:
            return earliest, latest
        return None

    def observe(self, entry, result):
        if (endpoints := self.endpoints(entry, result)) is None:
            return
        for segment, offset, tick in (
                (entry.get('source_segment', entry['segment']), entry.get('trace_offset'), endpoints[0]),
                (result['segment'], result.get('elapsed_pa_stop_offset'), endpoints[1])):
            if type(offset) is int and 0 <= offset < self.segment_sizes.get(segment, 0):
                self.anchor_points[segment].append((offset, tick))

    def finish_anchors(self):
        for segment, items in self.anchor_points.items():
            points = sorted(set(items))
            if any(a[0] == b[0] or a[1] > b[1] for a, b in zip(points, points[1:])):
                continue
            self.anchor_index[segment] = tuple(zip(*points))
        self.anchor_points.clear()

    def packet_bounds(self, segment, offset):
        bounds = self.bounds.get(segment)
        if (bounds is None or type(offset) is not int or not 0 <= offset < self.segment_sizes.get(segment, 0)
                or segment not in self.anchor_index):
            return bounds
        positions, ticks = self.anchor_index[segment]
        # Several instructions may share one decoder packet position. Use
        # neighboring packets for a bound, and the exact pair for an anchor.
        lower = bisect_left(positions, offset)
        upper = bisect_right(positions, offset)
        return (ticks[lower - 1] if lower else bounds[0],
                ticks[upper] if upper < len(ticks) else bounds[1])

    def include(self, entry, result):
        if self.visible_thread is not None:
            if entry.get('fiber_id') is not None or entry.get('ult_id') is not None:
                return self.include_logical(entry, result)
            if not self.visible_thread(dict(ProcessId=entry['pid'], ThreadId=entry['tid'])):
                return False
        if (endpoints := self.endpoints(entry, result)) is not None:
            return self.place(*endpoints)
        if (ranges := self.endpoint_ranges(entry, result)) is not None:
            return self.place(*ranges)
        start_bounds = self.packet_bounds(entry.get('source_segment', entry['segment']), entry.get('trace_offset'))
        # A complete return was observed by the confirmed next instruction
        # range. Its packet position can bound the return from above.
        stop_bounds = self.packet_bounds(result['segment'], result.get('next_range_offset'))
        if start_bounds is None or stop_bounds is None:
            raise ValueError('PFT range timing is unavailable for a call without scheduler-backed slice bounds')
        return self.place(start_bounds[0], stop_bounds[1])

    def include_logical(self, entry, result):
        if self.logical_bars is None:
            raise ValueError('Filtered function hierarchy requires physical thread scopes or verified logical ownership')
        pid, tid = entry['pid'], entry['tid']
        if pid != self.logical_game:
            return False
        kind, field = (4, 'fiber_id') if entry.get('fiber_id') is not None else (5, 'ult_id')
        identity = entry[field]
        if result['pid'] != pid or result.get(field) != identity:
            raise ValueError('PFT logical call and return have different owners')
        entry_segment = entry.get('source_segment', entry['segment'])
        return_segment = result['segment']
        entry_owner, return_owner = pid << 32 | tid, pid << 32 | result['tid']
        if (self.segment_owners.get(entry_segment) != entry_owner
                or self.segment_owners.get(return_segment) != return_owner):
            raise ValueError('PFT logical range requires scheduler-backed slice bounds on both recorded owners')
        if (exact := self.endpoints(entry, result)) is not None:
            left, right = ((tick, tick) for tick in exact)
        elif self.endpoint_ranges(entry, result) is not None:
            left, right = result['elapsed_pa_entry_tick_range'], result['elapsed_pa_return_tick_range']
        else:
            left = self.packet_bounds(entry_segment, entry.get('trace_offset'))
            right = self.packet_bounds(return_segment, result.get('next_range_offset'))
        if right[1] <= self.start or left[0] >= self.stop:
            return False

        scope = kind, pid << 32 | identity

        def owned_bounds(bounds, owner):
            starts, stops = self.logical_runs.get((scope, owner), ((), ()))
            first = bisect_left(stops, bounds[0])
            last = bisect_right(starts, bounds[1]) - 1
            if first <= last:
                return max(starts[first], bounds[0]), min(stops[last], bounds[1])
            return None

        starts = owned_bounds(left, entry_owner)
        stops = owned_bounds(right, return_owner)
        if starts is None or stops is None:
            raise ValueError('PFT logical range endpoints do not match a recorded context run')
        # A scope can resume on the same or a different physical thread.
        # The range must contain every possible placement of the endpoints.
        return self.place(starts[0], stops[1])

    def logical_runtime(self, tables):
        if self.logical_bars is None:
            return None
        threads = {row['ProcessThreadId'] for row in tables.get('Thread', ()) if self.visible_thread(row)}
        scopes = {(row['ObjectTypeId'], row['ObjectId']) for row in tables.get('FunctionRecord', ())}
        physical, logical = _logical_hierarchy_ticks(self.logical_bars, (self.start - self.base, self.stop - self.base))
        active_logical = scopes.intersection(logical)
        if not active_logical:
            return None
        denominator = (sum(physical.get(owner, 0) for kind, owner in scopes if kind == 3 and owner in threads)
                       + sum(logical[scope] for scope in active_logical))
        return active_logical, denominator

    def place(self, earliest, latest):
        if latest < earliest:
            raise ValueError('PFT range timing has inconsistent PA anchors')
        if latest <= self.start or earliest >= self.stop:
            return False
        if self.start <= earliest <= latest <= self.stop:
            return True
        raise ValueError('PFT range crosses a call or lacks PA anchors to place it at a selection boundary')


def function_thread_filter(tables, pid, tid, include_threads, exclude_threads):
    filters, visible = thread_filter(tid, include_threads, exclude_threads)
    if filters is None:
        return filters, visible
    game = tables['CpuCapture'][0].get('GameProcessId')
    if game is None:
        raise ValueError('Filtered function hierarchy requires the recorded game process ID')

    def selected(row):
        return row['ProcessId'] == game and (pid is None or pid == game) and visible(row)

    return filters, selected


def capture_ticks(tables, window, pid, tid, *, visible_thread=None):
    """Use the captured game's visible physical threads as the time denominator."""
    game = tables['CpuCapture'][0].get('GameProcessId')
    if game is None or 'ThreadBar' not in tables or 'Thread' not in tables:
        return None
    if pid is not None and pid != game:
        return 0
    owners = {row['ProcessThreadId'] for row in tables['Thread']
              if row.get('ProcessId') == game and (tid is None or row['ThreadId'] == tid)
              and (visible_thread is None or visible_thread(row))}
    start, stop = window if window is not None else (0, (1 << 64) - 1)
    return sum(max(0, min(stop, bar['Stop']) - max(start, bar['Start']))
               for bar in tables['ThreadBar'] if bar.get('ProcessThreadId') in owners)


def logical_hierarchy_times(tables, game):
    """Separate stock physical and logical runtime where each bar has a known run."""
    if (bars := _logical_hierarchy_bars(tables, game)) is not None:
        return _logical_hierarchy_ticks(bars)
    return None


def _logical_hierarchy_bars(tables, game):
    if not (tables.get('FiberBar') or tables.get('UltBar')):
        return None
    threads = {row['ProcessThreadId'] for row in tables.get('Thread', ()) if row['ProcessId'] == game}
    objects = {(row['ObjectTypeId'], row['ObjectId']) for row in tables.get('ScheduledObject', ())
               if row['ProcessId'] == game}
    by_thread, by_scope = defaultdict(list), defaultdict(list)
    for kind, name in ((4, 'Fiber'), (5, 'Ult')):
        for row in tables.get(name + 'Bar', ()):
            owner = row.get('ProcessThreadId')
            scope = kind, row[f'Process{name}Id']
            if owner not in threads and scope not in objects:
                continue
            start, stop = row['Start'], row['Stop']
            if owner not in threads or scope not in objects or start > stop:
                return None
            if start < stop:
                by_thread[owner].append((start, stop))
                by_scope[scope].append((owner, start, stop))
    if not by_scope:
        return None

    def disjoint(spans):
        spans.sort()
        return all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))

    scheduler = defaultdict(list)
    for row in tables.get('ThreadBar', ()):
        owner = row.get('ProcessThreadId')
        if owner in threads and row['Start'] < row['Stop']:
            scheduler[owner].append((row['Start'], row['Stop']))
    for owner, spans in by_thread.items():
        runs = scheduler[owner]
        if not disjoint(runs) or not disjoint(spans):
            return None
        starts = [a for a, _ in runs]
        for start, stop in spans:
            index = bisect_right(starts, start) - 1
            if index < 0 or stop > runs[index][1]:
                return None
    for runs in by_scope.values():
        runs.sort(key=lambda run: run[1:])
        if any(a[2] > b[1] for a, b in zip(runs, runs[1:])):
            return None
    return scheduler, by_thread, by_scope


def _logical_hierarchy_ticks(bars, window=None):
    scheduler, by_thread, by_scope = bars
    first, last = window if window is not None else (0, (1 << 64) - 1)

    def ticks(spans):
        return sum(max(0, min(last, stop) - max(first, start)) for start, stop in spans)

    physical = {owner: ticks(runs) - ticks(by_thread.get(owner, ())) for owner, runs in scheduler.items()}
    logical = {scope: ticks((start, stop) for _, start, stop in runs) for scope, runs in by_scope.items()}
    return physical, logical


def stock_logical_selected_records(document, tables, history, decoder, query, window, pid, *,
                                   include_threads=(), exclude_threads=()):
    """Finish an evidenced logical call subtree inside one captured activation."""
    from cpu_timeline import read_stock_chart_clocks
    from pft_stock_callgraph import StockCallgraph

    _, visible = function_thread_filter(tables, pid, None, include_threads, exclude_threads)
    game = tables['CpuCapture'][0].get('GameProcessId')
    if visible is None or game is None or pid not in (None, game):
        raise ValueError('Stock logical function range requires visibility filters for the captured game process')
    anchors = PftWindow(document, tables, window, visible_thread=visible, logical_game=game)
    if anchors.logical_bars is None:
        raise ValueError('Stock logical function range requires recorded logical ownership')
    _, _, logical = anchors.logical_bars
    start, stop = window
    overlaps = [(scope, owner, left, right) for scope, runs in logical.items() for owner, left, right in runs
                if left <= stop and start <= right]
    if len(overlaps) != 1 or not overlaps[0][2] <= start < stop <= overlaps[0][3]:
        raise ValueError('Stock logical function range requires one recorded context run throughout the selection')
    scope, owner, left, right = overlaps[0]
    first, last = anchors.start, anchors.stop
    covering = []
    for segment, (info, payload) in enumerate(document.pft()):
        if (info['pid'], info['tid']) != (game, owner & 0xffffffff) or info['timebase_words'][0] >= last:
            continue
        bounds = anchors.bounds.get(segment)
        if bounds is None or (bounds[1] > first and segment not in anchors.complete_segments):
            raise ValueError('Stock logical function range requires complete overlapping native PFT slices')
        if bounds[1] > first:
            covering.append((segment, info, payload))
    if len(covering) != 1:
        raise ValueError('Stock logical function range requires one complete physical PFT slice')
    (segment, info, payload), = covering
    clocks = read_stock_chart_clocks(document, decoder.resolve())
    clock = clocks[segment]
    physical_segments = stock_range_segments(document, anchors, visible, include_edges=True)
    physical_ranges, physical_runtime = stock_logical_physical_runtime(
        tables, anchors, clocks, physical_segments, owner, segment)
    stock = StockCallgraph(document, query)
    address, name = stock.selected[1:3]
    kind, logical_owner = scope
    field = 'fiber_id' if kind == 4 else 'ult_id'
    logical_id = logical_owner & 0xffffffff
    entries, returns, other, parents = [], {}, [], set()
    physical_events, physical_returns = defaultdict(list), {}
    with history.open() as stream:
        header = json.loads(next(stream))
        if set(header['segments']) != anchors.segment_sizes.keys():
            raise ValueError('Stock logical function range requires history for every native trace segment')
        for event in map(json.loads, stream):
            if physical_ranges:
                for source in sorted({event.get('segment'), event.get('source_segment')} & physical_ranges.keys()):
                    bounds = physical_ranges[source]
                    if bounds[0] <= event['trace_offset'] <= bounds[-1]:
                        physical_events[source].append(event)
                if event['kind'] == 'return':
                    physical_returns[event['call_id']] = event
            if event['kind'] == 'call':
                parents.add(event['parent_call_id'])
            if event['kind'] == 'return' and event.get(field) == logical_id and event.get('pid') == game:
                returns[event['call_id']] = event
            if segment not in (event.get('segment'), event.get('source_segment')):
                continue
            other.append(event)
            if event.get(field) != logical_id or event.get('segment') != segment:
                continue
            if (event['kind'] == 'call' and event['target'] == address and
                    clock.endpoints(event['trace_offset'], event['trace_offset'], anchors.bounds[segment])
                    == (first, first)):
                entries.append(event)
    if len(entries) != 1:
        raise ValueError('Stock logical function range must start at a unique named entry')
    entry, = entries
    call = entry['call_id']
    returned = returns.get(call)
    core = anchors.segment_scopes[segment][1]
    physical = game, owner & 0xffffffff, core
    run_stop = anchors.base + right
    if call in parents:
        spans, children = stock_logical_nested_prefix(document, stock, anchors, clocks, scope, physical, run_stop,
                                                      entry, returns, other, parents, document.read(payload),
                                                      decoder, info)
    else:
        span = stock_logical_leaf_span(clock, anchors.bounds[segment], physical, entry, returned)
        if (stock_logical_named_edge(stock, entry) != stock.selected or span is None
                or not first == span[0] < last < span[1] <= run_stop):
            raise ValueError('Stock logical function range needs a complete leaf whose proven return follows the cutoff')
        begin_offset, end_offset = entry['trace_offset'], returned['trace_offset']
        begin_pos, end_pos = (bisect_left(clock.offsets, offset) for offset in (begin_offset, end_offset))
        if (max(islice(clock.ticks, begin_pos), default=-1) >= first
                or min(islice(clock.ticks, end_pos, None), default=last + 1) <= last
                or any(event is not entry and begin_offset <= event['trace_offset'] < end_offset for event in other)):
            raise ValueError('Stock logical function range has another event or an ambiguous clock in the cutoff')
        spans, children = {call: span}, []
    tree = dict(call_id=call, pid=game, tid=physical[1], address=address, name=name, children=children,
                logical_scope=scope)
    secondary = stock_visible_physical_leaves(document, decoder, stock, anchors, clocks, physical_ranges,
                                              physical_events, physical_returns)
    selected = [(tree, spans, [(anchors.base + left, anchors.base + right)]), *secondary]
    records = stock_clipped_subtrees_records(tables, selected, last)
    details = dict(stock_first_entry_tick=start,
                   stock_logical_scope=dict(pid=game, tid=tree['tid'], object_type=kind,
                                            object_id=logical_owner, run=[left, right]))
    if physical_runtime:
        details['stock_physical_runtime'] = physical_runtime
    if secondary:
        details['stock_physical_records'] = [row for row in records if row['ScheduledObjectTypeId'] == 3
                                           and row['ObjectTypeId'] == 6]
    return records, details, ({scope}, stop - start + sum(row['ticks'] for row in physical_runtime))


def stock_logical_physical_runtime(tables, anchors, clocks, groups, carrier, logical_segment):
    """Find the visible carrier and wholly scheduled physical ranges to verify."""
    if not groups:
        return {}, []
    window = anchors.start - anchors.base, anchors.stop - anchors.base
    runtime, _ = _logical_hierarchy_ticks(anchors.logical_bars, window)
    recorded = {row['ObjectId'] for row in tables.get('FunctionRecord', ()) if row['ObjectTypeId'] == 3}
    ranges, details = {}, []
    first, last = anchors.start, anchors.stop
    for (pid, tid), segments in sorted(groups.items()):
        owner = pid << 32 | tid
        ticks = runtime.get(owner)
        if owner == carrier:
            if ticks != 0 or segments != [logical_segment]:
                raise ValueError('Stock logical range needs the carrier entirely assigned to its recorded context')
            continue
        if owner not in recorded or ticks != last - first or len(segments) != 1:
            raise ValueError('Stock logical range needs a complete visible physical scope throughout the selection')
        segment, = segments
        begin, end = anchors.bounds[segment]
        clock = clocks[segment]
        if not begin <= first < last <= end:
            raise ValueError('Stock logical range needs the visible physical slice to cover the selection')
        inside = [i for i, tick in enumerate(clock.ticks) if first <= tick <= last]
        if inside:
            a, b = inside[0] - 1, inside[-1] + 1
            if (a < 0 or b >= len(clock.ticks) or inside != list(range(a + 1, b))
                    or not clock.ticks[a] < first <= last < clock.ticks[b]):
                raise ValueError('Stock logical range needs unambiguous physical flow bounds on both sides')
        else:
            blocks = [(i, i + 1) for i, (a, b) in enumerate(zip(clock.ticks, islice(clock.ticks, 1, None)))
                      if a < first <= last < b]
            if len(blocks) != 1:
                raise ValueError('Stock logical range needs unambiguous physical flow bounds on both sides')
            a, b = blocks[0]
        offsets = tuple(clock.offsets[a:b + 1])
        if len(set(offsets)) != len(offsets):
            raise ValueError('Stock logical range needs unambiguous physical flow bounds on both sides')
        if clock.endpoints(offsets[0], offsets[-1], (begin, end), monotonic=True) is None:
            raise ValueError('Stock logical range needs uninterrupted physical flow bounds')
        ranges[segment] = offsets
        details.append(dict(pid=pid, tid=tid, ticks=ticks))
    return ranges, details


def stock_visible_physical_leaves(document, decoder, stock, anchors, clocks, ranges, events, returns):
    """Qualify neighboring physical flow and return any observed open import leaves."""
    from pft import ASYNC, VITA_ETMCCER, VITA_ETMIDR, archive_chunks, decode_packets

    active = {index: offsets for index, offsets in ranges.items() if len(offsets) > 2}
    if any(events[index] for index in ranges.keys() - active.keys()):
        raise ValueError('Stock logical function range has a recorded event on a visible physical scope')
    if not active:
        return []
    error = 'Stock logical function range has unsupported overlapping physical PFT flow'
    selected = []
    with TemporaryDirectory(prefix='occam-physical-flow-') as scratch:
        image_args = stock_runtime_image_arguments(stock, scratch)
        for index, (info, payload) in enumerate(document.pft()):
            if index not in active:
                continue
            offsets = active[index]
            raw = document.read(payload)
            if offsets[-1] >= len(raw):
                raise ValueError(error)
            ranges_at, boundaries = [], []

            def observe(kind, values):
                offset = values[0]
                if offsets[0] <= offset <= offsets[-1]:
                    if kind == 'range':
                        ranges_at.append(values)
                    elif kind != 'timestamp':
                        boundaries.append((kind, values))

            command = [str(decoder.resolve()), '-', str(info['source'] + 1), str(info['configuration_words'][0]),
                       str(VITA_ETMIDR), str(VITA_ETMCCER), *image_args]
            decode_packets(command, observe, archive_chunks(document, payload, info['bytes']), len(ASYNC))
            if (not events[index] and not boundaries and all(raw[at] & 0x81 == 0x80 for at in offsets[1:-1])
                    and stock_thumb_loop_ranges(stock, offsets, ranges_at)):
                continue
            leaf = stock_visible_open_import(stock, decoder, info, anchors, clocks, index, raw, offsets, ranges_at,
                                             boundaries, events[index], returns)
            if leaf is None:
                raise ValueError(error)
            selected.append(leaf)
    return selected


def stock_runtime_image_arguments(stock, directory):
    args = []
    for index, (blob, image) in enumerate(stock.images):
        if not image['regions']:
            continue
        path = Path(directory) / f'image-{index}.bin'
        path.write_bytes(blob)
        for region in image['regions']:
            args.extend(map(str, (path, region['address'], region['file_offset'], region['bytes'])))
    return args


def stock_visible_open_import(stock, decoder, trace_info, anchors, clocks, segment, raw, offsets, decoded,
                              boundaries, events, returns):
    from pft import BRANCH_LINK, SYSCALL_EXCEPTIONS, TRACE_ADDR_NACC, TRACE_EXCEPTION

    if len(events) < 2 or len(boundaries) != len(events) - 1:
        return None
    entry, trap = events[:2]
    link_index = bisect_left(offsets, entry['trace_offset'])
    if not 0 < link_index < len(offsets) - 1:
        return None
    link, svc = offsets[link_index:link_index + 2]
    opaque = offsets[link_index + 2:]
    if (entry['kind'] != 'call' or entry['parent_call_id'] is not None or entry['trace_offset'] != link
            or entry['segment'] != segment or trap['kind'] != 'boundary'
            or trap['code'] != TRACE_EXCEPTION or trap['trace_offset'] != svc
            or raw[link] & 0x83 != 0x80 or not (raw[svc] & 1)
            or any(raw[at] & 0x81 != 0x80 for at in offsets[1:link_index + 1])):
        return None
    name = stock_open_import_edge(stock, entry)
    if name is None or any(entry.get(field) is not None for field in ('fiber_id', 'ult_id', 'fiber_context_unknown')):
        return None
    pid, tid, core = (entry[k] for k in ('pid', 'tid', 'core'))
    owner = pid << 32 | tid
    if (anchors.segment_scopes[segment][:2] != (owner, core)
            or (trap.get('pid'), trap.get('tid'), trap.get('core'), trap.get('segment')) != (pid, tid, core, segment)):
        return None
    kind, exception = boundaries[0]
    target = entry['target']
    if (kind != 'boundary' or len(exception) != 4 or exception[:2] != [svc, TRACE_EXCEPTION]
            or exception[3] not in SYSCALL_EXCEPTIONS or not target <= exception[2] < target + 16):
        return None
    loop = [r for r in decoded if r[0] < entry['trace_offset']]
    if not stock_thumb_loop_ranges(stock, offsets[:link_index], loop) or loop[-1][5] != 0:
        return None
    transfer = [r for r in decoded if r[0] == entry['trace_offset']]
    if (len(transfer) != 1 or transfer[0][1:3] != [loop[-1][2], entry['return_address']]
            or transfer[0][4:7] != [BRANCH_LINK, 1, 4] or transfer[0][8] != target):
        return None
    if any(not (target <= r[1] < r[2] <= target + 16 and r[4] == 0) for r in decoded
           if r[0] > entry['trace_offset']):
        return None
    if opaque:
        resume = target + 8
        if (stock_loaded_import(stock, name[0], target) != ('syscall', resume)
                or exception[2] != resume or trap.get('resume_pc') != resume):
            return None
        unavailable = {}
        for (kind, fields), event in zip(boundaries[1:], events[2:]):
            if kind != 'boundary' or len(fields) != 3:
                return None
            at, code, address = fields
            if (at not in opaque or at in unavailable or code != TRACE_ADDR_NACC or event['kind'] != 'boundary'
                    or event['code'] != code or event['trace_offset'] != at
                    or tuple(event.get(k) for k in ('pid', 'tid', 'core', 'segment')) != (pid, tid, core, segment)):
                return None
            unavailable[at] = address
        if opaque[0] not in unavailable:
            return None
        if len(opaque) > 1 and not stock_pending_syscall_packets(
                stock, decoder, trace_info, raw, svc, opaque, unavailable, resume):
            return None
    call = entry['call_id']
    returned = returns.get(call)
    if not stock_logical_pair((pid, tid, core), entry, returned, allow_scheduled_syscall=True):
        return None
    start = stock_range_event_tick(anchors, clocks, (owner, core), entry)
    end = stock_range_event_tick(anchors, clocks, (owner, core), returned)
    if start is None or end is None or not anchors.start <= start <= anchors.stop < end:
        return None
    begin, finish = anchors.bounds[segment]
    if opaque:
        trapped = stock_range_event_tick(anchors, clocks, (owner, core), trap)
        if trapped is None or not start < trapped <= anchors.stop:
            return None
        # The SDK closes the active timer at syscall entry while the
        # selected physical frame is still open at the right edge.
        finish = trapped
    return (dict(call_id=call, pid=pid, tid=tid, address=target, name=name[2], children=[]),
            {call: (start, end)}, [(begin, finish)])


def stock_pending_syscall_packets(stock, decoder, trace_info, raw, svc, offsets, unavailable, resume, *,
                                  terminal_resume=False):
    """Prove the stock cursor stays outside mapped code up to a witnessed resume."""
    from pft import ASYNC, VITA_ETMCCER, VITA_ETMIDR, decode_packets

    transfers = []

    def observe(kind, values):
        at = values[0]
        if at > offsets[-1]:
            return False
        if at <= svc:
            return None
        if kind == 'cycle' and values[2]:
            transfers.append((at, values[3], False))
        elif kind == 'cycle_sync' and len(values) == 2 and offsets[0] < at < offsets[-1]:
            # Periodic I-sync seeds compressed addresses without a graph event.
            transfers.append((at, values[1], True))
        elif kind not in ('cycle', 'cycle_stamp'):
            transfers.append((at, None, False))

    command = [str(decoder.resolve()), '--cycle-index', '-', str(trace_info['source'] + 1),
               str(trace_info['configuration_words'][0]), str(VITA_ETMIDR), str(VITA_ETMCCER)]
    decode_packets(command, observe, (ASYNC, raw), len(ASYNC))
    if tuple(at for at, _, sync in transfers if not sync) != offsets:
        return False
    # The first missing instruction is the syscall branch destination.
    # Stock ignores atoms and ordinary branches while their code is unmapped.
    current = unavailable[offsets[0]]
    if not current or current == resume or stock.image_ranges.overlaps(current, current + 2):
        return False
    for at, target, sync in transfers:
        if target is None or (at in unavailable and unavailable[at] != current):
            return False
        if terminal_resume and at == offsets[-1]:
            return not sync and target == resume and stock.mapping(resume, 2) is not None
        if target == -1 and not sync:
            continue
        if target <= 0 or target == resume or stock.image_ranges.overlaps(target, target + 2):
            return False
        current = target
    return True


def stock_thumb_loop_ranges(stock, offsets, ranges):
    if len(offsets) < 3 or tuple(row[0] for row in ranges) != offsets:
        return False
    start, stop = ranges[0][1:3]
    if (any(row[1:3] != [start, stop] or row[4] != 0 or row[6] != 2 for row in ranges)
            or any(row[5] != 1 for row in ranges[1:-1])):
        return False
    names = stock.names(start, stop)
    if len(names) != 1:
        return False
    index, address, _, size = next(iter(names))
    if not address < start < stop <= address + size or not stock.instruction_mode(index, start, stop - start, CODE_THUMB):
        return False
    branch = stock.mapping(stop - 2, 2)
    if branch is None or branch[0] != index:
        return False
    word, = unpack_from('<H', stock.images[index][0], branch[1])
    # A taken Thumb-1 conditional B has an 8-bit signed halfword offset.
    # Its target must return to this exact range inside the same function.
    displacement = (word & 0xff) - (0x100 if word & 0x80 else 0)
    return word & 0xf000 == 0xd000 and word & 0x0f00 < 0x0e00 and stop + 2 + 2 * displacement == start


def stock_logical_pair(owner, entry, returned, *, allow_scheduled_syscall=False):
    expected = ('ptm_scheduled_syscall', 1) if allow_scheduled_syscall else (None, 0)
    return (returned is not None and returned['function'] == entry['target']
            and returned['target'] == entry['return_address'] and returned.get('cycles') is not None
            and (returned.get('cycle_source'), returned.get('exclusive_syscalls', 0)) == expected
            and not any(returned.get(key) for key in (
                'exclusive_interrupts', 'before_interrupt', 'matched_resume_address'))
            and all(entry.get(field) == returned.get(field) for field in ('fiber_id', 'ult_id'))
            and all((event.get('pid'), event.get('tid'), event.get('core')) == owner
                    and event.get('source_segment') is None and not event.get('fiber_context_unknown')
                    for event in (entry, returned)))


def stock_logical_leaf_span(clock, bounds, owner, entry, returned):
    if (not stock_logical_pair(owner, entry, returned) or entry['segment'] != returned['segment']
            or returned['cycles'] != returned.get('exclusive_cycles')):
        return None
    return clock.endpoints(entry['trace_offset'], returned['trace_offset'], bounds, monotonic=True)


def stock_logical_named_edge(stock, entry):
    edge = stock.edge(entry, stock_thumb_link_target(stock, entry))
    return edge[0] if edge is not None and edge[1] else None


def stock_thumb_link_target(stock, entry, *, exchange=False):
    # Decode the archived immediate, independently of the call history.
    site = entry['call_site']
    mapping = stock.mapping(site, 4)
    if mapping is None or not stock.instruction_mode(mapping[0], site, 4, CODE_THUMB):
        return None
    first, second = unpack_from('<HH', stock.images[mapping[0]][0], mapping[1])
    mask, opcode = (0xd001, 0xc000) if exchange else (0xd000, 0xd000)
    if first & 0xf800 != 0xf000 or second & mask != opcode:
        return None
    sign = first >> 10 & 1
    i1, i2 = (~((second >> bit) ^ sign) & 1 for bit in (13, 11))
    displacement = sign << 24 | i1 << 23 | i2 << 22 | (first & 0x3ff) << 12 | (second & 0x7ff) << 1
    base = (site + 4) & ~3 if exchange else site + 4
    return (base + displacement - (sign << 25)) & 0xffffffff


def stock_open_import_edge(stock, entry):
    """Identify a direct Thumb BLX into a recorded named VitaSDK import slot."""
    site, target = entry['call_site'], entry['target']
    if (entry['return_address'] != site + 4 or 'source_segment' in entry or 'unmapped_entry_offset' in entry
            or stock_thumb_link_target(stock, entry, exchange=True) != target):
        return None
    callers, callees = stock.names(site, site + 4), stock.names(target, target + 16)
    if len(callers) != 1 or len(callees) != 1:
        return None
    caller, = callers
    callee, = callees
    index, start, _, size = callee
    mapped = stock.mapping(target, 16)
    if (index != caller[0] or not caller[1] <= site < site + 4 <= caller[1] + caller[3]
            or mapped is None or mapped[0] != index or start != target or size != 16):
        return None
    if stock_loaded_import(stock, index, target) is not None:
        return callee
    if not stock.instruction_mode(index, target, 12, CODE_DATA):
        return None
    first, library_nid, function_nid, last = unpack_from('<IIII', stock.images[index][0], mapped[1])
    return callee if first == 0 and library_nid and function_nid and last == 0xe320f000 else None


def stock_loaded_import(stock, index, target):
    """Read the captured ARM import body and its SVC resume or BX destination."""
    mapped = stock.mapping(target, 12)
    if mapped is None or mapped[0] != index or not stock.instruction_mode(index, target, 12, CODE_ARM):
        return None
    first, middle, last = unpack_from('<III', stock.images[index][0], mapped[1])
    if first & 0xfff0f000 != 0xe300c000:
        return None
    if (middle, last) == (0xef000000, 0xe12fff1e):
        return 'syscall', target + 8
    if middle & 0xfff0f000 == 0xe340c000 and last == 0xe12fff1c:
        low = ((first >> 4) & 0xf000) | (first & 0xfff)
        high = ((middle >> 4) & 0xf000) | (middle & 0xfff)
        return 'jump', high << 16 | low
    return None


def stock_import_tail(stock, decoder, trace_info, raw, named, entry, offset):
    """Match a loaded import jump against the explicit target in the saved PTM."""
    from pft import ASYNC, VITA_ETMCCER, VITA_ETMIDR, decode_packets

    loaded = stock_loaded_import(stock, named[0], entry['target'])
    if (loaded is None or loaded[0] != 'jump' or entry.get('next_range_offset') != offset
            or not entry['trace_offset'] < offset < len(raw) or not (raw[offset] & 1)):
        return False
    destination = loaded[1] & ~1
    if stock.mapping(destination, 2) is None:
        return False
    transfers = []

    def observe(kind, values):
        at = values[0]
        if at > offset:
            return False
        if entry['trace_offset'] < at <= offset and kind in ('cycle_gap', 'cycle_restart', 'cycle_exception'):
            transfers.append(None)
        if at == offset and kind == 'cycle' and values[2]:
            transfers.append(values[3])

    command = [str(decoder.resolve()), '--cycle-index', '-', str(trace_info['source'] + 1),
               str(trace_info['configuration_words'][0]), str(VITA_ETMIDR), str(VITA_ETMCCER)]
    decode_packets(command, observe, (ASYNC, raw), len(ASYNC))
    return transfers == [destination]


def stock_thumb_condition(word, pc, width=2):
    if width == 4:
        if word & 0xf800d000 != 0xf0008000 or word & 0x03800000 == 0x03800000:
            return None
        # Thumb B<c>.W carries S:J2:J1:imm6:imm11:0 directly.
        displacement = (((word >> 4) & 0x3f000) | ((word & 0x0800) << 8)
                        | ((word & 0x2000) << 5) | ((word & 0x07ff) << 1))
        return pc + 4 + displacement - (0x100000 if word & 0x04000000 else 0)
    if word & 0xf000 == 0xd000 and word & 0x0f00 < 0x0e00:
        displacement = (word & 0xff) - (0x100 if word & 0x80 else 0)
    elif word & 0xf500 == 0xb100:  # CBZ and CBNZ
        displacement = ((word >> 3) & 0x1f) | ((word >> 4) & 0x20)
    else:
        return None
    return pc + 4 + 2 * displacement


def stock_thumb_atom_target(word, pc, width, taken):
    target = stock_thumb_condition(word, pc, width)
    if target is not None:
        return target if taken else pc + width
    if taken and width == 2 and word & 0xf800 == 0xe000:
        displacement = (word & 0x7ff) - (0x800 if word & 0x400 else 0)
        return pc + 4 + 2 * displacement
    return None


def stock_thumb_return(word, width):
    if width == 2:
        return word == 0x4770 or word & 0xff00 == 0xbd00
    # LDMIA SP!, {..., PC}, with at least one other register and no SP/LR in the list.
    return width == 4 and word & 0xffffe000 == 0xe8bd8000 and bool(word & 0x1fff)


def stock_mapped_import_flows(stock, decoder, trace_info, raw, offsets, entry_address):
    """Verify mapped instructions and PTM successors through the selected prefix."""
    from pft import ARM_RETURN, ASYNC, BRANCH_LINK, VITA_ETMCCER, VITA_ETMIDR, decode_packets

    if len(offsets) < 2 or not 0 <= offsets[0] < offsets[-1] < len(raw):
        return None
    base = [str(decoder.resolve()), '-', str(trace_info['source'] + 1), str(trace_info['configuration_words'][0]),
            str(VITA_ETMIDR), str(VITA_ETMCCER)]
    packets, ranges = [], []

    def packet(kind, fields):
        if fields[0] > offsets[-1]:
            return False
        if fields[0] >= offsets[0]:
            if kind == 'cycle' and fields[2]:
                packets.append((fields[0], fields[3]))
            elif (kind == 'cycle_sync' and len(fields) == 2 and fields[1] > 0
                  and packets and packets[-1][1] == fields[1]):
                # The exact periodic PC repeats the preceding explicit branch.
                return None
            elif kind not in ('cycle', 'cycle_stamp'):
                packets.append((fields[0], None))

    def instruction(kind, fields):
        if fields[0] > offsets[-1]:
            return False
        if fields[0] >= offsets[0] and kind != 'timestamp':
            ranges.append((kind, fields))

    decode_packets([base[0], '--cycle-index', *base[1:]], packet, (ASYNC, raw), len(ASYNC))
    if tuple(at for at, _ in packets) != offsets or any(target is None for _, target in packets):
        return None
    with TemporaryDirectory(prefix='occam-logical-flow-') as scratch:
        decode_packets([*base, *stock_runtime_image_arguments(stock, scratch)], instruction,
                       (ASYNC, raw), len(ASYNC))
    if (tuple(fields[0] for _, fields in ranges) != offsets or any(kind != 'range' for kind, _ in ranges)
            or (entry_address is not None and ranges[0][1][1] != entry_address)):
        return None
    expected = []
    for (_, row), (_, following), (at, branch) in zip(ranges, ranges[1:], packets):
        _, start, stop, _, op, taken, width, _, direct = row
        dest = following[1]
        site = stop - width
        mapped = stock.mapping(start, stop - start)
        if width not in (2, 4) or site < start or mapped is None or stock.mapping(dest, 2) is None:
            return None
        image, position = mapped
        blob = stock.images[image][0]
        if width == 4 and op == 0 and taken and branch == dest and stop - start == 12:
            loaded = stock_loaded_import(stock, image, start)
            if loaded is None or loaded[0] != 'jump' or loaded[1] & ~1 != dest:
                return None
            continue
        if not stock.instruction_mode(image, start, stop - start, CODE_THUMB):
            return None
        site_bytes = position + site - start
        first, = unpack_from('<H', blob, site_bytes)
        word = first if width == 2 else first << 16 | unpack_from('<H', blob, site_bytes + 2)[0]
        if width == 4 and op == BRANCH_LINK and taken and branch == -1 and direct == dest:
            expected.append((at, 'call', site, dest))
        elif (width == 2 and op == BRANCH_LINK and taken and branch == dest and direct == -1
              and word & 0xff87 == 0x4780 and word & 0x78 != 0x78 and raw[at] & 1):
            expected.append((at, 'link_lr' if word == 0x47f0 else 'indirect_call', site, dest))
        elif op == ARM_RETURN and taken and branch == dest and stock_thumb_return(word, width):
            expected.append((at, 'return', site, dest))
        elif op == 0 and branch == -1 and bool(taken) == (raw[at] & 2 == 0):
            if stock_thumb_atom_target(word, site, width, taken) != dest:
                return None
        else:
            return None
    return expected


def stock_unnamed_thumb_indirect_edge(stock, event):
    """Qualify the same-module Thumb target of a packet-proven register link."""
    site, target = event['call_site'], event['target']
    source = stock.mapping(site, 2)
    dest = stock.mapping(target, 2)
    if (source is None or dest is None or source[0] != dest[0] or event['return_address'] != site + 2
            or not stock.instruction_mode(dest[0], target, 2, CODE_THUMB)
            or 'source_segment' in event or 'unmapped_entry_offset' in event):
        return None
    image = dest[0]
    if stock.images[image][1]['symbols']:
        return None
    return (image, target, None, 0), False


def stock_mapped_import_children(stock, owner, clock, bounds, offsets, flows, events, returns, outer, span,
                                 *, later_return=None):
    """Match stock flow events to the measured children and their captured returns."""
    if len(flows) != len(events):
        return None
    children, spans = [], {}
    stack = [(outer['call_id'], span, children)]
    successors = dict(zip(offsets, offsets[1:]))
    selected_returns = {event['call_id'] for event in events if event['kind'] == 'return'}
    continuation = None
    for (at, kind, site, target), event in zip(flows, events):
        link_as_return = kind == 'link_lr' and event['kind'] == 'return'
        observed = ('return' if link_as_return else 'call') if kind in ('link_lr', 'indirect_call') else kind
        if (event['kind'] != observed or event['trace_offset'] != at or event.get('next_range_offset') != successors[at]
                or event['target'] != target):
            return None
        call = event['call_id']
        if observed == 'return':
            if len(stack) == 1 or stack[-1][0] != call or returns.get(call) is not event:
                return None
            _, interval, descendants = stack.pop()
            if continuation is not None and call == continuation[0]:
                return None
            if link_as_return:
                tick = clock.endpoints(at, at, bounds)
                edge = stock_unnamed_thumb_indirect_edge(
                    stock, dict(call_site=site, target=target, return_address=site + 2))
                if continuation is not None or edge is None or tick is None or tick[0] != interval[1]:
                    return None
                # Stock keeps the measured callee open and enters the exact
                # continuation PC. Later observed children attach there.
                alias = ('stock_link_lr', at)
                node = stock_unnamed_import_node(stock, alias, edge)
                spans[call], spans[alias] = (interval[0], None), (tick[0], None)
                descendants.append(node)
                continuation = (stack[-1][0], spans[alias], node['children'])
            continue
        parent, parent_span, siblings = stack[-1]
        if continuation is not None and parent == continuation[0]:
            _, parent_span, siblings = continuation
        if kind in ('link_lr', 'indirect_call'):
            edge = stock_unnamed_thumb_indirect_edge(stock, event)
        else:
            edge = stock.edge(event, stock_thumb_link_target(stock, event))
            if edge is None:
                edge = stock.edge(event, stock_thumb_link_target(stock, event, exchange=True))
        returned = returns.get(call)
        if (edge is None or edge[1] or event['call_site'] != site or event['parent_call_id'] != parent
                or event['segment'] != outer['segment']):
            return None
        if continuation is not None and call not in selected_returns:
            if (any(event.get(k) != outer.get(k) for k in ('fiber_id', 'ult_id'))
                    or tuple(event.get(k) for k in ('pid', 'tid', 'core')) != owner
                    or 'source_segment' in event or event.get('fiber_context_unknown')):
                return None
            entered = clock.endpoints(at, at, bounds)
            interval = (entered[0], None) if entered is not None else None
        elif not stock_logical_pair(owner, event, returned):
            return None
        elif returned['segment'] == event['segment']:
            interval = clock.endpoints(at, returned['trace_offset'], bounds, monotonic=True)
        elif later_return is not None:
            entry = clock.endpoints(at, at, bounds)
            finish = later_return(event, returned, entry[0]) if entry is not None else None
            interval = (entry[0], finish) if finish is not None else None
        else:
            return None
        if (interval is None or not parent_span[0] < interval[0]
                or (parent_span[1] is not None and interval[0] >= parent_span[1])):
            return None
        if interval[1] is not None and (interval[0] >= interval[1] or (
                parent_span[1] is not None and interval[1] > parent_span[1])):
            return None
        previous_end = spans[siblings[-1]['call_id']][1] if siblings else parent_span[0]
        if previous_end is None or previous_end > interval[0]:
            return None
        node = stock_unnamed_import_node(stock, call, edge)
        spans[call] = interval
        siblings.append(node)
        stack.append((call, interval, node['children']))
    return children, spans


def stock_unnamed_import_node(stock, call, edge):
    (image, address, _, _), _ = edge
    return dict(call_id=call, address=address, name=f"{stock.images[image][1]['name']}!Unknown", children=[])


def stock_range_event_tick(anchors, clocks, owner, event):
    segment = event['segment']
    scope = anchors.segment_scopes.get(segment)
    clock = clocks.get(segment)
    if scope is None or scope[:2] != owner or clock is None:
        return None
    offset = event['trace_offset']
    exact = clock.endpoints(offset, offset, anchors.bounds[segment])
    return exact[0] if exact is not None else None


def stock_next_logical_return(document, decoder, stock, anchors, clocks, scope, owner, entry, returned, entered):
    """Verify a later activation's return independently of the selected prefix."""
    segment = returned['segment']
    before = anchors.segment_scopes.get(entry['segment'])
    if segment <= entry['segment'] or before is None or anchors.segment_scopes.get(segment) != before:
        return None
    clock = clocks.get(segment)
    if clock is None or segment not in anchors.complete_segments:
        return None
    at, after = returned['trace_offset'], returned.get('next_range_offset')
    index = bisect_left(clock.offsets, at)
    if tuple(clock.offsets[index:index + 2]) != (at, after):
        return None
    elapsed = clock.endpoints(at, after, anchors.bounds[segment], monotonic=True)
    if elapsed is None:
        return None
    finished = elapsed[0]
    starts, stops = anchors.logical_runs[scope, owner]
    current = bisect_right(starts, entered) - 1
    following = current + 1
    if (current < 0 or following >= len(starts) or not entered <= anchors.stop <= stops[current] < starts[following]
            or not starts[following] <= finished <= stops[following]):
        return None
    info, payload = next(item for i, item in enumerate(document.pft()) if i == segment)
    flow = stock_mapped_import_flows(stock, decoder, info, document.read(payload), (at, after), None)
    if flow is None or len(flow) != 1 or flow[0][1] != 'return' or flow[0][3] != entry['return_address']:
        return None
    return finished


def stock_logical_nested_prefix(document, stock, anchors, clocks, scope, owner, run_stop, entry, returns, events, parents,
                                raw, decoder, trace_info):
    call = entry['call_id']
    returned = returns.get(call)
    if not stock_logical_pair(owner, entry, returned) or stock_logical_named_edge(stock, entry) != stock.selected:
        raise ValueError('Stock logical nested range requires a captured direct parent entry and return')
    first, last = anchors.start, anchors.stop
    segment = entry['segment']
    pid, tid, core = owner
    physical = pid << 32 | tid
    end = stock_range_event_tick(anchors, clocks, (physical, core), returned)
    starts, stops = anchors.logical_runs[scope, physical]
    if end is None or end <= last:
        raise ValueError('Stock logical nested range requires an observed parent return after the cutoff')
    run = bisect_right(starts, end) - 1
    if run < 0 or end > stops[run]:
        raise ValueError('Stock logical nested range parent return is outside its recorded logical runs')
    # The return may be in a later activation. Only the prefix in the
    # selected run can contribute activity to this range.
    clock, bounds = clocks[segment], anchors.bounds[segment]
    begin = entry['trace_offset']
    pos = bisect_left(clock.offsets, begin)
    after = next((i for i in range(pos + 1, len(clock.ticks)) if clock.ticks[i] > last), None)
    if (after is None or max(islice(clock.ticks, pos), default=-1) >= first
            or min(islice(clock.ticks, after, None), default=last + 1) <= last
            or clock.ticks[after] > run_stop
            or clock.endpoints(begin, clock.offsets[after], bounds, monotonic=True) is None):
        raise ValueError('Stock logical nested range requires an unambiguous clock across the cutoff')
    selected = [event for event in events if begin <= event['trace_offset'] < clock.offsets[after]]
    expected, children, spans = [entry], [], {call: (first, end)}
    previous = first
    for event in selected:
        if event['kind'] != 'call' or event is entry or event['parent_call_id'] != call:
            continue
        child = event['call_id']
        reply = returns.get(child)
        named = stock_logical_named_edge(stock, event)
        span = stock_logical_leaf_span(clock, bounds, owner, event, reply)
        import_children, internal_events = [], []
        if (named is None or span is None or child in parents or reply['segment'] != segment
                or not previous < span[0] < span[1] <= min(end, run_stop) or span[0] > last):
            named = stock_open_import_edge(stock, event)
            offset = event['trace_offset']
            if (named is None or not 0 <= offset < len(raw)
                    or raw[offset] & 0x83 != 0x80
                    or not stock_logical_pair(owner, event, reply)):
                raise ValueError('Stock logical nested range needs direct, completed child leaves or an open import')
            start = stock_range_event_tick(anchors, clocks, (physical, core), event)
            finish = stock_range_event_tick(anchors, clocks, (physical, core), reply)
            if start is None or finish is None or not previous < start <= last < finish <= end:
                raise ValueError('Stock logical nested range requires a proved open import')
            # The actual return must belong to the same recorded logical scope.
            run = bisect_right(starts, finish) - 1
            if run < 0 or finish > stops[run]:
                raise ValueError('Stock logical nested range import returns outside its recorded scope')
            span = start, finish
            tail_start = bisect_right(clock.offsets, offset)
            if tail_start < after:
                continuation = tuple(clock.offsets[tail_start:after + 1])
                if not stock_import_tail(stock, decoder, trace_info, raw, named, event, continuation[0]):
                    raise ValueError('Stock logical nested range has an unproved open import continuation')
                if len(continuation) > 2:
                    internal_events = [item for item in selected if item['trace_offset'] > offset]
                    flows = stock_mapped_import_flows(stock, decoder, trace_info, raw, continuation, named[1])

                    def later_return(call_event, return_event, entered):
                        return stock_next_logical_return(document, decoder, stock, anchors, clocks, scope, physical,
                                                         call_event, return_event, entered)

                    proved = None if flows is None else stock_mapped_import_children(
                        stock, owner, clock, bounds, continuation, flows, internal_events, returns, event, span,
                        later_return=later_return)
                    if proved is None:
                        raise ValueError('Stock logical nested range has an unproved open import continuation')
                    import_children, import_spans = proved
                    spans.update(import_spans)
        spans[child] = span
        previous = span[1]
        children.append(dict(call_id=child, address=named[1], name=named[2], children=import_children))
        expected.append(event)
        expected.extend(internal_events)
        if span[1] <= last:
            expected.append(reply)
    if selected != expected:
        raise ValueError('Stock logical nested range has an unsupported event in the selected call prefix')
    return spans, children


def stock_selected_pft_records(document, tables, history, decoder, trees, window, pid, tid, syscall_intervals, *,
                               include_threads=(), exclude_threads=(), interrupt_pa_ticks=None):
    """Rebuild the stock hierarchy through a witnessed right cutoff."""
    from cpu_timeline import read_stock_chart_clocks, stock_chart_nodes

    filters, visible_thread = function_thread_filter(tables, pid, tid, include_threads, exclude_threads)
    if filters:
        roots = [row for row in trees if visible_thread(dict(ProcessId=row['pid'], ThreadId=row['tid']))]
    else:
        roots = [row for row in trees if row['tid'] == tid and (pid is None or row['pid'] == pid)]
    targets = {row['call_id'] for root in roots for row in stock_chart_nodes(root)}
    discontinuities = defaultdict(list)
    with history.open() as stream:
        next(stream)
        events = defaultdict(dict)
        for event in map(json.loads, stream):
            if event['kind'] in ('boundary', 'fiber_switch') and 'segment' in event:
                discontinuities[event['segment']].append(event['trace_offset'])
            elif event.get('call_id') in targets and event['kind'] in ('call', 'return'):
                events[event['call_id']][event['kind']] = event
    anchors = PftWindow(document, tables, window)
    clocks = read_stock_chart_clocks(document, decoder.resolve())

    def records_for(slices):
        counters = (stock_range_counters(slices, anchors.stop, syscall_intervals, interrupt_pa_ticks)
                    if interrupt_pa_ticks is not None else None)
        return stock_clipped_subtrees_records(tables, slices, anchors.stop, counters=counters)

    candidates = []
    for tree in roots:
        call = tree['call_id']
        entry = events[call].get('call')
        if entry is None or entry['segment'] not in anchors.complete_segments:
            continue
        segment = entry['segment']
        clock = clocks.get(segment)
        if clock is None:
            continue
        bounds = anchors.bounds[segment]
        offset = entry['trace_offset']
        pos = bisect_left(clock.offsets, offset)
        if (pos >= len(clock.offsets) or clock.offsets[pos] != offset
                or not bounds[0] <= anchors.start <= clock.ticks[pos] < anchors.stop
                or max(islice(clock.ticks, pos), default=-1) >= anchors.start):
            continue
        # A quiet gap before the first entry is eligible only when the prior
        # flow item witnesses the same physical slice without a reset or switch.
        if (anchors.start < clock.ticks[pos]
                and (not pos or clock.ticks[pos - 1] < bounds[0]
                     or any(clock.offsets[pos - 1] < at <= offset for at in discontinuities[segment]))):
            continue
        proven = stock_subtree_intervals(tree, events, clocks, anchors, tables, syscall_intervals)
        if proven is None:
            continue
        spans, runs, active_runs, handlers = proven
        outer_return = spans[call][1]
        following = None
        if anchors.stop >= outer_return:
            if len(runs) == 1:
                continue
            returned = events[call]['return']
            if anchors.stop > outer_return and not stock_physical_return_gap(
                    document, tables, history, decoder, returned, anchors, clocks.get(returned['segment']),
                    outer_return):
                following = stock_physical_following_call(document, tables, history, decoder, returned, anchors,
                                                         clocks.get(returned['segment']), outer_return)
                if following is None:
                    chain = stock_repeated_physical_ranges(document, tables, history, decoder, roots, events, anchors,
                                                           clocks, syscall_intervals, tree, proven)
                    if chain is not None:
                        candidates.append(chain)
                    continue
        selected_runs = stock_selected_scheduler_runs(spans, runs, handlers, anchors.stop)
        if selected_runs is None:
            continue
        if following is not None:
            caller, callee, child_id, entered, trap, resumed, finished, next_call = following
            if child_id in spans:
                continue
            # The stock return creates the caller frame. A following link
            # makes it the common parent of the completed and open subtrees.
            caller_id = ('stock_caller', call)
            child = stock_following_frame(child_id, callee, trap)
            spans.update({caller_id: (spans[call][0], None), child_id: (entered, finished)})
            tree = dict(call_id=caller_id, address=caller[1], name=caller[2], pid=tree['pid'], tid=tree['tid'],
                        children=[tree, child], stock_witnessed_syscall_starts=(),
                        stock_following_call=dict(address=callee[1], name=callee[2], caller=caller[1],
                                                  entry_tick=entered - anchors.base))
            if next_call is not None:
                entry, target, lifetime = next_call
                identity = entry['call_id']
                if identity in spans:
                    continue
                spans[identity] = lifetime
                tree['children'].append(stock_following_frame(identity, target))
                tree['stock_next_call'] = dict(address=target[1], name=target[2],
                                               entry_tick=lifetime[0] - anchors.base)
            if resumed is not None:
                handlers = [*handlers, (trap, resumed)]
                active_runs = stock_active_scheduler_runs(runs, handlers)
            elif anchors.stop == trap:
                handlers = [*handlers, (trap, None)]
        candidates.append((tree, spans, selected_runs, active_runs, handlers))
    if filters:
        owners = stock_range_segments(document, anchors, visible_thread)
        by_owner = defaultdict(list)
        for candidate in candidates:
            tree = candidate[0]
            by_owner[tree['pid'], tree['tid']].append(candidate)
        problem = ('Stock function range needs one witnessed clipped subtree for each overlapping '
                   'visible physical thread')
        if not owners or by_owner.keys() - owners.keys() or any(len(rows) != 1 for rows in by_owner.values()):
            raise ValueError(problem)
        selected, details = [], []
        for owner, segments in sorted(owners.items()):
            rows = by_owner.get(owner)
            if not rows:
                scoped = [tree for tree in roots if (tree['pid'], tree['tid']) == owner]
                rows = stock_physical_subtree_ranges(document, tables, history, decoder, scoped, events, anchors,
                                                     clocks, segments)
            if not rows:
                raise ValueError(problem)
            selected.extend(rows)
            tree, spans, runs, _, handlers = rows[0]
            details.append(dict(pid=owner[0], tid=owner[1], **stock_range_details(anchors, tree, spans, runs, handlers)))
        slices = [(tree, spans, active_runs) for tree, spans, _, active_runs, _ in selected]
        return records_for(slices), dict(stock_thread_ranges=details)
    if not candidates:
        owners = stock_range_segments(document, anchors, lambda row: row['ThreadId'] == tid and (
            pid is None or row['ProcessId'] == pid))
        if len(owners) == 1:
            rows = stock_physical_subtree_ranges(document, tables, history, decoder, roots, events, anchors, clocks,
                                                 next(iter(owners.values())))
            if rows:
                slices = [(tree, spans, active) for tree, spans, _, active, _ in rows]
                tree, spans, runs, _, handlers = rows[0]
                return (records_for(slices),
                        stock_range_details(anchors, tree, spans, runs, handlers))
    if len(candidates) != 1:
        raise ValueError('Stock function range needs a uniquely witnessed first entry in one clean captured '
                         'subtree and an unambiguous right boundary inside that subtree')
    selected, spans, runs, active_runs, handlers = candidates[0]
    return (records_for([(selected, spans, active_runs)]),
            stock_range_details(anchors, selected, spans, runs, handlers))


def stock_selected_scheduler_runs(spans, runs, handlers, stop):
    edges = [*spans.values(), *handlers]
    selected = [run for run in runs if run[0] <= stop]
    if not selected or sum(stop in edge for edge in edges) > 1:
        return None
    last_start, last_stop, _ = selected[-1]
    # A selected event establishes the stock cursor in the last run. An
    # outstanding syscall can carry the cursor through a run without one.
    pending = any(trap <= last_start <= stop < resume for trap, resume in handlers)
    if len(runs) > 1 and not pending and not any(
            last_start <= at <= min(last_stop, stop) for edge in edges for at in edge):
        return None
    return selected


def stock_active_scheduler_runs(runs, handlers):
    active = [(a, b) for a, b, _ in runs]
    for trap, resume in handlers:
        active = [(left, right) for a, b in active for left, right in ((a, min(b, trap)), (max(a, resume), b))
                  if left < right]
    return active


def stock_following_frame(call_id, symbol, trap=None):
    """Record the event-free prefix and any witnessed SVC of a following call."""
    return dict(call_id=call_id, address=symbol[1], name=symbol[2], children=[],
                stock_witnessed_syscall_starts=() if trap is None else (trap,))


def stock_repeated_physical_ranges(document, tables, history, decoder, roots, events, anchors, clocks,
                                   syscall_intervals, first, proof):
    """Compose witnessed repeated subtrees and their real intervening caller flow."""
    from copy import copy

    pid, tid = first['pid'], first['tid']
    owner = pid << 32 | tid
    first_spans, first_runs, _, first_handlers = proof
    start, previous_return = first_spans[first['call_id']]
    if any(row['ProcessThreadId'] == owner and row['Start'] + anchors.base <= anchors.stop
           and start < row['Stop'] + anchors.base
           for key in ('FiberBar', 'UltBar') for row in tables.get(key, ())):
        return None
    next_roots = []
    for root in roots:
        if root['call_id'] == first['call_id'] or (root['pid'], root['tid'], root['address']) != (
                pid, tid, first['address']):
            continue
        entry = events[root['call_id']].get('call')
        if entry is None or type(entry.get('core')) is not int:
            continue
        tick = stock_range_event_tick(anchors, clocks, (owner, entry['core']), entry)
        if tick is not None and previous_return < tick <= anchors.stop:
            next_roots.append((tick, root, entry))
    if not next_roots:
        return None
    spans, runs, handlers = dict(first_spans), set(first_runs), list(first_handlers)
    children = [first]
    previous = first
    parent = None
    details = {}
    entry_ticks = []
    for tick, root, entry in sorted(next_roots, key=lambda item: item[0]):
        if tick <= previous_return:
            return None
        returned = events[previous['call_id']]['return']
        cut = copy(anchors)
        cut.stop = tick
        bridge = stock_physical_following_call(document, tables, history, decoder, returned, cut,
                                              clocks.get(returned['segment']), previous_return)
        if bridge is None:
            return None
        caller, callee, bridge_id, entered, trap, resumed, finished, next_call = bridge
        if (resumed is None or finished is None or next_call is None or next_call[0] != entry
                or bridge_id in spans or (parent is not None and parent != caller)):
            return None
        following = stock_subtree_intervals(root, events, clocks, anchors, tables, syscall_intervals)
        if following is None:
            return None
        body, body_runs, _, body_handlers = following
        body_entry, body_return = body[root['call_id']]
        if body_entry != tick or spans.keys() & body.keys() or bridge_id in body:
            return None
        # The complete bridge and next entry both belong to the same
        # uniquely observed native slice that contains the earlier return.
        if entry['segment'] != returned['segment'] or body_runs[0] not in runs:
            return None
        if parent is None:
            parent = caller
            details = dict(stock_following_call=dict(address=callee[1], name=callee[2], caller=caller[1],
                                                     entry_tick=entered - anchors.base),
                           stock_next_call=dict(address=root['address'], name=root['name'],
                                                entry_tick=tick - anchors.base))
        children.extend((stock_following_frame(bridge_id, callee, trap), root))
        spans[bridge_id] = (entered, finished)
        spans.update(body)
        runs.update(body_runs)
        handlers.extend(((trap, resumed), *body_handlers))
        entry_ticks.append(tick - anchors.base)
        previous, previous_return = root, body_return
    ordered_runs = sorted(runs)
    recorded = sorted((row['Start'] + anchors.base, row['Stop'] + anchors.base, row['CpuCoreId'])
                      for row in tables.get('ThreadBar', ()) if row['ProcessThreadId'] == owner
                      and row['Start'] + anchors.base < previous_return and start < row['Stop'] + anchors.base)
    if ordered_runs != recorded or any(a[1] >= b[0] for a, b in zip(ordered_runs, ordered_runs[1:])):
        return None
    ordered_handlers = sorted((trap, resume) for trap, resume in handlers)
    if any(a[1] > b[0] for a, b in zip(ordered_handlers, ordered_handlers[1:])):
        return None
    selected = stock_selected_scheduler_runs(spans, ordered_runs, ordered_handlers, anchors.stop)
    if selected is None:
        return None
    pending_tail = []
    if anchors.stop > previous_return:
        returned = events[previous['call_id']]['return']
        final_clock = clocks.get(returned['segment'])
        if not stock_physical_return_gap(document, tables, history, decoder, returned, anchors, final_clock,
                                         previous_return):
            tail = stock_physical_following_call(document, tables, history, decoder, returned, anchors,
                                                final_clock, previous_return)
            if tail is None:
                return None
            caller, callee, bridge_id, entered, trap, resumed, finished, next_call = tail
            if caller != parent or bridge_id in spans:
                return None
            children.append(stock_following_frame(bridge_id, callee, trap))
            spans[bridge_id] = (entered, finished)
            if resumed is not None:
                ordered_handlers.append((trap, resumed))
            elif trap == anchors.stop:
                pending_tail.append((trap, None))
            if next_call is not None:
                entry, target, lifetime = next_call
                call = entry['call_id']
                if call in spans:
                    return None
                spans[call] = lifetime
                children.append(stock_following_frame(call, target))
    identity = ('stock_caller', first['call_id'])
    spans[identity] = (start, None)
    tree = dict(call_id=identity, address=parent[1], name=parent[2], pid=pid, tid=tid, children=children,
                stock_witnessed_syscall_starts=(), stock_repeated_entry_ticks=entry_ticks, **details)
    return (tree, spans, selected, stock_active_scheduler_runs(ordered_runs, ordered_handlers),
            [*ordered_handlers, *pending_tail])


def stock_range_segments(document, anchors, visible_thread, *, include_edges=False):
    owners = defaultdict(list)
    # A logical leaf selection admits one event, including at its edges.
    start, stop = anchors.start - int(include_edges), anchors.stop + int(include_edges)
    for segment, (info, _) in enumerate(document.pft()):
        pid, tid = info['pid'], info['tid']
        if not visible_thread(dict(ProcessId=pid, ThreadId=tid)):
            continue
        bounds = anchors.bounds.get(segment)
        if info['timebase_words'][0] >= stop or (bounds is not None and bounds[1] <= start):
            continue
        if segment not in anchors.complete_segments:
            raise ValueError('Stock function range requires complete overlapping visible PFT slices')
        owners[pid, tid].append(segment)
    return owners


def stock_range_details(anchors, selected, spans, runs, handlers):
    first_entry = spans[selected['call_id']][0]
    details = dict(stock_first_entry_tick=first_entry - anchors.base)
    for key in ('stock_following_call', 'stock_next_call', 'stock_repeated_entry_ticks'):
        if key in selected:
            details[key] = selected[key]
    if len(runs) > 1:
        details['stock_scheduler_slices'] = [(max(a, first_entry) - anchors.base, min(b, anchors.stop) - anchors.base)
                                             for a, b, _ in runs]
        cores = [core for _, _, core in runs]
        if len(set(cores)) > 1:
            details['stock_scheduler_cores'] = cores
    clipped = [(trap - anchors.base, (min(resume, anchors.stop) if resume is not None else anchors.stop) - anchors.base)
               for trap, resume in handlers if trap <= anchors.stop]
    if clipped:
        if len(handlers) == 1:
            details['stock_syscall_exclusion'] = clipped[0]
        else:
            details['stock_syscall_exclusions'] = clipped
        details['stock_syscall_pending_at_stop'] = any(
            trap <= anchors.stop and (resume is None or anchors.stop < resume) for trap, resume in handlers)
    return details


def stock_physical_gap_target(stock, blob, image, site, start, size, width, taken):
    """Decode proven event-free flow between calls in the same captured caller."""
    if stock.instruction_mode(image, start, size, CODE_THUMB):
        first, = unpack_from('<H', blob)
        word = first if width == 2 else first << 16 | unpack_from('<H', blob, 2)[0]
        if width == 4 and word & 0xfffffff0 == 0xf3bf8f60:
            return site + width if taken else None
        return stock_thumb_atom_target(word, site, width, taken)
    if width != 4 or not stock.instruction_mode(image, start, size, CODE_ARM):
        return None
    word, = unpack_from('<I', blob)
    if word & 0xfffffff0 == 0xf57ff060:
        return site + width if taken else None
    if word & 0x0f000000 != 0x0a000000 or word >> 28 == 15:
        return None
    if not taken:
        return site + width if word >> 28 != 14 else None
    displacement = (word & 0xffffff) - (0x1000000 if word & 0x800000 else 0)
    return site + 8 + 4 * displacement


def stock_verify_physical_subtree_flows(document, decoder, segment, address, edges, offsets, *, syscall=None):
    from pft import ARM_RETURN, ASYNC, BRANCH_LINK, SYSCALL_EXCEPTIONS, TRACE_EXCEPTION
    from pft import VITA_ETMCCER, VITA_ETMIDR, decode_packets
    from pft_stock_callgraph import StockCallgraph

    try:
        stock = StockCallgraph(document, hex(address))
    except ValueError:
        return False
    info, member = next(item for i, item in enumerate(document.pft()) if i == segment)
    raw = document.read(member)
    following = {at: offsets[bisect_left(offsets, at) + 1] for at in edges}
    needed = edges.keys() | following.values()
    last = max(needed)
    native_syscall = []
    if syscall is not None:
        waypoint, trap, target = syscall
        last = max(last, trap)
        if last >= len(raw) or raw[waypoint] != 0x72 or not raw[trap] & 1:
            return False
    if last >= len(raw):
        return False
    rows = {}

    def receive(kind, fields):
        at = fields[0]
        if at > last:
            return False
        if at in needed and kind != 'timestamp':
            rows[at] = fields if kind == 'range' and at not in rows else None
        if syscall is not None and waypoint <= at <= trap and kind != 'timestamp':
            native_syscall.append((kind, fields))

    with TemporaryDirectory(prefix='occam-physical-subtrees-') as directory:
        command = [str(decoder.resolve()), '-', str(info['source'] + 1), str(info['configuration_words'][0]),
                   str(VITA_ETMIDR), str(VITA_ETMCCER), *stock_runtime_image_arguments(stock, directory)]
        decode_packets(command, receive, (ASYNC, raw), len(ASYNC))
    if rows.keys() != needed or any(row is None for row in rows.values()):
        return False
    if syscall is not None:
        if len(native_syscall) != 2 or native_syscall[0][0] != 'range' or native_syscall[1][0] != 'boundary':
            return False
        body, edge = (values for _, values in native_syscall)
        if (body[:3] != [waypoint, target, target + 8] or body[4] != 0
                or len(edge) != 4 or edge[:3] != [trap, TRACE_EXCEPTION, target + 8] or edge[3] not in SYSCALL_EXCEPTIONS):
            return False
    for at, event in edges.items():
        _, start, stop, _, op, taken, width, _, direct = rows[at]
        site = stop - width
        dest = rows[following[at]][1]
        mapped = stock.mapping(start, stop - start)
        if mapped is None or width not in (2, 4) or site < start or stock.mapping(dest, 2) is None:
            return False
        image, position = mapped
        blob = stock.images[image][0][position + site - start:position + stop - start]
        if event is None:
            if (op != 0 or raw[at] & 0x81 != 0x80 or bool(taken) != (raw[at] & 2 == 0)
                    or stock_physical_gap_target(stock, blob, image, site, start, stop - start, width, taken) != dest):
                return False
        elif event['next_range_offset'] != following[at] or event['target'] != dest or not taken:
            return False
        elif event['kind'] == 'call':
            if op != BRANCH_LINK or direct != dest or site != event['call_site'] or raw[at] & 0x83 != 0x80:
                return False
        elif op != ARM_RETURN or not (raw[at] & 1):
            return False
        elif stock.instruction_mode(image, start, stop - start, CODE_ARM):
            word = int.from_bytes(blob, 'little')
            pop = word & 0x0fffe000 == 0x08bd8000 and word & 0x1fff
            if width != 4 or word >> 28 == 15 or (word & 0x0fffffff != 0x012fff1e and not pop):
                return False
        else:
            word = int.from_bytes(blob[:2], 'little')
            if width == 4:
                word = word << 16 | int.from_bytes(blob[2:], 'little')
            if not stock.instruction_mode(image, start, stop - start, CODE_THUMB) or not stock_thumb_return(word, width):
                return False
    return True


def stock_physical_return_window(tables, returned, anchors, clock, return_tick):
    """Bracket the selected caller tail inside one recorded physical run."""
    segment = returned['segment']
    bounds = anchors.bounds.get(segment)
    if clock is None or bounds is None or not bounds[0] <= return_tick < anchors.stop <= bounds[1]:
        return None
    owner = returned['pid'] << 32 | returned['tid']
    if any(row['ProcessThreadId'] == owner and row['Start'] + anchors.base <= anchors.stop
           and return_tick < row['Stop'] + anchors.base
           for key in ('FiberBar', 'UltBar') for row in tables.get(key, ())):
        return None
    offsets = clock.offsets
    at = returned['trace_offset']
    first = bisect_left(offsets, at)
    if first == len(offsets) or offsets[first] != at or clock.ticks[first] != return_tick:
        return None
    after = next((i for i in range(first + 1, len(offsets)) if clock.ticks[i] > anchors.stop), None)
    if (after is None or min(islice(clock.ticks, after, None)) <= anchors.stop
            or clock.endpoints(at, offsets[after], bounds, monotonic=True) is None):
        return None
    return first, after


def stock_physical_return_gap(document, tables, history, decoder, returned, anchors, clock, return_tick):
    """Validate ordinary caller flow after a completed multi-slice subtree."""
    selected = stock_physical_return_window(tables, returned, anchors, clock, return_tick)
    if selected is None:
        return False
    first, after = selected
    segment, at = returned['segment'], returned['trace_offset']
    offsets = clock.offsets
    before = offsets[after]
    with history.open() as stream:
        for line in stream:
            e = json.loads(line)
            if segment in (e.get('segment'), e.get('source_segment')) and at < e['trace_offset'] < before:
                return False
    edges = dict.fromkeys(islice(offsets, first + 1, after))
    edges[at] = returned
    return stock_verify_physical_subtree_flows(document, decoder, segment, returned['function'], edges, offsets)


def stock_physical_following_call(document, tables, history, decoder, returned, anchors, clock, return_tick):
    """Match the next named sibling through its archived syscall entry."""
    from pft import TRACE_EXCEPTION
    from pft_stock_callgraph import StockCallgraph

    selected = stock_physical_return_window(tables, returned, anchors, clock, return_tick)
    if selected is None:
        return None
    first, after = selected
    segment, at = returned['segment'], returned['trace_offset']
    offsets, ticks = clock.offsets, clock.ticks
    with history.open() as stream:
        events = [event for line in stream if (event := json.loads(line)).get('segment') == segment
                  and at < event['trace_offset'] <= offsets[after]]
    if len(events) < 2:
        return None
    call, trap = events[:2]
    fields = ('pid', 'tid', 'core', 'segment')
    if (call['kind'] != 'call' or trap['kind'] != 'boundary' or trap['code'] != TRACE_EXCEPTION
            or call['parent_call_id'] is not None
            or any(tuple(event.get(field) for field in fields) != tuple(returned[field] for field in fields)
                   or any(event.get(field) is not None for field in ('fiber_id', 'ult_id', 'fiber_context_unknown',
                                                                     'source_segment'))
                   for event in (call, trap))):
        return None
    position = bisect_left(offsets, call['trace_offset'])
    if (not first < position < after or offsets[position] != call['trace_offset']
            or offsets[position + 1] != trap['trace_offset'] or ticks[position] > anchors.stop):
        return None
    trap_tick = ticks[position + 1]
    if anchors.stop <= trap_tick and any(event['trace_offset'] != offsets[after] for event in events[2:]):
        return None
    waypoint = call.get('next_range_offset')
    if type(waypoint) is not int or not offsets[position] < waypoint < offsets[position + 1]:
        return None
    try:
        stock = StockCallgraph(document, hex(returned['function']))
    except ValueError:
        return None
    callee = stock_open_import_edge(stock, call)
    target = call['target']
    caller_pc = returned['target']
    callers = stock.names(caller_pc, caller_pc + 2)
    if (callee is None or stock_loaded_import(stock, callee[0], target) != ('syscall', target + 8)
            or trap.get('resume_pc') != target + 8 or len(callers) != 1
            or callers != stock.names(call['call_site'], call['return_address'])):
        return None
    caller, = callers
    if not caller[1] <= call['call_site'] < call['return_address'] <= caller[1] + caller[3]:
        return None
    edges = dict.fromkeys(islice(offsets, first + 1, position))
    edges.update({at: returned, call['trace_offset']: call})
    landmarks = [*offsets[:position + 1], waypoint, *offsets[position + 1:]]
    if not stock_verify_physical_subtree_flows(document, decoder, segment, returned['function'], edges, landmarks,
                                              syscall=(waypoint, trap['trace_offset'], target)):
        return None
    resumed, finished, next_call = None, None, None
    if anchors.stop > trap_tick:
        endpoints = stock_physical_following_return(document, stock, history, decoder, call, trap, anchors, clock)
        if endpoints is None:
            return None
        resumed, finished, returned_call = endpoints
        if anchors.stop > finished and not stock_physical_return_gap(
                document, tables, history, decoder, returned_call, anchors, clock, finished):
            next_call = stock_physical_next_call(document, stock, tables, history, decoder, returned_call,
                                                 anchors, clock, finished, caller)
            if next_call is None:
                return None
    return caller, callee, call['call_id'], ticks[position], trap_tick, resumed, finished, next_call


def stock_physical_following_return(document, stock, history, decoder, call, trap, anchors, clock):
    """Keep a following syscall opaque until its actual mapped resume and return."""
    from pft import ASYNC, TRACE_ADDR_NACC, VITA_ETMCCER, VITA_ETMIDR, decode_packets

    segment, svc = call['segment'], trap['trace_offset']
    fields = ('pid', 'tid', 'core', 'segment')
    owner = tuple(call[k] for k in fields)
    unavailable_offsets = []
    with history.open() as stream:
        for line in stream:
            event = json.loads(line)
            if segment not in (event.get('segment'), event.get('source_segment')) or event['trace_offset'] <= svc:
                continue
            if (tuple(event.get(k) for k in fields) != owner
                    or any(event.get(k) is not None for k in ('ult_id', 'fiber_id', 'fiber_context_unknown',
                                                             'source_segment'))):
                return None
            if event['kind'] == 'boundary' and event['code'] == TRACE_ADDR_NACC:
                unavailable_offsets.append(event['trace_offset'])
                continue
            if (event['kind'] != 'return' or event['call_id'] != call['call_id'] or event['function'] != call['target']
                    or event['target'] != call['return_address'] or event.get('exclusive_syscalls') != 1
                    or event.get('exclusive_interrupts') or event.get('cycle_source') != 'ptm_exception_boundaries'):
                return None
            returned = event
            break
        else:
            return None
    offsets, ticks = clock.offsets, clock.ticks
    start, end = (bisect_left(offsets, at) for at in (svc, returned['trace_offset']))
    if (not start + 2 < end < len(offsets) - 1 or offsets[end] != returned['trace_offset']
            or not ticks[start] < ticks[end - 1] < ticks[end]
            or clock.endpoints(svc, offsets[end + 1], anchors.bounds[segment], monotonic=True) is None):
        return None
    unknown = tuple(offsets[start + 1:end])
    if not unavailable_offsets or unavailable_offsets[0] != unknown[0] or unavailable_offsets[-1] >= unknown[-1]:
        return None
    info, payload = next(r for i, r in enumerate(document.pft()) if i == segment)
    raw = document.read(payload)
    if offsets[end + 1] >= len(raw):
        return None
    unavailable = {}

    def observe(kind, values):
        at = values[0]
        if at >= offsets[end]:
            return False
        if svc < at and kind != 'timestamp':
            if kind == 'boundary' and len(values) == 3 and values[1] == TRACE_ADDR_NACC and at not in unavailable:
                unavailable[at] = values[2]
            else:
                unavailable[at] = 0

    with TemporaryDirectory(prefix='occam-opaque-syscall-') as directory:
        command = [str(decoder.resolve()), '-', str(info['source'] + 1), str(info['configuration_words'][0]),
                   str(VITA_ETMIDR), str(VITA_ETMCCER), *stock_runtime_image_arguments(stock, directory)]
        decode_packets(command, observe, (ASYNC, raw), len(ASYNC))
    if tuple(unavailable) != tuple(unavailable_offsets) or not all(unavailable.values()):
        return None
    if not stock_pending_syscall_packets(stock, decoder, info, raw, svc, unknown, unavailable,
                                         call['target'] + 8, terminal_resume=True):
        return None
    if not stock_verify_physical_subtree_flows(document, decoder, segment, call['target'],
                                               {offsets[end]: returned}, offsets):
        return None
    return ticks[end - 1], ticks[end], returned


def stock_physical_next_call(document, stock, tables, history, decoder, returned, anchors, clock, return_tick, caller):
    """Include the following direct entry and, when proved, its leaf body."""
    window = stock_physical_return_window(tables, returned, anchors, clock, return_tick)
    if window is None:
        return None
    first, after = window
    offsets, ticks = clock.offsets, clock.ticks
    segment, at = returned['segment'], returned['trace_offset']
    with history.open() as stream:
        reached = (e for line in stream if segment in (
            (e := json.loads(line)).get('segment'), e.get('source_segment'))
                   and at < e['trace_offset'])
        entry = next(reached, None)
        if entry is None or entry['kind'] != 'call':
            return None
        position = bisect_left(offsets, entry['trace_offset'])
        if not first < position < after or offsets[position] != entry['trace_offset']:
            return None
        entered = ticks[position]
        if ticks[position - 1] >= entered:
            return None
        if entered == anchors.stop:
            if position != after - 1 or any(event['trace_offset'] <= offsets[position] for event in reached):
                return None
            leaf_return = None
        else:
            leaf_return = next((event for event in reached if event.get('call_id') == entry['call_id']
                                and event['kind'] in ('return', 'incomplete_call')), None)
            if leaf_return is None or leaf_return['kind'] != 'return':
                return None
    fields = ('pid', 'tid', 'core', 'segment')
    if (entry['parent_call_id'] is not None
            or tuple(entry.get(field) for field in fields) != tuple(returned[field] for field in fields)
            or any(entry.get(field) is not None for field in (
                'ult_id', 'fiber_id', 'fiber_context_unknown', 'source_segment', 'unmapped_entry_offset'))):
        return None
    site, address = entry['call_site'], entry['target']
    if (entry['return_address'] != site + 4 or not caller[1] <= site < site + 4 <= caller[1] + caller[3]
            or stock.names(site, site + 4) != {caller}
            or stock.names(returned['target'], returned['target'] + 2) != {caller}):
        return None
    targets = stock.names(address, address + 2)
    if len(targets) != 1:
        return None
    target, = targets
    if target[1] != address or target[3] <= 0:
        return None
    successor = entry.get('next_range_offset')
    if type(successor) is not int or not offsets[position] < successor <= offsets[position + 1]:
        return None
    edges = dict.fromkeys(islice(offsets, first + 1, position))
    edges.update({at: returned, offsets[position]: entry})
    landmarks = [*offsets[:position + 1], successor]
    if not stock_verify_physical_subtree_flows(document, decoder, segment, returned['function'], edges, landmarks):
        return None
    if leaf_return is None:
        return entry, target, (entered, None)
    lifetime = stock_completed_following_leaf(document, tables, decoder, anchors, clock, entry, leaf_return)
    if lifetime is not None:
        return entry, target, lifetime
    return None


def stock_completed_following_leaf(document, tables, decoder, anchors, clock, entry, returned):
    """Replay just the following native leaf and match its observed return."""
    from io import StringIO

    from pft import ASYNC, VITA_ETMCCER, VITA_ETMIDR, Calls, WaypointCycles, decode_packets
    from pft_stock_callgraph import StockCallgraph

    segment = entry['segment']
    identity = ('pid', 'tid', 'core', 'segment', 'context_id')
    if (any(entry.get(key) != returned.get(key) for key in identity)
            or entry['target'] != returned['function'] or entry['return_address'] != returned['target']
            or returned.get('cycle_source') is not None or returned.get('exclusive_cycles') is None
            or returned.get('matched_resume_address') or returned.get('before_interrupt')):
        return None
    start, end = entry['trace_offset'], returned['trace_offset']
    following = returned.get('next_range_offset')
    bounds = anchors.bounds[segment]
    span = clock.endpoints(start, end, bounds, monotonic=True)
    if span is None or not span[0] < anchors.stop <= span[1] or type(following) is not int or end >= following:
        return None
    owner = entry['pid'] << 32 | entry['tid']
    if any(row['ProcessThreadId'] == owner and row['Start'] + anchors.base < span[1]
           and span[0] < row['Stop'] + anchors.base
           for key in ('FiberBar', 'UltBar') for row in tables.get(key, ())):
        return None
    info, payload = next(item for i, item in enumerate(document.pft()) if i == segment)
    raw = document.read(payload)
    if not 0 <= start < end < following < len(raw):
        return None
    catalog = StockCallgraph(document, hex(entry['target']))
    collector = Calls(StringIO(), require_thread=True, calls_only=True, recover_active_cycles=True)
    collector.stock_callgraph, collector.stock_pa_clock = catalog, clock
    collector.thread = entry['pid'], entry['tid']
    collector.segment, collector.core, collector.context = segment, entry['core'], entry.get('context_id')
    collector.schedule_bounds = bounds
    collector.cycle_scope = lambda a, b, thread: thread == collector.thread and bounds[0] <= a <= b <= bounds[1]
    collector.cycle_index = index = WaypointCycles('gray', info['timebase_words'][1])
    command = [str(decoder.resolve()), '-', str(info['source'] + 1), str(info['configuration_words'][0]),
               str(VITA_ETMIDR), str(VITA_ETMCCER)]

    def collect_cycles(kind, values):
        if values[0] > following:
            return False
        index.feed(kind, values)

    decode_packets([command[0], '--cycle-index', *command[1:]], collect_cycles, (ASYNC, raw), len(ASYNC))
    uninterrupted = True

    def observe(kind, values):
        nonlocal uninterrupted
        offset = values[0]
        if offset > following:
            return False
        if offset < start:
            return None
        if kind == 'timestamp':
            _, _, cycles = values
            values = offset, index.stamp_at(offset), cycles, index.rate_change_at(offset)
        elif kind != 'range':
            uninterrupted = False
            return False
        collector.feed(kind, values)

    with TemporaryDirectory(prefix='occam-following-leaf-') as directory:
        decode_packets([*command, *stock_runtime_image_arguments(catalog, directory)], observe, (ASYNC, raw), len(ASYNC))
    roots = catalog.report()['invocations']
    if not uninterrupted or len(catalog.roots) != 1 or len(roots) != 1:
        return None
    frame, = catalog.roots
    leaf, = roots
    if (leaf['children'] or leaf['inclusive_syscalls'] or leaf.get('inclusive_interrupts')
            or leaf['inclusive_pa_ticks'] != span[1] - span[0]
            or any(frame.entry.get(key) != entry[key] for key in ('trace_offset', 'call_site', 'return_address'))
            or any(frame.returned.get(key) != returned[key]
                   for key in ('trace_offset', 'next_range_offset', 'target', 'cycles', 'exclusive_cycles'))):
        return None
    return span


def stock_physical_subtree_ranges(document, tables, history, decoder, roots, events, anchors, clocks, segments):
    """Select complete and clipped named subtrees from one verified physical slice."""
    from cpu_timeline import stock_chart_nodes

    if not roots or len(segments) != 1:
        return None
    segment, = segments
    clock = clocks.get(segment)
    if clock is None:
        return None
    inside = [i for i, tick in enumerate(clock.ticks) if anchors.start <= tick <= anchors.stop]
    if not inside:
        return None
    first, after = inside[0], inside[-1] + 1
    offsets, bounds = clock.offsets, anchors.bounds[segment]
    previous = first - (clock.ticks[first] != anchors.start)
    if (inside != list(range(first, after)) or previous < 0 or after >= len(offsets)
            or not bounds[0] <= anchors.start < anchors.stop <= bounds[1]
            or clock.endpoints(offsets[previous], offsets[after], bounds, monotonic=True) is None):
        return None
    selected, expected, edges, pairs = [], [], {}, []
    for tree in roots:
        call = tree['call_id']
        entry, returned = (events[call].get(kind) for kind in ('call', 'return'))
        if entry is None or entry['segment'] != segment or not offsets[first] <= entry['trace_offset'] < offsets[after]:
            continue
        if (returned is None or returned['segment'] != segment or tree.get('inclusive_interrupts')
                or tree['inclusive_syscalls']):
            return None
        proven = stock_subtree_intervals(tree, events, clocks, anchors, tables, {})
        if proven is None:
            return None
        sequence = []
        for node in stock_chart_nodes(tree):
            enter, leave = (events[node['call_id']][kind] for kind in ('call', 'return'))
            if (node['elided_call_ids'] or enter['target'] != node['address'] or leave['function'] != node['address']
                    or any(event['segment'] != segment or event.get('fiber_context_unknown')
                           or event.get('unmapped_entry_offset') is not None for event in (enter, leave))):
                return None
            sequence.extend((enter, leave))
        pairs.append((entry['trace_offset'], tree, entry, returned, proven, sequence))
    if not pairs:
        return None
    def site(event):
        return (event['pid'], event['tid'], event['core'], event['parent_call_id'],
                event['call_site'], event['return_address'], event['target'])

    witness = site(pairs[0][2])
    next_gap = first
    for at, tree, entry, returned, (spans, runs, active, handlers), sequence in sorted(pairs, key=lambda row: row[0]):
        end = returned['trace_offset']
        start_index, stop_index = bisect_left(offsets, at), bisect_left(offsets, end)
        if site(entry) != witness or not next_gap <= start_index < stop_index < len(offsets) - 1:
            return None
        ordered = sorted(sequence, key=lambda event: event['trace_offset'])
        event_offsets = [event['trace_offset'] for event in ordered]
        if (ordered[0] is not entry or ordered[-1] is not returned
                or len(set(event_offsets)) != len(event_offsets)):
            return None
        edges.update((offsets[i], None) for i in range(next_gap, start_index))
        edges.update(zip(event_offsets, ordered))
        expected.extend(event for event in ordered if event['trace_offset'] < offsets[after])
        next_gap = stop_index + 1
        selected.append((tree, spans, runs, active, handlers))
    edges.update((offsets[i], None) for i in range(next_gap, after))
    with history.open() as stream:
        observed = [event for line in stream if (event := json.loads(line)).get('segment') == segment
                    and offsets[first] <= event['trace_offset'] < offsets[after]]
    if observed != expected or not stock_verify_physical_subtree_flows(
            document, decoder, segment, witness[-1], edges, offsets):
        return None
    return selected


def stock_owned_syscall_intervals(frame, syscall_intervals):
    own = frame['exclusive_syscalls']
    if not own:
        return []
    observed = [tuple(syscall_intervals[str(call)]) for call in (frame['call_id'], *frame['elided_call_ids'])
                if str(call) in syscall_intervals]
    # A completed multi-syscall wrapper can elide enclosing anonymous
    # frames that repeat a child's exact timer. Single waits still need
    # one matched pair.
    pairs = set(observed) if own > 1 else observed
    if frame['children'] or len(pairs) != own:
        return None
    return [list(pair) for pair in sorted(pairs)]


def stock_range_counters(selected, stop, syscall_intervals, interrupt_pa_ticks):
    """Count precisely placed events in fully witnessed selected native subtrees."""
    from cpu_timeline import stock_chart_nodes

    counters = {}
    for tree, spans, _ in selected:
        _, end = spans[tree['call_id']]
        if 'stock_witnessed_syscall_starts' not in tree and (end is None or stop > end):
            return None
        for frame in stock_chart_nodes(tree):
            call = frame['call_id']
            first, last = spans[call]
            witnessed = frame.get('stock_witnessed_syscall_starts')
            if witnessed is not None:
                if any(tick < first or (last is not None and tick > last) for tick in witnessed):
                    return None
                counters[call] = (sum(tick <= stop for tick in witnessed), 0)
                continue
            if last is None or 'exclusive_syscalls' not in frame or 'elided_call_ids' not in frame:
                return None
            syscalls = stock_owned_syscall_intervals(frame, syscall_intervals)
            if syscalls is None or any(not first <= a < b <= last for a, b in syscalls):
                return None
            aliases = (call, *frame['elided_call_ids'])
            observed = [tick for item in aliases for tick in interrupt_pa_ticks.get(str(item), ())]
            own_irqs = (frame.get('inclusive_interrupts', 0)
                        - sum(child.get('inclusive_interrupts', 0) for child in frame['children']))
            if len(observed) != own_irqs or any(not first <= tick <= last for tick in observed):
                return None
            counters[call] = (sum(trap <= stop for trap, _ in syscalls), sum(tick <= stop for tick in observed))
    return counters


def stock_subtree_intervals(tree, events, clocks, anchors, tables, syscall_intervals):
    """Match the full named call tree against stock clocks and complete scheduler runs."""
    from cpu_timeline import stock_chart_nodes, stock_chart_running_spans

    frames = tuple(stock_chart_nodes(tree))
    root = tree['call_id']
    root_entry, root_return = events[root].get('call'), events[root].get('return')
    if root_entry is None or root_return is None:
        return None
    migrated = root_entry['core'] != root_return['core']
    migrating_leaf = migrated and not tree['children'] and tree['exclusive_syscalls'] == tree['inclusive_syscalls'] == 1
    if tree['exclusive_syscalls'] and not migrating_leaf:
        return None
    handlers = {}
    for row in frames:
        spans = stock_owned_syscall_intervals(row, syscall_intervals)
        if spans is None:
            return None
        if spans:
            handlers[row['call_id']] = spans
    ordered_handlers = sorted(interval for intervals in handlers.values() for interval in intervals)
    if len(ordered_handlers) != tree['inclusive_syscalls']:
        return None
    start_slice = root_entry['segment']
    scope = anchors.segment_scopes.get(start_slice)
    if scope is None:
        return None

    def same_scope(segment):
        observed = anchors.segment_scopes.get(segment)
        return observed == scope or (migrated and observed is not None
                                     and (observed[0], observed[2:]) == (scope[0], scope[2:]))

    spans = {}
    for row in frames:
        call = row['call_id']
        pair = events[call]
        entry, returned = pair.get('call'), pair.get('return')
        can_move = migrated and (call == root or call in handlers)
        if (entry is None or returned is None
                or (entry['pid'], entry['tid']) != (returned['pid'], returned['tid'])
                or (entry['core'] != returned['core'] and not can_move)
                or (entry['pid'], entry['tid']) != (tree['pid'], tree['tid'])
                or returned.get('before_interrupt') or returned.get('matched_resume_address')
                or returned['target'] != entry['return_address']
                or any(event.get(key) for event in (entry, returned) for key in ('context_id', 'fiber_id', 'ult_id'))
                or (returned.get('exclusive_syscalls') and call not in handlers)):
            return None
        first, last = entry['segment'], returned['segment']
        if (entry.get('source_segment', first) != first or first not in clocks or last not in clocks
                or not all(same_scope(segment) for segment in (first, last))):
            return None
        source = returned.get('cycle_source')
        incl_syscalls = row.get('inclusive_syscalls', row['exclusive_syscalls'])
        if first == last:
            irq = returned.get('exclusive_interrupts', 0)
            expected = 'ptm_exception_boundaries' if irq or call in handlers else None
            descendant_syscalls = incl_syscalls > row['exclusive_syscalls']
            inherited = descendant_syscalls and source == 'ptm_exception_boundaries'
            nested_irqs = sum(child.get('inclusive_interrupts', 0) for child in row['children'])
            if ((source != expected and not inherited)
                    or (irq and (not handlers or irq + nested_irqs != row.get('inclusive_interrupts')))):
                return None
            span = clocks[first].endpoints(entry['trace_offset'], returned['trace_offset'],
                                           anchors.bounds[first], monotonic=True)
        else:
            if call in handlers:
                sources = ('ptm_scheduled_syscall',)
            elif incl_syscalls:
                sources = ('ptm_scheduled_interrupt', 'ptm_scheduled_syscall')
            else:
                sources = ('ptm_scheduled_interrupt',)
            if source not in sources:
                return None
            offsets = entry['trace_offset'], returned['trace_offset']
            edges = [clocks[segment].endpoints(at, at, anchors.bounds[segment])
                     for segment, at in zip((first, last), offsets)]
            span = (edges[0][0], edges[1][0]) if all(edges) else None
        if span is None or span[0] >= span[1] or any(
                events[child['call_id']].get('call', {}).get('parent_call_id') != row['call_id']
                for child in row['children']):
            return None
        spans[call] = span
    end_slice = root_return['segment']
    if start_slice == end_slice:
        runs = [(*anchors.bounds[start_slice], scope[1])]
    else:
        start, stop = spans[root]
        runs = sorted((*run, anchors.segment_scopes[segment][1]) for segment, run in anchors.bounds.items()
                      if segment in clocks and same_scope(segment) and run[0] < stop and start < run[1])
        owner = scope[0]
        scheduled = sorted((bar['Start'] + anchors.base, bar['Stop'] + anchors.base, bar['CpuCoreId'])
                           for bar in tables.get('ThreadBar', ()) if bar['ProcessThreadId'] == owner
                           and bar['Start'] + anchors.base < stop and start < bar['Stop'] + anchors.base)
        if (len(runs) < 2 or runs[0] != (*anchors.bounds[start_slice], root_entry['core'])
                or runs[-1] != (*anchors.bounds[end_slice], root_return['core'])
                or any(a[1] >= b[0] for a, b in zip(runs, runs[1:]))
                or scheduled != runs):
            return None
    for waiter, intervals in handlers.items():
        begin, end = spans[waiter]
        if any(not begin <= enter < leave <= end for enter, leave in intervals):
            return None
        owner_runs = [run for run in runs if run[0] < end and begin < run[1]]
        pair = events[waiter]
        split = pair['call']['segment'] != pair['return']['segment']
        if (split != (len(owner_runs) > 1) or any(not any(enter <= a[1] < b[0] <= leave
                                                        for enter, leave in intervals)
                                                 for a, b in zip(owner_runs, owner_runs[1:]))):
            return None
    if any(a[1] > b[0] for a, b in zip(ordered_handlers, ordered_handlers[1:])):
        return None
    if any(a[2] != b[2] and not any(trap <= a[1] < b[0] <= resume for trap, resume in ordered_handlers)
           for a, b in zip(runs, runs[1:])):
        return None
    active_runs = stock_active_scheduler_runs(runs, ordered_handlers)
    return (spans, runs, active_runs, ordered_handlers) if stock_chart_running_spans(frames, spans, active_runs) is not None else None


def stock_clipped_subtree_records(tables, tree, spans, stop, *, runs):
    return stock_clipped_subtrees_records(tables, [(tree, spans, runs)], stop)


def stock_clipped_subtrees_records(tables, selected, stop, *, counters=None):
    records, by_key = [], {}

    def node(parent, kind, identity, name, scope_kind, scope_id):
        key = parent, kind, identity
        if key not in by_key:
            by_key[key] = dict(FunctionRecordId=len(records) + 1, ParentFunctionRecordId=parent,
                               ObjectTypeId=kind, ObjectId=identity, ObjectName=name,
                               ScheduledObjectTypeId=scope_kind, ScheduledObjectId=scope_id,
                               InclusiveTime=0, ExclusiveTime=0, InclusiveCallCount=0, ExclusiveCallCount=0)
            records.append(by_key[key])
        return by_key[key]

    root = node(0, 1, 0, 'Processes', 0, 0)

    def emit(frame, parent, spans, runs, scope_type, owner):
        start, end = spans[frame['call_id']]
        if start > stop:
            return 0, 0, 0, 0
        finalized = end is None or end > stop
        end_in_range = stop if finalized else end
        inclusive = sum(max(0, min(b, end_in_range) - max(a, start)) for a, b in runs)
        record = node(parent['FunctionRecordId'], 6, frame['address'], frame['name'], scope_type, owner)
        child_totals = [emit(child, record, spans, runs, scope_type, owner) for child in frame['children']]
        calls = 1 + sum(total[1] for total in child_totals)
        record['InclusiveTime'] += inclusive
        record['ExclusiveTime'] += inclusive - sum(total[0] for total in child_totals)
        record['InclusiveCallCount'] += calls
        record['ExclusiveCallCount'] += 1
        record['StockRangeFinalizedCallCount'] = record.get('StockRangeFinalizedCallCount', 0) + finalized
        syscalls = irqs = 0
        if counters is not None:
            own_syscalls, own_irqs = counters[frame['call_id']]
            syscalls = own_syscalls + sum(total[2] for total in child_totals)
            irqs = own_irqs + sum(total[3] for total in child_totals)
            record['InclusiveSyscallCount'] = record.get('InclusiveSyscallCount', 0) + syscalls
            record['ExclusiveSyscallCount'] = record.get('ExclusiveSyscallCount', 0) + own_syscalls
            record['InclusiveInterruptCount'] = record.get('InclusiveInterruptCount', 0) + irqs
            # Both interrupt columns use the inclusive SDK accessor.
            record['ExclusiveInterruptCount'] = record['InclusiveInterruptCount']
        return inclusive, calls, syscalls, irqs

    for tree, spans, runs in selected:
        pid, tid = tree['pid'], tree['tid']
        scope_type, owner = tree.get('logical_scope', (3, pid << 32 | tid))
        scope_name = {3: 'Thread', 4: 'Fiber', 5: 'Ult'}[scope_type]
        process = next(row for row in tables['Process'] if row['ProcessId'] == pid)
        context = next(row for row in tables[scope_name] if row[f'Process{scope_name}Id'] == owner)
        proc = node(root['FunctionRecordId'], 2, pid, process['ProcessName'], 1, 0)
        scope = node(proc['FunctionRecordId'], scope_type, owner, context[f'{scope_name}Name'], 2, pid)

        inclusive, calls, syscalls, irqs = emit(tree, scope, spans, runs, scope_type, owner)
        for container in (root, proc, scope):
            container['InclusiveTime'] += inclusive
            container['InclusiveCallCount'] += calls
            if counters is not None:
                container['InclusiveSyscallCount'] = container.get('InclusiveSyscallCount', 0) + syscalls
                container['InclusiveInterruptCount'] = container.get('InclusiveInterruptCount', 0) + irqs
    return records


def tree_index(records, key, parent_key):
    by_id = {row[key]: row for row in records}
    if len(records) != len(by_id) or 0 in by_id:
        raise ValueError('Duplicate or reserved hierarchy record identifier')
    children = defaultdict(list)
    for row in records:
        parent = row.get(parent_key, 0)
        if parent and parent not in by_id:
            raise ValueError('Missing parent in saved hierarchy')
        children[parent].append(row[key])
    todo = list(children[0])
    count = 0
    while todo:
        identifier = todo.pop()
        todo.extend(children.get(identifier, ()))
        count += 1
    if count != len(records):
        raise ValueError('Cycle in saved hierarchy')
    return by_id, children


def scoped_records(tables, by_id, children, key, pid, tid, *, visible_thread=None, logical_scopes=()):
    """Select complete saved scopes by owner, and rebuild containing totals."""
    owners = {(row['ObjectTypeId'], row['ObjectId']): row['ProcessId']
              for row in tables.get('ScheduledObject', ())}
    threads = {row['ProcessThreadId']: row for row in tables.get('Thread', ())}
    logical_threads = defaultdict(set)
    if tid is not None:
        for kind, table in ((4, 'Fiber'), (5, 'Ult')):
            for row in tables.get(table + 'Bar', ()):
                owner = kind, row[f'Process{table}Id']
                logical_threads[owner].add(threads.get(row.get('ProcessThreadId'), {}).get('ThreadId'))

    def visible(kind, identity):
        owner = kind, identity
        if owner not in owners:
            raise ValueError('Saved hierarchy scope is missing its scheduled-object identity')
        if pid is not None and owners[owner] != pid:
            return False
        if visible_thread is not None:
            if kind != 3:
                if (kind, identity) in logical_scopes:
                    return True
                raise ValueError('Filtered function hierarchy requires physical thread scopes or verified logical ownership')
            if identity not in threads:
                raise ValueError('Saved hierarchy scope is missing its physical thread ID')
            return visible_thread(threads[identity])
        if tid is None:
            return True
        if kind == 3:
            if identity not in threads:
                raise ValueError('Saved hierarchy scope is missing its physical thread ID')
            return threads[identity]['ThreadId'] == tid
        physical_ids = logical_threads[owner]
        if None in physical_ids or not physical_ids or (tid in physical_ids and len(physical_ids) != 1):
            raise ValueError('Per-thread selection needs unambiguous physical ownership of each logical scope')
        return tid in physical_ids

    kept = {}
    pending = [(identity, False) for identity in children[0]]
    while pending:
        identity, postorder = pending.pop()
        row = by_id[identity]
        kind = row['ObjectTypeId']
        if kind in SCOPE_TYPES:
            if visible(kind, row['ObjectId']):
                branch = [identity]
                while branch:
                    descendant = branch.pop()
                    kept[descendant] = by_id[descendant]
                    branch.extend(children.get(descendant, ()))
            continue
        if kind == 2 and pid is not None and row['ObjectId'] != pid:
            continue
        if not postorder:
            pending.append((identity, True))
            pending.extend((child, False) for child in children.get(identity, ()))
            continue
        retained = [kept[child] for child in children.get(identity, ()) if child in kept]
        if not retained:
            continue
        if len(retained) == len(children[identity]) and all(
                item is by_id[item[key]] for item in retained):
            kept[identity] = row
            continue
        # Physical threads contribute to parent runtime once, even where
        # independently reported fiber/ULT rows overlap their scheduling.
        physical = [item for item in retained if item['ObjectTypeId'] not in (4, 5)]
        trimmed = {name: value for name, value in row.items() if not name.startswith(('Inclusive', 'Exclusive'))}
        for name in row.keys() - trimmed.keys():
            contributors = physical if name.endswith(('Time', 'SwitchCount')) else retained
            if contributors and all(name in item for item in contributors):
                trimmed[name] = sum(item[name] for item in contributors)
        kept[identity] = trimmed
    return [kept[identity] for identity in by_id if identity in kept]


def with_percentages(row, denominators):
    result = dict(row)
    for metric, total in denominators.items():
        for axis in ('Inclusive', 'Exclusive'):
            field = axis + metric
            if field in row and total is not None:
                result[field + 'Percent'] = row[field] / total * 100.0 if total else 0.0
    return result


def reverse_tree(occurrences, key, parent_key, denominators):
    # PSP2Razor 10090C20 uses exclusive metrics of each matching source
    # node, gives the callee root both inclusive and exclusive totals, and
    # propagates only those metrics to its caller branches.
    index, rows = {}, []
    missing = 0
    for occurrence in occurrences:
        match = occurrence['record']
        if match.get('ExclusiveTime') is None:
            missing += 1
        if not match.get('ExclusiveTime'):
            continue
        metrics = {name.removeprefix('Exclusive'): value for name, value in match.items()
                   if name.startswith('Exclusive')}
        parent = 0
        for item in (match, *occurrence['callers']):
            kind = item['ObjectTypeId']
            identity = parent, kind, item['ObjectId'], item['ObjectName'] if kind == 7 else ''
            if identity not in index:
                index[identity] = len(rows)
                rows.append({key: len(rows) + 1, parent_key: parent,
                             **{name: item[name] for name in ('ObjectName', 'ObjectTypeId', 'ObjectId')}})
            row = rows[index[identity]]
            for metric, value in metrics.items():
                field = 'Inclusive' + metric
                row[field] = row.get(field, 0) + value
                field = 'Exclusive' + metric
                row[field] = row.get(field, 0) + (value if parent == 0 else 0)
            parent = row[key]
    return dict(records=[with_percentages(row, denominators) for row in rows],
                roots=[row[key] for row in rows if not row[parent_key]],
                matches_without_exclusive_time=missing)


def hierarchy_report(tables, query, *, marker=False, reverse=False, window=None, pid=None, tid=None,
                     rebuilt=False, include_threads=(), exclude_threads=(), logical_range=None):
    table = 'UserMarkerRecord' if marker else 'FunctionRecord'
    key, parent_key = table + 'Id', 'Parent' + table + 'Id'
    filters, visible_thread = function_thread_filter(tables, pid, tid, include_threads, exclude_threads)
    if filters:
        if marker:
            raise ValueError('Use marker thread filters for a rebuilt marker hierarchy')
        if pid is None:
            pid = tables['CpuCapture'][0]['GameProcessId']
    records = tables.get(table, ())
    if not records and not (filters and table in tables):
        raise ValueError(f'This capture has no {table} hierarchy')
    game_id = tables['CpuCapture'][0].get('GameProcessId')
    whole_function = not marker and window is None and tid is None and game_id is not None and pid in (None, game_id)
    saved_threads = {row['ObjectId'] for row in records if row['ObjectTypeId'] == 3} if whole_function else set()
    captured_threads = {row['ProcessThreadId'] for row in tables.get('Thread', ())} if saved_threads else set()
    logical_times = None
    if whole_function:
        logical_times = logical_hierarchy_times(tables, game_id)
    logical_scopes = logical_range[0] if logical_range is not None else logical_times[1] if logical_times else ()
    by_id, children = tree_index(records, key, parent_key)
    if filters or (not rebuilt and (pid is not None or tid is not None)):
        records = scoped_records(tables, by_id, children, key, pid, tid, visible_thread=visible_thread,
                                 logical_scopes=logical_scopes)
        by_id, children = tree_index(records, key, parent_key)
    denominator = capture_ticks(tables, window, pid, tid, visible_thread=visible_thread)
    if logical_range is not None:
        denominator = logical_range[1]
    elif logical_times is not None:
        physical, logical = logical_times
        scopes = {(row['ObjectTypeId'], row['ObjectId']) for row in records}
        if all(kind not in (4, 5) or (kind, identity) in logical for kind, identity in scopes):
            denominator = (sum(physical.get(identity, 0) for kind, identity in scopes if kind == 3)
                           + sum(logical.get(scope, 0) for scope in scopes))
    elif (saved_threads and saved_threads <= captured_threads and not (tables.get('FiberBar') or tables.get('UltBar'))
          and not any(row['ObjectTypeId'] in (4, 5) for row in records)):
        # A scheduler bar alone does not create a PFT scope in the SDK builder.
        processed = {row['ObjectId'] for row in records if row['ObjectTypeId'] == 3}
        denominator = capture_ticks(tables, window, pid, tid,
                                    visible_thread=lambda row: row['ProcessThreadId'] in processed)
    game = next((row for row in records if row['ObjectTypeId'] == 2 and row['ObjectId'] == game_id), {})
    # 1008E0E0 divides each inclusive/exclusive metric by the inclusive
    # reference value for the same column. The game runtime comes from PA.
    denominators = {field.removeprefix('Inclusive'): value for field, value in game.items()
                    if field.startswith('Inclusive')}
    denominators['Time'] = denominator
    report = dict(query=query, table=table, denominator_ticks=denominator,
                  metric_denominators=denominators,
                  scope=dict(range=window, pid=pid, tid=tid), rebuilt_from_bars=rebuilt)
    if filters:
        report['scope']['thread_filter'] = filters
    if query and records:
        matches = reverse_hierarchy({table: records}, query, marker=marker)['occurrences']
    else:
        matches = []
    if reverse:
        report.update(reverse_tree(matches, key, parent_key, denominators))
        report['occurrences'] = matches
        return report
    roots = list(dict.fromkeys(match['record'][key] for match in matches)) if query else children[0]
    reachable = set(roots)
    todo = list(roots)
    while todo:
        for child in children.get(todo.pop(), ()):
            if child not in reachable:
                reachable.add(child)
                todo.append(child)
    report.update(roots=roots, records=[with_percentages(by_id[identity], denominators)
                                        for identity in by_id if identity in reachable])
    return report
