"""Export CPU timeline events and data for Occam's expanded graphs."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from itertools import groupby
import json
import mmap
from operator import itemgetter
from struct import pack, unpack

from cpu_markers import ULT_RESUME, ULT_WAIT, ULT_YIELD
from cpu_summary import process_object_names, syscall_object_labels, syscall_search, thread_selected


MARKER_CYCLE_EVENTS = frozenset((0x60, 0x61, 0x62, 0x66, 0x67, 0x80, 0x81, 0x82, 0x83, 0x84,
                                 0x85, 0x86, 0x8a, 0x8b))


def bar_plot_report(tables, points, id_field, window, pid, tid, order):
    points.sort(key=itemgetter('start_ticks', id_field))
    if order == 'length':
        points.sort(key=lambda row: -row['duration_ticks'])
    capture, = tables['CpuCapture']
    return dict(range=window, pid=pid, tid=tid, clock_rate=capture.get('ClockRate'), order=order,
                duration_ticks=sum(row['duration_ticks'] for row in points), points=points)


def syscall_plot_report(tables, query, window=None, pid=None, tid=None, *, order='length'):
    """Return the duration bars and plot coordinates for one syscall."""
    points = []
    for row in syscall_search(tables, query, window, pid, tid)['matches']:
        # The Bar Graph builds each value from the clipped endpoints, while
        # the Plot Graph gets its X coordinate from the original record.
        first, last = row['selected_start_ticks'], row['selected_stop_ticks']
        points.append(dict(SyscallBarId=row['SyscallBarId'], syscall_id=row['SyscallId'],
                           name=row['SyscallName'], pid=row['ProcessId'], tid=row['ThreadId'],
                           start_ticks=row['Start'], stop_ticks=row['Stop'],
                           selected_start_ticks=first, selected_stop_ticks=last,
                           duration_ticks=last - first))
    return dict(query=query, **bar_plot_report(tables, points, 'SyscallBarId', window, pid, tid, order))


def thread_plot_report(tables, window, pid, tid, *, order='length', details=False, core=None):
    """Return the running-duration points for the selected thread."""
    owners = {row['ProcessThreadId']: row for row in tables.get('Thread', ()) if thread_selected(row, pid, tid)}
    incidents = {row['ThreadIncidentId']: row['ThreadIncidentName'] for row in tables.get('ThreadIncident', ())}
    start, stop = window if window is not None else (0, (1 << 64) - 1)
    points = []
    for row in tables.get('ThreadBar', ()):
        owner = owners.get(row.get('ProcessThreadId'))
        if owner is None or (core is not None and row['CpuCoreId'] != core):
            continue
        first, last = max(start, row['Start']), min(stop, row['Stop'])
        if first >= last:
            continue
        start_incident, stop_incident = row.get('StartThreadIncidentId'), row.get('StopThreadIncidentId')
        point = dict(ThreadBarId=row['ThreadBarId'], name=owner.get('ThreadName'),
                     pid=owner['ProcessId'], tid=owner['ThreadId'], cpu_core_id=row['CpuCoreId'],
                     start_ticks=row['Start'], stop_ticks=row['Stop'],
                     selected_start_ticks=first, selected_stop_ticks=last,
                     duration_ticks=last - first, start_incident_id=start_incident,
                     stop_incident_id=stop_incident, start_incident=incidents.get(start_incident),
                     stop_incident=incidents.get(stop_incident))
        if details:
            priority = row.get('PlotPriority', row.get('StartThreadIncidentPriority'))
            if priority is not None:
                point['start_priority'] = (priority & 0x7fffffff) - (priority & 0x80000000)
            if 'PlotAffinityMask' in row:
                affinity = row['PlotAffinityMask']
                point.update(affinity_mask=affinity, affinity_cores=[core for core in range(4) if affinity & (1 << core)])
        points.append(point)
    report = bar_plot_report(tables, points, 'ThreadBarId', window, pid, tid, order)
    if core is not None:
        report['cpu_core_id'] = core
    return report


def function_plot_child_spans(bar, entry, returned, children, context_edges=()):
    """Require a complete, physically contiguous call and known direct children."""
    segment = entry.get('source_segment', entry['segment'])
    core, owner = bar['EntryCore'], bar['ScheduledObjectId']
    cycles = bar['ActiveCycleCount']
    if (bar['ScheduledObjectTypeId'] != 3 or segment != returned['segment']
            or core not in range(4) or (bar['ProcessId'], bar['ThreadId'], core)
            != (returned.get('pid'), bar['ReturnThreadId'], bar['ReturnCore'])
            or not cycles or bar['ExclusiveCycleCount'] is None or returned.get('cycle_source') is not None
            or returned.get('exclusive_interrupts') or returned.get('exclusive_syscalls')):
        return None
    context = entry.get('context_id')
    if context != returned.get('context_id'):
        return None
    if children and (not entry.get('symbol') or bisect_left(context_edges, bar['Start'])
                     != bisect_right(context_edges, bar['Stop'])):
        return None
    if any(child is None for child in children):
        return None
    previous_end, child_cycles = bar['Start'], 0
    spans = []
    for child in sorted(children, key=itemgetter('Start', 'Stop')):
        start, stop = child['Start'], child['Stop']
        if ((child['EntrySegment'], child['ReturnSegment'], child['ContextId'], child['ScheduledObjectId'])
                != (segment, segment, context, owner)
                or not previous_end <= start < stop <= bar['Stop']):
            return None
        spans.append((start, stop))
        previous_end = stop
        child_cycles += child['ActiveCycleCount']
    return spans if cycles - child_cycles == bar['ExclusiveCycleCount'] else None


def function_plot_report(tables, bars, query, window, pid, tid, *, order='length', metric=None):
    """Use exact witnessed PFT call bars for the function-duration graph."""
    try:
        address = int(query, 0)
    except ValueError:
        address = None
    points = []
    unavailable_self = 0
    for row in bars:
        if not thread_selected(row, pid, tid):
            continue
        matches = row['FunctionAddress'] == address if address is not None else row['FunctionName'] == query
        if not matches:
            continue
        start, stop = row.get('StockPlotStart', row['Start']), row.get('StockPlotStop', row['Stop'])
        first, last = max(start, window[0]), min(stop, window[1])
        duration = sum(max(0, min(last, run_stop) - max(first, run_start))
                       for run_start, run_stop in row.get('RunningSpans', ((start, stop),)))
        if not duration:
            continue
        if metric == 'duration':
            # The SDK's expanded Duration includes gaps between running slices.
            duration = last - first
        elif metric == 'exclusive-time':
            if 'StockChildSpans' not in row and (row.get('InclusiveOnly') or any(
                    a < last and first < b for a, b in row.get('UnknownChildSpans', ()))):
                unavailable_self += 1
                continue
            children = row.get('StockChildSpans', row.get('ChildSpans', ()))
            duration -= sum(max(0, min(last, child_stop) - max(first, child_start))
                            for child_start, child_stop in children)
        if duration > 0:
            point = dict(CallId=row['CallId'], address=row['FunctionAddress'], name=row['FunctionName'],
                         pid=row['ProcessId'], tid=row['ThreadId'], cpu_core_id=row['EntryCore'],
                         start_ticks=start, stop_ticks=stop, selected_start_ticks=first,
                         selected_stop_ticks=last, duration_ticks=duration)
            if row.get('ReturnCore') is not None and row['ReturnCore'] != row['EntryCore']:
                point['return_cpu_core_id'] = row['ReturnCore']
            if 'StockPlotStart' in row:
                point.update(measured_start_ticks=row['Start'], start_source=row.get('StockPlotSource', 'stock_entry_tie'))
            if 'StockPlotStop' in row:
                point['measured_stop_ticks'] = row['Stop']
            points.append(point)
    report = dict(query=query, **bar_plot_report(tables, points, 'CallId', window, pid, tid, order))
    if metric is not None:
        report['metric'] = metric
    if unavailable_self:
        report['unavailable_self_calls'] = unavailable_self
    return report


def apply_stock_function_chart_coordinates(document, decoder, history, bars, anchors, query, mode, *,
                                           stock_trees=(), tables=None, syscall_intervals=None):
    """Apply proved SDK chart coordinates while preserving measured bounds."""
    from pft_stock_callgraph import StockCallgraph

    stock = StockCallgraph(document, query)
    address = stock.selected[1]
    if mode == 'wait-clock':
        clocks = read_stock_chart_clocks(document, decoder) if stock_trees else None
        if clocks is not None:
            apply_stock_chart_subtrees(history, bars, anchors, stock, clocks, stock_trees, mode)
        apply_stock_wait_chart_coordinates(document, decoder, history, bars, anchors, stock, address, clocks=clocks)
        if clocks is not None and syscall_intervals:
            apply_stock_multi_wait_chart(history, bars, anchors, stock, clocks, stock_trees, tables, syscall_intervals)
        return
    irq_clock = mode == 'irq-clock'
    targets = {row['CallId']: row for row in bars if row['FunctionAddress'] == address
               and ('RunningSpans' in row) == irq_clock and not row.get('ChildSpans')}
    if not targets and not stock_trees:
        return
    clocks = read_stock_chart_clocks(document, decoder)
    if stock_trees:
        apply_stock_chart_subtrees(history, bars, anchors, stock, clocks, stock_trees, mode)
    if not targets:
        return

    for bar, prior, before, entry, returned in stock_chart_candidates(history, targets):
        if (entry['parent_call_id'] is None or prior['parent_call_id'] != entry['parent_call_id']
                or before['target'] != prior['return_address'] or returned['target'] != entry['return_address']):
            continue
        scope = entry['pid'], entry['tid'], entry['core']
        if any((row.get('pid'), row.get('tid'), row.get('core')) != scope
               or row.get('context_id') != entry['context_id'] for row in (prior, before, returned)):
            continue
        if (prior['segment'] != entry['segment'] or before['segment'] != entry['segment']
                or before.get('cycle_source') or before.get('exclusive_interrupts')
                or any(row.get('before_interrupt') or row.get('matched_resume_address') or row.get('exclusive_syscalls')
                       for row in (before, returned))):
            continue
        start, stop = bar['Start'] + anchors.base, bar['Stop'] + anchors.base
        if returned.get('elapsed_pa_stop_offset') != returned['trace_offset']:
            continue
        if irq_clock:
            if (returned.get('cycle_source') != 'ptm_scheduled_interrupt' or not returned.get('exclusive_interrupts')
                    or returned['segment'] == entry['segment']):
                continue
        elif (returned.get('cycle_source') or returned.get('exclusive_interrupts') or returned['segment'] != entry['segment']
              or before.get('elapsed_pa_stop_offset') != before['trace_offset']
              or not (before.get('elapsed_stop_pa_ticks') == start < stop - 1)):
            continue
        clock = clocks[entry['segment']]
        offset, previous = entry['trace_offset'], before['trace_offset']
        index = bisect_left(clock.offsets, offset)
        if not index or clock.offsets[index - 1] != previous:
            continue
        span = anchors.bounds.get(entry['segment'])
        entry_pair = clock.endpoints(previous, offset, span, monotonic=True)
        if entry_pair is None:
            continue
        final_clock = clocks[returned['segment']]
        last_offset = returned['trace_offset']
        end = final_clock.endpoints(last_offset, last_offset, anchors.bounds.get(returned['segment']))
        if end != (stop, stop):
            continue
        if not all((edge := stock.edge(row, row['target'])) is not None and edge[1] for row in (prior, entry)):
            continue
        if irq_clock:
            previous_tick, stock_start = entry_pair
            # The preceding return fixes the chart cursor, so this entry does
            # not get the separate one-tick adjustment for equal timestamps.
            if previous_tick < stock_start < span[1] and stock_start != start:
                bar.update(StockPlotStart=stock_start - anchors.base, StockPlotSource='stock_irq_clock')
        elif (entry_pair == (start, start)
              and clock.endpoints(offset, last_offset, span, monotonic=True) == (start, stop)):
            bar['StockPlotStart'] = bar['Start'] + 1


def read_stock_chart_clocks(document, decoder):
    from pft import require_stock_clock_index, stock_pa_clocks

    require_stock_clock_index(decoder)
    return stock_pa_clocks(document, [(i, info, data) for i, (info, data) in enumerate(document.pft())], decoder)


def stock_chart_nodes(tree):
    pending = [tree]
    while pending:
        row = pending.pop()
        yield row
        pending.extend(row['children'])


def apply_stock_chart_subtrees(history, bars, anchors, stock, clocks, trees, mode):
    """Plot stock subtrees with complete IRQ or marked-rate wait coverage."""
    mixed_wait = mode == 'wait-clock'
    roots = []
    for tree in trees:
        children = tree['children']
        if not mixed_wait:
            if children and tree.get('inclusive_interrupts') and not tree['inclusive_syscalls']:
                roots.append((tree, None))
        elif (len(children) > 1 and not any(child['children'] for child in children)
              and tree['inclusive_syscalls'] == 1 and not tree['exclusive_syscalls']):
            waiters = [child['call_id'] for child in children if child['exclusive_syscalls'] == 1]
            if len(waiters) == 1:
                roots.append((tree, waiters[0]))
    selected = {row['call_id'] for tree, _ in roots for row in stock_chart_nodes(tree)}
    if not selected:
        return
    intervals, calls = {}, {}
    for entry, returned, seed in stock_chart_calls(history, selected):
        source = returned.get('cycle_source')
        if not mixed_wait and (source not in (None, 'ptm_scheduled_interrupt') or returned.get('exclusive_syscalls')):
            continue
        if mixed_wait and source not in (None, 'ptm_scheduled_interrupt', 'ptm_exception_boundaries', 'ptm_scheduled_syscall'):
            continue
        point = stock_chart_endpoints(entry, returned, seed, anchors, stock, clocks)
        if point is not None:
            call = entry['call_id']
            intervals[call] = point
            calls[call] = entry, returned
    by_id = {row['CallId']: row for row in bars}
    for tree, waiter in roots:
        frames = tuple(stock_chart_nodes(tree))
        if any(row['call_id'] not in calls for row in frames):
            continue
        call = tree['call_id']
        entry, returned = calls[call]
        first, last = entry['segment'], returned['segment']
        if mixed_wait:
            wait_return = calls[waiter][1]
            if (not stock.marked_rate_switch(returned) or not stock.marked_rate_switch(wait_return)
                    or wait_return.get('cycle_source') != 'ptm_scheduled_syscall'):
                continue
        elif returned.get('cycle_source') != 'ptm_scheduled_interrupt':
            continue
        scope = anchors.segment_scopes.get(first)
        if first == last or scope is None or any(
                anchors.segment_scopes.get(event['segment']) != scope
                for row in frames for event in calls[row['call_id']]):
            continue
        start, stop = intervals[call]
        runs = sorted(bounds for i, bounds in anchors.bounds.items() if anchors.segment_scopes.get(i) == scope
                      and bounds[0] < stop and start < bounds[1])
        if (len(runs) < 2 or runs[0] != anchors.bounds[first] or runs[-1] != anchors.bounds[last]
                or any(a[1] >= b[0] for a, b in zip(runs, runs[1:]))):
            continue
        spans = stock_chart_running_spans(frames, intervals, runs, waiter=waiter)
        if spans is None:
            continue
        bar = stock_chart_bar(bars, by_id, anchors, tree, entry, returned)
        bar.update(StockPlotStart=start - anchors.base, StockPlotStop=stop - anchors.base,
                   StockPlotSource='stock_wait_clock' if mixed_wait else 'stock_irq_clock',
                   RunningSpans=[(a - anchors.base, b - anchors.base) for a, b in runs],
                   StockChildSpans=[(a - anchors.base, b - anchors.base)
                                   for child in tree['children'] for a, b in spans[child['call_id']]])


def apply_stock_multi_wait_chart(history, bars, anchors, stock, clocks, trees, tables, syscall_intervals):
    """Use the hierarchy's proved call edges with the chart's on-core handler accounting."""
    from cpu_hierarchy import stock_subtree_intervals

    roots = [tree for tree in trees if tree['inclusive_syscalls'] > 1]
    if not roots:
        return
    root_ids = {tree['call_id'] for tree in roots}
    selected = {row['call_id'] for tree in roots for row in stock_chart_nodes(tree)}
    observed_edges = defaultdict(set)
    candidates = {entry['call_id']: (entry, returned, seed)
                  for entry, returned, seed in stock_chart_calls(history, selected, observed_edges=observed_edges)}
    events = {call: {'call': entry, 'return': returned} for call, (entry, returned, _) in candidates.items()}
    by_id = {row['CallId']: row for row in bars}
    for tree in roots:
        if any(node['call_id'] not in events for node in stock_chart_nodes(tree)):
            continue
        proved = stock_subtree_intervals(tree, events, clocks, anchors, tables, syscall_intervals)
        if proved is None:
            continue
        timed, scheduled, _, _ = proved
        migrated = len({core for _, _, core in scheduled}) > 1
        if any(point != stock_chart_endpoints(*candidates[call], anchors, stock, clocks,
                                              observed_edges=None if call in root_ids else observed_edges,
                                              allow_core_change=migrated)
               for call, point in timed.items()):
            continue
        root = tree['call_id']
        start, stop = timed[root]
        runs = [(a, b) for a, b, _ in scheduled]
        bar = stock_chart_bar(bars, by_id, anchors, tree, events[root]['call'], events[root]['return'])
        if migrated:
            bar['ReturnCore'] = events[root]['return']['core']
        child_spans = [part for row in tree['children'] for part in stock_chart_span_parts(timed[row['call_id']], runs)]
        bar.update(StockPlotStart=start - anchors.base, StockPlotStop=stop - anchors.base,
                   StockPlotSource='stock_wait_clock', RunningSpans=[(a - anchors.base, b - anchors.base) for a, b in runs],
                   StockChildSpans=[(a - anchors.base, b - anchors.base) for a, b in child_spans])


def stock_chart_bar(bars, by_id, anchors, tree, entry, returned):
    call = tree['call_id']
    bar = by_id.get(call)
    if bar is None:
        measured = anchors.endpoints(entry, returned)
        measured_start, measured_stop = (tuple(t - anchors.base for t in measured) if measured else (None, None))
        bar = dict(CallId=call, ProcessId=entry['pid'], ThreadId=entry['tid'], FunctionAddress=entry['target'],
                   FunctionName=tree['name'], EntryCore=entry['core'], Start=measured_start, Stop=measured_stop)
        bars.append(bar)
        by_id[call] = bar
    return bar


def stock_chart_span_parts(interval, runs):
    start, stop = interval
    return [(max(a, start), min(b, stop)) for a, b in runs if a < stop and start < b]


def stock_chart_running_spans(frames, intervals, runs, *, waiter=None):
    spans, totals = {}, {}
    for row in frames:
        call = row['call_id']
        start, stop = intervals[call]
        if start >= stop:
            return None
        part = stock_chart_span_parts((start, stop), runs)
        if not part:
            return None
        spans[call] = part
        totals[call] = sum(b - a for a, b in part)
    handler = 0
    if waiter is not None:
        wait_row = next(row for row in frames if row['call_id'] == waiter)
        handler = totals[waiter] - wait_row['inclusive_pa_ticks']
        if handler < 0:
            return None
    root = frames[0]['call_id']
    for row in frames:
        call = row['call_id']
        start, stop = intervals[call]
        # The chart's on-schedule value includes the handler in both the
        # caller and its direct wait. The verified hierarchy omits it.
        inclusive = row['inclusive_pa_ticks'] + (handler if call in (root, waiter) else 0)
        exclusive = row['exclusive_pa_ticks'] + (handler if call == waiter else 0)
        if totals[call] != inclusive:
            return None
        previous = start
        for child in row['children']:
            begin, end = intervals[child['call_id']]
            if not previous <= begin < end <= stop:
                return None
            previous = end
        if inclusive - sum(totals[c['call_id']] for c in row['children']) != exclusive:
            return None
    return spans


def apply_stock_wait_chart_coordinates(document, decoder, history, bars, anchors, stock, address, *, clocks=None):
    """Project an already witnessed same-core caller and its sole blocking child together."""
    by_id = {row['CallId']: row for row in bars}
    pairs = []
    for child in bars:
        if not child.get('BlockingSyscall'):
            continue
        parent = by_id.get(child['ParentCallId'])
        if (parent is not None and parent.get('ChildSpans') and parent.get('RunningSpans') == child['RunningSpans']
                and address in (parent['FunctionAddress'], child['FunctionAddress'])):
            pairs.append((parent, child))
    if not pairs:
        return
    selected = {row['CallId'] for pair in pairs for row in pair}
    if clocks is None:
        clocks = read_stock_chart_clocks(document, decoder)
    coordinates = {}
    for entry, returned, seed in stock_chart_calls(history, selected):
        point = stock_wait_chart_endpoints(entry, returned, seed, anchors, stock, clocks)
        if point is not None:
            coordinates[entry['call_id']] = tuple(tick - anchors.base for tick in point)
    for parent, child in pairs:
        if parent['CallId'] not in coordinates or child['CallId'] not in coordinates:
            continue
        parent_start, parent_stop = coordinates[parent['CallId']]
        child_start, child_stop = coordinates[child['CallId']]
        (begin, depart), (resume, end) = parent['RunningSpans']
        if not begin <= parent_start <= child_start < depart < resume < child_stop <= parent_stop <= end:
            continue
        parent.update(StockPlotStart=parent_start, StockPlotStop=parent_stop, StockPlotSource='stock_wait_clock',
                      StockChildSpans=((child_start, depart), (resume, child_stop)))
        child.update(StockPlotStart=child_start, StockPlotStop=child_stop, StockPlotSource='stock_wait_clock')


def stock_chart_calls(history, selected, *, observed_edges=None):
    active, preceding = {}, {}
    with history.open() as stream:
        next(stream)  # The invocation reader already validated the capture identity.
        for event in map(json.loads, stream):
            kind = event['kind']
            if observed_edges is not None and kind in ('call', 'return', 'incomplete_call', 'boundary', 'fiber_switch'):
                segment, offset = event.get('segment'), event.get('trace_offset')
                if segment is not None and offset is not None:
                    observed_edges[segment].add(offset)
            if kind == 'call':
                segment = event['segment']
                active[event['call_id']] = event, preceding.get(segment)
                if event.get('symbol'):
                    preceding[segment] = event, event
            elif kind in ('return', 'incomplete_call'):
                entry, seed = active.pop(event['call_id'])
                if kind == 'return':
                    if event['target'] == entry['return_address'] and event.get('symbol'):
                        preceding[event['segment']] = entry, event
                    if event['call_id'] in selected and seed is not None:
                        yield entry, event, seed


def stock_wait_chart_endpoints(entry, returned, seed, anchors, stock, clocks):
    if (entry['segment'] == returned['segment'] or returned.get('cycle_source') != 'ptm_scheduled_syscall'
            or returned.get('elapsed_pa_stop_offset') != returned['trace_offset']):
        return None
    return stock_chart_endpoints(entry, returned, seed, anchors, stock, clocks)


def stock_chart_endpoints(entry, returned, seed, anchors, stock, clocks, *, observed_edges=None,
                          allow_core_change=False):
    first, last = entry['segment'], returned['segment']
    if (returned.get('before_interrupt') or returned.get('matched_resume_address')
            or returned['target'] != entry['return_address']):
        return None
    seed_entry, seed_event = seed
    if seed_event.get('before_interrupt') or seed_event.get('matched_resume_address'):
        return None
    keys = ('pid', 'tid', 'context_id')
    scope = tuple(entry.get(k) for k in keys)
    return_core = returned.get('core')
    if (any(tuple(row.get(k) for k in keys) != scope for row in (seed_entry, seed_event, returned))
            or any(row.get('core') != entry['core'] for row in (seed_entry, seed_event))
            or return_core is None or (return_core != entry['core'] and not allow_core_change)):
        return None
    if not all((edge := stock.edge(row, row['target'])) is not None and edge[1] for row in (entry, seed_entry)):
        return None
    clock, offset = clocks[first], entry['trace_offset']
    point = bisect_left(clock.offsets, offset)
    entry_range = clock.endpoints(seed_event['trace_offset'], offset, anchors.bounds.get(first), monotonic=True)
    if entry_range is None or not point:
        return None
    before, entered = clock.ticks[point - 1], entry_range[1]
    if before + 1 >= entered:
        if observed_edges is None or before >= entered:
            return None
        seed_point = bisect_left(clock.offsets, seed_event['trace_offset'])
        nearby = bisect_left(clock.ticks, entered - 1, seed_point, point)
        # Raw flow only changes the chart cursor at accepted call events.
        # Prove the adjacent flow packets cannot create a shifted cursor.
        if nearby == seed_point or any(at in observed_edges.get(first, ()) for at in clock.offsets[nearby:point]):
            return None
    stop = returned['trace_offset']
    exit_range = clocks[last].endpoints(stop, stop, anchors.bounds.get(last))
    return (entry_range[1], exit_range[1]) if exit_range is not None else None


def stock_chart_candidates(history, targets):
    """Pair a selected leaf with the completed call immediately before its entry."""
    active = {}
    previous = None
    with history.open() as stream:
        next(stream)  # The invocation reader already validated the capture identity.
        for event in map(json.loads, stream):
            prior, previous = previous, None
            kind = event['kind']
            if kind == 'call':
                call = event['call_id']
                active[call] = event, prior if call in targets else None
            elif kind in ('return', 'incomplete_call'):
                call = event['call_id']
                entry, candidate = active.pop(call)
                if kind == 'return':
                    previous = entry, event
                    if candidate is not None:
                        yield targets[call], *candidate, entry, event


def interrupted_plot_runs(bar, entry, returned, anchors, runs, context_edges, segments):
    """Prove each recorded run for one scheduler-interrupted physical call."""
    first_segment = entry.get('source_segment', entry['segment'])
    last_segment = returned['segment']
    entry_core, return_core = bar['EntryCore'], bar['ReturnCore']
    migrated = entry_core != return_core
    start, end = bar['Start'], bar['Stop']
    scope = anchors.segment_scopes.get(first_segment)
    return_scope = anchors.segment_scopes.get(last_segment)
    ends = {first_segment, last_segment}
    if (first_segment == last_segment or not ends <= anchors.complete_segments or not ends <= segments
            or scope is None or return_scope is None or scope[2:] != return_scope[2:]
            or scope[:2] != (bar['ScheduledObjectId'], entry_core)
            or return_scope[:2] != (bar['ScheduledObjectId'], return_core)
            or bar['ScheduledObjectTypeId'] != 3 or entry_core not in range(4) or return_core not in range(4)
            or (bar['ProcessId'], bar['ThreadId']) != (returned.get('pid'), bar['ReturnThreadId'])
            or entry.get('context_id') != returned.get('context_id') or not entry.get('symbol')
            or returned.get('cycle_source') not in ('ptm_scheduled_interrupt', 'ptm_scheduled_syscall')
            or not bar['ActiveCycleCount'] or bar['ExclusiveCycleCount'] is None
            or bisect_left(context_edges, start) != bisect_right(context_edges, end)):
        return None
    # Every observed run must have a complete slice from this call history.
    # A missing middle slice cannot stand in for a scheduler continuation.
    selected = [run for run in runs if run[0] < end and start < run[1]]
    if len(selected) < 2 or any(a[0] >= a[1] for a in selected):
        return None
    if migrated:
        if len(selected) != 2 or returned['cycle_source'] != 'ptm_scheduled_syscall':
            return None
    elif any(run[2] != entry_core for run in selected):
        return None
    if any(a[1] >= b[0] or a[3] in (None, 255) for a, b in zip(selected, selected[1:])):
        return None
    first, depart, first_core, _ = selected[0]
    resume, last, last_core, _ = selected[-1]
    if (first_core != entry_core or last_core != return_core or not first <= start < depart or not resume < end <= last
            or anchors.bounds[first_segment] != (first + anchors.base, depart + anchors.base)
            or anchors.bounds[last_segment] != (resume + anchors.base, last + anchors.base)):
        return None
    if len(selected) > 2:
        certified = Counter(anchors.bounds[i] for i in anchors.complete_segments & segments
                            if anchors.segment_scopes.get(i) == scope)
        if any(certified[(a + anchors.base, b + anchors.base)] != 1 for a, b, _, _ in selected[1:-1]):
            return None
    return tuple((a, b) for a, b, _, _ in selected)


def interrupted_plot_details(bar, entry, returned, children, runs, syscalls, *, child_witnesses=()):
    """Account for an IRQ leaf or a complete physical blocking call and child."""
    inclusive, exclusive = bar['ActiveCycleCount'], bar['ExclusiveCycleCount']
    interrupts = returned.get('exclusive_interrupts', 0)
    own_syscalls = returned.get('exclusive_syscalls', 0)
    quarters = returned.get('inclusive_pa_quarter_ticks')
    if (len(child_witnesses) > 1 and quarters is not None and 3 * inclusive < quarters < 4 * inclusive
            and bar['EntryCore'] == bar.get('ReturnCore') and not interrupts and not own_syscalls):
        details = mixed_rate_wait_plot_details(bar, tuple(child_witnesses), runs, syscalls)
        if details is not None:
            return details
    if returned['cycle_source'] == 'ptm_scheduled_interrupt':
        if not children and interrupts and not own_syscalls and inclusive == exclusive:
            return dict(RunningSpans=runs)
        return None
    if interrupts or len(runs) != 2:
        return None
    departed, resumed = runs[0][1], runs[1][0]
    migrated = bar.get('ReturnCore') is not None and bar['EntryCore'] != bar['ReturnCore']
    if migrated or not children:
        covering = sum(bar['Start'] <= start <= departed < resumed <= stop <= bar['Stop']
                       for start, stop in syscalls)
        if covering != 1:
            return None
        if migrated:
            if children and not own_syscalls:
                return dict(RunningSpans=runs, InclusiveOnly=True)
        elif own_syscalls == 1 and inclusive == exclusive:
            return dict(RunningSpans=runs, BlockingSyscall=True)
        return None
    if own_syscalls or len(children) != 1:
        return None
    child, = children
    first_segment = entry.get('source_segment', entry['segment'])
    if (child is None or not child.get('BlockingSyscall') or child['RunningSpans'] != runs
            or (child['EntrySegment'], child['ReturnSegment']) != (first_segment, returned['segment'])
            or child['ContextId'] != entry.get('context_id') or child['ScheduledObjectId'] != bar['ScheduledObjectId']
            or not bar['Start'] <= child['Start'] < child['Stop'] <= bar['Stop']
            or inclusive - child['ActiveCycleCount'] != exclusive):
        return None
    spans = ((child['Start'], departed), (resumed, child['Stop']))
    return dict(RunningSpans=runs, ChildSpans=spans)


def mixed_rate_wait_plot_details(bar, children, runs, syscalls):
    """Recover on-schedule time and bound the possible overlap of untimed children."""
    if any(child is None or child['core'] != bar['EntryCore'] or child['cycles'] is None for child in children):
        return None
    if sum(child['cycles'] for child in children) != bar['ActiveCycleCount'] - bar['ExclusiveCycleCount']:
        return None
    waiters = [i for i, child in enumerate(children) if child['source'] == 'ptm_scheduled_syscall']
    if len(waiters) != 1:
        return None
    waiter, = waiters
    bounds, previous, pending = [], bar['Start'], 0
    for child in children:
        if child['ticks'] is None:
            pending += 1
            continue
        begin, end = child['ticks']
        if not previous <= begin < end <= bar['Stop']:
            return None
        bounds.extend([(previous, begin)] * pending)
        bounds.append((begin, end))
        previous, pending = end, 0
    bounds.extend([(previous, bar['Stop'])] * pending)
    if any(a >= b for a, b in bounds):
        return None
    gaps = [(before[1], after[0]) for before, after in zip(runs, runs[1:])]
    wait_start, wait_stop = bounds[waiter]
    covers = [(a, b) for a, b in syscalls if wait_start <= a < b <= wait_stop
              and any(a <= start < stop <= b for start, stop in gaps)]
    if len(covers) != 1:
        return None
    syscall_start, syscall_stop = covers[0]
    for start, stop in gaps:
        if syscall_start <= start < stop <= syscall_stop:
            continue
        irq_children = [child for child in children if child['source'] == 'ptm_scheduled_interrupt'
                        and child['ticks'] is not None and child['ticks'][0] <= start < stop <= child['ticks'][1]]
        if len(irq_children) != 1:
            return None
    known, unknown = [], []
    for child, (start, stop) in zip(children, bounds):
        spans = known if child['ticks'] is not None else unknown
        spans.extend((max(a, start), min(b, stop)) for a, b in runs if a < stop and start < b)
    return dict(RunningSpans=runs, ChildSpans=tuple(known), UnknownChildSpans=tuple(unknown))


def read_ult_waits(path):
    from cpu_trace import decode

    waits = []
    with path.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as trace:
        decode(trace, ult_wait_output=waits.append)
    return waits


def ult_wait_plot_report(tables, ult_id, window, pid, tid, *, order='length', raw_waits=(), pa_origin=None):
    """Plot witnessed wait-to-resume intervals and any exactly matched wake."""
    return ult_transition_plot_report(tables, ult_id, window, pid, tid, incident=ULT_WAIT, order=order,
                                      raw_waits=raw_waits, pa_origin=pa_origin)


def ult_transition_plot_report(tables, ult_id, window, pid, tid, *, incident, order='length',
                               raw_waits=(), pa_origin=None):
    """Plot the gap between a recorded ULT stop incident and its next executable run."""
    owners = {row['ProcessUltId']: row for row in tables.get('Ult', ())
              if row['UltId'] == ult_id and (pid is None or row['ProcessId'] == pid)}
    threads = {row['ProcessThreadId']: row for row in tables.get('Thread', ())}
    bars, raw = defaultdict(list), defaultdict(list)
    for row in tables.get('UltBar', ()):
        if row['ProcessUltId'] in owners:
            bars[row['ProcessUltId']].append(row)
    yielding = incident == ULT_YIELD
    id_field = 'YieldUltBarId' if yielding else 'WaitUltBarId'
    thread_runs = {}
    if yielding:
        scheduled_owners = {r.get('ProcessThreadId') for rows in bars.values() for r in rows}
        thread_runs = thread_run_index(tables, scheduled_owners)
    if not yielding and pa_origin is not None:
        for row in raw_waits:
            if row['object_id'] == ult_id:
                key = (row['pid'], row['start_ticks'] - pa_origin, row['stop_ticks'] - pa_origin,
                       row['tid'], row['end_tid'])
                raw[key].append(row)

    lower, upper = window if window is not None else (0, (1 << 64) - 1)
    points = []
    for identity, rows in bars.items():
        scope = owners[identity]
        process = scope['ProcessId']
        ordered = sorted(rows, key=itemgetter('Start', 'UltBarId'))
        for previous, following in zip(ordered, ordered[1:]):
            if (previous.get('StopFiberUltIncidentId') != incident
                    or following.get('StartFiberUltIncidentId') != ULT_RESUME):
                continue
            start, end = previous['Stop'], following['Start']
            first, last = max(start, lower), min(end, upper)
            stop_owner = threads.get(previous.get('ProcessThreadId'))
            resume_owner = threads.get(following.get('ProcessThreadId'))
            if (first >= last or not stop_owner or not resume_owner
                    or not thread_selected(stop_owner, process, tid) or resume_owner['ProcessId'] != process):
                continue
            stop_tid, resume_tid = stop_owner['ThreadId'], resume_owner['ThreadId']
            point = {id_field: previous['UltBarId'], 'ResumeUltBarId': following['UltBarId']}
            point.update(ult_id=ult_id, name=scope.get('UltName'), pid=process, tid=stop_tid, resume_tid=resume_tid,
                         start_ticks=start, stop_ticks=end, selected_start_ticks=first, selected_stop_ticks=last,
                         duration_ticks=last - first)
            if yielding:
                point.update(yield_core=scheduled_core_at(thread_runs.get(previous['ProcessThreadId']), start),
                             resume_core=scheduled_core_at(thread_runs.get(following['ProcessThreadId']), end))
            matches = raw.get((process, start, end, stop_tid, resume_tid), ())
            if len(matches) == 1 and 'wake_ticks' in matches[0]:
                observed, = matches
                wake = observed['wake_ticks'] - pa_origin
                if start <= wake <= end:
                    point.update(wake_ticks=wake, wake_tid=observed['wake_tid'], wake_core=observed['wake_core'],
                                 blocked_ticks=max(0, min(last, wake) - first),
                                 wake_to_resume_ticks=max(0, last - max(first, wake)))
            points.append(point)
    report = bar_plot_report(tables, points, id_field, window, pid, tid, order)
    if not yielding and pa_origin is not None:
        report['matched_wakeups'] = sum('wake_ticks' in point for point in points)
    return dict(ult_id=ult_id, **report)


def marker_cycle_percent(delta, cycles):
    """Calculate the stock chart percentage before display rounding."""
    def float32(value):
        return unpack('<f', pack('<f', value))[0]

    if not cycles:
        return 0.0
    ratio = float32(float32(delta) / float32(cycles))
    return float32(ratio * 100.0)


def add_marker_plot_counters(tables, points):
    """Attach the original marker's full-boundary PMU detail to each plotted point."""
    bar_ids = {point['UserMarkerBarId'] for point in points}
    if not bar_ids:
        return
    markers = {row['UserMarkerBarId']: row for row in tables.get('UserMarkerBar', ())
               if row['UserMarkerBarId'] in bar_ids}
    catalog = {row['PerformanceCounterId']: row for row in tables.get('PerformanceCounter', ())}
    deltas = defaultdict(list)
    for row in tables.get('UserMarkerBarPerformanceCounterDelta', ()):
        if row['UserMarkerBarId'] in bar_ids:
            deltas[row['UserMarkerBarId']].append(row)
    for point in points:
        bar_id = point['UserMarkerBarId']
        cycles = markers[bar_id].get('CycleCount')
        if cycles is not None:
            point['marker_cycle_count'] = cycles
        counters = []
        for row in sorted(deltas[bar_id], key=itemgetter('UserMarkerBarPerformanceCounterDeltaId')):
            event, delta = row['PerformanceCounterId'], row['Delta']
            definition = catalog.get(event, {})
            detail = dict(event_id=event, delta=delta)
            if definition.get('PerformanceCounterName'):
                detail['name'] = definition['PerformanceCounterName']
            if definition.get('Precision'):
                detail['precision'] = definition['Precision']
            # PSP2Razor 1017AE20 reads the original bar. Its descriptor
            # table at 1020E990 selects cycle-normalized event IDs.
            if cycles is not None and event in MARKER_CYCLE_EVENTS:
                detail['cycle_percent'] = marker_cycle_percent(delta, cycles)
            counters.append(detail)
        point['marker_counter_deltas'] = counters


def marker_plot_report(tables, query, window, pid, tid, *, order='length', metric='inclusive-time', counters=False):
    """Return marker durations and runtime from the saved physical thread slices."""
    threads = {owner['ProcessThreadId']: owner for owner in tables.get('Thread', ()) if thread_selected(owner, pid, tid)}
    markers, runs = defaultdict(list), defaultdict(list)
    for row in tables.get('UserMarkerBar', ()):
        owner = row['ScheduledObjectId']
        if row['ScheduledObjectTypeId'] == 3 and owner in threads:
            markers[owner].append(row)
    for row in tables.get('ThreadBar', ()):
        owner = row.get('ProcessThreadId')
        if owner in markers and row['Stop'] > row['Start']:
            runs[owner].append((row['Start'], row['Stop']))

    start, stop = window if window is not None else (0, (1 << 64) - 1)
    points = []
    for owner, rows in markers.items():
        intervals = sorted(runs[owner])
        if not intervals or any(right > following[0] for (_, right), following in zip(intervals, intervals[1:])):
            continue
        ends = [last for _, last in intervals]
        stack = []
        thread = threads[owner]
        for row in sorted(rows, key=lambda row: (row['Start'], row['StackLevel'], -row['Stop'], row['UserMarkerBarId'])):
            begin, end, depth = row['Start'], row['Stop'], row['StackLevel']
            first, last = max(start, begin), min(stop, end)
            if first >= last or not 0 <= depth <= 512:
                continue
            while stack and begin >= stack[-1]['stop_ticks']:
                stack.pop()
            if depth != len(stack) or (stack and end > stack[-1]['stop_ticks']):
                continue

            ticks = 0
            for index in range(bisect_right(ends, first), len(intervals)):
                run_start, run_stop = intervals[index]
                if run_start >= last:
                    break
                ticks += min(last, run_stop) - max(first, run_start)
            point = dict(UserMarkerBarId=row['UserMarkerBarId'], name=row['UserMarkerName'],
                         pid=thread['ProcessId'], tid=thread['ThreadId'], stack_level=depth,
                         start_ticks=begin, stop_ticks=end, selected_start_ticks=first, selected_stop_ticks=last,
                         inclusive_ticks=ticks, exclusive_ticks=ticks)
            if stack:
                stack[-1]['exclusive_ticks'] -= ticks
            stack.append(point)
            if point['name'] == query:
                points.append(point)

    if metric == 'duration':
        # The SDK only creates a bar for positive running overlap. Its Duration
        # value is the full clipped interval, including time off the CPU.
        points = [dict(point, duration_ticks=point['selected_stop_ticks'] - point['selected_start_ticks'])
                  for point in points if point['inclusive_ticks'] > 0]
    else:
        duration = 'inclusive_ticks' if metric == 'inclusive-time' else 'exclusive_ticks'
        points = [dict(point, duration_ticks=point[duration]) for point in points if point[duration] > 0]
    if counters:
        add_marker_plot_counters(tables, points)
    return dict(query=query, metric=metric, **bar_plot_report(tables, points, 'UserMarkerBarId', window, pid, tid, order))


def context_owner_intervals(tables):
    """Index intervals where exactly one physical thread owns a logical context."""
    changes = defaultdict(list)
    for kind, table, key in ((4, 'FiberBar', 'ProcessFiberId'), (5, 'UltBar', 'ProcessUltId')):
        for row in tables.get(table, ()):
            start, stop, identity = row.get('Start'), row.get('Stop'), row.get(key)
            if None in (start, stop, identity) or start >= stop:
                continue
            # Unknown ownership still prevents assigning an overlapping interval.
            thread = row.get('ProcessThreadId') or -1
            changes[kind, identity].extend(((start, thread, 1), (stop, thread, -1)))
    intervals = {}
    for scope, events in changes.items():
        active, owned = Counter(), []
        previous = None
        for tick, at_tick in groupby(sorted(events), key=itemgetter(0)):
            if previous is not None and len(active) == 1:
                thread, = active
                if owned and owned[-1][1:] == (previous, thread):
                    owned[-1] = owned[-1][0], tick, thread
                else:
                    owned.append((previous, tick, thread))
            for _, thread, delta in at_tick:
                active[thread] += delta
                if active[thread] == 0:
                    del active[thread]
            previous = tick
        intervals[scope] = owned
    return intervals


def thread_run_index(tables, owners, *, stock_order=False):
    """Index nonoverlapping runs for selected physical threads."""
    schedules = defaultdict(list)
    for row in tables.get('ThreadBar', ()):
        if row.get('ProcessThreadId') in owners and (stock_order or row['Start'] < row['Stop']):
            schedules[row['ProcessThreadId']].append(row)
    indexed = {}
    for owner, runs in schedules.items():
        if stock_order and any(row['Start'] >= row['Stop'] or not 0 <= row['CpuCoreId'] < 4 for row in runs):
            continue
        runs.sort(key=itemgetter('ThreadBarId' if stock_order else 'Start'))
        if all(left['Stop'] <= right['Start'] for left, right in zip(runs, runs[1:])):
            indexed[owner] = ([row['Stop'] for row in runs], runs)
    return indexed


def scheduled_core_at(schedule, tick):
    if schedule:
        stops, runs = schedule
        index = bisect_right(stops, tick)
        if index < len(runs):
            run = runs[index]
            core = run.get('CpuCoreId')
            if run['Start'] <= tick and core in range(4):
                return core
    return None


def stock_priority_placements(tables, changes):
    """Reproduce the SDK's per-thread display cursor before range selection."""
    schedules = thread_run_index(tables, {change['ProcessThreadId'] for change in changes}, stock_order=True)
    positions, selected, placements = {}, {}, {}
    for index, row in enumerate(changes):
        owner, tick = row['ProcessThreadId'], row['TimeStamp']
        if owner not in schedules:
            # The stock model does not create a view for a thread without bars.
            continue
        stops, runs = schedules[owner]
        position = bisect_left(stops, tick, lo=positions.get(owner, 0))
        positions[owner] = position
        if position == len(runs):
            if owner in selected:
                run = selected[owner]
                placements[index] = dict(CpuCoreId=run['CpuCoreId'], ThreadBarId=run['ThreadBarId'],
                                         CorePlacement='stock-previous-priority')
            else:
                placements[index] = dict(CpuCoreId=0, CorePlacement='stock-initial-core')
            continue
        run = selected[owner] = runs[position]
        placement = dict(CpuCoreId=run['CpuCoreId'], ThreadBarId=run['ThreadBarId'])
        if tick == run['Stop']:
            placement['CorePlacement'] = 'stock-run-stop'
        elif tick < run['Start']:
            placement['CorePlacement'] = 'stock-upcoming-run'
        placements[index] = placement
    return placements


def timeline_report(tables, window=None, pid=None, tid=None, *, pft_calls=(), priority_cores=False,
                    stock_priority_cores=False):
    capture, = tables['CpuCapture']
    clock = capture.get('ClockRate')
    if not clock or clock <= 0:
        raise ValueError('A CPU timeline requires a recorded PA timebase')
    start, stop = window if window is not None else (0, 1 << 64)
    processes = {row['ProcessId']: row['ProcessName'] for row in tables.get('Process', ())}
    threads = {row['ProcessThreadId']: row for row in tables.get('Thread', ())}
    owners = {(row['ObjectTypeId'], row['ObjectId']): row for row in tables.get('ScheduledObject', ())}
    calls = {row['SyscallId']: row for row in tables.get('Syscall', ())}
    objects = process_object_names(tables)
    frames = {row['FrameTypeId']: row['FrameTypeName'] for row in tables.get('FrameType', ())}
    context_runs = context_owner_intervals(tables) if tid is not None else {}

    lanes, metadata, samples = {}, [], []
    next_track, counts = Counter(), Counter()

    def lane(process, key, name):
        identity = process, key
        if identity not in lanes:
            if process not in next_track:
                title = processes.get(process, f'Process {process:#x}') if process else 'PS Vita timeline'
                metadata.append(dict(ph='M', name='process_name', pid=process, tid=0, args=dict(name=title)))
            next_track[process] += 1
            lanes[identity] = next_track[process]
            metadata.append(dict(ph='M', name='thread_name', pid=process, tid=lanes[identity], args=dict(name=name)))
        return dict(pid=process, tid=lanes[identity])

    def timestamp(ticks):
        return (ticks - start) * 1_000_000 / clock

    def span(kind, row, name, process, key, track_name, *, context_bounds=None, **details):
        first, last = max(start, row['Start']), min(stop, row['Stop'])
        if context_bounds is not None:
            first, last = max(first, context_bounds[0]), min(last, context_bounds[1])
        if first >= last:
            return
        samples.append(dict(ph='X', name=name, cat=kind, ts=timestamp(first),
                            dur=(last - first) * 1_000_000 / clock,
                            **lane(process, key, track_name),
                            args=dict(row, selected_start_ticks=first, selected_stop_ticks=last, **details)))
        counts[kind] += 1

    def thread_track(thread, series=''):
        process, native = thread['ProcessId'], thread['ThreadId']
        name = f'{thread.get("ThreadName") or "Thread"} [{native:#x}]'
        return process, ('thread', native, series), f'{name} {series}' if series else name

    for row in tables.get('ThreadBar', ()):
        owner = threads.get(row.get('ProcessThreadId'), {})
        if not thread_selected(owner, pid, tid):
            continue
        core = row['CpuCoreId']
        name = owner.get('ThreadName') or 'Unidentified thread'
        span('scheduler', row, name, 0, ('core', core), f'CPU {core}',
             ProcessId=owner.get('ProcessId'), ThreadId=owner.get('ThreadId'))

    for table, kind, key, label in (
        ('SyscallBar', 'syscall', 'SyscallId', {key: row['SyscallName'] for key, row in calls.items()}),
        ('FiberBar', 'fiber', 'ProcessFiberId',
         {row['ProcessFiberId']: row.get('FiberName') for row in tables.get('Fiber', ())}),
        ('UltBar', 'ult', 'ProcessUltId',
         {row['ProcessUltId']: row.get('UltName') for row in tables.get('Ult', ())}),
    ):
        for row in tables.get(table, ()):
            owner = threads.get(row.get('ProcessThreadId'), {})
            if not owner or not thread_selected(owner, pid, tid):
                continue
            identifier = row[key]
            name = label.get(identifier) or f'{kind} {identifier:#x}'
            process = owner['ProcessId']
            details = {}
            if kind == 'syscall':
                arg_count = calls.get(identifier, {}).get('ArgCount')
                details = syscall_object_labels(row, process, arg_count, objects)
            span(kind, row, name, *thread_track(owner, kind), ProcessId=process, ThreadId=owner['ThreadId'], **details)

    for row in tables.get('UserMarkerBar', ()):
        kind, identity = row['ScheduledObjectTypeId'], row['ScheduledObjectId']
        owner = threads.get(identity, {}) if kind == 3 else owners.get((kind, identity), {})
        if not owner or not thread_selected(owner, pid, None):
            continue
        name = row['UserMarkerName']
        if kind == 3:
            if thread_selected(owner, pid, tid):
                span('marker', row, name, *thread_track(owner, 'markers'))
            continue
        process = owner['ProcessId']
        track = process, ('object', kind, identity), owner.get('ObjectName') or f'Object {identity:#x}'
        if tid is None:
            span('marker', row, name, *track)
            continue
        for first, last, thread_id in context_runs.get((kind, identity), ()):
            thread = threads.get(thread_id)
            if thread and thread_selected(thread, process, tid):
                span('marker', row, name, *track, context_bounds=(first, last), ThreadId=tid, ProcessThreadId=thread_id)

    for row in pft_calls:
        if not thread_selected(row, pid, tid):
            continue
        kind, identity = row['ScheduledObjectTypeId'], row['ScheduledObjectId']
        if kind == 3:
            track = thread_track(threads.get(identity, row), 'functions')
        else:
            owner = owners.get((kind, identity), {})
            label = owner.get('ObjectName') or f'Object {identity:#x}'
            track = row['ProcessId'], ('function-scope', kind, identity), f'{label} functions'
        span('pft', row, row['FunctionName'], *track)

    changes = tables.get('ThreadPriorityChange', ())
    priority_runs = thread_run_index(tables, {change['ProcessThreadId'] for change in changes}) if priority_cores else {}
    stock_placements = {}
    if stock_priority_cores:
        # Export IDs recover the order of both SDK vectors in saved reports.
        changes = sorted(changes, key=lambda row: row.get('ThreadPriorityChangeId', 0))
        stock_placements = stock_priority_placements(tables, changes)
    for index, row in enumerate(changes):
        owner = threads.get(row.get('ProcessThreadId'), {})
        tick = row['TimeStamp']
        if not owner or not thread_selected(owner, pid, tid) or not start <= tick < stop:
            continue
        point = dict(ph='i', name='Priority change', cat='priority', s='t', ts=timestamp(tick),
                     **lane(*thread_track(owner)), args=row)
        samples.append(point)
        counts['priority'] += 1
        placement = stock_placements.get(index)
        if schedule := priority_runs.get(row['ProcessThreadId']):
            stops, runs = schedule
            position = bisect_left(stops, tick)
            # Stock selects the first stop at or after the tick. Only publish
            # that core when the record witnesses the thread running there.
            if position == len(runs) or not runs[position]['Start'] <= tick < runs[position]['Stop']:
                continue
            run = runs[position]
            core = run['CpuCoreId']
            if 0 <= core < 4:
                placement = dict(CpuCoreId=core, ThreadBarId=run['ThreadBarId'])
        if placement:
            core = placement['CpuCoreId']
            samples.append(dict(point, cat='priority-core', **lane(*thread_track(owner, f'CPU {core} priority')),
                                args=dict(row, **placement)))
            counts['priority-core'] += 1

    for row in tables.get('Frame', ()):
        kind = row['FrameTypeId']
        name = frames.get(kind, f'Frame type {kind}')
        span('frame', row, name, 0, ('frame', kind), name)
    samples.sort(key=lambda row: (row['ts'], -row.get('dur', 0)))
    return dict(traceEvents=metadata + samples, displayTimeUnit='ns'), dict(events=dict(counts), clock_hz=clock)


def export_timeline(path, tables, window=None, pid=None, tid=None, *, pft_calls=(), priority_cores=False,
                    stock_priority_cores=False):
    trace, report = timeline_report(tables, window, pid, tid, pft_calls=pft_calls, priority_cores=priority_cores,
                                    stock_priority_cores=stock_priority_cores)
    with path.open('x', encoding='utf-8') as output:
        json.dump(trace, output, separators=(',', ':'))
        output.write('\n')
    return report
