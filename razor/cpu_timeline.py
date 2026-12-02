"""Export CPU timeline events and data for Occam's expanded graphs."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from itertools import groupby
import json
import mmap
from operator import itemgetter
from struct import pack, unpack

from cpu_markers import ULT_RESUME, ULT_WAIT, ULT_YIELD
from cpu_summary import (process_object_names, syscall_object_labels, syscall_search, thread_filter,
                         thread_selected, thread_visibility)


MARKER_CYCLE_EVENTS = frozenset((0x60, 0x61, 0x62, 0x66, 0x67, 0x80, 0x81, 0x82, 0x83, 0x84,
                                 0x85, 0x86, 0x8a, 0x8b))
CHART_TIME_METRICS = {'total-time': 'duration', 'inclusive-time': 'inclusive-time', 'exclusive-time': 'exclusive-time'}
FUNCTION_CHART_COUNTERS = {'calls': 'ExclusiveCallCount', 'syscalls': 'ExclusiveSyscallCount',
                           'interrupts': 'ExclusiveInterruptCount'}
MARKER_CHART_COUNTERS = {'calls': 'ExclusiveCallCount', 'context-switches': 'ExclusiveContextSwitchCount'}


def bar_plot_report(tables, points, id_field, window, pid, tid, order):
    if order is not None:
        points.sort(key=itemgetter('start_ticks', id_field))
    if order == 'length':
        points.sort(key=lambda row: -row['duration_ticks'])
    capture, = tables['CpuCapture']
    return dict(range=window, pid=pid, tid=tid, clock_rate=capture.get('ClockRate'), order=order,
                duration_ticks=sum(row['duration_ticks'] for row in points), points=points)


def chart_address(query):
    if query is None:
        return None
    try:
        return int(query, 0)
    except ValueError:
        return None


def chart_matches(query, address_query, name, address):
    return query is None or (address == address_query if address_query is not None else name == query)


def collapsed_chart(tables, values, query, window, pid, tid, metric, limit):
    rows = []
    for name, address, value in values:
        row = dict(name=name)
        if address is not None:
            row['address'] = address
        row['value'] = value
        rows.append(row)
    rows.sort(key=lambda row: (row['value'] is None, -(row['value'] or 0), row['name'], row.get('address', 0)))
    return dict(query=query, range=window, pid=pid, tid=tid, metric=metric,
                unit='pa-ticks' if metric in CHART_TIME_METRICS else 'count',
                clock_rate=tables['CpuCapture'][0].get('ClockRate'), rows=rows[:limit])


def collapsed_time_values(points, unavailable=()):
    totals = defaultdict(int)
    for point in points:
        totals[point['name'], point.get('address')] += point['duration_ticks']
    for identity in unavailable:
        totals[identity] = None
    return ((name, address, value) for (name, address), value in totals.items())


def direct_function_interrupts(records):
    """Recover chart IRQ counts from exports whose two IRQ columns alias."""
    from cpu_hierarchy import tree_index

    by_id, children = tree_index(records, 'FunctionRecordId', 'ParentFunctionRecordId')
    direct = {}
    for identity, row in by_id.items():
        if row['ObjectTypeId'] != 6:
            continue
        inclusive = row.get('InclusiveInterruptCount')
        child_counts = [by_id[child].get('InclusiveInterruptCount') for child in children.get(identity, ())]
        if inclusive is None or None in child_counts:
            direct[identity] = None
            continue
        own = inclusive - sum(child_counts)
        direct[identity] = own if own >= 0 else None
    return direct


def collapsed_counter_values(tables, records, query, pid, tid, metric, *, function, visible=None, logical_scopes=()):
    """Read the stock chart's direct counters from its selected hierarchy."""
    if 'Thread' not in tables:
        raise ValueError('Chart counters require saved physical thread owners')
    scopes = {(3, row['ProcessThreadId']) for row in tables['Thread']
              if thread_selected(row, pid, tid) and (visible is None or visible(row))}
    scopes.update(logical_scopes)
    column = (FUNCTION_CHART_COUNTERS if function else MARKER_CHART_COUNTERS)[metric]
    interrupt_counts = direct_function_interrupts(records) if function and metric == 'interrupts' else None
    address_query = chart_address(query) if function else None
    totals = {}
    for row in records:
        owner = row['ScheduledObjectTypeId'], row['ScheduledObjectId']
        if row['ObjectTypeId'] != (6 if function else 7) or owner not in scopes:
            continue
        name, address = row['ObjectName'], row['ObjectId'] if function else None
        if not chart_matches(query, address_query, name, address):
            continue
        key = name, address
        value = row.get(column) if interrupt_counts is None else interrupt_counts[row['FunctionRecordId']]
        previous = totals.get(key, 0)
        # A missing counter in any contribution leaves the collapsed total unavailable.
        totals[key] = None if previous is None or value is None else previous + value
    return ((name, address, value) for (name, address), value in totals.items())


def stock_return_started_counts(events, *, syscalls=None, interrupts=None):
    """Count named entries and the callers seeded by a stock range return."""
    if not events or events[0][0] != 'return':
        return None
    counts, stack = Counter(), []
    event_counters = {'syscall': syscalls, 'irq': interrupts}
    for kind, call, parent, function, caller in events:
        frame, parent_frame = (call, function), (parent, caller)
        if kind == 'call':
            if not stack or stack[-1] != parent_frame:
                return None
            stack.append(frame)
            counts[function] += 1
        elif kind == 'return':
            if stack and stack.pop() != frame:
                return None
            if not stack:
                # PSP2Razor 1022A1C0 seeds a caller with one invocation
                # when the selected stream returns out of its current root.
                stack.append(parent_frame)
                counts[caller] += 1
            elif stack[-1] != parent_frame:
                return None
        elif (counter := event_counters.get(kind)) is not None:
            if not stack or stack[-1] != frame:
                return None
            counter[function] += 1
        else:
            return None
    return counts


def stock_chart_symbol(stock, address, *, entry=False):
    names = stock.names(address, address + 2)
    if len(names) != 1:
        return None
    image, start, name, size = next(iter(names))
    mapped = stock.mapping(address, 2)
    if (mapped is None or mapped[0] != image or not start <= address <= start + size - 2
            or (entry and address != start)):
        return None
    return name, start


def stock_return_started_window(document, tables, history, decoder, window, pid, tid):
    """Prove an exception-free counter window in one recorded physical slice."""
    from cpu_hierarchy import PftWindow, stock_range_segments, stock_verify_physical_subtree_flows
    from pft_stock_callgraph import StockCallgraph

    anchors = PftWindow(document, tables, window)
    owners = stock_range_segments(document, anchors, lambda row: thread_selected(row, pid, tid))
    if len(owners) != 1:
        return None
    (owner, segments), = owners.items()
    if len(segments) != 1:
        return None
    segment, = segments
    bounds = anchors.bounds[segment]
    scope = anchors.segment_scopes.get(segment)
    if scope is None or not bounds[0] <= anchors.start < anchors.stop <= bounds[1]:
        return None
    owner_id = owner[0] << 32 | owner[1]
    if any(row['ProcessThreadId'] == owner_id and row['Start'] + anchors.base < bounds[1]
           and bounds[0] < row['Stop'] + anchors.base
           for label in ('FiberBar', 'UltBar') for row in tables.get(label, ())):
        return None
    clock = read_stock_chart_clocks(document, decoder.resolve()).get(segment)
    if clock is None:
        return None
    selected = [i for i, tick in enumerate(clock.ticks) if anchors.start <= tick <= anchors.stop]
    if not selected:
        return None
    first, after = selected[0], selected[-1] + 1
    offsets = clock.offsets
    if (first == 0 or after >= len(offsets) or selected != list(range(first, after))
            or clock.endpoints(offsets[first - 1], offsets[after], bounds, monotonic=True) is None):
        return None
    edges = dict.fromkeys(offsets[first:after])
    pairs, scoped = defaultdict(dict), []
    with history.open() as stream:
        next(stream)
        for event in map(json.loads, stream):
            if event.get('segment') != segment:
                continue
            at, kind = event['trace_offset'], event['kind']
            if kind in ('call', 'return'):
                pair = pairs[event['call_id']]
                if kind in pair:
                    return None
                pair[kind] = event
            if not offsets[first - 1] <= at < offsets[after]:
                continue
            if kind in ('boundary', 'fiber_switch', 'incomplete_call'):
                return None
            if kind in ('call', 'return') and at >= offsets[first]:
                if at not in edges or edges[at] is not None:
                    return None
                edges[at] = event
                scoped.append(event)
    if not scoped or scoped[0]['kind'] != 'return':
        return None
    positions = [bisect_left(offsets, row['trace_offset']) for row in scoped]
    tied = any(clock.ticks[i - 1] == clock.ticks[i] or clock.ticks[i] == clock.ticks[i + 1] for i in positions)
    if positions != sorted(positions) or tied:
        return None
    try:
        stock = StockCallgraph(document, hex(scoped[0]['function']))
    except ValueError:
        return None
    signature = (*owner, scope[1])
    events = []
    for event in scoped:
        call = event['call_id']
        enter, leave = (pairs[call].get(kind) for kind in ('call', 'return'))
        if (enter is None or leave is None or leave['function'] != enter['target']
                or leave['target'] != enter['return_address'] or enter['trace_offset'] >= leave['trace_offset']
                or leave.get('matched_resume_address') or leave.get('before_interrupt')
                or any((row['pid'], row['tid'], row['core']) != signature
                       or row.get('source_segment', segment) != segment
                       or row.get('unmapped_entry_offset') is not None
                       or any(row.get(key) for key in ('context_id', 'fiber_id', 'ult_id', 'fiber_context_unknown'))
                       for row in (enter, leave))):
            return None
        function = stock_chart_symbol(stock, enter['target'], entry=True)
        caller = stock_chart_symbol(stock, enter['call_site'])
        if (function is None or caller is None or function[0] != enter['symbol']
                or caller != stock_chart_symbol(stock, leave['target'])):
            return None
        events.append((event['kind'], call, enter['parent_call_id'], function, caller))
    if not stock_verify_physical_subtree_flows(document, decoder, segment, stock.selected[1], edges, offsets):
        return None
    return stock_return_started_counts(events)


def stock_return_started_wait(document, tables, history, decoder, window, pid, tid, load_graph):
    """Prove a selected return and named siblings across waits or IRQs."""
    from cpu_hierarchy import (PftWindow, stock_owned_syscall_intervals, stock_physical_return_gap,
                               stock_range_segments, stock_subtree_intervals)
    from pft import TRACE_EXCEPTION
    from pft_stock_callgraph import StockCallgraph

    anchors = PftWindow(document, tables, window)
    owners = stock_range_segments(document, anchors, lambda row: thread_selected(row, pid, tid))
    segments = owners.get((pid, tid), ())
    if not segments or len(owners) != 1:
        return None
    segments = sorted(segments, key=anchors.bounds.__getitem__)
    if any(segment not in anchors.segment_scopes for segment in segments):
        return None
    first, last = segments[0], segments[-1]
    left, right = anchors.bounds[first], anchors.bounds[last]
    if not (left[0] <= anchors.start < left[1] and right[0] <= anchors.stop):
        return None
    owner = pid << 32 | tid
    if any(row['ProcessThreadId'] == owner and row['Start'] + anchors.base < right[1]
           and left[0] < row['Stop'] + anchors.base
           for label in ('FiberBar', 'UltBar') for row in tables.get(label, ())):
        return None

    clocks = read_stock_chart_clocks(document, decoder.resolve())
    clip, timestamps = {}, {}
    for segment in segments:
        clock = clocks.get(segment)
        if clock is None:
            return None
        selected = [i for i, tick in enumerate(clock.ticks) if anchors.start <= tick <= anchors.stop]
        if segment == first:
            if not selected or selected[0] == 0:
                return None
            clip[segment] = clock.offsets[selected[0] - 1]
        else:
            clip[segment] = -1
        timestamps[segment] = {clock.offsets[i]: clock.ticks[i] for i in selected}

    pairs, scoped, boundaries = defaultdict(dict), [], []
    exceptions = defaultdict(list)
    with history.open() as stream:
        next(stream)
        for event in map(json.loads, stream):
            if (event.get('pid'), event.get('tid')) != (pid, tid):
                continue
            kind = event['kind']
            if kind in ('call', 'return'):
                pair = pairs[event['call_id']]
                if kind in pair:
                    return None
                pair[kind] = event
            segment = event.get('segment')
            if kind == 'boundary' and event.get('code') == TRACE_EXCEPTION:
                exceptions[segment].append(event)
            if segment not in clip:
                continue
            at = event['trace_offset']
            if at in timestamps[segment] and kind in ('call', 'return'):
                scoped.append((timestamps[segment][at], event))
            elif clip[segment] < at and kind in (
                    'boundary', 'fiber_switch', 'incomplete_call', 'call', 'return'):
                boundaries.append(event)
    scoped.sort(key=itemgetter(0))
    if len(scoped) < 2 or [event['kind'] for _, event in scoped[:2]] != ['return', 'call']:
        return None
    (early_tick, early), (wait_tick, wait) = scoped[:2]
    early_enter = pairs[early['call_id']].get('call')
    root = wait['parent_call_id']
    root_enter = pairs[root].get('call')
    if (early['segment'] != first or wait['segment'] != first or early_enter is None or root_enter is None
            or early_enter['parent_call_id'] != root):
        return None

    # A cutoff between physical runs or before any resumed flow needs a
    # selected exception with an independently witnessed continuation.
    without_flow = {segment for segment, ticks in timestamps.items() if not ticks}
    needs_handler = len(segments) < 2 or anchors.stop > right[1] or bool(without_flow)
    before_irq = None
    if needs_handler and not any(timestamps[segment].get(event['trace_offset'], 0) > wait_tick
                                 for segment in segments for event in exceptions[segment]):
        if len(segments) != 1 or anchors.stop >= right[1]:
            return None
        future = [event for event in exceptions[first] if event['trace_offset'] > wait['trace_offset']]
        if not future:
            return None
        before_irq = min(future, key=itemgetter('trace_offset'))

    try:
        graph = load_graph(root_enter['target'])
    except ValueError:
        return None
    tree = next((item for item in graph['invocations'] if item['call_id'] == root), None)
    if tree is None:
        return None
    irq_scope = bool(tree.get('inclusive_interrupts'))
    mixed = irq_scope and bool(tree['inclusive_syscalls'])
    if before_irq is not None and (not irq_scope or mixed):
        return None
    children = tree['children']
    early_index = next((i for i, item in enumerate(children) if item['call_id'] == early['call_id']), None)
    if early_index is None:
        return None
    early_node = children[early_index]
    early_timers = stock_owned_syscall_intervals(early_node, graph['syscall_intervals'])
    if early_timers is None or len(early_timers) > 1 or any(resume >= anchors.start for _, resume in early_timers):
        return None
    try:
        stock = StockCallgraph(document, hex(tree['address']))
    except ValueError:
        return None
    irq_frames, irq_restarts = {}, {}
    caller_span = caller_irq = None
    if irq_scope and not mixed:
        proof = stock_return_irq_spans(history, stock, tree, anchors, clocks, tables)
        if proof is None:
            return None
        spans, runs = proof
        irq_proof = stock_return_irq_timers(document, decoder, stock, tree, early['call_id'], spans, runs,
                                             anchors, clocks, exceptions, graph['interrupt_pa_ticks'])
        if irq_proof is None:
            return None
        irq_frames, irq_restarts = irq_proof
        if before_irq is not None:
            tick = graph['interrupt_pa_ticks'].get(str(wait['call_id']), ())
            clock = clocks[first]
            span = clock.endpoints(early['trace_offset'], before_irq['trace_offset'], left, monotonic=True)
            if (not tick or span != (early_tick, tick[0]) or not anchors.stop < tick[0]
                    or not stock_before_irq_packets(document, decoder, stock, first, clock, early, wait, before_irq)):
                return None
    else:
        proof = stock_subtree_intervals(tree, pairs, clocks, anchors, tables, graph['syscall_intervals'])
        if proof is None:
            return None
        spans, runs, _, _ = proof
        if mixed:
            later = stock_later_root_irq(document, decoder, stock, anchors, clocks, tree, spans, pairs,
                                         exceptions, graph.get('interrupt_pa_ticks', {}))
            if later is None:
                return None
            caller_span, caller_irq, irq_restarts = later
    selected_runs = [run for run in runs if run[0] < anchors.stop and anchors.start < run[1]]
    if (selected_runs != [(*anchors.bounds[s], anchors.segment_scopes[s][1]) for s in segments]
            or spans[early['call_id']][1] != early_tick
            or not spans[root][0] < anchors.start <= early_tick < wait_tick <= anchors.stop):
        return None

    caller_symbol = tree['name'], tree['address']
    if stock_chart_symbol(stock, early['target']) != caller_symbol:
        return None
    early_symbol = early_node['name'], early_node['address']
    events = [('return', early['call_id'], root, early_symbol, caller_symbol)]
    expected, timers, gaps = [(early_tick, early)], [], []
    pending_return = pending_handoff = None
    last_irq = pending_irq = None
    if early_timers and early_enter['segment'] != first:
        (trap, resume), = early_timers
        timers.append((early_enter['segment'], first, trap, resume, early_symbol))
    for timer in irq_frames.get(early['call_id'], ()):
        entered_in, resumed_in, _, resume, _ = timer
        if resume >= anchors.start:
            return None
        if entered_in != first and resumed_in == first:
            timers.append(timer)
    for child in children[early_index + 1:]:
        call = child['call_id']
        start, stop = spans[call]
        if start > anchors.stop:
            break
        enter, leave = (pairs[call][kind] for kind in ('call', 'return'))
        symbol = child['name'], child['address']
        if (child['children'] or child['elided_call_ids']
                or stock_chart_symbol(stock, enter['call_site']) != caller_symbol
                or stock_chart_symbol(stock, leave['target']) != caller_symbol):
            return None
        expected.append((start, enter))
        events.append(('call', call, root, symbol, caller_symbol))
        handler = stock_owned_syscall_intervals(child, graph['syscall_intervals'])
        if handler is None or len(handler) > 1:
            return None
        if handler:
            (trap, resume), = handler
            if trap <= anchors.stop:
                a, b = enter['segment'], leave['segment']
                if not start < trap < resume < stop or a not in segments:
                    return None
                middle = stock_wait_intermediate_run(anchors, runs, segments, a, b) if a != b else None
                if middle is not None:
                    if pending_handoff is not None or (resume <= anchors.stop and b not in segments):
                        return None
                    pending_handoff = enter, leave, middle
                    selected_path = [s for s in (a, middle, b) if s in segments]
                    gaps.extend(zip(selected_path, selected_path[1:]))
                elif resume > anchors.stop:
                    if a == b == last:
                        pending_return = history, enter, leave
                    elif stock_wait_handoff_runs(anchors, runs, segments, a, b, allow_migration=True):
                        if pending_handoff is not None:
                            return None
                        pending_handoff = enter, leave, None
                    else:
                        return None
                elif b not in segments:
                    return None
                if caller_span is not None and leave['trace_offset'] == caller_span[1] and b == caller_span[0]:
                    # The IRQ is counted only after the migrated SVC closes
                    # and the selected child returns to this caller.
                    if a == b or pending_handoff is not None or not stock_wait_handoff_runs(
                            anchors, runs, segments, a, b, allow_migration=True):
                        return None
                    pending_handoff = enter, leave, None
                if a != b and middle is None and b in segments:
                    gaps.append((a, b))
                timers.append((a, b, trap, resume, symbol))
                events.append(('syscall', call, root, symbol, caller_symbol))
        for timer in irq_frames.get(call, ()):
            a, b, at, resumed, _ = timer
            if at <= anchors.stop:
                if not start < at < resumed < stop or a not in segments:
                    return None
                if resumed > anchors.stop:
                    if a != b and not stock_wait_handoff_runs(anchors, runs, segments, a, b):
                        return None
                    if a == b and a != last:
                        return None
                    pending_irq = timer
                elif b not in segments:
                    return None
                last_irq = timer
                if a != b and b in segments:
                    gaps.append((a, b))
                timers.append(timer)
                events.append(('irq', call, root, symbol, caller_symbol))
        if stop <= anchors.stop:
            expected.append((stop, leave))
            events.append(('return', call, root, symbol, caller_symbol))
    if caller_irq is not None:
        timers.append(caller_irq)
        events.append(('irq', root, None, caller_symbol, None))
    if spans[children[-1]['call_id']][1] < anchors.stop:
        returned = pairs[root]['return']
        child = pairs[children[-1]['call_id']]['return']
        segment = returned['segment']
        keep = (segment, child['trace_offset'], returned['trace_offset'])
        return_tick = spans[root][1]
        includes_return = return_tick <= anchors.stop
        clock = clocks[segment]
        if (caller_span is None and child['segment'] == segment
                and (includes_return or clock.endpoints(*keep[1:], anchors.bounds[segment], monotonic=True) is None)
                and stock_terminal_caller_flow(document, decoder, stock, clock, child, returned)):
            caller_span = keep
        if includes_return:
            parent = stock_chart_symbol(stock, returned['target'])
            if caller_span != keep or parent is None or parent != stock_chart_symbol(stock, root_enter['call_site']):
                return None
            if anchors.stop > return_tick and not stock_physical_return_gap(
                    document, tables, history, decoder, returned, anchors, clock, return_tick):
                return None
            expected.append((return_tick, returned))
            events.append(('return', root, root_enter['parent_call_id'], caller_symbol, parent))
    checked_irq = caller_irq or pending_irq or (last_irq if len(segments) == 1 else None)
    if needs_handler and pending_handoff is None and checked_irq is None and (before_irq is None or not timers):
        return None
    if without_flow:
        if checked_irq is not None:
            flow_exempt = {checked_irq[1]}
        elif pending_handoff is not None:
            flow_exempt = {pending_handoff[1]['segment'], pending_handoff[2]}
        else:
            return None
        if without_flow - flow_exempt:
            return None
    if (scoped != expected or gaps != list(zip(segments, segments[1:]))
            or not stock_return_wait_packets(document, decoder, stock, anchors, segments, clocks,
                                             clip, exceptions, boundaries, timers, irq_restarts,
                                             pending_return=pending_return, pending_handoff=pending_handoff,
                                             checked_irq=checked_irq, caller_span=caller_span)):
        return None
    syscalls, interrupts = Counter(), Counter()
    counts = stock_return_started_counts(events, syscalls=syscalls, interrupts=interrupts)
    return ({symbol: (count, syscalls[symbol], interrupts[symbol]) for symbol, count in counts.items()}
            if counts is not None else None)


def stock_wait_handoff_runs(anchors, runs, selected, first, last, *, allow_migration=False):
    """Require adjacent witnessed runs on the same physical owner."""
    a, b = anchors.segment_scopes.get(first), anchors.segment_scopes.get(last)
    if (a is None or b is None or first == last or a[0] != b[0] or a[2:] != b[2:]
            or (a[1] != b[1] and not allow_migration)):
        return False
    source, dest = anchors.bounds[first], anchors.bounds[last]
    if not any(left == (*source, a[1]) and right == (*dest, b[1]) for left, right in zip(runs, runs[1:])):
        return False
    return (tuple(selected[-2:]) == (first, last) if last in selected else
            selected[-1] == first and anchors.stop <= dest[0])


def stock_wait_intermediate_run(anchors, runs, selected, first, last):
    """Find one extra run of the same wait on the destination core."""
    a, b = anchors.segment_scopes.get(first), anchors.segment_scopes.get(last)
    if a is None or b is None or a[0] != b[0] or a[2:] != b[2:] or a[1] == b[1]:
        return None
    first_run, last_run = (*anchors.bounds[first], a[1]), (*anchors.bounds[last], b[1])
    middle = next((mid for left, mid, right in zip(runs, runs[1:], runs[2:])
                   if left == first_run and right == last_run and mid[2] == b[1]), None)
    if middle is None:
        return None
    candidates = [s for s, span in anchors.bounds.items()
                  if span == middle[:2] and anchors.segment_scopes.get(s) == b]
    if len(candidates) != 1:
        return None
    carrier, = candidates
    path = [s for s in (first, carrier, last) if s in selected]
    expected = [s for s, run in zip((first, carrier, last), (first_run, middle, last_run)) if run[0] < anchors.stop]
    return carrier if path and path == expected == selected[-len(path):] else None


def stock_later_root_irq(document, decoder, stock, anchors, clocks, tree, spans, pairs, exceptions, interrupt_ticks):
    """Keep a later caller IRQ separate from its already completed child syscall."""
    root = tree['call_id']
    ticks = interrupt_ticks.get(str(root), ())
    children = tree['children']
    if (tree['inclusive_interrupts'] != 1 or tree.get('exclusive_interrupts') != 1 or len(ticks) != 1
            or not children or any(child.get('inclusive_interrupts') for child in children)):
        return None
    last = max((child['call_id'] for child in children), key=lambda call: spans[call][1])
    tick, = ticks
    if not spans[last][1] < tick < spans[root][1]:
        return None
    child_return, root_return = pairs[last]['return'], pairs[root]['return']
    segment = root_return['segment']
    if child_return['segment'] != segment:
        return None
    start, stop = child_return['trace_offset'], root_return['trace_offset']
    candidates = [event for event in exceptions[segment] if start < event['trace_offset'] < stop]
    if len(candidates) != 1:
        return None
    trap, = candidates
    offset, pc = trap['trace_offset'], trap.get('resume_pc')
    if (pc is None or stock_chart_symbol(stock, pc) != (tree['name'], tree['address'])
            or clocks[segment].endpoints(offset, offset, anchors.bounds[segment]) != (tick, tick)):
        return None
    member = next(row for i, row in enumerate(document.pft()) if i == segment)
    view = stock_fiber_packet_view(document, decoder, member)
    if stock_irq_exception_edges(stock, decoder, view, start + 1, stop) != [(offset, 6, 0)]:
        return None
    if anchors.stop <= spans[last][1]:
        return None, None, {}

    _, _, packet = view
    resumes = [at for at, address in zip(packet.flow_offsets, packet.targets) if offset < at < stop and address == pc]
    if len(resumes) != 1:
        return None
    resume, = resumes
    clock = clocks[segment]
    resume_time = clock.endpoints(resume, resume, anchors.bounds[segment])
    if resume_time is None or not tick < resume_time[0] < spans[root][1]:
        return None
    restarts = {(segment, at): pc for at in packet.counted_restarts if offset < at < resume}
    if (not stock_caller_irq_flow(document, decoder, stock, segment, view, clock, child_return, root_return,
                                  offset, resume, pc, restarts)
            or not stock_opaque_irq_packets(document, decoder, stock, {segment: member}, segment, segment,
                                             offset, resume, pc, restarts)):
        return None
    timer = (segment, segment, tick, resume_time[0], (tree['name'], tree['address'])) if tick <= anchors.stop else None
    return (segment, start, stop), timer, restarts


def stock_caller_irq_flow(document, decoder, stock, segment, view, clock, child, returned, trap, resume, pc, restarts):
    """Verify mapped caller flow on both sides of the IRQ despite a stock clock regression."""
    from cpu_archive import CODE_THUMB
    from cpu_hierarchy import stock_runtime_image_arguments, stock_verify_physical_subtree_flows
    from pft import ASYNC, TRACE_ON, VITA_ETMCCER, VITA_ETMIDR, decode_packets
    from tempfile import TemporaryDirectory

    info, raw, packet = view
    image, address, _, size = stock.selected
    start, stop = child['trace_offset'], returned['trace_offset']
    if (not stock.instruction_mode(image, address, size, CODE_THUMB)
            or bisect_right(clock.offsets, stop) == len(clock.offsets)
            or not stock_verify_physical_subtree_flows(document, decoder, segment, address,
                                                       {start: child, stop: returned}, clock.offsets)):
        return False
    offsets = packet.flow_offsets
    prefix = offsets[bisect_right(offsets, start):bisect_left(offsets, trap)]
    suffix = offsets[bisect_right(offsets, resume):bisect_left(offsets, stop)]
    if (not prefix or not suffix or {at for at in packet.waypoints if start < at < stop} != {prefix[-1]}
            or any(start < at < stop and (segment, at) not in restarts for at in packet.gaps)):
        return False
    before, after, ending, observed_restarts = [], [], [], set()

    def receive(kind, fields):
        at = fields[0]
        if at > stop:
            return False
        if kind == 'timestamp':
            return None
        if start < at < trap:
            before.append(fields if kind == 'range' else ())
        elif resume < at < stop:
            after.append(fields if kind == 'range' else ())
        elif at == stop:
            ending.append(fields if kind == 'range' else ())
        elif trap < at < resume and kind == 'boundary' and fields == [at, TRACE_ON, 0]:
            observed_restarts.add((segment, at))

    with TemporaryDirectory(prefix='occam-caller-irq-flow-') as directory:
        command = [str(decoder), '-', str(info['source'] + 1), str(info['configuration_words'][0]),
                   str(VITA_ETMIDR), str(VITA_ETMCCER), *stock_runtime_image_arguments(stock, directory)]
        decode_packets(command, receive, (ASYNC, raw), len(ASYNC))
    if len(ending) != 1 or not ending[0] or observed_restarts != restarts.keys():
        return False
    body = image, address, size
    return (stock_mapped_branch_span(stock, raw, packet, prefix, body, before, child['target'], pc,
                                     thumb=True, waypoint=True)
            and stock_mapped_branch_span(stock, raw, packet, suffix, body, after, pc, ending[0][1], thumb=True))


def stock_terminal_caller_flow(document, decoder, stock, clock, child, returned):
    """Witness the completed child's return, the caller tail, and its outer return."""
    from cpu_archive import CODE_ARM, CODE_THUMB
    from cpu_hierarchy import stock_runtime_image_arguments, stock_verify_physical_subtree_flows
    from pft import ASYNC, VITA_ETMCCER, VITA_ETMIDR, decode_packets
    from tempfile import TemporaryDirectory

    segment = returned['segment']
    start, stop = child['trace_offset'], returned['trace_offset']
    image, address, _, size = stock.selected
    thumb = stock.instruction_mode(image, address, size, CODE_THUMB)
    if (not start < stop or (not thumb and not stock.instruction_mode(image, address, size, CODE_ARM))
            or bisect_right(clock.offsets, stop) == len(clock.offsets)
            or not stock_verify_physical_subtree_flows(document, decoder, segment, address,
                                                       {start: child, stop: returned}, clock.offsets)):
        return False
    member = next(row for i, row in enumerate(document.pft()) if i == segment)
    info, raw, packet = stock_fiber_packet_view(document, decoder, member)
    if (bisect_left(packet.gaps, start) != bisect_right(packet.gaps, stop)
            or bisect_left(packet.exceptions, start) != bisect_right(packet.exceptions, stop)
            or any(start <= at <= stop for at in packet.waypoints)):
        return False

    flow, ending = [], []

    def receive(kind, fields):
        at = fields[0]
        if at > stop:
            return False
        if start < at <= stop and kind != 'timestamp':
            rows = ending if at == stop else flow
            rows.append(fields if kind == 'range' else ())

    with TemporaryDirectory(prefix='occam-terminal-caller-') as directory:
        command = [str(decoder), '-', str(info['source'] + 1), str(info['configuration_words'][0]),
                   str(VITA_ETMIDR), str(VITA_ETMCCER), *stock_runtime_image_arguments(stock, directory)]
        decode_packets(command, receive, (ASYNC, raw), len(ASYNC))
    if len(ending) != 1 or not ending[0] or not address <= ending[0][1] < ending[0][2] <= address + size:
        return False
    offsets = packet.flow_offsets[bisect_right(packet.flow_offsets, start):bisect_left(packet.flow_offsets, stop)]
    if not offsets:
        return not flow and child['target'] == ending[0][1]
    return stock_mapped_branch_span(stock, raw, packet, offsets, (image, address, size), flow, child['target'],
                                    ending[0][1], thumb=thumb)


def stock_return_irq_spans(history, stock, tree, anchors, clocks, tables):
    """Match the complete named IRQ subtree to its CPU scheduler bars."""
    frames = tuple(stock_chart_nodes(tree))
    children = tree['children']
    if (not children or any(child['children'] for child in children)
            or any(frame['elided_call_ids'] for frame in frames)
            or tree['inclusive_interrupts'] != sum(child.get('inclusive_interrupts', 0) for child in children)):
        return None
    intervals, segments = {}, set()
    for entry, returned, seed in stock_chart_calls(history, {frame['call_id'] for frame in frames}):
        if (returned.get('cycle_source') not in (None, 'ptm_scheduled_interrupt')
                or entry.get('context_id') is not None or returned.get('exclusive_syscalls')):
            return None
        point = stock_chart_endpoints(entry, returned, seed, anchors, stock, clocks)
        if point is None:
            return None
        intervals[entry['call_id']] = point
        segments.update((entry['segment'], returned['segment']))
    if len(intervals) != len(frames):
        return None
    scopes = {anchors.segment_scopes.get(segment) for segment in segments}
    if len(scopes) != 1 or None in scopes:
        return None
    scope, = scopes
    owner, core = scope[:2]
    start, stop = intervals[tree['call_id']]
    runs = sorted((*bounds, core) for segment, bounds in anchors.bounds.items()
                  if anchors.segment_scopes.get(segment) == scope and segment in clocks
                  and bounds[0] < stop and start < bounds[1])
    scheduled = sorted((row['Start'] + anchors.base, row['Stop'] + anchors.base, row['CpuCoreId'])
                       for row in tables.get('ThreadBar', ()) if row['ProcessThreadId'] == owner
                       and row['Start'] + anchors.base < stop and start < row['Stop'] + anchors.base)
    if (len(runs) < 2 or scheduled != runs or any(a[1] >= b[0] for a, b in zip(runs, runs[1:]))
            or stock_chart_running_spans(frames, intervals, [(a, b) for a, b, _ in runs]) is None):
        return None
    return intervals, runs


def stock_return_irq_timers(document, decoder, stock, tree, early, spans, runs,
                            anchors, clocks, exceptions, interrupt_ticks):
    """Witness the captured IRQ trap, raw branch, and resumed user PC."""
    from tempfile import TemporaryDirectory

    from cpu_hierarchy import stock_runtime_image_arguments
    from pft import (ASYNC, INTERRUPT_EXCEPTIONS, TRACE_ADDR_NACC, TRACE_EOT, TRACE_EXCEPTION,
                     TRACE_NO_SYNC, TRACE_ON, VITA_ETMCCER, VITA_ETMIDR, decode_packets)

    segments = []
    owner = tree['pid'] << 32 | tree['tid']
    for start, stop, core in runs:
        candidates = [s for s, bounds in anchors.bounds.items() if bounds == (start, stop)
                      and s in anchors.segment_scopes and anchors.segment_scopes[s][:2] == (owner, core)]
        if len(candidates) != 1:
            return None
        segments.append(candidates[0])
    members = {s: pair for s, pair in enumerate(document.pft()) if s in segments}
    cached, irq_restarts = {}, {}

    def lane(segment, maps):
        if segment not in cached:
            info, member = members[segment]
            command = [str(decoder.resolve()), '-', str(info['source'] + 1), str(info['configuration_words'][0]),
                       str(VITA_ETMIDR), str(VITA_ETMCCER)]
            raw = document.read(member)
            rows, branches, counted_restarts = [], {}, set()

            def instruction(kind, fields):
                if kind != 'timestamp':
                    rows.append((kind, fields))

            def branch(kind, fields):
                if kind == 'cycle' and fields[2] and fields[3] >= 0:
                    branches[fields[0]] = fields[3]
                elif kind == 'cycle_restart' and len(fields) == 3 and 0 < fields[2] < 0xffffffff:
                    counted_restarts.add(fields[0])

            decode_packets([*command, *maps], instruction, (ASYNC, raw), len(ASYNC))
            decode_packets([command[0], '--cycle-index', *command[1:]], branch, (ASYNC, raw), len(ASYNC))
            cached[segment] = rows, branches, counted_restarts
        return cached[segment]

    def resumed_after(source, at, pc, maps):
        origin = segments.index(source)
        for segment in segments[origin:origin + 2]:
            rows, branches, counted_restarts = lane(segment, maps)
            if segment == source:
                raw_traps = [fields for kind, fields in rows if kind == 'boundary' and fields[0] == at]
                if (len(raw_traps) != 1 or len(raw_traps[0]) != 4 or raw_traps[0][1:3] != [TRACE_EXCEPTION, pc]
                        or raw_traps[0][3] not in INTERRUPT_EXCEPTIONS):
                    return None
                rows = [row for row in rows if row[1][0] > at]
            else:
                # The archive supplies an I-sync at the beginning of the
                # verified next run. Its decoder framing is at offset zero.
                prefix = [('boundary', [0, TRACE_NO_SYNC, 1]), ('boundary', [0, TRACE_ON, 0]),
                          ('context', [0, 0, 0])]
                if rows[:len(prefix)] != prefix:
                    return None
                rows = rows[len(prefix):]
            for i, (kind, fields) in enumerate(rows):
                offset = fields[0]
                if kind == 'range':
                    clock = clocks[segment]
                    point = bisect_left(clock.offsets, offset)
                    if (fields[1] != pc or not 0 < point < len(clock.offsets)
                            or clock.offsets[point] != offset or branches.get(clock.offsets[point - 1]) != pc):
                        return None
                    return segment, clock.ticks[point - 1]
                if kind == 'boundary' and fields[1] == TRACE_ADDR_NACC:
                    continue
                if kind == 'boundary' and fields == [offset, TRACE_ON, 0] and offset in counted_restarts:
                    irq_restarts[segment, offset] = pc
                    continue
                if kind == 'boundary' and fields[1] == TRACE_EOT and i == len(rows) - 1:
                    break
                return None
            else:
                return None
        return None

    result = defaultdict(list)
    with TemporaryDirectory(prefix='occam-irq-resume-') as directory:
        maps = stock_runtime_image_arguments(stock, directory)
        for child in tree['children']:
            call = child['call_id']
            irqs = interrupt_ticks.get(str(call), ())
            if len(irqs) != child.get('inclusive_interrupts', 0):
                return None
            symbol = child['name'], child['address']
            start, stop = spans[call]
            for when in (irqs[-1:] if call == early else irqs):
                if when > anchors.stop:
                    continue
                traps = [(segment, event) for segment in segments for event in exceptions[segment]
                         if clocks[segment].endpoints(event['trace_offset'], event['trace_offset'],
                                                      anchors.bounds[segment]) == (when, when)]
                if len(traps) != 1:
                    return None
                (segment, trap), = traps
                pc = trap.get('resume_pc')
                if pc is None or stock_chart_symbol(stock, pc) != symbol:
                    return None
                resume = resumed_after(segment, trap['trace_offset'], pc, maps)
                if resume is None or not start < when < resume[1] < stop:
                    return None
                result[call].append((segment, resume[0], when, resume[1], symbol))
    return result, irq_restarts


def stock_return_wait_packets(document, decoder, stock, anchors, segments, clocks, clip, exceptions,
                              boundaries, timers, irq_restarts, *, pending_return=None, pending_handoff=None,
                              checked_irq=None, caller_span=None):
    from cpu_hierarchy import stock_physical_following_return
    from pft import ASYNC, TRACE_ADDR_NACC, TRACE_ON, VITA_ETMCCER, VITA_ETMIDR, decode_packets

    final = pending_handoff[1]['segment'] if pending_handoff is not None else segments[-1]
    middle = pending_handoff[2] if pending_handoff is not None else None
    if checked_irq is not None:
        final = checked_irq[1]
    slices = document.pft()
    if pending_handoff is not None:
        slices = list(slices)
        entry, returned, _ = pending_handoff
        first, last = entry['segment'], returned['segment']
        begin, end = anchors.bounds[first][0], anchors.bounds[last][0]
        owner = entry['pid'], entry['tid']
        recorded = sorted((info['timebase_words'][0], i) for i, (info, _) in enumerate(slices)
                          if (info['pid'], info['tid']) == owner and begin <= info['timebase_words'][0] <= end)
        path = [first, last] if middle is None else [first, middle, last]
        if [i for _, i in recorded] != path:
            return False
    members = {i: pair for i, pair in enumerate(slices) if i in segments or i in (middle, final)}
    targets, masked, traps = {}, defaultdict(list), set()

    def resume_packet(segment, tick, pc):
        if segment not in targets:
            info, member = members[segment]
            command = [str(decoder.resolve()), '--cycle-index', '-', str(info['source'] + 1),
                       str(info['configuration_words'][0]), str(VITA_ETMIDR), str(VITA_ETMCCER)]
            branches = {}

            def branch(kind, values):
                if kind == 'cycle' and values[2] and values[3] >= 0:
                    branches[values[0]] = values[3]

            decode_packets(command, branch, (ASYNC, document.read(member)), len(ASYNC))
            targets[segment] = branches
        # A stock PA tick can repeat in opaque kernel code. Only the
        # branch to the saved SVC continuation witnesses the resume.
        clock = clocks[segment]
        matches = [at for at, when in zip(clock.offsets, clock.ticks)
                   if when == tick and targets[segment].get(at) == pc]
        return matches[0] if len(matches) == 1 else None

    for first, last, entered, resumed, symbol in timers:
        clock, bounds = clocks[first], anchors.bounds[first]
        matches = [event for event in exceptions[first]
                   if clock.endpoints(event['trace_offset'], event['trace_offset'], bounds)
                   == (entered, entered)]
        if len(matches) != 1:
            return False
        trap, = matches
        at, pc = trap['trace_offset'], trap.get('resume_pc')
        if pc is None or stock_chart_symbol(stock, pc) != symbol:
            return False
        resume = resume_packet(last, resumed, pc)
        if resume is None:
            return False
        if (first, last, entered, resumed, symbol) == checked_irq:
            witnessed = (caller_span is not None and caller_span[0] == first == last
                         and caller_span[1] < at < resume < caller_span[2])
            if not witnessed and not stock_opaque_irq_packets(
                    document, decoder, stock, members, first, last, at, resume, pc, irq_restarts):
                return False
        elif (pending_handoff is not None and first == pending_handoff[0]['segment'] and last == final
              and symbol[1] == pending_handoff[0]['target']):
            entry, returned, _ = pending_handoff
            if not stock_pending_wait_handoff(document, decoder, stock, members, clocks[last], first, last, at,
                                              resume, pc, entry, returned):
                return False
            if middle is not None:
                nested = stock_wait_intermediate_irq(document, decoder, stock, members[middle])
                if nested is None or [event['trace_offset'] for event in exceptions[middle]] != [nested]:
                    return False
                at_irq = clocks[middle].endpoints(nested, nested, anchors.bounds[middle])
                if at_irq is None or not entered < at_irq[0] < resumed:
                    return False
                # Occam advances the physical cursor on this run's IRQ,
                # but the active SVC timer keeps its IRQ count unchanged.
                traps.add((middle, nested))
                masked[middle].append((-1, anchors.segment_sizes[middle]))
        elif resumed > anchors.stop:
            if first != last:
                return False
            elif pending_return is None:
                return False
            else:
                history, entry, returned = pending_return
                # The stock chart counts the trap while its timer is open.
                # Qualify the opaque interval through its actual resume.
                witnessed = stock_physical_following_return(document, stock, history, decoder,
                                                            entry, trap, anchors, clock)
                if witnessed is None or (witnessed[0], witnessed[2]) != (resumed, returned):
                    return False
        traps.add((first, at))
        if first == last:
            if resume <= at:
                return False
            masked[first].append((at, resume))
        else:
            if first in segments:
                masked[first].append((at, anchors.segment_sizes[first]))
            masked[last].append((-1, resume))

    clock = clocks[final]
    resume = max(stop for _, stop in masked[final])
    first_after_resume = bisect_right(clock.offsets, resume)
    after = next((clock.offsets[i] for i in range(first_after_resume, len(clock.offsets))
                  if clock.ticks[i] > anchors.stop), None)
    if after is None:
        return False
    for segment in segments:
        # Stock PA estimates can drift through kernel execution. Check the
        # mapped intervals between each verified trap and resume pair.
        clock = clocks[segment]
        bounds = anchors.bounds[segment]
        witnessed = caller_span[1:] if caller_span is not None and caller_span[0] == segment else None
        cursor = clip[segment]
        for start, stop in sorted(masked[segment]):
            if segment == segments[0] and start == -1:
                # The first return can close a wait that began before
                # selection. Its proved resume precedes the left cutoff.
                cursor = max(cursor, stop)
                continue
            if start < cursor or (cursor < start and
                    not stock_counter_flow_times(clock, cursor, start, bounds, witnessed)):
                return False
            cursor = stop
        if segment == final and not stock_counter_flow_times(clock, cursor, after, bounds, witnessed):
            return False
    for event in boundaries:
        segment, at = event['segment'], event['trace_offset']
        if (segment, at) in traps or (segment == final and at >= after):
            continue
        # Opaque kernel ranges and counted IRQ restarts are permitted
        # only within their matching witnessed handler interval.
        code, pc = event.get('code'), irq_restarts.get((segment, at))
        counted_irq_restart = code == TRACE_ON and pc is not None and event.get('resume_pc') == pc
        if ((code != TRACE_ADDR_NACC and not counted_irq_restart)
                or not any(start < at < stop for start, stop in masked[segment])):
            return False
    return True


def stock_counter_flow_times(clock, start, stop, bounds, witnessed):
    """Require monotonic clocks outside packet-verified caller flow."""
    if witnessed is None or stop <= witnessed[0] or start >= witnessed[1]:
        return clock.endpoints(start, stop, bounds, monotonic=True) is not None
    left, right = witnessed
    return (clock.endpoints(start, max(start, left), bounds, monotonic=True) is not None
            and clock.endpoints(min(stop, right), stop, bounds, monotonic=True) is not None)


def stock_before_irq_packets(document, decoder, stock, segment, clock, early, entry, trap):
    """Verify the selected return, open ARM child, and its first later IRQ."""
    from cpu_archive import CODE_ARM
    from cpu_hierarchy import stock_runtime_image_arguments, stock_verify_physical_subtree_flows
    from pft import ASYNC, INTERRUPT_EXCEPTIONS, TRACE_EXCEPTION, VITA_ETMCCER, VITA_ETMIDR, decode_packets
    from tempfile import TemporaryDirectory

    reply, link, boundary = (event['trace_offset'] for event in (early, entry, trap))
    target = entry['target']
    names = stock.names(target, target + 2)
    if len(names) != 1:
        return False
    image, start, name, size = next(iter(names))
    pc = trap.get('resume_pc')
    if (start != target or name != entry['symbol'] or pc is None or not start <= pc < start + size
            or not stock.instruction_mode(image, start, size, CODE_ARM)):
        return False

    member = next(row for i, row in enumerate(document.pft()) if i == segment)
    info, raw, packet = stock_fiber_packet_view(document, decoder, member)
    first, last = bisect_right(packet.flow_offsets, link), bisect_left(packet.flow_offsets, boundary)
    if (not 2 <= first < last < len(packet.flow_offsets)
            or tuple(packet.flow_offsets[first - 2:first]) != (reply, link)
            or packet.flow_offsets[last] != boundary or packet.branch_target(reply) != early['target']
            or bisect_left(packet.gaps, reply) != bisect_right(packet.gaps, boundary)
            or list(packet.exceptions[bisect_left(packet.exceptions, reply):bisect_right(packet.exceptions, boundary)])
            != [boundary]):
        return False
    waypoint = packet.flow_offsets[last - 1]
    if {at for at in packet.waypoints if reply <= at <= boundary} != {waypoint}:
        return False
    if not stock_verify_physical_subtree_flows(document, decoder, segment, stock.selected[1],
                                               {reply: early, link: entry}, clock.offsets):
        return False

    flows, exceptions = [], []

    def receive(kind, fields):
        at = fields[0]
        if at > boundary:
            return False
        if link < at < boundary and kind != 'timestamp':
            flows.append(fields if kind == 'range' else ())
        if at == boundary and kind == 'boundary':
            exceptions.append(fields)

    with TemporaryDirectory(prefix='occam-pre-irq-flow-') as directory:
        command = [str(decoder), '-', str(info['source'] + 1), str(info['configuration_words'][0]),
                   str(VITA_ETMIDR), str(VITA_ETMCCER), *stock_runtime_image_arguments(stock, directory)]
        decode_packets(command, receive, (ASYNC, raw), len(ASYNC))
    if len(exceptions) != 1 or len(exceptions[0]) != 4 or exceptions[0][:3] != [boundary, TRACE_EXCEPTION, pc]:
        return False
    if exceptions[0][3] not in INTERRUPT_EXCEPTIONS:
        return False
    return stock_arm_prefix_to_irq(stock, raw, packet, packet.flow_offsets[first:last], (image, start, size), flows, pc)


def stock_arm_prefix_to_irq(stock, raw, packet, offsets, body, flows, pc):
    """Validate ordinary ARM flow through periodic sync to the IRQ waypoint."""
    return stock_mapped_branch_span(stock, raw, packet, offsets, body, flows, body[1], pc, waypoint=True)


def stock_mapped_branch_span(stock, raw, packet, offsets, body, flows, start_pc, stop_pc, *, thumb=False,
                             waypoint=False):
    """Match archived branches and periodic syncs within one known function."""
    from cpu_hierarchy import stock_physical_gap_target

    image, start, size = body
    if not offsets:
        return False
    target = start_pc
    terminal = offsets[-1] if waypoint else None
    widths = (2, 4) if thumb else (4,)
    mode_mask, mode_bit = (1, 1) if thumb else (3, 0)
    rows = iter(flows)
    for at in offsets:
        if at in packet.sync_targets:
            if (packet.sync_targets[at] != target or raw[at] != 8
                    or raw[at + 1] & mode_mask != mode_bit or raw[at + 5] & 0x60):
                return False
            continue
        row = next(rows, None)
        if not row:
            return False
        _, begin, end, _, op, taken, width, _, _ = row
        if (row[0] != at or begin != target or not start <= begin <= end - width < end <= start + size
                or op != 0 or width not in widths):
            return False
        if at == terminal:
            return end == stop_pc and next(rows, None) is None
        if raw[at] & 0x81 != 0x80 or bool(taken) != (raw[at] & 2 == 0):
            return False
        site = end - width
        mapping = stock.mapping(site, width)
        if mapping is None or mapping[0] != image:
            return False
        word = stock.images[image][0][mapping[1]:mapping[1] + width]
        target = stock_physical_gap_target(stock, word, image, site, begin, end - begin, width, taken)
        if target is None:
            return False
    return not waypoint and target == stop_pc and next(rows, None) is None


def stock_opaque_irq_packets(document, decoder, stock, members, first, last, trap, resume, pc, restarts):
    """Prove that an IRQ emits no other event before its explicit user resume."""
    spans = ((first, trap, resume),) if first == last else ((first, trap, None), (last, 0, resume))
    for segment, begin, stop in spans:
        _, raw, packet = stock_fiber_packet_view(document, decoder, members[segment])
        end = len(raw) if stop is None else stop
        exceptions = packet.exceptions[bisect_left(packet.exceptions, begin):bisect_right(packet.exceptions, end)]
        if list(exceptions) != ([trap] if segment == first else []):
            return False
        if any(begin <= at <= end for at in packet.waypoints):
            return False
        if segment != first and 0 not in packet.sync_targets:
            return False
        for at in packet.gaps[bisect_left(packet.gaps, begin):bisect_right(packet.gaps, end)]:
            if (restarts.get((segment, at)) != pc or at not in packet.counted_restarts
                    or raw[at] != 8 or raw[at + 5] & 0x60 != 0x20):
                return False
            target = packet.restarts[at]
            if stock.image_ranges.overlaps(target, target + 2):
                return False
        left = bisect_right(packet.flow_offsets, begin) if segment == first else 0
        right = bisect_left(packet.flow_offsets, end)
        if not all(stock_opaque_trace_step(stock, raw, packet, packet.flow_offsets[i], packet.targets[i])
                   for i in range(left, right)):
            return False
    return packet.branch_target(resume) == pc and raw[resume] & 1 != 0


def stock_pending_wait_handoff(document, decoder, stock, members, clock, first, last, trap, resume, pc,
                               entry, returned):
    """Verify both opaque kernel packet legs of an open physical syscall."""
    from cpu_hierarchy import stock_loaded_import, stock_verify_physical_subtree_flows

    target = entry['target']
    mapped = stock.mapping(target, 12)
    at = returned['trace_offset']
    if (entry['segment'] != first or returned['segment'] != last or mapped is None
            or stock_loaded_import(stock, mapped[0], target) != ('syscall', pc)
            or not resume < at or bisect_right(clock.offsets, at) == len(clock.offsets)):
        return False
    source = stock_fiber_packet_view(document, decoder, members[first])
    _, raw, packet = source
    pos = bisect_right(packet.flow_offsets, trap)
    if (pos == len(packet.flow_offsets) or list(packet.exceptions[bisect_left(packet.exceptions, trap):]) != [trap]
            or bisect_left(packet.gaps, trap) < len(packet.gaps) or any(at >= trap for at in packet.waypoints)
            or packet.targets[pos] < 0 or not raw[packet.flow_offsets[pos]] & 1
            or not all(stock_opaque_trace_step(stock, raw, packet, packet.flow_offsets[i], packet.targets[i])
                       for i in range(pos, len(packet.flow_offsets)))
            or stock_irq_exception_edges(stock, decoder, source, trap, len(raw)) != [(trap, 5, pc)]):
        return False
    _, raw, packet = stock_fiber_packet_view(document, decoder, members[last])
    restart = packet.restarts.get(0)
    end = bisect_left(packet.flow_offsets, resume)
    if (list(packet.gaps[:bisect_right(packet.gaps, resume)]) != [0] or restart is None
            or raw[0] != 8 or raw[5] & 0x60 != 0x20 or stock.image_ranges.overlaps(restart, restart + 2)
            or (packet.exceptions and packet.exceptions[0] <= resume) or any(at <= resume for at in packet.waypoints)
            or packet.branch_target(resume) != pc or not raw[resume] & 1
            or not all(stock_opaque_trace_step(stock, raw, packet, packet.flow_offsets[i], packet.targets[i])
                       for i in range(end))):
        return False
    return stock_verify_physical_subtree_flows(document, decoder, last, target, {at: returned}, clock.offsets)


def stock_wait_intermediate_irq(document, decoder, stock, member):
    """Prove the whole intermediate run stays in kernel code around its sole IRQ."""
    view = stock_fiber_packet_view(document, decoder, member)
    _, raw, packet = view
    restart = packet.restarts.get(0)
    if (list(packet.gaps) != [0] or restart is None or raw[0] != 8 or raw[5] & 0x60 != 0x20
            or stock.image_ranges.overlaps(restart, restart + 2) or len(packet.exceptions) != 1):
        return None
    trap, = packet.exceptions
    point = bisect_left(packet.flow_offsets, trap)
    if not point or point == len(packet.flow_offsets) or packet.flow_offsets[point] != trap:
        return None
    waypoint = packet.flow_offsets[point - 1]
    if packet.waypoints != {waypoint}:
        return None
    if not all(stock_opaque_trace_step(stock, raw, packet, at, target)
               for at, target in zip(packet.flow_offsets, packet.targets) if at not in (waypoint, trap)):
        return None
    return trap if stock_irq_exception_edges(stock, decoder, view, 0, len(raw), require_opaque=True) == [(trap, 6, 0)] else None


def syscall_plot_report(tables, query, window=None, pid=None, tid=None, *, order='length',
                        include_threads=(), exclude_threads=()):
    """Return the duration bars and plot coordinates for one syscall."""
    filters, visible = thread_filter(tid, include_threads, exclude_threads)
    points = []
    for row in syscall_search(tables, query, window, pid, tid, visible=visible)['matches']:
        # The Bar Graph builds each value from the clipped endpoints, while
        # the Plot Graph gets its X coordinate from the original record.
        first, last = row['selected_start_ticks'], row['selected_stop_ticks']
        points.append(dict(SyscallBarId=row['SyscallBarId'], syscall_id=row['SyscallId'],
                           name=row['SyscallName'], pid=row['ProcessId'], tid=row['ThreadId'],
                           start_ticks=row['Start'], stop_ticks=row['Stop'],
                           selected_start_ticks=first, selected_stop_ticks=last,
                           duration_ticks=last - first))
    report = dict(query=query, **bar_plot_report(tables, points, 'SyscallBarId', window, pid, tid, order))
    if filters:
        report['thread_filter'] = filters
    return report


def thread_plot_report(tables, window, pid, tid, *, order='length', details=False, core=None,
                       include_threads=(), exclude_threads=()):
    """Return the running-duration points for the selected physical threads."""
    filters, visible = thread_filter(tid, include_threads, exclude_threads)
    owners = {row['ProcessThreadId']: row for row in tables.get('Thread', ())
              if thread_selected(row, pid, tid) and (visible is None or visible(row))}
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
    if filters:
        report['thread_filter'] = filters
    return report


def function_plot_child_spans(bar, entry, returned, children, context_edges=()):
    """Require a complete, physically contiguous call and known direct children."""
    segment = entry.get('source_segment', entry['segment'])
    core, owner = bar['EntryCore'], bar['ScheduledObjectId']
    cycles = bar['ActiveCycleCount']
    if (bar['ScheduledObjectTypeId'] != 3 or segment != returned['segment']
            or core not in range(4) or (bar['ProcessId'], bar['ThreadId'], core)
            != (returned.get('pid'), bar['ReturnThreadId'], bar['ReturnCore'])
            or not cycles or bar['ExclusiveCycleCount'] is None or returned.get('exclusive_syscalls')):
        return None
    context = entry.get('context_id')
    if context != returned.get('context_id'):
        return None
    if returned.get('cycle_source') == 'ptm_exception_boundaries':
        handler = returned.get('exception_handler_cycles')
        # The chart counts the physical running span, including a fully
        # recorded IRQ. PFT's active counter excludes that handler.
        if (children or not entry.get('symbol') or cycles != bar['ExclusiveCycleCount']
                or returned.get('exclusive_interrupts') != 1 or type(handler) is not int or handler <= 0
                or returned.get('elapsed_cycle_source') != 'ptm_waypoints'
                or returned.get('elapsed_end_offset') != returned.get('trace_offset')
                or returned.get('elapsed_cycles') != cycles + handler
                or bisect_left(context_edges, bar['Start']) != bisect_right(context_edges, bar['Stop'])):
            return None
        return []
    if returned.get('cycle_source') is not None or returned.get('exclusive_interrupts'):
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


def logical_function_plot_details(bar, entry, returned, children, anchors):
    """Qualify a complete named leaf within one recorded logical activation."""
    from cpu_hierarchy import stock_logical_pair

    kind, identity = bar['ScheduledObjectTypeId'], bar['ScheduledObjectId']
    segment = entry['segment']
    pid, tid, core = bar['ProcessId'], bar['ThreadId'], bar['EntryCore']
    carrier = pid << 32 | tid
    owner = anchors.segment_scopes.get(segment, ())
    if (kind not in (4, 5) or children or not entry.get('symbol') or owner[:2] != (carrier, core)
            or entry.get('context_id') != returned.get('context_id') or segment != returned['segment']
            or returned.get('elapsed_pa_stop_offset') != returned.get('trace_offset')
            or not stock_logical_pair((pid, tid, core), entry, returned)
            or returned['cycles'] <= 0 or returned['cycles'] != returned.get('exclusive_cycles')):
        return None
    starts, stops = anchors.logical_runs.get(((kind, identity), carrier), ((), ()))
    start, stop = bar['Start'] + anchors.base, bar['Stop'] + anchors.base
    run = bisect_right(starts, start) - 1
    if run < 0 or not starts[run] < start < stop < stops[run]:
        return None
    return dict(ChildSpans=[], LogicalRun=(starts[run] - anchors.base, stops[run] - anchors.base))


def interrupted_fiber_plot_details(bar, entry, returned, anchors, thread_runs, context_edges, contexts, segments,
                                    children, *, child_witnesses=()):
    """Keep elapsed and running time across observed preemptions of one Fiber activation."""
    pid, tid = bar['ProcessId'], bar['ThreadId']
    carrier = pid << 32 | tid
    fiber = entry.get('fiber_id')
    if (bar['ScheduledObjectTypeId'] != 4 or fiber is None or returned.get('fiber_id') != fiber
            or bar['ScheduledObjectId'] != (pid << 32 | fiber) or returned.get('ult_id') is not None
            or bar['EntryCore'] != bar['ReturnCore'] or returned.get('cycle_source') != 'ptm_scheduled_interrupt'
            or returned.get('target') != entry.get('return_address')
            or any(returned.get(key) for key in ('before_interrupt', 'matched_resume_address', 'fiber_context_unknown'))
            or returned.get('elapsed_pa_stop_offset') != returned.get('trace_offset')):
        return None
    start, stop = bar['Start'], bar['Stop']
    owned = [row for row in contexts.get((3, carrier), ()) if row['Start'] < stop and start < row['Stop']]
    activations = [row for row in contexts.get((4, bar['ScheduledObjectId']), ())
                   if row['Start'] < stop and start < row['Stop']]
    if len(owned) != 1 or len(activations) != 1 or owned[0] is not activations[0]:
        return None
    activation, = owned
    if (not activation['Start'] < start < stop < activation['Stop']
            or any(activation.get(key) in (None, 255) for key in ('StartFiberUltIncidentId', 'StopFiberUltIncidentId'))):
        return None
    runs = interrupted_plot_runs(bar, entry, returned, anchors, thread_runs.get(carrier, ()),
                                 context_edges.get(carrier, ()), segments, carrier=carrier)
    if runs is None:
        return None
    details = dict(RunningSpans=runs, LogicalRun=(activation['Start'], activation['Stop']),
                   LogicalChildren=tuple(children), InclusiveOnly=True)
    if len(children) != len(child_witnesses):
        return details
    spans, previous, cycles = [], start, 0
    for child in child_witnesses:
        if child is None or child['ticks'] is None or child['cycles'] is None or child['core'] != bar['EntryCore']:
            return details
        first, last = child['ticks']
        if not previous <= first < last <= stop:
            return details
        parts = stock_chart_span_parts((first, last), runs)
        if not parts:
            return details
        spans.extend(parts)
        previous, cycles = last, cycles + child['cycles']
    if bar['ActiveCycleCount'] - cycles == bar['ExclusiveCycleCount']:
        details.pop('InclusiveOnly')
        details['ChildSpans'] = spans
    return details


def ult_migration_carrier_spans(bar, entry, returned, anchors, schedule):
    """Validate the two measured running spans of a complete migrating ULT invocation."""
    spans = returned.get('elapsed_pa_active_spans')
    if (returned.get('elapsed_pa_active_span_source') != 'raw_ult_migration' or not isinstance(spans, list)
            or len(spans) != 2 or any(not isinstance(span, list) or len(span) != 2
                                     or any(type(tick) is not int for tick in span) for span in spans)):
        return None
    (start, out), (resume, stop) = [(a - anchors.base, b - anchors.base) for a, b in spans]
    if ((start, stop) != (bar['Start'], bar['Stop']) or not start < out < resume < stop
            or out - start + stop - resume != bar['ActiveCycleCount']
            or returned.get('target') != entry.get('return_address')):
        return None
    pid = bar['ProcessId']
    entry_tid, return_tid = bar['ThreadId'], bar['ReturnThreadId']
    old, new = pid << 32 | entry_tid, pid << 32 | return_tid
    first = entry.get('source_segment', entry['segment'])
    last = returned['segment']
    if (old == new or first == last or schedule is None
            or anchors.segment_scopes.get(first, ())[:2] != (old, bar['EntryCore'])
            or anchors.segment_scopes.get(last, ())[:2] != (new, bar['ReturnCore'])):
        return None
    starts, activations = schedule
    position = bisect_right(starts, start) - 1
    if not 0 <= position < len(starts) - 1:
        return None
    (owner1, begin1, end1), (owner2, begin2, end2) = activations[position:position + 2]
    if ((owner1, owner2) != (old, new) or not begin1 < start < out < end1 <= begin2 < resume < stop < end2):
        return None
    return ((entry_tid, bar['EntryCore'], start, out), (return_tid, bar['ReturnCore'], resume, stop)), (
        (entry_tid, begin1, end1), (return_tid, begin2, end2))


def ult_migration_plot_details(bar, proof, children):
    carriers, activations = proof
    running = tuple((a, b) for _, _, a, b in carriers)
    details = dict(RunningSpans=running, LogicalCarrierRuns=activations, InclusiveOnly=True)
    if any(child is None for child in children) or bar['ExclusiveCycleCount'] is None:
        return details
    child_spans, cycles = [], 0
    for child_cycles, parts in children:
        if sum(b - a for a, b in parts) != child_cycles or any(
                not any(lo <= a < b <= hi for lo, hi in running) for a, b in parts):
            return details
        child_spans.extend(parts)
        cycles += child_cycles
    child_spans.sort()
    if (bar['ActiveCycleCount'] - cycles == bar['ExclusiveCycleCount']
            and all(left[1] <= right[0] for left, right in zip(child_spans, child_spans[1:]))):
        details.update(ChildSpans=child_spans, InclusiveOnly=False)
    return details


def ult_same_run_active_span(bar, entry, returned, anchors):
    """Accept a direct child's elapsed span only where its active count is exact."""
    from cpu_hierarchy import stock_logical_pair

    pid, tid, core = (bar[key] for key in ('ProcessId', 'ThreadId', 'EntryCore'))
    segment = entry['segment']
    ticks = bar['Stop'] - bar['Start']
    if (entry['segment'] == returned['segment'] and returned.get('elapsed_pa_raw_companion_edges') == ['entry', 'return']
            and returned.get('elapsed_pa_start_cpu_hz') == returned.get('elapsed_pa_stop_cpu_hz') == 333_000_000
            and (pid << 32 | tid, core) == anchors.segment_scopes.get(segment, ())[:2]
            and stock_logical_pair((pid, tid, core), entry, returned) and returned['cycles'] == ticks):
        return ((bar['Start'], bar['Stop']),)
    return None


def function_logical_scope(row):
    if 'LogicalRun' in row:
        return dict(scheduled_object_type_id=row['ScheduledObjectTypeId'], scheduled_object_id=row['ScheduledObjectId'],
                    logical_run=row['LogicalRun'])
    if 'LogicalCarrierRuns' in row:
        return dict(scheduled_object_type_id=5, scheduled_object_id=row['ScheduledObjectId'],
                    return_tid=row['ReturnThreadId'], logical_carrier_runs=row['LogicalCarrierRuns'],
                    running_spans=row['RunningSpans'])
    return {}


def function_plot_report(tables, bars, query, window, pid, tid, *, order='length', metric=None,
                         include_threads=(), exclude_threads=(), unavailable_functions=None):
    """Use exact witnessed PFT call bars for the function-duration graph."""
    filters, visible = thread_filter(tid, include_threads, exclude_threads)
    game = None
    if filters:
        game = tables['CpuCapture'][0].get('GameProcessId')
        if game is None:
            raise ValueError('Filtered function plots require the recorded game process ID')
        if pid is None:
            pid = game
    address = chart_address(query)
    left, right = window if window is not None else (0, (1 << 64) - 1)
    points = []
    unavailable_self = 0
    for row in bars:
        if not thread_selected(row, pid, tid):
            continue
        if visible is not None and (row['ProcessId'] != game or not visible(row)):
            continue
        if not chart_matches(query, address, row['FunctionName'], row['FunctionAddress']):
            continue
        start, stop = row.get('StockPlotStart', row['Start']), row.get('StockPlotStop', row['Stop'])
        first, last = max(start, left), min(stop, right)
        duration = sum(max(0, min(last, run_stop) - max(first, run_start))
                       for run_start, run_stop in row.get('RunningSpans', ((start, stop),)))
        if not duration:
            continue
        if row.get('ElapsedOnly') and metric != 'duration':
            if metric == 'exclusive-time':
                unavailable_self += 1
            if unavailable_functions is not None:
                unavailable_functions.add((row['FunctionName'], row['FunctionAddress']))
            continue
        if metric == 'duration':
            # The SDK's expanded Duration includes gaps between running slices.
            duration = last - first
        elif metric == 'exclusive-time':
            if 'StockChildSpans' not in row and (row.get('InclusiveOnly') or any(
                    a < last and first < b for a, b in row.get('UnknownChildSpans', ()))):
                unavailable_self += 1
                if unavailable_functions is not None:
                    unavailable_functions.add((row['FunctionName'], row['FunctionAddress']))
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
            if 'RawPaCompanionEdges' in row:
                point['raw_pa_companion_edges'] = row['RawPaCompanionEdges']
            point.update(function_logical_scope(row))
            if 'StockPlotStart' in row:
                point.update(measured_start_ticks=row['Start'], start_source=row.get('StockPlotSource', 'stock_entry_tie'))
            if 'StockPlotStop' in row:
                point['measured_stop_ticks'] = row['Stop']
            if 'StockReturnCallId' in row:
                point['stock_return_call_id'] = row['StockReturnCallId']
            points.append(point)
    report = dict(query=query, **bar_plot_report(tables, points, 'CallId', window, pid, tid, order))
    if metric is not None:
        report['metric'] = metric
    if unavailable_self:
        report['unavailable_self_calls'] = unavailable_self
    if filters:
        report['thread_filter'] = filters
    return report


def function_chart_report(tables, bars, records, query, window, pid, tid, *, metric, limit=None,
                          include_threads=(), exclude_threads=(), return_started_counts=None, logical_scopes=()):
    unavailable_self = 0
    filters, visible = thread_filter(tid, include_threads, exclude_threads)
    if return_started_counts is not None:
        address_query = chart_address(query)
        metric_index = {'calls': 0, 'syscalls': 1, 'interrupts': 2}[metric]
        values = ((name, address, counts[metric_index])
                  for (name, address), counts in return_started_counts.items()
                  if chart_matches(query or None, address_query, name, address))
    elif metric in FUNCTION_CHART_COUNTERS:
        values = collapsed_counter_values(tables, records, query or None, pid, tid, metric,
                                          function=True, visible=visible, logical_scopes=logical_scopes)
    else:
        unavailable = set()
        plot = function_plot_report(tables, bars, query or None, window, pid, tid, order=None,
                                    metric=CHART_TIME_METRICS[metric],
                                    include_threads=include_threads, exclude_threads=exclude_threads,
                                    unavailable_functions=unavailable)
        values = collapsed_time_values(plot['points'], unavailable)
        unavailable_self = plot.get('unavailable_self_calls', 0)
    report = collapsed_chart(tables, values, query, window, pid, tid, metric, limit)
    if unavailable_self:
        report['unavailable_self_calls'] = unavailable_self
    if filters:
        report['thread_filter'] = filters
    return report


def function_search_report(tables, bars, query, window=None, pid=None, tid=None, *, limit=None,
                           include_threads=(), exclude_threads=()):
    """Find and rank complete, timed invocations by their full elapsed spans."""
    filters, visible = thread_filter(tid, include_threads, exclude_threads)
    try:
        address = int(query, 0) & ~1
    except ValueError:
        addresses = {row['FunctionAddress'] for row in bars if row['FunctionName'] == query}
        if len(addresses) > 1:
            raise ValueError(f'Function {query!r} matches more than one recorded address. Select an address.')
        address = next(iter(addresses), None)
    first, last = window if window is not None else (0, (1 << 64) - 1)
    by_thread = defaultdict(list)
    for row in bars:
        if (row['FunctionAddress'] != address or not thread_selected(row, pid, tid)
                or (visible is not None and not visible(row))):
            continue
        start, stop = row.get('StockPlotStart', row['Start']), row.get('StockPlotStop', row['Stop'])
        if start is not None and stop is not None and start < stop:
            native_cursor = row['ScheduledObjectTypeId'] == 3 or 'StockPlotStart' in row or 'StockPlotStop' in row
            by_thread[row['ProcessId'], row['ThreadId'], native_cursor].append((start, stop, row))
    matches = []
    for (owner, thread, native_cursor), candidates in by_thread.items():
        # Stock seeks on Stop after its per-thread producer orders by Start.
        # Measured logical invocations use elapsed overlap across activations.
        candidates.sort(key=lambda bar: (bar[0], -bar[1]))
        position = bisect_left([stop for _, stop, _ in candidates], first) if native_cursor else 0
        for index in range(position, len(candidates)):
            start, stop, row = candidates[index]
            if start >= last:
                break
            if stop <= first:
                continue
            selected_start, selected_stop = max(first, start), min(last, stop)
            point = dict(CallId=row['CallId'], address=address, name=row['FunctionName'], pid=owner, tid=thread,
                         cpu_core_id=row['EntryCore'], start_ticks=start, stop_ticks=stop, duration_ticks=stop - start,
                         selected_start_ticks=selected_start, selected_stop_ticks=selected_stop,
                         selected_duration_ticks=selected_stop - selected_start, coordinate_source='measured')
            if row.get('ReturnCore') is not None and row['ReturnCore'] != row['EntryCore']:
                point['return_cpu_core_id'] = row['ReturnCore']
            point.update(function_logical_scope(row))
            if 'StockPlotStart' in row or 'StockPlotStop' in row:
                point.update(coordinate_source='stock', measured_start_ticks=row['Start'], measured_stop_ticks=row['Stop'],
                             start_source=row.get('StockPlotSource', 'stock_entry_tie'))
            if 'StockReturnCallId' in row:
                point['stock_return_call_id'] = row['StockReturnCallId']
            if 'RawPaCompanionEdges' in row:
                point['raw_pa_companion_edges'] = row['RawPaCompanionEdges']
            matches.append(point)
    matches.sort(key=lambda row: (-row['duration_ticks'], row['start_ticks'], row['CallId']))
    report = dict(query=query, range=window, pid=pid, tid=tid, clock_rate=tables['CpuCapture'][0].get('ClockRate'),
                  order='longest', total_matches=len(matches), matches=matches[:limit])
    if filters:
        report['thread_filter'] = filters
    return report


def apply_stock_function_chart_coordinates(document, decoder, history, bars, anchors, query, mode, *,
                                           stock_trees=(), tables=None, syscall_intervals=None):
    """Apply proved SDK chart coordinates while preserving measured bounds."""
    from pft_stock_callgraph import StockCallgraph

    # Stock chart cursors are keyed by physical PID/TID. A joined ULT
    # invocation has independent measured coordinates on both carriers.
    bars[:] = [row for row in bars if 'LogicalCarrierRuns' not in row]
    stock = StockCallgraph(document, query)
    address = stock.selected[1]
    clocks = None
    elapsed = {row['CallId']: row for row in bars if row.get('ElapsedOnly') and row['FunctionAddress'] == address}
    if elapsed:
        bars[:] = [row for row in bars if row['CallId'] not in elapsed]
        if mode == 'ties':
            clocks = read_stock_chart_clocks(document, decoder)
            bars.extend(stock_irq_elapsed_chart(document, decoder, history, elapsed, anchors, stock, clocks))
    if any('LogicalRun' in row for row in bars):
        logical = {row['CallId']: row for row in bars
                   if 'LogicalRun' in row and row['FunctionAddress'] == address} if mode == 'ties' else {}
        if logical and clocks is None:
            clocks = read_stock_chart_clocks(document, decoder)
        apply_stock_logical_function_chart(history, bars, anchors, stock, clocks, logical)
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
               and 'LogicalRun' not in row and ('RunningSpans' in row) == irq_clock and not row.get('ChildSpans')}
    if mode == 'ties' and tables is not None:
        if anchors.logical_bars is not None:
            incident = {'sceUltUlthreadYield': ULT_YIELD, 'sceUltSemaphoreAcquire': ULT_WAIT}.get(stock.selected[2])
            if incident is not None:
                bars.extend(stock_ult_carrier_chart(document, tables, history, anchors, stock, clocks, decoder, incident))
            elif stock.selected[2] == 'sceFiberReturnToThread':
                bars.extend(stock_fiber_local_returns(document, tables, history, anchors, stock, clocks, decoder))
        if anchors.logical_bars is not None or tables.get('FiberBar') or tables.get('UltBar'):
            bars.extend(stock_logical_carrier_chart(document, tables, history, anchors, stock, clocks, decoder, bars))
    if not targets and not stock_trees:
        return
    if clocks is None:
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
              or not (before.get('elapsed_stop_pa_ticks') == start < stop)):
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
            # A one-tick call becomes an empty stock span and must stay out of the chart.
            bar['StockPlotStart'] = bar['Start'] + 1


def read_stock_chart_clocks(document, decoder):
    from pft import require_stock_clock_index, stock_pa_clocks

    require_stock_clock_index(decoder)
    return stock_pa_clocks(document, [(i, info, data) for i, (info, data) in enumerate(document.pft())], decoder)


def stock_irq_elapsed_chart(document, decoder, history, targets, anchors, stock, clocks, *, counter_window=None):
    """Use the matching physical chart entry, preceding return, and resumed return."""
    from cpu_hierarchy import stock_logical_named_edge, stock_logical_pair

    frames = defaultdict(dict)
    for bar, prior, cursor, entry, returned in stock_chart_candidates(history, targets, descendants=frames):
        first, last = entry['segment'], returned['segment']
        owner = (entry['pid'], entry['tid'], entry['core'])
        if (prior['segment'] != first or cursor['segment'] != first
                or entry['parent_call_id'] is None or prior['parent_call_id'] != entry['parent_call_id']
                or cursor.get('context_id') != entry.get('context_id')
                or not stock_logical_pair(owner, prior, cursor) or stock_logical_named_edge(stock, prior) is None
                or stock_logical_named_edge(stock, entry) != stock.selected
                or returned['target'] != entry['return_address']):
            continue
        left = clocks[first]
        start, preceding, stop = entry['trace_offset'], cursor['trace_offset'], returned['trace_offset']
        position = bisect_left(left.offsets, start)
        if not position or left.offsets[position - 1] != preceding:
            continue
        opening = left.endpoints(preceding, start, anchors.bounds[first], monotonic=True)
        closing = clocks[last].endpoints(stop, stop, anchors.bounds[last])
        if opening is None or closing is None:
            continue
        begin = opening[1] + (opening[0] == opening[1]) - anchors.base
        end = closing[0] - anchors.base
        first_run, last_run = bar['RunningSpans']
        if first_run[0] <= begin < first_run[1] <= last_run[0] <= end <= last_run[1]:
            if counter_window is not None and not opening[0] - anchors.base <= counter_window[0] < counter_window[1] <= end:
                continue
            # Stock inclusive time is the overlap with its physical
            # ThreadBars. A measured active count still requires trace.
            result = dict(bar, StockPlotStart=begin, StockPlotStop=end, StockPlotSource='stock_irq_reentry',
                          ElapsedOnly=False)
            counter_proof = {} if counter_window is not None else None
            children = stock_irq_chart_children(document, decoder, anchors, stock, clocks[last], entry, returned,
                                                (begin, end), frames[entry['call_id']].values(),
                                                counter_proof=counter_proof)
            if children is not None:
                result['StockChildSpans'] = children
                if counter_proof:
                    events = stock_irq_counted_events(decoder, anchors, stock, clocks, entry, returned, cursor,
                                                      counter_proof)
                    if events is not None:
                        result['StockRangeEvents'] = events
            yield result


def stock_irq_chart_children(document, decoder, anchors, stock, clock, entry, returned, selected, frames, *,
                             counter_proof=None):
    """Verify the resumed instruction stream covers the complete named subtree."""
    from cpu_hierarchy import stock_logical_named_edge, stock_logical_pair

    image, address, _, size = stock.selected
    regions = stock.images[image][1]['regions']
    if len(regions) != 1 or any(metadata['symbols'] for i, (_, metadata) in enumerate(stock.images) if i != image):
        return None
    region, = regions
    first, last = entry['segment'], returned['segment']
    owner = entry['pid'], entry['tid'], entry['core']
    trap = returned['observed_active_prefix_stop_offset']
    stop = returned['trace_offset']
    image_start, image_stop = region['address'], region['address'] + region['bytes']
    sections = list(document.pft())
    left_info, left_raw, left = stock_fiber_packet_view(document, decoder, sections[first])
    info, raw, right = stock_fiber_packet_view(document, decoder, sections[last])
    transfers = [(at, target) for at, target in zip(right.flow_offsets, right.targets)
                 if 0 <= at <= stop and image_start <= target < image_stop]
    if (not transfers or list(right.gaps[:bisect_right(right.gaps, stop)]) != [0]
            or any(at >= entry['trace_offset'] for at in left.gaps)
            or any(at >= trap and image_start <= target < image_stop
                   for at, target in zip(left.flow_offsets, left.targets))
            or any(at >= trap and image_start <= target < image_stop for at, target in left.sync_targets.items())
            or any(at <= stop and image_start <= target < image_stop for at, target in right.sync_targets.items())):
        return None
    branch, resumed = transfers[0]
    root = (address, address + size)
    if (not 0 < branch < stop or not root[0] <= resumed < root[1]
            or bisect_left(right.exceptions, branch) != bisect_right(right.exceptions, stop)
            or not stock_irq_empty_prefix(stock, decoder, left_info, left_raw, left, entry, root, trap, resumed)):
        return None
    calls, returns = [], {stop: returned['target']}
    return_bodies = {stop: root}
    edges = []
    for child, reply in frames:
        function = stock_logical_named_edge(stock, child)
        if (reply is None or not stock_logical_pair(owner, child, reply)
                or child['segment'] != last or reply['segment'] != last
                or not branch < child['trace_offset'] < reply['trace_offset'] < stop
                or function is None):
            return None
        calls.append(child)
        returns[reply['trace_offset']] = reply['target']
        return_bodies[reply['trace_offset']] = function[1], function[1] + function[3]
        edges.extend(((child['trace_offset'], True, child), (reply['trace_offset'], False, child)))
    if (len(edges) != len({offset for offset, _, _ in edges})
            or not stock_fiber_chart_flows(stock, decoder, info, raw, right, ((branch, stop, resumed),), calls,
                                           returns, return_bodies=return_bodies)):
        return None
    edges.sort(key=itemgetter(0))
    children, stack = [], []
    previous = selected[0]
    bounds = anchors.bounds[last]
    root_id = entry['call_id']
    for offset, entering, child in edges:
        time = clock.endpoints(offset, offset, bounds)
        if time is None:
            return None
        tick = time[0] - anchors.base
        if tick < previous:
            return None
        if entering:
            parent = stack[-1][0] if stack else root_id
            if child['parent_call_id'] != parent:
                return None
            tick += tick == previous
            stack.append((child['call_id'], tick))
        else:
            if not stack or stack[-1][0] != child['call_id']:
                return None
            _, start = stack.pop()
            if not selected[0] < start < tick < selected[1]:
                return None
            if not stack:
                children.append((start, tick))
        previous = tick
    if stack or any(left[1] > right[0] for left, right in zip(children, children[1:])):
        return None
    if counter_proof is not None:
        counter_proof.update(left=(left_info, left_raw, left), right=(info, raw, right), resume=branch,
                             game_edges=[(at, 0, child['target']) if entering else (at, 4, returns[at])
                                         for at, entering, child in edges])
    return tuple(children)


def stock_irq_exception_edges(stock, decoder, view, first, last, *, require_opaque=False):
    from cpu_hierarchy import stock_runtime_image_arguments
    from pft import ASYNC, INTERRUPT_EXCEPTIONS, SYSCALL_EXCEPTIONS, TRACE_EXCEPTION
    from pft import VITA_ETMCCER, VITA_ETMIDR, decode_packets
    from tempfile import TemporaryDirectory

    info, raw, packet = view
    expected = [at for at in packet.exceptions if first <= at < last]
    edges = []
    mapped = False

    def receive(kind, row):
        nonlocal mapped
        at = row[0]
        if at >= last:
            return False
        if require_opaque and first <= at and (kind == 'range' or (kind == 'context' and row != [0, 0, 0])):
            mapped = True
            return False
        if kind == 'boundary' and first <= at and row[1] == TRACE_EXCEPTION and len(row) == 4:
            if row[3] in SYSCALL_EXCEPTIONS:
                edges.append((at, 5, row[2]))
            elif row[3] in INTERRUPT_EXCEPTIONS:
                edges.append((at, 6, 0))

    with TemporaryDirectory(prefix='occam-irq-counters-') as directory:
        command = [str(decoder), '-', str(info['source'] + 1), str(info['configuration_words'][0]),
                   str(VITA_ETMIDR), str(VITA_ETMCCER), *stock_runtime_image_arguments(stock, directory)]
        decode_packets(command, receive, (ASYNC, raw), len(ASYNC))
    return edges if not mapped and [at for at, _, _ in edges] == expected else None


def stock_opaque_trace_step(stock, raw, packet, at, target):
    """Recognize a flow step that stays outside the archived executable images."""
    if target >= 0:
        return not stock.image_ranges.overlaps(target, target + 2)
    if at in packet.sync_targets:
        pc = packet.sync_targets[at]
        return raw[at] == 8 and not raw[at + 5] & 0x60 and not stock.image_ranges.overlaps(pc, pc + 2)
    return raw[at] & 0x81 == 0x80


def stock_opaque_syscall_spans(stock, view, trace):
    """Locate the opaque handler steps that cannot emit a stock timed event."""
    from cpu_archive import CODE_ARM
    from struct import unpack_from

    _, raw, packet = view
    spans = []
    for offset, kind, resume in trace:
        if kind != 5 or not resume:
            continue
        point = bisect_left(packet.flow_offsets, offset)
        if not 0 < point < len(packet.flow_offsets) - 1 or packet.flow_offsets[point] != offset:
            continue
        site = packet.arm_waypoint_addresses.get(packet.flow_offsets[point - 1])
        if site is None or site + 4 != resume:
            continue
        mapped = stock.mapping(site, 8)
        if mapped is None or not stock.instruction_mode(mapped[0], site, 8, CODE_ARM):
            continue
        if unpack_from('<II', stock.images[mapped[0]][0], mapped[1]) != (0xef000000, 0xe12fff1e):
            continue
        leave = packet.flow_offsets[point + 1]
        target = packet.branch_target(leave)
        if target is None or not raw[leave] & 1 or stock.image_ranges.overlaps(target, target + 2):
            continue
        following = bisect_right(packet.exceptions, offset)
        limit = (bisect_left(packet.flow_offsets, packet.exceptions[following])
                 if following < len(packet.exceptions) else len(packet.flow_offsets))
        home = next((i for i in range(point + 2, limit) if packet.targets[i] == resume), None)
        if home is None:
            continue
        arrive = packet.flow_offsets[home]
        if (not raw[arrive] & 1 or bisect_left(packet.gaps, offset) != bisect_right(packet.gaps, arrive)
                or any(leave < at < arrive for at in packet.waypoints)):
            continue

        if all(stock_opaque_trace_step(stock, raw, packet, packet.flow_offsets[i], packet.targets[i])
               for i in range(point + 2, home)):
            # Keep the departure and matching kind-9 return as ordering
            # fences. The steps between them stay in unknown kernel code.
            spans.append((leave, arrive))
    return spans


def stock_irq_counted_events(decoder, anchors, stock, clocks, entry, returned, cursor, proof):
    """Locate the complete counted event sequence in a certified physical IRQ handoff."""
    first, last = entry['segment'], returned['segment']
    trap = returned['observed_active_prefix_stop_offset']
    source_exceptions = stock_irq_exception_edges(stock, decoder, proof['left'], trap, len(proof['left'][1]))
    resumed_exceptions = stock_irq_exception_edges(stock, decoder, proof['right'], 0, proof['resume'])
    if (not source_exceptions or resumed_exceptions is None or source_exceptions[0] != (trap, 6, 0)
            or any(kind != 5 for _, kind, _ in (*source_exceptions[1:], *resumed_exceptions))):
        return None
    preceding, stop = cursor['trace_offset'], returned['trace_offset']
    legs = (
        (first, preceding, [(preceding, 4, cursor['target']), (entry['trace_offset'], 0, entry['target']),
                            *source_exceptions]),
        (last, 0, [*resumed_exceptions, *proof['game_edges'], (stop, 4, returned['target'])]),
    )
    events = []
    for (segment, origin, trace), view in zip(legs, (proof['left'], proof['right'])):
        clock = clocks[segment]
        opaque = stock_opaque_syscall_spans(stock, view, trace)
        next_flow = bisect_left(clock.offsets, origin)
        latest = 0
        for offset, kind, address in trace:
            position = bisect_left(clock.offsets, offset)
            if opaque:
                previous = max((clock.ticks[i] for i in range(next_flow, position)
                                if not any(a < clock.offsets[i] < b for a, b in opaque)), default=0)
            else:
                previous = max(clock.ticks[next_flow:position], default=0)
            latest = max(latest, previous)
            next_flow = position
            time = clock.endpoints(offset, offset, anchors.bounds[segment])
            if time is None:
                return None
            function = None
            if kind in (0, 4):
                names = stock.names(address, address + 2)
                if len(names) != 1:
                    return None
                _, address, name, _ = next(iter(names))
                function = name, address
            events.append((time[0] - anchors.base, latest - anchors.base, kind, function))
    return events


def clipped_stock_irq_counters(events, window):
    """Replay stock counts in a proof with its sole IRQ before the syscall entries."""
    low, high = window
    counters, stack = {}, []
    for when, latest, kind, function in events:
        if not low <= when <= high:
            continue
        if latest > high:
            # An earlier unclassified hardware step could make the
            # original event visitor stop before the regressed event.
            return None
        if kind in (0, 4):
            if kind == 4 and stack:
                stack.pop()
            if kind == 0 or not stack:
                stack.append(function)
                counters.setdefault(function, [0, 0, 0])[0] += 1
            elif stack[-1] != function:
                return None
        elif stack:
            counters[stack[-1]][kind - 4] += 1
    return counters


def stock_saved_irq_range_counts(document, tables, history, decoder, bars, query, window, pid, tid):
    """Select one complete physical IRQ window from a validated saved invocation history."""
    from cpu_hierarchy import PftWindow
    from pft_stock_callgraph import StockCallgraph

    stock = StockCallgraph(document, query)
    targets = {row['CallId']: row for row in bars
               if row.get('ElapsedOnly') and row['FunctionAddress'] == stock.selected[1]
               and thread_selected(row, pid, tid)
               and row['RunningSpans'][0][0] <= window[0] < window[1] <= row['RunningSpans'][-1][1]}
    if not targets:
        return None
    anchors = PftWindow(document, tables, window)
    clocks = read_stock_chart_clocks(document, decoder)
    candidates = [r['StockRangeEvents'] for r in stock_irq_elapsed_chart(
        document, decoder, history, targets, anchors, stock, clocks, counter_window=window)
                  if 'StockRangeEvents' in r]
    return clipped_stock_irq_counters(candidates[0], window) if len(candidates) == 1 else None


def stock_irq_empty_prefix(stock, decoder, info, raw, packet, entry, body, trap, resumed):
    """Prove that the owned prefix reaches the saved IRQ PC without a nested call."""
    from cpu_archive import CODE_THUMB
    from cpu_hierarchy import stock_runtime_image_arguments
    from pft import ASYNC, INTERRUPT_EXCEPTIONS, TRACE_EXCEPTION, VITA_ETMCCER, VITA_ETMIDR, decode_packets
    from tempfile import TemporaryDirectory

    rows, boundary = [], []
    point = entry['trace_offset']
    expected = [at for at in packet.flow_offsets if point < at < trap]

    def receive(kind, values):
        at = values[0]
        if at > trap:
            return False
        if point < at < trap and kind != 'timestamp':
            rows.append(values if kind == 'range' else [])
        if at == trap and kind == 'boundary':
            boundary.append(values)

    with TemporaryDirectory(prefix='occam-irq-prefix-') as directory:
        command = [str(decoder), '-', str(info['source'] + 1), str(info['configuration_words'][0]),
                   str(VITA_ETMIDR), str(VITA_ETMCCER), *stock_runtime_image_arguments(stock, directory)]
        decode_packets(command, receive, (ASYNC, raw), len(ASYNC))
    if (not rows or any(not row for row in rows) or [row[0] for row in rows] != expected
            or rows[0][1] != body[0] or len(boundary) != 1 or len(boundary[0]) != 4
            or boundary[0][:3] != [trap, TRACE_EXCEPTION, resumed] or boundary[0][3] not in INTERRUPT_EXCEPTIONS):
        return False
    return all(body[0] <= start < end <= body[1] and op == 0
               and stock.instruction_mode(stock.selected[0], start, end-start, CODE_THUMB)
               for _, start, end, _, op, *_ in rows)


def stock_fiber_local_returns(document, tables, history, anchors, stock, clocks, decoder):
    """Reconstruct a suspended Fiber chart frame on its physical carrier's cursor."""
    from cpu_hierarchy import stock_loaded_import, stock_open_import_edge
    selected = stock.selected
    if stock_loaded_import(stock, selected[0], selected[1]) is not None:
        return
    active, running, finished = {}, defaultdict(list), []
    frames = defaultdict(dict)
    switches = defaultdict(list)
    terminators = defaultdict(list)
    capture_calls = {'sceRazorCpuSync', 'sceRazorCpuStopCapture', 'sceKernelDelayThread'}
    imported_calls = capture_calls | {'sceFiberRun'}
    with history.open() as stream:
        header = json.loads(next(stream))
        for event in map(json.loads, stream):
            kind = event['kind']
            segment = event.get('segment')
            if kind == 'call':
                if event['target'] == selected[1] or event.get('symbol') in imported_calls or (
                        event.get('fiber_id') is not None and event.get('symbol')):
                    active[event['call_id']] = event
            elif kind in ('return', 'incomplete_call'):
                entry = active.pop(event['call_id'], None)
                if entry is None:
                    continue
                if entry['target'] == selected[1]:
                    finished.append((entry, event))
                elif entry.get('symbol') in capture_calls:
                    terminators[entry['segment']].append((entry, event))
                elif kind == 'return' and entry['segment'] == segment:
                    if entry.get('symbol') == 'sceFiberRun':
                        running[segment].append((entry, event))
                    else:
                        frames[segment][event['call_id']] = entry, event
            elif kind == 'fiber_switch':
                switches[segment].append(event)
    if not finished:
        return
    saved = set(header['segments']) & anchors.complete_segments
    segments = list(document.pft())
    schedules = thread_run_index(tables, {row['pid'] << 32 | row['tid'] for row, _ in finished}, stock_order=True)
    projected, flushes = set(), set()
    for entry, measured in finished:
        segment, point = entry['segment'], entry['trace_offset']
        pid, tid, core = entry['pid'], entry['tid'], entry['core']
        fiber = entry.get('fiber_id')
        carrier = pid << 32 | tid
        if (fiber is None or segment not in saved or anchors.segment_scopes.get(segment, ())[:2] != (carrier, core)
                or segment not in running or stock_open_import_edge(stock, entry) != selected
                or measured.get('pid') != pid or measured.get('fiber_id') != fiber
                or (measured['kind'] == 'return' and
                    (measured['tid'] == tid or measured['target'] != entry['return_address']))
                or (measured['kind'] == 'incomplete_call' and measured.get('reason') != 'end_of_fiber_trace')):
            continue
        departed = [e for e in switches[segment] if (e['pid'], e['tid'], e['core']) == (pid, tid, core)
                    and e.get('previous_fiber_id') == fiber
                    and 'fiber_id' not in e and e['restored'] and point < e['trace_offset']]
        if not departed:
            continue
        leave = departed[0]['trace_offset']
        candidates = [(a, b) for a, b in running[segment] if a['trace_offset'] < point < leave < b['trace_offset']
                      and all((r['pid'], r['tid'], r['core']) == (pid, tid, core) for r in (a, b))
                      and b['target'] == a['return_address'] and not any(a.get(k) or b.get(k) for k in
                                                                     ('ult_id', 'fiber_id', 'before_interrupt',
                                                                      'matched_resume_address'))]
        if len(candidates) != 1:
            continue
        (runner, resumed), = candidates
        edge = stock_open_import_edge(stock, runner)
        if edge is None or edge[2] != 'sceFiberRun' or stock_loaded_import(stock, edge[0], edge[1]) is not None:
            continue
        identity = (4, pid << 32 | fiber), carrier
        activations = anchors.logical_runs.get(identity)
        bounds = anchors.bounds[segment]
        if activations is None or carrier not in schedules:
            continue
        stops, runs = schedules[carrier]
        base = anchors.base
        first, last = (tick - base for tick in bounds)
        index = bisect_left(stops, last)
        if (index == len(runs) or runs[index]['Start'] != first or stops[index] != last
                or runs[index]['CpuCoreId'] != core):
            continue

        info, raw, packet = stock_fiber_packet_view(document, decoder, segments[segment])
        if clocks is None:
            from pft_stock_clock import stock_slice_order

            try:
                stock_slice_order([(i, *part) for i, part in enumerate(segments)])
            except ValueError:
                return
            clocks = read_stock_chart_clocks(document, decoder)
        clock = clocks[segment]
        known = anchors.endpoints(entry, measured)
        start, end = (tick - base for tick in known) if known is not None else (None, None)
        row = dict(CallId=entry['call_id'], ProcessId=pid, ThreadId=tid, ScheduledObjectTypeId=3,
                   ScheduledObjectId=carrier, EntryCore=core, ReturnCore=core, FunctionAddress=selected[1],
                   FunctionName=selected[2], Start=start, Stop=end, RunningSpans=((first, last),))

        flush = stock_fiber_flush_coordinates(stock, decoder, info, raw, packet, anchors, clocks,
                                             entry, measured, runner, resumed, departed[0],
                                             frames[segment], running[segment], switches, finished)
        if flush is not None:
            opening, child_entry, closing, return_offset = flush
            projected.add(entry['call_id'])
            flushes.add((segment, return_offset))
            begin, child, stop = (value - base for value in (opening, child_entry, closing))
            yield dict(row, StockPlotStart=begin, StockPlotStop=stop, StockChildSpans=((child, stop),),
                       StockPlotSource='stock_fiber_stack_flush')
            continue
        if len(departed) != 1:
            continue

        resume, address = resumed['trace_offset'], resumed['target']
        first_branch = entry.get('next_range_offset')
        if (type(first_branch) is not int or not point < first_branch < leave
                or (target := packet.branch_target(first_branch)) is None or stock.image_ranges.overlaps(target, target + 2)
                or packet.branch_target(leave) != departed[0]['target']
                or packet.branch_target(resume) != address):
            continue
        transfer = next(((at, target) for at, target in zip(packet.flow_offsets, packet.targets)
                         if at > resume and target >= 0), None)
        if transfer is None:
            continue
        stop, target = transfer
        if (stock.image_ranges.overlaps(target, target + 2)
                or any(point <= at <= stop for at in (*packet.gaps, *packet.exceptions, *packet.sync_targets))
                or any(point < at < resume and target >= 0 and stock.image_ranges.overlaps(target, target + 2)
                       for at, target in zip(packet.flow_offsets, packet.targets))):
            continue
        span = clock.endpoints(point, stop, bounds, monotonic=True)
        resumed_tick = clock.endpoints(resume, resume, bounds)
        if span is None or resumed_tick is None:
            continue
        start_tick, stop_tick = span
        # Keep the entry tie independent of the unavailable instructions.
        earlier = bisect_left(clock.offsets, point)
        if (max(clock.ticks[:earlier], default=0) >= start_tick or not any(
                begin <= start_tick <= end <= resumed_tick[0] for begin, end in zip(*activations))):
            continue
        if not stock_fiber_caller_return(stock, decoder, info, raw, packet, entry, runner, address, resume, stop):
            continue
        projected.add(entry['call_id'])
        yield dict(row, StockPlotStart=start_tick - base, StockPlotStop=stop_tick - base,
                   StockPlotSource='stock_fiber_local_return')

    if terminators and any(entry['call_id'] not in projected for entry, _ in finished):
        if clocks is None:
            from pft_stock_clock import stock_slice_order

            try:
                stock_slice_order([(i, *part) for i, part in enumerate(segments)])
            except ValueError:
                return
            clocks = read_stock_chart_clocks(document, decoder)
        yield from stock_fiber_cursor_drains(document, decoder, segments, saved, schedules, anchors, clocks, stock,
                                             finished, frames, switches, terminators, projected, flushes)


def stock_fiber_caller_return(stock, decoder, info, raw, packet, entry, runner, address, resume, stop):
    names = stock.names(runner['call_site'], runner['return_address'])
    if len(names) != 1:
        return False
    (caller,) = names
    return stock_fiber_chart_flows(stock, decoder, info, raw, packet, ((resume, stop, address),),
                                  (entry, runner), {stop: None}, caller=caller)


def stock_fiber_packet_view(document, decoder, section):
    from pft import ASYNC, VITA_ETMCCER, VITA_ETMIDR, WaypointCycles, decode_packets

    info, member = section
    raw = document.read(member)
    packet = WaypointCycles('gray', archived_sync=info['timebase_words'][1])
    command = [str(decoder), '--cycle-index', '-', str(info['source'] + 1), str(info['configuration_words'][0]),
               str(VITA_ETMIDR), str(VITA_ETMCCER)]
    decode_packets(command, packet.feed, (ASYNC, raw), len(ASYNC))
    return info, raw, packet


def stock_fiber_cursor_drains(document, decoder, segments, saved, schedules, anchors, clocks, stock,
                              imports, frames, switches, terminators, projected, flushes):
    """Close the physical cursor at the last admitted event of a verified capture tail."""
    from cpu_hierarchy import stock_loaded_import, stock_logical_named_edge, stock_logical_pair, stock_open_import_edge

    def is_import(call, name):
        known = stock_open_import_edge(stock, call)
        return known is not None and known[2] == name and stock_loaded_import(stock, known[0], known[1]) is None

    by_run = defaultdict(list)
    for segment in saved:
        if segment in anchors.segment_scopes:
            owner, core = anchors.segment_scopes[segment][:2]
            by_run[(owner, core, *anchors.bounds[segment])].append(segment)

    for entry, measured in imports:
        segment, point = entry['segment'], entry['trace_offset']
        pid, tid, core = (entry[k] for k in ('pid', 'tid', 'core'))
        owner, fiber = pid << 32 | tid, entry.get('fiber_id')
        if (entry['call_id'] in projected or segment not in saved or owner not in schedules or fiber is None
                or anchors.segment_scopes.get(segment, ())[:2] != (owner, core)
                or measured.get('fiber_id') != fiber or not is_import(entry, 'sceFiberReturnToThread')):
            continue
        base = anchors.base
        begin, finish = anchors.bounds[segment]
        stops, runs = schedules[owner]
        index = bisect_left(stops, finish - base)
        if (index not in (len(runs) - 1, len(runs) - 2) or runs[index]['Start'] != begin - base
                or stops[index] != finish - base or runs[index]['CpuCoreId'] != core):
            continue
        final_run = runs[-1]
        final_bounds = final_run['Start'] + base, final_run['Stop'] + base
        last = by_run[(owner, final_run['CpuCoreId'], *final_bounds)]
        if len(last) != 1:
            continue
        final, = last
        continued = final != segment
        if continued:
            # The first run's cursor was reset by the independently proved flush.
            if (measured['kind'] != 'incomplete_call' or measured.get('reason') != 'end_of_fiber_trace'
                    or final_run['CpuCoreId'] != core):
                continue
        else:
            peer_segment = measured['segment']
            if (measured['kind'] != 'return' or measured['pid'] != pid or measured['tid'] == tid
                    or measured['target'] != entry['return_address'] or peer_segment not in saved
                    or anchors.segment_scopes.get(peer_segment, ())[:2] != (pid << 32 | measured['tid'], measured['core'])
                    or sum(r['restored'] and r.get('fiber_id') == fiber and r.get('previous_tid') == tid
                           and r.get('previous_core') == core and r['tid'] == measured['tid']
                           and r['trace_offset'] < measured['trace_offset'] for r in switches[peer_segment]) != 1):
                continue

        left, right = clocks[segment], clocks[final]
        position = bisect_left(left.offsets, point)
        if not position:
            continue
        prior = left.offsets[position - 1]
        opened = left.endpoints(prior, point, (begin, finish), monotonic=True)
        if opened is None or opened[0] >= opened[1]:
            continue
        opening = opened[1]
        calls = [entry]
        returns = {}
        bounds = [(point - 1, point, None)]
        if continued:
            if (segment, prior) not in flushes:
                continue
        else:
            peers = [(a, b) for a, b in frames[segment].values()
                     if a['parent_call_id'] == entry['parent_call_id'] and a.get('fiber_id') == fiber
                     and b['trace_offset'] == prior and stock_logical_pair((pid, tid, core), a, b)
                     and stock_logical_named_edge(stock, a) is not None]
            if len(peers) != 1:
                continue
            a, b = peers[0]
            calls.append(a)
            returns[prior] = b['target']
            bounds[0] = a['trace_offset'] - 1, point, None
        departures = [r for r in switches[segment] if r.get('previous_fiber_id') == fiber and r['tid'] == tid
                      and r['core'] == core and r['restored'] and 'fiber_id' not in r and point < r['trace_offset']]
        if len(departures) != 1:
            continue
        departed, = departures

        tail = stock_fiber_capture_tail(stock, decoder, document, segments[final], terminators[final], right,
                                       (pid, tid, core))
        if tail is None:
            continue
        synced, reply, stopped, coordinates, final_view = tail
        sync_tick, reply_tick, stop_tick = coordinates
        if not final_bounds[0] <= sync_tick <= final_bounds[1]:
            continue
        closing = max(tick for tick in coordinates if tick <= final_bounds[1])
        view = stock_fiber_packet_view(document, decoder, segments[segment]) if continued else final_view
        info, raw, packet = view
        exit_at = entry.get('next_range_offset')
        if (type(exit_at) is not int or not point < exit_at < departed['trace_offset']
                or not stock_fiber_opaque_branch(stock, packet, exit_at)
                or packet.branch_target(departed['trace_offset']) != departed['target']
                or any(bounds[0][0] < at for at in packet.gaps)):
            continue
        mapped = stock_fiber_mapped_branches(stock, packet, point)
        if not mapped:
            continue
        resume, destination = mapped[0]
        if (resume <= departed['trace_offset'] or destination == entry['return_address']
                or not stock_fiber_interior_address(stock, destination)):
            continue
        resuming = left.endpoints(resume, resume, (begin, finish))
        activations = anchors.logical_runs.get(((4, pid << 32 | fiber), owner), ((), ()))
        if resuming is None or not opening < resuming[0] < sync_tick:
            continue
        # The stock PA estimate of an opaque branch can drift from the Fiber
        # scheduler clock. The first proved physical import bounds the exit.
        exit_bound = resuming[0] if continued else sync_tick
        if not any(a <= opening <= b <= exit_bound for a, b in zip(*activations)):
            continue

        if continued:
            waiting = stock_fiber_drain_wait(stock, decoder, view, final_view, terminators[segment], (pid, tid, core),
                                             final, synced, reply, stopped, resume, destination, left, (begin, finish),
                                             bounds, calls, returns)
            if waiting is None:
                continue
            children = [(waiting, closing)]
        else:
            paired = (reply['trace_offset'], reply['target'])
            if (mapped != [(resume, destination), paired]
                    or any(bounds[0][0] < at <= stopped['trace_offset'] for at in (*packet.exceptions, *packet.sync_targets))):
                continue
            bounds.extend(((resume, synced['trace_offset'], destination),
                           (reply['trace_offset'], stopped['trace_offset'], reply['target'])))
            if not stock_fiber_chart_flows(stock, decoder, info, raw, packet, bounds,
                                           (*calls, synced, stopped), returns):
                continue
            children = [(sync_tick, min(reply_tick, closing))]
        running = tuple((r['Start'], r['Stop']) for r in runs[index:])
        parts = tuple(part for a, b in children for part in stock_chart_span_parts((a - base, b - base), running))
        elapsed = anchors.endpoints(entry, measured)
        start, end = (tick - base for tick in elapsed) if elapsed is not None else (None, None)
        yield dict(CallId=entry['call_id'], ProcessId=pid, ThreadId=tid, ScheduledObjectTypeId=3,
                   ScheduledObjectId=owner, EntryCore=core, ReturnCore=core, FunctionAddress=stock.selected[1],
                   FunctionName=stock.selected[2], Start=start, Stop=end, RunningSpans=running,
                   StockPlotStart=opening - base, StockPlotStop=closing - base, StockChildSpans=parts,
                   StockPlotSource='stock_fiber_cursor_drain')


def stock_fiber_interior_address(stock, address):
    names = stock.names(address, address + 2)
    return len(names) == 1 and next(iter(names))[1] < address


def stock_fiber_opaque_branch(stock, packet, offset):
    address = packet.branch_target(offset)
    return address is not None and not stock.image_ranges.overlaps(address, address + 2)


def stock_fiber_mapped_branches(stock, packet, after):
    return [(at, address) for at, address in zip(packet.flow_offsets, packet.targets)
            if at > after and address >= 0 and stock.image_ranges.overlaps(address, address + 2)]


def stock_fiber_capture_tail(stock, decoder, document, section, calls, clock, owner):
    from cpu_hierarchy import stock_loaded_import, stock_open_import_edge

    def candidates(name, completion):
        return [(a, b) for a, b in calls if a['symbol'] == name and b['kind'] == completion
                and a['segment'] == b['segment'] and all((r['pid'], r['tid'], r['core']) == owner for r in (a, b))
                and not any(r.get('fiber_id') is not None or r.get('ult_id') is not None for r in (a, b))]

    syncs = candidates('sceRazorCpuSync', 'return')
    stops = candidates('sceRazorCpuStopCapture', 'incomplete_call')
    if len(syncs) != 1 or len(stops) != 1:
        return None
    (sync, reply), = syncs
    (stop, truncated), = stops
    if (reply['target'] != sync['return_address'] or stop['call_site'] != reply['target']
            or truncated.get('reason') != 'end_of_thread_trace'):
        return None
    for call in (sync, stop):
        match = stock_open_import_edge(stock, call)
        if (match is None or match[2] != call['symbol'] or stock_loaded_import(stock, match[0], match[1]) is not None
                or type(call.get('next_range_offset')) is not int):
            return None
    points = [r['trace_offset'] for r in (sync, reply, stop)]
    positions = [bisect_left(clock.offsets, at) for at in points]
    if any(i >= len(clock.offsets) or clock.offsets[i] != offset for i, offset in zip(positions, points)):
        return None
    stamps = tuple(clock.ticks[i] for i in positions)
    if (not points[0] < points[1] < points[2] or not clock.shared_start <= stamps[0] < stamps[1] < stamps[2]
            or any(points[0] < at <= points[2] for at in clock.regressions)):
        return None
    view = stock_fiber_packet_view(document, decoder, section)
    _, raw, packet = view
    if (not points[2] < truncated['trace_offset'] < len(raw)
            or any(points[0] <= at for at in packet.gaps)
            or any(points[0] < at and stock.image_ranges.overlaps(addr, addr + 2)
                   for at, addr in packet.sync_targets.items())
            or stock_fiber_mapped_branches(stock, packet, points[0]) != [(points[1], reply['target'])]
            or any(points[0] <= at <= points[2] for at in packet.exceptions)
            or not all(stock_fiber_opaque_branch(stock, packet, call['next_range_offset']) for call in (sync, stop))):
        return None
    return sync, reply, stop, stamps, view


def stock_fiber_drain_wait(stock, decoder, view, final_view, candidates, owner, final, synced, reply, stopped,
                           resume, destination, clock, schedule, bounds, calls, returns):
    """Prove the SDK leaves the imported syscall open across the final scheduler gap."""
    from cpu_hierarchy import stock_loaded_import, stock_logical_pair, stock_open_import_edge

    matches = [(a, b) for a, b in candidates if a['symbol'] == 'sceKernelDelayThread' and b['kind'] == 'return'
               and b['segment'] == final and resume < a['trace_offset'] and stock_logical_pair(
                   owner, a, b, allow_scheduled_syscall=True)
               and not any(r.get('fiber_id') is not None or r.get('ult_id') is not None for r in (a, b))]
    if len(matches) != 1:
        return None
    (waiting, resumed), = matches
    match = stock_open_import_edge(stock, waiting)
    if match is None or match[2] != waiting['symbol'] or stock_loaded_import(stock, match[0], match[1]) is not None:
        return None
    enter, leave, function = waiting['trace_offset'], resumed['trace_offset'], waiting['target']
    info, raw, packet = view
    if (stock_fiber_mapped_branches(stock, packet, resume) or any(at > bounds[0][0] and stock.image_ranges.overlaps(addr, addr + 2)
                                                                  for at, addr in packet.sync_targets.items())):
        return None
    exceptions = [at for at in packet.exceptions if at > bounds[0][0]]
    waypoint = waiting.get('next_range_offset')
    if len(exceptions) != 1 or type(waypoint) is not int or not enter < waypoint < exceptions[0]:
        return None
    trap, = exceptions
    if packet.arm_waypoint_addresses.get(waypoint) != function + 4:
        return None
    stamp = clock.endpoints(enter, trap, schedule, monotonic=True)
    if stamp is None or stamp[0] >= stamp[1] or not stock_fiber_chart_flows(
            stock, decoder, info, raw, packet, (*bounds, (resume, enter, destination)), (*calls, waiting), returns,
            syscall=(waypoint, trap, function)):
        return None
    info, raw, packet = final_view
    position = bisect_left(packet.flow_offsets, leave)
    if (not position or len(raw) < 6 or raw[0] != 8 or raw[5] & 0x40 or any(packet.gaps)
            or any(at <= synced['trace_offset'] for at in packet.exceptions)
            or any(stock.image_ranges.overlaps(addr, addr + 2) for addr in packet.sync_targets.values())
            or stock_fiber_mapped_branches(stock, packet, -1) != [
                (packet.flow_offsets[position - 1], function + 8),
                (leave, resumed['target']), (reply['trace_offset'], reply['target'])]
            or resumed['target'] != synced['call_site']):
        return None
    edges = ((leave, synced['trace_offset'], resumed['target']),
             (reply['trace_offset'], stopped['trace_offset'], reply['target']))
    if not stock_fiber_chart_flows(stock, decoder, info, raw, packet, edges, (synced, stopped), {}):
        return None
    return stamp[0]


def stock_fiber_flush_coordinates(stock, decoder, info, raw, packet, anchors, clocks, entry, measured, runner,
                                  resumed, departed, frames, runs, switches, imports):
    """Prove the open physical stack through a Fiber round-trip and local return mismatch."""
    from cpu_hierarchy import stock_loaded_import, stock_logical_named_edge, stock_logical_pair, stock_open_import_edge

    body = frames.get(entry['parent_call_id'])
    if measured['kind'] != 'return' or body is None:
        return None
    caller, returned = body
    segment, point, stop = entry['segment'], entry['trace_offset'], returned['trace_offset']
    pid, tid, core, fiber = (entry[key] for key in ('pid', 'tid', 'core', 'fiber_id'))
    owner, peer = pid << 32 | tid, pid << 32 | measured['tid']
    if (not caller['trace_offset'] < point < returned['trace_offset']
            or not stock_logical_pair((pid, tid, core), caller, returned)
            or stock_logical_named_edge(stock, caller) is None):
        return None
    resumes = [(a, b) for a, b in imports if b['kind'] == 'return' and b['segment'] == segment
               and (a['pid'], a['tid'], a.get('fiber_id')) == (pid, measured['tid'], fiber)
               and a['parent_call_id'] == caller['call_id']
               and a['segment'] == measured['segment'] and measured['trace_offset'] < a['trace_offset']
               and b.get('fiber_id') == fiber and b['target'] == a['return_address']
               and resumed['trace_offset'] < b['trace_offset'] < stop]
    if len(resumes) != 1:
        return None
    peer_entry, peer_return = resumes[0]
    resume = peer_return['trace_offset']
    restored = [r for r in switches[segment] if (r['pid'], r['tid'], r['core']) == (pid, tid, core)
                and r['restored'] and r.get('fiber_id') == fiber and r.get('previous_tid') == measured['tid']
                and r.get('previous_core') == measured['core'] and resumed['trace_offset'] < r['trace_offset'] < resume]
    entered_peer = [r for r in switches[measured['segment']] if r['restored'] and r.get('fiber_id') == fiber
                    and (r['pid'], r['tid'], r['core']) == (pid, measured['tid'], measured['core'])
                    and (r.get('previous_tid'), r.get('previous_core')) == (tid, core)
                    and r['trace_offset'] < measured['trace_offset']]
    runners = [(a, b) for a, b in runs if all((r['pid'], r['tid'], r['core']) == (pid, tid, core) for r in (a, b))
               and resumed['trace_offset'] < a['trace_offset'] < resume < stop < b['trace_offset']
               and b['target'] == a['return_address'] and not any(a.get(key) or b.get(key) for key in
                                                                 ('fiber_id', 'ult_id', 'before_interrupt',
                                                                  'matched_resume_address'))]
    if len(restored) != 1 or len(entered_peer) != 1 or len(runners) != 1:
        return None
    invoked, _ = runners[0]
    edge = stock_open_import_edge(stock, invoked)
    if (edge is None or edge[2] != 'sceFiberRun' or stock_loaded_import(stock, edge[0], edge[1]) is not None
            or stock_open_import_edge(stock, peer_entry) != stock.selected):
        return None
    # An opaque-to-mapped transition at an interior PC only pops a
    # physical frame when the target matches its saved return address.
    for transfer, expected in ((resumed, entry['return_address']), (peer_return, invoked['return_address'])):
        target = transfer['target']
        if target == expected or not stock_fiber_interior_address(stock, target):
            return None
    target = returned['target']
    if target == invoked['return_address'] or stock.mapping(target, 2) is None:
        return None

    clock, bounds = clocks[segment], anchors.bounds[segment]
    position = bisect_left(clock.offsets, point)
    if not position:
        return None
    prior = clock.offsets[position - 1]
    replies = [(a, b) for a, b in frames.values() if a['parent_call_id'] == caller['call_id']
               and (b['trace_offset'] == prior or resume < a['trace_offset'] < b['trace_offset'] < stop)]
    replies.sort(key=lambda pair: pair[0]['trace_offset'])
    if (not replies or replies[0][1]['trace_offset'] != prior
            or replies[0][0]['trace_offset'] <= caller['trace_offset']
            or not all(a.get('fiber_id') == fiber and stock_logical_pair((pid, tid, core), a, b)
                       and stock_logical_named_edge(stock, a) is not None for a, b in replies)):
        return None
    opening = clock.endpoints(prior, point, bounds, monotonic=True)
    closure = clock.endpoints(invoked['trace_offset'], stop, bounds, monotonic=True)
    peer_clock = clocks.get(measured['segment'])
    peer_bounds = anchors.bounds.get(measured['segment'])
    if anchors.segment_scopes.get(measured['segment'], ())[:2] != (peer, measured['core']):
        return None
    peer_span = (peer_clock.endpoints(measured['trace_offset'], peer_entry['trace_offset'], peer_bounds,
                                      monotonic=True) if peer_clock is not None else None)
    resume_tick = clock.endpoints(resume, resume, bounds)
    if (opening is None or closure is None or peer_span is None or resume_tick is None
            or not opening[0] < opening[1] < closure[0] < closure[1]):
        return None
    begin, child, end = opening[1], *closure
    fibers = anchors.logical_bars[2].get((4, pid << 32 | fiber), ())
    base = anchors.base
    activations = [(a, b, c) for a, b, c in zip(fibers, fibers[1:], fibers[2:])
                   if (a[0], b[0], c[0]) == (owner, peer, owner)
                   and a[1] <= begin - base <= a[2]
                   and b[1] <= peer_span[0] - base <= peer_span[1] - base <= b[2]
                   and c[1] <= resume_tick[0] - base <= end - base <= c[2]]
    if len(activations) != 1:
        return None

    for call, switch in ((entry, departed), (invoked, restored[0])):
        tail = call.get('next_range_offset')
        address = packet.branch_target(tail) if type(tail) is int and call['trace_offset'] < tail < switch['trace_offset'] else None
        if (address is None or stock.image_ranges.overlaps(address, address + 2)
                or packet.branch_target(switch['trace_offset']) != switch['target']):
            return None
    limits = ((replies[0][0]['trace_offset'] - 1, point, None),
              (resumed['trace_offset'], invoked['trace_offset'], resumed['target']),
              (resume, stop, peer_return['target']))
    first = limits[0][0]
    if any(first <= at <= stop for at in (*packet.gaps, *packet.exceptions, *packet.sync_targets)):
        return None
    transfers = [resumed, peer_return, returned, *(b for _, b in replies)]
    mapped = [(at, addr) for at, addr in zip(packet.flow_offsets, packet.targets)
              if first < at <= stop and addr >= 0 and stock.image_ranges.overlaps(addr, addr + 2)]
    if mapped != sorted((r['trace_offset'], r['target']) for r in transfers):
        return None
    calls = [entry, runner, invoked, *(a for a, _ in replies)]
    returns = {row['trace_offset']: row['target'] for row in (returned, *(b for _, b in replies))}
    if not stock_fiber_chart_flows(stock, decoder, info, raw, packet, limits, calls, returns):
        return None
    return begin, child, end, stop


def stock_fiber_chart_flows(stock, decoder, info, raw, packet, limits, calls, returns, *,
                            caller=None, syscall=None, return_bodies=None):
    """Verify the archived call, return and branch ranges around opaque Fiber excursions."""
    from cpu_archive import CODE_THUMB
    from cpu_hierarchy import stock_physical_gap_target, stock_runtime_image_arguments, stock_thumb_return
    from pft import ARM_RETURN, ASYNC, BRANCH_LINK, SYSCALL_EXCEPTIONS, TRACE_ADDR_NACC, TRACE_EXCEPTION
    from pft import VITA_ETMCCER, VITA_ETMIDR, decode_packets
    from tempfile import TemporaryDirectory

    offsets = [[at for at in packet.flow_offsets if left < at <= right] for left, right, _ in limits]
    ranges = [[] for _ in limits]
    entries = {row['trace_offset']: row for row in calls}
    if len(entries) != len(calls):
        return False
    matched = set()
    event_rows = []
    final_offset = syscall[1] if syscall is not None else limits[-1][1]

    def receive(kind, row):
        at = row[0]
        if at > final_offset:
            return False
        if syscall is not None and syscall[0] <= at <= syscall[1] and kind != 'timestamp':
            event_rows.append((kind, row))
        if kind == 'range' and at in entries:
            _, _, end, _, op, taken, width, _, destination = row
            call = entries[at]
            if op == BRANCH_LINK and taken and end - width == call['call_site'] and destination == call['target']:
                matched.add(at)
        for index, (left, right, address) in enumerate(limits):
            if left < at <= right and kind != 'timestamp':
                ranges[index].append(row if kind == 'range' else [])
            elif address is not None and at == left and kind == 'boundary' and row[1] != TRACE_ADDR_NACC:
                ranges[index].append([])

    with TemporaryDirectory(prefix='occam-fiber-flush-') as directory:
        command = [str(decoder), '-', str(info['source'] + 1), str(info['configuration_words'][0]),
                   str(VITA_ETMIDR), str(VITA_ETMCCER), *stock_runtime_image_arguments(stock, directory)]
        decode_packets(command, receive, (ASYNC, raw), len(ASYNC))
    if syscall is not None:
        waypoint, exception, function = syscall
        if [k for k, _ in event_rows] != ['range', 'boundary']:
            return False
        (_, arm), (_, trap) = event_rows
        if (arm[:3] != [waypoint, function, function + 8] or arm[4] != 0
                or len(trap) != 4 or trap[:3] != [exception, TRACE_EXCEPTION, function + 8]
                or trap[3] not in SYSCALL_EXCEPTIONS):
            return False
    if matched != entries.keys() or any(not values or any(not r for r in values) or [r[0] for r in values] != wanted
                                        for values, wanted in zip(ranges, offsets)):
        return False
    for (_, _, address), values in zip(limits, ranges):
        if address is not None and values[0][1] != address:
            return False
        for i, (at, start, end, _, op, taken, width, _, _) in enumerate(values):
            mapped = stock.mapping(start, end - start)
            if (mapped is None or width not in (2, 4) or end - width < start
                    or not stock.instruction_mode(mapped[0], start, end - start, CODE_THUMB)):
                return False
            if caller is not None and (mapped[0] != caller[0] or not caller[1] <= start < end <= caller[1] + caller[3]):
                return False
            site = end - width
            pos = mapped[1] + site - start
            data = stock.images[mapped[0]][0][pos:pos + width]
            dest = values[i + 1][1] if i + 1 < len(values) else None
            if at in entries:
                if dest is not None and entries[at]['target'] != dest:
                    return False
            elif at in returns:
                word = int.from_bytes(data[:2], 'little')
                if width == 4:
                    word = word << 16 | int.from_bytes(data[2:], 'little')
                if (op != ARM_RETURN or not taken or not raw[at] & 1 or not stock_thumb_return(word, width)
                        or (dest is not None and returns[at] != dest)):
                    return False
                if return_bodies is not None:
                    lower, upper = return_bodies[at]
                    if not lower <= start < end <= upper:
                        return False
            elif (op != 0 or dest is None or raw[at] & 0x81 != 0x80 or bool(taken) != (raw[at] & 2 == 0)
                  or stock_physical_gap_target(stock, data, mapped[0], site, start, end - start, width, taken) != dest):
                return False
            elif return_bodies is not None:
                # A plain branch into another named body may seed a stock
                # frame that the explicit call records do not describe.
                names = stock.names(start, end)
                if len(names) != 1:
                    return False
                (_, address, _, size), = names
                if not address <= dest < address + size:
                    return False
    return True


def stock_ult_carrier_chart(document, tables, history, anchors, stock, clocks, decoder, incident):
    """Close a stock ULT import on a proved continuation of its original physical cursor."""
    from cpu_hierarchy import stock_loaded_import, stock_logical_named_edge, stock_logical_pair, stock_open_import_edge
    from pft import ASYNC, VITA_ETMCCER, VITA_ETMIDR, WaypointCycles, decode_packets

    address = stock.selected[1]
    waiting = incident == ULT_WAIT
    active, last, candidates, predecessors = {}, {}, {}, {}
    switches = defaultdict(list)
    with history.open() as stream:
        header = json.loads(next(stream))
        for event in map(json.loads, stream):
            kind = event['kind']
            segment = event.get('segment')
            if kind == 'call':
                call = event['call_id']
                active[call] = event
                if event['target'] == address and event.get('ult_id') is not None:
                    predecessors[call] = last.get(segment)
                last[segment] = None
            elif kind in ('return', 'incomplete_call'):
                call = event['call_id']
                entry = active.pop(call)
                last[segment] = (entry, event) if kind == 'return' else None
                if kind == 'return' and call in predecessors:
                    candidates[call] = entry, event
            elif kind == 'fiber_switch' and ('ult_id' in event or event.get('previous_ult_id') is not None):
                switches[segment].append(event)
    if not candidates:
        return
    logical = {(e['pid'], e['ult_id']) for e, _ in candidates.values()}
    if len(logical) != 1:
        return
    (pid, ult_id), = logical
    scope = 5, pid << 32 | ult_id
    if scope not in anchors.logical_bars[2]:
        return

    def owner(event):
        return (event['pid'] << 32 | event['tid'], event['core'])

    def switch_found(event, *, previous=None):
        def match(link):
            if owner(link) != owner(event):
                return False
            if previous is None:
                return (not link['restored'] and link.get('previous_ult_id') == ult_id and 'ult_id' not in link
                        and event['trace_offset'] < link['trace_offset'])
            return (link['restored'] and link.get('ult_id') == ult_id
                    and link.get('previous_tid', link['tid']) == previous['tid']
                    and link.get('previous_core', link['core']) == previous['core']
                    and link['trace_offset'] < event['trace_offset'])
        return sum(match(link) for link in switches[event['segment']]) == 1

    departures, arrivals = defaultdict(list), defaultdict(list)
    for entry, returned in candidates.values():
        begin, end = entry['segment'], returned['segment']
        same_tid = entry['tid'] == returned['tid']
        if (same_tid != waiting or (waiting and entry['core'] != returned['core'])
                or returned['pid'] != pid or returned.get('ult_id') != ult_id
                or returned['target'] != entry['return_address'] or returned.get('before_interrupt')
                or returned.get('matched_resume_address') or stock_open_import_edge(stock, entry) != stock.selected
                or stock_loaded_import(stock, stock.selected[0], address) is not None
                or anchors.segment_scopes.get(begin, ())[:2] != owner(entry)
                or anchors.segment_scopes.get(end, ())[:2] != owner(returned)
                or not switch_found(entry) or not switch_found(returned, previous=entry)):
            continue
        departures[begin].append((entry, returned))
        arrivals[end].append(returned)
    if not departures:
        return

    by_run = defaultdict(list)
    saved = set(header['segments']) & anchors.complete_segments
    for segment in saved:
        ident = anchors.segment_scopes.get(segment)
        if ident is not None:
            by_run[(ident[0], *anchors.bounds[segment])].append(segment)
    schedules = thread_run_index(tables, {owner(pair[0])[0] for pairs in departures.values() for pair in pairs},
                                 stock_order=waiting)
    waits = tuple(ult_transition_points(tables, ult_id, None, pid, None, incident=incident)) if waiting else ()
    segments = list(document.pft())
    if clocks is None:
        from pft_stock_clock import stock_slice_order

        # The common clock depends on the archived scope across all cores.
        try:
            stock_slice_order([(index, *part) for index, part in enumerate(segments)])
        except ValueError:
            return
        clocks = read_stock_chart_clocks(document, decoder)
    packet_indexes = {}

    def packets(segment):
        if segment not in packet_indexes:
            info, payload = segments[segment]
            raw = document.read(payload)
            if (len(raw) < 6 or raw[0] != 8 or raw[5] & 0x40
                    or (waiting and stock.mapping(int.from_bytes(raw[1:5], 'little') & ~1, 2) is not None)):
                packet_indexes[segment] = None
                return None
            clock = WaypointCycles('gray', archived_sync=info['timebase_words'][1])
            command = [str(decoder), '--cycle-index', '-', str(info['source'] + 1),
                       str(info['configuration_words'][0]), str(VITA_ETMIDR), str(VITA_ETMCCER)]
            decode_packets(command, clock.feed, (ASYNC, raw), len(ASYNC))
            transfers = [(at, target) for at, target in (*zip(clock.flow_offsets, clock.targets), *clock.sync_targets.items())
                         if target >= 0 and stock.mapping(target & ~1, 2) is not None]
            packet_indexes[segment] = clock, transfers
        return packet_indexes[segment]

    for segment, pairs in departures.items():
        if len(pairs) != 1:
            continue
        (entry, measured_return), = pairs
        carrier, core = owner(entry)
        if carrier not in schedules or segment not in saved:
            continue
        stops, runs = schedules[carrier]
        base = anchors.base
        first, last = (tick - base for tick in anchors.bounds[segment])
        position = bisect_left(stops, last)
        if (not 0 <= position < len(runs) - 1 or runs[position]['Start'] != first
                or runs[position]['Stop'] != last or runs[position]['CpuCoreId'] != core):
            continue
        close_position = position + 1
        if waiting:
            resume_span = anchors.bounds.get(measured_return['segment'])
            if resume_span is None:
                continue
            close_position = bisect_left(stops, resume_span[1] - base, lo=close_position)
            if close_position == len(runs) or sum(
                    row['tid'] == row['resume_tid'] == entry['tid']
                    and first <= row['start_ticks'] <= last
                    and runs[close_position]['Start'] <= row['stop_ticks'] <= runs[close_position]['Stop']
                    for row in waits) != 1:
                continue
        following = runs[close_position]
        continuations = []
        for run in runs[position + 1:close_position + 1]:
            slices = by_run.get((carrier, run['Start'] + base, run['Stop'] + base), ())
            if len(slices) != 1 or anchors.segment_scopes[slices[0]][1] != run['CpuCoreId']:
                break
            continuations.append(slices[0])
        if len(continuations) != close_position - position or following['CpuCoreId'] != core:
            continue
        next_segment = continuations[-1]
        if waiting and next_segment != measured_return['segment']:
            continue
        endings = arrivals.get(next_segment, ())
        if len(endings) != 1:
            continue
        closed, = endings
        point, end_point = entry['trace_offset'], closed['trace_offset']
        if closed['target'] != entry['return_address'] or predecessors[entry['call_id']] is None:
            continue
        former_call, former_return = predecessors[entry['call_id']]
        cursor = bisect_left(clocks[segment].offsets, point)
        prior = former_return['trace_offset']
        opened = clocks[segment].endpoints(prior, point, anchors.bounds[segment], monotonic=True)
        ended = clocks[next_segment].endpoints(end_point, end_point, anchors.bounds[next_segment])
        # A genuine immediately preceding stock return fixes the entry cursor.
        if (not cursor or clocks[segment].offsets[cursor - 1] != prior or opened is None or ended is None
                or stock_logical_named_edge(stock, former_call) is None
                or former_call['segment'] != segment
                or not stock_logical_pair((pid, entry['tid'], core), former_call, former_return)):
            continue
        outgoing, incoming = packets(segment), packets(next_segment)
        if outgoing is None or incoming is None:
            continue
        tail, tail_mapped = outgoing
        head, head_mapped = incoming
        transfer = entry.get('next_range_offset')
        target = tail.branch_target(transfer) if type(transfer) is int and transfer > point else None
        # The archived code supplies no intervening chart frames. The stock
        # cursor survives an unmapped, fully saved slice of the same TID.
        loss_guard_start = prior if waiting else 1
        if (target is None or stock.mapping(target & ~1, 2) is not None
                or any(at > point for at, _ in tail_mapped)
                or any(at >= loss_guard_start for at in tail.gaps)
                or any(0 < at <= end_point for at in head.gaps)
                or [(at, value) for at, value in head_mapped if at <= end_point] != [(end_point, closed['target'])]):
            continue
        if any((view := packets(middle)) is None or any(view[0].gaps) or view[1]
               for middle in continuations[:-1]):
            continue
        stock_start = opened[1] + (opened[0] == opened[1]) - base
        stock_stop = ended[0] - base
        if not first <= stock_start < last <= following['Start'] <= stock_stop <= following['Stop']:
            continue
        elapsed = anchors.endpoints(entry, measured_return)
        start, stop = (value - base for value in elapsed) if elapsed is not None else (None, None)
        running = tuple((row['Start'], row['Stop']) for row in runs[position:close_position + 1])
        yield dict(CallId=entry['call_id'], StockReturnCallId=closed['call_id'], ProcessId=pid, ThreadId=entry['tid'],
                   ScheduledObjectTypeId=3, ScheduledObjectId=carrier, EntryCore=core, ReturnCore=core,
                   FunctionAddress=address, FunctionName=stock.selected[2], Start=start, Stop=stop,
                   StockPlotStart=stock_start, StockPlotStop=stock_stop, StockPlotSource='stock_ult_carrier',
                   RunningSpans=running)


STOCK_LOGICAL_SWITCH_IMPORTS = frozenset({
    'sceFiberSwitch', 'sceFiberReturnToThread', 'sceUltUlthreadYield', 'sceUltSemaphoreAcquire',
})


def _stock_physical_thread_bars(document, decoder, stock, clocks, shared, origin, img_args, sym_by_addr,
                                thread_slices, runs):
    """Replay PSP2Razor's physical PTM cursor and call stack for one thread."""
    from pft import (ARM_RETURN, ASYNC, BRANCH_LINK, INTERRUPT_EXCEPTIONS, SYSCALL_EXCEPTIONS,
                     TRACE_ADDR_NACC, TRACE_EXCEPTION, VITA_ETMCCER, VITA_ETMIDR, WaypointCycles, decode_packets)

    def resolve_fn(addr):
        names = stock.names(addr, addr + 2)
        if not names:
            return None
        _, start_addr, fn_name, _ = next(iter(names))
        return start_addr, fn_name

    ret_stack = []
    events = []
    for segment, info, raw in thread_slices:
        packet = WaypointCycles('gray', archived_sync=info['timebase_words'][1])
        index_cmd = [str(decoder), '--cycle-index', '-', str(info['source'] + 1),
                     str(info['configuration_words'][0]), str(VITA_ETMIDR), str(VITA_ETMCCER)]
        decode_packets(index_cmd, packet.feed, (ASYNC, raw), len(ASYNC))
        if any(gap != 0 and gap not in packet.counted_restarts for gap in packet.gaps):
            return None

        clock = clocks[segment]
        in_named = False
        pending_ret = None
        target_conflict = False

        def tick_at(at):
            pos = bisect_left(clock.offsets, at)
            return clock.ticks[pos] if pos < len(clock.offsets) and clock.offsets[pos] == at else None

        def prev_tick_at(at):
            pos = bisect_left(clock.offsets, at)
            return clock.ticks[pos - 1] if pos > 0 else None

        def emit(kind, pc, tick, at):
            if tick is not None and tick >= shared:
                events.append((kind, pc, tick, segment, at))
                return True
            return False

        def flush_return(dest):
            nonlocal pending_ret, target_conflict
            if pending_ret is None:
                return
            ret_at, tick = pending_ret
            pending_ret = None
            raw_target = packet.branch_target(ret_at)
            if raw_target is not None and dest >= 0 and raw_target != dest:
                target_conflict = True
                return
            target_named = dest >= 0 and bool(stock.names(dest, dest + 2))
            if target_named and ret_stack and ret_stack[-1] is not None and ret_stack[-1] != dest:
                if emit(8, dest, tick, ret_at):
                    ret_stack.clear()
            else:
                if emit(4, dest if dest >= 0 else 0, tick, ret_at):
                    if ret_stack:
                        ret_stack.pop()

        def receive(kind, row):
            nonlocal in_named, pending_ret
            if target_conflict:
                return False
            if kind == 'range':
                at, start, end, _, op, taken, _, _, dest = row
                named = bool(stock.names(start, end))
                if pending_ret is not None:
                    flush_return(start)
                    if target_conflict:
                        return False
                elif named and not in_named:
                    if ret_stack and ret_stack[-1] == start:
                        if emit(4, start, prev_tick_at(at), at):
                            ret_stack.pop()
                    elif start in sym_by_addr:
                        if emit(1, start, prev_tick_at(at), at):
                            ret_stack.append(None)
                if named:
                    if op == BRANCH_LINK and taken and dest in sym_by_addr:
                        if emit(0, dest, tick_at(at), at):
                            ret_stack.append(end)
                    elif op == ARM_RETURN and taken:
                        tick = tick_at(at)
                        pending_ret = (at, tick)
                        if dest >= 0:
                            flush_return(dest)
                in_named = named
            elif kind == 'boundary':
                at = row[0]
                if pending_ret is not None:
                    dest = row[2] if row[1] in (TRACE_ADDR_NACC, TRACE_EXCEPTION) and len(row) > 2 else 0
                    flush_return(dest)
                    if target_conflict:
                        return False
                if row[1] == TRACE_EXCEPTION and len(row) == 4:
                    in_named = False
                    if row[3] in SYSCALL_EXCEPTIONS:
                        emit(5, row[2], tick_at(at), at)
                    elif row[3] in INTERRUPT_EXCEPTIONS:
                        emit(6, 0, tick_at(at), at)
                elif row[1] == TRACE_ADDR_NACC:
                    in_named = False

        decode_cmd = [str(decoder), '-', str(info['source'] + 1), str(info['configuration_words'][0]),
                      str(VITA_ETMIDR), str(VITA_ETMCCER), *img_args]
        decode_packets(decode_cmd, receive, (ASYNC, raw), len(ASYNC))
        if pending_ret is not None:
            flush_return(packet.branch_target(pending_ret[0]) or 0)
        if target_conflict:
            return None

    cutoff = runs[-1]['Stop']
    stack = []
    bars = []
    last_fn_tick = None

    def close_frame(frame, stop_rel, close_info):
        addr, name, start_rel, children, entry_info = frame
        if start_rel < stop_rel:
            bars.append((addr, name, start_rel, stop_rel, tuple(children), entry_info, close_info))
            if stack:
                stack[-1][3].append((start_rel, stop_rel))

    for kind, pc, abs_tick, segment, at in events:
        rel = abs_tick - origin
        if rel > cutoff:
            break
        if kind in (0, 1):
            resolved = resolve_fn(pc)
            if resolved is not None:
                addr, name = resolved
                if last_fn_tick is not None and rel == last_fn_tick:
                    rel += 1
                stack.append([addr, name, rel, [], (kind, segment, at, pc)])
            last_fn_tick = rel
        elif kind == 4:
            if stack:
                close_frame(stack.pop(), rel, ('return', segment, at))
            if not stack:
                resolved = resolve_fn(pc)
                if resolved is not None:
                    stack.append([resolved[0], resolved[1], 0, [], ('ret0', segment, at, pc)])
            last_fn_tick = rel
        elif kind == 8:
            while stack:
                close_frame(stack.pop(), rel, ('flush', segment, at))
            last_fn_tick = rel
    if last_fn_tick is not None:
        while stack:
            close_frame(stack.pop(), last_fn_tick, ('drain', None, None))
    return bars


def stock_logical_carrier_chart(document, tables, history, anchors, stock, clocks, decoder, existing_bars):
    """Project verified physical-carrier stock chart bars in Fiber/ULT captures."""
    from cpu_hierarchy import stock_loaded_import, stock_runtime_image_arguments
    from pft_stock_clock import stock_slice_order
    from tempfile import TemporaryDirectory

    _, address, selected_name, _ = stock.selected
    # ULT wait carrier bars remain exclusively owned by stock_ult_carrier_chart.
    if selected_name == 'sceUltSemaphoreAcquire':
        return
    loaded_import = stock_loaded_import(stock, stock.selected[0], address)
    game_pid = anchors.logical_game
    if game_pid is None or document is None or decoder is None:
        return

    segments = [(index, *part) for index, part in enumerate(document.pft())]
    try:
        ordered, shared = stock_slice_order(segments)
    except ValueError:
        return

    calls_by_pos = {}
    calls_by_target = defaultdict(list)
    ends_by_id = {}
    returns_by_pos = {}
    returns_by_next = {}
    switches_by_seg = defaultdict(list)
    with history.open() as stream:
        header = json.loads(next(stream))
        for event in map(json.loads, stream):
            kind = event['kind']
            segment = event.get('segment')
            if kind == 'call':
                calls_by_pos[(segment, event['trace_offset'])] = event
                calls_by_target[(segment, event['target'])].append(event)
            elif kind in ('return', 'incomplete_call'):
                ends_by_id[event['call_id']] = event
                if kind == 'return':
                    returns_by_pos[(segment, event['trace_offset'])] = event
                    next_off = event.get('next_range_offset')
                    if next_off is not None:
                        returns_by_next[(segment, next_off)] = event
            elif kind == 'fiber_switch':
                switches_by_seg[segment].append(event)

    saved = set(header['segments']) & anchors.complete_segments
    slices_by_tid = defaultdict(list)
    for index, info, payload in ordered:
        if info['pid'] == game_pid:
            slices_by_tid[info['tid']].append((index, info, payload))
    if not slices_by_tid:
        return

    schedules = thread_run_index(tables, {game_pid << 32 | tid for tid in slices_by_tid}, stock_order=True)
    if not schedules:
        return
    if clocks is None:
        clocks = read_stock_chart_clocks(document, decoder)

    sym_by_addr = {addr: (name, size) for _, image in document.cpu_executables()
                   for addr, name, size in image['symbols']}
    existing_spans = {(row['ProcessId'], row['ThreadId'], row['FunctionAddress'],
                       row.get('StockPlotStart', row['Start']), row.get('StockPlotStop', row['Stop']))
                      for row in existing_bars}
    existing_calls = {(row['ProcessId'], row['ThreadId'], row['FunctionAddress'], row['CallId'])
                      for row in existing_bars if row['CallId']}
    base = anchors.base

    with TemporaryDirectory(prefix='occam-stock-carrier-') as directory:
        img_args = stock_runtime_image_arguments(stock, directory)
        for tid, tid_slices in sorted(slices_by_tid.items()):
            carrier = game_pid << 32 | tid
            schedule = schedules.get(carrier)
            if schedule is None:
                continue
            stops, runs = schedule
            validated = []
            valid_thread = True
            for segment, info, payload in tid_slices:
                core = info['source']
                bounds = anchors.bounds.get(segment)
                if (segment not in saved or bounds is None
                        or anchors.segment_scopes.get(segment, ())[:2] != (carrier, core)):
                    valid_thread = False
                    break
                first, last = bounds[0] - base, bounds[1] - base
                pos = bisect_left(stops, last)
                if (pos == len(runs) or runs[pos]['Start'] != first or stops[pos] != last
                        or runs[pos]['CpuCoreId'] != core):
                    valid_thread = False
                    break
                raw = document.read(payload)
                if len(raw) < 6 or raw[0] != 8 or raw[5] & 0x40:
                    valid_thread = False
                    break
                validated.append((segment, info, raw))
            if not valid_thread:
                continue

            replayed = _stock_physical_thread_bars(document, decoder, stock, clocks, shared, base,
                                                   img_args, sym_by_addr, validated, runs)
            if not replayed:
                continue

            used_calls = set()
            for bar_addr, bar_name, start_rel, stop_rel, children, entry_info, close_info in replayed:
                if bar_addr != address:
                    continue
                if (game_pid, tid, address, start_rel, stop_rel) in existing_spans:
                    continue

                entry_kind, entry_seg, entry_off, entry_pc = entry_info
                close_kind, close_seg, close_off = close_info
                entry = None
                measured_end = None
                call_id = 0
                stock_return_call_id = None

                if entry_kind == 0:
                    candidate = calls_by_pos.get((entry_seg, entry_off))
                    if (candidate is None or candidate['call_id'] in used_calls
                            or (candidate['pid'], candidate['tid'], candidate['target']) != (game_pid, tid, address)):
                        continue
                    entry = candidate
                elif entry_kind == 1:
                    candidates = [c for c in calls_by_target.get((entry_seg, address), ())
                                  if c['call_id'] not in used_calls and (c['pid'], c['tid']) == (game_pid, tid)
                                  and c['trace_offset'] <= entry_off]
                    if not candidates:
                        continue
                    entry = candidates[-1]
                else:  # 'ret0': return-started frame at t=0
                    seed_ret = returns_by_pos.get((entry_seg, entry_off)) or returns_by_next.get((entry_seg, entry_off))
                    seed_call = calls_by_pos.get((entry_seg, entry_off))
                    corroborated = (
                        (seed_ret is not None and (seed_ret['pid'], seed_ret['tid']) == (game_pid, tid))
                        or (seed_call is not None and (seed_call['pid'], seed_call['tid']) == (game_pid, tid)
                            and any(a == address for _, a, _, _ in stock.names(seed_call['call_site'],
                                                                               seed_call['call_site'] + 2)))
                    )
                    if not corroborated:
                        continue

                if entry is not None:
                    used_calls.add(entry['call_id'])
                    call_id = entry['call_id']
                    if (game_pid, tid, address, call_id) in existing_calls:
                        continue
                    measured_end = ends_by_id.get(call_id)
                    # Keep specialized validators authoritative for cross-TID migrating yields
                    # and unloaded-import migrating/truncated Fiber returns (preserving their refusal controls).
                    if selected_name == 'sceUltUlthreadYield':
                        if measured_end is None or measured_end['kind'] != 'return' or measured_end['tid'] != tid:
                            continue
                    elif selected_name == 'sceFiberReturnToThread' and loaded_import is None:
                        if measured_end is None or measured_end.get('reason') == 'end_of_fiber_trace' or (
                                measured_end['kind'] == 'return' and measured_end['tid'] != tid):
                            continue
                    # Context-switching imports inside a logical context must be corroborated by a switch record.
                    if selected_name in STOCK_LOGICAL_SWITCH_IMPORTS:
                        fid, uid = entry.get('fiber_id'), entry.get('ult_id')
                        if fid is not None or uid is not None:
                            switched = any(
                                sw['tid'] == tid and sw['trace_offset'] > entry['trace_offset']
                                and ((fid is not None and sw.get('previous_fiber_id') == fid)
                                     or (uid is not None and sw.get('previous_ult_id') == uid))
                                for sw in switches_by_seg.get(entry['segment'], ()))
                            if not switched:
                                continue

                if close_kind == 'return':
                    closed_ret = returns_by_pos.get((close_seg, close_off)) or returns_by_next.get((close_seg, close_off))
                    if closed_ret is not None and (closed_ret['pid'], closed_ret['tid']) == (game_pid, tid):
                        if entry is None and closed_ret.get('function') == address:
                            call_id = closed_ret['call_id']
                            if (game_pid, tid, address, call_id) in existing_calls:
                                continue
                        elif entry is not None and closed_ret['call_id'] != call_id:
                            stock_return_call_id = closed_ret['call_id']

                overlapping = [run for run in runs if run['Start'] < stop_rel and start_rel < run['Stop']]
                if not overlapping:
                    continue
                running = tuple((run['Start'], run['Stop']) for run in overlapping)
                entry_core = entry['core'] if entry is not None else overlapping[0]['CpuCoreId']
                return_core = overlapping[-1]['CpuCoreId']
                elapsed = anchors.endpoints(entry, measured_end) if entry is not None and measured_end is not None else None
                measured_start, measured_stop = (tick - base for tick in elapsed) if elapsed is not None else (None, None)

                bar = dict(CallId=call_id, ProcessId=game_pid, ThreadId=tid, ScheduledObjectTypeId=3,
                           ScheduledObjectId=carrier, EntryCore=entry_core, ReturnCore=return_core,
                           FunctionAddress=address, FunctionName=bar_name, Start=measured_start, Stop=measured_stop,
                           StockPlotStart=start_rel, StockPlotStop=stop_rel,
                           StockPlotSource='stock_logical_carrier', RunningSpans=running)
                if stock_return_call_id is not None:
                    bar['StockReturnCallId'] = stock_return_call_id

                ordered_children = sorted(children)
                clean_children = (
                    all(start_rel <= cs < ce <= stop_rel for cs, ce in ordered_children)
                    and all(left[1] <= right[0] for left, right in zip(ordered_children, ordered_children[1:]))
                )
                if clean_children:
                    bar['StockChildSpans'] = tuple(
                        part for cs, ce in ordered_children for part in stock_chart_span_parts((cs, ce), running))
                else:
                    bar['InclusiveOnly'] = True

                existing_spans.add((game_pid, tid, address, start_rel, stop_rel))
                if call_id:
                    existing_calls.add((game_pid, tid, address, call_id))
                yield bar


def apply_stock_logical_function_chart(history, bars, anchors, stock, clocks, candidates):
    """Keep logical points only when the stock cursor proves their exact coordinates."""
    from cpu_hierarchy import stock_logical_leaf_span, stock_logical_named_edge

    verified = set()
    if candidates:
        preceding = {}
        children = {call for row in candidates.values() for call in row.get('LogicalChildren', ())}
        parents = set()
        frames = {}
        for entry, returned, seed in stock_chart_calls(history, candidates.keys() | children, parent_calls=parents):
            call = entry['call_id']
            if call in children:
                frames[call] = entry, returned, seed
            bar = candidates.get(call)
            if bar is None:
                continue
            segment = entry['segment']
            clock = clocks[segment]
            owner = bar['ProcessId'], bar['ThreadId'], bar['EntryCore']
            stock_children = None
            if 'RunningSpans' in bar:
                span, stock_children = stock_interrupted_fiber_chart_span(bar, entry, returned, anchors, stock,
                                                                           clocks, frames, parents) or (None, None)
                for child in bar['LogicalChildren']:
                    frames.pop(child, None)
            else:
                span = stock_logical_leaf_span(clock, anchors.bounds.get(segment), owner, entry, returned)
            if (span != (bar['Start'] + anchors.base, bar['Stop'] + anchors.base)
                    or stock_logical_named_edge(stock, entry) != stock.selected):
                continue
            position = bisect_left(clock.offsets, entry['trace_offset'])
            # No earlier flow can bring the SDK chart cursor within a one-tick entry tie.
            previous, highest = preceding.get(segment, (0, -1))
            if not position or position < previous:
                continue
            highest = max(highest, max(clock.ticks[previous:position], default=-1))
            preceding[segment] = position, highest
            if highest + 1 >= span[0]:
                # A clock regression earlier in the run cannot carry past a
                # separately verified, immediately preceding named parent entry.
                parent, prior = seed
                if (parent is not prior or parent['call_id'] != entry['parent_call_id']
                        or parent['trace_offset'] != clock.offsets[position - 1]
                        or not all(parent.get(key) == entry.get(key) for key in ('pid', 'tid', 'core', 'segment',
                                                                               'context_id', 'fiber_id', 'ult_id'))
                        or stock_logical_named_edge(stock, parent) is None):
                    continue
                parent_edge = clock.endpoints(parent['trace_offset'], entry['trace_offset'],
                                              anchors.bounds.get(segment), monotonic=True)
                if parent_edge is None or not (anchors.base + bar['LogicalRun'][0] < parent_edge[0] < span[0] - 1):
                    continue
            bar.update(StockPlotStart=bar['Start'], StockPlotStop=bar['Stop'], StockPlotSource='stock_logical_clock')
            if stock_children is not None:
                bar['StockChildSpans'] = stock_children
            verified.add(bar['CallId'])
    bars[:] = [row for row in bars if 'LogicalRun' not in row or row['CallId'] in verified]


def stock_interrupted_fiber_chart_span(bar, entry, returned, anchors, stock, clocks, frames, parents):
    """Prove the timed chart stack closes the same Fiber parent across its carrier runs."""
    def coordinate(event):
        segment, offset = event['segment'], event['trace_offset']
        clock = clocks[segment]
        value = clock.endpoints(offset, offset, anchors.bounds.get(segment))
        return value[0] if value is not None else None

    start, stop = coordinate(entry), coordinate(returned)
    if start is None or stop is None or start >= stop:
        return None
    previous, child_spans, child_cycles = start, [], 0
    keys = ('pid', 'tid', 'core', 'context_id', 'fiber_id')
    for call in bar['LogicalChildren']:
        if call in parents or call not in frames:
            return None
        child, reply, _ = frames[call]
        cycles = reply.get('cycles')
        if (not all(child.get(key) == reply.get(key) == entry.get(key) for key in keys)
                or type(cycles) is not int or cycles < 0
                or reply['target'] != child['return_address']
                or reply.get('elapsed_pa_stop_offset', reply['trace_offset']) != reply['trace_offset']
                or any(reply.get(key) for key in ('before_interrupt', 'matched_resume_address'))):
            return None
        mapped = stock.edge(child, child['target'])
        first, last = coordinate(child), coordinate(reply)
        clock = clocks[child['segment']]
        position = bisect_left(clock.offsets, child['trace_offset'])
        if (mapped is None or not mapped[1] or first is None or last is None
                or not previous < first < last < stop or not position or clock.ticks[position - 1] + 1 >= first):
            return None
        parts = stock_chart_span_parts((first - anchors.base, last - anchors.base), bar['RunningSpans'])
        if not parts:
            return None
        child_spans.extend(parts)
        previous = last
        child_cycles += cycles
    if bar['ActiveCycleCount'] - child_cycles != bar['ExclusiveCycleCount']:
        return None
    return (start, stop), child_spans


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


def stock_chart_calls(history, selected, *, observed_edges=None, parent_calls=None):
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
                if parent_calls is not None and event['parent_call_id'] in selected:
                    parent_calls.add(event['parent_call_id'])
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


def stock_chart_candidates(history, targets, *, descendants=None):
    """Pair a selected leaf with the completed call immediately before its entry."""
    active, owners = {}, {}
    previous = None
    with history.open() as stream:
        next(stream)  # The invocation reader already validated the capture identity.
        for event in map(json.loads, stream):
            prior, previous = previous, None
            kind = event['kind']
            if kind == 'call':
                call = event['call_id']
                active[call] = event, prior if call in targets else None
                if descendants is not None:
                    parent = event['parent_call_id']
                    roots = tuple(root for root in owners.get(parent, ()) if root in active)
                    if parent in targets and parent in active:
                        roots = (*roots, parent)
                    if roots:
                        owners[call] = roots
                        for root in roots:
                            descendants[root][call] = event, None
            elif kind in ('return', 'incomplete_call'):
                call = event['call_id']
                entry, candidate = active.pop(call)
                if descendants is not None:
                    for root in owners.pop(call, ()):
                        if root in descendants:
                            descendants[root][call] = entry, event if kind == 'return' else None
                if kind == 'return':
                    previous = entry, event
                    if candidate is not None:
                        yield targets[call], *candidate, entry, event
                if descendants is not None:
                    descendants.pop(call, None)


def interrupted_plot_runs(bar, entry, returned, anchors, runs, context_edges, segments, *,
                          carrier=None, require_active=True):
    """Prove every recorded scheduler run for a complete interrupted call."""
    if carrier is None:
        if bar['ScheduledObjectTypeId'] != 3:
            return None
        carrier = bar['ScheduledObjectId']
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
            or scope[:2] != (carrier, entry_core) or return_scope[:2] != (carrier, return_core)
            or entry_core not in range(4) or return_core not in range(4)
            or (bar['ProcessId'], bar['ThreadId']) != (returned.get('pid'), bar['ReturnThreadId'])
            or entry.get('context_id') != returned.get('context_id') or not entry.get('symbol')
            or bisect_left(context_edges, start) != bisect_right(context_edges, end)):
        return None
    if require_active and (returned.get('cycle_source') not in ('ptm_scheduled_interrupt', 'ptm_scheduled_syscall')
                           or not bar['ActiveCycleCount'] or bar['ExclusiveCycleCount'] is None):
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


def recovered_irq_elapsed_plot(bar, entry, returned, anchors, runs, context_edges, segments):
    """Expose a recovered physical call's elapsed coordinates and scheduler clipping."""
    source = entry['segment']
    trap = returned.get('observed_active_prefix_stop_offset')
    if (bar['EntryCore'] != bar['ReturnCore'] or returned.get('cycles') is not None
            or returned.get('exclusive_interrupts') != 1 or returned.get('exclusive_syscalls')
            or returned.get('observed_active_prefix_segment') != source
            or type(trap) is not int or not entry['trace_offset'] < trap < anchors.segment_sizes.get(source, 0)
            or returned['target'] != entry['return_address']):
        return None
    spans = interrupted_plot_runs(bar, entry, returned, anchors, runs, context_edges, segments, require_active=False)
    if spans is not None and len(spans) == 2:
        return dict(RunningSpans=spans, ElapsedOnly=True, InclusiveOnly=True)
    return None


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


def ult_wait_plot_report(tables, ult_id, window, pid, tid, *, order='length', raw_waits=(), pa_origin=None,
                         include_threads=(), exclude_threads=()):
    """Plot witnessed wait-to-resume intervals and any exactly matched wake."""
    return ult_transition_plot_report(tables, ult_id, window, pid, tid, incident=ULT_WAIT, order=order,
                                      raw_waits=raw_waits, pa_origin=pa_origin,
                                      include_threads=include_threads, exclude_threads=exclude_threads)


def ult_transition_plot_report(tables, ult_id, window, pid, tid, *, incident, order='length',
                               raw_waits=(), pa_origin=None, include_threads=(), exclude_threads=()):
    """Plot the gap between a recorded ULT stop incident and its next executable run."""
    filters, visible = thread_filter(tid, include_threads, exclude_threads)
    points = list(ult_transition_points(tables, ult_id, window, pid, tid, incident=incident,
                                       raw_waits=raw_waits, pa_origin=pa_origin, visible=visible))
    id_field = 'YieldUltBarId' if incident == ULT_YIELD else 'WaitUltBarId'
    report = bar_plot_report(tables, points, id_field, window, pid, tid, order)
    if incident == ULT_WAIT and pa_origin is not None:
        report['matched_wakeups'] = sum('wake_ticks' in point for point in points)
    if filters:
        report['thread_filter'] = filters
    return dict(ult_id=ult_id, **report)


def ult_transition_points(tables, ult_id, window, pid, tid, *, incident, raw_waits=(), pa_origin=None, visible=None):
    owners = {row['ProcessUltId']: row for row in tables.get('Ult', ())
              if (ult_id is None or row['UltId'] == ult_id) and (pid is None or row['ProcessId'] == pid)}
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
            if ult_id is None or row['object_id'] == ult_id:
                key = (row['pid'], row['object_id'], row['start_ticks'] - pa_origin, row['stop_ticks'] - pa_origin,
                       row['tid'], row['end_tid'])
                raw[key].append(row)

    lower, upper = window if window is not None else (0, (1 << 64) - 1)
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
                    or not thread_selected(stop_owner, process, tid) or resume_owner['ProcessId'] != process
                    or (visible is not None and not visible(stop_owner))):
                continue
            stop_tid, resume_tid = stop_owner['ThreadId'], resume_owner['ThreadId']
            point = {id_field: previous['UltBarId'], 'ResumeUltBarId': following['UltBarId']}
            point.update(ult_id=scope['UltId'], name=scope.get('UltName'), pid=process, tid=stop_tid, resume_tid=resume_tid,
                         start_ticks=start, stop_ticks=end, selected_start_ticks=first, selected_stop_ticks=last,
                         duration_ticks=last - first)
            if yielding:
                point.update(yield_core=scheduled_core_at(thread_runs.get(previous['ProcessThreadId']), start),
                             resume_core=scheduled_core_at(thread_runs.get(following['ProcessThreadId']), end))
            matches = raw.get((process, scope['UltId'], start, end, stop_tid, resume_tid), ())
            if len(matches) == 1 and 'wake_ticks' in matches[0]:
                observed, = matches
                wake = observed['wake_ticks'] - pa_origin
                if start <= wake <= end:
                    point.update(wake_ticks=wake, wake_tid=observed['wake_tid'], wake_core=observed['wake_core'],
                                 blocked_ticks=max(0, min(last, wake) - first),
                                 wake_to_resume_ticks=max(0, last - max(first, wake)))
                    if 'start_core' in observed and 'end_core' in observed:
                        point.update(wait_core=observed['start_core'], resume_core=observed['end_core'])
            yield point


def ult_wait_timeline_phases(wait, scheduler):
    """Split a logical wait only when all three native actors match the saved scheduler."""
    pid, start, stop = (wait[key] for key in ('pid', 'start_ticks', 'stop_ticks'))
    row = dict(Start=start, Stop=stop, ProcessId=pid, ProcessUltId=pid << 32 | wait['ult_id'],
               WaitUltBarId=wait['WaitUltBarId'], ResumeUltBarId=wait['ResumeUltBarId'],
               WaitThreadId=wait['tid'], ResumeThreadId=wait['resume_tid'])
    wake = wait.get('wake_ticks')
    if wake is None or 'wait_core' not in wait:
        return (('ULT wait', row, (start, stop)),)
    roles = ((wait['tid'], wait['wait_core'], start), (wait['wake_tid'], wait['wake_core'], wake),
             (wait['resume_tid'], wait['resume_core'], stop))
    if not all(core in range(4) and scheduled_core_at(scheduler.get(pid << 32 | tid), tick) == core
               for tid, core, tick in roles):
        return (('ULT wait', row, (start, stop)),)
    row.update(WakeTicks=wake, WakeThreadId=wait['wake_tid'], WakeCore=wait['wake_core'],
               WaitCore=wait['wait_core'], ResumeCore=wait['resume_core'])
    return (('Blocked', row, (start, wake)), ('Wake to resume', row, (wake, stop)))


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
            if query is None or point['name'] == query:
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


def marker_chart_report(tables, records, query, window, pid, tid, *, metric, limit=None):
    if metric in MARKER_CHART_COUNTERS:
        values = collapsed_counter_values(tables, records, query or None, pid, tid, metric, function=False)
    else:
        plot = marker_plot_report(tables, query or None, window, pid, tid, order=None, metric=CHART_TIME_METRICS[metric])
        values = collapsed_time_values(plot['points'])
    return collapsed_chart(tables, values, query, window, pid, tid, metric, limit)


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
                    stock_priority_cores=False, include_threads=(), exclude_threads=(),
                    raw_ult_waits=(), ult_pa_origin=None):
    include_threads, exclude_threads = tuple(include_threads), tuple(exclude_threads)
    filtered_processes = {process for process, _ in (*include_threads, *exclude_threads)}
    if filtered_processes and tid is not None:
        raise ValueError('Thread visibility filters and --tid focus are separate timeline modes')
    visible = thread_visibility(include_threads, exclude_threads) if filtered_processes else None

    def selected(thread):
        return thread_selected(thread, pid, tid) and (visible is None or visible(thread))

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
    processes_with_hidden_threads = {row['ProcessId'] for row in threads.values()
                                      if visible is not None and not visible(row)}
    context_runs = context_owner_intervals(tables) if tid is not None or processes_with_hidden_threads else {}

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
        if not selected(owner):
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
            if not owner or not selected(owner):
                continue
            identifier = row[key]
            name = label.get(identifier) or f'{kind} {identifier:#x}'
            process = owner['ProcessId']
            details = {}
            if kind == 'syscall':
                arg_count = calls.get(identifier, {}).get('ArgCount')
                details = syscall_object_labels(row, process, arg_count, objects)
            span(kind, row, name, *thread_track(owner, kind), ProcessId=process, ThreadId=owner['ThreadId'], **details)

    wait_scheduler = thread_run_index(tables, threads) if raw_ult_waits else {}
    for wait in ult_transition_points(tables, None, window, pid, tid, incident=ULT_WAIT,
                                      raw_waits=raw_ult_waits, pa_origin=ult_pa_origin, visible=selected):
        process, ult = wait['pid'], wait['ult_id']
        title = wait['name'] or f'ULT {ult:#x}'
        track = process, ('ult-wait', ult), f'{title} waits'
        for label, row, bounds in ult_wait_timeline_phases(wait, wait_scheduler):
            span('ult-wait', row, label, *track, context_bounds=bounds)

    for row in tables.get('UserMarkerBar', ()):
        kind, identity = row['ScheduledObjectTypeId'], row['ScheduledObjectId']
        owner = threads.get(identity, {}) if kind == 3 else owners.get((kind, identity), {})
        if not owner or not thread_selected(owner, pid, None):
            continue
        name = row['UserMarkerName']
        if kind == 3:
            if selected(owner):
                span('marker', row, name, *thread_track(owner, 'markers'))
            continue
        process = owner['ProcessId']
        track = process, ('object', kind, identity), owner.get('ObjectName') or f'Object {identity:#x}'
        if tid is None and process not in processes_with_hidden_threads:
            span('marker', row, name, *track)
            continue
        for first, last, thread_id in context_runs.get((kind, identity), ()):
            thread = threads.get(thread_id)
            if thread and thread['ProcessId'] == process and selected(thread):
                span('marker', row, name, *track, context_bounds=(first, last),
                     ThreadId=thread['ThreadId'], ProcessThreadId=thread_id)

    missing_carrier_spans = 0
    for row in pft_calls:
        kind, identity = row['ScheduledObjectTypeId'], row['ScheduledObjectId']
        carriers = row.get('PftCarrierSpans', ())
        if carriers:
            row = {key: value for key, value in row.items() if key != 'PftCarrierSpans'}
        process = row['ProcessId']
        crossing = kind == 5 and row.get('ReturnThreadId') not in (None, row['ThreadId'])
        if crossing and (tid is not None or process in processes_with_hidden_threads):
            if not thread_selected(row, pid, None):
                continue
            owner = owners.get((kind, identity), {})
            label = owner.get('ObjectName') or f'Object {identity:#x}'
            track = process, ('function-scope', kind, identity), f'{label} functions'
            for carrier, core, begin, end in carriers:
                thread = threads.get(process << 32 | carrier)
                if thread is not None and selected(thread):
                    span('pft', row, row['FunctionName'], *track, context_bounds=(begin, end),
                         ThreadId=carrier, CpuCoreId=core, EntryThreadId=row['ThreadId'])
            if (not carriers and max(start, row['Start']) < min(stop, row['Stop'])
                    and any(selected(dict(ProcessId=process, ThreadId=carrier))
                            for carrier in (row['ThreadId'], row['ReturnThreadId']))):
                missing_carrier_spans += 1
            continue
        if not selected(row):
            continue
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
        if not owner or not selected(owner) or not start <= tick < stop:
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
    report = dict(events=dict(counts), clock_hz=clock)
    if missing_carrier_spans:
        report['pft_carrier_spans_unavailable'] = missing_carrier_spans
    if filtered_processes:
        report['thread_filter'] = dict(include=sorted(set(include_threads)), exclude=sorted(set(exclude_threads)))
    return dict(traceEvents=metadata + samples, displayTimeUnit='ns'), report


def export_timeline(path, tables, window=None, pid=None, tid=None, *, pft_calls=(), priority_cores=False,
                    stock_priority_cores=False, include_threads=(), exclude_threads=(),
                    raw_ult_waits=(), ult_pa_origin=None):
    trace, report = timeline_report(tables, window, pid, tid, pft_calls=pft_calls, priority_cores=priority_cores,
                                    stock_priority_cores=stock_priority_cores, include_threads=include_threads,
                                   exclude_threads=exclude_threads, raw_ult_waits=raw_ult_waits,
                                   ult_pa_origin=ult_pa_origin)
    with path.open('x', encoding='utf-8') as output:
        json.dump(trace, output, separators=(',', ':'))
        output.write('\n')
    return report
