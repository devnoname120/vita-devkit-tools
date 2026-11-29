"""Query the saved forward trees and build Occam-style reverse rollups."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from itertools import islice
import json

from cpu_summary import reverse_hierarchy
from rzr import CPU


SCOPE_TYPES = (3, 4, 5)  # Thread, Fiber, ULT.


class PftWindow:
    """Prove membership of complete calls using native slice bounds and PTM anchors."""

    def __init__(self, capture, tables, window, segments=None):
        cpu = capture.find(CPU)
        targets = capture.find(0x01203000, cpu)
        target = capture.find(0x01203001, targets) if targets else None
        if target is None:
            raise ValueError('PFT range selection requires a native capture timebase')
        self.base, _, _, _ = capture.fields(target, 0x81203002, '<QQII')
        self.start, self.stop = (self.base + tick for tick in window)
        self.bounds = {}
        self.complete_segments = set()
        self.segment_scopes = {}
        self.segment_sizes = {}
        self.anchor_points = defaultdict(list)
        self.anchor_index = {}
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

    def place(self, earliest, latest):
        if latest < earliest:
            raise ValueError('PFT range timing has inconsistent PA anchors')
        if latest <= self.start or earliest >= self.stop:
            return False
        if self.start <= earliest <= latest <= self.stop:
            return True
        raise ValueError('PFT range crosses a call or lacks PA anchors to place it at a selection boundary')


def capture_ticks(tables, window, pid, tid):
    """Use the captured game's visible physical threads as the time denominator."""
    game = tables['CpuCapture'][0].get('GameProcessId')
    if game is None or 'ThreadBar' not in tables or 'Thread' not in tables:
        return None
    if pid is not None and pid != game:
        return 0
    owners = {row['ProcessThreadId'] for row in tables['Thread']
              if row.get('ProcessId') == game and (tid is None or row['ThreadId'] == tid)}
    start, stop = window if window is not None else (0, (1 << 64) - 1)
    return sum(max(0, min(stop, bar['Stop']) - max(start, bar['Start']))
               for bar in tables['ThreadBar'] if bar.get('ProcessThreadId') in owners)


def stock_selected_pft_records(document, tables, history, decoder, trees, window, pid, tid, syscall_intervals):
    """Rebuild the stock hierarchy through a witnessed right cutoff."""
    from cpu_timeline import read_stock_chart_clocks, stock_chart_nodes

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
        edges = [*spans.values(), *handlers]
        if anchors.stop >= spans[call][1] or sum(anchors.stop in edge for edge in edges) > 1:
            continue
        selected_runs = [run for run in runs if run[0] <= anchors.stop]
        last_start, last_stop, _ = selected_runs[-1]
        # Across scheduler slices, a selected item in the terminal run
        # proves when the SDK advances its bar cursor. The finalizer clips
        # a trailing off-core interval, or stops at an open syscall's trap.
        pending = any(trap <= last_start <= anchors.stop < resume for trap, resume in handlers)
        if len(runs) > 1 and not pending and not any(
                last_start <= at <= min(last_stop, anchors.stop) for edge in edges for at in edge):
            continue
        candidates.append((tree, spans, selected_runs, active_runs, handlers))
    if len(candidates) != 1:
        raise ValueError('Stock function range needs a uniquely witnessed first entry in one clean captured '
                         'subtree and an unambiguous right boundary inside that subtree')
    selected, spans, runs, active_runs, handlers = candidates[0]
    first_entry = spans[selected['call_id']][0]
    details = dict(stock_first_entry_tick=first_entry - anchors.base)
    if len(runs) > 1:
        details['stock_scheduler_slices'] = [(max(a, first_entry) - anchors.base, min(b, anchors.stop) - anchors.base)
                                             for a, b, _ in runs]
        cores = [core for _, _, core in runs]
        if len(set(cores)) > 1:
            details['stock_scheduler_cores'] = cores
    clipped = [(trap - anchors.base, min(resume, anchors.stop) - anchors.base)
               for trap, resume in handlers if trap <= anchors.stop]
    if clipped:
        if len(handlers) == 1:
            details['stock_syscall_exclusion'] = clipped[0]
        else:
            details['stock_syscall_exclusions'] = clipped
        details['stock_syscall_pending_at_stop'] = any(trap <= anchors.stop < resume for trap, resume in handlers)
    return stock_clipped_subtree_records(tables, selected, spans, anchors.stop, runs=active_runs), details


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
    direct = [tree] if migrating_leaf else [row for row in tree['children']
                                            if row['exclusive_syscalls'] == 1 and not row['children']]
    if tree['inclusive_syscalls'] != len(direct) or (tree['exclusive_syscalls'] and not migrating_leaf):
        return None
    handlers = {}
    for row in direct:
        waiter = row['call_id']
        pairs = [syscall_intervals[str(call)] for call in (waiter, *row['elided_call_ids'])
                 if str(call) in syscall_intervals]
        if len(pairs) != 1:
            return None
        handlers[waiter], = pairs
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
        if first == last:
            irq = returned.get('exclusive_interrupts', 0)
            expected = 'ptm_exception_boundaries' if irq or call in handlers else None
            if source != expected or (irq and (not handlers or irq != row.get('inclusive_interrupts'))):
                return None
            span = clocks[first].endpoints(entry['trace_offset'], returned['trace_offset'],
                                           anchors.bounds[first], monotonic=True)
        else:
            if call in handlers:
                sources = ('ptm_scheduled_syscall',)
            elif handlers and call == root:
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
    for waiter, (enter, leave) in handlers.items():
        begin, end = spans[waiter]
        if not begin <= enter < leave <= end:
            return None
        owner_runs = [run for run in runs if run[0] < end and begin < run[1]]
        pair = events[waiter]
        split = pair['call']['segment'] != pair['return']['segment']
        if (split != (len(owner_runs) > 1) or any(not enter <= a[1] < b[0] <= leave
                                                 for a, b in zip(owner_runs, owner_runs[1:]))):
            return None
    ordered_handlers = sorted(handlers.values())
    if any(a[1] > b[0] for a, b in zip(ordered_handlers, ordered_handlers[1:])):
        return None
    if any(a[2] != b[2] and not any(trap <= a[1] < b[0] <= resume for trap, resume in ordered_handlers)
           for a, b in zip(runs, runs[1:])):
        return None
    active_runs = [(a, b) for a, b, _ in runs]
    for enter, leave in ordered_handlers:
        active_runs = [(a, b) for start, stop in active_runs
                       for a, b in ((start, min(stop, enter)), (max(start, leave), stop)) if a < b]
    return (spans, runs, active_runs, ordered_handlers) if stock_chart_running_spans(frames, spans, active_runs) is not None else None


def stock_clipped_subtree_records(tables, tree, spans, stop, *, runs):
    pid, tid = tree['pid'], tree['tid']
    owner = pid << 32 | tid
    process = next(row for row in tables['Process'] if row['ProcessId'] == pid)
    thread = next(row for row in tables['Thread'] if row['ProcessThreadId'] == owner)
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
    proc = node(root['FunctionRecordId'], 2, pid, process['ProcessName'], 1, 0)
    scope = node(proc['FunctionRecordId'], 3, owner, thread['ThreadName'], 2, pid)

    def emit(frame, parent):
        start, end = spans[frame['call_id']]
        if start > stop:
            return 0, 0
        end_in_range = min(end, stop)
        inclusive = sum(max(0, min(b, end_in_range) - max(a, start)) for a, b in runs)
        record = node(parent['FunctionRecordId'], 6, frame['address'], frame['name'], 3, owner)
        child_totals = [emit(child, record) for child in frame['children']]
        calls = 1 + sum(total[1] for total in child_totals)
        record['InclusiveTime'] += inclusive
        record['ExclusiveTime'] += inclusive - sum(total[0] for total in child_totals)
        record['InclusiveCallCount'] += calls
        record['ExclusiveCallCount'] += 1
        record['StockRangeFinalizedCallCount'] = record.get('StockRangeFinalizedCallCount', 0) + (end > stop)
        return inclusive, calls

    inclusive, calls = emit(tree, scope)
    for container in (root, proc, scope):
        container.update(InclusiveTime=inclusive, InclusiveCallCount=calls)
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


def scoped_records(tables, by_id, children, key, pid, tid):
    """Select complete saved scopes by owner, and rebuild containing totals."""
    owners = {(row['ObjectTypeId'], row['ObjectId']): row['ProcessId']
              for row in tables.get('ScheduledObject', ())}
    thread_ids = {row['ProcessThreadId']: row['ThreadId'] for row in tables.get('Thread', ())}
    logical_threads = defaultdict(set)
    if tid is not None:
        for kind, table in ((4, 'Fiber'), (5, 'Ult')):
            for row in tables.get(table + 'Bar', ()):
                owner = kind, row[f'Process{table}Id']
                logical_threads[owner].add(thread_ids.get(row.get('ProcessThreadId')))

    def visible(kind, identity):
        owner = kind, identity
        if owner not in owners:
            raise ValueError('Saved hierarchy scope is missing its scheduled-object identity')
        if pid is not None and owners[owner] != pid:
            return False
        if tid is None:
            return True
        if kind == 3:
            if identity not in thread_ids:
                raise ValueError('Saved hierarchy scope is missing its physical thread ID')
            return thread_ids[identity] == tid
        threads = logical_threads[owner]
        if None in threads or not threads or (tid in threads and len(threads) != 1):
            raise ValueError('Per-thread selection needs unambiguous physical ownership of each logical scope')
        return tid in threads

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
                     rebuilt=False):
    table = 'UserMarkerRecord' if marker else 'FunctionRecord'
    key, parent_key = table + 'Id', 'Parent' + table + 'Id'
    records = tables.get(table, ())
    if not records:
        raise ValueError(f'This capture has no {table} hierarchy')
    by_id, children = tree_index(records, key, parent_key)
    if not rebuilt and (pid is not None or tid is not None):
        records = scoped_records(tables, by_id, children, key, pid, tid)
        by_id, children = tree_index(records, key, parent_key)
    denominator = capture_ticks(tables, window, pid, tid)
    game_id = tables['CpuCapture'][0].get('GameProcessId')
    game = next((row for row in records if row['ObjectTypeId'] == 2 and row['ObjectId'] == game_id), {})
    # 1008E0E0 divides each inclusive/exclusive metric by the inclusive
    # reference value for the same column. The game runtime comes from PA.
    denominators = {field.removeprefix('Inclusive'): value for field, value in game.items()
                    if field.startswith('Inclusive')}
    denominators['Time'] = denominator
    report = dict(query=query, table=table, denominator_ticks=denominator,
                  metric_denominators=denominators,
                  scope=dict(range=window, pid=pid, tid=tid), rebuilt_from_bars=rebuilt)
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
