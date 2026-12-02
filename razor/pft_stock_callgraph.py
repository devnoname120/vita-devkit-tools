"""Project selected complete frames onto the stock Razor hierarchy."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from itertools import accumulate
from struct import unpack_from
from typing import Optional

from cpu_archive import CODE_ARM, CODE_THUMB


@dataclass
class Frame:
    entry: dict
    function: Optional[tuple]
    named: bool
    children: list = field(default_factory=list)
    returned: Optional[dict] = None
    problem: Optional[str] = None
    in_unnamed_code: bool = False
    entry_point: Optional[tuple] = None
    return_point: Optional[tuple] = None
    veneer_interruption: Optional[tuple] = None


class AddressIntervals:
    """Find candidates without scanning the entire executable catalog."""

    def __init__(self, intervals):
        self.rows = sorted(intervals, key=lambda row: row[0])
        self.starts = [start for start, _, _ in self.rows]
        # Prefix maxima keep long intervals visible when shorter ones overlap.
        self.max_stops = list(accumulate((stop for _, stop, _ in self.rows), max))

    def overlaps(self, start, stop):
        last = bisect_left(self.starts, stop)
        first = bisect_right(self.max_stops, start, hi=last)
        return {item for _, end, item in self.rows[first:last] if start < end}

    def containing(self, start, stop):
        last = bisect_right(self.starts, start)
        first = bisect_left(self.max_stops, stop, hi=last)
        return (item for _, end, item in self.rows[first:last] if stop <= end)

    def contains(self, start, stop):
        last = bisect_right(self.starts, start)
        return last > 0 and stop <= self.max_stops[last - 1]


class StockCallgraph:
    """Use the exact native EXEM ranges and witnessed direct call links."""

    def __init__(self, document, selected, *, scheduler_runs=None, range_effects=False):
        self.images = list(document.cpu_executables())
        symbols = [(index, address, name, size) for index, (_, image) in enumerate(self.images)
                   for address, name, size in image['symbols'] if size]
        try:
            address = int(selected, 0) & ~1
        except ValueError:
            address = None
        matches = {row for row in symbols if row[1] == address or (address is None and row[2] == selected)}
        if len(matches) != 1:
            raise ValueError('Stock callgraph requires one exact named function in the native archive')
        self.selected, = matches
        self.symbol_ranges = AddressIntervals((row[1], row[1] + row[3], row) for row in symbols)
        self.image_ranges = AddressIntervals(
            (region['address'], region['address'] + region['bytes'], (index, region['file_offset'] - region['address']))
            for index, (_, image) in enumerate(self.images) for region in image.get('regions', ()))
        self.mode_ranges = []
        for _, image in self.images:
            modes = defaultdict(list)
            for start, length, kind in image.get('instruction_ranges', ()):
                modes[kind].append((start, start + length, None))
            self.mode_ranges.append({kind: AddressIntervals(intervals) for kind, intervals in modes.items()})
        self.roots, self.threads, self.frames = [], {}, {}
        self.scheduler_runs = scheduler_runs if scheduler_runs is not None else {}
        self.saved_runs = Counter()
        self.range_effects = range_effects
        self.syscall_edges = {}
        self.interrupt_pa_ticks = defaultdict(list)

    def observe_run(self, owner, run):
        self.saved_runs[owner, run] += 1

    def observe_syscall_edge(self, call, tick, entering, owner_interval):
        if call in self.frames:
            edges = self.syscall_edges.setdefault(call, [])
            if len(edges) < 3:
                edges.append((entering, tick, owner_interval))

    def syscall_interval(self, call):
        edges = self.syscall_edges.get(call, ())
        if len(edges) != 2:
            return None
        (entering, start, began), (leaving, stop, ended) = edges
        if entering and not leaving and began == ended and start < stop:
            return [start, stop]
        return None

    def observe_interrupt(self, call, offset, clock, schedule):
        if self.range_effects and call in self.frames and clock is not None:
            point = clock.endpoints(offset, offset, schedule)
            if point is not None:
                self.interrupt_pa_ticks[call].append(point[0])

    def mark_veneer_resume(self, call_id, interruption):
        frame = self.frames.get(call_id)
        if frame is not None and frame.named:
            frame.veneer_interruption = interruption

    @staticmethod
    def clock_point(event, clock, schedule):
        if clock is None or schedule is None:
            return None
        offset = event['trace_offset']
        observed = clock.endpoints(offset, offset, schedule)
        if observed is None:
            return None
        return observed[0], (*schedule, event['core'])

    def mapping(self, address, size):
        matches = self.image_ranges.containing(address, address + size)
        match = next(matches, None)
        if match is not None and next(matches, None) is None:
            index, relative_file_offset = match
            return index, relative_file_offset + address
        return None

    def names(self, start, stop):
        return self.symbol_ranges.overlaps(start, stop)

    def instruction_mode(self, index, address, size, mode):
        ranges = self.mode_ranges[index].get(mode)
        return ranges is not None and ranges.contains(address, address + size)

    def edge(self, event, direct_target, *, packet_target=None):
        site, target = event['call_site'], event['target']
        if 'source_segment' in event or 'unmapped_entry_offset' in event:
            return None
        register_link = direct_target in (None, -1) and packet_target is not None and packet_target == target
        width = 2 if register_link else 4
        if event['return_address'] != site + width or not (register_link or direct_target == target):
            return None
        source, dest = self.mapping(site, width), self.mapping(target, 2)
        if source is None or dest is None:
            return None
        thumb_source = self.instruction_mode(source[0], site, width, CODE_THUMB)
        blob = self.images[source[0]][0]
        if register_link:
            if not thumb_source or site % 2:
                return None
            word, = unpack_from('<H', blob, source[1])
            if word & 0xff87 != 0x4780 or (word >> 3 & 15) > 12:
                return None
            modes = [(mode, size) for mode, size in ((CODE_ARM, 4), (CODE_THUMB, 2))
                     if target % size == 0 and self.instruction_mode(dest[0], target, size, mode)]
            if len(modes) != 1:
                return None
            (target_mode, target_size), = modes
        elif thumb_source:
            first, second = unpack_from('<HH', blob, source[1])
            word = first << 16 | second
            if word & 0xF800D001 == 0xF000C000:
                target_mode, target_size = CODE_ARM, 4
            elif word & 0xF800D000 == 0xF000D000:
                target_mode, target_size = CODE_THUMB, 2
            else:
                return None
        elif site % 4 == 0 and self.instruction_mode(source[0], site, 4, CODE_ARM):
            word, = unpack_from('<I', blob, source[1])
            if word & 0xFE000000 == 0xFA000000:
                target_mode, target_size = CODE_THUMB, 2
            elif word >> 24 == 0xEB and target % 4 == 0:
                target_mode, target_size = CODE_ARM, 4
            else:
                return None
        else:
            return None
        if (self.mapping(target, target_size) is None
                or not self.instruction_mode(dest[0], target, target_size, target_mode)):
            return None
        before, after = self.names(site, site + width), self.names(target, target + target_size)
        if len(before) == len(after) == 1:
            caller, = before
            callee, = after
            caller_span = self.mapping(caller[1], caller[3])
            callee_span = self.mapping(callee[1], callee[3])
            if (caller[0] == source[0] and caller[1] <= site and site + width <= caller[1] + caller[3]
                    and callee[:2] == (dest[0], target) and caller_span is not None and callee_span is not None
                    and caller_span[0] == source[0] and callee_span[0] == dest[0]):
                return callee, True
        if (thumb_source and not before and not after and source[0] == dest[0]
                and not self.images[source[0]][1]['symbols']):
            return (source[0], target, None, 0), False
        return None

    def observe(self, event, direct_target=None, *, clock=None, schedule=None, packet_target=None):
        kind = event['kind']
        owner = event.get('pid'), event.get('tid')
        if kind == 'call':
            parent = self.frames.get(event['parent_call_id'])
            selected = event['target'] == self.selected[1]
            if (parent is None and not selected) or None in owner:
                return
            edge = self.edge(event, direct_target, packet_target=packet_target)
            frame = Frame(event, None, False, problem='unsupported_call_edge') if edge is None else Frame(event, *edge)
            if frame.named:
                frame.entry_point = self.clock_point(event, clock, schedule)
            self.frames[event['call_id']] = frame
            self.threads.setdefault(owner, []).append(frame)
            if parent is not None:
                parent.children.append(frame)
            if selected:
                self.roots.append(frame)
        elif kind in ('return', 'incomplete_call'):
            frame = self.frames.pop(event['call_id'], None)
            if frame is not None:
                entered_owner = frame.entry['pid'], frame.entry['tid']
                self.threads[entered_owner].remove(frame)
                if kind == 'return':
                    frame.returned = event
                    if owner != entered_owner:
                        frame.problem = 'changed_thread_owner'
                    elif frame.named:
                        frame.return_point = self.clock_point(event, clock, schedule)
                else:
                    frame.problem = 'incomplete_invocation'
        elif kind == 'range' and self.threads.get(owner):
            frame = self.threads[owner][-1]
            if frame.problem is None:
                start, stop = event['start'], event['stop']
                names = self.names(start, stop)
                if names:
                    _, address, _, size = frame.function
                    if (not frame.named or names != {frame.function} or not address <= start < stop <= address + size
                            or (frame.in_unnamed_code and start == address)):
                        frame.problem = 'unaccounted_named_code'
                else:
                    mapping = self.mapping(start, stop - start) if start < stop else None
                    if mapping is None or self.images[mapping[0]][1]['symbols']:
                        frame.problem = 'unaccounted_unnamed_code'
                frame.in_unnamed_code = not names

    @staticmethod
    def observed_return(frame, *, resumed=False):
        event = frame.returned
        if frame.problem is not None or event is None:
            return False
        return (event['target'] == frame.entry['return_address'] and event['function'] == frame.entry['target']
                and bool(event.get('matched_resume_address')) == resumed and not event.get('before_interrupt'))

    @staticmethod
    def paired(frame):
        return StockCallgraph.observed_return(frame) and frame.returned.get('exclusive_cycles') is not None

    @staticmethod
    def completed(frame, *, irq=False):
        if not StockCallgraph.paired(frame):
            return False
        event = frame.returned
        sources = (('ptm_exception_boundaries', 'ptm_scheduled_interrupt') if irq
                   else (None, 'ptm_scheduled_syscall', 'ptm_exception_boundaries'))
        return (event.get('cycle_source') in sources and event.get('exclusive_interrupts', 0) == int(irq)
                and 'stock_clock_inclusive_pa_ticks' in event)

    @staticmethod
    def row(frame, children, hidden, *, inclusive=None):
        event = frame.returned
        if inclusive is None:
            inclusive = event['stock_clock_inclusive_pa_ticks']
        own_syscalls = event.get('exclusive_syscalls', 0) + sum(
            child.returned.get('exclusive_syscalls', 0) for child in hidden)
        return dict(call_id=event['call_id'], pid=event['pid'], tid=event['tid'], address=event['function'],
                    name=frame.function[2], inclusive_pa_ticks=inclusive,
                    exclusive_pa_ticks=inclusive - sum(child['inclusive_pa_ticks'] for child in children),
                    inclusive_calls=1 + sum(child['inclusive_calls'] for child in children), exclusive_calls=1,
                    inclusive_syscalls=own_syscalls + sum(child['inclusive_syscalls'] for child in children),
                    exclusive_syscalls=own_syscalls, children=children,
                    elided_call_ids=[child.entry['call_id'] for child in hidden])

    def clean_subtree(self, frame):
        """Project a complete named tree with ordered edges in one scheduler slice."""
        if not frame.named or not self.completed(frame):
            return None
        event = frame.returned
        segment = frame.entry['segment']
        previous, end = frame.entry['trace_offset'], event['trace_offset']
        if event.get('cycle_source') is not None or event.get('exclusive_syscalls') or event['segment'] != segment:
            return None
        children = []
        for child in frame.children:
            row = self.clean_subtree(child)
            if row is None or child.entry['segment'] != segment:
                return None
            child_start, child_end = child.entry['trace_offset'], child.returned['trace_offset']
            if not previous <= child_start <= child_end <= end:
                return None
            children.append(row)
            previous = child_end
        row = self.row(frame, children, [])
        return row if previous <= end and row['exclusive_pa_ticks'] >= 0 else None

    def syscall_row(self, frame):
        if len(frame.children) > 1 or any(child.children or not self.completed(child) for child in frame.children):
            return None
        children = [self.row(child, [], []) for child in frame.children if child.named]
        hidden = [child for child in frame.children if not child.named]
        return self.row(frame, children, hidden)

    @staticmethod
    def marked_rate_switch(event):
        if event is None:
            return False
        cycles = event.get('cycles')
        quarters = event.get('inclusive_pa_quarter_ticks')
        # The measured field needs a declared rate for every counted
        # fragment. Strict bounds require cycles at both 333 and 444 MHz.
        return bool(cycles and quarters is not None and 3 * cycles < quarters < 4 * cycles)

    def marked_rate_waits(self, frame):
        waits = {}
        if not self.marked_rate_switch(frame.returned):
            return waits
        for wait in frame.children:
            event = wait.returned
            if not event or event.get('cycle_source') != 'ptm_scheduled_syscall':
                continue
            if not wait.named or not self.completed(wait) or not self.marked_rate_switch(event):
                return {}
            row = self.syscall_row(wait)
            if row is None or row['children'] or row['exclusive_syscalls'] != 1 or row['inclusive_pa_ticks'] < 0:
                return {}
            waits[wait.entry['call_id']] = row
        return waits

    def witnessed_wait_rows(self, frame):
        """Use only closed stock syscall timers with independently witnessed run and call edges."""
        waits = {}
        for leaf in frame.children:
            if not self.completed(leaf):
                continue
            row = self.syscall_row(leaf)
            if row is None or not row['exclusive_syscalls']:
                continue
            if (row['exclusive_syscalls'] != 1 or row['children'] or not leaf.entry_point or not leaf.return_point
                    or leaf.returned.get('cycle_source') not in ('ptm_scheduled_syscall', 'ptm_exception_boundaries')):
                return {}
            paired = [interval for call in (row['call_id'], *row['elided_call_ids'])
                      if (interval := self.syscall_interval(call)) is not None]
            if len(paired) != 1:
                return {}
            (trap, resume), = paired
            first, source = leaf.entry_point
            last, destination = leaf.return_point
            if not first <= trap <= source[1] or not destination[0] <= resume <= last:
                return {}
            if trap - first + last - resume != row['inclusive_pa_ticks']:
                return {}
            waits[row['call_id']] = row
        return waits

    def same_run_rate_leaf(self, frame, active):
        event = frame.returned
        count = event.get('exclusive_interrupts', 0)
        source = 'ptm_exception_boundaries' if count else None
        if (event.get('cycle_source') != source or event.get('cycles') != event['exclusive_cycles']
                or event.get('stock_clock_inclusive_pa_ticks', active) != active):
            return None
        row = self.row(frame, [], [], inclusive=active)
        if count:
            row.update(inclusive_interrupts=count, exclusive_interrupts=count)
        return row

    def named_leaf_with_unnamed_calls(self, frame):
        """Coalesce complete mapped unnamed descendants into the named stock frame."""
        if not frame.named or not frame.children or frame.entry_point is None or frame.return_point is None:
            return None
        first, run = frame.entry_point
        last, returned_run = frame.return_point
        if run != returned_run or not run[0] <= first < last <= run[1]:
            return None
        segment = frame.entry['segment']
        owner_fields = ('pid', 'tid', 'core', 'context_id')
        owner = tuple(frame.entry.get(k) for k in owner_fields)
        if owner[2] != run[2]:
            return None
        pending, elided, handlers = [frame], [], []
        while pending:
            node = pending.pop()
            if not self.paired(node):
                return None
            result = node.returned
            source = result.get('cycle_source')
            if (source not in (None, 'ptm_exception_boundaries') or result.get('exclusive_interrupts')
                    or (source is None and 'stock_clock_inclusive_pa_ticks' not in result)
                    or any(event['segment'] != segment or tuple(event.get(k) for k in owner_fields)
                           != owner for event in (node.entry, result))):
                return None
            syscalls = result.get('exclusive_syscalls', 0)
            if syscalls:
                span = self.syscall_interval(node.entry['call_id'])
                if (source is None or syscalls != 1 or span is None or not first <= span[0] < span[1] <= last):
                    return None
                handlers.append(span)
            elif source is not None and not any(
                    child.returned is not None and child.returned.get('cycle_source') == source
                    for child in node.children):
                return None
            previous, stop = node.entry['trace_offset'], result['trace_offset']
            cycles = result['exclusive_cycles']
            for child in node.children:
                if (child.named or child.function is None or not self.paired(child)
                        or child.returned.get('cycles') is None
                        or not previous <= child.entry['trace_offset'] <= child.returned['trace_offset'] <= stop):
                    return None
                previous = child.returned['trace_offset']
                cycles += child.returned['cycles']
            if cycles != result['cycles']:
                return None
            elided.extend(node.children)
            pending.extend(node.children)
        ticks = last - first
        if handlers:
            handlers.sort()
            if any(right > after for (_, right), (after, _) in zip(handlers, handlers[1:])):
                return None
            ticks -= sum(stop - start for start, stop in handlers)
        else:
            if any(node.returned.get('cycle_source') for node in (frame, *elided)):
                return None
        if frame.returned.get('stock_clock_inclusive_pa_ticks', ticks) != ticks:
            return None
        return self.row(frame, [], elided, inclusive=ticks)

    def witnessed_scheduler_runs(self, owner, entry, returned, *, allow_migration=False):
        first, departed = entry
        last, arrived = returned
        if departed == arrived:
            return None
        runs = [run for run in self.scheduler_runs.get(owner, ()) if run[0] <= last and first <= run[1]]
        if (not runs or runs[0] != departed or runs[-1] != arrived
                or any(self.saved_runs[owner, run] != 1 or (run[2] != departed[2] and not allow_migration)
                       for run in runs)
                or any(a[1] >= b[0] for a, b in zip(runs, runs[1:]))):
            return None
        return runs

    def recovered_veneer_subtree(self, frame):
        """Project a proven veneer return with no recorded PFT syscall entry."""
        if not self.observed_return(frame):
            return None
        root = frame.returned
        if (root.get('cycles') is not None or root.get('cycle_source') is not None
                or root.get('exclusive_syscalls') or root.get('exclusive_interrupts')):
            return None
        waits = [child for child in frame.children if child.veneer_interruption is not None]
        if len(waits) != 1:
            return None
        wait, = waits
        if not self.observed_return(wait, resumed=True) or wait.children:
            return None
        event = wait.returned
        if (event.get('cycles') is not None or event.get('exclusive_syscalls')
                or event.get('exclusive_interrupts') != 1):
            return None
        frames = [frame, *frame.children]
        owner = (root['pid'], root['tid'])
        if any(not f.named or f.entry_point is None or f.return_point is None
               or (f.entry['pid'], f.entry['tid']) != owner for f in frames):
            return None
        runs = self.witnessed_scheduler_runs(owner, frame.entry_point, frame.return_point)
        if runs is None or len(runs) != 2:
            return None
        departed, arrived = runs
        (wait_start, before), (wait_end, after) = wait.entry_point, wait.return_point
        start, stop, entry_core, exit_core = wait.veneer_interruption
        if (before != departed or after != arrived or (entry_core, exit_core) != (departed[2], arrived[2])
                or not wait_start <= start <= departed[1] < arrived[0] <= stop <= wait_end):
            return None
        gap = arrived[0] - departed[1]
        first, _ = frame.entry_point
        last, _ = frame.return_point
        previous, run = first, departed
        children = []
        for child in frame.children:
            begin, source = child.entry_point
            end, dest = child.return_point
            if source != run or not previous <= begin < end <= last or child.children:
                return None
            if child is wait:
                # The SDK has no open PFT syscall timer here, so it deducts
                # only the scheduler gap and includes the on-core handler.
                child_row = self.row(child, [], [], inclusive=end - begin - gap)
                child_row.update(inclusive_interrupts=1, exclusive_interrupts=1)
                run = arrived
            elif dest == run and self.paired(child) and not child.returned.get('exclusive_syscalls'):
                child_row = self.same_run_rate_leaf(child, end - begin)
                if child_row is None:
                    return None
            else:
                return None
            children.append(child_row)
            previous = end
        row = self.row(frame, children, [], inclusive=last - first - gap)
        if row['exclusive_pa_ticks'] < 0:
            return None
        interrupts = sum(child.get('inclusive_interrupts', 0) for child in children)
        row.update(inclusive_interrupts=interrupts, exclusive_interrupts=interrupts)
        return row

    def scheduled_subtree(self, frame, *, rate_waits=None, witnessed_syscalls=False):
        """Project a tree with every scheduler gap assigned to a witnessed child."""
        rate_waits = rate_waits if rate_waits is not None else {}
        if not self.paired(frame) or any(not child.named or not self.paired(child) for child in frame.children):
            return None
        frames = [frame, *frame.children]
        if any(item.entry_point is None or item.return_point is None
               or (item.entry['call_id'] not in rate_waits and item.returned.get('exclusive_syscalls'))
               for item in frames):
            return None
        parent_return = frame.returned
        parent_irqs = parent_return.get('exclusive_interrupts', 0)
        child_cycles = [child.returned.get('cycles') for child in frame.children]
        sources = ('ptm_scheduled_interrupt', 'ptm_scheduled_syscall') if rate_waits else ('ptm_scheduled_interrupt',)
        if ((parent_irqs and not witnessed_syscalls) or parent_return.get('cycle_source') not in sources
                or None in child_cycles
                or parent_return.get('cycles') != parent_return['exclusive_cycles'] + sum(child_cycles)):
            return None
        owner = frame.entry['pid'], frame.entry['tid']
        if any((item.entry['pid'], item.entry['tid']) != owner for item in frames):
            return None

        first, _ = frame.entry_point
        last, _ = frame.return_point
        runs = self.witnessed_scheduler_runs(owner, frame.entry_point, frame.return_point,
                                             allow_migration=witnessed_syscalls)
        if runs is None:
            return None
        positions = {run: index for index, run in enumerate(runs)}
        gaps = [b[0] - a[1] for a, b in zip(runs, runs[1:])]
        children = []
        previous, run_index, interrupts = first, 0, parent_irqs
        handler_ticks = 0
        for child in frame.children:
            begin, source = child.entry_point
            end, destination = child.return_point
            if source != runs[run_index] or not previous <= begin <= end <= last:
                return None
            returned = child.returned
            wait_row = rate_waits.get(child.entry['call_id'])
            if destination != source:
                end_index = positions.get(destination)
                if end_index is None or end_index <= run_index:
                    return None
                crossed_runs = runs[run_index:end_index + 1]
                changed_core = any(a[2] != b[2] for a, b in zip(crossed_runs, crossed_runs[1:]))
                if changed_core and (not witnessed_syscalls or wait_row is None):
                    return None
                # Consume only the consecutive gaps within this child's endpoints.
                active = end - begin - sum(gaps[run_index:end_index])
                if active <= 0:
                    return None
                if wait_row is not None:
                    child_row = wait_row
                    # The full scheduler gap is already excluded. The
                    # remaining difference is the on-core syscall handler.
                    if child_row['inclusive_pa_ticks'] > active:
                        return None
                    handler_ticks += active - child_row['inclusive_pa_ticks']
                    count = 0
                elif child.children:
                    child_row = self.scheduled_subtree(child)
                    if child_row is None or child_row['inclusive_pa_ticks'] != active:
                        return None
                    count = child_row['inclusive_interrupts']
                else:
                    count = returned.get('exclusive_interrupts', 0)
                    if (returned.get('cycle_source') != 'ptm_scheduled_interrupt'
                            or returned.get('cycles') != returned['exclusive_cycles']):
                        return None
                    child_row = self.row(child, [], [], inclusive=active)
                    child_row.update(inclusive_interrupts=count, exclusive_interrupts=count)
                if wait_row is None and end_index - run_index > count:
                    return None
                interrupts += count
                run_index = end_index
            else:
                if wait_row is not None:
                    if wait_row['inclusive_pa_ticks'] > end - begin:
                        return None
                    child_row = wait_row
                    handler_ticks += end - begin - child_row['inclusive_pa_ticks']
                else:
                    if child.children:
                        child_row = self.named_leaf_with_unnamed_calls(child) if witnessed_syscalls else None
                    else:
                        child_row = (self.same_run_rate_leaf(child, end - begin) if rate_waits
                                     else self.clean_subtree(child))
                    if child_row is None or child_row['inclusive_pa_ticks'] != end - begin:
                        return None
                    interrupts += child_row.get('inclusive_interrupts', 0)
            children.append(child_row)
            previous = end
        if run_index != len(gaps):
            return None
        row = self.row(frame, children, [], inclusive=last - first - sum(gaps) - handler_ticks)
        if row['exclusive_pa_ticks'] < 0:
            return None
        # Both SDK export fields read the same inclusive interrupt accessor.
        row.update(inclusive_interrupts=interrupts, exclusive_interrupts=interrupts)
        return row

    def witnessed_syscall_subtree(self, frame):
        """Compose complete named children with the same closed native syscall timers."""
        if not frame.named or not self.paired(frame) or frame.entry_point is None or frame.return_point is None:
            return None
        first, entered = frame.entry_point
        last, returned = frame.return_point
        event = frame.returned
        if not entered[0] <= first <= entered[1] or not returned[0] <= last <= returned[1] or first >= last:
            return None
        leaf = self.clean_subtree(frame) or self.named_leaf_with_unnamed_calls(frame)
        if leaf is None and not frame.children:
            if self.completed(frame, irq=True) and not event.get('exclusive_syscalls'):
                leaf = self.row(frame, [], [])
                leaf.update(inclusive_interrupts=1, exclusive_interrupts=1)
            elif self.completed(frame) and event.get('exclusive_syscalls') == 1:
                leaf = self.syscall_row(frame)
        if leaf is not None:
            # An enclosing anonymous call can report the same timer as the
            # actual syscall owner. One native interval must count once.
            observed = {tuple(interval) for call in (leaf['call_id'], *leaf['elided_call_ids'])
                        if (interval := self.syscall_interval(call)) is not None}
            if len(observed) == leaf['inclusive_syscalls'] and all(first <= a < b <= last for a, b in observed):
                return leaf, sorted(observed)
            return None

        if (not frame.children or event.get('exclusive_syscalls') or event.get('cycle_source') not in
                ('ptm_exception_boundaries', 'ptm_scheduled_syscall')):
            return None
        owner = frame.entry['pid'], frame.entry['tid']
        runs = self.witnessed_scheduler_runs(owner, frame.entry_point, frame.return_point)
        if entered == returned and self.saved_runs[owner, entered] == 1:
            runs = [entered]
        if runs is None:
            return None
        children, handlers = [], []
        previous, cycles = first, event['exclusive_cycles']
        for child in frame.children:
            proof = self.witnessed_syscall_subtree(child)
            if proof is None or (child.entry['pid'], child.entry['tid']) != owner:
                return None
            begin, source = child.entry_point
            end, dest = child.return_point
            child_cycles = child.returned.get('cycles')
            if child_cycles is None or source not in runs or dest not in runs or not previous <= begin < end <= last:
                return None
            row, intervals = proof
            children.append(row)
            handlers.extend(intervals)
            previous, cycles = end, cycles + child_cycles
        handlers.sort()
        if (cycles != event['cycles'] or not handlers
                or any(right > following for (_, right), (following, _) in zip(handlers, handlers[1:]))
                or any(not any(a <= before[1] < after[0] <= b for a, b in handlers)
                       for before, after in zip(runs, runs[1:]))):
            return None
        # Each off-core interval is inside a closed syscall timer. This
        # subtraction covers both once and keeps recorded on-core IRQ time.
        inclusive = last - first - sum(b - a for a, b in handlers)
        row = self.row(frame, children, [], inclusive=inclusive)
        if row['exclusive_pa_ticks'] < 0:
            return None
        interrupts = event.get('exclusive_interrupts', 0) + sum(child.get('inclusive_interrupts', 0) for child in children)
        row.update(inclusive_interrupts=interrupts, exclusive_interrupts=interrupts)
        return row, handlers

    def report(self):
        rows, excluded = [], []
        for frame in self.roots:
            reason = frame.problem or 'unsupported_subtree'
            row = None
            if frame.function == self.selected:
                row = self.scheduled_subtree(frame)
                if row is None and (waits := self.marked_rate_waits(frame)):
                    row = self.scheduled_subtree(frame, rate_waits=waits)
                if row is None and self.range_effects and (waits := self.witnessed_wait_rows(frame)):
                    row = self.scheduled_subtree(frame, rate_waits=waits, witnessed_syscalls=True)
                if row is None:
                    row = self.recovered_veneer_subtree(frame)
                if row is None:
                    row = self.named_leaf_with_unnamed_calls(frame)
                if row is None and frame.children:
                    proof = self.witnessed_syscall_subtree(frame)
                    if proof is not None:
                        row, _ = proof
            if row is not None:
                rows.append(row)
                continue
            if frame.function == self.selected and self.completed(frame):
                row = self.clean_subtree(frame)
                if row is not None:
                    rows.append(row)
                    continue
                row = self.syscall_row(frame)
                if row is not None:
                    if row['inclusive_syscalls'] == 1 and row['exclusive_pa_ticks'] >= 0:
                        rows.append(row)
                        continue
                    reason = 'inconsistent_time_or_syscall_scope'
            elif (frame.function == self.selected and not frame.children and self.completed(frame, irq=True)
                  and not frame.returned.get('exclusive_syscalls')):
                row = self.row(frame, [], [])
                row.update(inclusive_interrupts=1, exclusive_interrupts=1)
                rows.append(row)
                continue
            excluded.append(dict(call_id=frame.entry['call_id'], pid=frame.entry['pid'],
                                 tid=frame.entry['tid'], reason=reason))
        _, address, name, _ = self.selected
        result = dict(address=address, name=name, invocations=rows, unresolved=excluded)
        if self.range_effects:
            result['syscall_intervals'] = {call: span for call in self.syscall_edges
                                           if (span := self.syscall_interval(call)) is not None}
            if self.interrupt_pa_ticks:
                result['interrupt_pa_ticks'] = dict(self.interrupt_pa_ticks)
        return result
