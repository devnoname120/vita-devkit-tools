"""Project selected complete frames onto the stock Razor hierarchy."""

from collections import Counter
from dataclasses import dataclass, field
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


class StockCallgraph:
    """Use the exact native EXEM ranges and witnessed direct call links."""

    def __init__(self, document, selected, *, scheduler_runs=None, range_effects=False):
        self.images = list(document.cpu_executables())
        self.symbols = [(index, address, name, size) for index, (_, image) in enumerate(self.images)
                        for address, name, size in image['symbols'] if size]
        try:
            address = int(selected, 0) & ~1
        except ValueError:
            address = None
        matches = {row for row in self.symbols if row[1] == address or (address is None and row[2] == selected)}
        if len(matches) != 1:
            raise ValueError('Stock callgraph requires one exact named function in the native archive')
        self.selected, = matches
        self.roots, self.threads, self.frames = [], {}, {}
        self.scheduler_runs = scheduler_runs if scheduler_runs is not None else {}
        self.saved_runs = Counter()
        self.syscall_edges = {} if range_effects else None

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
        match = None
        for index, (_, image) in enumerate(self.images):
            for region in image['regions']:
                offset = address - region['address']
                if 0 <= offset <= region['bytes'] - size:
                    if match is not None:
                        return None
                    match = index, region['file_offset'] + offset
        return match

    def names(self, start, stop):
        return {row for row in self.symbols if row[1] < stop and start < row[1] + row[3]}

    def instruction_mode(self, index, address, size, mode):
        return any(kind == mode and start <= address and address + size <= start + length
                   for start, length, kind in self.images[index][1]['instruction_ranges'])

    def edge(self, event, direct_target):
        site, target = event['call_site'], event['target']
        if (direct_target != target or event['return_address'] != site + 4 or 'source_segment' in event
                or 'unmapped_entry_offset' in event):
            return None
        source, dest = self.mapping(site, 4), self.mapping(target, 2)
        if source is None or dest is None:
            return None
        thumb_source = self.instruction_mode(source[0], site, 4, CODE_THUMB)
        blob = self.images[source[0]][0]
        if thumb_source:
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
        before, after = self.names(site, site + 4), self.names(target, target + target_size)
        if len(before) == len(after) == 1:
            caller, = before
            callee, = after
            caller_span = self.mapping(caller[1], caller[3])
            callee_span = self.mapping(callee[1], callee[3])
            if (caller[0] == source[0] and caller[1] <= site and site + 4 <= caller[1] + caller[3]
                    and callee[:2] == (dest[0], target) and caller_span is not None and callee_span is not None
                    and caller_span[0] == source[0] and callee_span[0] == dest[0]):
                return callee, True
        if (thumb_source and not before and not after and source[0] == dest[0]
                and not self.images[source[0]][1]['symbols']):
            return (source[0], target, None, 0), False
        return None

    def observe(self, event, direct_target=None, *, clock=None, schedule=None):
        kind = event['kind']
        owner = event.get('pid'), event.get('tid')
        if kind == 'call':
            parent = self.frames.get(event['parent_call_id'])
            selected = event['target'] == self.selected[1]
            if (parent is None and not selected) or None in owner:
                return
            edge = self.edge(event, direct_target)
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
        if not frame.named:
            return None
        segment = frame.entry['segment']
        owner = tuple(frame.entry[k] for k in ('pid', 'tid', 'core', 'context_id'))
        pending, elided = [frame], []
        while pending:
            node = pending.pop()
            if not self.completed(node):
                return None
            result = node.returned
            if (result.get('cycle_source') or result.get('exclusive_syscalls')
                    or any(event['segment'] != segment or tuple(event[k] for k in ('pid', 'tid', 'core', 'context_id'))
                           != owner for event in (node.entry, result))):
                return None
            previous, stop = node.entry['trace_offset'], result['trace_offset']
            cycles = result['exclusive_cycles']
            for child in node.children:
                if (child.named or child.function is None or not self.completed(child)
                        or child.returned.get('cycles') is None
                        or not previous <= child.entry['trace_offset'] <= child.returned['trace_offset'] <= stop):
                    return None
                previous = child.returned['trace_offset']
                cycles += child.returned['cycles']
            if cycles != result['cycles']:
                return None
            elided.extend(node.children)
            pending.extend(node.children)
        return self.row(frame, [], elided)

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

    def report(self):
        rows, excluded = [], []
        for frame in self.roots:
            reason = frame.problem or 'unsupported_subtree'
            row = None
            if frame.function == self.selected:
                row = self.scheduled_subtree(frame)
                if row is None and (waits := self.marked_rate_waits(frame)):
                    row = self.scheduled_subtree(frame, rate_waits=waits)
                if row is None and self.syscall_edges is not None and (waits := self.witnessed_wait_rows(frame)):
                    row = self.scheduled_subtree(frame, rate_waits=waits, witnessed_syscalls=True)
                if row is None:
                    row = self.recovered_veneer_subtree(frame)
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
        if self.syscall_edges is not None:
            result['syscall_intervals'] = {call: span for call in self.syscall_edges
                                           if (span := self.syscall_interval(call)) is not None}
        return result
