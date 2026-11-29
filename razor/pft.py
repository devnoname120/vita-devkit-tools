#!/usr/bin/env python3
"""Follow a Vita PTM stream with OpenCSD and count observed call/return pairs."""
import argparse
from array import array
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from contextlib import ExitStack, closing
from dataclasses import dataclass
from hashlib import sha256
from heapq import heapify, heappop, heappush
from itertools import islice
import json
import mmap
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'profile'))
from elf32 import Elf, sha

from cpu_archive import CODE_ARM, CODE_THUMB, CODE_DATA, executable_symbol_owners, read_footer
from cpu_trace import CPU_CYCLE_QUARTER_PA_TICKS, Events, pa_records, raw_bounds, timestamp_ticks
from macho import macho_image
from pft_fiber import FiberRun, Fibers, SAVE_RETURN, SuspendedFiber, TRANSFER, find_fiber_code, find_ult_entries
from pft_maps import mapped_image_symbols, read_map_windows, slice_schedule, window_for_slice, window_provenance
from pft_stock_callgraph import StockCallgraph
from pft_stock_clock import StockPaSlice, stock_slice_order
from rzr import CPU, Document


BRANCH_LINK, ARM_RETURN = 1, 4
MAX_PENDING_ELEMENTS = 16384
ASYNC = b'\0\0\0\0\0\x80'
ELF_SYMBOL = struct.Struct('<IIIBBH')
ELF_MAPPING_TYPES = {'$a': CODE_ARM, '$t': CODE_THUMB, '$d': CODE_DATA}
VITA_IMPORT_SECTIONS = ('.vitalink.fstubs.', '.text.fstubs.')
VITA_ETMIDR, VITA_ETMCCER = 0x411cf301, 0x000008ea
TRACE_NO_SYNC, TRACE_ON, TRACE_EOT, TRACE_ADDR_NACC = 1, 2, 3, 7
TRACE_EXCEPTION, TRACE_EXCEPTION_RET = 9, 10
SYSCALL_EXCEPTIONS = (2, 10)
INTERRUPT_EXCEPTIONS = (14, 15)
SET_ARM_CLOCK_NID = 0x74DB5AE5
THREAD_CLOCK_PREFIX = 'pft-clock:'
PROCESS_CLOCK_PREFIX = 'pft-clock-process:'
CPU_CLOCK_MARKERS = {f'{prefix}{rate}': rate for prefix in (THREAD_CLOCK_PREFIX, PROCESS_CLOCK_PREFIX)
                     for rate in CPU_CYCLE_QUARTER_PA_TICKS}
CPU_CLOCK_ESTIMATE_TOLERANCE = 1  # PA tick


@dataclass(frozen=True)
class PaEndpoint:
    ticks: tuple
    cpu_hz: int
    bounds: tuple
    scheduler_bound: bool = False


@dataclass(frozen=True)
class ActiveFragment:
    cycles: int
    exclusive_coverage: bool
    cpu_hz: Optional[int]
    pa_quarter_ticks: Optional[int]
    stock_pa_ticks: Optional[int] = None

    def combine(self, following):
        rate = self.cpu_hz if self.cpu_hz == following.cpu_hz else None
        quarters = None
        if self.pa_quarter_ticks is not None and following.pa_quarter_ticks is not None:
            quarters = self.pa_quarter_ticks + following.pa_quarter_ticks
        stock_ticks = None
        if self.stock_pa_ticks is not None and following.stock_pa_ticks is not None:
            stock_ticks = self.stock_pa_ticks + following.stock_pa_ticks
        return ActiveFragment(self.cycles + following.cycles, self.exclusive_coverage and following.exclusive_coverage,
                              rate, quarters, stock_ticks)


@dataclass(frozen=True)
class ScheduledInterruption:
    # A native syscall supplies its entry and exit clocks. An interrupt uses
    # the schedule-out and schedule-in clocks as bounds around the handler.
    start: int
    stop: int
    entry_core: int
    exit_core: int
    interrupt: bool = False


@dataclass(frozen=True)
class ClockRequest:
    pid: int
    start: int
    stop: int
    hz: Optional[int]


@dataclass
class OwnTiming:
    start: Optional[tuple]
    cycles: int = 0
    pa_quarter_ticks: Optional[int] = 0
    crossed_veneer: bool = False


@dataclass
class Invocation:
    address: int
    return_pc: int
    cycle: int
    generation: int
    call_id: int
    trace_offset: int
    segment: Optional[int]
    child_cycles: int = 0
    child_timing_known: bool = True
    thread: Optional[tuple] = None
    core: Optional[int] = None
    # The current fragment begins in one native scheduled slice. Earlier
    # fragments survive only a proven handler resume or logical transfer.
    active_start: Optional[tuple] = None
    active_prefix: Optional[ActiveFragment] = None
    unmapped_entry: bool = False
    entry_pa: Optional[PaEndpoint] = None
    syscalls: int = 0
    interrupts: int = 0
    child_pa_quarter_ticks: Optional[int] = 0
    handler_recovery: Optional[str] = None
    own_timing: Optional[OwnTiming] = None
    opaque_syscall: bool = False
    opaque_resume: Optional[tuple] = None

    def exception_counts(self):
        counts = {}
        if self.syscalls:
            counts['exclusive_syscalls'] = self.syscalls
        if self.interrupts:
            counts['exclusive_interrupts'] = self.interrupts
        return counts


def captured_text_base(elf, text, anchors):
    module = elf.sections.get('.sceModuleInfo.rodata')
    if module is not None and module.size >= 64:
        # This prefix precedes the relocated pointers in the captured module
        # info. A module name alone can match a different build.
        signature = elf.extent(module.offset, 64, 'Vita module info')
        bases = set()
        for address, data in anchors:
            offset = data.find(signature)
            while offset != -1:
                bases.add(address + offset - (module.address - text))
                offset = data.find(signature, offset + 1)
        if len(bases) == 1:
            return bases.pop()
    raise ValueError(f'{elf.path} has no unique captured module-info match. Supply its runtime text address.')


def executable_symbols(elf, relocation, executable, section_relative):
    """Read functions and ARM mapping symbols in executable load segments."""
    sections = [None, *elf.sections.values()]
    for name in ('.symtab', '.dynsym'):
        table = elf.sections.get(name)
        if table is None:
            continue
        if not 0 < table.link < len(sections) or table.entry_size != ELF_SYMBOL.size or table.size % ELF_SYMBOL.size:
            raise ValueError(f'{elf.path}: invalid {name} layout')
        strings_table = sections[table.link]
        if strings_table.kind != 3:
            raise ValueError(f'{elf.path}: invalid {name} name table')
        strings = elf.extent(strings_table.offset, strings_table.size, 'symbol names')
        data = elf.extent(table.offset, table.size, name)
        for offset, value, size, info, _, section in ELF_SYMBOL.iter_unpack(data):
            kind = info & 15
            if kind not in (0, 2) or not 0 < section < len(sections):
                continue
            address = value & ~1 if kind == 2 else value
            owner = sections[section]
            # SN Systems Vita ELF symbols can be relative to their section.
            if section_relative and address < owner.size and not owner.address <= address < owner.address + owner.size:
                address += owner.address
            if not any(load.address <= address < load.address + load.filesz for load in executable):
                continue
            end = strings.find(b'\0', offset)
            if end <= offset:
                continue
            label = strings[offset:end].decode('utf-8', errors='replace')
            if kind == 0 and label.split('.', 1)[0] not in ELF_MAPPING_TYPES:
                continue
            if (kind == 2 and not size and owner.name.startswith(VITA_IMPORT_SECTIONS)
                    and 0 <= address - owner.address <= owner.size - 16
                    and (address - owner.address) % 16 == 0):
                # VitaSDK's import symbols omit st_size. Each import occupies
                # one 16-byte loader stub, including after vita-elf-create.
                size = 16
            yield address + relocation, label, size, kind, bool(value & 1), section


def image_functions(elf, relocation, executable, section_relative=False):
    """Yield function addresses, names and declared sizes in the loaded image."""
    for address, name, size, kind, _, _ in executable_symbols(elf, relocation, executable, section_relative):
        if kind == 2:
            yield address, name, size


def image_instruction_ranges(elf, relocation, executable, section_relative=False):
    """Return the ARM, Thumb and data ranges declared by the ELF."""
    sections = list(elf.sections.values())

    def section_end(index):
        section = sections[index - 1]
        return section.address + relocation + section.size

    yield from instruction_ranges(executable_symbols(elf, relocation, executable, section_relative), section_end)


def instruction_ranges(symbols, section_end):
    mappings, functions = defaultdict(dict), defaultdict(dict)
    for address, name, size, kind, thumb, section in symbols:
        if kind == 0:
            mappings[section][address] = ELF_MAPPING_TYPES[name.split('.', 1)[0]]
        else:
            functions[section].setdefault(address, (size, CODE_THUMB if thumb else CODE_ARM))
    for index in sorted(mappings.keys() | functions.keys()):
        end = section_end(index)
        if entries := sorted(mappings[index].items()):
            # An EABI mapping symbol describes the bytes until the next
            # mapping symbol in this section, including inline literal data.
            bounds = [address for address, _ in entries[1:]] + [end]
            for (start, mode), stop in zip(entries, bounds):
                if start < stop:
                    yield start, stop, mode
        elif entries := sorted(functions[index].items()):
            bounds = [address for address, _ in entries[1:]] + [end]
            for (start, (size, mode)), stop in zip(entries, bounds):
                if size:
                    stop = min(stop, start + size)
                if start < stop:
                    yield start, stop, mode


def image_symbols(elf, relocation, executable, section_relative=False):
    symbols = {}
    for address, symbol, _ in image_functions(elf, relocation, executable, section_relative):
        symbols.setdefault(address, (symbol, elf.path.name))
    return symbols


def load_image(spec, anchors=(), *, link_addresses=False, expected_sha256=None):
    path, sep, base = spec.rpartition('=')
    path = Path(path if sep else spec)
    with path.open('rb') as stream:
        header = stream.read(18)
    if len(header) != 18:
        raise ValueError(f'Truncated ELF at {path}')
    kind, = struct.unpack_from('<H', header, 16)
    if kind not in (2, 3, 0xfe00, 0xfe04):
        raise ValueError(f'{path} is not an executable or shared Vita ELF')
    elf = Elf(path, kind)
    if expected_sha256 is not None and sha(elf.data) != expected_sha256:
        raise ValueError(f'{path} changed after matching its packaged executable identity')
    executable = [segment for segment in elf.loads if segment.flags & 1 and segment.filesz]
    if not executable:
        raise ValueError(f'{path} contains no executable load segments')
    text = min(segment.address for segment in executable)
    if not sep and kind != 2 and not link_addresses:
        runtime_text = captured_text_base(elf, text, anchors)
    else:
        runtime_text = int(base, 0) if sep else text
    delta = runtime_text - text
    if any(segment.address + delta < 0 or segment.address + delta + segment.filesz > 1 << 32
           for segment in executable):
        raise ValueError(f'{path} has an executable load region outside the address space')
    return elf, delta, executable, kind in (0xfe00, 0xfe04)


def image_regions(spec, anchors=()):
    elf, delta, executable, section_relative = load_image(spec, anchors)
    regions = [(segment.address + delta, segment.filesz, segment.offset) for segment in executable]
    return elf.path, sha(elf.data), regions, image_symbols(elf, delta, executable, section_relative)


class Calls:
    """Follow proven links and returns inside a continuous decoded stream."""

    def __init__(self, output=None, require_thread=False, calls_only=False, symbols=None,
                 recover_active_cycles=False, clock_markers=False, infer_clock=False, elapsed_pa=False):
        self.output = output
        self.elements = Counter()
        self.unavailable_addresses = Counter()
        self.calls = defaultdict(Counter)
        self.thread_calls = defaultdict(lambda: defaultdict(Counter))
        self.stack = []
        self.pending = None
        self.pending_pa = None
        self.unmapped = False
        self.interrupted_pc = None
        self.suspended_handler = None
        self.last_range_offset = None
        self.cycle = 0
        self.timing_generation = 0
        self.context = None
        self.thread = None
        self.require_thread = require_thread
        self.calls_only = calls_only
        self.symbols = {} if symbols is None else symbols
        self.next_call_id = 0
        self.last_offset = 0
        self.segment = None
        self.core = None
        self.cycle_index = None
        self.stock_pa_clock = None
        self.stock_callgraph = None
        self.write_stock_pa = False
        self.cycle_scope = None
        self.schedule_bounds = None
        self.fibers = None
        self.recover_active_cycles = recover_active_cycles
        self.clock_markers = defaultdict(list) if clock_markers else None
        self.infer_clock = infer_clock
        self.clock_requests = []
        self.clock_request_intervals = defaultdict(list)
        self.elapsed_pa = elapsed_pa

    def emit(self, *, stock_direct_target=None, **event):
        if self.output is not None:
            written = not self.calls_only or event['kind'] in (
                'call', 'return', 'incomplete_call', 'boundary', 'fiber_switch')
            if not written and (self.stock_callgraph is None or event['kind'] != 'range'):
                return
            if self.thread is not None:
                event.update(pid=self.thread[0], tid=self.thread[1])
            if self.segment is not None:
                event['segment'] = self.segment
            if self.core is not None:
                event['core'] = self.core
            if self.fibers is not None and 'fiber_id' not in event and 'ult_id' not in event:
                run = self.fibers.active_run
                if run is not None:
                    event[f'{run.kind}_id'] = run.object_id
                elif not self.fibers.known:
                    event['fiber_context_unknown'] = True
            if event.get('fiber_id') is None:
                event.pop('fiber_id', None)
            address = (event.get('target') if event['kind'] == 'call' else event.get('function'))
            if address in self.symbols:
                event['symbol'], event['module'] = self.symbols[address]
            if self.stock_callgraph is not None:
                stock_event = event
                if event.get('exclusive_cycle_source') is not None:
                    # Independently counted self spans do not establish the stock clock projection.
                    stock_event = dict(event, exclusive_cycles=None)
                    stock_event.pop('exclusive_cycle_source')
                    stock_event.pop('exclusive_pa_quarter_ticks', None)
                self.stock_callgraph.observe(stock_event, stock_direct_target, clock=self.stock_pa_clock,
                                             schedule=self.schedule_bounds)
            if written:
                if not self.write_stock_pa and 'stock_clock_inclusive_pa_ticks' in event:
                    event = dict(event)
                    event.pop('stock_clock_inclusive_pa_ticks')
                self.output.write(json.dumps(event, separators=(',', ':')) + '\n')

    def count(self, address, key, value=1):
        self.calls[address][key] += value
        if self.thread is not None:
            self.thread_calls[self.thread][address][key] += value

    def set_thread(self, index, thread):
        if self.thread != thread:
            self.boundary(index, 'thread_schedule', 0)
            self.thread = thread

    def discard_calls(self, index, reason, keep=0):
        run = None if self.fibers is None else self.fibers.active_run
        if 0 < keep < len(self.stack):
            self.stack[keep - 1].child_timing_known = False
            self.stack[keep - 1].child_pa_quarter_ticks = None
            self.stack[keep - 1].own_timing = None
        self.discard_entries(self.stack[keep:], index, reason, run)
        del self.stack[keep:]

    def discard_entries(self, entries, index, reason, run):
        scope = {f'{run.kind}_id': run.object_id} if run is not None else {'fiber_id': None}
        for entry in reversed(entries):
            self.count(entry.address, 'incomplete')
            self.emit(kind='incomplete_call', call_id=entry.call_id, trace_offset=index,
                      reason=reason, **scope, **entry.exception_counts())

    def boundary(self, index, code, address):
        self.elements[f'boundary_{code}'] += 1
        if address:
            self.unavailable_addresses[address] += 1
        if self.pending is not None:
            self.elements['links_or_returns_without_next_range'] += 1
        self.discard_calls(index, code)
        if self.fibers is not None:
            saved = self.fibers.take(None)
            if saved is not None:
                self.discard_entries(saved.stack, index, code, None)
            if self.fibers.active_run is not None or saved is not None or code == 'unresolved_fiber_switch':
                self.fibers.known = False
            self.fibers.checkpoint = self.fibers.route = self.fibers.active_run = None
            self.fibers.scheduler = False
        self.pending = None
        self.pending_pa = None
        self.unmapped = False
        self.interrupted_pc = None
        self.suspended_handler = None
        self.last_range_offset = None
        if self.cycle_index is not None:
            self.cycle_index.handler_entry = None
        self.emit(kind='boundary', trace_offset=index, code=code)

    def tick(self, cycles):
        if cycles < 0:
            self.timing_generation += 1
        else:
            self.cycle += cycles

    def can_time_in_segment(self, entry):
        return (self.thread is not None and self.cycle_index is not None and self.cycle_scope is not None
                and entry.segment == self.segment and entry.thread == self.thread)

    def call_cycle_evidence(self, entry, end_offset):
        if not self.can_time_in_segment(entry):
            return None
        return self.cycle_index.contiguous_cycles(entry.trace_offset, end_offset)

    def clock_intervals(self):
        if self.clock_markers is None or self.thread is None:
            return ()
        return (*self.clock_markers.get(self.thread, ()), *self.clock_markers.get((self.thread[0], None), ()))

    def marker_clock_rate(self, bounds):
        if bounds is None or self.cycle_scope is None or not self.cycle_scope(*bounds, self.thread):
            return None
        markers = self.clock_intervals()
        begin, end = bounds
        covering = {rate for start, stop, rate in markers if start <= begin <= end <= stop}
        if len(covering) != 1 or None in covering:
            return None
        rate, = covering
        if any(other != rate and start < end and stop > begin for start, stop, other in markers):
            return None
        return rate

    def declared_clock(self, entry, end_offset, *, measured=False):
        if not self.can_time_in_segment(entry):
            return None
        if self.cycle_index.rate_changed(entry.trace_offset, end_offset):
            return None
        if not measured and self.call_cycle_evidence(entry, end_offset) is None:
            return None
        bounds = self.cycle_index.clock_bounds(entry.trace_offset, end_offset)
        scheduler_bound = bounds is None
        if scheduler_bound:
            bounds = self.cycle_index.clock_bounds(entry.trace_offset, end_offset, fallback=self.schedule_bounds)
        rate = self.marker_clock_rate(bounds)
        return (rate, bounds, scheduler_bound) if rate is not None else None

    def clock_request_overlaps(self, bounds):
        return any(request.start <= bounds[1] and request.stop >= bounds[0] for request in self.clock_requests)

    def estimated_clock(self, entry, end_offset, cycles, *, measured=False):
        if not self.can_time_in_segment(entry) or (not measured and self.call_cycle_evidence(entry, end_offset) != cycles):
            return None
        return self.scoped_clock_estimate(entry.trace_offset, end_offset, across_handlers=measured)

    def scoped_clock_estimate(self, start, stop, *, across_handlers=False):
        estimate = self.cycle_index.estimate_clock(start, stop, across_handlers=across_handlers)
        if (estimate is not None and self.cycle_scope(*estimate[1], self.thread)
                and not self.clock_request_overlaps(estimate[1])):
            return estimate
        return None

    def fragment_clock_rate(self, begin, end, bounds):
        clock = self.cycle_index
        if clock.rate_changed(begin, end):
            return None
        if not self.infer_clock:
            return self.marker_clock_rate(bounds)
        if self.clock_request_overlaps(bounds):
            return None
        strict = self.scoped_clock_estimate(begin, end)
        if strict is not None:
            return strict[0]
        for start, stop, rate in self.clock_request_intervals.get(self.thread[0], ()):
            if start <= bounds[0] <= bounds[1] <= stop:
                window = max(start, self.schedule_bounds[0]), min(stop, self.schedule_bounds[1])
                return clock.estimate_requested_clock(begin, end, rate, window)
        return None

    def pa_endpoint(self, offset, *, active_start=None):
        clock = self.cycle_index
        if clock is None or self.thread is None or self.cycle_scope is None:
            return None
        bounds = clock.clock_bounds(offset, offset)
        rate = None
        if bounds is not None:
            if self.infer_clock:
                estimate = self.scoped_clock_estimate(offset, offset)
                rate = estimate[0] if estimate is not None else None
            else:
                rate = self.marker_clock_rate(bounds)
            if rate is not None and (ticks := clock.anchored_pa_ticks(offset, rate)) is not None:
                endpoint = PaEndpoint(ticks, rate, bounds)
                if not self.infer_clock and ticks[0] != ticks[1]:
                    return self.refine_pa_endpoint(offset, endpoint)
                return endpoint
        if self.infer_clock:
            estimate = clock.initial_endpoint_clock(offset) if bounds is not None else None
            if estimate is not None:
                observed_rate, observed_scope = estimate
                if self.cycle_scope(*observed_scope, self.thread) and not self.clock_request_overlaps(observed_scope):
                    tick = clock.anchored_pa_tick(offset, observed_rate)
                    if tick is not None:
                        return PaEndpoint((tick, tick), observed_rate, bounds)
            return None
        if self.schedule_bounds is None:
            return None
        bracket = clock.restart_pa_bracket(offset, self.schedule_bounds)
        if bracket is not None:
            partial_bounds = bracket[0][1], bracket[1][1]
            partial_rate = self.marker_clock_rate(partial_bounds)
            if partial_rate is not None and (ticks := clock.anchored_pa_ticks(offset, partial_rate, bracket=bracket)) is not None:
                return PaEndpoint(ticks, partial_rate, partial_bounds)
        if rate is not None and self.schedule_bounds[0] <= bounds[0] <= bounds[1] <= self.schedule_bounds[1]:
            tick = clock.counted_restart_pa_tick(offset, rate)
            if tick is not None:
                return PaEndpoint((tick, tick), rate, bounds)
        return self.clipped_pa_endpoint(offset, active_start)

    def clipped_pa_endpoint(self, offset, active_start):
        """Bound an observed flow item using one raw stamp and the native run edges."""
        clock = self.cycle_index
        begin, end = self.schedule_bounds
        resume_offset = resume_tick = None
        if active_start is not None and active_start[0] == self.segment:
            _, resume_offset, resume_tick = active_start
        if resume_tick is not None and begin <= resume_tick <= end and resume_offset <= offset:
            begin = resume_tick
        else:
            resume_offset = None
        point = bisect_left(clock.flow_offsets, offset)
        if point == len(clock.flow_offsets) or clock.flow_offsets[point] != offset:
            return None
        before = bisect_right(clock.stamp_offsets, offset) - 1
        after = bisect_left(clock.stamp_offsets, offset)
        candidates = []
        lower, upper = 4 * begin, 4 * (end + 1)
        for index, leading in ((before, True), (after, False)):
            if not 0 <= index < len(clock.stamp_offsets):
                continue
            stamp, ticks = clock.stamp_offsets[index], clock.stamp_times[index]
            if not begin <= ticks <= end:
                continue
            bounds = (ticks, end) if leading else (begin, ticks)
            rate = self.marker_clock_rate(bounds)
            a, b = (stamp, offset) if leading else (offset, stamp)
            cycles = clock.contiguous_cycles(a, b, include_exceptions=True)
            if rate is None or cycles is None or clock.rate_changed(a, b):
                continue
            scale = CPU_CYCLE_QUARTER_PA_TICKS[rate]
            candidates.append((rate, bounds))
            if leading:
                lower = max(lower, 4 * ticks + cycles * scale)
            else:
                upper = min(upper, 4 * (ticks + 1) - cycles * scale)
        rates = {rate for rate, _ in candidates}
        if len(rates) != 1:
            return None
        rate, = rates
        if resume_offset is not None and self.marker_clock_rate((begin, end)) == rate:
            suffix = clock.contiguous_cycles(resume_offset, offset, include_exceptions=True)
            if suffix is not None and not clock.rate_changed(resume_offset, offset):
                lower = max(lower, 4 * begin + suffix * CPU_CYCLE_QUARTER_PA_TICKS[rate])
        if lower >= upper:
            return None
        bounds = min(span[0] for _, span in candidates), max(span[1] for _, span in candidates)
        return PaEndpoint((lower // 4, (upper - 1) // 4), rate, bounds, scheduler_bound=True)

    def refine_pa_endpoint(self, offset, endpoint):
        """Use an adjacent stamp if it proves one tick within the declared-rate run."""
        clock = self.cycle_index
        rate = endpoint.cpu_hz
        lower, upper = clock.anchored_pa_limits(offset, rate)
        first, last = endpoint.bounds
        for bracket in clock.adjacent_pa_brackets(offset):
            (begin, start), (end, stop) = bracket
            bounds = (start, stop)
            if clock.clock_bounds(begin, end) != bounds or self.marker_clock_rate(bounds) != rate:
                continue
            limits = clock.anchored_pa_limits(offset, rate, bracket=bracket)
            if limits is None:
                continue
            lo, hi = limits
            if lo > lower or hi < upper:
                lower, upper = max(lower, lo), min(upper, hi)
                first, last = min(first, start), max(last, stop)
        combined = first, last
        if (lower < upper and lower // 4 == (upper - 1) // 4
                and self.marker_clock_rate(combined) == rate):
            tick = lower // 4
            return PaEndpoint((tick, tick), rate, combined)
        return endpoint

    def anchored_pa_elapsed(self, entry, resume, target, at, observed_resume):
        clock = self.cycle_index
        if clock is None or self.thread is None or entry.thread is None or entry.thread[0] != self.thread[0]:
            return None
        stop = clock.return_branch(resume, target)
        if stop is None or (stop != at and not observed_resume):
            return None
        first = entry.entry_pa
        last = self.pa_endpoint(stop, active_start=entry.active_start)
        rate = None
        if entry.segment == self.segment:
            if not self.can_time_in_segment(entry):
                return None
            first = first or self.pa_endpoint(entry.trace_offset)
            # The interval must have one timebase even when the endpoint
            # brackets prove different CPU rates.
            bounds = clock.clock_bounds(entry.trace_offset, stop)
            if bounds is None and any(endpoint is not None and endpoint.scheduler_bound for endpoint in (first, last)):
                bounds = clock.clock_bounds(entry.trace_offset, stop, fallback=self.schedule_bounds)
            if bounds is None or not self.cycle_scope(*bounds, self.thread):
                return None
            rate = self.marker_clock_rate(bounds)
        if first is None or last is None or first.ticks[0] > last.ticks[1]:
            return None
        if entry.segment != self.segment and first.bounds[1] > last.bounds[0]:
            return None
        return first, last, rate, stop

    def active_fragment(self, entry, end, *, trap=None):
        clock = self.cycle_index
        if entry.active_start is None or clock is None or self.schedule_bounds is None:
            return None
        segment, begin, resumed_at = entry.active_start
        if segment != self.segment:
            return None
        start_tick, stop_tick = self.schedule_bounds
        if resumed_at is not None:
            start_tick = resumed_at
        if trap is not None:
            stop_tick = trap.start
        cycles = clock.active_cycles(begin, end, before_exception=trap is not None)
        bounds = clock.clock_bounds(begin, end, fallback=self.schedule_bounds)
        if cycles is None or bounds is None or not self.cycle_scope(*bounds, self.thread):
            return None
        bounds = max(bounds[0], start_tick), min(bounds[1], stop_tick)
        if bounds[0] > bounds[1]:
            return None
        clock_rate = self.fragment_clock_rate(begin, end, bounds)
        pa_quarter_ticks = cycles * CPU_CYCLE_QUARTER_PA_TICKS[clock_rate] if clock_rate is not None else None
        stock_ticks = self.stock_fragment_ticks(entry, begin, end, trap, resumed_at)
        fragment = ActiveFragment(cycles, clock.active_bytes_observed(begin, end, accounted_children=True),
                                  clock_rate, pa_quarter_ticks, stock_ticks)
        if entry.active_prefix is not None:
            fragment = entry.active_prefix.combine(fragment)
        return fragment

    def stock_fragment_ticks(self, entry, begin, end, trap, resumed_at):
        if self.stock_pa_clock is None:
            return None
        first = trap is not None and entry.active_prefix is None and resumed_at is None
        last = (trap is None and resumed_at is not None
                and entry.handler_recovery in ('ptm_scheduled_syscall', 'ptm_scheduled_interrupt'))
        exceptions = self.cycle_index.exceptions
        # Only the trap terminating the initial fragment may be present.
        if (not (first or last)
                or bisect_left(exceptions, begin) != bisect_right(exceptions, end - int(first))):
            return None
        irq = trap.interrupt if first else entry.handler_recovery == 'ptm_scheduled_interrupt'
        if not irq:
            return self.stock_pa_clock.duration(begin, end, self.schedule_bounds)
        if entry.interrupts != 1 or entry.syscalls:
            return None
        endpoints = self.stock_pa_clock.endpoints(begin, end, self.schedule_bounds, monotonic=True)
        if endpoints is None:
            return None
        # SDK uses the scheduler edges for an IRQ split. Its clock includes
        # handler time on-core and excludes the recorded gap between runs.
        start, stop = self.schedule_bounds
        if first and trap.start == stop:
            return stop - endpoints[0]
        if last and resumed_at == start:
            return endpoints[1] - start
        return None

    def stock_exception_ticks(self, entry, stop):
        clock = self.cycle_index
        irq = entry.interrupts == 1
        if entry.interrupts > 1 or (irq and entry.syscalls):
            return None
        start = entry.trace_offset
        first, last = bisect_left(clock.exceptions, start), bisect_right(clock.exceptions, stop)
        if last - first != 1:
            return None
        trap = clock.exceptions[first]
        if (trap in clock.syscall_handlers) == irq:
            return None
        resume = clock.handlers.get(trap)
        if resume is None or not start < trap < resume <= stop:
            return None
        if irq:
            if clock.contiguous_cycles(start, stop, include_exceptions=True) is None:
                return None
            return self.stock_pa_clock.duration(start, stop, self.schedule_bounds, monotonic=True)
        left = self.stock_pa_clock.endpoints(start, trap, self.schedule_bounds)
        right = self.stock_pa_clock.endpoints(resume, stop, self.schedule_bounds)
        if left is None or right is None:
            return None
        stock = self.stock_callgraph
        if stock is not None and stock.syscall_edges is not None:
            handler = self.segment, trap, resume
            stock.observe_syscall_edge(entry.call_id, left[1], True, handler)
            stock.observe_syscall_edge(entry.call_id, right[0], False, handler)
        return left[1] - left[0] + right[1] - right[0]

    def stock_active_ticks(self, entry, end, cycles, active, exception_stop):
        if self.stock_pa_clock is None:
            return None
        if exception_stop is not None:
            return self.stock_exception_ticks(entry, exception_stop)
        if active is not None:
            return active.stock_pa_ticks
        if cycles is not None and self.can_time_in_segment(entry):
            clock = self.cycle_index
            if (clock.contiguous_cycles(entry.trace_offset, end) == cycles
                    and clock.active_bytes_observed(entry.trace_offset, end)):
                return self.stock_pa_clock.duration(entry.trace_offset, end, self.schedule_bounds, monotonic=True)
        return None

    def handler_context_known(self, record):
        if self.fibers is None:
            return True
        run = self.fibers.active_run
        return self.fibers.known and (run is None or run.start <= record.start <= record.stop <= run.stop)

    def stock_syscall_edge(self, record, offset, *, entering):
        stock = self.stock_callgraph
        if (not record.interrupt and stock is not None and stock.syscall_edges is not None
                and self.stock_pa_clock is not None and self.stack):
            point = self.stock_pa_clock.endpoints(offset, offset, self.schedule_bounds)
            if point is not None:
                stock.observe_syscall_edge(self.stack[-1].call_id, point[0], entering, record)

    def suspend_in_handler(self, record):
        clock = self.cycle_index
        if (not self.recover_active_cycles or self.interrupted_pc is None
                or clock is None or clock.handler_entry is None or self.core != record.entry_core
                or not self.handler_context_known(record)):
            return
        offset, exception = clock.handler_entry
        expected = INTERRUPT_EXCEPTIONS if record.interrupt else SYSCALL_EXCEPTIONS
        if exception not in expected or not clock.handler_continues(offset, None, self.interrupted_pc):
            return
        if self.stack[-1].opaque_syscall:
            # The scheduler and syscall records preserve the call stack,
            # but no active instruction interval spans the missing body.
            for entry in self.stack:
                entry.active_start = entry.active_prefix = None
                entry.own_timing = None
            self.suspended_handler = record
            return
        for entry in self.stack:
            entry.active_prefix = self.active_fragment(entry, offset, trap=record)
            entry.active_start = None
        if any(entry.active_prefix is not None for entry in self.stack):
            self.suspended_handler = record
            self.stock_syscall_edge(record, offset, entering=True)

    def resume_handler(self, offset, target):
        record, self.suspended_handler = self.suspended_handler, None
        if record is None:
            return False
        clock = self.cycle_index
        if clock is not None and self.core == record.exit_core and self.handler_context_known(record):
            branch = clock.return_branch(offset, target)
            bounds = clock.clock_bounds(branch, branch, fallback=self.schedule_bounds) if branch is not None else None
            if (bounds is not None and self.cycle_scope(*bounds, self.thread) and record.stop <= bounds[1]
                    and clock.handler_continues(-1, branch, target)):
                self.stock_syscall_edge(record, branch, entering=False)
                for entry in self.stack:
                    if entry.active_prefix is not None:
                        entry.active_start = self.segment, branch, record.stop
                        if record.interrupt or entry.handler_recovery is None:
                            entry.handler_recovery = ('ptm_scheduled_interrupt' if record.interrupt
                                                      else 'ptm_scheduled_syscall')
                return True
        for entry in self.stack:
            entry.active_prefix = None
        return False

    def waiting_in_handler(self):
        record, clock, bounds = self.suspended_handler, self.cycle_index, self.schedule_bounds
        return (record is not None and not record.interrupt and self.interrupted_pc is not None and bounds is not None
                and clock is not None and bounds[1] < record.stop and bool(clock.stamp_times)
                and self.cycle_scope(clock.stamp_times[0], clock.stamp_times[-1], self.thread)
                and clock.handler_continues(-1, None, self.interrupted_pc))

    def close_own_span(self, entry, end):
        """Count the parent's own code between two witnessed invocation edges."""
        timing = entry.own_timing
        if timing is None or timing.start is None:
            return None
        segment, begin = timing.start
        clock = self.cycle_index
        if segment != self.segment or entry.thread != self.thread or clock is None or self.cycle_scope is None:
            return None
        cycles = clock.contiguous_cycles(begin, end)
        bounds = clock.clock_bounds(begin, end, fallback=self.schedule_bounds)
        if (cycles is None or bounds is None or not self.cycle_scope(*bounds, self.thread)
                or not clock.active_bytes_observed(begin, end)):
            return None
        timing.cycles += cycles
        if timing.pa_quarter_ticks is not None:
            rate = None if clock.rate_changed(begin, end) else self.marker_clock_rate(bounds)
            if rate is None:
                timing.pa_quarter_ticks = None
            else:
                timing.pa_quarter_ticks += cycles * CPU_CYCLE_QUARTER_PA_TICKS[rate]
        timing.start = None
        return timing

    def returned(self, index, target, at, cycle, generation, *, source=None,
                 observed_resume=False, verified_veneer=False):
        entry = self.stack.pop()
        cycles = cycle - entry.cycle if entry.generation == generation else None
        active = None
        if cycles is None and entry.active_prefix is not None and self.cycle_index is not None:
            endpoint = at
            if observed_resume or entry.handler_recovery is not None:
                endpoint = self.cycle_index.return_branch(index, target)
            if endpoint is not None and (endpoint == at or observed_resume):
                active = self.active_fragment(entry, endpoint)
                if active is not None:
                    cycles = active.cycles
        measurement = None
        exception_stop = None
        handler_cycles = None
        if (cycles is None and self.cycle_index is not None and self.cycle_scope is not None
                and self.thread is not None and entry.segment == self.segment):
            fallback = self.schedule_bounds if self.can_time_in_segment(entry) and self.recover_active_cycles else None
            measured = self.cycle_index.measure(entry.trace_offset, index, target, fallback=fallback)
            if measured is not None and self.cycle_scope(*measured[2:], self.thread):
                elapsed, stop, _, _ = measured
                if elapsed is not None:
                    measurement = measured
                if (entry.active_start == (entry.segment, entry.trace_offset, None) and self.can_time_in_segment(entry)
                        and (stop == at or observed_resume)):
                    cycles = self.cycle_index.active_cycles(entry.trace_offset, stop, require_exception=True)
                    if cycles is not None:
                        exception_stop = stop
                        if elapsed is not None:
                            handler_cycles = elapsed - cycles
        opaque_cycles = None
        if (cycles is None and self.stack and entry.unmapped_entry and observed_resume and measurement is not None
                and entry.active_start == (self.segment, entry.trace_offset, None)
                and not entry.interrupts and not entry.syscalls and self.can_time_in_segment(entry)
                and (self.fibers is None or self.fibers.known)):
            opaque_cycles = self.cycle_index.account_opaque_child(entry.trace_offset, measurement[1], entry.address)
            if opaque_cycles is not None:
                cycles = opaque_cycles
        self.count(entry.address, 'paired_returns')
        exclusive = None
        if cycles is not None:
            self.count(entry.address, 'timed_returns')
            self.count(entry.address, 'inclusive_cycles', cycles)
            exclusive_observed = exception_stop is None or (
                entry.child_cycles <= cycles and self.cycle_index.active_bytes_observed(entry.trace_offset, exception_stop))
            if active is not None:
                exclusive_observed = active.exclusive_coverage and entry.child_cycles <= cycles
            if entry.child_timing_known and exclusive_observed and opaque_cycles is None:
                exclusive = cycles - entry.child_cycles
        own = None
        if (cycles is None and entry.own_timing is not None and entry.own_timing.crossed_veneer
                and self.cycle_index is not None and self.cycle_index.return_branch(index, target) == at):
            own = self.close_own_span(entry, at)
            if own is not None:
                exclusive = own.cycles
        event = dict(kind='return', trace_offset=at, next_range_offset=index, function=entry.address,
                     target=target, cycles=cycles, exclusive_cycles=exclusive,
                     call_id=entry.call_id, context_id=self.context, **entry.exception_counts())
        if source is not None:
            event.update(source)
        if (self.fibers is not None and self.fibers.active_run is not None and entry.thread is not None
                and (entry.thread, entry.core) != (self.thread, self.core)):
            event.update(entry_tid=entry.thread[1], entry_core=entry.core, entry_segment=entry.segment)
        if observed_resume:
            event['matched_resume_address'] = True
        if own is not None:
            event['exclusive_cycle_source'] = 'ptm_veneer_parent_spans'
            if own.pa_quarter_ticks is not None:
                event['exclusive_pa_quarter_ticks'] = own.pa_quarter_ticks
        stock_ticks = self.stock_active_ticks(entry, at, cycles, active, exception_stop)
        if stock_ticks is not None:
            event['stock_clock_inclusive_pa_ticks'] = stock_ticks
        if exception_stop is not None:
            event['cycle_source'] = 'ptm_exception_boundaries'
            if handler_cycles is not None:
                event['exception_handler_cycles'] = handler_cycles
        clock_stop = at if exception_stop is None else exception_stop
        if opaque_cycles is not None:
            event['cycle_source'] = 'ptm_opaque_child_span'
            clock_stop = measurement[1]
        if active is not None:
            event['cycle_source'] = entry.handler_recovery or 'ptm_waypoints'
            if active.cpu_hz is not None and not self.infer_clock:
                event['cpu_clock_hz'] = active.cpu_hz
            if active.pa_quarter_ticks is not None:
                prefix = 'estimated_' if self.infer_clock else ''
                mode = 'estimated' if self.infer_clock else 'declared'
                self.elements[f'timed_at_{mode}_cpu_clock'] += 1
                if self.infer_clock or active.cpu_hz is None:
                    event[f'{prefix}inclusive_pa_quarter_ticks'] = active.pa_quarter_ticks
                    if exclusive is not None and entry.child_pa_quarter_ticks is not None:
                        own = active.pa_quarter_ticks - entry.child_pa_quarter_ticks
                        if 3 * exclusive <= own <= 4 * exclusive:
                            event[f'{prefix}exclusive_pa_quarter_ticks'] = own
        elif cycles is not None and self.clock_markers is not None:
            clock = self.declared_clock(entry, clock_stop, measured=exception_stop is not None)
            if clock is not None:
                hz, bounds, scheduler_bound = clock
                event.update(cpu_clock_hz=hz, clock_bracket_pa_ticks=bounds)
                if scheduler_bound:
                    event['clock_bracket_source'] = 'ptm_and_scheduler'
                self.elements['timed_at_declared_cpu_clock'] += 1
            else:
                self.elements['unproven_cpu_clock'] += 1
        elif cycles is not None and self.infer_clock:
            clock = self.estimated_clock(entry, clock_stop, cycles,
                                         measured=exception_stop is not None)
            if clock is not None:
                hz, bounds = clock
                event.update(estimated_cpu_clock_hz=hz, clock_estimate_pa_ticks=bounds)
                self.elements['timed_at_estimated_cpu_clock'] += 1
            else:
                self.elements['unproven_cpu_clock'] += 1
        quarters = event.get('estimated_inclusive_pa_quarter_ticks' if self.infer_clock else 'inclusive_pa_quarter_ticks')
        hz = event.get('estimated_cpu_clock_hz' if self.infer_clock else 'cpu_clock_hz')
        if hz is not None:
            quarters = cycles * CPU_CYCLE_QUARTER_PA_TICKS[hz]
        if self.stack:
            parent = self.stack[-1]
            timing = parent.own_timing
            if timing is not None:
                if (timing.start is not None
                        or (verified_veneer and timing.crossed_veneer)
                        or (not verified_veneer and (observed_resume or entry.segment != self.segment))
                        or self.cycle_index is None or self.cycle_index.return_branch(index, target) != at):
                    parent.own_timing = None
                else:
                    timing.start = self.segment, at
                    timing.crossed_veneer |= verified_veneer
            if cycles is None:
                parent.child_timing_known = False
            else:
                parent.child_cycles += cycles
            if quarters is None:
                parent.child_pa_quarter_ticks = None
            elif parent.child_pa_quarter_ticks is not None:
                parent.child_pa_quarter_ticks += quarters
        if measurement is not None:
            elapsed, stop_offset, _, _ = measurement
            event.update(elapsed_cycles=elapsed, elapsed_cycle_source='ptm_waypoints', elapsed_end_offset=stop_offset)
            self.count(entry.address, 'elapsed_cycle_returns')
            self.count(entry.address, 'elapsed_cycles', elapsed)
        if self.elapsed_pa:
            elapsed = self.anchored_pa_elapsed(entry, index, target, at, observed_resume)
            if elapsed is not None:
                first, last, rate, stop = elapsed
                entry_first, entry_last = first.ticks
                return_first, return_last = last.ticks
                if entry_first == entry_last and return_first == return_last:
                    ticks = return_first - entry_first
                    event.update(elapsed_pa_ticks=ticks, elapsed_start_pa_ticks=entry_first,
                                 elapsed_stop_pa_ticks=return_first, elapsed_pa_stop_offset=stop,
                                 elapsed_pa_source='ptm_endpoint_anchors')
                    self.count(entry.address, 'elapsed_pa_returns')
                    self.count(entry.address, 'elapsed_pa_ticks', ticks)
                else:
                    event.update(elapsed_pa_tick_range=(max(0, return_first - entry_last), return_last - entry_first),
                                 elapsed_pa_entry_tick_range=first.ticks, elapsed_pa_return_tick_range=last.ticks,
                                 elapsed_pa_stop_offset=stop, elapsed_pa_source='ptm_endpoint_bounds')
                    self.count(entry.address, 'elapsed_pa_bounded_returns')
                scheduler_edges = [name for name, endpoint in (('entry', first), ('return', last))
                                   if endpoint.scheduler_bound]
                if scheduler_edges:
                    event['elapsed_pa_scheduler_edges'] = scheduler_edges
                if self.infer_clock:
                    event['elapsed_pa_clock_source'] = 'ptm_timestamp_estimate'
                if rate is not None:
                    event['elapsed_pa_clock_hz'] = rate
                else:
                    event.update(elapsed_pa_start_cpu_hz=first.cpu_hz, elapsed_pa_stop_cpu_hz=last.cpu_hz,
                                 elapsed_pa_entry_segment=entry.segment,
                                 elapsed_pa_entry_bracket=first.bounds, elapsed_pa_return_bracket=last.bounds)
        self.emit(**event)

    def resume_ancestor(self, index, target, at, segment, cycle):
        if (self.thread is None or segment != self.segment or self.cycle_index is None
                or self.cycle_index.return_branch(index, target) != at):
            return False
        matches = [depth for depth, entry in enumerate(self.stack)
                   if entry.segment == segment and entry.return_pc == target]
        if len(matches) != 1:
            return False
        # A restored fiber frame may return past calls made on the other
        # stack. Their elapsed work can't be attributed to the resumed frame.
        self.discard_calls(index, 'ancestor_return', keep=matches[0] + 1)
        self.timing_generation += 1
        for entry in self.stack:
            entry.active_start = entry.active_prefix = None
        self.elements['matched_ancestor_returns'] += 1
        self.returned(index, target, at, cycle, self.timing_generation,
                      source={'matched_ancestor_return': True})
        return True

    def fiber_window(self, at, *, allow_idle=False):
        bounds = self.cycle_index.clock_window(at, allow_idle=allow_idle, bounds=self.schedule_bounds)
        if bounds is not None and self.cycle_scope(*bounds, self.thread):
            return self.fibers.after_switch_out(*bounds)
        return None

    def fiber_link(self, index, target, at, site, segment, cycle, generation):
        fibers = self.fibers
        if fibers is None:
            return False
        offset = site - fibers.code
        if offset not in (SAVE_RETURN, TRANSFER):
            return False
        if (segment != self.segment or self.cycle_index is None
                or not self.cycle_index.confirm_branch(at, index, target)):
            self.boundary(index, 'unresolved_fiber_switch', 0)
            return True
        if offset == SAVE_RETURN:
            # The save routine uses BLX LR as its first return. Its caller
            # later resumes at the same PC after a separate stack transfer.
            if self.stack and target == self.stack[-1].return_pc:
                self.returned(index, target, at, cycle, generation)
                fibers.checkpoint = target, tuple(entry.call_id for entry in self.stack)
            else:
                self.boundary(index, 'unresolved_fiber_switch', 0)
            return True
        route = fibers.route_to(target)
        if route is None:
            self.boundary(index, 'unresolved_fiber_switch', 0)
            return True
        restore = route == 'restore'
        scheduler = route == 'scheduler'
        fibers.route = None
        window = self.fiber_window(at)
        if scheduler:
            window = window or self.fiber_window(at, allow_idle=True)
            known, destination = window is not None, None
        else:
            known, destination = (fibers.destination(*window, route=route)
                                  if window is not None else (False, None))
        saved = fibers.saved_for(destination, target, window) if known and restore else None
        if not known and not scheduler:
            window = self.fiber_window(at, allow_idle=True)
            if window is not None:
                if restore:
                    destination, saved = fibers.restore_with_idle(target, window)
                    known = saved is not None
                else:
                    incoming = fibers.in_window(*window, route=route)
                    if len(incoming) == 1:
                        known, destination = True, incoming[0]
        same_context = fibers.known and destination == fibers.active_run and not (scheduler or fibers.scheduler)
        invalid_restore = restore and saved is None
        invalid_start = route in ('fiber', 'ult') and destination is None
        if not known or same_context or invalid_restore or invalid_start:
            self.boundary(index, 'unresolved_fiber_switch', 0)
            return restore

        source = fibers.active_run
        terminal = source is not None and source.terminal
        if fibers.known and not fibers.scheduler and not terminal and fibers.checkpoint is not None:
            pc, call_ids = fibers.checkpoint
            depth = len(call_ids)
            if tuple(entry.call_id for entry in self.stack[:depth]) == call_ids:
                if 0 < depth < len(self.stack):
                    parent, child = self.stack[depth - 1:depth + 1]
                    if child.generation == generation:
                        parent.child_cycles += cycle - child.cycle
                    else:
                        parent.child_timing_known = False
                self.discard_calls(index, 'fiber_switch', keep=depth)
                if self.recover_active_cycles:
                    for entry in self.stack:
                        entry.active_prefix = self.active_fragment(entry, at)
                        entry.active_start = None
                fibers.suspend(SuspendedFiber(pc, self.stack, cycle, generation, self.thread,
                                             self.segment, self.core, at, fibers.active_run, window))
                self.stack = []
        self.discard_calls(index, 'ult_exit' if terminal else 'fiber_switch')
        fibers.checkpoint = None
        if fibers.active_run is not None:
            fibers.last_run_stop = fibers.active_run.stop
        fibers.active_run = destination
        fibers.scheduler = scheduler
        fibers.known = True
        saved = None if scheduler else fibers.take(destination)
        migration = {}
        if saved is not None:
            if restore:
                self.stack = saved.stack
                for entry in self.stack:
                    entry.cycle += cycle - saved.cycle
                    entry.generation = generation if entry.generation == saved.generation else -1
                    if entry.active_prefix is not None:
                        entry.active_start = self.segment, at, None
                if saved.thread != self.thread:
                    self.elements[f'{destination.kind}_thread_migrations'] += 1
                    migration.update(previous_tid=saved.thread[1], previous_core=saved.core)
            else:
                self.discard_entries(saved.stack, index, 'fiber_restarted', destination)
        if source is not None or destination is not None:
            kind = (destination or source).kind
            if destination is not None:
                self.elements[f'{kind}_resumes' if restore else f'{kind}_starts'] += 1
            elif kind == 'fiber' and restore:
                self.elements['fiber_resumes'] += 1
            previous = ({f'previous_{source.kind}_id': source.object_id}
                        if source is not None else {f'previous_{kind}_id': None})
            self.emit(kind='fiber_switch', trace_offset=at, target=target, restored=restore, **previous, **migration)
        return restore

    def transition(self, index, target, *, unmapped_entry=False):
        if self.pending is None:
            return
        operation, return_pc, at, site, segment, cycle, generation, *immediate = self.pending
        self.pending = None
        entry_pa, self.pending_pa = self.pending_pa, None
        source = {'source_segment': segment} if segment != self.segment else {}
        if operation == BRANCH_LINK:
            if unmapped_entry and self.fibers is not None and site - self.fibers.code in (SAVE_RETURN, TRANSFER):
                self.boundary(index, 'unresolved_fiber_switch', 0)
                return
            if self.fiber_link(index, target, at, site, segment, cycle, generation):
                return
            self.count(target, 'observed_calls')
            parent = self.stack[-1].call_id if self.stack else None
            self.next_call_id += 1
            entry = Invocation(target, return_pc, cycle, generation, self.next_call_id, at, segment,
                               thread=self.thread, core=self.core, unmapped_entry=unmapped_entry, entry_pa=entry_pa)
            if (self.recover_active_cycles and segment == self.segment
                    and (self.fibers is None or self.fibers.known)):
                entry.active_start = self.segment, at, None
            if self.stack and self.stack[-1].own_timing is not None:
                parent_entry = self.stack[-1]
                parent_entry.own_timing = self.close_own_span(parent_entry, at) if segment == self.segment else None
            if (self.recover_active_cycles and self.schedule_bounds is not None and segment == self.segment
                    and self.fibers is None and not unmapped_entry and target in self.symbols):
                entry.own_timing = OwnTiming((segment, at))
            self.stack.append(entry)
            if unmapped_entry:
                self.elements['unmapped_call_entries'] += 1
                source['unmapped_entry_offset'] = index
            else:
                source['next_range_offset'] = index
            self.emit(kind='call', trace_offset=at, target=target,
                      return_address=return_pc, call_site=site, context_id=self.context,
                      call_id=entry.call_id, parent_call_id=parent,
                      stock_direct_target=immediate[0] if immediate else None, **source)
        elif self.stack and target == self.stack[-1].return_pc:
            self.returned(index, target, at, cycle, generation, source=source)
        elif not self.resume_ancestor(index, target, at, segment, cycle):
            self.elements['unmatched_returns'] += 1
            if self.stack:
                self.boundary(index, 'unmatched_return', 0)

    def enter_unmapped_call(self, index, address):
        if self.pending is None or self.unmapped:
            return
        operation, _, at, _, segment, _, _, *targets = self.pending
        if operation != BRANCH_LINK or segment != self.segment or at >= index:
            return
        # ADDR_NACC reports the first inaccessible instruction. A mapped
        # straight-line prefix could precede it, so prove the call destination
        # independently before taking it as the invocation's entry address.
        target = targets[0] if targets else -1
        if target == address or (target < 0 and self.cycle_index is not None
                                 and self.cycle_index.confirm_branch(at, index, address)):
            self.transition(index, address, unmapped_entry=True)

    def start_opaque_syscall(self, index, exception):
        if (not self.recover_active_cycles or not self.unmapped or not self.stack or self.fibers is not None
                or self.thread is None or self.cycle_index is None or self.schedule_bounds is None):
            return 0
        entry = self.stack[-1]
        if not entry.unmapped_entry or entry.segment != self.segment or entry.thread != self.thread:
            return 0
        resume = self.cycle_index.opaque_arm_syscall_return(entry.trace_offset, index, entry.address)
        if resume:
            entry.opaque_syscall = True
            self.cycle_index.start_handler(index, exception, self.last_range_offset)
        return resume

    def resume_opaque_syscall(self, index, address):
        record, bounds = self.suspended_handler, self.schedule_bounds
        if (not self.stack or not self.stack[-1].opaque_syscall or record is None or bounds is None
                or not bounds[0] <= record.stop <= bounds[1] or self.interrupted_pc != address
                or self.cycle_index is None):
            return
        # OpenCSD can report the inaccessible continuation on the next
        # packet's attempted walk. Use the witnessed branch on either edge.
        clock = self.cycle_index
        branch = clock.return_branch(index + 1, address)
        if branch is None:
            branch = clock.return_branch(index, address)
        if branch is not None and self.resume_handler(branch + 1, address):
            self.stack[-1].opaque_resume = self.segment, branch
            self.interrupted_pc = None

    def unmapped_return_offset(self, index, target):
        if not self.stack or target != self.stack[-1].return_pc:
            return None
        entry = self.stack[-1]
        if not entry.unmapped_entry:
            return index
        if self.cycle_index is None:
            return None
        branch = self.cycle_index.return_branch(index, target)
        if branch is None:
            return None
        if entry.segment == self.segment:
            return index
        if entry.opaque_resume is None or entry.opaque_resume[0] != self.segment:
            return None
        return branch if self.cycle_index.next_flow_is(entry.opaque_resume[1], branch) else None

    def return_before_interrupt(self, index, target):
        if not self.stack or self.pending is None or self.pending[0] != ARM_RETURN:
            return
        _, _, at, _, segment, cycles, generation, *_ = self.pending
        if self.stack[-1].return_pc != target or segment != self.segment or at >= index:
            return
        if self.cycle_index is not None and not self.cycle_index.confirm_branch(at, index, target):
            return
        # The interrupt names the next PC after the completed return. Its
        # handler may prevent the decoder from emitting a caller range here.
        self.elements['matched_returns_before_interrupt'] += 1
        self.returned(index, target, at, cycles, generation,
                      source={'before_interrupt': True, 'next_range_offset': None, 'exception_offset': index})

    def feed(self, kind, values, *, follow_control=True):
        self.last_offset = values[0]
        self.elements[kind] += 1
        if kind == 'range':
            index, start, end, instructions, opcode, executed, last_size, cycles, *targets = values
            if self.unmapped:
                self.unmapped = False
                resume = self.interrupted_pc
                self.interrupted_pc = None
                if resume is not None and start == resume:
                    self.elements['matched_exception_resumes'] += 1
                    if self.cycle_index is not None:
                        self.cycle_index.finish_handler(index, start)
                    self.resume_handler(index, start)
                elif resume is None and (returned := self.unmapped_return_offset(index, start)) is not None:
                    # The unknown code can only be paired when trace comes
                    # back to the exact expected return address.
                    self.elements['matched_resume_returns'] += 1
                    opaque = self.stack[-1].opaque_resume is not None
                    source = {'opaque_syscall_resume': True} if opaque else None
                    self.returned(index, start, returned, self.cycle, self.timing_generation,
                                  source=source, observed_resume=True)
                else:
                    self.boundary(index, 'unmapped_control_flow', 0)
            self.transition(index, start)
            self.last_range_offset = index
            if self.fibers is not None:
                self.fibers.instruction_range(start)
            self.elements['instructions'] += instructions
            self.tick(cycles)
            if follow_control and executed and opcode in (BRANCH_LINK, ARM_RETURN) and (not self.require_thread or self.thread):
                # A timestamp can carry cycles after the branch, before the
                # next range proves its target. Keep the timing at the branch.
                self.pending = (opcode, end, index, end - last_size, self.segment,
                                self.cycle, self.timing_generation, *targets)
                self.pending_pa = self.pa_endpoint(index) if self.elapsed_pa and opcode == BRANCH_LINK else None
            self.emit(kind='range', trace_offset=index, start=start, stop=end,
                      num_instructions=instructions, last_instruction_bytes=last_size,
                      last_instruction_executed=bool(executed), cycles=None if cycles < 0 else cycles)
        elif kind == 'timestamp':
            index, ticks, cycles, *flags = values
            # When a timestamp omits a delta, it doesn't consume an instruction
            # range or invalidate otherwise available cycle counts.
            if cycles >= 0:
                self.tick(cycles)
            notice = {}
            if flags and flags[0]:
                self.elements['clock_changes'] += 1
                notice['clock_changed'] = True
            self.emit(kind='timestamp', trace_offset=index, ticks=ticks, **notice)
        elif kind == 'context':
            index, valid, value = values
            context = value if valid else None
            if context != self.context:
                self.boundary(index, 'context_change', 0)
                self.context = context
        elif kind == 'boundary':
            index, code, detail, *metadata = values
            if code == TRACE_ADDR_NACC:
                self.enter_unmapped_call(index, detail)
                self.resume_opaque_syscall(index, detail)
                if self.cycle_index is not None and self.interrupted_pc is None:
                    self.cycle_index.unmapped.append(index)
            elif (code == TRACE_EXCEPTION and not detail and self.interrupted_pc is None and metadata
                  and metadata[0] in SYSCALL_EXCEPTIONS):
                detail = self.start_opaque_syscall(index, metadata[0])
            if code == TRACE_EXCEPTION and self.stack and (detail or self.interrupted_pc is not None):
                if self.interrupted_pc is None:
                    self.interrupted_pc = detail & ~1
                    if not self.unmapped and metadata:
                        exception = metadata[0]
                        if exception in SYSCALL_EXCEPTIONS:
                            self.stack[-1].syscalls += 1
                        elif exception in INTERRUPT_EXCEPTIONS:
                            self.return_before_interrupt(index, self.interrupted_pc)
                            if self.stack:
                                self.stack[-1].interrupts += 1
                        if self.cycle_index is not None:
                            self.cycle_index.start_handler(index, exception, self.last_range_offset)
                self.timing_generation += 1
                self.unmapped = True
                self.pending = None
                self.pending_pa = None
                self.elements['suspended_on_exception'] += 1
                self.emit(kind='boundary', trace_offset=index, code=code, resume_pc=self.interrupted_pc)
            elif (code == TRACE_EXCEPTION_RET or code == TRACE_ON and detail == 0) and self.interrupted_pc is not None:
                self.emit(kind='boundary', trace_offset=index, code=code, resume_pc=self.interrupted_pc)
            elif code == TRACE_ADDR_NACC and self.stack:
                self.elements[f'boundary_{code}'] += 1
                self.unavailable_addresses[detail] += 1
                if not self.unmapped:
                    self.timing_generation += 1
                self.unmapped = True
                self.pending = None
                self.pending_pa = None
                self.emit(kind='boundary', trace_offset=index, code=code)
            else:
                self.boundary(index, code, detail if code == TRACE_ADDR_NACC else 0)
        else:
            raise ValueError(f'Unknown OpenCSD bridge record {kind}')


class WaypointCycles:
    """Measure packet-level cycles independently of executable availability."""

    def __init__(self, encoding, archived_sync=None, timestamp_bits=48):
        self.encoding = encoding
        self.archived_sync = None if archived_sync == (1 << 64) - 1 else archived_sync
        self.timestamp_bits = timestamp_bits
        self.clock_value = 0
        self.offsets, self.totals = array('Q'), array('Q')
        self.flow_offsets, self.targets = array('Q'), array('q')
        self.sync_targets = {}
        self.gaps, self.stamp_offsets, self.stamp_times = array('Q'), array('Q'), array('Q')
        self.exceptions = array('Q')
        self.unmapped = array('Q')
        self.accounted_unmapped = set()
        self.waypoints = set()
        self.arm_waypoint_addresses = {}
        self.restarts = {}
        self.counted_restarts = {}
        self.handler_entry = None
        self.handlers = {}
        self.syscall_handlers = set()
        self.clock_regressions = array('Q')
        self.previous_stamp = 0
        self.previous_partial_stamp = None
        self.partial_before_full = {}
        self.rate_change_starts, self.rate_change_stops = array('Q'), array('Q')
        self.clock_known = False
        self.total = 0
        self.clock_intervals = {}

    def feed(self, kind, values):
        offset = values[0]
        if kind in ('cycle_gap', 'cycle_restart'):
            self.gaps.append(offset)
            self.clock_known = False
            self.previous_partial_stamp = None
            self.clock_intervals.clear()
            if kind == 'cycle_restart':
                self.restarts[offset] = values[1]
                if offset and len(values) == 3 and 0 < values[2] < 0xffffffff:
                    self.counted_restarts[offset] = values[2]
            else:
                self.archived_sync = None
        elif kind == 'cycle_stamp':
            _, ticks, updated, *flags = values
            prev_partial, self.previous_partial_stamp = self.previous_partial_stamp, None
            if flags and flags[0]:
                self.rate_change_starts.append(self.previous_stamp)
                self.rate_change_stops.append(offset)
                self.clock_intervals.clear()
            self.previous_stamp = offset
            seed, self.archived_sync = self.archived_sync, None
            mask = (1 << updated) - 1
            if seed is not None and 0 < updated < self.timestamp_bits:
                # Native archives store the full clock of the first stamp.
                # A clipped stream may contain only its changed low bits.
                encoded = seed ^ (seed >> 1) if self.encoding == 'gray' else seed
                if (ticks & mask) == (encoded & mask):
                    self.clock_value = encoded
                    self.clock_known = True
            full = updated >= self.timestamp_bits
            self.clock_known |= full
            if self.clock_known:
                self.clock_value = ticks if full else (self.clock_value & ~mask) | (ticks & mask)
                self.clock_intervals.clear()
                if not self.clock_value:
                    self.clock_known = False
                    return
                ticks = timestamp_ticks(self.clock_value, self.encoding)
                if self.stamp_times and ticks < self.stamp_times[-1]:
                    self.gaps.append(offset)
                    self.clock_regressions.append(offset)
                self.stamp_offsets.append(offset)
                self.stamp_times.append(ticks)
                if full and prev_partial is not None:
                    self.partial_before_full[offset] = prev_partial
            elif 0 < updated < self.timestamp_bits:
                self.previous_partial_stamp = offset, ticks & mask, updated
        elif kind in ('cycle_sync', 'cycle_waypoint'):
            self.flow_offsets.append(offset)
            self.targets.append(-1)
            if kind == 'cycle_waypoint':
                self.waypoints.add(offset)
                if len(values) == 2 and 0 <= values[1] <= 0xfffffff8 and values[1] % 4 == 0:
                    self.arm_waypoint_addresses[offset] = values[1]
            elif len(values) == 2:
                self.sync_targets[offset] = values[1]
        elif kind in ('cycle', 'cycle_exception'):
            if kind == 'cycle_exception':
                _, cycles = values
                self.exceptions.append(offset)
                flow, target = True, -1
            else:
                _, cycles, flow, target = values
            self.total += cycles
            self.offsets.append(offset)
            self.totals.append(self.total)
            if flow:
                self.flow_offsets.append(offset)
                self.targets.append(target)
        else:
            raise ValueError(f'Unknown cycle index record {kind}')

    def return_branch(self, resume, target):
        point = bisect_left(self.flow_offsets, resume) - 1
        # A periodic I-sync at the same address can separate the return
        # packet from the first decoded instruction at its destination.
        while point >= 0 and self.sync_targets.get(self.flow_offsets[point]) == target:
            point -= 1
        if point >= 0 and self.targets[point] == target:
            offset = self.flow_offsets[point]
            if bisect_left(self.gaps, offset) == bisect_right(self.gaps, resume):
                return offset
        return None

    def opaque_arm_syscall_return(self, entry, trap, address):
        """An uninterrupted ARM waypoint before SVC establishes its successor."""
        point = bisect_left(self.flow_offsets, trap)
        exception = bisect_left(self.exceptions, trap)
        if (not 2 <= point < len(self.flow_offsets) or self.flow_offsets[point] != trap
                or self.flow_offsets[point - 2] != entry
                or exception == len(self.exceptions) or self.exceptions[exception] != trap
                or bisect_left(self.gaps, entry) != bisect_right(self.gaps, trap)):
            return 0
        waypoint = self.arm_waypoint_addresses.get(self.flow_offsets[point - 1])
        return waypoint + 4 if waypoint is not None and waypoint >= address else 0

    def next_flow_is(self, preceding, following):
        point = bisect_left(self.flow_offsets, preceding)
        return (point + 1 < len(self.flow_offsets) and self.flow_offsets[point] == preceding
                and self.flow_offsets[point + 1] == following
                and bisect_right(self.gaps, preceding) == bisect_right(self.gaps, following))

    def confirm_branch(self, offset, resume, target):
        """Confirm an explicit target, including a periodic sync to that PC."""
        first = bisect_left(self.flow_offsets, offset)
        end = bisect_left(self.flow_offsets, resume)
        return (first < end and self.flow_offsets[first] == offset and self.targets[first] == target
                and bisect_left(self.gaps, offset) == bisect_right(self.gaps, resume)
                and all(self.sync_targets.get(self.flow_offsets[pos]) == target
                        for pos in range(first + 1, end)))

    def branch_target(self, offset):
        point = bisect_left(self.flow_offsets, offset)
        if point < len(self.flow_offsets) and self.flow_offsets[point] == offset and self.targets[point] >= 0:
            return self.targets[point]
        return None

    def stamp_at(self, offset):
        point = bisect_left(self.stamp_offsets, offset)
        if point < len(self.stamp_offsets) and self.stamp_offsets[point] == offset:
            return self.stamp_times[point]
        return None

    def rate_change_at(self, offset):
        point = bisect_left(self.rate_change_stops, offset)
        return point < len(self.rate_change_stops) and self.rate_change_stops[point] == offset

    def rate_changed(self, begin, end):
        """Check for overlap with an interval marked by a timestamp's R bit."""
        point = bisect_right(self.rate_change_stops, begin)
        return (begin < end and point < len(self.rate_change_stops)
                and self.rate_change_starts[point] < end)

    def start_handler(self, offset, exception, last_range):
        self.handler_entry = None
        point = bisect_left(self.flow_offsets, offset)
        at = bisect_left(self.exceptions, offset)
        if (exception not in SYSCALL_EXCEPTIONS + INTERRUPT_EXCEPTIONS or point == 0
                or at == len(self.exceptions) or self.exceptions[at] != offset):
            return
        previous = self.flow_offsets[point - 1]
        prior_cycle = bisect_left(self.offsets, previous)
        # The instruction decoder gives the resume PC at an observed
        # waypoint. An interrupt right after a counted branch can omit the
        # update packet because no intervening instruction ran.
        if previous in self.waypoints or (exception in INTERRUPT_EXCEPTIONS and previous == last_range
                and prior_cycle < len(self.offsets) and self.offsets[prior_cycle] == previous
                and (at == 0 or previous != self.exceptions[at - 1])):
            self.handler_entry = offset, exception

    def finish_handler(self, resume, target):
        entry = self.handler_entry
        self.handler_entry = None
        if entry is None:
            return
        begin, exception = entry
        stop = self.return_branch(resume, target)
        if stop is not None and begin < stop and self.handler_continues(begin, stop, target):
            self.handlers[begin] = stop
            if exception in SYSCALL_EXCEPTIONS:
                self.syscall_handlers.add(begin)

    def active_cycles(self, begin, end, *, before_exception=False, require_exception=False):
        """Sum counted active intervals on either side of verified handlers."""
        point = bisect_left(self.exceptions, begin)
        limit = bisect_left(self.exceptions, end) if before_exception else bisect_right(self.exceptions, end)
        if require_exception and point == limit:
            return None
        total = 0
        while point < limit:
            trap = self.exceptions[point]
            resume = self.handlers.get(trap)
            if resume is None or resume > end:
                return None
            cycles = self.contiguous_cycles(begin, trap, include_exceptions=True)
            if cycles is None:
                return None
            total += cycles
            begin = resume
            point = bisect_right(self.exceptions, resume, point + 1, limit)
        tail = self.contiguous_cycles(begin, end, include_exceptions=True)
        return total + tail if tail is not None else None

    def handler_continues(self, begin, end, resume_pc):
        # A normal trace-on packet can occur inside an exception handler.
        # Reject other discontinuities or an earlier branch to user code's resume PC.
        first = bisect_right(self.gaps, begin)
        last = len(self.gaps) if end is None else bisect_left(self.gaps, end)
        if any(gap not in self.restarts or self.restarts[gap] == resume_pc for gap in self.gaps[first:last]):
            return False
        first = bisect_right(self.flow_offsets, begin)
        last = len(self.flow_offsets) if end is None else bisect_left(self.flow_offsets, end)
        return not any(self.targets[i] == resume_pc or self.sync_targets.get(self.flow_offsets[i]) == resume_pc
                       for i in range(first, last))

    def active_bytes_observed(self, begin, end, *, accounted_children=False):
        first, last = bisect_left(self.unmapped, begin), bisect_right(self.unmapped, end)
        return first == last or (accounted_children and all(
            self.unmapped[index] in self.accounted_unmapped for index in range(first, last)))

    def account_opaque_child(self, start, stop, address):
        """Charge a proven child's counted span when its body bytes are missing."""
        first = bisect_left(self.flow_offsets, start)
        returned = first + 1
        if returned >= len(self.flow_offsets) or self.flow_offsets[first] != start:
            return None
        # A periodic I-sync has no cycle count and repeats the latest waypoint.
        # Accept one at the independently known entry PC before the return.
        if self.sync_targets.get(self.flow_offsets[returned]) == address:
            returned += 1
        if returned >= len(self.flow_offsets) or self.flow_offsets[returned] != stop or self.targets[returned] < 0:
            return None
        missing = self.unmapped[bisect_right(self.unmapped, start):bisect_right(self.unmapped, stop)]
        cycles = self.contiguous_cycles(start, stop)
        if cycles is None or not missing:
            return None
        # No intervening flow packet could hide a call or a logical transfer.
        # Retain missing-code evidence for child self time and stock timing.
        self.accounted_unmapped.update(missing)
        return cycles

    def contiguous_cycles(self, begin, end, *, include_exceptions=False):
        first = bisect_left(self.offsets, begin)
        last = bisect_left(self.offsets, end)
        if (not first <= last < len(self.offsets) or self.offsets[first] != begin
                or self.offsets[last] != end or begin > end):
            return None
        if bisect_left(self.gaps, begin) != bisect_right(self.gaps, end):
            return None
        if not include_exceptions and bisect_left(self.exceptions, begin) != bisect_right(self.exceptions, end):
            return None
        return self.totals[last] - self.totals[first]

    def clock_window(self, offset, *, allow_idle=False, bounds=None):
        """Bound a waypoint on the PA clock using the native PFT clock ratios."""
        before = bisect_right(self.stamp_offsets, offset) - 1
        after = bisect_left(self.stamp_offsets, offset)
        has_left, has_right = before >= 0, after < len(self.stamp_offsets)
        if not (has_left or has_right) or before == after:
            return None
        if not (has_left and has_right) and (not allow_idle or bounds is None):
            return None
        at_index = bisect_left(self.offsets, offset)
        if at_index == len(self.offsets) or self.offsets[at_index] != offset:
            return None
        at = self.totals[at_index]
        split = bisect_right(self.gaps, offset)
        left = right = 0
        left_known = right_known = False
        begin = self.stamp_times[before] if has_left else bounds[0]
        end = self.stamp_times[after] if has_right else bounds[1]
        if has_left:
            first = self.stamp_offsets[before]
            left_known = bisect_left(self.gaps, first) == split
            if left_known:
                left = at - self.totals[bisect_left(self.offsets, first)]
        if has_right:
            last = self.stamp_offsets[after]
            right_known = split == bisect_right(self.gaps, last)
            if right_known:
                right = self.totals[bisect_left(self.offsets, last)] - at
        if not allow_idle and not (left_known and right_known):
            return None
        # PSP2Razor 103EEBC0 uses one tick per cycle at 333 MHz and
        # 3/4 tick at 444 MHz. The bounds admit a change of clock rate.
        earliest = begin + 3 * left // 4
        latest = end - 3 * right // 4
        # The PA clock can advance while the CPU waits with its cycle
        # counter gated. The deltas then only bound the minimum time.
        if not allow_idle:
            earliest = max(earliest, end - right)
            latest = min(latest, begin + left)
        earliest, latest = max(begin, earliest - 10), min(end, latest + 10)
        if bounds is not None:
            earliest, latest = max(earliest, bounds[0]), min(latest, bounds[1])
        return (earliest, latest) if earliest <= latest else None

    def clock_bounds(self, start, stop, *, fallback=None):
        """Absolute hardware timestamps bracketing two offsets."""
        if start > stop:
            return None
        before = bisect_right(self.stamp_offsets, start) - 1
        after = bisect_left(self.stamp_offsets, stop)
        has_left, has_right = before >= 0, after < len(self.stamp_offsets)
        if not (has_left or has_right) or (fallback is None and not (has_left and has_right)):
            return None
        # The clock brackets establish thread ownership. Deltas outside the
        # invocation are independent of its elapsed cycles.
        first = self.stamp_offsets[before] if has_left else start
        last = self.stamp_offsets[after] if has_right else stop
        if bisect_left(self.clock_regressions, first) != bisect_right(self.clock_regressions, last):
            return None
        return (self.stamp_times[before] if has_left else fallback[0],
                self.stamp_times[after] if has_right else fallback[1])

    def restart_pa_bracket(self, offset, schedule):
        """Resolve an adjacent partial stamp using only its owned run and a full stamp."""
        after = bisect_left(self.stamp_offsets, offset)
        if after == len(self.stamp_offsets):
            return None
        full_offset, full_ticks = self.stamp_offsets[after], self.stamp_times[after]
        partial = self.partial_before_full.get(full_offset)
        if partial is None:
            return None
        partial_offset, bits, width = partial
        if not partial_offset < offset < full_offset:
            return None
        prior_gap = bisect_left(self.gaps, partial_offset) - 1
        if prior_gap < 0 or self.gaps[prior_gap] not in self.restarts:
            return None
        if prior_gap + 1 != bisect_right(self.gaps, full_offset):
            return None
        start, stop = schedule
        if not 0 <= start <= full_ticks <= stop < 1 << self.timestamp_bits:
            return None
        lower, upper = start >> width, full_ticks >> width
        # Each whole high-bit block has one matching value. Two whole
        # interior blocks already make this partial stamp ambiguous.
        if upper - lower > 2:
            return None
        candidates = []
        for high in range(lower, upper + 1):
            encoded_high = high ^ (high >> 1) if self.encoding == 'gray' else high
            tick = timestamp_ticks((encoded_high << width) | bits, self.encoding)
            if start <= tick <= full_ticks:
                candidates.append(tick)
        if len(candidates) != 1 or not candidates[0]:
            return None
        return (partial_offset, candidates[0]), (full_offset, full_ticks)

    def anchored_pa_ticks(self, offset, rate, *, bracket=None):
        """Bound the waypoint to an inclusive PA tick range at the established rate."""
        limits = self.anchored_pa_limits(offset, rate, bracket=bracket)
        if limits is not None:
            lower, upper = limits
            if lower < upper:
                return lower // 4, (upper - 1) // 4
        return None

    def adjacent_pa_brackets(self, offset):
        """Try a bounded set of nearby stamps on each side of the shortest bracket."""
        before = bisect_right(self.stamp_offsets, offset) - 1
        after = bisect_left(self.stamp_offsets, offset)
        # Each endpoint may need refinement. Keep this local even for a long
        # run with repeated stamp phases that would otherwise scan repeatedly.
        for distance in range(1, 5):
            for first, last in ((before - distance, after), (before, after + distance)):
                if 0 <= first < last < len(self.stamp_offsets):
                    yield ((self.stamp_offsets[first], self.stamp_times[first]),
                           (self.stamp_offsets[last], self.stamp_times[last]))

    def anchored_pa_limits(self, offset, rate, *, bracket=None):
        """Bound the waypoint in quarter ticks with an exclusive upper limit."""
        flow = bisect_left(self.flow_offsets, offset)
        if flow == len(self.flow_offsets) or self.flow_offsets[flow] != offset:
            return None
        if bracket is None:
            before = bisect_right(self.stamp_offsets, offset) - 1
            after = bisect_left(self.stamp_offsets, offset)
            if before < 0 or after == len(self.stamp_offsets) or before == after:
                return None
            bracket = ((self.stamp_offsets[before], self.stamp_times[before]),
                       (self.stamp_offsets[after], self.stamp_times[after]))
        (before_offset, before_ticks), (after_offset, after_ticks) = bracket
        if self.rate_changed(before_offset, after_offset):
            return None
        # Elapsed time includes continuously counted exception packets.
        # A real packet gap still invalidates either side of the bracket.
        lead = self.contiguous_cycles(before_offset, offset, include_exceptions=True)
        tail = self.contiguous_cycles(offset, after_offset, include_exceptions=True)
        if lead is None or tail is None:
            return None
        scale = CPU_CYCLE_QUARTER_PA_TICKS[rate]
        # A sampled PA tick covers the interval up to the next tick.
        # Counted cycles bound elapsed time from below even if the CPU
        # clock is gated. Use the lower bound from the leading stamp and
        # the exclusive upper bound from the trailing one.
        lower = 4 * before_ticks + lead * scale
        upper = 4 * (after_ticks + 1) - tail * scale
        return lower, upper

    def anchored_pa_tick(self, offset, rate):
        ticks = self.anchored_pa_ticks(offset, rate)
        return ticks[0] if ticks is not None and ticks[0] == ticks[1] else None

    def counted_restart_pa_tick(self, offset, rate):
        """Place a captured branch after a normal counted I-sync on the PA clock."""
        before = bisect_left(self.stamp_offsets, offset) - 1
        after = bisect_right(self.stamp_offsets, offset)
        if before < 0 or after == len(self.stamp_offsets) or self.branch_target(offset) is None:
            return None
        first, last = self.stamp_offsets[before], self.stamp_offsets[after]
        gap = bisect_left(self.gaps, first)
        if bisect_right(self.gaps, last) != gap + 1 or self.rate_changed(first, last):
            return None
        restart = self.gaps[gap]
        restart_cycles = self.counted_restarts.get(restart)
        if not first < restart < offset or restart_cycles is None:
            return None
        a, b, c = (bisect_left(self.offsets, point) for point in (first, offset, last))
        if c == len(self.offsets) or (self.offsets[a], self.offsets[b], self.offsets[c]) != (first, offset, last):
            return None
        scale = CPU_CYCLE_QUARTER_PA_TICKS[rate]
        first_tick, last_tick = self.stamp_times[before], self.stamp_times[after]
        # The captured restart count can only explain elapsed time here.
        # Keep it separate from the counter index used to measure execution.
        if (restart_cycles + self.totals[c] - self.totals[a]) * scale != 4 * (last_tick - first_tick):
            return None
        lead, fraction = divmod((restart_cycles + self.totals[b] - self.totals[a]) * scale, 4)
        return first_tick + lead if not fraction else None

    def index_clock_intervals(self, *, include_exceptions=False):
        if include_exceptions not in self.clock_intervals:
            intervals = []
            run_start, last_rate = 0, None
            tolerance = 4 * CPU_CLOCK_ESTIMATE_TOLERANCE
            for i in range(len(self.stamp_offsets) - 1):
                elapsed = self.stamp_times[i + 1] - self.stamp_times[i]
                begin, end = self.stamp_offsets[i:i + 2]
                cycles = (None if self.rate_changed(begin, end) else
                          self.contiguous_cycles(begin, end, include_exceptions=include_exceptions))
                rate = None
                # At shorter intervals the tolerance bands for the two rates overlap.
                if elapsed > 0 and cycles is not None and cycles > 2 * tolerance:
                    rate = next((hz for hz, scale in CPU_CYCLE_QUARTER_PA_TICKS.items()
                                 if abs(4 * elapsed - cycles * scale) <= tolerance), None)
                if rate != last_rate:
                    run_start, last_rate = i, rate
                intervals.append((rate, run_start))
            self.clock_intervals[include_exceptions] = intervals
        return self.clock_intervals[include_exceptions]

    def estimate_clock(self, entry, stop, *, across_handlers=False):
        """Require an agreeing run of complete intervals, with one outside each endpoint."""
        left = bisect_right(self.stamp_offsets, entry) - 2
        right = bisect_left(self.stamp_offsets, stop)
        if entry > stop or left < 0 or right + 1 >= len(self.stamp_offsets):
            return None
        intervals = self.index_clock_intervals(include_exceptions=across_handlers)
        rate, run = intervals[left]
        if rate is not None and intervals[right] == (rate, run):
            return rate, (self.stamp_times[left], self.stamp_times[right + 1])
        if across_handlers:
            return self.estimate_around_restarts(entry, stop, left, right, intervals)
        return None

    def initial_endpoint_clock(self, offset):
        """Calibrate an endpoint inside the first complete interval of a slice."""
        if len(self.stamp_offsets) < 4 or not self.stamp_offsets[0] < offset < self.stamp_offsets[1]:
            return None
        intervals = self.index_clock_intervals()
        rate, run = intervals[0]
        # The endpoint interval itself and both following intervals must
        # agree, with no extrapolation before the initial recorded stamp.
        if rate is not None and intervals[2] == (rate, run):
            return rate, (self.stamp_times[0], self.stamp_times[3])
        return None

    def estimate_around_restarts(self, entry, stop, left, right, intervals):
        """Use agreeing clock samples around restarts outside active execution."""
        missing = [i for i in range(left, right + 1) if intervals[i][0] is None]
        if not missing:
            return None
        before, after = missing[0] - 2, missing[-1] + 2
        if before < 0 or after >= len(intervals):
            return None
        rate = intervals[before][0]
        if rate is None or any(intervals[i][0] != rate for i in (before + 1, after - 1, after)):
            return None
        left, right = min(left, before), max(right, after)
        for i in range(left, right + 1):
            measured = intervals[i][0]
            if measured is not None:
                if measured != rate:
                    return None
                continue
            start, end = self.stamp_offsets[i:i + 2]
            if self.rate_changed(start, end):
                return None
            gaps = self.gaps[bisect_left(self.gaps, start):bisect_right(self.gaps, end)]
            if not gaps:
                return None
            for gap in gaps:
                if gap not in self.restarts:
                    return None
                if entry <= gap <= stop and not any(trap < gap < resume for trap, resume in self.handlers.items()):
                    return None
        return rate, (self.stamp_times[left], self.stamp_times[right + 1])

    def estimate_requested_clock(self, entry, stop, rate, bounds):
        """Corroborate the requested rate within a single owned run."""
        if self.clock_regressions:
            return None
        intervals = self.index_clock_intervals()
        first = bisect_left(self.stamp_times, bounds[0])
        last = bisect_right(self.stamp_times, bounds[1]) - 1
        if (last - first < 2 or self.rate_changed(min(entry, self.stamp_offsets[first]),
                                                  max(stop, self.stamp_offsets[last]))
                or any(measured not in (None, rate) for measured, _ in intervals[first:last])):
            return None
        for i in range(first, last - 1):
            if intervals[i][0] != rate or intervals[i] != intervals[i + 1]:
                continue
            begin = min(entry, self.stamp_offsets[i])
            end = max(stop, self.stamp_offsets[i + 2])
            gaps = self.gaps[bisect_left(self.gaps, begin):bisect_right(self.gaps, end)]
            # Ignore trace restarts only inside handlers with known returns.
            if all(gap in self.restarts and any(trap < gap < resume for trap, resume in self.handlers.items())
                   for gap in gaps):
                return rate
        return None

    def measure(self, entry, resume, target, *, fallback=None):
        stop_offset = self.return_branch(resume, target)
        entry_point = bisect_left(self.flow_offsets, entry)
        if (entry_point == len(self.flow_offsets) or self.flow_offsets[entry_point] != entry
                or stop_offset is None or stop_offset <= entry):
            return None
        # A complete exception packet contributes an elapsed core-cycle
        # delta. Active function timing must still exclude exception work.
        elapsed = self.contiguous_cycles(entry, stop_offset, include_exceptions=True)
        bounds = self.clock_bounds(entry, resume, fallback=fallback)
        if bounds is None:
            return None
        return elapsed, stop_offset, *bounds


def verify_ptm_source(data, start, end, core, path):
    """Match the input stream to a complete deframed epoch of the 2WAR source."""
    expected = sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(65536), b''):
            expected.update(chunk)
    digest = expected.digest()
    epoch = sha256()
    for packet in pa_records(data, start, end):
        if packet['kind'] == 'ptm' and packet['core'] == core:
            epoch.update(packet['payload'])
        elif packet['kind'] in ('gap', 'ptm_gap'):
            if epoch.digest() == digest:
                return
            epoch = sha256()
    if epoch.digest() != digest:
        raise ValueError('The raw PTM stream does not match a deframed epoch of --recorded-code')


def recorded_schedule(data, start, end, core, pid):
    decoder = Events()
    rows = []
    for packet in pa_records(data, start, end, track_ptm=False):
        if packet['kind'] == 'gap':
            decoder.loss()
        elif packet['kind'] == 'bookmark':
            for event in decoder.feed(packet):
                if event['kind'] == 'scheduled' and event['core'] == core and event['pid'] == pid:
                    rows.append((event['start_ticks'], event['stop_ticks'], pid, event['tid']))
    return sorted(rows)


class ScheduledCalls:
    """Assign trace ranges only when two time anchors fall in one run span."""

    def __init__(self, calls, schedule):
        self.calls = calls
        self.schedule = schedule
        self.starts = [row[0] for row in schedule]
        self.anchor = None
        self.pending = []

    def identify(self, start, end):
        if start is not None and start <= end:
            index = bisect_right(self.starts, start) - 1
            if index >= 0:
                _, stop, pid, tid = self.schedule[index]
                if end <= stop:
                    return pid, tid
        return None

    def flush(self, thread):
        if self.pending:
            self.calls.set_thread(self.pending[0][1][0], thread)
            for kind, values in self.pending:
                if kind == 'range':
                    self.calls.elements['attributed_ranges' if thread else 'unattributed_ranges'] += 1
                self.calls.feed(kind, values)
            self.pending.clear()

    def feed(self, kind, values):
        self.pending.append((kind, values))
        if kind == 'timestamp' and values[1] is not None:
            end = values[1]
            thread = self.identify(self.anchor, end)
            self.flush(thread)
            self.anchor = end
        elif len(self.pending) >= MAX_PENDING_ELEMENTS:
            self.flush(None)


@dataclass
class PausedCalls:
    span: int
    segment: int
    core: int
    offset: int
    context: int
    stack: list
    pending: tuple
    cycle: int
    generation: int
    unmapped: bool
    interrupted_pc: int
    fibers: Optional[Fibers] = None
    pending_pa: Optional[PaEndpoint] = None
    suspended_handler: Optional[ScheduledInterruption] = None
    last_range_offset: Optional[int] = None
    stream_index: int = 0
    veneer_syscall: Optional[ScheduledInterruption] = None
    stock_veneer_call: Optional[int] = None


def syscall_veneer_returns(image_args, address):
    """Identify the two return instructions of a captured Thumb/ARM syscall veneer."""
    def read(start, length):
        images = iter(image_args)
        for path, base, offset, size in zip(images, images, images, images):
            delta = start - int(base)
            if 0 <= delta <= int(size) - length:
                with open(path, 'rb') as image:
                    image.seek(int(offset) + delta)
                    return image.read(length)
        return b''

    veneer = read(address, 8)
    if len(veneer) != 8:
        return None
    push, first, second, pop = struct.unpack('<4H', veneer)
    if (push, pop) != (0xb508, 0xbd08) or first & 0xf800 != 0xf000 or second & 0xd001 != 0xc000:
        return None
    s, j1, j2 = first >> 10 & 1, second >> 13 & 1, second >> 11 & 1
    i1, i2 = ~(j1 ^ s) & 1, ~(j2 ^ s) & 1
    delta = s << 24 | i1 << 23 | i2 << 22 | (first & 0x3ff) << 12 | (second & 0x7fe) << 1
    delta -= (1 << 25) if s else 0
    target = ((address + 6) & ~3) + delta
    stub = read(target, 12)
    if len(stub) != 12:
        return None
    movw, svc, ret = struct.unpack('<3I', stub)
    if movw & 0xfff0f000 != 0xe300c000 or svc != 0xef000000 or ret != 0xe12fff1e:
        return None
    return target + 8, address + 6


class ArchivedCalls:
    """Keep suspended stacks across scheduled spans in the same PFT stream."""

    def __init__(self, document, calls, *, bounded, fiber_code=None, ordinary_fibers=True, ult_entries=None):
        self.calls = calls
        self.paused = {}
        self.stream_index = 0
        self.spans = defaultdict(list)
        self.starts = {}
        self.blocking_syscalls = {}
        self.resuming_syscall = None
        self.span = None
        self.prefix = False
        self.has_range = False
        self.fiber_code = fiber_code
        self.ult_entries = ult_entries
        self.fiber_spans = defaultdict(list)
        self.parked_fibers = defaultdict(dict)
        self.migrating_fibers = False
        targets = document.find(0x01203000, document.find(CPU))
        if bounded or targets is None:
            return
        capture = document.find(0x01203001, targets)
        if capture is None:
            return
        base, _, _, _ = document.fields(capture, 0x81203002, '<QQII')
        fiber_runs = defaultdict(set)
        syscalls = defaultdict(list)
        context_kinds = set()
        if fiber_code is not None and ordinary_fibers:
            context_kinds.add('fiber')
        if ult_entries is not None:
            context_kinds.add('ult')
        for row in document.cpu_events():
            if row['kind'] == 'scheduled':
                self.spans[row['pid'], row['tid']].append(
                    (base + row['start_ticks'], base + row['stop_ticks'], row['core']))
            elif (row['kind'] == 'syscall' and row['tid'] is not None
                  and (calls.recover_active_cycles or calls.infer_clock)):
                start, stop = base + row['start_ticks'], base + row['stop_ticks']
                if calls.recover_active_cycles:
                    syscalls[row['pid'], row['tid']].append(ScheduledInterruption(
                        start, stop, row['entry_core'], row['exit_core']))
                if calls.infer_clock and row['nid'] == SET_ARM_CLOCK_NID:
                    hz = row['arguments'][0] * 1_000_000
                    if row['return_value'] != 0 or hz not in CPU_CYCLE_QUARTER_PA_TICKS:
                        hz = None
                    calls.clock_requests.append(ClockRequest(row['pid'], start, stop, hz))
            elif row['kind'] in context_kinds and row['tid'] is not None:
                fiber_runs[row['pid'], row['kind'], row['object_id']].add(
                    (base + row['start_ticks'], base + row['stop_ticks'], row['tid'],
                     row['start_incident'], row['stop_incident']))
            elif (calls.clock_markers is not None and row['kind'] == 'user_marker'
                  and row['tid'] is not None and row['name'].startswith((THREAD_CLOCK_PREFIX, PROCESS_CLOCK_PREFIX))
                  and row['start_ticks'] < row['stop_ticks']):
                rate = CPU_CLOCK_MARKERS.get(row['name'])
                owner = None if row['name'].startswith(PROCESS_CLOCK_PREFIX) else row['tid']
                calls.clock_markers[row['pid'], owner].append(
                    (base + row['start_ticks'], base + row['stop_ticks'], rate))
                calls.elements['cpu_clock_markers'] += 1
        if calls.clock_requests:
            calls.clock_requests.sort(key=lambda req: (req.start, req.stop))
            capture_end = max((stop for spans in self.spans.values() for _, stop, _ in spans), default=base)
            previous_stop = base
            for i, request in enumerate(calls.clock_requests):
                end = calls.clock_requests[i + 1].start if i + 1 < len(calls.clock_requests) else capture_end
                if request.hz is not None and previous_stop <= request.start <= request.stop < end:
                    calls.clock_request_intervals[request.pid].append((request.stop, end, request.hz))
                previous_stop = max(previous_stop, request.stop)
        for thread, spans in self.spans.items():
            spans.sort()
            self.starts[thread] = [start for start, _, _ in spans]
            for record in syscalls.get(thread, ()):
                index = bisect_right(self.starts[thread], record.start) - 1
                resume = bisect_right(self.starts[thread], record.stop) - 1
                if index < 0 or resume <= index:
                    continue
                _, out, old_core = spans[index]
                _, end, new_core = spans[resume]
                if (record.start <= out and record.stop <= end
                        and (old_core, new_core) == (record.entry_core, record.exit_core)
                        and all(spans[i][1] < spans[i + 1][0] for i in range(index, resume))):
                    key = thread, index
                    self.blocking_syscalls[key] = None if key in self.blocking_syscalls else record
        for (pid, kind, object_id), runs in fiber_runs.items():
            self.migrating_fibers |= len({run[2] for run in runs}) > 1
            for ordinal, (start, stop, tid, enter, leave) in enumerate(sorted(runs)):
                self.fiber_spans[pid, tid].append(FiberRun(start, stop, object_id, ordinal, kind, enter, leave))

    def restore(self, thread, saved):
        calls = self.calls
        self.stream_index = saved.stream_index
        calls.thread, calls.segment, calls.core = thread, saved.segment, saved.core
        calls.last_offset, calls.context = saved.offset, saved.context
        calls.stack, calls.pending = saved.stack, saved.pending
        calls.pending_pa = saved.pending_pa
        calls.cycle, calls.timing_generation = saved.cycle, saved.generation
        calls.unmapped = saved.unmapped
        calls.interrupted_pc = saved.interrupted_pc
        calls.suspended_handler = saved.suspended_handler
        calls.last_range_offset = saved.last_range_offset
        calls.fibers = saved.fibers

    def schedule_span(self, thread, info):
        begin, arm = info['timebase_words']
        span_index = bisect_right(self.starts.get(thread, ()), begin) - 1
        if span_index >= 0:
            start, stop, owner = self.spans[thread][span_index]
            if start <= begin <= arm <= stop and owner == info['source']:
                return span_index, start, stop
        return None

    def start(self, index, info):
        calls = self.calls
        thread = (info['pid'], info['tid']) if info['tid'] is not None else None
        config = info.get('configuration_words')
        self.stream_index = config[5] if config is not None else 0
        core = info['source']
        begin, arm = info['timebase_words']
        span = self.schedule_span(thread, info)
        # A slice inside the run can have independently owned clock bounds.
        # Joining the stack requires that the saved slice start at schedule-in.
        self.span = span[0] if span is not None and begin == span[1] else None
        previous = self.paused.pop((self.stream_index, thread), None)
        self.prefix = previous is not None and self.span == previous.span + 1
        self.resuming_syscall = None
        self.resuming_stock_veneer = None
        if previous is not None:
            self.restore(thread, previous)
            if self.prefix:
                calls.elements['resumed_scheduled_spans'] += 1
                if previous.core != core:
                    calls.elements['resumed_core_migrations'] += 1
                # We can verify call/return addresses across a resume. The
                # clipped prefix and suffix do not establish a cycle delta.
                calls.timing_generation += 1
                record = previous.veneer_syscall
                if (record is not None and span[1] <= record.stop <= span[2]
                        and (record.entry_core, record.exit_core) == (previous.core, core)):
                    self.resuming_syscall = record
                    self.resuming_stock_veneer = previous.stock_veneer_call
            else:
                calls.boundary(calls.last_offset, 'unobserved_thread_span', 0)
        else:
            calls.stack, calls.pending, calls.context = [], None, None
            calls.pending_pa = None
            calls.cycle, calls.timing_generation = 0, 0
            calls.unmapped = False
            calls.interrupted_pc = None
            calls.suspended_handler = None
            calls.fibers = None
        calls.thread, calls.segment, calls.core = thread, index, core
        if self.span is not None and calls.fibers is None and self.fiber_spans.get(thread):
            spans = self.fiber_spans[thread]
            calls.fibers = Fibers(self.fiber_code, spans, thread, self.parked_fibers[self.stream_index],
                                 self.ult_entries)
            calls.fibers.known = not any(run.start <= arm < run.stop for run in spans)
        calls.last_offset = 0
        calls.last_range_offset = None
        self.has_range = False

    def veneer_candidate(self, values, image_args):
        calls = self.calls
        if (self.has_range or self.resuming_syscall is None or calls.fibers is not None
                or not calls.stack or not calls.unmapped or calls.interrupted_pc is None or calls.pending is not None):
            return None
        returns = syscall_veneer_returns(image_args, calls.interrupted_pc)
        if returns is None:
            return None
        arm, thumb = returns
        return thumb if values[1:7] == [arm, arm + 4, 1, ARM_RETURN, 1, 4] else None

    def resume_veneer(self, arm, following, thumb_pc):
        if len(following) != 2 or any(kind != 'range' for kind, _ in following):
            return False
        (_, thumb), (_, caller) = following
        calls = self.calls
        clock = calls.cycle_index
        target = calls.stack[-1].return_pc
        if (clock is None or thumb[1:7] != [thumb_pc, thumb_pc + 2, 1, ARM_RETURN, 1, 2]
                or caller[1] != target or sum(entry.return_pc == target for entry in calls.stack) != 1):
            return False
        # Only the original I-sync may precede the observed return suffix.
        gap_count = bisect_right(clock.gaps, caller[0])
        if ((gap_count and (gap_count != 1 or clock.gaps[0] != 0 or 0 not in clock.restarts))
                or bisect_right(clock.exceptions, caller[0])):
            return False
        if (not clock.confirm_branch(arm[0], thumb[0], thumb_pc)
                or not clock.confirm_branch(thumb[0], caller[0], target)):
            return False
        bounds = clock.clock_bounds(arm[0], caller[0], fallback=calls.schedule_bounds)
        if (bounds is None or not calls.cycle_scope(*bounds, calls.thread)
                or self.resuming_syscall.stop > bounds[1]):
            return False

        # The two native returns prove the existing call's continuation.
        # The unmapped handler still leaves the active fragments unknown.
        calls.unmapped = False
        calls.interrupted_pc = None
        calls.suspended_handler = None
        for entry in calls.stack:
            entry.active_start = entry.active_prefix = None
        self.has_range, self.prefix = True, False
        calls.feed('range', arm, follow_control=False)
        calls.feed('range', thumb, follow_control=False)
        calls.elements['matched_syscall_veneer_resumes'] += 1
        if calls.stock_callgraph is not None and calls.stack[-1].call_id == self.resuming_stock_veneer:
            record = self.resuming_syscall
            calls.stock_callgraph.mark_veneer_resume(self.resuming_stock_veneer,
                                                     (record.start, record.stop, record.entry_core, record.exit_core))
        calls.returned(caller[0], target, thumb[0], calls.cycle, calls.timing_generation,
                       observed_resume=True, verified_veneer=True)
        calls.feed('range', caller)
        return True

    def feed(self, kind, values):
        if kind == 'range':
            self.has_range = True
            self.prefix = False
        if kind == 'boundary':
            _, code, reason, *_ = values
            if code == TRACE_EOT:
                return
            # A decoder reset at the start of a new saved slice is distinct
            # from an overflow or a decoder loss after instructions began.
            if self.prefix and ((code == TRACE_NO_SYNC and reason in (0, 1))
                                or (code == TRACE_ON and reason == 0)):
                return
            self.prefix = False
        self.calls.feed(kind, values)

    def snapshot(self):
        calls = self.calls
        veneer_syscall = None
        stock_veneer_call = None
        record = self.blocking_syscalls.get((calls.thread, self.span))
        clock = calls.cycle_index
        if record is not None and calls.unmapped and calls.interrupted_pc is not None and clock and clock.handler_entry:
            offset, exception = clock.handler_entry
            if (exception in INTERRUPT_EXCEPTIONS
                    and bisect_left(clock.gaps, offset) == bisect_right(clock.gaps, calls.last_offset)
                    and clock.handler_continues(offset, None, calls.interrupted_pc)):
                veneer_syscall = record
                if calls.stock_callgraph is not None and calls.stack:
                    wait = calls.stack[-1]
                    begin = wait.trace_offset
                    exceptions = clock.exceptions[bisect_left(clock.exceptions, begin):
                                                  bisect_right(clock.exceptions, calls.last_offset)]
                    if (wait.segment == calls.segment and begin < offset and not wait.syscalls and wait.interrupts == 1
                            and len(exceptions) == 1 and exceptions[0] == offset
                            and bisect_left(clock.gaps, begin) == bisect_right(clock.gaps, calls.last_offset)):
                        stock_veneer_call = wait.call_id
        return PausedCalls(self.span, calls.segment, calls.core, calls.last_offset,
                           calls.context, calls.stack, calls.pending, calls.cycle, calls.timing_generation,
                           calls.unmapped, calls.interrupted_pc, calls.fibers, calls.pending_pa,
                           calls.suspended_handler, calls.last_range_offset, self.stream_index, veneer_syscall,
                           stock_veneer_call)

    def interruption(self, span, *, allow_syscall=True):
        calls = self.calls
        record = self.blocking_syscalls.get((calls.thread, span)) if allow_syscall else None
        if record is not None:
            return record
        clock = calls.cycle_index
        if clock is None or clock.handler_entry is None:
            return None
        _, exception = clock.handler_entry
        spans = self.spans[calls.thread]
        if exception in INTERRUPT_EXCEPTIONS and span + 1 < len(spans):
            _, out, old_core = spans[span]
            resumed, _, new_core = spans[span + 1]
            if out < resumed:
                return ScheduledInterruption(out, resumed, old_core, new_core, interrupt=True)
        return None

    def end(self, info=None):
        calls = self.calls
        if info is not None and info['segment_flag']:
            # PSP2Razor resets the stack after decoding a flagged slice.
            calls.boundary(calls.last_offset, 'archived_trace_discontinuity', 0)
            return
        held = calls.fibers is not None and (calls.fibers.suspended_thread is not None
                                            or calls.fibers.active_run is not None)
        if self.span is None and info is not None and self.has_range and calls.stack and calls.recover_active_cycles:
            # A call observed after a clipped slice start can still have an
            # intact prefix up to its outgoing interrupt.
            span = self.schedule_span(calls.thread, info)
            if span is not None and (record := self.interruption(span[0], allow_syscall=False)) is not None:
                calls.suspend_in_handler(record)
                if calls.suspended_handler is record:
                    self.span = span[0]
        if (self.span is not None and (self.has_range or calls.waiting_in_handler())
                and (calls.stack or calls.pending is not None or held)):
            if calls.suspended_handler is None and (record := self.interruption(self.span)) is not None:
                calls.suspend_in_handler(record)
            self.paused[self.stream_index, calls.thread] = self.snapshot()
        else:
            calls.boundary(calls.last_offset, 'archived_segment_end', 0)

    def finish(self, reason='end_of_thread_trace'):
        for (_, thread), saved in self.paused.items():
            self.restore(thread, saved)
            self.calls.boundary(saved.offset, reason, 0)
        self.paused.clear()
        calls = self.calls
        calls.fibers = None
        fiber_reason = 'end_of_fiber_trace' if reason == 'end_of_thread_trace' else reason
        for parked in self.parked_fibers.values():
            for saved in parked.values():
                calls.thread, calls.segment, calls.core = saved.thread, saved.segment, saved.core
                calls.discard_entries(saved.stack, saved.offset, fiber_reason, saved.run)
        self.parked_fibers.clear()


def packet_elements(command, chunks=None, prefix_bytes=0):
    """Feed OpenCSD while draining its output, including large saved segments."""
    failures = []
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=False,
                          stdin=subprocess.PIPE if chunks is not None else None) as process:
        if chunks is not None:
            def write_input():
                try:
                    with process.stdin:
                        for chunk in chunks:
                            process.stdin.write(chunk)
                except (OSError, ValueError) as error:
                    failures.append(error)

            writer = Thread(target=write_input)
            writer.start()
        try:
            for line in process.stdout:
                kind, *fields = line.decode('ascii').split()
                values = list(map(int, fields))
                values[0] = max(0, values[0] - prefix_bytes)
                yield kind, values
        except BaseException:
            process.terminate()
            raise
        finally:
            if chunks is not None:
                writer.join()
        if process.wait():
            raise ValueError('OpenCSD did not process the full PTM input')
        if failures:
            raise failures[0]


def decode_packets(command, feed, chunks=None, prefix_bytes=0):
    """Feed packet records until EOF or until the consumer has enough information."""
    with closing(packet_elements(command, chunks, prefix_bytes)) as packets:
        for kind, values in packets:
            if feed(kind, values) is False:
                break


def interleave_segments(streams):
    """Resume each decoder at its next start, transfer, or end on the PA clock."""
    queue = [(next(stream), order, stream) for order, stream in enumerate(streams)]
    heapify(queue)
    while queue:
        _, order, stream = heappop(queue)
        ready = next(stream, None)
        if ready is not None:
            heappush(queue, (ready, order, stream))


def archive_chunks(document, payload, size):
    # The archive clips at packet boundaries. Supply transport sync for the
    # decoder, which still waits for an actual instruction-sync packet.
    yield ASYNC
    yield from document.parts(document.member(payload, 0, size))


def stock_clock_command(decoder, core, control):
    return [str(decoder), '--stock-clock-index', '-', str(core + 1), str(control),
            str(VITA_ETMIDR), str(VITA_ETMCCER)]


def require_stock_clock_index(decoder):
    # Probe the optional packet mode with transport sync only. Older
    # bridges reject this argument layout before reading any PTM.
    probe = subprocess.run(stock_clock_command(decoder, 0, 0x10001000), input=ASYNC, capture_output=True)
    if probe.returncode == 2:
        raise ValueError(
            f'{decoder} lacks --stock-clock-index, which stock PA estimation and callgraph require. '
            'Rebuild with razor/build_ptm_decode.sh OPENCSD_CHECKOUT OUTPUT and pass OUTPUT to --decoder.'
        )
    if probe.returncode:
        diagnostic = probe.stderr.decode(errors='replace').strip()
        detail = f' ({diagnostic})' if diagnostic else ''
        raise ValueError(f'{decoder} failed the stock clock check with exit code {probe.returncode}{detail}')


def stock_pa_clocks(document, segments, decoder):
    ordered, shared_start = stock_slice_order(segments)
    clocks = {}
    rate = 4
    for index, info, payload in ordered:
        clock = StockPaSlice(info['timebase_words'][1], rate, shared_start)
        command = stock_clock_command(decoder, info['source'], info['configuration_words'][0])
        decode_packets(command, clock.feed, archive_chunks(document, payload, info['bytes']), len(ASYNC))
        rate = clock.quarter_rate
        clocks[index] = clock
    return clocks


def runtime_mappings(image_args, overrides):
    """Overlay exact loaded bytes while retaining the remaining ELF mappings."""
    fields = iter(image_args)
    maps = [(path, int(address), int(offset), int(size))
            for path, address, offset, size in zip(fields, fields, fields, fields)]
    saved = []
    for spec in overrides:
        filename, sep, address = spec.rpartition('=')
        if not sep:
            raise ValueError('--runtime-code requires FILE=ADDRESS')
        path, base = Path(filename), int(address, 0)
        size = path.stat().st_size
        stop = base + size
        if not size or not 0 <= base < stop <= 1 << 32:
            raise ValueError(f'{path}: invalid runtime executable extent')
        if any(base < address + length and address < stop for _, address, _, length in saved):
            raise ValueError('Runtime executable overrides overlap')
        residual = []
        for image, address, offset, length in maps:
            end = address + length
            if end <= base or address >= stop:
                residual.append((image, address, offset, length))
                continue
            if address < base:
                residual.append((image, address, offset, base - address))
            if stop < end:
                residual.append((image, stop, offset + stop - address, end - stop))
        maps = residual + [(str(path), base, 0, size)]
        saved.append((str(path), base, 0, size))
    return [str(value) for entry in maps for value in entry], [
        dict(path=path, source='runtime_code', regions=[(base, size, offset)]) for path, base, offset, size in saved
    ]


def decode(args, output):
    if getattr(args, 'stock_pa_estimate', False) or getattr(args, 'stock_callgraph', None) is not None:
        require_stock_clock_index(args.decoder.resolve())
    with ExitStack() as context:
        scratch = Path(context.enter_context(TemporaryDirectory(prefix='psp2-pft-')))
        if isinstance(output, Path):
            output = context.enter_context(output.open('x'))
        analyzer = decode_windows if getattr(args, 'module_map', None) is not None else decode_trace
        return analyzer(args, output, scratch)


def archived_segments(args, document):
    segments = [(index, info, payload) for index, (info, payload) in enumerate(document.pft())
                if (args.core is None or info['source'] == args.core)
                and (args.segment is None or index == args.segment)]
    if not segments:
        raise ValueError('No saved PFT segments match the requested core and segment')
    return sorted(segments, key=lambda row: (*row[1]['timebase_words'], row[0]))


class WindowOutput:
    def __init__(self, output, index, offset):
        self.output = output
        self.index = index
        self.offset = offset
        self.largest_call = offset

    def write(self, text):
        event = json.loads(text)
        if event['kind'] == 'pft_metadata':
            return
        event['map_window'] = self.index
        for key in ('call_id', 'parent_call_id'):
            if event.get(key) is not None:
                event[key] += self.offset
                self.largest_call = max(self.largest_call, event[key])
        self.output.write(json.dumps(event, separators=(',', ':')) + '\n')


def decode_windows(args, output, scratch):
    if args.elf or args.macho or args.recorded_code or args.runtime_code:
        raise ValueError('--module-map supplies the complete code map for each window')
    data = args.trace.read_bytes()
    if not data.startswith(b'rzrA'):
        raise ValueError('--module-map requires archived PFT RZR input')
    document = Document(data)
    pid, windows = read_map_windows(args.module_map, document)
    schedules = slice_schedule(document)
    segments = archived_segments(args, document)
    grouped = defaultdict(list)
    gaps = []
    elements = Counter()
    current_window = None
    for index, info, payload in segments:
        match, issue = window_for_slice(info, schedules, pid, windows)
        if issue is None:
            if match != current_window:
                grouped[match].append([])
            grouped[match][-1].append((index, info, payload))
        else:
            gaps.append(dict(info, segment=index, decoded_bytes=0, mapping_issue=issue))
            elements[f'mapping_{issue}'] += 1
            if issue == 'unmatched_process':
                continue
        # An unresolved saved fragment can belong to a running span. It
        # ends the previous decoder run even if a later slice maps again.
        current_window = match

    cores = sorted({info['source'] for _, info, _ in segments})
    if output is not None:
        # Time-varying symbols cannot be represented in the per-address
        # Occam schema. The separate metadata version prevents a silent merge.
        header = dict(kind='pft_metadata', version=2, format='rzr', capture_sha256=sha(data),
                      segments=[index for index, _, _ in segments], cores=cores,
                      map_windows=window_provenance(windows))
        if getattr(args, 'clock_markers', False):
            header['cpu_clock_source'] = 'pa_markers'
        elif getattr(args, 'infer_clock', False):
            header['cpu_clock_source'] = 'ptm_timestamp_estimate'
        output.write(json.dumps(header, separators=(',', ':')) + '\n')
        for row in gaps:
            event = dict(kind='mapping_gap', segment=row['segment'], pid=row['pid'], tid=row['tid'],
                         core=row['source'], timebase_words=row['timebase_words'], reason=row['mapping_issue'])
            output.write(json.dumps(event, separators=(',', ':')) + '\n')

    reports, analyzed = [], list(gaps)
    offset = 0
    for index, window in enumerate(windows):
        report = dict(index=index, start_pa_tick=window.start, stop_pa_tick=window.stop, runs=[])
        for run, selected in enumerate(grouped[index]):
            scope = scratch / f'window-{index}-run-{run}'
            scope.mkdir()
            stream = WindowOutput(output, index, offset) if output is not None else None
            decoded = decode_trace(args, stream, scope, mapped_archive=(document, selected, window.images))
            if stream is not None:
                offset = stream.largest_call
            analyzed.extend(dict(info, map_window=index) for info in decoded.pop('archived_segments'))
            elements.update(decoded['elements'])
            report['runs'].append(decoded)
        reports.append(report)
    analyzed.sort(key=lambda row: (*row['timebase_words'], row['segment']))
    return dict(core=args.core, pid=pid, cores=cores, elements=dict(elements),
                archived_segments=analyzed, map_windows=reports)


def decode_trace(args, output, scratch, *, mapped_archive=None):
    image_args, ranges, images = [], [], []
    symbols = {}
    config = {}
    anchors = ()
    schedule = None
    logical_contexts = args.fiber_contexts or args.ult_contexts
    clock_markers = getattr(args, 'clock_markers', False)
    infer_clock = getattr(args, 'infer_clock', False)
    elapsed_pa = getattr(args, 'elapsed_pa', False)
    write_stock_pa = getattr(args, 'stock_pa_estimate', False)
    stock_query = getattr(args, 'stock_callgraph', None)
    stock_range_effects = getattr(args, 'stock_callgraph_range_effects', False)
    stock_pa = write_stock_pa or stock_query is not None
    if stock_range_effects and stock_query is None:
        raise ValueError('Stock range effects require --stock-callgraph')
    if elapsed_pa and not (clock_markers or infer_clock):
        raise ValueError('Elapsed PA timing requires --clock-markers or --infer-clock')
    if mapped_archive is None:
        with args.trace.open('rb') as stream:
            archived = stream.read(4) == b'rzrA'
    else:
        archived = True
    if stock_pa and (not archived or mapped_archive is not None or args.core is not None
                     or args.segment is not None or args.max_bytes is not None or logical_contexts
                     or args.elf or args.macho or args.recorded_code or args.runtime_code
                     or args.etmcr is not None or args.etmidr != VITA_ETMIDR or args.etmccer != VITA_ETMCCER
                     or args.timestamp_encoding != 'gray' or not args.elapsed_cycles or output is None):
        raise ValueError('Stock PA timing and callgraph require an unfiltered RZR with archived code, '
                         '--elapsed-cycles, and --calls or --events')
    segments = []
    if archived:
        if mapped_archive is None:
            document = Document(args.trace.read_bytes())
            segments = archived_segments(args, document)
            modules = ((None, blob, image) for blob, image in document.cpu_executables())
        else:
            document, segments, modules = mapped_archive
        if not args.elf and not args.macho and not args.recorded_code:
            catalogs = []
            for index, (source, blob, module) in enumerate(modules):
                if mapped_archive is None:
                    catalogs.append(module)
                else:
                    for address, name, _ in mapped_image_symbols(module):
                        symbols.setdefault(address, (name, module['name']))
                if not module['regions']:
                    continue
                path = scratch / f'exem-{index}.bin'
                path.write_bytes(blob)
                images.append(dict(path=module['path'], source='embedded_exem', regions=module['regions']))
                if mapped_archive is not None:
                    images[-1]['module_id'] = module['id']
                    if source is not None:
                        images[-1].update(source='companion_exem', archive=str(source))
                for region in module['regions']:
                    address, size, offset = region['address'], region['bytes'], region['file_offset']
                    image_args.extend([str(path), str(address), str(offset), str(size)])
                    ranges.append((address, address + size))
            for index, address, name, _ in executable_symbol_owners(catalogs):
                symbols[address] = name, catalogs[index]['name']
            if not ranges and not args.runtime_code:
                raise ValueError('RZR contains no embedded executable code. Supply the exact image or 2WAR.')
    elif args.segment is not None or args.max_bytes is not None:
        raise ValueError('--segment and --max-bytes apply to native RZR input')
    elif logical_contexts:
        raise ValueError('Logical context reconstruction requires a native RZR with context scheduling records')
    elif clock_markers:
        raise ValueError('Clock markers require a native RZR with scheduling and user marker records')
    elif infer_clock:
        raise ValueError('Clock estimation requires a native RZR with scheduling records')
    elif args.core is None:
        raise ValueError('--core 0..3 is required for one deframed PTM stream')
    if args.recorded_code:
        path = args.recorded_code
        with path.open('rb') as trace, mmap.mmap(trace.fileno(), 0, access=mmap.ACCESS_READ) as data:
            start, end = raw_bounds(data)
            if not start:
                raise ValueError('--recorded-code requires a native 2WAR capture')
            footer = read_footer(data, end)
            if footer.get('pid') and not archived:
                if args.elapsed_cycles:
                    verify_ptm_source(data, start, end, args.core, args.trace)
                schedule = recorded_schedule(data, start, end, args.core, footer['pid'])
            if args.elf:
                anchors = [(region['address'], data[region['file_offset']:region['file_offset'] + region['bytes']])
                           for region in footer['code']]
        config = footer.get('ptm_config', {})
        if archived and footer.get('pid') and any(
                info['pid'] not in (None, footer['pid']) for _, info, _ in segments):
            raise ValueError('The original 2WAR capture and RZR segment process IDs disagree')
        if not args.elf and not args.macho:
            if not footer['code']:
                raise ValueError(f'No recorded code in {path}')
            for region in footer['code']:
                address, size, offset = region['address'], region['bytes'], region['file_offset']
                ranges.append((address, address + size))
                image_args.extend([str(path), str(address), str(offset), str(size)])
            images.append(dict(path=str(path), regions=footer['code']))
    for spec in args.elf or ():
        path, digest, regions, names = image_regions(spec, anchors)
        images.append(dict(path=str(path), sha256=digest, regions=regions))
        symbols.update(names)
        for address, size, offset in regions:
            image_args.extend([str(path), str(address), str(offset), str(size)])
            ranges.append((address, address + size))
    for spec in args.macho or ():
        path, data, regions, functions = macho_image(spec)
        images.append(dict(path=str(path), sha256=sha(data), regions=regions))
        symbols.update({address: (name, path.name) for address, name, _ in functions})
        for address, size, offset in regions:
            image_args.extend([str(path), str(address), str(offset), str(size)])
            ranges.append((address, address + size))
    if not ranges and not args.runtime_code:
        raise ValueError('Supply an ELF, Mach-O, or recorded executable code')
    ranges.sort()
    for left, right in zip(ranges, ranges[1:]):
        if left[1] > right[0]:
            first, last = right[0], min(left[1], right[1])
            raise ValueError(f'Executable regions overlap in the PTM address space at {first:#x}..{last:#x}. '
                             'Supply executable bytes for one unambiguous map of this stream.')
    if args.runtime_code:
        image_args, runtime = runtime_mappings(image_args, args.runtime_code)
        images.extend(runtime)
    fiber_code = find_fiber_code(image_args) if logical_contexts else None
    ult_entries = find_ult_entries(image_args) if args.ult_contexts else None
    etmcr = config.get('etmcr', 0x10001000) if args.etmcr is None else args.etmcr
    bridge = [str(args.decoder.resolve()), '-' if archived else str(args.trace), str((args.core or 0) + 1),
              str(etmcr), str(args.etmidr), str(args.etmccer)] + image_args
    collector = Calls(output, require_thread=schedule is not None, calls_only=args.calls is not None,
                      symbols=symbols, recover_active_cycles=args.elapsed_cycles,
                      clock_markers=clock_markers, infer_clock=infer_clock, elapsed_pa=elapsed_pa)
    collector.write_stock_pa = write_stock_pa
    archived_calls = ArchivedCalls(document, collector, bounded=args.max_bytes is not None,
                                   fiber_code=fiber_code, ordinary_fibers=args.fiber_contexts,
                                   ult_entries=ult_entries) if archived else None
    if stock_query is not None:
        collector.stock_callgraph = StockCallgraph(document, stock_query, scheduler_runs=archived_calls.spans,
                                                   range_effects=stock_range_effects)
    stock_clocks = stock_pa_clocks(document, segments, args.decoder.resolve()) if stock_pa else {}
    attributed = ScheduledCalls(collector, schedule) if schedule is not None else None
    export_timestamps = output is not None and args.calls is None
    cores = sorted({info['source'] for _, info, _ in segments}) if archived else [args.core]
    if args.calls is not None:
        header = dict(kind='pft_metadata', version=1, format='rzr' if archived else 'ptm', core=args.core)
        if archived:
            header['capture_sha256'] = sha(document.data)
            header['segments'] = [index for index, _, _ in segments]
            header['cores'] = cores
            if clock_markers:
                header['cpu_clock_source'] = 'pa_markers'
            elif infer_clock:
                header['cpu_clock_source'] = 'ptm_timestamp_estimate'
            if write_stock_pa:
                header['stock_pa_clock_model'] = 'gprof_timestamp_drift'
        output.write(json.dumps(header, separators=(',', ':')) + '\n')

    def feed(kind, values, clock_index):
        if kind == 'timestamp':
            index, _, cycles = values
            ticks = None if clock_index is None else clock_index.stamp_at(index)
            values = (index, ticks, cycles, clock_index is not None and clock_index.rate_change_at(index))
        if attributed is not None:
            attributed.feed(kind, values)
        elif archived_calls is not None:
            archived_calls.feed(kind, values)
        else:
            collector.feed(kind, values)

    def read_cycle_index(command, chunks=None, prefix=0, archived_sync=None, *, timestamps_only=False):
        bits = 64 if args.etmccer & (1 << 29) else 48
        index = WaypointCycles(args.timestamp_encoding, archived_sync, bits)

        def feed_clock(kind, values):
            if kind in ('cycle_gap', 'cycle_restart', 'cycle_stamp'):
                index.feed(kind, values)

        consumer = feed_clock if timestamps_only else index.feed
        decode_packets([command[0], '--cycle-index', *command[1:6]], consumer, chunks, prefix)
        return index

    analyzed = []
    active_cores = set()
    active_threads = set()

    def archive_segment(index, info, payload):
        interleave = archived_calls.migrating_fibers
        if interleave:
            yield info['timebase_words'][0], 1
        archived_calls.start(index, info)
        size = min(info['bytes'], args.max_bytes) if args.max_bytes is not None else info['bytes']
        archived_bridge = bridge[:]
        archived_bridge[2] = str(info['source'] + 1)
        archived_bridge[3] = str(info['configuration_words'][0] if args.etmcr is None else args.etmcr)
        scheduled = archived_calls.span is not None
        if scheduled:
            start, stop, _ = archived_calls.spans[collector.thread][archived_calls.span]
        if interleave and scheduled:
            if collector.core in active_cores or collector.thread in active_threads:
                raise ValueError('Overlapping native PFT segments on the same core or thread')
            active_cores.add(collector.core)
            active_threads.add(collector.thread)
        schedule_bounds = (start, stop) if scheduled else None
        rate_scope = infer_clock or clock_markers and collector.clock_intervals()
        if (args.elapsed_cycles or rate_scope) and not scheduled:
            owner = archived_calls.schedule_span(collector.thread, info)
            if owner is not None:
                schedule_bounds = owner[1:]
        cycle_scope = (None if schedule_bounds is None else
                       lambda begin, end, _: schedule_bounds[0] <= begin <= end <= schedule_bounds[1])
        cycle_index = None
        seed = info['timebase_words'][1]
        if schedule_bounds is not None and (args.elapsed_cycles or collector.fibers is not None or rate_scope):
            cycle_index = read_cycle_index(archived_bridge, archive_chunks(document, payload, size), len(ASYNC), seed)
        clock_index = cycle_index
        if export_timestamps and clock_index is None:
            clock_index = read_cycle_index(archived_bridge, archive_chunks(document, payload, size), len(ASYNC), seed,
                                           timestamps_only=True)
        collector.cycle_scope, collector.cycle_index = cycle_scope, cycle_index
        collector.schedule_bounds = schedule_bounds
        collector.stock_pa_clock = stock_clocks.get(index)
        if collector.stock_callgraph is not None and scheduled:
            collector.stock_callgraph.observe_run(collector.thread, (start, stop, collector.core))

        def pause(ready):
            snapshot = archived_calls.snapshot()
            thread = collector.thread
            prefix, has_range = archived_calls.prefix, archived_calls.has_range
            yield ready
            archived_calls.restore(thread, snapshot)
            archived_calls.span = snapshot.span
            archived_calls.prefix, archived_calls.has_range = prefix, has_range
            collector.cycle_scope, collector.cycle_index = cycle_scope, cycle_index
            collector.schedule_bounds = schedule_bounds

        with closing(packet_elements(archived_bridge, archive_chunks(document, payload, size),
                                     len(ASYNC))) as packets:
            for kind, values in packets:
                if (not interleave and kind == 'range'
                        and (veneer := archived_calls.veneer_candidate(values, image_args)) is not None):
                    following = list(islice(packets, 2))
                    if not archived_calls.resume_veneer(values, following, veneer):
                        feed(kind, values, clock_index)
                        for next_kind, next_values in following:
                            feed(next_kind, next_values, clock_index)
                    continue
                feed(kind, values, clock_index)
                if (interleave and kind == 'range' and cycle_index is not None
                        and collector.fibers is not None and collector.pending):
                    operation, _, at, site, *_ = collector.pending
                    if operation == BRANCH_LINK and site == collector.fibers.code + TRANSFER:
                        # The next decoded range confirms the transfer target.
                        # Keep the pending edge until other cores reach this clock.
                        target = cycle_index.branch_target(at)
                        window = collector.fiber_window(at, allow_idle=True)
                        if target is not None and window is not None:
                            when = collector.fibers.transfer_time(target, window)
                            yield from pause((when, 2))
        if interleave and scheduled:
            yield from pause((stop, 0))
            active_cores.remove(collector.core)
            active_threads.remove(collector.thread)
        archived_calls.end(info)
        analyzed.append(dict(info, segment=index, decoded_bytes=size))

    if archived:
        if archived_calls.migrating_fibers:
            with ExitStack() as held:
                streams = [held.enter_context(closing(archive_segment(*segment))) for segment in segments]
                interleave_segments(streams)
            analyzed.sort(key=lambda info: (*info['timebase_words'], info['segment']))
        else:
            for segment in segments:
                for _ in archive_segment(*segment):
                    pass
        archived_calls.finish('map_window_end' if mapped_archive is not None else 'end_of_thread_trace')
    else:
        clock_index = None
        if args.elapsed_cycles:
            if attributed is None:
                raise ValueError('Elapsed-cycle recovery on a raw PTM stream requires scheduling from --recorded-code')
            collector.cycle_scope = lambda begin, end, thread: attributed.identify(begin, end) == thread
            clock_index = collector.cycle_index = read_cycle_index(bridge)
        elif export_timestamps or attributed is not None:
            clock_index = read_cycle_index(bridge, timestamps_only=True)
        decode_packets(bridge, lambda kind, values: feed(kind, values, clock_index))
        if attributed is not None:
            attributed.flush(None)
        collector.boundary(collector.last_offset, 'end_of_input', 0)
    stock_report = {} if collector.stock_callgraph is None else dict(stock_callgraph=collector.stock_callgraph.report())
    return dict(core=args.core, cores=cores, images=images, etmcr=etmcr, recorded_ptm_config=config,
                timestamp_encoding=args.timestamp_encoding,
                scheduled_intervals=None if schedule is None else len(schedule),
                archived_segments=analyzed,
                elements=dict(collector.elements),
                unavailable_addresses={hex(address): count for address, count in
                                       collector.unavailable_addresses.most_common(32)},
                symbols={hex(address): dict(symbol=symbols[address][0], module=symbols[address][1])
                         for address in sorted(collector.calls) if address in symbols},
                functions={hex(address): dict(stats) for address, stats in sorted(collector.calls.items())},
                threads=[dict(pid=pid, tid=tid, functions={hex(address): dict(stats)
                                   for address, stats in sorted(functions.items())})
                         for (pid, tid), functions in sorted(collector.thread_calls.items())],
                **stock_report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace', type=Path, help='one deframed .ptm stream or a native CPU .rzr document')
    parser.add_argument('--decoder', type=Path, required=True, help='path to compiled ptm_decode')
    parser.add_argument('--core', type=int, choices=range(4), metavar='0..3',
                        help='select one core or decode all saved cores in an RZR')
    parser.add_argument('--elf', action='append', metavar='ELF[=TEXT_BASE]',
                        help='exact profiled image, repeat for every executable mapping used by this stream')
    parser.add_argument('--macho', action='append', metavar='MACH_O[=TEXT_BASE]',
                        help='exact ARM Mach-O image, with its runtime text address when relocated')
    parser.add_argument('--recorded-code', type=Path,
                        help='original 2WAR capture supplying saved bytes or load-address anchors for --elf')
    parser.add_argument('--runtime-code', action='append', default=[], metavar='FILE=ADDRESS',
                        help='exact bytes read at runtime, overriding the mapped file at ADDRESS')
    parser.add_argument('--module-map', type=Path, metavar='MAP.JSON',
                        help='select witnessed code mapping windows for archived scheduler slices')
    parser.add_argument('--segment', type=int, help='decode one native RZR PFT segment by its archived index')
    parser.add_argument('--max-bytes', type=int, help='limit the decoded prefix of each selected native RZR segment')
    parser.add_argument('--elapsed-cycles', action='store_true',
                        help='verify return branches and recover elapsed cycles in a recorded thread run')
    parser.add_argument('--fiber-contexts', action='store_true',
                        help='track separate call stacks using RZR fiber runs and the loaded SceFiber code')
    parser.add_argument('--ult-contexts', action='store_true',
                        help='track separate ULT stacks using RZR ULT runs and the loaded SceFiber and SceUlt code')
    clock = parser.add_mutually_exclusive_group()
    clock.add_argument('--clock-markers', action='store_true',
                       help='use native pft-clock:<Hz> or pft-clock-process:<Hz> markers for stable clock intervals')
    clock.add_argument('--infer-clock', action='store_true',
                       help='estimate 333 or 444 MHz from agreeing PTM timestamp intervals within a native thread run')
    parser.add_argument('--elapsed-pa', action='store_true',
                        help='report exact or bounded elapsed PA ticks with --clock-markers or --infer-clock')
    parser.add_argument('--stock-pa-estimate', action='store_true',
                        help='add stock Razor inclusive PA estimates for clean calls and proven single exceptions')
    parser.add_argument('--stock-callgraph', metavar='NAME_OR_ADDRESS',
                        help='report supported frames of a selected function using stock Razor named-function ownership')
    parser.add_argument('--stock-callgraph-range-effects', action='store_true', help=argparse.SUPPRESS)
    output = parser.add_mutually_exclusive_group()
    output.add_argument('--events', type=Path, help='new JSONL file for ranges, calls and returns')
    output.add_argument('--calls', type=Path, help='new JSONL file for the invocation and return history')
    parser.add_argument('--etmcr', type=lambda text: int(text, 0),
                        help='override the recorded PTM control value or the default 0x10001000')
    parser.add_argument('--etmidr', type=lambda text: int(text, 0), default=VITA_ETMIDR)
    parser.add_argument('--etmccer', type=lambda text: int(text, 0), default=VITA_ETMCCER)
    parser.add_argument('--timestamp-encoding', choices=('gray', 'binary'), default='gray')
    args = parser.parse_args()
    if args.elapsed_pa and not (args.clock_markers or args.infer_clock):
        parser.error('--elapsed-pa requires --clock-markers or --infer-clock')
    if args.max_bytes is not None and args.max_bytes <= 0:
        parser.error('--max-bytes must be positive')
    if args.max_bytes is not None and (args.fiber_contexts or args.ult_contexts or args.clock_markers or args.infer_clock):
        parser.error('Logical contexts and clock attribution require complete RZR segments')
    summary = decode(args, args.events or args.calls)
    print(json.dumps(summary, indent=2))
    if not summary['elements'].get('range'):
        if args.module_map is not None:
            raise ValueError('No mapped scheduler slice resolved instruction ranges. See the mapping report.')
        raise ValueError('No instruction ranges resolved. Check synchronization bytes and the executable map.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'pft: {error}')
