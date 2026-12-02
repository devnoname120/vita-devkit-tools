#!/usr/bin/env python3
"""Save a native Occam CPU document from a Function Sampling or PFT capture."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from contextlib import ExitStack
from dataclasses import dataclass, replace
import hashlib
import mmap
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import time
from typing import Optional

from cpu_archive import (ARM_TRACE_FIELDS, CODE_ARM, CODE_DATA, CODE_THUMB, arm_configuration,
                         arm_trace_configuration, pack_screenshots, read_footer, read_screenshots)
from cpu_trace import (Events, KERNEL_PID, UINT32, UNKNOWN_THREAD_INCIDENT, pa_records, raw_bounds,
                       unfinished_scheduler_runs)
from macho import macho_executable
from pc_samples import capture_samples
from pft import (ASYNC, VITA_ETMIDR, VITA_ETMCCER, VITA_IMPORT_SECTIONS, decode_packets, executable_symbols,
                 image_instruction_ranges, load_image, timestamp_ticks)
from rzr import BLOCK_SIZE, CPU, CPU_CAPTURE_INFO, CPU_RECORD, CPU_SCREENSHOTS, FILE, FILETIME_EPOCH
from rzr import CPU_FRAME_COUNT, CPU_FRAME_HEADER, CPU_FRAME_LIST, CPU_FRAME_STREAM, CPU_FRAME_TICKS
from rzr import PC_SAMPLE_HEADER, PC_SAMPLE_HITS, PC_SAMPLE_PAIR, PFT_HEADER, PFT_SEGMENT
from rzr import SYSCALL_BAR, USER_MARKER, DataStore, chunk, document_header
from runtime_maps import load_capture_maps


PSP2_EXECUTABLE_CLASS = bytes.fromhex('7c7d4f9a9415864b898b2ceb8ab83e97')


@dataclass(frozen=True)
class PftEpoch:
    first_tick: Optional[int]
    streams: dict[int, bytearray]
    scheduler_epoch: Optional[int] = 0  # None when scheduling was recorded in the other PA buffer.
    ends_at_loss: bool = False
    clipped_start: bool = False


@dataclass(frozen=True)
class PftSlice:
    bookmark: int
    arm_ticks: int
    core: int
    data: bytes
    flush_after: bool = False
    scheduler_epoch: int = 0


def wide(value):
    data = value.encode('utf-16-le')
    return struct.pack('<I', len(data)) + data


def instruction_map(regions, ranges, default=CODE_THUMB):
    """Cover the saved code, using explicit instruction and data ranges where available."""
    result = []
    for base, data in sorted(regions):
        end = base + len(data)
        boundaries = defaultdict(list, {base: [], end: []})
        for start, stop, mode in ranges:
            start, stop = max(base, start), min(end, stop)
            if start < stop:
                boundaries[start].append((mode, 1))
                boundaries[stop].append((mode, -1))
        active = Counter()
        cursor = base
        for address, changes in sorted(boundaries.items()):
            if cursor < address:
                # Native data-in-code ranges take precedence over code labels.
                # Conflicting observed modes also cannot form an instruction index.
                mode = default if default == CODE_DATA and len(active) > 1 else max(active, default=default)
                if result and result[-1][1:] == (cursor, mode):
                    result[-1] = result[-1][0], address, mode
                else:
                    result.append((cursor, address, mode))
                cursor = address
            for mode, change in changes:
                active[mode] += change
                if not active[mode]:
                    del active[mode]
    return result


@dataclass(frozen=True)
class Executable:
    name: str
    path: str
    module_id: int
    modified: int
    regions: tuple
    symbols: tuple
    instruction_ranges: tuple = ()
    arm_import_stubs: frozenset = frozenset()
    runtime_text_bases: frozenset = frozenset()
    runtime_only: bool = False

    @classmethod
    def load(cls, spec, runtime_code=None, macho=False, expected_sha256=None):
        arm_import_stubs = set()
        if macho:
            path, data, mappings, symbols, instructions = macho_executable(spec)
            regions = tuple((address, data[offset:offset + size]) for address, size, offset in mappings)
        else:
            elf, delta, executable, section_relative = load_image(spec, expected_sha256=expected_sha256)
            path, data = elf.path, elf.data
            regions = tuple((segment.address + delta, elf.extent(segment.offset, segment.filesz, 'ELF text'))
                            for segment in executable)
            sections = list(elf.sections.values())
            symbols = []
            for address, name, size, kind, thumb, section in executable_symbols(
                    elf, delta, executable, section_relative):
                if kind != 2:
                    continue
                symbols.append((address, name, size))
                owner = sections[section - 1]
                slot = address - delta - owner.address
                if (size == 16 and not thumb and owner.name.startswith(VITA_IMPORT_SECTIONS)
                        and 0 <= slot <= owner.size - 16 and slot % 16 == 0):
                    arm_import_stubs.add(address)
            instructions = tuple(image_instruction_ranges(elf, delta, executable, section_relative))
        functions = {}
        for address, name, size in symbols:
            if size or macho:
                # Preserve Mach-O import labels that have no function body.
                functions.setdefault(address, (name, size))
        module_id, = struct.unpack('<Q', hashlib.sha256(data).digest()[:8])
        modified = FILETIME_EPOCH + path.stat().st_mtime_ns // 100
        image = cls(path.name, str(path.resolve()), module_id, modified, regions,
                    tuple((address, name, size) for address, (name, size) in sorted(functions.items())),
                    tuple(instructions), frozenset(arm_import_stubs))
        if runtime_code is not None:
            if len(regions) != 1:
                raise ValueError('--runtime-code requires one executable load segment in the ELF')
            image = image.with_runtime_code(0, runtime_code.read_bytes())
        return image

    def with_runtime_code(self, position, code):
        address, original = self.regions[position]
        if len(code) < len(original) or address + len(code) > 1 << 32:
            raise ValueError('--runtime-code must cover the executable load segment')
        regions = self.regions[:position] + ((address, code),) + self.regions[position + 1:]
        return replace(self, regions=regions, runtime_text_bases=self.runtime_text_bases | {address})

    def runtime_instruction_ranges(self):
        # VitaSDK labels the pre-load import metadata as data. The loader
        # may replace those same 12 bytes with executable ARM instructions.
        for start, stop, mode in self.instruction_ranges:
            if mode == CODE_DATA and stop - start == 12 and start in self.arm_import_stubs:
                for base, code in self.regions:
                    if base not in self.runtime_text_bases or not base <= start < stop <= base + len(code):
                        continue
                    first, middle, last = struct.unpack_from('<3I', code, start - base)
                    syscall_return = (middle, last) == (0xef000000, 0xe12fff1e)
                    import_jump = middle & 0xfff0f000 == 0xe340c000 and last == 0xe12fff1c
                    if first & 0xfff0f000 == 0xe300c000 and (syscall_return or import_jump):
                        mode = CODE_ARM
                    break
            yield start, stop, mode

    def encode(self, process, identifier):
        # EXEM4 is a typed, self-contained executable module. The embedded
        # code and function addresses use the captured executable load base.
        exe = (b'\1' + PSP2_EXECUTABLE_CLASS + struct.pack('<4sIQ', b'EXEM', 4, self.modified)
               + PSP2_EXECUTABLE_CLASS + struct.pack('<QIqI', self.module_id, 0, -2, 0x20)
               + wide(self.name) + wide(self.path) + wide(process) + bytes(2))
        # PSP2Razor 101A1320 uses these ranges to build its instruction index.
        default_isa = CODE_DATA if self.runtime_only else CODE_THUMB
        sections = [struct.pack('<BQII', 1, start, stop - start, mode)
                    for start, stop, mode in instruction_map(self.regions, self.runtime_instruction_ranges(),
                                                            default_isa)]
        code = [b'\1CODE' + struct.pack('<IIIQI', 1, 0, 1, address, len(data)) + data
                for address, data in self.regions]
        functions = []
        for address, name, size in self.symbols:
            label = name.encode('utf-8')
            functions.append(struct.pack('<I', len(label)) + label +
                             struct.pack('<QIqIIIB', address, size, -1, 0, 0, 1, 0))
        exe += (struct.pack('<I', len(sections)) + b''.join(sections)
                + struct.pack('<I', len(code)) + b''.join(code)
                + struct.pack('<II', 0, len(functions)) + b''.join(functions) + bytes(4))
        # A MODI record describes the recorded runtime mapping. LDMI links to
        # the serialized executable by its file-derived identifier.
        base = min(address for address, _ in self.regions)
        raw = (struct.pack('<4sIQ', b'MODI', 2, identifier) + wide(process)
               + wide(self.path) + wide(self.path) + struct.pack('<QI', base, len(self.regions))
               + b''.join(struct.pack('<IQIB', 0xffffffff, address, len(data), 1)
                          for address, data in self.regions) + bytes(22))
        loaded = struct.pack('<4sIQI', b'LDMI', 1, self.module_id, 0)
        return raw, loaded, exe


def include_runtime_maps(executables, regions, filetime):
    positions = {base: (i, j) for i, image in enumerate(executables)
                 for j, (base, _) in enumerate(image.regions)}
    for module, address, text in regions:
        if address in positions:
            index, slot = positions[address]
            image = executables[index]
            if address in image.runtime_text_bases and image.regions[slot][1] != text:
                raise ValueError(f'Conflicting runtime bytes for {module} at {address:#x}')
            executables[index] = image.with_runtime_code(slot, text)
        else:
            identity = hashlib.sha256(struct.pack('<I', address) + text).digest()
            module_id, = struct.unpack_from('<Q', identity)
            executables.append(Executable(module, module, module_id, filetime, ((address, text),),
                                          (), runtime_only=True))


def index_runtime_instructions(executables, saved, decoder, etmcr):
    """Assign ARM or Thumb modes to runtime-only code witnessed in the saved slices."""
    extents = sorted((base, base + len(text)) for image in executables if image.runtime_only
                     for base, text in image.regions)
    if not extents:
        return
    bases = [base for base, _ in extents]
    observed = defaultdict(set)

    def witness(kind, values):
        if kind != 'instruction-range':
            raise ValueError('The PTM helper did not return instruction ranges')
        _, start, stop, mode = values
        if mode not in (CODE_ARM, CODE_THUMB) or not start < stop <= 1 << 32:
            raise ValueError('Invalid PTM instruction range')
        index = max(0, bisect_right(bases, start) - 1)
        for position in range(index, len(extents)):
            base, end = extents[position]
            if base >= stop:
                break
            begin, finish = max(start, base), min(stop, end)
            if begin < finish:
                observed[base].add((begin, finish, mode))

    with TemporaryDirectory(prefix='rzr-code-') as directory:
        maps = []
        for image in executables:
            for base, text in image.regions:
                file = Path(directory) / f'text-{base:08x}.bin'
                with file.open('xb') as stream:
                    stream.write(text)
                maps.extend(map(str, (file, base, 0, len(text))))
        for slices in saved.values():
            for item in slices:
                command = [str(decoder), '--instruction-ranges', '-', str(item.core + 1), str(etmcr),
                           str(VITA_ETMIDR), str(VITA_ETMCCER), *maps]
                decode_packets(command, witness, (ASYNC, item.data), len(ASYNC))
    for index, image in enumerate(executables):
        if image.runtime_only:
            ranges = tuple(sorted(row for base, _ in image.regions for row in observed[base]))
            executables[index] = replace(image, instruction_ranges=ranges)


def executable_records(store, process, filetime, executables):
    ranges = sorted((address, address + len(data)) for image in executables for address, data in image.regions)
    if any(end > following for (_, end), (following, _) in zip(ranges, ranges[1:])):
        raise ValueError('Runtime executable images overlap')
    if len({image.module_id for image in executables}) != len(executables):
        raise ValueError('Repeated executable module identity')
    raw, loaded, images = zip(*(image.encode(process, 0xffffffff - index)
                                for index, image in enumerate(executables)))
    count = struct.pack('<I', len(executables))
    return (chunk(0x01206000, store.value(0x81206001, struct.pack('<QQ', 0, filetime)),
                  store.wide(0x81206002, executables[0].path))
            + chunk(0x01207000, store.value(0x83207001, count),
                    store.value(0x8120701a, count + b''.join(raw)),
                    store.value(0x8120701b, count + b''.join(loaded)),
                    *(store.value(0x81207019, image) for image in images)))


def separate_ptm_epochs(data):
    """Find primary PTM boundaries independently of the scheduler buffer's sequence."""
    start, end = raw_bounds(data)
    streams = defaultdict(bytearray)
    clipped = struct.unpack_from('<H', data, start)[0] != 0

    def finish(loss):
        lanes = {core: stream for core, stream in sorted(streams.items()) if len(stream) > 6}
        if lanes:
            yield PftEpoch(None, lanes, None, loss, clipped)
        streams.clear()

    for packet in pa_records(data, start, end):
        if packet['kind'] == 'ptm':
            streams[packet['core']].extend(packet['payload'])
        elif packet['kind'] in ('gap', 'ptm_gap'):
            yield from finish(packet['reason'] != 'partial_final_formatter_frame')
            clipped = True
    yield from finish(False)


def timeline(data, pid, full_trace=False, *, ult_names=None, event_data=None, sync_ticks=None,
             allow_missing_timebase=False):
    """Read the trace timebase and the selected process's schedulable threads."""
    event_trace = data if event_data is None else event_data
    start, end = raw_bounds(event_trace)
    events = Events(scheduler_affinity=True)
    first, last = None, None
    threads = defaultdict(lambda: defaultdict(list))
    contexts = defaultdict(lambda: defaultdict(list))
    names = {}
    epochs, streams = [], defaultdict(bytearray)
    epoch_first = None
    scheduler_epoch = 0
    latest_switches = {}
    last_switch_out = 0

    def finish_epoch(*, loss=False):
        retained = {core: stream for core, stream in sorted(streams.items()) if len(stream) > 6}
        if retained:
            epochs.append(PftEpoch(epoch_first, retained, scheduler_epoch, loss))
        streams.clear()

    def finish_running_threads():
        # PSP2Razor 1021A080 closes unfinished bars at the last paired
        # scheduler stop and writes Unknown for the stop incident.
        for event in unfinished_scheduler_runs(events, latest_switches, last_switch_out):
            threads[event['tid']][2].append(dict(event, scheduler_epoch=scheduler_epoch))

    for packet in pa_records(event_trace, start, end, track_ptm=full_trace and event_data is None):
        if packet['kind'] in ('gap', 'ptm_gap'):
            finish_epoch(loss=packet['reason'] != 'partial_final_formatter_frame')
            epoch_first = None
            if packet['kind'] == 'gap':
                if full_trace:
                    finish_running_threads()
                scheduler_epoch += 1
                events.loss()
                latest_switches.clear()
                last_switch_out = 0
        if packet['kind'] == 'ptm':
            streams[packet['core']].extend(packet['payload'])
        if packet['kind'] != 'bookmark' or packet['ticks'] is None:
            continue
        tick = packet['ticks']
        first = tick if first is None else min(first, tick)
        last = tick if last is None else max(last, tick)
        if full_trace:
            epoch_first = tick if epoch_first is None else min(epoch_first, tick)
        for event in events.feed(packet):
            if full_trace and event['kind'] == 'scheduled':
                last_switch_out = max(last_switch_out, event['stop_ticks'])
            if event.get('pid') == pid:
                if event['kind'] == 'scheduled':
                    threads[event['tid']][2].append(dict(event, scheduler_epoch=scheduler_epoch))
                elif full_trace and event['kind'] in ('schedule_in', 'schedule_out'):
                    key = pid, event['tid']
                    previous = latest_switches.get(key)
                    if previous is None or previous['ticks'] <= event['ticks']:
                        latest_switches[key] = event
                elif event['kind'] == 'syscall':
                    threads[event['tid']][3].append(event)
                elif event['kind'] == 'thread_priority':
                    threads[event['tid']][8].append(event)
                elif event['kind'] == 'user_trace_boundary' and sync_ticks is not None:
                    sync_ticks[scheduler_epoch].append(event['ticks'])
                elif event['kind'] in ('fiber_event', 'ult_event'):
                    address, name = event['object_id'], event.get('name')
                    if name:
                        names[address] = name
                    if event['kind'] == 'ult_event' and ult_names is not None:
                        if name:
                            ult_names[address] = name
                        else:
                            ult_names.setdefault(address, '')
                elif event['kind'] in ('fiber', 'ult') and event['tid'] == event['end_tid']:
                    contexts[event['object_id']][10].append(event)
                elif event['kind'] == 'marker' and event['scope'] == 'fiber':
                    contexts[event['fiber_id']][4].append(event)
                elif (event['kind'] == 'marker' and event['scope'] == 'thread'
                      and 'counter_deltas_u32' in event):
                    threads[event['tid']][4].append(event)
    if not allow_missing_timebase and (first is None or last == first):
        raise ValueError('Capture has no usable PA timebase')
    if full_trace:
        finish_running_threads()
    finish_epoch()
    if full_trace and event_data is not None:
        epochs = list(separate_ptm_epochs(data))
    return first, last, threads, epochs, {address: (names.get(address, ''), streams)
                                          for address, streams in contexts.items()}


def thread_event(stream, event, first):
    if stream == 2:
        # CPSP2SysTraceParser 10229420 translates the low byte of the PA stop
        # packet. 10216D20 archives that incident and the start affinity mask.
        reason = event.get('stop_reason', UNKNOWN_THREAD_INCIDENT) & 0xff
        incident = event.get('stop_incident', {2: 1, 4: 4}.get(reason, UNKNOWN_THREAD_INCIDENT))
        data = struct.pack('<QQHBBiI', event['start_ticks'] - first,
                           event['stop_ticks'] - first, event['core'], 0,
                           incident, event['priority'], event.get('affinity', 0))
        return 17, data
    if stream == 3:
        # PSP2Razor 10216BD0 stores both CPUs, r0 as the single return value
        # and four zero-extended argument registers.
        data = SYSCALL_BAR.pack(event['start_ticks'] - first, event['stop_ticks'] - first,
                                event['entry_core'], event['exit_core'], event['nid'],
                                event['return_registers'][0], *event['args'])
        return 2, data
    if stream == 4:
        counters = event.get('counter_deltas_u32', [])
        data = USER_MARKER.pack(event['start_ticks'] - first, event['stop_ticks'] - first,
                                event.get('cycle_delta_u32', 0), event['depth'], len(counters))
        data += bytes(event.get('counter_event_ids', [])) + struct.pack(f'<{len(counters)}I', *counters)
        data += event['name'].encode('utf-8') + b'\0'
        return (20, data + struct.pack('<I', event['color'])) if 'color' in event else (4, data)
    if stream == 10:
        data = struct.pack('<QQIIIBB', event['start_ticks'] - first, event['stop_ticks'] - first,
                           event['object_id'], event['pid'], event['tid'],
                           event['start_incident'], event['stop_incident'])
        return 6 if event['kind'] == 'fiber' else 22, data
    return 5, struct.pack('<QII', event['ticks'] - first, event['new_priority'], event['old_priority'])


def event_bars(store, streams, first):
    for stream, events in sorted(streams.items()):
        rows = []
        for event in sorted(events, key=lambda e: e.get('start_ticks', e.get('ticks', 0))):
            flags, data = thread_event(stream, event, first)
            rows.append(CPU_RECORD.pack(len(data), flags) + data)
        yield chunk(0x01203017, store.value(0x81203018, struct.pack('<II', stream, len(rows))),
                    store.value(0x81203019, b''.join(rows)))


def thread_records(store, threads, first, pft):
    for tid, streams in sorted(threads.items()):
        bars = list(event_bars(store, streams, first))
        bars.extend(pft.get(tid, ()))
        yield chunk(0x01203011, store.value(0x81203043, struct.pack('<4I', tid, 0, 0, 1)),
                    store.wide(0x8120301d, f'{tid:#x}'),
                    chunk(0x01203013, store.value(0x81203014, struct.pack('<I', len(bars))), *bars))


def sampling_bars(store, config, hits):
    if not hits:
        return ()
    return (chunk(0x01203022, store.value(PC_SAMPLE_HEADER, struct.pack(
        '<5I', config['etmcr'], config['mode'], config['timestamp_period'], config['counter_period'], len(hits))),
        store.value(PC_SAMPLE_HITS, b''.join(PC_SAMPLE_PAIR.pack(pc, n) for pc, n in sorted(hits.items())))),)


def pft_bars(store, config, segments, stream_index):
    # PSP2Razor 10222930 loads the stream index and 10222648 uses it
    # to select the owning PFT data set before adding thread slices.
    header = PFT_HEADER.pack(config['etmcr'], config['mode'], config['timestamp_period'],
                             config['counter_period'], len(segments), stream_index, 9)
    payload = bytearray()
    for item in segments:
        payload += PFT_SEGMENT.pack(item.bookmark, item.arm_ticks, item.core, item.flush_after, len(item.data))
        payload += item.data
    return chunk(0x01203028, store.value(0x81203029, header), store.value(0x81203030, payload))


def cpu_frames(store, duration, custom_sync):
    # Version 1 saves the frame type and a list of edges, not individual spans.
    boundaries = {3: (0, duration)} if duration is not None else {}
    if len(custom_sync) >= 2:
        boundaries[0] = custom_sync
    streams = []
    for kind, ticks in sorted(boundaries.items()):
        streams.append(chunk(CPU_FRAME_STREAM,
                             store.value(CPU_FRAME_HEADER, struct.pack('<II', kind << 16 | 1, len(ticks))),
                             store.value(CPU_FRAME_TICKS, struct.pack(f'<{len(ticks)}Q', *ticks))))
    return chunk(CPU_FRAME_LIST, store.value(CPU_FRAME_COUNT, struct.pack('<I', len(streams))), *streams)


def cpu_document(pid, process, first, duration, threads, config, executable, filetime, *,
                 hits=None, pft=None, contexts=None, ult_names=None, screenshots=None, custom_sync=(),
                 capture_info=None):
    store = DataStore()
    header = document_header(store, filetime)
    process_bars = sampling_bars(store, config, hits)
    context_bars = []
    ult_names = dict(ult_names or {})
    # PSP2Razor 10224A60 stores fiber and ULT runs in the process's
    # named context catalog. Stream 10 is invalid inside a thread group.
    for address, (name, streams) in sorted((contexts or {}).items()):
        bars = list(event_bars(store, streams, first))
        context_bars.append(chunk(0x01203015, store.value(0x81203016, struct.pack('<4I',
                                  address, 0, len(bars), 0)), store.wide(0x8120301e, name), *bars))
        if any(event['kind'] == 'ult' for event in streams.get(10, ())):
            ult_names.setdefault(address, name)
    # The general native object name table (PSP2Razor 10225050) can name
    # ULTs that never ran. Only typed context bars identify them as ULTs.
    ult_labels = [chunk(0x0120302a, store.value(0x8120302b, struct.pack('<I', address)),
                        store.wide(0x8120302c, name)) for address, name in sorted(ult_names.items())]
    pft = pft or {}
    retained_epochs = {item.scheduler_epoch for segments in pft.values() for item in segments}
    indices = {epoch: index for index, epoch in enumerate(sorted(retained_epochs))}
    thread_pft = {}
    for tid, segments in pft.items():
        groups = defaultdict(list)
        for item in segments:
            groups[indices[item.scheduler_epoch]].append(item)
        thread_pft[tid] = [pft_bars(store, config, items, index) for index, items in sorted(groups.items())]
    row = chunk(0x0120300d, store.value(0x8120300e, struct.pack('<4I', pid, 0, len(threads) + 1, 0)),
                store.wide(0x8120301c, process),
                chunk(0x0120300f, store.value(0x81203010, struct.pack('<I', len(context_bars) + 1)),
                      *context_bars, *ult_labels,
                      chunk(0x01203013, store.value(0x81203014, struct.pack('<I', len(process_bars))),
                            *process_bars)),
                *thread_records(store, threads, first, thread_pft))
    target = chunk(0x01203001, store.value(0x81203002, struct.pack('<QQII', first, 0, pid, 0)),
                   cpu_frames(store, duration, custom_sync),
                   chunk(0x01203005, store.value(0x81203006, bytes(4)),
                         chunk(0x01203007, store.value(0x81203008, bytes(16)))),
                   chunk(0x01203009, store.value(0x8120300a, struct.pack('<I', 1)),
                         chunk(0x0120300b, store.value(0x8120300c, bytes(4))), row))
    executables = (executable,) if isinstance(executable, Executable) else executable
    pictures = store.value(CPU_SCREENSHOTS, screenshots) if screenshots else b''
    info = store.value(CPU_CAPTURE_INFO, capture_info) if capture_info else b''
    cpu = chunk(CPU, chunk(0x01201000, store.value(0x81201001, bytes(16)),
                           store.value(0x81201002, bytes(8))), pictures, info, chunk(0x01203000, target),
                executable_records(store, process, filetime, executables))
    body = header + cpu + store.encode()
    return FILE.pack(b'rzrA', len(body)) + body


def scheduled_slices(stream, core, spans, stamps, syncs, alignments, branches, packet_end, *,
                     clipped_start, loss_at_end):
    """Find synchronized packet slices bounded by the thread's PTM clocks."""
    ticks = [tick for tick, _, _ in stamps]
    positions = [offset for _, offset, _ in stamps]
    align_starts = [offset for offset, _ in alignments]
    restarts = [offset for offset, reason in syncs if reason != 0]
    overflows = [offset for offset, reason in syncs if reason == 2]
    sync_positions = [offset for offset, _ in syncs]
    branch_positions = [offset for offset, _, _, _ in branches]
    for index, (start, stop, tid, stop_observed, scheduler_epoch) in enumerate(spans):
        first = bisect_left(ticks, start)
        end = len(stamps) if stop is None else bisect_right(ticks, stop)
        if first >= end:
            continue
        previous = positions[first - 1] if first else -1
        restart = bisect_left(restarts, positions[first]) - 1
        start_restart = restarts[restart] if restart >= 0 else -1
        overflow = bisect_right(overflows, previous)
        recovering_start = overflow < len(overflows) and overflows[overflow] < positions[first]
        prefix = b''
        if start_restart > previous and not recovering_start:
            # The restart belongs to this scheduled window. A later
            # periodic sync can follow an actual fiber/ULT resume branch,
            # so keep the synchronized execution before the first timestamp.
            begin_at = start_restart
            bookmark = start
        else:
            # An overflow restart before the first in-run anchor can belong
            # to another run. Use code synchronization at or after the anchor.
            sync = bisect_left(sync_positions, positions[first]) if first or recovering_start else 0
            sync_at = sync_positions[sync] if sync < len(sync_positions) else packet_end
            branch = bisect_right(branch_positions, positions[first])
            if branch < len(branches) and branch_positions[branch] < min(sync_at, positions[end - 1]):
                offset, size, address, flags = branches[branch]
                first = bisect_right(positions, offset, first, end) - 1
                # Same-ASID thread switches need not emit I-sync. A fully
                # encoded branch gives the exact resumed address and ISA.
                # Re-encode that point as a sync so the slice can stand alone.
                prefix = struct.pack('<BIB', 8, address, flags)
                begin_at, bookmark = offset + size, start
            else:
                if sync == len(sync_positions):
                    continue
                begin_at = sync_at
                first = bisect_right(positions, begin_at, first, end)
                if first == end:
                    continue
                bookmark = ticks[first]
        if clipped_start and bookmark < ticks[0]:
            # A restart recovers the decoder state. The first retained
            # timestamp bounds what we can attribute to this scheduled run.
            bookmark = ticks[first]
        # Keep the branch tail leading up to the next timestamp. Switch-out
        # timestamps can follow the last return and carry a clock just after
        # the scheduler's stop time. A new trace start always bounds the tail.
        stop_at = stamps[end - 1][2]
        next_span = spans[index + 1] if index + 1 < len(spans) else None
        restart = bisect_right(restarts, positions[end - 1])
        next_restart = restarts[restart] if restart < len(restarts) else packet_end
        next_stamp = positions[end] if end < len(stamps) else packet_end
        overflow = bisect_right(overflows, positions[end - 1])
        next_overflow = overflows[overflow] if overflow < len(overflows) else packet_end
        if stop is None:
            stop_at = packet_end
        elif (stop_observed and end < len(stamps)
              and (next_span is None or (next_span[4] == scheduler_epoch
                   and (next_span[2] == tid or ticks[end] < next_span[0])))):
            stop_at = min(next_stamp, next_restart)
        cursor = begin_at
        parts = [prefix]
        lo = bisect_left(align_starts, begin_at)
        hi = bisect_left(align_starts, stop_at, lo)
        for offset, size in alignments[lo:hi]:
            parts.append(stream[cursor:offset])
            cursor = offset + size
        parts.append(stream[cursor:stop_at])
        flush_after = ((loss_at_end and (stop is None or ticks[-1] <= stop))
                       or stop_at <= next_overflow < next_stamp)
        yield tid, PftSlice(bookmark, ticks[first], core, b''.join(parts), flush_after, scheduler_epoch)


def archive_lane(stream, core, spans, decoder, etmcr, *, clipped_start=False):
    stamps, syncs, alignments, branches = [], [], [], []
    slices = []
    clock_known = False
    awaiting_full_timestamp = False
    command = [str(decoder.resolve()), '--packet-index', '-', str(core + 1), str(etmcr),
               str(VITA_ETMIDR), str(VITA_ETMCCER)]

    def finish(packet_end, *, loss=False):
        nonlocal clipped_start, clock_known, awaiting_full_timestamp
        slices.extend(scheduled_slices(stream, core, spans, stamps, syncs, alignments, branches,
                                       packet_end, clipped_start=clipped_start, loss_at_end=loss))
        stamps.clear()
        syncs.clear()
        alignments.clear()
        branches.clear()
        clipped_start = loss
        clock_known = awaiting_full_timestamp = False

    def index_packet(kind, fields):
        nonlocal clock_known, awaiting_full_timestamp
        if kind == 'gap':
            finish(fields[0], loss=True)
        elif kind == 'align':
            alignments.append(tuple(fields))
        elif kind == 'branch':
            branches.append(tuple(fields))
        elif kind == 'isync':
            offset, reason = fields
            if reason == 2:
                # Keep the valid recovery packet. Two trustworthy clocks
                # inside one scheduler run can bound execution around it.
                # Compressed timestamps need a new full clock after loss.
                clock_known = False
                awaiting_full_timestamp = True
            syncs.append((offset, reason))
        elif kind == 'stamp':
            offset, size, clock, updated = fields
            if not clock_known and updated < 48:
                if not awaiting_full_timestamp:
                    syncs.clear()
                return
            ticks = timestamp_ticks(clock, 'gray')
            if stamps and ticks < stamps[-1][0]:
                finish(offset, loss=True)
            if clock_known or updated >= 48:
                stamps.append((ticks, offset, offset + size))
                clock_known = True
                awaiting_full_timestamp = False

    decode_packets(command, index_packet, [stream])
    finish(len(stream))
    return slices


def rebase_slice_clock(item, decoder, etmcr):
    """Seed Occam before the counted prefix and retain the observed hardware clock."""
    if item.arm_ticks <= item.bookmark:
        return item
    # A synthetic sync at a resume branch already uses the preceding PA
    # clock. Only rebase an actual trace-enable I-sync.
    if len(item.data) < 6 or item.data[0] != 8 or item.data[5] & 0x60 != 0x20:
        return item
    stamps = []
    cycles = 0
    interrupted = False

    def index(kind, fields):
        nonlocal cycles, interrupted
        if interrupted or len(stamps) == 2:
            return False
        offset = fields[0]
        if kind == 'cycle_gap' or (kind == 'cycle_restart' and offset):
            interrupted = True
        elif kind in ('cycle', 'cycle_exception'):
            cycles += fields[1]
        elif kind == 'cycle_stamp':
            stamps.append((*fields[:3], cycles))
        return not interrupted and len(stamps) < 2

    command = [str(decoder.resolve()), '--cycle-index', '-', str(item.core + 1), str(etmcr),
               str(VITA_ETMIDR), str(VITA_ETMCCER)]
    decode_packets(command, index, (ASYNC, item.data), len(ASYNC))
    if not stamps:
        return item
    offset, raw, updated, prefix_cycles = stamps[0]
    if not 0 < updated <= 48:
        return item
    gray = item.arm_ticks ^ (item.arm_ticks >> 1)
    mask = (1 << updated) - 1
    if not prefix_cycles or (raw & mask) != (gray & mask):
        return item
    # PSP2Razor 103EAEE0 seeds a slice at the estimated time of its first
    # retained packet. 103ECD40 adds prefix cycles before the first stamp.
    # Use the default 333 MHz scale unless the next in-slice PA clock
    # corroborates 444 MHz. The scheduler bounds the estimate.
    quarters = 4
    if len(stamps) == 2:
        next_offset, raw, updated_next, total = stamps[1]
        mask = (1 << updated_next) - 1
        next_ticks = timestamp_ticks((gray & ~mask) | (raw & mask), 'gray')
        delta = total - prefix_cycles
        clock_change = (item.data[offset] | item.data[next_offset]) & 4
        if not clock_change and delta >= 32 and abs(4 * (next_ticks - item.arm_ticks) - 3 * delta) < 4:
            quarters = 3
    seed = max(item.bookmark, item.arm_ticks - prefix_cycles * quarters // 4)
    data = item.data
    if updated < 48:
        # Changing the seed can invalidate unchanged bits of a compressed
        # timestamp. Write the same measured 48-bit value in full.
        end = offset + 1 + (updated + 6) // 7
        absolute = bytes(((gray >> (i * 7)) & 0x7f) | (0x80 if i < 6 else 0) for i in range(7))
        data = data[:offset + 1] + absolute + data[end:]
    return replace(item, arm_ticks=seed, data=data)


def archived_threads(epochs, first, decoder, etmcr, schedules, unscheduled_tid=None):
    spans_by_lane = defaultdict(list)
    separate_events = any(epoch.scheduler_epoch is None for epoch in epochs)
    for tid, schedule in schedules.items():
        for event in schedule:
            stop_observed = event.get('stop_incident') != UNKNOWN_THREAD_INCIDENT
            scheduler_epoch, core = event.get('scheduler_epoch', 0), event['core']
            span = (event['start_ticks'], event['stop_ticks'], tid, stop_observed, scheduler_epoch)
            spans_by_lane[scheduler_epoch, core].append(span)
            if separate_events:
                spans_by_lane[None, core].append(span)
    for spans in spans_by_lane.values():
        spans.sort()
    result = defaultdict(list)
    bookmarks = defaultdict(set)
    for epoch in epochs:
        by_thread = defaultdict(list)
        for core, stream in epoch.streams.items():
            if schedules:
                spans = spans_by_lane.get((epoch.scheduler_epoch, core), ())
            else:
                start = first if epoch.first_tick is None else epoch.first_tick
                spans = [(start, None, unscheduled_tid, False, epoch.scheduler_epoch or 0)]
            if not spans:
                continue
            for tid, item in archive_lane(stream, core, spans, decoder, etmcr, clipped_start=epoch.clipped_start):
                # Occam keys each thread's slices by bookmark within a
                # stream. A formatter gap can still split one run.
                used = bookmarks[item.scheduler_epoch, tid]
                if item.bookmark in used:
                    item = replace(item, bookmark=item.arm_ticks)
                if item.bookmark in used:
                    raise ValueError('PFT segments have duplicate on-CPU timestamps')
                used.add(item.bookmark)
                if epoch.scheduler_epoch is None and schedules:
                    item = rebase_slice_clock(item, decoder, etmcr)
                by_thread[tid].append(item)
        for tid, items in by_thread.items():
            if epoch.ends_at_loss:
                items.sort(key=lambda item: item.bookmark)
                items[-1] = replace(items[-1], flush_after=True)
            result[tid].extend(items)
    return {tid: sorted(items, key=lambda item: item.bookmark) for tid, items in result.items()}


def archived_segments(epochs, first, decoder, etmcr, schedule):
    return archived_threads(epochs, first, decoder, etmcr, {None: schedule} if schedule else {}).get(None, [])


def archive_trace_configuration(mode, footer, runtime, requested):
    default = arm_trace_configuration(mode)
    config = None
    sources = [('2WAR', footer), ('runtime map', runtime)]
    if requested is not None:
        sources.append(('--arm-config', arm_trace_configuration(mode, requested)))
    for source, record in sources:
        if not record:
            continue
        candidate = {key: record.get(key) for key in ARM_TRACE_FIELDS}
        if any(type(value) is not int for value in candidate.values()) or not all(
                0 <= candidate[key] <= 0xffff for key in ('timestamp_period', 'counter_period')):
            raise ValueError(f'Invalid {source} PTM configuration')
        if candidate['mode'] != default['mode'] or candidate['etmcr'] != default['etmcr']:
            raise ValueError(f'{source} PTM configuration does not match the supported {mode} capture')
        if config is not None and config != candidate:
            raise ValueError(f'{source} PTM configuration disagrees with the recorded settings')
        config = candidate
    return config or default


def main(argv=None, *, elf_digests=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path, help='PAMP dump or native Sony 2WAR file')
    parser.add_argument('output', type=Path)
    parser.add_argument('--mode', choices=('pc-sample', 'pft'), default='pc-sample')
    parser.add_argument('--arm-config', type=arm_configuration, metavar='CONTROL:TIMESTAMP_PERIOD:COUNTER_PERIOD',
                        help='preserve the known PTM settings for a raw capture without configuration metadata')
    parser.add_argument('--pid', type=lambda value: int(value, 0), help='profiled PID (required for a PAMP dump)')
    parser.add_argument('--tid', type=lambda value: int(value, 0), action='append',
                        help='select traced threads, default all threads in the PFT scheduler records')
    parser.add_argument('--decoder', type=Path, help='OpenCSD ptm_decode executable with --packet-index')
    parser.add_argument('--name', required=True, help='name of the profiled process')
    parser.add_argument('--elf', action='append', default=[], metavar='ELF[=TEXT_BASE]',
                        help='exact executable and runtime text base, repeat for each saved module')
    parser.add_argument('--macho', action='append', default=[], metavar='MACH_O[=TEXT_BASE]',
                        help='exact ARM Mach-O and runtime text base, repeat for each saved module')
    parser.add_argument('--runtime-code', action='append', default=[], metavar='FILE[=TEXT_BASE]',
                        help='replace a module text segment with its loaded bytes')
    parser.add_argument('--runtime-maps', type=Path, metavar='RUN.JSON',
                        help='embed the executable mappings saved by pamp.py for this capture')
    parser.add_argument('--runtime-entry', type=lambda value: int(value, 0), metavar='ADDRESS',
                        help='identify the main executable from the captured runtime maps')
    parser.add_argument('--event-buffer', type=Path,
                        help='separate native PA event file from the same PAMP capture')
    parser.add_argument('--screenshots', type=Path, metavar='FRAMES.SSHT',
                        help='embed the screenshot archive from pamp.py --screenshots')
    args = parser.parse_args(argv)
    full_trace = args.mode == 'pft'
    if not (args.elf or args.macho or args.runtime_maps):
        parser.error('Supply --elf or --macho, or --runtime-maps for a runtime-only archive')
    if args.runtime_entry is not None and (not args.runtime_maps or not 0 < args.runtime_entry <= UINT32):
        parser.error('--runtime-entry requires runtime maps and a 32-bit executable address')
    if full_trace and args.decoder is None:
        parser.error('PFT authoring requires --decoder')
    if not full_trace and (args.tid or args.decoder or args.runtime_code):
        parser.error('--tid, --decoder and --runtime-code apply to PFT')
    if any(not 0 < tid <= 0xffffffff for tid in args.tid or ()):
        parser.error('--tid is outside the Vita thread ID range')
    executables = [Executable.load(spec, expected_sha256=(elf_digests or {}).get(spec)) for spec in args.elf]
    executables.extend(Executable.load(spec, macho=True) for spec in args.macho)
    for spec in args.runtime_code:
        file, separator, address = spec.rpartition('=')
        if not separator and len(executables) != 1:
            parser.error('Specify each --runtime-code as FILE=TEXT_BASE with multiple modules')
        base = int(address, 0) if separator else executables[0].regions[0][0]
        code = Path(file if separator else spec).read_bytes()
        matches = [(index, position) for index, image in enumerate(executables)
                   for position, (start, _) in enumerate(image.regions) if start == base]
        if len(matches) != 1:
            parser.error('--runtime-code must match one executable segment start')
        index, position = matches[0]
        try:
            executables[index] = executables[index].with_runtime_code(position, code)
        except ValueError as error:
            parser.error(str(error))
    filetime = FILETIME_EPOCH + time.time_ns() // 100
    screenshots = None
    if args.screenshots is not None:
        screenshots = args.screenshots.read_bytes()
        read_screenshots(screenshots)
    with ExitStack() as inputs, args.capture.open('rb') as trace, \
            mmap.mmap(trace.fileno(), 0, access=mmap.ACCESS_READ) as data:
        event_data = None
        if args.event_buffer is not None:
            event_file = inputs.enter_context(args.event_buffer.open('rb'))
            event_data = inputs.enter_context(mmap.mmap(event_file.fileno(), 0, access=mmap.ACCESS_READ))
        start, end = raw_bounds(data)
        footer = read_footer(data, end) if start else {}
        capture_info = None
        if info := footer.get('capture_info'):
            offset = info['file_offset']
            capture_info = data[offset:offset + info['bytes']]
        if screenshots is None and (saved_screenshots := footer.get('screenshots')):
            images = []
            for image in saved_screenshots:
                offset = image['file_offset']
                images.append((image['pixel_format'], image['width'], image['height'],
                               data[offset:offset + image['bytes']]))
            screenshots = pack_screenshots(images)
        footer_config = footer.get('ptm_config', {})
        pid = args.pid if args.pid is not None else footer_config.get('pid')
        minimum_pid = KERNEL_PID if full_trace else KERNEL_PID + 1
        if pid is None or not minimum_pid <= pid <= UINT32 or footer_config.get('pid', pid) != pid:
            raise ValueError('Provide the traced PID, matching the 2WAR configuration when present')
        runtime_config = {}
        if args.runtime_maps:
            runtime, runtime_config = load_capture_maps(args.runtime_maps, data, pid)
            if args.runtime_entry is not None:
                entry = args.runtime_entry & ~1
                primary = [i for i, (_, address, code) in enumerate(runtime) if address <= entry < address + len(code)]
                if len(primary) != 1:
                    raise ValueError('Runtime maps do not contain the process entry address')
                runtime.insert(0, runtime.pop(primary[0]))
            include_runtime_maps(executables, runtime, filetime)
            if args.runtime_entry is not None:
                primary = next(i for i, image in enumerate(executables)
                               if any(address <= entry < address + len(code) for address, code in image.regions))
                executables.insert(0, executables.pop(primary))
        config = archive_trace_configuration(args.mode, footer_config, runtime_config, args.arm_config)
        ult_names, sync_ticks = {}, defaultdict(list)
        first, last, threads, epochs, contexts = timeline(data, pid, full_trace, ult_names=ult_names,
                                                        event_data=event_data, sync_ticks=sync_ticks,
                                                        allow_missing_timebase=not full_trace)
        saved_names = {item['id']: item['name'] for item in footer.get('fibers', ())}
        contexts = {address: (name or saved_names.get(address, ''), streams)
                    for address, (name, streams) in contexts.items()}
        ult_names = {address: name or saved_names.get(address, '') for address, name in ult_names.items()}
        if full_trace:
            schedules = {tid: streams[2] for tid, streams in threads.items() if streams.get(2)}
            selected = set(args.tid or schedules)
            if not schedules:
                if len(selected) != 1:
                    raise ValueError('Supply one --tid for a capture without thread scheduling')
                print('rzr_write: capture has no thread scheduling intervals', file=sys.stderr)
            saved = archived_threads(epochs, first, args.decoder, config['etmcr'], schedules,
                                     next(iter(selected)) if not schedules else None)
            saved = {tid: slices for tid, slices in saved.items() if tid in selected}
            missing = selected - saved.keys()
            if missing and args.tid:
                raise ValueError('No synchronized PFT slices for ' + ', '.join(f'{tid:#x}' for tid in sorted(missing)))
            if not saved:
                raise ValueError('Capture has no synchronized PFT slices within the available time bounds')
            if missing:
                print('rzr_write: no synchronized slices for ' + ', '.join(f'{tid:#x}' for tid in sorted(missing)),
                      file=sys.stderr)
            if len({item.core for slices in saved.values() for item in slices}) > 1:
                print('rzr_write: SDK Occam may clip the hierarchy before the last core starts',
                      file=sys.stderr)
            for tid in saved:
                threads.setdefault(tid, {})
            if args.runtime_maps:
                index_runtime_instructions(executables, saved, args.decoder, config['etmcr'])
            payload = dict(pft=saved)
            count = sum(map(len, saved.values()))
            size = sum(len(item.data) for slices in saved.values() for item in slices)
            detail = f'{count} PFT segments, {size} saved PTM bytes'
        else:
            timing = {} if event_data is not None and (first is None or first == last) else None
            _, hits, issues = capture_samples(data, timing=timing)
            if not hits:
                raise ValueError('Capture has no Function Sampling hits')
            if timing is not None and (lower := timing['pa_timebase_ticks']) is not None:
                span = timing['recorded_pa_interval']
                upper = span['stop_pa_ticks'] if span is not None else lower
                first = min(first, lower) if first is not None else lower
                last = max(last, upper) if last is not None else upper
            payload = dict(hits=hits)
            detail = f'{len(hits)} sampled addresses, {sum(hits.values())} hits, PTM diagnostics {dict(issues)}'
    custom_sync = ()
    if len(sync_ticks) == 1:
        custom_sync = sorted(tick - first for tick in next(iter(sync_ticks.values())))
    elif sync_ticks:
        print('rzr_write: omitting Custom Sync because its frame boundaries cross a PA loss', file=sys.stderr)
    duration = last - first if first is not None and first < last else None
    if not full_trace:
        detail += f', observed PA span {duration} ticks' if duration is not None else ', observed PA span unavailable'
    blob = cpu_document(pid, args.name, first or 0, duration, threads, config, executables,
                        filetime, contexts=contexts, ult_names=ult_names, screenshots=screenshots,
                        custom_sync=custom_sync, capture_info=capture_info, **payload)
    with args.output.open('xb') as output:
        output.write(blob)
    print(f'{args.output}  {detail}, {len(threads)} threads')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, struct.error) as error:
        sys.exit(f'rzr_write: {error}')
