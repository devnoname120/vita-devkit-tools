#!/usr/bin/env python3
"""Export PS Vita captures to a unified binary Perfetto protobuf trace (.pftrace).

Combines any subset of CPU Razor (.rzr / Occam SQLite or XML), GPU Razor
(.rzlv / .pmon / GPU .rzr), whole-system psp2prof (.p2pf), Battery Monitor
(.psp2battery / .xml), and Event Viewer (.psp2event) captures into one native
Perfetto trace that opens directly in https://ui.perfetto.dev or trace_processor.

RZLV and P2PF share a kernel-time origin by default. Check alignment.warnings
in the JSON summary before joining events. Use --align-starts for separate runs.

    vita-analyze pftrace capture.rzr -o trace.pftrace
    vita-analyze pftrace cpu.rzr gpu.rzlv sys.p2pf batt.psp2battery ev.psp2event \\
        --elf app.elf -o combined.pftrace
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import defaultdict
import json
import math
from pathlib import Path
import struct
import sys
from xml.etree import ElementTree as ET

_ROOT = Path(__file__).resolve().parent.parent
for _sub in ('razor', 'devkit', 'profile'):
    _dir = str(_ROOT / _sub)
    if _dir not in sys.path:
        sys.path.insert(0, _dir)


# ---------------------------------------------------------------------------
# Minimal verified Perfetto protobuf wire encoder (google/perfetto/main protos)
# ---------------------------------------------------------------------------

def _varint(value: int) -> bytes:
    if value < 0:
        value &= (1 << 64) - 1
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _tag(field_number: int, wire_type: int) -> bytes:
    return _varint((field_number << 3) | wire_type)


def _pb_varint(field_number: int, value: int) -> bytes:
    return _tag(field_number, 0) + _varint(value)


def _pb_double(field_number: int, value: float) -> bytes:
    return _tag(field_number, 1) + struct.pack('<d', float(value))


def _pb_bytes(field_number: int, payload: bytes) -> bytes:
    return _tag(field_number, 2) + _varint(len(payload)) + payload


def _pb_string(field_number: int, text: str) -> bytes:
    return _pb_bytes(field_number, text.encode('utf-8', errors='replace'))


# TrackEvent.Type enum (track_event.proto)
TYPE_SLICE_BEGIN = 1
TYPE_SLICE_END = 2
TYPE_INSTANT = 3
TYPE_COUNTER = 4

# TracePacket.SequenceFlags
SEQ_INCREMENTAL_STATE_CLEARED = 1

# TrackDescriptor.ChildTracksOrdering
CHILD_ORDERING_EXPLICIT = 3


def _encode_debug_annotation(name: str, value) -> bytes:
    """Encode perfetto.protos.DebugAnnotation (debug_annotation.proto)."""
    parts = [_pb_string(10, str(name))]  # name = 10
    if isinstance(value, bool):
        parts.append(_pb_varint(2, 1 if value else 0))  # bool_value = 2
    elif isinstance(value, int):
        if value < 0:
            parts.append(_pb_varint(4, value))  # int_value = 4
        else:
            parts.append(_pb_varint(3, value))  # uint_value = 3
    elif isinstance(value, float):
        if math.isfinite(value):
            parts.append(_pb_double(5, value))  # double_value = 5
        else:
            parts.append(_pb_string(6, str(value)))
    elif value is None:
        parts.append(_pb_string(6, 'null'))
    else:
        parts.append(_pb_string(6, str(value)))  # string_value = 6
    return b''.join(parts)


def _encode_inline_callstack(frames) -> bytes:
    """Encode TrackEvent.InlineCallstack (track_event.proto field 55)."""
    out = bytearray()
    for frame in frames:
        if isinstance(frame, str):
            f_bytes = _pb_string(1, frame)
        else:
            func, src, line = frame
            f_parts = [_pb_string(1, str(func))]
            if src:
                f_parts.append(_pb_string(2, str(src)))
            if line:
                f_parts.append(_pb_varint(3, int(line)))
            f_bytes = b''.join(f_parts)
        out.extend(_pb_bytes(1, f_bytes))  # repeated Frame frames = 1
    return bytes(out)


class PftraceBuilder:
    """Builds a binary Perfetto Trace (repeated TracePacket)."""

    def __init__(self, *, sequence_id: int = 1):
        self.sequence_id = sequence_id
        self._next_uuid = 1
        self._descriptors: list[bytes] = []
        self._events: list[tuple[int, int, int, bytes]] = []
        self._seq = 0

    def add_track(
        self,
        name: str,
        *,
        parent: int | None = None,
        rank: int | None = None,
        description: str | None = None,
        process: tuple[int, str] | None = None,
        thread: tuple[int, int, str] | None = None,
        counter: bool = False,
        counter_unit_name: str | None = None,
        explicit_child_ordering: bool = False,
    ) -> int:
        uuid = self._next_uuid
        self._next_uuid += 1
        parts = [_pb_varint(1, uuid)]  # uuid = 1
        if name:
            parts.append(_pb_string(2, name))  # name = 2
        if process is not None:
            pid, pname = process
            p_bytes = _pb_varint(1, pid & 0x7FFFFFFF) + _pb_string(6, pname)  # pid=1, process_name=6
            parts.append(_pb_bytes(3, p_bytes))  # process = 3
        if thread is not None:
            pid, tid, tname = thread
            t_bytes = _pb_varint(1, pid & 0x7FFFFFFF) + _pb_varint(2, tid) + _pb_string(5, tname)
            parts.append(_pb_bytes(4, t_bytes))  # thread = 4
        if parent is not None:
            parts.append(_pb_varint(5, parent))  # parent_uuid = 5
        if counter:
            c_parts = []
            if counter_unit_name:
                c_parts.append(_pb_string(6, counter_unit_name))  # CounterDescriptor.unit_name = 6
            parts.append(_pb_bytes(8, b''.join(c_parts)))  # counter = 8
        if explicit_child_ordering:
            parts.append(_pb_varint(11, CHILD_ORDERING_EXPLICIT))  # child_ordering = 11
        if rank is not None:
            parts.append(_pb_varint(12, rank))  # sibling_order_rank = 12
        if description:
            parts.append(_pb_string(14, description))  # description = 14
        td = b''.join(parts)
        pkt = _pb_varint(10, self.sequence_id) + _pb_bytes(60, td)  # track_descriptor = 60
        if not self._descriptors:
            pkt += _pb_varint(13, SEQ_INCREMENTAL_STATE_CLEARED)
        self._descriptors.append(pkt)
        return uuid

    def _append_event(self, ts_ns: int, sort_kind: int, track_event_bytes: bytes) -> None:
        # Wait for all source clocks before serializing unsigned timestamps.
        self._seq += 1
        self._events.append((int(ts_ns), sort_kind, self._seq, track_event_bytes))

    def shift(self, begin: int, end: int, delta_ns: int) -> None:
        if delta_ns:
            for i in range(begin, end):
                ts, kind, seq, data = self._events[i]
                self._events[i] = (ts + delta_ns, kind, seq, data)

    def _encode_track_event(
        self,
        track_uuid: int,
        event_type: int,
        *,
        name: str | None = None,
        category: str | None = None,
        annotations: dict | None = None,
        callstack: list | None = None,
        counter_value: int | float | None = None,
    ) -> bytes:
        parts = [
            _pb_varint(9, event_type),  # type = 9
            _pb_varint(11, track_uuid),  # track_uuid = 11
        ]
        if category:
            parts.append(_pb_string(22, category))  # categories = 22
        if name is not None:
            parts.append(_pb_string(23, name))  # name = 23
        if counter_value is not None:
            if isinstance(counter_value, bool):
                parts.append(_pb_varint(30, 1 if counter_value else 0))
            elif isinstance(counter_value, int):
                parts.append(_pb_varint(30, counter_value))  # counter_value = 30
            elif math.isfinite(counter_value):
                parts.append(_pb_double(44, float(counter_value)))  # double_counter_value = 44
        if annotations:
            for key, val in annotations.items():
                if val is not None:
                    parts.append(_pb_bytes(4, _encode_debug_annotation(key, val)))  # debug_annotations = 4
        if callstack:
            parts.append(_pb_bytes(55, _encode_inline_callstack(callstack)))  # callstack = 55
        return b''.join(parts)

    def add_slice(
        self,
        track_uuid: int,
        start_ns: int,
        end_ns: int,
        name: str,
        *,
        category: str | None = None,
        annotations: dict | None = None,
        callstack: list | None = None,
    ) -> None:
        start = int(start_ns)
        end = max(start, int(end_ns))
        begin_ev = self._encode_track_event(
            track_uuid, TYPE_SLICE_BEGIN, name=name, category=category,
            annotations=annotations, callstack=callstack,
        )
        end_ev = self._encode_track_event(track_uuid, TYPE_SLICE_END)
        # Sort order at identical timestamps: END (0) < COUNTER (1) < INSTANT (2) < BEGIN (3).
        self._append_event(start, 3, begin_ev)
        self._append_event(end, 0, end_ev)

    def add_instant(
        self,
        track_uuid: int,
        ts_ns: int,
        name: str,
        *,
        category: str | None = None,
        annotations: dict | None = None,
        callstack: list | None = None,
    ) -> None:
        ev = self._encode_track_event(
            track_uuid, TYPE_INSTANT, name=name, category=category,
            annotations=annotations, callstack=callstack,
        )
        self._append_event(ts_ns, 2, ev)

    def add_counter(self, track_uuid: int, ts_ns: int, value: int | float) -> None:
        if isinstance(value, float) and not math.isfinite(value):
            return
        ev = self._encode_track_event(track_uuid, TYPE_COUNTER, counter_value=value)
        self._append_event(ts_ns, 1, ev)

    @property
    def track_count(self) -> int:
        return len(self._descriptors)

    @property
    def event_count(self) -> int:
        return len(self._events)

    def first_timestamp(self):
        return min((event[0] for event in self._events), default=0)

    def build(self) -> bytes:
        out = bytearray()
        for pkt in self._descriptors:
            out.extend(_pb_bytes(1, pkt))  # Trace.packet = 1
        self._events.sort(key=lambda item: (item[0], item[1], item[2]))
        shift = max(0, -self._events[0][0]) if self._events else 0
        for ts, _, _, event in self._events:
            pkt = (_pb_varint(8, ts + shift) + _pb_varint(10, self.sequence_id)
                   + _pb_bytes(11, event))
            out.extend(_pb_bytes(1, pkt))
        return bytes(out)


# ---------------------------------------------------------------------------
# Lightweight ELF symbol table for psp2prof / sample symbolication
# ---------------------------------------------------------------------------

class ElfSymbols:
    """Sorted function symbol lookup table built from an ELF via pyelftools."""

    def __init__(self, elf_path: Path):
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection

        self.path = elf_path
        self.text_vaddr = None
        entries: list[tuple[int, int, str]] = []
        with elf_path.open('rb') as handle:
            elf = ELFFile(handle)
            for seg in elf.iter_segments():
                if seg['p_type'] == 'PT_LOAD' and (seg['p_flags'] & 1):
                    vaddr = seg['p_vaddr']
                    if self.text_vaddr is None or vaddr < self.text_vaddr:
                        self.text_vaddr = vaddr
            for section in elf.iter_sections():
                if not isinstance(section, SymbolTableSection):
                    continue
                for sym in section.iter_symbols():
                    if not sym.name:
                        continue
                    stype = sym['st_info']['type']
                    val = sym['st_value'] & ~1
                    size = sym['st_size']
                    if val == 0 or stype not in ('STT_FUNC', 'STT_NOTYPE'):
                        continue
                    if sym.name.startswith(('$a', '$t', '$d')):
                        continue
                    entries.append((val, size, sym.name))
        entries.sort(key=lambda row: (row[0], -row[1]))
        dedup: list[tuple[int, int, str]] = []
        for val, size, name in entries:
            if dedup and dedup[-1][0] == val:
                continue
            dedup.append((val, size, name))
        self._addrs = [row[0] for row in dedup]
        self._entries = dedup

    def resolve(self, addr: int) -> str | None:
        addr &= ~1
        idx = bisect_right(self._addrs, addr) - 1
        if idx < 0:
            return None
        start, size, name = self._entries[idx]
        if size and addr >= start + size:
            return None
        if not size and addr - start > 0x10000:
            return None
        return name


# ---------------------------------------------------------------------------
# Source importers
# ---------------------------------------------------------------------------

def import_cpu_rzr(
    builder: PftraceBuilder,
    path: Path,
    *,
    offset_ns: int = 0,
    align_start: bool = True,
    elfs: tuple[Path, ...] = (),
    rank: int = 0,
) -> dict:
    """Import a native CPU .rzr (or Occam SQLite/XML export) into Perfetto tracks."""
    import occam

    magic = path.read_bytes()[:16]
    if magic.startswith(b'rzrA'):
        tables, _ = occam.read_rzr(path, sample_elfs=elfs)
    elif magic == b'SQLite format 3\0':
        tables = occam.read_sqlite(path)
    else:
        tables = occam.read_xml(path)

    cap = (tables.get('CpuCapture') or [{}])[0]
    clock_hz = cap.get('ClockRate') or occam.PA_CLOCK_HZ
    ticks_all = []
    for table_name in ('Frame', 'ThreadBar', 'FiberBar', 'UltBar', 'SyscallBar', 'UserMarkerBar'):
        for row in tables.get(table_name, ()):
            if row.get('Start') is not None:
                ticks_all.append(row['Start'])
    for table_name in ('UserBookmark', 'ThreadPriorityChange', 'Warning', 'PerformanceCounterValue'):
        for row in tables.get(table_name, ()):
            for key in ('Time', 'Start', 'Timestamp', 'TimeStamp'):
                if row.get(key) is not None:
                    ticks_all.append(row[key])
    origin = min(ticks_all) if (align_start and ticks_all) else 0

    def to_ns(tick: int) -> int:
        return round((tick - origin) * 1_000_000_000 / clock_hz) + offset_ns

    processes = {row['ProcessId']: row.get('ProcessName') or f"PID 0x{row['ProcessId']:x}"
                 for row in tables.get('Process', ())}
    threads_meta = {row['ProcessThreadId']: row for row in tables.get('Thread', ())}
    fibers_meta = {row['ProcessFiberId']: row for row in tables.get('Fiber', ())}
    ults_meta = {row['ProcessUltId']: row for row in tables.get('Ult', ())}
    syscalls = {row['SyscallId']: row.get('SyscallName') or f"syscall_{row['SyscallId']:#x}"
                for row in tables.get('Syscall', ())}
    frame_types = {row['FrameTypeId']: row.get('FrameTypeName') or f"Frame {row['FrameTypeId']}"
                   for row in tables.get('FrameType', ())}
    incidents = {row['ThreadIncidentId']: row.get('ThreadIncidentName', str(row['ThreadIncidentId']))
                 for row in tables.get('ThreadIncident', ())}
    warning_types = {row['WarningTypeId']: row for row in tables.get('WarningType', ())}
    counters_meta = {row['PerformanceCounterId']: row for row in tables.get('PerformanceCounter', ())}

    root = builder.add_track(f'CPU (Razor): {path.name}', rank=rank, explicit_child_ordering=True)
    counts = defaultdict(int)

    # 1. Frames track
    frames = sorted(tables.get('Frame', ()), key=lambda r: (r['Start'], r['Stop']))
    if frames:
        frame_track = builder.add_track('Frames', parent=root, rank=0)
        for row in frames:
            label = f"{frame_types.get(row.get('FrameTypeId'), 'Frame')} #{row['FrameId']}"
            builder.add_slice(frame_track, to_ns(row['Start']), to_ns(row['Stop']), label,
                              category='frame', annotations=dict(frame_id=row['FrameId'],
                                                                 frame_type=frame_types.get(row.get('FrameTypeId'))))
            counts['frames'] += 1

    # 2. CPU Core tracks (from ThreadBar)
    thread_bars = sorted(tables.get('ThreadBar', ()), key=lambda r: (r['Start'], r['Stop']))
    core_tracks: dict[int, int] = {}
    if thread_bars:
        cores_group = builder.add_track('CPU Cores', parent=root, rank=1, explicit_child_ordering=True)
        for core_id in sorted({row['CpuCoreId'] for row in thread_bars}):
            core_tracks[core_id] = builder.add_track(f'CPU Core {core_id}', parent=cores_group, rank=core_id)

    # 3. Per-process / per-thread tracks
    threads_group = builder.add_track('Processes & Threads', parent=root, rank=2, explicit_child_ordering=True)
    proc_tracks: dict[int, int] = {}
    thread_tracks: dict[int, int] = {}
    sub_tracks: dict[tuple[int, str], int] = {}

    def get_thread_track(pt_id: int) -> int:
        if pt_id in thread_tracks:
            return thread_tracks[pt_id]
        tmeta = threads_meta.get(pt_id, {})
        pid = tmeta.get('ProcessId', 0)
        if pid not in proc_tracks:
            pname = processes.get(pid, f'Process 0x{pid:x}')
            proc_tracks[pid] = builder.add_track(f'{pname} (0x{pid:x})', parent=threads_group,
                                                 explicit_child_ordering=True)
        tname = tmeta.get('ThreadName') or f'Thread 0x{tmeta.get("ThreadId", pt_id):x}'
        tid = tmeta.get('ThreadId', pt_id)
        track = builder.add_track(f'{tname} (0x{tid:x})', parent=proc_tracks[pid], explicit_child_ordering=True)
        thread_tracks[pt_id] = track
        return track

    def get_sub_track(pt_id: int, kind: str, sub_rank: int) -> int:
        key = (pt_id, kind)
        if key not in sub_tracks:
            sub_tracks[key] = builder.add_track(kind, parent=get_thread_track(pt_id), rank=sub_rank)
        return sub_tracks[key]

    for row in thread_bars:
        pt_id = row['ProcessThreadId']
        core_id = row['CpuCoreId']
        tmeta = threads_meta.get(pt_id, {})
        pid = tmeta.get('ProcessId', 0)
        pname = processes.get(pid, f'0x{pid:x}')
        tname = tmeta.get('ThreadName') or f'Thread 0x{tmeta.get("ThreadId", pt_id):x}'
        start_ns, stop_ns = to_ns(row['Start']), to_ns(row['Stop'])
        ann = dict(
            process=pname, thread=tname, core=core_id,
            priority=row.get('StartThreadIncidentPriority'),
            start_incident=incidents.get(row.get('StartThreadIncidentId')),
            stop_incident=incidents.get(row.get('StopThreadIncidentId')),
        )
        builder.add_slice(core_tracks[core_id], start_ns, stop_ns, f'{tname} ({pname})',
                          category='cpu', annotations=ann)
        builder.add_slice(get_thread_track(pt_id), start_ns, stop_ns, f'Running (Core {core_id})',
                          category='thread', annotations=ann)
        counts['thread_bars'] += 1

    # Syscalls (child track under owning thread for clean non-overlapping nesting)
    for row in sorted(tables.get('SyscallBar', ()), key=lambda r: (r['Start'], r['Stop'])):
        pt_id = row['ProcessThreadId']
        name = syscalls.get(row['SyscallId'], f"Syscall 0x{row['SyscallId']:x}")
        ann = dict(syscall_id=row['SyscallId'], return_value=row.get('ReturnValue'))
        for idx in range(4):
            arg = row.get(f'ArgValue{idx}')
            if arg is not None:
                ann[f'arg{idx}'] = arg
        builder.add_slice(get_sub_track(pt_id, 'Syscalls', 1), to_ns(row['Start']), to_ns(row['Stop']),
                          name, category='syscall', annotations=ann)
        counts['syscalls'] += 1

    # User markers (preserve StackLevel nesting on a dedicated child track)
    marker_bars = sorted(tables.get('UserMarkerBar', ()),
                         key=lambda r: (r['Start'], r.get('StackLevel', 0), -r['Stop']))
    for row in marker_bars:
        owner_type = row.get('ScheduledObjectTypeId', 3)
        owner_id = row.get('ScheduledObjectId', 0)
        if owner_type == 3:
            target = get_sub_track(owner_id, 'User Markers', 2)
        else:
            target = builder.add_track(f'Markers (obj {owner_type}:{owner_id})', parent=root, rank=4)
        name = row.get('UserMarkerName') or row.get('sUserMarkerName') or f"Marker #{row['UserMarkerBarId']}"
        builder.add_slice(target, to_ns(row['Start']), to_ns(row['Stop']), name, category='marker',
                          annotations=dict(stack_level=row.get('StackLevel'), cycle_count=row.get('CycleCount')))
        counts['markers'] += 1

    # Fibers & ULTs
    for row in sorted(tables.get('FiberBar', ()), key=lambda r: (r['Start'], r['Stop'])):
        pt_id = row['ProcessThreadId']
        fmeta = fibers_meta.get(row['ProcessFiberId'], {})
        fname = fmeta.get('FiberName') or f"Fiber 0x{fmeta.get('FiberId', row['ProcessFiberId']):x}"
        builder.add_slice(get_sub_track(pt_id, 'Fibers', 3), to_ns(row['Start']), to_ns(row['Stop']),
                          fname, category='fiber')
        counts['fibers'] += 1

    for row in sorted(tables.get('UltBar', ()), key=lambda r: (r['Start'], r['Stop'])):
        pt_id = row['ProcessThreadId']
        umeta = ults_meta.get(row['ProcessUltId'], {})
        uname = umeta.get('UltName') or f"ULT 0x{umeta.get('UltId', row['ProcessUltId']):x}"
        builder.add_slice(get_sub_track(pt_id, 'ULTs', 4), to_ns(row['Start']), to_ns(row['Stop']),
                          uname, category='ult')
        counts['ults'] += 1

    # Priority changes
    for row in sorted(tables.get('ThreadPriorityChange', ()), key=lambda r: r.get('TimeStamp', 0)):
        pt_id = row['ProcessThreadId']
        ts = row.get('TimeStamp', 0)
        builder.add_instant(
            get_sub_track(pt_id, 'Priority Changes', 5), to_ns(ts),
            f"Priority {row.get('OldPriority')} -> {row.get('NewPriority')}",
            category='priority',
            annotations=dict(old_priority=row.get('OldPriority'), new_priority=row.get('NewPriority')),
        )
        counts['priority_changes'] += 1

    # Bookmarks, warnings
    bookmarks = tables.get('UserBookmark', ())
    if bookmarks:
        bm_track = builder.add_track('Bookmarks', parent=root, rank=5)
        for row in bookmarks:
            ts = row.get('Time', row.get('TimeStamp', row.get('Timestamp', 0)))
            builder.add_instant(bm_track, to_ns(ts), row.get('BookmarkName') or 'Bookmark',
                                category='bookmark', annotations=row)
            counts['bookmarks'] += 1

    warnings = tables.get('Warning', ())
    if warnings:
        warn_track = builder.add_track('Warnings', parent=root, rank=6)
        for row in warnings:
            wtype = warning_types.get(row.get('WarningTypeId'), {})
            wname = wtype.get('Name') or wtype.get('WarningTypeName') or f"Warning #{row.get('WarningTypeId')}"
            ann = dict(
                description=row.get('Description') or wtype.get('Description'),
                suggestion=row.get('Suggestion'),
                severity=wtype.get('Severity'),
            )
            if row.get('Start') is not None and row.get('Stop') is not None and row['Stop'] > row['Start']:
                builder.add_slice(warn_track, to_ns(row['Start']), to_ns(row['Stop']), wname,
                                  category='warning', annotations=ann)
            else:
                ts = row.get('Time', row.get('Start', origin))
                builder.add_instant(warn_track, to_ns(ts), wname, category='warning', annotations=ann)
            counts['warnings'] += 1

    # Performance counter values if present
    pc_vals = tables.get('PerformanceCounterValue', ())
    if pc_vals:
        pc_group = builder.add_track('Performance Counters', parent=root, rank=7)
        pc_tracks: dict[tuple[int, int], int] = {}
        for row in pc_vals:
            cid = row.get('PerformanceCounterId', 0)
            core = row.get('CpuCoreId', 0)
            key = (core, cid)
            if key not in pc_tracks:
                cname = counters_meta.get(cid, {}).get('PerformanceCounterName') or f'Counter {cid}'
                pc_tracks[key] = builder.add_track(f'Core {core}: {cname}', parent=pc_group, counter=True)
            ts = row.get('Time', row.get('Timestamp', 0))
            val = row.get('Value')
            if val is not None:
                builder.add_counter(pc_tracks[key], to_ns(ts), val)
                counts['counters'] += 1

    return dict(kind='cpu_rzr', path=str(path), clock_hz=clock_hz, clock_domain='occam',
                counts=dict(counts))


def import_gpu_rzlv(
    builder: PftraceBuilder,
    path: Path,
    *,
    offset_ns: int = 0,
    align_start: bool = True,
    pid: int | None = None,
    gpu_trace: int | None = None,
    rank: int = 10,
) -> dict:
    """Import GPU .rzlv, .pmon, or GPU .rzr jobs, counters, draws/tiles & bookmarks."""
    import rzlv

    capture = rzlv.read_live(path, gpu_trace=gpu_trace, keep_samples=True)
    jobs = rzlv.own_jobs(capture, pid)
    instrumentation = capture.get('gpu_instrumentation', {})
    native_cpu = rzlv.cpu_events(capture, pid)
    cpu_work = rzlv.own_cpu_intervals(capture, pid)
    metadata = capture['metadata']
    scenes = capture['native_scenes'] if pid is None or int(metadata.get('pid', '0'), 0) == pid else []
    if pid is None:
        jobs = list(jobs) + [job for job in capture.get('pa_jobs', []) if job['stage'] == 'firmware']

    pa_mhz = (capture.get('pa_config') or {}).get('pa_mhz', 0)
    if capture.get('format') == 'PMON':
        def raw_us(t_us):
            return t_us
    else:
        raw_us = rzlv.clock_mapper(capture)

    all_us = [raw_us(j['start_us']) for j in jobs]
    # CPUX and SCNE are already in kernel microseconds. Do not convert twice.
    all_us.extend(span['start_us'] for span in cpu_work)
    all_us.extend(scene['submitted_us'] for scene in scenes)
    gpu_events = [e for e in instrumentation.get('events', ()) if pid is None or e.get('pid') == pid]
    all_us.extend(raw_us(e['start_us']) for e in gpu_events)
    all_us.extend(raw_us(s['start_us']) for s in instrumentation.get('metric_samples', ()))
    if pa_mhz:
        all_us.extend(raw_us(b['ticks'] / pa_mhz) for b in capture.get('pa_bookmarks', ()) if 'ticks' in b)
    first_us = min(all_us, default=0)
    origin_us = first_us if align_start else 0

    def kernel_ns(us):
        return round((us - origin_us) * 1000) + offset_ns

    def to_ns(t_us: float) -> int:
        return kernel_ns(raw_us(t_us))

    root = builder.add_track(f'GPU (Razor): {path.name}', rank=rank, explicit_child_ordering=True)
    counts = defaultdict(int)

    # 1. TA / 3D / Firmware core tracks
    stage_ranks = {'TA': 0, '3D': 10, 'firmware': 20}
    job_tracks: dict[tuple[str, int], int] = {}
    if jobs:
        jobs_group = builder.add_track('GPU Cores', parent=root, rank=0, explicit_child_ordering=True)
        for stage, core in sorted({(j['stage'], j['core']) for j in jobs},
                                  key=lambda pair: (stage_ranks.get(pair[0], 30), pair[1])):
            job_tracks[(stage, core)] = builder.add_track(
                f'{stage} Core {core}', parent=jobs_group, rank=stage_ranks.get(stage, 30) + core,
            )
        for job in sorted(jobs, key=lambda j: (j['start_us'], j['end_us'])):
            ann = {k: v for k, v in job.items() if k not in ('start_us', 'end_us', 'metrics')}
            builder.add_slice(job_tracks[(job['stage'], job['core'])], to_ns(job['start_us']), to_ns(job['end_us']),
                              f"{job['stage']} scene {job.get('scene')}", category='gpu', annotations=ann)
            counts['jobs'] += 1

    # 2. Correlated draw / tile events
    ev_tracks: dict[tuple[str, str, int], int] = {}
    if gpu_events:
        ev_group = builder.add_track('Draw & Tile Events', parent=root, rank=1, explicit_child_ordering=True)
        for ev in sorted(gpu_events, key=lambda e: (e['start_us'], e['end_us'])):
            key = (ev['kind'], ev['stage'], ev['core'])
            if key not in ev_tracks:
                label = f"{ev['kind'].capitalize()} {ev['stage']} Core {ev['core']}"
                ev_tracks[key] = builder.add_track(label, parent=ev_group)
            caption = rzlv.CATALOG['metrics'][ev['metric']]['caption']
            builder.add_slice(ev_tracks[key], to_ns(ev['start_us']), to_ns(ev['end_us']),
                              f"{caption}: {ev['value']}", category=ev['kind'],
                              annotations={k: v for k, v in ev.items() if k not in ('start_us', 'end_us')})
            counts['gpu_events'] += 1

    # 3. Hardware metric counter tracks
    metric_samples = instrumentation.get('metric_samples', ())
    if metric_samples:
        cnt_group = builder.add_track('GPU Counters', parent=root, rank=2)
        cnt_tracks: dict[tuple[int, int], int] = {}
        for sample in metric_samples:
            ts_ns = to_ns(sample['start_us'])
            for row in sample['cores']:
                core = row['core']
                for ordinal, val in row['metrics'].items():
                    defn = rzlv.CATALOG['metrics'][ordinal]
                    if not defn.get('graph') or defn.get('hidden'):
                        continue
                    key = (core, ordinal)
                    if key not in cnt_tracks:
                        cnt_tracks[key] = builder.add_track(
                            f"GPU Core {core}: {defn['caption']}", parent=cnt_group,
                            counter=True, counter_unit_name=defn.get('unit') or None,
                        )
                    builder.add_counter(cnt_tracks[key], ts_ns, float(val))
                    counts['counters'] += 1

    # 4. PA Bookmarks
    bookmarks = [b for b in capture.get('pa_bookmarks', ()) if pa_mhz and 'ticks' in b]
    if bookmarks:
        bm_group = builder.add_track('GPU Bookmarks', parent=root, rank=3)
        bm_tracks: dict[tuple[int, int], int] = {}
        for bm in bookmarks:
            key = (bm['fifo'], bm['channel'])
            if key not in bm_tracks:
                bm_tracks[key] = builder.add_track(
                    f"Bookmark {'B' if bm['fifo'] else 'A'}{bm['channel']}", parent=bm_group,
                )
            label = ', '.join(bm.get('names', ())) or bm.get('channel_name') or 'Bookmark'
            builder.add_instant(bm_tracks[key], to_ns(bm['ticks'] / pa_mhz), label, category='bookmark')
            counts['bookmarks'] += 1

    # 5. Native CPU/display PA bookmark spans
    if native_cpu['events'] and pa_mhz:
        disp_group = builder.add_track('Display & Native PA CPU', parent=root, rank=4)
        disp_tracks: dict[str, int] = {}
        for span in native_cpu['events']:
            name = span['name']
            if name not in disp_tracks:
                disp_tracks[name] = builder.add_track(name, parent=disp_group)
            start_ns = to_ns(span['start_ticks'] / pa_mhz)
            if 'end_ticks' in span:
                builder.add_slice(disp_tracks[name], start_ns, to_ns(span['end_ticks'] / pa_mhz),
                                  name, category='pa_cpu', annotations=span)
            else:
                builder.add_instant(disp_tracks[name], start_ns, name, category='pa_cpu', annotations=span)
            counts['native_cpu'] += 1

    work_tracks = {}
    for span in cpu_work:
        tid = span['thread_id']
        if tid not in work_tracks:
            work_tracks[tid] = builder.add_track(f'CPUX wall time TID {tid:#x}', parent=root, rank=5)
        builder.add_slice(work_tracks[tid], kernel_ns(span['start_us']), kernel_ns(span['end_us']),
                          'processing', category='cpux', annotations=span)
        counts['cpu_intervals'] += 1
    if scenes:
        track = builder.add_track('Application scene submissions', parent=root, rank=6)
        for scene in scenes:
            builder.add_instant(track, kernel_ns(scene['submitted_us']), 'Scene submission',
                                category='scene', annotations=scene)
            counts['native_scenes'] += 1

    summary = rzlv.summarize(capture, pid, source=path)
    quality = {key: summary[key] for key in (
        'collection_state', 'trace_complete', 'overflow_entries', 'batch_errors', 'pa_loss_records',
        'truncated_jobs', 'cpu_work_dropped', 'native_scene_dropped', 'buffer_wrapped'
    ) if key in summary}
    quality.update(native_cpu['skipped'])
    builder.add_instant(root, kernel_ns(first_us), 'GPU capture quality', category='capture',
                        annotations=quality)
    result = dict(kind='gpu_rzlv', path=str(path), counts=dict(counts), **quality)
    if capture.get('format') == 'PMON':
        return dict(result, clock_domain='pmon')
    clocks = capture['clocks']
    anchor_start = min(c['kernel_before_us'] for c in clocks)
    anchor_end = max(c['kernel_after_us'] for c in clocks)
    return dict(result, clock_domain='kernel', origin_ns=round(first_us * 1000),
                clock_anchors=len(clocks),
                max_clock_bracket_us=max(c['kernel_after_us'] - c['kernel_before_us'] for c in clocks),
                anchor_start_us=anchor_start, anchor_end_us=anchor_end,
                outside_anchor_jobs=sum(raw_us(j['start_us']) < anchor_start or raw_us(j['end_us']) > anchor_end
                                        for j in jobs),
                boot_id=int(metadata.get('boot_id', 0)) or None,
                run_id=int(metadata.get('run_id', 0)) or None)


def import_p2pf(
    builder: PftraceBuilder,
    path: Path,
    *,
    offset_ns: int = 0,
    align_start: bool = True,
    elf: Path | None = None,
    module: str | None = None,
    rank: int = 20,
) -> dict:
    """Import psp2prof whole-system .p2pf samples, blocked waits, and PMU counters."""
    import perf_data

    capture = perf_data.read_p2pf(path)
    hz = capture['hz'] or 1000
    period_ns = round(1_000_000_000 / hz)
    elf_syms = ElfSymbols(elf) if elf is not None else None
    mod_name = module or (elf.stem if elf is not None else None)
    kernel_mods = capture['modules'].get(perf_data.KERNEL_PID, [])

    # Precompute ELF relocation deltas per PID where --module matches.
    deltas: dict[int, tuple[int, list[tuple[int, int]]]] = {}
    if elf_syms is not None and elf_syms.text_vaddr is not None and mod_name:
        for pid, mods in capture['modules'].items():
            if pid == perf_data.KERNEL_PID:
                continue
            app_mods = [m for m in mods if m[3] == mod_name and (m[2] & 1)]
            if app_mods:
                deltas[pid] = (
                    min(m[0] for m in app_mods) - elf_syms.text_vaddr,
                    [(m[0], m[0] + m[1]) for m in app_mods],
                )

    def sym_name(pid: int, pc: int) -> str:
        pc &= ~1
        if pid in deltas and elf_syms is not None:
            delta, ranges = deltas[pid]
            if any(lo <= pc < hi for lo, hi in ranges):
                resolved = elf_syms.resolve(pc - delta)
                if resolved:
                    return resolved
        own = capture['modules'].get(pid, []) if pid != perf_data.KERNEL_PID else []
        for vaddr, memsz, _perms, name in own + kernel_mods:
            if vaddr <= pc < vaddr + memsz:
                return f'{name}+{pc - vaddr:#x}'
        return f'0x{pc:08x}'

    def thread_label(thid: int, pid: int) -> str:
        info = capture['threads'].get(thid)
        if info and info[1]:
            return info[1]
        return f'thread-0x{thid:08x}'

    root = builder.add_track(f'CPU Sampler (psp2prof {hz} Hz): {path.name}', rank=rank, explicit_child_ordering=True)
    counts = defaultdict(int)

    # A capture lasts at most 600 s, less than half a 32-bit us epoch.
    # Use the same reference even when the first WAIT follows a rollover.
    samples, waits = capture['samples'], capture['waits']
    reference = capture['reference_us']
    first = next((rows[0][0] for rows in (samples, waits) if rows), 0)
    anchor = first if reference is None else reference

    def wide_us(low):
        return anchor + ((low - anchor + (1 << 31)) % (1 << 32)) - (1 << 31)

    first_us = min((wide_us(rows[0][0]) for rows in (samples, waits) if rows), default=anchor)
    origin_us = first_us if align_start else 0

    def unwrap_series(raw_rows):
        for row in raw_rows:
            yield (wide_us(row[0]) - origin_us) * 1000 + offset_ns, row

    # 1. Sampled cores (coalesce consecutive samples of identical (core, thid, label) into slices)
    if samples:
        cores_group = builder.add_track('Sampled Cores', parent=root, rank=0, explicit_child_ordering=True)
        core_tracks: dict[int, int] = {}
        active: dict[int, list] = {}  # core -> [start_ns, last_ns, thid, pid, sym, count, callstack, in_svc]

        def flush_core(core: int):
            state = active.pop(core, None)
            if state is None:
                return
            start_ns, last_ns, thid, pid, sym, n, stack, in_svc = state
            end_ns = last_ns + period_ns
            tname = thread_label(thid, pid)
            builder.add_slice(
                core_tracks[core], start_ns, end_ns, f'{sym} [{tname}]',
                category='sample',
                annotations=dict(thread=tname, tid=f'0x{thid:x}', pid=f'0x{pid:x}',
                                 samples=n, in_syscall=in_svc),
                callstack=stack,
            )
            counts['sample_slices'] += 1

        max_gap_ns = int(period_ns * 2.5)
        for ts_ns, (when, pc, thid, pid, cpu_word, svc, user_pc, user_lr) in unwrap_series(samples):
            if pc == 0xFFFFFFFF:
                continue
            if pid == 0xFFFFFFFF:
                pid = perf_data.KERNEL_PID
            core = cpu_word & 3
            if core not in core_tracks:
                core_tracks[core] = builder.add_track(f'Core {core}', parent=cores_group, rank=core)
            sym = sym_name(pid, pc)
            in_svc = bool(svc & 0x80000000) and (pc & ~1) < 0x40000000
            stack = [sym]
            if in_svc:
                if user_pc >= 2:
                    stack.append(sym_name(pid, (user_pc & ~1) - 2))
                if user_lr >= 4:
                    stack.append(sym_name(pid, perf_data.caller(user_lr)))
            cur = active.get(core)
            if cur is not None and cur[2] == thid and cur[4] == sym and (ts_ns - cur[1]) <= max_gap_ns:
                cur[1] = ts_ns
                cur[5] += 1
            else:
                flush_core(core)
                active[core] = [ts_ns, ts_ns, thid, pid, sym, 1, stack, in_svc]
            counts['samples'] += 1
        for core in list(active):
            flush_core(core)

    # A WAIT is an observation. Even adjacent identical reads cannot establish
    # continuous ownership or the time of a state transition.
    if waits:
        from waits import STATUS, wait_type_name

        waits_group = builder.add_track('Thread state samples', parent=root, rank=1)
        wait_tracks: dict[int, int] = {}
        for ts_ns, row in unwrap_series(waits):
            _, thid, status, wait_type, wait_id, svc, user_pc, user_lr = row[:8]
            pid = capture['threads'].get(thid, (0, ''))[0]
            if thid not in wait_tracks:
                wait_tracks[thid] = builder.add_track(thread_label(thid, pid), parent=waits_group)
            obj = capture['wait_objects'].get((wait_id, wait_type))
            obj_name = obj[1] if obj and obj[1] else f'0x{wait_id:x}'
            state = STATUS.get(status, f'state={status:#x}' if status else 'unread')
            label = f'{wait_type_name(wait_type)}: {obj_name}' if status == 8 and wait_type else state
            builder.add_instant(wait_tracks[thid], ts_ns, label, category='wait',
                                annotations=dict(tid=thid, pid=pid, state=state, status=status,
                                                 wait_type=wait_type, wait_id=wait_id, svc=svc,
                                                 user_pc=user_pc, user_lr=user_lr, kcalls=[v for v in row[8:] if v]))
            counts['waits'] += 1

    # 3. PMU Counters (if captured with --pmu)
    pmu_rows = capture.get('pmu', ())
    if pmu_rows and samples:
        pmu_group = builder.add_track('PMU Counters', parent=root, rank=2)
        pmu_tracks: dict[tuple[int, str], int] = {}
        # Pair PMU reads by cpu_word sequence with sample timestamps.
        seq_ts: dict[int, int] = {}
        for ts_ns, row in unwrap_series(samples):
            seq_ts[row[4]] = ts_ns
        ev_names = [perf_data.PMU_EVENT_NAMES.get(ev, f'0x{ev:02x}') for ev in capture.get('pmu_events', ())]
        for pmu in pmu_rows:
            cpu_word = pmu[0]
            ts_ns = seq_ts.get(cpu_word)
            if ts_ns is None:
                continue
            core = cpu_word & 3
            for idx, name in enumerate(ev_names):
                key = (core, name)
                if key not in pmu_tracks:
                    pmu_tracks[key] = builder.add_track(f'Core {core}: {name}', parent=pmu_group, counter=True)
                builder.add_counter(pmu_tracks[key], ts_ns, pmu[1 + idx])
                counts['pmu'] += 1
            ckey = (core, 'cycles')
            if ckey not in pmu_tracks:
                pmu_tracks[ckey] = builder.add_track(f'Core {core}: cycles', parent=pmu_group, counter=True)
            builder.add_counter(pmu_tracks[ckey], ts_ns, pmu[7])
            counts['pmu'] += 1

    quality = {key: capture[key] for key in (
        'complete', 'dropped', 'wait_dropped', 'pmu_dropped', 'pmu_failed', 'pmu_refused',
        'stack_dropped', 'stack_skipped', 'watched', 'sampler_core', 'wait_stride'
    )}
    stride = capture['wait_stride']
    quality['nominal_wait_hz'] = hz / stride if stride else None
    quality['wait_representation'] = 'observations'
    quality['loss_free'] = capture['complete'] and not any(
        capture[key] for key in ('dropped', 'wait_dropped', 'pmu_dropped', 'stack_dropped'))
    builder.add_instant(root, (first_us - origin_us) * 1000 + offset_ns, 'Sampler capture quality',
                        category='capture', annotations=quality)
    last_us = max((wide_us(rows[-1][0]) for rows in (samples, waits) if rows), default=anchor)
    return dict(kind='p2pf', path=str(path), hz=hz, counts=dict(counts), clock_domain='kernel',
                observed_duration_us=last_us - first_us,
                origin_ns=first_us * 1000, reference_us=reference,
                boot_id=capture['boot_id'], run_id=capture['run_id'], **quality)


def import_battery(
    builder: PftraceBuilder,
    path: Path,
    *,
    offset_ns: int = 0,
    align_start: bool = True,
    rank: int = 30,
) -> dict:
    """Import Battery Monitor (.psp2battery / .xml) power, voltage, thermal & SoC counters."""
    import battery_monitor

    capture = battery_monitor.inspect_capture(path)
    columns, rows = battery_monitor.capture_timeseries(capture)
    root = builder.add_track(f'Battery & Power: {path.name}', rank=rank, explicit_child_ordering=True)
    tracks: dict[str, int] = {}
    counts = defaultdict(int)

    for col in columns:
        if col in ('time_s', 'timestamp'):
            continue
        unit = col.rsplit('_', 1)[1] if '_' in col else None
        tracks[col] = builder.add_track(col, parent=root, counter=True, counter_unit_name=unit)

    for row in rows:
        ts_ns = round(row['time_s'] * 1_000_000_000) + offset_ns
        for col, track in tracks.items():
            val = row.get(col)
            if isinstance(val, (int, float)):
                builder.add_counter(track, ts_ns, float(val))
                counts['samples'] += 1

    return dict(kind='battery', path=str(path), clock_domain='battery_elapsed', series=len(tracks), counts=dict(counts))


def _event_schema_lookup(schemas):
    """Build (title_id, cat_id) -> name and (title_id, type_id) -> name from Event Viewer XML."""
    cats: dict[tuple[str, int], str] = {}
    types: dict[tuple[str, int], str] = {}
    for entry in schemas:
        title = entry.get('title_id', '')
        try:
            root = ET.fromstring(entry['xml'])
        except ET.ParseError:
            continue
        for node in root.findall('.//categories/field'):
            if 'id' in node.attrib:
                cats[(title, int(node.attrib['id'], 0))] = node.attrib.get('eng') or node.attrib.get('name', '')
        for node in root.findall('.//types/field'):
            if 'id' in node.attrib:
                types[(title, int(node.attrib['id'], 0))] = node.attrib.get('eng') or node.attrib.get('name', '')
    return cats, types


def import_events(
    builder: PftraceBuilder,
    path: Path,
    *,
    offset_ns: int = 0,
    align_start: bool = True,
    rank: int = 40,
) -> dict:
    """Import Event Viewer (.psp2event) captures as per-title slice/instant tracks."""
    import event_capture
    import event_schema

    raw_doc = event_capture.read_capture(path.read_bytes())
    try:
        decoded_doc = event_schema.decode_capture(raw_doc)
        events = decoded_doc.get('events', ())
    except Exception:  # noqa: BLE001
        events = raw_doc.get('events', ())
    cats, types = _event_schema_lookup(raw_doc.get('schemas', ()))
    origin_us = min((ev['timestamp_us'] for ev in events), default=0) if align_start else 0

    root = builder.add_track(f'Event Viewer: {path.name}', rank=rank, explicit_child_ordering=True)
    title_tracks: dict[str, int] = {}
    counts = defaultdict(int)

    for ev in sorted(events, key=lambda row: row['timestamp_us']):
        title = ev.get('title_id') or 'Unknown'
        if title not in title_tracks:
            title_tracks[title] = builder.add_track(title, parent=root)
        cat_name = ev.get('category_name') or cats.get((title, ev['category'])) or f"cat {ev['category']}"
        type_name = ev.get('type_name') or types.get((title, ev['type'])) or f"type {ev['type']}"
        label = f'{cat_name}: {type_name}'
        ts_ns = (ev['timestamp_us'] - origin_us) * 1000 + offset_ns
        ann = dict(title_id=title, target_id=ev['target_id'], category=ev['category'],
                   type=ev['type'], duration_ms=ev['duration_ms'])
        if isinstance(ev.get('fields'), dict):
            for fkey, fval in ev['fields'].items():
                if fval is not None:
                    ann[f'field.{fkey}'] = fval
        if ev.get('payload_hex'):
            ann['payload_hex'] = ev['payload_hex'][:256]
        if ev['duration_ms'] > 0:
            builder.add_slice(title_tracks[title], ts_ns, ts_ns + ev['duration_ms'] * 1_000_000,
                              label, category=cat_name, annotations=ann)
            counts['slices'] += 1
        else:
            builder.add_instant(title_tracks[title], ts_ns, label, category=cat_name, annotations=ann)
            counts['instants'] += 1

    return dict(kind='events', path=str(path), clock_domain='event_viewer', counts=dict(counts))


# ---------------------------------------------------------------------------
# Auto-detection & pure-Python protobuf inspection helper
# ---------------------------------------------------------------------------

def detect_source_kind(path: Path) -> str:
    """Identify capture kind from file magic and structure."""
    head = path.read_bytes()[:64]
    if head.startswith(b'P2PF'):
        return 'p2pf'
    if head.startswith(b'EVNT'):
        return 'events'
    if head.startswith((b'RZLV', b'PMON')):
        return 'gpu_rzlv'
    if head.startswith(b'SQLite format 3\0'):
        return 'cpu_rzr'
    if head.startswith(b'rzrA'):
        from rzr import CPU, Document
        doc = Document(path.read_bytes())
        return 'cpu_rzr' if doc.find(CPU) is not None else 'gpu_rzlv'
    stripped = head.lstrip()
    if stripped.startswith(b'<?xml') or stripped.startswith(b'<'):
        sample = path.read_bytes()[:512]
        if b'<BatteryMonitor' in sample:
            return 'battery'
        if b'<RazorExport' in sample:
            return 'cpu_rzr'
    ext = path.suffix.lower()
    if ext == '.psp2battery':
        return 'battery'
    if ext == '.psp2event':
        return 'events'
    if ext == '.p2pf':
        return 'p2pf'
    if ext in ('.rzlv', '.pmon'):
        return 'gpu_rzlv'
    raise ValueError(f'Unrecognized capture format for Perfetto export: {path}')


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while offset < len(data):
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, offset
        shift += 7
    raise ValueError('Truncated protobuf varint')


def decode_proto_fields(data: bytes) -> list[tuple[int, int, object]]:
    """Decode raw protobuf wire fields as [(field_number, wire_type, value), ...]."""
    out = []
    offset = 0
    while offset < len(data):
        key, offset = _read_varint(data, offset)
        field_num, wire_type = key >> 3, key & 7
        if wire_type == 0:
            val, offset = _read_varint(data, offset)
        elif wire_type == 1:
            val = struct.unpack_from('<d', data, offset)[0]
            offset += 8
        elif wire_type == 2:
            length, offset = _read_varint(data, offset)
            val = data[offset:offset + length]
            offset += length
        elif wire_type == 5:
            val = struct.unpack_from('<I', data, offset)[0]
            offset += 4
        else:
            raise ValueError(f'Unsupported protobuf wire type {wire_type}')
        out.append((field_num, wire_type, val))
    return out


def align_sources(builder, sources, bounds, mode):
    """Apply one origin to kernel-clock sources. Other domains stay independent."""
    kernel = [s for s in sources if s['clock_domain'] == 'kernel']
    warnings = []
    result = dict(mode=mode, warnings=warnings)
    if len(sources) > 1 and (len(kernel) != len(sources) or mode == 'starts'):
        warnings.append('Independently timed inputs: their starts do not establish simultaneity.')
    if mode != 'starts' and len(kernel) > 1:
        for key in ('boot_id', 'run_id'):
            labels = {s[key] for s in kernel if s[key] is not None}
            if len(labels) > 1:
                raise ValueError(f'Conflicting {key} labels. Use --align-starts for a comparison.')
        matched = all(s['boot_id'] and s['run_id'] for s in kernel)
        result['kernel_identity'] = 'matching_labels' if matched else 'unverified'
        if not matched:
            warnings.append('Same boot and launch unverified. Check capture provenance before attributing delays.')
        if mode == 'raw' and any(s['kind'] == 'p2pf' and s['reference_us'] is None for s in kernel):
            warnings.append('Raw legacy P2PF timestamps omit any wraps before the first sample.')

    if mode == 'auto' and kernel:
        # Legacy P2PF has only the low 32 bits. Pick a congruent epoch only
        # when all available wide references agree, and report the assumption.
        wrap = (1 << 32) * 1000
        wide = [s['origin_ns'] for s in kernel if s['kind'] != 'p2pf' or s['reference_us'] is not None]
        for s in kernel:
            if s['kind'] != 'p2pf' or s['reference_us'] is not None or len(kernel) == 1:
                continue
            deltas = [t - s['origin_ns'] for t in (wide or [kernel[0]['origin_ns']])]
            epochs = {(d + wrap // 2) // wrap for d in deltas}
            if len(epochs) != 1 or any(d % wrap == wrap // 2 for d in deltas):
                raise ValueError('Ambiguous P2PF wrap epoch. Use --raw-timestamps or --align-starts.')
            s['inferred_epoch_shift_ns'] = epochs.pop() * wrap
            warnings.append(f"{s['path']}: legacy P2PF epoch inferred assuming starts within half a wrap.")
        starts = [s['origin_ns'] + s.get('inferred_epoch_shift_ns', 0) for s in kernel]
        result['kernel_origin_ns'] = min(starts)
        for s, start in zip(kernel, starts):
            s['start_delta_ns'] = start - result['kernel_origin_ns']
        for s, (begin, end) in zip(sources, bounds):
            builder.shift(begin, end, s.get('start_delta_ns', 0))
        if len(kernel) > 1:
            # Compare observed bounds, before any manual presentation offsets.
            windows = []
            for s, start in zip(kernel, starts):
                if s['kind'] == 'p2pf':
                    windows.append((start, start + s['observed_duration_us'] * 1000))
                else:
                    windows.append((s['anchor_start_us'] * 1000, s['anchor_end_us'] * 1000))
            overlap = min(end for _, end in windows) - max(begin for begin, _ in windows)
            result['common_window_ns'] = max(0, overlap)
            if overlap <= 0:
                warnings.append('No common interval across kernel clock anchors and sampler observations.')
    for s in sources:
        if s.get('complete') is False or s.get('loss_free') is False or s.get('trace_complete') is False:
            warnings.append(f"{s['path']}: incomplete capture or data loss. Inspect the source report.")
        if s.get('cpu_work_dropped') or s.get('native_scene_dropped') or s.get('truncated_jobs'):
            warnings.append(f"{s['path']}: missing application records or truncated GPU jobs.")
        if s.get('outside_anchor_jobs'):
            warnings.append(f"{s['path']}: GPU jobs extend beyond the recorded clock anchors.")
    if warnings:
        track = builder.add_track('Capture warnings')
        first = builder.first_timestamp()
        for warning in warnings:
            builder.add_instant(track, first, warning, category='capture')
    result['timeline_shift_ns'] = max(0, -builder.first_timestamp())
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('inputs', nargs='*', type=Path,
                        help='capture files (auto-detected: .rzr, .rzlv, .pmon, .p2pf, .psp2battery, .psp2event, Occam .db/.xml)')
    parser.add_argument('-o', '--out', type=Path, required=True, help='output Perfetto .pftrace path')
    parser.add_argument('--rzr', type=Path, action='append', default=[], help='explicit CPU .rzr or Occam export')
    parser.add_argument('--rzlv', type=Path, action='append', default=[], help='explicit GPU .rzlv, .pmon or GPU .rzr')
    parser.add_argument('--p2pf', type=Path, action='append', default=[], help='explicit psp2prof .p2pf capture')
    parser.add_argument('--battery', type=Path, action='append', default=[], help='explicit .psp2battery / XML capture')
    parser.add_argument('--events', type=Path, action='append', default=[], help='explicit .psp2event capture')
    parser.add_argument('--elf', type=Path, action='append', default=[], help='unstripped ELF(s) for symbolication')
    parser.add_argument('--module', help='main module name in .p2pf (default: ELF stem)')
    parser.add_argument('--pid', type=lambda v: int(v, 0), help='filter GPU .rzlv jobs/events by PID')
    parser.add_argument('--gpu-trace', type=int, metavar='SLOT', help='replay slot index for GPU .rzr')
    clocks = parser.add_mutually_exclusive_group()
    clocks.add_argument('--raw-timestamps', dest='alignment', action='store_const', const='raw',
                        help='retain native timestamps without inferring earlier wraps')
    clocks.add_argument('--align-starts', dest='alignment', action='store_const', const='starts',
                        help='compare separate runs by starting each source at zero')
    parser.set_defaults(alignment='auto')
    parser.add_argument('--rzr-offset-ms', type=float, default=0.0, help='time offset in ms for CPU .rzr sources')
    parser.add_argument('--rzlv-offset-ms', type=float, default=0.0, help='time offset in ms for GPU .rzlv sources')
    parser.add_argument('--p2pf-offset-ms', type=float, default=0.0, help='time offset in ms for .p2pf sources')
    parser.add_argument('--battery-offset-ms', type=float, default=0.0, help='time offset in ms for battery sources')
    parser.add_argument('--events-offset-ms', type=float, default=0.0, help='time offset in ms for event sources')
    args = parser.parse_args(argv)

    grouped: dict[str, list[Path]] = {
        'cpu_rzr': list(args.rzr),
        'gpu_rzlv': list(args.rzlv),
        'p2pf': list(args.p2pf),
        'battery': list(args.battery),
        'events': list(args.events),
    }
    for path in args.inputs:
        grouped[detect_source_kind(path)].append(path)

    if not any(grouped.values()):
        parser.error('Provide at least one capture input')

    builder = PftraceBuilder()
    sources, bounds = [], []
    elfs = tuple(args.elf)
    importers = {
        'cpu_rzr': (import_cpu_rzr, args.rzr_offset_ms, dict(elfs=elfs)),
        'gpu_rzlv': (import_gpu_rzlv, args.rzlv_offset_ms, dict(pid=args.pid, gpu_trace=args.gpu_trace)),
        'p2pf': (import_p2pf, args.p2pf_offset_ms, dict(elf=elfs[0] if elfs else None, module=args.module)),
        'battery': (import_battery, args.battery_offset_ms, {}),
        'events': (import_events, args.events_offset_ms, {}),
    }
    for kind, paths in grouped.items():
        importer, offset_ms, options = importers[kind]
        for path in paths:
            begin = builder.event_count
            source = importer(builder, path, offset_ns=round(offset_ms * 1e6), rank=10 * len(sources),
                              align_start=args.alignment != 'raw', **options)
            source['offset_ms'] = offset_ms
            sources.append(source)
            bounds.append((begin, builder.event_count))

    alignment = align_sources(builder, sources, bounds, args.alignment)
    blob = builder.build()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(blob)
    print(json.dumps(dict(
        output=str(args.out),
        bytes=len(blob),
        tracks=builder.track_count,
        events=builder.event_count,
        alignment=alignment,
        sources=sources,
    ), indent=2))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        sys.exit(f'pftrace_export: {error}')
