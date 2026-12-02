#!/usr/bin/env python3
"""Export PS Vita CPU profiles to Speedscope (.speedscope.json) and Firefox Profiler (.json/.json.gz).

Supports:
- Razor CPU captures (.rzr) and Occam SQLite/XML exports (Function Sampling,
  PFT call trees, UserMarkerRecord hierarchies, and ThreadBar/SyscallBar/UserMarkerBar)
- Whole-system psp2prof captures (.p2pf) with optional --elf and --kelf symbolication
- DTrace vita_prof.py / unwind_snapshots.py samples (.samples + .stacks.jsonl)

    vita-analyze flamegraph function-sampling.rzr --speedscope out.speedscope.json --firefox out.json.gz
    vita-analyze flamegraph sys.p2pf --elf app.elf --speedscope sys.speedscope.json
    vita-analyze flamegraph cfi.samples --elf app.elf --deci-log deci4p.log --firefox cfi.json.gz
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
import gzip
import json
from pathlib import Path
import sys

_ROOT = Path(__file__).resolve().parent.parent
for _sub in ('profile', 'razor', 'devkit'):
    _dir = str(_ROOT / _sub)
    if _dir not in sys.path:
        sys.path.insert(0, _dir)

from pftrace_export import ElfSymbols  # noqa: E402


# ---------------------------------------------------------------------------
# Intermediate profile model shared by Speedscope & Firefox Profiler writers
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FrameInfo:
    name: str
    file: str | None = None
    line: int | None = None
    category: int = 2  # 0=Other, 1=Idle, 2=User, 3=Syscall, 4=Kernel, 5=Marker


@dataclass
class MarkerSpan:
    name: str
    start_ms: float
    end_ms: float | None = None
    category: int = 5


@dataclass
class ThreadProfile:
    name: str
    pid: int = 0
    tid: int = 0
    process_name: str = 'PS Vita'
    is_main: bool = False
    unit: str = 'microseconds'  # Speedscope unit: microseconds, nanoseconds, none
    sample_interval_ms: float = 1.0
    # Sampled stacks: list of (timestamp_ms, weight_in_unit, [root_frame, ..., leaf_frame])
    samples: list[tuple[float, float, list[FrameInfo]]] = field(default_factory=list)
    # Evented intervals (strictly non-overlapping or nested): list of (start_unit, end_unit, FrameInfo)
    spans: list[tuple[float, float, FrameInfo]] = field(default_factory=list)
    # Firefox Profiler markers
    markers: list[MarkerSpan] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Loaders for .rzr, .p2pf, and DTrace .samples
# ---------------------------------------------------------------------------

def _read_threads_map(path: Path | None) -> dict[int, str]:
    names: dict[int, str] = {}
    if path is None:
        return names
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            try:
                names[int(parts[0], 16)] = parts[1].strip()
            except ValueError:
                pass
    return names


def load_rzr_profiles(path: Path, *, elfs: tuple[Path, ...] = ()) -> tuple[str, list[ThreadProfile]]:
    """Extract sampled/call-tree and timeline profiles from a CPU .rzr or Occam export."""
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
    processes = {row['ProcessId']: row.get('ProcessName') or f"PID 0x{row['ProcessId']:x}"
                 for row in tables.get('Process', ())}
    threads_meta = {row['ProcessThreadId']: row for row in tables.get('Thread', ())}
    funcs_by_addr = {row['FunctionAddress']: row for row in tables.get('Function', ())}
    modules_by_id = {row['ModuleId']: row.get('ModuleName') or '' for row in tables.get('Module', ())}
    syscalls = {row['SyscallId']: row.get('SyscallName') or f"syscall_{row['SyscallId']:#x}"
                for row in tables.get('Syscall', ())}

    profiles: list[ThreadProfile] = []

    # 0. Mode-6 Function Sampling PC hits (HitCount + Function + FunctionSource + Module)
    hit_counts = tables.get('HitCount', ())
    if hit_counts:
        sorted_funcs = sorted(
            ((r['FunctionAddress'], r['FunctionAddress'] + max(r.get('FunctionSize') or 0, 1), r)
             for r in tables.get('Function', ()) if r.get('FunctionAddress') is not None),
            key=lambda row: row[0],
        )
        fn_starts = [row[0] for row in sorted_funcs]
        lines_by_fn: dict[int, list[tuple[int, str, int]]] = defaultdict(list)
        for row in tables.get('FunctionSource', ()):
            if row.get('LineAddress') is not None and row.get('FunctionAddress') is not None:
                lines_by_fn[row['FunctionAddress']].append((
                    row['LineAddress'],
                    row.get('SourceFileName') or row.get('sSourceFileName') or '',
                    row.get('LineNumber') or 0,
                ))
        for entries in lines_by_fn.values():
            entries.sort(key=lambda item: item[0])

        game_pid = cap.get('GameProcessId', 0)
        game_name = processes.get(game_pid, path.stem)
        tp_hits = ThreadProfile(
            name='Function Sampling (PC Hits)',
            pid=game_pid, tid=0, process_name=game_name,
            is_main=True, unit='none', sample_interval_ms=1.0,
        )
        cursor_ms = 0.0
        for hit in sorted(hit_counts, key=lambda r: -(r.get('HitCount') or 0)):
            weight = float(hit.get('HitCount') or 0)
            if weight <= 0:
                continue
            addr = hit['Address']
            idx = bisect_right(fn_starts, addr) - 1
            if idx >= 0 and sorted_funcs[idx][0] <= addr < sorted_funcs[idx][1]:
                fn = sorted_funcs[idx][2]
                fname = fn.get('FunctionName') or fn.get('sFunctionName') or f'0x{addr:08x}'
                mname = modules_by_id.get(fn.get('ModuleId'), '') or game_name
                src_file = fn.get('SourceFileName') or fn.get('sSourceFileName') or None
                src_line = None
                fn_lines = lines_by_fn.get(fn['FunctionAddress'])
                if fn_lines:
                    lidx = bisect_right([item[0] for item in fn_lines], addr) - 1
                    if lidx >= 0:
                        _, lfile, lnum = fn_lines[lidx]
                        src_file = lfile or src_file
                        src_line = lnum or None
                stack = [
                    FrameInfo(name=mname, category=2),
                    FrameInfo(name=fname, file=src_file or mname, line=src_line, category=2),
                ]
            elif addr < 0x40000000:
                stack = [
                    FrameInfo(name='[kernel]', category=4),
                    FrameInfo(name=f'kernel+0x{addr:08x}', file='[kernel]', category=4),
                ]
            else:
                stack = [
                    FrameInfo(name='[unmapped]', category=0),
                    FrameInfo(name=f'0x{addr:08x}', category=0),
                ]
            tp_hits.samples.append((cursor_ms, weight, stack))
            cursor_ms += weight
        if tp_hits.samples:
            profiles.append(tp_hits)

    # 1. FunctionRecord trees (PFT call trees!)
    fn_records = tables.get('FunctionRecord', ())
    if fn_records:
        by_id = {row['FunctionRecordId']: row for row in fn_records}

        def frame_for_record(row) -> FrameInfo:
            name = row.get('ObjectName') or row.get('sObjectName') or f"func_{row.get('ObjectId', 0):#x}"
            addr = row.get('ObjectId')
            fmeta = funcs_by_addr.get(addr) if addr is not None else None
            src = (fmeta.get('SourceFileName') or fmeta.get('sSourceFileName')) if fmeta else None
            if not src and fmeta and fmeta.get('ModuleId') in modules_by_id:
                src = modules_by_id[fmeta['ModuleId']] or None
            return FrameInfo(name=name, file=src, category=2)

        def stack_for_record(rec_id: int) -> list[FrameInfo]:
            chain = []
            seen = set()
            cur_id = rec_id
            while cur_id and cur_id in by_id and cur_id not in seen:
                seen.add(cur_id)
                row = by_id[cur_id]
                chain.append(frame_for_record(row))
                cur_id = row.get('ParentFunctionRecordId', 0)
            chain.reverse()
            return chain

        grouped: dict[tuple[int, int], list] = defaultdict(list)
        for row in fn_records:
            grouped[(row.get('ScheduledObjectTypeId', 0), row.get('ScheduledObjectId', 0))].append(row)

        use_time = any((row.get('ExclusiveTime') or 0) > 0 for row in fn_records)
        unit = 'microseconds' if use_time else 'none'

        for (obj_type, obj_id), rows in sorted(grouped.items()):
            tmeta = threads_meta.get(obj_id, {}) if obj_type == 3 else {}
            pid = tmeta.get('ProcessId', cap.get('GameProcessId', 0))
            tid = tmeta.get('ThreadId', obj_id)
            pname = processes.get(pid, f'PID 0x{pid:x}')
            tname = tmeta.get('ThreadName') or (f'Thread 0x{tid:x}' if obj_type == 3 else 'All Threads')
            tp = ThreadProfile(
                name=f'{tname} (Functions)',
                pid=pid, tid=tid, process_name=pname,
                is_main=(len(profiles) == 0),
                unit=unit,
                sample_interval_ms=1.0,
            )
            cursor_ms = 0.0
            for row in rows:
                if use_time:
                    weight_ticks = row.get('ExclusiveTime') or 0
                    if weight_ticks <= 0:
                        continue
                    weight = weight_ticks * 1_000_000.0 / clock_hz
                    step_ms = weight / 1000.0
                else:
                    weight = float(row.get('ExclusiveHitCount') or row.get('InclusiveHitCount') or 0)
                    if weight <= 0:
                        continue
                    step_ms = weight
                stack = stack_for_record(row['FunctionRecordId'])
                if stack:
                    tp.samples.append((cursor_ms, weight, stack))
                    cursor_ms += max(step_ms, 0.001)
            if tp.samples:
                profiles.append(tp)

    # 2. UserMarkerRecord call trees if present
    marker_recs = tables.get('UserMarkerRecord', ())
    if marker_recs:
        by_id = {row['UserMarkerRecordId']: row for row in marker_recs}
        grouped_m: dict[tuple[int, int], list] = defaultdict(list)
        for row in marker_recs:
            grouped_m[(row.get('ScheduledObjectTypeId', 0), row.get('ScheduledObjectId', 0))].append(row)
        for (obj_type, obj_id), rows in sorted(grouped_m.items()):
            tmeta = threads_meta.get(obj_id, {}) if obj_type == 3 else {}
            pid = tmeta.get('ProcessId', cap.get('GameProcessId', 0))
            tid = tmeta.get('ThreadId', obj_id)
            pname = processes.get(pid, f'PID 0x{pid:x}')
            tname = tmeta.get('ThreadName') or 'Markers'
            tp = ThreadProfile(
                name=f'{tname} (User Markers)', pid=pid, tid=tid, process_name=pname,
                unit='microseconds', sample_interval_ms=1.0,
            )
            cursor_ms = 0.0
            for row in rows:
                excl = row.get('ExclusiveTime') or 0
                if excl <= 0:
                    continue
                weight_us = excl * 1_000_000.0 / clock_hz
                chain = []
                seen = set()
                cur_id = row['UserMarkerRecordId']
                while cur_id and cur_id in by_id and cur_id not in seen:
                    seen.add(cur_id)
                    cur = by_id[cur_id]
                    mname = cur.get('ObjectName') or cur.get('sObjectName') or f'Marker #{cur_id}'
                    chain.append(FrameInfo(name=mname, category=5))
                    cur_id = cur.get('ParentUserMarkerRecordId', 0)
                chain.reverse()
                if chain:
                    tp.samples.append((cursor_ms, weight_us, chain))
                    cursor_ms += weight_us / 1000.0
            if tp.samples:
                profiles.append(tp)

    # 3. ThreadBar / SyscallBar / UserMarkerBar timeline spans (especially for full-trace.rzr!)
    thread_bars = tables.get('ThreadBar', ())
    syscall_bars = tables.get('SyscallBar', ())
    marker_bars = tables.get('UserMarkerBar', ())
    if thread_bars or syscall_bars or marker_bars:
        all_starts = [r['Start'] for r in thread_bars] + [r['Start'] for r in syscall_bars] + [r['Start'] for r in marker_bars]
        origin = min(all_starts) if all_starts else 0

        def to_us(tick: int) -> float:
            return (tick - origin) * 1_000_000.0 / clock_hz

        bars_by_thread: dict[int, list] = defaultdict(list)
        for row in thread_bars:
            bars_by_thread[row['ProcessThreadId']].append(row)
        syscalls_by_thread: dict[int, list] = defaultdict(list)
        for row in syscall_bars:
            syscalls_by_thread[row['ProcessThreadId']].append(row)
        markers_by_thread: dict[int, list] = defaultdict(list)
        for row in marker_bars:
            if row.get('ScheduledObjectTypeId', 3) == 3:
                markers_by_thread[row.get('ScheduledObjectId', 0)].append(row)

        # Rank threads by total running duration descending so busiest threads come first.
        def thread_weight(pt_id: int) -> int:
            return sum(max(0, r['Stop'] - r['Start']) for r in bars_by_thread.get(pt_id, ()))

        all_pt_ids = sorted(
            set(bars_by_thread) | set(syscalls_by_thread) | set(markers_by_thread),
            key=thread_weight, reverse=True,
        )
        for pt_id in all_pt_ids:
            tmeta = threads_meta.get(pt_id, {})
            pid = tmeta.get('ProcessId', 0)
            tid = tmeta.get('ThreadId', pt_id)
            pname = processes.get(pid, f'PID 0x{pid:x}')
            tname = tmeta.get('ThreadName') or f'Thread 0x{tid:x}'
            is_idle = bool(tmeta.get('IsKernelIdle'))
            tp = ThreadProfile(
                name=f'{tname} ({pname})', pid=pid, tid=tid, process_name=pname,
                is_main=(len(profiles) == 0), unit='microseconds', sample_interval_ms=1.0,
            )
            for row in sorted(bars_by_thread.get(pt_id, ()), key=lambda r: (r['Start'], r['Stop'])):
                s_us, e_us = to_us(row['Start']), to_us(row['Stop'])
                if e_us <= s_us:
                    continue
                core = row.get('CpuCoreId', 0)
                fr = FrameInfo(
                    name=f'Idle (Core {core})' if is_idle else f'{tname} [Core {core}]',
                    file=pname, category=1 if is_idle else 2,
                )
                tp.spans.append((s_us, e_us, fr))
                tp.samples.append((s_us / 1000.0, e_us - s_us, [fr]))
            for row in sorted(syscalls_by_thread.get(pt_id, ()), key=lambda r: (r['Start'], r['Stop'])):
                s_us, e_us = to_us(row['Start']), to_us(row['Stop'])
                sname = syscalls.get(row['SyscallId'], f"syscall_{row['SyscallId']:#x}")
                tp.markers.append(MarkerSpan(name=sname, start_ms=s_us / 1000.0, end_ms=e_us / 1000.0, category=3))
                if not tp.spans and e_us > s_us:
                    fr = FrameInfo(name=sname, category=3)
                    tp.spans.append((s_us, e_us, fr))
                    tp.samples.append((s_us / 1000.0, e_us - s_us, [fr]))
            for row in sorted(markers_by_thread.get(pt_id, ()), key=lambda r: (r['Start'], r.get('StackLevel', 0))):
                s_us, e_us = to_us(row['Start']), to_us(row['Stop'])
                mname = row.get('UserMarkerName') or row.get('sUserMarkerName') or f"Marker #{row['UserMarkerBarId']}"
                tp.markers.append(MarkerSpan(name=mname, start_ms=s_us / 1000.0, end_ms=e_us / 1000.0, category=5))
            if tp.samples or tp.spans:
                profiles.append(tp)

    return path.name, profiles


def load_p2pf_profiles(
    path: Path,
    *,
    elf: Path | None = None,
    module: str | None = None,
    kelfs: dict[str, Path] | None = None,
) -> tuple[str, list[ThreadProfile]]:
    """Extract per-thread sampled call-stack profiles from a psp2prof .p2pf capture."""
    import perf_data

    capture = perf_data.read_p2pf(path)
    hz = capture['hz'] or 1000
    period_us = 1_000_000.0 / hz
    elf_syms = ElfSymbols(elf) if elf is not None else None
    kelf_syms = {name: ElfSymbols(p) for name, p in (kelfs or {}).items()}
    mod_name = module or (elf.stem if elf is not None else None)
    kernel_mods = capture['modules'].get(perf_data.KERNEL_PID, [])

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

    def resolve_frame(pid: int, pc: int) -> FrameInfo:
        addr = pc & ~1
        if pid in deltas and elf_syms is not None:
            delta, ranges = deltas[pid]
            if any(lo <= addr < hi for lo, hi in ranges):
                sym = elf_syms.resolve(addr - delta)
                if sym:
                    return FrameInfo(name=sym, file=elf.name, category=2)
        own = capture['modules'].get(pid, []) if pid != perf_data.KERNEL_PID else []
        for vaddr, memsz, _perms, name in own:
            if vaddr <= addr < vaddr + memsz:
                return FrameInfo(name=f'{name}+{addr - vaddr:#x}', file=name, category=2)
        for vaddr, memsz, _perms, name in kernel_mods:
            if vaddr <= addr < vaddr + memsz:
                if name in kelf_syms and kelf_syms[name].text_vaddr is not None:
                    sym = kelf_syms[name].resolve(addr - vaddr + kelf_syms[name].text_vaddr)
                    if sym:
                        return FrameInfo(name=sym, file=name, category=4)
                return FrameInfo(name=f'{name}+{addr - vaddr:#x}', file=name, category=4)
        return FrameInfo(name=f'0x{addr:08x}', category=4 if addr < 0x40000000 else 2)

    by_thread: dict[tuple[int, int], ThreadProfile] = {}
    samples = capture['samples']
    first = samples[0][0] if samples else 0
    epoch, last = 0, first

    for when, pc, thid, pid, cpu_word, svc, user_pc, user_lr in samples:
        if when < last and last - when > 0x80000000:
            epoch += 1 << 32
        last = when
        if pc == 0xFFFFFFFF:
            continue
        if pid == 0xFFFFFFFF:
            pid = perf_data.KERNEL_PID
        ts_ms = (epoch + when - first) / 1000.0
        key = (pid, thid)
        if key not in by_thread:
            tname = capture['threads'].get(thid, (pid, ''))[1] or f'thread-0x{thid:08x}'
            own = capture['modules'].get(pid, [])
            pname = 'kernel' if pid == perf_data.KERNEL_PID else (own[0][3] if own else f'pid-0x{pid:x}')
            by_thread[key] = ThreadProfile(
                name=f'{tname} ({pname})', pid=pid, tid=thid, process_name=pname,
                unit='microseconds', sample_interval_ms=period_us / 1000.0,
            )
        leaf = resolve_frame(pid, pc)
        # Outer-to-inner order: [caller, syscall_stub, kernel_leaf]
        stack: list[FrameInfo] = []
        if (svc & 0x80000000) and (pc & ~1) < 0x40000000:
            if user_lr >= 4:
                stack.append(resolve_frame(pid, perf_data.caller(user_lr)))
            if user_pc >= 2:
                stub = resolve_frame(pid, (user_pc & ~1) - 2)
                stack.append(FrameInfo(name=stub.name, file=stub.file, category=3))
        stack.append(leaf)
        by_thread[key].samples.append((ts_ms, period_us, stack))

    profiles = sorted(by_thread.values(), key=lambda tp: len(tp.samples), reverse=True)
    if profiles:
        profiles[0].is_main = True
    return path.name, profiles


def load_dtrace_samples_profiles(
    path: Path,
    *,
    elf: Path | None = None,
    deci_log: Path | None = None,
    pid: int | None = None,
    base: int | None = None,
    hz: int | None = None,
    threads_file: Path | None = None,
) -> tuple[str, list[ThreadProfile]]:
    """Extract per-thread sampled call-stack profiles from vita_prof / unwind_snapshots .samples."""
    import perf_data
    from vita_prof import loadp_launch

    rows = perf_data.read_samples(path)
    stacks_map = perf_data.read_stacks(path.with_suffix('.stacks.jsonl'))
    if not stacks_map:
        stacks_map = perf_data.read_stacks(path.with_suffix('.cfi.jsonl'))
    thread_names = _read_threads_map(threads_file)

    launch_pid, launch_base, comm = (None, None, path.stem)
    if deci_log is not None:
        launch_pid, launch_base, comm = loadp_launch(deci_log)
    target_pid = pid if pid is not None else (launch_pid or (rows[0][5] if rows else 0))
    target_base = base if base is not None else launch_base

    elf_syms = ElfSymbols(elf) if elf is not None else None
    delta = 0
    if elf_syms is not None and elf_syms.text_vaddr is not None and target_base is not None:
        delta = target_base - elf_syms.text_vaddr

    sample_hz = hz or (199 if stacks_map else 997)
    period_us = 1_000_000.0 / sample_hz

    def resolve_frame(pc: int, *, kernel: bool = False) -> FrameInfo:
        addr = pc & ~1
        if kernel:
            return FrameInfo(name=f'kernel+0x{addr:08x}', file='[kernel]', category=4)
        if elf_syms is not None:
            sym = elf_syms.resolve(addr - delta)
            if sym:
                return FrameInfo(name=sym, file=elf.name, category=2)
        return FrameInfo(name=f'0x{addr:08x}', category=2)

    by_thread: dict[tuple[int, int], ThreadProfile] = {}
    origin_ns = rows[0][1] if rows else 0

    for idx, (cpu, ts_ns, upc, kpc, tid, row_pid) in enumerate(rows):
        ts_ms = (ts_ns - origin_ns) / 1_000_000.0
        key = (row_pid or target_pid, tid)
        if key not in by_thread:
            tname = thread_names.get(tid) or f'thread-0x{tid:08x}'
            by_thread[key] = ThreadProfile(
                name=f'{tname} ({comm})', pid=key[0], tid=tid, process_name=comm,
                unit='microseconds', sample_interval_ms=period_us / 1000.0,
            )
        raw_frames = stacks_map.get(idx)
        if raw_frames:
            # stacks.jsonl stores [interrupted_pc, return_addr_1, ..., outermost_caller]
            stack: list[FrameInfo] = []
            for depth, addr in enumerate(reversed(raw_frames)):
                is_leaf = depth == len(raw_frames) - 1
                lookup = addr if is_leaf else perf_data.caller(addr)
                stack.append(resolve_frame(lookup, kernel=False))
            if kpc:
                stack.append(resolve_frame(kpc, kernel=True))
        else:
            stack = []
            if upc:
                stack.append(resolve_frame(upc, kernel=False))
            if kpc:
                stack.append(resolve_frame(kpc, kernel=True))
            if not stack:
                stack.append(FrameInfo(name='[idle]', category=1))
        by_thread[key].samples.append((ts_ms, period_us, stack))

    profiles = sorted(by_thread.values(), key=lambda tp: len(tp.samples), reverse=True)
    if profiles:
        profiles[0].is_main = True
    return path.name, profiles


# ---------------------------------------------------------------------------
# Speedscope v0.0.1 writer
# ---------------------------------------------------------------------------

def build_speedscope(title: str, profiles: list[ThreadProfile]) -> dict:
    """Build a Speedscope v0.0.1 document (sampled + evented profiles)."""
    frame_index: dict[tuple[str, str | None, int | None], int] = {}
    shared_frames: list[dict] = []

    def intern_frame(fr: FrameInfo) -> int:
        key = (fr.name, fr.file, fr.line)
        idx = frame_index.get(key)
        if idx is None:
            idx = len(shared_frames)
            frame_index[key] = idx
            entry: dict = {'name': fr.name}
            if fr.file:
                entry['file'] = fr.file
            if fr.line is not None:
                entry['line'] = fr.line
            shared_frames.append(entry)
        return idx

    ss_profiles: list[dict] = []
    for tp in profiles:
        if tp.spans:
            # Emit strictly non-overlapping evented profile for timeline bars.
            ordered = sorted(tp.spans, key=lambda s: (s[0], s[1]))
            events = []
            last_end = 0.0
            for start, end, fr in ordered:
                s = max(start, last_end)
                e = max(end, s)
                if e <= s:
                    continue
                fid = intern_frame(fr)
                events.append({'type': 'O', 'at': round(s, 3), 'frame': fid})
                events.append({'type': 'C', 'at': round(e, 3), 'frame': fid})
                last_end = e
            if events:
                ss_profiles.append({
                    'type': 'evented',
                    'name': tp.name,
                    'unit': tp.unit,
                    'startValue': events[0]['at'],
                    'endValue': events[-1]['at'],
                    'events': events,
                })
                continue
        if tp.samples:
            samples_out = []
            weights_out = []
            total = 0.0
            for _ts_ms, weight, stack in tp.samples:
                if weight <= 0 or not stack:
                    continue
                samples_out.append([intern_frame(fr) for fr in stack])
                w = round(weight, 6)
                weights_out.append(w)
                total += w
            if samples_out:
                ss_profiles.append({
                    'type': 'sampled',
                    'name': tp.name,
                    'unit': tp.unit,
                    'startValue': 0,
                    'endValue': round(total, 6),
                    'samples': samples_out,
                    'weights': weights_out,
                })

    return {
        '$schema': 'https://www.speedscope.app/file-format-schema.json',
        'version': '0.0.1',
        'exporter': 'vita-devkit-tools flamegraph_export.py',
        'name': title,
        'activeProfileIndex': 0,
        'shared': {'frames': shared_frames},
        'profiles': ss_profiles,
    }


# ---------------------------------------------------------------------------
# Firefox Profiler v79 Processed Profile writer
# ---------------------------------------------------------------------------

FF_CATEGORIES = [
    {'name': 'Other', 'color': 'grey', 'subcategories': ['Other']},
    {'name': 'Idle', 'color': 'transparent', 'subcategories': ['Other']},
    {'name': 'User Code', 'color': 'blue', 'subcategories': ['Other']},
    {'name': 'Syscall', 'color': 'orange', 'subcategories': ['Other']},
    {'name': 'Kernel', 'color': 'red', 'subcategories': ['Other']},
    {'name': 'Marker', 'color': 'green', 'subcategories': ['Other']},
]

# FrameFlag / FuncFlag constants from firefox-devtools/profiler src/types/profile.ts
FRAME_FLAG_HAS_CATEGORY = 1 << 2
FRAME_FLAG_HAS_LINE = 1 << 4
FUNC_FLAG_HAS_SOURCE = 1 << 3
FUNC_FLAG_HAS_LINE = 1 << 4


def build_firefox_profile(title: str, profiles: list[ThreadProfile]) -> dict:
    """Build a Firefox Profiler Processed Profile (version 79) JSON object."""
    strings: list[str] = []
    string_idx: dict[str, int] = {}

    def intern_str(text: str) -> int:
        idx = string_idx.get(text)
        if idx is None:
            idx = len(strings)
            string_idx[text] = idx
            strings.append(text)
        return idx

    sources = {
        'id': [], 'filename': [], 'startLine': [], 'startColumn': [],
        'sourceMapURL': [], 'content': [], 'generatedSource': [], 'length': 0,
    }
    source_idx: dict[str, int] = {}

    def intern_source(filename: str) -> int:
        idx = source_idx.get(filename)
        if idx is None:
            idx = sources['length']
            source_idx[filename] = idx
            sources['id'].append(None)
            sources['filename'].append(intern_str(filename))
            sources['startLine'].append(1)
            sources['startColumn'].append(1)
            sources['sourceMapURL'].append(None)
            sources['content'].append(None)
            sources['generatedSource'].append(None)
            sources['length'] += 1
        return idx

    func_table = {
        'flags': [], 'name': [], 'resource': [], 'source': [],
        'lineNumber': [], 'columnNumber': [], 'originalLocation': [], 'length': 0,
    }
    func_idx: dict[tuple[str, str | None], int] = {}

    def intern_func(name: str, file_name: str | None) -> int:
        key = (name, file_name)
        idx = func_idx.get(key)
        if idx is None:
            idx = func_table['length']
            func_idx[key] = idx
            flags = FUNC_FLAG_HAS_SOURCE if file_name else 0
            src = intern_source(file_name) if file_name else -1
            func_table['flags'].append(flags)
            func_table['name'].append(intern_str(name))
            func_table['resource'].append(-1)
            func_table['source'].append(src)
            func_table['lineNumber'].append(0)
            func_table['columnNumber'].append(0)
            func_table['originalLocation'].append(-1)
            func_table['length'] += 1
        return idx

    frame_table = {
        'flags': [], 'address': [], 'category': [], 'subcategory': [],
        'func': [], 'lib': [], 'nativeSymbol': [], 'innerWindowID': [],
        'line': [], 'column': [], 'originalLocation': [], 'length': 0,
    }
    frame_idx: dict[FrameInfo, int] = {}

    def intern_frame(fr: FrameInfo) -> int:
        idx = frame_idx.get(fr)
        if idx is None:
            idx = frame_table['length']
            frame_idx[fr] = idx
            fn = intern_func(fr.name, fr.file)
            flags = FRAME_FLAG_HAS_CATEGORY | (FRAME_FLAG_HAS_LINE if fr.line is not None else 0)
            frame_table['flags'].append(flags)
            frame_table['address'].append(0)
            frame_table['category'].append(fr.category)
            frame_table['subcategory'].append(0)
            frame_table['func'].append(fn)
            frame_table['lib'].append(-1)
            frame_table['nativeSymbol'].append(-1)
            frame_table['innerWindowID'].append(0)
            frame_table['line'].append(fr.line if fr.line is not None else 0)
            frame_table['column'].append(0)
            frame_table['originalLocation'].append(-1)
            frame_table['length'] += 1
        return idx

    stack_table = {'frame': [], 'prefixOffset': [], 'length': 0}
    stack_idx: dict[tuple[int | None, int], int] = {}

    def intern_stack(frames: list[FrameInfo]) -> int | None:
        parent: int | None = None
        for fr in frames:
            fid = intern_frame(fr)
            key = (parent, fid)
            cur = stack_idx.get(key)
            if cur is None:
                cur = stack_table['length']
                stack_idx[key] = cur
                stack_table['frame'].append(fid)
                stack_table['prefixOffset'].append(0 if parent is None else cur - parent)
                stack_table['length'] += 1
            parent = cur
        return parent

    ff_threads = []
    intervals = [tp.sample_interval_ms for tp in profiles if tp.sample_interval_ms > 0]
    base_interval = min(intervals) if intervals else 1.0

    for tp in profiles:
        s_stacks: list[int | None] = []
        s_times: list[float] = []
        s_weights: list[float] = []
        for ts_ms, weight, stack in tp.samples:
            sid = intern_stack(stack)
            if sid is None:
                continue
            s_stacks.append(sid)
            s_times.append(round(ts_ms, 6))
            if tp.unit == 'microseconds':
                s_weights.append(round(weight / 1000.0, 6))
            else:
                s_weights.append(round(weight, 6))

        m_data, m_name, m_start, m_end, m_phase, m_cat = [], [], [], [], [], []
        for m in tp.markers:
            m_name.append(intern_str(m.name))
            m_start.append(round(m.start_ms, 6))
            if m.end_ms is not None and m.end_ms > m.start_ms:
                m_end.append(round(m.end_ms, 6))
                m_phase.append(1)  # INTERVAL
            else:
                m_end.append(0.0)
                m_phase.append(0)  # INSTANT
            m_cat.append(m.category)
            m_data.append({'type': 'Text', 'name': m.name})

        weight_type = 'tracing-ms' if tp.unit == 'microseconds' else 'samples'
        ff_threads.append({
            'processType': 'default',
            'processName': tp.process_name,
            'processStartupTime': 0,
            'processShutdownTime': None,
            'registerTime': 0,
            'unregisterTime': None,
            'pausedRanges': [],
            'name': tp.name,
            'isMainThread': tp.is_main,
            'pid': str(tp.pid),
            'tid': tp.tid,
            'samples': {
                'stack': s_stacks,
                'time': s_times,
                'weight': s_weights,
                'weightType': weight_type,
                'length': len(s_stacks),
            },
            'markers': {
                'data': m_data,
                'name': m_name,
                'startTime': m_start,
                'endTime': m_end,
                'phase': m_phase,
                'category': m_cat,
                'length': len(m_name),
            },
        })

    return {
        'meta': {
            'interval': round(base_interval, 6),
            'startTime': 0,
            'abi': 'arm-vita-eabi',
            'misc': title,
            'oscpu': 'ARM Cortex-A9 (PS Vita)',
            'platform': 'PS Vita',
            'processType': 0,
            'extensions': {'id': [], 'name': [], 'baseURL': [], 'length': 0},
            'categories': FF_CATEGORIES,
            'product': f'PS Vita — {title}',
            'stackwalk': 1,
            'toolkit': 'vita-devkit-tools',
            'version': 38,
            'preprocessedProfileVersion': 79,
            'appBuildID': '',
            'sourceURL': '',
            'physicalCPUs': 4,
            'logicalCPUs': 4,
            'CPUName': 'ARM Cortex-A9 MP4',
            'symbolicated': True,
            'markerSchema': [{
                'name': 'Text',
                'display': ['marker-chart', 'marker-table'],
                'fields': [{'key': 'name', 'label': 'Details', 'format': 'string'}],
            }],
        },
        'libs': [],
        'pages': [],
        'shared': {
            'stackTable': stack_table,
            'frameTable': frame_table,
            'funcTable': func_table,
            'resourceTable': {'name': [], 'host': [], 'type': [], 'length': 0},
            'nativeSymbols': {'libIndex': [], 'address': [], 'name': [], 'functionSize': [], 'length': 0},
            'sources': sources,
            'stringArray': strings,
            'sourceLocationTable': {'source': [], 'line': [], 'column': [], 'length': 0},
        },
        'threads': ff_threads,
    }


def detect_profile_kind(path: Path) -> str:
    head = path.read_bytes()[:64]
    if head.startswith(b'P2PF'):
        return 'p2pf'
    if head.startswith((b'rzrA', b'SQLite format 3\0')):
        return 'rzr'
    if head.lstrip().startswith((b'<?xml', b'<RazorExport')):
        return 'rzr'
    if head.startswith(b'cpu ') or b'timestamp' in head.splitlines()[0]:
        return 'dtrace'
    raise ValueError(f'Unsupported profile input format: {path}')


def parse_kelf(text: str) -> tuple[str, Path]:
    name, sep, raw_path = text.partition('=')
    if not sep or not name or not raw_path:
        raise argparse.ArgumentTypeError('Expected MODULE=ELF')
    return name, Path(raw_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('input', type=Path, help='CPU .rzr, Occam .db/.xml, psp2prof .p2pf, or DTrace .samples')
    parser.add_argument('--speedscope', type=Path, help='write Speedscope v0.0.1 JSON (.speedscope.json)')
    parser.add_argument('--firefox', type=Path, help='write Firefox Profiler v79 JSON (.json or .json.gz)')
    parser.add_argument('--elf', type=Path, action='append', default=[], help='unstripped ELF(s) for symbolication')
    parser.add_argument('--kelf', type=parse_kelf, action='append', default=[], metavar='MODULE=ELF',
                        help='kernel module ELF for .p2pf symbolication (repeatable)')
    parser.add_argument('--module', help='main module name in .p2pf (default: ELF stem)')
    parser.add_argument('--deci-log', type=Path, help='deci4p.log for DTrace .samples PID/base lookup')
    parser.add_argument('--pid', type=lambda v: int(v, 0), help='override PID for DTrace .samples')
    parser.add_argument('--base', type=lambda v: int(v, 0), help='override text load base for DTrace .samples')
    parser.add_argument('--hz', type=int, help='override sampling frequency for DTrace .samples')
    parser.add_argument('--threads', type=Path, help='TID NAME file for DTrace .samples')
    args = parser.parse_args(argv)

    if args.speedscope is None and args.firefox is None:
        parser.error('Specify at least one of --speedscope or --firefox')

    kind = detect_profile_kind(args.input)
    elfs = tuple(args.elf)
    primary_elf = elfs[0] if elfs else None
    if kind == 'rzr':
        title, profiles = load_rzr_profiles(args.input, elfs=elfs)
    elif kind == 'p2pf':
        title, profiles = load_p2pf_profiles(args.input, elf=primary_elf, module=args.module, kelfs=dict(args.kelf))
    else:
        title, profiles = load_dtrace_samples_profiles(
            args.input, elf=primary_elf, deci_log=args.deci_log,
            pid=args.pid, base=args.base, hz=args.hz, threads_file=args.threads,
        )

    if not profiles:
        raise ValueError(f'No profile samples or timeline bars found in {args.input}')

    summary: dict = {
        'input': str(args.input),
        'kind': kind,
        'profiles': len(profiles),
        'total_samples': sum(len(tp.samples) for tp in profiles),
    }

    if args.speedscope is not None:
        ss = build_speedscope(title, profiles)
        args.speedscope.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(ss, separators=(',', ':'), allow_nan=False)
        args.speedscope.write_text(payload + '\n', encoding='utf-8')
        summary['speedscope'] = {
            'file': str(args.speedscope),
            'bytes': args.speedscope.stat().st_size,
            'frames': len(ss['shared']['frames']),
            'profiles': len(ss['profiles']),
        }

    if args.firefox is not None:
        ff = build_firefox_profile(title, profiles)
        args.firefox.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = json.dumps(ff, separators=(',', ':'), allow_nan=False).encode('utf-8')
        if args.firefox.suffix.lower() == '.gz':
            with gzip.open(args.firefox, 'wb') as gz:
                gz.write(raw_bytes)
        else:
            args.firefox.write_bytes(raw_bytes)
        summary['firefox'] = {
            'file': str(args.firefox),
            'bytes': args.firefox.stat().st_size,
            'threads': len(ff['threads']),
            'frames': ff['shared']['frameTable']['length'],
            'stacks': ff['shared']['stackTable']['length'],
        }

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        sys.exit(f'flamegraph_export: {error}')
