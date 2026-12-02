"""Pair native PFT slices with their original PAMP lane and scheduler records."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from hashlib import sha256
import mmap
import re

from cpu_trace import (CPU_CYCLE_QUARTER_PA_TICKS, DECLARED_CPU_CLOCK_RATES, Events, UNKNOWN_THREAD_INCIDENT, pa_records,
                       raw_bounds, unfinished_scheduler_runs)
from pft_maps import slice_schedule


class RawPaCompanion:
    def __init__(self, path, document, segments, async_packet, *, logical_contexts=()):
        self.async_packet = async_packet
        self.indexes = {}
        self.slices = {}
        self.syscalls = defaultdict(list)
        self.logical_runs = defaultdict(list)
        cores = {info['source'] for _, info, _ in segments}
        threads = {(info['pid'], info['tid']) for _, info, _ in segments}
        lanes, runs = defaultdict(bytearray), defaultdict(list)
        events = Events()
        latest_switches = {}
        last_switch_out = 0
        epoch = 0

        def add_run(event, closed):
            if event['core'] in cores:
                runs[event['core']].append((event['start_ticks'], event['stop_ticks'],
                                           event['pid'], event['tid'], closed))

        def finish_runs():
            for event in unfinished_scheduler_runs(events, latest_switches, last_switch_out):
                add_run(event, closed=False)

        with path.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as raw:
            self.sha256 = sha256(raw).hexdigest()
            for packet in pa_records(raw, *raw_bounds(raw)):
                kind = packet['kind']
                if kind in ('gap', 'ptm_gap'):
                    epoch += 1
                    if kind == 'gap':
                        finish_runs()
                        events.loss()
                        latest_switches.clear()
                        last_switch_out = 0
                elif kind == 'ptm' and packet['core'] in cores:
                    lanes[epoch, packet['core']].extend(packet['payload'])
                elif kind == 'bookmark' and packet['ticks'] is not None:
                    for event in events.feed(packet):
                        if event['kind'] == 'scheduled':
                            last_switch_out = max(last_switch_out, event['stop_ticks'])
                            add_run(event, closed=True)
                        elif event['kind'] in ('schedule_in', 'schedule_out'):
                            key = event['pid'], event['tid']
                            previous = latest_switches.get(key)
                            if previous is None or previous['ticks'] <= event['ticks']:
                                latest_switches[key] = event
                        elif event['kind'] == 'syscall' and (event['pid'], event['tid']) in threads:
                            key = (event['pid'], event['tid'], event['start_ticks'], event['stop_ticks'],
                                   event['entry_core'], event['exit_core'])
                            self.syscalls[key].append(event['number'])
                        elif (event['kind'] in logical_contexts and event['tid'] == event['end_tid']
                              and (event['pid'], event['tid']) in threads):
                            key = (event['kind'], event['pid'], event['tid'], event['object_id'], event['start_ticks'],
                                   event['stop_ticks'], event['start_incident'], event['stop_incident'])
                            self.logical_runs[key].append((event['start_core'], event['end_core']))
            finish_runs()

        pattern = re.compile(re.escape(async_packet))
        self.lanes = {}
        stripped = defaultdict(list)
        for key, data in lanes.items():
            count = len(async_packet)
            offsets = [match.start() - i * count for i, match in enumerate(pattern.finditer(data))]
            self.lanes[key] = data, offsets
            stripped[key[1]].append((key, pattern.sub(b'', data)))

        schedules = slice_schedule(document)
        for index, info, payload in segments:
            if info.get('segment_flag') != 0 or info['tid'] is None or info['pid'] is None:
                continue
            begin, seed = info['timebase_words']
            pid, tid, core = (info[name] for name in ('pid', 'tid', 'source'))
            owned, *_ = schedules.get((pid, tid, core), ((),))
            # A slice that recovers at an in-run I-sync can start after
            # the scheduler's switch-in. Both saved clocks must still
            # belong to the same uniquely witnessed scheduler run.
            valid = [(start, stop, incident) for start, stop, incident in owned if start <= begin <= seed <= stop]
            if len(valid) != 1:
                raise ValueError(f'RZR segment {index} has no unique complete PA scheduler run')
            start, stop, incident = valid[0]

            # Vita's archive writer may replace the first branch packet
            # with a six-byte I-sync. Match all subsequent bytes exactly.
            code = document.read(payload)
            if len(code) <= 6 or code[0] != 8:
                raise ValueError(f'RZR segment {index} lacks a complete Vita PTM slice prefix')
            suffix = code[6:]
            matches = []
            for key, data in stripped[core]:
                location = data.find(suffix)
                if location >= 6:
                    matches.append((key, location - 6))
                if location >= 0 and data.find(suffix, location + 1) >= 0:
                    raise ValueError(f'Original PAMP bytes match RZR segment {index} more than once')
            if not matches:
                raise ValueError(f'Original PAMP bytes do not match RZR segment {index} on core {core}')
            if len(matches) > 1:
                raise ValueError(f'Original PAMP bytes match RZR segment {index} more than once on core {core}')
            overlap = [run for run in runs[core] if run[0] < stop and run[1] > start]
            if (len(overlap) != 1 or overlap[0][:4] != (start, stop, pid, tid)
                    or (not overlap[0][4] and incident != UNKNOWN_THREAD_INCIDENT)):
                raise ValueError(f'Original PAMP scheduler ownership disagrees with RZR segment {index} on core {core}')
            self.slices[index] = (*matches[0], seed, (begin, stop))
        if not self.slices:
            raise ValueError('Original PAMP timing requires at least one matched complete RZR slice')

    def original_lane(self, segment, configuration, decode_lane):
        key, bias, _, _ = self.slices[segment]
        data, async_offsets = self.lanes[key]

        def raw_offset(local):
            at = bias + local
            return at + len(self.async_packet) * bisect_right(async_offsets, at)

        index_key = key, configuration
        if index_key not in self.indexes:
            self.indexes[index_key] = decode_lane((self.async_packet, data))
        return self.indexes[index_key], data, raw_offset

    def endpoint(self, segment, archive, offset, configuration, decode_lane):
        """Use a missing prefix stamp only for an independently matched branch."""
        scope = self.slices.get(segment)
        target = archive.branch_target(offset)
        if (scope is None or target is None or offset < 6 or not archive.stamp_offsets
                or offset >= archive.stamp_offsets[0] or 0 not in archive.sync_targets):
            return None
        _, _, seed, owner = scope
        raw, _, raw_offset = self.original_lane(segment, configuration, decode_lane)
        at = raw_offset(offset)
        origin = raw_offset(0)
        if (raw.branch_target(at) != target or archive.sync_targets[0]
                not in (raw.branch_target(origin), raw.sync_targets.get(origin))):
            return None

        shared = archive.stamp_offsets[0]
        raw_shared = raw_offset(shared)
        cycles = archive.contiguous_cycles(offset, shared, include_exceptions=True)
        if (cycles is None or cycles != raw.contiguous_cycles(at, raw_shared, include_exceptions=True)
                or raw.stamp_at(raw_shared) != archive.stamp_times[0]):
            return None

        before = bisect_left(raw.stamp_offsets, at) - 1
        if before < 0 or not raw.stamp_offsets[before] < origin or raw.stamp_times[before] != seed:
            return None
        estimate = raw.estimate_clock(at, at, across_handlers=True, allow_restarts=False)
        bounds = raw.clock_bounds(at, at)
        if estimate is None or bounds is None or not owner[0] <= estimate[1][0] <= estimate[1][1] <= owner[1]:
            return None
        rate, rate_bounds = estimate
        tick = raw.anchored_pa_tick(at, rate)
        if tick is not None:
            return tick, rate, bounds, rate_bounds
        return None

    def logical_endpoint(self, segment, archive, offset, thread, run, configuration, decode_lane):
        """Read an exact branch tick inside the original Fiber or ULT activation."""
        identity = (run.kind, *thread, run.object_id, run.start, run.stop, run.start_incident, run.stop_incident)
        activations = self.logical_runs.get(identity, ())
        scope = self.slices.get(segment)
        index = bisect_left(archive.flow_offsets, offset)
        if (scope is None or offset < 6 or len(activations) != 1
                or index == len(archive.flow_offsets) or archive.flow_offsets[index] != offset):
            return None
        (_, core), _, _, owned = scope
        if run.kind == 'ult' and activations[0] != (core, core):
            return None
        raw, _, raw_offset = self.original_lane(segment, configuration, decode_lane)
        at = raw_offset(offset)
        index = bisect_left(raw.flow_offsets, at)
        if (index == len(raw.flow_offsets) or raw.flow_offsets[index] != at
                or raw.branch_target(at) != archive.branch_target(offset)):
            return None
        calibrated = raw.estimate_clock(at, at, across_handlers=True, allow_restarts=False)
        bracket = raw.clock_bounds(at, at)
        if bracket is None or not owned[0] <= bracket[0] < bracket[1] <= owned[1]:
            return None
        if calibrated is None or not owned[0] <= calibrated[1][0] <= calibrated[1][1] <= owned[1]:
            if run.kind != 'ult':
                return None
            calibrated = self.ult_edge_clock(raw, at, owned)
            if calibrated is None:
                return None
        rate, rate_window = calibrated
        if not rate_window[0] <= bracket[0] <= bracket[1] <= rate_window[1]:
            return None
        tick = raw.anchored_pa_tick(at, rate)
        if tick is not None and run.start < tick < run.stop:
            return tick, rate, bracket, rate_window
        return None

    def resumed_prefix(self, segment, archive, resume, stop, syscall_exit, configuration, decode_lane):
        """Compare a resumed return and its first hardware stamp with the original lane."""
        scope = self.slices.get(segment)
        if (scope is None or not archive.stamp_offsets or not archive.owned_native_prefix(resume)
                or not resume < stop < archive.stamp_offsets[0]):
            return None
        stamp, ticks = archive.stamp_offsets[0], archive.stamp_times[0]
        owner = scope[3]
        if not owner[0] <= syscall_exit <= ticks <= owner[1]:
            return None
        raw, _, raw_offset = self.original_lane(segment, configuration, decode_lane)
        start, end, anchor = map(raw_offset, (resume, stop, stamp))
        for local, original in ((resume, start), (stop, end)):
            target = archive.branch_target(local)
            if target is None or raw.branch_target(original) != target:
                return None
        if (raw.stamp_at(anchor) != ticks or raw.rate_changed(start, anchor)
                or bisect_right(raw.stamp_offsets, start) != bisect_left(raw.stamp_offsets, anchor)):
            return None
        lead = archive.contiguous_cycles(resume, stop)
        tail = archive.contiguous_cycles(stop, stamp)
        if (lead is None or tail is None or lead <= 0 or tail <= 0
                or raw.contiguous_cycles(start, end) != lead or raw.contiguous_cycles(end, anchor) != tail):
            return None
        return stamp, ticks, lead, tail

    def interrupted_reentry(self, segment, following, size, irq, mismatch, resume, returned, image, thread,
                            syscall, configuration, decode_lane):
        """Find the first branch back into the interrupted image in the next owned run."""
        before, after = self.slices.get(segment), self.slices.get(following)
        if before is None or after is None or before[0] != after[0]:
            return None
        key, bias, _, arriving = after
        leaving = before[3]
        core = key[1]
        identity = (*thread, syscall.start, syscall.stop, core, core)
        if ((syscall.entry_core, syscall.exit_core) != (core, core)
                or len(self.syscalls.get(identity, ())) != 1
                or not leaving[0] <= syscall.start <= leaving[1] < arriving[0] <= syscall.stop <= arriving[1]):
            return None
        raw, lane, old_offset = self.original_lane(segment, configuration, decode_lane)
        _, _, new_offset = self.original_lane(following, configuration, decode_lane)
        cut, limit = new_offset(0), new_offset(size)
        interrupt, other = old_offset(irq), old_offset(mismatch[0])
        if (interrupt not in raw.exceptions or raw.branch_target(other) != mismatch[1]
                or not interrupt < other < cut < limit <= len(lane)
                or cut not in raw.counted_restarts or lane[cut] != 8 or lane[cut + 5] & 0x60 != 0x20):
            return None
        left, right = bisect_right(raw.flow_offsets, interrupt), bisect_left(raw.flow_offsets, limit)
        candidates = ((raw.flow_offsets[i], raw.targets[i]) for i in range(left, right))
        first = next(((at, pc) for at, pc in candidates if image[0] <= pc < image[1]), None)
        if first is None or not cut < first[0] or first[1] != resume:
            return None
        end = next((at for at, pc in candidates if pc == returned), None)
        if (end is None or list(raw.gaps[bisect_left(raw.gaps, interrupt):bisect_right(raw.gaps, end)]) != [cut]
                or bisect_left(raw.exceptions, first[0]) != bisect_right(raw.exceptions, end)):
            return None
        # Match the native continuation inside the exact saved bytes while
        # removing framing-only A-sync packets in the original lane.
        syncs = self.lanes[key][1]
        physical = [at + i * len(self.async_packet) for i, at in enumerate(syncs)]
        return tuple(at - bias - len(self.async_packet) * bisect_right(physical, at) for at in (first[0], end))

    @staticmethod
    def ult_edge_clock(raw, at, owned):
        """Calibrate a resumed ULT with two exact intervals in its own scheduler run."""
        offsets, ticks = raw.stamp_offsets, raw.stamp_times
        left, right = bisect_right(offsets, at) - 1, bisect_left(offsets, at)
        if left < 0 or right != left + 1 or right == len(offsets):
            return None
        rates = raw.index_clock_intervals(include_exceptions=True)
        for first, last in ((left - 1, right), (left, right + 1)):
            if first < 0 or last >= len(offsets) or not owned[0] <= ticks[first] < ticks[last] <= owned[1]:
                continue
            rate, sequence = rates[first]
            if rate is None or rates[first + 1] != (rate, sequence):
                continue
            scale = CPU_CYCLE_QUARTER_PA_TICKS[rate]
            cycles = [raw.contiguous_cycles(offsets[i], offsets[i + 1], include_exceptions=True)
                      for i in (first, first + 1)]
            if all(count is not None and count * scale == 4 * (ticks[i + 1] - ticks[i])
                   for i, count in zip((first, first + 1), cycles)):
                return rate, (ticks[first], ticks[last])
        return None

    def irq_syscall_tail(self, segment, size, irq, pc, number, thread, syscall,
                         configuration, decode_lane, verify_tail):
        """Qualify counted caller work after an archived IRQ cut short of a native SVC."""
        identity = (*thread, syscall.start, syscall.stop, syscall.entry_core, syscall.exit_core)
        scope = self.slices.get(segment)
        if (scope is None or syscall.entry_core != syscall.exit_core or scope[0][1] != syscall.entry_core
                or self.syscalls.get(identity) != [number]):
            return None
        _, _, _, owner = scope
        if not owner[0] <= syscall.start <= owner[1] < syscall.stop:
            return None

        raw, lane, raw_offset = self.original_lane(segment, configuration, decode_lane)
        irq, cut = raw_offset(irq), raw_offset(size)
        next_stamp = bisect_right(raw.stamp_offsets, cut)
        if (cut not in raw.counted_restarts or next_stamp == len(raw.stamp_offsets)
                or not irq < cut):
            return None
        limit = raw.stamp_offsets[next_stamp]
        first, last = bisect_left(raw.exceptions, irq), bisect_left(raw.exceptions, limit)
        exceptions = raw.exceptions[first:last]
        if len(exceptions) != 2 or exceptions[0] != irq or exceptions[1] <= cut:
            return None
        svc = exceptions[1]
        if list(raw.gaps[bisect_left(raw.gaps, irq):bisect_right(raw.gaps, limit)]) != [cut]:
            return None
        first, last = bisect_right(raw.flow_offsets, cut), bisect_left(raw.flow_offsets, svc)
        resumes = [raw.flow_offsets[i] for i in range(first, last) if raw.targets[i] == pc]
        if len(resumes) != 1:
            return None
        resume, = resumes
        cycles = raw.contiguous_cycles(resume, svc, include_exceptions=True)
        if cycles is None or cycles <= 0:
            return None
        candidate = []
        # One stitched restart bracket alone does not establish 222 MHz.
        for rate in DECLARED_CPU_CLOCK_RATES:
            scale = CPU_CYCLE_QUARTER_PA_TICKS[rate]
            at = raw.counted_restart_pa_tick(resume, rate)
            duration, fraction = divmod(cycles * scale, 4)
            if at is not None and not fraction and owner[0] <= at <= at + duration <= syscall.start:
                candidate.append(rate)
        if len(candidate) != 1:
            return None
        chunks = (self.async_packet, memoryview(lane)[cut:limit])
        link = verify_tail(chunks, resume - cut, svc - cut)
        if type(link) is not int or not resume - cut < link < svc - cut:
            return None
        nested = raw.contiguous_cycles(cut + link, svc, include_exceptions=True)
        child_cycles = nested if nested is not None and 0 < nested <= cycles else None
        return cycles, candidate[0], child_cycles
