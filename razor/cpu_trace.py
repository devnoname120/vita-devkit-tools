#!/usr/bin/env python3
"""Decode Sony CPU PA records and split CoreSight PTM streams by source."""
import argparse
from collections import Counter
from contextlib import ExitStack, nullcontext
import json
import mmap
from pathlib import Path
import struct
import sys

from pa import BLOCK_BYTES
from cpu_archive import read_footer
from cpu_markers import FIBER_CHANNEL, Markers, USER_CHANNEL, ult_wait_intervals


RAW_HEADER = struct.Struct('<4sII')
TAGS = struct.Struct('<8H')
WORDS = struct.Struct('<4I')
SHORT_TIME_MASK = (1 << 21) - 1
UINT32 = (1 << 32) - 1
KERNEL_PID = 0x10005
PA_CLOCK_HZ = 333_000_000
CPU_CLOCK_222_HZ = 222_000_000
# A 222 MHz cycle takes 3/2 PA ticks. This rate must be measured.
DECLARED_CPU_CLOCK_RATES = (333_000_000, 444_000_000)
CPU_CYCLE_QUARTER_PA_TICKS = {333_000_000: 4, 444_000_000: 3, CPU_CLOCK_222_HZ: 6}
KERNEL_RECORD_WORDS = {1: 3, 2: 3, 3: 3, 4: 7, 5: 4}
FORMATTER_SYNC = b'\xff\xff\xff\x7f'
UNKNOWN_THREAD_INCIDENT = 255


def valid_pa_quarter_ticks(cycles, quarters, *, inferred):
    if not inferred:
        return 3 * cycles <= quarters <= 4 * cycles
    # A mix of 3-, 4- and 6-quarter-tick cycles can reach every sum
    # between the extremes except one less than the maximum.
    return 3 * cycles <= quarters <= 6 * cycles and quarters != 6 * cycles - 1


def timestamp_ticks(value, encoding):
    if encoding == 'gray':
        # The native decoder applies this after restoring the changed low bits.
        value ^= value >> 1
        value ^= value >> 2
        value ^= value >> 4
        value ^= value >> 8
        value ^= value >> 16
        value ^= value >> 32
    return value


def unfinished_scheduler_runs(events, latest_switches, last_switch_out):
    """Close provable scheduler tails at the last recorded switch-out."""
    for core, run in events.running.items():
        pid, tid, begin = (run[key] for key in ('pid', 'tid', 'ticks'))
        if latest_switches.get((pid, tid)) is not run:
            continue
        stop = last_switch_out
        pending = events.pending.get(core)
        if pending is not None and pending[0] in (2, 3):
            # A switch header is evidence that the old run ended even
            # when the rest of the record did not survive the capture.
            stop = min(stop, pending[2])
        if begin < stop:
            yield dict(kind='scheduled', pid=pid, tid=tid, core=core,
                       start_ticks=begin, stop_ticks=stop, priority=run['priority'],
                       affinity=run['affinity'], stop_incident=UNKNOWN_THREAD_INCIDENT)


def raw_bounds(data):
    if data[:4] == b'2WAR':
        if len(data) < RAW_HEADER.size:
            raise ValueError('Truncated Sony CPU raw header')
        _, size, version = RAW_HEADER.unpack_from(data)
        if version != 0x00050002:
            raise ValueError(f'Unsupported Sony CPU raw version {version:#x}')
        start = RAW_HEADER.size
        end = start + size
    else:
        start, end = 0, len(data)
    if end > len(data) or end <= start or (end - start) % BLOCK_BYTES:
        raise ValueError('CPU trace extent is not a nonempty sequence of 128-byte blocks')
    return start, end


class Deframer:
    """CoreSight formatter consumer, corresponding to PSP2Razor 103EDD70."""

    def __init__(self):
        self.source = 0
        self.partial = bytearray()

    def reset(self):
        self.source = 0
        self.partial.clear()

    def slots(self, payload):
        """TPIU frame alignment can cross a PA slot after an in-band F-sync."""
        if not self.partial and FORMATTER_SYNC not in payload:
            yield self.feed(payload)
            return
        for offset in range(0, len(payload), 4):
            word = payload[offset:offset + 4]
            if word == FORMATTER_SYNC:
                if self.partial:
                    self.reset()
                    yield None
            else:
                self.partial.extend(word)
                if len(self.partial) == 16:
                    yield self.feed(self.partial)
                    self.partial.clear()

    def feed(self, frame):
        streams = {}
        flags = frame[15]
        for i in range(0, 16, 2):
            even = frame[i]
            after_odd = None
            if even & 1:
                if i < 14 and flags & (1 << (i // 2)):
                    after_odd = even >> 1
                else:
                    self.source = even >> 1
            elif 1 <= self.source <= 4:
                streams.setdefault(self.source, bytearray()).append(even | ((flags >> (i // 2)) & 1))
            if i < 14 and 1 <= self.source <= 4:
                streams.setdefault(self.source, bytearray()).append(frame[i + 1])
            if after_odd is not None:
                self.source = after_odd
        return streams


def pa_records(data, start, end, track_ptm=True):
    """Yield PA bookmarks, CoreSight bytes and explicit loss boundaries."""
    decoder = Deframer()
    sequence, anchor = None, None
    for offset in range(start, end, BLOCK_BYTES):
        current, *tags = TAGS.unpack_from(data, offset)
        if sequence is not None and current != (sequence + 1) & 0xffff:
            yield dict(kind='gap', reason='block_sequence', sequence=current, previous=sequence)
            decoder.reset()
            anchor = None
        sequence = current
        for slot, tag in enumerate(tags):
            opcode = (tag >> 8) & 0x7f
            where = offset + 16 + slot * 16
            if tag & 0x8000:
                yield dict(kind='gap', reason='packet_overflow', sequence=sequence, slot=slot)
                decoder.reset()
                anchor = None
            elif opcode == 0x10:
                if track_ptm:
                    for streams in decoder.slots(data[where:where + 16]):
                        if streams is None:
                            yield dict(kind='ptm_gap', reason='formatter_realign', sequence=sequence, slot=slot)
                        else:
                            for source, payload in streams.items():
                                yield dict(kind='ptm', core=source - 1, payload=payload)
            elif opcode in (0x7c, 0x7d, 0x7e, 0x7f):
                w0, w1, w2, w3 = WORDS.unpack_from(data, where)
                if opcode == 0x7e:
                    anchor = w0 | ((w1 & 0xffff) << 32)
                    entries = [(anchor, w2 >> 31, (w2 >> 27) & 15, (w2 >> 21) & 63, w3)]
                elif opcode == 0x7f:
                    ticks = w0 | ((w1 & 0xffff) << 32)
                    entries = [(ticks, (w2 >> 28) & 1, (w2 >> 24) & 15, (w2 >> 16) & 63, w3)]
                else:
                    pairs = ((w0, w1), (w2, w3)) if opcode == 0x7d else ((w0, w1),)
                    entries = [
                        (None if anchor is None else (anchor & ~SHORT_TIME_MASK) | (word & SHORT_TIME_MASK),
                         word >> 31, (word >> 27) & 15, (word >> 21) & 63, value)
                        for word, value in pairs
                    ]
                for ticks, fifo, register, master, value in entries:
                    yield dict(kind='bookmark', ticks=ticks, fifo=fifo, register=register,
                               master=master, value=value, sequence=sequence, slot=slot)
            elif opcode:
                yield dict(kind='unknown_pa_packet', opcode=opcode, sequence=sequence, slot=slot,
                           raw=data[where:where + 16].hex())
    if decoder.partial:
        yield dict(kind='ptm_gap', reason='partial_final_formatter_frame', bytes=len(decoder.partial))


class Events:
    """Join a kernel record within its core and pair intervals across CPUs."""

    def __init__(self, *, scheduler_affinity=False):
        self.pending = {}
        self.running = {}
        self.syscalls = {}
        self.markers = Markers()
        self.issues = Counter()
        self.scheduler_affinity = scheduler_affinity

    def loss(self):
        self.issues['cut_kernel_records'] += len(self.pending)
        self.issues['cut_scheduled_threads'] += len(self.running)
        self.issues['cut_syscalls'] += len(self.syscalls)
        self.pending.clear()
        self.running.clear()
        self.syscalls.clear()
        self.markers.loss()

    def feed(self, packet):
        master, fifo, register = packet['master'], packet['fifo'], packet['register']
        value, ticks = packet['value'], packet['ticks']
        if fifo == 0 and register in (USER_CHANNEL, FIBER_CHANNEL) and master - 1 in self.running:
            yield from self.markers.feed(packet, self.running[master - 1])
            return
        if (fifo, register) != (1, 6) or not 1 <= master <= 4:
            yield packet
            return
        core = master - 1
        if core not in self.pending:
            opcode, length = value >> 24, (value >> 16) & 255
            if KERNEL_RECORD_WORDS.get(opcode, 0) * 4 != length or not length:
                self.issues['unmatched_kernel_words'] += 1
                yield packet
                return
            self.pending[core] = (opcode, length // 4, ticks, [value])
            return
        opcode, words, begin, values = self.pending[core]
        values.append(value)
        if len(values) < words:
            return
        del self.pending[core]
        event = dict(ticks=begin, core=core, words=values)
        flags = values[0] & 0xffff
        if opcode <= 3:
            pid, tid = values[1:]
            event.update(pid=pid, tid=tid)
            if opcode == 1:
                yield dict(event, kind='thread_priority', new_priority=flags >> 8, old_priority=flags & 255)
            elif opcode == 2:
                if core in self.running:
                    self.issues['schedule_in_without_out'] += 1
                entered = dict(event, kind='schedule_in', priority=flags >> 8, affinity=flags & 255)
                self.running[core] = entered
                yield entered
            else:
                yield dict(event, kind='schedule_out', reason=flags)
                entered = self.running.pop(core, None)
                if entered and (entered['pid'], entered['tid']) == (pid, tid):
                    if entered['ticks'] is not None and begin is not None and entered['ticks'] <= begin:
                        scheduled = dict(kind='scheduled', core=core, pid=pid, tid=tid,
                                         start_ticks=entered['ticks'], stop_ticks=begin,
                                         priority=entered['priority'], stop_reason=flags)
                        if self.scheduler_affinity:
                            scheduled['affinity'] = entered['affinity']
                        yield scheduled
                else:
                    self.issues['schedule_out_without_in'] += 1
            return
        running = self.running.get(core)
        if running is not None:
            event.update(pid=running['pid'], tid=running['tid'])
        # An unattributed syscall is preserved as raw entry/exit records.
        identity = (event['pid'], event['tid']) if running is not None else None
        if opcode == 4:
            nid = ((~values[1]) - 0x162b09c8) & UINT32
            entered = dict(event, kind='syscall_enter', nid=nid, number=values[2], args=values[3:])
            if identity is not None:
                self.syscalls.setdefault(identity, []).append(entered)
            yield entered
        else:
            yield dict(event, kind='syscall_leave', number=values[1], return_registers=values[2:])
            stack = self.syscalls.get(identity)
            if stack and stack[-1]['number'] == values[1]:
                entered = stack.pop()
                if not stack:
                    del self.syscalls[identity]
                if entered['ticks'] is not None and begin is not None and entered['ticks'] <= begin:
                    yield dict(kind='syscall', pid=event['pid'], tid=event['tid'],
                               start_ticks=entered['ticks'], stop_ticks=begin, entry_core=entered['core'],
                               exit_core=core, nid=entered['nid'], number=values[1],
                               args=entered['args'], return_registers=values[2:])
            else:
                self.issues['syscall_leave_without_matching_entry'] += 1
                if stack:
                    self.issues['cut_syscalls'] += len(stack)
                    del self.syscalls[identity]


def decode(data, event_output=None, ptm_dir=None, count_ptm=False, *, ult_wait_output=None):
    start, end = raw_bounds(data)
    if ptm_dir is not None:
        ptm_dir.mkdir()
    trace = Events()
    counts, stream_sizes = Counter(), Counter()
    epoch = ptm_epoch = 0
    ult_events = []
    with ExitStack() as opened:
        files = {}

        def emit(event):
            counts[event['kind']] += 1
            if event['kind'] == 'ult_event':
                ult_events.append(event)
            if event_output is not None:
                event_output.write(json.dumps(dict(event, epoch=epoch), separators=(',', ':')) + '\n')

        def finish_waits():
            for interval in ult_wait_intervals(ult_events):
                emit(interval)
            if ult_wait_output is not None:
                for interval in ult_wait_intervals(ult_events, require_unique_wake=True):
                    ult_wait_output(interval)
            ult_events.clear()

        for packet in pa_records(data, start, end, track_ptm=ptm_dir is not None or count_ptm):
            if packet['kind'] == 'ptm':
                core, payload = packet['core'], packet['payload']
                key = ptm_epoch, core
                stream_sizes[key] += len(payload)
                if ptm_dir is not None:
                    if key not in files:
                        name = f'epoch-{ptm_epoch:03d}-cpu-{core}.ptm'
                        files[key] = opened.enter_context((ptm_dir / name).open('xb'))
                    files[key].write(payload)
            elif packet['kind'] == 'gap':
                finish_waits()
                emit(packet)
                trace.loss()
                opened.close()
                files.clear()
                epoch += 1
                ptm_epoch += 1
            elif packet['kind'] == 'ptm_gap':
                emit(dict(packet, ptm_epoch=ptm_epoch))
                opened.close()
                files.clear()
                ptm_epoch += 1
            elif packet['kind'] != 'bookmark':
                emit(packet)
            else:
                for event in trace.feed(packet):
                    emit(event)
        finish_waits()
        trace.loss()
    result = dict(format='2WAR' if start else 'PA blocks', blocks=(end - start) // BLOCK_BYTES,
                  footer_bytes=len(data) - end, event_counts=dict(counts),
                  issues=dict(trace.issues) | dict(trace.markers.issues),
                  ptm_streams=[dict(epoch=e, core=c, bytes=n)
                               for (e, c), n in sorted(stream_sizes.items())])
    if ptm_dir is not None:
        (ptm_dir / 'manifest.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path, help='2WAR PA_Main_Trace_Buffer.raw or native PAMP payload')
    parser.add_argument('--events', type=Path, help='write CPU event and interval JSONL to a new file')
    parser.add_argument('--ptm', type=Path, help='write deframed PTM per core and loss epoch to a new directory')
    parser.add_argument('--metadata', action='store_true', help='include the native 2WAR footer and code map')
    args = parser.parse_args()
    with args.capture.open('rb') as trace, mmap.mmap(trace.fileno(), 0, access=mmap.ACCESS_READ) as data:
        start, end = raw_bounds(data)
        if args.metadata and not start:
            raise ValueError('--metadata requires a native 2WAR capture')
        metadata = read_footer(data, end) if args.metadata else None
        with args.events.open('x') if args.events else nullcontext() as output:
            report = decode(data, output, args.ptm)
        if metadata is not None:
            report['metadata'] = metadata
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'cpu_trace: {error}')
