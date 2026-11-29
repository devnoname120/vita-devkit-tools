#!/usr/bin/env python3
"""Decode raw packets returned by a title's sceRazorCpu buffer APIs."""
import argparse
from collections import Counter, defaultdict
from itertools import groupby
import json
from pathlib import Path
import struct
import sys


MARKER = struct.Struct('<4IQ')
ACTIVITY = struct.Struct('<5Q')
MARKER_KIND = {0x10000: 'sync', 0x20000: 'push', 0x30000: 'pop'}


def decode_marker(data):
    # libperf 3.65: sceRazorCpuSync, sceRazorCpuPushMarkerWithHud and
    # sceRazorCpuPopMarker write these 24-byte records. The timestamp comes
    # from scePerfGetTimebaseValue. Marker text lives in the separate PA path.
    if len(data) % MARKER.size:
        raise ValueError('Expected whole 24-byte user-marker packets')
    for header, thread_id, depth, color, timestamp in MARKER.iter_unpack(data):
        yield dict(kind=MARKER_KIND.get(header, 'unknown'), header=header, thread_id=thread_id,
                   stack_level=depth, color=color, timestamp=timestamp)


def decode_activity(data):
    # libperf 3.65 groups the DTrace scheduler measurements by frame index
    # and CPU. The counters are exported in their native timestamp units.
    if len(data) % ACTIVITY.size:
        raise ValueError('Expected whole 40-byte activity-monitor packets')
    for system, idle, user, frame_index, cpu_id in ACTIVITY.iter_unpack(data):
        yield dict(system=system, idle=idle, user=user, frame_index=frame_index, cpu_id=cpu_id)


def marker_intervals(records):
    """Pair visible pushes and pops by thread and native depth across buffer halves."""
    active = defaultdict(dict)
    intervals = []
    unmatched_pushes = unmatched_pops = 0
    for row in records:
        if row['kind'] not in ('push', 'pop'):
            continue
        stack = active[row['thread_id']]
        depth = row['stack_level']
        # A shallower boundary ends any unfinished deeper visible scopes.
        # Invisible scopes leave depth gaps in the native marker buffer.
        expired = [level for level in stack if level > depth]
        for level in expired:
            del stack[level]
        unmatched_pushes += len(expired)
        start = stack.pop(depth, None)
        if row['kind'] == 'push':
            unmatched_pushes += start is not None
            stack[depth] = row
        elif start is None:
            unmatched_pops += 1
        elif row['timestamp'] < start['timestamp']:
            unmatched_pushes += 1
            unmatched_pops += 1
        else:
            intervals.append(dict(thread_id=row['thread_id'], stack_level=depth, color=start['color'],
                                  start_ticks=start['timestamp'], stop_ticks=row['timestamp'],
                                  duration_ticks=row['timestamp'] - start['timestamp']))
    unmatched_pushes += sum(map(len, active.values()))
    intervals.sort(key=lambda row: (row['start_ticks'], row['thread_id'], row['stack_level']))
    return dict(intervals=intervals, unmatched_pushes=unmatched_pushes, unmatched_pops=unmatched_pops)


def activity_utilization(records):
    """Project one GetActivityMonitorTraceBuffer result as in the 3.65 CPU HUD."""
    fields = ('user', 'system', 'idle')
    totals = [0.0] * len(fields)
    frames = []

    def proportions(values, denominator):
        return {field: struct.unpack('<f', struct.pack('<f', value / denominator))[0] if denominator else None
                for field, value in zip(fields, values)}

    for frame, group in groupby(records, key=lambda row: row['frame_index']):
        cores = []
        for row in group:
            durations = tuple(row[field] / 1e9 for field in fields)
            cores.append(dict(cpu_id=row['cpu_id'], **proportions(durations, sum(durations))))
            for index, duration in enumerate(durations):
                totals[index] += duration
        # Stock retains the accumulated durations across frame groups in
        # one getter result. Separate caller-saved batches start over.
        combined = proportions(totals, totals[2] + totals[0] + totals[1])
        frames.append(dict(frame_index=frame, cores=cores, total_since_batch_start=combined))
    return frames


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kind', choices=('marker', 'activity'))
    parser.add_argument('buffer', type=Path, nargs='+', help='copies of the packets returned by the title in order')
    parser.add_argument('--jsonl', type=Path, help='write one JSON record per packet to a new file')
    parser.add_argument('--intervals', action='store_true', help='pair user-marker pushes and pops')
    parser.add_argument('--utilization', action='store_true', help='show CPU HUD utilization from activity batches')
    args = parser.parse_args(argv)
    if args.kind == 'marker':
        if args.utilization:
            parser.error('--utilization requires activity packets')
        records = [row for path in args.buffer for row in decode_marker(path.read_bytes())]
        detail = dict(events=dict(Counter(row['kind'] for row in records)), timestamp_source='pa_timebase')
        if args.intervals:
            detail.update(marker_intervals(records))
    else:
        if args.intervals:
            parser.error('--intervals requires marker packets')
        batches = [list(decode_activity(path.read_bytes())) for path in args.buffer]
        records = [row for batch in batches for row in batch]
        detail = dict(frames=len({row['frame_index'] for row in records}),
                      cores=sorted({row['cpu_id'] for row in records}), timestamp_source='dtrace')
        if args.utilization:
            detail.update(utilization_units='fraction', utilization=[
                dict(buffer=str(path), frames=activity_utilization(batch))
                for path, batch in zip(args.buffer, batches)])
    if args.jsonl is not None:
        with args.jsonl.open('x', encoding='utf-8') as output:
            for record in records:
                output.write(json.dumps(record) + '\n')
    print(json.dumps(dict(kind=args.kind, packets=len(records), **detail), indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'cpu_title_buffers: {error}')
