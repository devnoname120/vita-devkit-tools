#!/usr/bin/env python3
"""Inspect module lifetimes observed by the Vita LOADP event log."""
import argparse
import base64
from bisect import bisect_left, bisect_right
from collections import defaultdict
import json
from pathlib import Path
import re
import struct
import sys


UINT32 = 1 << 32
UINT64 = 1 << 64
PA_MASK = (1 << 48) - 1
PA_BRACKET = 'pa-clock-bracket'
PA_ANCHOR = re.compile(r'pac:([A-Za-z0-9_-]{54})')
PA_ANCHOR_TEXT = re.compile(r'pa-clock-v1:([0-9a-f]{32}):([0-9a-f]{16}):([0-9a-f]{16}):([0-9a-f]{16})')
PA_ANCHOR_BINARY = struct.Struct('<16sQQQ')


def uint(value, limit, field):
    if type(value) is not int or not 0 <= value < limit:
        raise ValueError(f'Invalid LOADP {field}: {value!r}')
    return value


def read_events(path):
    with path.open(encoding='utf-8') as stream:
        if path.suffix.lower() == '.json':
            report = json.load(stream)
            if not isinstance(report, dict) or not isinstance(report.get('events'), list):
                raise ValueError('Expected a loader report with an events array')
            yield from report['events']
        else:
            for number, line in enumerate(stream, 1):
                if line.strip():
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError as error:
                        raise ValueError(f'Invalid LOADP event JSON on line {number}: {error.msg}') from error


def load_record(event, pid, module, ticks):
    segments = event.get('segments')
    if not isinstance(segments, list) or len(segments) > 4:
        raise ValueError('Invalid LOADP module segment list')
    for segment in segments:
        if not isinstance(segment, dict):
            raise ValueError('Invalid LOADP module segment')
        address = uint(segment.get('start'), UINT32, 'segment address')
        size = uint(segment.get('size'), UINT32, 'segment size')
        uint(segment.get('attributes'), UINT32, 'segment attributes')
        if address + size > UINT32:
            raise ValueError('LOADP module segment exceeds the 32-bit address space')
    return dict(pid=pid, module=module, name=event.get('name'), path=event.get('path'),
                fingerprint=uint(event.get('fingerprint'), UINT32, 'fingerprint'), segments=segments,
                load_ticks_us=ticks, unload_ticks_us=None, duration_us=None, end_observation='open')


def module_lifetimes(events, pid=None, address=None, at_us=None):
    pending = defaultdict(list)
    lifetimes, unmatched = [], []
    last_ticks = {}
    seen_connection = False
    for event in events:
        if not isinstance(event, dict):
            raise ValueError('Expected a JSON object for every LOADP event')
        kind = event.get('kind')
        if kind == 'target_connected':
            if seen_connection or lifetimes or unmatched:
                raise ValueError('Use the loader event log for one target connection at a time')
            seen_connection = True
        if kind not in ('module_loaded', 'module_unloaded', 'process_exit'):
            continue
        process = uint(event.get('pid'), UINT32, 'PID')
        if pid is not None and process != pid:
            continue
        if kind == 'process_exit':
            for key in [key for key in pending if key[0] == process]:
                for lifetime in pending.pop(key):
                    lifetime['end_observation'] = 'process_exit_without_unload'
            continue
        module = uint(event.get('module'), UINT32, 'module ID')
        ticks = uint(event.get('ticks_us'), UINT64, 'kernel timestamp')
        key = process, module
        if ticks < last_ticks.get(key, 0):
            raise ValueError(f'LOADP kernel timestamps regress for PID {process:#x} module {module:#x}')
        last_ticks[key] = ticks
        if kind == 'module_loaded':
            lifetime = load_record(event, process, module, ticks)
            pending[key].append(lifetime)
            lifetimes.append(lifetime)
        else:
            active = pending.pop(key, ())
            if len(active) == 1:
                active[0].update(unload_ticks_us=ticks, duration_us=ticks - active[0]['load_ticks_us'],
                                 end_observation='module_unload')
            else:
                reason = 'ambiguous_load' if active else 'load_unobserved'
                for lifetime in active:
                    lifetime['end_observation'] = 'ambiguous_unload'
                unmatched.append(dict(pid=process, module=module, unload_ticks_us=ticks, reason=reason))

    for active in pending.values():
        if len(active) > 1:
            for lifetime in active:
                lifetime['end_observation'] = 'ambiguous_load'
    if address is not None:
        lifetimes = [row for row in lifetimes if any(segment['attributes'] & 1
                            and segment['start'] <= address < segment['start'] + segment['size']
                            for segment in row['segments'])]
    report = dict(clock='kernel_microseconds', pa_clock_conversion='unavailable', pid=pid,
                  address=address, at_us=at_us, lifetimes=lifetimes, unmatched_unloads=unmatched)
    if at_us is not None:
        candidates = [row for row in lifetimes if row['load_ticks_us'] <= at_us
                      and (row['unload_ticks_us'] is None or at_us <= row['unload_ticks_us'])]
        report['lifetimes'] = candidates
        if len(candidates) > 1:
            report['lookup'] = 'ambiguous'
        elif not candidates:
            report['lookup'] = 'unobserved'
        else:
            start, stop = candidates[0]['load_ticks_us'], candidates[0]['unload_ticks_us']
            report['lookup'] = ('boundary' if at_us in (start, stop) else
                                'incomplete' if stop is None else 'observed')
    return report


def read_pa_witness(name):
    if match := PA_ANCHOR.fullmatch(name):
        encoded = match[1].encode('ascii')
        data = base64.urlsafe_b64decode(encoded + b'==')
        if base64.urlsafe_b64encode(data).rstrip(b'=') == encoded:
            token, before, pa, after = PA_ANCHOR_BINARY.unpack(data)
            return token.hex(), before, pa, after
    elif match := PA_ANCHOR_TEXT.fullmatch(name):
        token, *fields = match.groups()
        return token, *(int(field, 16) for field in fields)
    raise ValueError('Invalid PA clock witness label')


def pa_notice_bounds(pa_events, loader_events, pid):
    """Validate same-capture witnesses and bound notice times without fitting a rate."""
    brackets, witnesses = defaultdict(list), []
    for event in pa_events:
        if not isinstance(event, dict):
            raise ValueError('Expected a JSON object for every raw PA event')
        if event.get('kind') != 'marker' or event.get('scope') != 'thread' or event.get('pid') != pid:
            continue
        name = event.get('name')
        if not isinstance(name, str):
            continue
        if name == PA_BRACKET or name.startswith(('pac:', 'pa-clock-v1:')):
            # Only cpu_trace.py's raw PA event output carries a loss epoch.
            epoch = uint(event.get('epoch'), UINT64, 'PA epoch')
            start, stop = (uint(event.get(key), PA_MASK + 1, key) for key in ('start_ticks', 'stop_ticks'))
            if stop < start:
                raise ValueError('PA witness wraps or has reversed endpoints')
            key = epoch, uint(event.get('tid'), UINT32, 'PA marker thread ID')
            depth = uint(event.get('depth'), UINT32, 'PA marker depth')
            if name == PA_BRACKET:
                brackets[key].append((start, stop, depth))
            else:
                token, before, pa, after = read_pa_witness(name)
                if before > after:
                    raise ValueError('PA clock witness has reversed kernel times')
                witnesses.append((key, start, stop, depth, token, before, pa, after))
    tokens = {row[4] for row in witnesses}
    epochs = {(row[0][0], row[6] >> 48) for row in witnesses}
    if len(witnesses) < 2 or len(tokens) != 1 or len(epochs) != 1:
        raise ValueError('Need at least two PA witnesses from one capture token and loss-free epoch')
    token, = tokens
    expected = f'pa-clock-{token}.suprx'
    if not any(event.get('kind') == 'module_loaded' and event.get('pid') == pid
               and str(event.get('path', '')).replace('\\', '/').rsplit('/', 1)[-1] == expected
               for event in loader_events):
        raise ValueError('PA witnesses do not match a token-bearing LOADP module notice for this PID')

    anchors = []
    for key, start, stop, depth, _, before, pa, after in witnesses:
        tick = pa & PA_MASK
        parents = [entry for entry in brackets[key] if entry[0] <= tick <= start <= stop <= entry[1]
                   and depth == entry[2] + 1]
        if len(parents) != 1:
            raise ValueError('PA witness lacks a unique enclosing marker and matching PA counter read')
        anchors.append((tick, before, after))
    anchors.sort()
    if any(first[0] >= second[0] or first[2] > second[1] for first, second in zip(anchors, anchors[1:])):
        raise ValueError('PA witnesses disagree on monotonic clock order')
    kernel_before = [before for _, before, _ in anchors]
    kernel_after = [after for _, _, after in anchors]

    def bounds(tick):
        if tick is None:
            return None
        # Kernel timestamps are quantized to integer microseconds. Equal
        # readings cannot establish which event occurred first.
        lower = bisect_left(kernel_after, tick) - 1
        upper = bisect_right(kernel_before, tick)
        if lower < 0 or upper == len(anchors):
            return None
        return dict(earliest_pa_tick=anchors[lower][0], latest_pa_tick=anchors[upper][0])

    (epoch, high_bits), = epochs
    evidence = dict(token=token, epoch=epoch, counter_high_bits=high_bits, anchor_count=len(anchors),
                    clock='raw PA ticks modulo 2^48', endpoints='inclusive')
    return bounds, evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('events', type=Path, help='saved events.jsonl or loader report JSON')
    parser.add_argument('--pid', type=lambda value: uint(int(value, 0), UINT32, 'PID'))
    parser.add_argument('--address', type=lambda value: uint(int(value, 0), UINT32, 'address'),
                        help='restrict results to executable segments containing this address')
    parser.add_argument('--at-us', type=lambda value: uint(int(value, 0), UINT64, 'kernel timestamp'),
                        help='query an address at this kernel timestamp using --pid and --address')
    parser.add_argument('--pa-events', type=Path, help='raw cpu_trace.py event log carrying matched PA clock witnesses')
    args = parser.parse_args()
    if args.at_us is not None and (args.pid is None or args.address is None):
        parser.error('--at-us requires --pid and --address')
    if args.pa_events and args.pid is None:
        parser.error('--pa-events requires --pid')
    events = list(read_events(args.events)) if args.pa_events else read_events(args.events)
    report = module_lifetimes(events, args.pid, args.address, args.at_us)
    if args.pa_events:
        bounds, evidence = pa_notice_bounds(read_events(args.pa_events), events, args.pid)
        report.update(pa_clock_conversion='bounded_same_capture', pa_clock_witnesses=evidence)
        for row in report['lifetimes']:
            row['load_notice_pa_ticks'] = bounds(row['load_ticks_us'])
        for row in (*report['lifetimes'], *report['unmatched_unloads']):
            row['unload_notice_pa_ticks'] = bounds(row['unload_ticks_us'])
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'module_lifetimes: {error}')
