#!/usr/bin/env python3
"""Decode native mode-6 PAMP Function Sampling hit maps."""
import argparse
from collections import Counter, defaultdict
import json
import mmap
from pathlib import Path
import struct
import sys

from cpu_archive import read_footer, sampling_time_metadata
from cpu_trace import pa_records, raw_bounds


ASYNC = b'\0\0\0\0\0\x80'
ISYNC = struct.Struct('<IB')


def address_packet_end(data, start, waypoint):
    """Skip the compressed address and its optional exception extension."""
    cursor = start
    while cursor < len(data) and cursor - start < 4 and data[cursor] & 0x80:
        cursor += 1
    if cursor == len(data):
        return cursor + 1
    extended = cursor > start and bool(data[cursor] & 0x40)
    cursor += 1
    if extended:
        if not waypoint and cursor < len(data) and data[cursor] & 0x80:
            cursor += 1
        cursor += 1
    return cursor


def sample_stream(data):
    """Count ordinary I-sync samples in one synchronized, non-cycle-accurate stream."""
    hits = Counter()
    issues = Counter()
    cursor = 0
    while cursor < len(data):
        sync = data.find(ASYNC, cursor)
        if sync < 0:
            issues['unsynchronized_bytes'] += len(data) - cursor
            break
        issues['unsynchronized_bytes'] += sync - cursor
        cursor = sync + len(ASYNC)
        while cursor < len(data) and data[cursor] != 0:
            header = data[cursor]
            if header == 8:
                end = cursor + 1 + ISYNC.size
                if end <= len(data):
                    address, flags = ISYNC.unpack_from(data, cursor + 1)
                    # PSP2Razor 103EE8F0 counts only I-sync reason 1.
                    if (flags >> 5) & 3 == 1:
                        hits[address & ~1] += 1
            elif header == 0x72 or header & 1:
                # Waypoint packets have a separate opcode before their
                # compressed address. Branch packets start with that address.
                end = address_packet_end(data, cursor + int(header == 0x72), header == 0x72)
            elif header & 0x81 == 0x80 or header in (0x0c, 0x66, 0x6e, 0x76):
                end = cursor + 1
            else:
                # A damaged record can precede a usable window. Stop decoding
                # this region and require a fresh alignment sync to resume.
                issues['invalid_packets'] += 1
                break
            if end > len(data):
                issues['truncated_packets'] += 1
                return hits, +issues
            cursor = end
    return hits, +issues


def capture_samples(data, *, timing=None):
    start, end = raw_bounds(data)
    config = read_footer(data, end).get('ptm_config', {}) if start else {}
    if config and (config.get('mode') != 6 or config.get('etmcr') != 0):
        raise ValueError('Expected a native Function Sampling capture with ETMCR zero')
    streams = defaultdict(bytearray)
    hits, issues = Counter(), Counter()
    first = last = None

    def finish_epoch():
        for stream in streams.values():
            counts, diagnostics = sample_stream(stream)
            hits.update(counts)
            issues.update(diagnostics)
        streams.clear()

    for packet in pa_records(data, start, end, track_ptm=True):
        if packet['kind'] == 'ptm':
            streams[packet['core']].extend(packet['payload'])
        elif packet['kind'] in ('gap', 'ptm_gap'):
            finish_epoch()
            issues['trace_gaps'] += 1
        elif timing is not None and packet['kind'] == 'bookmark' and (tick := packet['ticks']) is not None:
            first = tick if first is None else min(first, tick)
            last = tick if last is None else max(last, tick)
    finish_epoch()
    if timing is not None:
        span = (0, last - first) if first is not None else None
        timing.update(sampling_time_metadata(first, span, 'pa_bookmarks'))
    return config, hits, +issues


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path, help='native mode-6 PAMP dump or Sony 2WAR file')
    parser.add_argument('--json', type=Path, help='write the complete address/count map to a new file')
    args = parser.parse_args()
    timing = {}
    with args.capture.open('rb') as trace, mmap.mmap(trace.fileno(), 0, access=mmap.ACCESS_READ) as data:
        config, hits, issues = capture_samples(data, timing=timing)
    report = dict(addresses=len(hits), total_hits=sum(hits.values()), config=config, issues=issues,
                  pc_sampling_timing=timing)
    if args.json is not None:
        rows = [dict(address=hex(address), hits=count) for address, count in sorted(hits.items())]
        with args.json.open('x') as output:
            json.dump(dict(report, hits=rows), output, indent=2)
            output.write('\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'pc_samples: {error}')
