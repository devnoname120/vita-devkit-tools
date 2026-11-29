#!/usr/bin/env python3
"""Read native SceRazorHud performance-report files."""
import argparse
import csv
import json
import math
from pathlib import Path
from xml.etree import ElementTree


FIELDS = ('Frame', 'Type', 'Core', 'Ms')


def row(frame, kind, core, duration):
    elapsed = float(duration)
    if not math.isfinite(elapsed):
        raise ValueError('Invalid HUD report duration')
    return dict(frame=int(frame.replace(',', '')), type=kind.strip(), core=int(core), duration_ms=elapsed)


def read_report(path):
    data = path.read_bytes().decode('utf-8-sig')
    kind = path.suffix.lower()
    if kind == '.xml':
        return read_xml(data)
    if kind not in ('.csv', '.txt'):
        raise ValueError('Expected a native HUD .txt, .csv or .xml report')
    if not data:
        return dict(format=kind[1:], rows=[], discarded_tail_bytes=0)
    # The native file sink can finish between lines when a partial
    # output buffer has yet to be written.
    end = data.rfind('\n') + 1
    lines = data[:end].splitlines()
    rows = csv.reader(lines) if kind == '.csv' else (
        (cell.strip() for cell in line.strip()[1:-1].split('|'))
        for line in lines if line.strip().startswith('|'))
    entries = []
    for values in rows:
        cells = tuple(values)
        if not cells or cells == FIELDS:
            continue
        if len(cells) != len(FIELDS):
            raise ValueError('Invalid column count in HUD report row')
        entries.append(row(*cells))
    return dict(format=kind[1:], rows=entries, discarded_tail_bytes=len(data[end:].encode('utf-8')))


def read_xml(data):
    if not data:
        return dict(format='xml', rows=[], xml_complete=False)
    parser = ElementTree.XMLPullParser(events=('start', 'end'))
    parser.feed(data)
    events = iter(parser.read_events())
    first = next(events, None)
    if first is None or first[0] != 'start' or first[1].tag != 'Capture':
        raise ValueError('Expected a native HUD Capture XML document')
    entries = []
    for event, entry in events:
        if event == 'end' and entry.tag == 'Kick':
            values = tuple(entry.findtext(tag) for tag in ('Frame', 'Type', 'core', 'ms'))
            if None in values:
                raise ValueError('Incomplete Kick element in HUD report')
            entries.append(row(*values))
            entry.clear()
    try:
        parser.close()
    except ElementTree.ParseError:
        # Feed-time errors still reject the report. A final partial
        # buffer only leaves the XML incomplete at EOF.
        complete = False
    else:
        complete = True
    return dict(format='xml', rows=entries, xml_complete=complete)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(read_report(args.report), indent=2, allow_nan=False))
    except (OSError, ValueError, ElementTree.ParseError) as error:
        parser.exit(1, f'hud_report: {error}\n')


if __name__ == '__main__':
    main()
