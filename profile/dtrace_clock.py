#!/usr/bin/env python3
"""Estimate elapsed time from paired DTrace and reference clock readings."""

import argparse
from contextlib import nullcontext
from fractions import Fraction
import json
import math
from pathlib import Path
import sys
from typing import NamedTuple


class Calibration(NamedTuple):
    native_start_ns: int
    native_end_ns: int
    reference_start_ns: int
    reference_end_ns: int
    scale: Fraction
    max_residual_ns: int
    samples: int

    def elapsed_ns(self, native_ns):
        if not self.native_start_ns <= native_ns <= self.native_end_ns:
            raise ValueError('Native timestamp is outside the calibration interval')
        return round((native_ns - self.native_start_ns) * self.scale)

    def report(self):
        result = self._asdict()
        result['scale'] = {'numerator': self.scale.numerator, 'denominator': self.scale.denominator}
        return result


def calibrate(pairs):
    """Fit one rate to ordered (native ns, reference ns) samples."""
    count = len(pairs)
    if count < 3:
        raise ValueError('Clock calibration requires at least three paired readings')
    if any(type(value) is not int or not 0 <= value < 2**64 for pair in pairs for value in pair):
        raise ValueError('Clock readings must be unsigned integer nanoseconds')
    if any(n1 >= n2 or r1 >= r2 for (n1, r1), (n2, r2) in zip(pairs, pairs[1:])):
        raise ValueError('Native and reference clocks must both increase across the calibration samples')

    start_native, start_reference = pairs[0]
    x = [native - start_native for native, _ in pairs]
    y = [reference - start_reference for _, reference in pairs]
    sx, sy = sum(x), sum(y)
    # Keep the fit exact for nanosecond inputs and Unix-epoch references.
    scale = Fraction(count * sum(a * b for a, b in zip(x, y)) - sx * sy,
                     count * sum(a * a for a in x) - sx * sx)
    intercept = (sy - scale * sx) / count
    residual = math.ceil(max(abs(b - intercept - scale * a) for a, b in zip(x, y)))
    end_native, end_reference = pairs[-1]
    return Calibration(start_native, end_native, start_reference, end_reference, scale, residual, count)


def selected_samples(trace, epid, cpu, native_field, reference_field):
    if min(native_field, reference_field) < 0 or native_field == reference_field:
        raise ValueError('Use two distinct, nonnegative clock field indices')
    rows, pairs = [], []
    for line in trace:
        event = json.loads(line)
        if event.get('kind') != 'event' or event.get('epid') != epid:
            continue
        if cpu is not None and event['cpu'] != cpu:
            continue
        try:
            pairs.append((event['fields'][native_field]['value'], event['fields'][reference_field]['value']))
        except (IndexError, KeyError) as error:
            raise ValueError('The selected event is missing a clock field') from error
        rows.append(event)
    if len({row['cpu'] for row in rows}) > 1:
        raise ValueError('Select one CPU to preserve clock sample order')
    return rows, pairs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace', type=Path, help='JSON Lines capture with paired clock values')
    parser.add_argument('--epid', type=lambda value: int(value, 0), required=True,
                        help='enabled probe ID containing both clock readings')
    parser.add_argument('--cpu', type=int, choices=range(4), help='select a single CPU if more than one fired')
    parser.add_argument('--native-field', type=int, default=0, help='zero-based native timestamp field index')
    parser.add_argument('--reference-field', type=int, default=1, help='zero-based reference clock field index')
    parser.add_argument('--max-residual-ns', type=int, help='require a fit within this residual')
    parser.add_argument('--out', type=Path, help='new JSON Lines file for the model and calibrated events')
    args = parser.parse_args()
    if not 0 < args.epid <= 0xffffffff:
        parser.error('Expected a positive 32-bit enabled probe ID')
    if args.max_residual_ns is not None and args.max_residual_ns < 0:
        parser.error('--max-residual-ns must be nonnegative')

    with args.trace.open() as trace:
        rows, pairs = selected_samples(trace, args.epid, args.cpu, args.native_field, args.reference_field)
    model = calibrate(pairs)
    if args.max_residual_ns is not None and model.max_residual_ns > args.max_residual_ns:
        raise ValueError(f'Clock fit residual {model.max_residual_ns} ns exceeds {args.max_residual_ns} ns')
    with args.out.open('x') if args.out else nullcontext(sys.stdout) as output:
        header = dict(kind='clock_calibration', epid=args.epid, cpu=rows[0]['cpu'],
                      native_field=args.native_field, reference_field=args.reference_field, **model.report())
        output.write(json.dumps(header, separators=(',', ':')) + '\n')
        for event, (native, _) in zip(rows, pairs):
            row = dict(event, calibrated_elapsed_ns=model.elapsed_ns(native))
            output.write(json.dumps(row, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'dtrace_clock: {error}')
