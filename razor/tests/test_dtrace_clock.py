from fractions import Fraction
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

PROFILE = Path(__file__).resolve().parents[2] / 'profile'
sys.path.insert(0, str(PROFILE))
from dtrace_clock import calibrate, selected_samples


class DtraceClockTests(unittest.TestCase):
    def test_fit_preserves_precision_with_epoch_reference_clock(self):
        start = (1 << 62) + 233
        epoch = 1_795_285_744_127_148_000
        pairs = [(start + delta, epoch + 3 * delta) for delta in (0, 13, 22, 70)]
        model = calibrate(pairs)
        self.assertEqual(model.scale, Fraction(3, 1))
        self.assertEqual(model.max_residual_ns, 0)
        self.assertEqual(model.elapsed_ns(start + 9), 27)
        with self.assertRaisesRegex(ValueError, 'outside the calibration interval'):
            model.elapsed_ns(start + 71)

    def test_fit_rejects_missing_or_regressing_clock_samples(self):
        for pairs, error in (
            ([(1, 2), (2, 4)], 'at least three'),
            ([(1, 9), (2, 8), (3, 11)], 'both increase'),
            ([(1, 4), (1, 8), (3, 11)], 'both increase'),
            ([(1, 4), (2, True), (3, 11)], 'unsigned integer'),
        ):
            with self.subTest(pairs=pairs), self.assertRaisesRegex(ValueError, error):
                calibrate(pairs)

    def test_selection_does_not_merge_cpu_drain_order(self):
        lines = StringIO('{"kind":"event","epid":1,"cpu":0,"fields":[{"value":5},{"value":10}]}\n'
                         '{"kind":"event","epid":1,"cpu":1,"fields":[{"value":1},{"value":2}]}\n')
        with self.assertRaisesRegex(ValueError, 'Select one CPU'):
            selected_samples(lines, 1, None, 0, 1)
        lines.seek(0)
        rows, pairs = selected_samples(lines, 1, 1, 0, 1)
        self.assertEqual(rows[0]['cpu'], 1)
        self.assertEqual(pairs, [(1, 2)])

    def test_cli_adds_derived_time_without_replacing_raw_values(self):
        def event(native, reference):
            return dict(kind='event', epid=7, cpu=3, fields=[dict(action=1, value=native),
                                                           dict(action=1, value=reference)])

        with TemporaryDirectory() as directory:
            capture = Path(directory) / 'raw.jsonl'
            rows = [event(10, 1_000_000_000_000_000_000), event(20, 1_000_000_000_000_000_020),
                    event(35, 1_000_000_000_000_000_050)]
            original = ''.join(json.dumps(row) + '\n' for row in rows)
            capture.write_text(original)
            result = subprocess.check_output([sys.executable, str(PROFILE / 'dtrace_clock.py'),
                                              str(capture), '--epid', '0x7'], text=True)
            header, *calibrated = map(json.loads, result.splitlines())
            self.assertEqual(header['scale'], dict(numerator=2, denominator=1))
            self.assertEqual([row.pop('calibrated_elapsed_ns') for row in calibrated], [0, 20, 50])
            self.assertEqual(calibrated, rows)
            self.assertEqual(capture.read_text(), original)
