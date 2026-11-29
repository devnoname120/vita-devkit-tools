from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'profile'))
from dtrace_histogram import histogram
from dtrace_script import main


class DtraceHistogramTests(unittest.TestCase):
    def test_quantize_uses_stock_labels_and_visible_window(self):
        buckets = [0] * 127
        buckets[66] = 7
        rows = histogram('quantize', buckets)['rows']
        self.assertEqual([(row['index'], row['label'], row['count']) for row in rows],
                         [(65, '2', 0), (66, '4', 7), (67, '8', 0)])
        buckets[66] = 0
        buckets[-1] = 5
        self.assertEqual([row['label'] for row in histogram('quantize', buckets)['rows']], ['-1', '0', '1'])

    def test_linear_underflow_and_counts_follow_native_normalization(self):
        parameters = (2 << 48) | (2 << 32) | 0xfffffffc
        linear = histogram('lquantize', [parameters, -2, 6, 0, 8], normalization=2)
        self.assertEqual({key: linear[key] for key in ('base', 'step', 'levels')},
                         dict(base=-4, step=2, levels=2))
        self.assertEqual([(row['label'], row['raw_count'], row['count']) for row in linear['rows']],
                         [('< 2147483646', -2, (1 << 63) - 1), ('-4', 6, 3), ('-2', 0, 0), ('>= 0', 8, 4)])
        with self.assertRaisesRegex(ValueError, 'zero native divisor'):
            histogram('lquantize', [parameters, -2, 6, 0, 8], normalization=1 << 32)

    def test_saved_histograms_keep_original_words_and_require_no_transport(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            source = root / 'capture.jsonl'
            buckets = [0] * 127
            buckets[66] = 1
            row = dict(kind='aggregation', operation='quantize', variable=3, keys=[], buckets=buckets)
            source.write_text(json.dumps(dict(kind='event')) + '\n' + json.dumps(row) + '\n')
            output = StringIO()
            argv = ['dtrace_script.py', '--read-histograms', str(source)]
            with patch.object(sys, 'argv', argv), patch.object(sys, 'stdout', output), \
                    patch('dtrace_script.Dtracep') as transport:
                main()
            transport.assert_not_called()
            exported = json.loads(output.getvalue())
            labels = [bucket['label'] for bucket in exported.pop('histogram')['rows']]
            self.assertEqual(exported, row)
            self.assertEqual(labels, ['2', '4', '8'])

            with source.open('a') as stream:
                stream.write(json.dumps(dict(row, buckets=[12])) + '\n')
            destination = root / 'report.jsonl'
            with patch.object(sys, 'argv', argv + ['--out', str(destination)]), \
                    self.assertRaisesRegex(ValueError, 'line 3.*bucket count'):
                main()
            self.assertFalse(destination.exists())
