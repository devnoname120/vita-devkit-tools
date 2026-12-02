from io import StringIO
import json
import os
from pathlib import Path
import re
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'profile'))
from dtrace_histogram import histogram
from dtrace_script import AGG_NORMALIZE, Formatter, main
from vita_prof import RecordDescriptor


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

    def test_distribution_uses_raw_signed_frequencies_and_stock_bar_width(self):
        counts = [0] * 127
        counts[63:65] = [1, 79]
        positive = histogram('quantize', counts, normalization=100)['rows']
        self.assertEqual([row['count'] for row in positive], [0, 0, 0, 0])
        self.assertEqual([row['distribution'] for row in positive],
                         ['|' + ' ' * 40, '|@' + ' ' * 39, '|' + '@' * 40, '|' + ' ' * 40])

        counts[63:65] = [-1, -79]
        negative = histogram('quantize', counts)['rows']
        self.assertEqual([row['distribution'] for row in negative],
                         [' ' * 40 + '|', ' ' * 39 + '@|', '@' * 40 + '|', ' ' * 40 + '|'])

        geometry = (1 << 48) | (2 << 32) | 1
        mixed = histogram('lquantize', [geometry, -10, 20, 0, -30], normalization=5)['rows']
        self.assertEqual([row['distribution'] for row in mixed],
                         [' ' * 17 + '@@@|' + ' ' * 20, ' ' * 20 + '|' + '@' * 7 + ' ' * 13,
                          ' ' * 20 + '|' + ' ' * 20, ' ' * 10 + '@' * 10 + '|' + ' ' * 20])

    def test_distribution_matches_stock_cli_at_native_rounding_boundary(self):
        total = 40 * (1 << 56)
        edge = 13 * (1 << 55) - 1
        middle = 25 * (1 << 53)
        counts = [0] * 127
        counts[63:66] = [edge, middle, total - edge - middle]
        rows = histogram('quantize', counts)['rows']
        self.assertEqual([row['raw_count'] for row in rows], [0, edge, middle, total - edge - middle, 0])
        self.assertEqual([row['distribution'] for row in rows],
                         ['|' + ' ' * 40, '|@@@@@@@' + ' ' * 33, '|' + '@' * 3 + ' ' * 37,
                          '|' + '@' * 30 + ' ' * 10,
                          '|' + ' ' * 40])

    def test_linear_distribution_rounds_wide_exact_half_bars(self):
        unit = 1 << 54
        cases = (
            (0, 1, [unit, 79 * unit, 0], 1, '|@' + ' ' * 39),
            (-19, 3, [-unit, -79 * unit, 0], 4, ' ' * 39 + '@|'),
            (97, 5, [-unit, 39 * unit, 0], (1 << 32) + 5, ' ' * 19 + '@|' + ' ' * 20),
            (-93, 13, [unit, -39 * unit, 0], (1 << 64) - 1, ' ' * 20 + '|@' + ' ' * 19),
        )
        for base, step, counts, normal, bar in cases:
            with self.subTest(base=base, normalization=normal):
                geometry = (step << 48) | (1 << 32) | (base & 0xffffffff)
                rows = histogram('lquantize', [geometry, *counts], normalization=normal)['rows']
                self.assertEqual([row['raw_count'] for row in rows], counts)
                self.assertEqual(rows[0]['count'], (counts[0] & ((1 << 64) - 1)) // normal)
                self.assertEqual(rows[0]['distribution'], bar)

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_linked_histogram_distribution_matches_stock_cli_rounding(self):
        total = 40 * (1 << 56)
        edge = 13 * (1 << 55) - 1
        middle = 25 * (1 << 53)
        frequencies = (edge, middle, total - edge - middle)
        geometry = (3 << 48) | (1 << 32) | 0xffffffed
        cases = ((0x708, geometry, (geometry, *frequencies), [7, 3, 30]),
                 (0x707, 0, (0,) * 63 + frequencies + (0,) * 61, [0, 7, 3, 30, 0]))

        def depths(report):
            distributions = re.findall(r'(?m)^ *(?:>= |< )?-?\d+ ([@| ]{41}) -?\d+ *$', report)
            return [row.count('@') for row in distributions]

        for action, parameter, values, expected in cases:
            words = struct.pack(f'<{len(values)}q', *values)
            data = struct.pack('<I4xQ', 1, 1) + words
            fields = [RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                      RecordDescriptor(action, len(words), 16, 8, 0, parameter, 0)]
            layout = {1: (len(data), fields)}.__getitem__
            for percpu in (False, True):
                for output in ('plain', 'buffered', 'final'):
                    with self.subTest(action=action, aggpercpu=percpu, output=output), \
                            Formatter(Path(os.environ['DTRACE_FORMATTER']), aggpercpu=percpu) as formatter:
                        formatter.snapshot(data, {1}, layout, cpu=int(percpu))
                        if output == 'final':
                            self.assertEqual(depths(formatter.remaining_aggregation_text(layout)), expected)
                            continue
                        frames = []
                        if output == 'buffered':
                            formatter.start_buffered(None, layout, lambda _: None, handler=frames.append)
                        printa = [RecordDescriptor(4, 8, 8, 8, 0, 0, 2)]
                        count, text = formatter.render(None, printa, struct.pack('<I4xQ', 7, 1), event=(7, 1))
                        self.assertEqual(count, 1)
                        self.assertEqual(depths(text), expected)
                        if output == 'buffered':
                            value, = (frame for frame in frames if frame['flags'] & 2)
                            self.assertEqual(value['record']['action'], action)
                            self.assertEqual(depths(value['data'].decode()), expected)
                        row, = formatter.aggregation_rows(layout)
                        self.assertEqual(row[1][-1][1], words)

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_linked_normalized_underflow_labels_keep_histogram_words_and_text(self):
        examples = ((1, -4, (-2, 6, 0, 8), 2), (2, 5, (9, -3, 0, 4), 2),
                    (3, 1, (-10, 20, 0, -30), (1 << 32) + 5),
                    (4, -4, (1, 0, 0, 0), 2), (5, -4, (1, 0, 0, 0), 4))
        wire = bytearray()
        layouts = {}
        original = {}
        for variable, base, counts, normal in examples:
            geometry = (2 << 48) | (2 << 32) | (base & 0xffffffff)
            words = struct.pack('<5q', geometry, *counts)
            keys = (0,) if variable < 4 else (0, 0)
            value_offset = 16 + len(keys) * 8
            layouts[variable] = value_offset + len(words), [
                RecordDescriptor(1, 8, offset, 8, 0, 0, 0) for offset in range(8, value_offset, 8)
            ] + [RecordDescriptor(0x708, len(words), value_offset, 8, 0, geometry, 0)]
            wire.extend(struct.pack(f'<I4x{len(keys) + 1}Q', variable, variable, *keys) + words)
            original[variable] = normal, words

        def underflows(text):
            return re.findall(r'(?m)^\s*(< -?\d+) ', text)

        for percpu in (False, True):
            for buffered in (False, True):
                with self.subTest(aggpercpu=percpu, buffered=buffered), \
                        Formatter(Path(os.environ['DTRACE_FORMATTER']), aggpercpu=percpu) as formatter:
                    frames = []
                    formatter.snapshot(bytes(wire), set(layouts), layouts.__getitem__, cpu=int(percpu))
                    if buffered:
                        formatter.start_buffered(None, layouts.__getitem__, lambda _: None, handler=frames.append)
                    for variable, _, _, normal in examples:
                        control = [RecordDescriptor(5, 8, offset, 8, 0, AGG_NORMALIZE, 1)
                                   for offset in (8, 16)]
                        formatter.render(None, control, struct.pack('<I4xQQ', 7, variable, normal),
                                         event=(7, variable))

                    def printa(variables, pattern, action):
                        layout = [RecordDescriptor(4, 8, 8 + index * 8, 8, action if pattern else 0, 0, action)
                                  for index in range(len(variables))]
                        payload = struct.pack(f'<I4x{len(variables)}Q', 7, *variables)
                        consumed, text = formatter.render(pattern, layout, payload, event=(7, action))
                        self.assertEqual(consumed, len(variables))
                        return text

                    single = printa((1,), None, 10)
                    self.assertEqual(underflows(single), ['< 2147483646'])
                    self.assertEqual(underflows(printa((1, 2), None, 11)), ['< 2147483646', '< 2'])
                    frames.clear()
                    text = printa((1, 2), b'literal=< -4 key=%llu %@d %@d\n', 12)
                    self.assertIn('literal=< -4', text)
                    self.assertEqual(underflows(text), ['< 2147483646', '< 2'])
                    if buffered:
                        self.assertEqual(underflows(b''.join(frame['data'] for frame in frames).decode()),
                                         ['< 2147483646', '< 2'])

                    frames.clear()
                    nul = printa((1, 2), b'key=%c %@d %@d\n', 13)
                    self.assertIn('key=\0 ', nul)
                    self.assertEqual(underflows(nul), ['< 2147483646', '< 2'])
                    if buffered:
                        self.assertEqual(underflows(b''.join(frame['data'] for frame in frames).decode()),
                                         ['< 2147483646', '< 2'])

                    # A literal copy must stay unchanged. Its bytes are
                    # present in a separate native format callback.
                    header = single.index('\n           value')
                    unscaled = single[header:].rstrip('\n') + '\n'
                    unscaled = unscaled.replace('< 2147483646'.rjust(16), '< -4'.rjust(16), 1)
                    frames.clear()
                    pattern = b'key=%c copied:' + unscaled.encode('ascii') + b' %@d %@d\n'
                    duplicated = printa((1, 2), pattern, 14)
                    self.assertIn('key=\0 copied:', duplicated)
                    self.assertEqual(duplicated.count(unscaled), 1)
                    self.assertEqual(underflows(duplicated), ['< -4', '< 2147483646', '< 2'])
                    if buffered:
                        histograms = [frame['data'] for frame in frames if frame['record']
                                      and frame['record']['action'] == 0x708]
                        self.assertEqual(underflows(b''.join(histograms).decode()), ['< 2147483646', '< 2'])

                    # Identical linked tables can need different corrections.
                    repeated = printa((4, 5), b'keys=%-4c%-6c %@d %@d\n', 15)
                    self.assertIn('keys=\0   \0      ', repeated)
                    self.assertEqual(underflows(repeated), ['< 2147483646', '< 1073741823'])

                    padding = printa((1, 2), b'key=%-4c copied:' + unscaled.encode('ascii') + b' %@d %@d\n', 16)
                    self.assertIn('key=\0    copied:', padding)
                    self.assertEqual(underflows(padding), ['< -4', '< 2147483646', '< 2'])

                    aggregations = list(formatter.aggregation_rows(layouts.__getitem__))
                    raw = {identifier: (normal, records[-1][1]) for identifier, records, normal, *_ in aggregations}
                    self.assertEqual(raw, original)
                    if percpu:
                        for identifier, _, _, lanes in aggregations:
                            words = original[identifier][1]
                            empty = bytes(len(words))
                            self.assertEqual(lanes, (empty, words, empty, empty))
                    if buffered:
                        frames.clear()
                        formatter.print_aggregations()
                        final = b''.join(frame['data'] for frame in frames).decode()
                    else:
                        final = formatter.remaining_aggregation_text(layouts.__getitem__)
                    self.assertEqual(underflows(final), ['< 0'])

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_linked_keyless_default_histogram_with_leading_separator(self):
        geometry = (2 << 48) | (2 << 32) | 0xfffffffc
        words = struct.pack('<5q', geometry, -2, 6, 0, 8)
        raw = struct.pack('<I4xQ', 1, 1) + words
        layout = [RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                  RecordDescriptor(0x708, len(words), 16, 8, 0, geometry, 0)]
        with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter:
            formatter.snapshot(raw, {1}, lambda _: (len(raw), layout))
            control = [RecordDescriptor(5, 8, offset, 8, 0, AGG_NORMALIZE, 1) for offset in (8, 16)]
            formatter.render(None, control, struct.pack('<I4xQQ', 7, 1, 2), event=(7, 1))
            printa = [RecordDescriptor(4, 8, 8, 8, 0, 0, 2)]
            _, text = formatter.render(None, printa, struct.pack('<I4xQ', 7, 1), event=(7, 2))
        self.assertTrue(text.startswith('\n\n'))
        rows = re.findall(r'(?m)^\s*(< -?\d+) ', text)
        self.assertEqual(rows, ['< 2147483646'])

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
