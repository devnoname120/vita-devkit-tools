import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from draw_windows import draw_sample_windows
from generate_groups import render
from gpu_trace import CORRELATION_METRICS
from metric_analysis import analyze_metrics, correlation, metric_envelope, metric_window, similarity_score
from metrics import CATALOG, DEFINITIONS, GROUPS, INVALID_EXPRESSIONS, Expression, MetricDecoder
from pa import PacketDecoder
from rzlv import DRAW_USSE_IDS


def setup_group(number):
    config = dict(GROUPS[number], period=3330, pa_mhz=333, gpu_mhz=333, mode=3)
    config['selects_a'] = [config['selects_a']] * 4
    config['selects_b'] = [config['selects_b']] * 4
    packets = PacketDecoder(config['selects_a'], config['selects_b'])
    return config, packets, MetricDecoder(config, packets.layout)


def sampled_packet(decoder, signals, core=0):
    bits = 0
    fields = dict(decoder.sampled[core])
    for name, value in signals.items():
        for position, weight in fields[name]:
            if value & (1 << weight):
                bits |= 1 << position
    words = [0] * 8
    words[2 * core:2 * core + 2] = [bits & 0xffffffff, bits >> 32]
    return dict(kind='gpu_sampled', words=words)


class MetricTests(unittest.TestCase):
    def test_trace_analysis_matches_native_range_edges_and_keeps_missing_rows(self):
        samples = [dict(ticks=10 + 10 * i, cores=[dict(core=0, metrics={0: i + 1, 1: 3 - i})])
                   for i in range(3)]
        samples[0]['cores'][0]['metrics'][2] = 2
        samples[2]['cores'][0]['metrics'][2] = 2
        report = analyze_metrics(samples, reference=(0, 0))
        rows = {row['ordinal']: row for row in report['metrics']}
        self.assertEqual(rows[0]['similarity_score'], 14)
        self.assertEqual((rows[0]['range_min'], rows[0]['range_max'], rows[0]['range_sum']), (1, 3, 6))
        self.assertAlmostEqual(rows[0]['range_utilization_pct'], 100 * 2 / 3)
        self.assertEqual(rows[1]['correlation'], -1.0)
        self.assertIsNone(rows[2]['correlation'])
        self.assertEqual(metric_window([10, 10, 15, 20, 25], 10, 19), slice(1, 4))
        self.assertEqual(metric_window([10, 10, 15, 20, 25], 10, 10), slice(1, 2))
        self.assertEqual(correlation([4, 4], [4, 4]), 1.0)
        self.assertEqual(correlation([4, 4], [5, 5]), 0.0)
        self.assertIsNone(similarity_score([1 << 63, 1 << 63]))

    def test_range_utilization_uses_native_units_and_full_series_scale(self):
        samples = [dict(ticks=10 * (i + 1), cores=[dict(core=0, metrics={134: n, 80: pct, 130: 0})])
                   for i, (n, pct) in enumerate(((1, 15), (2, 40), (8, 60)))]
        rows = {row['ordinal']: row for row in analyze_metrics(samples, window=(10, 20))['metrics']}
        self.assertEqual((rows[134]['range_avg'], rows[134]['range_utilization_pct']), (2.0, 25.0))
        self.assertEqual((rows[80]['range_avg'], rows[80]['range_utilization_pct']), (40.0, 40.0))
        self.assertEqual(rows[130]['range_utilization_pct'], 0.0)

    def test_sdk_similarity_keeps_full_trace_scores_with_range_statistics(self):
        samples = [dict(ticks=10 * i, cores=[dict(core=0, metrics={80: a, 81: b})])
                   for i, (a, b) in enumerate(((100, 0), (70, 0), (0, 10), (0, 0)))]
        within = analyze_metrics(samples, window=(10, 30))
        cached = analyze_metrics(samples, window=(10, 30), order='sdk-similarity')
        self.assertEqual(cached['similarity_score_basis'], 'full_trace')
        self.assertEqual(within['similarity_score_basis'], 'selected_range')
        self.assertEqual([(row['ordinal'], row['similarity_score'], row['range_sum']) for row in cached['metrics']],
                         [(80, 240, 0), (81, 30, 10)])
        self.assertEqual([row['ordinal'] for row in within['metrics']], [81, 80])

    def test_sdk_default_metrics_selects_the_group_preset_and_caption_order(self):
        samples = [dict(ticks=100, cores=[dict(core=0, metrics={0: 1, 59: 2, 60: 3, 63: 4, 80: 5})])]
        report = analyze_metrics(samples, order='sdk-default', config=GROUPS[0])
        self.assertEqual([row['ordinal'] for row in report['metrics']], [63, 60, 59])

    def test_sdk_draw_windows_use_preceding_counted_edge_and_inclusive_last_index(self):
        ticks = [100, 200, 300, 400, 500, 600]
        values, busy = [0, 7, 7, 8, 0, 5], [0, 1, 1, 1, 0, 1]
        self.assertEqual(list(draw_sample_windows(ticks, values, busy)), [(0, 2, 7), (2, 3, 8), (4, 5, 5)])

    def test_metric_envelope_pairs_average_with_maximum_in_each_column(self):
        points = [(100 + index, index, index + 1, 0) for index in range(10)]
        rows = metric_envelope(points, 2, (100, 110))
        self.assertEqual([(row['first_column'], row['end_column'], row['samples'],
                           row['average'], row['maximum']) for row in rows],
                         [(0, 1, 4, 3, 5), (1, 2, 5, 8, 10)])

    def test_complete_catalog_and_generated_recorder_table(self):
        self.assertEqual(len(GROUPS), 54)
        self.assertEqual([g['id'] for g in GROUPS], list(range(54)))
        self.assertEqual(len(CATALOG['signals']), 1639)
        self.assertEqual(len(CATALOG['metrics']), 587)
        self.assertEqual(len(DEFINITIONS), 587)
        self.assertEqual(INVALID_EXPRESSIONS, [])
        self.assertEqual(sum('original_expression' in m for m in CATALOG['metrics']), 5)
        root = Path(__file__).resolve().parents[1]
        self.assertEqual((root / 'recorder/gpu_groups.h').read_text(), render(CATALOG))

    def test_every_group_decodes_all_256_counted_and_64_sampled_bits(self):
        for group in range(54):
            with self.subTest(group=group):
                config, packets, decoder = setup_group(group)
                self.assertEqual(len(packets.layout), 256)
                counted_packet = dict(kind='counter_sample', values=[100] * 256)
                sampled_bits = dict(kind='gpu_sampled', words=[0xffffffff] * 8)
                counted = decoder.decode(counted_packet, 333_000_000)
                sampled = decoder.decode(sampled_bits, 333_000_000)
                self.assertTrue(any(row['signals'] for row in counted))
                self.assertTrue(any(row['signals'] for row in sampled))
                self.assertTrue(any(row['metrics'] for row in counted + sampled))
                selected_ids = CORRELATION_METRICS | DRAW_USSE_IDS
                projection = MetricDecoder(config, packets.layout, metric_ids=selected_ids)
                for packet, full_rows in ((counted_packet, counted), (sampled_bits, sampled)):
                    for row, full in zip(projection.decode(packet, 333_000_000), full_rows):
                        self.assertEqual(row['metrics'], {
                            i: value for i, value in full['metrics'].items()
                            if CATALOG['metrics'][i]['id'] in selected_ids
                        })
                        self.assertEqual(row['signals'], {})

    def test_weighted_multibit_counter(self):
        _, _, decoder = setup_group(3)
        values = [0] * 256
        fields = dict(decoder.counted[0])['PERF_OVERVIEW_1_PERF_TSP_PIXELS_PROCESSED']
        for value, (position, _) in zip((1, 2, 3, 4, 5), fields):
            values[position] = value
        result = decoder.decode(dict(kind='counter_sample', values=values), 333_000_000)
        self.assertEqual(result[0]['signals']['PERF_OVERVIEW_1_PERF_TSP_PIXELS_PROCESSED'], 129)
        self.assertEqual(result[1]['signals']['PERF_OVERVIEW_1_PERF_TSP_PIXELS_PROCESSED'], 0)

    def test_sampled_fields_cross_selector_windows(self):
        _, _, decoder = setup_group(1)
        packet = sampled_packet(decoder, {'PERF_OVERVIEW_3_PERF_3D_TOTAL_PAGES': 0xabcd}, core=2)
        result = decoder.decode(packet, 333_000_000)
        self.assertEqual(result[2]['signals']['PERF_OVERVIEW_3_PERF_3D_TOTAL_PAGES'], 0xabcd)
        self.assertEqual(result[0]['signals']['PERF_OVERVIEW_3_PERF_3D_TOTAL_PAGES'], 0)

    def test_duplicate_selector_prefers_last_recorded_column(self):
        signal = 'PERF_OVERVIEW_0_PERF_TA_PROCESSING'
        config, packets, _ = setup_group(1)
        decoder = MetricDecoder(config, packets.layout)
        words = [0] * 8
        words[1] = 1 << (56 - 32)
        sample = dict(kind='gpu_sampled', words=words)
        self.assertEqual(decoder.decode(sample, 333_000_000)[0]['signals'][signal], 1)

        # Both selector windows expose the signal, but only the earlier
        # window has a counted column in this custom configuration.
        packets = PacketDecoder([0] * 4, [1 << (48 - 32), 0, 0, 0])
        decoder = MetricDecoder(config, packets.layout)
        sample = dict(kind='counter_sample', values=[7])
        self.assertEqual(decoder.decode(sample, 333_000_000)[0]['signals'][signal], 7)

    def test_native_draw_and_tile_equations_and_validity(self):
        _, _, decoder = setup_group(39)
        packet = sampled_packet(decoder, {'PERF_ISP_2_PERF_ISP_BACK_BATCH': 4,
            'PERF_ISP_2_PERF_ISPBACK_TILEXY': 0x1207, 'PERF_ISP_2_PERF_3D_PROCESSING': 1,
            'PERF_OVERVIEW_0_PERF_3D_PROCESSING': 1})
        row = decoder.decode(packet, 333_000_000)[0]
        events = {CATALOG['metrics'][ordinal]['id']: value for ordinal, value in row['metrics'].items()
                  if CATALOG['metrics'][ordinal].get('event')}
        self.assertEqual(events['MTRC_EVENT_ISP_BACK_BATCH_NUM'], 3)
        self.assertEqual(events['MTRC_EVENT_ISP_TILEXY_BACK'], 0x1207)
        inactive = decoder.decode(dict(kind='gpu_sampled', words=[0] * 8), 333_000_000)[0]
        self.assertFalse(any(CATALOG['metrics'][i].get('event_type') for i in inactive['metrics']))

    def test_zero_divisor_matches_sdk_zero_quotient(self):
        _, _, decoder = setup_group(8)
        row = decoder.decode(dict(kind='counter_sample', values=[0] * 256), 333_000_000)[0]
        self.assertEqual(row['metrics'][281], 0)  # Stalls / total stalls.
        self.assertNotIn(281, row['unavailable'])

    def test_native_rounded_cycle_range_and_integer_metric_arithmetic(self):
        config, packets, _ = setup_group(0)
        config['period'] = 999  # 3 us at a 333 MHz PA clock.
        decoder = MetricDecoder(config, packets.layout)
        values = [0] * 256
        index = dict(decoder.counted[0])['PERF_OVERVIEW_2_PERF_IDLE_VDM_CLK'][0][0]
        values[index] = 250
        row = decoder.decode(dict(kind='counter_sample', values=values), 166_500_000)[0]
        metrics = {CATALOG['metrics'][i]['id']: value for i, value in row['metrics'].items()}
        self.assertEqual(metrics['MTRC_ACTIVE_VDM_CLK'], 50)  # 499.5 cycles rounds to 500.
        self.assertEqual(Expression('5 / 2')({}), 2)
        values[index] = 501
        row = decoder.decode(dict(kind='counter_sample', values=values), 166_500_000)[0]
        metrics = {CATALOG['metrics'][i]['id']: value for i, value in row['metrics'].items()}
        self.assertEqual(metrics['MTRC_ACTIVE_VDM_CLK'], 0)  # Saturate 500 - 501.

    def test_metric_arithmetic_uses_unsigned_64_bit_values(self):
        values = {'max_value': (1 << 64) - 1}
        self.assertEqual(Expression('max_value + 2')(values), 1)
        self.assertEqual(Expression('max_value * 2')(values), (1 << 64) - 2)

    def test_expression_language_rejects_executable_input(self):
        for expression in ('f()', 'x.y', 'x[0]', '[x for x in y]', '__import__("os")', '(1).__class__'):
            with self.subTest(expression=expression), self.assertRaises(ValueError):
                Expression(expression)
        self.assertEqual(Expression('100 * (a + b * 2) / cycles * (active > 0)')(
            dict(a=3, b=5, cycles=20, active=1)), 65)


if __name__ == '__main__':
    unittest.main()
