import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from correlation import correlate
from metrics import CATALOG, MetricDecoder, group_config
from gpu_trace import decode as decode_gpu_trace
from pa import PacketDecoder
from rzlv import counter_rows, encoded_record, export_trace, own_jobs, read_live, summarize
from test_metrics import sampled_packet, setup_group
from test_pa import block, counted


def bookmark(ticks, value):
    return 0x7f00, struct.pack('<IH4xBBI', ticks & 0xffffffff, ticks >> 32, 37, 0x12, value)


def native_context(microseconds, frame, pid=0x89abcdef, fragment=False):
    ticks = microseconds * 333
    base = 0x34000000 if fragment else 0x30000000
    return [bookmark(ticks, (0x11000000 if fragment else 0x10000000) | frame),
            bookmark(ticks + 1, base | (pid & 0xffff)),
            bookmark(ticks + 2, base | 0x02000000 | (pid >> 16)),
            bookmark(ticks + 3, 0x50002000 if fragment else 0x20000002)]


def sampled(ticks, words):
    return [(0x6000, ticks.to_bytes(6, 'little') + bytes(2) + struct.pack('<2I', *words[:2])),
            (0x6001, struct.pack('<4I', *words[2:6])),
            (0x6002, struct.pack('<4I', *words[6:8], 0, 0))]


def fixture(config, entries, legacy=False):
    if legacy:
        payload = struct.pack('<8I', config['group'], 2, config['selects_a'][0], config['selects_b'][0],
                              config['period'], 8 << 20, config['pa_mhz'], config['gpu_mhz'])
        configuration = encoded_record(b'PACF', payload)
    else:
        payload = struct.pack('<32I', 1, 1, config['id'], 3, config['period'], 8 << 20,
            config['pa_mhz'], config['gpu_mhz'], *config['selects_a'], *config['selects_b'],
            *config['hw_groups'], *config['hw_bits'])
        configuration = encoded_record(b'GPCF', payload)
    raw = b''.join(block(i, entries[at:at + 7]) for i, at in enumerate(range(0, len(entries), 7)))
    header = struct.pack('<8I', 1, 1, 0, 0, 0, len(raw), config['gpu_mhz'], 0)
    anchors = b''.join(encoded_record(b'CLCK', struct.pack('<QQQII', t + 500000, t * 333,
        t + 500002, 333, i + 1)) for i, t in enumerate((990, 1040)))
    return (b'RZLV' + struct.pack('<I', 1) + encoded_record(b'META', b'pid=0x123\n') + configuration +
            anchors + encoded_record(b'PATR', header + raw) + encoded_record(b'STOP', bytes(4)))


def activity(decoder, name, value):
    values = [0] * 256
    for index, weight in dict(decoder.counted[0])[name]:
        if weight == 0:
            values[index] = value
    return values


class TraceTests(unittest.TestCase):
    def test_master_draw_count_after_kick_end_is_not_carried_to_next_kick(self):
        jobs = [dict(index=i, epoch=0, stage='TA', core=0, start_ticks=start, end_ticks=start + 10)
                for i, start in enumerate((10, 30))]
        values = [(1, 0x10000005), (2, 0x30000008), (3, 0x32000000), (4, 0x20000002),
                  (5, 0x4000004c), (22, 0x40000027), (26, 0x10000006), (27, 0x20000002)]
        bookmarks = [dict(ticks=ticks, value=value, fifo=1, channel=2, epoch=0) for ticks, value in values]
        correlate(jobs, bookmarks, [])
        self.assertEqual(jobs[0]['master_batch_count'], 39)
        self.assertEqual(jobs[0]['master_batch_tick'], 22)
        self.assertNotIn('master_batch_count', jobs[1])

    def read(self, data):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.rzlv'
            path.write_bytes(data)
            return read_live(path)

    def test_native_jobs_scenes_counters_and_exports(self):
        config, _, decoder = setup_group(0)
        entries = native_context(998, 7)
        entries += counted(1000 * 333, activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 3330))
        entries += counted(1010 * 333, activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 1665))
        entries += native_context(1018, 8)
        entries += counted(1020 * 333, activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 3330))
        entries += counted(1030 * 333, activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 1665))
        capture = self.read(fixture(config, entries))
        jobs = own_jobs(capture)
        self.assertEqual([(j['start_us'], j['end_us']) for j in jobs], [(1000, 1015), (1020, 1035)])
        self.assertEqual([j['pid'] for j in jobs], [0x89abcdef] * 2)
        self.assertEqual([j['frame'] for j in jobs], [7, 8])
        self.assertEqual([j['scene'] for j in jobs], [None, 0])
        self.assertTrue(summarize(capture)['trace_complete'])
        rows = list(counter_rows(capture))
        self.assertTrue(any(r['name'] == 'PERF_OVERVIEW_0_PERF_TA_PROCESSING' and r['value'] == 3330 for r in rows))
        self.assertTrue(any(r['kind'] == 'metric' for r in rows))
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / 'trace.json'
            export_trace(capture, out)
            events = json.loads(out.read_text())['traceEvents']
            self.assertTrue(any(e['ph'] == 'C' for e in events))
            self.assertTrue(any(e['ph'] == 'i' for e in events))
            self.assertEqual(len([e for e in events if e['ph'] == 'X']), 2)

    def test_sampled_native_draw_tile_correlates_with_fragment_job(self):
        config, _, decoder = setup_group(39)
        busy = activity(decoder, 'PERF_OVERVIEW_0_PERF_3D_PROCESSING', 3330)
        entries = native_context(998, 7, fragment=True)
        for time, batch, tile in ((1000, 4, 0x1207), (1010, 5, 0x1208)):
            entries += counted(time * 333, busy)
            words = sampled_packet(decoder, {'PERF_ISP_2_PERF_ISP_BACK_BATCH': batch,
                'PERF_ISP_2_PERF_ISPBACK_TILEXY': tile, 'PERF_ISP_2_PERF_3D_PROCESSING': 1,
                'PERF_OVERVIEW_0_PERF_3D_PROCESSING': 1})['words']
            entries += sampled(time * 333, words)
        entries += counted(1020 * 333, [0] * 256) + sampled(1020 * 333, [0] * 8)
        capture = self.read(fixture(config, entries))
        events = capture['gpu_instrumentation']['events']
        self.assertEqual({e['draw'] for e in events if e['kind'] == 'draw'}, {3, 4})
        self.assertEqual({e['tile_packed'] for e in events if e['kind'] == 'tile'}, {0x1207, 0x1208})
        self.assertTrue(all(e['pid'] == 0x89abcdef and e['frame'] == 7 for e in events))
        self.assertTrue(all(e['job_index'] == 0 for e in events))

    def test_legacy_pacf_is_decoded_without_recorder_pid_or_heartbeat_guesses(self):
        group = group_config(1)
        config = dict(group, group=1, period=13320, pa_mhz=333, gpu_mhz=333)
        config['selects_a'] = [group['selects_a']] * 4
        config['selects_b'] = [group['selects_b']] * 4
        wire = PacketDecoder(config['selects_a'], config['selects_b'])
        decoder = MetricDecoder(config, wire.layout)
        values = [0] * len(wire.layout)
        values[dict(decoder.counted[0])['PERF_OVERVIEW_0_PERF_TA_PROCESSING'][0][0]] = 13320
        entries = counted(1000 * 333, values) + counted(1040 * 333, [0] * len(values))
        capture = self.read(fixture(config, entries, legacy=True))
        self.assertEqual(len(own_jobs(capture)), 1)
        self.assertIsNone(own_jobs(capture)[0]['pid'])
        self.assertIsNone(own_jobs(capture)[0]['frame'])
        self.assertEqual(own_jobs(capture, 0x123), [])

    def test_gpcf_rejects_malformed_configuration(self):
        with self.assertRaisesRegex(ValueError, 'GPCF'):
            self.read(b'RZLV' + struct.pack('<I', 1) + encoded_record(b'GPCF', bytes(124)))

    def test_counter_loss_ends_native_identity_epoch(self):
        config, _, decoder = setup_group(0)
        busy = activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 3330)
        first = native_context(998, 7) + counted(1000 * 333, busy)
        data0 = b''.join(block(i, first[at:at + 7]) for i, at in enumerate(range(0, len(first), 7)))
        second = counted(1020 * 333, busy) + counted(1030 * 333, [0] * 256)
        start = len(data0) // 128 + 1  # one PA block was lost
        data1 = b''.join(block(start + i, second[at:at + 7]) for i, at in enumerate(range(0, len(second), 7)))
        def batch():
            return dict(segment=0, gpu_mhz=333, entry_count=0, overflow_count=0, start_us=0, end_us=0)
        result = decode_gpu_trace(config, [(batch(), data0), (batch(), data1)], [])
        self.assertEqual(result['loss'][0]['reason'], 'block_sequence')
        self.assertEqual([j['epoch'] for j in result['jobs']], [0, 1])
        self.assertEqual(result['jobs'][0]['pid'], 0x89abcdef)
        self.assertTrue(result['jobs'][0]['truncated'])
        self.assertIsNone(result['jobs'][1]['pid'])
        self.assertIsNone(result['jobs'][1]['scene'])

    def test_48_bit_pa_timestamp_wrap(self):
        config, _, decoder = setup_group(0)
        wrap = 1 << 48
        entries = counted(wrap - 3330, activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 3330))
        entries += counted(0, [0] * 256)
        raw = b''.join(block(i, entries[at:at + 7]) for i, at in enumerate(range(0, len(entries), 7)))
        for clocks in ([], [dict(pa_ticks=wrap - 3340)]):
            batch = dict(segment=0, gpu_mhz=333, entry_count=0, overflow_count=0, start_us=0, end_us=0)
            result = decode_gpu_trace(config, [(batch, raw)], clocks)
            job, = result['jobs']
            self.assertEqual((job['start_ticks'], job['end_ticks']), (wrap - 3330, wrap))
            self.assertEqual(job['duration_us'], 10)

    def test_fractional_gpu_clock_does_not_split_continuous_work(self):
        config, _, decoder = setup_group(0)
        config.update(period=999, gpu_mhz=166)
        entries = []
        for index, cycles in enumerate((499, 500, 499, 0)):
            entries += counted(333000 + 999 * index,
                               activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', cycles))
        raw = b''.join(block(i, entries[at:at + 7]) for i, at in enumerate(range(0, len(entries), 7)))
        batch = dict(segment=0, gpu_mhz=166, entry_count=0, overflow_count=0, start_us=0, end_us=0)
        result = decode_gpu_trace(config, [(batch, raw)], [])
        job, = result['jobs']
        self.assertEqual(job['duration_us'], 9)
        self.assertEqual(result['loss'], [])

    def test_submicrosecond_job_intervals_retain_pa_tick_precision(self):
        config, _, decoder = setup_group(0)
        entries = counted(333000, activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 1))
        entries += counted(336330, [0] * 256)
        raw = b''.join(block(i, entries[at:at + 7]) for i, at in enumerate(range(0, len(entries), 7)))
        batch = dict(segment=0, gpu_mhz=333, entry_count=0, overflow_count=0, start_us=0, end_us=0)
        result = decode_gpu_trace(config, [(batch, raw)], [])
        job, = result['jobs']
        self.assertEqual(job['end_ticks'] - job['start_ticks'], 1)
        self.assertGreater(job['duration_us'], 0)
        self.assertLess(job['duration_us'], 1)


if __name__ == '__main__':
    unittest.main()
