"""Check event timestamps and evidence in the exported protobuf, independent of the summary."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import struct
import tempfile
import unittest

from test_open_exporters import pftrace_export as pf, perf_data, _make_sample_occam_xml
from test_gpu_trace import activity, counted, fixture, native_context, setup_group
from rzlv import encoded_record as record


WRAP = 1 << 32


def sampler(start, *, clock=None, waits=(), end=True, extra=b''):
    data = struct.pack('<4sIIII12x', b'P2PF', 1, 1000, 1, 0)
    if clock:
        data += record(b'PCLK', struct.pack('<Q4I', *clock))
    data += record(b'SMPL', b''.join(
        perf_data.P2PF_SAMPLE.pack((start + i * 1000) % WRAP, 0x81000000, 42, 10, i << 2, 0, 0, 0)
        for i in range(21)))
    for when in waits:
        data += record(b'WAIT', perf_data.P2PF_WAIT.pack(when % WRAP, 43, 8, 0x20, 9, 7, 8, 9, *([0] * 8)))
    return data + extra + (record(b'END ', bytes(4)) if end else b'')


def gpu(extra=b'', display=False):
    cfg, _, decoder = setup_group(0)
    name = 'PERF_OVERVIEW_0_PERF_TA_PROCESSING'
    entries = [*native_context(998, 7),
               *counted(1000 * 333, activity(decoder, name, 3330)),
               *counted(1010 * 333, activity(decoder, name, 1665))]
    if display:
        for us, value in [(1012, 0x10800000), (1013, 0x10800000), (1014, 0x1100000a)]:
            entries.append((0x7f00, struct.pack('<IH4xBBI', us * 333, 0, 0, 0x13, value)))
    data = fixture(cfg, entries)
    return data.replace(b'PATR', extra + b'PATR', 1)


def fields(data):
    return {n: v for n, _, v in pf.decode_proto_fields(data)}


def events(blob):
    for _, _, packet in pf.decode_proto_fields(blob):
        packet = fields(packet)
        if 11 not in packet:
            continue
        event = fields(packet[11])
        notes = {}
        for num, _, value in pf.decode_proto_fields(packet[11]):
            if num == 4:
                kv = fields(value)
                key = kv.pop(10).decode()
                notes[key] = next(iter(kv.values()))
        yield packet[8], event.get(22, b'').decode(), event[9], notes


class TimingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cpu = self.root / 'sys.p2pf'
        self.gpu = self.root / 'gpu.rzlv'
        self.cpu.write_bytes(sampler(489001))
        self.gpu.write_bytes(gpu())

    def export(self, *args):
        buf = StringIO()
        out = self.root / 'out.pftrace'
        with redirect_stdout(buf):
            self.assertEqual(pf.main([*map(str, args), '-o', str(out)]), 0)
        self.rows = list(events(out.read_bytes()))
        return json.loads(buf.getvalue())

    def first(self, category):
        return next(t for t, c, _, _ in self.rows if c == category)

    def test_legacy_offset_and_explicit_modes(self):
        result = self.export(self.cpu, self.gpu)
        self.assertEqual(self.first('gpu') - self.first('sample'), 12_000_000)
        self.assertEqual(result['alignment']['kernel_identity'], 'unverified')
        self.assertEqual(result['alignment']['common_window_ns'], 52000)
        self.assertEqual(result['sources'][0]['max_clock_bracket_us'], 2)
        self.assertTrue(result['alignment']['warnings'])
        self.export(self.gpu, self.cpu, '--align-starts')
        self.assertEqual(self.first('gpu') - self.first('sample'), 2_000)
        self.export(self.cpu, self.gpu, '--raw-timestamps')
        self.assertEqual((self.first('gpu'), self.first('sample')), (501001000, 489001000))
        self.export(self.gpu, self.cpu, '--p2pf-offset-ms', '-2')
        self.assertEqual(self.first('gpu') - self.first('sample'), 14_000_000)
        self.assertEqual(self.first('sample'), 0)

    def test_distinct_windows_warn_even_with_equal_labels(self):
        self.gpu.write_bytes(gpu(record(b'META', b'boot_id=3\nrun_id=7\n')))
        self.cpu.write_bytes(sampler(600000, clock=(599999, 0, 3, 3, 7)))
        alignment = self.export(self.cpu, self.gpu)['alignment']
        self.assertEqual(alignment['common_window_ns'], 0)
        self.assertTrue(any('No common interval' in warning for warning in alignment['warnings']))

    def test_waits_are_observations_even_when_first_wait_crosses_wrap(self):
        base = WRAP - 1200
        waits = [base + i * 5000 for i in range(1, 6)]
        for clock in (None, (base - 1, 5, 3, 0, 0)):
            self.cpu.write_bytes(sampler(base, clock=clock, waits=waits))
            data = self.export(self.cpu)['sources'][0]
            self.assertEqual(data['nominal_wait_hz'], 200 if clock else None)
            rows = [(ts, kind, meta['wait_id']) for ts, c, kind, meta in self.rows if c == 'wait']
            self.assertEqual(rows, [(i * 5000000, pf.TYPE_INSTANT, 9) for i in range(1, 6)])

    def test_wide_reference_and_legacy_epoch_inference(self):
        # The same low word can be a full wrap later. Preserve recorded epochs.
        self.cpu.write_bytes(sampler(489001, clock=(WRAP + 489000, 0, 3, 3, 7)))
        self.export(self.cpu, '--raw-timestamps')
        self.assertEqual(self.first('sample'), (WRAP + 489001) * 1000)
        legacy = self.root / 'legacy.p2pf'
        legacy.write_bytes(sampler(490001))
        result = self.export(legacy, self.cpu)
        self.assertEqual(result['sources'][0]['inferred_epoch_shift_ns'], WRAP * 1000)
        self.assertEqual(result['sources'][0]['start_delta_ns'], 1000000)
        with self.assertRaisesRegex(ValueError, 'Ambiguous'):
            self.export(legacy, self.cpu, self.gpu)

    def test_identity_checks_and_independent_sources(self):
        self.gpu.write_bytes(gpu(record(b'META', b'boot_id=3\nrun_id=7\n')))
        self.cpu.write_bytes(sampler(489001, clock=(489000, 0, 3, 3, 7)))
        occam = self.root / 'cpu.xml'
        _make_sample_occam_xml(occam)
        result = self.export(self.cpu, self.gpu, occam)
        self.assertEqual(result['alignment']['kernel_identity'], 'matching_labels')
        self.assertIn('Independently', result['alignment']['warnings'][0])
        for boot, run, field in ((2, 7, 'boot_id'), (3, 8, 'run_id')):
            self.cpu.write_bytes(sampler(489001, clock=(489000, 0, 3, boot, run)))
            with self.assertRaisesRegex(ValueError, field):
                self.export(self.cpu, self.gpu)
            self.export(self.cpu, self.gpu, '--align-starts')

    def test_cpux_uses_kernel_time_and_preserves_scene_and_flip_metadata(self):
        extra = record(b'CPUX', struct.pack('<QQII', 500995, 501000, 42, 1))
        extra += record(b'SCNE', struct.pack('<Q20I96s24s', 500996, 7, 2, 20, *([0] * 17), b'pass', b'first'))
        extra += record(b'CPUD', struct.pack('<I', 3)) + record(b'SCND', struct.pack('<I', 4))
        self.gpu.write_bytes(gpu(extra, display=True))
        data = self.export(self.gpu, self.cpu)['sources'][0]
        self.assertEqual(self.first('cpux') - self.first('sample'), 11994000)
        self.assertEqual(self.first('scene') - self.first('cpux'), 1000)
        notes = [meta for _, c, _, meta in self.rows if c == 'pa_cpu']
        self.assertEqual(notes[0]['superseded_ticks'], 1013 * 333)
        self.assertEqual(notes[1]['next_vsync_vcount'], 10)
        self.assertEqual(notes[2]['vcount'], 10)
        self.assertEqual((data['cpu_work_dropped'], data['native_scene_dropped']), (3, 4))
        self.export(self.gpu, '--pid', '0x456')
        self.assertFalse(any(c in ('scene', 'cpux') for _, c, _, _ in self.rows))

    def test_incomplete_and_loss_are_reported_in_json_and_trace(self):
        extra = record(b'DROP', struct.pack('<I', 75)) + record(b'WDRP', struct.pack('<II', 3, 2))
        extra += record(b'PDRP', struct.pack('<II', 2, 1)) + record(b'SDRP', struct.pack('<5I', 1, 2, 3, 4, 5))
        self.cpu.write_bytes(sampler(100, extra=extra, end=False))
        result = self.export(self.cpu)
        data = result['sources'][0]
        self.assertFalse(data['complete'])
        self.assertFalse(data['loss_free'])
        self.assertEqual((data['dropped'], data['wait_dropped'], data['pmu_dropped'], data['stack_dropped']),
                         (75, 3, 2, 1))
        self.assertTrue(any(meta.get('dropped') == 75 for _, _, _, meta in self.rows))
        self.assertTrue(result['alignment']['warnings'])
