import base64
import struct
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from module_lifetimes import module_lifetimes, pa_notice_bounds, read_pa_witness


BASE = 0x8106f000
TOKEN = '12' * 16


def pa_markers(tick, before, after, *, epoch=1, token=TOKEN, recorded_tick=None):
    common = dict(kind='marker', scope='thread', pid=1, tid=4, epoch=epoch)
    packed = struct.pack('<16sQQQ', bytes.fromhex(token), before, tick, after)
    inner = 'pac:' + base64.urlsafe_b64encode(packed).decode('ascii').rstrip('=')
    begin = tick if recorded_tick is None else recorded_tick
    return [dict(common, name='pa-clock-bracket', start_ticks=begin - 10, stop_ticks=begin + 10, depth=0),
            dict(common, name=inner, start_ticks=begin + 4, stop_ticks=begin + 8, depth=1)]


def load(pid, module, tick, permissions=5):
    return dict(kind='module_loaded', pid=pid, module=module, ticks_us=tick,
                fingerprint=1, segments=[dict(attributes=permissions, start=BASE, size=0x158)])


def unload(pid, module, tick):
    return dict(kind='module_unloaded', pid=pid, module=module, ticks_us=tick)


class ModuleLifetimeTests(unittest.TestCase):
    def test_compact_witness_retains_original_token_and_full_timestamps(self):
        token = '000123456789abcdef1234567890feff'
        before, pa, after = 0x000123456789abc1, 0x1234000000012345, 0x000123456789abcd
        _, marker = pa_markers(pa, before, after, token=token, recorded_tick=0x12345)
        label = marker['name']
        self.assertEqual(len(label), 58)
        self.assertEqual(read_pa_witness(label), (token, before, pa, after))
        legacy = f'pa-clock-v1:{token}:{before:016x}:{pa:016x}:{after:016x}'
        self.assertEqual(read_pa_witness(legacy), (token, before, pa, after))
        with self.assertRaisesRegex(ValueError, 'Invalid PA clock witness label'):
            read_pa_witness(label + '=')

    def test_pa_notice_brackets_exclude_anchors_at_equal_kernel_ticks(self):
        bound_to = [dict(load(1, 2, 120), path=f'host0:/pa-clock-{TOKEN}.suprx')]
        recorded = (pa_markers(10000, 90, 100) + pa_markers(25000, 110, 120) + pa_markers(36000, 140, 140)
                    + pa_markers(42000, 150, 160))
        bounds, evidence = pa_notice_bounds(recorded, bound_to, 1)
        self.assertEqual(evidence['anchor_count'], 4)
        self.assertIsNone(bounds(100))
        self.assertEqual(bounds(119), dict(earliest_pa_tick=10000, latest_pa_tick=36000))
        self.assertEqual(bounds(120), dict(earliest_pa_tick=10000, latest_pa_tick=36000))
        self.assertEqual(bounds(140), dict(earliest_pa_tick=25000, latest_pa_tick=42000))
        self.assertIsNone(bounds(150))

    def test_pa_notice_witnesses_require_both_capture_binding_and_read_bracket(self):
        bound_to = [dict(load(1, 2, 120), path=f'host0:/pa-clock-{TOKEN}.suprx')]
        first = pa_markers(1000, 90, 99)
        with self.assertRaisesRegex(ValueError, 'token-bearing'):
            pa_notice_bounds(first + pa_markers(2000, 110, 111), [load(1, 2, 120)], 1)
        with self.assertRaisesRegex(ValueError, 'loss-free epoch'):
            pa_notice_bounds(first + pa_markers(2000, 110, 111, epoch=2), bound_to, 1)
        with self.assertRaisesRegex(ValueError, 'enclosing marker'):
            pa_notice_bounds(first + pa_markers(2000, 110, 111, recorded_tick=1000), bound_to, 1)
        with self.assertRaisesRegex(ValueError, 'clock order'):
            pa_notice_bounds(first + pa_markers(2000, 80, 88), bound_to, 1)

    def test_address_reuse_uses_each_observed_lifetime_and_marks_boundaries(self):
        events = [load(1, 2, 100), load(3, 2, 110), unload(1, 2, 150),
                  load(1, 2, 150), unload(3, 2, 180), unload(1, 2, 190)]
        history = module_lifetimes(events, 1, BASE)
        self.assertEqual([row['duration_us'] for row in history['lifetimes']], [50, 40])
        self.assertEqual(history['pa_clock_conversion'], 'unavailable')
        pattern = ((99, 'unobserved', []), (100, 'boundary', [100]), (110, 'observed', [100]),
                   (150, 'ambiguous', [100, 150]), (155, 'observed', [150]),
                   (190, 'boundary', [150]), (191, 'unobserved', []))
        for tick, expected, starts in pattern:
            result = module_lifetimes(events, 1, BASE, tick)
            self.assertEqual(result['lookup'], expected)
            self.assertEqual([row['load_ticks_us'] for row in result['lifetimes']], starts)

    def test_missing_or_ambiguous_notices_never_close_a_lifetime(self):
        events = [unload(1, 2, 50), load(1, 2, 120), load(1, 2, 125), unload(1, 2, 140),
                  load(1, 3, 170), dict(kind='process_exit', pid=1), unload(1, 3, 200)]
        report = module_lifetimes(events, 1, BASE)
        self.assertEqual([row['unload_ticks_us'] for row in report['lifetimes']], [None, None, None])
        self.assertEqual([row['end_observation'] for row in report['lifetimes']],
                         ['ambiguous_unload', 'ambiguous_unload', 'process_exit_without_unload'])
        self.assertEqual([row['reason'] for row in report['unmatched_unloads']],
                         ['load_unobserved', 'ambiguous_load', 'load_unobserved'])
        self.assertEqual(module_lifetimes(events, 1, BASE, 121)['lookup'], 'incomplete')
        self.assertEqual(module_lifetimes(events, 1, BASE, 128)['lookup'], 'ambiguous')

    def test_address_range_is_half_open_and_uses_executable_segments(self):
        events = [load(1, 2, 100, 6), load(1, 3, 100), unload(1, 2, 150), unload(1, 3, 150)]
        report = module_lifetimes(events, 1, BASE + 0x157, 120)
        self.assertEqual([row['module'] for row in report['lifetimes']], [3])
        self.assertEqual(module_lifetimes(events, 1, BASE + 0x158, 120)['lookup'], 'unobserved')

    def test_regressing_clocks_and_new_connections_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'timestamps regress'):
            module_lifetimes([load(1, 2, 100), unload(1, 2, 90)])
        connect = dict(kind='target_connected')
        with self.assertRaisesRegex(ValueError, 'one target connection'):
            module_lifetimes([connect, load(1, 2, 100), connect])
