import struct
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cpu_title_buffers import activity_utilization, decode_activity, decode_marker, marker_intervals


class CpuTitleBufferTests(unittest.TestCase):
    def test_marker_packet_kinds_and_full_width_pa_timestamp(self):
        tid, timestamp = 0x40010231, 0x10000002E
        raw = b''.join(struct.pack('<4IQ', header, tid, depth, color, timestamp + i)
                       for i, (header, depth, color) in enumerate((
                           (0x10000, 0, 0), (0x20000, 2, 0x800000ff), (0x30000, 2, 0),
                           (0x990000, 0, 0))))
        rows = list(decode_marker(raw))
        self.assertEqual([r['kind'] for r in rows], ['sync', 'push', 'pop', 'unknown'])
        self.assertEqual(rows[1], dict(kind='push', header=0x20000, thread_id=tid, stack_level=2,
                                       color=0x800000ff, timestamp=timestamp + 1))

    def test_activity_packet_field_order_and_distinct_frame_cpu_pairs(self):
        packets = [(0x100000021, 30, 20, 100, 2), (0, 0, 12, 101, 2), (0, 0, 41, 100, 1)]
        expected = [dict(zip(('system', 'idle', 'user', 'frame_index', 'cpu_id'), values))
                    for values in packets]
        self.assertEqual(list(decode_activity(b''.join(struct.pack('<5Q', *row) for row in packets))), expected)
        self.assertEqual(list(decode_activity(b'')), [])

    def test_visible_marker_depth_gaps_and_truncated_scopes(self):
        raw = b''.join(struct.pack('<4IQ', header, tid, depth, color, tick)
                       for header, tid, depth, color, tick in (
                           (0x20000, 1, 0, 0xff, 10), (0x20000, 1, 2, 0xf0, 12),
                           (0x30000, 2, 2, 0, 13), (0x30000, 1, 2, 0, 14),
                           (0x30000, 1, 0, 0, 17), (0x20000, 1, 0, 0xc0, 21)))
        report = marker_intervals(decode_marker(raw))
        self.assertEqual([(row['stack_level'], row['start_ticks'], row['duration_ticks']) for row in
                          report['intervals']], [(0, 10, 7), (2, 12, 2)])
        self.assertEqual((report['unmatched_pushes'], report['unmatched_pops']), (1, 1))

    def test_stock_utilization_accumulates_across_groups_within_each_buffer(self):
        raw = b''.join(struct.pack('<5Q', *row) for row in (
            (0, 1, 3, 44, 0), (4, 0, 0, 44, 1), (0, 0, 8, 45, 0), (0, 0, 0, 45, 1)))
        first, second = activity_utilization(decode_activity(raw))
        self.assertEqual(first['cores'][0], dict(cpu_id=0, user=.75, system=0, idle=.25))
        self.assertEqual(first['total_since_batch_start'], dict(user=.375, system=.5, idle=.125))
        self.assertEqual(second['cores'][1], dict(cpu_id=1, user=None, system=None, idle=None))
        self.assertEqual(second['total_since_batch_start'], dict(user=.6875, system=.25, idle=.0625))

    def test_partial_native_packet_is_rejected(self):
        for decode, size in ((decode_marker, 24), (decode_activity, 40)):
            with self.subTest(stride=size), self.assertRaisesRegex(ValueError, f'{size}-byte'):
                list(decode(bytes(size + 1)))
