"""Native PA wire layouts and loss-boundary regression tests."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pa import PacketDecoder


def block(sequence, entries):
    entries = list(entries) + [(0, bytes(16))] * (7 - len(entries))
    return struct.pack('<8H', sequence, *(tag for tag, _ in entries)) + b''.join(
        payload for _, payload in entries)


def counted(ticks, values):
    first = struct.pack('<IH5H', ticks & 0xffffffff, ticks >> 32, *values[:5])
    rest = list(values[5:])
    result = [(0x6100, first)]
    for index in range(0, len(rest), 8):
        part = rest[index:index + 8]
        result.append((0x6101 + index // 8, struct.pack('<8H', *(part + [0] * (8 - len(part))))))
    return result


class PacketTests(unittest.TestCase):
    def test_all_selected_counters_and_asymmetric_cores(self):
        decoder = PacketDecoder([1, 3, 0, 0x80000000], [1, 0, 3, 0])
        result = list(decoder.feed(block(5, counted(0x123456789abc, list(range(7))))))
        self.assertEqual(len(result), 1)
        sample = result[0]
        self.assertEqual(sample['ticks'], 0x123456789abc)
        self.assertEqual([(*key, value) for key, value in zip(decoder.layout, sample['values'])],
                         [(0, 0, 0, 0), (0, 1, 0, 1), (1, 0, 0, 2),
                          (1, 0, 1, 3), (2, 1, 0, 4), (2, 1, 1, 5), (3, 0, 31, 6)])

    def test_bookmark_preserves_timestamp_and_identity(self):
        payload = bytearray(16)
        payload[:6] = (0x123456789abc).to_bytes(6, 'little')
        payload[10:12] = bytes((0x25, 0x12))
        struct.pack_into('<I', payload, 12, 0xdeadbeef)
        event, = PacketDecoder([0] * 4, [0] * 4).feed(block(1, [(0x7f00, payload)]))
        self.assertEqual((event['ticks'], event['master'], event['fifo'], event['channel'], event['value']),
                         (0x123456789abc, 0x25, 1, 2, 0xdeadbeef))

    def test_packet_crosses_reads_and_sequence_wrap(self):
        packets = counted(123, list(range(16)))
        decoder = PacketDecoder([15] * 4, [0] * 4)
        self.assertEqual(list(decoder.feed(block(65535, packets[:1]))), [])
        sample, = decoder.feed(block(0, packets[1:]))
        self.assertEqual(sample['values'], list(range(16)))

    def test_loss_does_not_join_counter_fragments(self):
        packets = counted(123, list(range(16)))
        decoder = PacketDecoder([15] * 4, [0] * 4)
        list(decoder.feed(block(1, packets[:1])))
        records = list(decoder.feed(block(3, packets[1:])))
        self.assertFalse(any(r['kind'] == 'counter_sample' for r in records))
        self.assertEqual(records[0]['reason'], 'block_sequence')
        self.assertEqual(records[0]['missing_blocks'], 1)

    def test_overflow_and_segment_changes_invalidate_state(self):
        packets = counted(123, list(range(16)))
        for second, segment, reason in [(block(2, [(0xe100, bytes(16))]), 0, 'packet_overflow'),
                                        (block(2, packets[1:]), 1, 'segment_change')]:
            decoder = PacketDecoder([15] * 4, [0] * 4)
            list(decoder.feed(block(1, packets[:1])))
            records = list(decoder.feed(second, segment))
            self.assertEqual(records[0]['reason'], reason)
            self.assertFalse(any(r['kind'] == 'counter_sample' for r in records))

    def test_gpu_sampled_wire_layout(self):
        ticks = 0x987654321abc
        packets = [(0x6000, ticks.to_bytes(6, 'little') + bytes(2) + struct.pack('<2I', 1, 2)),
                   (0x6001, struct.pack('<4I', 3, 4, 5, 6)),
                   (0x6002, struct.pack('<4I', 7, 8, 0, 0))]
        sample, = PacketDecoder([0] * 4, [0] * 4).feed(block(1, packets))
        self.assertEqual(sample['ticks'], ticks)
        self.assertEqual(sample['words'], list(range(1, 9)))

    def test_truncated_capture_is_reported(self):
        decoder = PacketDecoder([15] * 4, [0] * 4)
        list(decoder.feed(block(1, counted(123, list(range(16)))[:1])))
        self.assertEqual(decoder.finish()[0]['reason'], 'capture_end')
        with self.assertRaisesRegex(ValueError, '128-byte'):
            list(decoder.feed(bytes(127)))


if __name__ == '__main__':
    unittest.main()
