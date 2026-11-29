from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sgx_memory_versions import MemoryRequest, memory_version_keys
from sgx_pds import doutt_words, native_dependent_texture_words, native_secondary_texture_sources


class SgxMemoryVersions(unittest.TestCase):
    def test_partial_gpu_write_splits_equal_payload_and_preserves_untouched_partition(self):
        texture = MemoryRequest(2, 0x1000, 8, memoryview(b'aaaaaaaa'))
        write = MemoryRequest(1, 0x1004, 8, None)
        keys = memory_version_keys([[texture], [write], [texture]])
        self.assertEqual(keys, [[(0x1000, 8, (1, 1))],
                                [(0x1004, 8, (2, 1))],
                                [(0x1000, 8, (1, 2))]])

    def test_stage_canonicalizes_duplicate_requests_and_writes_before_reads(self):
        wide = MemoryRequest(2, 0x1000, 8, memoryview(b'aaaaaaaa'))
        read = MemoryRequest(2, 0x1000, 4, memoryview(b'bbbb'))
        duplicate = MemoryRequest(2, 0x1000, 4, memoryview(b'aaaa'))
        write = MemoryRequest(1, 0x1000, 4, memoryview(b'bbbb'))
        index = MemoryRequest(128, 0x1000, 4, memoryview(b'aaaa'))
        empty = MemoryRequest(2, 0x1004, 0, None)
        keys = memory_version_keys([[wide], [read, duplicate, write, index, empty]])
        self.assertEqual(keys[0], [(0x1000, 8, (1, 1))])
        self.assertEqual(keys[1], [(0x1000, 4, (3,))] * 4 + [None])

    def test_unknown_partitions_keep_native_version_when_bytes_become_available(self):
        missing = MemoryRequest(2, 0x1000, 8, None)
        short = MemoryRequest(2, 0x1000, 8, memoryview(b'cccc'))
        captured = MemoryRequest(2, 0x1000, 8, memoryview(b'aaaaaaaa'))
        lower = MemoryRequest(2, 0x1000, 4, memoryview(b'aaaa'))
        keys = memory_version_keys([[captured], [short, lower], [missing], [captured]])
        self.assertEqual(keys, [[(0x1000, 8, (1, 1))],
                                [(0x1000, 8, (3, 2)), (0x1000, 4, (3,))],
                                [(0x1000, 8, (4, 2))],
                                [(0x1000, 8, (4, 2))]])

    def test_native_doutt_uses_two_constant_banks_in_both_orders(self):
        constants = tuple(range(16))
        output = 0x070c1004
        self.assertEqual(doutt_words(constants, output), (12, 13, 6, 7))
        self.assertEqual(doutt_words(constants, output | 0x800), (6, 7, 12, 13))
        with self.assertRaisesRegex(ValueError, 'uses a live input'):
            doutt_words(constants, output | 0x800000)

    def test_dependent_texture_keeps_instruction_order_and_secondary_overrides(self):
        address = 0x70001000
        constants = (address, (4 << 8) | 3, 0, 0, 99, 5 << 8, 0, 0)
        transfers, writes = native_secondary_texture_sources(constants, (0x07000103, 0x07040106))
        self.assertEqual(transfers, [(address, 0x403)])
        self.assertEqual(writes, [(99, 0x500)])

        class Memory:
            def read_gpu(self, address, size):
                if (address, size) != (0x70001000, 16):
                    raise ValueError('Unexpected secondary attribute range')
                return struct.pack('<4I', 1, 2, 3, 4)

        consumer = (3 << 30) | (2 << 7)
        secondary = (2 << 30) | (2 << 7)
        code = struct.pack('<6I', consumer, 0xE0000000, secondary, 0xE0000000, consumer, 0xE0000000)
        self.assertEqual(list(native_dependent_texture_words(Memory(), code, transfers, writes, primary=True)),
                         [(1, 99, 3, 4), (1, 99, 3, 4)])
        self.assertEqual(list(native_dependent_texture_words(Memory(), code, transfers, writes, primary=False)),
                         [(1, 99, 3, 4)])
