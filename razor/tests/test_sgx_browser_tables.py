from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sgx_pds import describe_texture
from sgx_api import native_vertex_stream_report
from sgx_capture import Memory
from sgx_memory_feed import memory_feed
from sgx_memory_versions import MemoryRequest
from sgx_program_usage import native_program_report
from sgx_resources import resolve_native_index_lists
from sgx_texture_usage import native_texture_reference_report
from sgx_tables import (sdk_color_surface_rows, sdk_depth_surface_rows, sdk_texture_resource_rows, texture_rows,
                        write_sdk_texture_browser_csv)
from sgx_texture_storage import sdk_texture_storage


class SgxBrowserTables(unittest.TestCase):
    def test_stock_texture_browser_csv_matches_localized_dialect_and_resource_order(self):
        pvrtc = (0x83e60290, 0x01030003, 0x71108000, 0xc0000000)
        cube = (0x03e80290, 0x4c040004, 0x7110b000, 0x80000000)
        requests = [MemoryRequest(2, 0x8000, 56, memoryview(bytes(56))),
                    MemoryRequest(2, 0xb000, 11604, memoryview(bytes(11604)))]
        occurrences = [(0, pvrtc, (0, 0), None), (0, cube, (0, 1), None), (0, pvrtc, (0, 0), None)]
        cases = (
            ('en', b'Name,Width,Height,Stride,Mips,Byte Size,\r\nTexture 0,8,8,4,4,56,\r\n'
                   b'Texture 1,16,16,64,5,11604,\r\n'),
            ('ja', '名前,幅,高さ,ストライド,ミップ,バイト サイズ,\r\nテクスチャ 0,8,8,4,4,56,\r\n'
                   'テクスチャ 1,16,16,64,5,11604,\r\n'.encode('cp932')),
        )
        with TemporaryDirectory() as temp:
            for language, expected in cases:
                with self.subTest(language=language):
                    output = Path(temp) / f'{language}.csv'
                    write_sdk_texture_browser_csv(output, 1, [requests], occurrences, language)
                    self.assertEqual(output.read_bytes(), expected)

    def test_texture_csv_reports_native_mip_extent_only_when_requested(self):
        words = (0x83E60290, 0x01030003, 0x7070A000, 0xC0000000)
        row = describe_texture(words)
        row.update(captured=False, memory_error='Texture data missing')
        scene = dict(frame=0, index=1, vdm=[dict(textures=[row])])
        plain, = texture_rows([scene])
        stock, = texture_rows([scene], sdk_views=True)
        self.assertEqual(plain['bytes'], 32)
        self.assertNotIn('sdk_texel_bytes', plain)
        self.assertEqual(stock['sdk_texel_bytes'], 56)
        self.assertEqual(stock['details'], plain['details'])
        self.assertIn('Texture data missing', stock['details'])
        self.assertNotIn('sdk_palette_bytes', stock)

    def test_texture_storage_uses_stock_cube_planar_linear_and_palette_extents(self):
        cases = (
            ((0x0016098A, 0x40050007, 0x70008000, 0x88180100), 47495, None),
            ((0x8002078A, 0x71040000, 0x70008000, 0x88180100), 560, None),
            ((0x0003E000, 0xCC002001, 0x70008002, 0x88180100), 72, None),
            ((0x801E0000, 0x14020002, 0x70008000, 0x88180100), 8, (0x06004000, 64)),
            ((0x801E0000, 0x15020002, 0x70008000, 0x88180100), 16, (0x06004000, 1024)),
        )
        for words, extent, palette in cases:
            with self.subTest(words=words):
                self.assertEqual(sdk_texture_storage(words), ((0x70008000, extent), palette))

    def test_texture_ids_split_equal_descriptors_after_intervening_gpu_write(self):
        descriptor = (0x83e60290, 0x01030003, 0x7070a000, 0xc0000000)
        texels = MemoryRequest(2, 0x8000, 56, memoryview(bytes(56)))
        write = MemoryRequest(1, 0x8010, 4, None)
        occurrences = [(0, descriptor, (0, 0), None), (2, descriptor, (2, 0), None),
                       (3, descriptor, (3, 0), None)]
        rows = list(sdk_texture_resource_rows(42, [[texels], [write], [texels], [texels]], occurrences))
        self.assertEqual([(row['resource_id'], row['first_scene'], row['occurrences']) for row in rows],
                         [(0, 0, 1), (1, 2, 2)])
        self.assertEqual([row['texel_versions'] for row in rows], ['[1,1,1]', '[1,2,1]'])

    def test_sdk_texture_csv_refuses_a_scene_without_a_native_stream(self):
        def section(kind, *words):
            return struct.pack(f'<{2 + len(words)}I', 0x801a2b00 | kind, 8 + 4 * len(words), *words)

        capture = b''.join((section(0, 2), section(1, 0, 0), section(0x19), section(0x0e, 0), section(7)))
        with TemporaryDirectory() as temp:
            source, table = Path(temp) / 'missing-stream.sgx', Path(temp) / 'texture.csv'
            source.write_bytes(capture)
            cli = Path(__file__).resolve().parents[1] / 'sgx_capture.py'
            command = [sys.executable, '-B', str(cli), str(source), '--texture-csv', str(table)]
            strict = subprocess.run([*command, '--texture-csv-sdk-resources'], capture_output=True, text=True)
            self.assertNotEqual(strict.returncode, 0)
            self.assertIn('complete SGX scene', strict.stderr)
            self.assertFalse(table.exists())
            subprocess.run(command, check=True, capture_output=True)
            self.assertIn('frame,scene,stream,texture', table.read_text())

    def test_sdk_texture_frame_selection_stops_at_first_different_stream_frame(self):
        class Capture:
            document = {'scenes': [
                dict(index=index, frame=frame, streams=[dict(frame=frame)],
                     memory_complete=True, memory_failures=[], vdm=[dict(terminated=True, commands=[])])
                for index, frame in enumerate((136, 136, 399, 136))
            ]}

        capture = Capture()
        with self.assertRaisesRegex(ValueError, 'single captured SGX frame'):
            memory_feed(capture)
        with patch('sgx_memory_feed.SceneMemoryFeed') as feed:
            feed.return_value.requests = []
            feed.return_value.textures = []
            feed.return_value.bindings = {}
            memory_feed(capture, first_frame_only=True)
        self.assertEqual([call.args[1]['index'] for call in feed.call_args_list], [0, 1])
        self.assertEqual(len(capture.document['scenes']), 4)

    def test_native_vertex_stream_ids_use_the_saved_location_and_keep_both_reference_maps(self):
        base = '0x70100000'
        mapping = dict(gpu_start=base, cpu_start=base, bytes=32)
        region = dict(cpu_start=base, cpu_end_exclusive='0x70100020')
        first = Memory(bytes(64), dict(mappings=[mapping], memory=[dict(region, data_offset=0)], memory_failures=[]))
        second = Memory(bytes(64), dict(mappings=[mapping], memory=[dict(region, data_offset=32)], memory_failures=[]))
        attr = dict(fetched_gpu_address=base, fetched_bytes=12, offset_bytes=0, format_code=9,
                    components=1, primary_register=0, dma_bytes=4)
        stream = dict(stream=0, identity_complete=True, gpu_address=base, stride=4, index_bits=16,
                      index_source='vertex', first_element=0, last_element=2, attributes=[attr])

        def feed(capture, *, vertex_stream_sink, first_frame_only=False):
            self.assertFalse(first_frame_only)
            vertex_stream_sink(first, 0, 0, [stream])
            vertex_stream_sink(first, 0, 1, [stream])
            vertex_stream_sink(second, 1, 0, [stream])

        with patch('sgx_memory_feed.memory_feed', side_effect=feed):
            draws, references = native_vertex_stream_report(None)
        self.assertEqual([draws[s][d][0]['resource_id'] for s, d in ((0, 0), (0, 1), (1, 0))], [0, 0, 1])
        self.assertEqual(references, [
            dict(scene=0, stream=0, resource_id=0, set_at_draws=[0, 1], used_at_draws=[0, 1]),
            dict(scene=1, stream=0, resource_id=1, set_at_draws=[0], used_at_draws=[0]),
        ])

    def test_native_program_reference_uses_effective_fragment_state(self):
        class Capture:
            document = {'scenes': [{'index': 0, 'vdm': [{'commands': [
                {'kind': 'pds_state', 'mte_update': {'front_isp': ['0x00200000']}},
                {'kind': 'pds_state', 'mte_update': {'front_isp': ['0x00000000']}},
                {'kind': 'indexed_draw', 'draw_index': 0},
                {'kind': 'indexed_draw', 'draw_index': 1},
                {'kind': 'pds_state', 'mte_update': {'front_isp': ['0x06000000']}},
                {'kind': 'indexed_draw', 'draw_index': 2},
            ]}]}]}

        view = MemoryRequest(8, 0x8000, 8, memoryview(bytes(8)))
        vertex = ((0x7000, 8, 0, 8, (0, 0)), (0x7100, 8, 0, 8, (0, 0)))
        disabled = ((0x7200, 8, 0, 8, (0, 0)), vertex[1])
        active = ((0x7300, 8, 0, 8, (0, 0)), vertex[1])

        def feed(capture, *, fragment_program_sink, first_frame_only=False):
            self.assertFalse(first_frame_only)
            commands = capture.document['scenes'][0]['vdm'][0]['commands']
            fragment_program_sink(commands[0], disabled)
            fragment_program_sink(commands[1], active)
            fragment_program_sink(commands[4], disabled)
            return [[view]], [], {(0, draw, 'vertex'): vertex for draw in range(3)}

        with patch('sgx_program_usage.memory_feed', side_effect=feed):
            report = native_program_report(Capture())
        self.assertEqual(report['fragment_commands'], {(0, 0): 0, (0, 1): 1})
        self.assertEqual(report['draws'], {
            (0, 0): {'vertex': 0, 'fragment': 1},
            (0, 1): {'vertex': 0, 'fragment': 1},
            (0, 2): {'vertex': 0, 'fragment': None},
        })
        self.assertEqual([(ref['kind'], ref['resource_id'], ref['set_at_draws'], ref['used_at_draws'])
                          for ref in report['references']], [(19, 0, [0], [0, 1, 2]), (18, 1, [0], [0, 1])])

    def test_index_buffer_resources_include_width_and_memory_version_in_identity(self):
        versions = [[(0x8000, 12, (1,))], [(0x8000, 12, (2,))]]
        index_lists = {
            'a': (0x7000, 6, 16, (0, 0)),
            'b': (0x7000, 6, 16, (0, 0)),
            'c': (0x7000, 3, 32, (0, 0)),
            'd': (0x7000, 6, 16, (1, 0)),
            'missing': (0x7000, 0, 16, None),
        }
        keys, rows = resolve_native_index_lists(versions, index_lists)
        self.assertEqual(keys, dict(a=0, b=0, c=1, d=2))
        self.assertEqual([(row['index_bits'], row['memory_version']['versions']) for row in rows],
                         [(16, (1,)), (32, (1,)), (16, (2,))])

    def test_native_texture_map_retains_binding_through_mask_and_tracks_palette_versions(self):
        def fragment_state(isp):
            return dict(kind='pds_state', mte_update=dict(front_isp=[hex(isp)]))

        def draw(index):
            return dict(kind='indexed_draw', draw_index=index)

        bind = fragment_state(0)
        mask = fragment_state(0x06000000)
        disabled = fragment_state(0x00200000)
        enable = fragment_state(0)
        next_scene = fragment_state(0)

        class Capture:
            document = {'scenes': [
                dict(index=0, frame=0, vdm=[dict(commands=[
                    bind, draw(0), mask, draw(1), disabled, draw(2), enable, draw(3)])]),
                dict(index=1, frame=0, vdm=[dict(commands=[next_scene, draw(0)])]),
            ]}

        same_descriptor = (0x801e0000, 0x14020002, 0x70100000, 0x00110000)
        first, second = (0, same_descriptor, (0, 0), (0, 1)), (1, same_descriptor, (1, 1), (1, 2))
        texels = MemoryRequest(2, 0x70100000, 8, memoryview(bytes(8)))
        palette = MemoryRequest(2, 0x04400000, 64, memoryview(bytes(64)))
        writer = MemoryRequest(1, 0x04400000, 64, None)

        def feed(capture, *, texture_binding_sink, first_frame_only=False):
            self.assertFalse(first_frame_only)
            texture_binding_sink(bind, 'fragment', [first])
            texture_binding_sink(mask, 'fragment', [first])
            texture_binding_sink(next_scene, 'fragment', [second])
            return [[texels, palette], [writer, texels, palette]], [first, first, second], {}

        with patch('sgx_texture_usage.memory_feed', side_effect=feed):
            report = native_texture_reference_report(Capture())
        self.assertEqual(report['draws'], {
            (0, 0): {'set_at_draw': [0], 'used_at_draw': [0]},
            (0, 1): {'set_at_draw': [0], 'used_at_draw': []},
            (0, 2): {'set_at_draw': [], 'used_at_draw': []},
            (0, 3): {'set_at_draw': [], 'used_at_draw': [0]},
            (1, 0): {'set_at_draw': [1], 'used_at_draw': [1]},
        })

    def test_ungrouped_texture_binding_applies_to_one_draw_or_the_terminal_slot(self):
        setter = dict(kind='pds_state', mte_update={'front_isp': ['0x06000000']})
        terminal = dict(kind='pds_state')
        draws = [dict(kind='indexed_draw', draw_index=index) for index in range(2)]
        scene = dict(index=0, frame=0, vdm=[dict(commands=[setter, *draws, terminal], draws=draws)])

        def feed(capture, *, texture_binding_sink, first_frame_only):
            texture_binding_sink(setter, 'other', ['resource'])
            texture_binding_sink(terminal, 'other', ['resource'])
            return [], [], {}

        with (patch('sgx_texture_usage.memory_feed', side_effect=feed),
              patch('sgx_texture_usage.capture_scenes', return_value=[scene]),
              patch('sgx_texture_usage.native_texture_catalog', return_value=([], {'resource': 3}))):
            report = native_texture_reference_report(None)
        self.assertEqual(report['references'], [dict(scene=0, stream=0, kind=14, resource_id=3,
                                                     set_at_draws=[0, 2], used_at_draws=[0, 2])])
        self.assertEqual(report['draws'][0, 1], dict(set_at_draw=[], used_at_draw=[]))

    def test_color_resources_use_the_first_explicit_binding_and_keep_instance_order(self):
        raw = ['0x04000000', '0x70001000', '0x00000003', '0x00000000', '0x00000000', '0x00010007']
        legacy = dict(kind='color_surface', offset=8, raw_words=raw)
        explicit = dict(kind='color_surface_binding', offset=12, raw_words=['0x00000004', *raw])
        other = dict(explicit, offset=16, raw_words=['0x00000005', *raw])
        scenes = [
            dict(frame=1, index=0, resources=[legacy, explicit, other]),
            dict(frame=1, index=1, resources=[other]),
            dict(frame=1, index=2, resources=[explicit]),
            dict(frame=2, index=3, resources=[legacy]),
        ]
        rows = list(sdk_color_surface_rows(scenes))
        self.assertEqual([(r['frame'], r['scene'], r['resource_id'], r['instance_id'], r['offset']) for r in rows],
                         [(1, 0, 0, 0, 12), (1, 2, 0, 1, 12), (1, 1, 1, 0, 16), (2, 3, 0, 0, 8)])
        self.assertEqual((rows[0]['width'], rows[0]['height'], rows[0]['stride_bytes'], rows[0]['bytes']),
                         (8, 17, 32, 1024))
        self.assertTrue(rows[-1]['descriptor_words'].startswith('0x00000000 '))

    def test_aspects_keep_scope_pairing_and_distinguish_view_and_backing_bytes(self):
        aux = dict(kind='aux_surface_raw', offset=8, raw_words=[
            '0x001ee02c', '0x00000060', '0x00000035', '0x00020001',
            '0x70f30000', '0x70ab8000', '0x70f30000', '0x70ab8000',
        ])
        scene = dict(frame=1, index=9, resources=[dict(kind='surface_state_raw'), aux])
        missing = dict(frame=1, index=8, resources=[aux])
        rows = list(sdk_depth_surface_rows([missing, scene]))
        self.assertEqual([(r['aspect'], r['instance_id'], r['role']) for r in rows],
                         [(aspect, ordinal, role) for aspect in ('depth', 'stencil', 'mask')
                          for ordinal, role in enumerate(('store', 'load'))])
        self.assertEqual([(r['stride_bytes'], r['bytes'], r['view_bytes']) for r in rows[::2]],
                         [(768, 98304, 81408), (192, 24576, 20352), (192, 98304, 81408)])
        self.assertTrue(all(r['paired'] and r['scene'] == 9 and r['resource_id'] == 0 for r in rows))
