from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sgx_api import api_stream, draw_pipeline_state
from sgx_capture import inspect_gxp
from sgx_pds import vertex_attributes
from sgx_pds_usage import native_pds_report
from sgx_vertices import vertex_stream_resources


class SgxStaticMetadataTests(unittest.TestCase):
    def test_extra_output_word_retains_mismatch_with_bound_shader(self):
        gxp = bytearray(0xc0)
        struct.pack_into('<4sII', gxp, 0, b'GXP\0', 0, len(gxp))
        struct.pack_into('<i', gxp, 0x2c, 0x94 - 0x2c)
        struct.pack_into('<3I', gxp, 0x94 + 16, 0x1000, 0x20, 3)
        program = dict(gxp_cpu_address='0x81000000',
                       vertex_output_words=inspect_gxp(bytes(gxp))['vertex_output_words'])
        draw = dict(kind='indexed_draw', cpu_address='0x70300000', primitive='triangles',
                    index_bits=16, index_gpu_address='0x70000000', count=3, index_wrap=0,
                    instances=1, pipeline_state=dict(vertex_outputs2=['0x80000001'],
                                                     texcoord_outputs=['0x0000000f']))
        fields = {field['field']: field for field in
                  draw_pipeline_state(dict(draws=[draw], commands=[draw]), 0, vertex_program=program)['state']}
        row = fields['vertex_outputs2']
        self.assertEqual(row['words'], ['0x80000001'])
        self.assertEqual(row['decoded'], dict(texcoord_half_mask=1, unknown_bits=0x80000000,
                                              bound_gxp_cpu_address='0x81000000',
                                              bound_gxp_word='0x00000003', matches_bound_gxp=False))
        coordinates = fields['texcoord_outputs']['decoded']['coordinates']
        self.assertEqual([coordinate['stock_format'] for coordinate in coordinates], ['half4', 'float2'])

    def test_pds_resource_groups_use_order_and_keep_repeated_hardware_slots(self):
        constants = (0x71000000, 1, 8, 8, 0x71001000, 0x400, 8, 0)
        # Both MAD runs reference slot 2. Razor gives each run its own resource.
        instructions = [0x67800470, 0x2f0181a3, 0x67800470, 0x2f0581a3]
        attributes = vertex_attributes(constants, instructions)
        self.assertEqual([(attr['stream'], attr['native_stream']) for attr in attributes], [(2, 0), (2, 1)])
        rows = vertex_stream_resources(dict(vertex_attributes=attributes, index_bounds=[0, 0]), bytes(8))
        self.assertEqual([(row['stream'], row['pds_stream'], row['stride']) for row in rows], [(0, 2, 8), (1, 2, 8)])
        self.assertTrue(all(not row['identity_complete'] for row in rows))

    def test_mask_draw_keeps_explicit_fragment_sets_for_later_inheritance(self):
        binding = dict(kind='pds_state')
        masked = dict(kind='indexed_draw', draw_index=0, pipeline_state=dict(front_isp=['0x06000000']))
        ordinary = dict(kind='indexed_draw', draw_index=1, pipeline_state=dict(front_isp=['0x00000000']))
        scene = dict(index=0, vdm=[dict(commands=[binding, masked, ordinary], draws=[masked, ordinary])])

        def visit(capture, *, program_usage_sink, first_frame_only):
            program_usage_sink(binding, 3, (0x70000000, 16, (0, 0)),
                               (0x50000000, 32, 0, 32, (0, 1)))
            return None, None, None

        versions = [[(0x10000000, 16, (0,)), (0x10000400, 32, (0,))]]
        with (patch('sgx_pds_usage.capture_scenes', return_value=[scene]),
              patch('sgx_pds_usage.memory_feed', side_effect=visit),
              patch('sgx_pds_usage.memory_version_keys', return_value=versions)):
            report = native_pds_report(None)
        self.assertEqual([(r['kind'], r['set_at_draws'], r['used_at_draws']) for r in report['references']],
                         [(3, [0], [1]), (10, [0], [1])])

    def test_standalone_vertex_processing_is_an_explicit_use(self):
        commands = []
        draws = []
        bindings = [dict(kind='pds_state') for _ in range(3)]
        for index in range(3):
            draw = dict(kind='indexed_draw', draw_index=index, pipeline_state=dict(front_isp=['0x00000000']))
            draws.append(draw)
            if index < 2:
                commands.append(bindings[index])
            commands.append(draw)
        commands.append(bindings[-1])
        scene = dict(index=0, vdm=[dict(commands=commands, draws=draws)])

        def visit(capture, *, program_usage_sink, first_frame_only):
            program_usage_sink(bindings[0], 6, (0x70000000, 16, (0, 0)), None)
            for binding in bindings[1:]:
                program_usage_sink(binding, 6, (0x70000100, 16, (0, 1)),
                                   (0x50000000, 32, 0, 32, (0, 2)))
            return None, None, None

        versions = [[(0x10000000, 16, (0,)), (0x10000100, 16, (0,)), (0x10001000, 32, (0,))]]
        with (patch('sgx_pds_usage.capture_scenes', return_value=[scene]),
              patch('sgx_pds_usage.memory_feed', side_effect=visit),
              patch('sgx_pds_usage.memory_version_keys', return_value=versions)):
            report = native_pds_report(None)
        self.assertEqual([(r['kind'], r['resource_id'], r['set_at_draws'], r['used_at_draws'])
                          for r in report['references']],
                         [(6, 0, [0], [0]), (6, 1, [1, 3], [1, 3]), (13, 0, [1, 3], [1, 3])])
        self.assertEqual(report['terminal_positions'], [dict(scene=0, stream=0, draw=3)])

    def test_api_emits_entire_resource_vector_when_one_stream_changes(self):
        def draw(index, instance_address):
            attributes = [
                dict(stream=0, native_stream=0, gpu_address='0x71000000', stride=8, dma_bytes=8,
                     primary_register=0, index_source='vertex', index_bits=16, data_gpu_address='0x71000000',
                     bytes=24, captured=True),
                dict(stream=1, native_stream=1, gpu_address=instance_address, stride=4, dma_bytes=4,
                     primary_register=4, index_source='instance', index_bits=16, data_gpu_address=instance_address,
                     bytes=4, captured=True),
            ]
            return dict(kind='indexed_draw', draw_index=index, cpu_address=f'0x{0x70200000 + index * 8:08x}',
                        words=['0x80000003', '0x71003000'], primitive='triangles', textures=[],
                        index_bits=16, index_gpu_address='0x71003000', count=3, index_wrap=0,
                        instances=1, index_bounds=[0, 2], vertex_attributes=attributes)

        uniforms = Mock()
        uniforms.api_bindings.return_value = []
        info = dict(gpu_address='0x50010000', range_gpu_address='0x50010000')
        commands = [draw(0, '0x71001000'), draw(1, '0x71001000'), draw(2, '0x71002000')]
        with patch('sgx_api.draw_programs', side_effect=lambda *_: iter([('Vertex', info, bytes(8), None, 0)])):
            calls = api_stream(None, uniforms, dict(start_cpu_address='0x70200000', terminated=True,
                                                    commands=commands))['calls']
        self.assertEqual([(call['draw'], call['arguments']['stream']) for call in calls
                          if call['call'] == 'sceGxmSetVertexStream'],
                         [(0, 0), (0, 1), (2, 0), (2, 1)])
