from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sgx_memory_feed import END_SCENE_PDS
from sgx_vdm_view import command_fields


class VdmFieldTests(unittest.TestCase):
    def test_index_list_places_resource_cells_before_scalar_tail(self):
        draw = dict(kind='indexed_draw', primitive='triangles', count=3, index_bits=16,
                    index_wrap=0, output_register_words=4, slots=[0, 1, 2, 3, 4, 5],
                    words=['0x81c00003', '0x70a80000', '0x70000000',
                           '0x00000000', '0x7708792d', '0x03800302'])
        fields = command_fields(draw, None, 0, [{'resource_id': 2}], None, None, resources_known=True)
        self.assertEqual(fields[3:5], [{'resource_type': 17, 'resource_index': 0},
                                       {'resource_type': 16, 'resource_index': 2}])
        self.assertEqual(fields[-2:], [
            {'text': 'Input Vertex Size = 16 Bytes', 'comment': '// PA Register Count, 16-Byte Aligned'},
            {'text': 'Output Vertex Size = 16 Bytes', 'comment': '// 16-Byte Aligned'},
        ])

    def test_terminal_state_retains_stock_child_without_inventing_fragment_program(self):
        command = dict(kind='pds_state', words=['0x670879ff', '0x1a022201'], mte_emit=True,
                       pds_gpu_address='0x70879ff0', data_bytes=48,
                       mte_error='Unresolved MTE PDS program')
        with patch('sgx_vdm_view.read_program', return_value=([], END_SCENE_PDS)):
            fields = command_fields(command, None, None, None, None, None, resources_known=True)
        self.assertEqual(fields[-1], {'text': 'State Block', 'children': [{'text': 'State Block'}]})

        with patch('sgx_vdm_view.read_program', return_value=([], [])):
            fields = command_fields(command, None, None, None, None, None, resources_known=True)
        self.assertEqual(fields[-1], {'field': 'state_block', 'unresolved': True})
