import struct
import sys
from pathlib import Path
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gpu_timeline import event_range_statistics, timeline_rows
from metrics import CATALOG
from sdk_pmon_sort import sort_pmon_rows
from sgx_api import sdk_vertex_stream_rows
from sgx_capture import decode_section, inspect_gxp
from shader_perf import CapturedShaders


class NativeRankTests(unittest.TestCase):
    def test_stock_partition_order_differs_from_a_stable_sort(self):
        rows = list(range(33))
        sort_pmon_rows(rows, lambda row: -(row % 2))
        self.assertEqual(rows, [15, 1, 9, 3, 13, 5, 11, 7, 17, 19, 21, 23, 25, 27, 29, 31,
                                16, 0, 18, 2, 20, 4, 22, 6, 24, 8, 26, 10, 28, 12, 30, 14, 32])


class ShaderSpillTests(unittest.TestCase):
    def test_native_program_metadata_and_bound_program_spill_counts(self):
        def metadata(address, spill_words):
            words = [0] * 32
            words[0] = address
            words[14] = spill_words
            return decode_section(0, 0x801a2b0f, struct.pack('<32I', *words))

        primary, secondary = metadata(0x81000000, 7), metadata(0x81001000, 3)
        self.assertEqual(primary['spill_bytes'], 28)
        self.assertEqual(secondary['spill_bytes'], 12)

        shaders = CapturedShaders.__new__(CapturedShaders)
        shaders.metadata = {0x81000000: primary, 0x81001000: secondary}
        shaders.source_programs = {}
        shaders.presentation = {}
        shaders.model = Mock()
        shaders.model.captured.return_value = {}
        shaders.program = Mock(side_effect=lambda launch: (
            dict(gpu_address='0x34000020', range_gpu_address='0x34000020',
                 entry_page_offset='0x20', spill_bytes=(28, 12)[launch]),
            bytes(8), ((0x81000000, 0x81001000)[launch], None)))

        self.assertEqual(shaders.metrics('vertex', 0, 1)['spill_bytes'], 40)
        self.assertEqual(shaders.metrics('vertex', 0, None)['spill_bytes'], 28)

    def test_shape_of_program_execution_mode_in_gxp_and_shader_metadata(self):
        gxp = bytearray(0x94)
        struct.pack_into('<4sII', gxp, 0, b'GXP\0', 0, len(gxp))
        metadata = bytearray(0x80)
        for mode, flag in ((True, 0), (False, 2)):
            struct.pack_into('<I', gxp, 0x14, flag)
            struct.pack_into('<I', metadata, 4 * 28, flag)
            self.assertEqual(inspect_gxp(bytes(gxp))['parallel_mode'], mode)
            self.assertEqual(decode_section(0, 0x801a2b0f, metadata)['parallel_mode'], mode)


class TimelineExportTests(unittest.TestCase):
    def test_event_range_statistics_count_all_core_activity_once(self):
        spans = [(100, 150), (130, 160)]
        self.assertEqual(event_range_statistics(spans, (105, 165), 1_000_000),
                         ('100.000%', '60.000us', '0.000ns'))
        self.assertEqual(event_range_statistics(spans, (105, 165), 1_000_000, combined=True),
                         ('91.667%', '55.000us', '5.000us'))

    def test_core_filter_preserves_all_core_overview_jobs(self):
        ordinal = next(i for i, metric in enumerate(CATALOG['metrics'])
                       if metric.get('event_type') == 'draw')
        sample = dict(ticks=110, epoch=0, sampled=False, cores=[])
        job = dict(epoch=0, stage='TA', core=1, scene=7, start_ticks=100, end_ticks=115)
        events = [dict(epoch=0, kind='draw', metric=ordinal, core=core, value=core + 1,
                       start_ticks=100, end_ticks=115) for core in (0, 1)]
        capture = dict(pa_jobs=[job], gpu_instrumentation=dict(metric_samples=[sample], events=events))
        detail = list(timeline_rows(capture, event_cores=(0,)))
        overview = list(timeline_rows(capture, combine_jobs=True, event_cores=(0,)))
        self.assertEqual([row[0] for row in detail], ['Events', 'Draw', 'Counted metrics'])
        self.assertEqual(overview[1], ['Job Active', 'TA', 'all', 7])
        self.assertEqual(overview[2:], detail[1:])

    def test_elapsed_axis_and_native_draw_values_in_selected_range(self):
        ordinal = next(i for i, metric in enumerate(CATALOG['metrics'])
                       if metric.get('event_type') == 'draw')
        samples = [dict(ticks=tick, epoch=0, sampled=False, cores=[])
                   for tick in (100, 110, 120, 130)]
        jobs = [dict(epoch=0, stage=stage, core=0, scene=7, start_ticks=101, end_ticks=121)
                for stage in ('3D', 'TA', 'firmware')]
        draw = dict(epoch=0, kind='draw', metric=ordinal, core=1, draw=6, value=10,
                    start_ticks=105, end_ticks=120)
        capture = dict(pa_config=dict(pa_hz=1_000_000), pa_jobs=jobs,
                       pa_bookmarks=[dict(ticks=90)],
                       gpu_instrumentation=dict(metric_samples=samples, events=[draw]))

        rows = list(timeline_rows(capture, (100, 125), seconds=True))
        self.assertEqual(rows[0], ['Events', 'PA epoch 0', 'Seconds from capture start',
                                   '2e-05', '3e-05', '4e-05'])
        self.assertEqual([row[1] for row in rows[1:4]], ['TA', '3D', 'firmware'])
        self.assertEqual(rows[4], ['Draw', CATALOG['metrics'][ordinal]['caption'], 1, 10, 10, '-'])
        self.assertEqual(rows[-1][3:], rows[0][3:])
        self.assertEqual(next(timeline_rows(capture))[2:], ['PA tick', 100, 110, 120, 130])


class NativeVertexTableTests(unittest.TestCase):
    def test_wide_vertex_table_uses_the_stock_signed_float_clamp(self):
        attributes = [dict(stream=0, format='s8', first_element=4, last_element=5, index_source='vertex',
                           available=True, stride=1, components=1, values=[[-128], [3]])]
        report = dict(scenes=[dict(streams=[dict(calls=[dict(draw=1, vertex_elements=attributes)])])])
        def table(mode):
            return list(sdk_vertex_stream_rows(report, 0, 0, 1, 0, mode))
        self.assertEqual(table('normalized'), [['Row', 'Attribute0.x'], [4, '-1.000000'], [5, '3.000000']])
        self.assertEqual(table('standard')[1:], [[4, '-128'], [5, '3']])
        self.assertEqual(table('hex')[1:], [[4, '0xbf800000'], [5, '0x40400000']])
