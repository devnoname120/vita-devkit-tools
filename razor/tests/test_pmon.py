from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from draw_windows import add_sdk_draw_associations
from gpu_cpu import cpu_events
from gpu_rzr import assemble, cg_inputs, edit_archive, replay_list, snapshot_archive, standalone_trace
from gpu_timeline import timeline_rows
from pmon import capture_overview, read_pmon
from heatmap import USSE_INPUTS, export_heatmaps, tile_heatmaps
from rzlv import (associate_snapshot_frame, counter_rows, export_trace, gpu_draw_overview, gpu_frame_overview, gpu_scene_overview,
                  main, number_replay_draws, read_live, summarize)
from shader_perf import gpu_shader_overview, native_shader_indices
from sgx_memory_versions import MemoryRequest
from sgx_memory_feed import memory_feed
from sdk_kicks import combined_job_windows, counted_job_windows, sdk_kick_report
from sdk_pmon_sort import sort_pmon_scene_draws
from rzr import (BLOCK_SIZE, CG_ASSOCIATIONS_V1, CG_ASSOCIATIONS_V2, CG_DEBUG_DATA, CG_DESCRIPTOR_V1,
                 CG_DESCRIPTOR_V2, CG_FILENAME, FILETIME_EPOCH, GPU, GPU_FRAGMENT_SELECTION, GPU_FRAME,
                 GPU_SHADER_SELECTION, GPU_TRACE_DATA, GPU_VERTEX_SELECTION, SGX, DataStore,
                 Document, chunk, document_header, extract_cg_sources)
from test_gpu_trace import activity, counted, native_context, sampled
from test_metrics import sampled_packet, setup_group
from test_pa import block


def tag(kind, payload=b''):
    return struct.pack('<II', 0x801c2b00 | kind, 8 + len(payload)) + payload


def native_trace(config, entries, *, version=0x10003, wrapped=False):
    packets = b''.join(block(i, entries[at:at + 7])
                       for i, at in enumerate(range(0, len(entries), 7)))
    clocks = struct.pack('<4sIII', b'QMON', 16, 0x03600000, 333_000_000)
    capacity = len(packets) if wrapped else 1 << 20
    base = 0x40000000
    header = struct.pack('<4s11I2H', b'PMON', 224, capacity, version, 8 if wrapped else 0,
                         base + (128 if wrapped else len(packets)), 1, 1, base,
                         capacity, 0, 3, config['period'], config['period'])
    header += struct.pack('<8I', *config['selects_a'], *config['selects_b']) + bytes(32)
    selectors = [g | b << 8 for g, b in zip(config['hw_groups'], config['hw_bits'])]
    for i in range(0, 8, 2):
        header += struct.pack('<I', selectors[i] | selectors[i + 1] << 16) * 4
    header += bytes(44)
    footer = b''
    if version == 0x10003:
        footer = (tag(0) + tag(3, struct.pack('<8I', 333_000_000, 0, 0, 0, 333_000_000, 0, 0, 0))
                  + tag(1))
    return header + clocks + packets + footer


class PmonTest(unittest.TestCase):
    def test_native_cpu_bookmarks_pair_payloads_and_keep_loss_epochs_separate(self):
        words = [
            (0, 0, 8, 0x1001abcd), (1, 0, 8, 0x1d03abcd), (2, 0, 8, 0x1e07abcd),
            (3, 0, 8, 0x1103abcd), (4, 1, 3, 0x11000040), (5, 1, 3, 0x10800000),
            (6, 1, 3, 0x11000040), (7, 1, 3, 0x12020002), (8, 1, 3, 0x11000041),
            (9, 1, 3, 0x13020002), (10, 0, 8, 0x1b01abcd), (11, 0, 8, 0x1b01abcd),
            (12, 0, 8, 0x1c01abcd), (13, 0, 8, 0x1c01abcd), (14, 0, 8, 0x1301abcd),
            (15, 0, 8, 0x1401abcd), (16, 0, 8, 0x1b01abcd),
        ]
        bookmarks = [dict(ticks=tick, fifo=fifo, channel=channel, value=value, epoch=int(tick >= 15))
                     for tick, fifo, channel, value in reversed(words)]
        jobs = [dict(index=0, start_ticks=1)]
        scenes = [dict(id=4, pid=9, epoch=0, frame=0x1abcd, ordinal=3, job_indices=[0]),
                  dict(id=5, pid=8, epoch=0, frame=0x1abcd, ordinal=3, job_indices=[0])]
        capture = dict(pa_bookmarks=bookmarks, pmon=dict(target_info=dict(pid=9)), pa_jobs=jobs,
                       pa_config=dict(pa_mhz=333), gpu_instrumentation=dict(scenes=scenes))
        report = cpu_events(capture, 9)
        scene, kick, vsync, flip, repeated, wait, next_vsync = report['events']
        self.assertEqual((scene['frame'], scene['scene'], scene['gpu_scene_groups']), (0x1abcd, 3, [4]))
        self.assertEqual((kick['scene'], kick['frame_low16'], kick['end_payload_high8']), (3, 0xabcd, 7))
        self.assertEqual((vsync['pid'], vsync['vcount']), (None, 0x40))
        self.assertTrue(repeated['repeated_vcount'])
        self.assertEqual((flip['next_vsync_ticks'], flip['next_vsync_vcount']), (8, 0x41))
        self.assertEqual((wait['wait_vblanks'], wait['wait_flags'], wait['end_ticks']), (2, 2, 9))
        self.assertFalse(next_vsync['repeated_vcount'])
        self.assertEqual(report['skipped'], dict(unmatched_ends=3, unmatched_starts=2))
        self.assertEqual([event['kind'] for event in cpu_events(capture, 8)['events']], ['vsync'] * 3)

    def test_scene_overview_decodes_kick_flags_and_reports_the_final_draw_count(self):
        jobs = [
            dict(index=0, stage='TA', core=0, native_kick_index=0, start_ticks=10, end_ticks=18,
                 scene_flags=0x07c00000),
            dict(index=1, stage='TA', core=0, native_kick_index=1, start_ticks=19, end_ticks=29,
                 scene_flags=2, master_batch_count=39, master_batch_tick=31),
            dict(index=2, stage='3D', core=0, native_kick_index=2, start_ticks=29, end_ticks=30,
                 scene_flags=0xc210, partial_render=True),
            dict(index=3, stage='3D', core=0, native_kick_index=3, start_ticks=32, end_ticks=44,
                 scene_flags=0xc210, partial_render=False, mt_count=4, mt_ordinal=2),
        ]
        common = dict(epoch=0, pid=5, frame=4, ordinal=0, complete=True, end_observed=True)
        scenes = [dict(common, id=0, stage='TA', job_indices=[0, 1]),
                  dict(common, id=1, stage='3D', job_indices=[2, 3])]
        row, = gpu_scene_overview(jobs, scenes, [], 333)['scenes']
        self.assertEqual(row['draw_count'], 39)
        vertex, fragment = row['phases']
        self.assertEqual(vertex['kicks'][0]['early_flush_causes'], [
            'mid_scene_flush', 'vdm_ring_overflow', 'vertex_ring_overflow',
            'fragment_ring_overflow', 'fragment_usse_ring_overflow',
        ])
        self.assertTrue(fragment['kicks'][0]['partial_render'])
        self.assertNotIn('early_flush_causes', fragment['kicks'][0])
        self.assertEqual(fragment['kicks'][1]['early_flush_causes'],
                         ['fragment_ring_overflow', 'fragment_usse_ring_overflow'])
        self.assertEqual(fragment['kicks'][1]['macrotile'], dict(index=2, count=4))
        self.assertTrue(fragment['kicks'][1]['depth_only'])
        self.assertTrue(fragment['kicks'][1]['sets_vertex_dependency'])
        scenes[0]['end_observed'] = False
        self.assertIsNone(gpu_scene_overview(jobs, scenes, [], 333)['scenes'][0]['draw_count'])

    def test_counter_csv_window_selects_both_native_sample_axes(self):
        samples = [dict(ticks=ticks, start_us=ticks, sampled=sampled, epoch=epoch,
                        cores=[dict(core=0, signals={'TEST_COUNTER': ticks}, metrics={})])
                   for ticks, sampled, epoch in ((10, True, 0), (12, False, 0), (14, True, 0),
                                                 (18, False, 0), (20, True, 0), (22, False, 1))]
        capture = dict(gpu_instrumentation=dict(metric_samples=samples))
        rows = list(counter_rows(capture, (10, 17)))
        self.assertEqual([(r['ticks'], r['sampled']) for r in rows], [(12, False), (14, True), (18, False), (20, True)])
        self.assertEqual(list(counter_rows(capture, (23, 24))), [])

    def test_timeline_uses_native_event_boundaries_and_separate_sample_axes(self):
        samples = [dict(ticks=ticks, sampled=sampled, epoch=0,
                        cores=[dict(core=0, metrics={0: ticks})])
                   for ticks, sampled in ((10, False), (14, True), (15, False), (20, False), (25, False))]
        job = dict(stage='3D', pid=9, core=0, scene=3, epoch=0, start_ticks=10, end_ticks=20,
                   partial_render=True)
        tile = dict(kind='tile', pid=9, metric=0, core=0, epoch=0, start_ticks=15, end_ticks=25,
                    tile_packed=0x0102, tile_yx=False)
        capture = dict(pa_jobs=[job], gpu_instrumentation=dict(metric_samples=samples, events=[tile]))
        rows = list(timeline_rows(capture, pid=9))
        self.assertEqual(rows[0][3:], [10, 15, 20, 25])
        self.assertEqual(rows[1][3:], ['-', '{3}p', '{3}p', '-'])
        self.assertEqual(rows[2][3:], ['-', '-', '16, 32', '16, 32'])
        self.assertEqual(rows[5], ['Sampled metrics', 'PA epoch 0', 'PA tick', 14])
        self.assertEqual(len(list(timeline_rows(capture, pid=8))), 4)
        capture['pa_jobs'].append(dict(job, core=2, scene=4, start_ticks=15, end_ticks=25,
                                       partial_render=False))
        rows = list(timeline_rows(capture, pid=9, combine_jobs=True))
        self.assertEqual(rows[1], ['Job Active', '3D', 'all', '-', '{3}p', 'u', 4])
        self.assertEqual(rows[2][3:], ['-', '-', '16, 32', '16, 32'])

    def test_frame_overview_clips_both_phases_to_fragment_boundaries(self):
        def job(stage, pid, frame, core, start, stop, scene=0):
            return dict(stage=stage, pid=pid, frame=frame, core=core, scene=scene, epoch=0,
                        start_ticks=start, end_ticks=stop, truncated=False)

        jobs = [job('3D', 101, 0xffffff, 0, 10, 30), job('3D', 101, 0, 0, 50, 54),
                job('3D', 101, 1, 0, 80, 82), job('TA', 101, 0, 1, 20, 40),
                job('TA', 102, 0, 2, 0, 18), job('3D', 102, 0, 3, 35, 47, scene=1),
                job('3D', 101, 0xfffffe, 1, 12, 20, scene=1)]
        process, = gpu_frame_overview(jobs, 333, 101)['processes']
        self.assertEqual([row['frame'] for row in process['frames']], [0xffffff, 0])
        longest = process['longest']
        self.assertEqual(tuple(longest[key] for key in ('duration_ticks', 'active_ticks', 'idle_ticks',
                                                        'vertex_ticks', 'fragment_ticks', 'overlap_ticks',
                                                        'other_vertex_ticks', 'other_fragment_ticks')),
                         (40, 30, 10, 5, 5, 10, 2, 3))
        self.assertEqual(longest['utilization_pct'], 12.5)
        self.assertEqual(process['shortest']['frame'], 0)

    def test_final_gpu_frame_can_end_at_a_native_kick_without_scene_zero(self):
        start = dict(stage='3D', pid=101, frame=8, core=0, scene=0, epoch=0,
                     start_ticks=10, end_ticks=25, frame_source='native GPU bookmark',
                     attribution='native GPU bookmark')
        end = dict(start, frame=9, scene=None, start_ticks=60, end_ticks=65)
        jobs = [start, dict(end, start_ticks=2, end_ticks=5),
                dict(end, stage='TA', start_ticks=30), dict(end, epoch=1, start_ticks=32),
                dict(end, pid=102, start_ticks=34), dict(end, frame=10, start_ticks=36),
                dict(end, frame_source='unavailable', start_ticks=38)]
        with self.assertRaisesRegex(ValueError, 'No complete GPU frame'):
            gpu_frame_overview(jobs + [dict(end, truncated=True)], 333, 101)
        jobs.extend((dict(end, scene=1, start_ticks=62, core=1), end))
        row, = gpu_frame_overview(jobs, 333, 101)['processes'][0]['frames']
        self.assertEqual((row['frame'], row['start_ticks'], row['end_ticks']), (8, 10, 60))
        self.assertEqual(row['end_source'], 'next_frame_fragment_kick')

    def test_draw_overview_ranks_frame_and_scene_without_double_counting_a_core(self):
        job = dict(index=0, epoch=0, core=0, stage='TA', start_ticks=5, end_ticks=15)
        event = dict(kind='draw', pid=10, epoch=0, frame=4, scene=0, core=0, stage='3D', metric=0,
                     draw=0, start_ticks=0, end_ticks=12, job_index=1)
        events = [event, dict(event, start_ticks=2, end_ticks=10),
                  dict(event, draw=1, start_ticks=20, end_ticks=30),
                  dict(event, scene=1, start_ticks=51, end_ticks=69),
                  dict(event, pid=None, scene=None, job_index=None)]
        report = gpu_draw_overview([job], events, 333)
        frame, = report['frames']
        self.assertEqual([row['scene'] for row in frame['draws']], [1, 0, 0])
        draw = frame['draws'][1]
        self.assertEqual(draw['core_ticks'], [12, 0, 0, 0])
        self.assertEqual(draw['overlap_core_ticks'], [7, 0, 0, 0])
        self.assertEqual(draw['duration_ticks'], 3)
        self.assertEqual(draw['overlap_ticks'], 1)
        self.assertEqual(draw['overlap_fraction'], 1 / 3)
        self.assertEqual(report['skipped'], {'unassigned': 1})
        scene_jobs = [dict(job, stage='3D', index=1, native_scene_group=8, start_ticks=0, end_ticks=30),
                      dict(job, stage='3D', index=2, native_scene_group=9, start_ticks=50, end_ticks=102)]
        scene_events = [dict(event, native_scene_group=8 + (event['scene'] or 0)) for event in events]
        by_scene, = gpu_draw_overview([job, *scene_jobs], scene_events, 333, order='scene')['frames']
        self.assertEqual([(row['scene'], row['draw']) for row in by_scene['draws']], [(1, 0), (0, 0), (0, 1)])
        self.assertEqual([row['scene_duration_ticks'] for row in by_scene['draws']], [13, 7, 7])
        by_scene, = gpu_draw_overview([job], events, 333, order='scene')['frames']
        self.assertEqual([(row['scene'], row['draw']) for row in by_scene['draws']], [(0, 0), (0, 1), (1, 0)])

    def test_sdk_scene_sort_keeps_the_stock_partition_order_for_tied_scenes(self):
        durations = [3, 1, 3, 2]
        draws = [[5, 6, 1, 3, 9, 2, 3, 2, 6, 0, 4], [4, 8],
                 [3, 4, 7, 6, 3, 0, 7, 9, 3, 9, 6], [11, 4, 5, 5, 8, 0, 6, 8, 4]]
        rows = [dict(scene=scene, native_scene_group=scene, scene_duration_ticks=durations[scene],
                     duration_ticks=ticks)
                for scene, values in enumerate(draws) for ticks in values]
        for index, row in enumerate(rows):
            row['index'] = index
        sort_pmon_scene_draws(rows)
        self.assertEqual([row['index'] for row in rows],
                         [4, 1, 0, 22, 20, 15, 19, 2, 16, 10, 6, 23, 8, 3, 5, 7, 9,
                          14, 13, 21, 17, 18, 24, 28, 31, 30, 26, 27, 25, 32, 29, 12, 11])

    def test_sdk_draw_association_keeps_empty_master_slots_and_full_child_windows(self):
        window = dict(core=0, stage='3D', metric='sampled batch number')
        windows = [dict(window, start_ticks=8, end_ticks=13, draw=0x2002),
                   dict(window, start_ticks=14, end_ticks=19, draw=0x2001),
                   dict(window, start_ticks=19, end_ticks=23, draw=0x2000)]
        kick = dict(epoch=0, stage='3D', core=0, start_ticks=11, end_ticks=16)
        jobs = [kick, dict(kick, core=1), dict(kick, stage='TA', start_ticks=8, end_ticks=15)]
        identity = dict(epoch=0, pid=12, frame=4, ordinal=0)
        scenes = [dict(identity, stage='TA', id=0, job_indices=[], master_draw_count=3),
                  dict(identity, stage='3D', id=1, job_indices=[0, 1])]
        report = dict(epochs=[dict(epoch=0, windows=windows)])
        add_sdk_draw_associations(report, jobs, scenes)
        scene, = report['epochs'][0]['scene_associations']
        self.assertEqual((scene['scene'], scene['pid'], scene['frame']), (0, 12, 4))
        self.assertEqual([draw['window_indices'] for draw in scene['draws']], [[], [1], [0]])
        self.assertEqual([draw['core_ticks'] for draw in scene['draws']],
                         [[0, 0, 0, 0], [5, 0, 0, 0], [5, 0, 0, 0]])
        self.assertEqual([draw['overlap_core_ticks'] for draw in scene['draws']],
                         [[0, 0, 0, 0], [1, 0, 0, 0], [2, 0, 0, 0]])
        self.assertEqual([draw['duration_ticks'] for draw in scene['draws']], [0, 1, 1])
        jobs[2]['end_ticks'] = 18
        add_sdk_draw_associations(report, jobs, scenes)
        scene, = report['epochs'][0]['scene_associations']
        self.assertEqual([draw['overlap_core_ticks'] for draw in scene['draws']],
                         [[0, 0, 0, 0], [5, 0, 0, 0], [5, 0, 0, 0]])

    def test_stock_job_brackets_use_the_next_counted_value_and_keep_touching_jobs(self):
        self.assertEqual(list(counted_job_windows([10, 20, 30, 40, 50], [8, 8, 0, 8, 0])),
                         [(10, 20, 0, 1), (30, 40, 2, 3)])
        self.assertEqual(list(counted_job_windows([10, 20], [0, 8])), [(10, 20, 0, 1)])
        self.assertEqual(combined_job_windows([[(10, 20, 0, 1)], [(20, 30, 1, 2)]]),
                         [(10, 20, 0, 1), (20, 30, 1, 2)])

    def test_stock_kicks_report_missing_source_lanes_and_bookmark_tracks(self):
        report = sdk_kick_report([dict(epoch=0, sampled=False, ticks=10, cores=[])], [])
        row, = report['epochs']
        self.assertEqual(len(row['missing_lanes']), 8)
        self.assertIn('TA master_draw_count', row['missing_bookmark_tracks'])
        self.assertNotIn('kicks', row)

    def test_shader_overview_requires_matching_scene_draw_extents(self):
        capture = SimpleNamespace(document={'scenes': [
            dict(index=0, vdm=[dict(terminated=True, draws=[{}, {}])]),
        ]})
        draw = dict(scene=0, draw=0, duration_ticks=8, overlap_ticks=2)
        frame = dict(stage='TA', frame=10, draws=[draw, dict(draw, draw=1, duration_ticks=6)])
        wrong = dict(frame, frame=9, draws=[draw])
        binding = dict(sha256='a', scene=0, program_index=1, gxp_cpu_address='0x81001000')
        programs = {(0, 0, 'vertex'): binding, (0, 1, 'vertex'): binding}
        with patch('shader_perf.captured_draw_programs', return_value=programs):
            report = gpu_shader_overview(dict(pa_mhz=2, frames=[wrong, frame]), capture)
        self.assertEqual(report['skipped'], {'scene_layout_mismatch': 1})
        overview, = report['frames']
        self.assertEqual(overview['frame'], 10)
        row, = overview['shaders']
        self.assertEqual((row['duration_us'], row['overlap_us']), (7, 2))
        self.assertAlmostEqual(row['overlap_fraction'], (2 / 8 + 2 / 6) / 2)
        self.assertEqual(row['bindings'], [binding])
        self.assertEqual(row['draws'], [dict(scene=0, draw=0), dict(scene=0, draw=1)])
        programs[0, 1, 'vertex'] = dict(binding, gxp_cpu_address='0x81002000', program_index=2)
        with patch('shader_perf.captured_draw_programs', return_value=programs):
            distinct = gpu_shader_overview(dict(pa_mhz=2, frames=[frame]), capture)['frames'][0]['shaders']
        self.assertEqual([row['duration_ticks'] for row in distinct], [8, 6])

    def test_compiled_shader_inventory_keeps_draws_without_retained_samples(self):
        capture = SimpleNamespace(document={'scenes': [
            dict(index=0, vdm=[dict(terminated=True, draws=[{}, {}])]),
        ]})
        draw = dict(scene=0, draw=1, duration_ticks=8, overlap_ticks=2)
        frame = dict(epoch=0, pid=1, stage='3D', frame=4, draws=[draw])
        compiled = [dict(program_index=i, primary={'gpu_address': f'0x{i:08x}'},
                         secondary={'gpu_address': '0x00000002'}) for i in range(2)]
        programs = {(0, number, 'fragment'): shader for number, shader in enumerate(compiled)}
        with patch('shader_perf.captured_compiled_draw_programs', return_value=programs):
            report = gpu_shader_overview(dict(pa_mhz=2, frames=[frame]), capture, 'index',
                                         {(0, 1, 4): {0: 2}}, 'compiled')
        rows = report['frames'][0]['shaders']
        self.assertEqual([row['program_index'] for row in rows], [0, 1])
        self.assertEqual([row['observed_draws'] for row in rows], [0, 1])
        self.assertEqual([row['duration_ticks'] for row in rows], [0, 8])
        self.assertEqual([row['draws'] for row in rows], [[{'scene': 0, 'draw': 0}], [{'scene': 0, 'draw': 1}]])

    def test_native_shader_index_distinguishes_unchanged_bytes_after_an_overlapping_write(self):
        code = memoryview(b'abcd1234')
        primary = MemoryRequest(4, 0x1000, len(code), code)
        secondary = MemoryRequest(4, 0x2000, len(code), code)
        stages = [(primary, secondary), (MemoryRequest(1, 0x1004, 4, None),), (primary, secondary)]
        bindings = {}
        for ordinal, stage in enumerate((0, 2, 2)):
            bindings[0, ordinal, 'vertex'] = ((0x34000000, 8, 0, 4096, (stage, 0)),
                                               (0x34001000, 8, 0, 4096, (stage, 1)))
        result = native_shader_indices(stages, bindings)
        self.assertEqual([index for index, _ in result.values()], [0, 1, 1])

    def test_native_memory_feed_refuses_sgx_without_a_decoded_stream(self):
        capture = SimpleNamespace(document={'scenes': [
            dict(index=0, frame=5, memory_complete=True, memory_failures=[]),
        ]})
        with self.assertRaisesRegex(ValueError, 'complete SGX scene 0'):
            memory_feed(capture)

    def test_replay_draw_alignment_uses_master_counts_when_terminal_draws_were_sampled_out(self):
        capture = SimpleNamespace(document={'scenes': [
            dict(index=0, vdm=[dict(terminated=True, draws=[{}, {}])]),
            dict(index=1, vdm=[dict(terminated=True, draws=[{}, {}, {}])]),
        ]})
        draw = dict(scene=1, draw=0, duration_ticks=8, overlap_ticks=2)
        frame = dict(epoch=2, pid=3, stage='TA', frame=10, draws=[draw])
        report = dict(pa_mhz=2, frames=[frame], skipped={})
        native = {(2, 3, 10): {0: 2, 1: 3}}
        number_replay_draws(report, capture)
        self.assertIsNone(draw['frame_draw'])
        number_replay_draws(report, capture, native)
        self.assertEqual(draw['frame_draw'], 2)
        binding = dict(sha256='a', scene=1, program_index=1, gxp_cpu_address='0x81001000')
        with patch('shader_perf.captured_draw_programs', return_value={(1, 0, 'vertex'): binding}):
            rows = gpu_shader_overview(report, capture, native_counts=native)['frames'][0]['shaders']
        self.assertEqual(rows[0]['draws'], [dict(scene=1, draw=0)])
        number_replay_draws(report, capture, {(2, 3, 10): {0: 2, 1: 4}})
        self.assertIsNone(draw['frame_draw'])

    def test_external_snapshot_association_requires_the_selected_frame_and_native_master_counts(self):
        snapshot = SimpleNamespace(document=dict(sha256='fixture', scenes=[
            dict(index=0, vdm=[dict(terminated=True, draws=[{}, {}])]),
            dict(index=1, vdm=[dict(terminated=True, draws=[{}, {}, {}])]),
        ]))
        frame = dict(epoch=0, pid=10, frame=8, draws=[dict(scene=1, draw=0)])
        report = dict(pa_mhz=333, frames=[dict(frame, pid=11), frame], skipped={})
        distinct = [dict(epoch=0, pid=11, frame=8, ordinal=0, master_draw_count=20)]
        observed = [dict(row, pid=10, ordinal=index, master_draw_count=count)
                    for row in distinct for index, count in enumerate((2, 3))]
        aligned = associate_snapshot_frame(report, snapshot, distinct + observed, (0, 10, 8))
        self.assertEqual(aligned['frames'], [frame])
        self.assertEqual(aligned['snapshot_association']['master_draw_counts'], {0: 2, 1: 3})
        with self.assertRaisesRegex(ValueError, 'complete native master draw counts'):
            associate_snapshot_frame(report, snapshot, distinct + observed[:1], (0, 10, 8))
        with self.assertRaisesRegex(ValueError, 'conflicting native master draw counts'):
            associate_snapshot_frame(report, snapshot, observed + [dict(observed[1], master_draw_count=2)], (0, 10, 8))

    def test_draw_metrics_weight_only_whole_counted_windows_inside_the_draw(self):
        event = dict(kind='draw', pid=10, epoch=0, frame=4, scene=0, core=0, stage='TA', metric=9,
                     draw=0, start_ticks=5, end_ticks=25, job_index=1)

        def sample(start, period, cycles, value):
            return dict(sampled=False, ticks=start, period_ticks=period, range_cycles=cycles, epoch=0,
                        cores=[dict(core=0, metrics={498: value})])

        samples = [sample(0, 8, 200, 100), sample(8, 4, 2, 25), sample(8, 4, 100, 30),
                   sample(12, 8, 6, 100), sample(20, 8, 200, 75)]
        frame, = gpu_draw_overview([], [event], 333, samples=samples)['frames']
        self.assertEqual(frame['draws'][0]['usse_processing'], [
            dict(metric='MTRC_USSE_0_VERTEX_PROCESSING', average_pct=81.25, counted_cycles=8),
        ])

    def test_gpu_rzr_shader_selection_keeps_stage_and_availability(self):
        def selection(fragment, vertex):
            store = DataStore()
            records = (store.value(tag, data) for tag, data in
                       ((GPU_FRAGMENT_SELECTION, fragment), (GPU_VERTEX_SELECTION, vertex)) if data is not None)
            archive = Document(assemble(store, chunk(GPU_TRACE_DATA, chunk(GPU_SHADER_SELECTION, *records))))
            return archive.gpu_shader_selection(archive.find(GPU_TRACE_DATA))

        self.assertEqual(selection(b'', b''), dict(fragment=[], vertex=[], original_shaders=True))
        self.assertEqual(selection(None, b''), dict(fragment=None, vertex=[], original_shaders=None))
        record = struct.pack('<QQ', 0x1234567800000001, 0x9abcdef000000002)
        self.assertEqual(selection(b'', record), dict(fragment=[], vertex=[
            dict(original_id='0x1234567800000001', selected_id='0x9abcdef000000002'),
        ], original_shaders=False))
        with self.assertRaisesRegex(ValueError, 'Invalid native fragment shader selection size'):
            selection(b'\0' * 15, b'')

    def test_gpu_rzr_cg_association_forms_and_embedded_debug_bytes(self):
        store = DataStore()
        debug = b'<guid src="0x11223344" bin="0x89ABCDEF"/>\r\n'
        legacy = chunk(CG_ASSOCIATIONS_V1,
                       store.value(CG_DESCRIPTOR_V1, struct.pack('<II', 1, 12)),
                       store.value(CG_FILENAME, b'C:\\my\\fragment.cg\0'),
                       store.value(CG_DEBUG_DATA, debug + b'\0'))
        indexed = chunk(CG_ASSOCIATIONS_V2,
                        store.value(CG_DESCRIPTOR_V2, struct.pack('<IIH2x', 2, 3, 7)),
                        store.value(CG_FILENAME, '../日本語/vertex.cg'.encode() + b'\0'),
                        store.value(CG_DEBUG_DATA, bytes(4)))
        document = Document(assemble(store, chunk(GPU, legacy, indexed)))
        associations = list(document.cg_sources())
        self.assertEqual(associations, [
            (dict(version=1, stage='fragment', flags=1, path='C:\\my\\fragment.cg',
                  legacy_index=12, embedded_bytes=len(debug), source_guid='0x11223344',
                  binary_guid='0x89abcdef'), debug),
            (dict(version=2, stage='vertex', flags=2, path='../日本語/vertex.cg',
                  program_index=3, association_index=7, embedded_bytes=0), b''),
        ])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'cg'
            extract_cg_sources(output, associations)
            self.assertEqual((output / '000-fragment.sdb').read_bytes(), debug)
            manifest = json.loads((output / 'manifest.json').read_text())
            self.assertEqual([record['file'] for record in manifest], ['000-fragment.sdb', None])

    def test_gpu_rzr_authors_and_appends_current_debug_associations(self):
        sgx = struct.pack('<5I', 0x801a2b00, 12, 2, 0x801a2b07, 8)
        xml = b'<sdb><guid src="0x12345678" bin="0xabcdef00"/></sdb>'
        one = ('vertex', 3, 0, 'sample.sdb', xml)
        two = ('fragment', 3, 7, 'another.sdb', xml)
        archive = Document(snapshot_archive(sgx, [], FILETIME_EPOCH, [one]))
        edited = Document(edit_archive(archive, [], set(), FILETIME_EPOCH, [two]))
        self.assertEqual(edited.sgx(), sgx)
        first, second = list(edited.cg_sources())
        self.assertEqual(first[1], xml)
        self.assertEqual(second[1], xml)
        self.assertEqual([row[0]['stage'] for row in (first, second)], ['vertex', 'fragment'])
        self.assertEqual([row[0]['association_index'] for row in (first, second)], [0, 7])
        with self.assertRaisesRegex(ValueError, 'already exists'):
            edit_archive(edited, [], set(), FILETIME_EPOCH, [one])

    def test_gpu_rzr_authors_path_only_debug_associations(self):
        sgx = struct.pack('<5I', 0x801a2b00, 12, 2, 0x801a2b07, 8)
        path = 'C:\\work\\日本語\\missing.sdb'
        reference = ('fragment', '3', '0x7', path)
        inputs = cg_inputs([], [reference])
        archive = Document(snapshot_archive(sgx, [], FILETIME_EPOCH, inputs))
        (info, xml), = archive.cg_sources()
        self.assertEqual(info, dict(version=2, stage='fragment', flags=3, path=path,
                                    program_index=3, association_index=7, embedded_bytes=0))
        self.assertEqual(xml, b'')
        group = archive.find(CG_ASSOCIATIONS_V2, archive.find(GPU))
        self.assertEqual(archive.read(archive.find(CG_DEBUG_DATA, group)), bytes(4))
        with self.assertRaisesRegex(ValueError, 'Duplicate requested Cg association'):
            cg_inputs([], [reference, reference])

    def test_gpu_rzr_appends_to_legacy_cg_by_stage_and_both_guids(self):
        sgx = struct.pack('<5I', 0x801a2b00, 12, 2, 0x801a2b07, 8)
        store = DataStore()
        name = 'C:\\作業\\sample.sdb'.encode() + b'\0\0'
        xml = b'<sdb><guid src="0x76543210" bin="0x89ABCDEF"/></sdb>\r\n'
        payload = xml + b'\0\0\0'
        records = (store.value(CG_DESCRIPTOR_V1, struct.pack('<II', 1, 0x6e13)),
                   store.value(CG_FILENAME, name), store.value(CG_DEBUG_DATA, payload))
        frame = chunk(GPU_FRAME, store.value(SGX, sgx))
        archive = Document(assemble(store, chunk(GPU, frame, chunk(CG_ASSOCIATIONS_V1, *records))))
        extra = ('vertex', 3, 7, 'other.sdb', None)
        guid = ('0x76543210', '0x89abcdef')
        native_slots = {('fragment', 2): guid, ('vertex', 1): guid, ('fragment', 3): guid,
                        ('fragment', 4): (guid[0], '0x89abcdee'), ('fragment', 5): None}
        with patch('shader_perf.captured_native_program_guids', return_value=native_slots):
            edited = Document(edit_archive(archive, [], set(), FILETIME_EPOCH, [extra]))
            with self.assertRaisesRegex(ValueError, 'same stage, program and index already exists'):
                edit_archive(archive, [], set(), FILETIME_EPOCH, [('fragment', 3, 0, 'duplicate.sdb', xml)])
            repeated = Document(assemble(store, chunk(GPU, frame, chunk(CG_ASSOCIATIONS_V1, *records, *records))))
            with self.assertRaisesRegex(ValueError, 'resolve to the same native slot'):
                edit_archive(repeated, [], set(), FILETIME_EPOCH, [extra])
        with patch('shader_perf.captured_native_program_guids', return_value={('vertex', 1): guid}):
            with self.assertRaisesRegex(ValueError, 'Cannot resolve legacy Cg association'):
                edit_archive(archive, [], set(), FILETIME_EPOCH, [extra])
        self.assertEqual(edited.sgx(), sgx)
        self.assertIsNone(edited.find(CG_ASSOCIATIONS_V1, edited.find(GPU)))
        entries = list(edited.cg_sources())
        self.assertEqual([(r['stage'], r['program_index'], r['association_index'], data)
                          for r, data in entries],
                         [('fragment', 2, 0, xml), ('fragment', 3, 0, xml), ('vertex', 3, 7, b'')])
        group = edited.find(CG_ASSOCIATIONS_V2, edited.find(GPU))
        leaves = list(edited.children(group))
        self.assertEqual([edited.read(leaves[i]) for i in (1, 2, 4, 5)], [name, payload, name, payload])

    def test_gpu_rzr_preserves_standalone_pmon_and_relative_clocks(self):
        config, _, decoder = setup_group(0)
        entries = native_context(998, 7)
        entries += counted(1000 * 333, activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 3330))
        entries += counted(1010 * 333, [0] * 256)
        native = native_trace(config, entries)
        archived = standalone_trace(native, FILETIME_EPOCH)
        document = Document(archived)
        info, trace = document.select_gpu_trace()
        self.assertEqual(info['kind'], 'standalone')
        self.assertEqual(info['archive']['CaptureFileCreationTime'], 0)
        self.assertTrue(info['archive']['ComputerName'])
        self.assertTrue(info['archive']['UserName'])
        self.assertEqual(document.read(trace), native)
        with tempfile.TemporaryDirectory() as directory:
            pmon = Path(directory) / 'trace.pmon'
            rzr = Path(directory) / 'trace.rzr'
            pmon.write_bytes(native)
            rzr.write_bytes(archived)
            from_archive = read_live(rzr)
            self.assertEqual(from_archive.pop('rzr_gpu_trace'), info)
            self.assertEqual(from_archive, read_live(pmon))

    def test_gpu_rzr_repack_keeps_opaque_sources_and_removes_only_requested_trace(self):
        config, _, _ = setup_group(0)
        removed = native_trace(config, counted(70, [0] * 256), version=0x10002)
        retained = native_trace(config, counted(100, [0] * 256))
        added = native_trace(config, counted(200, [0] * 256))
        sgx = struct.pack('<5I', 0x801a2b00, 12, 2, 0x801a2b07, 8)
        opaque = b'native Cg association\0' * (BLOCK_SIZE // 20 + 5)
        store = DataStore()
        frame = chunk(GPU_FRAME, store.value(SGX, sgx))
        sources = chunk(0x02303000, store.value(0x81303003, opaque))
        original = Document(assemble(store, document_header(store, FILETIME_EPOCH),
                            chunk(GPU, frame, sources, replay_list(store, FILETIME_EPOCH, (removed, retained)))))
        result = Document(edit_archive(original, (added,), {0}, FILETIME_EPOCH + 1))
        self.assertEqual(result.sgx(), sgx)
        traces = list(result.gpu_traces())
        self.assertEqual([result.read(payload) for _, payload in traces], [retained, added])
        self.assertEqual([(info['slot'], info['replay_id'], info['trace_group']) for info, _ in traces],
                         [(0, 1, 0), (1, 2, 0)])
        source = next(row for row in result.walk() if row.tag == 0x81303003)
        self.assertEqual(result.read(source), opaque)
        self.assertNotIn(removed, b''.join(result._block(i) for i in range(len(result.ends))))
        with self.assertRaisesRegex(ValueError, 'Choose an embedded GPU trace'):
            result.select_gpu_trace()

    def test_razor_heatmap_cli_pairs_sample_ordinals_and_trims_final_tile(self):
        config, _, decoder = setup_group(53)
        busy = activity(decoder, 'PERF_OVERVIEW_0_PERF_3D_PROCESSING', 3330)
        entries = native_context(998, 7, fragment=True)
        for index, (tile, cycles) in enumerate(((0x0101, 1001), (0x0203, 2000),
                                               (0x0101, 1100), (0x0304, 3330))):
            ticks = (1000 + index * 10) * 333
            words = sampled_packet(decoder, {'PERF_PDS_4_PERF_PDS_TILEXY': tile,
                'PERF_PDS_4_PERF_3D_PROCESSING': 1,
                'PERF_OVERVIEW_0_PERF_3D_PROCESSING': 1})['words']
            values = busy[:]
            for name in USSE_INPUTS[0]:
                position, _ = dict(decoder.counted[0])[name][0]
                values[position] = cycles
            entries += sampled(ticks, words) + counted(ticks + 3330, values)
        entries += sampled(1040 * 333, [0] * 8) + counted(1050 * 333, [0] * 256)

        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'group-53.pmon'
            source.write_bytes(native_trace(config, entries))
            output = Path(directory) / 'tiles'
            with patch.object(sys, 'argv', ['rzlv.py', str(source), '--tile-heatmap', str(output)]), redirect_stdout(StringIO()):
                main()
            manifest = json.loads((output / 'heatmaps.json').read_text())
            grid, = manifest['razor_maps']
            self.assertTrue((output / grid['pds_image']).is_file())
            self.assertEqual(grid['counted_tick_ranges'], [[1010 * 333, 1040 * 333]])
            self.assertTrue(grid['razor_displayable'])
            tiles = {(tile['x'], tile['y']): tile for tile in grid['tiles']}
            self.assertNotIn((4, 3), tiles)
            self.assertEqual(tiles[1, 1]['pds_time_us'], 20)
            self.assertEqual(tiles[1, 1]['usse_processing_percent'], 31.5)
            self.assertEqual(tiles[3, 2]['usse_processing_percent'], 60.0)

    def test_native_heatmap_group_decodes_pds_tile_windows(self):
        config, _, decoder = setup_group(53)
        busy = activity(decoder, 'PERF_OVERVIEW_0_PERF_3D_PROCESSING', 3330)
        entries = native_context(998, 7, fragment=True)
        for time, tile, lane_cycles in ((1000, 0x0302, 1665), (1010, 0x0402, 0)):
            values = busy[:]
            for name in USSE_INPUTS[0]:
                position, weight = dict(decoder.counted[0])[name][0]
                self.assertEqual(weight, 0)
                values[position] = lane_cycles
            entries += counted(time * 333, values)
            signals = {'PERF_PDS_4_PERF_PDS_TILEXY': tile, 'PERF_PDS_4_PERF_3D_PROCESSING': 1,
                       'PERF_OVERVIEW_0_PERF_3D_PROCESSING': 1}
            entries += sampled(time * 333, sampled_packet(decoder, signals)['words'])
        entries += counted(1020 * 333, [0] * 256) + sampled(1020 * 333, [0] * 8)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'heatmap.pmon'
            source.write_bytes(native_trace(config, entries))
            gpu = read_live(source)['gpu_instrumentation']
            output = Path(directory) / 'heatmaps'
            # A counter window crossing the tile boundary adds no known work
            # to either tile, even when it contains a fully busy USSE sample.
            samples = gpu['metric_samples']
            crossing = dict(samples[0], ticks=1005 * 333)
            export_heatmaps(output, gpu['events'], 333, samples=[crossing, *samples])
            manifest = json.loads((output / 'heatmaps.json').read_text())
            result, = manifest['maps']
            self.assertTrue((output / result['usse_efficiency_image']).is_file())
            self.assertEqual([tile['usse_efficiency_percent'] for tile in result['tiles']], [50, 0])
            self.assertEqual([tile['usse_coverage_fraction'] for tile in result['tiles']], [1, 1])
        maps, skipped = tile_heatmaps(gpu['events'])
        tiles, = maps.values()
        self.assertEqual(dict(tiles), {(2, 3): 3330, (2, 4): 3330})
        self.assertFalse(skipped)

    def test_native_pmon_reuses_packet_decode_and_relative_clock(self):
        config, _, decoder = setup_group(0)
        entries = native_context(998, 7)
        entries += counted(1000 * 333, activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 3330))
        entries += counted(1010 * 333, [0] * 256)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'gpu.pmon'
            path.write_bytes(native_trace(config, entries))
            capture = read_live(path)
            job, = capture['pa_jobs']
            self.assertEqual((job['start_us'], job['end_us'], job['pid'], job['frame']),
                             (1000.0, 1010.0, 0x89abcdef, 7))
            self.assertEqual(capture['pa_config']['group'], 0)
            self.assertTrue(summarize(capture)['trace_complete'])
            timeline = Path(directory) / 'timeline.json'
            export_trace(capture, timeline)
            events = json.loads(timeline.read_text())['traceEvents']
            self.assertEqual([e['ts'] for e in events if e['ph'] == 'X'], [2.0])
            self.assertTrue(any('relative to first PA event' in e.get('args', {}).get('name', '')
                                for e in events))

    def test_v2_wrap_order_and_truncation(self):
        config, _, decoder = setup_group(0)
        entries = counted(1000 * 333, activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 3330))
        raw = native_trace(config, entries, version=0x10002, wrapped=True)
        _, metadata, packets = read_pmon(raw)
        self.assertTrue(metadata['wrapped'])
        self.assertEqual(packets, raw[240:])
        with self.assertRaisesRegex(ValueError, 'Truncated PMON PA buffer'):
            read_pmon(raw[:-1])

    def test_legacy_pmon_frame_overview_uses_heartbeats_without_gpu_ids(self):
        config, _, decoder = setup_group(0)

        def heartbeat(us):
            return 0x7f00, struct.pack('<IH4xBBI', us * 333, 0, 0, 8, 0xb0bafe77)

        entries = [heartbeat(1000)]
        entries += counted(1002 * 333, activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 3330))
        entries.append(heartbeat(1010))
        entries += counted(1012 * 333, [0] * 256)
        entries.append(heartbeat(1020))
        trace = bytearray(native_trace(config, entries, version=0x10002))
        struct.pack_into('<I', trace, 232, 0x01490000)
        with tempfile.TemporaryDirectory() as directory:
            source, output = Path(directory) / 'old.pmon', Path(directory) / 'frames.json'
            source.write_bytes(trace)
            with (patch.object(sys, 'argv', ['rzlv.py', str(source), '--frame-overview', str(output)]),
                  redirect_stdout(StringIO())):
                main()
            report = json.loads(output.read_text())
        self.assertEqual(report['frame_count'], 2)
        self.assertEqual(report['frame_basis'], 'sceGxmPadHeartbeat')
        self.assertEqual([(row['frame'], row['start_ticks'], row['end_ticks'], row['active_ticks'])
                          for row in report['frames']],
                         [(None, 1000 * 333, 1010 * 333, 8 * 333),
                          (None, 1010 * 333, 1020 * 333, 2 * 333)])

    def test_native_capture_owner_footer(self):
        config, _, _ = setup_group(0)
        base = native_trace(config, [])[:-8]
        target = struct.pack('<I32s4I', 0x52f43, 'démo'.encode(), 0x03570011, 2, 1 << 24, 1 << 19)
        _, metadata, _ = read_pmon(base + tag(7, target) + tag(1))
        self.assertEqual(metadata['target_info'], dict(
            pid=0x52f43, process_name='démo', sdk_version=0x03570011, libgxm_build='debug',
            libgxm_build_id=2, parameter_buffer_bytes=1 << 24, parameter_buffer_reserved_bytes=1 << 19,
        ))
        self.assertEqual(metadata['target_info_raw'], target.hex())
        with self.assertRaisesRegex(ValueError, 'Invalid or repeated PMON footer chunk 0x7'):
            read_pmon(base + tag(7, target[:-1]) + tag(1))

    def test_native_overview_uses_raw_presets_and_process_table(self):
        config, _, _ = setup_group(0)
        native = bytearray(native_trace(config, [])[:-8])
        owner, shell = 0x52f43, 0x12045
        target = struct.pack('<I32s4I', owner, b'Game', 0x03570011, 2, 1 << 24, 1 << 19)
        names = struct.pack('<8I8s24x32s192x', shell, owner, 0, 0, 0, 0, 0, 0, b'SceShell', b'Game')
        binary = native + tag(7, target) + tag(8, names) + tag(1)
        for sdk, size, counted, expected in ((0x01490000, 64, 999, ('High', 'Medium')),
                                              (0x01500000, 8, 3330, ('Low', 'Low')),
                                              (0x03650011, 32, 333, ('Medium', 'High')),
                                              (0x03650011, 16, 666, ('Custom', 'Custom'))):
            struct.pack_into('<I', binary, 8, size << 20)
            struct.pack_into('<H', binary, 50, counted)
            struct.pack_into('<II', binary, 232, sdk, 111_000_000)
            parsed, info, _ = read_pmon(binary)
            overview = capture_overview(parsed, info, pids=[shell, owner],
                                        archive=dict(UserName='operator', ComputerName='workstation'))
            self.assertEqual((overview['trace_size']['caption'], overview['trace_rate']['caption']), expected)
            self.assertEqual(overview['capture_host'], 'workstation')
            self.assertEqual(overview['processes'][0], dict(pid=shell, process_name='SceShell'))
            self.assertEqual(overview['processes'][1]['gpu_clock_mode'], 'Normal')
            self.assertEqual(overview['processes'][1]['sdk_version_caption'], 'SDK 3.570    [0x03570011]')

    def test_per_core_selectors_and_independent_periods(self):
        config, _, _ = setup_group(0)
        raw = bytearray(native_trace(config, []))
        struct.pack_into('<HH', raw, 48, 333, 666)
        selects, = struct.unpack_from('<I', raw, 56)
        struct.pack_into('<I', raw, 56, selects ^ 1)
        first_window, = struct.unpack_from('<I', raw, 120)
        struct.pack_into('<I', raw, 120, first_window ^ 0x0100)
        decoded, _, _ = read_pmon(raw)
        self.assertEqual((decoded['sampled_period'], decoded['period']), (333, 666))
        self.assertEqual(decoded['selects_a'][1], selects ^ 1)
        self.assertNotEqual(decoded['hw_selectors'][0], decoded['hw_selectors'][1])
        self.assertEqual((decoded['domain'], decoded['group']), ('custom', None))
