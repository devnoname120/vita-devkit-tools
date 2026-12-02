import sys
from collections import defaultdict
import csv
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cpu_archive import CODE_ARM
from cpu_hierarchy import (stock_clipped_subtree_records, stock_clipped_subtrees_records, stock_following_frame,
                           stock_range_counters, stock_subtree_intervals)
from cpu_timeline import (apply_stock_function_chart_coordinates, clipped_stock_irq_counters,
                          function_chart_report, function_plot_child_spans,
                          function_plot_report, function_search_report,
                          interrupted_fiber_plot_details, interrupted_plot_details, interrupted_plot_runs,
                          logical_function_plot_details, marker_plot_report,
                          syscall_plot_report, thread_plot_report,
                          stock_arm_prefix_to_irq, stock_chart_candidates, stock_chart_endpoints, stock_chart_running_spans,
                          stock_counter_flow_times, stock_logical_carrier_chart, stock_opaque_irq_packets,
                          stock_opaque_syscall_spans, stock_return_started_counts, stock_return_started_wait,
                          stock_return_wait_packets, stock_wait_handoff_runs,
                          stock_wait_intermediate_run, timeline_report,
                          ult_migration_carrier_spans, ult_migration_plot_details, ult_transition_plot_report,
                          ult_wait_plot_report)
from cpu_markers import ULT_YIELD
from cpu_summary import evaluate_warnings, marker_search, summarize, syscall_search, syscall_summary
from function_report import marker_ranking
from occam import add_marker_records, marker_thread_tables, write_xml
from pft_stock_clock import StockPaSlice
from pft import WaypointCycles


class CpuSummaryTests(unittest.TestCase):
    def test_stock_counter_clock_regression_only_allowed_within_verified_flow(self):
        clock = StockPaSlice(0, 4, 0)
        clock.offsets.extend((1, 2, 3, 4, 5, 6))
        clock.ticks.extend((10, 30, 29, 40, 39, 50))
        clock.regressions.extend((3, 5))
        self.assertFalse(stock_counter_flow_times(clock, 1, 4, (0, 60), None))
        self.assertTrue(stock_counter_flow_times(clock, 1, 4, (0, 60), (2, 4)))
        self.assertFalse(stock_counter_flow_times(clock, 1, 6, (0, 60), (2, 4)))
        self.assertFalse(stock_counter_flow_times(clock, 1, 7, (0, 60), (2, 4)))

    def test_migrating_wait_requires_the_recorded_intermediate_destination_run(self):
        source, target = (7, 0, 11, 13), (7, 1, 11, 13)
        anchors = SimpleNamespace(stop=35, segment_scopes={1: source, 2: target, 3: target},
                                  bounds={1: (10, 20), 2: (30, 40), 3: (50, 60)})
        runs = [(10, 20, 0), (30, 40, 1), (50, 60, 1)]
        self.assertEqual(stock_wait_intermediate_run(anchors, runs, [1, 2], 1, 3), 2)
        self.assertIsNone(stock_wait_intermediate_run(anchors, runs, [1], 1, 3))
        self.assertIsNone(stock_wait_intermediate_run(anchors, [runs[0], runs[2]], [1, 2], 1, 3))
        anchors.stop = 42
        self.assertEqual(stock_wait_intermediate_run(anchors, runs, [1, 2], 1, 3), 2)
        anchors.segment_scopes[2] = (7, 1, 12, 13)
        self.assertIsNone(stock_wait_intermediate_run(anchors, runs, [1, 2], 1, 3))

    def test_pre_irq_arm_flow_requires_matching_periodic_sync_and_final_waypoint(self):
        stock = SimpleNamespace(mapping=lambda at, _: (0, at - 0x1000),
                                instruction_mode=lambda _image, _start, _size, mode: mode == CODE_ARM,
                                images=[(bytes.fromhex('020000ea') + bytes(28), {})])
        flows = [[2, 0x1000, 0x1004, 1, 0, 1, 4, 2, -1], [20, 0x1010, 0x1014, 1, 0, 1, 4, -1, -1]]
        raw = bytearray(24)
        raw[2], raw[8], raw[20] = 0x80, 8, 0x72
        packet = SimpleNamespace(sync_targets={8: 0x1010})
        prefix = stock, raw, packet, (2, 8, 20), (0, 0x1000, 32)
        self.assertTrue(stock_arm_prefix_to_irq(*prefix, flows, 0x1014))
        self.assertFalse(stock_arm_prefix_to_irq(*prefix, flows, 0x1018))
        packet.sync_targets[8] = 0x1014
        self.assertFalse(stock_arm_prefix_to_irq(*prefix, flows, 0x1014))
        packet.sync_targets[8] = 0x1010
        raw[13] = 0x40
        self.assertFalse(stock_arm_prefix_to_irq(*prefix, flows, 0x1014))
        raw[13], raw[9] = 0, 1
        self.assertFalse(stock_arm_prefix_to_irq(*prefix, flows, 0x1014))

    def test_pending_irq_only_admits_a_matching_counted_restart_in_the_opaque_handler(self):
        resume_pc = 0x1008
        raw = bytearray(48)
        raw[20] = raw[40] = 1
        raw[30] = 8
        raw[35] = 0x20
        stock = SimpleNamespace(image_ranges=SimpleNamespace(overlaps=lambda start, stop: start < 0x2000
                                                             and stop > 0x1000))
        for label, target, cycles, restart in (('matching', 0x5000, 80, resume_pc),
                                               ('uncounted', 0x5000, 0, resume_pc),
                                               ('mapped', 0x1800, 80, resume_pc),
                                               ('wrong continuation', 0x5000, 80, 0x1100)):
            packets = WaypointCycles('binary')
            packets.feed('cycle_exception', (10, 1))
            packets.feed('cycle', (20, 1, 1, 0x4000))
            packets.feed('cycle_restart', (30, target, cycles))
            packets.feed('cycle', (40, 1, 1, resume_pc))
            with self.subTest(label=label), patch('cpu_timeline.stock_fiber_packet_view',
                                                   return_value=({}, raw, packets)):
                self.assertEqual(stock_opaque_irq_packets(None, None, stock, {0: None}, 0, 0, 10, 40, resume_pc,
                                                          {(0, 30): restart}), label == 'matching')

    def test_pending_wait_can_span_only_adjacent_runs_of_the_same_physical_owner(self):
        scope = (7, 0, 11, 13)
        anchors = SimpleNamespace(stop=35, segment_scopes={1: scope, 2: scope, 3: scope},
                                  bounds={1: (10, 20), 2: (30, 40), 3: (50, 60)})
        runs = [(10, 20, 0), (30, 40, 0), (50, 60, 0)]
        self.assertFalse(stock_wait_handoff_runs(anchors, runs, [1], 1, 2))
        self.assertTrue(stock_wait_handoff_runs(anchors, runs, [1, 2], 1, 2))
        self.assertFalse(stock_wait_handoff_runs(anchors, runs, [1], 1, 3))
        for stop in (20, 25, 30):
            anchors.stop = stop
            self.assertTrue(stock_wait_handoff_runs(anchors, runs, [1], 1, 2))
        anchors.segment_scopes[2] = (7, 1, 11, 13)
        self.assertFalse(stock_wait_handoff_runs(anchors, runs, [1, 2], 1, 2))
        moved = [(10, 20, 0), (30, 40, 1), (50, 60, 0)]
        self.assertFalse(stock_wait_handoff_runs(anchors, moved, [1], 1, 2))
        self.assertTrue(stock_wait_handoff_runs(anchors, moved, [1], 1, 2, allow_migration=True))
        self.assertFalse(stock_wait_handoff_runs(anchors, runs, [1], 1, 2, allow_migration=True))
        for scope in ((8, 1, 11, 13), (7, 1, 12, 13)):
            anchors.segment_scopes[2] = scope
            self.assertFalse(stock_wait_handoff_runs(anchors, moved, [1], 1, 2, allow_migration=True))

    def test_return_started_pending_syscall_requires_the_exact_later_return(self):
        clock = StockPaSlice(0, 4, 0)
        for offset in (10, 20, 30, 40, 50):
            clock.feed('stock_step', (offset, 10, 1))
        anchors = SimpleNamespace(stop=24, bounds={0: (0, 100)})
        image = {'source': 0, 'configuration_words': [0]}
        document = SimpleNamespace(pft=lambda: [(image, None)], read=lambda _: b'')
        trap = dict(trace_offset=20, resume_pc=0x1008)
        entry, returned = dict(call_id=1), dict(call_id=1, trace_offset=50)

        def decode(_, receive, *_args):
            receive('cycle', (40, 10, 1, 0x1008))

        symbol = 'syscall', 0x1000
        args = (document, Path('ptm_decode'), None, anchors, [0], {0: clock}, {0: 10},
                {0: [trap]}, [], [(0, 0, 20, 40, symbol)], {})
        with patch('cpu_timeline.stock_chart_symbol', return_value=symbol), patch('pft.decode_packets', decode):
            self.assertFalse(stock_return_wait_packets(*args))
            for witness in (None, (39, 50, returned), (40, 50, dict(returned, call_id=2)), (40, 50, returned)):
                with self.subTest(witness=witness), patch('cpu_hierarchy.stock_physical_following_return',
                                                          return_value=witness):
                    self.assertEqual(stock_return_wait_packets(*args, pending_return=(Path('calls'), entry, returned)),
                                     witness == (40, 50, returned))

    def test_stock_irq_counter_clip_seeds_callers_only_from_selected_returns(self):
        caller, entered, child = ('caller', 0x1000), ('entered', 0x2000), ('child', 0x3000)
        events = [(1, 0, 4, caller), (2, 1, 0, entered), (3, 2, 6, None), (10, 9, 5, None),
                  (22, 20, 0, child), (24, 22, 4, entered), (30, 24, 4, caller)]
        self.assertEqual(clipped_stock_irq_counters(events, (2, 30)),
                         {entered: [1, 1, 1], child: [1, 0, 0], caller: [1, 0, 0]})
        self.assertEqual(clipped_stock_irq_counters(events, (3, 20)), {})
        self.assertEqual(clipped_stock_irq_counters(events, (23, 30)),
                         {entered: [1, 0, 0], caller: [1, 0, 0]})
        events[3] = (10, 19, 5, None)
        self.assertIsNone(clipped_stock_irq_counters(events, (2, 12)))

    def test_opaque_stock_syscall_requires_an_observed_waypoint_and_unmapped_flow(self):
        for case in ('complete', 'missing_waypoint', 'mapped_branch', 'loss', 'other_trap', 'overflow_sync', 'different_code'):
            with self.subTest(case=case):
                trace = WaypointCycles('binary')
                if case != 'missing_waypoint':
                    trace.feed('cycle_waypoint', (2, 0x1000))
                trace.feed('cycle_exception', (6, 5))
                trace.feed('cycle', (10, 1, 1, 0x4000))
                trace.feed('cycle', (16, 1, 1, 0x1200 if case == 'mapped_branch' else 0x5000))
                if case == 'loss':
                    trace.feed('cycle_gap', (18,))
                if case == 'other_trap':
                    trace.feed('cycle_exception', (19, 2))
                trace.feed('cycle_sync', (20, 0x6000))
                trace.feed('cycle', (30, 1, 1, 0x1004))
                raw = bytearray(32)
                raw[10] = raw[30] = 1
                raw[20] = 8
                raw[25] = 0x40 if case == 'overflow_sync' else 0
                code = bytes.fromhex('000000ef1eff2fe1') if case != 'different_code' else bytes(8)
                stock = SimpleNamespace(mapping=lambda *_: (0, 0), instruction_mode=lambda *_: True,
                                        images=[(code, {})], image_ranges=SimpleNamespace(
                                            overlaps=lambda a,b: a < 0x2000 and b > 0x1000))
                view = {}, raw, trace
                result = stock_opaque_syscall_spans(stock, view, [(6, 5, 0x1004)])
                self.assertEqual(result, [(10, 30)] if case == 'complete' else [])

    def test_stock_chart_candidate_releases_completed_descendants_before_the_next_root(self):
        with TemporaryDirectory() as temp:
            history = Path(temp) / 'calls.jsonl'
            rows = [dict(kind='pft_metadata')]
            rows.extend((
                dict(kind='call', call_id=1, parent_call_id=None),
                dict(kind='return', call_id=1),
                dict(kind='call', call_id=2, parent_call_id=None),
                dict(kind='call', call_id=3, parent_call_id=2),
                dict(kind='return', call_id=3),
                dict(kind='return', call_id=2),
                dict(kind='call', call_id=4, parent_call_id=None),
                dict(kind='call', call_id=5, parent_call_id=4),
                dict(kind='return', call_id=5),
                dict(kind='return', call_id=4),
            ))
            history.write_text(''.join(json.dumps(row)+'\n' for row in rows))
            descendants = defaultdict(dict)
            candidates = stock_chart_candidates(history, {2: 2, 4: 4}, descendants=descendants)
            self.assertEqual(next(candidates)[0], 2)
            self.assertEqual(set(descendants[2]), {3})
            self.assertEqual(next(candidates)[0], 4)
            self.assertNotIn(2, descendants)
            self.assertEqual(set(descendants[4]), {5})
            self.assertEqual(list(candidates), [])
            self.assertFalse(descendants)

    def test_elapsed_only_irq_bar_is_searchable_in_a_gap_and_only_plots_duration(self):
        tables = dict(CpuCapture=[dict(ClockRate=333000000, GameProcessId=5)])
        row = dict(CallId=21, ProcessId=5, ThreadId=7, ScheduledObjectTypeId=3, EntryCore=2, ReturnCore=2,
                   FunctionAddress=256, FunctionName='work', Start=15, Stop=45,
                   RunningSpans=((10, 20), (40, 50)), ElapsedOnly=True)
        hit, = function_search_report(tables, [row], 'work', (20, 40), 5, 7)['matches']
        self.assertEqual(hit['selected_duration_ticks'], 20)
        self.assertFalse(function_plot_report(tables, [row], 'work', (20, 40), 5, 7, metric='duration')['points'])
        visible, = function_plot_report(tables, [row], 'work', (19, 42), 5, 7, metric='duration')['points']
        self.assertEqual(visible['duration_ticks'], 23)
        for metric in ('inclusive-time', 'exclusive-time'):
            with self.subTest(metric=metric):
                graph = function_plot_report(tables, [row], 'work', (15, 45), 5, 7, metric=metric)
                chart = function_chart_report(tables, [row], [], 'work', (15, 45), 5, 7, metric=metric)
                self.assertFalse(graph['points'])
                self.assertEqual(chart['rows'], [dict(name='work', address=256, value=None)])

    def test_stock_ult_carrier_report_keeps_the_local_return_separate_from_measured_timing(self):
        tables = dict(CpuCapture=[dict(ClockRate=333000000, GameProcessId=5)])
        row = dict(CallId=21, StockReturnCallId=25, ProcessId=5, ThreadId=7, ScheduledObjectTypeId=3,
                   ScheduledObjectId=5 << 32 | 7, EntryCore=2, ReturnCore=2, FunctionAddress=256,
                   FunctionName='sceUltUlthreadYield', Start=14, Stop=80, StockPlotStart=10, StockPlotStop=110,
                   StockPlotSource='stock_ult_carrier', RunningSpans=((0, 35), (90, 120)))
        plot = function_plot_report(tables, [row], 'sceUltUlthreadYield', (20, 100), 5, 7)
        point, = plot['points']
        self.assertEqual((point['stock_return_call_id'], point['duration_ticks']), (25, 25))
        self.assertEqual((point['measured_start_ticks'], point['measured_stop_ticks']), (14, 80))
        gap = function_search_report(tables, [row], 'sceUltUlthreadYield', (40, 70), 5, 7)
        hit, = gap['matches']
        self.assertEqual((hit['coordinate_source'], hit['stock_return_call_id'], hit['selected_duration_ticks']),
                         ('stock', 25, 30))

    def test_stock_ult_wait_counts_intermediate_physical_runs_without_measured_endpoints(self):
        tables = dict(CpuCapture=[dict(ClockRate=333000000, GameProcessId=5)])
        name = 'sceUltSemaphoreAcquire'
        row = dict(CallId=21, StockReturnCallId=21, ProcessId=5, ThreadId=7, ScheduledObjectTypeId=3,
                   ScheduledObjectId=5 << 32 | 7, EntryCore=2, ReturnCore=2, FunctionAddress=256,
                   FunctionName=name, Start=None, Stop=None, StockPlotStart=10, StockPlotStop=110,
                   StockPlotSource='stock_ult_carrier', RunningSpans=((0, 35), (45, 50), (90, 120)))
        for metric, expected in (('inclusive-time', 5), ('exclusive-time', 5), ('duration', 12)):
            with self.subTest(metric=metric):
                plot = function_plot_report(tables, [row], name, (43, 55), 5, 7, metric=metric)
                point, = plot['points']
                self.assertEqual((point['start_ticks'], point['stop_ticks'], point['duration_ticks']),
                                 (10, 110, expected))
                self.assertIsNone(point['measured_start_ticks'])
                self.assertIsNone(point['measured_stop_ticks'])

    def test_logical_function_search_uses_elapsed_overlap_and_preserves_native_seek(self):
        tables = dict(CpuCapture=[dict(ClockRate=333000000, GameProcessId=5)])
        base = dict(ProcessId=5, ThreadId=7, ReturnThreadId=8, ScheduledObjectTypeId=5,
                    ScheduledObjectId=5 << 32 | 9, EntryCore=1, ReturnCore=2,
                    FunctionAddress=0x20, FunctionName='work')
        outer = dict(base, Start=10, Stop=100, CallId=1, LogicalCarrierRuns=((7, 5, 19), (8, 89, 105)),
                     RunningSpans=((10, 18), (91, 100)))
        inner = dict(base, Start=30, Stop=40, CallId=2, LogicalRun=(25, 45))
        measured = function_search_report(tables, [outer, inner], 'work', (50, 60), 5, None)
        hit, = measured['matches']
        self.assertEqual((hit['CallId'], hit['return_tid'], hit['selected_duration_ticks']), (1, 8, 10))
        self.assertEqual(hit['coordinate_source'], 'measured')
        stock = [dict(base, Start=r['Start'], Stop=r['Stop'], CallId=r['CallId'], LogicalRun=(5, 105),
                      StockPlotStart=r['Start'], StockPlotStop=r['Stop']) for r in (outer, inner)]
        selected = function_search_report(tables, stock, 'work', (50, 60), 5, None)
        self.assertEqual(selected['matches'], [])

    def test_migrating_ult_plot_separates_parked_time_and_rejects_incomplete_children(self):
        pid, entry_tid, return_tid, ult = 5, 7, 8, 9
        first, last = pid << 32 | entry_tid, pid << 32 | return_tid
        bar = dict(ProcessId=pid, ThreadId=entry_tid, ReturnThreadId=return_tid, ScheduledObjectId=pid << 32 | ult,
                   ScheduledObjectTypeId=5, EntryCore=1, ReturnCore=2, Start=11, Stop=48, ActiveCycleCount=17,
                   ExclusiveCycleCount=10, CallId=6, FunctionAddress=0x10, FunctionName='work')
        entry = dict(segment=0, return_address=0x20)
        returned = dict(segment=2, target=0x20, elapsed_pa_active_span_source='raw_ult_migration',
                        elapsed_pa_active_spans=[[111, 120], [140, 148]])
        anchors = SimpleNamespace(base=100, segment_scopes={0: (first, 1), 2: (last, 2)})
        activations = ([10, 35], [(first, 10, 25), (last, 35, 50)])
        tables = dict(CpuCapture=[dict(ClockRate=333000000)])
        complete = [(7, ((13, 17), (41, 44)))]
        proof = ult_migration_carrier_spans(bar, entry, returned, anchors, activations)
        details = ult_migration_plot_details(bar, proof, complete)
        points = function_plot_report(tables, [dict(bar, **details)], 'work', (11, 48), pid, None,
                                      metric='exclusive-time')['points']
        point, = points
        self.assertEqual((point['duration_ticks'], point['return_tid'], point['running_spans']),
                         (10, return_tid, ((11, 20), (40, 48))))
        incomplete = ult_migration_plot_details(bar, proof, [None])
        self.assertTrue(incomplete['InclusiveOnly'])
        with_hole = ([10, 26, 35], [(first, 10, 25), (first, 26, 34), (last, 35, 50)])
        self.assertIsNone(ult_migration_carrier_spans(bar, entry, returned, anchors, with_hole))
        bad_count = dict(bar, ActiveCycleCount=18)
        self.assertIsNone(ult_migration_carrier_spans(bad_count, entry, returned, anchors, activations))

    def test_thread_filtered_timeline_only_displays_witnessed_ult_carriers(self):
        pid = 5
        identity = pid << 32 | 9
        threads = [dict(ProcessId=pid, ThreadId=tid, ProcessThreadId=pid << 32 | tid, ThreadName=str(tid))
                   for tid in (7, 8)]
        tables = dict(CpuCapture=[dict(ClockRate=1_000_000, GameProcessId=pid)], Thread=threads,
                      ScheduledObject=[dict(ObjectTypeId=5, ObjectId=identity, ObjectName='logical')])
        base = dict(Start=10, Stop=50, ProcessId=pid, ThreadId=7, ReturnThreadId=8, FunctionName='work',
                    ScheduledObjectTypeId=5, ScheduledObjectId=identity, CallId=1)
        proved = dict(base, PftCarrierSpans=((7, 1, 10, 19), (8, 2, 40, 50)))
        unknown = dict(base, CallId=2)
        trace, report = timeline_report(tables, (40, 45), pid, 8, pft_calls=(proved, unknown))
        event, = [row for row in trace['traceEvents'] if row.get('cat') == 'pft']
        self.assertEqual((event['args']['ThreadId'], event['args']['CpuCoreId'], event['dur']), (8, 2, 5))
        self.assertEqual(event['args']['EntryThreadId'], 7)
        self.assertEqual(report['pft_carrier_spans_unavailable'], 1)
        self.assertEqual(timeline_report(tables, pid=pid, pft_calls=(base,)),
                         timeline_report(tables, pid=pid, pft_calls=(proved,)))

    def test_interrupted_fiber_plot_requires_every_physical_run_in_one_activation(self):
        carrier, fiber = 5 << 32 | 7, 5 << 32 | 9
        activation = dict(Start=12, Stop=75, StartFiberUltIncidentId=2, StopFiberUltIncidentId=3)
        contexts = {(3, carrier): [activation], (4, fiber): [activation]}
        entry = dict(segment=1, context_id=None, fiber_id=9, symbol='caller', return_address=0x20)
        returned = dict(segment=3, pid=5, context_id=None, fiber_id=9, target=0x20, trace_offset=14,
                        elapsed_pa_stop_offset=14, cycle_source='ptm_scheduled_interrupt')
        bar = dict(ScheduledObjectTypeId=4, ScheduledObjectId=fiber, ProcessId=5, ThreadId=7, ReturnThreadId=7,
                   EntryCore=1, ReturnCore=1, Start=18, Stop=70, ActiveCycleCount=28, ExclusiveCycleCount=2)
        anchors = SimpleNamespace(base=100, bounds={1: (110, 125), 2: (135, 145), 3: (160, 180)},
                                  complete_segments={1, 2, 3}, segment_scopes={i: (carrier, 1, 0, 0) for i in (1, 2, 3)})
        runs = {carrier: [(10, 25, 1, 1), (35, 45, 1, 1), (60, 80, 1, 1)]}
        args = bar, entry, returned, anchors, runs, {carrier: [12, 75]}, contexts
        result = interrupted_fiber_plot_details(*args, {1, 2, 3}, (4, 5))
        self.assertEqual(result, dict(RunningSpans=((10, 25), (35, 45), (60, 80)), LogicalRun=(12, 75),
                                      LogicalChildren=(4, 5), InclusiveOnly=True))
        witnesses = [dict(ticks=(20, 40), cycles=16, core=1), dict(ticks=(42, 68), cycles=10, core=1)]
        exact = interrupted_fiber_plot_details(*args, {1, 2, 3}, (4, 5), child_witnesses=witnesses)
        self.assertEqual(exact['ChildSpans'], [(20, 25), (35, 40), (42, 45), (60, 68)])
        self.assertNotIn('InclusiveOnly', exact)
        witnesses[1] = dict(witnesses[1], ticks=None)
        self.assertTrue(interrupted_fiber_plot_details(*args, {1, 2, 3}, (4, 5),
                                                       child_witnesses=witnesses)['InclusiveOnly'])
        self.assertIsNone(interrupted_fiber_plot_details(*args, {1, 3}, (4, 5)))
        contexts[3, carrier].append(dict(Start=20, Stop=22))
        self.assertIsNone(interrupted_fiber_plot_details(*args, {1, 2, 3}, (4, 5)))

    def test_plot_logical_leaf_requires_one_complete_owning_activation(self):
        carrier, logical_id = (5 << 32) | 7, (5 << 32) | 8
        scope = dict(pid=5, tid=7, segment=2, core=1, ult_id=8)
        entry = dict(scope, target=0x10, return_address=0x20, symbol='leaf')
        returned = dict(scope, function=0x10, target=0x20, trace_offset=9, elapsed_pa_stop_offset=9,
                        cycles=20, exclusive_cycles=20)
        bar = dict(ScheduledObjectTypeId=5, ScheduledObjectId=logical_id, ProcessId=5, ThreadId=7,
                   EntryCore=1, Start=14, Stop=34, CallId=2, FunctionAddress=0x10, FunctionName='leaf')
        anchors = SimpleNamespace(base=100, segment_scopes={2: (carrier, 1, 0, 0)},
                                  logical_runs={((5, logical_id), carrier): ((111, 135), (134, 150))})
        qualify = logical_function_plot_details
        self.assertIsNone(qualify(bar, entry, returned, (), anchors))
        anchors.logical_runs[((5, logical_id), carrier)] = ((111,), (135,))
        details = qualify(bar, entry, returned, (), anchors)
        self.assertEqual(details, dict(ChildSpans=[], LogicalRun=(11, 35)))
        tables = dict(CpuCapture=[dict(ClockRate=333000000)])
        plot = function_plot_report(tables, [dict(bar, **details)], 'leaf', (20, 31), 5, 7, metric='exclusive-time')
        point, = plot['points']
        self.assertEqual((point['scheduled_object_type_id'], point['scheduled_object_id'], point['duration_ticks']),
                         (5, logical_id, 11))
        self.assertIsNone(qualify(bar, entry, dict(returned, tid=9), (), anchors))
        self.assertIsNone(qualify(bar, entry, dict(returned, segment=3), (), anchors))
        self.assertIsNone(qualify(bar, entry, returned, (None,), anchors))
        anchors.segment_scopes.clear()
        self.assertIsNone(qualify(bar, entry, returned, (), anchors))

    def test_stock_entry_tie_drops_an_empty_invocation_without_changing_measured_time(self):
        scope = dict(pid=5, tid=7, core=0, segment=0, context_id=None)
        prior = dict(scope, kind='call', call_id=2, parent_call_id=1, target=0x20, return_address=0x32)
        preceding = dict(scope, kind='return', call_id=2, target=0x32, trace_offset=6,
                         elapsed_pa_stop_offset=6, elapsed_stop_pa_ticks=110)
        entry = dict(scope, kind='call', call_id=3, parent_call_id=1, target=0x10, return_address=0x34, trace_offset=7)
        leave = dict(scope, kind='return', call_id=3, target=0x34, trace_offset=8, elapsed_pa_stop_offset=8)
        stock = SimpleNamespace(selected=('leaf', 0x10), edge=lambda *_: (None, True))
        anchors = SimpleNamespace(base=100, bounds={0: (100, 160)})
        tables = dict(CpuCapture=[dict(ClockRate=333000000)])
        with TemporaryDirectory() as scratch:
            history = Path(scratch) / 'calls.jsonl'
            history.write_text(''.join(json.dumps(event) + '\n' for event in ({}, prior, preceding, entry, leave)))
            for predecessor, stop, expected in ((110, 11, []), (110, 12, [1]), (109, 11, [1])):
                with self.subTest(predecessor=predecessor, stop=stop):
                    clock = StockPaSlice(0, 4, 0)
                    clock.offsets.extend((6, 7, 8))
                    clock.ticks.extend((predecessor, 110, anchors.base + stop))
                    measured = dict(CallId=3, FunctionAddress=0x10, FunctionName='leaf', Start=10, Stop=stop,
                                    ProcessId=5, ThreadId=7, EntryCore=0)
                    bar = measured.copy()
                    with patch('pft_stock_callgraph.StockCallgraph', return_value=stock), \
                         patch('cpu_timeline.read_stock_chart_clocks', return_value={0: clock}):
                        apply_stock_function_chart_coordinates(None, None, history, [bar], anchors, 'leaf', 'ties')
                    plot = function_plot_report(tables, [bar], 'leaf', (10, 13), 5, 7)
                    self.assertEqual([item['duration_ticks'] for item in plot['points']], expected)
                    self.assertEqual((bar['Start'], bar['Stop']), (measured['Start'], measured['Stop']))
                    self.assertEqual(bar.get('StockPlotStart'), 11 if predecessor == 110 else None)

    def test_stock_chart_ignores_a_one_tick_predecessor_only_without_a_call_event(self):
        clock = StockPaSlice(0, 4, 0)
        clock.offsets.extend((4, 5, 6, 8, 10))
        clock.ticks.extend((107, 109, 109, 110, 140))
        anchors = SimpleNamespace(bounds={0: (100, 160)})
        stock = SimpleNamespace(edge=lambda *_: (None, True))
        owner = dict(pid=5, tid=7, core=0, segment=0, context_id=None)
        entry = dict(owner, trace_offset=8, return_address=0x2000, target=0x1000)
        returned = dict(owner, trace_offset=10, target=0x2000)
        prior = dict(owner, target=0x3000)
        seed = prior, dict(owner, trace_offset=4)
        args = entry, returned, seed, anchors, stock, {0: clock}
        self.assertIsNone(stock_chart_endpoints(*args))
        self.assertEqual(stock_chart_endpoints(*args, observed_edges={0: {4}}), (110, 140))
        self.assertIsNone(stock_chart_endpoints(*args, observed_edges={0: {4, 5}}))

    def test_stock_function_range_marks_the_active_frames_at_the_cutoff(self):
        leaf = dict(call_id=3, address=0x3000, name='leaf', children=[])
        child = dict(call_id=2, address=0x2000, name='child', children=[leaf])
        tree = dict(call_id=1, address=0x1000, name='caller', children=[child], pid=5, tid=7)
        spans = {1: (100, 125), 2: (107, 124), 3: (115, 120)}
        tables = dict(Process=[dict(ProcessId=5, ProcessName='app')],
                      Thread=[dict(ProcessThreadId=(5 << 32) | 7, ThreadName='worker')])
        fields = ('InclusiveTime', 'ExclusiveTime', 'ExclusiveCallCount', 'StockRangeFinalizedCallCount')
        for cutoff, expected in (
            (107, [(7, 7, 1, 1), (0, 0, 1, 1)]),
            (118, [(18, 7, 1, 1), (11, 8, 1, 1), (3, 3, 1, 1)]),
            (120, [(20, 7, 1, 1), (13, 8, 1, 1), (5, 5, 1, 0)]),
            (122, [(22, 7, 1, 1), (15, 10, 1, 1), (5, 5, 1, 0)]),
        ):
            with self.subTest(cutoff=cutoff):
                rows = [row for row in stock_clipped_subtree_records(tables, tree, spans, cutoff, runs=[(90, 140)])
                        if row['ObjectTypeId'] == 6]
                self.assertEqual([tuple(row[key] for key in fields) for row in rows], expected)
                self.assertEqual([row['InclusiveCallCount'] for row in rows], list(range(len(rows), 0, -1)))
                self.assertEqual([row['ParentFunctionRecordId'] for row in rows[1:]],
                                 [row['FunctionRecordId'] for row in rows[:-1]])

    def test_stock_function_range_charges_a_scheduler_gap_to_the_interrupted_child(self):
        child = dict(call_id=2, address=0x2000, name='child', children=[])
        tree = dict(call_id=1, address=0x1000, name='caller', children=[child], pid=5, tid=7)
        tables = dict(Process=[dict(ProcessId=5, ProcessName='app')],
                      Thread=[dict(ProcessThreadId=(5 << 32) | 7, ThreadName='worker')])
        spans = {1: (101, 151), 2: (110, 141)}
        runs = [(90, 121), (132, 160)]
        rows = stock_clipped_subtree_records(tables, tree, spans, 145, runs=runs)
        fields = ('InclusiveTime', 'ExclusiveTime', 'ExclusiveCallCount', 'StockRangeFinalizedCallCount')
        self.assertEqual([tuple(row[k] for k in fields) for row in rows if row['ObjectTypeId'] == 6],
                         [(33, 13, 1, 1), (20, 20, 1, 0)])

    def test_stock_function_wait_requires_the_proved_pft_handler_edges(self):
        owner = (5 << 32) | 7
        wait = dict(call_id=2, children=[], elided_call_ids=[3], exclusive_syscalls=1,
                    inclusive_pa_ticks=5, exclusive_pa_ticks=5)
        tree = dict(call_id=1, pid=5, tid=7, children=[wait], inclusive_syscalls=1, exclusive_syscalls=0,
                    inclusive_pa_ticks=60, exclusive_pa_ticks=55)
        calls = {}
        for call, first, last, parent in ((1, 10, 160, None), (2, 20, 115, 1)):
            base = dict(pid=5, tid=7, core=0)
            calls[call] = {'call': dict(base, segment=0, trace_offset=first, return_address=0x1000,
                                       parent_call_id=parent),
                           'return': dict(base, segment=1, trace_offset=last, target=0x1000,
                                          cycle_source='ptm_scheduled_syscall')}
        bounds = {0: (0, 25), 1: (100, 200)}
        anchors = SimpleNamespace(base=0, bounds=bounds, segment_scopes={i: (owner, 0, 1, 0) for i in bounds})
        clock = SimpleNamespace(endpoints=lambda a, b, window: (a, b) if window[0] <= a <= b <= window[1] else None)
        clocks = dict.fromkeys(bounds, clock)
        tables = dict(ThreadBar=[dict(ProcessThreadId=owner, CpuCoreId=0, Start=a, Stop=b)
                                 for a, b in bounds.values()])
        checked = stock_subtree_intervals(tree, calls, clocks, anchors, tables, {'3': [22, 112]})
        self.assertEqual(checked, ({1: (10, 160), 2: (20, 115)}, [(0, 25, 0), (100, 200, 0)],
                                   [(0, 22), (112, 200)], [[22, 112]]))
        for effects in ({}, {'3': [21, 112]}, {'2': [22, 112], '3': [22, 112]}):
            with self.subTest(effects=effects):
                self.assertIsNone(stock_subtree_intervals(tree, calls, clocks, anchors, tables, effects))

    def test_stock_function_wait_can_migrate_on_a_witnessed_open_syscall(self):
        owner = (5 << 32) | 7
        tree = dict(call_id=1, pid=5, tid=7, children=[], elided_call_ids=[], inclusive_syscalls=1,
                    exclusive_syscalls=1, inclusive_pa_ticks=5, exclusive_pa_ticks=5)
        calls = {1: {'call': dict(pid=5, tid=7, core=0, segment=0, trace_offset=20, return_address=0x1000),
                     'return': dict(pid=5, tid=7, core=1, segment=1, trace_offset=115, target=0x1000,
                                    cycle_source='ptm_scheduled_syscall')}}
        bounds = {0: (0, 25), 1: (100, 200)}
        anchors = SimpleNamespace(base=0, bounds=bounds, segment_scopes={0: (owner, 0, 1, 0), 1: (owner, 1, 1, 0)})
        clock = SimpleNamespace(endpoints=lambda a, b, window: (a, b) if window[0] <= a <= b <= window[1] else None)
        clocks = dict.fromkeys(bounds, clock)
        tables = dict(ThreadBar=[dict(ProcessThreadId=owner, CpuCoreId=i, Start=a, Stop=b)
                                 for i, (a, b) in bounds.items()])
        pair = {'1': [22, 112]}
        result = stock_subtree_intervals(tree, calls, clocks, anchors, tables, pair)
        self.assertEqual(result, ({1: (20, 115)}, [(0, 25, 0), (100, 200, 1)], [(0, 22), (112, 200)], [[22, 112]]))
        anchors.segment_scopes[1] = (owner, 1, 1, 3)
        self.assertIsNone(stock_subtree_intervals(tree, calls, clocks, anchors, tables, pair))

    def test_stock_function_migrating_caller_preserves_inline_and_blocking_children(self):
        owner = (5 << 32) | 7
        bounds = {0: (0, 25), 1: (100, 200)}
        anchors = SimpleNamespace(base=0, bounds=bounds, segment_scopes={0: (owner, 0, 1, 0), 1: (owner, 1, 1, 0)})
        clock = SimpleNamespace(endpoints=lambda a, b, window, **_: (a, b) if window[0] <= a <= b <= window[1] else None)
        tables = dict(ThreadBar=[dict(ProcessThreadId=owner, CpuCoreId=i, Start=a, Stop=b)
                                 for i, (a, b) in bounds.items()])
        children = [dict(call_id=i, children=[], elided_call_ids=[], exclusive_syscalls=1,
                         inclusive_pa_ticks=t, exclusive_pa_ticks=t) for i, t in ((2, 4), (3, 5))]
        tree = dict(call_id=1, pid=5, tid=7, children=children, inclusive_syscalls=2, exclusive_syscalls=0,
                    inclusive_pa_ticks=42, exclusive_pa_ticks=33)
        calls = {}
        for call, begin, end, dst in ((1, 10, 145, 1), (2, 13, 20, 0), (3, 20, 115, 1)):
            calls[call] = {'call': dict(pid=5, tid=7, core=0, segment=0, trace_offset=begin,
                                       return_address=0x1000, parent_call_id=None if call == 1 else 1),
                           'return': dict(pid=5, tid=7, core=dst, segment=dst, trace_offset=end, target=0x1000,
                                          cycle_source='ptm_scheduled_syscall' if dst else 'ptm_exception_boundaries')}
        pairs = {'2': [16, 19], '3': [22, 112]}
        clocks = dict.fromkeys(bounds, clock)
        _, runs, active, exclusions = stock_subtree_intervals(tree, calls, clocks, anchors, tables, pairs)
        self.assertEqual(runs, [(0, 25, 0), (100, 200, 1)])
        self.assertEqual(active, [(0, 16), (19, 22), (112, 200)])
        self.assertEqual(exclusions, list(pairs.values()))
        pairs['3'] = [27, 112]
        self.assertIsNone(stock_subtree_intervals(tree, calls, clocks, anchors, tables, pairs))

    def test_stock_function_range_keeps_sequential_syscall_windows_disjoint(self):
        owner = (5 << 32) | 7
        bounds = {0: (0, 25), 1: (100, 125), 2: (200, 300)}
        anchors = SimpleNamespace(base=0, bounds=bounds, segment_scopes={i: (owner, 0, 1, 0) for i in bounds})
        clock = SimpleNamespace(endpoints=lambda a, b, window, **_: (a, b) if window[0] <= a <= b <= window[1] else None)
        tables = dict(ThreadBar=[dict(ProcessThreadId=owner, CpuCoreId=0, Start=a, Stop=b)
                                 for a, b in bounds.values()])
        children = [dict(call_id=i, children=[], elided_call_ids=[], exclusive_syscalls=1,
                         inclusive_pa_ticks=ticks, exclusive_pa_ticks=ticks) for i, ticks in ((2, 4), (3, 8), (4, 11))]
        tree = dict(call_id=1, pid=5, tid=7, children=children, inclusive_syscalls=3, exclusive_syscalls=0,
                    inclusive_pa_ticks=55, exclusive_pa_ticks=32)
        calls = {}
        for call, begin, end, first, last in ((1, 10, 245, 0, 2), (2, 20, 112, 0, 1), (3, 117, 212, 1, 2),
                                               (4, 214, 230, 2, 2)):
            base = dict(pid=5, tid=7, core=0)
            calls[call] = {'call': dict(base, segment=first, trace_offset=begin, return_address=0x1000,
                                       parent_call_id=1 if call != 1 else None),
                           'return': dict(base, segment=last, trace_offset=end, target=0x1000,
                                          cycle_source='ptm_scheduled_syscall' if first != last else 'ptm_exception_boundaries')}
        effects = {'2': [22, 110], '3': [123, 210], '4': [215, 220]}
        clocks = dict.fromkeys(bounds, clock)
        _, _, active, handlers = stock_subtree_intervals(tree, calls, clocks, anchors, tables, effects)
        self.assertEqual(active, [(0, 22), (110, 123), (210, 215), (220, 300)])
        self.assertEqual(handlers, list(effects.values()))
        effects['3'] = [111, 210]
        self.assertIsNone(stock_subtree_intervals(tree, calls, clocks, anchors, tables, effects))

    def test_stock_function_range_keeps_nested_timer_owners_and_collapsed_wrapper_timers(self):
        owner = (5 << 32) | 7
        bounds = {0: (0, 25), 1: (100, 200)}
        anchors = SimpleNamespace(base=0, bounds=bounds, segment_scopes={i: (owner, 0, 1, 0) for i in bounds})
        clock = SimpleNamespace(endpoints=lambda a, b, window, **_: (a, b) if window[0] <= a <= b <= window[1] else None)
        clocks = dict.fromkeys(bounds, clock)
        tables = dict(ThreadBar=[dict(ProcessThreadId=owner, CpuCoreId=0, Start=a, Stop=b) for a, b in bounds.values()])
        wait = dict(call_id=3, children=[], elided_call_ids=[], inclusive_syscalls=1, exclusive_syscalls=1,
                    inclusive_pa_ticks=5, exclusive_pa_ticks=5)
        wrapper = dict(call_id=4, children=[], elided_call_ids=[7, 8, 9], inclusive_syscalls=2, exclusive_syscalls=2,
                       inclusive_pa_ticks=11, exclusive_pa_ticks=11)
        phase = dict(call_id=2, children=[wait, wrapper], inclusive_syscalls=3, exclusive_syscalls=0,
                     inclusive_pa_ticks=36, exclusive_pa_ticks=20)
        tree = dict(call_id=1, pid=5, tid=7, children=[phase], inclusive_syscalls=3, exclusive_syscalls=0,
                    inclusive_pa_ticks=56, exclusive_pa_ticks=20)
        calls = {}
        for call, parent, begin, end, segment in ((1, None, 10, 160, 0), (2, 1, 15, 145, 0),
                                                  (3, 2, 20, 115, 0), (4, 2, 120, 135, 1)):
            base = dict(pid=5, tid=7, core=0)
            calls[call] = {'call': dict(base, segment=segment, trace_offset=begin, return_address=0x1000,
                                       parent_call_id=parent),
                           'return': dict(base, segment=1, trace_offset=end, target=0x1000,
                                          cycle_source='ptm_scheduled_syscall' if segment == 0 else 'ptm_exception_boundaries')}
        effects = {'3': [22, 112], '7': [123, 125], '8': [127, 129], '9': [127, 129]}
        spans, runs, active, handlers = stock_subtree_intervals(tree, calls, clocks, anchors, tables, effects)
        self.assertEqual(spans, {1: (10, 160), 2: (15, 145), 3: (20, 115), 4: (120, 135)})
        self.assertEqual(runs, [(0, 25, 0), (100, 200, 0)])
        self.assertEqual(active, [(0, 22), (112, 123), (125, 127), (129, 200)])
        self.assertEqual(handlers, [[22, 112], [123, 125], [127, 129]])
        for invalid in (dict(effects, **{'3': [27, 112]}),
                        dict(effects, **{'8': [124, 129], '9': [124, 129]}),
                        {call: span for call, span in effects.items() if call not in ('8', '9')}):
            with self.subTest(effects=invalid):
                self.assertIsNone(stock_subtree_intervals(tree, calls, clocks, anchors, tables, invalid))

    def test_stock_range_counts_pending_syscalls_and_witnessed_irqs_by_function(self):
        pid, tid = 5, 7
        child = dict(call_id=2, address=0x2000, name='wait', children=[], elided_call_ids=[3],
                     exclusive_syscalls=1, inclusive_interrupts=1)
        tree = dict(call_id=1, address=0x1000, name='parent', children=[child], elided_call_ids=[],
                    pid=pid, tid=tid, exclusive_syscalls=0, inclusive_interrupts=1)
        selected = [(tree, {1: (10, 90), 2: (20, 80)}, [(10, 29), (40, 90)])]
        syscalls, interrupts = {'3': [29, 40]}, {'2': [70]}
        tables = dict(Process=[dict(ProcessId=pid, ProcessName='Title')],
                      Thread=[dict(ProcessThreadId=pid << 32 | tid, ThreadName='Worker')])
        for stop, counts in ((28, (0, 0)), (29, (1, 0)), (35, (1, 0)), (70, (1, 1))):
            with self.subTest(stop=stop):
                witness = stock_range_counters(selected, stop, syscalls, interrupts)
                self.assertEqual(witness, {1: (0, 0), 2: counts})
                _, process, _, parent, wait = stock_clipped_subtrees_records(tables, selected, stop, counters=witness)
                self.assertEqual(process['InclusiveSyscallCount'], counts[0])
                self.assertEqual(parent['InclusiveSyscallCount'], counts[0])
                self.assertEqual(parent['ExclusiveSyscallCount'], 0)
                self.assertEqual(wait['ExclusiveSyscallCount'], counts[0])
                self.assertEqual(parent['InclusiveInterruptCount'], counts[1])
                self.assertEqual(parent['ExclusiveInterruptCount'], counts[1])
        for timers, irqs in (({}, interrupts), (syscalls, {}), (syscalls, {'2': [81]})):
            with self.subTest(timers=timers, irqs=irqs):
                self.assertIsNone(stock_range_counters(selected, 70, timers, irqs))
        self.assertIsNone(stock_range_counters(selected, 91, syscalls, interrupts))

        getter = stock_following_frame(4, (0, 0x3000, 'getter', 16), 102)
        marker = stock_following_frame(5, (0, 0x4000, 'marker', 16))
        caller = dict(call_id=('stock_caller', 1), address=0x5000, name='caller', pid=pid, tid=tid,
                      children=[tree, getter, marker], stock_witnessed_syscall_starts=())
        spans = {**selected[0][1], caller['call_id']: (10, None), 4: (99, 105), 5: (106, None)}
        extended = [(caller, spans, [(10, 29), (40, 102), (104, 120)])]
        for stop, count in ((101, 1), (102, 2), (106, 2)):
            with self.subTest(bridge_cutoff=stop):
                witness = stock_range_counters(extended, stop, syscalls, interrupts)
                _, process, _, enclosing, *_ = stock_clipped_subtrees_records(tables, extended, stop, counters=witness)
                self.assertEqual(enclosing['InclusiveSyscallCount'], count)
                self.assertEqual(enclosing['ExclusiveSyscallCount'], 0)
                self.assertEqual(process['InclusiveInterruptCount'], 1)
                self.assertEqual(witness[5], (0, 0))
        getter['stock_witnessed_syscall_starts'] = (98,)
        self.assertIsNone(stock_range_counters(extended, 106, syscalls, interrupts))

    def test_marker_thread_filter_applies_each_process_include_before_exclude(self):
        threads = [dict(ProcessId=pid, ThreadId=tid, ProcessThreadId=pid << 32 | tid)
                   for pid, tid in ((1, 1), (1, 2), (1, 3), (2, 1), (2, 2), (3, 1))]
        ids = [row['ProcessThreadId'] for row in threads]
        tables = dict(Thread=threads, Process=(),
                      ThreadBar=[dict(ProcessThreadId=owner) for owner in ids],
                      UserMarkerBar=[dict(ScheduledObjectTypeId=3, ScheduledObjectId=owner) for owner in ids],
                      ScheduledObject=[dict(ObjectTypeId=3, ObjectId=owner) for owner in ids])
        filtered = marker_thread_tables(tables, [(1, 1), (1, 2)], [(1, 2), (2, 1)])
        expected = [ids[i] for i in (0, 1, 4, 5)]
        for table, key in (('Thread', 'ProcessThreadId'), ('ThreadBar', 'ProcessThreadId'),
                           ('UserMarkerBar', 'ScheduledObjectId'), ('ScheduledObject', 'ObjectId')):
            self.assertEqual([row[key] for row in filtered[table]], expected)
            self.assertEqual([row[key] for row in tables[table]], ids)

    def test_marker_chart_ranks_exclusive_switches_at_selected_run_starts(self):
        tables = dict(CpuCapture=[dict(ClockRate=333000000, GameProcessId=5)],
                      Process=[dict(ProcessId=5, ProcessName='app')],
                      Thread=[dict(ProcessThreadId=17, ProcessId=5, ThreadId=7)],
                      ScheduledObject=[dict(ObjectTypeId=3, ObjectId=17, ObjectName='worker', ProcessId=5)],
                      ThreadBar=[dict(ProcessThreadId=17, Start=a, Stop=b) for a, b in ((0, 25), (30, 50))],
                      UserMarkerBar=[dict(ScheduledObjectTypeId=3, ScheduledObjectId=17, UserMarkerName=name,
                                          Start=a, Stop=b, StackLevel=depth)
                                     for name, a, b, depth in (('outer', 10, 45, 0), ('inner', 20, 40, 1))])
        add_marker_records(tables, defaultdict(int), window=(30, 35), pid=5, tid=7)
        report = marker_ranking(tables, 'context-switches', view='chart')
        self.assertEqual(report['markers'], [dict(UserMarkerName='inner', ContextSwitchCount=1),
                                             dict(UserMarkerName='outer', ContextSwitchCount=0)])
        add_marker_records(tables, defaultdict(int), window=(31, 35), pid=5, tid=7)
        rows = marker_ranking(tables, 'context-switches', view='chart')['markers']
        self.assertEqual([r['ContextSwitchCount'] for r in rows], [0, 0])

    def test_function_plot_keeps_original_pa_coordinates_and_clips_duration(self):
        tables = {'CpuCapture': [{'ClockRate': 333000000}]}
        bars = [dict(CallId=i, ProcessId=5, ThreadId=tid, FunctionAddress=address, FunctionName='leaf',
                     EntryCore=2, Start=start, Stop=stop)
                for i, tid, address, start, stop in ((1, 7, 0x10, 11, 17), (2, 7, 0x10, 19, 25),
                                                      (3, 7, 0x10, 26, 35), (4, 8, 0x10, 21, 28),
                                                      (5, 7, 0x30, 28, 32))]
        report = function_plot_report(tables, bars, '0x10', (15, 31), 5, 7)
        self.assertEqual(report['duration_ticks'], 13)
        self.assertEqual([(p['CallId'], p['start_ticks'], p['selected_start_ticks'],
                           p['selected_stop_ticks'], p['duration_ticks']) for p in report['points']],
                         [(2, 19, 19, 25, 6), (3, 26, 26, 31, 5), (1, 11, 15, 17, 2)])
        self.assertEqual(function_plot_report(tables, bars, 'leaf', (17, 19), 5, 7)['points'], [])

    def test_collapsed_function_time_uses_selected_occurrences_and_preserves_unknown_self(self):
        tables = {'CpuCapture': [dict(ClockRate=333000000, GameProcessId=5)]}
        leaf = dict(CallId=1, ProcessId=5, ThreadId=7, FunctionAddress=0x10, FunctionName='outer',
                    EntryCore=0, Start=10, Stop=45, RunningSpans=((10, 20), (30, 45)), ChildSpans=((30, 36),))
        bars = [leaf, dict(leaf, CallId=2, Start=50, Stop=60, RunningSpans=((50, 60),), ChildSpans=(),
                            InclusiveOnly=True),
                dict(leaf, CallId=3, FunctionAddress=0x20, FunctionName='other', Start=60, Stop=75,
                     RunningSpans=((60, 75),), ChildSpans=())]
        window = 15, 70
        expected = {'total-time': 40, 'inclusive-time': 30, 'exclusive-time': None}
        for metric, ticks in expected.items():
            with self.subTest(metric=metric):
                chart = function_chart_report(tables, bars, (), '', window, 5, 7, metric=metric)
                self.assertEqual(chart['unit'], 'pa-ticks')
                self.assertEqual({row['name']: row['value'] for row in chart['rows']}, {'outer': ticks, 'other': 10})
        chart = function_chart_report(tables, bars, (), '0x10', (12, 36), 5, 7, metric='exclusive-time')
        self.assertEqual(chart['rows'], [dict(name='outer', address=0x10, value=8)])
        chart = function_chart_report(tables, bars, (), 'outer', (20, 30), 5, 7, metric='total-time')
        self.assertEqual(chart['rows'], [])

    def test_return_started_chart_counts_seeded_callers_and_observed_entries(self):
        outer, inner, earlier, later = (('outer', 0x100), ('inner', 0x200), ('older', 0x300), ('newer', 0x400))
        events = [('return', 3, 2, earlier, inner), ('call', 4, 2, later, inner),
                  ('return', 4, 2, later, inner), ('return', 2, 1, inner, outer)]
        self.assertEqual(stock_return_started_counts(events), {inner: 1, later: 1, outer: 1})
        self.assertEqual(stock_return_started_counts(events[:2]), {inner: 1, later: 1})
        self.assertIsNone(stock_return_started_counts(events[1:]))
        self.assertIsNone(stock_return_started_counts([*events[:2], ('return', 5, 2, later, inner)]))
        self.assertIsNone(stock_return_started_counts([events[0], ('call', 4, 2, later, outer)]))

    def test_return_started_chart_requires_verified_flow_after_the_outer_return(self):
        def event(kind, call, segment, at, target, **fields):
            return dict(kind=kind, call_id=call, segment=segment, trace_offset=at, pid=1, tid=2,
                        target=target, **fields)

        outer = event('return', 1, 1, 3, 90)
        history = [
            event('call', 1, 0, 1, 100, call_site=90, parent_call_id=None),
            event('call', 2, 0, 2, 110, call_site=100, parent_call_id=1),
            event('return', 2, 0, 3, 100),
            event('call', 3, 0, 4, 120, call_site=100, parent_call_id=1),
            event('return', 3, 1, 2, 100), outer,
        ]
        names = {90: 'parent', 100: 'caller', 110: 'earlier', 120: 'wait'}
        children = [dict(call_id=2, address=110, name='earlier', children=[], elided_call_ids=[]),
                    dict(call_id=3, address=120, name='wait', children=[], elided_call_ids=[])]
        graph = dict(invocations=[dict(call_id=1, address=100, name='caller', children=children,
                                       inclusive_syscalls=1, inclusive_interrupts=0)], syscall_intervals={})
        runs = [(10, 50, 0), (60, 100, 1)]
        spans = {1: (10, 80), 2: (15, 30), 3: (32, 70)}
        clocks = {0: SimpleNamespace(offsets=(1, 2, 3, 4), ticks=(10, 15, 30, 32)),
                  1: SimpleNamespace(offsets=(1, 2, 3, 4), ticks=(65, 70, 80, 90))}

        def selection(_document, _tables, window):
            return SimpleNamespace(start=window[0], stop=window[1], bounds={0: (10, 50), 1: (60, 100)},
                                   segment_scopes={0: (1, 0, 2, 0), 1: (1, 1, 2, 0)})

        def selected_syscalls(node, _timers):
            return [(40, 65)] if node['call_id'] == 3 else []

        with TemporaryDirectory() as directory:
            path = Path(directory) / 'call-history.jsonl'
            path.write_text(''.join(json.dumps(row) + '\n' for row in [{}, *history]))
            with (patch('cpu_hierarchy.PftWindow', side_effect=selection),
                  patch('cpu_hierarchy.stock_range_segments', return_value={(1, 2): (0, 1)}),
                  patch('cpu_hierarchy.stock_subtree_intervals', return_value=(spans, runs, None, None)),
                  patch('cpu_hierarchy.stock_owned_syscall_intervals', side_effect=selected_syscalls),
                  patch('cpu_timeline.read_stock_chart_clocks', return_value=clocks),
                  patch('pft_stock_callgraph.StockCallgraph'),
                  patch('cpu_timeline.stock_chart_symbol', side_effect=lambda _, address: (names[address], address)),
                  patch('cpu_timeline.stock_terminal_caller_flow', return_value=True),
                  patch('cpu_timeline.stock_return_wait_packets', return_value=True),
                  patch('cpu_hierarchy.stock_physical_return_gap', return_value=True) as gap):
                def counts(stop):
                    return stock_return_started_wait(None, {}, path, Path('decoder'), (25, stop), 1, 2, lambda _: graph)

                at_return = counts(80)
                self.assertEqual(at_return[('parent', 90)], (1, 0, 0))
                gap.assert_not_called()
                self.assertEqual(counts(81), at_return)
                self.assertEqual(gap.call_args.args[4], outer)
                self.assertEqual(gap.call_args.args[-3].stop, 81)
                self.assertEqual(gap.call_args.args[-2:], (clocks[1], 80))
                gap.return_value = False
                self.assertIsNone(counts(81))

    def test_return_started_counter_counts_syscall_on_the_current_observed_frame(self):
        parent, early, wait = ('parent', 0x100), ('early', 0x200), ('wait', 0x300)
        entered = [('return', 2, 1, early, parent), ('call', 3, 1, wait, parent)]
        trap = 'syscall', 3, 1, wait, parent
        syscalls = defaultdict(int)
        self.assertEqual(stock_return_started_counts([*entered, trap], syscalls=syscalls),
                         {parent: 1, wait: 1})
        self.assertEqual(syscalls, {wait: 1})
        self.assertIsNone(stock_return_started_counts([entered[0], trap], syscalls=defaultdict(int)))

    def test_return_started_counter_keeps_the_caller_across_repeated_syscall_children(self):
        parent, prior, wait, inline = ('parent', 0x100), ('prior', 0x200), ('wait', 0x300), ('inline', 0x400)
        events = [('return', 2, 1, prior, parent)]
        for call, symbol in ((3, wait), (4, wait), (5, inline)):
            events.extend((kind, call, 1, symbol, parent) for kind in ('call', 'syscall', 'return'))
        syscalls = defaultdict(int)
        self.assertEqual(stock_return_started_counts(events, syscalls=syscalls), {parent: 1, wait: 2, inline: 1})
        self.assertEqual(syscalls, {wait: 2, inline: 1})

    def test_return_started_counter_counts_irqs_only_on_the_selected_active_frame(self):
        parent, prior, active = ('parent', 0x100), ('prior', 0x200), ('active', 0x300)
        entered = [('return', 2, 1, prior, parent), ('call', 3, 1, active, parent)]
        interrupt = ('irq', 3, 1, active, parent)
        interrupts = defaultdict(int)
        self.assertEqual(stock_return_started_counts(
            [*entered, interrupt, interrupt, ('return', 3, 1, active, parent)], interrupts=interrupts),
            {parent: 1, active: 1})
        self.assertEqual(interrupts, {active: 2})
        self.assertIsNone(stock_return_started_counts([entered[0], interrupt], interrupts=defaultdict(int)))

    def test_collapsed_charts_dispatch_cli_metrics_and_preserve_irq_alias_boundary(self):
        def node(identifier, parent, name, address, owner, calls, syscalls, interrupts):
            return dict(FunctionRecordId=identifier, ParentFunctionRecordId=parent,
                        ObjectTypeId=6, ObjectId=address, ObjectName=name, ScheduledObjectTypeId=3,
                        ScheduledObjectId=owner, ExclusiveCallCount=calls, ExclusiveSyscallCount=syscalls,
                        InclusiveInterruptCount=interrupts, ExclusiveInterruptCount=interrupts)

        tables = dict(CpuCapture=[dict(CaptureId=1, ExportSchemaVersion=8, ClockRate=333000000, GameProcessId=5)],
                      Process=[dict(ProcessId=5, ProcessName='app')],
                      Thread=[dict(ProcessThreadId=17, ProcessId=5, ThreadId=7),
                              dict(ProcessThreadId=18, ProcessId=5, ThreadId=8)],
                      ScheduledObject=[dict(ObjectTypeId=3, ObjectId=17, ObjectName='app', ProcessId=5)],
                      FunctionRecord=[node(1, 0, 'outer', 0x10, 17, 1, 2, 7),
                                      node(2, 1, 'inner', 0x20, 17, 4, 1, 6),
                                      node(3, 1, 'tail', 0x30, 17, 2, 0, 1),
                                      node(4, 0, 'outer', 0x10, 18, 5, None, 2),
                                      node(5, 4, 'unknown', 0x40, 18, 1, 0, None)],
                      ThreadBar=[dict(ThreadBarId=i, ProcessThreadId=17, CpuCoreId=0, Start=a, Stop=b)
                                 for i, (a, b) in enumerate(((0, 25), (30, 50)), start=1)],
                      UserMarkerBar=[dict(UserMarkerBarId=i, ScheduledObjectTypeId=3, ScheduledObjectId=17,
                                          UserMarkerName=name, Start=a, Stop=b, StackLevel=depth)
                                     for i, (name, a, b, depth) in enumerate(
                                         (('outer', 10, 45, 0), ('inner', 20, 40, 1)), start=1)])
        with TemporaryDirectory() as scratch:
            path = Path(scratch) / 'saved.xml'
            with path.open('wb') as stream:
                write_xml(tables, stream)
            occam = [sys.executable, '-B', str(Path(__file__).resolve().parents[1] / 'occam.py'), str(path)]
            chart = Path(scratch) / 'bar.csv'
            command = [*occam, '--function-chart', '--chart-metric', 'interrupts', '--tid', '7', '--report', str(chart)]
            result = subprocess.run(command, check=True, capture_output=True, text=True)
            report = json.loads(result.stdout)['function_chart']
            self.assertEqual((report['unit'], report['source']), ('count', 'saved_function_records'))
            self.assertEqual([(row['name'], row['value']) for row in report['rows']],
                             [('inner', 6), ('tail', 1), ('outer', 0)])
            with chart.open(newline='') as stream:
                self.assertEqual([(row['name'], row['value']) for row in csv.DictReader(stream)],
                                 [('inner', '6'), ('tail', '1'), ('outer', '0')])
            for metric, expected in (('calls', 6), ('syscalls', None), ('interrupts', None)):
                result = subprocess.run([*occam, '--function-chart', '0x10', '--chart-metric', metric],
                                        check=True, capture_output=True, text=True)
                rows = json.loads(result.stdout)['function_chart']['rows']
                self.assertEqual(rows, [dict(name='outer', address=0x10, value=expected)])
            expected = {'total-time': [('outer', 24), ('inner', 20)],
                        'inclusive-time': [('outer', 19), ('inner', 15)],
                        'exclusive-time': [('inner', 15), ('outer', 4)],
                        'calls': [('inner', 1), ('outer', 1)],
                        'context-switches': [('inner', 1), ('outer', 0)]}
            for metric, rows in expected.items():
                with self.subTest(metric=metric):
                    result = subprocess.run([*occam, '--marker-chart', '--chart-metric', metric, '--range', '16:40'],
                                            check=True, capture_output=True, text=True)
                    actual = json.loads(result.stdout)['marker_chart']['rows']
                    self.assertEqual([(row['name'], row['value']) for row in actual], rows)
            refused = subprocess.run([*occam, '--function-chart', '--chart-metric', 'syscalls', '--range', '16:40'],
                                     capture_output=True, text=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn('require --stock-function-range', refused.stderr)

    def test_ranged_native_function_chart_counters_default_to_stock_function_range(self):
        # Ranged native function-chart counters only have a stock-range
        # projection in Occam, so occam.py enables stock_function_range by
        # default when native RZR timing, --range, and --tid are provided.
        from contextlib import redirect_stdout
        import hashlib
        from io import StringIO
        import occam
        from rzr_write import Executable, cpu_document

        pid, tid, base = 0x10009, 0x40010003, 0x81000000
        image = Executable('app', 'app', 1, 1, ((base, bytes(16)),), ((base, 'work', 8),))
        config = dict(etmcr=0x10001000, mode=5, timestamp_period=0xffff, counter_period=0)
        scheduled = [dict(kind='scheduled', start_ticks=100, stop_ticks=200, core=0, priority=160)]
        raw_rzr = cpu_document(pid, 'Game', 90, 200, {tid: {2: scheduled}}, config, image, 1)
        header = dict(kind='pft_metadata', version=1, format='rzr',
                      capture_sha256=hashlib.sha256(raw_rzr).hexdigest(), segments=[])

        def fake_run(command, **_):
            Path(command[command.index('--calls') + 1]).write_text(json.dumps(header) + '\n', encoding='utf-8')
            return SimpleNamespace(returncode=0, stdout='{}')

        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            rzr, chart_csv = root / 'trace.rzr', root / 'chart.csv'
            rzr.write_bytes(raw_rzr)
            out = StringIO()
            with patch('occam.subprocess.run', side_effect=fake_run), \
                    patch('cpu_timeline.stock_return_started_window', return_value={('work', base): 3}) as window, \
                    redirect_stdout(out):
                occam.main([str(rzr), '--pft-decoder', str(root / 'ptm_decode'), '--function-chart',
                            '--chart-metric', 'calls', '--range', '10:90', '--tid', hex(tid),
                            '--report', str(chart_csv)])
            window.assert_called_once()
            report = json.loads(out.getvalue())['function_chart']
            self.assertEqual(report['source'], 'stock_return_started')
            self.assertEqual(report['rows'], [dict(name='work', address=base, value=3)])
            with chart_csv.open(newline='', encoding='utf-8') as stream:
                self.assertEqual([(row['name'], row['value']) for row in csv.DictReader(stream)], [('work', '3')])

    def test_function_chart_includes_only_verified_logical_counter_owners(self):
        tables = dict(CpuCapture=[dict(ClockRate=333000000, GameProcessId=5)],
                      Thread=[dict(ProcessThreadId=17, ProcessId=5, ThreadId=7)])
        records = [
            dict(ObjectTypeId=6, ObjectId=0x100, ObjectName='task', ScheduledObjectTypeId=3,
                 ScheduledObjectId=17, ExclusiveCallCount=1, ExclusiveSyscallCount=0),
            dict(ObjectTypeId=6, ObjectId=0x100, ObjectName='task', ScheduledObjectTypeId=4,
                 ScheduledObjectId=21, ExclusiveCallCount=2),
            dict(ObjectTypeId=6, ObjectId=0x100, ObjectName='task', ScheduledObjectTypeId=5,
                 ScheduledObjectId=21, ExclusiveCallCount=7),
        ]
        arguments = tables, (), records, 'task', (10, 20), 5, None
        native = function_chart_report(*arguments, metric='calls', logical_scopes={(4, 21)})
        ordinary = function_chart_report(*arguments, metric='calls')
        unavailable = function_chart_report(*arguments, metric='syscalls', logical_scopes={(4, 21)})
        self.assertEqual([row['value'] for row in native['rows']], [3])
        self.assertEqual([row['value'] for row in ordinary['rows']], [1])
        self.assertEqual([row['value'] for row in unavailable['rows']], [None])

    def test_function_plot_filters_the_captured_process_physical_threads(self):
        tables = {'CpuCapture': [dict(ClockRate=333000000, GameProcessId=5)]}
        bars = [dict(CallId=call, ProcessId=pid, ThreadId=tid, FunctionAddress=0x10,
                     FunctionName='leaf', EntryCore=2, Start=start, Stop=stop)
                for call, pid, tid, start, stop in ((1, 5, 7, 10, 18), (2, 5, 8, 14, 20),
                                                    (3, 5, 9, 15, 20), (4, 6, 7, 13, 20))]
        filters = dict(include_threads=((5, 7), (5, 8), (6, 7)), exclude_threads=((5, 8),))
        report = function_plot_report(tables, bars, 'leaf', (12, 19), None, None, **filters)
        self.assertEqual((report['pid'], report['duration_ticks']), (5, 11))
        self.assertEqual([(row['CallId'], row['tid'], row['start_ticks']) for row in report['points']],
                         [(1, 7, 10), (2, 8, 14)])
        self.assertEqual(report['thread_filter'], {'include': [(5, 7), (5, 8), (6, 7)], 'exclude': [(5, 8)]})
        self.assertEqual(function_plot_report(tables, bars, 'leaf', (12, 19), 6, None, **filters)['points'], [])
        self.assertEqual([row['CallId'] for row in function_plot_report(tables, bars, 'leaf', (12, 19), 6, 7)['points']],
                         [4])
        with self.assertRaisesRegex(ValueError, 'recorded game process ID'):
            function_plot_report({'CpuCapture': [{}]}, bars, 'leaf', (12, 19), None, None, **filters)

    def test_function_plot_uses_a_proved_stock_start_before_range_clipping(self):
        tables = {'CpuCapture': [{'ClockRate': 333000000}]}
        bar = dict(CallId=1, ProcessId=5, ThreadId=7, FunctionAddress=0x10, FunctionName='leaf',
                   EntryCore=2, Start=11, Stop=17, StockPlotStart=12)
        point, = function_plot_report(tables, [bar], 'leaf', (11, 15), 5, 7)['points']
        self.assertEqual((point['start_ticks'], point['stop_ticks'], point['measured_start_ticks'],
                          point['selected_start_ticks'], point['duration_ticks']), (12, 17, 11, 12, 3))
        self.assertEqual(point['start_source'], 'stock_entry_tie')
        self.assertEqual(function_plot_report(tables, [bar], 'leaf', (11, 12), 5, 7)['points'], [])

    def test_function_finder_uses_elapsed_overlap_and_process_thread_visibility(self):
        tables = {'CpuCapture': [dict(GameProcessId=5, ClockRate=100)]}

        def call(identity, pid, tid, start, stop, **extra):
            return dict(CallId=identity, ProcessId=pid, ThreadId=tid, ScheduledObjectTypeId=3, EntryCore=0,
                        FunctionName='leaf', FunctionAddress=0x81000000, Start=start, Stop=stop, **extra)

        bars = [call(1, 5, 7, 10, 40, RunningSpans=((10, 20), (38, 40))),
                call(2, 5, 8, 0, 60), call(3, 6, 7, 25, 36), call(4, 6, 8, 29, 30)]
        filtered = dict(include_threads=((5, 7),), exclude_threads=((5, 7),))
        result = function_search_report(tables, bars, '0x81000001', (30, 35), **filtered)
        self.assertEqual([(r['CallId'], r['duration_ticks'], r['selected_duration_ticks']) for r in result['matches']],
                         [(1, 30, 5), (3, 11, 5)])
        self.assertEqual(result['thread_filter'], dict(include=[(5, 7)], exclude=[(5, 7)]))
        self.assertEqual(function_plot_report(tables, bars[:1], 'leaf', (30, 35), 5, 7)['points'], [])
        unfiltered = function_search_report(tables, bars, 'leaf', (30, 35), limit=1)
        self.assertEqual((unfiltered['total_matches'], unfiltered['matches'][0]['CallId']), (3, 2))
        self.assertEqual(function_search_report(tables, bars, 'leaf', (60, 61))['matches'], [])

        adjusted = dict(bars[0], StockPlotStart=7, StockPlotStop=42, StockPlotSource='stock_irq_clock')
        row, = function_search_report(tables, [adjusted], 'leaf', (7, 10))['matches']
        self.assertEqual((row['start_ticks'], row['stop_ticks'], row['coordinate_source']), (7, 42, 'stock'))
        self.assertEqual((row['measured_start_ticks'], row['measured_stop_ticks']), (10, 40))
        self.assertEqual(function_search_report(tables, bars[:1], 'leaf', (7, 10))['matches'], [])
        with self.assertRaisesRegex(ValueError, 'more than one recorded address'):
            function_search_report(tables, [bars[0], dict(bars[2], FunctionAddress=0x90000000)], 'leaf')
        # The original index is ordered by entry time, but its lower bound
        # compares return ticks even when recursive invocations overlap.
        recursive = [call(6, 5, 7, 30, 40), call(5, 5, 7, 10, 100)]
        self.assertEqual([r['CallId'] for r in function_search_report(tables, recursive, 'leaf', (15, 20))['matches']],
                         [5])
        self.assertEqual(function_search_report(tables, recursive, 'leaf', (50, 60))['matches'], [])

    def test_stock_irq_chart_subtracts_both_children_and_keeps_unmeasured_bounds(self):
        left = dict(call_id=2, inclusive_pa_ticks=40, exclusive_pa_ticks=40, children=[])
        right = dict(call_id=3, inclusive_pa_ticks=30, exclusive_pa_ticks=30, children=[])
        parent = dict(call_id=1, inclusive_pa_ticks=110, exclusive_pa_ticks=40, children=[left, right])
        intervals = {1: (110, 290), 2: (120, 210), 3: (230, 280)}
        runs = ((100, 150), (200, 240), (260, 300))
        frames = (parent, left, right)
        self.assertIsNone(stock_chart_running_spans(frames, intervals, runs[::2]))
        spans = stock_chart_running_spans(frames, intervals, runs)
        self.assertEqual(spans[2], [(120, 150), (200, 210)])
        self.assertEqual(spans[3], [(230, 240), (260, 280)])
        tables = {'CpuCapture': [{'ClockRate': 333000000}]}
        bar = dict(CallId=1, ProcessId=5, ThreadId=7, FunctionAddress=0x10, FunctionName='parent', EntryCore=2,
                   Start=None, Stop=None, StockPlotStart=110, StockPlotStop=290, StockPlotSource='stock_irq_clock',
                   RunningSpans=runs, StockChildSpans=spans[2] + spans[3])
        point, = function_plot_report(tables, [bar], 'parent', (130, 280), 5, 7, metric='exclusive-time')['points']
        self.assertEqual((point['duration_ticks'], point['start_ticks'], point['stop_ticks']), (20, 110, 290))
        self.assertIsNone(point['measured_start_ticks'])
        self.assertIsNone(point['measured_stop_ticks'])

    def test_stock_wait_subtree_includes_the_handler_in_both_running_totals(self):
        wait = dict(call_id=2, inclusive_pa_ticks=37, exclusive_pa_ticks=37, children=[])
        leaf = dict(call_id=3, inclusive_pa_ticks=30, exclusive_pa_ticks=30, children=[])
        root = dict(call_id=1, inclusive_pa_ticks=107, exclusive_pa_ticks=40, children=[wait, leaf])
        frames = (root, wait, leaf)
        intervals = {1: (110, 290), 2: (120, 210), 3: (230, 280)}
        runs = ((100, 150), (200, 240), (260, 300))
        self.assertIsNone(stock_chart_running_spans(frames, intervals, runs))
        spans = stock_chart_running_spans(frames, intervals, runs, waiter=2)
        self.assertEqual(sum(b - a for a, b in spans[2]), 40)
        self.assertEqual(sum(b - a for a, b in spans[1]), 110)
        self.assertIsNone(stock_chart_running_spans(frames, intervals, runs, waiter=3))

    def test_function_plot_clips_to_two_complete_recorded_thread_runs(self):
        tables = {'CpuCapture': [{'ClockRate': 333000000}]}
        bar = dict(CallId=7, ProcessId=5, ThreadId=7, FunctionAddress=0x100, FunctionName='leaf',
                   EntryCore=2, Start=15, Stop=85, ScheduledObjectTypeId=3, ScheduledObjectId=17, ReturnThreadId=7,
                   ReturnCore=2, ActiveCycleCount=35, ExclusiveCycleCount=35)
        entry = dict(segment=4, symbol='leaf')
        returned = dict(segment=5, pid=5, cycle_source='ptm_scheduled_interrupt', exclusive_interrupts=1)
        scope = (17, 2, 8, 0)
        anchors = SimpleNamespace(base=1000, complete_segments={4, 5}, bounds={4: (1010, 1040), 5: (1060, 1090)},
                                  segment_scopes={4: scope, 5: scope})
        first, second = (10, 40, 2, 1), (60, 90, 2, 4)
        bar['RunningSpans'] = interrupted_plot_runs(bar, entry, returned, anchors, (first, second), (), {4, 5})
        self.assertEqual(bar['RunningSpans'], ((10, 40), (60, 90)))
        for runs in ((first,), ((10, 40, 2, 255), second), (first, (45, 55, 2, 1), second)):
            self.assertIsNone(interrupted_plot_runs(bar, entry, returned, anchors, runs, (), {4, 5}))
        self.assertIsNone(interrupted_plot_runs(bar, entry, returned, anchors, (first, second), (50,), {4, 5}))
        for metric in ('inclusive-time', 'exclusive-time'):
            point, = function_plot_report(tables, [bar], 'leaf', (36, 68), 5, 7, metric=metric)['points']
            self.assertEqual((point['start_ticks'], point['duration_ticks']), (15, 12))
            self.assertEqual(function_plot_report(tables, [bar], 'leaf', (40, 60), 5, 7, metric=metric)['points'], [])
        duration = function_plot_report(tables, [bar], 'leaf', (36, 68), 5, 7, metric='duration')
        point, = duration['points']
        self.assertEqual((point['start_ticks'], point['duration_ticks']), (15, 32))
        self.assertEqual(function_plot_report(tables, [bar], 'leaf', (40, 60), 5, 7, metric='duration')['points'], [])
        adjusted = dict(bar, StockPlotStart=11, StockPlotSource='stock_irq_clock')
        point, = function_plot_report(tables, [adjusted], 'leaf', (10, 85), 5, 7)['points']
        self.assertEqual((point['start_ticks'], point['measured_start_ticks'], point['duration_ticks']), (11, 15, 54))
        self.assertEqual(point['start_source'], 'stock_irq_clock')
        self.assertEqual(function_plot_report(tables, [adjusted], 'leaf', (40, 60), 5, 7)['points'], [])
        anchors.complete_segments.add(6)
        anchors.bounds[6] = (1045, 1055)
        anchors.segment_scopes[6] = scope
        three_runs = (first, (45, 55, 2, 1), second)
        good = interrupted_plot_runs(bar, entry, returned, anchors, three_runs, (), {4, 5, 6})
        self.assertEqual(good, ((10, 40), (45, 55), (60, 90)))
        self.assertIsNone(interrupted_plot_runs(bar, entry, returned, anchors, three_runs, (), {4, 5}))
        anchors.segment_scopes[6] = (17, 2, 8, 1)
        self.assertIsNone(interrupted_plot_runs(bar, entry, returned, anchors, three_runs, (), {4, 5, 6}))

    def test_blocking_function_plot_subtracts_only_the_child_running_parts(self):
        tables = {'CpuCapture': [{'ClockRate': 333000000}]}
        parent = dict(CallId=7, ProcessId=5, ThreadId=7, FunctionAddress=0x100, FunctionName='parent',
                      EntryCore=2, Start=15, Stop=85, ActiveCycleCount=20, ExclusiveCycleCount=10,
                      ScheduledObjectId=17, EntrySegment=4, ReturnSegment=5, ContextId=None)
        child = dict(parent, CallId=8, Start=20, Stop=80, ActiveCycleCount=10)
        entry = dict(segment=4)
        returned = dict(segment=5, cycle_source='ptm_scheduled_syscall')
        syscall_return = dict(returned, exclusive_syscalls=1)
        runs = ((10, 40), (60, 90))
        syscalls = ((30, 65),)
        child.update(interrupted_plot_details(child, entry, syscall_return, (), runs, syscalls))
        details = interrupted_plot_details(parent, entry, returned, (child,), runs, syscalls)
        self.assertEqual(details, dict(RunningSpans=runs, ChildSpans=((20, 40), (60, 80))))
        for bars in ((), ((30, 38),), syscalls * 2):
            self.assertIsNone(interrupted_plot_details(child, entry, syscall_return, (), runs, bars))
        for children in ((None,), (dict(child, EntrySegment=9),), (dict(child, ActiveCycleCount=9),)):
            self.assertIsNone(interrupted_plot_details(parent, entry, returned, children, runs, syscalls))
        reported = dict(parent, **details)
        inclusive = function_plot_report(tables, [reported], 'parent', (18, 82), 5, 7)
        exclusive = function_plot_report(tables, [reported], 'parent', (18, 82), 5, 7, metric='exclusive-time')
        self.assertEqual((inclusive['duration_ticks'], exclusive['duration_ticks']), (44, 4))
        self.assertEqual((inclusive['points'][0]['start_ticks'], exclusive['points'][0]['start_ticks']), (15, 15))
        stock = dict(reported, StockPlotStart=14, StockPlotStop=86, StockPlotSource='stock_wait_clock',
                     StockChildSpans=((20, 40), (60, 76)))
        adjusted, = function_plot_report(tables, [stock], 'parent', (18, 82), 5, 7, metric='exclusive-time')['points']
        self.assertEqual((adjusted['start_ticks'], adjusted['stop_ticks'], adjusted['duration_ticks']), (14, 86, 8))
        self.assertEqual((adjusted['measured_start_ticks'], adjusted['measured_stop_ticks']), (15, 85))
        self.assertEqual(function_plot_report(tables, [reported], 'parent', (76, 80), 5, 7,
                                              metric='exclusive-time')['points'], [])
        tail, = function_plot_report(tables, [stock], 'parent', (76, 80), 5, 7, metric='exclusive-time')['points']
        self.assertEqual(tail['duration_ticks'], 4)

    def test_mixed_rate_plot_keeps_unknown_child_overlap_out_of_measured_self_time(self):
        tables = {'CpuCapture': [{'ClockRate': 333000000}]}
        bar = dict(CallId=7, ProcessId=5, ThreadId=7, FunctionAddress=0x100, FunctionName='parent',
                   EntryCore=2, ReturnCore=2, Start=30, Stop=170, ActiveCycleCount=80, ExclusiveCycleCount=20)
        entry = dict(segment=4)
        returned = dict(segment=5, cycle_source='ptm_scheduled_syscall', inclusive_pa_quarter_ticks=280)
        runs = ((10, 60), (90, 180))
        witnesses = (dict(ticks=(45, 55), core=2, cycles=20, source=None),
                     dict(ticks=None, core=2, cycles=10, source='ptm_scheduled_syscall'),
                     dict(ticks=(120, 160), core=2, cycles=30, source=None))
        children = (None, None, None)
        span = ((56, 110),)
        details = interrupted_plot_details(bar, entry, returned, children, runs, span, child_witnesses=witnesses)
        self.assertEqual(details['UnknownChildSpans'], ((55, 60), (90, 120)))
        self.assertIsNone(interrupted_plot_details(bar, entry, returned, children, runs, ((61, 110),),
                                                  child_witnesses=witnesses))
        measured = dict(bar, **details)
        for window, expected in (((30, 45), 15), ((160, 170), 10)):
            plot = function_plot_report(tables, [measured], 'parent', window, 5, 7, metric='exclusive-time')
            self.assertEqual(plot['duration_ticks'], expected)
            self.assertNotIn('unavailable_self_calls', plot)
        unknown = function_plot_report(tables, [measured], 'parent', (55, 120), 5, 7, metric='exclusive-time')
        self.assertEqual((unknown['points'], unknown['unavailable_self_calls']), ([], 1))
        gap_only = function_plot_report(tables, [measured], 'parent', (60, 90), 5, 7, metric='exclusive-time')
        self.assertEqual(gap_only['points'], [])
        self.assertNotIn('unavailable_self_calls', gap_only)

    def test_migrated_function_plot_requires_known_owner_and_keeps_unavailable_self_separate(self):
        tables = {'CpuCapture': [{'ClockRate': 333000000}]}
        bar = dict(CallId=7, ProcessId=5, ThreadId=7, FunctionAddress=0x100, FunctionName='parent',
                   EntryCore=2, ReturnCore=3, Start=15, Stop=85, ScheduledObjectTypeId=3,
                   ScheduledObjectId=17, ReturnThreadId=7, ActiveCycleCount=25, ExclusiveCycleCount=20)
        entry = dict(segment=4, symbol='parent')
        returned = dict(segment=5, pid=5, cycle_source='ptm_scheduled_syscall')
        anchors = SimpleNamespace(base=1000, complete_segments={4, 5}, bounds={4: (1010, 1040), 5: (1060, 1090)},
                                  segment_scopes={4: (17, 2, 8, 0), 5: (17, 3, 8, 0)})
        owner_runs = ((10, 40, 2, 4), (60, 90, 3, 1))
        runs = interrupted_plot_runs(bar, entry, returned, anchors, owner_runs, (), {4, 5})
        details = interrupted_plot_details(bar, entry, returned, (None,), runs, ((30, 65),))
        self.assertEqual(details, dict(RunningSpans=((10, 40), (60, 90)), InclusiveOnly=True))
        self.assertIsNone(interrupted_plot_details(bar, entry, returned, (None,), runs, ((30, 45),)))
        self.assertIsNone(interrupted_plot_runs(bar, entry, returned, anchors, owner_runs, (50,), {4, 5}))
        anchors.segment_scopes[5] = (17, 3, 8, 1)
        self.assertIsNone(interrupted_plot_runs(bar, entry, returned, anchors, owner_runs, (), {4, 5}))
        reported = dict(bar, **details)
        point, = function_plot_report(tables, [reported], 'parent', (35, 70), 5, 7)['points']
        self.assertEqual((point['duration_ticks'], point['cpu_core_id'], point['return_cpu_core_id']), (15, 2, 3))
        self_time = function_plot_report(tables, [reported], 'parent', (35, 70), 5, 7, metric='exclusive-time')
        self.assertEqual((self_time['points'], self_time['unavailable_self_calls']), ([], 1))
        gap = function_plot_report(tables, [reported], 'parent', (40, 60), 5, 7, metric='exclusive-time')
        self.assertNotIn('unavailable_self_calls', gap)

    def test_function_plot_admits_only_a_fully_counted_same_run_irq_leaf(self):
        tables = {'CpuCapture': [{'ClockRate': 333000000}]}
        bar = dict(CallId=7, ProcessId=5, ThreadId=7, FunctionAddress=0x100, FunctionName='leaf',
                   EntryCore=2, ReturnCore=2, ReturnThreadId=7, Start=15, Stop=85,
                   ScheduledObjectTypeId=3, ScheduledObjectId=17, ActiveCycleCount=60, ExclusiveCycleCount=60)
        entry = dict(segment=4, symbol='leaf', context_id=2)
        returned = dict(pid=5, segment=4, context_id=2, trace_offset=40, cycle_source='ptm_exception_boundaries',
                        exclusive_interrupts=1, exception_handler_cycles=10, elapsed_cycle_source='ptm_waypoints',
                        elapsed_cycles=70, elapsed_end_offset=40)
        spans = function_plot_child_spans(bar, entry, returned, ())
        self.assertEqual(spans, [])
        point, = function_plot_report(tables, [dict(bar, ChildSpans=spans)], 'leaf', (20, 80), 5, 7,
                                      metric='exclusive-time')['points']
        self.assertEqual(point['duration_ticks'], 60)
        self.assertIsNone(function_plot_child_spans(bar, entry, returned, (None,)))
        self.assertIsNone(function_plot_child_spans(bar, entry, returned, (), (40,)))
        for fields in (dict(elapsed_cycles=69), dict(elapsed_end_offset=41), dict(exclusive_interrupts=2)):
            with self.subTest(fields=fields):
                self.assertIsNone(function_plot_child_spans(bar, entry, dict(returned, **fields), ()))

    def test_nested_function_plot_uses_confirmed_direct_children(self):
        tables = {'CpuCapture': [{'ClockRate': 333000000}]}
        bar = dict(CallId=7, ProcessId=5, ThreadId=7, FunctionAddress=0x100, FunctionName='parent',
                   EntryCore=2, Start=100, Stop=130, ScheduledObjectTypeId=3, ScheduledObjectId=17,
                   ReturnThreadId=7, ReturnCore=2, ActiveCycleCount=30, ExclusiveCycleCount=12)
        entry, returned = dict(segment=4, symbol='parent'), dict(segment=4, pid=5)
        first = dict(Start=104, Stop=116, ActiveCycleCount=12, EntrySegment=4, ReturnSegment=4,
                     ContextId=None, ScheduledObjectId=17)
        child = dict(first, Start=120, Stop=126, ActiveCycleCount=6)
        bar['ChildSpans'] = function_plot_child_spans(bar, entry, returned, (child, first))
        self.assertEqual(bar['ChildSpans'], [(104, 116), (120, 126)])
        for children in ((None, first), (first, dict(child, Start=111)), (first, dict(child, EntrySegment=5))):
            self.assertIsNone(function_plot_child_spans(bar, entry, returned, children))
        self.assertIsNone(function_plot_child_spans(bar, entry, returned, (first, child), (119,)))
        self.assertIsNone(function_plot_child_spans(bar, entry, dict(returned, context_id=1), (first, child)))
        self.assertIsNone(function_plot_child_spans(bar, entry, dict(returned, exclusive_interrupts=1), (first, child)))
        inclusive = function_plot_report(tables, [bar], 'parent', (110, 124), 5, 7)['points'][0]
        exclusive = function_plot_report(tables, [bar], 'parent', (110, 124), 5, 7,
                                         metric='exclusive-time')['points'][0]
        self.assertEqual((inclusive['start_ticks'], inclusive['duration_ticks']), (100, 14))
        self.assertEqual(exclusive, dict(inclusive, duration_ticks=4))
        self.assertEqual(function_plot_report(tables, [bar], 'parent', (108, 113), 5, 7,
                                              metric='exclusive-time')['points'], [])

    def test_ult_wait_plot_splits_only_a_unique_matching_raw_wakeup(self):
        tables = {
            'CpuCapture': [{'ClockRate': 1000}],
            'Ult': [dict(ProcessUltId=40, UltId=4, ProcessId=5, UltName='worker')],
            'Thread': [dict(ProcessThreadId=7, ProcessId=5, ThreadId=17),
                       dict(ProcessThreadId=8, ProcessId=5, ThreadId=18)],
            'UltBar': [dict(UltBarId=1, ProcessUltId=40, ProcessThreadId=7, Start=0, Stop=10,
                            StopFiberUltIncidentId=9),
                       dict(UltBarId=2, ProcessUltId=40, ProcessThreadId=8, Start=30, Stop=40,
                            StartFiberUltIncidentId=7)],
        }
        raw = dict(pid=5, object_id=4, tid=17, end_tid=18, start_ticks=1010, stop_ticks=1030,
                   wake_ticks=1018, wake_tid=23, wake_core=0)
        plot = ult_wait_plot_report(tables, 4, (15, 26), 5, 17, raw_waits=[raw], pa_origin=1000)
        point, = plot['points']
        self.assertEqual((point['tid'], point['resume_tid'], point['wake_tid']), (17, 18, 23))
        self.assertEqual((point['start_ticks'], point['wake_ticks'], point['stop_ticks']), (10, 18, 30))
        self.assertEqual((point['duration_ticks'], point['blocked_ticks'], point['wake_to_resume_ticks']), (11, 3, 8))
        self.assertEqual(plot['matched_wakeups'], 1)
        visible = ult_wait_plot_report(tables, 4, (15, 26), 5, None, raw_waits=[raw], pa_origin=1000,
                                       exclude_threads=((5, 18), (5, 23)))
        self.assertEqual(visible['points'], plot['points'])
        self.assertEqual(visible['matched_wakeups'], 1)
        self.assertEqual(ult_wait_plot_report(tables, 4, None, 5, None, include_threads=((5, 23),))['points'], [])

        for raw_waits in ([], [dict(raw, end_tid=20)], [raw, raw]):
            unsplit = ult_wait_plot_report(tables, 4, None, 5, 17, raw_waits=raw_waits, pa_origin=1000)
            point, = unsplit['points']
            self.assertEqual(point['duration_ticks'], 20)
            self.assertNotIn('wake_ticks', point)
            self.assertEqual(unsplit['matched_wakeups'], 0)
        self.assertEqual(ult_wait_plot_report(tables, 4, None, 5, 18)['points'], [])

    def test_ult_timeline_uses_matching_physical_boundary_owners_for_a_wakeup(self):
        pid, ult = 5, 4
        identity = pid << 32 | ult
        tables = dict(CpuCapture=[dict(ClockRate=1000, GameProcessId=pid)],
                      Ult=[dict(ProcessUltId=identity, UltId=ult, ProcessId=pid, UltName='worker')],
                      Thread=[dict(ProcessThreadId=pid << 32 | tid, ProcessId=pid, ThreadId=tid) for tid in (17, 18, 23)],
                      ThreadBar=[dict(ProcessThreadId=pid << 32 | tid, Start=a, Stop=b, CpuCoreId=core)
                                 for tid, a, b, core in ((17, 4, 14, 2), (18, 28, 45, 1), (23, 16, 21, 0))],
                      UltBar=[dict(UltBarId=1, ProcessUltId=identity, ProcessThreadId=pid << 32 | 17,
                                   Start=4, Stop=10, StopFiberUltIncidentId=9),
                              dict(UltBarId=2, ProcessUltId=identity, ProcessThreadId=pid << 32 | 18,
                                   Start=30, Stop=39, StartFiberUltIncidentId=7)])
        raw = dict(pid=pid, object_id=ult, tid=17, end_tid=18, start_ticks=1010, stop_ticks=1030,
                   start_core=2, end_core=1, wake_ticks=1018, wake_tid=23, wake_core=0)

        def waits(raw_waits, tid):
            trace, _ = timeline_report(tables, (15, 26), pid, tid, raw_ult_waits=raw_waits, ult_pa_origin=1000)
            return [row for row in trace['traceEvents'] if row.get('cat') == 'ult-wait']

        split = waits([raw], 17)
        self.assertEqual([(row['name'], row['dur']) for row in split], [('Blocked', 3000), ('Wake to resume', 8000)])
        self.assertTrue(all('CpuCoreId' not in row['args'] for row in split))
        self.assertEqual(tuple(split[0]['args'][k] for k in ('WaitCore', 'WakeCore', 'ResumeCore')), (2, 0, 1))
        self.assertEqual(waits([raw], 23), [])
        for unproved in ([], [dict(raw, wake_core=3)], [dict(raw, object_id=9)], [raw, raw]):
            joined, = waits(unproved, 17)
            self.assertEqual((joined['name'], joined['dur']), ('ULT wait', 11000))
            self.assertNotIn('WakeThreadId', joined['args'])

    def test_ult_yield_plot_preserves_owners_and_reports_only_witnessed_cores(self):
        tables = dict(CpuCapture=[dict(ClockRate=1000)],
                      Ult=[dict(ProcessUltId=40, UltId=4, ProcessId=5, UltName='worker')],
                      Thread=[dict(ProcessThreadId=7, ProcessId=5, ThreadId=17),
                              dict(ProcessThreadId=8, ProcessId=5, ThreadId=18)],
                      ThreadBar=[dict(ProcessThreadId=7, Start=0, Stop=12, CpuCoreId=2),
                                 dict(ProcessThreadId=8, Start=28, Stop=42, CpuCoreId=1)],
                      UltBar=[dict(UltBarId=1, ProcessUltId=40, ProcessThreadId=7, Start=0, Stop=10,
                                   StopFiberUltIncidentId=ULT_YIELD),
                              dict(UltBarId=2, ProcessUltId=40, ProcessThreadId=8, Start=30, Stop=40,
                                   StartFiberUltIncidentId=7)])
        report = ult_transition_plot_report(tables, 4, (15, 26), 5, 17, incident=ULT_YIELD)
        point, = report['points']
        self.assertEqual((point['tid'], point['resume_tid'], point['yield_core'], point['resume_core']), (17, 18, 2, 1))
        self.assertEqual((point['start_ticks'], point['stop_ticks'], point['duration_ticks']), (10, 30, 11))
        self.assertEqual(ult_transition_plot_report(tables, 4, None, 5, 18, incident=ULT_YIELD)['points'], [])
        filtered = ult_transition_plot_report(tables, 4, (15, 26), 5, None, incident=ULT_YIELD,
                                              include_threads=((5, 17),), exclude_threads=((5, 17), (5, 18)))
        self.assertEqual(filtered['points'], report['points'])
        self.assertEqual(filtered['thread_filter'], dict(include=[(5, 17)], exclude=[(5, 17), (5, 18)]))
        self.assertEqual(ult_transition_plot_report(tables, 4, None, 5, None, incident=ULT_YIELD,
                                                     include_threads=((5, 18),))['points'], [])
        tables['ThreadBar'].append(dict(ProcessThreadId=8, Start=29, Stop=32, CpuCoreId=3))
        unresolved, = ult_transition_plot_report(tables, 4, None, 5, 17, incident=ULT_YIELD)['points']
        self.assertIsNone(unresolved['resume_core'])
        self.assertEqual(unresolved['duration_ticks'], 20)

    def test_marker_plot_uses_measured_runtime_and_subtracts_direct_children(self):
        tables = {
            'CpuCapture': [{'ClockRate': 1000}],
            'Thread': [dict(ProcessThreadId=1, ProcessId=5, ThreadId=7)],
            'ThreadBar': [dict(ProcessThreadId=1, Start=start, Stop=stop)
                          for start, stop in ((0, 10), (20, 30), (40, 53))],
            'UserMarkerBar': [dict(UserMarkerBarId=key, ScheduledObjectTypeId=3, ScheduledObjectId=1,
                                   UserMarkerName=name, StackLevel=depth, Start=start, Stop=stop)
                              for key, name, depth, start, stop in (
                                  (1, 'outer', 0, 2, 31), (2, 'child', 1, 6, 24), (3, 'leaf', 2, 8, 22),
                                  (4, 'outer', 0, 40, 53), (5, 'child', 1, 40, 53))],
        }
        report = marker_plot_report(tables, 'outer', (4, 28), 5, 7)
        point, = report['points']
        self.assertEqual((point['start_ticks'], point['selected_start_ticks'], point['selected_stop_ticks']), (2, 4, 28))
        self.assertEqual((point['stack_level'], point['inclusive_ticks'], point['exclusive_ticks']), (0, 14, 6))
        exclusive = marker_plot_report(tables, 'outer', None, 5, 7, metric='exclusive-time')
        self.assertEqual([point['UserMarkerBarId'] for point in exclusive['points']], [1])
        duration, = marker_plot_report(tables, 'outer', (4, 28), 5, 7, metric='duration')['points']
        self.assertEqual((duration['start_ticks'], duration['duration_ticks'], duration['inclusive_ticks']),
                         (2, 24, 14))
        self.assertEqual(marker_plot_report(tables, 'outer', (10, 20), 5, 7, metric='duration')['points'], [])
        child, = marker_plot_report(tables, 'child', (4, 28), 5, 7)['points']
        self.assertEqual((child['stack_level'], child['inclusive_ticks'], child['exclusive_ticks']), (1, 8, 4))

    def test_marker_plot_counters_keep_full_boundaries_and_slot_order(self):
        tables = {
            'CpuCapture': [{'ClockRate': 1000}],
            'Thread': [dict(ProcessThreadId=1, ProcessId=5, ThreadId=7)],
            'ThreadBar': [dict(ProcessThreadId=1, Start=0, Stop=48)],
            'UserMarkerBar': [dict(UserMarkerBarId=key, ScheduledObjectTypeId=3, ScheduledObjectId=1,
                                   UserMarkerName='work', StackLevel=0, Start=start, Stop=stop, CycleCount=cycles)
                              for key, start, stop, cycles in ((1, 10, 30, 32), (2, 35, 45, 0))],
            'PerformanceCounter': [dict(PerformanceCounterId=0x66, PerformanceCounterName='Issue stalls',
                                        Precision='Precise')],
            'UserMarkerBarPerformanceCounterDelta': [
                dict(UserMarkerBarPerformanceCounterDeltaId=key, UserMarkerBarId=bar,
                     PerformanceCounterId=event, Delta=delta)
                for key, bar, event, delta in ((3, 1, 0, 2), (1, 1, 0, 9), (2, 1, 0x66, 1), (4, 2, 0x66, 2))],
        }
        plain = marker_plot_report(tables, 'work', (14, 40), 5, 7, order='time')
        data = marker_plot_report(tables, 'work', (14, 40), 5, 7, order='time', counters=True)
        first, second = data['points']
        self.assertEqual((first['start_ticks'], first['duration_ticks'], first.pop('marker_cycle_count')), (10, 16, 32))
        self.assertEqual(first.pop('marker_counter_deltas'),
                         [dict(event_id=0, delta=9),
                          dict(event_id=0x66, delta=1, name='Issue stalls', precision='Precise', cycle_percent=3.125),
                          dict(event_id=0, delta=2)])
        self.assertEqual(second.pop('marker_cycle_count'), 0)
        self.assertEqual(second.pop('marker_counter_deltas')[0]['cycle_percent'], 0.0)
        self.assertEqual(data, plain)

    def test_syscall_plot_clips_only_bar_value_and_orders_instances(self):
        tables = {
            'CpuCapture': [{'ClockRate': 1000}],
            'Thread': [dict(ProcessThreadId=1, ProcessId=5, ThreadId=7),
                       dict(ProcessThreadId=2, ProcessId=8, ThreadId=9)],
            'Syscall': [dict(SyscallId=2, SyscallName='wait')],
            'SyscallBar': [dict(SyscallBarId=key, SyscallId=syscall, ProcessThreadId=thread, Start=start, Stop=stop)
                           for key, syscall, thread, start, stop in (
                               (1, 2, 1, 10, 12), (2, 2, 1, 13, 20), (3, 2, 1, 22, 45),
                               (4, 2, 1, 35, 50), (5, 2, 2, 25, 32), (6, 3, 1, 24, 26),
                               (7, 2, 1, 21, 21))],
        }
        length = syscall_plot_report(tables, 'wait', (18, 35), 5, 7)
        self.assertEqual(length['clock_rate'], 1000)
        self.assertEqual(length['duration_ticks'], 15)
        self.assertEqual([(row['SyscallBarId'], row['start_ticks'], row['selected_start_ticks'],
                           row['selected_stop_ticks'], row['duration_ticks']) for row in length['points']],
                         [(3, 22, 22, 35, 13), (2, 13, 18, 20, 2)])
        time = syscall_plot_report(tables, '0x2', (18, 35), 5, 7, order='time')
        self.assertEqual(time['points'], list(reversed(length['points'])))
        visible = syscall_plot_report(tables, 'wait', (18, 35), include_threads=((5, 7),),
                                      exclude_threads=((5, 7), (8, 9)))
        self.assertEqual(visible['points'], length['points'])
        self.assertEqual(visible['duration_ticks'], 15)
        self.assertEqual(visible['thread_filter'], dict(include=[(5, 7)], exclude=[(5, 7), (8, 9)]))
        include_only = syscall_plot_report(tables, 'wait', (18, 35), include_threads=((5, 7),))
        self.assertEqual({row['SyscallBarId'] for row in include_only['points']}, {2, 3, 5})
        empty = syscall_plot_report(tables, 'wait', (18, 35), exclude_threads=((5, 7), (8, 9)))
        self.assertEqual((empty['points'], empty['duration_ticks']), ([], 0))

    def test_thread_plot_preserves_slices_across_cores_and_keeps_gaps(self):
        tables = {
            'CpuCapture': [{'ClockRate': 1000}],
            'Thread': [dict(ProcessThreadId=1, ProcessId=5, ThreadId=7, ThreadName='worker'),
                       dict(ProcessThreadId=2, ProcessId=8, ThreadId=7, ThreadName='other')],
            'ThreadIncident': [dict(ThreadIncidentId=0, ThreadIncidentName='Running'),
                               dict(ThreadIncidentId=4, ThreadIncidentName='Wait')],
            'ThreadBar': [dict(ThreadBarId=key, ProcessThreadId=owner, CpuCoreId=core, Start=start, Stop=stop,
                               StartThreadIncidentId=0, StopThreadIncidentId=why)
                          for key, owner, core, start, stop, why in (
                              (1, 1, 0, 100, 120, 4), (2, 1, 2, 130, 180, 255),
                              (3, 2, 1, 110, 160, 4), (4, 1, 0, 170, 200, 4))],
        }
        report = thread_plot_report(tables, (110, 170), 5, 7)
        self.assertEqual(report['duration_ticks'], 50)
        self.assertEqual([(row['ThreadBarId'], row['start_ticks'], row['selected_start_ticks'],
                           row['selected_stop_ticks'], row['cpu_core_id'], row['stop_incident_id'],
                           row['stop_incident']) for row in report['points']],
                         [(2, 130, 130, 170, 2, 255, None), (1, 100, 110, 120, 0, 4, 'Wait')])
        tables['ThreadBar'][0].update(StartThreadIncidentPriority=60, PlotPriority=64, PlotAffinityMask=5)
        tables['ThreadBar'][1].update(StartThreadIncidentPriority=0xffffffff)
        detailed = thread_plot_report(tables, (110, 170), 5, 7, details=True)['points']
        self.assertEqual(detailed, [dict(report['points'][0], start_priority=-1),
                                    dict(report['points'][1], start_priority=64, affinity_mask=5,
                                         affinity_cores=[0, 2])])
        core = thread_plot_report(tables, (110, 170), 5, 7, core=0, details=True)
        self.assertEqual((core['cpu_core_id'], core['duration_ticks'], core['points']), (0, 10, detailed[1:]))
        self.assertEqual(thread_plot_report(tables, (110, 170), 5, 7, core=1)['points'], [])
        self.assertEqual(thread_plot_report(tables, (110, 170), 5, 7), report)

        tables['Thread'].append(dict(ProcessThreadId=3, ProcessId=5, ThreadId=9, ThreadName='hidden'))
        tables['ThreadBar'].append(dict(ThreadBarId=5, ProcessThreadId=3, CpuCoreId=1, Start=120, Stop=141))
        included = thread_plot_report(tables, (110, 170), None, None, order='time',
                                      include_threads=((5, 7), (5, 7)), exclude_threads=((5, 7),))
        self.assertEqual(included['thread_filter'], {'include': [(5, 7)], 'exclude': [(5, 7)]})
        self.assertEqual([row['ThreadBarId'] for row in included['points']], [1, 3, 2])
        self.assertEqual(included['duration_ticks'], 100)
        excluded = thread_plot_report(tables, (110, 170), 5, None, core=1, exclude_threads=((5, 7),))
        self.assertEqual([row['ThreadBarId'] for row in excluded['points']], [5])
        self.assertEqual(excluded['duration_ticks'], 21)
        with self.assertRaisesRegex(ValueError, 'separate modes'):
            thread_plot_report(tables, None, 5, 7, include_threads=((5, 7),))

    def test_marker_search_uses_full_span_order_and_native_window_edges(self):
        tables = {
            'UserMarkerBar': [dict(UserMarkerBarId=key, UserMarkerName='child', Start=start, Stop=stop,
                                   ScheduledObjectTypeId=kind, ScheduledObjectId=owner)
                              for key, start, stop, kind, owner in ((1, 10, 150, 3, 99), (2, 145, 165, 4, 99),
                                                                    (3, 145, 148, 3, 88), (4, 160, 170, 3, 88))],
            'Thread': [dict(ProcessThreadId=99, ProcessId=1, ThreadId=20),
                       dict(ProcessThreadId=88, ProcessId=2, ThreadId=21)],
            'Fiber': [dict(ProcessFiberId=99, ProcessId=2, FiberName='fiber')],
        }
        longest = marker_search(tables, 'child', (148, 160), None, None, 'longest')['matches']
        self.assertEqual([(row['UserMarkerBarId'], row['duration_ticks'], row['selected_start_ticks'],
                           row['selected_stop_ticks']) for row in longest], [(1, 140, 148, 150), (2, 20, 148, 160)])
        self.assertEqual(marker_search(tables, 'Child', None, None, None)['matches'], [])
        fiber, = marker_search(tables, 'child', (148, 160), 2, None)['matches']
        self.assertEqual((fiber['ObjectName'], fiber['ThreadId']), ('fiber', None))
        self.assertEqual(marker_search(tables, 'child', (148, 160), 2, 21)['matches'], [])

        include, exclude = ((1, 20),), ((1, 20),)
        selected = marker_search(tables, 'child', None, None, None, 'longest',
                                 include_threads=include, exclude_threads=exclude)
        self.assertEqual([row['UserMarkerBarId'] for row in selected['matches']], [1, 4, 3])
        self.assertEqual(selected['thread_filter'], dict(include=list(include), exclude=list(exclude)))
        other = marker_search(tables, 'child', None, 2, None, 'longest', 1, exclude_threads=exclude)
        self.assertEqual([row['UserMarkerBarId'] for row in other['matches']], [4])
        self.assertEqual(marker_search(tables, 'child', (148, 160), None, None,
                                       exclude_threads=exclude)['matches'], [])
        self.assertNotIn('thread_filter', marker_search(tables, 'child', None, None, None))

    def test_disabled_native_warning_remains_in_schema_export(self):
        tables = {'CpuCapture': [dict(KernelProcessId=0x10005)]}
        options = {6: dict(severity=1, enabled=False)}
        result = evaluate_warnings(tables, dict(version=4, cpu_frequency_changed=True), settings=options)
        (exported,) = tables['Warning']
        self.assertEqual(exported['WarningTypeId'], 6)
        (warning_type,) = [row for row in tables['WarningType'] if row['WarningTypeId'] == 6]
        self.assertEqual(warning_type['Severity'], 1)
        self.assertFalse(warning_type['IsEnabled'])
        (frequency,) = [row for row in result['conditions'] if row['type_id'] == 6]
        self.assertEqual(frequency['result'], 'triggered')
        self.assertFalse(frequency['displayed'])

    def test_syscall_search_looks_up_object_values_within_the_owning_process(self):
        tables = {
            'CpuCapture': [dict(ClockRate=100)],
            'Thread': [dict(ProcessThreadId=owner, ProcessId=pid, ThreadId=tid)
                       for owner, pid, tid in ((10, 1, 3), (11, 2, 4))],
            'Syscall': [dict(SyscallId=7, SyscallName='wait', ArgCount=1, ReturnType='int', Arg0='SceUID id')],
            'KernelObject': [dict(ProcessId=pid, KernelObjectId=5, KernelObjectName=name)
                             for pid, name in ((1, 'own semaphore'), (2, 'other semaphore'))],
            'SyscallBar': [dict(SyscallBarId=owner, ProcessThreadId=owner, SyscallId=7, Start=30, Stop=80,
                                ReturnValue=5, ArgValue0=5, ArgValue1=5) for owner in (10, 11)],
        }
        result = syscall_search(tables, '0x7', (50, 70), pid=1, tid=3)
        row, = result['matches']
        self.assertEqual((row['Start'], row['Stop']), (30, 80))
        self.assertEqual((row['selected_start_ticks'], row['selected_stop_ticks']), (50, 70))
        self.assertEqual(row['ReturnValueKernelObject'], 'own semaphore')
        self.assertEqual(row['ArgValueKernelObject0'], 'own semaphore')
        self.assertIsNone(row['ArgValueKernelObject1'])
        self.assertEqual(len(syscall_search(tables, 'wait', None, None, None)['matches']), 2)
        trace, _ = timeline_report(tables, (50, 70))
        labels = {event['pid']: event['args']['ArgValueKernelObject0'] for event in trace['traceEvents']
                  if event.get('cat') == 'syscall'}
        self.assertEqual(labels, {1: 'own semaphore', 2: 'other semaphore'})

    def test_syscall_rankings_clip_calls_and_use_the_selected_wall_extent(self):
        tables = {
            'CpuCapture': [dict(ClockRate=100, CaptureLength=100)],
            'Thread': [dict(ProcessThreadId=owner, ProcessId=pid, ThreadId=tid)
                       for owner, pid, tid in ((10, 1, 3), (11, 1, 4), (12, 2, 5))],
            'Syscall': [dict(SyscallId=7, SyscallName='wait')],
            'SyscallBar': [dict(ProcessThreadId=owner, SyscallId=7, Start=start, Stop=stop)
                           for owner, start, stop in ((10, 0, 55), (10, 55, 60), (11, 20, 80),
                                                      (12, 10, 90), (10, 45, 45), (11, 70, 85))],
        }
        report = syscall_summary(tables, (30, 70), pid=1, tid=None)
        self.assertEqual((report['range_ticks'], report['calls'], report['duration_ticks']), (40, 3, 70))
        self.assertEqual([(r['tid'], r['duration_ticks'], r['runtime_percent']) for r in report['by_runtime']],
                         [(4, 40, 100.0), (3, 30, 75.0)])
        self.assertEqual([(r['tid'], r['calls']) for r in report['by_calls']], [(3, 2), (4, 1)])
        self.assertAlmostEqual(report['by_calls'][0]['call_percent'], 2 / 3 * 100)

    def test_vita_core_and_process_summary_use_observed_and_visible_ticks(self):
        kernel, game = 0x10005, 0x20006
        tables = {
            'CpuCapture': [dict(PlatformName='PSP2', KernelProcessId=kernel,
                                GameProcessId=game, ClockRate=100, CaptureLength=100)],
            'Thread': [dict(ProcessThreadId=owner, ProcessId=pid, ThreadId=owner, IsKernelIdle=idle)
                       for owner, pid, idle in ((1, game, False), (2, kernel, False), (3, kernel, True))],
            'ThreadBar': [dict(ProcessThreadId=owner, CpuCoreId=core, Start=start, Stop=stop)
                          for owner, core, start, stop in ((1, 0, 0, 40), (2, 0, 40, 60), (3, 0, 60, 80),
                                                           (3, 3, 0, 30), (2, 3, 80, 85), (2, 3, 88, 90))],
        }
        result = summarize(tables, (10, 90), thread_order='context-switches')
        core0, core1, core2, core3 = result['cores']
        self.assertEqual(core0['role'], 'user')
        self.assertEqual(core3['role'], 'system')
        self.assertAlmostEqual(core0['user_busy_percent'], 30 / 70 * 100)
        self.assertAlmostEqual(core0['kernel_busy_percent'], 20 / 70 * 100)
        self.assertEqual(core1['busy_percent'], 0)
        self.assertEqual(core2['busy_percent'], 0)
        self.assertAlmostEqual(result['core_usage_percent']['user'], core0['busy_percent'] / 3)
        self.assertAlmostEqual(result['core_usage_percent']['system'], 7 / 27 * 100)
        self.assertEqual([row['tid'] for row in result['threads']], [2, 3, 1])
        self.assertEqual(result['threads'][-1]['run_starts'], 0)
        kernel_row = result['processes'][0]
        self.assertEqual(kernel_row['kernel_active_ticks'], 27)
        self.assertEqual(kernel_row['kernel_system_idle_ticks'], 40)
        self.assertEqual(kernel_row['core_count'], 2)
        self.assertAlmostEqual(kernel_row['scheduled_share_percent'], 67 / 97 * 100)
        focused = summarize(tables, (10, 90), pid=game)
        self.assertEqual(focused['cores'][0]['filtered_ticks'], 40)
        self.assertAlmostEqual(focused['cores'][0]['busy_percent'], 30 / 70 * 100)
        self.assertEqual(focused['processes'][0]['scheduled_share_percent'], 100.0)

    def test_summary_filters_thread_and_syscall_totals_but_preserves_core_denominator(self):
        tables = {
            'CpuCapture': [dict(ClockRate=100, CaptureLength=100, KernelProcessId=2, GameProcessId=1)],
            'Thread': [dict(ProcessThreadId=owner, ProcessId=pid, ThreadId=tid, IsKernelIdle=idle)
                       for owner, pid, tid, idle in ((10, 1, 7, False), (11, 1, 8, False),
                                                     (12, 2, 7, False), (13, 2, 9, True))],
            'ThreadBar': [dict(ProcessThreadId=owner, CpuCoreId=0, Start=start, Stop=stop)
                          for owner, start, stop in ((10, 0, 40), (11, 40, 60), (12, 60, 90), (13, 90, 100))],
            'SyscallBar': [dict(ProcessThreadId=owner, SyscallId=1, Start=start, Stop=stop)
                           for owner, start, stop in ((10, 15, 25), (11, 45, 60), (12, 70, 80))],
            'Frame': [dict(FrameId=1, FrameTypeId=0, Start=30, Stop=40)],
        }
        scope = dict(include_threads=((1, 7),), exclude_threads=((1, 7), (2, 9)))
        window = 20, 95
        summary = summarize(tables, window, **scope)
        self.assertEqual(summary['thread_filter'], dict(include=[(1, 7)], exclude=[(1, 7), (2, 9)]))
        self.assertEqual([(row['pid'], row['tid']) for row in summary['threads']], [(2, 7), (1, 7)])
        self.assertEqual(summary['total_scheduled_ticks'], 50)
        core, = summary['cores']
        self.assertEqual((core['user_ticks'], core['kernel_ticks'], core['idle_ticks'], core['filtered_ticks'],
                          core['observed_ticks']), (20, 30, 0, 25, 75))
        self.assertAlmostEqual(core['busy_percent'], 50 / 75 * 100)
        self.assertEqual((summary['syscalls']['calls'], summary['syscalls']['duration_ticks']), (2, 15))
        self.assertEqual(summary['frames'], summarize(tables, window)['frames'])
        focused = summarize(tables, window, pid=1, **scope)
        self.assertEqual(focused['total_scheduled_ticks'], 20)
        self.assertEqual(focused['cores'][0]['observed_ticks'], 75)
        self.assertEqual((focused['syscalls']['calls'], focused['syscalls']['duration_ticks']), (1, 5))
        with self.assertRaisesRegex(ValueError, 'separate modes'):
            summarize(tables, tid=7, **scope)

    def test_frame_summary_uses_full_extent_or_complete_selected_frames(self):
        tables = {
            'CpuCapture': [dict(ClockRate=100, CaptureLength=100)],
            'Frame': [dict(FrameId=number, FrameTypeId=kind, Start=start, Stop=stop)
                      for number, kind, start, stop in ((1, 0, 10, 20), (2, 0, 30, 40), (3, 0, 40, 70), (4, 3, 0, 100))],
        }
        frame, = summarize(tables)['frames']
        self.assertEqual((frame['count'], frame['duration_ticks'], frame['shortest']['id']), (3, 60, 1))
        self.assertEqual(frame['nearest_to_mean']['id'], 1)
        self.assertEqual(frame['mean_fps'], 5.0)
        frame, = summarize(tables, (5, 80))['frames']
        self.assertEqual((frame['count'], frame['duration_ticks'], frame['shortest']['id']), (3, 50, 2))
        self.assertEqual([row['id'] for row in frame['longest']], [3, 1])
        frame, = summarize(tables, (15, 58))['frames']
        self.assertEqual((frame['count'], frame['capture_count'], frame['shortest']['id']), (1, 3, 2))

    def test_utilization_threshold_uses_observed_ticks_on_three_user_cores(self):
        tables = {
            'CpuCapture': [{'KernelProcessId': 2}],
            'Thread': [dict(ProcessThreadId=1, ProcessId=1, IsKernelIdle=False),
                       dict(ProcessThreadId=2, ProcessId=2, IsKernelIdle=True)],
            'ThreadBar': [dict(ProcessThreadId=thread, CpuCoreId=core, Start=start, Stop=stop)
                          for core in range(3) for thread, start, stop in ((1, 100, 190), (2, 190, 200))],
        }
        tables['ThreadBar'].append(dict(ProcessThreadId=2, CpuCoreId=3, Start=0, Stop=1000))
        report = evaluate_warnings(tables, {})
        self.assertEqual(tables['Warning'][0]['WarningTypeId'], 1)
        self.assertEqual(tables['CpuCapture'][0]['ExportSchemaVersion'], 8)
        self.assertEqual([result['result'] for result in report['conditions']],
                         ['unavailable', 'unavailable', 'unavailable', 'triggered'])
        self.assertEqual(report['conditions'][-1]['utilization_percent'], 90.0)

        tables.pop('Warning')
        tables['ThreadBar'] = [bar for bar in tables['ThreadBar'] if bar['CpuCoreId'] != 2]
        report = evaluate_warnings(tables, {})
        self.assertNotIn('Warning', tables)
        self.assertEqual(report['conditions'][-1]['utilization_percent'], 60.0)

    def test_range_clips_scheduling_and_retains_only_complete_frames(self):
        tables = {
            'CpuCapture': [{'ClockRate': 100, 'CaptureLength': 100, 'GameProcessId': 1}],
            'Process': [{'ProcessId': 1, 'ProcessName': 'app', 'CpuCoreCount': 2},
                        {'ProcessId': 2, 'ProcessName': 'kernel', 'CpuCoreCount': 2}],
            'Thread': [{'ProcessThreadId': 10, 'ProcessId': 1, 'ThreadId': 3, 'ThreadName': 'worker'},
                       {'ProcessThreadId': 20, 'ProcessId': 2, 'ThreadId': 4, 'IsKernelIdle': True}],
            'ThreadBar': [dict(ProcessThreadId=thread, CpuCoreId=core, Start=start, Stop=stop)
                          for thread, core, start, stop in ((10, 0, 0, 100), (10, 1, 30, 45), (20, 1, 45, 65))],
            'FrameType': [{'FrameTypeId': 0, 'FrameTypeName': 'Custom Sync'}],
            'Frame': [dict(FrameId=index, FrameTypeId=0, Start=start, Stop=stop)
                      for index, (start, stop) in enumerate(((0, 20), (20, 40), (40, 70), (70, 95)), 1)],
        }
        result = summarize(tables, (20, 80))
        core0, core1 = result['cores']
        self.assertEqual((core0['busy_ticks'], core0['covered_ticks']), (60, 60))
        self.assertEqual((core1['busy_ticks'], core1['idle_ticks'], core1['covered_ticks']), (15, 20, 35))
        self.assertEqual(core1['observed_busy_percent'], 100 * 15 / 35)
        self.assertEqual(result['threads'][0]['scheduled_ticks'], 75)
        self.assertEqual(result['threads'][0]['run_starts'], 1)
        (frames,) = result['frames']
        self.assertEqual(frames['count'], 2)
        self.assertEqual(frames['shortest']['id'], 2)
        self.assertEqual(frames['longest'][0]['id'], 3)
        self.assertEqual(frames['nearest_to_mean']['id'], 2)
        self.assertEqual(frames['mean_fps'], 4)
        focused = summarize(tables, (20, 80), pid=1)
        self.assertEqual(focused['cores'][1]['filtered_ticks'], 20)
        self.assertEqual(focused['cores'][1]['observed_busy_percent'], core1['observed_busy_percent'])


    def test_selected_timeline(self):
        """Exercise native clock conversion and scoped lanes without a DevKit."""
        owner = dict(ProcessThreadId=(0x10001 << 32) | 0x40010002, ProcessId=0x10001, ThreadId=0x40010002, ThreadName='Work')
        other = dict(ProcessThreadId=(0x10001 << 32) | 0x40010003, ProcessId=0x10001, ThreadId=0x40010003, ThreadName='Other')
        tables = dict(CpuCapture=[{'ClockRate': 1000}], Thread=[owner, other],
                      Process=[{'ProcessId': 0x10001, 'ProcessName': 'Game'}],
                      ThreadBar=[dict(ProcessThreadId=owner['ProcessThreadId'], CpuCoreId=0, Start=0, Stop=20),
                                 dict(ProcessThreadId=other['ProcessThreadId'], CpuCoreId=1, Start=0, Stop=30)],
                      FiberBar=[dict(ProcessThreadId=owner['ProcessThreadId'], ProcessFiberId=97, Start=9, Stop=21)],
                      UserMarkerBar=[dict(ScheduledObjectTypeId=3, ScheduledObjectId=owner['ProcessThreadId'],
                                          Start=11, Stop=30, UserMarkerName='Begin')],
                      ThreadPriorityChange=[dict(ProcessThreadId=owner['ProcessThreadId'], TimeStamp=12, NewPriority=45)])
        calls = [dict(ProcessId=owner['ProcessId'], ThreadId=owner['ThreadId'],
                      ScheduledObjectTypeId=3, ScheduledObjectId=owner['ProcessThreadId'],
                      FunctionName='timed', ActiveCycleCount=None, Start=15, Stop=24),
                 dict(ProcessId=other['ProcessId'], ThreadId=other['ThreadId'],
                      ScheduledObjectTypeId=3, ScheduledObjectId=other['ProcessThreadId'],
                      FunctionName='other', Start=15, Stop=24)]
        trace, summary = timeline_report(tables, (10, 22), 0x10001, 0x40010002, pft_calls=calls)
        events = [row for row in trace['traceEvents'] if row['ph'] != 'M']
        self.assertEqual(summary['events'], dict(scheduler=1, fiber=1, marker=1, priority=1, pft=1))
        self.assertEqual([(event['cat'], event['ts']) for event in events],
                         [('fiber', 0), ('scheduler', 0), ('marker', 1000), ('priority', 2000), ('pft', 5000)])
        self.assertEqual(events[2]['args']['selected_stop_ticks'], 22)
        call = events[-1]
        self.assertEqual((call['name'], call['dur'], call['args']['Stop']), ('timed', 7000, 24))
        self.assertIsNone(call['args']['ActiveCycleCount'])

    def test_timeline_visibility_is_process_scoped_and_keeps_range_clipping(self):
        threads = [dict(ProcessThreadId=key, ProcessId=pid, ThreadId=tid, ThreadName=name)
                   for key, pid, tid, name in ((10, 1, 3, 'Visible one'), (11, 1, 4, 'Hidden one'),
                                               (12, 2, 3, 'Visible two'), (13, 2, 4, 'Hidden two'))]
        tables = dict(CpuCapture=[dict(ClockRate=1000)], Thread=threads,
                      ThreadBar=[dict(ProcessThreadId=row['ProcessThreadId'], CpuCoreId=core,
                                      Start=5, Stop=25) for core, row in enumerate(threads)],
                      Frame=[dict(FrameTypeId=1, Start=0, Stop=30)])
        trace, report = timeline_report(tables, (10, 20), include_threads=((1, 3),),
                                        exclude_threads=((1, 3), (2, 4)))
        rows = [row['args'] for row in trace['traceEvents'] if row.get('cat') == 'scheduler']
        self.assertEqual([(row['ProcessId'], row['ThreadId']) for row in rows], [(1, 3), (2, 3)])
        self.assertTrue(all((row['selected_start_ticks'], row['selected_stop_ticks']) == (10, 20)
                            for row in rows))
        self.assertEqual(report['events'], dict(scheduler=2, frame=1))
        self.assertEqual(report['thread_filter'], dict(include=[(1, 3)], exclude=[(1, 3), (2, 4)]))
        with self.assertRaisesRegex(ValueError, 'separate timeline modes'):
            timeline_report(tables, tid=3, include_threads=((1, 3),))

    def test_priority_timeline_only_routes_ticks_inside_a_scheduler_run(self):
        owners = [dict(ProcessId=1, ProcessThreadId=key, ThreadId=tid) for key, tid in ((10, 3), (11, 4))]
        bars = [dict(ThreadBarId=key, ProcessThreadId=owner, CpuCoreId=core, Start=start, Stop=stop)
                for key, owner, core, start, stop in (
                    (1, 10, 0, 10, 20), (2, 10, 1, 20, 25), (3, 10, 3, 30, 40),
                    (4, 11, 1, 10, 23), (5, 11, 2, 11, 23))]
        changes = [dict(ProcessThreadId=owner, TimeStamp=tick, NewPriority=32, OldPriority=160)
                   for owner, tick in ((10, 9), (10, 12), (10, 20), (10, 22), (10, 26), (10, 35), (10, 37), (11, 14))]
        tables = dict(CpuCapture=[dict(ClockRate=1_000_000)], Thread=owners, ThreadBar=bars,
                      ThreadPriorityChange=changes)
        plain, _ = timeline_report(tables, (12, 37), 1, 3)
        trace, summary = timeline_report(tables, (12, 37), 1, 3, priority_cores=True)
        main = [row for row in trace['traceEvents'] if row.get('cat') == 'priority']
        self.assertEqual(main, [row for row in plain['traceEvents'] if row.get('cat') == 'priority'])
        self.assertEqual([row['args']['TimeStamp'] for row in main], [12, 20, 22, 26, 35])
        copies = [row for row in trace['traceEvents'] if row.get('cat') == 'priority-core']
        self.assertEqual(summary['events']['priority-core'], 3)
        self.assertEqual([(row['ts'], row['args']['CpuCoreId'], row['args']['ThreadBarId']) for row in copies],
                         [(0, 0, 1), (10, 1, 2), (23, 3, 3)])
        _, ambiguous = timeline_report(tables, (12, 37), 1, 4, priority_cores=True)
        self.assertEqual(ambiguous['events']['priority'], 1)
        self.assertNotIn('priority-core', ambiguous['events'])

    def test_stock_priority_uses_per_thread_cursor_before_selection(self):
        owners = [dict(ProcessId=1, ProcessThreadId=key, ThreadId=key) for key in (3, 4, 5, 6)]
        bars = [dict(ThreadBarId=key, ProcessThreadId=owner, CpuCoreId=core, Start=start, Stop=stop)
                for key, owner, core, start, stop in (
                    (1, 3, 0, 10, 20), (2, 3, 1, 20, 25), (3, 3, 3, 30, 40),
                    (4, 4, 1, 10, 20), (5, 4, 3, 30, 40), (6, 5, 2, 10, 30))]
        changes = [dict(ThreadPriorityChangeId=key, ProcessThreadId=owner, TimeStamp=tick,
                        NewPriority=160 - key, OldPriority=160)
                   for key, owner, tick in ((1, 3, 12), (2, 4, 12), (3, 3, 20), (4, 3, 20), (5, 3, 22),
                                            (6, 3, 26), (7, 3, 35), (8, 4, 41), (9, 5, 41), (10, 6, 41),
                                            (11, 3, 42))]
        tables = dict(CpuCapture=[dict(ClockRate=1_000_000)], Thread=owners, ThreadBar=bars[::-1],
                      ThreadPriorityChange=changes[::-1])
        trace, summary = timeline_report(tables, (20, 42), stock_priority_cores=True)
        copies = [row['args'] for row in trace['traceEvents'] if row.get('cat') == 'priority-core']
        self.assertEqual(summary['events']['priority-core'], 7)
        self.assertEqual([(row['ThreadPriorityChangeId'], row['TimeStamp'], row['CpuCoreId'],
                           row.get('ThreadBarId'), row.get('CorePlacement')) for row in copies], [
            (3, 20, 0, 1, 'stock-run-stop'), (4, 20, 0, 1, 'stock-run-stop'), (5, 22, 1, 2, None),
            (6, 26, 3, 3, 'stock-upcoming-run'), (7, 35, 3, 3, None),
            (8, 41, 1, 4, 'stock-previous-priority'), (9, 41, 0, None, 'stock-initial-core'),
        ])
        observed, _ = timeline_report(tables, (20, 42), priority_cores=True)
        observed_points = [row['args'] for row in observed['traceEvents'] if row.get('cat') == 'priority-core']
        self.assertEqual([row for row in copies if 'CorePlacement' not in row], observed_points)
        self.assertCountEqual([row['args'] for row in trace['traceEvents'] if row.get('cat') == 'priority'],
                              [row['args'] for row in observed['traceEvents'] if row.get('cat') == 'priority'])

    def test_thread_timeline_clips_logical_markers_to_unambiguous_ownership(self):
        thread = [dict(ProcessId=1, ProcessThreadId=key, ThreadId=tid) for key, tid in ((10, 3), (11, 4))]
        owners = [dict(ObjectTypeId=kind, ObjectId=identity, ProcessId=1, ObjectName=name)
                  for kind, identity, name in ((4, 7, 'Fiber'), (5, 8, 'ULT'))]
        markers = [dict(ScheduledObjectTypeId=kind, ScheduledObjectId=identity, UserMarkerName=name,
                        Start=start, Stop=stop, CycleCount=90)
                   for kind, identity, name, start, stop in ((4, 7, 'fiber marker', 5, 75), (5, 8, 'ult marker', 33, 44))]
        tables = dict(CpuCapture=[dict(ClockRate=1000)], Thread=thread, ScheduledObject=owners, UserMarkerBar=markers,
                      FiberBar=[dict(ProcessThreadId=key, ProcessFiberId=7, Start=start, Stop=stop)
                                for key, start, stop in ((10, 0, 20), (10, 10, 30), (11, 25, 35), (10, 40, 60))]
                               + [dict(ProcessFiberId=7, Start=42, Stop=45)],
                      UltBar=[dict(ProcessThreadId=10, ProcessUltId=8, Start=35, Stop=40)])
        trace, _ = timeline_report(tables, (10, 55), pid=1, tid=3)
        actual = [(event['name'], event['args']['selected_start_ticks'], event['args']['selected_stop_ticks'],
                   event['args']['ThreadId'], event['args']['CycleCount'])
                  for event in trace['traceEvents'] if event.get('cat') == 'marker']
        self.assertEqual(actual, [('fiber marker', 10, 25, 3, 90), ('ult marker', 35, 40, 3, 90),
                                  ('fiber marker', 40, 42, 3, 90), ('fiber marker', 45, 55, 3, 90)])
        filtered, _ = timeline_report(tables, (10, 55), exclude_threads=((1, 4),))
        original_markers = [event for event in trace['traceEvents'] if event.get('cat') == 'marker']
        filtered_markers = [event for event in filtered['traceEvents'] if event.get('cat') == 'marker']
        self.assertEqual([row['args'] for row in filtered_markers], [row['args'] for row in original_markers])
        unfiltered, _ = timeline_report(tables, (10, 55))
        all_included, _ = timeline_report(tables, (10, 55), include_threads=((1, 3), (1, 4)))
        self.assertEqual(all_included, unfiltered)

    def test_stock_logical_carrier_chart_projects_fiber_switch_wrappers_and_refusals(self):
        # Synthetic physical PTM replay covering:
        # - kind=0 direct calls (sceFiberRun, fiber_work, sceFiberSwitch, fiber_leaf)
        # - kind=1 opaque-to-mapped entry (fiber_entry)
        # - kind=8 return mismatch flushing open Fiber stack
        # - ret0 return-started frame at t=0 (main) + cursor drain
        # - StockChildSpans exclusive-time & InclusiveOnly regressed child guard
        # - refusal controls (missing fiber_switch, overflow I-sync, uncounted gap, specialized non-bypass)
        pid, tid, core, origin = 5, 7, 1, 1000
        carrier = pid << 32 | tid
        sym_table = [
            (0x1000, 'main', 0x40),
            (0x1100, 'sceFiberRun', 0x10),
            (0x1200, 'fiber_entry', 0x40),
            (0x1300, 'fiber_work', 0x40),
            (0x1400, 'fiber_leaf', 0x20),
            (0x1500, 'sceFiberSwitch', 0x10),
            (0x1600, 'sceUltSemaphoreAcquire', 0x10),
            (0x1700, 'sceUltUlthreadYield', 0x10),
        ]
        by_name = {name: (0, addr, name, size) for addr, name, size in sym_table}

        def lookup_names(start, end):
            return tuple((0, a, n, sz) for a, n, sz in sym_table if a <= start < a + sz)

        class FakeDoc:
            def __init__(self, payload):
                self.payload = payload
                self.info = dict(pid=pid, tid=tid, source=core, segment_flag=0,
                                 timebase_words=(origin + 10, origin + 10),
                                 configuration_words=(0, 0, 0, 0, 0, 0), bytes=len(payload))

            def pft(self):
                return [(self.info, 'seg0')]

            def read(self, _):
                return self.payload

            def cpu_executables(self):
                return [(b'', dict(symbols=sym_table))]

        # Clock offsets -> PA ticks (relative to origin=1000):
        # 5: 1015 (return into main -> ret0 main@0)
        # 10: 1020 (call sceFiberRun)
        # 15: 1030 (preceding tick for kind=1 fiber_entry)
        # 20: 1035 (kind=1 fiber_entry calls fiber_work)
        # 25: 1040 (fiber_work calls fiber_leaf)
        # 30: 1050 (fiber_leaf returns to fiber_work)
        # 35: 1060 (fiber_work calls sceFiberSwitch)
        # 40: 1080 (opaque -> mapped kind=1 fiber_entry for fiber 2; prev tick=1080)
        # 45: 1090 (fiber_work returns via mismatch kind=8 into fiber_entry+0x20, flushing stack!)
        # 50: 1100 (main executes another call, closing drain at 1100)
        clock = StockPaSlice(0, 4, origin)
        for off, rel in ((5, 15), (10, 20), (15, 30), (20, 35), (25, 40), (30, 50),
                         (35, 60), (38, 70), (40, 80), (45, 90), (50, 100)):
            clock.offsets.append(off)
            clock.ticks.append(origin + rel)

        def fake_decode(cmd, callback, *parts, **kwargs):
            if '--cycle-index' in cmd:
                if kwargs.get('_gap'):
                    callback('cycle_gap', [37])
                return
            # 1) ARM_RETURN from opaque/stub into main+0x10 -> seeds ret0 main (0..90)
            callback('range', [5, 0x1108, 0x110c, 1, 4, 1, 4, 1, -1])
            callback('range', [10, 0x1010, 0x1014, 1, 1, 1, 4, 1, 0x1100])
            # 2) Opaque excursion inside SceFiber -> enters fiber_entry (kind=1 at prev_tick=30)
            callback('boundary', [15, 7, 0])
            callback('range', [20, 0x1200, 0x1208, 1, 1, 1, 4, 1, 0x1300])
            # 3) fiber_work calls fiber_leaf (40..50), then sceFiberSwitch (60..90)
            callback('range', [25, 0x1300, 0x1308, 1, 1, 1, 4, 1, 0x1400])
            callback('range', [30, 0x1400, 0x1408, 1, 4, 1, 4, 1, -1])
            callback('range', [35, 0x1308, 0x1310, 1, 1, 1, 4, 1, 0x1500])
            # 4) Opaque excursion -> returns inside fiber_work body (mismatch return at off=45 -> kind=8 flush!)
            callback('boundary', [38, 7, 0])
            callback('range', [40, 0x1314, 0x1318, 1, 0, 1, 4, 1, -1])
            callback('range', [45, 0x1318, 0x1320, 1, 4, 1, 4, 1, -1])
            callback('range', [50, 0x1220, 0x1224, 1, 0, 1, 4, 1, -1])

        base_events = [
            dict(segments=[0]),
            dict(kind='return', call_id=1, pid=pid, tid=tid, core=core, segment=0, trace_offset=5, target=0x1010),
            dict(kind='call', call_id=2, pid=pid, tid=tid, core=core, segment=0, trace_offset=10,
                 call_site=0x1010, target=0x1100, return_address=0x1014, symbol='sceFiberRun'),
            dict(kind='call', call_id=3, pid=pid, tid=tid, core=core, segment=0, trace_offset=18,
                 call_site=0x2000, target=0x1200, return_address=0x2004, fiber_id=99, symbol='fiber_entry'),
            dict(kind='call', call_id=4, pid=pid, tid=tid, core=core, segment=0, trace_offset=20,
                 call_site=0x1204, target=0x1300, return_address=0x1208, fiber_id=99, symbol='fiber_work'),
            dict(kind='call', call_id=5, pid=pid, tid=tid, core=core, segment=0, trace_offset=25,
                 call_site=0x1304, target=0x1400, return_address=0x1308, fiber_id=99, symbol='fiber_leaf'),
            dict(kind='return', call_id=5, pid=pid, tid=tid, core=core, segment=0, trace_offset=30, target=0x1308,
                 function=0x1400),
            dict(kind='call', call_id=6, pid=pid, tid=tid, core=core, segment=0, trace_offset=35,
                 call_site=0x130c, target=0x1500, return_address=0x1310, fiber_id=99, symbol='sceFiberSwitch'),
            dict(kind='fiber_switch', pid=pid, tid=tid, core=core, segment=0, trace_offset=37,
                 previous_fiber_id=99, fiber_id=100, restored=True),
            dict(kind='return', call_id=6, pid=pid, tid=tid, core=core, segment=0, trace_offset=45, target=0x1310,
                 function=0x1500),
        ]
        tables = dict(
            CpuCapture=[dict(ClockRate=333000000, GameProcessId=pid)],
            ThreadBar=[dict(ThreadBarId=1, ProcessThreadId=carrier, CpuCoreId=core, Start=10, Stop=120)],
            FiberBar=[dict(FiberBarId=1, ProcessFiberId=pid << 32 | 99, ProcessThreadId=carrier, Start=25, Stop=115)],
        )
        anchors = SimpleNamespace(base=origin, logical_game=pid, logical_bars=None,
                                  complete_segments={0}, bounds={0: (origin + 10, origin + 120)},
                                  segment_scopes={0: (carrier, core, 0, 0)},
                                  endpoints=lambda *_: None)
        good_raw = bytes([8, 0, 0, 0, 0, 0x20, 0, 0])

        with TemporaryDirectory() as scratch:
            history = Path(scratch) / 'calls.jsonl'
            history.write_text(''.join(json.dumps(row) + '\n' for row in base_events))
            doc = FakeDoc(good_raw)

            def run_query(name, *, hist=history, raw_doc=doc, inject_gap=False, use_apply=False):
                stock = SimpleNamespace(selected=by_name[name], names=lookup_names, images=())
                bars = []
                dec = (lambda c, cb, *p, **kw: fake_decode(c, cb, *p, _gap=inject_gap, **kw))
                with patch('pft.decode_packets', side_effect=dec), \
                        patch('cpu_hierarchy.stock_runtime_image_arguments', return_value=[]), \
                        patch('cpu_hierarchy.stock_loaded_import', return_value=None), \
                        patch('pft_stock_clock.stock_slice_order', return_value=([(0, raw_doc.info, 'seg0')], origin)), \
                        patch('pft_stock_callgraph.StockCallgraph', return_value=stock), \
                        patch('cpu_timeline.read_stock_chart_clocks', return_value={0: clock}):
                    if use_apply:
                        apply_stock_function_chart_coordinates(raw_doc, Path('ptm'), hist, bars, anchors,
                                                               name, 'ties', tables=tables)
                    else:
                        bars.extend(stock_logical_carrier_chart(raw_doc, tables, hist, anchors, stock,
                                                                {0: clock}, Path('ptm'), bars))
                return bars

            # 1) sceFiberSwitch recovered even when anchors.logical_bars is None (preempted Fiber capture!)
            sw_bars = run_query('sceFiberSwitch', use_apply=True)
            self.assertEqual([(b['CallId'], b['StockPlotStart'], b['StockPlotStop'], b['StockPlotSource'])
                              for b in sw_bars], [(6, 60, 90, 'stock_logical_carrier')])
            # 2) Outer wrapper fiber_work gets exact children (fiber_leaf 40..50 + sceFiberSwitch 60..90)
            fw_bars = run_query('fiber_work')
            self.assertEqual([(b['CallId'], b['StockPlotStart'], b['StockPlotStop'], b['StockChildSpans'])
                              for b in fw_bars], [(4, 35, 90, ((40, 50), (60, 90)))])
            exc = function_plot_report(tables, fw_bars, 'fiber_work', (0, 200), pid, tid, metric='exclusive-time')
            self.assertEqual([p['duration_ticks'] for p in exc['points']], [15])  # 55 - 10 - 30 = 15
            # 3) kind=1 opaque entry fiber_entry & ret0 main (0..90)
            fe_bars = run_query('fiber_entry')
            self.assertEqual([(b['CallId'], b['StockPlotStart'], b['StockPlotStop']) for b in fe_bars], [(3, 30, 90)])
            main_bars = run_query('main')
            self.assertEqual([(b['CallId'], b['StockPlotStart'], b['StockPlotStop'], b['StockChildSpans'])
                              for b in main_bars], [(0, 0, 90, ((20, 90),))])
            # 4) Refusal controls: missing fiber_switch, counted overflow (raw[5] & 0x40), uncounted gap
            no_sw = Path(scratch) / 'no-sw.jsonl'
            no_sw.write_text(''.join(json.dumps(r) + '\n' for r in base_events if r.get('kind') != 'fiber_switch'))
            self.assertEqual(run_query('sceFiberSwitch', hist=no_sw), [])
            overflow_doc = FakeDoc(bytes([8, 0, 0, 0, 0, 0x40, 0, 0]))
            self.assertEqual(run_query('sceFiberSwitch', raw_doc=overflow_doc), [])
            self.assertEqual(run_query('sceFiberSwitch', inject_gap=True), [])
            # 5) Specialized validator non-bypass: sceUltSemaphoreAcquire stays refused here
            self.assertEqual(run_query('sceUltSemaphoreAcquire'), [])
            # 6) Non-Fiber/ULT capture does NOT invoke stock_logical_carrier_chart
            plain_tables = dict(tables, FiberBar=[])
            stock = SimpleNamespace(selected=by_name['sceFiberSwitch'], names=lookup_names, images=())
            plain_bars = []
            with patch('pft_stock_callgraph.StockCallgraph', return_value=stock):
                apply_stock_function_chart_coordinates(doc, Path('ptm'), history, plain_bars, anchors,
                                                       'sceFiberSwitch', 'ties', tables=plain_tables)
            self.assertEqual(plain_bars, [])

    def test_stock_logical_carrier_chart_marks_regressed_child_span_inclusive_only(self):
        # Reproduce clock regression where a direct child starts before its parent
        # (e.g. sceFiberRun 741635..745659 with child fiber_entry 740712..745659).
        # Inclusive/duration stay exact while exclusive-time reports unavailable_self_calls.
        pid, tid, core, origin = 5, 7, 0, 1000
        carrier = pid << 32 | tid
        sym_table = [(0x1100, 'sceFiberRun', 0x10), (0x1200, 'fiber_entry', 0x20)]
        by_name = {name: (0, addr, name, size) for addr, name, size in sym_table}
        lookup_names = lambda s, e: tuple((0, a, n, sz) for a, n, sz in sym_table if a <= s < a + sz)
        clock = StockPaSlice(0, 4, origin)
        # Regressed tick at off=15 (rel=20 < parent rel=50!)
        for off, rel in ((10, 50), (15, 20), (20, 80), (25, 90)):
            clock.offsets.append(off)
            clock.ticks.append(origin + rel)
        raw = bytes([8, 0, 0, 0, 0, 0x20, 0, 0])
        info = dict(pid=pid, tid=tid, source=core, segment_flag=0,
                    timebase_words=(origin + 10, origin + 10), configuration_words=(0,) * 6, bytes=len(raw))
        doc = SimpleNamespace(pft=lambda: [(info, 's')], read=lambda _: raw,
                              cpu_executables=lambda: [(b'', dict(symbols=sym_table))])

        def fake_decode(cmd, callback, *parts, **kwargs):
            if '--cycle-index' in cmd:
                return
            callback('range', [10, 0x1100, 0x1104, 1, 1, 1, 4, 1, 0x1100])
            callback('boundary', [15, 7, 0])
            callback('range', [20, 0x1200, 0x1208, 1, 4, 1, 4, 1, -1])
            callback('range', [25, 0x1104, 0x1108, 1, 0, 1, 4, 1, -1])

        events = [
            dict(segments=[0]),
            dict(kind='call', call_id=1, pid=pid, tid=tid, core=core, segment=0, trace_offset=10,
                 call_site=0x1100, target=0x1100, return_address=0x1104, symbol='sceFiberRun'),
            dict(kind='call', call_id=2, pid=pid, tid=tid, core=core, segment=0, trace_offset=18,
                 call_site=0x2000, target=0x1200, return_address=0x2004, fiber_id=9, symbol='fiber_entry'),
        ]
        tables = dict(CpuCapture=[dict(ClockRate=333000000, GameProcessId=pid)],
                      ThreadBar=[dict(ThreadBarId=1, ProcessThreadId=carrier, CpuCoreId=core, Start=10, Stop=100)],
                      FiberBar=[dict(FiberBarId=1, ProcessFiberId=pid << 32 | 9, ProcessThreadId=carrier, Start=15, Stop=95)])
        anchors = SimpleNamespace(base=origin, logical_game=pid, logical_bars=None, complete_segments={0},
                                  bounds={0: (origin + 10, origin + 100)}, segment_scopes={0: (carrier, core, 0, 0)},
                                  endpoints=lambda *_: None)
        stock = SimpleNamespace(selected=by_name['sceFiberRun'], names=lookup_names, images=())
        with TemporaryDirectory() as scratch:
            history = Path(scratch) / 'calls.jsonl'
            history.write_text(''.join(json.dumps(row) + '\n' for row in events))
            with patch('pft.decode_packets', side_effect=fake_decode), \
                    patch('cpu_hierarchy.stock_runtime_image_arguments', return_value=[]), \
                    patch('cpu_hierarchy.stock_loaded_import', return_value=None), \
                    patch('pft_stock_clock.stock_slice_order', return_value=([(0, info, 's')], origin)):
                bars = list(stock_logical_carrier_chart(doc, tables, history, anchors, stock, {0: clock}, Path('ptm'), []))
        self.assertEqual(len(bars), 1)
        self.assertTrue(bars[0]['InclusiveOnly'])
        self.assertNotIn('StockChildSpans', bars[0])
        inc = function_plot_report(tables, bars, 'sceFiberRun', (0, 200), pid, tid, metric='inclusive-time')
        exc = function_plot_report(tables, bars, 'sceFiberRun', (0, 200), pid, tid, metric='exclusive-time')
        self.assertEqual([p['duration_ticks'] for p in inc['points']], [30])
        self.assertEqual(exc['points'], [])
        self.assertEqual(exc['unavailable_self_calls'], 1)


if __name__ == '__main__':
    unittest.main()
