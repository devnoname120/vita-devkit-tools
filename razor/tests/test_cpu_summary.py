import sys
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cpu_hierarchy import stock_clipped_subtree_records, stock_subtree_intervals
from cpu_timeline import (function_plot_child_spans, function_plot_report, interrupted_plot_details,
                          interrupted_plot_runs, marker_plot_report, syscall_plot_report, thread_plot_report,
                          stock_chart_endpoints, stock_chart_running_spans, timeline_report,
                          ult_transition_plot_report, ult_wait_plot_report)
from cpu_markers import ULT_YIELD
from cpu_summary import evaluate_warnings, marker_search, summarize, syscall_search, syscall_summary
from function_report import marker_ranking
from occam import add_marker_records, marker_thread_tables
from pft_stock_clock import StockPaSlice


class CpuSummaryTests(unittest.TestCase):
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

    def test_function_plot_uses_a_proved_stock_start_before_range_clipping(self):
        tables = {'CpuCapture': [{'ClockRate': 333000000}]}
        bar = dict(CallId=1, ProcessId=5, ThreadId=7, FunctionAddress=0x10, FunctionName='leaf',
                   EntryCore=2, Start=11, Stop=17, StockPlotStart=12)
        point, = function_plot_report(tables, [bar], 'leaf', (11, 15), 5, 7)['points']
        self.assertEqual((point['start_ticks'], point['stop_ticks'], point['measured_start_ticks'],
                          point['selected_start_ticks'], point['duration_ticks']), (12, 17, 11, 12, 3))
        self.assertEqual(point['start_source'], 'stock_entry_tie')
        self.assertEqual(function_plot_report(tables, [bar], 'leaf', (11, 12), 5, 7)['points'], [])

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

        for raw_waits in ([], [dict(raw, end_tid=20)], [raw, raw]):
            unsplit = ult_wait_plot_report(tables, 4, None, 5, 17, raw_waits=raw_waits, pa_origin=1000)
            point, = unsplit['points']
            self.assertEqual(point['duration_ticks'], 20)
            self.assertNotIn('wake_ticks', point)
            self.assertEqual(unsplit['matched_wakeups'], 0)
        self.assertEqual(ult_wait_plot_report(tables, 4, None, 5, 18)['points'], [])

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

if __name__ == '__main__':
    unittest.main()
