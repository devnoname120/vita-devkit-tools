from collections import defaultdict
import json
from pathlib import Path
from struct import pack
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cpu_archive import CODE_ARM, CODE_DATA, CODE_THUMB
from cpu_hierarchy import (PftWindow, hierarchy_report, stock_clipped_subtrees_records, stock_logical_selected_records,
                           stock_import_tail, stock_loaded_import, stock_logical_physical_runtime,
                           stock_mapped_import_children, stock_mapped_import_flows, stock_open_import_edge,
                           stock_next_logical_return, stock_pending_syscall_packets, stock_thumb_atom_target,
                           stock_physical_following_call, stock_physical_following_return, stock_physical_gap_target,
                           stock_physical_next_call, stock_physical_return_gap, stock_physical_subtree_ranges,
                           stock_repeated_physical_ranges,
                           stock_thumb_condition,
                           stock_selected_pft_records, stock_thumb_loop_ranges, stock_thumb_return,
                           stock_unnamed_thumb_indirect_edge)
from occam import add_marker_records
from pft_stock_clock import StockPaSlice
from rzr import Document
from rzr_write import Executable, PftSlice, cpu_document


class CpuHierarchyTests(unittest.TestCase):
    def test_selected_marker_spans_clip_to_runtime_but_count_each_call_once(self):
        pid, tid = 0x20009, 0x40010003
        owner = pid << 32 | tid
        tables = {
            'CpuCapture': [dict(GameProcessId=pid)],
            'Process': [dict(ProcessId=pid, ProcessName='Title')],
            'Thread': [dict(ProcessId=pid, ThreadId=tid, ProcessThreadId=owner)],
            'ScheduledObject': [dict(ProcessId=pid, ObjectTypeId=3, ObjectId=owner, ObjectName='Main')],
            'ThreadBar': [dict(ProcessThreadId=owner, Start=begin, Stop=end)
                          for begin, end in [(0, 100), (140, 220)]],
            'UserMarkerBar': [dict(ScheduledObjectTypeId=3, ScheduledObjectId=owner, UserMarkerName=name,
                                   StackLevel=depth, Start=begin, Stop=end)
                              for name, depth, begin, end in [('outer', 0, 20, 200), ('child', 1, 50, 160),
                                                               ('leaf', 2, 145, 155)]],
        }
        scope = (80, 180)
        add_marker_records(tables, defaultdict(int), window=scope)
        data = hierarchy_report(tables, 'outer', marker=True, window=scope, rebuilt=True)
        self.assertEqual(data['denominator_ticks'], 60)
        self.assertEqual(data['metric_denominators']['ContextSwitchCount'], 1)
        outer, child, leaf = data['records']
        self.assertEqual([row['ObjectName'] for row in data['records']], ['outer', 'child', 'leaf'])
        self.assertEqual((outer['InclusiveTime'], outer['ExclusiveTime'], outer['InclusiveCallCount']), (60, 20, 3))
        self.assertEqual((child['InclusiveTime'], child['ExclusiveTime'], child['ExclusiveCallCount']), (40, 30, 1))
        self.assertEqual((leaf['InclusiveTime'], leaf['ExclusiveTime']), (10, 10))
        self.assertEqual(outer['ExclusiveContextSwitchCount'], 0)
        self.assertEqual(child['ExclusiveContextSwitchCount'], 1)

    def test_reverse_rollup_uses_exclusive_measurements_and_keeps_raw_occurrences(self):
        key, parent = 'FunctionRecordId', 'ParentFunctionRecordId'
        rows = [
            {key: 1, parent: 0, 'ObjectTypeId': 2, 'ObjectId': 2, 'ObjectName': 'game',
             'InclusiveTime': 100, 'InclusiveCallCount': 10},
            {key: 2, parent: 1, 'ObjectTypeId': 6, 'ObjectId': 16, 'ObjectName': 'outer'},
            {key: 3, parent: 2, 'ObjectTypeId': 6, 'ObjectId': 32, 'ObjectName': 'leaf',
             'InclusiveTime': 35, 'ExclusiveTime': 20, 'ExclusiveCallCount': 2},
            {key: 4, parent: 1, 'ObjectTypeId': 6, 'ObjectId': 32, 'ObjectName': 'leaf',
             'InclusiveTime': 28, 'ExclusiveTime': 10, 'ExclusiveCallCount': 3},
            {key: 5, parent: 1, 'ObjectTypeId': 6, 'ObjectId': 32, 'ObjectName': 'leaf',
             'ExclusiveCallCount': 1},
        ]
        tables = {'CpuCapture': [dict(GameProcessId=2)],
                  'Thread': [dict(ProcessThreadId=10, ProcessId=2, ThreadId=3)],
                  'ThreadBar': [dict(ProcessThreadId=10, Start=0, Stop=100)],
                  'FunctionRecord': rows}
        data = hierarchy_report(tables, 'leaf', reverse=True)
        self.assertEqual(len(data['occurrences']), 3)
        self.assertEqual(data['matches_without_exclusive_time'], 1)
        callee = data['records'][0]
        self.assertEqual((callee['InclusiveTime'], callee['ExclusiveTime']), (30, 30))
        self.assertEqual(callee['ExclusiveCallCountPercent'], 50)
        callers = [row for row in data['records'] if row[parent] == callee[key]]
        self.assertEqual([(row['ObjectName'], row['InclusiveTime'], row['ExclusiveTime']) for row in callers],
                         [('outer', 20, 0), ('game', 10, 0)])

    def test_function_thread_filters_rebuild_the_captured_process_tree_and_denominator(self):
        key, parent = 'FunctionRecordId', 'ParentFunctionRecordId'

        def node(identifier, parent_id, kind, obj_id, name, ticks, calls):
            return {key: identifier, parent: parent_id, 'ObjectTypeId': kind, 'ObjectId': obj_id,
                    'ObjectName': name, 'InclusiveTime': ticks, 'ExclusiveTime': ticks,
                    'InclusiveCallCount': calls, 'ExclusiveCallCount': calls if kind == 6 else 0}

        rows = [node(1, 0, 1, 0, 'Processes', 300, 15), node(2, 1, 2, 2, 'game', 240, 12),
                node(3, 1, 2, 3, 'other', 60, 3)]
        threads, sched, bars = [], [], []
        for identifier, pid, tid, ticks in ((4, 2, 7, 60), (6, 2, 8, 80), (8, 2, 9, 100), (10, 3, 7, 60)):
            owner = pid << 32 | tid
            threads.append(dict(ProcessThreadId=owner, ProcessId=pid, ThreadId=tid))
            sched.append(dict(ObjectTypeId=3, ObjectId=owner, ProcessId=pid))
            bars.append(dict(ProcessThreadId=owner, Start=0, Stop=ticks))
            rows.extend((node(identifier, pid, 3, owner, str(tid), ticks, ticks // 20),
                         node(identifier + 1, identifier, 6, 0x20, 'leaf', ticks, ticks // 20)))
        tables = {'CpuCapture': [dict(GameProcessId=2)], 'Thread': threads, 'ScheduledObject': sched,
                  'ThreadBar': bars, 'FunctionRecord': rows}
        scheduler_only = 2 << 32 | 10
        threads.append(dict(ProcessThreadId=scheduler_only, ProcessId=2, ThreadId=10))
        bars.append(dict(ProcessThreadId=scheduler_only, Start=0, Stop=10000))
        options = dict(include_threads=((2, 7), (2, 8), (2, 10), (3, 7)), exclude_threads=((2, 8),))
        forward = hierarchy_report(tables, 'leaf', **options)
        self.assertEqual(forward['scope']['pid'], 2)
        self.assertEqual((forward['denominator_ticks'], forward['metric_denominators']['CallCount']), (140, 7))
        self.assertEqual([(r[key], r['ExclusiveCallCount']) for r in forward['records']], [(5, 3), (7, 4)])
        reverse = hierarchy_report(tables, 'leaf', reverse=True, **options)
        self.assertEqual([r['record'][key] for r in reverse['occurrences']], [5, 7])
        self.assertEqual(reverse['records'][0]['ExclusiveTime'], 140)
        self.assertEqual(hierarchy_report(tables, 'leaf', pid=3, **options)['records'], [])

        # The stock builder's logical branch has separate denominator rules.
        rows[3]['ObjectTypeId'] = sched[0]['ObjectTypeId'] = 4
        with self.assertRaisesRegex(ValueError, 'physical thread scopes'):
            hierarchy_report(tables, 'leaf', **options)

    def test_pft_range_requires_slice_bounds_or_matching_endpoint_anchors(self):
        pid, tid = 0x20009, 0x40010003
        config = dict(etmcr=0x10001000, mode=5, timestamp_period=0xffff, counter_period=0)
        image = Executable('app.elf', 'app.elf', 1, 1, ((0x81000000, bytes(16)),), ())
        spans = [dict(start_ticks=110, stop_ticks=190, core=0, priority=160)]
        capture = Document(cpu_document(pid, 'app', 100, 100, {tid: {2: spans}}, config, image, 1,
                                        pft={tid: [PftSlice(110, 115, 0, b'ptm')]}))
        tables = {'ThreadBar': [dict(ProcessThreadId=pid << 32 | tid, CpuCoreId=0, Start=10, Stop=90)]}
        row = dict(segment=0)
        self.assertTrue(PftWindow(capture, tables, (0, 100)).include(row, row))
        self.assertFalse(PftWindow(capture, tables, (90, 100)).include(row, row))
        inside_slice = PftWindow(capture, tables, (30, 60))
        with self.assertRaisesRegex(ValueError, 'lacks PA anchors'):
            inside_slice.include(row, row)
        selected = PftWindow(capture, tables, (30, 60), visible_thread=lambda thread: thread['ThreadId'] == tid)
        self.assertFalse(selected.include(dict(row, pid=pid, tid=tid + 1), row))
        with self.assertRaisesRegex(ValueError, 'lacks PA anchors'):
            selected.include(dict(row, pid=pid, tid=tid), row)
        endpoints = dict(segment=0, elapsed_pa_source='ptm_endpoint_anchors',
                         elapsed_start_pa_ticks=140, elapsed_stop_pa_ticks=150, elapsed_pa_ticks=10)
        self.assertTrue(inside_slice.include(row, endpoints))
        with self.assertRaisesRegex(ValueError, 'lacks PA anchors'):
            inside_slice.include(row, dict(endpoints, elapsed_pa_ticks=20))
        bounded = dict(segment=0, elapsed_pa_source='ptm_endpoint_bounds', elapsed_pa_tick_range=[10, 12],
                       elapsed_pa_entry_tick_range=[139, 140], elapsed_pa_return_tick_range=[150, 151])
        self.assertTrue(inside_slice.include(row, bounded))
        with self.assertRaisesRegex(ValueError, 'lacks PA anchors'):
            inside_slice.include(row, dict(bounded, elapsed_pa_tick_range=[10, 13]))
        with self.assertRaisesRegex(ValueError, 'lacks PA anchors'):
            inside_slice.include(row, dict(bounded, elapsed_pa_entry_tick_range=[129, 140], elapsed_pa_tick_range=[10, 22]))
        inside_slice.observe(dict(row, trace_offset=0), dict(endpoints, elapsed_pa_stop_offset=2))
        inside_slice.finish_anchors()
        self.assertTrue(inside_slice.include(dict(row, trace_offset=1), dict(row, next_range_offset=1)))
        with self.assertRaisesRegex(ValueError, 'lacks PA anchors'):
            inside_slice.include(dict(row, trace_offset=0), dict(row, next_range_offset=2))

    def test_logical_pft_range_keeps_proven_calls_independently_of_physical_visibility(self):
        pid, tid, fiber_id = 0x20009, 0x40010003, 0x81000100
        thread, fiber = pid << 32 | tid, pid << 32 | fiber_id
        config = dict(etmcr=0x10001000, mode=5, timestamp_period=0xffff, counter_period=0)
        image = Executable('app.elf', 'app.elf', 1, 1, ((0x81000000, bytes(16)),), ())
        spans = [dict(start_ticks=110, stop_ticks=190, core=0, priority=160)]
        capture = Document(cpu_document(pid, 'app', 100, 100, {tid: {2: spans}}, config, image, 1,
                                        pft={tid: [PftSlice(110, 115, 0, b'ptm')]}))
        tables = {
            'Thread': [dict(ProcessThreadId=thread, ThreadId=tid, ProcessId=pid)],
            'ThreadBar': [dict(ProcessThreadId=thread, CpuCoreId=0, Start=10, Stop=90)],
            'ScheduledObject': [dict(ProcessId=pid, ObjectTypeId=4, ObjectId=fiber)],
            'FiberBar': [dict(ProcessFiberId=fiber, ProcessThreadId=thread, Start=start, Stop=stop)
                         for start, stop in ((15, 35), (43, 55))],
            'FunctionRecord': [dict(ObjectTypeId=kind, ObjectId=owner) for kind, owner in ((3, thread), (4, fiber))],
        }
        call = dict(segment=0, pid=pid, tid=tid, fiber_id=fiber_id)
        filtered = dict(visible_thread=lambda _: False, logical_game=pid)
        both_runs = PftWindow(capture, tables, (14, 56), **filtered)
        self.assertTrue(both_runs.include(call, call))
        self.assertFalse(both_runs.include(dict(call, pid=1), dict(call, pid=1)))
        self.assertFalse(both_runs.include(dict(call, fiber_id=None), call))
        self.assertEqual(both_runs.logical_runtime(tables), ({(4, fiber)}, 32))

        one_run = PftWindow(capture, tables, (43, 50), **filtered)
        with self.assertRaisesRegex(ValueError, 'lacks PA anchors'):
            one_run.include(call, call)
        anchored = dict(call, elapsed_pa_source='ptm_endpoint_anchors',
                        elapsed_start_pa_ticks=145, elapsed_stop_pa_ticks=150, elapsed_pa_ticks=5)
        self.assertTrue(one_run.include(call, anchored))
        self.assertEqual(one_run.logical_runtime(tables), ({(4, fiber)}, 7))
        with self.assertRaisesRegex(ValueError, 'do not match a recorded context run'):
            one_run.include(call, dict(anchored, elapsed_start_pa_ticks=140, elapsed_pa_ticks=10))
        with self.assertRaisesRegex(ValueError, 'different owners'):
            one_run.include(call, dict(anchored, fiber_id=fiber_id + 1))
        with self.assertRaisesRegex(ValueError, 'slice bounds on both recorded owners'):
            one_run.include(call, dict(anchored, tid=tid + 1))

    def test_logical_function_scopes_keep_their_own_runtime_with_physical_filters(self):
        pid = 7
        a, b, fiber, ult = (pid << 32 | identity for identity in (11, 12, 90, 91))
        key, parent = 'FunctionRecordId', 'ParentFunctionRecordId'

        def branch(index, kind, owner):
            return [{key: index, parent: 2, 'ObjectTypeId': kind, 'ObjectId': owner, 'ObjectName': str(owner)},
                    {key: index + 1, parent: index, 'ObjectTypeId': 6, 'ObjectId': 100, 'ObjectName': 'work'}]

        context_bars = [dict(ProcessUltId=ult, ProcessThreadId=a, Start=45, Stop=55),
                        dict(ProcessUltId=ult, ProcessThreadId=b, Start=80, Stop=90)]
        tables = {
            'CpuCapture': [dict(GameProcessId=pid)],
            'Thread': [dict(ProcessThreadId=owner, ProcessId=pid, ThreadId=owner & 0xffffffff) for owner in (a, b)],
            'ThreadBar': [dict(ProcessThreadId=a, Start=0, Stop=100), dict(ProcessThreadId=b, Start=0, Stop=120)],
            'ScheduledObject': [dict(ProcessId=pid, ObjectTypeId=kind, ObjectId=owner)
                                for kind, owner in ((3, a), (3, b), (4, fiber), (5, ult))],
            'FiberBar': [dict(ProcessFiberId=fiber, ProcessThreadId=a, Start=10, Stop=35)],
            'UltBar': context_bars,
            'FunctionRecord': [{key: 1, parent: 0, 'ObjectTypeId': 1, 'ObjectId': 0, 'ObjectName': 'Processes'},
                               {key: 2, parent: 1, 'ObjectTypeId': 2, 'ObjectId': pid, 'ObjectName': 'game'},
                               *branch(3, 3, a), *branch(5, 3, b), *branch(7, 4, fiber), *branch(9, 5, ult)],
        }
        only_a = dict(include_threads=((pid, 11),))
        report = hierarchy_report(tables, 'work', **only_a)
        self.assertEqual((report['denominator_ticks'], report['roots']), (110, [4, 8, 10]))
        excluded = hierarchy_report(tables, 'work', exclude_threads=((pid, 11), (pid, 12)))
        self.assertEqual((excluded['denominator_ticks'], excluded['roots']), (45, [8, 10]))
        physical_only = dict(tables, FunctionRecord=tables['FunctionRecord'][:6])
        self.assertEqual(hierarchy_report(physical_only, 'work', **only_a)['denominator_ticks'], 65)

        context_bars[1]['Start'] = 40  # Same ULT overlaps distinct physical owners.
        with self.assertRaisesRegex(ValueError, 'verified logical ownership'):
            hierarchy_report(tables, 'work', **only_a)

    def test_stock_clips_multiple_threads_into_one_process_tree(self):
        pid = 5
        tables = {'Process': [dict(ProcessId=pid, ProcessName='game')],
                  'Thread': [dict(ProcessThreadId=pid << 32 | tid, ThreadName=f'worker {tid}')
                             for tid in (3, 4)]}
        left = dict(call_id=10, pid=pid, tid=3, address=0x1000, name='leaf', children=[])
        right = dict(call_id=11, pid=pid, tid=4, address=0x1000, name='leaf', children=[])
        selected = [(left, {10: (10, 30)}, [(5, 40)]), (right, {11: (12, 30)}, [(6, 40)])]
        rows = stock_clipped_subtrees_records(tables, selected, 20)
        self.assertEqual([(r['ObjectTypeId'], r['InclusiveTime'], r['InclusiveCallCount']) for r in rows],
                         [(1, 18, 2), (2, 18, 2), (3, 10, 1), (6, 10, 1), (3, 8, 1), (6, 8, 1)])
        self.assertEqual([r['FunctionRecordId'] for r in rows], list(range(1, 7)))
        self.assertEqual([r['ParentFunctionRecordId'] for r in rows], [0, 1, 2, 3, 2, 5])
        self.assertEqual([r['StockRangeFinalizedCallCount'] for r in rows if r['ObjectTypeId'] == 6], [1, 1])

    def test_stock_logical_cutoff_requires_a_complete_named_prefix_in_one_run(self):
        pid, tid, fiber_id, site = 0x20009, 0x40010003, 0x81000100, 0x81000000
        owner, identity = pid << 32 | tid, pid << 32 | fiber_id
        branch, nop = pack('<HH', 0xf000, 0xf806), b'\x00\xbf'
        code = (branch + nop * 6) * 2 + nop * 8
        image = Executable('app.elf', 'app.elf', 1, 1, ((site, code),),
                           ((site, 'caller', 16), (site + 16, 'parent', 16), (site + 32, 'leaf', 16)),
                           ((site, len(code), CODE_THUMB),))
        config = dict(etmcr=0x10001000, mode=5, timestamp_period=0xffff, counter_period=0)
        runs = [dict(start_ticks=110, stop_ticks=190, core=0, priority=160)]
        document = Document(cpu_document(pid, 'app', 100, 100, {tid: {2: runs}}, config, image, 1,
                                         pft={tid: [PftSlice(110, 115, 0, b'ptm')]}))
        tables = {
            'CpuCapture': [dict(GameProcessId=pid)],
            'Process': [dict(ProcessId=pid, ProcessName='app')],
            'Thread': [dict(ProcessThreadId=owner, ProcessId=pid, ThreadId=tid)],
            'ThreadBar': [dict(ProcessThreadId=owner, CpuCoreId=0, Start=10, Stop=90)],
            'ScheduledObject': [dict(ProcessId=pid, ObjectTypeId=4, ObjectId=identity)],
            'Fiber': [dict(ProcessFiberId=identity, FiberName='logical worker')],
            'FiberBar': [dict(ProcessFiberId=identity, ProcessThreadId=owner, Start=20, Stop=60)],
        }
        header = dict(segments=[0])
        context = dict(pid=pid, tid=tid, core=0, segment=0, fiber_id=fiber_id, call_id=1)
        call = dict(context, kind='call', target=site + 32, call_site=site + 16, trace_offset=2, parent_call_id=None,
                    return_address=site + 20)
        ret = dict(context, kind='return', target=site + 20, function=site + 32, trace_offset=3,
                   cycles=20, exclusive_cycles=20)
        clock = StockPaSlice(120, 4, 115)
        for position, delta in enumerate((2, 8, 20), start=1):
            clock.feed('stock_step', (position, delta, True))
        with TemporaryDirectory() as directory, patch('cpu_timeline.read_stock_chart_clocks', return_value={0: clock}):
            history = Path(directory) / 'calls.jsonl'
            history.write_text('\n'.join(map(json.dumps, (header, call, ret))))
            options = dict(exclude_threads=((pid, tid),))
            args = (document, tables, history, Path('/test/ptm_decode'), 'leaf')
            rows, detail, runtime = stock_logical_selected_records(*args, (30, 40), pid, **options)
            leaf = rows[-1]
            self.assertEqual((leaf['ScheduledObjectTypeId'], leaf['ScheduledObjectId']), (4, identity))
            self.assertEqual((leaf['InclusiveTime'], leaf['ExclusiveTime'], leaf['StockRangeFinalizedCallCount']),
                             (10, 10, 1))
            self.assertEqual(detail['stock_logical_scope']['run'], [20, 60])
            self.assertEqual(runtime, ({(4, identity)}, 10))
            with self.assertRaisesRegex(ValueError, 'return follows'):
                stock_logical_selected_records(*args, (30, 50), pid, **options)
            self.assertEqual(stock_logical_selected_records(*args, (30, 40), pid,
                                                           include_threads=((pid, tid),), **options),
                             (rows, detail, runtime))
            boundary = dict(kind='boundary', segment=0, trace_offset=2)
            history.write_text('\n'.join(map(json.dumps, (header, call, boundary, ret))))
            with self.assertRaisesRegex(ValueError, 'another event'):
                stock_logical_selected_records(*args, (30, 40), pid, **options)
            outer = dict(call, target=site + 16, call_site=site, return_address=site + 4)
            child = dict(call, call_id=2, parent_call_id=1, trace_offset=3)
            child_return = dict(ret, call_id=2, trace_offset=4, cycles=5, exclusive_cycles=5)
            outer_return = dict(ret, target=site + 4, function=site + 16, trace_offset=5,
                                cycles=25, exclusive_cycles=20)
            nested_clock = StockPaSlice(120, 4, 115)
            for position, delta in enumerate((2, 8, 10, 5, 10), start=1):
                nested_clock.feed('stock_step', (position, delta, True))
            events = header, outer, child, child_return, outer_return
            history.write_text('\n'.join(map(json.dumps, events)))
            nested_args = (*args[:-1], 'parent')
            with patch('cpu_timeline.read_stock_chart_clocks', return_value={0: nested_clock}):
                for cut, wanted in ((43, [(13, 10, 1), (3, 3, 1)]), (47, [(17, 12, 1), (5, 5, 0)])):
                    rows, _, runtime = stock_logical_selected_records(*nested_args, (30, cut), pid, **options)
                    self.assertEqual([(r['InclusiveTime'], r['ExclusiveTime'], r['StockRangeFinalizedCallCount'])
                                      for r in rows[-2:]], wanted)
                    self.assertEqual(runtime, ({(4, identity)}, cut - 30))
                history.write_text('\n'.join(map(json.dumps, (*events[:3], dict(boundary, trace_offset=3), *events[3:]))))
                with self.assertRaisesRegex(ValueError, 'unsupported event'):
                    stock_logical_selected_records(*nested_args, (30, 43), pid, **options)

    def test_stock_logical_range_counts_a_visible_physical_thread_with_witnessed_quiet_flow(self):
        pid, carrier_tid, other_tid, fiber_id = 5, 7, 8, 90
        carrier, other, fiber = (pid << 32 | value for value in (carrier_tid, other_tid, fiber_id))
        logical = ({carrier: [(0, 100)], other: [(0, 100)]}, {carrier: [(20, 60)]},
                   {(4, fiber): [(carrier, 20, 60)]})
        anchors = SimpleNamespace(base=100, start=130, stop=140, logical_bars=logical, bounds={1: (100, 200)})
        tables = {'FunctionRecord': [dict(ObjectTypeId=3, ObjectId=other)]}
        groups = {(pid, carrier_tid): [0], (pid, other_tid): [1]}

        def clock(points):
            value = StockPaSlice(120, 4, 115)
            for i, delta in enumerate(points, 1):
                value.feed('stock_step', (i, delta, True))
            return value

        result = stock_logical_physical_runtime(tables, anchors, {1: clock((5, 20, 7))}, groups, carrier, 0)
        self.assertEqual(result, ({1: (1, 2)}, [dict(pid=pid, tid=other_tid, ticks=10)]))
        active = stock_logical_physical_runtime(tables, anchors, {1: clock((5, 10, 10))}, groups, carrier, 0)
        self.assertEqual(active, ({1: (1, 2, 3)}, [dict(pid=pid, tid=other_tid, ticks=10)]))
        with self.assertRaisesRegex(ValueError, 'unambiguous physical flow bounds'):
            stock_logical_physical_runtime(tables, anchors, {1: clock((5, 10))}, groups, carrier, 0)
        with self.assertRaisesRegex(ValueError, 'complete visible physical scope'):
            stock_logical_physical_runtime({}, anchors, {1: clock((5, 20, 7))}, groups, carrier, 0)

    def test_stock_visible_flow_requires_the_archived_taken_intra_function_loop(self):
        address = 0x81000000
        start, stop = address + 4, address + 16
        stock = SimpleNamespace(
            names=lambda a, b: {(0, address, 'worker', 32)},
            instruction_mode=lambda image, a, n, mode: (image, a, n, mode) == (0, start, 12, CODE_THUMB),
            mapping=lambda pc, width: (0, pc - address),
            images=[(bytes(14) + pack('<H', 0xd0f9), {})],
        )
        offsets = (5, 9, 13)
        ranges = [[i, start, stop, 5, 0, int(i != offsets[-1]), 2, 20, -1] for i in offsets]
        self.assertTrue(stock_thumb_loop_ranges(stock, offsets, ranges))
        ranges[1][4] = 1
        self.assertFalse(stock_thumb_loop_ranges(stock, offsets, ranges))
        ranges[1][4] = 0
        ranges[1][5] = 0
        self.assertFalse(stock_thumb_loop_ranges(stock, offsets, ranges))
        ranges[1][5] = 1
        stock.images[0] = (bytes(14) + pack('<H', 0xd0fa), {})
        self.assertFalse(stock_thumb_loop_ranges(stock, offsets, ranges))

    def test_stock_open_import_requires_an_exact_thumb_exchange_and_archived_slot(self):
        address = 0x81000000
        destination = address + 28
        caller = (0, address, 'caller', 16)
        imported = (0, destination, 'imported', 16)
        code = pack('<HH', 0xf000, 0xe80c) + bytes(24)
        slot = pack('<IIII', 0, 0x12345678, 0x76543210, 0xe320f000)
        stock = SimpleNamespace(
            images=[(code + slot, {})],
            names=lambda a, b: {caller} if a == address else {imported},
            mapping=lambda a, n: (0, a - address),
            instruction_mode=lambda im, a, n, mode: (im, a, n, mode) in (
                (0, address, 4, CODE_THUMB), (0, destination, 12, CODE_DATA)),
        )
        event = dict(call_site=address, target=destination, return_address=address + 4)
        self.assertEqual(stock_open_import_edge(stock, event), imported)
        self.assertIsNone(stock_open_import_edge(stock, dict(event, target=destination+4)))
        self.assertIsNone(stock_open_import_edge(stock, dict(event, source_segment=0)))
        stock.images[0] = (code + pack('<I', 1) + slot[4:], {})
        self.assertIsNone(stock_open_import_edge(stock, event))

    def test_stock_loaded_import_requires_the_recorded_arm_body_and_matching_tail(self):
        start = 0x81052960
        target = 0x81162140
        stock = SimpleNamespace(
            images=[(pack('<III', 0xe302c141, 0xe348c116, 0xe12fff1c), {})],
            instruction_mode=lambda im, a, n, mode: (im, a, n, mode) == (0, start, 12, CODE_ARM),
            mapping=lambda address, width: (0, 0) if address in (start, target) else None,
        )
        self.assertEqual(stock_loaded_import(stock, 0, start), ('jump', target | 1))
        attempt = (stock, Path('/test/ptm_decode'), dict(source=2, configuration_words=[0x10001000]),
                   b'\x80\x00\xc1', (0, start, 'import', 16),
                   dict(target=start, next_range_offset=2, trace_offset=0), 2)
        with patch('pft.decode_packets', side_effect=lambda cmd, receive, parts, skip: receive(
                'cycle', [2, 54, 1, target])):
            self.assertTrue(stock_import_tail(*attempt))
        with patch('pft.decode_packets', side_effect=lambda cmd, receive, parts, skip: receive(
                'cycle', [2, 54, 1, target+4])):
            self.assertFalse(stock_import_tail(*attempt))
        stock.images[0] = (pack('<III', 0xe300c730, 0xef000000, 0xe12fff1e), {})
        self.assertEqual(stock_loaded_import(stock, 0, start), ('syscall', start+8))
        stock.images[0] = (pack('<III', 0xe300c730, 0xef000000, 0xe12fff1c), {})
        self.assertIsNone(stock_loaded_import(stock, 0, start))

    def test_stock_pending_syscall_requires_continuous_unmapped_packets(self):
        handler, branch, resume = 0x0fa108, 0x8c4f40, 0x81052c18
        image_ranges = SimpleNamespace(overlaps=lambda a, b: a == resume + 8)
        stock = SimpleNamespace(image_ranges=image_ranges)
        offsets = (8, 15, 17)
        unavailable = {8: handler, 15: branch}
        args = (stock, Path('/test/ptm_decode'), dict(source=0, configuration_words=[0x10001000]),
                bytes.fromhex('85a19f8048157002c19eb184104002d201f205'), 0, offsets, unavailable, resume)
        first = ('cycle', [8, 32, 1, branch])
        rest = [('cycle', [15, 20, 1, -1]), ('cycle', [17, 92, 1, -1])]

        def proved(records):
            def decode(_, receive, parts, skip):
                for kind, fields in [('cycle_exception', [0, 44]), *records]:
                    receive(kind, fields)

            with patch('pft.decode_packets', side_effect=decode):
                return stock_pending_syscall_packets(*args)

        self.assertTrue(proved([first, *rest]))
        for invalid in (('cycle_gap', [8]), ('cycle_exception', [8, 32]), ('cycle_restart', [8, branch]),
                        ('cycle', [8, 32, 1, resume]), ('cycle', [8, 32, 1, resume + 8]),
                        ('cycle', [8, 32, 1, branch + 4])):
            with self.subTest(invalid=invalid):
                self.assertFalse(proved([invalid, *rest]))
        self.assertFalse(proved([first, rest[-1]]))

    def test_stock_pending_syscall_periodic_sync_preserves_unmapped_scope(self):
        sync, resume = 0xb405f0, 0x81052c18
        stock = SimpleNamespace(image_ranges=SimpleNamespace(overlaps=lambda a, b: a == resume + 8))
        values = [('cycle', [4, 11, 1, -1]), ('cycle_sync', [6, sync]), ('cycle', [12, 3, 1, -1])]
        args = (stock, Path('/test/ptm_decode'), dict(source=0, configuration_words=[0x10001000]),
                bytes(13), 1, (4, 12), {4: 0xb5272c, 12: sync}, resume)

        def decode(command, receive, parts, skip):
            for kind, fields in values:
                receive(kind, fields)

        with patch('pft.decode_packets', side_effect=decode):
            self.assertTrue(stock_pending_syscall_packets(*args))
            values[1] = ('cycle_sync', [6, resume])
            self.assertFalse(stock_pending_syscall_packets(*args))
            values[1] = ('cycle_sync', [6, resume + 8])
            self.assertFalse(stock_pending_syscall_packets(*args))
            values[1] = ('cycle_restart', [6, sync])
            self.assertFalse(stock_pending_syscall_packets(*args))

    def test_stock_pending_syscall_can_resume_only_at_the_verified_mapped_pc(self):
        handler, resume = 0x00b405f0, 0x81052c18
        stock = SimpleNamespace(mapping=lambda a, b: (0, 0) if a == resume else None,
                                image_ranges=SimpleNamespace(overlaps=lambda a, b: a == resume))
        packets = [('cycle', [4, 11, 1, -1]), ('cycle', [5, 20, 1, resume])]
        args = (stock, Path('/test/ptm_decode'), dict(source=0, configuration_words=[0x10001000]),
                bytes(6), 1, (4, 5), {4: handler}, resume)

        def decode(command, receive, parts, skip):
            for kind, values in packets:
                receive(kind, values)

        with patch('pft.decode_packets', side_effect=decode):
            self.assertTrue(stock_pending_syscall_packets(*args, terminal_resume=True))
            self.assertFalse(stock_pending_syscall_packets(*args))
            packets[-1] = ('cycle', [5, 20, 1, resume + 2])
            self.assertFalse(stock_pending_syscall_packets(*args, terminal_resume=True))

    def test_stock_thumb2_condition_and_wide_pop_use_captured_encoding(self):
        self.assertEqual(stock_thumb_atom_target(0xf00080c0, 0x811621f6, 4, False), 0x811621fa)
        self.assertEqual(stock_thumb_atom_target(0xf2c080b5, 0x81162204, 4, True), 0x81162372)
        self.assertEqual(stock_thumb_condition(0xf47faf40, 0x8116a878, 4), 0x8116a6fc)
        self.assertIsNone(stock_thumb_condition(0xf3808000, 0x8116a878, 4))
        self.assertEqual(stock_thumb_atom_target(0xe7ca, 0x81162844, 2, True), 0x811627dc)
        self.assertIsNone(stock_thumb_atom_target(0xe004, 0x81162378, 2, False))
        self.assertTrue(stock_thumb_return(0xe8bd8ff0, 4))
        self.assertFalse(stock_thumb_return(0xe8bd2ff0, 4))
        self.assertFalse(stock_thumb_return(0xe8bdc000, 4))

    def test_stock_mapped_import_flow_requires_a_mapped_successor_at_each_packet(self):
        self.assertEqual(stock_thumb_condition(0xd104, 0x81162158), 0x81162164)
        self.assertEqual(stock_thumb_condition(0xb921, 0x81162168), 0x81162174)
        self.assertIsNone(stock_thumb_condition(0xdf00, 0x81162168))
        code = pack('<HHHH', 0xd100, 0xf000, 0xf800, 0xbd10)
        positions = {0x1000: 0, 0x1004: 2, 0x1008: 4, 0x2000: 6}
        stock = SimpleNamespace(images=[(code, {'regions': []})],
                                mapping=lambda pc, width: (0, positions[pc]) if pc in positions else None,
                                instruction_mode=lambda i, pc, size, mode: mode == CODE_THUMB)
        ranges = [[4, 0x1000, 0x1002, 1, 0, 1, 2, 4, -1],
                  [5, 0x1004, 0x1008, 1, 1, 1, 4, 4, 0x2000],
                  [6, 0x2000, 0x2002, 1, 4, 1, 2, 4, -1],
                  [7, 0x1008, 0x100a, 1, 0, 1, 2, 4, -1]]
        packets = [[4, 4, 1, -1], [5, 4, 1, -1], [6, 4, 1, 0x1008], [7, 4, 1, -1]]

        def decode(command, receive, parts, skip):
            kind, rows = ('cycle', packets) if command[1] == '--cycle-index' else ('range', ranges)
            for values in rows:
                receive(kind, values)

        args = (stock, Path('/test/ptm_decode'), dict(source=2, configuration_words=[0x10001000]),
                b'\0' * 4 + b'\x88\x88\xd9\x88', (4, 5, 6, 7), 0x1000)
        with patch('pft.decode_packets', side_effect=decode):
            self.assertEqual(stock_mapped_import_flows(*args),
                             [(5, 'call', 0x1004, 0x2000), (6, 'return', 0x2000, 0x1008)])
            packets[2][-1] = 0x100c
            self.assertIsNone(stock_mapped_import_flows(*args))

    def test_stock_unnamed_import_children_preserve_captured_nesting_and_returns(self):
        owner = (42, 73, 2)
        origin = dict(pid=42, tid=73, core=2, segment=3, ult_id=6)
        outer = dict(origin, call_id=20)
        entry = dict(origin, kind='call', call_id=21, parent_call_id=20, trace_offset=6, next_range_offset=8,
                     call_site=0x1004, return_address=0x1008, target=0x2000)
        nested = dict(origin, kind='call', call_id=22, parent_call_id=21, trace_offset=8, next_range_offset=11,
                      call_site=0x2004, return_address=0x2008, target=0x3000)
        first = dict(origin, kind='return', call_id=22, trace_offset=11, next_range_offset=15,
                     function=0x3000, target=0x2008, cycles=3)
        last = dict(origin, kind='return', call_id=21, trace_offset=15, next_range_offset=16,
                    function=0x2000, target=0x1008, cycles=9)
        flow = [(6, 'call', 0x1004, 0x2000), (8, 'call', 0x2004, 0x3000),
                (11, 'return', 0x3004, 0x2008), (15, 'return', 0x2008, 0x1008)]
        stock = SimpleNamespace(images=[(b'', {'name': 'Module'})],
                                edge=lambda call, target: ((0, target, None, 0), False))
        clock = SimpleNamespace(endpoints=lambda a, b, bounds, monotonic=False: (a, b))
        args = (stock, owner, clock, (0, 20), (6, 8, 11, 15, 16), flow, [entry, nested, first, last],
                {21: last, 22: first}, outer, (5, 17))
        with patch('cpu_hierarchy.stock_thumb_link_target', side_effect=lambda stock, call: call['target']):
            children, spans = stock_mapped_import_children(*args)
            self.assertEqual(spans, {21: (6, 15), 22: (8, 11)})
            self.assertEqual(children, [dict(call_id=21, address=0x2000, name='Module!Unknown',
                                            children=[dict(call_id=22, address=0x3000, name='Module!Unknown',
                                                           children=[])])])
            nested['parent_call_id'] = 20
            self.assertIsNone(stock_mapped_import_children(*args))

    def test_stock_thumb_indirect_link_matches_explicit_ptm_and_two_byte_successor(self):
        site, target = 0x81162acc, 0x811696da
        stock = SimpleNamespace(images=[(pack('<HH', 0x4790, 0x4770), dict(regions=[], symbols=[]))],
                                mapping=lambda at, width: (0, 0 if at == site else 2),
                                instruction_mode=lambda i, at, width, mode: mode == CODE_THUMB)
        flow = [[4, site, site + 2, 1, 1, 1, 2, 2, -1], [8, target, target + 2, 1, 4, 1, 2, 3, -1]]
        packets = [[4, 2, 1, target], [8, 3, 1, site + 2]]

        def decode(command, receive, parts, skip):
            kind, rows = ('cycle', packets) if command[1] == '--cycle-index' else ('range', flow)
            for values in rows:
                receive(kind, values)

        args = (stock, Path('/test/ptm_decode'), dict(source=2, configuration_words=[0x10001000]),
                bytes.fromhex('00000000dbad1a08c1'), (4, 8), site)
        call = dict(call_site=site, target=target, return_address=site + 2)
        with patch('pft.decode_packets', side_effect=decode):
            self.assertEqual(stock_mapped_import_flows(*args), [(4, 'indirect_call', site, target)])
            self.assertEqual(stock_unnamed_thumb_indirect_edge(stock, call), ((0, target, None, 0), False))
            self.assertIsNone(stock_unnamed_thumb_indirect_edge(stock, dict(call, return_address=site + 4)))
            packets[0][-1] = target + 2
            self.assertIsNone(stock_mapped_import_flows(*args))

    def test_stock_later_return_needs_the_next_matching_run_and_exact_branch(self):
        owner = (42 << 32 | 73, 2)
        scope = (5, 42 << 32 | 6)
        configuration = (*owner, 3, 0)
        anchors = SimpleNamespace(stop=9, segment_scopes={0: configuration, 1: configuration},
                                  complete_segments={0, 1}, bounds={1: (100, 129)},
                                  logical_runs={(scope, owner[0]): ((1, 100), (10, 129))})
        doc = SimpleNamespace(pft=lambda: iter(((None, None), ({'source': 2}, b'ptm'))), read=lambda value: value)
        clock = SimpleNamespace(offsets=(20, 24), endpoints=lambda a, b, c, **kw: (110, 112))
        entry = dict(segment=0, return_address=0x81162ace)
        returned = dict(segment=1, trace_offset=20, next_range_offset=24)
        args = (doc, Path('/test/ptm_decode'), None, anchors, {1: clock}, scope, owner[0], entry, returned, 5)
        flow = [(20, 'return', 0x811696ea, 0x81162ace)]
        with patch('cpu_hierarchy.stock_mapped_import_flows', return_value=flow):
            self.assertEqual(stock_next_logical_return(*args), 110)
            flow[0] = (20, 'return', 0x811696ea, 0x81162ad0)
            self.assertIsNone(stock_next_logical_return(*args))
            flow[0] = (20, 'return', 0x811696ea, 0x81162ace)
            anchors.segment_scopes[1] = (*owner, 4, 0)
            self.assertIsNone(stock_next_logical_return(*args))

    def test_stock_link_lr_projects_a_new_child_without_changing_the_measured_return(self):
        owner = 42, 73, 2
        scope = dict(pid=42, tid=73, core=2, segment=3, ult_id=6)
        outer = dict(scope, call_id=20, name='parent', address=0xf000)
        entry = dict(scope, kind='call', call_id=21, parent_call_id=20, trace_offset=6, next_range_offset=8,
                     call_site=0x1004, return_address=0x1008, target=0x2000)
        link = dict(scope, kind='return', call_id=21, trace_offset=8, next_range_offset=11,
                    function=0x2000, target=0x1008, cycles=2)
        next_call = dict(scope, kind='call', call_id=22, parent_call_id=20, trace_offset=11, next_range_offset=12,
                         call_site=0x100c, return_address=0x1010, target=0x3000)
        leaf = dict(scope, kind='call', call_id=23, parent_call_id=22, trace_offset=12, next_range_offset=15,
                    call_site=0x3004, return_address=0x3008, target=0x4000)
        complete = dict(scope, kind='return', call_id=23, trace_offset=15, next_range_offset=16,
                        function=0x4000, target=0x3008, cycles=3)
        flow = [(6, 'call', 0x1004, 0x2000), (8, 'link_lr', 0x2006, 0x1008), (11, 'call', 0x100c, 0x3000),
                (12, 'call', 0x3004, 0x4000), (15, 'return', 0x4004, 0x3008)]
        stock = SimpleNamespace(images=[(b'', dict(name='Module', symbols=[]))],
                                mapping=lambda a, n: (0, 0), instruction_mode=lambda *args: True,
                                edge=lambda event, target: ((0, target, None, 0), False))
        clock = SimpleNamespace(endpoints=lambda a, b, bounds, **kw: (a, b))
        events = [entry, link, next_call, leaf, complete]
        measured = [dict(event) for event in events]
        args = (stock, owner, clock, (0, 20), (6, 8, 11, 12, 15, 16), flow, events,
                {21: link, 23: complete}, outer, (5, 17))
        with patch('cpu_hierarchy.stock_thumb_link_target', side_effect=lambda unused, call: call['target']):
            children, spans = stock_mapped_import_children(*args)
        self.assertEqual(events, measured)
        self.assertEqual(spans, {21: (6, None), ('stock_link_lr', 8): (8, None), 22: (11, None), 23: (12, 15)})
        alias, = children[0]['children']
        self.assertEqual((children[0]['address'], alias['address']), (0x2000, 0x1008))
        self.assertEqual(alias['children'][0]['children'][0]['address'], 0x4000)
        tables = {'Process': [dict(ProcessId=42, ProcessName='Title')],
                  'Thread': [dict(ProcessThreadId=42 << 32 | 73, ThreadName='Worker')]}
        tree = dict(outer, children=children)
        rows = stock_clipped_subtrees_records(tables, [(tree, {20: (5, 17), **spans}, [(5, 17)])], 16)
        self.assertEqual([(r['ObjectId'], r['ExclusiveTime'], r['StockRangeFinalizedCallCount'])
                          for r in rows if r['ObjectTypeId'] == 6],
                         [(0xf000, 1, 1), (0x2000, 2, 1), (0x1008, 3, 1), (0x3000, 2, 1), (0x4000, 3, 0)])

    def test_stock_physical_leaf_range_requires_only_the_witnessed_same_caller_pairs(self):
        offsets = (5, 6, 8, 9, 11, 12, 14, 16, 18, 20)
        ticks = (104, 105, 106, 108, 110, 112, 115, 116, 119, 121)
        clock = SimpleNamespace(offsets=offsets, ticks=ticks,
                                endpoints=lambda a, b, schedule, **kw: (ticks[offsets.index(a)], ticks[offsets.index(b)]))
        anchors = SimpleNamespace(start=105, stop=116, bounds={0: (100, 122)})
        where = dict(pid=42, tid=73, core=0, segment=0)
        roots, paired, observations = [], {}, []
        for call, (begin, end) in enumerate(((6, 8), (11, 12), (14, 18)), start=1):
            entry = dict(where, kind='call', call_id=call, parent_call_id=2, target=0x2000,
                         call_site=0x1000, return_address=0x1004, trace_offset=begin)
            leave = dict(where, kind='return', call_id=call, function=0x2000, target=0x1004, trace_offset=end)
            roots.append(dict(where, call_id=call, address=0x2000, children=[], elided_call_ids=[],
                              inclusive_syscalls=0))
            paired[call] = {'call': entry, 'return': leave}
            observations.extend((entry, leave))

        def proven(tree, *args):
            call = tree['call_id']
            a, b = (paired[call][x]['trace_offset'] for x in ('call', 'return'))
            return {call: clock.endpoints(a, b, (100, 122))}, [(100, 122, 0)], [(100, 122)], []

        with TemporaryDirectory() as directory:
            history = Path(directory) / 'calls.jsonl'
            history.write_text('\n'.join(map(json.dumps, observations)))
            args = (None, None, history, None, roots, paired, anchors, {0: clock}, [0])
            with patch('cpu_hierarchy.stock_verify_physical_subtree_flows', return_value=True) as flows, patch(
                    'cpu_hierarchy.stock_subtree_intervals', side_effect=proven):
                selected = stock_physical_subtree_ranges(*args)
                self.assertEqual([row[1] for row in selected], [{1: (105, 106)}, {2: (110, 112)}, {3: (115, 119)}])
                self.assertIsNone(flows.call_args.args[4][9])
                self.assertIn(18, flows.call_args.args[4])
                anchors.stop = 107
                self.assertEqual([row[1] for row in stock_physical_subtree_ranges(*args)], [{1: (105, 106)}])
                anchors.stop = 116
                anchors.start = 106  # A return before the next entry requires a different stock range model.
                self.assertIsNone(stock_physical_subtree_ranges(*args))
                anchors.start = 105
                paired[2]['call']['call_site'] += 4
                self.assertIsNone(stock_physical_subtree_ranges(*args))

    def test_stock_physical_subtree_keeps_completed_children_at_the_root_return(self):
        offsets, ticks = (5, 6, 8, 9, 11, 12), (104, 105, 107, 111, 115, 117)
        clock = SimpleNamespace(offsets=offsets, ticks=ticks,
                                endpoints=lambda a, b, schedule, **kw: (ticks[offsets.index(a)], ticks[offsets.index(b)]))
        anchors = SimpleNamespace(start=105, stop=115, bounds={0: (100, 122)},
                                  segment_scopes={0: (42 << 32 | 73, 0, 3, 0)})
        owner = dict(pid=42, tid=73, core=0, segment=0)
        a = dict(owner, kind='call', call_id=1, parent_call_id=None, trace_offset=6,
                 target=0x2000, call_site=0x1000, return_address=0x1004)
        b = dict(owner, kind='call', call_id=2, parent_call_id=1, trace_offset=8,
                 target=0x3000, call_site=0x2004, return_address=0x2008)
        c = dict(owner, kind='return', call_id=2, trace_offset=9, function=0x3000, target=0x2008)
        d = dict(owner, kind='return', call_id=1, trace_offset=11, function=0x2000, target=0x1004)
        fields = dict(inclusive_syscalls=0, exclusive_syscalls=0, elided_call_ids=[])
        child = dict(owner, **fields, call_id=2, address=0x3000, name='child', children=[],
                     inclusive_pa_ticks=4, exclusive_pa_ticks=4)
        tree = dict(owner, **fields, call_id=1, address=0x2000, name='root', children=[child],
                    inclusive_pa_ticks=10, exclusive_pa_ticks=6)
        observed = (a, b, c, d)
        pairs = {1: {'call': a, 'return': d}, 2: {'call': b, 'return': c}}
        with TemporaryDirectory() as directory:
            history = Path(directory) / 'calls.jsonl'
            history.write_text('\n'.join(map(json.dumps, observed)))
            args = (None, {}, history, None, [tree], pairs, anchors, {0: clock}, [0])
            with patch('cpu_hierarchy.stock_verify_physical_subtree_flows', return_value=True) as flows:
                selected, = stock_physical_subtree_ranges(*args)
                self.assertEqual(selected[1], {1: (105, 115), 2: (107, 111)})
                self.assertEqual(flows.call_args.args[4], {6: a, 8: b, 9: c, 11: d})
                history.write_text('\n'.join(map(json.dumps, (a, c, d))))
                self.assertIsNone(stock_physical_subtree_ranges(*args))

    def test_stock_multi_slice_range_can_consume_the_exact_outer_return(self):
        pid, tid = 42, 73
        scope = dict(pid=pid, tid=tid)
        info = [dict(scope, timebase_words=(a, a)) for a in (100, 130)]
        doc = SimpleNamespace(pft=lambda: iter((note, None) for note in info))
        tables = {'Process': [dict(ProcessId=pid, ProcessName='Title')],
                  'Thread': [dict(ProcessThreadId=pid << 32 | tid, ThreadName='Worker')]}
        anchors = SimpleNamespace(start=110, stop=140, base=100, complete_segments={0, 1},
                                  bounds={0: (100, 120), 1: (130, 150)})
        clock = SimpleNamespace(offsets=(5, 6), ticks=(105, 110))
        tree = dict(scope, call_id=1, address=0x2000, name='wait', children=[])
        trace = [dict(scope, kind='call', call_id=1, segment=0, trace_offset=6),
                 dict(scope, kind='return', call_id=1, segment=1, trace_offset=8)]
        proven = ({1: (110, 140)}, [(100, 120, 1), (130, 150, 0)], [(100, 115), (133, 150)], [(115, 133)])
        with TemporaryDirectory() as directory:
            history = Path(directory) / 'calls.jsonl'
            history.write_text('\n'.join(map(json.dumps, [{}, *trace])))
            args = (doc, tables, history, Path('/test/ptm_decode'), [tree], (10, 40), pid, tid, {})
            with patch('cpu_hierarchy.PftWindow', return_value=anchors), patch(
                    'cpu_timeline.read_stock_chart_clocks', return_value={0: clock}), patch(
                    'cpu_hierarchy.stock_subtree_intervals', return_value=proven):
                rows, details = stock_selected_pft_records(*args)
                self.assertEqual(rows[-1]['ExclusiveTime'], 12)
                self.assertEqual(rows[-1]['StockRangeFinalizedCallCount'], 0)
                self.assertEqual(details['stock_scheduler_cores'], [1, 0])
                self.assertFalse(details['stock_syscall_pending_at_stop'])
                anchors.stop = 139
                rows, _ = stock_selected_pft_records(*args)
                self.assertEqual(rows[-1]['StockRangeFinalizedCallCount'], 1)
                anchors.stop = 141
                with self.assertRaisesRegex(ValueError, 'unambiguous right boundary'):
                    stock_selected_pft_records(*args)

    def test_stock_post_return_range_needs_quiet_flow_in_the_same_physical_slice(self):
        owner = 42 << 32 | 73
        returned = dict(kind='return', pid=42, tid=73, segment=1, trace_offset=10, function=0x2000)
        following = dict(kind='call', pid=42, tid=73, segment=1, trace_offset=12, target=0x3000)
        clock = SimpleNamespace(offsets=(10, 11, 12, 13), ticks=(115, 120, 124, 130),
                                endpoints=lambda *args, **kwargs: (115, 124))
        anchors = SimpleNamespace(base=100, stop=123, bounds={1: (110, 130)})
        tables = {}
        with TemporaryDirectory() as directory:
            history = Path(directory) / 'calls.jsonl'
            history.write_text('\n'.join(map(json.dumps, ({}, returned, following))))
            args = (None, tables, history, None, returned, anchors, clock, 115)
            with patch('cpu_hierarchy.stock_verify_physical_subtree_flows', return_value=True) as proof:
                self.assertTrue(stock_physical_return_gap(*args))
                self.assertEqual(proof.call_args.args[4], {10: returned, 11: None})
                anchors.stop = 124
                self.assertFalse(stock_physical_return_gap(*args))
                anchors.stop = 123
                tables['UltBar'] = [dict(ProcessThreadId=owner, Start=19, Stop=29)]
                self.assertFalse(stock_physical_return_gap(*args))
                tables.clear()
                anchors.bounds[1] = (110, 122)
                self.assertFalse(stock_physical_return_gap(*args))

    def test_stock_following_call_needs_the_exact_stub_and_first_trap(self):
        owner = dict(pid=42, tid=73, core=0, segment=1)
        returned = dict(owner, kind='return', trace_offset=10, function=0x2000, target=0x1004)
        call = dict(owner, kind='call', trace_offset=12, call_id=2, parent_call_id=None, target=0x3000,
                    call_site=0x1010, return_address=0x1014, next_range_offset=13)
        trap = dict(owner, kind='boundary', trace_offset=14, code=9, resume_pc=0x3008)
        clock = SimpleNamespace(offsets=(10, 11, 12, 14, 15), ticks=(115, 120, 124, 130, 132),
                                endpoints=lambda *args, **kwargs: (115, 130))
        anchors = SimpleNamespace(base=100, stop=126, bounds={1: (110, 140)})
        caller, callee = (0, 0x1000, 'caller', 0x20), (0, 0x3000, 'import', 16)
        catalog = SimpleNamespace(names=lambda a, b: {caller})
        with TemporaryDirectory() as directory:
            history = Path(directory) / 'trace.jsonl'
            history.write_text('\n'.join(map(json.dumps, (returned, call, trap))))
            args = (None, {}, history, None, returned, anchors, clock, 115)
            with patch('pft_stock_callgraph.StockCallgraph', return_value=catalog), patch(
                    'cpu_hierarchy.stock_open_import_edge', return_value=callee), patch(
                    'cpu_hierarchy.stock_loaded_import', return_value=('syscall', 0x3008)), patch(
                    'cpu_hierarchy.stock_verify_physical_subtree_flows', return_value=True) as proof:
                self.assertEqual(stock_physical_following_call(*args), (caller, callee, 2, 124, 130, None, None, None))
                self.assertEqual(proof.call_args.args[4], {10: returned, 11: None, 12: call})
                self.assertEqual(proof.call_args.kwargs['syscall'], (13, 14, 0x3000))
                anchors.stop = 130
                self.assertEqual(stock_physical_following_call(*args), (caller, callee, 2, 124, 130, None, None, None))
                anchors.stop = 131
                self.assertIsNone(stock_physical_following_call(*args))

    def test_stock_opaque_following_call_uses_exact_resume_and_same_slice_return(self):
        owner = dict(pid=42, tid=73, core=0, segment=0)
        call = dict(owner, kind='call', call_id=2, target=0x3000, return_address=0x1014)
        trap = dict(owner, kind='boundary', trace_offset=10, code=9, resume_pc=0x3008)
        unknown = dict(owner, kind='boundary', trace_offset=11, code=7)
        returned = dict(owner, kind='return', call_id=2, trace_offset=13, function=0x3000, target=0x1014,
                        next_range_offset=15, exclusive_syscalls=1, cycle_source='ptm_exception_boundaries')
        info = dict(source=0, configuration_words=(0x10001000,))
        raw = bytes(16)
        doc = SimpleNamespace(pft=lambda: iter(((info, raw),)), read=lambda blob: blob)
        stock = SimpleNamespace(images=[])
        clock = SimpleNamespace(offsets=(10, 11, 12, 13, 15), ticks=(100, 101, 120, 124, 130),
                                endpoints=lambda *args, **kw: (100, 130))
        anchors = SimpleNamespace(stop=124, bounds={0: (95, 135)})
        with TemporaryDirectory() as directory:
            history = Path(directory) / 'trace.jsonl'
            history.write_text('\n'.join(map(json.dumps, (trap, unknown, returned))))
            args = (doc, stock, history, Path('/test/ptm_decode'), call, trap, anchors, clock)
            with patch('pft.decode_packets', side_effect=lambda cmd, feed, *args: feed(
                    'boundary', [11, 7, 0xfa108])), patch(
                    'cpu_hierarchy.stock_verify_physical_subtree_flows', return_value=True), patch(
                    'cpu_hierarchy.stock_pending_syscall_packets', return_value=True) as proof:
                self.assertEqual(stock_physical_following_return(*args), (120, 124, returned))
                self.assertEqual(proof.call_args.args[5:8], ((11, 12), {11: 0xfa108}, 0x3008))
                self.assertEqual(proof.call_args.kwargs, {'terminal_resume': True})
                wrong_return = dict(returned, target=0x2014)
                history.write_text('\n'.join(map(json.dumps, (trap, unknown, wrong_return))))
                self.assertIsNone(stock_physical_following_return(*args))

    def test_stock_next_physical_call_requires_a_full_leaf_proof_after_its_entry(self):
        owner = dict(pid=42, tid=73, core=0, segment=0)
        returned = dict(owner, kind='return', trace_offset=6, target=0x1004, function=0x3000)
        entry = dict(owner, kind='call', trace_offset=9, call_id=4, call_site=0x1008, target=0x2000,
                     return_address=0x100c, parent_call_id=None, next_range_offset=10)
        caller, callee = (0, 0x1000, 'caller', 32), (0, 0x2000, 'callee', 32)
        stock = SimpleNamespace(names=lambda a, b: {callee} if a == 0x2000 else {caller})
        clock = SimpleNamespace(offsets=(6, 7, 9, 12), ticks=(150, 160, 170, 180),
                                endpoints=lambda *a, **kw: (150, 180))
        anchors = SimpleNamespace(base=100, stop=170, bounds={0: (100, 185)})
        with TemporaryDirectory() as directory:
            history = Path(directory) / 'trace.jsonl'
            history.write_text('\n'.join(map(json.dumps, (returned, entry))))
            args = (None, stock, {}, history, Path('/test/ptm_decode'), returned, anchors, clock, 150, caller)
            with patch('cpu_hierarchy.stock_verify_physical_subtree_flows', return_value=True) as proof:
                self.assertEqual(stock_physical_next_call(*args), (entry, callee, (170, None)))
                self.assertEqual(proof.call_args.args[4:], ({6: returned, 7: None, 9: entry}, [6, 7, 9, 10]))
                anchors.stop = 171
                self.assertIsNone(stock_physical_next_call(*args))
                leaf = dict(owner, kind='return', call_id=4, function=0x2000, target=0x100c, trace_offset=11)
                history.write_text('\n'.join(map(json.dumps, (returned, entry, leaf))))
                with patch('cpu_hierarchy.stock_completed_following_leaf', return_value=(170, 174)) as body:
                    self.assertEqual(stock_physical_next_call(*args), (entry, callee, (170, 174)))
                    self.assertEqual(body.call_args.args[-2:], (entry, leaf))
                history.write_text('\n'.join(map(json.dumps, (returned, entry, dict(leaf, kind='incomplete_call')))))
                self.assertIsNone(stock_physical_next_call(*args))

    def test_stock_repeated_physical_range_joins_shared_runs_and_excludes_each_handler_once(self):
        pid, tid, address = 42, 73, 0x2000
        owner = pid << 32 | tid
        scope = dict(pid=pid, tid=tid)
        first = dict(scope, address=address, name='work', call_id=1, children=[])
        second = dict(first, call_id=3)
        entry = dict(scope, kind='call', core=0, segment=1, trace_offset=9, call_id=3)
        returned = dict(scope, kind='return', core=0, segment=1, trace_offset=6, call_id=1)
        events = {1: {'return': returned}, 3: {'call': entry}}
        clock = SimpleNamespace(endpoints=lambda *a: (160, 160))
        anchors = SimpleNamespace(start=105, stop=235, base=100, segment_scopes={1: (owner, 0)},
                                  bounds={1: (140, 180)})
        first_proof = ({1: (105, 150)}, [(100, 120, 1), (140, 180, 0)], [], [[115, 143]])
        second_proof = ({3: (160, 235)}, [(140, 180, 0), (220, 240, 1)], [], [[175, 225]])
        bars = [dict(ProcessThreadId=owner, CpuCoreId=core, Start=a - 100, Stop=b - 100) for a, b, core in
                ((100, 120, 1), (140, 180, 0), (220, 240, 1))]
        tables = {'ThreadBar': bars}
        parent = (0, 0x1000, 'caller', 32)
        getter = (0, 0x3000, 'getter', 16)
        next_ = (0, address, 'work', 32)
        bridge = (parent, getter, 2, 152, 154, 156, 157, (entry, next_))
        args = (None, tables, None, None, [first, second], events, anchors, {1: clock}, {}, first, first_proof)
        with patch('cpu_hierarchy.stock_physical_following_call', return_value=bridge) as glue, patch(
                'cpu_hierarchy.stock_subtree_intervals', return_value=second_proof):
            tree, spans, selected, active, handlers = stock_repeated_physical_ranges(*args)
            self.assertEqual(glue.call_args.args[5].stop, 160)
            self.assertEqual(anchors.stop, 235)
            self.assertEqual([n['call_id'] for n in tree['children']], [1, 2, 3])
            self.assertEqual(spans[2], (152, 157))
            self.assertEqual(selected, [(100, 120, 1), (140, 180, 0), (220, 240, 1)])
            self.assertEqual(active, [(100, 115), (143, 154), (156, 175), (225, 240)])
            self.assertEqual(handlers, [(115, 143), (154, 156), (175, 225)])
            tables['UltBar'] = [dict(ProcessThreadId=owner, Start=61, Stop=65)]
            self.assertIsNone(stock_repeated_physical_ranges(*args))
            del tables['UltBar']
            bars.append(dict(ProcessThreadId=owner, CpuCoreId=0, Start=95, Stop=100))
            self.assertIsNone(stock_repeated_physical_ranges(*args))
            bars.pop()
            entry.pop('core')
            self.assertIsNone(stock_repeated_physical_ranges(*args))

    def test_stock_physical_arm_gap_requires_a_proved_ordinary_instruction(self):
        stock = SimpleNamespace(instruction_mode=lambda i, pc, size, mode: mode == CODE_ARM)
        pc = 0x01d894d8
        args = (0, pc, pc, 4, 4)
        self.assertEqual(stock_physical_gap_target(stock, pack('<I', 0x1afffff5), *args, True), 0x01d894b4)
        self.assertEqual(stock_physical_gap_target(stock, pack('<I', 0xf57ff06f), *args, True), pc + 4)
        self.assertIsNone(stock_physical_gap_target(stock, pack('<I', 0xeb000006), *args, True))
