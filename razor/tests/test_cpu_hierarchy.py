from collections import defaultdict
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cpu_hierarchy import PftWindow, hierarchy_report
from occam import add_marker_records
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
