from ast import literal_eval
from contextlib import nullcontext, redirect_stdout
from datetime import datetime, timezone
from io import BytesIO, StringIO
from importlib.util import find_spec
import json
import os
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch
from zoneinfo import ZoneInfo
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))

from core_heap import check_neighbors, heap_report, mspace_address
from core_heap_bins import BinCheck
from core_heap_text import heap_sdk_text
from core_disassembly import CodeMemory, CodeRange, DisassemblyStream, elf_code_ranges, patched_import_slot
from core_exceptions import describe_stop
from core_fibers import saved_wait_unwind_command, saved_wait_unwind_rules, serve_fiber, write_unwind_elf
from core_gpu import gpu_activity, gpu_snapshot
from coreview_gdb import (GDB_QUERY, RESULT, WATCH_ENUM_FORMAT, dwarf_anonymous_scope,
                          dwarf_anonymous_static_bindings,
                          dwarf_line_intervals, gdb_symbol_file,
                          saved_static_expression_path,
                          sdk_watch_options,
                          result as gdb_query_result,
                          saved_gdb_unwind_code,
                          watch_character, watch_error_table, watch_expression, watch_float, watch_float_memory_text,
                          watch_integer, watch_pseudos,
                          watch_source_line)
from debug_memory import search_saved_memory
from parse_core import (Core, Note, Segment, Symbols, app_info, app_list, budget_info, decode, decode_corefile, decode_files,
                        decode_libraries, decode_memory_blocks, decode_modules, decode_process, decode_system,
                        decode_threads, device_info, event_log_info,
                        external_processes, module_metadata, object_summary, saved_deadlocks, saved_sync_objects,
                        screenshot_info, screenshot_png, ult_objects, ult_runtimes, user_data)
from parse_core import main as parse_core_main
from psp2coreview import DumpView, unwind_function_start
from sulpha import (FILE, FRAME, SulphaServer, SulphaWindow, bookmark_rows, capture, command_payload, datastore, datastore_bookmarks,
                    field, filter_argument, filter_payload, main as sulpha_main, ngs_graph, ngs_voice_output)
from sulpha_audio import Packet, Timeline, analysis_peak_block_frames, collect_pcm
from sulpha_datastore import EVENT, net_string, registry, select_datastore, snapshot_state, write_datastore
from sulpha_datetime import LOCAL_KIND, StockDateTime, signed_binary
from sulpha_export import write_csv
from sulpha_query import (NGS_CALL_AGENT, PlaybackControl, event_log, play_events, property_history, query_schema,
                          step_cursor_index, step_event, trace_node_references, visible_nodes, waveform_windows)


def packet(ticket, payload):
    return FRAME.pack(ticket, 0, len(payload)) + payload


def profile(name, events):
    catalog = bytearray()
    for event_id, event_name, props in events:
        properties = b''.join(field(48, field(129, bytes((prop,))) + field(143, pname.encode()) +
                                    field(131, bytes((kind,)))) for prop, pname, kind in props)
        catalog.extend(field(48, field(129, bytes((event_id,))) + field(143, event_name.encode()) +
                             field(49, properties)))
    return field(143, name.encode()) + field(177, catalog)


def event(ticket, ticks, event_id, props=(), node=None, *, destroy=False):
    stamp = field(96, field(128, ticks.to_bytes(8, 'big')))
    report = field(129, bytes((event_id,))) + field(49, b''.join(field(*prop) for prop in props))
    node_fields = b''
    if node is not None:
        node_fields = field(126 if destroy else 125, field(138, bytes((node,))))
    return packet(ticket, stamp + field(120, field(124, report) + node_fields))


class SavedCaptureControlTests(unittest.TestCase):
    def test_saved_stack_export_requires_a_complete_active_range_and_preserves_existing_file(self):
        output = StringIO()
        view = DumpView(None, output, (), None)
        core = Core.__new__(Core)
        core.segments = [Segment(0x1004, b'abcd', 6), Segment(0x100a, b'ghijkl', 6)]
        view.core = core
        thread = dict(uid=11, name='worker', stack_base=0x1000, stack_size=16,
                      registers={'r': [0] * 13 + [0x1004, 0, 0]}, stack={'peak_used': 16, 'used': 12})
        view.info = {'PROCESS_INFO': {'pid': 7}, 'threads': [thread]}

        with TemporaryDirectory() as scratch:
            directory = Path(scratch)
            view.execute('process', 'stack-usage', directory)
            row, = json.loads(output.getvalue())['threads']
            self.assertEqual(row['stack_info'], dict(peak_used=16, used=12))
            self.assertEqual(row['active_stack'],
                             dict(start=0x1004, end=0x1010, bytes=12, captured_bytes=10, complete=False))
            file = directory / 'saved stack.bin'
            file.write_bytes(b'prior')
            with self.assertRaisesRegex(ValueError, '0x00001008 is absent'):
                view.execute('thread', 'save-stack --replace "saved stack.bin" id:11', directory)
            self.assertEqual(file.read_bytes(), b'prior')
            core.segments[0] = Segment(0x1004, b'abcdef', 6)
            view.execute('thread', 'save-stack --replace "saved stack.bin" worker', directory)
            self.assertEqual(file.read_bytes(), b'abcdefghijkl')
            with self.assertRaises(FileExistsError):
                view.execute('thread', 'save-stack "saved stack.bin"', directory)
            thread['registers'] = None
            with self.assertRaisesRegex(ValueError, 'no saved stack pointer'):
                view.execute('thread', 'save-stack missing.bin', directory)
            self.assertFalse((directory / 'missing.bin').exists())

    def test_saved_device_owner_report_keeps_pid_app_and_budget_sources_separate(self):
        output = StringIO()
        view = DumpView(None, output, (), None)
        devices = device_info(struct.pack('<18I', 6, *([0] * 17)))
        devices.update(main_audio_pid=7, active_app_id=7, rendering_pids=[7], touch_pids=[8, 9])
        view.info = {
            'DEVICE_INFO': devices,
            'PROCESS_INFO': dict(pid=7, name='saved process', path='host0:game.self'),
            'EXTNL_PROC_INFO': [
                dict(pid=7, name='game', path='host0:game.self', budget_id=21),
                dict(pid=8, name='shell', path='vs0:shell.self', budget_id=22),
            ],
            'APP_LIST_INFO': [
                dict(app_id=70, pid=7, name='game app', path='host0:game.self', budget_id=0xffffffff),
                dict(app_id=7, pid=8, name='shell app', path='vs0:shell.self', budget_id=22),
            ],
            'BUDGET_INFO': [dict(uid=21, name='game budget'), dict(uid=22, name='shell budget')],
        }
        view.execute('coredump', 'device-owners', Path('.'))
        report = json.loads(output.getvalue())
        owners = report['owners']
        self.assertEqual([item['note'] for item in owners['main_audio_pid']['processes']],
                         ['PROCESS_INFO', 'EXTNL_PROC_INFO'])
        self.assertEqual(owners['main_audio_pid']['processes'][1]['budgets'], [dict(uid=21, name='game budget')])
        self.assertEqual(owners['main_audio_pid']['applications'][0]['budget_id'], 0xffffffff)
        self.assertEqual(owners['main_audio_pid']['applications'][0]['budgets'], [])
        self.assertEqual(owners['active_app_id']['processes'][0]['pid'], 8)
        self.assertEqual(owners['touch_pids'][1], dict(pid=9, applications=[], processes=[]))
        self.assertEqual(owners['rendering_pids'], [owners['main_audio_pid']])
        self.assertEqual(devices['main_audio_pid'], 7)
        del view.info['APP_LIST_INFO']
        view.info['BUDGET_INFO'] = {'error': 'Unreadable saved budget'}
        output.seek(0)
        output.truncate()
        view.execute('coredump', 'device-owners', Path('.'))
        partial = json.loads(output.getvalue())
        self.assertEqual(partial['note_status']['APP_LIST_INFO'], 'missing')
        self.assertEqual(partial['note_status']['BUDGET_INFO'], 'unreadable')
        self.assertEqual(partial['owners']['active_app_id'], dict(app_id=7, applications=[], processes=[]))
        external = partial['owners']['main_audio_pid']['processes'][1]
        self.assertEqual((external['budget_id'], external['budgets']), (21, []))

    def test_saved_wait_report_links_recorded_waiters_without_guessing_from_uid(self):
        output = StringIO()
        view = DumpView(None, output, (), None)
        words = [0x81001000, 2, 1, 0, 0, 0, 0, 0, 0]
        view.info = {
            'PROCESS_INFO': {'pid': 7},
            'threads': [dict(uid=11, name='multiple', wait_type=0x20000, wait_id=0,
                             wait_timeout=33, wait_detail=words)],
            'EVENTFLAG_INFO': [
                dict(uid=22, name='one', waiters=[dict(process=7, thread=11)]),
                dict(uid=24, name='other process', waiters=[dict(process=8, thread=11)]),
            ],
            'SMPL_EVENT_INFO': [dict(uid=23, name='two', waiters=[dict(process=7, thread=11)])],
            'MUTEX_INFO': {'error': 'No readable saved mutexes'},
        }
        view.execute('thread', 'wait-info', Path('.'))
        row = json.loads(output.getvalue())
        self.assertEqual(row['wait_details'], words)
        self.assertEqual(row['wait_timeout'], 33)
        self.assertEqual(row['extended_wait'],
                         dict(interface='IWaitDetailWaitMultipleEvents', address_of_wait_event_list=0x81001000,
                              number_of_wait_events=2, wait_mode=1))
        self.assertEqual([obj['uid'] for obj in row['object_links']], [22, 23])
        self.assertFalse(any(obj['matches_wait_target'] for obj in row['object_links']))
        self.assertEqual(row['unreadable_object_notes'], ['MUTEX_INFO'])
        self.assertEqual(row['captured_object_notes'], ['EVENTFLAG_INFO', 'SMPL_EVENT_INFO'])
        output.seek(0)
        output.truncate()
        view.execute('process', 'waits', Path('.'))
        self.assertEqual(json.loads(output.getvalue())['count'], 1)

    def test_saved_stop_reason_preserves_raw_code_and_exposes_stock_properties(self):
        output = StringIO()
        view = DumpView(None, output, (), None)
        view.info = {
            'PROCESS_INFO': {'pid': 10, 'stop_reason': 0x50001, 'stop_reason_detail': 0},
            'threads': [
                {'uid': 20, 'name': 'gpu', 'stop_reason': 0x50001, 'stop_reason_detail': 0},
                {'uid': 30, 'name': 'worker', 'stop_reason': 0x20001, 'stop_reason_detail': 4097},
            ],
        }
        view.execute('process', 'stop-reason', Path('.'))
        view.execute('thread', 'stop-reason', Path('.'))
        view.execute('thread', 'stop-reason id:30', Path('.'))
        records = []
        raw = output.getvalue()
        for _ in range(3):
            row, end = json.JSONDecoder().raw_decode(raw)
            records.append(row)
            raw = raw[end:].lstrip()
        self.assertEqual(records[0]['pid'], 10)
        self.assertEqual(records[1]['thread_id'], 20)
        for record in records[:2]:
            self.assertEqual((record['reason'], record['sdk_code'], record['sdk_name']),
                             (0x50001, 0x70000, 'STOP_REASON_GPU_EXCEPTION'))
            self.assertNotIn('break_or_watch_id', record)
        self.assertEqual((records[2]['thread_id'], records[2]['break_or_watch_id']), (30, 4097))
        self.assertTrue(all(row['attributes'] == 0 and not row['attributes_recorded'] for row in records))
        self.assertEqual(view.info['threads'][0]['stop_reason'], 0x50001)

    def test_saved_library_v6_keeps_utf8_names_and_native_export_tables(self):
        name = 'démo_日本'.encode('utf-8') + b'\0'
        header = struct.pack('<2I', 6, 1)
        record = struct.pack('<9I', 0, 7, 8, 1, 5, 1, 1, 1, 1)
        record += struct.pack('<7I', 0x1234, 0x81000001, 0x5678, 0x81000100, 0x36, 0x83, len(name))
        record += name + bytes(-len(name) % 4)
        library, = decode_libraries(header + record)
        self.assertEqual(library['name'], 'démo_日本')
        self.assertEqual(library['functions'], [(0x1234, 0x81000001)])
        self.assertEqual(library['variables'], [(0x5678, 0x81000100)])
        self.assertEqual((library['tls_offsets'], library['importers']), ([0x36], [0x83]))
        with self.assertRaisesRegex(ValueError, 'Unsupported LIBRARY_INFO'):
            decode_libraries(struct.pack('<I', 7) + (header + record)[4:])

    def test_coreview_userdata_shows_and_exports_exact_binary_without_padding(self):
        payload = b'debug\x00\xff'
        note = struct.pack('<3I', 6, 0, len(payload)) + payload + bytes(64)
        output = StringIO()
        view = DumpView(None, output, [], None)
        view.core = SimpleNamespace(note=lambda name: note if name == 'USER_INFO' else None)
        view.info = {}
        view.execute('coredump', 'userdata', Path('.'))
        self.assertEqual(json.loads(output.getvalue()), dict(size=len(payload), data_hex=payload.hex()))
        with TemporaryDirectory() as directory:
            root = Path(directory)
            command = 'userdata "callback bytes.bin"'
            view.execute('coredump', command, root)
            path = root / 'callback bytes.bin'
            self.assertEqual(path.read_bytes(), payload)
            with self.assertRaises(FileExistsError):
                view.execute('coredump', command, root)
            self.assertEqual(path.read_bytes(), payload)
        view.core = SimpleNamespace(note=lambda name: None)
        with self.assertRaisesRegex(ValueError, 'did not save USER_INFO'):
            view.execute('coredump', 'userdata', Path('.'))

    def test_saved_memory_coverage_keeps_native_counters_separate_from_load_bytes(self):
        output = StringIO()
        view = DumpView(None, output, [], None)
        summary = [dict(type=0x4002, size=8, saved=8), dict(type=0x4003, size=40, saved=40),
                   dict(type=0x1004, size=200, saved=200)]
        view.info = {'SUMMARY_INFO': summary}
        view.core = SimpleNamespace(segments=[Segment(0x81000000, bytes(8), 4, file_size=8),
                                              Segment(0x81001000, bytes(24), 4, file_size=32)],
                                    note=Mock(return_value=struct.pack('<I', 17)))
        view.run('coredump memory-coverage', Path('.'))
        expected = dict(pt_load=dict(segments=2, recorded_bytes=32, declared_file_bytes=40),
                        native_summary=[dict(level='mini', native_type=0x4002, planned_bytes=8, written_bytes=8),
                                        dict(level='full', native_type=0x4003, planned_bytes=40, written_bytes=40)])
        self.assertEqual(json.loads(output.getvalue()), expected)
        self.assertEqual(view.info['SUMMARY_INFO'], summary)
        output.seek(0)
        output.truncate()
        view.core.note.return_value = struct.pack('<I', 18)
        view.run('coredump memory-coverage', Path('.'))
        self.assertEqual(json.loads(output.getvalue()), dict(expected, native_summary=None))

    def test_saved_memory_blocks_use_the_stock_zero_attributes_and_allow_selection(self):
        record = struct.pack('<2I32s8I', 0, 0x40010005, b'fixture-block', 0x0c20d060, 0x81002000,
                             0x4000, 0x9876, 0x89ab, 0x5000, 0x1000, 0)
        rows = decode_memory_blocks(struct.pack('<2I', 1, 1) + record)
        row, = rows
        self.assertEqual((row['attributes'], row['user_id']), (0, 0))
        self.assertEqual(row['fields'], (0x9876, 0x89ab, 0x5000, 0x1000, 0))
        output = StringIO()
        view = DumpView(None, output, [], None)
        view.info = {'MEM_BLK_INFO': rows}
        view.execute('process', 'memory-blocks id:0x40010005', Path('.'))
        self.assertEqual(json.loads(output.getvalue())['name'], 'fixture-block')

    def test_system_info_keeps_supported_legacy_header_and_present_extended_words(self):
        legacy = bytearray(72)
        struct.pack_into('<I', legacy, 0, 1)
        struct.pack_into('<I', legacy, 8, 0x03600011)
        struct.pack_into('<I', legacy, 16, 0x03650011)
        struct.pack_into('<3IH', legacy, 40, 2, 0x124, 1, 1)
        row = decode_system(legacy)
        self.assertEqual((row['version'], row['firmware'], row['kernel_firmware_word']), (1, '3.60', 0x03650011))
        self.assertEqual((row['hardware_type'], row['dipsw'], row['is_dolce']), (2, 0x124, True))
        self.assertNotIn('timestamp', row)
        self.assertNotIn('qa_enabled', row)
        struct.pack_into('<I', legacy, 0, 4)
        extended = legacy + struct.pack('<Q4I', 0x100000123, 1, 72, 18, 0x1000000)
        row = decode_system(extended)
        self.assertEqual((row['version'], row['timestamp'], row['qa_enabled']), (4, 0x100000123, True))
        self.assertEqual((row['vsh_build_number'], row['gpi'], row['grown_physical_memory']), (72, 18, 0x1000000))
        self.assertEqual(decode_corefile(struct.pack('<4I24x', 1, 0, 19, 2)),
                         dict(version=1, format_version=[19, 0, 0, 0], program_class=2))

    def test_gpu_info_reports_the_native_snapshot_header_and_table_bounds(self):
        header = struct.pack('<3I6H9I', 5, 0x68, 0x37, 2026, 11, 22, 20, 14, 18,
                             125000, 0x10, 111000000, 222000000, 166500000, 4, 2, 1, 3)
        data = header + bytes(4 * (2 * 2 + 5 * (1 + 3)) + 8)
        info = gpu_snapshot(data)
        self.assertTrue(info['snapshot_present'])
        self.assertEqual(info['capture_flags'], 0x37)
        self.assertEqual(info['local_time'], dict(year=2026, month=11, day=22, hour=20,
                                                 minute=14, second=18, microsecond=125000))
        self.assertEqual(info['clock_words'], dict(first=222000000, second=111000000, crossbar=166500000))
        self.assertEqual(info['register_counts'], dict(master=2, per_core=1, indexed=3))
        self.assertEqual(info['trailing_bytes'], 8)
        self.assertFalse(gpu_snapshot(struct.pack('<I', 5) + bytes(60))['snapshot_present'])
        with self.assertRaisesRegex(ValueError, 'register tables'):
            gpu_snapshot(data[:-12])

    def test_gpu_activity_preserves_the_first_record_across_both_wrapped_rings(self):
        history = bytearray(0x810)
        struct.pack_into('<4I', history, 0, 0x65, 10, 0x810, 0)
        struct.pack_into('<II32s', history, 0x10, 11, 0x52abc, b'renderer')
        struct.pack_into('<4IQ', history, 0x10 + 40, 7, 12, 4, 16, 0x100002345)
        for index in range(8):
            struct.pack_into('<4IQ', history, 0x10 + 64 + 24 * index, index, 15, index + 4, 16,
                             0x100003456 + index)
        note = struct.pack('<3I', 8, 7, len(history)) + history
        activity = gpu_activity(note)
        row = activity['history']['processes'][0]
        self.assertEqual((activity['recovery_count'], activity['history']['process_count'], row['index']), (7, 10, 2))
        self.assertEqual(row['first_record'], dict(ticks_us=0x100002345, reason=12, analysis_detail=16,
                                                  frame_info_first=4, frame_info_second=7))
        self.assertEqual([record['index'] for record in row['records']], list(range(3, 11)))
        self.assertIsNone(gpu_activity(struct.pack('<3I', 8, 7, len(history)) + bytes(len(history)))['history'])
        with self.assertRaisesRegex(ValueError, 'payload extent'):
            gpu_activity(note[:-1])
        truncated = gpu_activity(struct.pack('<3I', 8, 7, 4100) + b'a' * 4096)
        self.assertTrue(truncated['truncated'])
        self.assertEqual(truncated['saved_bytes'], 4096)

    def test_sulpha_sends_stock_filters_and_required_pcm_dependencies(self):
        profiles = {
            0: profile('Server', [(5, 'Session', [(1, 'Id', 1)])]),
            1: profile('NGS Synth Trace', [(3, 'Voice', [(1, 'Handle', 3)]), (4, 'Other', [])]),
            2: profile('API', [(3, 'Update', [(1, 'Return', 1), (2, 'Handle', 3)]), (4, 'Release', [])]),
            3: profile('NGS Module Trace', [(8, 'Output', [(1, 'Index', 1)])]),
            4: profile('NGS PCM Audio Capture', [(1, 'PCM Sink Data Update',
                                                   [(1, 'SinkId', 3), (2, 'Seq', 3), (3, 'Data', 254), (4, 'Size', 3)]),
                                                  (2, 'PCM Sink Register', [(1, 'SinkId', 3)])]),
            5: profile('Disabled', [(1, 'Off', [(1, 'Unused', 1)])]),
        }
        captured = []

        def command(opcode, ticket=0, payload=b'', **kwargs):
            captured.append((opcode, ticket, payload))
            if opcode == 97:
                return {4: bytes(profiles)}
            if opcode == 99:
                return {123: profiles[ticket]}

        pipe = type('Pipe', (), {'sock': None})()
        server = SulphaServer(pipe, BytesIO())
        selection = list(map(filter_argument, ('API:Update:Return', '2:4:',
                                              'NGS PCM Audio Capture:PCM Sink Data Update:Data', 'Disabled:')))
        with patch.object(server, 'command', side_effect=command), patch.object(server, 'trace'):
            server.record(1, [], selection)
        filters = {ticket: data.hex() for opcode, ticket, data in captured if opcode == 101}
        self.assertEqual(filters, {
            0: '31083006810105040101', 1: '31083006810103040101',
            2: '310d30068101030401013003810104', 3: '31083006810108040101',
            4: '3112300881010104030102033006810102040101',
        })
        self.assertEqual(filter_payload({}), b'')
        self.assertNotIn((107, 5, b''), captured)
        handshake, start = [i for i, (opcode, _, _) in enumerate(captured) if opcode in (103, 107)][:2]
        self.assertEqual(start, handshake + 1)

    def test_sulpha_window_keeps_late_packets_schema_sparse_state_and_pcm(self):
        output = BytesIO()
        retained = SulphaWindow(output, 15)
        schema = profile('Agent', [(1, 'Node', [(1, 'One', 1), (2, 'Two', 1)]),
                                   (2, 'PCM', [(1, 'Data', 254)])])
        profile_packet = packet(1, field(100, field(123, schema)))
        old_pcm = event(1, 18, 2, [(1, b'old')])
        new_pcm = event(1, 55, 2, [(1, b'new\0\xff')])
        for raw in (FILE.pack(b'SULP', 1000), profile_packet, event(1, 4, 1, [(1, b'\x04')], 2),
                    event(1, 12, 1, [(2, b'\x05')], 2), event(1, 9, 1, [(1, b'\x03')], 3),
                    old_pcm, event(1, 19, 1, node=3, destroy=True), new_pcm,
                    event(1, 51, 1, [(2, b'\x06')], 2)):
            retained.write(raw)
        retained.finish()
        data = output.getvalue()
        self.assertIn(profile_packet, data)
        self.assertIn(new_pcm, data)
        self.assertNotIn(old_pcm, data)
        rows = list(capture(BytesIO(data)))
        self.assertEqual([row['timestamp'] for row in rows[1:]], [40, 55, 51])
        self.assertEqual(rows[1]['node'], 2)
        self.assertEqual({prop['id']: prop['value'] for prop in rows[1]['properties']}, {1: 4, 2: 5})

    def test_retained_native_archive_saves_starting_state_outside_the_event_stream(self):
        output = BytesIO()
        retained = SulphaWindow(output, 15_000)
        schema = profile('Agent', [(1, 'Voice', [(1, 'Active', 1), (2, 'Name', 142)]),
                                   (2, 'PCM', [(1, 'Data', 254)])])
        retained.write(FILE.pack(b'SULP', 1000))
        retained.write(packet(1, field(100, field(123, schema))))
        left = event(1, 4_000, 1, [(1, b'\0')], 2)
        right = event(1, 4_000, 1, [(1, b'\x01')], 4)
        stamp_size = len(field(96, field(128, (4_000).to_bytes(8, 'big'))))
        retained.write(packet(1, left[FRAME.size:] + right[FRAME.size + stamp_size:]))
        retained.write(event(1, 12_000, 1, [(2, b'Voice fixture')], 2))
        retained.write(event(1, 17_000, 1, node=3, destroy=True))
        retained.write(event(1, 40_000, 1, [(1, b'\x01')], 2))
        retained.write(event(1, 55_000, 2, [(1, b'audio')]))
        snapshot = retained.finish(snapshot=True)
        self.assertEqual([row['timestamp'] for row in list(capture(BytesIO(output.getvalue())))[1:]], [40_000, 55_000])
        archive = BytesIO()
        with patch('sulpha_datastore.snapshot_state', wraps=snapshot_state) as encode_snapshot:
            self.assertEqual(write_datastore(BytesIO(output.getvalue()), archive, starting_snapshot=snapshot), 2)
        nodes, _, cutoff = encode_snapshot.call_args.args
        self.assertEqual(cutoff, 400)
        self.assertEqual(set(nodes), {2, 4})
        self.assertEqual(nodes[2][1]['created'], 40)
        self.assertEqual([row['value'] for row in nodes[2][1]['properties'].values()], [0, 'Voice fixture'])
        self.assertIn(b'SulphaTool.TraceNode+Snapshot', archive.getvalue())

    def test_sulpha_projects_extra_device_properties_and_preserves_node_teardown(self):
        output = BytesIO()
        output.write(FILE.pack(b'SULP', 1000))
        server = SulphaServer(None, output)
        server.capture_masks = {2: {3: {1}}, 4: {1: {3}, 2: {1}}}
        packets = [
            event(0, 1, 7, [(1, b'session')]),
            event(2, 2, 3, [(1, b'\x00'), (2, b'\xaa\xbb\xcc\xdd')]),
            event(2, 3, 4, [(1, b'omit')]),
            event(4, 4, 2, [(1, b'\xaa')], 12),
            event(4, 5, 1, [(3, b'\x00\x11\xaa\xff')]),
            event(4, 6, 3, [(1, b'omit')], 12),
            event(4, 7, 3, [(1, b'omit')], 12, destroy=True),
            event(4, 8, 3, [(1, b'omit')], 12, destroy=True),
        ]
        for data in packets:
            server.buffer.extend(data)
            server.receive(None)
        rows = list(capture(BytesIO(output.getvalue())))
        self.assertEqual([(row['agent_id'], row['event_id'], row['timestamp']) for row in rows],
                         [(0, 7, 1), (2, 3, 2), (4, 2, 4), (4, 1, 5), (4, 3, 7)])
        self.assertEqual([(prop['id'], prop['value']) for prop in rows[1]['properties']], [(1, b'\x00')])
        self.assertEqual(rows[-1]['node_action'], 'destroy')
        self.assertEqual(rows[-1]['properties'], [])
        self.assertIn(packets[4], output.getvalue())

    def test_sulpha_manual_start_and_interrupt_still_stop_the_producer(self):
        server = SulphaServer(None, BytesIO())
        catalog = profile('Agent', [(1, 'Event', [])])
        seen = []

        def command(opcode, ticket=0, payload=b'', **kwargs):
            seen.append((opcode, ticket))
            return {97: {4: b'\x01'}, 99: {123: catalog}}.get(opcode, {})

        def start():
            self.assertEqual(seen[-1], (103, 0))
            self.assertNotIn((107, 1), seen)
            return '\n'

        with (patch.object(server, 'command', side_effect=command),
              patch('sulpha.sys.stdin.readline', side_effect=start),
              patch('sulpha.sys.stderr', new=StringIO()),
              patch.object(server, 'trace', side_effect=KeyboardInterrupt)):
            self.assertEqual(server.record(1, [], wait_start=True), ['0x1 Agent'])
        self.assertEqual(seen[-3:], [(107, 1), (111, 1), (115, 0)])

    def test_sulpha_selects_whole_agents_by_name_and_disconnects_during_setup(self):
        server = SulphaServer(None, BytesIO())
        catalogs = {0: profile('Session', [(1, 'Started', [])]),
                    1: profile('Synth Engine', [(1, 'Voice', [])]),
                    2: profile('Calls', [(1, 'Return', [])])}
        seen = []

        def command(opcode, ticket=0, payload=b'', **_):
            seen.append((opcode, ticket))
            if opcode == 97:
                return {4: bytes(catalogs)}
            if opcode == 99:
                return {123: catalogs[ticket]}
            return {}

        with (patch.object(server, 'command', side_effect=command), patch.object(server, 'trace')):
            self.assertEqual(server.record(0, ['Synth Engine']), ['0x0 Session', '0x1 Synth Engine'])
            self.assertEqual([ticket for opcode, ticket in seen if opcode == 107], [0, 1])
            self.assertNotIn((101, 2), seen)
            self.assertEqual(seen[-1], (115, 0))
            seen.clear()
            with self.assertRaisesRegex(ValueError, 'named .*missing'):
                server.record(0, ['missing'])
            self.assertNotIn((103, 0), seen)
            self.assertEqual(seen[-1], (115, 0))
        with patch.object(server, 'command', side_effect=[{4: b'\1'}, KeyboardInterrupt(), None]) as commands:
            with self.assertRaises(KeyboardInterrupt):
                server.record(0, [])
            commands.assert_called_with(115, reply=False)

    def test_sulpha_tool_output_filters_native_message_types(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'capture.sul'
            source.write_bytes(FILE.pack(b'SULP', 1000))
            log = root / 'info.jsonl'
            argv = ['sulpha.py', str(source), '--output-log', str(log)]
            with patch.object(sys, 'argv', argv), redirect_stdout(StringIO()):
                sulpha_main()
            rows = [json.loads(line) for line in log.read_text().splitlines()]
            self.assertEqual([(row['type_id'], row['operation'], row['event']) for row in rows],
                             [(2, 'open', 'started'), (2, 'open', 'finished')])
            source.write_bytes(FILE.pack(b'SULP', 1))
            error_log = root / 'errors.jsonl'
            with patch.object(sys, 'argv', argv[:3] + [str(error_log), '--output-type', 'error']):
                with self.assertRaisesRegex(ValueError, 'native SULP v1000'):
                    sulpha_main()
            error, = [json.loads(line) for line in error_log.read_text().splitlines()]
            self.assertEqual((error['type_id'], error['event']), (0, 'failed'))
            warning_log = root / 'warnings.jsonl'
            with (patch.object(sys, 'argv', argv[:3] + [str(warning_log), '--output-type', 'warning']),
                  patch('sulpha.run', side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt)):
                sulpha_main()
            warning, = [json.loads(line) for line in warning_log.read_text().splitlines()]
            self.assertEqual((warning['type_id'], warning['event']), (1, 'cancelled'))

    def test_sulpha_probe_uses_stock_brief_profile_and_status_fields(self):
        server = SulphaServer(None, BytesIO())
        commands = []

        def command(opcode, ticket=0, payload=b'', **kwargs):
            commands.append((opcode, ticket, payload, kwargs.get('reply', True)))
            return {97: {4: b'\x03', 130: b'\x01', 131: b'\x01'},
                    99: {131: bytes(16)}, 113: {129: b'\x05'}}.get(opcode, {})

        with patch.object(server, 'command', side_effect=command):
            result = server.profiles_only([], detailed=False, negotiate=False, query_status=5)
        self.assertEqual(result['agents'][0]['guid'], '00000000-0000-0000-0000-000000000000')
        self.assertTrue(result['status_reply_received'])
        self.assertEqual(result['status_attributes'], {129: '05'})
        self.assertIn((99, 3, bytes.fromhex('820100830100'), True), commands)
        self.assertIn((113, 0, bytes.fromhex('810105'), True), commands)
        self.assertEqual(commands[-1], (115, 0, b'', False))
        self.assertTrue(all(opcode != 107 for opcode, _, _, _ in commands))

    def test_unanswered_sulpha_status_preserves_the_profiles_and_closes(self):
        sent = []
        pipe = type('Pipe', (), {'send': sent.append, 'timeout': 1})()
        server = SulphaServer(pipe, BytesIO())
        response = [(0, 1, [(98, field(4, b'\x01'))]),
                    (1, 2, [(100, field(123, profile('NGS', [])))]),
                    (0, 3, [(104, b'')]), TimeoutError('no response')]
        with patch.object(server, 'receive', side_effect=response):
            result = server.profiles_only([], detailed=True, negotiate=True, query_status=0)
        self.assertEqual(result['agents'][0]['name'], 'NGS')
        self.assertFalse(result['status_reply_received'])
        self.assertNotIn('status_attributes', result)
        self.assertEqual(sent[-4:], [bytes.fromhex('00040002'), bytes.fromhex('7100'),
                                     bytes.fromhex('00050002'), bytes.fromhex('7300')])

    def test_sulpha_session_end_is_asynchronous_and_invalid_request_is_scoped(self):
        sent = []
        pipe = type('Pipe', (), {'send': sent.append, 'timeout': 1})()
        output = BytesIO(FILE.pack(b'SULP', 1000))
        output.seek(0, 2)
        server = SulphaServer(pipe, output)
        payload = field(116)
        server.buffer.extend(FRAME.pack(0, 77, len(payload)) + payload)
        with self.assertRaisesRegex(ConnectionError, 'ended the session'):
            server.command(103)
        self.assertIsNone(server.command(115, reply=False))
        self.assertEqual(len(sent), 2)
        end, = capture(BytesIO(output.getvalue()))
        self.assertEqual((end['kind'], end['request'], end['code']), ('session_end', 77, 116))

        server = SulphaServer(pipe, BytesIO())
        invalid = field(118)
        server.buffer.extend(FRAME.pack(1, 1, len(invalid)) + invalid)
        with self.assertRaisesRegex(ValueError, 'rejected command 101'):
            server.command(101, 1)
        self.assertFalse(server.session_ended)

    def test_sulpha_live_controls_mark_the_last_captured_event_and_stop(self):
        server = SulphaServer(type('Pipe', (), {'sock': 'target'})(), BytesIO())
        channel = (12, 3)
        server.live_channels = {channel: None}
        server.live_profiles = {4: {'events': {3: {'properties': {3: {'type': 3}}}}}}
        server.buffer.extend(event(4, 5, 3, [(3, b'\x00\x80')], 12))
        server.receive(None)
        self.assertEqual(server.live_channels[channel], 128)
        control = StringIO('bookmark One\nstop\n')
        with patch('sulpha.select', return_value=([control], [], [])):
            server.trace(5, None, 0, 0, control, save_bookmarks=True)
        self.assertEqual(server.user_bookmarks, [(5, 'One')])

    def test_sulpha_streamed_events_match_the_projected_capture(self):
        schema = profile('Agent', [(1, 'Update', [(1, 'Drop', 1), (2, 'Keep', 1)]), (2, 'Other', [])])
        header = FILE.pack(b'SULP', 1000) + packet(1, field(100, field(123, schema)))
        output, live = BytesIO(header), StringIO()
        output.seek(0, 2)
        server = SulphaServer(None, output, live)
        server.live_profiles = {1: next(capture(BytesIO(header)))}
        server.capture_masks = {1: {1: {2}}}
        server.buffer.extend(event(1, 557, 2) + event(1, 901, 1, [(1, b'\x07'), (2, b'\x81')], 18))
        server.receive(None)
        self.assertEqual(live.getvalue(), '')
        server.receive(None)
        expected, = [row for row in capture(BytesIO(output.getvalue())) if row['kind'] == 'event']
        self.assertEqual(json.loads(live.getvalue()), expected)
        self.assertEqual(expected['properties'], [dict(id=2, name='Keep', value=129)])
        self.assertEqual(expected['timestamp'], 901)

    def test_sulpha_command_preserves_stock_numeric_and_blob_encodings(self):
        properties = {1: {'type': 131}, 2: {'type': 142}, 3: {'type': 254}, 4: {'type': 8}}
        self.assertEqual(command_payload(properties, [(3, '0080ff'), (2, 'é'), (1, '-3')]),
                         bytes.fromhex('0104fffffffd0202c3a903030080ff'))
        with self.assertRaisesRegex(ValueError, 'cannot serialize'):
            command_payload(properties, [(4, '1')])

    def test_stock_csv_leaves_blank_fields_and_uses_lazy_reader_name(self):
        schema = profile('Agent', [(8, 'Wave', [(2, 'Comment', 142), (5, 'Data', 254)])])
        rows = [FILE.pack(b'SULP', 1000), packet(1, field(100, field(123, schema))),
                event(1, 10000000200, 8, [(5, b'\x11\x22')])]
        output = StringIO()
        self.assertEqual(write_csv(capture(BytesIO(b''.join(rows))), output), 1)
        self.assertEqual(output.getvalue(),
                         '0:00:00:10.0000002, Wave, Agent, Comment: , Data: '
                         'SulphaTool.Data.LazySulphaEvent+ByteArrayReader, \r\n')

    def test_server_bookmark_preserves_id_in_a_native_event(self):
        stamp = field(96, field(128, b'\x64'))
        for tag, encoded, identifier in ((10, b'\xff\xff\xff\xfe', -2), (0x8a, b'\x12\x34', 0x1234)):
            mark = packet(0, stamp + field(122, field(tag, encoded) + field(12, b'route')))
            raw = BytesIO(FILE.pack(b'SULP', 1000) + mark)
            output = BytesIO()
            self.assertEqual(write_datastore(raw, output), 1)
            event_payload = struct.pack('<I', 2) + b'\x01' + net_string('route') + b'\x02' + struct.pack('<i', identifier)
            self.assertIn(struct.pack('<IQQBB', 22 + len(event_payload), 0, 1, 0, 13) + event_payload,
                          output.getvalue())
        footer = BytesIO(net_string('déjà') + struct.pack('<Q', 24))
        self.assertEqual(list(datastore_bookmarks(footer, {'BookmarkOffset': 0, 'BookmarksCount': 1})),
                         [dict(source='user', index=0, name='déjà', dotnet_time=24)])

    def test_sulpha_writer_uses_exact_companion_profiles_only_for_omitted_agents(self):
        header = FILE.pack(b'SULP', 1000)
        original = profile('Original', [(3, 'Event', [(1, 'Count', 3)])])
        overlap = profile('Companion overlap', [(3, 'Event', [(1, 'Name', 142)])])
        fallback = profile('Missing agent', [(3, 'Event', [(1, 'Offset', 130)])])
        own_guid, missing_guid = bytes(range(16)), bytes(range(16, 32))

        def advertised(agent, guid, schema):
            return packet(agent, field(100, field(131, guid) + field(123, schema)))

        embedded = advertised(3, own_guid, original)
        missing = event(4, 200, 3, [(1, b'\xff\xfe')])
        raw = header + embedded + event(3, 100, 3, [(1, b'\x01\x02')]) + missing
        source = header + advertised(3, own_guid, overlap) + advertised(4, missing_guid, fallback)
        source += advertised(5, bytes(16), profile('Unused agent', []))

        with self.assertRaisesRegex(ValueError, 'No Sulpha profile for agent 4 event 3'):
            write_datastore(BytesIO(raw), BytesIO())
        dest = BytesIO()
        with patch('sulpha_datastore.registry', wraps=registry) as serialized:
            self.assertEqual(write_datastore(BytesIO(raw), dest, schema_raw=BytesIO(source)), 2)
        serialized.assert_called_once_with({3: (own_guid, original), 4: (missing_guid, fallback)})
        retained = struct.pack('<IBI', 1, 1, 0x102)
        restored = struct.pack('<IBh', 1, 1, -2)
        expected = (EVENT.pack(EVENT.size + len(retained), 0, 1, 3, 3) + retained +
                    EVENT.pack(EVENT.size + len(restored), 1, 2, 4, 3) + restored)
        self.assertIn(expected, dest.getvalue())

    def test_sulpha_writer_refuses_conflicts_and_unproved_events_with_a_companion(self):
        header = FILE.pack(b'SULP', 1000)
        schema = profile('PCM', [(3, 'Destroy', [])])
        advertised = packet(4, field(100, field(123, schema)))
        conflict = packet(4, field(100, field(123, profile('Other PCM', [(3, 'Other', [])]))))
        teardown = event(4, 100, 3)
        for capture_bytes, schema_bytes, error in (
                (teardown, advertised + conflict, 'changed its profile'),
                (advertised + teardown + conflict, advertised, 'changed its profile'),
                (teardown + advertised, advertised, 'No Sulpha profile for agent 4 event 3'),
                (event(4, 100, 7), advertised, 'No Sulpha profile for agent 4 event 7'),
                (event(4, 100, 3, [(1, b'\x01')]), advertised, 'no definition for ID 1')):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                write_datastore(BytesIO(header + capture_bytes), BytesIO(), schema_raw=BytesIO(header + schema_bytes))

    def test_raw_sulpha_save_selection_uses_companion_and_keeps_native_save_as_separate(self):
        header = FILE.pack(b'SULP', 1000)
        embedded = packet(1, field(100, field(123, profile('Original', [(3, 'Value', [(1, 'Count', 3)])]))))
        companion = packet(1, field(100, field(123, profile('Overlap', [(3, 'Value', [(1, 'Name', 142)])]))))
        companion += packet(4, field(100, field(123, profile('Fallback', [(3, 'Teardown', [])]))))
        raw = header + embedded + event(1, 100, 3, [(1, b'\x12')]) + event(4, 200, 3)
        with TemporaryDirectory() as directory:
            base = Path(directory)
            source, schema, selected = (base / name for name in ('input.sul', 'profiles.sul', 'selection.sulpha'))
            source.write_bytes(raw)
            schema.write_bytes(header + companion)
            original = BytesIO()
            write_datastore(BytesIO(raw), original, schema_raw=BytesIO(header + companion))
            expected_archive = original.getvalue()

            def capture_selection(stream, output, interval, *, sdk_selection=False):
                self.assertEqual(interval, (0, 1))
                self.assertTrue(sdk_selection)
                # The archive UUID is independent for each conversion.
                expected_payload = struct.pack('<IBI', 1, 1, 0x12)
                data = stream.read()
                self.assertIn(EVENT.pack(EVENT.size + len(expected_payload), 0, 1, 1, 3) + expected_payload, data)
                self.assertIn(EVENT.pack(EVENT.size + 4, 1, 2, 4, 3) + struct.pack('<I', 0), data)
                output.write(b'selection')

            command = ['sulpha.py', str(source), '--save-as', str(selected), '--capture-range', '0:1']
            with patch.object(sys, 'argv', command), self.assertRaisesRegex(ValueError, 'No Sulpha profile'):
                sulpha_main()
            self.assertFalse(selected.exists())
            arguments = command + ['--schema-raw', str(schema)]
            with (patch.object(sys, 'argv', arguments),
                  patch('sulpha_datastore.select_datastore', side_effect=capture_selection) as select):
                sulpha_main()
            select.assert_called_once()
            self.assertEqual(selected.read_bytes(), b'selection')
            selected.unlink()
            source.write_bytes(expected_archive)
            with patch.object(sys, 'argv', arguments), self.assertRaisesRegex(ValueError, 'requires a raw .sul'):
                sulpha_main()
            self.assertFalse(selected.exists())
            with (patch.object(sys, 'argv', command[:4] + ['--schema-raw', str(schema)]),
                  patch.object(sys, 'stderr', StringIO()), self.assertRaises(SystemExit)):
                sulpha_main()
            self.assertFalse(selected.exists())
            self.assertFalse(list(base.glob('.sulpha-*')))

    def test_raw_sulpha_queries_use_only_the_needed_companion_profiles(self):
        header = FILE.pack(b'SULP', 1000)

        def advertise(ticket, name, label, kind, guid=None):
            identity = field(131, bytes.fromhex(guid.replace('-', ''))) if guid else b''
            return packet(ticket, field(100, identity + field(123, profile(name, [(3, 'Trace', [(1, label, kind)])]))))

        original = (header + advertise(1, 'Embedded', 'Count', 3)
                    + event(1, 100, 3, [(1, b'\x12')]) + event(3, 200, 3, [(1, b'early')])
                    + event(4, 300, 7) + advertise(3, 'Late embedded', 'Name', 142)
                    + event(3, 400, 3, [(1, b'known')]) + event(4, 500, 3, [(1, b'\xff\xfe')])
                    + event(4, 550, 7) + event(5, 600, 7))
        schema = (header + advertise(1, 'Overlapping companion', 'Wrong', 142)
                  + advertise(3, 'Late overlap', 'Wrong', 142) + advertise(4, 'Fallback', 'Offset', 130, NGS_CALL_AGENT)
                  + advertise(5, 'No known event', 'Unused', 3) + advertise(6, 'Unused agent', 'Unused', 3))
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'capture.sul'
            companion = Path(directory) / 'profiles.sul'
            source.write_bytes(original)
            companion.write_bytes(schema)

            def view(*options):
                argv = ['sulpha.py', str(source), '--schema-raw', str(companion), *options]
                output = StringIO()
                with patch.object(sys, 'argv', argv), redirect_stdout(output):
                    sulpha_main()
                return output.getvalue()

            records = [json.loads(line) for line in view().splitlines()]
            self.assertEqual([(row['agent_id'], row['name']) for row in records if row['kind'] == 'profile'],
                             [(1, 'Embedded'), (3, 'Late embedded'), (4, 'Fallback')])
            events = [row for row in records if row['kind'] == 'event']
            self.assertEqual([row['event_index'] for row in events], list(range(7)))
            self.assertEqual(events[0]['properties'], [dict(id=1, name='Count', value=0x12)])
            self.assertIsNone(events[1]['agent'])
            self.assertEqual(events[3]['properties'], [dict(id=1, name='Name', value='known')])
            self.assertEqual(events[4]['properties'], [dict(id=1, name='Offset', value=-2)])
            fallback = next(index for index, row in enumerate(records)
                            if row['kind'] == 'profile' and row['agent_id'] == 4)
            self.assertEqual(records[fallback + 1], events[4])
            self.assertEqual(json.loads(view('--schema', 'Fallback:Trace:Offset'))['schema']['type'], 130)
            self.assertEqual(json.loads(view('--step', 'next', '--from-time', '0', '--step-kind', '4:3')), events[4])
            calls = json.loads(view('--call-log'))['events']
            self.assertEqual(calls, [dict(events[4], handles=[])])

    def test_bookmark_clock_uses_earliest_analyzed_record_and_ignores_datetime_kind(self):
        server = dict(kind='message', code=122, timestamp=1000, bookmark_id=1, bookmark_name='native')
        event = dict(kind='event', agent_id=1, event_id=1, timestamp=10000)
        user = dict(source='user', index=0, name='saved', dotnet_time=(1 << 62) + 10)
        marks = list(bookmark_rows([event, server], [user]))
        self.assertEqual([(row['name'], row['bookmark_index'], row['elapsed_ticks']) for row in marks],
                         [('saved', 0, 0), ('native', 1, 0)])
        self.assertEqual(marks[0]['dotnet_time'], user['dotnet_time'])

    def test_core_user_data_and_screenshot_note_extents(self):
        payload = b'first\x00second\xff'
        data = struct.pack('<3I', 6, 0, len(payload)) + payload.ljust(0x4000, b'\0')
        self.assertEqual(user_data(data), payload)
        with self.assertRaisesRegex(ValueError, 'payload exceeds'):
            user_data(data[:14])

        data = struct.pack('<6I', 8, 0, 123, 2, 1, 0) + bytes.fromhex('ff0000ff 0000ff80')
        self.assertEqual((screenshot_info(data)['width'], screenshot_info(data)['height']), (2, 1))
        png = screenshot_png(data)
        size, tag = struct.unpack_from('>I4s', png, 33)
        self.assertEqual((tag, zlib.decompress(png[41:41 + size])), (b'IDAT', bytes.fromhex('00ff00000000ff')))
        with self.assertRaisesRegex(ValueError, 'extent'):
            screenshot_png(data[:-1])
        with self.assertRaisesRegex(ValueError, 'empty screenshot'):
            screenshot_png(struct.pack('<6I', 8, 0, 0, 0, 0, 0))

    def test_saved_event_log_reads_native_headers_and_schema_payloads(self):
        title = b'VITATEST1\0'
        first = struct.pack('<II12sHHIIIIQQII', 68, len(title), title, 10001, 4,
                            0x10005, 0x10241, 0, 0, 0, 0x100000005, 0, 3) + b'\x01\x02\x03\0'
        second = struct.pack('<II12sHHIIIIQQII', 64, 0, b'', 7, 8,
                             1, 2, 3, 4, 5, 6, 7, 0)
        records = (first + second).ljust(2048, b'\0')
        raw = struct.pack('<IIH2x', 9, 0, 2) + records
        log = event_log_info(raw)
        self.assertEqual((log['recorded_blocks'], log['data']), (2, records))
        self.assertEqual(log['events'][0], dict(offset=0, size=68, title_id='VITATEST1', category=10001,
                                                type=4, pid=0x10005, tid=0x10241, unix_seconds=0,
                                                unix_microseconds=0, local_time=0, system_ticks=0x100000005,
                                                duration_ms=0, payload=b'\x01\x02\x03'))
        self.assertEqual((log['events'][1]['offset'], log['events'][1]['unix_microseconds'],
                          log['events'][1]['duration_ms'], log['events'][1]['payload']), (68, 4, 7, b''))

        with TemporaryDirectory() as directory:
            folder = Path(directory)
            schema = folder / 'event schema.xml'
            schema.write_text('<root><header>' + '<field name="header" type="uint32"/>' * 8 +
                              '</header><categories><category id="10001" name="system">'
                              '<event id="4" name="process_suspend"><field name="reason" type="uint16"/>'
                              '</event></category></categories></root>')
            output = StringIO()
            view = DumpView(folder, output, [], None)
            view.info = {'EVENT_LOG_INFO': log}
            view.run('coredump event-log --schema "event schema.xml"', folder)
            typed, unknown = json.loads(output.getvalue())['events']
            self.assertEqual((typed['event_name'], typed['fields'][0]['value'], typed['trailing_payload_hex']),
                             ('process_suspend', 0x0201, '03'))
            self.assertEqual((typed['payload'], unknown['decode_error']),
                             ('010203', 'no definition for category 7 event 8'))

        malformed = bytearray(raw)
        struct.pack_into('<I', malformed, 12, 0)
        invalid = event_log_info(malformed)
        self.assertIn('Invalid CP Event', invalid['error'])
        self.assertEqual(invalid['data'], malformed[12:])
        self.assertNotIn('events', invalid)
        malformed = bytearray(raw)
        struct.pack_into('<H', malformed, 8, 3)
        invalid = event_log_info(malformed)
        self.assertIn('Invalid CP Event', invalid['error'])
        self.assertEqual(invalid['data'], records)

    def test_symbols_require_the_matching_recorded_sdk_fingerprint(self):
        names = b'\0.shstrtab\0.sceModuleInfo.rodata\0'
        elf = bytearray(0x200)
        struct.pack_into('<16sHHIIIIIHHHHHH', elf, 0, b'\x7fELF\x01\x01\x01',
                         0xfe04, 40, 1, 0, 52, 0x188, 0, 52, 32, 1, 40, 3, 1)
        struct.pack_into('<8I', elf, 52, 1, 0x100, 0x81000000, 0, 92, 92, 5, 4)
        elf[0x160:0x160 + len(names)] = names
        struct.pack_into('<10I', elf, 0x1b0, 1, 3, 0, 0, 0x160, len(names), 0, 0, 1, 0)
        struct.pack_into('<10I', elf, 0x1d8, 11, 1, 0, 0x81000000, 0x100, 92, 0, 0, 4, 0)
        struct.pack_into('<I', elf, 0x134, 0xe4fe3f6c)
        module = dict(name='program.elf', segments=[dict(start=0x81010000, size=92)])
        unknown = dict(module, segments=[dict(start=0x81000000, size=92)])
        with TemporaryDirectory() as work:
            file = Path(work) / module['name']
            file.write_bytes(elf)
            matching = dict(module, fingerprint=0xe4fe3f6c)
            mismatched = dict(module, fingerprint=0x69eecdc2)
            self.assertEqual(Symbols(file, [unknown, matching]).ranges[0][0], 0x81010000)
            self.assertEqual(Symbols(file, [mismatched]).ranges, [])
            self.assertTrue(Symbols(file, [unknown]).ranges)

    def test_core_file_records_keep_both_paths_and_next_descriptor(self):
        note = bytearray(struct.pack('<2I', 5, 2))
        for uid, resolved, opened in ((0x40010003, b'host0:/path\0', b'file\0'), (0x40010005, b'', b'tty0:\0')):
            note += struct.pack('<6Iqq8I', 0, uid, 0, 0x1, 0x52f23, 0o600, 1 << 40, 1 << 42, *([0] * 8))
            for name in (resolved, opened):
                note += struct.pack('<I', len(name)) + name.ljust((len(name) + 3) & ~3, b'\0')
        rows = decode_files(note)
        self.assertEqual([(r['resolved_path'], r['open_path']) for r in rows], [('host0:/path', 'file'), ('', 'tty0:')])
        self.assertEqual((rows[1]['uid'], rows[1]['position'], rows[1]['size']), (0x40010005, 1 << 40, 1 << 42))

    def test_core_thread_record_keeps_distinct_initial_and_current_fields(self):
        entry = bytearray(0xc8)
        struct.pack_into('<2I', entry, 0, len(entry), 0x40010005)
        struct.pack_into('<3I', entry, 0x28, 0x1000, 0x2040, 8)
        struct.pack_into('<2Ii2IQ', entry, 0x54, 7, 2, -1, 9, 0x40010007, 0x1234567890)
        note = struct.pack('<2I', 18, 1) + entry
        core = type('Core', (), {'note': lambda _self, name: note if name == 'THREAD_INFO' else None})()
        row, = decode_threads(core)
        self.assertEqual((row['initial_attributes'], row['attributes'], row['initial_affinity'], row['affinity']),
                         (0x1000, 0x2040, 7, 2))
        self.assertEqual((row['last_cpu'], row['wait_type'], row['wait_id'], row['run_clocks']),
                         (-1, 9, 0x40010007, 0x1234567890))

    def test_coreview_extracts_exact_module_metadata_excluding_alignment(self):
        raw = struct.pack('<6I', 2, 2, 0x40010005, 0, 0x40010007, 5) + b'\x00abc\xff\x00\x00\x00'
        records = module_metadata(raw)
        self.assertEqual([(row['module'], row['data']) for row in records],
                         [(0x40010005, b''), (0x40010007, b'\x00abc\xff')])
        with self.assertRaisesRegex(ValueError, 'exceeds its note'):
            module_metadata(raw[:-1])
        view = DumpView(Path('.'), StringIO(), [], None)
        view.info = {'modules': [dict(uid=0x40010007, name='fixture.elf')], 'META_DATA_INFO': records}
        with TemporaryDirectory() as directory:
            path = Path(directory)
            view.saved_module_metadata('fixture.elf "debug metadata.bin"', path)
            self.assertEqual((path / 'debug metadata.bin').read_bytes(), b'\x00abc\xff')

    def test_saved_module_path_uses_the_executable_entry_and_separates_the_sdk_path(self):
        address = 0x81001000
        records = []
        for uid, permissions, fingerprint, name in (
                (0x40010003, 6, 1, b'data.prx'), (0x40010005, 5, 2, b'title.elf')):
            header = bytearray(80)
            struct.pack_into('<I', header, 4, uid)
            header[0x24:0x24 + len(name)] = name
            struct.pack_into('<II', header, 0x48, fingerprint, 1)
            records.append(header + struct.pack('<5I', 20, permissions, address, 0x1000, 16) + bytes(16))
        module_note = Note('MODULE_INFO', 0x1005, struct.pack('<2I', 1, len(records)) + b''.join(records))
        core = Core.__new__(Core)
        core.segments = []

        def modules(entry, path):
            record = bytearray(92)
            struct.pack_into('<2I', record, 0, 1, 92)
            struct.pack_into('<I', record, 8, 0x50123)
            struct.pack_into('<II', record, 56, entry, 1)
            raw = path.encode() + b'\0'
            struct.pack_into('<I', record, 88, len(raw))
            process = Note('PROCESS_INFO', 0x1002, record + raw.ljust((len(raw) + 3) & ~3, b'\0'))
            core.notes = [process, module_note]
            core.by_name = {note.name: note for note in core.notes}
            return decode(core)['modules']

        data, main = modules(address | 1, 'host0:folder/title.self')
        self.assertNotIn('path', data)
        self.assertNotIn('sdk_path', data)
        self.assertEqual((main['path'], main['sdk_path']), ('host0:folder/title.self', 'folder\\title.self'))
        _, main = modules(address | 1, 'ux0:/app/TITLE0001/eboot.bin')
        self.assertEqual(main['sdk_path'], 'ux0:/app/TITLE0001/eboot.bin')
        fallback, other = modules(0, 'host0:partial.self')
        self.assertEqual(fallback['path'], 'host0:partial.self')
        self.assertNotIn('sdk_path', fallback)
        self.assertNotIn('path', other)

    def test_core_mutex_waiters_are_saved_before_ceiling_priority(self):
        header = struct.pack('<2I', 9, 2)
        first = struct.pack('<3I32s2I2i2I', 0, 0x40010005, 0x52f23, b'first', 0x80, 0, 0, 1, 0x4001000b, 1)
        first += struct.pack('<2Ii', 0x52f23, 0x4001000d, -1)
        second = struct.pack('<3I32s2I2i2Ii', 0, 0x40010007, 0x52f23, b'second',
                             0x80, 0, 0, 0, 0, 0, 100)
        rows = saved_sync_objects(header + first + second, 'MUTEX_INFO')
        self.assertEqual(rows[0]['waiters'], [dict(process=0x52f23, thread=0x4001000d)])
        self.assertEqual(rows[0]['ceiling_priority'], -1)
        self.assertEqual((rows[1]['name'], rows[1]['ceiling_priority']), ('second', 100))

    def test_core_message_pipe_preserves_firmware_common_event_tail(self):
        header = struct.pack('<2I', 17, 1)
        entry = struct.pack('<3I32s6I', 96, 0x40010005, 0x52f23, b'pipe', 0x83, 0, 16, 4, 1, 1)
        entry += struct.pack('<7I', 0x52f23, 0x4001000b, 0x52f24, 0x4001000d, 0x103, 5, 6)
        row, = saved_sync_objects(header + entry, 'MESG_PIPE_INFO')
        self.assertEqual(row['send_threads'], [dict(process=0x52f23, thread=0x4001000b)])
        self.assertEqual(row['receive_threads'], [dict(process=0x52f24, thread=0x4001000d)])
        self.assertEqual(row['waiters'], row['send_threads'] + row['receive_threads'])
        self.assertEqual((row['buffer_size'], row['free_size'], row['receive_waiters']), (16, 4, 1))
        self.assertEqual((row['pattern'], row['user_data']), (0x103, [5, 6]))
        self.assertEqual(row['event_user_data'], 0x600000005)

    def test_core_rwlock_separates_reader_and_writer_waiters_before_owner(self):
        header = struct.pack('<2I', 18, 1)
        entry = struct.pack('<3I32s4I', 84, 0x40010005, 0x52f23, b'lock', 0x83, 0, 1, 1)
        entry += struct.pack('<5Ii', 0x52f23, 0x4001000b, 0x52f24, 0x4001000d, 0x4001000f, -1)
        row, = saved_sync_objects(header + entry, 'RWLOCK_INFO')
        self.assertEqual(row['read_threads'], [dict(process=0x52f23, thread=0x4001000b)])
        self.assertEqual(row['write_threads'], [dict(process=0x52f24, thread=0x4001000d)])
        self.assertEqual(row['waiters'], row['read_threads'] + row['write_threads'])
        self.assertEqual((row['owner'], row['lock_count']), (0x4001000f, -1))

    def test_core_legacy_mutex_keeps_waiters_without_a_ceiling_trailer(self):
        header = struct.pack('<2I', 1, 1)
        entry = struct.pack('<3I32s6I', 0, 0x40010005, 0x52f23, b'mutex', 0x80000, 0, 0, 1, 0x4001000b, 1)
        entry += struct.pack('<2I', 0x52f23, 0x4001000d)
        row, = saved_sync_objects(header + entry, 'MUTEX_INFO')
        self.assertEqual(row['waiters'], [dict(process=0x52f23, thread=0x4001000d)])
        self.assertNotIn('ceiling_priority', row)

    def test_saved_lightweight_mutex_waiters_are_thread_ids(self):
        header = struct.pack('<2I', 1, 2)
        first = struct.pack('<2I32s6I', 0, 0x40010005, b'first', 0x80, 0x81004000,
                            0, 1, 0x4001000b, 2)
        first += struct.pack('<2I', 0x4001000d, 0x4001000f)
        second = struct.pack('<2I32s6I', 0, 0x40010011, b'second', 0, 0x81005000,
                             0, 0, 0, 0)
        left, right = saved_sync_objects(header + first + second, 'LWMUTEX_INFO')
        self.assertEqual(left['waiters'], [dict(thread=0x4001000d), dict(thread=0x4001000f)])
        self.assertEqual((left['work'], left['owner']), (0x81004000, 0x4001000b))
        self.assertEqual((right['name'], right['waiters']), ('second', []))

    def test_saved_semaphore_preserves_the_complete_waiter_list(self):
        count = 321
        data = struct.pack('<2I3I32s2I3iI', 1, 1, 0, 0x40010001, 0x52f23, b'waited semaphore',
                           0x80, 6, 0, 0, 16, count)
        data += b''.join(struct.pack('<2I', 0x52f23, 0x40010003 + 2 * index) for index in range(count))
        row, = saved_sync_objects(data, 'SEMAPHORE_INFO')
        self.assertEqual(len(row['waiters']), count)
        self.assertEqual(row['waiters'][-1], dict(process=0x52f23, thread=0x40010283))
        with self.assertRaisesRegex(ValueError, 'exceeds its saved note'):
            saved_sync_objects(data[:-8], 'SEMAPHORE_INFO')

    def test_core_summary_counts_only_stock_classes_and_treats_lightweight_as_exclusive(self):
        decoded = dict(PROCESS_INFO={'pid': 1}, SEMAPHORE_INFO=[dict(attributes=0x80000), dict(attributes=0x80)],
                       LWMUTEX_INFO=[dict(attributes=0x80000)], VPL_INFO=[dict(attributes=0x80000)])
        rows = [line.split() for line in object_summary(decoded).splitlines()]
        self.assertEqual(rows[1], ['Semaphores', '2', '1', '1'])
        self.assertIn(['LightWeightMutexes', '1', '-', '1'], rows)
        self.assertEqual(rows[-1], ['Totals:', '3', '1', '2'])
        self.assertFalse(any('Pools' in row[0] for row in rows))
        decoded['MUTEX_INFO'] = {'error': 'truncated'}
        with self.assertRaisesRegex(ValueError, 'Cannot enumerate Mutexes'):
            object_summary(decoded)

    def test_coreviewer_lists_and_selects_saved_pool_members(self):
        header = struct.pack('<2I', 1, 1)
        entry = struct.pack('<2I32s4I', 0, 0x40010005, 'é'.encode(), 0x80, 1024, 128, 1)
        entry += struct.pack('<2I', 0x52f23, 0x4001000d)
        rows = saved_sync_objects(header + entry, 'VPL_INFO')
        view = DumpView(Path('.'), StringIO(), [], None)
        view.info = dict(PROCESS_INFO={'pid': 1}, VPL_INFO=rows)
        view.saved_object_info('variablelengthpools id:0x40010005')
        row = json.loads(view.output.getvalue())
        self.assertEqual((row['name'], row['max_bytes_size'], row['unused_bytes_size']), ('é', 1024, 128))
        self.assertEqual(row['waiters'], [dict(process=0x52f23, thread=0x4001000d)])

    def test_saved_heap_preserves_stock_totals_and_never_counts_unsaved_bytes(self):
        address, base = 0x82000000, 0x82100000
        state, memory = bytearray(568), bytearray(0x300)
        struct.pack_into('<3I', state, 24, base + 0x48, 0, 0x58585858)
        struct.pack_into('<4I', state, 428, 0x300, 0x300, 0x40, 0x40)
        struct.pack_into('<4I', state, 480, base, len(memory), 0, 0)
        struct.pack_into('<I', memory, 12, 0x43)
        struct.pack_into('<I', memory, 0x4c, 0x289)
        struct.pack_into('<I', memory, 0x2d4, 0x30)
        libraries = [dict(name='SceLibc', variables=[(0xc906bbd5, address)])]
        core = SimpleNamespace(segments=[Segment(address, state[:128], 6), Segment(address + 128, state[128:], 6),
                                         Segment(base, memory[:15], 6), Segment(base + 15, memory[15:], 6)])
        report = heap_report(core, libraries)
        self.assertTrue(report['complete'])
        self.assertEqual(report['totals'], dict(system_bytes=768, in_use_bytes=120, free_bytes=648,
                                                max_in_use_bytes=64, max_free_bytes=648))
        self.assertEqual(heap_report(core, libraries, check=True)['consistency'],
                         dict(scope='adjacent chunks', complete=True, findings=[]))
        self.assertEqual(heap_report(core, libraries, bins=True)['free_lists'],
                         dict(available=True, complete=True, findings=[], small_chunks=0, tree_chunks=0,
                              stock_first_errors=[]))
        self.assertEqual(heap_sdk_text(core, libraries, mode='check'),
                         '-- SUMMARY --\n'
                         'System size : 0x00000300\n'
                         'Inuse       : 0x00000078 (max continuous : 0x00000040)\n'
                         'Free        : 0x00000288 (max continuous : 0x00000288)\n'
                         'Error count : 0x00000000\n')
        self.assertEqual(heap_sdk_text(core, libraries, 0x81000000),
                         '[ERROR] Invalid address for the malloc_state.  Is this a full dump?\n')
        with patch('core_heap_bins.check_free_lists', return_value={'complete': False}) as inventory:
            view = heap_sdk_text(core, libraries, mode='view')
            self.assertIn('System size : 0x00000300\n', view)
            self.assertTrue(view.endswith('Error count : 0x00000000\n'))
            checked = heap_sdk_text(core, libraries, mode='check')
            self.assertTrue(checked.endswith('Error count : 0x00000000\n'))
            inventory.assert_not_called()
        core.segments.pop()
        report = heap_report(core, None, mspace_address('0x82000000'), check=True)
        self.assertFalse(report['complete'])
        self.assertEqual(report['footprint_bytes'], 768)
        self.assertIsNone(report['totals'])
        self.assertFalse(report['segments'][0]['captured'])
        self.assertFalse(report['consistency']['complete'])
        bins = heap_report(core, libraries, bins=True)['free_lists']
        self.assertFalse(bins['available'])
        self.assertIsNone(bins['small_chunks'])
        self.assertIsNone(bins['stock_first_errors'])
        self.assertEqual(bins['findings'], [])
        self.assertEqual(heap_sdk_text(core, libraries, mode='check'),
                         '[ERROR] Invalid address for the chunk.\n'
                         'Chunk address 0x82100008\n'
                         '-- SUMMARY --\n'
                         'System size : 0x00000300\n'
                         'Inuse       : 0x00000008 (max continuous : 0x00000000)\n'
                         'Free        : 0x00000000 (max continuous : 0x00000000)\n'
                         'Error count : 0x00000001\n')
        with self.assertRaisesRegex(ValueError, 'no SceLibc malloc-state export'):
            heap_report(core, [dict(name='OtherLibc', variables=[(0xc906bbd5, address)])])

    def test_sdk_saved_heap_orders_unavailable_regions_and_preserves_the_cached_prefix(self):
        address, first, second = 0x82000000, 0x82100000, 0x82120000
        state = bytearray(568)
        first_memory, second_memory = bytearray(0x300), bytearray(0x100)
        struct.pack_into('<3I', state, 24, first + 0x48, 0, 0x58585858)
        struct.pack_into('<4I', state, 480, first, len(first_memory), address + 496, 0)
        struct.pack_into('<4I', state, 496, second, len(second_memory), 0, 0)
        struct.pack_into('<I', first_memory, 12, 0x43)
        struct.pack_into('<I', first_memory, 0x4c, 0x289)
        struct.pack_into('<I', first_memory, 0x2d4, 0x30)
        struct.pack_into('<I', second_memory, 12, 0xe3)
        struct.pack_into('<I', second_memory, 0xec, 7)

        core = SimpleNamespace(segments=[Segment(address, bytes(state), 6), Segment(second, bytes(second_memory), 6)])
        self.assertEqual(heap_sdk_text(core, None, address, mode='check'),
                         '[ERROR] Invalid address for the chunk.\n'
                         'Chunk address 0x82100008\n'
                         '[ERROR] Invalid address for the chunk.\n'
                         'Chunk address 0x82120008\n'
                         '-- SUMMARY --\n'
                         'System size : 0x00000400\n'
                         'Inuse       : 0x00000010 (max continuous : 0x00000000)\n'
                         'Free        : 0x00000000 (max continuous : 0x00000000)\n'
                         'Error count : 0x00000002\n')

        struct.pack_into('<I', state, 488, second + 0x80)
        core.segments = [Segment(address, bytes(state), 6), Segment(first, bytes(first_memory), 6)]
        self.assertEqual(heap_sdk_text(core, None, address, mode='check'),
                         '[ERROR] Next segment address is invalid.\n'
                         'Next segment address 0x82120080\n'
                         '-- SUMMARY --\n'
                         'System size : 0x00000300\n'
                         'Inuse       : 0x00000078 (max continuous : 0x00000040)\n'
                         'Free        : 0x00000288 (max continuous : 0x00000288)\n'
                         'Error count : 0x00000001\n')
        self.assertIsNone(heap_report(core, None, address, bins=True)['totals'])

    def test_sdk_saved_heap_counts_missing_membership_then_continues_with_later_segments(self):
        address, first, second = 0x82000000, 0x82100000, 0x82120000
        state = bytearray(568)
        first_memory, second_memory = bytearray(0x300), bytearray(0x100)
        struct.pack_into('<3I', state, 24, first + 0xc8, 0, 0x58585858)
        struct.pack_into('<4I', state, 480, first, len(first_memory), address + 496, 0)
        struct.pack_into('<4I', state, 496, second, len(second_memory), 0, 0)
        struct.pack_into('<I', first_memory, 12, 0x43)
        struct.pack_into('<I', first_memory, 0x4c, 0x41)
        struct.pack_into('<2I', first_memory, 0x88, 0x40, 0x42)
        struct.pack_into('<I', first_memory, 0xcc, 0x201)
        struct.pack_into('<I', first_memory, 0x2cc, 0x30)
        struct.pack_into('<I', second_memory, 12, 0xe3)
        struct.pack_into('<I', second_memory, 0xec, 7)
        core = SimpleNamespace(segments=[Segment(address, bytes(state), 6), Segment(first, bytes(first_memory), 6),
                                         Segment(second, bytes(second_memory), 6)])
        check = heap_sdk_text(core, None, address, mode='check')
        self.assertIn('[ERROR] This chunk is not found from the free list.\n', check)
        self.assertTrue(check.endswith('-- SUMMARY --\n'
                                       'System size : 0x00000400\n'
                                       'Inuse       : 0x00000148 (max continuous : 0x000000e0)\n'
                                       'Free        : 0x00000040 (max continuous : 0x00000040)\n'
                                       'Error count : 0x00000001\n'))
        combined = heap_sdk_text(core, None, address, mode='both')
        self.assertLess(combined.index('[ERROR]'), combined.index('SEGMENT INFO [1]'))
        raw = heap_report(core, None, address, bins=True)
        self.assertTrue(raw['complete'])
        self.assertGreater(raw['totals']['free_bytes'], 0x40)

    def test_sdk_heap_text_matches_missing_default_export_with_readable_libraries(self):
        core = SimpleNamespace(segments=[])
        libraries = [dict(name='SceLibc', variables=[])]
        with self.assertRaisesRegex(ValueError, r'^\[ERROR\] Not found sceLibcMallocState\.$'):
            heap_sdk_text(core, libraries)
        with self.assertRaisesRegex(ValueError, 'no SceLibc malloc-state export'):
            heap_report(core, libraries)
        with self.assertRaisesRegex(ValueError, 'no readable library table'):
            heap_sdk_text(core, None)

    def test_heap_neighbor_checks_compare_footers_using_walked_chunks(self):
        regular_free = (0x1048, 64, 0, 1)
        findings = check_neighbors(regular_free, (48, 2), (3, 64), 0x1308, 0, 0x1000)
        self.assertEqual(findings, ['Free chunk size disagrees with the following footer'])
        allocated = (0x1088, 64, 48, 2)
        findings = check_neighbors(allocated, (0, 1), (1, 64), 0x10c8, 0, 0x1000)
        self.assertEqual(findings, ['Previous chunk extent disagrees with the allocated chunk footer'])

    def test_sdk_heap_text_stops_after_the_allocated_chunk_with_a_bad_next_flag(self):
        address, base = 0x82000000, 0x82100000
        state, memory = bytearray(568), bytearray(0x300)
        struct.pack_into('<9I', state, 0, 0, 0, 0, 0x290, base, 0, base + 0x48, 0, 0x58585858)
        struct.pack_into('<4I', state, 480, base, len(memory), 0, 0)
        struct.pack_into('<I', memory, 12, 0x43)
        struct.pack_into('<I', memory, 0x4c, 0x290)
        struct.pack_into('<2I', memory, 0x2d8, 0x290, 0x28)
        core = SimpleNamespace(segments=[Segment(address, state, 6), Segment(base, memory, 6)])
        stock = ('[ERROR] PINUSE bit is not set for the next chunk.\n'
                 'Next chunk\n'
                 '82100050 0000028c [-|-] : 00000000 00000000 -------- : 00000290 --------\n'
                 '                     ^\n')
        summary = ('-- SUMMARY --\n'
                   'System size : 0x00000300\n'
                   'Inuse       : 0x00000048 (max continuous : 0x00000040)\n'
                   'Free        : 0x00000000 (max continuous : 0x00000000)\n'
                   'Error count : 0x00000001\n')
        self.assertEqual(heap_sdk_text(core, None, address, mode='check'),
                         '82100010 0000003c [C|P] : 00000000 00000000 -------- : 00000043 --------\n'
                         + stock + summary)
        combined = heap_sdk_text(core, None, address, mode='both')
        self.assertIn('82100010 0000003c [C|P] : 00000000 00000000 00000000 : 00000043 00000290\n', combined)
        self.assertTrue(combined.endswith(stock + '\n' + summary))
        self.assertIn('Error count : 0x00000000\n', heap_sdk_text(core, None, address, mode='view'))
        decoded = heap_report(core, None, address, bins=True)
        self.assertEqual((decoded['totals']['in_use_bytes'], decoded['totals']['free_bytes']), (112, 656))
        self.assertEqual(decoded['free_lists']['stock_first_errors'], decoded['consistency']['findings'])

        # The already captured finding precedes the separate missing-region
        # error, and only stock text counts the stopped scan as partial totals.
        struct.pack_into('<I', state, 488, address + 496)
        struct.pack_into('<4I', state, 496, 0x82120000, 0x100, 0, 0)
        missing = '[ERROR] Invalid address for the chunk.\nChunk address 0x82120008\n'
        check_summary = ('-- SUMMARY --\n'
                         'System size : 0x00000400\n'
                         'Inuse       : 0x00000050 (max continuous : 0x00000040)\n'
                         'Free        : 0x00000000 (max continuous : 0x00000000)\n'
                         'Error count : 0x00000002\n')
        self.assertEqual(heap_sdk_text(core, None, address, mode='check'),
                         '82100010 0000003c [C|P] : 00000000 00000000 -------- : 00000043 --------\n'
                         + stock + missing + check_summary)
        combined = heap_sdk_text(core, None, address, mode='both')
        self.assertLess(combined.index(stock), combined.index('SEGMENT INFO [1]'))
        self.assertTrue(combined.endswith(missing + '\n' + check_summary))
        view = heap_sdk_text(core, None, address, mode='view')
        self.assertNotIn(stock, view)
        self.assertTrue(view.endswith('Error count : 0x00000001\n'))
        self.assertIsNone(heap_report(core, None, address, bins=True)['totals'])

    def test_sdk_heap_text_renders_free_flag_and_lower_bound_stock_diagnostics(self):
        address, base = 0x82000000, 0x82100000
        state, memory = bytearray(568), bytearray(0x300)
        struct.pack_into('<9I', state, 0, 0, 0, 0, 0x290, base + 0x10, 0, base + 0x48, 0, 0x58585858)
        struct.pack_into('<4I', state, 480, base, len(memory), 0, 0)
        struct.pack_into('<I', memory, 12, 0x43)
        struct.pack_into('<I', memory, 0x4c, 0x291)
        struct.pack_into('<2I', memory, 0x2d8, 0x290, 0x28)
        core = SimpleNamespace(segments=[Segment(address, state, 6), Segment(base, memory, 6)])
        summary = ('-- SUMMARY --\n'
                   'System size : 0x00000300\n'
                   'Inuse       : 0x00000048 (max continuous : 0x00000040)\n')
        error_count = 'Error count : 0x00000001\n'
        lower_text = ('^^^^^^^^\n'
                      '[ERROR] Address for this chunk out of range.\n')
        lower_summary = summary + 'Free        : 0x00000000 (max continuous : 0x00000000)\n' + error_count
        self.assertEqual(heap_sdk_text(core, None, address, mode='check'),
                         '82100010 0000003c [C|P] : 00000000 00000000 -------- : 00000043 --------\n'
                         + lower_text + lower_summary)
        self.assertTrue(heap_sdk_text(core, None, address, mode='both').endswith(lower_text + '\n' + lower_summary))

        # A distinct saved layout has one allocated chunk before the affected designated free chunk.
        struct.pack_into('<5I', state, 8, 0x40, 0x210, base, base + 0x48, base + 0xc8)
        struct.pack_into('<I', memory, 0x4c, 0x41)
        struct.pack_into('<2I', memory, 0x88, 0x40, 0x43)
        struct.pack_into('<I', memory, 0xcc, 0x211)
        struct.pack_into('<2I', memory, 0x2d8, 0x210, 0x28)
        free_text = ('[ERROR] PINUSE bit is set for the next chunk.\n'
                     '82100090 0000003c [C|P] : 00000000 00000000 -------- : 00000043 --------\n'
                     '                     ^\n')
        free_summary = summary + 'Free        : 0x00000040 (max continuous : 0x00000040)\n' + error_count
        self.assertEqual(heap_sdk_text(core, None, address, mode='check'),
                         '82100050 0000003c [-|P] : 00000000 00000000 -------- : 00000041 --------\n'
                         + free_text + free_summary)
        self.assertTrue(heap_sdk_text(core, None, address, mode='both').endswith(free_text + '\n' + free_summary))
        self.assertIn('Error count : 0x00000000\n', heap_sdk_text(core, None, address, mode='view'))
        totals = heap_report(core, None, address, bins=True)['totals']
        self.assertEqual((totals['in_use_bytes'], totals['free_bytes']), (176, 592))

    def test_sdk_heap_text_renders_the_first_nonreciprocal_link_in_a_closed_ring(self):
        address, base = 0x82000000, 0x82100000
        state, memory = bytearray(568), bytearray(0x300)
        bin_offset = 36 + 8 * 8
        anchor, first, second = address + bin_offset, base + 0x48, base + 0xc8
        struct.pack_into('<9I', state, 0, 1 << 8, 0, 0, 0x180, base, 0, base + 0x148, 0, 0x58585858)
        struct.pack_into('<2I', state, bin_offset + 8, first, second)
        struct.pack_into('<4I', state, 480, base, len(memory), 0, 0)
        struct.pack_into('<I', memory, 12, 0x43)
        struct.pack_into('<4I', memory, 0x48, 0, 0x41, second, anchor)
        struct.pack_into('<2I', memory, 0x88, 0x40, 0x42)
        struct.pack_into('<4I', memory, 0xc8, 0, 0x41, anchor, first)
        struct.pack_into('<2I', memory, 0x108, 0x40, 0x42)
        struct.pack_into('<I', memory, 0x14c, 0x181)
        struct.pack_into('<I', memory, 0x2cc, 0x30)
        baseline = SimpleNamespace(segments=[Segment(address, state, 6), Segment(base, memory, 6)])
        complete = heap_report(baseline, None, address, bins=True)
        self.assertFalse(complete['free_lists']['findings'])
        for word, updated, related, detail in (
            (0xd4, anchor, 'Forward chunk', 'Back of the Forward chunk'),
            (0x54, second, 'Back chunk', 'Forward of the Back chunk'),
        ):
            with self.subTest(related=related):
                copied = bytearray(memory)
                struct.pack_into('<I', copied, word, updated)
                core = SimpleNamespace(segments=[Segment(address, state, 6), Segment(base, copied, 6)])
                checked = heap_sdk_text(core, None, address, mode='check')
                diagnostic = (f'^^^^^^^^\n[ERROR] The address of this chunk is mismatched with {detail}.\n'
                              f'{related}\n821000d0 0000003c [-|P] : ')
                self.assertIn(diagnostic, checked)
                self.assertIn(diagnostic, heap_sdk_text(core, None, address, mode='both'))
                self.assertTrue(checked.endswith('-- SUMMARY --\n'
                                                 'System size : 0x00000300\n'
                                                 'Inuse       : 0x00000048 (max continuous : 0x00000040)\n'
                                                 'Free        : 0x00000040 (max continuous : 0x00000040)\n'
                                                 'Error count : 0x00000001\n'))
                self.assertIn('Error count : 0x00000000\n', heap_sdk_text(core, None, address, mode='view'))
                self.assertEqual(heap_report(core, None, address, bins=True)['totals'], complete['totals'])

    def test_sdk_heap_checks_the_current_chunk_before_later_layout_findings(self):
        address, base = 0x82000000, 0x82100000
        state, memory = bytearray(568), bytearray(0x300)
        bin_offset = 36 + 8 * 8
        anchor, chunk = address + bin_offset, base + 0x48
        struct.pack_into('<9I', state, 0, 1 << 8, 0, 0, 0x210, base, 0, base + 0xc8, 0, 0x58585858)
        struct.pack_into('<2I', state, bin_offset + 8, chunk, chunk)
        struct.pack_into('<4I', state, 480, base, len(memory), 0, 0)
        struct.pack_into('<I', memory, 0x0c, 0x43)
        struct.pack_into('<4I', memory, 0x48, 0, 0x41, anchor, anchor)
        struct.pack_into('<2I', memory, 0x88, 0x40, 0x42)
        struct.pack_into('<I', memory, 0xcc, 0x211)
        struct.pack_into('<2I', memory, 0x2d8, 0x210, 0x28)
        missing = 0x82200000
        cases = (
            ('listed allocated', ((0x4c, 0x43), (0x8c, 0x43)),
             '[ERROR] This chunk is found from the free list.', 0x88, 0, 0x40),
            ('foot before forward', ((0x54, missing), (0x88, 0x30)),
             '[ERROR] Foot size is mismatched with the size of this chunk.', 0x48, 0x40, 0x40),
            ('missing forward', ((0x50, missing),),
             '[ERROR] Invalid address for the Forward.', 0x48, 0x40, 0x40),
            ('missing back', ((0x54, missing),),
             '[ERROR] Invalid address for the Back.', 0x48, 0x40, 0x40),
            ('following chunk is free', ((0x8c, 0x40),),
             '[ERROR] CINUSE bit is not set for the next chunk.', 0x48, 0x40, 0x40),
            ('missing prev', ((0x08, 0x20), (0x0c, 0x42), (0x4c, 0x43)),
             '[ERROR] Invalid address for the prev chunk.\nPrev chunk address 0x820fffe8', 0x48, 0, 0x40),
            ('bad prior boundary', ((0x0c, 0x42), (0x4c, 0x43)),
             '[ERROR] The address of this chunk is mismatched with the address of the next chunk of the prev chunk.',
             0x48, 0, 0x40),
        )
        for name, fields, expected, used, free, largest in cases:
            with self.subTest(case=name):
                copied = bytearray(memory)
                for offset, value in fields:
                    struct.pack_into('<I', copied, offset, value)
                core = SimpleNamespace(segments=[Segment(address, state, 6), Segment(base, copied, 6)])
                tail = ('-- SUMMARY --\nSystem size : 0x00000300\n'
                        f'Inuse       : 0x{used:08x} (max continuous : 0x{largest:08x})\n'
                        f'Free        : 0x{free:08x} (max continuous : 0x{free:08x})\n'
                        'Error count : 0x00000001\n')
                for mode in ('check', 'both'):
                    result = heap_sdk_text(core, None, address, mode=mode)
                    self.assertIn(expected, result)
                    self.assertTrue(result.endswith(tail))
                view = heap_sdk_text(core, None, address, mode='view')
                self.assertNotIn(expected, view)
                self.assertTrue(view.endswith('Error count : 0x00000000\n'))
                native = heap_report(core, None, address, bins=True)
                self.assertGreater(native['totals']['free_bytes'], free)

    def test_sdk_heap_check_labels_a_missing_successor_before_advancing(self):
        address, base = 0x82000000, 0x82100000
        state, memory = bytearray(568), bytearray(0x50)
        struct.pack_into('<3I', state, 24, base + 0x48, 0, 0x58585858)
        struct.pack_into('<4I', state, 480, base, len(memory), 0, 0)
        struct.pack_into('<I', memory, 0x0c, 0x43)
        core = SimpleNamespace(segments=[Segment(address, state, 6), Segment(base, memory, 6)])
        tail = ('-- SUMMARY --\nSystem size : 0x00000050\n'
                'Inuse       : 0x00000048 (max continuous : 0x00000040)\n'
                'Free        : 0x00000000 (max continuous : 0x00000000)\n'
                'Error count : 0x00000001\n')
        for mode in ('check', 'both'):
            report = heap_sdk_text(core, None, address, mode=mode)
            self.assertIn('[ERROR] Invalid address for the next chunk.\nNext chunk address 0x82100048\n', report)
            self.assertTrue(report.endswith(tail))
        view = heap_sdk_text(core, None, address, mode='view')
        self.assertIn('[ERROR] Invalid address for the chunk.\nChunk address 0x82100048\n', view)
        self.assertTrue(view.endswith(tail))

    def test_sdk_heap_adjacent_free_check_counts_a_failure_without_a_message(self):
        address, base = 0x82000000, 0x82100000
        state, memory = bytearray(568), bytearray(0x300)
        bin_offset = 36 + 8 * 8
        anchor = address + bin_offset
        struct.pack_into('<9I', state, 0, 1 << 8, 0, 0x40, 0x210, base, base + 8, base + 0xc8, 0, 0x58585858)
        struct.pack_into('<2I', state, bin_offset + 8, base + 0x48, base + 0x48)
        struct.pack_into('<4I', state, 480, base, len(memory), 0, 0)
        struct.pack_into('<I', memory, 0x0c, 0x41)
        struct.pack_into('<4I', memory, 0x48, 0x40, 0x40, anchor, anchor)
        struct.pack_into('<2I', memory, 0x88, 0x40, 0x42)
        struct.pack_into('<I', memory, 0xcc, 0x211)
        struct.pack_into('<I', memory, 0x2dc, 0x28)
        core = SimpleNamespace(segments=[Segment(address, state, 6), Segment(base, memory, 6)])
        expected = ('-- SUMMARY --\nSystem size : 0x00000300\n'
                    'Inuse       : 0x00000008 (max continuous : 0x00000000)\n'
                    'Free        : 0x00000080 (max continuous : 0x00000040)\n'
                    'Error count : 0x00000001\n')
        self.assertEqual(heap_sdk_text(core, None, address, mode='check'), expected)
        combined = heap_sdk_text(core, None, address, mode='both')
        self.assertTrue(combined.endswith(expected))
        self.assertNotIn('[ERROR]', combined)
        self.assertIn('Error count : 0x00000000\n', heap_sdk_text(core, None, address, mode='view'))

    def test_live_heap_explicit_zero_reports_without_debug_attachment(self):
        from heapdump import inspect

        process = dict(pid=12, name='fixture', attributes=0x10000)
        with (patch('heapdump.snapshot', return_value=[process]), patch('heapdump.DebugPort') as debug):
            report = inspect(Mock(), 12, [0, 0], listing=False, check=False, max_bytes=4096,
                             seconds=1, interrupted=lambda: False, sdk_text='check')
        debug.assert_not_called()
        self.assertEqual(report['mspaces'], [dict(address=0, source='supplied address')])
        self.assertEqual(report['reports'], ['[ERROR] Invalid address for the malloc_state.  Is this a full dump?\n'])

    def test_live_heap_text_snapshot_keeps_the_available_region_prefix(self):
        from heapdump import LiveReads

        address, base, absent = 0x82000000, 0x82100000, 0x82200000
        state, memory = bytearray(568), bytearray(0x300)
        struct.pack_into('<3I', state, 24, base + 0x48, 0, 0x58585858)
        struct.pack_into('<4I', state, 480, base, len(memory), address + 496, 0)
        struct.pack_into('<4I', state, 496, absent, 0x100, 0, 0)
        struct.pack_into('<I', memory, 0x0c, 0x43)
        struct.pack_into('<I', memory, 0x4c, 0x291)
        struct.pack_into('<I', memory, 0x2dc, 0x28)
        mapped = {address: state, base: memory, address + 496: state[496:512]}
        port = Mock()
        port.pipe.timeout = 5
        port.read.side_effect = lambda start, size: mapped[start][:size]
        reads = LiveReads(port, 4096, 1, interrupted=lambda: False)
        reads.blocks = [dict(base=address, size=len(state)), dict(base=base, size=len(memory))]
        capture = reads.capture(address, sdk_text=True)
        self.assertEqual([call.args for call in port.read.call_args_list],
                         [(address, 568), (base, 0x300), (address + 496, 16)])
        report = heap_sdk_text(capture, None, address, mode='check')
        self.assertIn('[ERROR] Invalid address for the chunk.\nChunk address 0x82200008\n', report)
        self.assertIn('System size : 0x00000400\n', report)
        self.assertTrue(report.endswith('Error count : 0x00000001\n'))
        self.assertIsNone(heap_report(capture, None, address)['totals'])

    def test_heap_bin_checks_never_read_a_link_target_from_a_damaged_list(self):
        link_bytes = struct.pack('<2I', 0x400, 0x100)
        reads = []

        def read(address, extent):
            reads.append((address, extent))
            return link_bytes

        check = BinCheck({0x200: (32, False), 0x400: (32, True)}, set(), read)
        check.ring(0x200, 0x100, ('small', 4), last=0x200)
        report = check.report()
        self.assertEqual(reads, [(0x208, 8)])
        self.assertFalse(report['complete'])
        self.assertEqual(report['findings'],
                         [dict(area='small', message='An allocated chunk appears in a free list')])

    def test_heap_bin_checks_stop_when_a_ring_revisits_a_non_anchor_chunk(self):
        check = BinCheck({0x200: (32, False)}, set(), lambda _, __: struct.pack('<2I', 0x200, 0x100))
        check.ring(0x200, 0x100, ('small', 4), last=0x200)
        report = check.report()
        self.assertFalse(report['complete'])
        self.assertEqual(report['small_chunks'], 1)
        self.assertEqual(report['findings'], [dict(area='small', message='A free-list traversal revisits a chunk')])

    def test_heap_bin_checks_report_a_nonreciprocal_link_in_a_closed_ring(self):
        check = BinCheck({0x200: (32, False)}, set(), lambda _, __: struct.pack('<2I', 0x100, 0))
        check.ring(0x200, 0x100, ('small', 4), last=0x200)
        report = check.report()
        self.assertTrue(report['complete'])
        self.assertEqual(report['findings'],
                         [dict(area='small', message='Adjacent free-list links are not reciprocal')])

    def test_heap_stock_error_selection_checks_membership_before_neighbors_per_segment(self):
        chunks = {0x108: (32, False), 0x128: (32, True), 0x408: (64, True)}
        check = BinCheck(chunks, set(), lambda _, count: bytes(count))
        segments = [dict(address=0x100), dict(address=0x400)]
        findings = [
            dict(segment_address=0x100, offset=8, message='adjacent free finding'),
            dict(segment_address=0x100, offset=40, message='later allocated finding'),
            dict(segment_address=0x400, offset=8, message='another segment finding'),
        ]
        self.assertEqual(check.stock_first_errors(segments, findings), [
            dict(segment_address=0x100, offset=8, message='An ordinary free chunk is missing from its size-class list'),
            findings[2],
        ])
        check.record('capture', 'A free chunk record is absent from the snapshot', incomplete=True)
        self.assertIsNone(check.stock_first_errors(segments, findings))

    def test_live_library_table_decodes_the_stock_variable_and_validates_record_extent(self):
        header = struct.pack('<2I', 0x42, 1)
        entry = struct.pack('<12I', 56, 4, 5, 0, 0, 0, 1, 0, 0, 0xc906bbd5, 0x82000000, 8) + b'SceLibc\0'
        library, = decode_libraries(header + entry, expected_pid=0x42)
        self.assertEqual(library['variables'], [(0xc906bbd5, 0x82000000)])
        with self.assertRaisesRegex(ValueError, 'different process'):
            decode_libraries(header + entry, expected_pid=0x43)
        with self.assertRaisesRegex(ValueError, 'record extent'):
            decode_libraries(header + struct.pack('<I', 52) + entry[4:], expected_pid=0x42)

    def test_saved_app_collection_preserves_stock_parent_id_and_validates_the_path(self):
        header = struct.pack('<2I', 6, 1)
        record = struct.pack('<5I32s6I', 0, 0x1003, 0xffffffff, 0x51235, 0x51234, 'Enfant é'.encode(),
                             0x443, 4, 0x56780000, 51, 19, 4)
        row, = app_list(header + record + b'abc\0')
        self.assertEqual((row['parent_app_id'], row['launch_source_app_id'], row['parent_pid']),
                         (0xffffffff, -1, 0x51234))
        self.assertEqual((row['path'], row['name'], row['directory_limit']), ('abc', 'Enfant é', 19))
        with self.assertRaisesRegex(ValueError, 'Path exceeds'):
            app_list(header + record)
        with self.assertRaisesRegex(ValueError, 'Unsupported APP_INFO'):
            app_info(struct.pack('<I', 6) + bytes(152))

    def test_saved_external_process_reports_sdk_priority_and_stop_reason(self):
        header = struct.pack('<2I', 6, 1)
        record = struct.pack('<4I32s11I', 0, 0x51234, 0x442, 0x10003, 'Café'.encode(),
                             96, 7, 0x81000001, 0x21e22133, 0xffffffff, 0, 0x50001, 11, 0, 0, 0)
        unwind = struct.pack('<4I', 0x81001000, 0x81001100, 0x81002000, 0x81002200)
        row, = external_processes(header + record + unwind)
        self.assertEqual((row['name'], row['priority'], row['stop_reason'], row['raw_stop_reason']),
                         ('Café', 96, 0x70000, 0x50001))
        view = DumpView(Path('.'), StringIO(), [], None)
        view.info = {'EXTNL_PROC_INFO': [row]}
        view.saved_process_collection('EXTNL_PROC_INFO', 'pid:0x51234', 'external process', 'pid')
        self.assertEqual(json.loads(view.output.getvalue()), row)
        with self.assertRaisesRegex(ValueError, 'records exceed'):
            external_processes(header + record + unwind[:-4])

    def test_budget_segment_reports_the_unit_count_and_separate_free_counts(self):
        header = struct.pack('<2I2I32sI', 6, 1, 0, 0x440, 'Budget é'.encode(), 1)
        partition = struct.pack('<2I32s2I', 0, 0x441, 'Partition privée'.encode(), 0x33, 1)
        segment = struct.pack('<15I', 0, 0x40200000, 0x500000, 0x420000, 0x380000, 2, *range(11, 20))
        row, = budget_info(header + partition + segment + bytes(7 * 60))
        self.assertEqual(row['name'], 'Budget é')
        entry, = row['partitions'][0]['segments']
        self.assertEqual(entry['number_of_units'], 2)
        self.assertEqual(entry['free_count'], list(range(11, 20)))
        with self.assertRaisesRegex(ValueError, 'exceed'):
            budget_info(header + partition + segment)

    def test_device_note_separates_application_owners_and_process_lists(self):
        owners = (0xffffffff, 1, 2, 3, 4, 5, 6, 0x1002, 0x2100d, 0x1003, 9, 10, 0x1003, 0x1002)
        data = struct.pack('<21I', 6, 0, *owners, 2, 0x51234, 0x51235, 1, 0x51235)
        row = device_info(data)
        self.assertEqual(row['exclusive_sound_pid'], 0xffffffff)
        self.assertEqual(row['bluetooth_remote_controller_app_id'], 0x1002)
        self.assertEqual(row['system_chat_app_id'], 0x1003)
        self.assertEqual(row['rendering_pids'], [0x51234, 0x51235])
        self.assertEqual(row['touch_pids'], [0x51235])
        with self.assertRaisesRegex(ValueError, 'exceeds'):
            device_info(data[:-4])

    def test_saved_module_record_reports_stock_version_name_and_reference_count(self):
        record = bytearray(96)
        struct.pack_into('<IH', record, 8, 0x03570011, 0x020a)
        struct.pack_into('<I', record, 24, 7)
        record[36:68] = b'01234567890123456789012345EXTRAS'
        prefix = struct.pack('<2I', 1, 1)
        core = SimpleNamespace(notes=[Note('ModuleRows', 0x1005, prefix + record)])
        row, = decode_modules(core)
        self.assertEqual((row['name'], row['version'], row['reference_count']),
                         ('01234567890123456789012345', 0x020a, 7))
        self.assertEqual(row['version_string'], '2.10 (SDK 3.570)')
        self.assertEqual((row['load_address'], row['span_size'], row['mapped_size']),
                         (0xffffffffffffffff, 1, 0))
        struct.pack_into('<I', record, 76, 3)
        segments = struct.pack('<15I',
                               0, 4, 0, 0x2000, 0x1000,
                               0, 6, 0x81008000, 0x3000, 0x1000,
                               0, 5, 0x81001000, 0x1000, 0x1000)
        core.notes = [Note('ModuleRows', 0x1005, prefix + record[:80] + segments + record[80:])]
        row, = decode_modules(core)
        self.assertEqual((row['load_address'], row['span_size'], row['mapped_size']),
                         (0x81001000, 0xa000, 0x6000))
        core.notes = [Note('ModuleRows', 0x1005, prefix + record)]
        with self.assertRaisesRegex(ValueError, 'segments exceed'):
            decode_modules(core)

    def test_saved_process_time_follows_aligned_path_and_unwind(self):
        header = bytearray(92)
        path = b'host0:/asset.self\x00'
        struct.pack_into('<I', header, 0, 1)
        struct.pack_into('<I', header, 88, len(path))
        prefix = bytes(header) + path.ljust((len(path) + 3) & ~3, b'\x00') + bytes(16)
        self.assertNotIn('process_time_us', decode_process(prefix))
        self.assertNotIn('process_time_us', decode_process(prefix + b'\x00' * 7))
        unavailable = decode_process(prefix + b'\xff' * 8)
        self.assertIsNone(unavailable['process_time_us'])
        self.assertEqual(decode_process(prefix + struct.pack('<Q', 0x102030405))['process_time_us'],
                         0x102030405)

    def test_saved_module_metadata_preserves_the_first_blob_per_uid(self):
        prefix = struct.pack('<2I', 2, 3)
        data = (struct.pack('<2I', 0x42, 3) + b'a\0\xff\x82' + struct.pack('<2I', 0x73, 0)
                + struct.pack('<2I', 0x42, 4) + b'last')
        self.assertEqual(module_metadata(prefix + data), [
            dict(module=0x42, size=3, data=b'a\0\xff'), dict(module=0x73, size=0, data=b''),
        ])
        with self.assertRaisesRegex(ValueError, 'metadata exceeds'):
            module_metadata(prefix + data[:-1])

    def test_coreviewer_selects_five_preceding_instructions_and_fault_opcode(self):
        view = DumpView(Path('.'), StringIO(), [], None)
        fault = 'udf\t#255'
        listing = '\n'.join(f'{("=>" if i == 7 else "  ")} 0x{0x81000000 + i * 2:08x}'
                            f' <report_test_fault+{i * 2}>:\t{fault if i == 7 else "nop"}'
                            for i in range(15))
        with patch.object(view, 'gdb', return_value=listing):
            rows, from_elf = view.disassembly()
        self.assertFalse(from_elf)
        self.assertEqual(len(rows), 10)
        self.assertEqual(rows[5], dict(address=0x8100000e, opcode='udf', operands='#255', selected=True))

    def test_saved_prefetch_breakpoint_requires_known_instruction_and_mode(self):
        thumb = bytes.fromhex('80be00bf')
        prefetch = describe_stop(0x30003, 0x81000abd, 'app', thumb)
        self.assertEqual(prefetch['description'], 'Unable to fetch instruction from 0x81000ABD in app.')
        breakpoint = describe_stop(0x30003, 0x81000abd, 'app', thumb, True)
        self.assertEqual(breakpoint['code'], 0x30003)
        self.assertEqual(breakpoint['title'], 'Software breakpoint')
        self.assertIn('system reserved range for Thumb2', breakpoint['description'])
        normal = describe_stop(0x20004, 0x81000abc, 'app', bytes.fromhex('7f0720e1'), False)
        self.assertEqual(normal['description'], 'Software breakpoint encountered at 0x81000ABC in app.')
        gpu = describe_stop(0x50001, 0x81000abc, 'app')
        self.assertEqual((gpu['code'], gpu['title']), (0x70000, 'GPU crash.'))

    def test_saved_stack_rows_keep_gdb_levels_and_mark_first_unreliable_frame(self):
        view = DumpView(Path('.'), StringIO(), [], None)
        view.info = {'modules': [dict(uid=0x40010003, name='app', segments=[
            dict(index=1, start=0x81002000, size=0x1000)])]}
        records = [dict(index=index, pc=pc, source=None) for index, pc in
                   enumerate((0x81000000, 0x81001000, 0x81002004))]
        with patch.object(view, 'gdb_query', return_value=records), patch.object(
                view, 'module_frame_support', return_value=(True, False)):
            rows = view.frame_rows()
        self.assertEqual([(row['sdk_index'], row['index'], row['flags']) for row in rows],
                         [(0, 0, 0), (1, None, 1), (2, 1, 0), (3, 2, 0)])
        self.assertEqual(rows[1]['annotation'], '[Frames below may be incorrect and/or missing]')
        self.assertEqual(rows[3]['module']['offset'], 4)
        self.assertTrue(rows[3]['has_debug_info'])
        self.assertFalse(rows[3]['has_source_line'])
        self.assertEqual(view.current_frame(rows), 2)

    def test_saved_fiber_transport_exposes_only_recorded_registers_and_memory(self):
        replies = []
        packets = iter((b'p0', b'p4', b'pd', b'pf', b'P4=00000000',
                        b'm1000,4', b'm1004,4', b'D'))
        remote = SimpleNamespace(receive=lambda: next(packets), send=replies.append)
        core = SimpleNamespace(read=lambda address, length: b'dump' if (address, length) == (0x1000, 4) else None)
        fiber = dict(state=2, sp=0x1000, lr=0x81000101, fpscr=0, r4_r11=[42] * 8, d8_d15=[0] * 8)

        serve_fiber(core, fiber, remote)

        self.assertEqual(replies, [b'xxxxxxxx', b'2a000000', b'00100000', b'00010081', b'',
                                   b'64756d70', b'E01', b'OK'])

    def test_saved_deadlock_separates_missing_notes_and_legacy_rwlock_owner(self):
        decoded = dict(PROCESS_INFO={'pid': 10}, threads=[
            dict(uid=1, name='waiter', wait_type=0x80, wait_id=101)],
            LWMUTEX_INFO={'error': 'truncated'}, RWLOCK_INFO=[dict(uid=101, name='legacy')])
        report = saved_deadlocks(decoded)
        self.assertEqual(report['cycles'], [])
        self.assertEqual(report['missing_notes'], ['MUTEX_INFO'])
        self.assertEqual(report['invalid_notes'], {'LWMUTEX_INFO': 'truncated'})
        self.assertEqual(report['owner_unavailable'], [dict(kind='rwlock', id=101, name='legacy')])

    def test_saved_memory_search_joins_complete_pages_and_skips_partial_pages(self):
        base = 0x81000000
        core = Core.__new__(Core)
        page = bytearray(0x1000)
        page[0x3ff:0x401] = b'ab'
        page[-2:] = b'ab'
        core.segments = [
            Segment(base + 0x400, bytes(page[0x400:]), 5),
            Segment(base, bytes(page[:0x400]), 5),
            Segment(base + 0x1000, b'ab', 5),
            Segment(base + 0x2000, b'\0\0\0ab' + bytes(0xffb), 5),
        ]
        views = search_saved_memory(core, 7, ['-s', '3', 'begin', 'limit', '61', '62'],
                                    resolve={'begin': base, 'limit': base + 0x2010}.__getitem__)
        self.assertEqual([match['address'] for match in views['matches']], [base + 0x3ff, base + 0x2003])
        near_end = search_saved_memory(core, 7, ['-uw', hex(base + 0xffe), 'l1', '6261'])
        self.assertEqual(near_end['matches'], [dict(address=base + 0xffe, data_hex='6162')])

    def test_saved_fiber_elf_keeps_unwind_addresses_and_uses_nobits_for_missing_code(self):
        base = 0x81001000
        index = struct.pack('<2I', 0x7ffffff8, 0x80b0b0b0)
        table = struct.pack('<I', 0x80b0b0b0)
        core = SimpleNamespace(read=lambda address, length: {
            (base + 8, len(index)): index, (base + 16, len(table)): table,
        }.get((address, length)))
        module = {'segments': [dict(start=base, size=20, attributes=5)],
                  'unwind': dict(exidx_start=base + 8, exidx_end=base + 16,
                                 extab_start=base + 16, extab_end=base + 20)}
        with TemporaryDirectory() as name:
            path = Path(name) / 'unwind.elf'
            self.assertTrue(write_unwind_elf(core, module, path))
            from parse_core import Elf
            elf = Elf(path, 2)
        self.assertEqual(elf.sections['.text'].kind, 8)
        for name, address, saved in (('.ARM.exidx', base + 8, index), ('.ARM.extab', base + 16, table)):
            section = elf.sections[name]
            self.assertEqual(section.address, address)
            self.assertEqual(elf.data[section.offset:section.offset + section.size], saved)

    def test_saved_wait_unwind_requires_captured_ehabi_and_mapped_stack_transition(self):
        code, exidx, extab = 0x88001000, 0x88001400, 0x88001500
        sp, caller = 0x88010040, 0x89100031
        frame_pointer, app_exidx, app_extab = sp + 16, 0x89100100, 0x89100200
        prel31 = lambda base, target: (target - base) & 0x7fffffff
        index = struct.pack('<6I', prel31(exidx, code), 0x80b0b0b0,
                            prel31(exidx + 8, code + 0x21), prel31(exidx + 12, extab),
                            prel31(exidx + 16, code + 0x40), 1)
        table = struct.pack('<2I', 0x8101b108, 0x8400b0b0)
        registers = {'r': [0] * 7 + [frame_pointer] + [0] * 5 + [sp, code + 0x27, code + 4], 'cpsr': 0}
        thread = dict(registers=registers, stack_base=sp - 0x40, stack_size=0x80)
        module = dict(segments=[dict(start=code, size=0x100, attributes=5)],
                      unwind=dict(exidx_start=exidx, exidx_end=exidx + len(index),
                                  extab_start=extab, extab_end=extab + len(table)))
        application = dict(segments=[dict(start=0x89100000, size=0x80, attributes=5)],
                           unwind=dict(exidx_start=app_exidx, exidx_end=app_exidx + 16,
                                       extab_start=app_extab, extab_end=app_extab + 8))
        app_index = struct.pack('<4I', prel31(app_exidx, 0x89100000), prel31(app_exidx + 4, app_extab),
                                prel31(app_exidx + 8, 0x89100080), 1)
        memory = {(exidx, 24): index, (extab, 8): table, (sp, 8): struct.pack('<2I', 12, caller)}
        memory[app_exidx, 16] = app_index
        memory[app_extab, 8] = struct.pack('<2I', 0x81019701, 0x840bb0b0)
        memory[frame_pointer + 8, 16] = struct.pack('<4I', 13, 14, 15, code + 0x45)
        core = SimpleNamespace(read=lambda address, size: memory.get((address, size)))
        rules = saved_wait_unwind_rules(core, [module, application], thread)
        self.assertEqual(rules, ((code + 0x26, sp, sp, sp + 8, {'r3': 12, 'lr': caller}),
                                 (caller & ~1, sp + 8, frame_pointer + 24, frame_pointer + 24,
                                  {'r4': 13, 'r5': 14, 'r7': 15, 'lr': code + 0x45})))
        with self.subTest('compact r7-based leaf restores only r7 and LR'):
            memory[app_extab, 8] = struct.pack('<2I', 0x81019701, 0x8408b0b0)
            memory[frame_pointer + 8, 8] = struct.pack('<2I', 15, code + 0x45)
            leaf = saved_wait_unwind_rules(core, [module, application], thread)[1]
            self.assertEqual(leaf, (caller & ~1, sp + 8, frame_pointer + 16, frame_pointer + 16,
                                    {'r7': 15, 'lr': code + 0x45}))
            memory[app_extab, 8] = struct.pack('<2I', 0x81019701, 0x840bb0b0)
        with self.subTest('compact SP-based leaf restores only LR'):
            memory[app_exidx, 16] = struct.pack('<4I', prel31(app_exidx, 0x89100000), 0x80028400,
                                               prel31(app_exidx + 8, 0x89100080), 1)
            memory[sp + 20, 4] = struct.pack('<I', code + 0x45)
            leaf = saved_wait_unwind_rules(core, [module, application], thread)[1]
            self.assertEqual(leaf, (caller & ~1, sp + 8, sp + 24, sp + 24, {'lr': code + 0x45}))
            del memory[sp + 20, 4]
            self.assertIsNone(saved_wait_unwind_rules(core, [module, application], thread))
            memory[app_exidx, 16] = app_index
        with self.subTest('compact integer range pop starts directly at SP'):
            inline_index = struct.pack('<4I', prel31(app_exidx, 0x89100000), 0x80aab0b0,
                                       prel31(app_exidx + 8, 0x89100080), 1)
            memory[app_exidx, 16] = inline_index
            memory[sp + 8, 16] = struct.pack('<4I', 21, 22, 23, code + 0x45)
            leaf = saved_wait_unwind_rules(core, [module, application], thread)[1]
            self.assertEqual(leaf, (caller & ~1, sp + 8, sp + 24, sp + 24,
                                    {'r4': 21, 'r5': 22, 'r6': 23, 'lr': code + 0x45}))
            with self.subTest('inline recipe needs no extension table'):
                exidx_only = dict(application, unwind=dict(application['unwind'], extab_end=app_extab))
                self.assertEqual(saved_wait_unwind_rules(core, [module, exidx_only], thread)[1], leaf)
                memory[app_exidx, 16] = app_index
                self.assertIsNone(saved_wait_unwind_rules(core, [module, exidx_only], thread))
                memory[app_exidx, 16] = inline_index
            del memory[sp + 8, 16]
            self.assertIsNone(saved_wait_unwind_rules(core, [module, application], thread))
            memory[app_exidx, 16] = app_index
        with self.subTest('additional wrapper advances SP before popping the saved integer range'):
            nested = dict(application, unwind=dict(application['unwind'], exidx_end=app_exidx + 24))
            memory[app_exidx, 24] = struct.pack('<6I', prel31(app_exidx, 0x89100000), 0x80a8b0b0,
                                               prel31(app_exidx + 8, 0x89100040), 0x8012afb0,
                                               prel31(app_exidx + 16, 0x89100080), 1)
            older = 0x89100051
            memory[sp + 8, 8] = struct.pack('<2I', 21, older)
            pop = sp + 16 + 76
            memory[pop, 36] = struct.pack('<9I', *range(30, 38), code + 0x45)
            enough_stack = dict(thread, stack_size=0xc0)
            rules = saved_wait_unwind_rules(core, [module, nested], enough_stack)
            expected = {f'r{r}': r + 26 for r in range(4, 12)}
            expected['lr'] = code + 0x45
            self.assertEqual(rules[2], (older & ~1, sp + 16, sp + 128, sp + 128, expected))
            bounded = saved_wait_unwind_rules(core, [module, nested], dict(enough_stack, stack_size=0xbc))
            self.assertEqual(bounded, rules[:2])
            del memory[pop, 36]
            self.assertEqual(saved_wait_unwind_rules(core, [module, nested], enough_stack), rules[:2])
            del memory[sp + 8, 8]
        with self.subTest('inner Thumb wrapper uses two saved contiguous registers and LR'):
            memory[exidx, 24] = struct.pack('<6I', prel31(exidx, code), 0x80b0b0b0,
                                             prel31(exidx + 8, code + 0x21), 0x8004a9b0,
                                             prel31(exidx + 16, code + 0x40), 1)
            memory[app_exidx, 16] = struct.pack('<4I', prel31(app_exidx, 0x89100000), 0x8006abb0,
                                               prel31(app_exidx + 8, 0x89100080), 1)
            memory[sp + 20, 12] = struct.pack('<3I', 21, 22, caller)
            memory[sp + 60, 20] = struct.pack('<5I', 31, 32, 33, 34, code + 0x45)
            enough_stack = dict(thread, stack_size=0x90)
            rules = saved_wait_unwind_rules(core, [module, application], enough_stack)
            self.assertEqual(rules, ((code + 0x26, sp, sp, sp + 32, {'r4': 21, 'r5': 22, 'lr': caller}),
                                     (caller & ~1, sp + 32, sp + 80, sp + 80,
                                      {'r4': 31, 'r5': 32, 'r6': 33, 'r7': 34, 'lr': code + 0x45})))
            self.assertIsNone(saved_wait_unwind_rules(core, [module, application], thread))
            del memory[sp + 20, 12]
            self.assertIsNone(saved_wait_unwind_rules(core, [module, application], enough_stack))
            del memory[sp + 60, 20]
            memory[exidx, 24] = index
            memory[app_exidx, 16] = app_index
        with self.subTest('low-register wrapper ends at an app with a terminal-only EXIDX table'):
            terminal = dict(application, unwind=dict(application['unwind'], exidx_end=app_exidx + 8,
                                                      extab_end=app_extab))
            memory[app_exidx, 8] = struct.pack('<2I', prel31(app_exidx, 0x89100080), 1)
            memory[extab, 8] = struct.pack('<2I', 0x8101b10d, 0x8400b0b0)
            memory[sp, 16] = struct.pack('<4I', 41, 42, 43, caller)
            modules = [module, terminal]
            self.assertEqual(saved_wait_unwind_rules(core, modules, thread),
                             ((code + 0x26, sp, sp, sp + 16, {'r0': 41, 'r2': 42, 'r3': 43, 'lr': caller}),))
            self.assertIsNone(saved_wait_unwind_command(core, modules, thread))
            precise = [Segment(caller & ~1, b'\x00\xbf\x00\xbf', 5)]
            self.assertIsNotNone(saved_wait_unwind_command(core, modules, thread, precise))
            short = [Segment(caller & ~1, b'\x00\xbf', 5)]
            self.assertIsNone(saved_wait_unwind_command(core, modules, thread, short))
            memory[extab, 8] = struct.pack('<2I', 0x8101b18d, 0x8400b0b0)
            self.assertIsNone(saved_wait_unwind_rules(core, modules, thread))
            memory[extab, 8] = table
            del memory[sp, 16]
            del memory[app_exidx, 8]
        self.assertIsNone(saved_wait_unwind_rules(core, [module], thread))
        self.assertIsNone(saved_wait_unwind_rules(core, [module, application, application], thread))
        self.assertIsNone(saved_wait_unwind_rules(core, [module, application], dict(thread, stack_size=0x44)))
        self.assertIsNone(saved_wait_unwind_rules(core, [module, application], dict(thread, stack_size=0x58)))
        app_table = memory.pop((app_extab, 8))
        self.assertIsNone(saved_wait_unwind_rules(core, [module, application], thread))
        memory[app_extab, 8] = app_table
        memory[extab, 8] = table[:-1] + b'\0'
        self.assertIsNone(saved_wait_unwind_rules(core, [module, application], thread))
        memory[extab, 8] = table
        del memory[sp, 8]
        self.assertIsNone(saved_wait_unwind_rules(core, [module, application], thread))

    def test_saved_thread_unwinder_is_optional_and_is_registered_before_frame_selection(self):
        for supported in (True, False):
            with self.subTest(supported=supported), TemporaryDirectory() as directory:
                scratch = Path(directory)
                view = DumpView(scratch, StringIO(), [], None)
                thread = dict(uid=9)
                view.info = dict(modules=[], threads=[thread])
                view.gdb_path = scratch / 'core.arm'
                view.gdb_threads = [thread]
                run = SimpleNamespace(stdout='__PSP2COREVIEW_OUTPUT__\nframe\n', stderr='', returncode=0)
                probe = SimpleNamespace(returncode=0 if supported else 1)
                command = 'python register_specialized_unwinder()'
                with (patch('psp2coreview.shutil.which', return_value='/usr/bin/gdb-multiarch'),
                      patch('psp2coreview.saved_wait_unwind_command', return_value=command),
                      patch('psp2coreview.subprocess.run', side_effect=[probe, run, run]) as gdb):
                    for _ in range(2):
                        self.assertEqual(view.gdb('backtrace', at_frame=True, frame=2), 'frame')
                self.assertEqual(gdb.call_count, 3)
                self.assertIn('import Unwinder', gdb.call_args_list[0].args[0][-1])
                for call in gdb.call_args_list[1:]:
                    commands = call.args[0]
                    if supported:
                        self.assertLess(commands.index('thread 1'), commands.index(command))
                        self.assertLess(commands.index(command), commands.index('frame 2'))
                    else:
                        self.assertNotIn(command, commands)

    def test_saved_thread_gdb_loads_runtime_unwind_without_shadowing_user_symbols(self):
        with TemporaryDirectory() as directory:
            scratch = Path(directory)
            view = DumpView(scratch, StringIO(), [], None)
            thread = dict(uid=9)
            local_module = dict(uid=3, name='title')
            saved_module = dict(uid=4, name='SceLibKernel')
            peer_module = dict(uid=5, name='peer')
            user_elf = scratch / 'title.elf'
            peer_elf = scratch / 'peer.elf'
            carrier = scratch / 'unwind-00000004.elf'
            linked, mapped = 0x81001000, 0x83002000
            runtime = SimpleNamespace(read=lambda address, length: bytes(length))
            layout = dict(segments=[dict(start=linked, size=24, attributes=5)],
                          unwind=dict(exidx_start=linked + 8, exidx_end=linked + 16,
                                      extab_start=linked + 16, extab_end=linked + 24))
            self.assertTrue(write_unwind_elf(runtime, layout, peer_elf))
            view.info = dict(modules=[local_module, saved_module, peer_module], threads=[thread])
            view.module_symbols = {3: user_elf, 5: peer_elf}
            view.symbols = [(user_elf, None),
                            (peer_elf, SimpleNamespace(ranges=[(mapped, mapped + 24, linked - mapped)]))]
            view.gdb_path = scratch / 'core.arm'
            view.gdb_threads = [thread]
            with (patch('psp2coreview.shutil.which', return_value='/usr/bin/gdb-multiarch'),
                  patch('psp2coreview.write_unwind_elf', return_value=True) as make_carrier,
                  patch('psp2coreview.subprocess.run', return_value=SimpleNamespace(
                      stdout='__PSP2COREVIEW_OUTPUT__\nframes\n', stderr='', returncode=0)) as gdb):
                self.assertEqual(view.gdb('backtrace'), 'frames')
                self.assertEqual(view.gdb('backtrace'), 'frames')
            make_carrier.assert_called_once_with(view.core, saved_module, carrier)
            for call in gdb.call_args_list:
                commands = call.args[0][4::2]
                quoted_peer = json.dumps(str(peer_elf), ensure_ascii=False)
                quoted_user = json.dumps(str(user_elf), ensure_ascii=False)
                quoted_carrier = json.dumps(str(carrier), ensure_ascii=False)
                peer, = [command for command in commands if quoted_peer in command]
                self.assertTrue(peer.startswith(f'add-symbol-file {quoted_peer} -s .text {mapped:#x}'), peer)
                self.assertLess(commands.index(f'file {quoted_user}'),
                                commands.index(f'add-symbol-file {quoted_carrier}'))
                self.assertLess(commands.index(f'add-symbol-file {quoted_carrier}'),
                                commands.index(f'core-file {view.gdb_path}'))

    @unittest.skipUnless(find_spec('capstone'), 'structured disassembly uses Capstone')
    def test_saved_disassembly_moves_backwards_over_proven_arm_and_thumb_boundaries(self):
        base = 0x81000000
        code = bytes.fromhex('0000a0e31eff2fe100bf40f2b511ffdeaddeefbe')
        header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01', 4, 40, 1, 0, 52, 0, 0,
                             52, 32, 1, 0, 0, 0)
        program = struct.pack('<8I', 1, 84, base, 0, len(code), len(code), 5, 4)
        memory = CodeMemory(Core(header + program + code), ())
        memory.ranges = [CodeRange(base, base + 8, 'arm'), CodeRange(base + 8, base + 16, 'thumb'),
                         CodeRange(base + 16, base + 20, 'data')]
        memory.starts = [region.start for region in memory.ranges]

        stream = DisassemblyStream(memory, base + 15)
        self.assertEqual(stream.address, base + 14)
        self.assertEqual(stream.move_backwards(4), base)
        self.assertEqual(stream.move_forwards(3), base + 10)
        with self.assertRaisesRegex(ValueError, 'Cannot move forward'):
            stream.move_forwards(3)
        self.assertEqual(stream.address, base + 10)
        self.assertEqual(stream.move_backwards(3), base)
        report = stream.read(6)
        self.assertEqual([(row['address'] - base, row['size'], row['mode'], row['source'])
                          for row in report['instructions']],
                         [(0, 4, 'arm', 'dump'), (4, 4, 'arm', 'dump'), (8, 2, 'thumb', 'dump'),
                          (10, 4, 'thumb', 'dump'), (14, 2, 'thumb', 'dump')])
        self.assertIn('literal data', report['stop'])
        self.assertEqual(b''.join(bytes.fromhex(row['bytes']) for row in report['instructions']), code[:16])
        self.assertEqual(stream.move_backwards(2), base + 10)
        with self.assertRaisesRegex(ValueError, 'Cannot move back'):
            stream.move_backwards(4)
        self.assertEqual(stream.address, base + 10)
        with self.assertRaisesRegex(ValueError, 'inside a Thumb-2 instruction'):
            DisassemblyStream(memory, base + 12)

    def test_mapping_only_disassembly_ignores_function_guesses_and_conflicting_symbols(self):
        base = 0x81000000
        names = b'\0$a\0$t.1\0$d\0function\0'
        symbols = b''.join(struct.pack('<IIIBBH', names.index(name), address, size, info, 0, section)
                           for name, address, size, info, section in (
                               (b'$a', base, 0, 0, 1), (b'$t.1', base + 4, 0, 0, 1),
                               (b'$a', base + 8, 0, 0, 1), (b'$t.1', base + 8, 0, 0, 1),
                               (b'$d', base + 12, 0, 0, 1), (b'function', base + 0x100, 4, 2, 2),
                           ))
        elf = SimpleNamespace(path='fixture.elf', sections={
            '.text': SimpleNamespace(flags=4, address=base, size=16),
            '.text.second': SimpleNamespace(flags=4, address=base + 0x100, size=4),
            '.symtab': SimpleNamespace(link=4, entry_size=16, size=len(symbols), offset=0),
            '.strtab': SimpleNamespace(offset=len(symbols), size=len(names)),
        })
        payload = symbols + names
        elf.extent = lambda offset, size, label: payload[offset:offset + size]
        self.assertEqual(list(elf_code_ranges(elf, mapping_only=True)), [
            CodeRange(base, base + 4, 'arm'), CodeRange(base + 4, base + 8, 'thumb'),
            CodeRange(base + 12, base + 16, 'data'),
        ])
        self.assertIn(CodeRange(base + 0x100, base + 0x104, 'arm'), list(elf_code_ranges(elf)))

        view = DumpView(None, StringIO(), [], None)
        view.info = {'threads': []}
        view.core = SimpleNamespace(segments=[Segment(base, bytes(4), 5)], read=Mock())
        with self.assertRaisesRegex(ValueError, 'No proven code range'):
            view.disassembly_stream(f'open --mapping-only {base:#x} arm')
        view.core.read.assert_not_called()

    @unittest.skipUnless(find_spec('capstone'), 'structured disassembly uses Capstone')
    def test_saved_nop_plan_checks_mapped_modes_and_only_reads_matching_capture_bytes(self):
        link, base = 0x81000000, 0x81003000
        original = bytes.fromhex('1eff2fe1052000f22310deadbeef')
        names = b'\x00$a\x00$t\x00$d\x00'
        symbols = b''.join(struct.pack('<IIIBBH', names.index(marker), link + offset, 0, 0, 0, 1)
                           for marker, offset in ((b'$a', 0), (b'$t', 4), (b'$d', 10)))
        data = original + symbols + names
        elf = SimpleNamespace(path='fixture.elf', data=data,
                              loads=[SimpleNamespace(address=link, offset=0, filesz=len(original), flags=5)],
                              sections={
                                  '.text': SimpleNamespace(flags=4, address=link, size=len(original)),
                                  '.symtab': SimpleNamespace(link=3, entry_size=16, size=len(symbols),
                                                              offset=len(original)),
                                  '.strtab': SimpleNamespace(offset=len(original) + len(symbols), size=len(names)),
                              })
        elf.extent = lambda offset, size, label: data[offset:offset + size]
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            path = folder / 'fixture.elf'
            path.write_bytes(bytes(18))
            output = StringIO()
            view = DumpView(folder, output, (), path)
            view.info = {}
            stream = object()
            view.instruction_stream = stream
            layout = [(path, SimpleNamespace(ranges=[(base, base + len(original), link - base)]))]
            view.symbols = layout
            captured = original

            def read(address, size):
                offset = address - base
                return captured[offset:offset + size] if 0 <= offset <= len(captured) - size else None

            view.core = SimpleNamespace(read=Mock(side_effect=read), write=Mock())

            def run(request):
                output.seek(0)
                output.truncate()
                view.run(f'process disassembly nop-plan {request}', folder)
                return json.loads(output.getvalue())

            with patch('core_disassembly.Elf', return_value=elf):
                none = run(f'{base:#x} 0')
                self.assertEqual((none['end'], none['bytes'], none['instructions']), (base, 0, []))
                view.core.read.assert_not_called()
                for count, size, replacement in ((1, 4, '00f020e3'), (2, 6, '00f020e300bf'),
                                                  (3, 10, '00f020e300bfaff30080')):
                    request = f'{base:#x}' if count == 1 else f'{base:#x} {count}'
                    report = run(request)
                    self.assertEqual((report['address'], report['end'], report['bytes']), (base, base + size, size))
                    self.assertEqual((report['original_hex'], report['replacement_hex']),
                                     (original[:size].hex(), replacement))
                    self.assertEqual([(row['mode'], row['size'], row['source']) for row in report['instructions']],
                                     [('arm', 4, 'dump'), ('thumb', 2, 'dump'), ('thumb', 4, 'dump')][:count])

                controls = ((original, layout, f'{base:#x} 4', 'literal data'),
                            (original, layout, f'{base + 8:#x}', 'inside a Thumb-2 instruction'),
                            (original, layout, f'{base | 1:#x}', 'conflicts with ELF mapping'),
                            (original, layout, f'{base:#x} -1', 'Instruction count'),
                            (original[:8], layout, f'{base:#x} 3', 'Incomplete saved instruction bytes'),
                            (original[:8] + b'\x00\x00' + original[10:], layout,
                             f'{base:#x} 3', 'disagree with the symbol ELF'),
                            (original, [], f'{base:#x}', 'No unique executable ELF segment'),
                            (original, layout * 2, f'{base:#x}', 'No unique executable ELF segment'))
                for captured, view.symbols, request, error in controls:
                    with self.subTest(request=request, error=error):
                        with self.assertRaisesRegex(ValueError, error):
                            run(request)
                        self.assertEqual(output.getvalue(), '')
            self.assertIs(view.instruction_stream, stream)
            view.core.write.assert_not_called()

    def test_disassembly_memory_prefers_dump_and_checks_partial_elf_overlap(self):
        base = 0x81000000
        core = Core.__new__(Core)
        core.segments = [Segment(base, bytes.fromhex('40f2'), 5),
                         Segment(base + 4, bytes.fromhex('00bfffde'), 5)]
        memory = CodeMemory(core, ())
        memory.files = [(base, base + 8, bytes.fromhex('40f2b51100bf00bf'))]
        self.assertEqual(memory.read(base, 4), (bytes.fromhex('40f2b511'), 'symbol ELF'))
        self.assertEqual(memory.read(base + 4, 4), (bytes.fromhex('00bfffde'), 'dump'))
        core.segments[0] = Segment(base, bytes.fromhex('41f2'), 5)
        with self.assertRaisesRegex(ValueError, 'Partial dump bytes disagree'):
            memory.read(base, 4)
        self.assertTrue(patched_import_slot(bytes.fromhex('39c100e3000000ef1eff2fe100000000')))
        self.assertFalse(patched_import_slot(bytes.fromhex('b1249a85055d674b00f020e300000000')))

    def test_stock_property_text_prints_all_immediate_children(self):
        output = StringIO()
        view = DumpView(Path('.'), output, [], None)
        children = [dict(name=f'[{index}]', value=str(index)) for index in range(130)]
        row = dict(name='array', value='array value', available=True, child_count=130, children=children[:64])
        pages = [dict(count=130, first=64, children=children[64:128]),
                 dict(count=130, first=128, children=children[128:])]
        with (patch.object(view, 'value_property', return_value=row) as value,
              patch.object(view, 'gdb_query', side_effect=pages) as query):
            view.stack('evaluate', '--sdk-text array')
        value.assert_called_once_with('array', sdk_text=True, expand_memory_children=True)
        self.assertEqual(output.getvalue(), 'array value\n' + ''.join(f'  [{i}]: {i}\n' for i in range(130)))
        self.assertEqual([call.args for call in query.call_args_list], [('children',), ('children',)])
        self.assertEqual([call.kwargs for call in query.call_args_list],
                         [dict(expression='array', first=64, count=64, sdk_text=True),
                          dict(expression='array', first=128, count=2, sdk_text=True)])
        output.seek(0)
        output.truncate()
        view.show_property_value(row)
        self.assertTrue(output.getvalue().endswith('  [63]: 63\n  66 more children (use var children)\n'))

    def test_stock_formatted_string_text_prints_all_immediate_children(self):
        children = [dict(name=f'[{index}]', value=str(index)) for index in range(130)]
        pages = [dict(count=130, first=64, children=children[64:128]),
                 dict(count=130, first=128, children=children[128:])]
        for specifier in ('s', 's8', 'su'):
            with self.subTest(specifier=specifier):
                output = StringIO()
                view = DumpView(None, output, (), None)
                row = dict(name='array', value='""', format=specifier, available=True,
                           child_count=len(children), children=children[:64])
                with patch.object(view, 'watch_string_page', side_effect=pages) as next_page:
                    view.show_property_value(row, sdk_text=True)
                self.assertEqual(output.getvalue(), '""\n' + ''.join(f'  [{i}]: {i}\n' for i in range(130)))
                self.assertEqual(next_page.call_args_list, [
                    call('array', specifier, 10, 64, 64),
                    call('array', specifier, 10, 128, 2),
                ])

    def test_sdk_character_previews_are_bounded_by_capture_and_declaration(self):
        character = SimpleNamespace(code=3, name='char', sizeof=1, is_signed=True)
        character.unqualified = lambda: character
        character.strip_typedefs = lambda: character

        class Pointer:
            def __init__(self, address):
                self.address = address
                self.type = self
                self.code = 1

            def __int__(self):
                return self.address

            def __str__(self):
                return 'char *'

            def target(self):
                return character

            def strip_typedefs(self):
                return self

        class Array(Pointer):
            sizeof = 3
            __getitem__ = Mock()

            def __init__(self, address):
                super().__init__(address)
                self.code = 4

            def __str__(self):
                return 'char [3]'

            def range(self):
                return (0, 2)

        read = Mock()
        gdb = SimpleNamespace(TYPE_CODE_PTR=1, TYPE_CODE_VOID=2, TYPE_CODE_ARRAY=4, TYPE_CODE_FUNC=5,
                              TYPE_CODE_STRUCT=6, TYPE_CODE_UNION=7, TYPE_CODE_FLT=8, MemoryError=MemoryError,
                              selected_inferior=lambda: SimpleNamespace(read_memory=read))
        request = {'saved_ranges': [(0x1000, 0x1003)]}
        context = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, context)
        preview = context['sdk_character_presentation']
        unexpanded = context['sdk_unexpanded_address']
        self.assertEqual(unexpanded(Pointer(0x1000)), ('char*', '0x00001000'))
        self.assertEqual(unexpanded(Pointer(0)), ('char*', '0x00000000'))
        self.assertEqual(unexpanded(Array(0x1000)), ('char[3]', '0x00001000'))
        read.assert_not_called()

        read.return_value = b'abc'
        self.assertEqual(preview(Pointer(0x1000), 10), ('char*', '0x00001000 "abc...'))
        read.assert_called_once_with(0x1000, 3)
        request['saved_ranges'] = [(0x1000, 0x1200)]
        read.reset_mock()
        read.return_value = b'x' * 200
        self.assertEqual(preview(Pointer(0x1000), 10)[1], '0x00001000 "' + 'x' * 200 + '...')
        read.assert_called_once_with(0x1000, 200)
        read.reset_mock()
        self.assertEqual(preview(Pointer(0x1000), 10, include_address=False),
                         ('char*', '"' + 'x' * 200 + '...'))
        read.assert_called_once_with(0x1000, 200)
        read.reset_mock()
        read.return_value = b'q"r\\s\nt\0' + b'x' * 192
        self.assertEqual(preview(Pointer(0x1000), 10)[1], '0x00001000 "q"r\\s\nt"')
        read.return_value = b'\xd0J\x06\x81\0' + b'x' * 195
        self.assertEqual(preview(Pointer(0x1000), 10)[1], '0x00001000 "\ufffdJ\x06\ufffd"')
        read.reset_mock()
        self.assertEqual(preview(Pointer(0x3000), 10)[1], '0x00003000')
        self.assertEqual(preview(Pointer(0), 10)[1], '0x00000000 <Bad Ptr>')
        read.assert_not_called()

        value = Array(0x1000)
        read.return_value = b'abc'
        self.assertEqual(preview(value, 10), ('char[3]', '0x00001000 "abc...'))
        read.assert_called_once_with(0x1000, 3)
        read.reset_mock()
        self.assertEqual(preview(value, 10, include_address=False), ('char[3]', '"abc...'))
        read.assert_called_once_with(0x1000, 3)
        read.reset_mock()
        request.update(sdk_text=True, saved_ranges=[(0x1000, 0x1001)])
        child = context['child_value'](value, range(3), 1, 0)
        self.assertEqual((child['name'], child['available']), ('[1]', False))
        value.__getitem__.assert_not_called()
        read.assert_not_called()
        value.is_optimized_out = False
        request['preview'] = False
        metadata = context['watch_string_value']('characters', value)
        self.assertEqual((metadata['string_address'], metadata['string_extent'], metadata['child_count']),
                         (0x1000, 3, 3))
        self.assertIsNone(metadata['value'])
        read.assert_not_called()
        request.update(preview=True, saved_ranges=[(0x1000, 0x1007)])
        read.return_value = b'abcDEF\0'
        explicit = context['watch_string_value']('characters', value)
        self.assertEqual((explicit['value'], explicit['child_count'], explicit['string_extent']), ('"abcDEF"', 3, 3))
        read.assert_called_once_with(0x1000, 7)
        read.reset_mock()
        for failure in (None, MemoryError('No target bytes')):
            read.return_value = b''
            read.side_effect = failure
            empty = context['watch_string_value']('characters', value)
            self.assertEqual((empty['value'], empty['child_count']), ('<Bad Ptr>', 3))
            read.assert_called_once_with(0x1000, 7)
            read.reset_mock()
        read.side_effect = None
        with patch.object(value, 'sizeof', 0), patch.object(value, 'range', return_value=(0, -1)):
            empty = context['watch_string_value']('characters', value, count=0)
        self.assertEqual((empty['value'], empty['child_count']), ('<Bad Ptr>', 0))
        read.assert_not_called()
        read.return_value = b'ab'
        explicit = context['watch_string_value']('characters', value, count=2)
        self.assertEqual(explicit['value'], '"ab"')
        read.assert_called_once_with(0x1000, 2)
        read.reset_mock()
        request['saved_ranges'] = [(0x1000, 0x1001), (0x1002, 0x1007)]
        read.return_value = b'a'
        partial = context['watch_string_value']('characters', value, count=3)
        self.assertEqual(partial['value'], '"a"')
        read.assert_called_once_with(0x1000, 1)
        read.reset_mock()
        request['saved_ranges'] = [(0x1000, 0x1200)]
        read.return_value = b'x' * 201
        large = context['watch_string_value']('characters', value, count=201)
        self.assertEqual(large['value'], '"' + 'x' * 201 + '"')
        read.assert_called_once_with(0x1000, 201)
        read.reset_mock()
        report = context['value_details']
        request['saved_ranges'] = [(0x1000, 0x1003)]
        read.return_value = b'abc'
        row = report('characters', value, 0, include_address=False)
        self.assertEqual((row['type'], row['value'], row['address']), ('char[3]', '"abc...', 0x1000))
        read.assert_called_once_with(0x1000, 3)
        read.reset_mock()
        self.assertEqual(report('characters', value, 0, include_address=False, no_auto_expand=True)['value'], '')
        request['saved_ranges'] = []
        self.assertEqual(report('characters', value, 0, include_address=False)['value'], '<Bad Ptr>')
        read.assert_not_called()
        pointer = Pointer(0x1000)
        pointer.is_optimized_out = False
        request['saved_ranges'] = [(0x1000, 0x1003)]
        read.return_value = b'AB\0'
        self.assertEqual(report('characters', pointer, 0, include_address=False)['value'], '"AB"')
        read.assert_called_once_with(0x1000, 3)
        read.reset_mock()
        pointer.address = 0
        self.assertEqual(report('characters', pointer, 0, include_address=False)['value'], '<Bad Ptr>')
        self.assertEqual(report('characters', pointer, 0, include_address=False, no_auto_expand=True)['value'], '')
        read.assert_not_called()

    def test_sdk_numeric_pointer_preview_requires_complete_saved_pointee(self):
        scalar_type = SimpleNamespace(code=3, sizeof=2, name='_Wchart')
        scalar_type.strip_typedefs = scalar_type.unqualified = lambda: scalar_type

        class PointerType:
            code = 1

            def strip_typedefs(self):
                return self

            def target(self):
                return scalar_type

            def __str__(self):
                return '_Wchart *'

        class Scalar:
            type = scalar_type

            def __int__(self):
                return 0x4402

        class Pointer:
            type = PointerType()
            dereference = Mock(return_value=Scalar())

            def __init__(self, address):
                self.address = address

            def __int__(self):
                return self.address

        value = Pointer(0x8000)
        request = dict(sdk_text=True, saved_ranges=[(0x8000, 0x8002)])
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        gdb = SimpleNamespace(TYPE_CODE_PTR=1, TYPE_CODE_INT=3, TYPE_CODE_FLT=4)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        render = query['sdk_integral_presentation']
        self.assertEqual(render(value, 16), ('_Wchart*', '0x00008000 {0x4402}'))
        value.dereference.assert_called_once_with()
        value.dereference.reset_mock()
        self.assertEqual(render(value, 16, include_address=False), ('_Wchart*', '{0x4402}'))
        value.dereference.assert_called_once_with()
        value.dereference.reset_mock()
        request['saved_ranges'] = [(0x8000, 0x8001)]
        self.assertEqual(render(value, 10), ('_Wchart*', '0x00008000'))
        self.assertEqual(render(value, 10, include_address=False), ('_Wchart*', ''))
        child = query['child_value'](value, [None], 0, 0)
        self.assertFalse(child['available'])
        self.assertIsNone(child['value'])
        self.assertEqual(render(Pointer(0), 10), ('_Wchart*', '0x00000000 <Bad Ptr>'))
        self.assertEqual(render(Pointer(0), 10, include_address=False), ('_Wchart*', '<Bad Ptr>'))
        self.assertEqual(query['child_value'](Pointer(0), [None], 0, 0)['value'], 'Error fetching value from target.')
        value.dereference.assert_not_called()

    def test_sdk_addressless_integer_array_access_requires_complete_saved_elements(self):
        element = SimpleNamespace(code=3, sizeof=2, name='unsigned short')
        element.strip_typedefs = element.unqualified = lambda: element

        class ArrayType:
            code = 4
            sizeof = 4
            name = None

            def strip_typedefs(self):
                return self

            def unqualified(self):
                return self

            def target(self):
                return element

            def range(self):
                return (0, 1)

            def __str__(self):
                return 'unsigned short [2]'

        class Scalar:
            type = element

            def __init__(self, number):
                self.number = number

            def __int__(self):
                return self.number

        class Array:
            type = ArrayType()
            address = 0x8000
            __getitem__ = Mock(side_effect=[Scalar(1), Scalar(2)])

        request = dict(sdk_text=True, omit_address=True, saved_ranges=[(0x8000, 0x8004)])
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        gdb = SimpleNamespace(TYPE_CODE_PTR=1, TYPE_CODE_INT=3, TYPE_CODE_ARRAY=4, TYPE_CODE_FLT=5,
                              MemoryError=MemoryError, error=RuntimeError)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        value = Array()
        render = query['sdk_integral_presentation']
        self.assertEqual(render(value, 16, include_address=False), ('unsigned short[2]', '{0x0001, 0x0002}'))
        self.assertEqual(value.__getitem__.call_args_list, [call(0), call(1)])
        value.__getitem__.reset_mock(side_effect=True)
        value.__getitem__.return_value = Scalar(1)
        request['saved_ranges'] = [(0x8000, 0x8003)]
        self.assertEqual(render(value, 10, include_address=False), ('unsigned short[2]', None))
        self.assertFalse(query['child_value'](value, range(2), 1, 0)['available'])
        value.__getitem__.assert_called_once_with(0)
        nested_type = SimpleNamespace(code=4, sizeof=8, target=lambda: value.type, range=lambda: (0, 1))
        nested_type.strip_typedefs = lambda: nested_type
        nested = SimpleNamespace(type=nested_type, address=0x8000, __getitem__=Mock())
        self.assertFalse(query['child_value'](nested, range(2), 0, 0)['available'])
        nested.__getitem__.assert_not_called()

        pointer_type = SimpleNamespace(code=1, target=lambda: value.type)
        pointer_type.strip_typedefs = lambda: pointer_type

        class Pointer:
            type = pointer_type
            dereference = Mock()

            def __int__(self):
                return 0x9000

        self.assertIsNone(render(Pointer(), 10, include_address=False)[1])
        Pointer.dereference.assert_not_called()

    def test_sdk_indirect_pointer_requires_a_complete_saved_slot(self):
        byte = SimpleNamespace(code=2, name='unsigned char', sizeof=1)
        byte.strip_typedefs = byte.unqualified = lambda: byte
        inner = SimpleNamespace(code=1, sizeof=4, name=None, target=lambda: byte)
        inner.strip_typedefs = inner.unqualified = lambda: inner

        class OuterType:
            code = 1

            def strip_typedefs(self):
                return self

            def target(self):
                return inner

            def __str__(self):
                return f'{inner.target().name} **'

        class Pointer:
            type = OuterType()
            dereference = Mock()
            is_optimized_out = False

            def __int__(self):
                return 0x8000

        value = Pointer()
        request = dict(sdk_text=True, saved_ranges=[(0x8000, 0x8004)])
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=SimpleNamespace(TYPE_CODE_PTR=1, TYPE_CODE_VOID=3, TYPE_CODE_INT=2,
                                                        TYPE_CODE_FLT=4)):
            exec(definitions, query)
        query['sdk_value_presentation'] = Mock(return_value=('unsigned char*', '0x00009000 "abc"'))
        target = query['sdk_indirect_target'](value)
        self.assertIs(target, inner)
        self.assertTrue(query['sdk_indirect_hex_preview'](value))
        display = query['sdk_indirect_pointer_presentation']
        self.assertEqual(display(value, target, 10), ('unsigned char**', '0x00008000 {0x00009000 "abc"}'))
        value.dereference.assert_called_once_with()
        value.dereference.reset_mock()
        request['saved_ranges'] = [(0x8000, 0x8003)]
        self.assertFalse(query['sdk_indirect_hex_preview'](value))
        self.assertEqual(display(value, target, 10), ('unsigned char**', '0x00008000 <Bad Ptr>'))
        self.assertEqual(display(value, target, 10, include_address=False), ('unsigned char**', '<Bad Ptr>'))
        self.assertFalse(query['child_value'](value, [None], 0, 0)['available'])
        value.dereference.assert_not_called()

        floating = SimpleNamespace(code=4, name='float', sizeof=4)
        floating.strip_typedefs = floating.unqualified = lambda: floating
        inner.target = lambda: floating
        self.assertIs(query['sdk_indirect_target'](value), inner)
        self.assertEqual(display(value, inner, 10), ('float**', '0x00008000 <Bad Ptr>'))
        self.assertEqual(display(value, inner, 10, include_address=False), ('float**', '<Bad Ptr>'))
        value.dereference.assert_not_called()
        request['saved_ranges'] = [(0x8000, 0x8004)]
        self.assertFalse(query['sdk_indirect_hex_preview'](value))
        query['sdk_scalar_pointer_presentation'] = Mock(return_value=('float*', '{1.00000000}'))
        self.assertEqual(display(value, inner, 10, include_address=False), ('float**', '{{1.00000000}}'))
        value.dereference.assert_called_once_with()
        query['sdk_scalar_pointer_presentation'].assert_called_once_with(value.dereference.return_value, 10,
                                                                         include_address=False)

    def test_explicit_sdk_indirect_hex_preview_survives_value_projection(self):
        view = DumpView(None, StringIO(), [], None)
        row = dict(available=True, type='unsigned char**', value='0x00008000 {0x00009000 "abc"}',
                   indirect_formatted=True)
        with patch.object(view, 'gdb_query', return_value=row) as query:
            shown = view.value_property('slot, x', sdk_text=True)
        query.assert_called_once_with('value', expression='slot', depth=0, radix=10, scalar='integer',
                                      enum_format='x', indirect_hex=True)
        self.assertEqual(shown, dict(available=True, type='unsigned char**', value='0x00008000 {0x00009000 "abc"}',
                                     format='x'))

    def test_counted_watch_array_validates_capture_before_creating_the_typed_view(self):
        array_pointer = object()
        element = SimpleNamespace(code=2, sizeof=2,
                                  array=Mock(return_value=SimpleNamespace(pointer=lambda: array_pointer)))
        element.strip_typedefs = lambda: element
        pointer = SimpleNamespace(code=1, target=lambda: element)
        pointer.strip_typedefs = lambda: pointer
        typed_array = object()

        class Value:
            type = pointer
            cast = Mock(return_value=SimpleNamespace(dereference=lambda: typed_array))

            def __int__(self):
                return 0x1000

        request = {'saved_ranges': [(0x1000, 0x1004)]}
        gdb = SimpleNamespace(TYPE_CODE_INT=2, TYPE_CODE_PTR=1, GdbError=RuntimeError)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        query = dict(request=request)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        view = Value()
        self.assertIs(query['counted_array'](view, 2), typed_array)
        element.array.assert_called_once_with(0, 1)
        view.cast.assert_called_once_with(array_pointer)
        with self.assertRaisesRegex(RuntimeError, 'extends beyond the saved memory range'):
            query['counted_array'](view, 3)
        element.array.assert_called_once_with(0, 1)
        view.cast.assert_called_once_with(array_pointer)
        self.assertEqual(watch_expression('ptr, 2', sdk_text=True), ('ptr', '2'))
        self.assertEqual(watch_expression('ptr, 2'), ('ptr, 2', None))

    def test_saved_watch_combines_typed_options_after_a_top_level_separator(self):
        from coreview_gdb import sdk_watch_expression

        base = "(label[0] == ',' ? left : right)"
        suffix = 'naen[(@frame, counts[2])]x'
        expression, options = sdk_watch_expression(base + ', ' + suffix)
        self.assertEqual((expression, options.label, options.format), (base, suffix, 'x'))
        self.assertEqual(options.property_flags(), dict(array_bound='(@frame, counts[2])', omit_address=True,
                                                       enum_names_only=True))
        self.assertEqual(watch_expression(base + ', ' + suffix), (base + ', ' + suffix, None))
        self.assertEqual(sdk_watch_expression('ptr, nd4!!')[1].property_flags(),
                         dict(array_count=4, omit_dynamic_type=True, raw_array=2))
        self.assertEqual(sdk_watch_expression('message, s8b')[1].format, 's8')
        self.assertTrue(sdk_watch_expression('message, s8b')[1].bare_string)
        self.assertEqual(watch_expression('address, mb', sdk_text=True), ('address', 'm'))
        self.assertEqual(watch_expression('R"delim(a,b)delim"', sdk_text=True), ('R"delim(a,b)delim"', None))
        self.assertEqual(watch_expression('(left, right)', sdk_text=True), ('(left, right)', None))
        with self.assertRaisesRegex(ValueError, 'must contain an expression'):
            sdk_watch_expression('ptr, []')

    def test_saved_watch_composite_format_keeps_the_selected_bound_in_each_page(self):
        children = [dict(name=f'[{index}]', value=str(index)) for index in range(66)]
        output = StringIO()
        view = DumpView(None, output, (), None)
        row = dict(name='ptr', format='na[seed + 1]x', value='0x81000000',
                   available=True, child_count=len(children), children=[])
        pages = [dict(count=66, first=0, children=children[:64]),
                 dict(count=66, first=64, children=children[64:])]
        with patch.object(view, 'gdb_query', side_effect=pages) as query:
            view.show_property_value(row, sdk_text=True)
        self.assertEqual(query.call_args_list, [
            call('children', expression='ptr', first=0, count=64, sdk_text=True,
                 array_bound='seed + 1', omit_address=True),
            call('children', expression='ptr', first=64, count=2, sdk_text=True,
                 array_bound='seed + 1', omit_address=True),
        ])
        self.assertEqual(output.getvalue(), '0x81000000\n' + ''.join(f'  [{i}]: {i}\n' for i in range(66)))

    def test_saved_watch_bound_uses_the_stock_32_bit_limit(self):
        gdb = SimpleNamespace(TYPE_CODE_INT=2, TYPE_CODE_CHAR=3, TYPE_CODE_ENUM=4,
                              TYPE_CODE_BOOL=5, GdbError=RuntimeError)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        request = {'array_bound': 'count'}
        state = dict(request=request)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, state)

        class Integer(int):
            type = SimpleNamespace(strip_typedefs=lambda: SimpleNamespace(code=gdb.TYPE_CODE_INT))

        with patch.dict(state, parse_expression=Mock(side_effect=[Integer(0), Integer(65536), Integer(0x100000002)])):
            self.assertEqual([state['watch_count']() for _ in range(3)], [0, 50000, 2])

    def test_saved_watch_chooses_the_concrete_cpp_overload_by_signature(self):
        integer, extended, raw = object(), object(), object()
        values = {'function': raw, 'function(int)': integer, 'function(long, int)': extended}
        types = {'int': 'int', 'long': 'long', 'float': 'float'}

        def lookup(name):
            if name in values:
                return SimpleNamespace(is_function=True, value=lambda: values[name])
            return None

        def lookup_type(name):
            if name not in types:
                raise RuntimeError('Not a type')
            return SimpleNamespace(strip_typedefs=lambda: types[name])

        gdb = SimpleNamespace(lookup_global_symbol=lookup, lookup_type=lookup_type, error=RuntimeError,
                              GdbError=RuntimeError, parse_and_eval=Mock(return_value=raw))
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        state = dict(request={})
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, state)
        evaluate = state['evaluate_watch_expression']
        self.assertIs(evaluate('function(int)', True), integer)
        self.assertIs(evaluate('function(long,int)', True), extended)
        with self.assertRaisesRegex(RuntimeError, 'has the specified parameter types'):
            evaluate('function(float)', True)
        self.assertIsNone(state['sdk_function_signature']('function(variable)'))
        self.assertIs(evaluate('function(int)', False), raw)
        gdb.parse_and_eval.assert_called_once_with('function(int)')

    def test_saved_watch_keeps_the_overload_provider_order_across_property_pages(self):
        function_type = SimpleNamespace(code=2, strip_typedefs=lambda: function_type)
        elf = object()
        symbols = {}
        for address, signature in ((0x81001000, 'function(int)'), (0x81002000, 'function(long)')):
            value = SimpleNamespace(type=function_type, address=address)
            symbols[address] = SimpleNamespace(print_name=signature, symtab=SimpleNamespace(objfile=elf),
                                               value=lambda value=value: value)
        locations = [SimpleNamespace(pc=address) for address in (0x81002000, 0x81001000, 0x81002000)]
        gdb = SimpleNamespace(TYPE_CODE_FUNC=2, block_for_pc=lambda pc: SimpleNamespace(function=symbols[pc]),
                              decode_line=lambda name: (None, locations), error=RuntimeError, GdbError=RuntimeError)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        request = {'sdk_text': True, 'depth': 1}
        state = dict(request=request, max_property_children=1)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, state)
        state['sdk_function_declaration'] = lambda *args, **kwargs: ('function', 'void', None)
        select = state['sdk_overload_candidates']
        candidates = select('function', symbols[0x81001000].value())
        self.assertEqual([row[0] for row in candidates], ['function(long)', 'function(int)'])
        format_ = state['sdk_overload_property']
        preview = format_('function', candidates, 'value')
        self.assertEqual((preview['value'], preview['child_count']), ('{Overloaded function set}', 2))
        self.assertEqual(preview['type'], '')
        typed = format_('function', candidates, 'type')
        self.assertEqual((typed['value'], typed['type'], typed['child_count'], typed['children']),
                         ('{Overloaded function set}', '', 0, []))
        self.assertEqual(preview['children'][0]['value'], '0x81002000 {function(long)}')
        request.update(first=1, count=1)
        page = format_('function', candidates, 'children')
        self.assertEqual((page['first'], page['count']), (1, 2))
        self.assertEqual(page['children'][0]['value'], '0x81001000 {function(int)}')
        self.assertEqual(format_('function', candidates, 'child'), page['children'][0])
        self.assertFalse(select('function(int)', symbols[0x81001000].value()))
        self.assertFalse(select('::function', symbols[0x81001000].value()))
        gdb.selected_frame = lambda: SimpleNamespace(pc=lambda: 0x81001004)
        request['saved_overload_providers'] = [([(0x81001000, 0x81002100)], [0x81001000, 0x81002000])]
        same_elf = select('function', symbols[0x81001000].value())
        self.assertEqual([row[0] for row in same_elf], ['function(int)', 'function(long)'])
        self.assertEqual(select('::function', symbols[0x81001000].value()), same_elf)
        self.assertEqual(select('::function', symbols[0x81001000].value(), type_only=True), same_elf)
        self.assertEqual(select('function', symbols[0x81001000].value(), type_only=True), candidates)
        request.pop('saved_overload_providers')
        symbols[0x81002000].symtab.objfile = object()
        self.assertFalse(select('function', symbols[0x81001000].value()))
        cross_elf = select('function', symbols[0x81001000].value(), type_only=True)
        self.assertEqual(format_('function', cross_elf, 'type'), typed)
        symbols[0x81002000].print_name = 'function(int)'
        duplicate_signature = select('function', symbols[0x81001000].value(), type_only=True)
        self.assertEqual([value.address for _, value in duplicate_signature], [0x81002000, 0x81001000])
        self.assertEqual(format_('function', duplicate_signature, 'type'), typed)
        self.assertFalse(select('function', symbols[0x81001000].value()))
        pc = 0x81001004
        gdb.selected_frame = lambda: SimpleNamespace(pc=lambda: pc)
        providers = [([(0x81002000, 0x81002100)], [0x81002000]),
                     ([(0x81001000, 0x81001100)], [0x81001000])]
        request['saved_overload_providers'] = providers
        active_first = select('function', symbols[0x81001000].value())
        self.assertEqual([value.address for _, value in active_first], [0x81001000, 0x81002000])
        self.assertEqual(format_('function', active_first, 'child')['address'], 0x81002000)
        pc = 0x83001004
        registered_first = select('function', symbols[0x81001000].value())
        self.assertEqual([value.address for _, value in registered_first], [0x81002000, 0x81001000])
        self.assertEqual(select('::function', symbols[0x81001000].value()), registered_first)
        self.assertEqual(select('::function', symbols[0x81001000].value(), type_only=True), registered_first)
        # GNU's direct signature lookup sees the same symbol in either frame.
        # The SDK selects the first matching signature in the native vector.
        first_symbol = symbols[0x81001000]
        first_symbol.is_function = True
        gdb.lookup_global_symbol = lambda name: first_symbol if name in ('function(int)', '::function(int)') else None
        request['saved_signature_providers'] = providers
        signature = state['sdk_function_signature']
        self.assertEqual(signature('function(int)').address, 0x81002000)
        self.assertEqual(signature('::function(int)').address, 0x81002000)
        pc = 0x81001004
        self.assertEqual(signature('function(int)').address, 0x81001000)
        self.assertEqual(signature('::function(int)').address, 0x81001000)
        pc = 0x81002004
        self.assertEqual(signature('function(int)').address, 0x81002000)
        self.assertEqual(signature('::function(int)').address, 0x81002000)
        providers[0][1].append(0x81002004)
        self.assertFalse(select('function', symbols[0x81001000].value()))
        self.assertFalse(select('::function', symbols[0x81001000].value(), type_only=True))
        self.assertEqual(signature('function(int)').address, 0x81001000)
        self.assertEqual(signature('::function(int)').address, 0x81001000)
        self.assertEqual(select('function', symbols[0x81001000].value(), type_only=True), duplicate_signature)
        providers[0][1].pop()
        providers[0][0].append((0x81001000, 0x81001100))
        pc = 0x81001004
        self.assertFalse(select('function', symbols[0x81001000].value()))
        request['sdk_text'] = False
        self.assertFalse(select('function', symbols[0x81001000].value(), type_only=True))
        self.assertFalse(select('::function', symbols[0x81001000].value()))

    def test_sdk_overload_character_labels_keep_aliases_and_lookup_parameter_types(self):
        gdb = SimpleNamespace(TYPE_CODE_PTR=1, TYPE_CODE_INT=8, TYPE_CODE_REF=18, TYPE_CODE_TYPEDEF=23)

        class Type:
            def __init__(self, code, spelling, *, name=None, target=None, base=None, size=4):
                self.code, self.spelling, self.name = code, spelling, name
                self.inner, self.base, self.sizeof = target, base, size

            def __str__(self):
                return self.spelling

            def strip_typedefs(self):
                return self.base if self.code == gdb.TYPE_CODE_TYPEDEF else self

            def unqualified(self):
                return self.base or self

            def target(self):
                return self.inner

        signed = Type(gdb.TYPE_CODE_INT, 'signed char', name='signed char', size=1)
        qualified = Type(gdb.TYPE_CODE_INT, 'const volatile signed char', base=signed, size=1)
        pointer = Type(gdb.TYPE_CODE_PTR, 'const volatile signed char *', target=qualified)
        alias = Type(gdb.TYPE_CODE_TYPEDEF, 'ByteAlias', name='ByteAlias', base=signed, size=1)
        unsigned = Type(gdb.TYPE_CODE_INT, 'unsigned char', name='unsigned char', size=1)
        prototype = Type(2, 'signed char (signed char, const volatile signed char *, ByteAlias, unsigned char)',
                         target=signed)
        prototype.fields = lambda: [SimpleNamespace(type=t) for t in (signed, pointer, alias, unsigned)]
        request = {'sdk_text': True, 'depth': 1}
        state = dict(request=request, max_property_children=1)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, state)
        render = state['sdk_function_declaration']
        raw_params = 'signed char, const volatile signed char*, ByteAlias, unsigned char'
        typed_params = 'char, volatile const char*, ByteAlias, unsigned char'
        self.assertEqual(render(str(prototype), prototype, pointer=False),
                         (f'char ({typed_params})', raw_params, typed_params))
        function = SimpleNamespace(address=0x81001000, type=prototype)
        raw_label = 'function(signed char, signed char const volatile*, signed char, unsigned char)'
        row = state['sdk_overload_property']('function', [(raw_label, function)], 'value')['children'][0]
        self.assertEqual(row['value'], f'0x81001000 {{function({typed_params})}}')
        self.assertEqual(row['type'], f'char ({typed_params})')
        request['sdk_text'] = False
        self.assertEqual(render(str(prototype), prototype, pointer=False),
                         (f'signed char ({raw_params})', raw_params, None))

    def test_saved_watch_multi_cu_order_requires_exact_linked_providers(self):
        view = DumpView(None, StringIO(), (), None)
        app, peer = Path('/symbols/app.elf'), Path('/symbols/peer.elf')
        app_symbols = SimpleNamespace(ranges=[(0x81002000, 0x81002100, -0x2000)], fingerprint=17)
        peer_symbols = SimpleNamespace(ranges=[(0x81004000, 0x81004100, -0x4000)], fingerprint=18)
        app_note = dict(uid=1, fingerprint=17, segments=[dict(start=0x81002000, size=0x100, attributes=5)])
        peer_note = dict(uid=2, fingerprint=18, segments=[dict(start=0x81004000, size=0x100, attributes=5)])
        view.symbols = [(app, app_symbols), (peer, peer_symbols)]
        view.module_symbols = {1: app, 2: peer}
        view.info = dict(modules=[peer_note, app_note])
        view.gdb_overload_definitions = {app: {'fn': [(0x81000020,), (0x81000004,)]},
                                         peer: {'fn': [(0x81000010,)]}}
        ordered = ([(0x81002000, 0x81002100)], [0x81002020, 0x81002004])
        self.assertEqual(view.saved_overload_providers('fn'),
                         [([(0x81004000, 0x81004100)], [0x81004010]), ordered])
        peer_symbols.fingerprint = None
        self.assertFalse(view.saved_overload_providers('fn'))
        view.gdb_overload_definitions[app] = {'fn': [(0x81000020,)]}
        self.assertEqual(len(view.saved_overload_providers('fn')), 2)
        self.assertFalse(view.saved_overload_providers('fn', require_exact=True))
        view.gdb_overload_definitions[app] = {'fn': [(0x81000020,), (0x81000004,)]}
        view.info['modules'].remove(peer_note)
        self.assertEqual(view.saved_overload_providers('fn'), [ordered])
        view.gdb_overload_definitions[app] = {'fn': [(0x81000020, 0x81000004)]}
        self.assertFalse(view.saved_overload_providers('fn'))
        self.assertEqual(view.saved_overload_providers('fn', require_exact=True), [ordered])
        app_symbols.fingerprint = 19
        self.assertFalse(view.saved_overload_providers('fn'))
        self.assertFalse(view.saved_overload_providers('fn', require_exact=True))

    def test_saved_reload_appends_exact_new_symbols_and_rebuilds_replaced_paths(self):
        view = DumpView(None, StringIO(), (), None)
        paths = {uid: Path(f'/symbols/{uid}.elf') for uid in (1, 2, 3)}
        view.info = {'modules': [dict(uid=uid, fingerprint=uid,
                                      segments=[dict(start=uid * 0x1000, size=0x100, attributes=5)])
                                 for uid in paths]}

        def discovery(mapping):
            symbols = []
            for uid, path in mapping.items():
                start = uid * 0x1000
                symbols.append((path, SimpleNamespace(fingerprint=uid, ranges=[(start, start + 0x100, 0x1000 - start)])))
            return symbols, mapping, {}, {}

        view.symbols, view.module_symbols, _, _ = discovery({uid: paths[uid] for uid in (2, 3)})
        view.symbol_provider_order = [2, 3]
        view.gdb_overload_definitions[paths[2]] = {'fn': [(0x1010,)]}
        view.gdb_symbol_files[paths[2]] = Path('/scratch/old.elf')
        view.gdb_path = Path('/scratch/old.core')
        replacement = paths.copy()
        replacement[2] = Path('/new-symbols/2.elf')
        with patch.object(view, 'find_symbols', side_effect=[discovery(paths), discovery(paths), discovery(replacement)]):
            view.load_symbols()
            self.assertEqual(view.symbol_provider_order, [2, 3, 1])
            self.assertFalse(view.gdb_overload_definitions)
            self.assertFalse(view.gdb_symbol_files)
            self.assertIsNone(view.gdb_path)
            view.load_symbols()
            self.assertEqual(view.symbol_provider_order, [2, 3, 1])
            view.gdb_overload_definitions = {path: {'fn': [(0x1010,)]} for path in paths.values()}
            self.assertEqual([members for _, members in view.saved_overload_providers('fn')],
                             [[0x2010], [0x3010], [0x1010]])
            view.load_symbols()
            self.assertEqual(view.symbol_provider_order, [1, 2, 3])

    def test_saved_module_symbol_unload_is_exact_and_reloads_at_end(self):
        directory = Path('/symbols')
        view = DumpView(None, StringIO(), [directory], directory / 'main.elf')
        modules = [
            dict(uid=1, name='peer.suprx', fingerprint=11, segments=[dict(start=0x1000, size=0x100)]),
            dict(uid=2, name='peer.suprx', fingerprint=12, segments=[dict(start=0x2000, size=0x100)]),
            dict(uid=3, name='main.self', fingerprint=13, segments=[dict(start=0x3000, size=0x100)]),
        ]
        paths = {uid: directory / f'{uid}.elf' for uid in (1, 2, 3)}
        symbols = [(paths[module['uid']], SimpleNamespace(fingerprint=module['fingerprint'],
                                                        ranges=[(start, start + 0x100, 0)]))
                   for module in modules for start in (module['segments'][0]['start'],)]
        view.info = dict(modules=modules)
        view.symbols, view.module_symbols = symbols.copy(), paths.copy()
        view.symbol_provider_order = [1, 2, 3]
        view.symbol_search = {1: [paths[1]]}
        view.symbol_history = {1: [dict(path=str(paths[1]), result='loaded')]}
        view.error_table = {77: [('local', 'APP_ERROR')]}
        view.gdb_path = Path('/scratch/saved.arm')
        view.gdb_symbol_files[paths[1]] = Path('/scratch/exact.elf')
        with self.assertRaisesRegex(ValueError, 'Multiple modules'):
            view.execute('module', 'unload-symbols peer.suprx', directory)
        with self.assertRaisesRegex(ValueError, 'Expected module unload-symbols'):
            view.execute('module', 'unload-symbols id:1 id:2', directory)
        self.assertEqual(view.symbols, symbols)
        self.assertEqual(view.module_symbols, paths)
        self.assertEqual(view.gdb_path, Path('/scratch/saved.arm'))
        self.assertTrue(view.gdb_symbol_files)

        view.execute('module', 'unload-symbols id:1', directory)
        self.assertEqual(view.symbol_provider_order, [2, 3])
        self.assertEqual(view.symbols, symbols[1:])
        self.assertEqual(view.module_symbols, {2: paths[2], 3: paths[3]})
        self.assertIsNone(view.module_details(modules[0])['symbol_file'])
        self.assertEqual(view.symbol_history[1][-1], dict(path=str(paths[1]), result='unloaded'))
        self.assertEqual(view.symbol_search[1], [paths[1]])
        self.assertEqual(view.symbol_paths, [directory])
        self.assertEqual(view.error_table, {77: [('local', 'APP_ERROR')]})
        self.assertFalse(view.gdb_symbol_files)
        self.assertIsNone(view.gdb_path)
        with self.assertRaisesRegex(ValueError, 'No symbols are loaded'):
            view.execute('module', 'unload-symbols id:1', directory)
        self.assertEqual(view.symbol_provider_order, [2, 3])

        with patch.object(view, 'find_symbols', return_value=(symbols, paths, {}, {})):
            view.execute('coredump', 'load-symbols', directory)
        self.assertEqual(view.symbol_provider_order, [2, 3, 1])

    def test_sdk_child_path_keeps_one_typed_root_query_and_relative_indices(self):
        out = StringIO()
        view = DumpView(None, out, (), None)
        with patch.object(view, 'gdb_query', return_value={}) as query:
            view.property_children('child', '--sdk-text --path 18.0 "file" 1')
            view.property_children('children', '--sdk-text --radix 16 --path 24 "file" 119 3')
            view.property_children('child', '--sdk-text --path 18 "file, na" 0')
            view.property_children('children', '--sdk-text --path 18.0 "file, na" 1 2')
        self.assertEqual(query.call_args_list, [
            call('child', expression='file', first=1, sdk_text=True, property_path=(18, 0)),
            call('children', expression='file', first=119, count=3, sdk_text=True, radix=16,
                 property_path=(24,)),
            call('child', expression='file', first=0, sdk_text=True, property_path=(18,), omit_address=True),
            call('children', expression='file', first=1, count=2, sdk_text=True, property_path=(18, 0),
                 omit_address=True),
        ])
        with self.assertRaisesRegex(ValueError, 'paths require --sdk-text'):
            view.property_children('child', '--path 18 "file" 0')
        with self.assertRaisesRegex(ValueError, 'dot-separated'):
            view.property_children('child', '--sdk-text --path 18..0 "file" 0')
        with self.assertRaisesRegex(ValueError, 'type or stackTrace'):
            view.property_children('children', '--sdk-text --path 18 "file, t"')
        with patch.object(view, 'gdb_query', return_value=dict(count=0, first=0, children=[])) as query_su:
            view.property_children('children', '--sdk-text --path 18 "file, su"')
        query_su.assert_called_once_with('children', expression='file', first=0, count=64,
                                         sdk_text=True, property_path=(18,))

    def test_explicit_sdk_indirect_hex_reaches_indexed_and_paged_properties(self):
        out = StringIO()
        view = DumpView(None, out, [], None)
        row = dict(name='*', type='unsigned char*', available=True, value='0x00009000 "abc"')
        page = dict(count=1, first=0, children=[row])
        with patch.object(view, 'gdb_query', side_effect=[row, page]) as query:
            view.property_children('child', '--sdk-text "slot, x" 0')
            view.property_children('children', '--sdk-text --radix 16 "slot, x" 0 1')
        self.assertEqual(query.call_args_list, [
            call('child', expression='slot', first=0, sdk_text=True, indirect_hex=True),
            call('children', expression='slot', first=0, count=1, sdk_text=True, radix=16, indirect_hex=True),
        ])
        decoder = json.JSONDecoder()
        text = out.getvalue()
        child, end = decoder.raw_decode(text)
        self.assertEqual(child, row)
        self.assertEqual(json.loads(text[end:]), page)

    def test_sdk_implicit_wchar_keeps_units_and_pointer_children_in_saved_bytes(self):
        wchar = SimpleNamespace(name='wchar_t', sizeof=2, code=3)
        wchar.unqualified = lambda: wchar
        wchar.strip_typedefs = lambda: wchar
        pointer = SimpleNamespace(code=1, target=lambda: wchar)
        pointer.strip_typedefs = lambda: pointer

        class Pointer:
            type = pointer
            dereference = Mock()

            def __int__(self):
                return 0x8000

        value = Pointer()
        read = Mock()
        gdb = SimpleNamespace(TYPE_CODE_PTR=1, TYPE_CODE_ARRAY=2, TYPE_CODE_INT=3, TYPE_CODE_FLT=4,
                              selected_inferior=lambda: SimpleNamespace(read_memory=read))
        request = dict(sdk_text=True, saved_ranges=[(0x8000, 0x800a)])
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        render = query['sdk_wchar_presentation']
        read.return_value = 'A\U0001f642B\0'.encode('utf-16-le')
        self.assertEqual(render(value, 10)[1], '0x00008000 "A\U0001f642B"')
        read.assert_called_once_with(0x8000, 10)
        request['saved_ranges'] = [(0x8000, 0x8004)]
        read.reset_mock()
        read.return_value = b'A\0\x3d\xd8'
        self.assertEqual(render(value, 10)[1], '0x00008000 "A\ufffd...')
        read.assert_called_once_with(0x8000, 4)
        request['saved_ranges'] = [(0x8000, 0x8001)]
        read.reset_mock()
        self.assertEqual(render(value, 10)[1], '0x00008000')
        child = query['child_value'](value, [None], 0, 0)
        self.assertFalse(child['available'])
        read.assert_not_called()
        value.dereference.assert_not_called()

    def test_sdk_wide_watch_previews_adjacent_saved_units_and_keeps_typed_children(self):
        view = DumpView(None, StringIO(), [], None)
        row = dict(name='sample', type='_Wchart [2]', value=None, available=True, children=[], child_count=2,
                   string_address=0x8000, string_extent=4, first_index=0, character_type='_Wchart',
                   character_signed=False)
        view.core = Mock()
        view.core.memory_chunks.return_value = [(0x8000, memoryview(b'\x02\x44\x01\x00')),
                                                (0x8004, memoryview(b'\x01\x00\0\0'))]
        with patch.object(view, 'gdb_query', return_value=row) as query:
            rendered = view.value_property('sample, su', sdk_text=True)
        query.assert_called_once_with('watch-utf16', expression='sample', sdk_context=True)
        view.core.memory_chunks.assert_called_once_with(0x8000, 0x8190)
        self.assertEqual(rendered['type'], '_Wchart[2]')
        self.assertEqual(rendered['value'], '"\u4402\x01\x01"')
        self.assertEqual([child['value'] for child in rendered['children']], ["17410 L'\u4402'", "1 L'\x01'"])
        self.assertEqual(watch_expression('sample, su'), ('sample, su', None))

    def test_explicit_wide_watch_pads_only_the_preview_of_an_incomplete_unit(self):
        view = DumpView(None, StringIO(), (), None)
        view.core = Core.__new__(Core)

        def metadata(*args, **kwargs):
            return dict(name='sample', type='_Wchart [2]', value=None, available=True, children=[], child_count=2,
                        string_address=0x8000, string_extent=4, first_index=0, character_type='_Wchart',
                        character_signed=False)

        for data, value, available in ((b'A\0B', '"AB...', 1), (b'B', '"B...', 0), (b'A\0\0', '"A...', 1),
                                       (b'', '<Bad Ptr>', 0)):
            with self.subTest(data=data), patch.object(view, 'gdb_query', side_effect=metadata):
                view.core.segments = [Segment(0x8000, data, 6), Segment(0x8008, b'C\0\0\0', 6)]
                result = view.value_property('sample, su', sdk_text=True)
                page = view.watch_utf16_property('sample', 10, child_page=(available, 1))
                self.assertEqual((result['value'], result['child_count']), (value, 2))
                self.assertEqual(len(result['children']), available)
                self.assertFalse(page['children'][0]['available'])
                self.assertIsNone(page['children'][0]['value'])

    def test_counted_wide_watch_closes_quote_within_count_and_keeps_partial_children(self):
        view = DumpView(None, StringIO(), (), None)
        view.core = Core.__new__(Core)
        view.core.segments = [Segment(0x8000, b'A\0B', 6), Segment(0x8004, b'C\0\0\0', 6)]

        def metadata(*args, **kwargs):
            return dict(name='sample', type='_Wchart [2]', value=None, available=True, children=[], child_count=2,
                        string_address=0x8000, string_extent=4, first_index=0, character_type='_Wchart',
                        character_signed=False, string_units=2)

        with patch.object(view, 'gdb_query', side_effect=metadata), \
                patch.object(view.core, 'memory_chunks', wraps=view.core.memory_chunks) as read:
            root = view.value_property('sample, 2su', sdk_text=True)
            page = view.watch_utf16_property('sample', 10, child_page=(1, 1), array_count=2)
        self.assertEqual((root['value'], root['child_count']), ('"AB"', 2))
        self.assertEqual(len(root['children']), 1)
        self.assertFalse(page['children'][0]['available'])
        read.assert_called_once_with(0x8000, 0x8004)

    def test_explicit_wide_watch_scalar_preserves_signedness_and_stock_hex(self):
        view = DumpView(None, StringIO(), (), None)
        signed = dict(type='wchar_t', scalar=0x8106, character_signed=True,
                      available=True, children=[], child_count=0)
        hex_word = dict(type='unsigned short', scalar=0x4ad0, character_signed=False,
                        available=True, children=[], child_count=0)
        with patch.object(view, 'gdb_query', side_effect=[signed, hex_word]) as query:
            one = view.watch_utf16_property('signed', 10)
            two = view.watch_utf16_property('unsigned', 16)
        self.assertEqual(one, dict(type='wchar_t', available=True, value="-32506 L'\u8106'",
                                   children=[], child_count=0, format='su'))
        self.assertEqual(two['value'], "0x4ad0 L'\u4ad0'")
        self.assertEqual(query.call_args_list, [
            call('watch-utf16', expression='signed', sdk_context=True),
            call('watch-utf16', expression='unsigned', sdk_context=True),
        ])

    def test_sdk_boolean_watch_preserves_the_captured_byte_and_keeps_raw_mode(self):
        class BoolType:
            code, sizeof = 1, 1

            def strip_typedefs(self):
                return self

            def __str__(self):
                return 'bool'

        class BoolValue(int):
            type = BoolType()
            address = 0x8000
            is_optimized_out = False
            format_string = Mock(return_value='0x1')

        read = Mock()
        gdb = SimpleNamespace(TYPE_CODE_BOOL=1, TYPE_CODE_PTR=2, TYPE_CODE_ARRAY=3, TYPE_CODE_STRUCT=4,
                              TYPE_CODE_UNION=5, TYPE_CODE_ENUM=6, error=RuntimeError, MemoryError=MemoryError,
                              selected_inferior=lambda: SimpleNamespace(read_memory=read))
        request = dict(sdk_text=True, saved_ranges=[(0x8000, 0x8001)])
        query = dict(request=request, max_property_children=64)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        render = query['value_details']
        for radix in (10, 16):
            request['radix'] = radix
            for number, preview, unexpanded in ((0, 'false', 'false'), (1, 'true', 'true'),
                                                 (42, 'true (42)', '42'), (255, 'true (255)', '255')):
                with self.subTest(radix=radix, number=number):
                    read.reset_mock(return_value=True)
                    read.return_value = bytes([number])
                    value = BoolValue(bool(number))
                    row = render('ready', value, 0)
                    self.assertEqual((row['type'], row['value'], row['child_count']), ('bool', preview, 0))
                    self.assertEqual(render('ready', value, 0, no_auto_expand=True)['value'], unexpanded)
                    self.assertEqual(read.call_args_list, [call(0x8000, 1), call(0x8000, 1)])
        field = SimpleNamespace(name='ready', bitsize=0)
        record_type = SimpleNamespace(code=gdb.TYPE_CODE_STRUCT, fields=lambda: [field])
        record_type.strip_typedefs = lambda: record_type

        class RecordValue:
            type = record_type

            def __getitem__(self, field):
                return BoolValue(1)

        self.assertEqual(query['sdk_record_presentation'](RecordValue(), 16, 0)[1], '{ ready=true (255) }')
        read.reset_mock()
        read.side_effect = MemoryError
        self.assertEqual(render('ready', BoolValue(1), 0)['value'], 'true')
        read.assert_called_once_with(0x8000, 1)
        read.reset_mock()
        request['saved_ranges'] = []
        self.assertEqual(render('ready', BoolValue(1), 0)['value'], 'true')
        self.assertIsNone(query['sdk_boolean_presentation'](BoolValue(1), False, require_saved=True))
        value = BoolValue(0)
        value.address = None
        self.assertEqual(render('ready', value, 0)['value'], 'false')
        request.update(sdk_text=False, saved_ranges=[(0x8000, 0x8001)])
        self.assertEqual(render('ready', BoolValue(1), 0)['value'], '0x1')
        BoolValue.format_string.assert_called_once_with(raw=True, max_elements=16, format='x')
        read.assert_not_called()

    def test_sdk_watch_renders_debugger_owned_c_literals_without_saved_memory(self):
        class Type:
            def __init__(self, name, code, size):
                self.name, self.code, self.sizeof = name, code, size

            def __str__(self):
                return self.name

            def strip_typedefs(self):
                return self

            def unqualified(self):
                return self

        element = Type('char', 1, 1)
        shape = Type('char [8]', 2, 8)
        shape.target = lambda: element
        shape.range = lambda: (0, 7)
        value = SimpleNamespace(type=shape, address=None, is_optimized_out=False,
                                string=Mock(return_value='q"r\\s\nt\0'),
                                format_string=Mock(return_value=r'"q\"r\\s\nt"'))
        gdb = SimpleNamespace(TYPE_CODE_ARRAY=2, TYPE_CODE_PTR=3, TYPE_CODE_STRUCT=4,
                              TYPE_CODE_UNION=5, error=RuntimeError)
        request = dict(sdk_text=True)
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        details = query['value_details']
        expr = r'"q\"r\\s\nt"'
        self.assertEqual(details(expr, value, 1), dict(name=expr, type='char *', value='"q"r\\s\nt"',
                                                       address=None, available=True, children=[], child_count=0))
        value.string.assert_called_once_with(encoding='utf-8', errors='replace', length=8)
        value.format_string.assert_not_called()
        request['sdk_text'] = False
        self.assertEqual(details(expr, value, 0)['value'], value.format_string.return_value)
        value.format_string.assert_called_once_with(raw=True, max_elements=16)
        self.assertEqual(value.string.call_count, 1)
        gdb.parse_and_eval = Mock(return_value=value)
        for sdk_text, count in ((False, 8), (True, 0)):
            output = StringIO()
            request.update(mode='children', expression=expr, first=0, count=0, sdk_text=sdk_text)
            with patch.dict(sys.modules, gdb=gdb), redirect_stdout(output):
                exec(GDB_QUERY, dict(request=request, result_marker=RESULT))
            self.assertEqual(gdb_query_result(output.getvalue()), dict(count=count, first=0, children=[]))

    def test_sdk_watch_wide_literal_uses_gdb_code_units_and_narrows_active_hex_escapes(self):
        class DebuggerError(RuntimeError):
            pass

        class Type:
            def __init__(self, name, code, size):
                self.name, self.code, self.sizeof = name, code, size

            def strip_typedefs(self):
                return self

            def unqualified(self):
                return self

        class Literal(list):
            type = Type('wchar_t [5]', 2, 20)

        Literal.type.target = lambda: Type('wchar_t', 1, 4)
        Literal.type.range = lambda: (0, 4)
        missing = DebuggerError('No type named wchar_t.')
        evaluate = Mock()
        language = Mock(side_effect=lambda *_: nullcontext())
        gdb = SimpleNamespace(TYPE_CODE_ARRAY=2, error=DebuggerError, parse_and_eval=evaluate,
                              with_parameter=language)
        request = dict(mode='value', sdk_text=True)
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        expression = r'L"A\xD83D\xDE42\x0042"'
        value = Literal((65, 0xd83d, 0xde42, 66, 0))
        evaluate.side_effect = [missing, value]
        self.assertIs(query['parse_expression'](expression), value)
        self.assertEqual(query['sdk_string_literal'](value), ('wchar *', '"A🙂B"'))
        self.assertEqual(query['sdk_string_literal'](Literal((65, 0xd800, 66, 0))), ('wchar *', '"A�B"'))
        language.assert_called_once_with('language', 'c++')
        for mode in ('child', 'children'):
            request['mode'] = mode
            evaluate.side_effect = [missing, value]
            self.assertIs(query['parse_expression'](expression), value)
        request['mode'] = 'value'
        evaluate.reset_mock()
        expression = r'L"A\xD83D\xDE42B"'
        normalized = r'L"A\xD83D\xE42B"'
        value = Literal((65, 0xd83d, 0xe42b, 0))
        evaluate.side_effect = [missing, value]
        self.assertIs(query['parse_expression'](expression), value)
        self.assertEqual(evaluate.call_args_list, [call(normalized), call(normalized)])
        self.assertEqual(query['sdk_string_literal'](value), ('wchar *', '"A�\ue42b"'))
        evaluate.reset_mock()
        slashed = r'L"\\123"'
        value = Literal((92, 49, 50, 51, 0))
        evaluate.side_effect = [missing, value]
        self.assertIs(query['parse_expression'](slashed), value)
        self.assertEqual(evaluate.call_args_list, [call(slashed), call(r'L"\134123"')])
        self.assertEqual(query['sdk_string_literal'](value), ('wchar *', r'"\123"'))
        evaluate.side_effect = None
        for original, expected in (
            (r'L"\\xABCDE\x12345g\x10000000041"', r'L"\\xABCDE\x2345g\x0041"'),
            (r'L"\u2345\U0001f642\123"', r'L"\u2345\U0001f642\123"'),
            (r'"\xABCDE"', r'"\xABCDE"'),
            (r'L"\xABCDE" + 1', r'L"\xABCDE" + 1'),
        ):
            with self.subTest(original=original):
                evaluate.reset_mock()
                query['parse_expression'](original)
                evaluate.assert_called_once_with(expected)
        request['sdk_text'] = False
        evaluate.reset_mock()
        evaluate.side_effect = missing
        with self.assertRaises(DebuggerError):
            query['parse_expression'](expression)
        evaluate.assert_called_once_with(expression)

    def test_saved_property_child_commands_pass_sdk_format_and_radix_without_changing_defaults(self):
        view = DumpView(None, StringIO(), (), None)
        with patch.object(view, 'gdb_query', return_value={}) as evaluate:
            view.property_children('children', '--sdk-text --radix 16 "&bits" 4 3')
            view.property_children('child', '--sdk-text "&bits" 1')
            view.property_children('children', '"&bits" 0 1')
            view.property_children('children', '--radix 16 "&bits" 0 0')
            view.property_children('children', '--sdk-text "characters, na" 2 1')
            with self.assertRaisesRegex(ValueError, '--radix requires 10 or 16'):
                view.property_children('child', '--sdk-text --radix 8 "&bits" 1')
            with self.assertRaisesRegex(ValueError, '64 children per page'):
                view.property_children('children', '--sdk-text "&bits" 0 65')
        self.assertEqual(evaluate.call_args_list, [
            call('children', expression='&bits', first=4, count=3, sdk_text=True, radix=16),
            call('child', expression='&bits', first=1, sdk_text=True),
            call('children', expression='&bits', first=0, count=1),
            call('children', expression='&bits', first=0, count=0, radix=16),
            call('children', expression='characters', first=2, count=1, sdk_text=True, omit_address=True),
        ])

    def test_saved_watch_type_specifier_reports_the_type_without_rendering_the_value(self):
        class TypeOnlyValue:
            type = 'signed char'

            @property
            def is_optimized_out(self):
                raise AssertionError('The type query does not depend on value availability')

        gdb = SimpleNamespace(error=ValueError, parse_and_eval=Mock(return_value=TypeOnlyValue()))
        output = StringIO()
        view = DumpView(None, output, (), None)
        view.info = {}

        def evaluate(command, **_):
            result = StringIO()
            self.assertTrue(command.startswith('python exec('))
            with patch.dict(sys.modules, gdb=gdb), redirect_stdout(result):
                exec(command.removeprefix('python '), {})
            return result.getvalue()

        with patch.object(view, 'gdb', side_effect=evaluate):
            view.run('var info "letter, t"', Path('.'))
            self.assertEqual(json.loads(output.getvalue()),
                             dict(name='letter', type='char', value='char', format='t', address=None,
                                  available=True, children=[], child_count=0))
            start = output.tell()
            view.run('var "letter, t"', Path('.'))
            view.run('stack evaluate --sdk-text "letter, t"', Path('.'))
            self.assertEqual(output.getvalue()[start:], 'char\nchar\n')
        self.assertEqual(gdb.parse_and_eval.call_args_list, [call('letter')] * 3)
        self.assertEqual(watch_expression('(letter, t)'), ('(letter, t)', None))

    def test_sdk_watch_type_specifier_compacts_array_and_data_pointer_declarations(self):
        integer, pointer, array, function, structure, union = range(6)

        class Type:
            def __init__(self, name, code, target=None, parameters=(), tag=None):
                self.name, self.code, self.subtype = name, code, target
                self.parameters, self.tag = parameters, tag

            def __str__(self):
                return self.name

            def strip_typedefs(self):
                return self

            def target(self):
                return self.subtype

            def fields(self):
                return [SimpleNamespace(type=parameter) for parameter in self.parameters]

        gdb = SimpleNamespace(TYPE_CODE_PTR=pointer, TYPE_CODE_ARRAY=array, TYPE_CODE_FUNC=function,
                              TYPE_CODE_STRUCT=structure, TYPE_CODE_UNION=union)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        query = dict(request={})
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        render = query['sdk_watch_type_name']
        number = Type('const unsigned int', integer)
        line = Type('const unsigned int [3]', array, number)
        self.assertEqual(render(line), 'const unsigned int[3]')
        self.assertEqual(render(Type('const unsigned int [2][3]', array, line)), 'const unsigned int[2][3]')
        self.assertEqual(render(Type('const unsigned int (*)[3]', pointer, line)), 'const unsigned int(*)[3]')
        self.assertEqual(render(Type('const unsigned int *', pointer, number)), 'const unsigned int*')
        result = Type('int', integer)
        callback = Type('int (int)', function, result, (result,))
        self.assertEqual(render(Type('int (*)(int)', pointer, callback)), 'int (*)(int)')
        callback = Type('int ()', function, result)
        self.assertEqual(render(callback), 'int (void)')
        self.assertEqual(render(Type('int (*)()', pointer, callback)), 'int (*)(void)')

        record = Type('volatile struct Record', structure, tag='Record')
        slot = Type('union Slot', union, tag='Slot')
        matrix = Type('volatile struct Record [2]', array, record)
        for value, raw, sdk in (
            (record, 'volatile struct Record', 'volatile Record'),
            (Type('union Slot *', pointer, slot), 'union Slot*', 'Slot*'),
            (Type('volatile struct Record (*)[2]', pointer, matrix), 'volatile struct Record(*)[2]',
             'volatile Record(*)[2]'),
            (Type('struct {...}', structure), 'struct {...}', 'struct {...}'),
        ):
            with self.subTest(type=raw):
                query['request'].update(sdk_text=False, mode='type')
                self.assertEqual(render(value), raw)
                query['request']['sdk_text'] = True
                self.assertEqual(render(value), sdk)
                query['request']['mode'] = 'value'
                self.assertEqual(render(value), raw)
        text = Type('const char *', pointer, Type('const char', integer))
        callback = Type('int (const char *, ...)', function, result, (text,))
        self.assertEqual(render(Type('int (*)(const char *, ...)', pointer, callback)), 'int (*)(const char*, ...)')
        self.assertEqual(render(Type('handler_t', pointer, callback)), 'handler_t')
        self.assertEqual(render(Type('signed char', integer)), 'char')

    def test_sdk_wchar_cast_falls_back_only_for_missing_type_and_matching_result_shape(self):
        class DebuggerError(RuntimeError):
            pass

        short = SimpleNamespace(name='short', sizeof=2, code=1)
        short.strip_typedefs = short.unqualified = lambda: short
        pointer = SimpleNamespace(code=2, target=lambda: short)
        pointer.strip_typedefs = lambda: pointer
        result = SimpleNamespace(type=pointer)
        parse = Mock()
        missing = DebuggerError('No symbol "wchar_t" in current context.')
        gdb = SimpleNamespace(error=DebuggerError, TYPE_CODE_INT=1, TYPE_CODE_PTR=2, TYPE_CODE_ARRAY=3,
                              lookup_type=Mock(return_value=short), parse_and_eval=parse)
        request = dict(mode='value', sdk_text=True)
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        expression = '(wchar_t *)0x81064dd0'
        evaluate = query['parse_expression']
        parse.side_effect = [missing, result]
        self.assertIs(evaluate(expression), result)
        self.assertEqual(parse.call_args_list, [call(expression), call('(short *)0x81064dd0')])
        self.assertTrue(query['sdk_wchar_type'](short))
        self.assertEqual(query['sdk_wchar_spelling']('const short *'), 'const wchar_t *')
        request.pop('intrinsic_wchar_alias')
        parse.reset_mock()
        parse.side_effect = [missing, SimpleNamespace(type=short)]
        with self.assertRaisesRegex(DebuggerError, 'No symbol "wchar_t"'):
            evaluate(expression)
        self.assertNotIn('intrinsic_wchar_alias', request)
        parse.reset_mock()
        request['sdk_text'] = False
        parse.side_effect = missing
        with self.assertRaises(DebuggerError):
            evaluate(expression)
        parse.assert_called_once_with(expression)

    def test_sdk_watch_binds_the_saved_thread_uid_in_sdk_expression_queries(self):
        view = DumpView(None, StringIO(), (), None)
        view.info = {'threads': [{'uid': 0x400200f9}, {'uid': 0x4003007d}]}
        view.core = SimpleNamespace(unique_segments=lambda: [])
        view.thread = 1

        def reflect_request(command, **_):
            script = literal_eval(command.removeprefix('python exec(')[:-1])
            request = literal_eval(script.splitlines()[0].removeprefix('request = '))
            return RESULT + json.dumps({'data': request})

        with patch.object(view, 'gdb', side_effect=reflect_request):
            active = view.gdb_query('value', expression='($tid & 1)', sdk_text=True)
            explicit = view.gdb_query('value', expression='($tid & 1)', enum_format='x', thread=0)
            type_only = view.gdb_query('type', expression='$tid')
            raw = view.gdb_query('value', expression='$tid')
            unrelated = view.gdb_query('value', expression='$tidx', sdk_text=True)
        self.assertEqual(active['saved_thread_id'], 0x4003007d)
        self.assertEqual(explicit['saved_thread_id'], 0x400200f9)
        self.assertEqual(type_only['saved_thread_id'], 0x4003007d)
        self.assertNotIn('saved_thread_id', raw)
        self.assertNotIn('saved_thread_id', unrelated)

    def test_sdk_watch_binds_the_process_id_from_the_saved_note(self):
        view = DumpView(None, StringIO(), (), None)
        view.info = {'PROCESS_INFO': {'pid': 0x6238f}, 'threads': [{'uid': 10}, {'uid': 20}]}
        view.core = SimpleNamespace(unique_segments=lambda: [])
        view.thread = 1

        def reflect_request(command, **_):
            script = literal_eval(command.removeprefix('python exec(')[:-1])
            request = literal_eval(script.splitlines()[0].removeprefix('request = '))
            return RESULT + json.dumps({'data': request})

        with patch.object(view, 'gdb', side_effect=reflect_request):
            active = view.gdb_query('value', expression='($tpid & 1) + $tid', sdk_text=True)
            explicit = view.gdb_query('value', expression='$tpid', enum_format='x', thread=0)
            type_only = view.gdb_query('type', expression='$tpid')
            scalar = view.gdb_query('value', expression='$tpid', sdk_context=True, scalar='signed_integer')
            raw = view.gdb_query('value', expression='$tpid')
            unrelated = view.gdb_query('value', expression='$tpid_counter', sdk_text=True)
            alias = view.gdb_query('value', expression='(@tpid & 1) + @tid', sdk_text=True)
            raw_alias = view.gdb_query('value', expression='@tpid')
            view.info.pop('PROCESS_INFO')
            absent = view.gdb_query('value', expression='$tpid', sdk_text=True)
        self.assertEqual([r['saved_process_id'] for r in (active, explicit, type_only, scalar)], [0x6238f] * 4)
        self.assertNotIn('sdk_text', scalar)
        self.assertTrue(scalar['sdk_context'])
        self.assertEqual(active['saved_thread_id'], 20)
        self.assertEqual(alias['sdk_pseudo_expression'], active['expression'])
        self.assertEqual((alias['saved_process_id'], alias['saved_thread_id']), (0x6238f, 20))
        self.assertNotIn('sdk_pseudo_expression', raw_alias)
        for row in (raw, unrelated, raw_alias, absent):
            self.assertNotIn('saved_process_id', row)

    def test_sdk_watch_pseudo_aliases_respect_literals_and_gdb_operator(self):
        expression = r'''(@tid + $tpid) + "@frame\\"[0] + '@' /* @frame */ // @module_base_address'''
        expected = expression.replace('(@tid', '($tid')
        self.assertEqual(watch_pseudos(expression), ({'tid', 'tpid'}, expected))
        self.assertEqual(watch_pseudos('@tid_counter'), (set(), '@tid_counter'))

        class DebuggerError(RuntimeError):
            pass

        parse = Mock()
        query = dict(request=dict(sdk_text=True, sdk_pseudo_expression='$frame'))
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=SimpleNamespace(error=DebuggerError, parse_and_eval=parse)):
            exec(definitions, query)
        evaluate = query['parse_expression']
        value = Mock()
        parse.side_effect = (DebuggerError("A syntax error in expression, near `@frame'."), value)
        self.assertIs(evaluate('@frame'), value)
        self.assertEqual(parse.call_args_list, [call('@frame'), call('$frame')])
        parse.reset_mock()
        parse.side_effect = (DebuggerError('Unknown address space specifier: "frame"'), value)
        self.assertIs(evaluate('@frame'), value)
        self.assertEqual(parse.call_args_list, [call('@frame'), call('$frame')])

        parse.reset_mock(side_effect=True)
        parse.return_value = value
        self.assertIs(evaluate('result @frame'), value)
        parse.assert_called_once_with('result @frame')
        parse.reset_mock()
        parse.side_effect = DebuggerError("Left operand of '@' must be an object in memory.")
        with self.assertRaisesRegex(DebuggerError, 'Left operand'):
            evaluate('42 @frame')
        parse.assert_called_once_with('42 @frame')

    def test_sdk_watch_frame_uses_the_sdk_ordinal_for_the_selected_gdb_frame(self):
        view = DumpView(None, StringIO(), (), None)
        view.core = SimpleNamespace(unique_segments=lambda: [])
        view.frame = 1
        rows = [
            dict(index=0, sdk_index=0),
            dict(index=None, sdk_index=1, flags=1, annotation='Unwind warning'),
            dict(index=None, sdk_index=2, flags=0, frame_type='INLINE_FRAME'),
            dict(index=1, sdk_index=3),
        ]

        def reflect_request(command, **_):
            script = literal_eval(command.removeprefix('python exec(')[:-1])
            request = literal_eval(script.splitlines()[0].removeprefix('request = '))
            return RESULT + json.dumps({'data': request})

        with (patch.object(view, 'frame_rows', return_value=rows) as load,
              patch.object(view, 'gdb', side_effect=reflect_request)):
            current = view.gdb_query('value', expression='$frame + 2', sdk_text=True)
            first = view.gdb_query('type', expression='$frame', frame=0)
            raw = view.gdb_query('value', expression='$frame')
            unrelated = view.gdb_query('value', expression='$frame_name', sdk_text=True)
            unavailable = view.gdb_query('value', expression='$frame', sdk_text=True, frame=7)
        self.assertEqual(current['saved_frame_index'], 3)
        self.assertEqual(first['saved_frame_index'], 0)
        for row in (raw, unrelated, unavailable):
            self.assertNotIn('saved_frame_index', row)
        self.assertEqual(load.call_args_list, [call(thread=None)] * 3)

    def test_sdk_watch_module_base_uses_the_selected_modules_lowest_executable_segment(self):
        view = DumpView(None, StringIO(), (), None)
        view.core = SimpleNamespace(unique_segments=lambda: [])
        view.frame = 1
        data = dict(start=0x81010000, attributes=6)
        rows = [
            dict(index=0, sdk_index=0, module={'segments': [data]}),
            dict(index=1, sdk_index=2, module={'segments': [
                data, dict(start=0x81060000, attributes=5), dict(start=0x81040000, attributes=5),
            ]}),
            dict(index=2, sdk_index=3, module=None),
        ]

        def reflect_request(command, **_):
            script = literal_eval(command.removeprefix('python exec(')[:-1])
            request = literal_eval(script.splitlines()[0].removeprefix('request = '))
            return RESULT + json.dumps({'data': request})

        with (patch.object(view, 'frame_rows', return_value=rows) as load,
              patch.object(view, 'gdb', side_effect=reflect_request)):
            active = view.gdb_query('value', expression='(unsigned int)$module_base_address + $frame', sdk_text=True)
            missing_exec = view.gdb_query('type', expression='$module_base_address', frame=0)
            unmapped = view.gdb_query('value', expression='$module_base_address', sdk_text=True, frame=2)
            raw = view.gdb_query('value', expression='$module_base_address')
            unrelated = view.gdb_query('value', expression='$module_base_address_next', sdk_text=True)
        self.assertEqual((active['saved_frame_index'], active['saved_module_base']), (2, 0x81040000))
        self.assertEqual(missing_exec['saved_module_base'], 0)
        for row in (unmapped, raw, unrelated):
            self.assertNotIn('saved_module_base', row)
        self.assertEqual(load.call_args_list, [call(thread=None)] * 3)

    def test_sdk_watch_pc_arithmetic_uses_the_selected_arm_frame_state(self):
        class DebuggerError(RuntimeError):
            pass

        arithmetic = DebuggerError('Argument to arithmetic operation not a number or boolean.')
        read = Mock()
        frame = SimpleNamespace(pc=lambda: 0x810fa206, read_register=read)
        evaluate = Mock()
        gdb = SimpleNamespace(error=DebuggerError, parse_and_eval=evaluate, selected_frame=lambda: frame)
        request = dict(sdk_text=True)
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        parse = query['parse_expression']
        expression = '(enum SceIoMode)($pc & 3)'
        value = object()
        for cpsr, sdk_pc, presentation in ((0x30, '0x810fa207', 'sdk_text'),
                                           (0x10, '0x810fa206', 'sdk_context')):
            with self.subTest(cpsr=cpsr):
                request.clear()
                request[presentation] = True
                read.return_value = cpsr
                evaluate.reset_mock()
                evaluate.side_effect = [arithmetic, value]
                self.assertIs(parse(expression), value)
                self.assertEqual(evaluate.call_args_list,
                                 [call(expression), call(f'(enum SceIoMode)(((unsigned int){sdk_pc}) & 3)')])
        read.assert_has_calls([call('cpsr'), call('cpsr')])

        for other in ('foo$pc & 3', '$pc_next & 3', '$$pc & 3', '"$pc" & 3'):
            with self.subTest(expression=other):
                evaluate.reset_mock()
                evaluate.side_effect = arithmetic
                with self.assertRaises(DebuggerError):
                    parse(other)
                evaluate.assert_called_once_with(other)
        read.side_effect = DebuggerError('Register value unavailable')
        evaluate.reset_mock()
        with self.assertRaises(DebuggerError) as failure:
            parse(expression)
        self.assertIs(failure.exception, arithmetic)
        evaluate.assert_called_once_with(expression)

        request.clear()
        evaluate.reset_mock()
        with self.assertRaises(DebuggerError):
            parse(expression)
        evaluate.assert_called_once_with(expression)

    def test_sdk_watch_sizeof_preserves_computation_and_projects_only_the_complete_operator(self):
        result_type = SimpleNamespace(code=1, sizeof=4)
        result_type.strip_typedefs = lambda: result_type
        unsigned = object()
        value = SimpleNamespace(type=result_type, cast=Mock(return_value=unsigned))
        target = object()
        gdb = SimpleNamespace(TYPE_CODE_INT=1, error=RuntimeError, parse_and_eval=Mock(return_value=value),
                              lookup_type=Mock(return_value=target))
        request = dict(sdk_text=True)
        query = dict(request=request)
        source = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(source, query)
        parse = query['parse_expression']
        size = 'sizeof(*(unsigned int (*)[4])0x8105f48c)'
        indexed = 'sizeof (*(volatile int (*)[1])&result)[seed - 15]'
        for expression, expected in ((size, unsigned), ('sizeof(")")', unsigned),
                                     ('sizeof((int)1 /* ) */)', unsigned),
                                     ('sizeof result', unsigned), ('sizeof &result', unsigned),
                                     ('sizeof 1', unsigned), ('sizeof -1', unsigned), ("sizeof 's'", unsigned),
                                     ('sizeof result.member', unsigned), ('sizeof (bits).ordinary', unsigned),
                                     ('sizeof (&bits)->ordinary', unsigned), ('sizeof &bits.ordinary', unsigned),
                                     ('sizeof *(&result)', unsigned), (indexed, unsigned),
                                     ('sizeof result + 1', value), ('sizeof result.member + 1', value),
                                     ('sizeof *(&result) + 1', value), (indexed + ' + 1', value),
                                     ('sizeof invoke()', value), ('sizeof "watch"', value),
                                     (size + ' + 1', value),
                                     (size + ' - 24', value), ('(int)' + size, value),
                                     ('L"sizeof(1)"', value)):
            with self.subTest(expression=expression):
                gdb.parse_and_eval.reset_mock()
                value.cast.reset_mock()
                self.assertIs(parse(expression), expected)
                gdb.parse_and_eval.assert_called_once_with(expression)
                if expected is unsigned:
                    value.cast.assert_called_once_with(target)
                else:
                    value.cast.assert_not_called()
        gdb.lookup_type.assert_has_calls([call('unsigned int')] * 14)
        request['sdk_text'] = False
        value.cast.reset_mock()
        self.assertIs(parse(size), value)
        value.cast.assert_not_called()

    def test_sdk_watch_retries_an_unresolved_leading_enum_tag_cast(self):
        class DebuggerError(RuntimeError):
            pass

        missing = DebuggerError('No symbol "SceThreadStatus" in current context.')
        evaluate = Mock()
        request = dict(sdk_text=True)
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=SimpleNamespace(error=DebuggerError, parse_and_eval=evaluate)):
            exec(definitions, query)
        parse = query['parse_expression']
        expression = ' ( SceThreadStatus )($r4 + 1)'
        explicit = ' ( enum SceThreadStatus )($r4 + 1)'
        value = object()
        for options in (dict(sdk_text=True), dict(enum_format='x'), dict(mode='type')):
            request.clear()
            request.update(options)
            evaluate.reset_mock()
            evaluate.side_effect = [missing, value]
            self.assertIs(parse(expression), value)
            self.assertEqual(evaluate.call_args_list, [call(expression), call(explicit)])

        request.clear()
        evaluate.reset_mock()
        evaluate.side_effect = missing
        with self.assertRaises(DebuggerError) as failure:
            parse(expression)
        self.assertIs(failure.exception, missing)
        evaluate.assert_called_once_with(expression)

        request.update(sdk_text=True)
        evaluate.reset_mock()
        evaluate.side_effect = None
        evaluate.return_value = value
        self.assertIs(parse(expression), value)
        evaluate.assert_called_once_with(expression)

        for other, error in (('(SceThreadStatus)', missing),
                             ('(module!SceThreadStatus)8', missing),
                             (expression, DebuggerError('Cannot access memory at this address.')),
                             (expression, DebuggerError('No symbol "operand" in current context.'))):
            with self.subTest(expression=other, error=error):
                evaluate.reset_mock()
                evaluate.side_effect = error
                with self.assertRaises(DebuggerError) as failure:
                    parse(other)
                self.assertIs(failure.exception, error)
                evaluate.assert_called_once_with(other)

        evaluate.reset_mock()
        evaluate.side_effect = [missing, DebuggerError('No enum type named SceThreadStatus.')]
        with self.assertRaises(DebuggerError) as failure:
            parse(expression)
        self.assertIs(failure.exception, missing)
        self.assertEqual(evaluate.call_args_list, [call(expression), call(explicit)])

    def test_sdk_enum_watch_preserves_names_masks_and_32_bit_rendering(self):
        enum_code = object()
        fields = [SimpleNamespace(name=name, enumval=value) for name, value in
                  [('NoneSet', 0), ('Read', 1), ('ReadAlias', 1), ('Write', 2), ('ReadWrite', 3)]]

        class EnumType:
            code, sizeof, tag = enum_code, 2, 'Mode'

            def strip_typedefs(self):
                return self

            def fields(self):
                return fields

            def __str__(self):
                return 'enum Mode'

        class EnumValue:
            type = EnumType()

            def __init__(self, number):
                self.number = number

            def __int__(self):
                return self.number

        query = {}
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=SimpleNamespace(TYPE_CODE_ENUM=enum_code)):
            exec(definitions, query)
        render = query['sdk_enum_presentation']
        for number, radix, specifier, text in (
            (0, 10, None, 'NoneSet (0)'),
            (1, 10, None, 'Read (1)'),
            (3, 10, None, 'ReadWrite { Read | Write } (3)'),
            (5, 10, 'x', 'Read | 0x0004 (0x0005)'),
            (5, 10, 'lx', 'Read | 0x00000004 (0x00000005)'),
            (4, 16, None, ' (0x0004)'),
            (12, 10, None, '12'),
            (0x8000, 10, 'i', ' (-32768)'),
            (0x8000, 10, 'li', ' (32768)'),
        ):
            with self.subTest(number=number, radix=radix, specifier=specifier):
                self.assertEqual(render(EnumValue(number), radix, specifier), ('enum Mode', text))
        for number, radix, text in ((0, 10, 'NoneSet'), (1, 10, 'Read'),
                                    (3, 10, 'ReadWrite { Read | Write }'),
                                    (5, 16, 'Read | 0x0004'), (4, 10, ''), (12, 10, '12')):
            with self.subTest(number=number, radix=radix):
                self.assertEqual(render(EnumValue(number), radix, include_number=False), ('enum Mode', text))
        fields.pop(0)
        self.assertEqual(render(EnumValue(0), 10, include_number=False), ('enum Mode', '0'))

    def test_sdk_enum_names_suffix_uses_the_selected_enum_property(self):
        self.assertEqual(watch_expression('mode, en', sdk_text=True), ('mode', 'en'))
        self.assertEqual(watch_expression('mode, en'), ('mode, en', None))
        view = DumpView(None, StringIO(), (), None)
        row = dict(name='mode', type='enum Mode', value='Read', address=None,
                   available=True, children=[], child_count=0)
        with patch.object(view, 'gdb_query', return_value=row.copy()) as query:
            self.assertEqual(view.value_property('mode, en', sdk_text=True), dict(row, format='en'))
        query.assert_called_once_with('value', expression='mode', depth=1, radix=10, sdk_text=True,
                                      enum_names_only=True)

    def test_saved_watch_names_anonymous_record_from_its_matching_dwarf_provider(self):
        gdb = SimpleNamespace(TYPE_CODE_STRUCT=3, TYPE_CODE_UNION=4)
        fields = [SimpleNamespace(name='word', bitpos=0, bitsize=0),
                  SimpleNamespace(name='state', bitpos=32, bitsize=0)]
        objfile = SimpleNamespace(filename='/symbols/loaded.elf')
        record = SimpleNamespace(code=gdb.TYPE_CODE_STRUCT, sizeof=8, name=None, tag=None,
                                 objfile=objfile, fields=lambda: fields)
        key = ('struct', 8, (('word', 0), ('state', 32)))
        request = {'sdk_anonymous_records': {objfile.filename: {key: 'scope::Owner::__unnamed_type_2'}}}
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        state = dict(request=request)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, state)
        render = state['sdk_anonymous_record_name']
        self.assertEqual(render(record, 'struct {...}'), 'scope::Owner::__unnamed_type_2')
        self.assertEqual(render(record, 'RecordAlias'), 'RecordAlias')
        fields[1].bitpos = 16
        self.assertEqual(render(record, '{...}'), '{...}')
        fields[1].bitpos = 32
        objfile.filename = '/symbols/different.elf'
        self.assertEqual(render(record, '{...}'), '{...}')
        request['sdk_anonymous_records'][objfile.filename] = {key: '__unnamed_type_1'}
        self.assertEqual(render(record, '{...}'), '__unnamed_type_1')
        objfile.filename = '/symbols/loaded.elf'
        request['sdk_anonymous_records'][objfile.filename].clear()
        self.assertEqual(render(record, '{...}'), '{...}')
        request.clear()
        self.assertEqual(render(record, 'struct {...}'), 'struct {...}')

    def test_saved_anonymous_static_binding_checks_source_member_and_layout(self):
        objfile = SimpleNamespace(filename='/symbols/loaded.elf')
        fields = [SimpleNamespace(name='word', bitpos=0, bitsize=0)]
        record = SimpleNamespace(code=3, sizeof=4, name=None, tag=None,
                                 objfile=objfile, fields=lambda: fields)
        address = 0x81002000
        symbol = SimpleNamespace(print_name='scope::root', needs_frame=False, addr_class=2, is_variable=True,
                                 symtab=SimpleNamespace(filename='/source/b.cpp', objfile=objfile), line=17,
                                 value=lambda: SimpleNamespace(address=address, type=record))
        gdb = SimpleNamespace(TYPE_CODE_STRUCT=3, TYPE_CODE_UNION=4, SYMBOL_LOC_STATIC=2,
                              lookup_symbol=lambda name: (symbol, False), error=RuntimeError)
        layout = ('struct', 4, (('word', 0),))
        path = ('item',)
        label = 'scope::__unnamed_type_2::__unnamed_type_1'
        other_label = 'scope::__unnamed_type_1::__unnamed_type_1'
        candidates = {objfile.filename: (address, 4, 'b.cpp', 17,
                                         {path: (0, layout, label, ()),
                                          ('other',): (0, layout, other_label, ())})}
        request = {'sdk_anonymous_static_candidates': ('scope::root', path, candidates)}
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        state = dict(request=request)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, state)
        resolve = state['sdk_bind_anonymous_static']
        render = state['sdk_anonymous_record_name']
        self.assertEqual(resolve(), path)
        self.assertEqual(render(record, '{...}', path, address), label)
        self.assertEqual(render(record, '{...}', ('other',), address), other_label)
        self.assertEqual(render(record, '{...}', ('unknown',), address), '{...}')
        self.assertEqual(render(record, '{...}', path, address + 4), '{...}')
        fields[0].name = 'unrelated'
        self.assertEqual(render(record, '{...}', path, address), '{...}')
        symbol.line = 18
        self.assertIsNone(resolve())

    def test_saved_static_pointer_binding_uses_captured_referent_for_member_offsets(self):
        objfile = SimpleNamespace(filename='/symbols/loaded.elf')
        field = SimpleNamespace(name='word', bitpos=0, bitsize=0)
        record = SimpleNamespace(code=3, sizeof=4, name=None, tag=None, objfile=objfile,
                                 fields=lambda: [field])
        aggregate = SimpleNamespace(code=3, sizeof=16, objfile=objfile)
        pointer = SimpleNamespace(code=5, sizeof=4, objfile=objfile, target=lambda: aggregate)
        slot, referent = 0x81002000, 0x89003000
        symbol = SimpleNamespace(print_name='scope::pointer', needs_frame=False, addr_class=2,
                                 is_variable=True, line=9,
                                 symtab=SimpleNamespace(filename='/source/b.cpp', objfile=objfile),
                                 value=lambda: SimpleNamespace(address=slot, type=pointer))
        gdb = SimpleNamespace(TYPE_CODE_STRUCT=3, TYPE_CODE_UNION=4, TYPE_CODE_PTR=5,
                              SYMBOL_LOC_STATIC=2, lookup_symbol=lambda name: (symbol, False),
                              error=RuntimeError)
        path = ('->', 'item')
        layout = ('struct', 4, (('word', 0),))
        label = 'scope::__unnamed_type_2'
        paths = {path: (12, layout, label, ())}
        candidates = {objfile.filename: (slot, 4, 'b.cpp', 9, paths, referent, 16, 1)}
        request = {'sdk_anonymous_static_candidates': ('scope::pointer', path, candidates)}
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        state = dict(request=request)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, state)
        self.assertEqual(state['sdk_bind_anonymous_static'](), path)
        render = state['sdk_anonymous_record_name']
        self.assertEqual(render(record, '{...}', path, referent + 12), label)
        self.assertEqual(render(record, '{...}', path, slot + 12), '{...}')
        aggregate.sizeof = 24
        self.assertIsNone(state['sdk_bind_anonymous_static']())
        aggregate.sizeof = 16
        outer = SimpleNamespace(code=5, sizeof=4, objfile=objfile, target=lambda: pointer)
        symbol.value = lambda: SimpleNamespace(address=slot, type=outer)
        path = ('*->', 'item')
        paths = {path: (12, layout, label, ())}
        candidates[objfile.filename] = (slot, 4, 'b.cpp', 9, paths, referent, 16, 2)
        request['sdk_anonymous_static_candidates'] = ('scope::pointer', path, candidates)
        self.assertEqual(state['sdk_bind_anonymous_static'](), path)
        self.assertEqual(render(record, '{...}', path, referent + 12), label)
        pointer.objfile = SimpleNamespace(filename='/symbols/other.elf')
        self.assertIsNone(state['sdk_bind_anonymous_static']())

    def test_saved_static_pointer_query_requires_slot_and_complete_referent(self):
        elf = Path('/symbols/loaded.elf').resolve()
        slot, base = 0x81002000, 0x89003000
        leaf = ('struct', 4, (('word', 0),))
        fields = {('->', 'item'): (12, leaf, 'scope::__unnamed_type_2', ())}
        indirect = {('*->', 'item'): (12, leaf, 'scope::__unnamed_type_2', ())}
        view = DumpView(None, StringIO(), (), None)
        view.symbols = [(elf, SimpleNamespace(fingerprint=9, ranges=[(slot, slot + 0x1000, 0)]))]
        view.module_symbols = {1: elf}
        view.info = dict(modules=[dict(uid=1, fingerprint=9, segments=[dict(start=slot, size=0x1000)])])
        view.gdb_symbol_path = lambda path, ordinal: path
        view.gdb_anonymous_records[elf] = ({}, {
            'scope::pointer': (slot, 4, 'b.cpp', 9, fields, 16, 1),
            'scope::deep': (slot + 4, 4, 'b.cpp', 10, indirect, 16, 2),
        })
        view.core = object.__new__(Core)
        captured_pointer = struct.pack('<I', base)
        view.core.segments = [Segment(slot, captured_pointer, 6),
                              Segment(slot + 4, struct.pack('<I', slot), 6),
                              Segment(base, bytes(8), 6), Segment(base + 8, bytes(8), 6)]
        view.gdb = Mock(side_effect=lambda command, **_: command)
        with (patch('psp2coreview.gdb_query_command', side_effect=lambda mode, **params: params),
              patch('psp2coreview.gdb_query_result', side_effect=lambda params: params)):
            checked = view.gdb_query('type', expression='scope::pointer->item', sdk_text=True)
            symbol, path, candidates = checked['sdk_anonymous_static_candidates']
            self.assertEqual((symbol, path), ('scope::pointer', ('->', 'item')))
            self.assertEqual(candidates[str(elf)], (slot, 4, 'b.cpp', 9, fields, base, 16, 1))
            view.core.segments[-1] = Segment(base + 9, bytes(7), 6)
            self.assertNotIn('sdk_anonymous_static_candidates',
                             view.gdb_query('type', expression='scope::pointer->item', sdk_text=True))
            view.core.segments[-1] = Segment(base + 8, bytes(8), 6)
            view.core.segments[0] = Segment(slot, captured_pointer[:2], 6)
            self.assertNotIn('sdk_anonymous_static_candidates',
                             view.gdb_query('type', expression='scope::pointer->item', sdk_text=True))
            self.assertNotIn('sdk_anonymous_static_candidates',
                             view.gdb_query('type', expression='(*scope::deep)->item', sdk_text=True))
            view.core.segments[0] = Segment(slot, captured_pointer, 6)
            checked = view.gdb_query('type', expression='(*scope::deep)->item', sdk_text=True)
            symbol, path, candidates = checked['sdk_anonymous_static_candidates']
            self.assertEqual((symbol, path), ('scope::deep', ('*->', 'item')))
            self.assertEqual(candidates[str(elf)], (slot + 4, 4, 'b.cpp', 10, indirect, base, 16, 2))
            self.assertNotIn('sdk_anonymous_static_candidates',
                             view.gdb_query('type', expression='scope::deep->item', sdk_text=True))
        self.assertEqual(view.gdb.call_count, 6)

    def test_saved_static_array_labels_require_matching_indices_bounds_and_address(self):
        self.assertEqual(saved_static_expression_path('scope::values[1].rows[2].value'),
                         ('scope::values', (1, 'rows', 2, 'value')))
        self.assertEqual(saved_static_expression_path('scope::values[0][1]'), ('scope::values', (0, 1)))
        self.assertEqual(saved_static_expression_path('scope::values[ 0 + 1 ].rows[1+0+1]'),
                         ('scope::values', (1, 'rows', 2)))
        self.assertEqual(saved_static_expression_path('values[2147483646+1]'),
                         ('values', (0x7fffffff,)))
        self.assertEqual(saved_static_expression_path('scope::values[(2 - 1)].rows[0-1+2]'),
                         ('scope::values', (1, 'rows', 1)))
        self.assertEqual(saved_static_expression_path('values[0-2147483647-1+2147483647+2]'),
                         ('values', (1,)))
        self.assertEqual(saved_static_expression_path('values[1 + 2*3 - 6].rows[((1 + (3-2)*2)-2)]'),
                         ('values', (1, 'rows', 1)))
        self.assertEqual(saved_static_expression_path('values[0*2147483647*2147483647+1]'),
                         ('values', (1,)))
        self.assertEqual(saved_static_expression_path('values[3/-2 + 2].rows[(-3%2)+2]'),
                         ('values', (1, 'rows', 1)))
        self.assertEqual(saved_static_expression_path('values[3%-2].rows[-(-1)]'),
                         ('values', (1, 'rows', 1)))
        self.assertEqual(saved_static_expression_path('values[1 + +0].rows[1 - -0]'),
                         ('values', (1, 'rows', 1)))
        self.assertEqual(saved_static_expression_path('values[(~(-2) | 3 ^ 3) & ((1<<1)-1)].rows[(-4>>1)+3]'),
                         ('values', (1, 'rows', 1)))
        self.assertEqual(saved_static_expression_path('values[1 | 5 & 1<<1].rows[(-3 & 3)]'),
                         ('values', (1, 'rows', 1)))
        self.assertEqual(saved_static_expression_path('scope::pointer -> rows[1].value'),
                         ('scope::pointer', ('->', 'rows', 1, 'value')))
        self.assertEqual(saved_static_expression_path('( * scope::deep ) -> rows[1].value'),
                         ('scope::deep', ('*->', 'rows', 1, 'value')))
        self.assertEqual(saved_static_expression_path('values[01]'), ('values', (1,)))
        self.assertEqual(saved_static_expression_path('values[((00))]'), ('values', (0,)))
        self.assertEqual(saved_static_expression_path('values[0x10]'), ('values', (16,)))
        self.assertEqual(saved_static_expression_path("values['b' - 'a']"), ('values', (1,)))
        self.assertEqual(saved_static_expression_path('pointer->inner->field'),
                         ('pointer', ('->', 'inner', '->', 'field')))
        self.assertEqual(saved_static_expression_path('pointer[0]->field'),
                         ('pointer', (0, '->', 'field')))
        for expression in ('values[-1]', 'values[08]', 'values[i]', 'values[1+i]', 'values[1++1]',
                           'values[--1]', 'values[1--1]', 'values[0-1]',
                           'values[1**1]', 'values[1//1]', 'values[1<2]', 'values[1&&1]', 'values[(1+0]',
                           'values[1+(1<<32)]', 'values[1+(1<<31)+(1<<31)]', 'values[1+(1>>-1)]',
                           'values[1+(8>>32)]', 'values[1+((-1)<<1)+2]',
                           'values[1/-0]', 'values[1%(2-2)]', 'values[(0-2147483647-1)/-1]',
                           'values[((0-2147483647-1)%-1)+1]', 'values[-(0-2147483647-1)]',
                           'values[2147483647+1-2147483647]', 'values[2147483647*2+3]',
                           'values[0*(2147483647*2147483647)+1]', 'values[2147483648-2147483647]',
                           '*(&values[0])', '(**deep).field', '(*deep[0])->field'):
            self.assertIsNone(saved_static_expression_path(expression))

        objfile = SimpleNamespace(filename='/symbols/array.elf')
        field = SimpleNamespace(name='word', bitpos=0, bitsize=0)
        record = SimpleNamespace(code=3, sizeof=8, name=None, tag=None,
                                 objfile=objfile, fields=lambda: [field])
        gdb = SimpleNamespace(TYPE_CODE_STRUCT=3, TYPE_CODE_UNION=4)
        layout = ('struct', 8, (('word', 0),))
        label = 'scope::__unnamed_type_2'
        base = 0x81003000
        path = (None, None)
        bindings = {path: (0, layout, label, ((2, 24), (3, 8)))}
        state = dict(request={'sdk_bound_anonymous_static': (objfile.filename, base, bindings)})
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, state)
        render = state['sdk_anonymous_record_name']
        self.assertEqual(render(record, '{...}', (1, 2), base + 40), label)
        self.assertEqual(render(record, '{...}', (1, 2), base + 32), '{...}')
        self.assertEqual(render(record, '{...}', (0, 5), base + 40), '{...}')
        self.assertEqual(render(record, '{...}', (2, 0), base + 48), '{...}')

    def test_saved_static_array_type_name_checks_remaining_dimensions_and_element(self):
        objfile = SimpleNamespace(filename='/symbols/array.elf')
        field = SimpleNamespace(name='word', bitpos=0, bitsize=0)
        record = SimpleNamespace(code=3, sizeof=8, name=None, tag=None,
                                 objfile=objfile, fields=lambda: [field])
        row = SimpleNamespace(code=5, sizeof=24, objfile=objfile, range=lambda: (0, 2),
                              target=lambda: record)
        matrix = SimpleNamespace(code=5, sizeof=48, objfile=objfile, range=lambda: (0, 1),
                                 target=lambda: row)
        gdb = SimpleNamespace(TYPE_CODE_STRUCT=3, TYPE_CODE_UNION=4, TYPE_CODE_ARRAY=5,
                              error=RuntimeError)
        layout = ('struct', 8, (('word', 0),))
        label = 'scope::__unnamed_type_2'
        base = 0x81003000
        bindings = {(None, 'matrix', None, None): (8, layout, label, ((2, 64), (2, 24), (3, 8)))}
        state = dict(request={'sdk_bound_anonymous_static': (objfile.filename, base, bindings)})
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, state)
        render = state['sdk_static_watch_type_name']
        self.assertEqual(render(matrix, 'struct {...}[2][3]', (1, 'matrix'), base + 72),
                         label + '[2][3]')
        raw = 'struct {...}[3]'
        self.assertEqual(render(row, raw, (1, 'matrix', 1), base + 96), label + '[3]')
        self.assertEqual(render(row, raw, (1, 'matrix', 0), base + 96), raw)
        self.assertEqual(render(row, raw, (2, 'matrix', 1), base + 160), raw)
        self.assertEqual(render(row, raw, (1, 'unknown', 1), base + 96), raw)
        row.range = lambda: (1, 3)
        self.assertEqual(render(row, raw, (1, 'matrix', 1), base + 96), raw)
        row.range = lambda: (0, 3)
        row.sizeof = 32
        self.assertEqual(render(row, raw, (1, 'matrix', 1), base + 96), raw)
        row.range = lambda: (0, 2)
        row.sizeof = 24
        field.bitpos = 32
        self.assertEqual(render(row, raw, (1, 'matrix', 1), base + 96), raw)
        field.bitpos = 0
        record.objfile = SimpleNamespace(filename='/symbols/other.elf')
        self.assertEqual(render(row, raw, (1, 'matrix', 1), base + 96), raw)

    def test_saved_static_wrapped_array_type_uses_declared_and_indexed_text(self):
        objfile = SimpleNamespace(filename='/symbols/array.elf')
        field = SimpleNamespace(name='word', bitpos=0, bitsize=0)
        record = SimpleNamespace(code=3, sizeof=8, name=None, tag=None,
                                 objfile=objfile, fields=lambda: [field])
        record.unqualified = lambda: record
        array = SimpleNamespace(code=5, sizeof=24, objfile=objfile, range=lambda: (0, 2),
                                target=lambda: record)
        typedef = SimpleNamespace(code=6, sizeof=24, objfile=objfile, strip_typedefs=lambda: array)
        base = 0x81003000
        symbol = SimpleNamespace(print_name='scope::array', needs_frame=False, addr_class=2,
                                 is_variable=True, line=17,
                                 symtab=SimpleNamespace(filename='/source/types.cpp', objfile=objfile),
                                 value=lambda: SimpleNamespace(address=base, type=typedef))
        gdb = SimpleNamespace(TYPE_CODE_STRUCT=3, TYPE_CODE_UNION=4, TYPE_CODE_ARRAY=5,
                              TYPE_CODE_TYPEDEF=6, SYMBOL_LOC_STATIC=2, error=RuntimeError,
                              lookup_symbol=lambda name: (symbol, False))
        layout = ('struct', 8, (('word', 0),))
        label = 'scope::__unnamed_type_2'
        bindings = {(None,): (0, layout, label, ((3, 8),), (1, True, False, False))}
        candidates = {objfile.filename: (base, 24, 'types.cpp', 17, bindings)}
        state = dict(request={'sdk_anonymous_static_candidates': ('scope::array', (), candidates)})
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, state)
        self.assertEqual(state['sdk_bind_anonymous_static'](), ())
        render = state['sdk_static_watch_type_name']
        self.assertEqual(render(typedef, 'scope::Alias', (), base), 'scope::Alias')
        self.assertEqual(render(record, 'struct {...}', (1,), base + 8), label)
        self.assertEqual(render(record, 'struct {...}', (3,), base + 24), 'struct {...}')
        self.assertEqual(state['sdk_anonymous_record_name'](record, '{...}', (1,), base + 8), '{...}')
        bindings[(None,)] = (0, layout, label, ((3, 8),), (1, False, True, True))
        self.assertEqual(render(array, 'const struct {...}[3]', (), base), 'const const ' + label + '[3]')
        self.assertEqual(render(record, 'const struct {...}', (1,), base + 8), 'const ' + label)
        bindings[None, 'member', None] = (16, layout, label, ((2, 64), (3, 8)), (1, True, False, False))
        self.assertEqual(render(typedef, 'scope::Alias', (1, 'member'), base + 80), 'scope::Alias')
        self.assertEqual(render(record, 'struct {...}', (1, 'member', 1), base + 88), label)
        bindings[None, 'member', None] = (16, layout, label, ((2, 64), (3, 8)), (1, False, True, True))
        self.assertEqual(render(array, 'const struct {...}[3]', (1, 'member'), base + 80),
                         'const const ' + label + '[3]')
        self.assertEqual(render(record, 'const struct {...}', (1, 'member', 1), base + 88), 'const ' + label)
        self.assertEqual(render(array, 'const struct {...}[3]', (1, 'member'), base + 16),
                         'const struct {...}[3]')

    @unittest.skipUnless(find_spec('elftools'), 'DWARF parsing requires pyelftools')
    def test_saved_wrapped_array_static_paths_follow_bounded_by_value_members(self):
        try:
            from elftools.dwarf.structs import DWARFStructs
        except ImportError:
            self.skipTest('pyelftools is required for DWARF 5 struct test')

        structs = DWARFStructs(little_endian=True, dwarf_format=32, address_size=4, dwarf_version=4)
        unit = SimpleNamespace(header=SimpleNamespace(version=4), cu_offset=0, structs=structs)

        def die(offset, tag, children=(), target=None, **attrs):
            return SimpleNamespace(
                offset=offset, tag='DW_TAG_' + tag, cu=unit,
                attributes={f'DW_AT_{key}': SimpleNamespace(value=value, form='DW_FORM_data4')
                            for key, value in attrs.items()},
                iter_children=lambda: iter(children), get_DIE_from_attribute=lambda name: target,
            )

        top = die(1, 'compile_unit', language=4)
        unit.get_top_DIE = lambda: top
        first = die(2, 'structure_type', byte_size=4)
        second = die(3, 'structure_type', byte_size=4)
        inner_array = die(5, 'array_type', (die(4, 'subrange_type', upper_bound=2),), second)
        inner_alias = die(6, 'typedef', target=inner_array, name=b'MemberAlias')
        fields = (
            die(7, 'member', target=first, name=b'plain', data_member_location=0, type=2),
            die(8, 'member', target=inner_alias, name=b'rows', data_member_location=4, type=6),
            die(9, 'member', target=inner_alias, name=b'outside', data_member_location=8, type=6),
        )
        parent = die(10, 'structure_type', fields, byte_size=16)
        ancestor_array = die(12, 'array_type', (die(11, 'subrange_type', upper_bound=1),), parent)
        ancestor_alias = die(13, 'typedef', target=ancestor_array, name=b'OuterAlias')
        root = die(14, 'variable', target=ancestor_alias, name=b'items', decl_line=7, decl_file=1)
        root.get_parent = lambda: top
        root.attributes['DW_AT_location'] = SimpleNamespace(form='DW_FORM_exprloc', value=b'\x03\x00\x30\x00\x81')
        owner = die(15, 'class_type', name=b'Box')
        owner.get_parent = lambda: top
        declaration = die(16, 'member', target=ancestor_alias, name=b'records', declaration=1,
                          decl_file=1, decl_line=13)
        declaration.get_parent = lambda: owner
        definition = die(17, 'variable', target=declaration, specification=16, decl_line=24)
        definition.attributes['DW_AT_location'] = SimpleNamespace(form='DW_FORM_exprloc',
                                                                  value=b'\x03\x20\x30\x00\x81')
        invalid = die(18, 'member', target=ancestor_alias, name=b'object_field', declaration=1,
                      decl_file=1, decl_line=15, data_member_location=4)
        invalid.get_parent = lambda: owner
        conflicting = die(19, 'variable', target=invalid, specification=18)
        conflicting.attributes['DW_AT_location'] = definition.attributes['DW_AT_location']
        const_array = die(20, 'const_type', target=ancestor_array)
        const_decl = die(21, 'member', target=const_array, name=b'const_records', declaration=1,
                         decl_file=1, decl_line=16)
        const_decl.get_parent = lambda: owner
        const_def = die(22, 'variable', specification=21, type=12, decl_line=26)
        const_def.get_DIE_from_attribute = {'DW_AT_specification': const_decl,
                                           'DW_AT_type': ancestor_array}.__getitem__
        const_def.attributes['DW_AT_location'] = SimpleNamespace(form='DW_FORM_exprloc',
                                                                 value=b'\x03\x40\x30\x00\x81')
        unrelated_decl = die(23, 'member', target=const_array, name=b'wrong_type', declaration=1,
                             decl_file=1, decl_line=18)
        unrelated_decl.get_parent = lambda: owner
        unrelated_def = die(24, 'variable', specification=23, type=5)
        unrelated_def.get_DIE_from_attribute = {'DW_AT_specification': unrelated_decl,
                                                'DW_AT_type': inner_array}.__getitem__
        unrelated_def.attributes['DW_AT_location'] = const_def.attributes['DW_AT_location']
        const_parent = die(25, 'const_type', target=parent)
        pointer_type = die(26, 'pointer_type', target=const_parent, byte_size=4)
        pointer = die(27, 'variable', target=pointer_type, name=b'pointer', decl_line=31, decl_file=1)
        pointer.get_parent = lambda: top
        pointer.attributes['DW_AT_location'] = SimpleNamespace(form='DW_FORM_exprloc',
                                                               value=b'\x03\x60\x30\x00\x81')
        outer_type = die(28, 'pointer_type', target=pointer_type, byte_size=4)
        outer = die(29, 'variable', target=outer_type, name=b'deep', decl_line=34, decl_file=1)
        outer.get_parent = lambda: top
        outer.attributes['DW_AT_location'] = SimpleNamespace(form='DW_FORM_exprloc',
                                                             value=b'\x03\x64\x30\x00\x81')
        unit.iter_DIEs = lambda: iter((root, definition, conflicting, const_def, unrelated_def, pointer, outer))
        debug = SimpleNamespace(iter_CUs=lambda: (unit,), line_program_for_CU=lambda cu: object())
        layout = ('struct', 4, (('word', 0),))
        labels = {2: (layout, '__unnamed_type_1'), 3: (layout, '__unnamed_type_2')}
        with patch('coreview_gdb.dwarf_source_path', return_value='/source/types.cpp'):
            bindings = dwarf_anonymous_static_bindings(debug, labels)
        address, size, source, line, paths = bindings['items']
        self.assertEqual((address, size, source, line), (0x81003000, 32, 'types.cpp', 7))
        self.assertEqual(paths, {
            (None, 'plain'): (0, layout, '__unnamed_type_1', ((2, 16),)),
            (None, 'rows', None): (4, layout, '__unnamed_type_2', ((2, 16), (3, 4)), (1, True, False, False)),
        })
        self.assertEqual(bindings['Box::records'], (0x81003020, 32, 'types.cpp', 24, paths))
        self.assertEqual(bindings['Box::const_records'], (0x81003040, 32, 'types.cpp', 26, paths))
        self.assertNotIn('Box::object_field', bindings)
        self.assertNotIn('Box::wrong_type', bindings)
        self.assertEqual(bindings['pointer'], (0x81003060, 4, 'types.cpp', 31, {
            ('->', 'plain'): (0, layout, '__unnamed_type_1', ()),
            ('->', 'rows', None): (4, layout, '__unnamed_type_2', ((3, 4),), (1, True, False, False)),
        }, 16, 1))
        self.assertEqual(bindings['deep'], (0x81003064, 4, 'types.cpp', 34, {
            ('*->', 'plain'): (0, layout, '__unnamed_type_1', ()),
            ('*->', 'rows', None): (4, layout, '__unnamed_type_2', ((3, 4),), (1, True, False, False)),
        }, 16, 2))

    def test_saved_anonymous_record_scope_requires_known_cpp_owners(self):
        unit = SimpleNamespace(tag='DW_TAG_compile_unit')
        namespace = SimpleNamespace(tag='DW_TAG_namespace', get_parent=lambda: unit,
                                    attributes={'DW_AT_name': SimpleNamespace(value=b'fixture')})
        owner = SimpleNamespace(tag='DW_TAG_class_type', get_parent=lambda: namespace,
                                attributes={'DW_AT_name': SimpleNamespace(value=b'Holder')})
        self.assertEqual(dwarf_anonymous_scope(owner, True), ('fixture', 'Holder'))
        self.assertIsNone(dwarf_anonymous_scope(owner, False))
        namespace.attributes['DW_AT_extension'] = object()
        self.assertIsNone(dwarf_anonymous_scope(owner, True))
        namespace.attributes.pop('DW_AT_extension')
        owner.attributes.clear()
        self.assertIsNone(dwarf_anonymous_scope(owner, True))
        owner.tag, owner.offset = 'DW_TAG_structure_type', 0x40
        allocated = {0x40: ('fixture', '__unnamed_type_2')}
        self.assertEqual(dwarf_anonymous_scope(owner, True, allocated), allocated[0x40])
        child = SimpleNamespace(tag='DW_TAG_class_type', get_parent=lambda: owner,
                                attributes={'DW_AT_name': SimpleNamespace(value=b'Nested')})
        self.assertEqual(dwarf_anonymous_scope(child, True, allocated),
                         ('fixture', '__unnamed_type_2', 'Nested'))

    def test_sdk_record_preview_checks_bitfield_word_bounds_before_access(self):
        integer = SimpleNamespace(code=1, sizeof=4)
        integer.strip_typedefs = lambda: integer
        field = SimpleNamespace(name='debt', bitpos=3, bitsize=6, type=integer)
        record = SimpleNamespace(code=2, sizeof=4, fields=lambda: [field])
        read_field = Mock(return_value=-19)

        class RecordType:
            def strip_typedefs(self):
                return record

            def __str__(self):
                return 'volatile struct Fields'

        class RecordValue:
            type = RecordType()

            def __getitem__(self, field):
                return read_field(field)

        query = dict(max_property_children=64)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=SimpleNamespace(TYPE_CODE_STRUCT=2, TYPE_CODE_INT=1, TYPE_CODE_UNION=3)):
            exec(definitions, query)
        query['sdk_value_presentation'] = lambda value, radix, depth, **_: ('int', str(value))
        render = query['sdk_record_presentation']
        self.assertEqual(render(RecordValue(), 10, 0), ('volatile Fields', '{ debt=-19 }'))
        read_field.assert_called_once_with(field)
        self.assertEqual(render(RecordValue(), 10, 0, capacity=12), ('volatile Fields', '{ ... }'))
        self.assertEqual(render(RecordValue(), 10, 0, capacity=6), ('volatile Fields', '{...}'))
        read_field.reset_mock()
        for position in (29, 32):
            field.bitpos = position
            self.assertIsNone(render(RecordValue(), 10, 0))
        read_field.assert_not_called()

    def test_sdk_record_pointer_uses_named_placeholders_without_reading_partial_storage(self):
        class Type:
            def __init__(self, spelling, code, size):
                self.spelling, self.name, self.code, self.sizeof = spelling, spelling, code, size

            def __str__(self):
                return self.spelling

            def strip_typedefs(self):
                return self

            def unqualified(self):
                return self

        field = SimpleNamespace(name='item', type=Type('int', 1, 4), bitsize=0)
        record = Type('struct Record', 2, 4)
        record.fields = lambda: [field]
        pointer = Type('struct Record *', 3, 4)
        pointer.target = lambda: record

        class Pointer:
            type = pointer
            dereference = Mock()

            def __int__(self):
                return 0x8000

        request = dict(sdk_text=False, saved_ranges=[(0x8000, 0x8002)])
        query = dict(request=request, max_property_children=64)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        gdb = SimpleNamespace(TYPE_CODE_INT=1, TYPE_CODE_STRUCT=2, TYPE_CODE_PTR=3, TYPE_CODE_UNION=4,
                              TYPE_CODE_VOID=5, TYPE_CODE_FUNC=6, TYPE_CODE_ARRAY=7)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        value = Pointer()
        self.assertEqual(query['property_keys'](value), (None,))
        request['sdk_text'] = True
        self.assertEqual(query['property_keys'](value), [field])
        self.assertEqual(query['sdk_record_pointer_presentation'](value, record, 10),
                         ('Record*', '0x00008000 { item=??? }'))
        self.assertTrue(query['sdk_addressless_record_type'](record))
        self.assertEqual(query['sdk_record_pointer_presentation'](value, record, 10, include_address=False),
                         ('Record*', '{ item=??? }'))
        child = query['child_value'](value, [field], 0, 0)
        self.assertEqual((child['name'], child['value'], child['available']),
                         ('item', 'Error fetching value from target.', False))
        value.dereference.assert_not_called()
        field.type = pointer
        self.assertFalse(query['sdk_addressless_record_type'](record))
        char_pointer = Type('char *', 3, 4)
        char_pointer.target = lambda: Type('char', 1, 1)
        field.type = char_pointer
        self.assertTrue(query['sdk_addressless_record_type'](record))
        self.assertEqual(query['sdk_record_pointer_presentation'](value, record, 10, include_address=False),
                         ('Record*', '{ item=??? }'))
        value.dereference.assert_not_called()

    def test_sdk_union_preview_requires_complete_saved_storage_and_numeric_members(self):
        class Type:
            def __init__(self, code, size):
                self.code = code
                self.sizeof = size

            def strip_typedefs(self):
                return self

        low = SimpleNamespace(name='low', bitpos=0, bitsize=0, type=Type(1, 4))
        high = SimpleNamespace(name='high', bitpos=32, bitsize=0, type=Type(1, 4))
        words = Type(2, 8)
        words.fields = lambda: [low, high]
        fields = [SimpleNamespace(bitpos=0, bitsize=0, type=words),
                  SimpleNamespace(bitpos=0, bitsize=0, type=Type(1, 8))]
        union = SimpleNamespace(sizeof=8)
        value = SimpleNamespace(address=0x8000)
        request = dict(saved_ranges=[(0x8000, 0x8008)])
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=SimpleNamespace(TYPE_CODE_INT=1, TYPE_CODE_STRUCT=2)):
            exec(definitions, query)
        fits = query['sdk_union_members_fit']
        self.assertTrue(fits(value, union, fields))
        request['saved_ranges'] = [(0x8000, 0x8004)]
        self.assertFalse(fits(value, union, fields))
        request['saved_ranges'] = [(0x8000, 0x8008)]
        high.type = Type(3, 4)  # Pointer-valued children require a different saved projection.
        self.assertFalse(fits(value, union, fields))

    def test_coreviewer_only_replaces_memory_file_after_complete_read(self):
        view = DumpView(Path('.'), StringIO(), [], None)
        view.core = type('Core', (), {'segments': [Segment(0x81000000, b'abcdef', 4)]})()
        with TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / 'saved.bin'
            output.write_bytes(b'previous')
            with self.assertRaises(FileExistsError):
                view.save_memory('saved.bin 0x81000000 l3', root)
            with self.assertRaisesRegex(ValueError, 'absent'):
                view.save_memory('--replace saved.bin 0x81000000 l9', root)
            self.assertEqual(output.read_bytes(), b'previous')
            view.save_memory('--replace saved.bin 0x81000000 l3', root)
            self.assertEqual(output.read_bytes(), b'abc')

    def test_ult_queue_preserves_unaligned_data_between_records(self):
        header = struct.pack('<2I', 7, 2)
        first = struct.pack('<2I32s7I', 0, 0x1000, b'first', 0, 0x2000, 0x3000, 3, 1, 1, 2)
        first += struct.pack('<2I', 0x2001, 0x2002) + b'abcd\xfff\0\0'
        second = struct.pack('<2I32s7I', 0, 0x3000, b'second', 0, 0x1000, 0, 0, 0, 0, 0)
        rows = ult_objects(header + first + second, 'ULT_QUEUE_INFO')
        self.assertEqual((rows[0]['queue_data'], rows[0]['waiters']), (b'abcd\xfff', [0x2001, 0x2002]))
        self.assertEqual((rows[0]['send_threads'], rows[0]['receive_threads']), ([0x2001], [0x2002]))
        self.assertEqual(rows[1]['name'], 'second')

    def test_saved_ult_rwlock_separates_waiters_and_uses_versioned_extent(self):
        first = struct.pack('<I32s6I3I', 0x1000, b'first', 0x80, 0x2000, 1, 4, 2, 1,
                            0x3010, 0x3020, 0x3030)
        second = struct.pack('<I32s6I', 0x1100, b'second', 0, 0x2000, 0, 0, 0, 0)
        for version in (7, 17):
            with self.subTest(version=version):
                if version == 7:
                    entries = bytes(4) + first + bytes(4) + second
                else:
                    first_end = struct.pack('<II', 0x3040, 0xaabbccdd)
                    entries = struct.pack('<I', 4 + len(first + first_end)) + first + first_end
                    entries += struct.pack('<I', 8 + len(second)) + second + bytes(4)
                left, right = ult_objects(struct.pack('<2I', version, 2) + entries, 'ULT_RWLOCK_INFO')
                self.assertEqual((left['read_threads'], left['write_threads']), ([0x3010, 0x3020], [0x3030]))
                self.assertEqual((right['name'], right['waiters']), ('second', []))
                if version == 7:
                    self.assertNotIn('writer_thread', left)
                else:
                    self.assertEqual(left['writer_thread'], 0x3040)
                    with self.assertRaisesRegex(ValueError, 'Invalid saved ULT reader/writer lock extent'):
                        ult_objects(struct.pack('<3I', version, 2, 68) + entries[4:], 'ULT_RWLOCK_INFO')

    def test_saved_ult_view_preserves_entry_and_resolves_its_fiber_address(self):
        runtime = struct.pack('<2I32s3I', 0, 0x81002000, b'worker pool', 2, 4, 1)
        thread = struct.pack('<2I32s7I', 0, 0x81003100, b'waiting', 3, 0x81010001, 0x55,
                             0, 0x89abcdef, 0x81003120, 0)
        data = struct.pack('<2I', 2, 1) + runtime + thread
        row, = ult_runtimes(data)
        self.assertEqual((row['worker_threads'], row['capacity']), (2, 4))
        expected = dict(address=0x81003100, name='waiting', state=3, entry=0x81010001,
                        entry_arg=0x55, thread=0, exit_code=0x89abcdef, fiber=0x81003120)
        self.assertEqual(row['threads'], [expected])
        with self.assertRaisesRegex(ValueError, 'ULT threads exceed'):
            ult_runtimes(data[:-1])
        fiber = dict(address=0x81003120, name='same-name', state=2)
        other = dict(fiber, address=0x81003220)
        for command, result in (
            ('list', dict(count=1, runtimes=[row])),
            ('info id:0x81002000', row),
            ('thread 0 id:0x81003100', expected),
            ('fiber "worker pool" waiting', fiber),
        ):
            output = StringIO()
            view = DumpView(None, output, [], None)
            view.info = {'ULT_INFO': [row], 'FIBER_INFO': [other, fiber]}
            view.execute('ult', command, Path('.'))
            self.assertEqual(json.loads(output.getvalue()), result)
        view.info['FIBER_INFO'] = [other]
        with self.assertRaisesRegex(ValueError, 'No unique saved fiber'):
            view.execute('ult', 'fiber 0 0', Path('.'))

    def test_saved_status_can_use_stock_coreview_columns(self):
        for info, group, expected in (
            (None, 'coredump', 'No core file loaded.\n'),
            ({}, 'process', 'No active process.\n'),
            ({'PROCESS_INFO': dict(pid=0x520AF, name='α🎮', path='host0:/sample.self ')}, 'process',
             'ID      Name Path\n0x520AF α🎮  host0:/sample.self \n'),
            ({'PROCESS_INFO': dict(pid=0x520AF, name='demo', path='host0:/sample.self')}, 'coredump',
             'Path\nhost0:/sample.self\n'),
        ):
            with self.subTest(group=group, info=info):
                output = StringIO()
                view = DumpView(None, output, [], None)
                view.info = info
                view.execute(group, 'status --sdk-text', Path('.'))
                self.assertEqual(output.getvalue(), expected)

    def test_saved_module_list_can_use_stock_coreview_columns(self):
        output = StringIO()
        view = DumpView(None, output, [], None)
        view.run('lm --sdk-text', Path('.'))
        view.info = {'PROCESS_INFO': {'pid': 42}, 'modules': [
            dict(uid=0xfffffff0, name='α🎮', load_address=0x81000004, span_size=0x70),
            dict(uid=10, name='empty', load_address=0xffffffffffffffff, span_size=1),
        ]}
        fixture_elf = Path('/tmp/fixture.elf')
        view.module_symbols[0xfffffff0] = fixture_elf
        view.run('module list --sdk-text', Path('.'))
        view.run('module list', Path('.'))
        self.assertEqual(output.getvalue(),
                         'No core file loaded.\n'
                         '# ID         Name  Load Address       Size       Symbols\n'
                         f'0 4294967280 α🎮   0x0000000081000004 0x00000070 {fixture_elf}\n'
                         '1 10         empty 0xFFFFFFFFFFFFFFFF 0x00000001 \n'
                         '0: 0xfffffff0 α🎮 0x81000004\n'
                         '1: 0x0000000a empty 0xffffffffffffffff\n')

    def test_saved_stack_list_can_use_stock_coreview_columns(self):
        output = StringIO()
        view = DumpView(None, output, [], None)
        view.info = {'threads': []}
        view.run('k --sdk-text', Path('.'))
        view.info['PROCESS_INFO'] = {'pid': 42}
        view.run('stack list --sdk-text', Path('.'))
        view.info['threads'].append({})
        view.frame = 1
        view.frame_rows = lambda: [
            dict(index=0, sdk_index=0, flags=0, pc=0x1010, function='probe', module=dict(name='demo'),
                 source=dict(filename='game.c', line=7)),
            dict(index=None, sdk_index=1, flags=1, annotation='[Unwind unavailable]'),
            dict(index=1, sdk_index=2, flags=0, pc=0x1020, function=None, source=None),
        ]
        view.run('k --sdk-text', Path('.'))
        self.assertEqual(output.getvalue(),
                         'No active process.\n'
                         'No thread selected.\n'
                         '  # Address Function\n'
                         '  0 0x1010  demo!probe @ game.c(7)\n'
                         '  1         [Unwind unavailable]\n'
                         '* 2 0x1020  0x0000000000001020\n')

    def test_saved_stack_sdk_text_derives_missing_function_name_from_unwind_range(self):
        output = StringIO()
        view = DumpView(None, output, [], None)
        segment = dict(start=0x1000, size=0x100)
        unwind = dict(exidx_start=0x2000, exidx_end=0x2010)
        module = dict(name='demo', segments=[segment], unwind=unwind)
        entries = struct.pack('<4I', (0x1010 - 0x2000) & 0x7fffffff, 1,
                              (0x1020 - 0x2008) & 0x7fffffff, 1)
        view.core = SimpleNamespace(read=lambda address, size: entries if (address, size) == (0x2000, 16) else None)
        view.info = {'PROCESS_INFO': {'pid': 42}, 'threads': [{}], 'modules': [module]}
        view.frame = 0
        view.frame_rows = lambda: [
            dict(index=0, sdk_index=0, flags=0, pc=0x101e, function=None, module=module, source=None),
            dict(index=1, sdk_index=1, flags=0, pc=0x1018, function='actual_symbol', module=module, source=None),
        ]
        view.run('stack list --sdk-text', Path('.'))
        self.assertEqual(output.getvalue(),
                         '  # Address Function\n'
                         '* 0 0x101E  demo!function_starting_at_0x00001010\n'
                         '  1 0x1018  demo!actual_symbol\n')

    def test_sdk_stack_source_requests_keep_raw_lines_and_distinguish_inline_callers(self):
        view = DumpView(None, StringIO(), [], None)
        local = Path('owned.elf')
        module = dict(uid=39)
        source = dict(filename='src/game.c', line=27, local_file='/chosen/source/game.c')
        frames = [dict(index=0, sdk_index=0, pc=0x1021, frame_type='NORMAL_FRAME', module=module, source=source),
                  dict(index=1, sdk_index=1, pc=0x1033, frame_type='INLINE_FRAME', module=module, source=source),
                  dict(index=2, sdk_index=2, pc=0x1033, frame_type='NORMAL_FRAME', module=module, source=source)]
        projected = {1: dict(filename=r'C:\build\game.c', line=28)}
        with patch.object(view, 'linked_symbol_pc', side_effect=lambda module, pc: (local, pc - 0x1000)), \
                patch('psp2coreview.stock_frame_sources', return_value=projected) as lookup:
            self.assertEqual(view.sdk_stack_sources(frames), projected)
        lookup.assert_called_once_with(local, {0: (0x20, 'game.c', False, False, False),
                                               1: (0x32, 'game.c', True, False, True),
                                               2: (0x32, 'game.c', False, True, True)})
        self.assertEqual(source, dict(filename='src/game.c', line=27, local_file='/chosen/source/game.c'))

    def test_stack_source_uses_verified_sdk_focus_with_the_existing_local_file(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'src' / 'game.c'
            source.parent.mkdir()
            source.write_text(''.join(f'line {index}\n' for index in range(1, 25)))
            output = StringIO()
            view = DumpView(root, output, (), None, source_paths=(root,))
            view.frame = 1
            raw_range = dict(begin=dict(line=10, column=0), end=dict(line=10, column=-1))
            raw = dict(filename='src/game.c', local_file=r'C:\build\game.c', line=10, source_range=raw_range)
            frames = [dict(index=0, sdk_index=3), dict(index=1, sdk_index=4)]
            sdk = dict(filename=r'C:\build\game.c', line=11,
                       source_range=dict(begin=dict(line=11, column=0), end=dict(line=11, column=-1)))

            def command(action, options):
                start = output.tell()
                view.stack(action, options)
                return json.loads(output.getvalue()[start:])

            with patch.object(view, 'gdb_query', return_value=raw), \
                    patch.object(view, 'frame_rows', return_value=frames), \
                    patch.object(view, 'sdk_stack_sources', return_value={4: sdk}) as project:
                original = command('source', '')
                selected = command('source', '--sdk-text')
                explicit = command('source', '--sdk-text 3 2')
                context = command('context', '--sdk-text')
            self.assertNotIn('sdk_source', original)
            self.assertEqual((original['line'], original['first']), (10, 5))
            self.assertEqual((selected['line'], selected['first'], selected['sdk_source']), (10, 6, sdk))
            self.assertEqual(selected['lines'][0], dict(line=6, text='line 6'))
            self.assertEqual([row['line'] for row in explicit['lines']], [3, 4])
            self.assertEqual(context['local_file'], str(source.resolve()))
            self.assertEqual(context['source_range'], raw_range)
            self.assertEqual(context['sdk_source'], sdk)
            self.assertEqual(project.call_args_list, [call(frames)] * 3)

    def test_dwarf_line_interval_predecessors_include_zero_length_rows(self):
        rows = [SimpleNamespace(address=address, line=line, end_sequence=last)
                for address, line, last in ((0x1000, 7, False), (0x1000, 8, False), (0x1004, 11, False),
                                            (0x1008, 11, True), (0x2000, 22, False), (0x2004, 22, True))]
        program = SimpleNamespace(get_entries=lambda: [SimpleNamespace(state=row) for row in rows])
        self.assertEqual(list(dwarf_line_intervals(program)),
                         [(rows[1], 0x1004), (rows[2], 0x1008), (rows[4], 0x2004)])
        self.assertEqual(list(dwarf_line_intervals(program, with_predecessor=True)),
                         [(rows[1], 0x1004, rows[0]), (rows[2], 0x1008, rows[1]), (rows[4], 0x2004, None)])

    def test_sdk_stack_source_selects_a_source_only_inline_frame_without_moving_gdb(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / 'inline.c'
            source.write_text('first\nsecond\nthird\n')
            output = StringIO()
            view = DumpView(root, output, (), None, source_paths=(root,))
            view.frame = 4
            raw = dict(filename='inline.c', local_file=None, line=2, pc_start=0x1000, pc_end=0x1002)
            projected = {1: dict(filename='/work/inline.c', line=2), 2: dict(filename='/work/inline.c', line=3)}
            frames = [dict(index=0, sdk_index=0), dict(index=None, sdk_index=1, source=raw),
                      dict(index=4, sdk_index=2), dict(index=None, sdk_index=3, annotation='No symbols')]
            with patch.object(view, 'frame_rows', return_value=frames), \
                    patch.object(view, 'sdk_stack_sources', return_value=projected), \
                    patch.object(view, 'gdb_query', return_value=dict(raw, line=3)) as query:
                view.stack('source', '--sdk-text sdk:1 2 1')
                row = json.loads(output.getvalue())
                self.assertEqual((row['sdk_index'], row['local_file'], row['sdk_source']),
                                 (1, str(source), projected[1]))
                self.assertEqual(row['lines'], [dict(line=2, text='second')])
                query.assert_not_called()
                view.stack('context', '--sdk-text sdk:2')
                query.assert_called_once_with('source', frame=4)
                with self.assertRaisesRegex(ValueError, 'no source-line information'):
                    view.stack('context', '--sdk-text sdk:3')
                with self.assertRaisesRegex(ValueError, 'Unavailable SDK stack index'):
                    view.stack('context', '--sdk-text sdk:4')
            self.assertEqual(view.frame, 4)

    def test_process_source_projects_the_requested_pc_and_resolves_the_recorded_file(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            local = root / 'fixture.c'
            local.write_text('int line;\n')
            output = StringIO()
            view = DumpView(root, output, [], None, source_paths=(root,))
            view.info = {}
            module = dict(uid=1, name='fixture')
            symbol_file = root / 'fixture.elf'
            with patch.object(view, 'module_at', return_value=(module, {})) as module_at, \
                    patch.object(view, 'linked_symbol_pc', return_value=(symbol_file, 0x81000019)) as linked, \
                    patch.object(view, 'gdb') as gdb, \
                    patch('psp2coreview.dwarf_address_source', return_value=dict(filename='src/fixture.c', line=12)) as source:
                view.run('process source 0x81230019', root)
            module_at.assert_called_once_with(0x81230019)
            linked.assert_called_once_with(module, 0x81230019)
            source.assert_called_once_with(symbol_file, 0x81000019)
            gdb.assert_not_called()
            self.assertEqual(json.loads(output.getvalue()), dict(address=0x81230019,
                source=dict(filename='src/fixture.c', line=12, local_file=str(local), file_available=True)))

    def test_saved_source_maps_follow_directory_components_before_source_path_fallback(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            work = root / 'local checkout'
            windows = root / 'windows build'
            fallback = root / 'source search'
            for path in (work / 'src', windows / 'src', fallback):
                path.mkdir(parents=True)
                (path / 'same.c').write_text(path.name + '\n')
            elsewhere = fallback / 'other.c'
            elsewhere.write_text('unchanged local file\n')
            view = DumpView(root, StringIO(), [], None, source_paths=(fallback,),
                            source_maps=(('/build/work/', work), (r'C:\\Build Tree', windows)))
            self.assertEqual(view.local_source_file('/build/work/src/same.c', None), str(work / 'src/same.c'))
            self.assertEqual(view.local_source_file(r'C:\\Build Tree\\src\\same.c', str(fallback / 'same.c')),
                             str(windows / 'src/same.c'))
            self.assertEqual(view.local_source_file('/build/worker/src/same.c', None), str(fallback / 'same.c'))
            self.assertEqual(view.local_source_file('relative/other.c', str(elsewhere)), str(elsewhere))
            self.assertIsNone(view.local_source_file('/build/work/src/absent.c', None))

    def test_direct_inline_source_requires_a_declaration_statement_at_the_entry(self):
        from coreview_gdb import dwarf_inline_entry_line

        address = 0x810002be
        origin = SimpleNamespace(attributes={'DW_AT_decl_file': SimpleNamespace(value=1),
                                             'DW_AT_decl_line': SimpleNamespace(value=12)})
        inline = SimpleNamespace(tag='DW_TAG_inlined_subroutine', attributes={'DW_AT_abstract_origin': 0},
                                 get_DIE_from_attribute=lambda _: origin)
        unit = SimpleNamespace(iter_DIEs=lambda: iter((inline,)))
        origin.cu = unit
        entries = [SimpleNamespace(state=SimpleNamespace(address=address, file=1, line=line,
                                                          is_stmt=True, end_sequence=False))
                   for line in (30, 12, 14)]
        program = SimpleNamespace(get_entries=lambda: entries)
        with patch('coreview_gdb.contiguous_dwarf_range', return_value=(address, address + 8)):
            self.assertEqual(dwarf_inline_entry_line(unit, program, address), (1, 12))
            entries[1].state.is_stmt = False
            self.assertIsNone(dwarf_inline_entry_line(unit, program, address))
            entries[1].state.is_stmt = True
            origin.cu = object()
            self.assertIsNone(dwarf_inline_entry_line(unit, program, address))

    def test_stack_evaluate_general_registers_use_the_frame_context(self):
        output = StringIO()
        view = DumpView(Path('.'), output, [], None)
        view.info = {}
        registers = [('core', 4, {'r13': 0x810c0f88, 'cpsr': 0x60010010})]
        with patch.object(view, 'register_groups', return_value=registers), \
                patch.object(view, 'gdb', return_value='__psp2_value__=ffffffff810c0f98') as gdb:
            view.run('stack evaluate "$sp"', Path('.'))
            view.run('?$R13', Path('.'))
            view.run('var $sp', Path('.'))
            view.run('stack evaluate $cpsr', Path('.'))
        self.assertEqual(output.getvalue().splitlines(),
                         ['0x810c0f98', '0x810c0f98', '0x810c0f88', '0x60010010'])
        self.assertEqual(gdb.call_count, 2)
        for call_ in gdb.call_args_list:
            self.assertIn('($sp)', call_.args[0])
            self.assertEqual(call_.kwargs, {'at_frame': True})

    def test_thread_switch_can_keep_sdk_frame_across_different_gdb_indices(self):
        view = DumpView(None, StringIO(), (), None)
        view.info = {'threads': [
            {'uid': 10, 'name': 'original'}, {'uid': 20, 'name': 'next'},
            {'uid': 30, 'name': 'short'},
        ]}
        view.frame = 1
        frames = [
            [dict(index=0, sdk_index=0), dict(index=None, sdk_index=1), dict(index=1, sdk_index=2)],
            [dict(index=0, sdk_index=0), dict(index=1, sdk_index=1), dict(index=2, sdk_index=2)],
            [dict(index=0, sdk_index=0), dict(index=1, sdk_index=1)],
        ]

        def frame_rows(*, thread=None):
            return frames[view.thread if thread is None else view.info['threads'].index(thread)]

        with patch.object(view, 'frame_rows', side_effect=frame_rows):
            view.execute('thread', 'select --keep-sdk-frame id:20', Path('.'))
            self.assertEqual((view.thread, view.frame), (1, 2))
            with self.assertRaisesRegex(ValueError, 'SDK stack frame 2 is unavailable'):
                view.execute('thread', 'select --keep-sdk-frame id:30', Path('.'))
            self.assertEqual((view.thread, view.frame), (1, 2))
            view.execute('thread', 'select --keep-sdk-frame .', Path('.'))
            self.assertEqual((view.thread, view.frame), (1, 2))
            view.execute('thread', 'select id:30', Path('.'))
            self.assertEqual((view.thread, view.frame), (2, None))

    def test_sdk_text_locals_reuse_watch_value_projection_for_both_queries(self):
        output = StringIO()
        view = DumpView(None, output, (), None)
        view.info = {}
        row = dict(name='bits', type='volatile WatchBits', address=0x8000)
        with patch.object(view, 'gdb_query', side_effect=[[row], row, [row]]) as query:
            view.execute('locals', 'info --sdk-text', Path('.'))
            view.execute('locals', 'item --sdk-text 1', Path('.'))
            view.execute('locals', 'info 0', Path('.'))
        self.assertEqual(query.call_args_list, [
            call('locals', depth=1, sdk_text=True),
            call('local', index=1, depth=1, sdk_text=True),
            call('locals', depth=0),
        ])
        self.assertIn('"count": 1', output.getvalue())
        with self.assertRaisesRegex(ValueError, 'Expected locals item'):
            view.execute('locals', 'item --sdk-text', Path('.'))
        with self.assertRaisesRegex(ValueError, 'Locals depth must be between 0 and 3'):
            view.execute('locals', 'info --sdk-text 4', Path('.'))

    def test_sdk_default_float_results_preserve_stock_precision_and_negative_zero(self):
        captured_single, = struct.unpack('<f', bytes.fromhex('2a000000'))
        for number, width, expected in (
            (42.0, 4, '42.0000000'),
            (42.0, 8, '42.000000000000000'),
            (-0.0, 8, '-0.0000000000000000'),
            (captured_single, 4, '5.88545355e-044'),
        ):
            with self.subTest(number=number, width=width):
                record = dict(data=dict(value='raw GDB', sdk_float=[number, width], available=True))
                self.assertEqual(gdb_query_result(RESULT + json.dumps(record)),
                                 dict(value=expected, available=True))
        raw = dict(value='0x42280000', available=True)
        self.assertEqual(gdb_query_result(RESULT + json.dumps(dict(data=raw))), raw)
        finite = dict(value='raw GDB float', sdk_float=[-5.188894748687744, 4], available=True)
        nonfinite = dict(value='QNaN', available=True)
        record = dict(data=dict(children=[dict(children=[finite, nonfinite, raw])]))
        self.assertEqual(gdb_query_result(RESULT + json.dumps(record)), dict(children=[
            dict(children=[dict(value='-5.18889475', available=True), nonfinite, raw]),
        ]))
        self.assertEqual(gdb_query_result(RESULT + json.dumps(dict(data=[finite, raw]))),
                         [dict(value='-5.18889475', available=True), raw])

    def test_sdk_default_float_zero_sign_uses_integral_symbol_types(self):
        def variable(code):
            type_ = SimpleNamespace(code=code)
            type_.strip_typedefs = lambda: type_
            return SimpleNamespace(type=type_, is_variable=True, is_argument=False)

        types = {'local': variable(1), 'other': variable(1), 'flag': variable(3), 'floating': variable(5)}
        lookup = Mock(side_effect=lambda name: (types.get(name), False))
        evaluate = Mock(side_effect=AssertionError('Expression must be evaluated only once'))
        expand = Mock(side_effect=lambda text, **_: 'expands to: ' + text.removeprefix('macro expand ') + '\n')
        gdb = SimpleNamespace(TYPE_CODE_INT=1, TYPE_CODE_CHAR=2, TYPE_CODE_ENUM=3, TYPE_CODE_BOOL=4,
                              error=RuntimeError, lookup_symbol=lookup, parse_and_eval=evaluate, execute=expand)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        query = {}
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        sign = query['sdk_default_float_number']
        for expression, value, expected in (
            ('-(float)(local - 42)', 0.0, -0.0),
            ('- ( double ) (local + other)', 0.0, -0.0),
            ('-(float)(42 - 42)', 0.0, -0.0),
            ('-(double)(floating - 42)', 0.0, 0.0),
            ('-(double)(flag - 42)', 0.0, 0.0),
            ('-(float)(local - 42.0)', 0.0, 0.0),
            ('-(float)(missing - 42)', 0.0, 0.0),
            ('(double)(local - 42)', 0.0, 0.0),
            ('-(double)(local - 41)', -1.0, -1.0),
        ):
            with self.subTest(expression=expression):
                self.assertEqual(struct.pack('<d', sign(value, expression)), struct.pack('<d', expected))
        expand.side_effect = None
        expand.return_value = 'expands to: -(float)((-0.0f))\n'
        lookup.reset_mock()
        self.assertEqual(struct.pack('<d', sign(0.0, '-(float)(local)')), bytes(8))
        lookup.assert_not_called()
        evaluate.assert_not_called()

    def test_sdk_saved_nonfinite_float_preserves_nan_kind_and_requires_full_width(self):
        read = Mock()
        query = dict(request={'saved_ranges': [(0x8000, 0x8008)]})
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        gdb = SimpleNamespace(selected_inferior=lambda: SimpleNamespace(read_memory=read))
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        classify = query['sdk_saved_float_special']
        for width, bits, expected in (
            (2, 0x7c00, '+INF'), (2, 0xfc00, '-INF'),
            (2, 0x7e01, 'QNaN'), (2, 0x7c01, 'SNaN'),
            (4, 0x7f800000, '+INF'), (4, 0xff800000, '-INF'),
            (4, 0xffffff7b, 'QNaN'), (4, 0x7f800001, 'SNaN'),
            (8, 0x7ff0000000000000, '+INF'), (8, 0xfff0000000000000, '-INF'),
            (8, 0xffffff7bc0a60b6d, 'QNaN'), (8, 0x7ff0000000000001, 'SNaN'),
            (4, 0x80000000, None),
        ):
            with self.subTest(width=width, bits=bits):
                read.reset_mock(return_value=True)
                read.return_value = bits.to_bytes(width, 'little')
                self.assertEqual(classify(0x8000, width), expected)
                self.assertEqual(query['sdk_float_word_special'](bits - (1 << (width * 8)), width), expected)
                read.assert_called_once_with(0x8000, width)
        read.reset_mock()
        self.assertIsNone(classify(0x8001, 8))
        self.assertIsNone(classify(None, 4))
        read.assert_not_called()

    def test_sdk_typed_pointer_preview_requires_the_complete_saved_word(self):
        class DoubleType:
            code, sizeof, name = 3, 8, 'double'

            def strip_typedefs(self):
                return self

            unqualified = strip_typedefs

            def __str__(self):
                return self.name

        class PointerType:
            code = 1

            def __init__(self, target=None):
                self.pointee = target or DoubleType()

            def strip_typedefs(self):
                return self

            def target(self):
                return self.pointee

            def __str__(self):
                return f'{self.pointee} *'

        class Pointer:
            type = PointerType()
            dereference = Mock()

            def __int__(self):
                return 0x8000

        value = Pointer()
        gdb = SimpleNamespace(TYPE_CODE_PTR=1, TYPE_CODE_INT=2, TYPE_CODE_FLT=3,
                              TYPE_CODE_ARRAY=4, TYPE_CODE_ENUM=5, error=RuntimeError)
        query = dict(request=dict(sdk_text=True, saved_ranges=[(0x8000, 0x8007)]))
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        child = query['child_value'](value, [None], 0, 0)
        self.assertEqual((child['name'], child['type'], child['available']), ('*', 'double', False))
        value.dereference.assert_not_called()
        render = query['sdk_scalar_pointer_presentation']
        self.assertEqual(render(value, 10), ('double*', '0x00008000 <Bad Ptr>'))
        self.assertEqual(render(value, 10, include_address=False), ('double*', '<Bad Ptr>'))
        value.dereference.assert_not_called()
        query['request']['saved_ranges'] = [(0x8000, 0x8008)]
        query['sdk_float_value_text'] = Mock(return_value='QNaN')
        self.assertEqual(render(value, 10), ('double*', '0x00008000 {QNaN}'))
        value.dereference.assert_called_once_with()
        query['sdk_float_value_text'].assert_called_once_with(value.dereference.return_value, 8)

        class EnumType(DoubleType):
            code, sizeof, name, tag = gdb.TYPE_CODE_ENUM, 2, 'enum Flags', 'Flags'

        value.type = PointerType(EnumType())
        value.dereference.reset_mock()
        query['request'].update(saved_ranges=[(0x8000, 0x8001)], enum_names_only=True)
        self.assertEqual(render(value, 16, include_address=False), ('enum Flags*', '<Bad Ptr>'))
        value.dereference.assert_not_called()
        query['request']['saved_ranges'] = [(0x8000, 0x8002)]
        query['sdk_enum_presentation'] = Mock(return_value=('enum Flags', ''))
        self.assertEqual(render(value, 16, include_address=False), ('enum Flags*', '{}'))
        query['sdk_enum_presentation'].assert_called_once_with(value.dereference.return_value, 16,
                                                               include_number=False)

    def test_sdk_typed_array_preview_requires_all_declared_saved_words(self):
        element = SimpleNamespace(code=1, sizeof=4, tag=None)
        element.strip_typedefs = lambda: element

        class ArrayType:
            code, sizeof = 2, 8

            def strip_typedefs(self):
                return self

            def target(self):
                return element

            def __str__(self):
                return 'float [2]'

        request = dict(saved_ranges=[(0x8000, 0x8007)])
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        gdb = SimpleNamespace(TYPE_CODE_FLT=1, TYPE_CODE_ARRAY=2, TYPE_CODE_STRUCT=3, TYPE_CODE_UNION=4,
                              TYPE_CODE_ENUM=5, TYPE_CODE_PTR=6, MemoryError=RuntimeError)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        preview = Mock(return_value='0x00008000 {-5.18889475, QNaN}')
        query['sdk_array_preview'] = preview
        value = SimpleNamespace(type=ArrayType(), address=0x8000)
        self.assertIsNone(query['sdk_typed_array_presentation'](value, 16))
        preview.assert_not_called()

        request['saved_ranges'] = [(0x8000, 0x8008)]
        self.assertEqual(query['sdk_typed_array_presentation'](value, 16),
                         ('float[2]', '0x00008000 {-5.18889475, QNaN}'))
        preview.assert_called_once_with(value, 16, include_address=True, typed=True, strict=True)

        element.code = gdb.TYPE_CODE_ENUM
        preview.reset_mock()
        request['saved_ranges'] = [(0x8000, 0x8007)]
        self.assertIsNone(query['sdk_typed_array_presentation'](value, 16))
        preview.assert_not_called()
        request['saved_ranges'] = [(0x8000, 0x8008)]
        self.assertIsNotNone(query['sdk_typed_array_presentation'](value, 16))
        preview.assert_called_once_with(value, 16, include_address=True, typed=True, strict=True)
        preview.reset_mock()
        element.tag = 'NamedFlags'
        request['saved_ranges'] = [(0x8000, 0x8007)]
        self.assertIsNone(query['sdk_typed_array_presentation'](value, 16))
        preview.assert_not_called()
        request['saved_ranges'] = [(0x8000, 0x8008)]
        self.assertIsNotNone(query['sdk_typed_array_presentation'](value, 16))
        preview.assert_called_once_with(value, 16, include_address=True, typed=True, strict=True)
        preview.reset_mock()
        request['saved_ranges'] = [(0x8000, 0x8007)]
        self.assertIsNone(query['sdk_typed_array_presentation'](value, 16, include_address=False))
        preview.assert_not_called()
        request['saved_ranges'] = [(0x8000, 0x8008)]
        self.assertIsNotNone(query['sdk_typed_array_presentation'](value, 16, include_address=False))
        preview.assert_called_once_with(value, 16, include_address=False, typed=True, strict=True)

        class MatrixType(ArrayType):
            sizeof = 16

            def target(self):
                return value.type

            def __str__(self):
                return 'enum NamedFlags [2][2]'

        matrix = SimpleNamespace(type=MatrixType(), address=0x8000)
        preview.reset_mock()
        self.assertIsNone(query['sdk_typed_array_presentation'](matrix, 16))
        preview.assert_not_called()
        request['saved_ranges'] = [(0x8000, 0x8010)]
        self.assertIsNotNone(query['sdk_typed_array_presentation'](matrix, 16))
        preview.assert_called_once_with(matrix, 16, include_address=True, typed=True, strict=True)

        element.code, element.tag = gdb.TYPE_CODE_FLT, None

        class PointerType:
            code = gdb.TYPE_CODE_PTR

            def strip_typedefs(self):
                return self

            def target(self):
                return value.type

            def __str__(self):
                return 'float (*)[2]'

        class PointerValue:
            type = PointerType()
            dereference = Mock(return_value=value)
            target = 0x8000

            def __int__(self):
                return self.target

        pointer = PointerValue()
        preview.reset_mock()
        request['saved_ranges'] = [(0x8000, 0x8007)]
        self.assertIsNone(query['sdk_typed_array_presentation'](pointer, 16))
        pointer.dereference.assert_not_called()
        preview.assert_not_called()
        request['saved_ranges'] = [(0x8000, 0x8008)]
        self.assertEqual(query['sdk_typed_array_presentation'](pointer, 16),
                         ('float(*)[2]', '0x00008000 {-5.18889475, QNaN}'))
        pointer.dereference.assert_called_once_with()
        preview.assert_called_once_with(value, 16, include_address=True, typed=True, strict=True)
        preview.reset_mock()
        preview.return_value = '{-5.18889475, QNaN}'
        self.assertEqual(query['sdk_typed_array_presentation'](pointer, 16, include_address=False),
                         ('float(*)[2]', '{-5.18889475, QNaN}'))
        preview.assert_called_once_with(value, 16, include_address=False, typed=True, strict=True)

    def test_sdk_addressless_array_child_requires_its_complete_saved_element(self):
        element = SimpleNamespace(name='Element', tag='Element')
        element.strip_typedefs = element.unqualified = lambda: element
        array = SimpleNamespace(code=2, target=lambda: element, range=lambda: (0, 1))
        array.strip_typedefs = lambda: array
        fetch = Mock()

        class Value:
            type, address = array, 0x8000

            def __getitem__(self, index):
                return fetch(index)

        gdb = SimpleNamespace(TYPE_CODE_ENUM=1, TYPE_CODE_ARRAY=2, TYPE_CODE_FLT=3, TYPE_CODE_STRUCT=4,
                              TYPE_CODE_INT=5)
        request = dict(sdk_text=True, omit_address=True)
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        for code, width in ((gdb.TYPE_CODE_ENUM, 2), (gdb.TYPE_CODE_STRUCT, 12)):
            with self.subTest(code=code, width=width):
                element.code, element.sizeof = code, width
                request['saved_ranges'] = [(0x8000, 0x8000 + 2 * width - 1)]
                fetch.reset_mock()
                child, missing = query['read_property_child'](Value(), 1)
                self.assertIsNone(child)
                self.assertFalse(missing['available'])
                fetch.assert_not_called()
                self.assertEqual(query['read_property_child'](Value(), 0), (fetch.return_value, None))
                fetch.assert_called_once_with(0)

    def test_sdk_function_reference_uses_cast_parameters_and_preserves_thumb_address(self):
        view = DumpView(None, StringIO(), [], None)
        module = dict(name='fixture')
        path = Path('fixture.elf')
        row = dict(value='0x8105eef1', type='void (*)(double)', sdk_function=[0x8105eef1, 'double'])
        with patch.object(view, 'gdb_query', return_value=row), \
                patch.object(view, 'module_at', return_value=(module, {})) as module_at, \
                patch.object(view, 'linked_symbol_pc', return_value=(path, 0x81000001)) as linked, \
                patch('psp2coreview.watch_source_function', return_value='probe(double)') as lookup:
            projected = view.value_property('(void (*)(double))0x8105eef1', sdk_text=True)
        module_at.assert_called_once_with(0x8105eef0)
        linked.assert_called_once_with(module, 0x8105eef1)
        lookup.assert_called_once_with(path, 0x81000001, parameters='double', include_line=False)
        self.assertEqual(projected, dict(value='0x8105eef1 {probe(double)}', type='void (*)(double)'))

    def test_sdk_direct_function_address_and_type_do_not_read_missing_instructions(self):
        class Void:
            code = 6

            def strip_typedefs(self):
                return self

            def __str__(self):
                return 'void'

        class Prototype:
            code = 1

            def strip_typedefs(self):
                return self

            def __str__(self):
                return 'void ()'

            def target(self):
                return Void()

            def fields(self):
                return ()

        class Function:
            type = Prototype()
            address = 0x8105eef1
            is_optimized_out = False
            is_unavailable = False
            format_string = Mock(side_effect=MemoryError('No instructions at this address'))

        gdb = SimpleNamespace(TYPE_CODE_FUNC=1, TYPE_CODE_PTR=2, TYPE_CODE_ARRAY=3, TYPE_CODE_STRUCT=4,
                              TYPE_CODE_UNION=5, TYPE_CODE_VOID=6, error=RuntimeError)
        request = dict(sdk_text=True)
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        value = Function()
        row = query['value_details']('probe', value, 1)
        self.assertEqual(row, dict(name='probe', type='void (void)', address=value.address, children=[],
                                   child_count=0, value='0x8105eef1', available=True, sdk_function=(value.address, 'void')))
        value.format_string.assert_not_called()
        address_attempts = Mock(side_effect=gdb.error('No saved function address'))

        class AddressUnavailable(Function):
            is_optimized_out = True

            @property
            def address(self):
                return address_attempts()

        unavailable = query['value_details']('probe', AddressUnavailable(), 1)
        self.assertIsNone(unavailable['address'])
        self.assertFalse(unavailable['available'])
        address_attempts.assert_called_once_with()
        request['sdk_text'] = False
        with self.assertRaisesRegex(MemoryError, 'No instructions'):
            query['value_details']('probe', value, 1)

    def test_sdk_no_auto_expand_uses_the_evaluated_address_without_symbol_lookups(self):
        output = StringIO()
        view = DumpView(Path('.'), output, [], None)
        view.info = {}
        row = dict(value='0x8105eef1', type='void (*)(double)', sdk_function=[0x8105eef1, 'double'], children=[])
        with patch.object(view, 'gdb_query', return_value=row) as query, \
                patch.object(view, 'module_at') as lookup:
            view.run('var info --sdk-text --no-auto-expand --radix 16 probe', Path('.'))
            self.assertEqual(view.watch_stacktrace(0x8105eef1, no_auto_expand=True), '0x8105eef1')
        query.assert_called_once_with('value', expression='probe', depth=1, radix=16,
                                      sdk_text=True, no_auto_expand=True)
        lookup.assert_not_called()
        self.assertEqual(json.loads(output.getvalue()), dict(value='0x8105eef1', type='void (*)(double)', children=[]))

    def test_watch_hex_preserves_digit_case_and_low_word_width(self):
        for expression, suffix, value, size, expected in (
            ('value, x', 'x', 0x12abcdef, 4, '0x12abcdef'),
            ('value, X', 'X', 0xab, 1, '0xAB'),
            ('value, hX', 'hX', 0x1234abcd, 4, '0xABCD'),
            ('value, lx', 'lx', 0x12345678abcdef01, 8, '0xabcdef01'),
            ('value, lX', 'lX', 0x12345678abcdef01, 8, '0xABCDEF01'),
        ):
            with self.subTest(expression=expression):
                self.assertEqual(watch_expression(expression), ('value', suffix))
                self.assertEqual(watch_integer(value, size, suffix), expected)

    def test_watch_float_memory_preserves_stock_lane_buffer_and_partial_reads(self):
        address = 0x810abc00
        half = struct.pack('<3H', 0x3c00, 0x7c01, 0x7e00) + b'\xff'
        self.assertEqual(watch_float_memory_text(address, half, 'mf16'),
                         '0x810abc00 1.0000, 1.0000SNaN, 1.0000SNaNQNaN')
        double = struct.pack('<2d', 1.0, -1e30)
        self.assertEqual(watch_float_memory_text(address, double, 'mf64', include_address=False),
                         '1.0000000000000000, 1.0000000000000000')
        self.assertEqual(watch_float_memory_text(address, double[:7], 'mf64'), '0x810abc00 ')
        self.assertEqual(watch_float_memory_text(address, b'', 'mf32'), '0x810abc00 <Bad Ptr>')

        view = DumpView(None, StringIO(), (), None)
        read = Mock(return_value=iter(((address, half), (address + len(half) + 1, b'\0' * 8))))
        view.core = SimpleNamespace(memory_chunks=read)
        row = dict(available=True, scalar=address, byte_size=4, pointer=True)
        with patch.object(view, 'gdb_query', return_value=row) as evaluate:
            watch = view.value_property('typed_pointer, na mf16', sdk_text=True)
        evaluate.assert_called_once()
        read.assert_called_once_with(address, address + 16)
        self.assertEqual(watch['value'], '1.0000, 1.0000SNaN, 1.0000SNaNQNaN')

    def test_watch_memory_stack_prints_typed_children_from_one_query(self):
        address = 0x810abc00
        stream = StringIO()
        view = DumpView(None, stream, (), None)
        view.core = SimpleNamespace(memory_chunks=lambda start, end: iter(((start, struct.pack('<2d', 1.0, 2.0)),)))
        root = dict(name='typed_pointer', available=True, scalar=address, byte_size=4, pointer=True,
                    children=[], child_count=1)
        for specifier, preview, options in (
            ('mf64', '0x810abc00 1.0000000000000000, 2.0000000000000000', {}),
            ('md', '0x810abc00  00000000 3ff00000 00000000 40000000', {}),
            ('2md', '0x810abc00  00000000 3ff00000 00000000 40000000', {'array_count': 2}),
            ('[width]md', '0x810abc00  00000000 3ff00000 00000000 40000000', {'array_bound': 'width'}),
        ):
            with self.subTest(specifier=specifier):
                stream.seek(0)
                stream.truncate()
                names = ('[0]', '[1]') if options else ('left', 'right')
                children = [dict(name=name, value=value) for name, value in zip(names, ('5', '-7'))]
                count = 2 if options else 1
                rows = [dict(root, children=children, child_count=2), dict(root, child_count=count)]
                with patch.object(view, 'gdb_query', side_effect=rows) as query:
                    view.stack('evaluate', f'--sdk-text "typed_pointer, {specifier}"')
                    direct = view.value_property(f'typed_pointer, {specifier}', sdk_text=True)
                self.assertEqual(stream.getvalue(), preview + f'\n  {names[0]}: 5\n  {names[1]}: -7\n')
                self.assertEqual(direct['child_count'], count)
                self.assertEqual(direct['children'], [])
                self.assertEqual(query.call_args_list, [
                    call('value', expression='typed_pointer', depth=0, radix=10, scalar='address',
                         sdk_context=True, sdk_text=True, collect_children=True, **options),
                    call('value', expression='typed_pointer', depth=0, radix=10, scalar='address',
                         sdk_context=True, **options),
                ])

    def test_watch_error_codes_preserve_user_display_ids_and_project_aliases(self):
        with TemporaryDirectory() as directory:
            table = Path(directory) / 'errors.csv'
            table.write_text('\ufeff"app,io",-2147418110,MISSING_ASSET\n'
                             '"app,io",0x80010002,MISSING_ASSET\n'
                             '0x80010002,SCE_ERROR_ERRNO_ENOENT\n'
                             '77,APP_ERROR\n', encoding='utf-8')
            view = DumpView(None, StringIO(), (), None)
            view.error_table = watch_error_table(table)

            def scalar(expression, **_):
                return dict(available=True, scalar=int(expression, 0), byte_size=4, pointer=False)

            with patch.object(view, 'gdb_query', side_effect=lambda mode, **fields: scalar(**fields)):
                row = view.value_property('-2147418110, hr')
                self.assertEqual(row['value'], 'MISSING_ASSET (0x80010002)')
                self.assertEqual(row['error_codes'], [
                    dict(display_id='app,io', name='MISSING_ASSET'),
                    dict(name='SCE_ERROR_ERRNO_ENOENT'),
                    dict(name='SCE_ERROR_ERRNO_FILE_NOT_FOUND'),
                ])
                self.assertEqual(view.value_property('77, hr')['error_codes'], [dict(name='APP_ERROR')])
                unknown = view.value_property('0xDEADBEEF, hr')
                self.assertEqual(unknown['value'], '0xDEADBEEF')
                self.assertNotIn('error_codes', unknown)
                self.assertEqual(view.value_property('0x80010002, x')['value'], '0x80010002')
            table.write_text('77,APP_ERROR\n0x100000000,TOO_LARGE\n', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, r'errors\.csv:2: Expected a signed or unsigned 32-bit error code'):
                watch_error_table(table)

    def test_stock_gdb_symbol_copy_omits_only_already_applied_debug_relocations(self):
        names = b'\0.text\0.debug_info\0.rela.debug_info\0.symtab\0.strtab\0.shstrtab\0'
        table, base = 0x200, 0x81000000
        image = bytearray(table + 7 * 40)
        ident = b'\x7fELF\x01\x01\x01' + bytes(9)
        struct.pack_into('<16sHHIIIIIHHHHHH', image, 0, ident, 0xfe04, 40, 1, base, 52, table,
                         0x5000000, 52, 32, 1, 40, 7, 6)
        struct.pack_into('<8I', image, 52, 1, 0x100, base, base, 4, 4, 5, 4)
        image[0x100:0x104] = b'\x00\xbf\x70\x47'
        struct.pack_into('<I', image, 0x104, base + 4)
        struct.pack_into('<IIi', image, 0x108, 0, (1 << 8) | 2, 4)
        struct.pack_into('<IIIBBH', image, 0x114 + 16, 0, 0, 0, 3, 0, 1)
        image[0x135:0x135 + len(names)] = names
        for index, (name, kind, flags, address, offset, size, link, info, stride) in enumerate((
            (b'.text', 1, 6, base, 0x100, 4, 0, 0, 0),
            (b'.debug_info', 1, 0, 0, 0x104, 4, 0, 0, 0),
            (b'.rela.debug_info', 4, 0, 0, 0x108, 12, 4, 2, 12),
            (b'.symtab', 2, 0, 0, 0x114, 32, 5, 2, 16),
            (b'.strtab', 3, 0, 0, 0x134, 1, 0, 0, 0),
            (b'.shstrtab', 3, 0, 0, 0x135, len(names), 0, 0, 0),
        ), 1):
            struct.pack_into('<10I', image, table + index * 40, names.index(name + b'\0'), kind, flags,
                             address, offset, size, link, info, 1, stride)

        with TemporaryDirectory() as temp:
            folder = Path(temp)
            source, projection = folder / 'stock.elf', folder / 'linked-debug.elf'
            source.write_bytes(image)
            self.assertEqual(gdb_symbol_file(source, projection), projection)
            removed = table + 3 * 40
            self.assertEqual(projection.read_bytes(), image[:removed] + bytes(40) + image[removed + 40:])
            self.assertEqual(source.read_bytes(), image)
            # An outstanding relocation must stay available to the normal loader.
            struct.pack_into('<I', image, 0x104, 0)
            source.write_bytes(image)
            self.assertEqual(gdb_symbol_file(source, projection), source)

    def test_saved_gdb_symbol_view_accepts_only_linked_arm_velf_addresses(self):
        names = b'\0.text\0.debug_info\0.rel.debug_info\0.symtab\0.strtab\0.shstrtab\0'
        table, base = 0x200, 0x81000000
        image = bytearray(table + 7 * 40)
        ident = b'\x7fELF\x01\x01\x01' + bytes(9)
        struct.pack_into('<16sHHIIIIIHHHHHH', image, 0, ident, 0xfe04, 40, 1, base, 52, table,
                         0x5000000, 52, 32, 1, 40, 7, 6)
        struct.pack_into('<8I', image, 52, 1, 0x100, base, base, 4, 4, 5, 4)
        image[0x100:0x104] = b'\x00\xbf\x70\x47'
        struct.pack_into('<IHIBI', image, 0x104, 11, 4, 0, 4, base + 1)
        struct.pack_into('<II', image, 0x118, 11, (1 << 8) | 2)
        struct.pack_into('<IIIBBH', image, 0x120 + 16, 0, base + 1, 4, 0x12, 0, 1)
        image[0x144:0x144 + len(names)] = names
        for index, (name, kind, flags, address, offset, size, link, info, stride) in enumerate((
            (b'.text', 1, 6, base, 0x100, 4, 0, 0, 0),
            (b'.debug_info', 1, 0, 0, 0x104, 15, 0, 0, 0),
            (b'.rel.debug_info', 9, 0x40, 0, 0x118, 8, 4, 2, 8),
            (b'.symtab', 2, 0, 0, 0x120, 32, 5, 2, 16),
            (b'.strtab', 3, 0, 0, 0x140, 1, 0, 0, 0),
            (b'.shstrtab', 3, 0, 0, 0x144, len(names), 0, 0, 0),
        ), 1):
            struct.pack_into('<10I', image, table + index * 40, names.index(name + b'\0'), kind, flags,
                             address, offset, size, link, info, 1, stride)

        with TemporaryDirectory() as temp:
            folder = Path(temp)
            source, projection = folder / 'vita.elf', folder / 'debug.elf'
            source.write_bytes(image)
            self.assertEqual(gdb_symbol_file(source, projection), projection)
            self.assertEqual(projection.read_bytes(), image[:16] + b'\x02\x00' + image[18:])
            self.assertEqual(source.read_bytes(), image)
            for label, fmt, address, value in (
                ('relative function symbol', '<I', 0x134, 1),
                ('unapplied debug relocation', '<I', 0x104 + 11, 0),
                ('malformed DWARF 5 compile unit', '<H', 0x108, 5),
            ):
                with self.subTest(label):
                    invalid = bytearray(image)
                    struct.pack_into(fmt, invalid, address, value)
                    source.write_bytes(invalid)
                    self.assertEqual(gdb_symbol_file(source, projection), source)
            dwarf5 = bytearray(image)
            struct.pack_into('<IHBBIBI', dwarf5, 0x104, 13, 5, 1, 4, 0, 1, base + 1)
            struct.pack_into('<I', dwarf5, 0x118, 13)
            struct.pack_into('<I', dwarf5, table + 2 * 40 + 20, 17)
            source.write_bytes(dwarf5)
            self.assertEqual(gdb_symbol_file(source, projection), projection)
            self.assertEqual(projection.read_bytes(), dwarf5[:16] + b'\x02\x00' + dwarf5[18:])

    def test_private_saved_unwind_code_requires_matching_velf_and_excludes_conflicts(self):
        linked, base = 0x81000000, 0x81045000
        load = SimpleNamespace(kind=1, address=linked, flags=5, memsz=16)
        text = SimpleNamespace(kind=1, flags=6, address=linked, size=16, offset=0)
        rel = SimpleNamespace(kind=0x60000000, offset=16, filesz=12, size=12)
        image = SimpleNamespace(sections={'.text': text, '.sce.rel': rel}, loads=[load],
                                segments=[load, rel], mapped=lambda section, part: section is text and part is load,
                                data=b'\x02\x46\x10\x46' * 4 + struct.pack('<III', 10 << 8, 0, 8))
        module = dict(fingerprint=123, segments=[dict(start=base, size=16, attributes=5)])
        symbols = SimpleNamespace(elf=Path('/fixture'), ranges=[(base, base + 16, linked - base)])
        core = Core.__new__(Core)
        core.segments = [Segment(base + 4, b'\xa5\xa5', 5)]
        with patch('parse_core.Elf', return_value=image), patch('parse_core.sdk_elf_fingerprint', return_value=123) as fid, \
                patch('coreview_gdb.linked_dwarf_versions', return_value={5}), \
                patch('core_disassembly.elf_code_ranges', return_value=[CodeRange(linked, linked + 16, 'thumb')]):
            overlay = saved_gdb_unwind_code(core, [module], module, symbols, (base + 1, base + 5, base + 9))
            self.assertEqual([(s.address, s.data, s.flags) for s in overlay], [(base, b'\x02\x46\x10\x46', 5)])
            self.assertEqual(core.read(base + 4, 2), b'\xa5\xa5')
            self.assertIsNone(core.read(base, 4))
            self.assertIsNone(core.read(base + 6, 2))
            fid.return_value = 124
            self.assertFalse(saved_gdb_unwind_code(core, [module], module, symbols, (base + 1,)))
            fid.return_value = 123
            image.data = image.data[:16] + struct.pack('<III', (10 << 8) | 1, 0, 8)
            self.assertFalse(saved_gdb_unwind_code(core, [module], module, symbols, (base + 1,)))

    def test_legacy_watch_string_accepts_scalar_without_reading_saved_memory(self):
        output = StringIO()
        view = DumpView(None, output, (), None)
        view.core = Mock()
        with patch.object(view, 'gdb_query') as query:
            query.side_effect = [dict(scalar=0x61000030, byte_size=4, pointer=False, character_signed=True,
                                      available=True, children=[], child_count=0),
                                 dict(scalar=0x61000040, byte_size=4, pointer=False, character_signed=True,
                                      available=True, children=[], child_count=0)]
            view.stack('evaluate', '"0x61000030, ssj"')
            number = view.value_property('0x61000040, sej', sdk_text=True, no_auto_expand=True)
        self.assertEqual(output.getvalue(), "48 '0'\n")
        self.assertEqual((number['value'], number['format']), ('64', 'c'))
        view.core.read.assert_not_called()
        view.core.memory_chunks.assert_not_called()
        self.assertEqual(query.call_args_list, [
            call('value', expression='0x61000030', depth=0, radix=10, scalar='character_or_pointer'),
            call('watch-utf8', expression='0x61000040', sdk_text=True, string_encoding='euc_jp'),
        ])

    def test_sdk_explicit_utf8_prints_the_original_quotes_and_control_bytes(self):
        output = StringIO()
        view = DumpView(None, output, (), None)
        view.core = Mock()
        view.core.read.return_value = bytes((2,))
        rendered = '"\x02D\x01"'
        row = dict(name='ptr', type='char*', value=rendered, available=True, children=[],
                   child_count=1, string_address=0x81064dd0, string_extent=None,
                   first_index=None, character_signed=True, character_type='char')
        with patch.object(view, 'gdb_query', return_value=row) as query:
            view.stack('evaluate', '--sdk-text "ptr, s8"')
        query.assert_called_once_with('watch-utf8', expression='ptr', sdk_text=True)
        view.core.memory_chunks.assert_not_called()
        view.core.read.assert_called_once_with(0x81064dd0, 1)
        self.assertEqual(output.getvalue(), rendered + "\n  *: 2 ''\n")

    def test_sdk_explicit_utf8_children_start_at_the_requested_index_and_stop_at_extent(self):
        output = StringIO()
        view = DumpView(None, output, (), None)
        view.core = Mock()
        view.core.read.side_effect = [b'A', None]
        with patch.object(view, 'gdb_query') as query:
            query.side_effect = lambda *_, **__: dict(
                name='characters', type='char [122]', value=None, available=True, children=[],
                child_count=122, string_address=0x81064dd0, string_extent=122,
                first_index=0, character_signed=True, character_type='char')
            view.property_children('children', '--sdk-text --radix 16 "characters, s8" 120 64')
            page = json.loads(output.getvalue())
            self.assertEqual((page['count'], page['first']), (122, 120))
            self.assertEqual([row['name'] for row in page['children']], ['[120]', '[121]'])
            self.assertEqual([row['value'] for row in page['children']], ["0x41 'A'", None])
            with self.assertRaisesRegex(ValueError, 'Unavailable property child index 122'):
                view.property_children('child', '--sdk-text "characters, s" 122')
        self.assertEqual(query.call_args_list, [
            call('watch-utf8', expression='characters', sdk_text=True, preview=False),
            call('watch-utf8', expression='characters', sdk_text=True, preview=False),
        ])
        self.assertEqual(view.core.read.call_args_list, [call(0x81064e48, 1), call(0x81064e49, 1)])
        view.core.memory_chunks.assert_not_called()

    def test_sdk_explicit_utf16_children_read_only_requested_complete_units(self):
        output = StringIO()
        view = DumpView(None, output, (), None)
        view.core = Mock()
        view.core.read.side_effect = [b'B\0', None]
        with patch.object(view, 'gdb_query') as query:
            query.side_effect = lambda *_, **__: dict(
                name='wide', type='_Wchart [122]', value=None, available=True, children=[],
                child_count=122, string_address=0x81064dd0, string_extent=244, first_index=0,
                character_signed=False, character_type='_Wchart')
            view.property_children('children', '--sdk-text --radix 16 "wide, su" 120 64')
            page = json.loads(output.getvalue())
            self.assertEqual((page['count'], page['first']), (122, 120))
            self.assertEqual([row['name'] for row in page['children']], ['[120]', '[121]'])
            self.assertEqual([row['value'] for row in page['children']], ["0x0042 L'B'", None])
            self.assertFalse(page['children'][1]['available'])
            with self.assertRaisesRegex(ValueError, 'Unavailable property child index 122'):
                view.property_children('child', '--sdk-text "wide, su" 122')
        self.assertEqual(query.call_args_list, [call('watch-utf16', expression='wide', sdk_context=True)] * 2)
        self.assertEqual(view.core.read.call_args_list, [call(0x81064ec0, 2), call(0x81064ec2, 2)])
        view.core.memory_chunks.assert_not_called()

    def test_watch_character_uses_the_stock_low_byte_and_display_signedness(self):
        for value, signed, radix, expected in (
            (321, True, 10, "65 'A'"),
            (256, True, 10, '0'),
            (10, True, 10, "10 ''"),
            (128, True, 10, "-128 '€'"),
            (128, False, 10, "128 '€'"),
            (129, False, 10, "129 '\x81'"),
            (39, True, 10, "39 '''"),
            (92, True, 16, "0x5C '\\'"),
        ):
            self.assertEqual(watch_character(value, signed, radix), expected)

    def test_sdk_explicit_character_uses_the_declared_stock_type_name(self):
        class Type:
            def __init__(self, name, code, size, target=None):
                self.name, self.code, self.sizeof, self.target = name, code, size, target

            def __str__(self):
                return self.name

            def strip_typedefs(self):
                return self.target or self

            def unqualified(self):
                return self

        gdb = SimpleNamespace(TYPE_CODE_CHAR=1, TYPE_CODE_INT=2, TYPE_CODE_ARRAY=3, TYPE_CODE_PTR=4,
                              TYPE_CODE_STRUCT=5, TYPE_CODE_UNION=6, TYPE_CODE_TYPEDEF=7, error=RuntimeError)
        request = dict(scalar='character')
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        signed = Type('signed char', gdb.TYPE_CODE_CHAR, 1)
        for declared, name in (
            (signed, 'char'),
            (Type('unsigned char', gdb.TYPE_CODE_INT, 1), 'unsigned char'),
            (Type('int', gdb.TYPE_CODE_INT, 4), 'int'),
            (Type('ByteAlias', gdb.TYPE_CODE_TYPEDEF, 1, signed), 'ByteAlias'),
        ):
            value = SimpleNamespace(type=declared, address=None, is_optimized_out=False)
            with self.subTest(type=declared.name):
                request['sdk_context'] = False
                self.assertEqual(query['value_details']('arg', value, 0, render=False)['type'], declared.name)
                request['sdk_context'] = True
                self.assertEqual(query['value_details']('arg', value, 0, render=False)['type'], name)

    def test_watch_integral_width_overrides_match_stock_signedness(self):
        for value, size, suffix, expected in (
            (0xffffffff, 4, 'd', '-1'),
            (-4294967297, 8, 'i', '-4294967297'),
            (0x1234fffe, 4, 'hi', '-2'),
            (-2, 2, 'li', '-2'),
            (254, 1, 'hi', '254'),
            (-2, 8, 'u', '18446744073709551614'),
            (-2, 1, 'hu', '254'),
            (0x12345678fffffffe, 8, 'lu', '4294967294'),
            (-2, 1, 'ho', '0o376'),
            (0x12345678fffffffe, 8, 'lo', '0o37777777776'),
        ):
            with self.subTest(suffix=suffix, value=value, size=size):
                self.assertEqual(watch_expression(f'value, {suffix}'), ('value', suffix))
                self.assertEqual(watch_integer(value, size, suffix), expected)

    def test_watch_float_scalar_preserves_stock_precision_and_integer_bit_patterns(self):
        view = DumpView(None, StringIO(), [], None)
        for suffix, scalar, size, bit_pattern, expected in (
            ('f', 1.234567890123, 8, False, '1.23456789'),
            ('e', -0.0, 8, False, '-0.00000000e+000'),
            ('g', 1.2e-9, 8, False, '1.2e-009'),
            ('hf', 0x3e00, 2, True, '1.5000'),
            ('f', -1090519040, 4, True, '-0.50000000'),
            ('e', 0xff800000, 4, True, '-INF'),
            ('g', 0x3ff8000000000000, 8, True, '1.5'),
        ):
            with self.subTest(suffix=suffix, scalar=scalar):
                data = dict(available=True, scalar=scalar, byte_size=size, pointer=False)
                if bit_pattern:
                    data['float_bits'] = True
                with patch.object(view, 'gdb_query', return_value=data) as query:
                    row = view.value_property(f'value, {suffix}')
                query.assert_called_once_with('value', expression='value', depth=0, radix=10, scalar='float')
                self.assertEqual(row['value'], expected)
                self.assertNotIn('float_bits', row)
        with patch.object(view, 'gdb_query', return_value=dict(available=True, scalar=0.0, byte_size=8, pointer=False)):
            self.assertEqual(view.value_property('-0.0, f')['value'], '-0.00000000')
        signal = dict(available=True, scalar=0x7f800001, byte_size=4, pointer=False,
                      float_bits=True, float_bits_special='SNaN')
        with patch.object(view, 'gdb_query', return_value=signal):
            self.assertEqual(view.value_property('value, hf', sdk_text=True),
                             dict(available=True, value='SNaN', format='hf'))

    def test_watch_memory_formats_only_the_captured_prefix_in_stock_groups(self):
        view = DumpView(None, StringIO(), (), None)
        address = 0x8105eef0
        spans = [(address, memoryview(bytes.fromhex('10b582b0041c00'))),
                 (address + 8, memoryview(b'not contiguous'))]
        view.core = Mock()
        view.core.memory_chunks.side_effect = lambda *_: iter(spans)
        for mode, expected in (
            ('m', '0x8105eef0  10 b5 82 b0 04 1c 00 .µ‚°...'),
            ('ma', '0x8105eef0  .µ‚°...'),
            ('mw', '0x8105eef0  b510 b082 1c04'),
            ('md', '0x8105eef0  b082b510'),
            ('mq', '0x8105eef0 '),
            ('mu', '0x8105eef0  b510 b082 1c04 딐낂ᰄ'),
        ):
            with self.subTest(mode=mode):
                view.core.memory_chunks.reset_mock()
                with patch.object(view, 'gdb_query', return_value=dict(available=True, scalar=address,
                                                                      byte_size=4, pointer=False)) as evaluate:
                    displayed = view.value_property(f'address, {mode}', radix=16)
                self.assertEqual((displayed['format'], displayed['value']), (mode, expected))
                evaluate.assert_called_once_with('value', expression='address', depth=0, radix=16, scalar='integer')
                view.core.memory_chunks.assert_called_once_with(address, address + (64 if mode == 'ma' else 16))
        with patch.object(view, 'gdb_query',
                          side_effect=lambda *_, **__: dict(available=True, scalar=0, byte_size=4, pointer=True)):
            self.assertEqual(view.value_property('null_pointer, md')['value'], '0x00000000 <Bad Ptr>')
            self.assertEqual(view.value_property('null_pointer, na md', sdk_text=True)['value'], '<Bad Ptr>')
        self.assertEqual(watch_expression('(first, m)'), ('(first, m)', None))
        self.assertEqual(watch_expression('address, na m'), ('address, na m', None))
        self.assertEqual(watch_expression('address, na', sdk_text=True), ('address', 'na'))
        for suffix, mode, expected in (
            ('nam', 'm', '10 b5 82 b0 04 1c 00 .µ‚°...'),
            ('na ma', 'ma', ' .µ‚°...'),
            ('na\tmw', 'mw', 'b510 b082 1c04'),
            ('na md', 'md', 'b082b510'),
            ('na mq', 'mq', ''),
            ('na mu', 'mu', 'b510 b082 1c04 딐낂ᰄ'),
        ):
            with self.subTest(suffix=suffix):
                view.core.memory_chunks.reset_mock()
                with patch.object(view, 'gdb_query', return_value=dict(available=True, scalar=address,
                                                                      byte_size=4, pointer=False)):
                    displayed = view.value_property(f'address, {suffix}', sdk_text=True)
                self.assertEqual((displayed['format'], displayed['value']), (f'na {mode}', expected))
                view.core.memory_chunks.assert_called_once_with(address, address + (64 if mode == 'ma' else 16))

    def test_utf8_watch_array_bounds_both_text_and_child_reads(self):
        view = DumpView(None, StringIO(), [], None)
        address = 0x81000000
        content = b'stock'
        view.core = Mock()
        view.core.memory_chunks.return_value = [(address, memoryview(content))]
        view.core.read.side_effect = lambda at, length: content[at - address:at - address + length]
        row = dict(name='text', type='char [5]', address=address, child_count=5, children=[],
                   available=True, value=None, string_address=address, string_extent=5, first_index=0,
                   character_type='char', character_signed=True)
        with patch.object(view, 'gdb_query', return_value=row):
            result = view.value_property('text, s8')
        self.assertEqual(result['value'], 'stock')
        self.assertEqual(result['child_count'], 5)
        self.assertEqual([child['value'] for child in result['children']],
                         ["115 's'", "116 't'", "111 'o'", "99 'c'", "107 'k'"])
        view.core.memory_chunks.assert_called_once_with(address, address + 5)
        self.assertEqual(view.core.read.call_args_list, [call(address + i, 1) for i in range(5)])

    def test_watch_stacktrace_keeps_only_labels_found_in_the_saved_unwind_table(self):
        view = DumpView(None, StringIO(), [], None)
        view.info = {'modules': [dict(name='fixture.elf', segments=[dict(start=0x1000, size=0x100)],
                                     unwind=dict(exidx_start=0x2000, exidx_end=0x2010))]}
        entries = struct.pack('<4I', (0x1010 - 0x2000) & 0x7fffffff, 1,
                              (0x1020 - 0x2008) & 0x7fffffff, 1)
        view.core = SimpleNamespace(read=lambda address, size: entries if (address, size) == (0x2000, 16) else None)
        for scalar, pointer, expected in (
            (0x101e, False, '0x0000101e {fixture.elf!function_starting_at_0x00001010}'),
            (0x1010, True, '0x00001010 {fixture.elf!function_starting_at_0x00001010}'),
            (0, True, '0x00000000'),
        ):
            with self.subTest(scalar=scalar, pointer=pointer):
                data = dict(available=True, scalar=scalar, byte_size=4, pointer=pointer, children=[], child_count=0)
                with patch.object(view, 'gdb_query', return_value=data) as query:
                    result = view.value_property('address, stackTrace')
                query.assert_called_once_with('value', expression='address', depth=0, radix=10, scalar='integer')
                self.assertEqual(result['value'], expected)
                self.assertEqual(result['format'], 'stacktrace')
                self.assertEqual(result['children'], [])

    def test_watch_stacktrace_looks_up_the_literal_pc_in_the_bound_elf(self):
        output = StringIO()
        view = DumpView(None, output, [], None)
        module = dict(uid=1, name='fixture', segments=[dict(start=0x81002000, size=0x100)])
        elf = Path('fixture.elf')
        view.info = {'modules': [module]}
        view.module_symbols = {1: elf}
        view.symbols = [(elf, SimpleNamespace(ranges=[(0x81002000, 0x81002100, -0x2000)]))]
        with patch('psp2coreview.watch_source_function', return_value='probe(int) Line 5') as lookup:
            self.assertEqual(view.watch_stacktrace(0x81002001), '0x81002001 {fixture!probe(int) Line 5}')
        lookup.assert_called_once_with(elf, 0x81000001)

    def test_watch_source_line_does_not_bridge_dwarf_sequences(self):
        sequence = [SimpleNamespace(state=SimpleNamespace(address=pc, line=line, end_sequence=end))
                    for pc, line, end in ((0x1000, 5, False), (0x1008, 7, False), (0x1010, 7, True),
                                          (0x1020, 9, False), (0x1030, 9, True))]
        program = SimpleNamespace(get_entries=lambda: sequence)
        for pc, expected in ((0x1000, 5), (0x1007, 5), (0x1008, 7), (0x1010, None),
                             (0x1018, None), (0x1020, 9)):
            self.assertEqual(watch_source_line(program, pc), expected)

    def test_linked_inline_frame_honors_boundary_and_has_no_gdb_context(self):
        output = StringIO()
        view = DumpView(None, output, [], None)
        module = dict(uid=1, name='fixture')
        path = Path('fixture.elf')
        view.info = {'modules': [module]}
        view.module_symbols = {1: path}
        view.symbols = [(path, SimpleNamespace(ranges=[(0x2000, 0x2100, -0x1000)]))]
        scopes = {path: ((0x1000, 0x1020, 'probe', ((0x1000, 0x1020, 'source.c', 5),)),)}
        frame = dict(index=3, pc=0x2000, function='caller', module=module)
        self.assertIsNone(view.linked_inline_frame(frame, module, scopes, return_address=True))
        inline = view.linked_inline_frame(frame, module, scopes, return_address=False)
        self.assertEqual((inline['index'], inline['flags'], inline['annotation']), (None, 0, None))
        self.assertEqual(inline['source'], dict(filename='source.c', local_file=None, line=5,
                                                pc_start=0x2000, pc_end=0x2020))
        rows = [dict(inline, sdk_index=0), dict(frame, sdk_index=1, flags=0, has_debug_info=True)]
        self.assertEqual(view.current_frame(rows), 3)
        with patch.object(view, 'frame_rows', return_value=rows), patch.object(view, 'gdb') as gdb:
            self.assertTrue(view.run('stack frame sdk:0', Path('.')))
        gdb.assert_not_called()
        self.assertEqual(view.frame, 3)
        self.assertEqual(json.loads(output.getvalue())['sdk_function_name'], '[Inline Function] probe')

    def test_saved_target_ids_are_case_insensitive_and_require_original_dump(self):
        header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01',
                             4, 40, 1, 0, 52, 0, 0, 52, 32, 0, 0, 0, 0)
        output = StringIO()
        events = []
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            first, second = folder / 'first.psp2dmp', folder / 'second dump.psp2dmp'
            first.write_bytes(header)
            second.write_bytes(header)
            view = DumpView(folder, output, [], None, load_events=events.append)
            identity, other = 'a' * 32, 'b' * 32
            view.execute('coredump', f'load --hardware-id {identity.upper()} {first.name}', folder)
            self.assertEqual([(row['hardware_id'], row['percent']) for row in events],
                             [(identity, 0), (identity, 99), (identity, 100)])
            with self.assertRaisesRegex(ValueError, 'already registered'):
                view.execute('coredump', f'load --hardware-id {identity} "{second.name}"', folder)
            with self.assertRaisesRegex(ValueError, '32-digit hexadecimal'):
                view.execute('coredump', 'target not-a-target-id', folder)
            self.assertEqual(view.target_id, identity)
            view.execute('coredump', f'load --hardware-id {other} "{second.name}"', folder)
            self.assertEqual(view.target_id, other)
            view.execute('coredump', f'target {identity.upper()}', folder)
            self.assertEqual(view.target_id, identity)
            self.assertEqual(json.loads(output.getvalue())['path'], str(first.resolve()))
            second.write_bytes(header + b'changed')
            with self.assertRaisesRegex(ValueError, 'changed after registration'):
                view.execute('coredump', f'target {other}', folder)
            self.assertEqual(view.dump_path, first.resolve())
            self.assertEqual(events[-1]['percent'], 99)
            view.execute('coredump', f'delete {identity}', folder)
            self.assertIsNone(view.info)
            self.assertTrue(first.exists())
            with self.assertRaisesRegex(ValueError, 'No saved target'):
                view.execute('coredump', f'target {identity}', folder)

    def test_stock_saved_load_milestones_are_opt_in_and_skip_incomplete_streams(self):
        header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01',
                             4, 40, 1, 0, 52, 0, 0, 52, 32, 0, 0, 0, 0)
        compressor = zlib.compressobj(wbits=16 + zlib.MAX_WBITS)
        compressed = compressor.compress(header) + compressor.flush()
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            for name, data, sdk_percent in (('raw', header, [0, 50]), ('gzip', compressed, [0, 50]),
                                            ('incomplete', compressed[:-5], [0])):
                with self.subTest(name=name):
                    path = folder / f'{name}.psp2dmp'
                    path.write_bytes(data)
                    sdk = []
                    raw = []
                    view = DumpView(folder, StringIO(), [], None, load_events=raw.append,
                                    sdk_load_events=sdk.append)
                    view.load_snapshot(path, 'a' * 32)
                    self.assertEqual([row['percent'] for row in sdk], sdk_percent)
                    self.assertEqual([row['percent'] for row in raw], [0, 99, 100])
                    self.assertTrue(all(row['task'] == 'Loading' and row['request_id'] == 0 for row in sdk))
                    self.assertEqual([row['phase'] for row in sdk], ['stream_start', 'stream_complete'][:len(sdk)])

    def test_saved_core_requires_arm_core_fields_in_plain_and_gzip_inputs(self):
        for kind, machine in ((4, 40), (2, 40), (4, 3)):
            header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01',
                                 kind, machine, 1, 0, 52, 0, 0, 52, 32, 0, 0, 0, 0)
            compressor = zlib.compressobj(wbits=16 + zlib.MAX_WBITS)
            compressed = compressor.compress(header) + compressor.flush()
            for data in (header, compressed):
                with self.subTest(kind=kind, machine=machine, byte_count=len(data)):
                    if (kind, machine) == (4, 40):
                        self.assertEqual(Core(data).notes, [])
                    else:
                        with self.assertRaisesRegex(ValueError, 'not a little-endian ARM ELF32 core dump'):
                            Core(data)

    def test_native_core_identity_uses_the_filename_only_as_advisory_metadata(self):
        pid = 0x52edb
        program = 'demo-worker.self'
        process_path = 'host0:' + 'capture\\build/' + program
        raw_path = process_path.encode() + b'\0'
        process = bytearray(92)
        struct.pack_into('<I', process, 8, pid)
        struct.pack_into('<I', process, 88, len(raw_path))
        process += raw_path + bytes(-len(raw_path) % 4)
        name = b'PROCESS_INFO\0'
        note = struct.pack('<3I', len(name), len(process), 0x1002) + name + bytes(-len(name) % 4) + process
        header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01',
                             4, 40, 1, 0, 52, 0, 0x05000000, 52, 32, 1, 0, 0, 0)
        native = header + struct.pack('<8I', 4, 84, 0, 0, len(note), 0, 0, 4) + note
        expected = dict(kind='process', epoch=1795208017, pid=pid, program=program, temporary=True)
        with TemporaryDirectory() as work:
            for filename, identity, matches in (
                (f'psp2core-1795208017-0x{pid:010x}-{program}.psp2dmp.tmp', expected, True),
                (f'psp2core-1795208017-0x{pid + 1:010x}-{program}.psp2dmp',
                 dict(expected, pid=pid + 1, temporary=False), False),
                ('psp2core-1795208017-GPUCRASH.psp2dmp',
                 dict(expected, kind='gpu-crash', pid=None, program=None, temporary=False), None),
                ('backup copied.bin', None, None),
                (f'psp2core-9999999999-0x{pid:010x}-{program}.psp2dmp', None, None),
            ):
                with self.subTest(filename=filename):
                    saved = Path(work) / filename
                    saved.write_bytes(native)
                    output = StringIO()
                    with redirect_stdout(output):
                        self.assertEqual(parse_core_main([str(saved), '--native-identity']), 0)
                    self.assertEqual(json.loads(output.getvalue()),
                                     dict(basename=filename, native_filename=identity,
                                          process=dict(pid=pid, path=process_path, program=program),
                                          filename_matches_process=matches, salvage=None))

    def test_saved_core_salvage_keeps_the_prefix_only_for_an_incomplete_native_extent(self):
        header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01',
                             4, 40, 1, 0, 52, 0, 0x05000000, 52, 32, 3, 0, 0, 0)
        first = len(header) + 3 * 32
        name = b'COREFILE_INFO'.ljust(16, b'\0')
        accepted = struct.pack('<3I', len(name), 4, 0x1000) + name + bytes(4)
        refused = struct.pack('<3I', 0, 64, 0x1001)
        second = first + len(accepted)
        available = second + len(refused)
        table = (struct.pack('<8I', 4, first, 0, 0, len(accepted), 0, 0, 4)
                 + struct.pack('<8I', 4, second, 0, 0, len(refused), 0, 0, 4)
                 + struct.pack('<8I', 1, available, 0x81000000, 0x81000000, 4, 4, 7, 4))
        prefix = header + table + accepted + refused
        with self.assertRaisesRegex(ValueError, 'extends past its segment'):
            Core(prefix)
        with self.assertRaisesRegex(ValueError, 'extends past its segment'):
            Core(prefix + bytes(4), salvage_incomplete=True)
        with patch('sys.stderr', new=StringIO()) as diagnostic:
            recovered = Core(prefix, salvage_incomplete=True)
        self.assertIn('Ignored 2 remaining headers', diagnostic.getvalue())
        self.assertEqual([note.name for note in recovered.notes], ['COREFILE_INFO'])
        self.assertEqual(recovered.segments, [])
        self.assertEqual(recovered.salvage, dict(incomplete=True, available_elf_bytes=available,
                                                declared_elf_end=available + 4, first_unread_header=1,
                                                first_unread_offset=second, remaining_headers=2,
                                                recovered_notes=1, recovered_segments=0, gzip_complete=None))

    def test_stock_core_progress_uses_header_index_and_stops_projecting_unsupported_headers(self):
        header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01',
                             4, 40, 1, 0, 52, 0, 0x05000000, 52, 32, 4, 0, 0, 0)
        null = bytes(32)
        unsupported = struct.pack('<8I', 2, 0, 0, 0, 0, 0, 0, 4)
        for data, remaining in ((header + null * 4, [62, 75, 87]),
                                (header + null * 2 + unsupported + null, [62])):
            with self.subTest(remaining=remaining):
                events = []
                Core(data, sdk_progress=lambda phase, percent: events.append((phase, percent)))
                self.assertEqual(events, [('stream_complete', 50)] +
                                 [('program_headers', percent) for percent in remaining])

    def test_stock_core_progress_replays_buffered_plain_and_gzip_cursors(self):
        header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01',
                             4, 40, 1, 0, 52, 0, 0x05000000, 52, 32, 0, 0, 0, 0)
        plain = header + bytes(700000 - len(header))
        compressor = zlib.compressobj(level=0, wbits=16 + zlib.MAX_WBITS)
        gzip = compressor.compress(plain) + compressor.flush()
        for data, cursors in ((plain, [(9, 131072), (28, 393216), (46, 655360)]),
                              (gzip, [(28, 393216), (46, 655360)])):
            with self.subTest(source_size=len(data)):
                events = []
                Core(data, sdk_progress=lambda phase, percent, **source: events.append((phase, percent, source)))
                self.assertEqual(events, [
                    ('stream_read', percent, {'source_cursor': cursor, 'source_size': len(data)})
                    for percent, cursor in cursors
                ] + [('stream_complete', 50, {})])

    def test_saved_unwind_find_function_with_signed_low_address(self):
        core = Core.__new__(Core)
        start = 0x2000
        code = (0x1041, 0x1051)
        entries = b''.join(struct.pack('<II', (function - (start + index * 8)) & 0x7fffffff, 1)
                           for index, function in enumerate(code))
        core.segments = [Segment(start, entries, 4)]
        unwind = dict(exidx_start=start, exidx_end=start + len(entries))
        self.assertEqual(unwind_function_start(core, unwind, {'start': 0x1000}, 0x104b), 0x1040)
        self.assertIsNone(unwind_function_start(core, unwind, {'start': 0x1000}, 0x103f))
        self.assertIsNone(unwind_function_start(core, unwind, {'start': 0x1000}, 0x1050))

    def test_document_context_widens_non_statement_rows_in_the_same_scope(self):
        first = SimpleNamespace(line=5, pc=0x1004, is_stmt=True)
        current = SimpleNamespace(line=8, pc=0x1008, is_stmt=False)
        basename = 'source.c'
        symtab = SimpleNamespace(filename=basename, fullname=lambda: '/source/' + basename,
                                 linetable=lambda: (first, current))
        sal = SimpleNamespace(symtab=symtab, line=current.line, pc=current.pc, last=0x100c)
        frame = SimpleNamespace(find_sal=lambda: sal)
        for same_scope, statement, expected, end in ((True, True, 8, 0x100c), (True, False, 6, 0x100c),
                                                     (False, False, 8, 0x100c), (True, True, 8, None)):
            current.is_stmt = statement
            sal.last = end
            function = lambda name: SimpleNamespace(start=0x1000, end=0x1010,
                                                     function=SimpleNamespace(linkage_name=name))
            gdb = SimpleNamespace(selected_frame=lambda: frame, error=ValueError,
                                  block_for_pc=lambda pc: function('a' if same_scope or pc == first.pc else 'b'))
            captured = StringIO()
            with patch.dict(sys.modules, {'gdb': gdb}), redirect_stdout(captured):
                exec(GDB_QUERY, dict(request={'mode': 'source'}, result_marker=RESULT))
            record = gdb_query_result(captured.getvalue())
            self.assertEqual(record['pc_end'], end)
            self.assertEqual(record['source_range'], dict(begin=dict(line=expected, column=0),
                                                           end=dict(line=8, column=-1)))

    def test_snapshot_state_does_not_consume_an_event_index(self):
        snapshot = dict(kind='snapshot', agent='NGS Synth Trace', event='Voice', node=5, parent=1,
                        node_state=0, timestamp=12, dotnet_time=12,
                        properties=[dict(id=3, name='ActiveState', value=1)])
        update = dict(snapshot, kind='event', timestamp=1, dotnet_time=13, properties=[])
        result = ngs_graph((snapshot, update), at_event=0)
        self.assertEqual(result['event_index'], 0)
        self.assertEqual(result['nodes'][0]['first_event'], -1)
        self.assertEqual(property_history((snapshot, update), [(5, 3)], 0)[0]['current'], 1)

    def test_property_history_uses_snapshot_creation_defaults_and_active_teardown(self):
        profile = dict(kind='profile', agent_id=1, events={3: dict(properties={
            3: dict(name='ActiveState', type=3),
            4: dict(name='WetGain', type=7, default='0.1'),
        })})
        snapshot = dict(kind='snapshot', agent_id=1, event_id=3, node=5, node_state=0, dotnet_time=90,
                        creation_ticks=45, properties=[])

        def update(ticks, value):
            return dict(snapshot, kind='event', dotnet_time=ticks,
                        properties=[dict(id=3, name='ActiveState', value=value)])

        teardown = dict(snapshot, kind='event', dotnet_time=120, node_state=1)
        update_after = dict(update(125, 2), agent_id=20)
        records = [profile, snapshot, update(100, 1), update(103, 1), update(103, 3), teardown, update_after]
        active, gain = property_history(records, [(5, 3), (5, 4)])
        self.assertEqual([(point['event_index'], point['dotnet_ticks'], point['value']) for point in active['points']],
                         [(-1, 45, 2147483647), (0, 100, 1), (2, 103, 3), (3, 120, 0)])
        self.assertEqual(active['current'], 0)
        self.assertFalse(active['node_present'])
        self.assertEqual(gain['current'], struct.unpack('<f', struct.pack('<f', .1))[0])
        self.assertEqual([point['event_index'] for point in gain['points']], [-1])
        self.assertEqual(property_history(records, [(5, 3)], 1)[0]['current'], 1)
        selected = property_history(records, [(5, 3), (5, 4), (5, 3)], at_seconds=3e-7)
        self.assertEqual([line['current'] for line in selected], [3, gain['current']])
        self.assertTrue(all(line['node_present'] for line in selected))
        after = property_history(records, [(5, 3)], at_seconds=2e-6)
        self.assertEqual((after[0]['current'], after[0]['node_present']), (0, False))

    def test_synth_explorer_filter_uses_typed_bypass_name_and_voice_activity(self):
        synth, module, pcm = 'NGS Synth Trace', 'NGS Module Trace', 'NGS PCM Audio Capture'
        profiles = [dict(kind='profile', agent_id=3, events={
            7: dict(properties={2: dict(name='Cycles', type=3), 9: dict(name='BypassFlag', type=1, default='1')}),
            8: dict(properties={2: dict(name='Cycles', type=3)}),
        })]

        def row(agent, event, ticket, event_id, node, parent, *properties):
            return dict(kind='event', agent=agent, event=event, agent_id=ticket, event_id=event_id,
                        node=node, parent=parent, node_state=0, timestamp=node * 100, dotnet_time=node,
                        properties=[dict(id=key, name=name, value=value) for key, name, value in properties])

        records = [*profiles, row(synth, 'Voice', 1, 3, 10, 0, (3, 'ActiveState', 1), (2, 'PauseState', 2)),
                   row(synth, 'Voice', 1, 3, 11, 0, (3, 'ActiveState', 0)),
                   row(module, 'Distortion', 3, 7, 12, 10),
                   row(module, 'Distortion', 3, 7, 13, 10, (2, 'Cycles', 18), (9, 'BypassFlag', 0)),
                   row(module, 'Unknown', 3, 8, 14, 10, (2, 'Cycles', 18)),
                   row(pcm, 'PCM Sink Register', 4, 2, 15, 13),
                   row(pcm, 'PCM Source Update', 4, 3, 16, 12),
                   row(module, 'Distortion', 3, 7, 17, 11, (9, 'BypassFlag', 0))]
        nodes = ngs_graph(records)['nodes']
        by_id = {node['node']: node for node in nodes}
        self.assertTrue(by_id[10]['active'])
        self.assertTrue(by_id[12]['bypassed'])
        self.assertFalse(by_id[13]['bypassed'])
        self.assertIsNone(by_id[14]['bypassed'])
        self.assertEqual([node['node'] for node in visible_nodes(nodes, True, True)], [10, 13, 14, 15])
        self.assertEqual([node['node'] for node in visible_nodes(nodes, False, False, True)], [10, 13, 14])

    def test_sulpha_step_filters_and_playback_preserves_capture_spacing(self):
        rows = [dict(kind='event', agent_id=3, event_id=code, timestamp=clock) for code, clock in
                ((7, 1_000_000_000), (8, 1_100_000_000), (7, 1_200_000_000))]
        self.assertEqual(step_event(rows, 0, 'next', (3, 7))['event_index'], 2)
        self.assertEqual(step_event(rows, 2, 'previous', (3, 7))['event_index'], 0)
        output = []
        with (patch('sulpha_query.time.monotonic', side_effect=(0, 0, 0.02, 0.15)),
              patch('sulpha_query.time.sleep') as wait):
            play_events(rows, output.append)
        self.assertEqual([event['event_index'] for event in output], [0, 1, 2])
        self.assertAlmostEqual(wait.call_args_list[0].args[0], 0.08)
        self.assertAlmostEqual(wait.call_args_list[1].args[0], 0.05)

    def test_stock_step_cursor_handles_equal_timestamps_type_and_endpoints(self):
        rows = [dict(kind='event', agent_id=agent, event_id=event, dotnet_time=ticks)
                for ticks, agent, event in ((90, 2, 7), (100, 1, 7), (100, 2, 7), (110, 2, 7),
                                            (120, 1, 7), (130, 2, 7), (140, 2, 7))]

        def step(ticks, direction, kind=None):
            return step_cursor_index(rows, direction, kind, seconds=(ticks - 90) / 10_000_000)

        self.assertEqual(step(100, 'next'), 2)
        self.assertEqual(step(101, 'next', 'current'), 4)
        self.assertEqual(step(131, 'previous', 'current'), 3)
        self.assertEqual(step_cursor_index(rows, 'next', 'current', start_index=2), 3)
        self.assertIsNone(step(90, 'previous'))
        self.assertIsNone(step(140, 'next', 'current'))
        self.assertIsNone(step_cursor_index([rows[0], rows[3], rows[4]], 'previous', 'current', start_index=1))
        self.assertEqual(step_event(rows, 3, 'previous', (2, 7))['event_index'], 2)

    def test_playback_control_keeps_partial_and_buffered_pipe_commands(self):
        incoming, outgoing = os.pipe()
        with os.fdopen(incoming, 'rb') as reader, os.fdopen(outgoing, 'wb') as writer:
            control = PlaybackControl(reader)
            writer.write(b'  PAUSE\nres')
            writer.flush()
            self.assertEqual(control(0), 'pause')
            self.assertIsNone(control(0))
            writer.write(b'ume\nquit\n')
            writer.flush()
            self.assertEqual(control(0), 'resume')
            self.assertEqual(control(0), 'quit')
        with os.fdopen(os.open(os.devnull, os.O_RDONLY), 'rb') as empty:
            self.assertEqual(PlaybackControl(empty)(0), '')

    def test_playback_freezes_capture_clock_and_observes_quit_at_a_due_timestamp(self):
        rows = [dict(kind='event', timestamp=ticks) for ticks in (1_000_000_000, 1_100_000_000, 1_100_000_000)]
        schedule = iter(((0, 0, None), (.1, .03, 'pause'), (None, .2, 'resume'),
                         (.07, .07, None), (0, 0, 'quit')))
        now, output = 0, []

        def control(wait):
            nonlocal now
            expected, elapsed, action = next(schedule)
            if expected is None:
                self.assertIsNone(wait)
            else:
                self.assertAlmostEqual(wait, expected)
            now += elapsed
            return action

        with patch('sulpha_query.time.monotonic', side_effect=lambda: now):
            play_events(rows, lambda event: output.append((event['event_index'], now)), control)
        self.assertEqual([index for index, _ in output], [0, 1])
        self.assertAlmostEqual(output[-1][1], .3)

    def test_playback_from_time_waits_for_next_event_and_preserves_absolute_indices(self):
        rows = [dict(kind='event', event_index=index, dotnet_time=ticks)
                for index, ticks in ((7, 100_000_000), (8, 101_000_000), (9, 102_000_000))]
        output = []
        with (patch('sulpha_query.time.monotonic', side_effect=(0, 0, .02)),
              patch('sulpha_query.time.sleep') as wait):
            play_events(rows, output.append, start_index=8, start_ticks=100_800_000)
        self.assertEqual([event['event_index'] for event in output], [8, 9])
        self.assertAlmostEqual(wait.call_args_list[0].args[0], .02)
        self.assertAlmostEqual(wait.call_args_list[1].args[0], .1)

    def test_sdk_pcm_meter_uses_signed_extrema_and_silence_floor(self):
        samples = struct.pack('<4h', -32768, 0, 16000, 0)
        window, = list(waveform_windows(samples, 48000, 2, 100))
        self.assertEqual((window['start_frame'], window['end_frame']), (100, 102))
        self.assertEqual(window['channels'],
                         [dict(minimum=-32768, maximum=16000, peak_db=0), dict(minimum=0, maximum=0, peak_db=-64)])

    def test_voice_meter_selects_the_last_output_module_and_its_first_pcm_sink(self):
        def row(index, agent, event, node, parent, *properties, kind='event', action='update'):
            return dict(kind=kind, agent=agent, event=event, node=node, parent=parent, node_action=action,
                        dotnet_time=10_000_000 + 1_000_000 * index,
                        properties=[dict(id=key, name=name, value=value) for key, name, value in properties])

        synth, module, pcm = 'NGS Synth Trace', 'NGS Module Trace', 'NGS PCM Audio Capture'
        lpcm = (2, 'DataType', int.from_bytes(b'lpcm', 'little'))
        records = [
            row(0, synth, 'Voice', 3, 2, (8, 'Name', 'Bus'), kind='snapshot'),
            row(0, synth, 'Output', 12, 3, (2, 'Dest', 4)),
            row(1, module, 'Output', 13, 3),
            row(2, pcm, 'PCM Sink Register', 22, 13, (1, 'SinkId', 1), lpcm),
            row(3, module, 'Output', 11, 3),
            row(4, pcm, 'PCM Sink Register', 21, 11, (1, 'SinkId', 2), lpcm),
            row(5, pcm, 'PCM Sink Register', 20, 11, (1, 'SinkId', 3), lpcm),
            row(6, synth, 'Voice', 3, 2, action='destroy'),
        ]
        with self.assertRaisesRegex(ValueError, 'no Output module'):
            ngs_voice_output(records[:2], 3, .05)
        expected = dict(node=3, name='Bus', output_module=11, sink_node=21, sink=2)
        # Stock analysis constructs the voice from the complete saved hierarchy.
        self.assertEqual(ngs_voice_output(records, 3, .2), (expected, 11_000_000, 5_000_000))
        self.assertEqual(ngs_voice_output(records, 3, .5), (expected, 11_000_000, 5_000_000))
        with self.assertRaisesRegex(ValueError, 'is absent'):
            ngs_voice_output(records, 3, .6)
        with self.assertRaisesRegex(ValueError, 'shared across registered nodes'):
            duplicate = row(7, pcm, 'PCM Sink Register', 30, 13, (1, 'SinkId', 2), lpcm)
            ngs_voice_output([*records, duplicate], 3, .5)
        end = row(1201, synth, 'Voice', 9, 2)
        self.assertEqual(ngs_voice_output([*records, end], 3, .5), (expected, 11_000_000, 1_200_000_000))

    def test_saved_voice_meter_uses_stock_analysis_block_thresholds(self):
        for threshold, below, at in ((120, 0, 1024), (600, 1024, 4096), (1800, 4096, 16384)):
            with self.subTest(threshold=threshold):
                self.assertEqual(analysis_peak_block_frames(threshold - 1e-7), below)
                self.assertEqual(analysis_peak_block_frames(threshold), at)

    def test_aggregate_voice_meter_uses_complete_blocks_and_stock_clock_edges(self):
        rate = 48000
        origin = 91_000_000
        block = 1024

        def frame_ticks(frame):
            return round(frame * 10_000_000 / rate)

        old = struct.pack('<h', -2048) * block
        new = struct.pack('<h', 16384) * block
        tail = struct.pack('<h', -32768) * 32
        packets = [Packet(0, origin + frame_ticks(block), 1, 0, old),
                   Packet(1, origin + frame_ticks(2 * block + 32), 1, 1, new + tail)]
        timeline = Timeline(packets, origin, rate, 1, 2, 'capture')

        def query(ticks):
            return timeline.level(ticks / 10_000_000, 1, analysis_duration_ticks=1_200_000_000)

        short = timeline.level(207 / 10_000_000, 1, analysis_duration_ticks=1_199_999_999)
        self.assertIsNone(short['channels'][0]['minimum'])
        self.assertNotIn('peak_block_frames', short)
        self.assertIsNone(query(207)['channels'][0]['minimum'])
        self.assertEqual(query(208)['channels'][0]['minimum'], -2048)
        # A cursor whose 6,656-tick window crosses into block 1 still uses only block 0.
        crossing = query(frame_ticks(1010))
        self.assertEqual(crossing['peak_block_frames'], block)
        self.assertEqual((crossing['start_frame'], crossing['end_frame']), (0, block))
        self.assertEqual(crossing['channels'][0]['maximum'], -2048)
        self.assertEqual(query(frame_ticks(block))['channels'][0]['maximum'], 16384)
        self.assertEqual(query(frame_ticks(2 * block))['channels'][0],
                         dict(minimum=0, maximum=0, peak_db=-64.0))
        bound = frame_ticks(120 * rate // block * block)
        self.assertEqual(query(bound - 6657)['channels'][0]['minimum'], 0)
        self.assertIsNone(query(bound - 6656)['channels'][0]['minimum'])

    def test_capture_clock_pcm_inserts_silence_and_rejects_backwards_receipts(self):
        packets = [Packet(index, ticks, 11, index, struct.pack('<h', number))
                   for index, ticks, number in ((0, 130000, 10), (1, 120000, 100), (2, 150000, 20))]
        timeline = Timeline(packets, 100000, 1000, 1, 2, 'capture')
        self.assertEqual(timeline.dropped, [1])
        self.assertEqual(timeline.frames, 5)
        self.assertEqual(b''.join(timeline.chunks(1, 5)), struct.pack('<4h', 0, 10, 0, 20))
        self.assertEqual([row['gap_frames'] for row in timeline.timing()], [2, 1])

    def test_stock_waveform_uses_one_based_ticks_and_full_child_peaks(self):
        samples = [1] * 240
        samples[0], samples[32], samples[147] = 32000, 1234, -4321
        packet = Packet(0, 0, None, None, struct.pack('<240h', *samples))
        timeline = Timeline([packet], 0, 48000, 1, 2, 'samples')
        meter = timeline.level(0, 1)
        self.assertEqual(meter['start_frame'], 1)
        self.assertEqual(meter['channels'][0]['maximum'], 1234)
        before_audio = timeline.level(0, 1, cursor_origin=-1)
        self.assertEqual(before_audio['channels'][0]['peak_db'], -64)
        column, = timeline.waveform(1, 1, (.0008, .003))
        self.assertEqual((column['start_frame'], column['end_frame']), (40, 146))
        self.assertEqual(column['channels'], [dict(minimum=-4321, maximum=1234)])
        fine, = timeline.waveform(1, 1, (.00101, .00102))
        self.assertIsNone(fine['channels'])
        outside, = timeline.waveform(1, 1, (.01, .02))
        self.assertEqual(outside['channels'], [dict(minimum=0, maximum=0)])

    def test_pcm_sink_node_filter_tracks_registration_without_filtering_node_less_data(self):
        def row(index, label, node, **props):
            return dict(kind='event', timestamp=100 * index, agent_id=4, event=label, event_id=2,
                        node=node, properties=[dict(name=key, value=value) for key, value in props.items()])

        count = dict(Channels=2, Rate=48000, Format=0)
        records = [row(1, 'PCM Sink Register', 10, SinkId=2, **count),
                   row(2, 'PCM Sink Data Update', None, SinkId=2, Data=b'aabb', Size=4),
                   row(3, 'PCM Sink Register', 11, SinkId=2, **count),
                   row(4, 'PCM Sink Data Update', None, SinkId=2, Data=b'ccdd', Size=4)]
        _, _, packets = collect_pcm(records, 2, 11, None)
        self.assertEqual([(packet.node, packet.data) for packet in packets], [(11, b'ccdd')])

    def test_call_log_preserves_a_closed_typed_node_link_and_an_unknown_handle(self):
        profiles = dict(kind='profile', agent_id=2, guid=NGS_CALL_AGENT,
                        events={8: dict(properties={2: dict(name='Handle', type=141)})})
        voice = dict(kind='event', agent_id=1, agent='NGS Synth Trace', event='Voice', node=9, parent=5,
                     node_action='update', properties=[dict(id=8, name='Name', value='Player')])
        destroyed = dict(voice, node_action='destroy', properties=[])
        call = dict(kind='event', agent_id=2, event_id=8, event='VoiceRelease',
                    properties=[dict(id=2, name='Handle', value=9)])
        unknown = dict(call, properties=[dict(id=2, name='Handle', value=90)])
        rows = event_log([profiles, voice, destroyed, call, unknown], NGS_CALL_AGENT, set(), resolve_handles=True)['events']
        self.assertEqual(rows[0]['references'][0]['object'],
                         dict(name='Player', kind='voice', parent=5, first_event=0, destroyed_event=1, alive=False))
        self.assertIsNone(rows[1]['references'][0]['object'])

    def test_call_log_formats_stock_arguments_and_returns_when_requested(self):
        fields = {1: dict(name='ReturnCode', type=131, format='STRING_TABLE:1'),
                  2: dict(name='Buffer', type=3, format='0x{0:x8}'),
                  3: dict(name='Sample', type=141), 4: dict(name='Size', type=3)}
        profiles = dict(kind='profile', agent_id=2, guid=NGS_CALL_AGENT,
                        events={1: dict(properties=fields)},
                        string_tables={1: dict(flags=False, entries={0: 'SCE_NGS_OK'})})
        call = dict(kind='event', agent_id=2, event_id=1, event='Example',
                    properties=[dict(id=1, value=0), dict(id=2, value=0x817c8570), dict(id=3, value=5)])
        plain, = event_log([profiles, call], NGS_CALL_AGENT, set())['events']
        formatted, = event_log([profiles, call], NGS_CALL_AGENT, set(), format_calls=True)['events']
        self.assertEqual(formatted, dict(plain, call_text='Example(0x817c8570, 5, )', return_text='SCE_NGS_OK'))

        fields[1]['format'] = '0x{0:x8}'
        call['properties'][0]['value'] = -167
        result, = event_log([profiles, call], NGS_CALL_AGENT, set(), format_calls=True)['events']
        self.assertEqual(result['return_text'], '0xffffff59')

    def test_schema_lookup_keeps_the_native_signed_string_map_key(self):
        prop = field(129, b'\x01') + field(143, b'Direction') + field(131, b'\x83') + field(136, b'STRING_TABLE:2')
        prop += field(144, b'Signal direction') + field(146, b'\xff\xff\xff\xff') + field(147, b'\x01') + field(148, b'\x00')
        catalog = field(48, field(129, b'\x01') + field(143, b'Voice') + field(49, field(48, prop)))
        entry = field(48, field(129, b'\xff\xff\xff\xff') + field(143, b'Unknown'))
        table = field(48, field(129, b'\x02') + field(143, b'Voice Direction') + field(49, entry))
        schema = field(143, b'Agent') + field(177, catalog) + field(183, table)
        records = list(capture(BytesIO(FILE.pack(b'SULP', 1000) + packet(1, field(100, field(123, schema))))))
        result = query_schema(records, '1:1:1')
        self.assertEqual(result['string_table'], dict(name='Voice Direction', flags=False, entries={-1: 'Unknown'}))
        self.assertEqual(query_schema(records, 'Agent:Voice:Direction'), result)
        self.assertEqual(result['schema'], dict(name='Direction', type=131, format='STRING_TABLE:2',
                                                description='Signal direction', minimum=-1, maximum=1, default=0))
        self.assertEqual(result['analysis_bounds'], dict(minimum=-1, maximum=1, default=0))

    def test_sulpha_node_reference_query_includes_generic_node_lifetimes(self):
        schema = profile('Custom', [(1, 'Clip', [(1, 'Name', 142)]), (2, 'Read', [(1, 'Clip', 141)])])
        header = FILE.pack(b'SULP', 1000) + packet(1, field(100, field(123, schema)))
        records = list(capture(BytesIO(header + event(1, 10, 1, [(1, b'Demo')], 7) +
                                       event(1, 12, 2, [(1, b'\x07')]) + event(1, 20, 1, node=7, destroy=True) +
                                       event(1, 21, 2, [(1, b'\x07')]))))
        first, last = trace_node_references(records, 7)['events']
        self.assertEqual(first['references'][0]['object'], dict(name='Demo', kind='trace_node', parent=None,
                                                               first_event=0, alive=True))
        self.assertFalse(last['references'][0]['object']['alive'])
        self.assertEqual(last['references'][0]['object']['destroyed_event'], 2)
        self.assertEqual(trace_node_references(records, 7, 1)['events'], [first])

    def test_sdk_save_selection_puts_cursor_state_in_snapshot_and_keeps_crossing_record(self):
        source = BytesIO(b'captured-agent-catalog')
        output = BytesIO()
        source_header = dict(FirstEventTime=1, LastEventTime=30, EventsCount=5,
                             AgentOffset=0, BookmarkOffset=len(source.getvalue()))
        schema = dict(name='Voice', node_type=True, properties={1: dict(name='Name', type=142)})
        profile_row = dict(kind='profile', agent_id=1, events={3: schema})

        def record(ticks, name):
            payload = name.encode()
            return dict(kind='event', event='Voice', agent_id=1, event_id=3, dotnet_time=ticks,
                        node=2, node_state=0, parent=0, properties=[dict(id=1, name='Name', value=name)],
                        record=EVENT.pack(EVENT.size + len(payload), 42, ticks, 1, 3) + payload)

        rows = [profile_row, record(1, 'Before'), record(10, 'At start'), record(19, 'Inside'),
                record(25, 'Crossing'), record(30, 'After')]
        completed = {}

        def header(_identity, values):
            completed.update(values)
            return b'HDR'

        with (patch('sulpha_datastore.datastore_header', return_value=source_header),
              patch('sulpha_datastore.datastore', side_effect=lambda *a, **k: iter(rows)),
              patch('sulpha_datastore.header', side_effect=header),
              patch('sulpha_datastore.snapshot_state', wraps=snapshot_state) as snapshot):
            self.assertEqual(select_datastore(source, output, (9e-7, 19e-7), sdk_selection=True), 3)
        self.assertEqual((completed['FirstEventTime'], completed['LastEventTime']), (10, 25))
        self.assertEqual(completed['BookmarksCount'], 0)
        self.assertGreater(completed['SnapshotSize'], 0)
        self.assertEqual(snapshot.call_args.args[0][2][1]['properties'][1]['value'], 'At start')
        begin, stop = completed['SnapshotOffset'], completed['AgentOffset']
        self.assertIn(b'SulphaTool.TraceNode+Snapshot', output.getvalue()[begin:stop])

    def test_save_selection_preserves_tagged_event_and_snapshot_clocks(self):
        epoch = datetime(1, 1, 1)
        delta = datetime(2024, 10, 27, 0, 30) - epoch
        origin = (delta.days * 86400 + delta.seconds) * 10_000_000
        utc_kind = 1 << 62
        source = BytesIO(b'catalog')
        schema = dict(name='Voice', node_type=True, properties={1: dict(name='Name', type=142)})
        profile_row = dict(kind='profile', agent_id=1, events={3: schema})

        def convert(kind, sdk=True, finish=23, *, kinds=None, deltas=(0, 10, 25, 30)):
            if kinds is None:
                kinds = (kind,) * len(deltas)
            start, last = origin | kind, (origin + deltas[-1]) | kinds[-1]
            metadata = dict(FirstEventTime=signed_binary(start), LastEventTime=signed_binary(last), EventsCount=4,
                            AgentOffset=0, BookmarkOffset=len(source.getvalue()))
            rows = []
            for index, (delta, event_kind) in enumerate(zip(deltas, kinds)):
                stamp = (origin + delta) | event_kind
                rows.append(dict(kind='event', event='Voice', event_index=index, agent_id=1, event_id=3,
                                 dotnet_time=stamp, node=2 if event_kind == kind else 9, node_state=0,
                                 parent=0, properties=[],
                                 record=EVENT.pack(EVENT.size, index, stamp, 1, 3)))
            bookmarks = [dict(name='Inside', dotnet_time=(origin + 12) | kind),
                         dict(name='After', dotnet_time=last)]
            completed = {}

            def write_header(_identity, values):
                completed.update(values)
                return b'HDR'

            output = BytesIO()
            with (patch('sulpha_datastore.datastore_header', return_value=metadata),
                  patch('sulpha_datastore.datastore', side_effect=lambda *a, **k: iter([profile_row, *rows])),
                  patch('sulpha_datastore.datastore_bookmarks', return_value=bookmarks),
                  patch('sulpha_datastore.header', side_effect=write_header),
                  patch('sulpha_datastore.snapshot_state', wraps=snapshot_state) as snapshot):
                select_datastore(source, output, (10e-7, finish * 1e-7), sdk_selection=sdk)
            return completed, output.getvalue(), snapshot.call_args

        for kind in (utc_kind, LOCAL_KIND):
            with self.subTest(kind=kind), patch('sulpha_datetime.local_timezone',
                                                return_value=(ZoneInfo('Europe/Zurich'), None)):
                metadata, output, snapshot = convert(kind)
                self.assertEqual(metadata['FirstEventTime'], signed_binary((origin + 10) | kind))
                self.assertEqual(metadata['LastEventTime'], signed_binary((origin + 25) | kind))
                self.assertEqual(metadata['BookmarksCount'], 0)
                self.assertEqual(EVENT.unpack_from(output, 3)[2], (origin + 10) | kind)
                self.assertEqual(struct.unpack_from('<QQ', output, metadata['EventOffsetsTableOffset']),
                                 (0, (origin + 10) | kind))
                offset = 7200 * 10_000_000 if kind == LOCAL_KIND else 0
                date_kind = kind | utc_kind if kind == LOCAL_KIND else kind
                self.assertEqual(snapshot.args[2], (origin + 10 + offset) | date_kind)
                self.assertEqual(snapshot.args[0][2][1]['created'], (origin + offset) | date_kind)
                self.assertEqual(convert(kind, finish=41)[2].args[2], origin + 10 + offset)
                metadata, output, snapshot = convert(kind, sdk=False)
                self.assertEqual(metadata['EventsCount'], 2)
                self.assertIsNone(snapshot)
                self.assertEqual(metadata['BookmarksCount'], 1)
                self.assertEqual(output[-8:], struct.pack('<Q', (origin + 12) | kind))
        with patch('sulpha_datetime.local_timezone', return_value=(timezone.utc, None)):
            with self.assertRaisesRegex(ValueError, 'UTC and Unspecified events or one Local clock'):
                convert(LOCAL_KIND, kinds=(LOCAL_KIND, LOCAL_KIND, utc_kind, LOCAL_KIND))
            with self.assertRaisesRegex(ValueError, 'UTC and Unspecified events or one Local clock'):
                convert(0, kinds=(0, 0, 0, LOCAL_KIND))
        for first_kind, middle_kind in ((0, utc_kind), (utc_kind, 0)):
            with self.subTest(first_kind=first_kind):
                kinds = (first_kind, middle_kind, first_kind, first_kind)
                metadata, output, snapshot = convert(first_kind, kinds=kinds)
                self.assertEqual(metadata['FirstEventTime'], (origin + 10) | middle_kind)
                self.assertEqual(metadata['LastEventTime'], (origin + 25) | first_kind)
                self.assertEqual(snapshot.args[2], (origin + 10) | first_kind)
                self.assertEqual(snapshot.args[0][2][1]['created'], origin | first_kind)
                self.assertEqual(snapshot.args[0][9][1]['created'], (origin + 10) | middle_kind)
                self.assertEqual(EVENT.unpack_from(output, 3)[2], metadata['FirstEventTime'])
                self.assertEqual(EVENT.unpack_from(output, 3 + EVENT.size)[2], metadata['LastEventTime'])
                self.assertEqual(convert(first_kind, finish=41, kinds=kinds)[2].args[2], origin + 10)
                with self.assertRaisesRegex(ValueError, 'chronological event times'):
                    convert(first_kind, kinds=kinds, deltas=(0, 25, 10, 30))

    def test_save_selection_carries_only_the_selected_node_incarnations_later_teardowns(self):
        utc = 1 << 62
        source = BytesIO(b'catalog')
        source_header = dict(FirstEventTime=1, LastEventTime=43, EventsCount=11,
                             AgentOffset=0, BookmarkOffset=len(source.getvalue()))
        schema = dict(name='Voice', node_type=True, properties={1: dict(name='Name', type=142)})
        prior = dict(kind='snapshot', agent_id=1, event_id=3, event='Voice', dotnet_time=1, node=4, node_state=0,
                     parent=0, properties=[], creation_date_data=utc | 1, destruction_date_data=utc | 35,
                     destruction_ticks=35)

        def event_row(stamp, node, name, destroy=False, profile_id=3):
            return dict(kind='event', agent_id=1, event_id=profile_id, event='Voice', dotnet_time=stamp,
                        node=node, node_state=int(destroy), parent=0,
                        properties=[dict(id=1, name='Name', value=name)],
                        record=EVENT.pack(EVENT.size, 0, stamp, 1, profile_id))

        rows = [dict(kind='profile', agent_id=1, events={3: schema, 4: schema}), prior,
                event_row(1, 2, 'Selected instance'), event_row(2, 3, 'Ownership ends before a teardown'),
                event_row(10, 2, 'At cursor'), event_row(25, 2, 'Crossing record'),
                event_row(utc | 30, 2, 'First teardown', destroy=True),
                event_row(31, 2, 'Reused id'), event_row(32, 3, 'Different profile', profile_id=4),
                event_row(33, 3, 'New profile teardown', destroy=True, profile_id=4),
                event_row(36, 4, 'Already known lifetime', destroy=True),
                event_row(40, 2, 'Second teardown', destroy=True), event_row(43, 5, 'After selection')]

        with (patch('sulpha_datastore.datastore_header', return_value=source_header),
              patch('sulpha_datastore.datastore', side_effect=lambda *a, **k: iter(rows)),
              patch('sulpha_datastore.datastore_bookmarks', return_value=[]),
              patch('sulpha_datastore.snapshot_state', wraps=snapshot_state) as snapshot):
            self.assertEqual(select_datastore(source, BytesIO(), (9e-7, 19e-7), sdk_selection=True), 2)
            state = snapshot.call_args.args[0]
            self.assertEqual(set(state), {2, 3, 4})
            self.assertEqual(state[2][1]['properties'][1]['value'], 'At cursor')
            self.assertEqual(state[2][1]['known_destruction'], utc | 30)
            self.assertNotIn('known_destruction', state[3][1])
            self.assertEqual(state[4][1]['known_destruction'], utc | 35)
            self.assertEqual(select_datastore(source, BytesIO(), None, retention=3300), 9)
            self.assertNotIn('known_destruction', snapshot.call_args.args[0][2][1])

    def test_save_selection_resolves_forward_local_bounds_on_each_side_of_the_jump(self):
        delta = datetime(2024, 3, 31, 1) - datetime(1, 1, 1)
        transition = (delta.days * 86400 + delta.seconds) * 10_000_000
        origin = transition - 12_000_000
        source = BytesIO(b'catalog')
        schema = dict(name='Voice', node_type=True, properties={})
        rows = [dict(kind='profile', agent_id=1, events={3: schema})]
        for seconds in (0, .5, 1.2, 1.5, 2, 2.2):
            stamp = LOCAL_KIND | (origin + round(seconds * 10_000_000))
            rows.append(dict(kind='event', agent_id=1, event_id=3, event='Voice', dotnet_time=stamp, node=1,
                             node_state=int(seconds == 2), parent=0, properties=[],
                             record=EVENT.pack(EVENT.size, len(rows)-1, stamp, 1, 3)))
        meta = dict(FirstEventTime=signed_binary(rows[1]['dotnet_time']), EventsCount=len(rows)-1,
                    LastEventTime=signed_binary(rows[-1]['dotnet_time']), AgentOffset=0,
                    BookmarkOffset=len(source.getvalue()))
        end_in_gap = (.5, 2)
        valid = (.5, 3601.45)
        resume = (3601.2, 3601.8)
        in_gap = (2, 3602)
        output_header = {}

        def record_header(_identity, values):
            output_header.update(values)
            return b'HDR'

        with (patch('sulpha_datetime.local_timezone', return_value=(ZoneInfo('Europe/Zurich'), None)),
              patch('sulpha_datastore.datastore_header', return_value=meta),
              patch('sulpha_datastore.datastore', side_effect=lambda *a, **k: iter(rows)),
              patch('sulpha_datastore.datastore_bookmarks', return_value=[]),
              patch('sulpha_datastore.header', side_effect=record_header),
              patch('sulpha_datastore.snapshot_state', wraps=snapshot_state) as snapshot):
            self.assertEqual(select_datastore(source, BytesIO(), valid, sdk_selection=True), 3)
            self.assertEqual(output_header['LastEventTime'], signed_binary(rows[4]['dotnet_time']))
            self.assertEqual(snapshot.call_args.args[2], LOCAL_KIND | (origin + 3600 * 10_000_000 + 5_000_000))
            self.assertEqual(snapshot.call_args.args[0][1][1]['known_destruction'],
                             LOCAL_KIND | (origin + 7200 * 10_000_000 + 20_000_000))
            self.assertEqual(select_datastore(source, BytesIO(), end_in_gap, sdk_selection=True), 2)
            self.assertEqual(output_header['LastEventTime'], signed_binary(rows[3]['dotnet_time']))
            self.assertEqual(select_datastore(source, BytesIO(), resume, sdk_selection=True), 3)
            self.assertEqual(snapshot.call_args.args[2], LOCAL_KIND | (transition + 7200 * 10_000_000))
            for sdk in (False, True):
                destination = BytesIO()
                with self.assertRaisesRegex(ValueError, 'not a representable Local wall time'):
                    select_datastore(source, destination, in_gap, sdk_selection=sdk)
                self.assertEqual(destination.getvalue(), b'')
            self.assertEqual(select_datastore(source, BytesIO(), (3601.25, 3601.8)), 2)
            self.assertEqual(output_header['FirstEventTime'], signed_binary(LOCAL_KIND | (transition + 500_000)))

    def test_save_selection_preserves_the_stock_cursor_for_a_single_recorded_fall_fold(self):
        delta = datetime(2024, 10, 27) - datetime(1, 1, 1)
        transition = delta.days * 86400 * 10_000_000
        origin = transition - 12_000_000
        source = BytesIO(b'catalog')
        schema = dict(name='Voice', node_type=True, properties={})
        ticks = [origin + delta for delta in (0, 8_000_000, 13_500_000, 16_000_000, 20_000_000, 22_000_000)]
        profile_row = dict(kind='profile', agent_id=1, events={3: schema})
        rows = [dict(kind='event', agent_id=1, event_id=3, event='Voice', dotnet_time=LOCAL_KIND | tick,
                     node=1, node_state=int(index == len(ticks) - 1), parent=0, properties=[],
                     record=EVENT.pack(EVENT.size, index, LOCAL_KIND | tick, 1, 3))
                for index, tick in enumerate(ticks)]
        meta = dict(FirstEventTime=signed_binary(rows[0]['dotnet_time']), EventsCount=len(rows),
                    LastEventTime=signed_binary(rows[-1]['dotnet_time']), AgentOffset=0,
                    BookmarkOffset=len(source.getvalue()))
        cursor = origin + 7200 * 10_000_000 + 13_000_000
        with (patch('sulpha_datetime.local_timezone', return_value=(ZoneInfo('Europe/Zurich'), None)),
              patch('sulpha_datastore.datastore_header', return_value=meta),
              patch('sulpha_datastore.datastore', side_effect=lambda *a, **k: iter([profile_row, *rows])),
              patch('sulpha_datastore.snapshot_state', wraps=snapshot_state) as snapshot):
            output = BytesIO()
            self.assertEqual(select_datastore(source, output, (1.3, 2), sdk_selection=True), 3)
            self.assertEqual(snapshot.call_args.args[2], LOCAL_KIND | cursor)
            self.assertEqual(snapshot.call_args.args[0][1][1]['known_destruction'],
                             (3 << 62) | (ticks[-1] + 7200 * 10_000_000))
            for row in rows[2:5]:
                self.assertIn(row['record'][12:], output.getvalue())
            destination = BytesIO()
            with self.assertRaisesRegex(ValueError, 'ambiguous on the Local clock'):
                select_datastore(source, destination, (1.3, 2))
            self.assertEqual(destination.getvalue(), b'')

    def test_stock_sulpha_time_range_keeps_native_ties_and_endpoints(self):
        times = [100, 104, 107, 110, 110, 110, 110, 190]
        period = 2

        def selected(stamps=times, **bounds):
            events = b''.join(EVENT.pack(EVENT.size, index, tick, 1, 2) for index, tick in enumerate(stamps))
            offsets = b''.join(struct.pack('<QQ', index * EVENT.size, stamps[index])
                               for index in range(0, len(stamps), period))
            source = events + offsets
            header = dict(Version='1.0.3', EventsOffset=0, EventsCount=len(stamps),
                          FirstEventTime=stamps[0], LastEventTime=stamps[-1],
                          EventOffsetsPeriod=period, EventOffsetsTableOffset=len(events),
                          EventOffsetsCount=len(stamps) // period, AgentOffset=len(source), BookmarkOffset=len(source))
            with patch('sulpha.datastore_header', return_value=header), \
                    patch.dict(sys.modules, netfleece=SimpleNamespace(parse=Mock())):
                return [row['event_index'] for row in datastore(BytesIO(source), {}, timeline_only=True, **bounds)
                        if row['kind'] == 'event']

        self.assertEqual(selected(stock_range=(0, 9e-6)), list(range(7)))
        self.assertEqual(selected(stock_range=(1e-6, 1e-6)), [4, 5, 6])
        self.assertEqual(selected(stock_range=(9e-6, 9e-6)), [])
        self.assertEqual(selected(stock_range=(1e-5, 1e-5)), [])
        self.assertEqual(selected(since=1e-6), [3, 4, 5, 6, 7])

        self.assertEqual(selected([tick - 100 for tick in times], stock_range=(0, 9e-6)), list(range(8)))
        utc_zero = [(1 << 62) | (tick - 100) for tick in times]
        self.assertEqual(selected(utc_zero, stock_range=(0, 9e-6)), list(range(7)))
        self.assertEqual(selected(utc_zero, stock_range=(1e-6, 1e-6)), [4, 5, 6])
        self.assertEqual(selected(utc_zero, since=0), list(range(8)))
        mixed = [100, 104, (1 << 62) | 107, 108, 110, 110, 110, 190]
        self.assertEqual(selected(mixed, stock_range=(9e-7, 1e-6)), [2, 3, 4, 5, 6])
        local = [LOCAL_KIND | tick for tick in times]
        with patch('sulpha_datetime.local_timezone', return_value=(timezone.utc, None)):
            self.assertEqual(selected(local, stock_range=(0, 9e-6)), list(range(8)))
            self.assertEqual(selected(local, stock_range=(9e-6, 9e-6)), [6, 7])

    def test_sulpha_local_datetime_keeps_dotnet_dst_fold_and_invalid_time_rules(self):
        def ticks(year, month, day, hour, minute):
            delta = datetime(year, month, day, hour, minute) - datetime(1, 1, 1)
            return (delta.days * 86400 + delta.seconds) * 10_000_000

        with patch.dict(os.environ, TZ='Europe/Zurich', TZDIR=''):
            clock = StockDateTime()
            earlier = LOCAL_KIND | ticks(2024, 10, 27, 0, 30)
            later = LOCAL_KIND | ticks(2024, 10, 27, 1, 30)
            wall = ticks(2024, 10, 27, 2, 30)
            self.assertEqual(clock.decode(earlier), (wall, True))
            self.assertEqual(clock.decode(later), (wall, False))
            self.assertEqual(clock.encode(wall, earlier, True), signed_binary(earlier))
            self.assertEqual(clock.encode(wall, later, False), signed_binary(later))
            fold_start = ticks(2024, 10, 27, 2, 0)
            self.assertEqual(clock.decode((LOCAL_KIND | ticks(2024, 10, 27, 0, 0)) - 1), (fold_start - 1, True))
            self.assertEqual(clock.encode(fold_start - 1, later, False),
                             signed_binary((LOCAL_KIND | ticks(2024, 10, 27, 1, 0)) - 1))
            invalid = ticks(2024, 3, 31, 2, 30)
            self.assertEqual(clock.encode(invalid, earlier, True),
                             signed_binary(LOCAL_KIND | ticks(2024, 3, 31, 1, 30)))

    def test_sdk_offsetof_and_bare_c_tag_casts_match_stock(self):
        class FakeGdbError(Exception):
            pass

        class FakeType:
            def __init__(self, name, code, size, *, fields=(), tag=None, target=None):
                self.name, self.code, self.sizeof = name, code, size
                self._fields, self.tag, self._target = fields, tag, target

            def strip_typedefs(self):
                return self._target or self

            def fields(self):
                return list(self._fields)

            def __str__(self):
                return self.name

        int_code, struct_code, union_code, enum_code = 1, 2, 3, 4
        u32 = FakeType('unsigned int', int_code, 4)
        anon_u = FakeType('', struct_code, 8, fields=[
            SimpleNamespace(name='low', bitpos=0, bitsize=0, type=u32),
            SimpleNamespace(name='hi', bitpos=32, bitsize=0, type=u32),
        ])
        clock_union = FakeType('union SceKernelSysClock', union_code, 8, tag='SceKernelSysClock', fields=[
            SimpleNamespace(name='u', bitpos=0, bitsize=0, type=anon_u),
            SimpleNamespace(name='quad', bitpos=0, bitsize=0, type=FakeType('unsigned long long', int_code, 8)),
        ])
        watch_bits = FakeType('struct WatchBits', struct_code, 12, tag='WatchBits', fields=[
            SimpleNamespace(name='tag', bitpos=0, bitsize=3, type=u32),
            SimpleNamespace(name='debt', bitpos=3, bitsize=6, type=u32),
            SimpleNamespace(name='cross_byte', bitpos=9, bitsize=9, type=u32),
            SimpleNamespace(name='next_word', bitpos=32, bitsize=5, type=u32),
            SimpleNamespace(name='ordinary', bitpos=64, bitsize=0, type=u32),
        ])
        anon_holder = FakeType('struct Holder', struct_code, 16, tag='Holder', fields=[
            SimpleNamespace(name='head', bitpos=0, bitsize=0, type=u32),
            SimpleNamespace(name=None, bitpos=32, bitsize=0, type=anon_u),
        ])
        status_enum = FakeType('enum SceThreadStatus', enum_code, 2, tag='SceThreadStatus')
        known_types = {
            'struct WatchBits': watch_bits,
            'union SceKernelSysClock': clock_union,
            'struct Holder': anon_holder,
            'enum SceThreadStatus': status_enum,
            'int': FakeType('int', int_code, 4),
        }

        def lookup_type(name):
            if name in known_types:
                return known_types[name]
            raise FakeGdbError(f'No type named {name}.')

        gdb = SimpleNamespace(
            TYPE_CODE_INT=int_code, TYPE_CODE_STRUCT=struct_code,
            TYPE_CODE_UNION=union_code, TYPE_CODE_ENUM=enum_code,
            lookup_type=lookup_type, error=FakeGdbError, GdbError=FakeGdbError,
        )
        query = dict(request={})
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        rewrite_offsetof = query['sdk_offsetof_expression']
        retry_tags = query['sdk_retry_bare_c_tags']

        for expr, expected in (
            ('offsetof(WatchBits, ordinary)', '((unsigned int)8)'),
            ('offsetof(struct WatchBits, ordinary)', '((unsigned int)8)'),
            ('offsetof(WatchBits, tag)', '((unsigned int)0)'),
            ('offsetof(WatchBits, debt)', '((unsigned int)0)'),
            ('offsetof(WatchBits, cross_byte)', '((unsigned int)1)'),
            ('offsetof(WatchBits, next_word)', '((unsigned int)4)'),
            ('offsetof(SceKernelSysClock, u.hi)', '((unsigned int)4)'),
            ('offsetof(Holder, hi)', '((unsigned int)8)'),
            ('offsetof(WatchBits, ordinary) + 4', '((unsigned int)8) + 4'),
            ('"offsetof(WatchBits, ordinary)"', '"offsetof(WatchBits, ordinary)"'),
        ):
            with self.subTest(offsetof=expr):
                self.assertEqual(rewrite_offsetof(expr), expected)
        with self.assertRaises(FakeGdbError):
            rewrite_offsetof('offsetof(WatchBits, missing)')
        with self.assertRaises(FakeGdbError):
            rewrite_offsetof('offsetof(int, x)')

        for expr, err, expected in (
            ('(SceThreadStatus *)0x8116cf5c', 'No symbol "SceThreadStatus" in current context.',
             '(enum SceThreadStatus *)0x8116cf5c'),
            ('(const SceThreadStatus)8', 'A syntax error in expression, near `)8\'.',
             '(const enum SceThreadStatus)8'),
            ('(WatchBits *)&bits', 'No symbol "WatchBits" in current context.',
             '(struct WatchBits *)&bits'),
            ('(const WatchBits *)&bits', 'A syntax error in expression, near `*)&bits\'.',
             '(const struct WatchBits *)&bits'),
            ('*(SceKernelSysClock *)0x81064e38', 'No symbol "SceKernelSysClock" in current context.',
             '*(union SceKernelSysClock *)0x81064e38'),
            ('sizeof(WatchBits)', 'No symbol "WatchBits" in current context.',
             'sizeof(struct WatchBits)'),
            ('(const int)0', 'No symbol "int" in current context.', None),
            ('(struct WatchBits *)&bits', 'No type named WatchBits.', None),
        ):
            with self.subTest(cast=expr):
                self.assertEqual(retry_tags(expr, FakeGdbError(err)), expected)

    def test_sdk_type_name_and_type_only_normalization_match_stock(self):
        class FakeType:
            def __init__(self, name, code, size, *, target=None, fields=(), tag=None, extent=None, unqual=None):
                self.name, self.code, self.sizeof = name, code, size
                self._target, self._fields, self.tag, self._extent = target, fields, tag, extent
                self._unqual = unqual

            def strip_typedefs(self):
                if self.code == gdb.TYPE_CODE_TYPEDEF and self._target is not None:
                    return self._target.strip_typedefs()
                return self

            def target(self):
                return self._target

            def fields(self):
                return list(self._fields)

            def unqualified(self):
                return self._unqual or self

            def range(self):
                return (0, self._extent - 1)

            def __str__(self):
                return self.name

        gdb = SimpleNamespace(
            TYPE_CODE_CHAR=1, TYPE_CODE_INT=2, TYPE_CODE_ARRAY=3, TYPE_CODE_PTR=4,
            TYPE_CODE_STRUCT=5, TYPE_CODE_UNION=6, TYPE_CODE_TYPEDEF=7, TYPE_CODE_FUNC=8,
            TYPE_CODE_REF=9, TYPE_CODE_RVALUE_REF=10, TYPE_CODE_VOID=11, error=RuntimeError,
        )
        request = dict(sdk_text=True, mode='type')
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        watch_type = query['sdk_watch_type_name']

        schar = FakeType('signed char', gdb.TYPE_CODE_CHAR, 1)
        schar_arr = FakeType('signed char [4]', gdb.TYPE_CODE_ARRAY, 4, target=schar, extent=4)
        const_schar = FakeType('const signed char', gdb.TYPE_CODE_CHAR, 1, unqual=schar)
        const_schar_p = FakeType('const signed char *', gdb.TYPE_CODE_PTR, 4, target=const_schar)
        int_t = FakeType('int', gdb.TYPE_CODE_INT, 4)
        int_p = FakeType('int *', gdb.TYPE_CODE_PTR, 4, target=int_t)
        int_ref = FakeType('int &', gdb.TYPE_CODE_REF, 4, target=int_t)
        cv_int = FakeType('const volatile int', gdb.TYPE_CODE_INT, 4, unqual=int_t)
        void_t = FakeType('void', gdb.TYPE_CODE_VOID, 0)
        fn_t = FakeType('void (int)', gdb.TYPE_CODE_FUNC, 1, target=void_t,
                        fields=[SimpleNamespace(type=int_t)])
        fn_p = FakeType('void (*)(int)', gdb.TYPE_CODE_PTR, 4, target=fn_t)
        fn_pp = FakeType('void (**)(int)', gdb.TYPE_CODE_PTR, 4, target=fn_p)
        fn_arr = FakeType('void (*[2])(int)', gdb.TYPE_CODE_ARRAY, 8, target=fn_p, extent=2)
        wb = FakeType('struct WatchBits', gdb.TYPE_CODE_STRUCT, 12, tag='WatchBits')
        wb_p = FakeType('struct WatchBits *', gdb.TYPE_CODE_PTR, 4, target=wb)
        wb_ref = FakeType('struct WatchBits &', gdb.TYPE_CODE_REF, 4, target=wb)
        for type_, expected in (
            (schar, 'char'),
            (schar_arr, 'char[4]'),
            (const_schar_p, 'const char*'),
            (int_p, 'int*'),
            (int_ref, 'int&'),
            (cv_int, 'volatile const int'),
            (fn_p, 'void (*)(int)'),
            (fn_pp, 'void (**)(int)'),
            (fn_arr, 'void (*[2])(int)'),
            (wb_p, 'WatchBits*'),
            (wb_ref, 'WatchBits&'),
        ):
            with self.subTest(type=str(type_)):
                self.assertEqual(watch_type(type_, strip_record_tag=True), expected)

        # Explicit integer/memory/stackTrace formats normalize signed char and pointer spacing.
        request.clear()
        request['enum_format'] = 'x'
        self.assertEqual(query['value_details']('x', SimpleNamespace(type=schar, address=None, is_optimized_out=False),
                                                0, render=False)['type'], 'char')
        self.assertEqual(query['value_details']('p', SimpleNamespace(type=wb_p, address=None, is_optimized_out=False),
                                                0, render=False)['type'], 'WatchBits*')
        request.clear()
        request['sdk_context'] = True
        self.assertEqual(query['value_details']('p', SimpleNamespace(type=wb_p, address=None, is_optimized_out=False),
                                                0, render=False)['type'], 'WatchBits*')

        # mode == 'type' unwraps C++ references for displayed value while preserving T& in type.
        dnk_file = FakeType('struct _Dnk_filet', gdb.TYPE_CODE_STRUCT, 48, tag='_Dnk_filet')
        file_td = FakeType('FILE', gdb.TYPE_CODE_TYPEDEF, 48, target=dnk_file)
        file_ref = FakeType('FILE &', gdb.TYPE_CODE_REF, 4, target=file_td)
        run_query = {}
        run_request = dict(mode='type', expression='f', sdk_text=True)
        run_gdb = SimpleNamespace(
            **vars(gdb),
            parse_and_eval=lambda _: SimpleNamespace(type=file_ref, address=None),
        )
        buf = StringIO()
        with patch.dict(sys.modules, gdb=run_gdb), redirect_stdout(buf):
            exec(f'request = {run_request!r}\nresult_marker = {RESULT!r}\nmax_property_children = 100\n' + GDB_QUERY,
                 run_query)
        parsed = gdb_query_result(buf.getvalue())
        self.assertEqual((parsed['type'], parsed['value']), ('FILE&', '_Dnk_filet'))

    def test_sdk_watch_options_and_child_inheritance_match_stock_suffix_parser(self):
        for suffix, expected in (
            ('na', dict(omit_address=True, omit_dynamic_type=False, enum_names_only=False, format=None, count=None, raw=0)),
            ('nd', dict(omit_address=False, omit_dynamic_type=True, enum_names_only=False, format=None, count=None, raw=0)),
            ('en', dict(omit_address=False, omit_dynamic_type=False, enum_names_only=True, format=None, count=None, raw=0)),
            ('naen d', dict(omit_address=True, omit_dynamic_type=False, enum_names_only=True, format='d', count=None, raw=0)),
            ('nand', dict(omit_address=True, omit_dynamic_type=True, enum_names_only=False, format=None, count=None, raw=0)),
            ('ndna', dict(omit_address=True, omit_dynamic_type=True, enum_names_only=False, format=None, count=None, raw=0)),
            ('na4x', dict(omit_address=True, omit_dynamic_type=False, enum_names_only=False, format='x', count=4, raw=0)),
            ('nd3!! x', dict(omit_address=False, omit_dynamic_type=True, enum_names_only=False, format='x', count=3, raw=2)),
            ('[2 + 1] x', dict(omit_address=False, omit_dynamic_type=False, enum_names_only=False, format='x', count=None, raw=0)),
            ('na STACKTRACE', dict(omit_address=True, omit_dynamic_type=False, enum_names_only=False, format='stacktrace', count=None, raw=0)),
            ('X', dict(omit_address=False, omit_dynamic_type=False, enum_names_only=False, format='X', count=None, raw=0)),
        ):
            with self.subTest(accepted=suffix):
                opt = sdk_watch_options(suffix)
                self.assertIsNotNone(opt)
                for key, want in expected.items():
                    self.assertEqual(getattr(opt, key), want)
        for rejected in ('na nd', 'nd na', 'na en', 'en na', 'NA', 'ND', 'EN', 'na 4 x', '!!!', 'D', 'U', 'O', 'B'):
            with self.subTest(rejected=rejected):
                self.assertIsNone(sdk_watch_options(rejected))

        # Child inheritance clears single '!', keeps '!!', propagates indirect_hex/enum_format, and allows --path.
        with TemporaryDirectory() as temp:
            stream = StringIO()
            view = DumpView(Path(temp), stream, (), None)
            view.gdb_query = Mock(return_value=dict(name='[0]', value='0x00000008'))
            view.watch_child_data('child', 'ptr', sdk_watch_options('! x'), 0, 1, sdk_text=True)
            kwargs = view.gdb_query.call_args.kwargs
            self.assertNotIn('raw_array', kwargs)
            self.assertTrue(kwargs['indirect_hex'])
            view.watch_child_data('child', 'ptr', sdk_watch_options('!! o'), 0, 1, sdk_text=True)
            kwargs = view.gdb_query.call_args.kwargs
            self.assertEqual(kwargs['raw_array'], 2)
            self.assertEqual(kwargs['enum_format'], 'o')
            for expr in ('"p, en"', '"p, naen"', '"p, x"', '"p, d"', '"p, s"', '"p, f"', '"p, c"', '"p, hr"'):
                stream.seek(0)
                stream.truncate()
                view.property_children('child', f'--sdk-text --path 0 {expr} 0')
                self.assertTrue(stream.getvalue().strip().startswith('{'))
            with self.assertRaisesRegex(ValueError, 'type or stackTrace'):
                view.property_children('child', '--sdk-text --path 0 "p, t" 0')

    def test_sdk_enum_expanded_integer_formats_and_naen_match_stock(self):
        self.assertEqual(WATCH_ENUM_FORMAT,
                         frozenset(('d', 'i', 'hi', 'li', 'u', 'hu', 'lu', 'o', 'ho', 'lo',
                                    'b', 'hb', 'lb', 'x', 'hx', 'lx', 'X', 'hX', 'lX')))
        enum_code = object()
        fields = [SimpleNamespace(name='SCE_THREAD_WAITING', enumval=8)]

        class EnumType:
            code, sizeof, tag = enum_code, 2, 'SceThreadStatus'

            def strip_typedefs(self):
                return self

            def fields(self):
                return fields

            def __str__(self):
                return 'enum SceThreadStatus'

        class EnumValue:
            type = EnumType()
            address = None
            is_optimized_out = False

            def __init__(self, number):
                self.number = number

            def __int__(self):
                return self.number

        request = dict(sdk_text=True, enum_format='x', enum_names_only=True)
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        gdb = SimpleNamespace(TYPE_CODE_ENUM=enum_code, TYPE_CODE_PTR=object(), TYPE_CODE_ARRAY=object(),
                              TYPE_CODE_STRUCT=object(), TYPE_CODE_UNION=object(), TYPE_CODE_FUNC=object(),
                              error=RuntimeError)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        render = query['sdk_enum_presentation']
        for number, spec, inc, num_only, expected in (
            (8, 'd', True, False, 'SCE_THREAD_WAITING (8)'),
            (8, 'o', True, False, 'SCE_THREAD_WAITING (0o10)'),
            (8, 'ho', True, False, 'SCE_THREAD_WAITING (0o10)'),
            (8, 'b', True, False, 'SCE_THREAD_WAITING (0b0000000000001000)'),
            (8, 'hb', True, False, 'SCE_THREAD_WAITING (0b0000000000001000)'),
            (8, 'lb', True, False, 'SCE_THREAD_WAITING (0b00000000000000000000000000001000)'),
            (8, 'x', True, False, 'SCE_THREAD_WAITING (0x0008)'),
            (8, 'hx', True, False, 'SCE_THREAD_WAITING (0x0008)'),
            (8, 'lx', True, False, 'SCE_THREAD_WAITING (0x00000008)'),
            (8, 'X', True, False, 'SCE_THREAD_WAITING (0x0008)'),
            (8, 'hX', True, False, 'SCE_THREAD_WAITING (0x0008)'),
            (8, 'lX', True, False, 'SCE_THREAD_WAITING (0x00000008)'),
            (8, 'x', True, True, '0x0008'),
            (8, 'hx', True, True, '0x0008'),
            (8, 'lx', True, True, '0x00000008'),
            (8, 'd', False, False, 'SCE_THREAD_WAITING'),
            (0x808, 'x', False, False, 'SCE_THREAD_WAITING | 0x0800'),
            (0x808, 'lx', False, False, 'SCE_THREAD_WAITING | 0x00000800'),
            (0x808, 'o', False, False, 'SCE_THREAD_WAITING | 0o4000'),
            (0x808, 'd', False, False, 'SCE_THREAD_WAITING | 2048'),
            (0x808, 'hx', True, False, 'SCE_THREAD_WAITING | 0x0800 (0x0808)'),
        ):
            with self.subTest(number=number, spec=spec, inc=inc, num_only=num_only):
                self.assertEqual(render(EnumValue(number), 10, spec, include_number=inc, number_only=num_only),
                                 ('enum SceThreadStatus', expected))

        # Addressless naen x marks enum_formatted=True so raw scalar integer formatting does not overwrite it.
        row = query['value_details']('st', EnumValue(8), 0, include_address=False)
        self.assertTrue(row['enum_formatted'])
        self.assertEqual(row['value'], 'SCE_THREAD_WAITING')

    def test_sdk_raw_float_bits_noncanonical_bool_and_na_stacktrace(self):
        # Narrower signed char zero-extends under unsigned/hex/binary width overrides, sign-extends under hi/li.
        for val, size, spec, expected in (
            (-5, 1, 'hi', '-5'),
            (-5, 1, 'li', '-5'),
            (-5, 1, 'u', '251'),
            (-5, 1, 'hx', '0x00fb'),
            (-5, 1, 'lx', '0x000000fb'),
            (-5, 1, 'hX', '0x00FB'),
            (-5, 1, 'hb', '0b0000000011111011'),
            (0xffffff7b, 4, 'd', '-133'),
            (0xffffff7b, 4, 'u', '4294967163'),
            (0xffffff7b, 4, 'x', '0xffffff7b'),
            (0xffffff7bc0a60b6d, 8, 'd', '-567998542995'),
            (11, 1, 'x', '0x0b'),
            (11, 1, 'o', '0o13'),
            (11, 1, 'b', '0b00001011'),
        ):
            with self.subTest(val=val, size=size, spec=spec):
                self.assertEqual(watch_integer(val, size, spec), expected)

        # sdk_saved_raw_int reads saved raw QNaN/SNaN float bytes and noncanonical bool byte without crashing.
        mem = {
            0x81000000: struct.pack('<I', 0xffffff7b),
            0x81000004: struct.pack('<I', 0x7f800001),
            0x81000008: struct.pack('<Q', 0xffffff7bc0a60b6d),
            0x81000010: bytes([11]),
            0x81000011: bytes([255]),
        }

        class FakeInferior:
            def read_memory(self, addr, size):
                return mem[addr][:size]

        flt_code, bool_code = object(), object()
        gdb = SimpleNamespace(
            TYPE_CODE_FLT=flt_code, TYPE_CODE_BOOL=bool_code,
            selected_inferior=lambda: FakeInferior(), MemoryError=RuntimeError, error=RuntimeError,
        )
        query = dict(request=dict(saved_ranges=[(0x81000000, 0x81000020)]))
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        raw_int = query['sdk_saved_raw_int']

        def make_val(addr, code, size):
            t = SimpleNamespace(code=code, sizeof=size, strip_typedefs=lambda: t)
            return SimpleNamespace(address=addr, type=t)

        self.assertEqual(raw_int(make_val(0x81000000, flt_code, 4), 4), 0xffffff7b)
        self.assertEqual(raw_int(make_val(0x81000004, flt_code, 4), 4), 0x7f800001)
        self.assertEqual(raw_int(make_val(0x81000008, flt_code, 8), 8), 0xffffff7bc0a60b6d)
        self.assertEqual(raw_int(make_val(0x81000010, bool_code, 1), 1), 11)
        self.assertEqual(raw_int(make_val(0x81000011, bool_code, 1), 1), 255)

        # na stackTrace emits leading-space '{mod!fn}' when expanded and '' when collapsed.
        with TemporaryDirectory() as temp:
            view = DumpView(Path(temp), StringIO(), (), None)
            view.module_at = lambda addr: (dict(name='sdk_inline'), None)
            view.linked_symbol_pc = lambda mod, addr: (None, None)
            view.sdk_unwind_function_name = lambda addr: 'function_starting_at_0x8100FC58'
            self.assertEqual(view.watch_stacktrace(0x8100fc60, include_address=True),
                             '0x8100fc60 {sdk_inline!function_starting_at_0x8100FC58}')
            self.assertEqual(view.watch_stacktrace(0x8100fc60, include_address=False),
                             ' {sdk_inline!function_starting_at_0x8100FC58}')
            self.assertEqual(view.watch_stacktrace(0x8100fc60, no_auto_expand=True, include_address=False), '')

    def test_sdk_rich_record_union_and_counted_explicit_format_previews(self):
        class FakeType:
            def __init__(self, name, code, size, *, target=None, fields=(), tag=None, extent=None):
                self.name, self.code, self.sizeof = name, code, size
                self._target, self._fields, self.tag, self._extent = target, fields, tag, extent

            def strip_typedefs(self):
                return self

            def target(self):
                return self._target

            def fields(self):
                return list(self._fields)

            def unqualified(self):
                return self

            def range(self):
                return (0, self._extent - 1)

            def __str__(self):
                return self.name

        class FakeValue:
            def __init__(self, type_, value, address=None, children=None):
                self.type, self._value, self.address = type_, value, address
                self._children = children or {}
                self.is_optimized_out = False

            def __int__(self):
                return int(self._value)

            def __float__(self):
                return float(self._value)

            def __getitem__(self, key):
                return self._children[key.name if hasattr(key, 'name') else key]

            def dereference(self):
                return self._children['*']

        gdb = SimpleNamespace(
            TYPE_CODE_INT=1, TYPE_CODE_CHAR=2, TYPE_CODE_FLT=3, TYPE_CODE_BOOL=4, TYPE_CODE_ENUM=5,
            TYPE_CODE_PTR=6, TYPE_CODE_ARRAY=7, TYPE_CODE_STRUCT=8, TYPE_CODE_UNION=9,
            TYPE_CODE_VOID=10, TYPE_CODE_FUNC=11, TYPE_CODE_TYPEDEF=12,
            MemoryError=RuntimeError, error=RuntimeError,
        )
        mem = {
            0x81000100: struct.pack('<I', 0x3fc00000),  # float 1.5
            0x81000104: bytes([11]),                     # noncanonical bool 11
            0x81000108: struct.pack('<I', 8),            # enum 8
        }
        gdb.selected_inferior = lambda: SimpleNamespace(read_memory=lambda addr, size: mem[addr][:size])
        fn_sym = SimpleNamespace(
            print_name='boundary_worker(SceSize, void*)',
            value=lambda: SimpleNamespace(address=0x810fa210),
        )
        gdb.block_for_pc = lambda pc: SimpleNamespace(function=fn_sym, superblock=None) if pc == 0x810fa210 else None

        request = dict(sdk_text=True, depth=0, saved_ranges=[(0x81000000, 0x81001000)])
        query = dict(request=request, max_property_children=100, watch_float=watch_float)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)

        u32_t = FakeType('unsigned int', gdb.TYPE_CODE_INT, 4)
        flt_t = FakeType('float', gdb.TYPE_CODE_FLT, 4)
        bool_t = FakeType('bool', gdb.TYPE_CODE_BOOL, 1)
        enum_t = FakeType('enum SceThreadStatus', gdb.TYPE_CODE_ENUM, 2, tag='SceThreadStatus',
                          fields=[SimpleNamespace(name='SCE_THREAD_WAITING', enumval=8)])
        void_p_t = FakeType('void *', gdb.TYPE_CODE_PTR, 4, target=FakeType('void', gdb.TYPE_CODE_VOID, 0))
        fn_t = FakeType('SceInt32 (SceSize, void *)', gdb.TYPE_CODE_FUNC, 1, target=u32_t, fields=[
            SimpleNamespace(type=FakeType('SceSize', gdb.TYPE_CODE_INT, 4)),
            SimpleNamespace(type=void_p_t),
        ])
        fn_p_t = FakeType('SceKernelThreadEntry', gdb.TYPE_CODE_PTR, 4, target=fn_t)
        flt_p_t = FakeType('float *', gdb.TYPE_CODE_PTR, 4, target=flt_t)
        bool_p_t = FakeType('bool *', gdb.TYPE_CODE_PTR, 4, target=bool_t)
        enum_p_t = FakeType('enum SceThreadStatus *', gdb.TYPE_CODE_PTR, 4, target=enum_t)

        rich_fields = [
            SimpleNamespace(name='fp', bitpos=0, bitsize=0, type=flt_p_t),
            SimpleNamespace(name='bp', bitpos=32, bitsize=0, type=bool_p_t),
            SimpleNamespace(name='ep', bitpos=64, bitsize=0, type=enum_p_t),
            SimpleNamespace(name='entry', bitpos=96, bitsize=0, type=fn_p_t),
            SimpleNamespace(name='stack', bitpos=128, bitsize=0, type=void_p_t),
        ]
        rich_t = FakeType('struct RichInfo', gdb.TYPE_CODE_STRUCT, 20, tag='RichInfo', fields=rich_fields)
        rich_u = FakeType('union RichUnion', gdb.TYPE_CODE_UNION, 4, tag='RichUnion', fields=[
            SimpleNamespace(name='fp', bitpos=0, bitsize=0, type=flt_p_t),
            SimpleNamespace(name='entry', bitpos=0, bitsize=0, type=fn_p_t),
        ])
        self.assertTrue(query['sdk_addressless_record_type'](rich_t))
        self.assertTrue(query['sdk_union_members_fit'](FakeValue(rich_u, 0, address=0x81000200), rich_u, rich_u.fields()))

        rich_val = FakeValue(rich_t, 0, address=0x81000200, children={
            'fp': FakeValue(flt_p_t, 0x81000100, children={'*': FakeValue(flt_t, 1.5, address=0x81000100)}),
            'bp': FakeValue(bool_p_t, 0x81000104, children={'*': FakeValue(bool_t, 1, address=0x81000104)}),
            'ep': FakeValue(enum_p_t, 0x81000108, children={'*': FakeValue(enum_t, 8, address=0x81000108)}),
            'entry': FakeValue(fn_p_t, 0x810fa211),
            'stack': FakeValue(void_p_t, 0x8116c000),
        })
        self.assertEqual(
            query['sdk_record_presentation'](rich_val, 10, 0),
            ('RichInfo', '{ fp=0x81000100 {1.50000000} bp=0x81000104 {true (11)} ep=0x81000108 {SCE_THREAD_WAITING (8)} ... }'),
        )
        fn_fields = rich_fields[3:]
        fn_struct = FakeType('struct EntryInfo', gdb.TYPE_CODE_STRUCT, 8, tag='EntryInfo', fields=fn_fields)
        fn_val = FakeValue(fn_struct, 0, address=0x81000220, children={
            'entry': FakeValue(fn_p_t, 0x810fa211),
            'stack': FakeValue(void_p_t, 0x8116c000),
        })
        self.assertEqual(
            query['sdk_record_presentation'](fn_val, 10, 0),
            ('EntryInfo', '{ entry=0x810fa211 {boundary_worker(SceSize, void*)} stack=0x8116c000 }'),
        )
        self.assertEqual(
            query['sdk_record_presentation'](rich_val, 10, 0, include_address=False),
            ('RichInfo', '{ fp={1.50000000} bp={true (11)} ep={SCE_THREAD_WAITING (8)} entry={boundary_worker(SceSize, void*)} stack= }'),
        )
        self.assertEqual(
            query['sdk_record_presentation'](rich_val, 10, 0, include_address=False, int_format='x'),
            ('RichInfo', '{ fp={0x3fc00000} bp={0x0b} ep={SCE_THREAD_WAITING (0x0008)} entry={boundary_worker(SceSize, void*)} stack= }'),
        )

        # Counted pointer array under explicit integer format propagates int_format to elements.
        int_t = FakeType('int', gdb.TYPE_CODE_INT, 4)
        int_p_t = FakeType('int *', gdb.TYPE_CODE_PTR, 4, target=int_t)
        arr_t = FakeType('int [2]', gdb.TYPE_CODE_ARRAY, 8, target=int_t, extent=2)
        arr_val = FakeValue(arr_t, 0, address=0x81000300, children={
            0: FakeValue(int_t, 10, address=0x81000300),
            1: FakeValue(int_t, -20, address=0x81000304),
        })
        src_val = FakeValue(int_p_t, 0x81000300)
        request['enum_format'] = 'x'
        self.assertEqual(
            query['counted_details']('p', src_val, arr_val, 2, include_address=True)['value'],
            '0x81000300 {0x0000000a, 0xffffffec}',
        )
        self.assertEqual(
            query['counted_details']('p', src_val, arr_val, 2, include_address=False)['value'],
            '{0x0000000a, 0xffffffec}',
        )
        request['enum_format'] = 'd'
        self.assertEqual(
            query['counted_details']('p', src_val, arr_val, 2, include_address=True)['value'],
            '0x81000300 {10, -20}',
        )

    def test_sdk_enum_width_kinds_and_extended_formats_match_stock(self):
        enum_code = object()
        fields_2 = [SimpleNamespace(name='SCE_THREAD_READY', enumval=2),
                    SimpleNamespace(name='SCE_THREAD_WAITING', enumval=8)]
        fields_neg = [SimpleNamespace(name='ERR_NONE', enumval=0),
                      SimpleNamespace(name='ERR_FAIL', enumval=-5)]

        class EnumType:
            def __init__(self, sizeof, tag, fields, signed=False, spelling=None):
                self.code, self.sizeof, self.tag = enum_code, sizeof, tag
                self._fields = fields
                self.is_signed = signed
                self._spelling = spelling or (f'enum {tag}' if tag else 'enum {...}')

            def strip_typedefs(self):
                return self

            def unqualified(self):
                return self

            def fields(self):
                return self._fields

            def __str__(self):
                return self._spelling

        class EnumValue:
            address = None
            is_optimized_out = False

            def __init__(self, etype, number):
                self.type = etype
                self.number = number

            def __int__(self):
                return self.number

        request = dict(sdk_text=True, hr_error_names={8: 'CUSTOM_ERR_8'})
        query = dict(request=request)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        gdb = SimpleNamespace(TYPE_CODE_ENUM=enum_code, TYPE_CODE_INT=1, TYPE_CODE_FLT=2,
                              TYPE_CODE_BOOL=3, TYPE_CODE_PTR=4, TYPE_CODE_ARRAY=5,
                              TYPE_CODE_STRUCT=6, TYPE_CODE_UNION=7, TYPE_CODE_FUNC=8, error=RuntimeError)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        render = query['sdk_enum_presentation']

        e2 = EnumType(2, 'SceThreadStatus', fields_2)
        for val, spec, inc, expected in (
            (8, 'x', True, 'SCE_THREAD_WAITING (0x0008)'),
            (8, 'lx', True, 'SCE_THREAD_WAITING (0x00000008)'),
            (8, 'b', True, 'SCE_THREAD_WAITING (0b0000000000001000)'),
            (8, 'lb', True, 'SCE_THREAD_WAITING (0b00000000000000000000000000001000)'),
            (8, 'c', True, "SCE_THREAD_WAITING (8 '')"),
            (8, 'f', True, 'SCE_THREAD_WAITING (0.00000047)'),
            (8, 'e', True, 'SCE_THREAD_WAITING (4.76837158e-007)'),
            (8, 'g', True, 'SCE_THREAD_WAITING (0.00000047)'),
            (8, 'hf', True, 'SCE_THREAD_WAITING (4.7684e-007)'),
            (8, 'he', True, 'SCE_THREAD_WAITING (4.7684e-007)'),
            (8, 'hg', True, 'SCE_THREAD_WAITING (4.7684e-007)'),
            (8, 'hr', True, 'SCE_THREAD_WAITING (CUSTOM_ERR_8 (0x00000008))'),
            (10, 'hr', True, 'SCE_THREAD_READY | SCE_THREAD_WAITING (0x000a)'),
            (10, 'x', True, 'SCE_THREAD_READY | SCE_THREAD_WAITING (0x000a)'),
            (10, 'X', True, 'SCE_THREAD_READY | SCE_THREAD_WAITING (0x000A)'),
            (0x8000, 'i', True, ' (-32768)'),
            (0x8000, 'li', True, ' (32768)'),
            (0x8000, 'u', True, ' (32768)'),
            (8, 'f', False, 'SCE_THREAD_WAITING'),
            (0x808, 'hr', False, 'SCE_THREAD_WAITING | 0x0800'),
        ):
            with self.subTest(val=val, spec=spec, inc=inc):
                self.assertEqual(render(EnumValue(e2, val), 10, spec, include_number=inc),
                                 ('enum SceThreadStatus', expected))

        # 1-byte, 8-byte, anonymous, and signed/negative enums all render cleanly at their natural width.
        e1 = EnumType(1, None, [SimpleNamespace(name='BIT_A', enumval=1)])
        self.assertEqual(render(EnumValue(e1, 1), 10, 'x'), ('enum {...}', 'BIT_A (0x01)'))
        e8 = EnumType(8, 'WideEnum', [SimpleNamespace(name='BIG', enumval=1 << 40)])
        self.assertEqual(render(EnumValue(e8, 1 << 40), 16), ('enum WideEnum', 'BIG (0x0000010000000000)'))
        es = EnumType(4, 'SignedErr', fields_neg, signed=True)
        self.assertEqual(render(EnumValue(es, -5), 10), ('enum SignedErr', 'ERR_FAIL { -5 }'))
        self.assertEqual(render(EnumValue(es, -5), 10, 'x'), ('enum SignedErr', 'ERR_FAIL { 0xfffffffb }'))

    def test_sdk_raw_bang_modifiers_preserve_children_and_bare_na_works_on_scalars(self):
        class FakeType:
            def __init__(self, spelling, code, size, *, fields=(), target=None, tag=None):
                self.spelling, self.name, self.code, self.sizeof = spelling, spelling, code, size
                self._fields, self._target, self.tag = list(fields), target, tag

            def strip_typedefs(self):
                return self

            def unqualified(self):
                return self

            def fields(self):
                return self._fields

            def target(self):
                return self._target

            def __str__(self):
                return self.spelling

        class FakeValue:
            is_optimized_out = False
            is_unavailable = False

            def __init__(self, t, val, address=None, children=None):
                self.type, self._val, self.address, self._children = t, val, address, children or {}

            def __int__(self):
                return int(self._val)

            def __float__(self):
                return float(self._val)

            def __getitem__(self, key):
                name = key.name if hasattr(key, 'name') else key
                return self._children[name]

        request = dict(sdk_text=True, raw_array=1, saved_ranges=[(0x81000000, 0x81001000)])
        query = dict(request=request, max_property_children=64)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        gdb = SimpleNamespace(
            TYPE_CODE_INT=1, TYPE_CODE_FLT=2, TYPE_CODE_BOOL=3, TYPE_CODE_PTR=4,
            TYPE_CODE_ARRAY=5, TYPE_CODE_STRUCT=6, TYPE_CODE_UNION=7, TYPE_CODE_FUNC=8,
            TYPE_CODE_VOID=9, TYPE_CODE_ENUM=10, TYPE_CODE_CHAR=11, TYPE_CODE_NULLPTR=12,
            error=RuntimeError, MemoryError=RuntimeError,
            selected_inferior=lambda: SimpleNamespace(read_memory=lambda a, n: bytes([11])[:n]),
        )
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        int_t = FakeType('int', 1, 4)
        flt_t = FakeType('float', 2, 4)
        fp16_t = FakeType('__fp16', 2, 2)
        bool_t = FakeType('bool', 3, 1)
        char_t = FakeType('char', 1, 1)
        nullptr_t = FakeType('std::nullptr_t', 12, 4)
        f_a = SimpleNamespace(name='a', type=int_t, bitpos=0, bitsize=0)
        st = FakeType('struct Pair', 6, 4, fields=[f_a], tag='Pair')
        sv = FakeValue(st, 0, address=0x81000000, children={'a': FakeValue(int_t, 7, address=0x81000000)})

        # Neither '!' (raw_array=1) nor '!!' (raw_array=2) hides struct children.
        self.assertEqual(query['property_keys'](sv), [f_a])
        request['raw_array'] = 2
        self.assertEqual(query['property_keys'](sv), [f_a])
        self.assertEqual(query['property_keys'](sv, nested=True), [f_a])
        request.pop('raw_array')

        # Bare na works across plain scalars without raising.
        self.assertEqual(query['value_details']('x', FakeValue(int_t, 42), 0, include_address=False)['value'], '42')
        self.assertEqual(query['value_details']('f', FakeValue(flt_t, 1.5), 0, include_address=False)['value'], '1.50000000')
        self.assertEqual(query['value_details']('h', FakeValue(fp16_t, 1.5), 0, include_address=False)['value'], '1.5000')
        self.assertEqual(query['value_details']('c', FakeValue(char_t, 65), 0, include_address=False)['value'], "65 'A'")
        self.assertEqual(query['value_details']('b', FakeValue(bool_t, 1, address=0x81000000), 0, include_address=False)['value'], 'true (11)')
        self.assertEqual(query['value_details']('np', FakeValue(nullptr_t, 0), 0, include_address=False)['value'], 'nullptr')

    def test_sdk_rtti_dynamic_type_for_t_and_generalized_reference_unwrapping(self):
        class FakeType:
            def __init__(self, spelling, code, size, *, target=None, tag=None, fields=()):
                self.spelling, self.name, self.code, self.sizeof = spelling, spelling, code, size
                self._target, self.tag, self._fields = target, tag, list(fields)

            def strip_typedefs(self):
                return self

            def unqualified(self):
                return self

            def target(self):
                return self._target

            def fields(self):
                return self._fields

            def __str__(self):
                return self.spelling

        class FakeValue:
            is_optimized_out = False
            is_unavailable = False

            def __init__(self, t, val, address=None, dynamic_type=None, referenced=None):
                self.type, self._val, self.address = t, val, address
                self.dynamic_type = dynamic_type or t
                self._referenced = referenced

            def __int__(self):
                return int(self._val)

            def __float__(self):
                return float(self._val)

            def referenced_value(self):
                return self._referenced

        request = dict(sdk_text=True, saved_ranges=[(0x81000000, 0x81001000)])
        query = dict(request=request, max_property_children=64)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        gdb = SimpleNamespace(
            TYPE_CODE_INT=1, TYPE_CODE_FLT=2, TYPE_CODE_PTR=3, TYPE_CODE_STRUCT=4,
            TYPE_CODE_UNION=5, TYPE_CODE_REF=6, TYPE_CODE_RVALUE_REF=7, TYPE_CODE_ARRAY=8,
            TYPE_CODE_FUNC=9, TYPE_CODE_VOID=10, error=RuntimeError, MemoryError=RuntimeError,
        )
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        base_t = FakeType('struct Base', 4, 8, tag='Base')
        derived_t = FakeType('class Derived', 4, 16, tag='Derived')
        base_ptr = FakeType('Base *', 3, 4, target=base_t)
        derived_ptr = FakeType('Derived *', 3, 4, target=derived_t)
        base_ref = FakeType('Base &', 6, 4, target=base_t)

        # Pointer, object, and reference all resolve dynamic_type unless nd (omit_dynamic_type) is set.
        p_val = FakeValue(base_ptr, 0x81000100, address=0x81000010, dynamic_type=derived_ptr)
        self.assertEqual(query['sdk_dynamic_type_for_t'](p_val), 'Derived*')
        obj_val = FakeValue(base_t, 0, address=0x81000100, dynamic_type=derived_t)
        self.assertEqual(query['sdk_dynamic_type_for_t'](obj_val), 'Derived')
        ref_val = FakeValue(base_ref, 0x81000100, referenced=obj_val)
        self.assertEqual(query['sdk_dynamic_type_for_t'](ref_val), 'Derived')
        request['omit_dynamic_type'] = True
        self.assertIsNone(query['sdk_dynamic_type_for_t'](p_val))
        self.assertIsNone(query['sdk_dynamic_type_for_t'](obj_val))
        self.assertIsNone(query['sdk_dynamic_type_for_t'](ref_val))
        request.pop('omit_dynamic_type')
        # Null or uncaptured pointer falls back cleanly to static type (None).
        self.assertIsNone(query['sdk_dynamic_type_for_t'](FakeValue(base_ptr, 0, dynamic_type=derived_ptr)))
        self.assertIsNone(query['sdk_dynamic_type_for_t'](FakeValue(base_ptr, 0x99000000, dynamic_type=derived_ptr)))

        # Generalized reference unwrapping covers scalars and rvalue refs, not only structs.
        int_t = FakeType('int', 1, 4)
        int_rref = FakeType('int &&', 7, 4, target=int_t)
        target_int = FakeValue(int_t, 99, address=0x81000200)
        rref_val = FakeValue(int_rref, 0x81000200, referenced=target_int)
        row = query['value_details']('rr', rref_val, 0)
        self.assertEqual((row['type'], row['value']), ('int&&', '99'))

    def test_sdk_record_previews_skip_static_fields_allow_empty_large_anon_and_bitfields(self):
        class Field:
            def __init__(self, name, ftype, *, bitpos=0, bitsize=0, is_base_class=False):
                self.name, self.type, self.bitsize, self.is_base_class = name, ftype, bitsize, is_base_class
                if bitpos is not None:
                    self.bitpos = bitpos

        class FakeType:
            def __init__(self, spelling, code, size, *, fields=(), tag=None):
                self.spelling, self.name, self.code, self.sizeof = spelling, spelling, code, size
                self._fields, self.tag = list(fields), tag

            def strip_typedefs(self):
                return self

            def unqualified(self):
                return self

            def fields(self):
                return self._fields

            def __str__(self):
                return self.spelling

        class FakeValue:
            is_optimized_out = False
            is_unavailable = False

            def __init__(self, t, val=0, address=0x81000000, children=None):
                self.type, self._val, self.address, self._children = t, val, address, children or {}

            def __int__(self):
                return int(self._val)

            def __getitem__(self, key):
                return self._children[key]

        request = dict(sdk_text=True, saved_ranges=[(0x81000000, 0x81001000)])
        query = dict(request=request, max_property_children=64)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        gdb = SimpleNamespace(
            TYPE_CODE_INT=1, TYPE_CODE_BOOL=2, TYPE_CODE_STRUCT=3, TYPE_CODE_UNION=4,
            TYPE_CODE_PTR=5, TYPE_CODE_ARRAY=6, TYPE_CODE_FUNC=7, TYPE_CODE_VOID=8,
            TYPE_CODE_ENUM=9, TYPE_CODE_CHAR=10, error=RuntimeError, MemoryError=RuntimeError,
            selected_inferior=lambda: SimpleNamespace(read_memory=lambda a, n: bytes([1])[:n]),
        )
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        render = query['sdk_record_presentation']
        int_t = FakeType('int', 1, 4)
        bool_t = FakeType('bool', 2, 1)

        # Empty class strips 'class ' tag and renders '{...}'.
        empty_t = FakeType('class Empty', 3, 1, fields=[], tag='Empty')
        self.assertEqual(render(FakeValue(empty_t), 10, 0), ('Empty', '{...}'))

        # Static data member (no bitpos) is skipped without reading it; anonymous nested struct renders '={...}'.
        static_f = Field('s_count', int_t, bitpos=None)
        f_x = Field('x', int_t, bitpos=0)
        anon_inner = FakeType('struct {...}', 3, 4, fields=[f_x])
        anon_f = Field(None, anon_inner, bitpos=0)
        bf_bool = Field('flag', bool_t, bitpos=32, bitsize=1)
        bf_cross = Field('cross', int_t, bitpos=30, bitsize=8)  # crosses 32-bit word within 8-byte struct
        rec_t = FakeType('class MixedRec', 3, 8, fields=[static_f, anon_f, bf_bool, bf_cross], tag='MixedRec')
        rec_v = FakeValue(rec_t, children={
            anon_f: FakeValue(anon_inner, children={f_x: FakeValue(int_t, 5)}),
            bf_bool: FakeValue(bool_t, 1, address=None),
            bf_cross: FakeValue(int_t, 12, address=None),
        })
        self.assertEqual(query['property_keys'](rec_v), [anon_f, bf_bool, bf_cross])
        self.assertEqual(render(rec_v, 10, 0), ('MixedRec', '{ ={ x=5 } flag=true cross=12 }'))

        # >64-field struct renders inline preview truncated cleanly at the 149-byte budget.
        many_fields = [Field(f'm{i}', int_t, bitpos=i * 32) for i in range(80)]
        big_t = FakeType('struct Big', 3, 320, fields=many_fields, tag='Big')
        big_v = FakeValue(big_t, children={f: FakeValue(int_t, i) for i, f in enumerate(many_fields)})
        tname, preview = render(big_v, 10, 0)
        self.assertEqual(tname, 'Big')
        self.assertTrue(preview.startswith('{ m0=0 m1=1 ') and preview.endswith(' ... }'))

    def test_sdk_offsetof_bases_subscripts_anon_namespace_pseudos_and_regs(self):
        # offsetof with C++ base classes and array subscripts.
        int_t = SimpleNamespace(code=1, sizeof=4, strip_typedefs=lambda: int_t)
        arr_t = SimpleNamespace(code=2, sizeof=16, target=lambda: int_t, strip_typedefs=lambda: arr_t)
        base_f = SimpleNamespace(name='base_val', bitpos=32, type=int_t, is_base_class=False)
        base_t = SimpleNamespace(code=3, sizeof=8, fields=lambda: [base_f], strip_typedefs=lambda: base_t)
        der_base = SimpleNamespace(name='Base', bitpos=0, type=base_t, is_base_class=True)
        der_arr = SimpleNamespace(name='items', bitpos=64, type=arr_t, is_base_class=False)
        der_t = SimpleNamespace(code=3, sizeof=24, fields=lambda: [der_base, der_arr], strip_typedefs=lambda: der_t)

        syms = {'(anonymous namespace)::config': object(), 'ns::(anonymous namespace)::secret': object()}
        gdb = SimpleNamespace(
            TYPE_CODE_INT=1, TYPE_CODE_ARRAY=2, TYPE_CODE_STRUCT=3, TYPE_CODE_UNION=4,
            error=RuntimeError, GdbError=RuntimeError,
            lookup_type=lambda n: {'Derived': der_t, 'class Derived': der_t}[n],
            lookup_global_symbol=lambda n: syms.get(n),
            lookup_symbol=lambda n: (syms.get(n), False),
        )
        query = dict(request={})
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        self.assertEqual(query['sdk_eval_offsetof']('Derived', 'base_val'), 4)
        self.assertEqual(query['sdk_eval_offsetof']('Derived', 'items[2]'), 16)
        self.assertEqual(query['sdk_eval_offsetof']('Derived', 'items[0x3]'), 20)

        # Anonymous namespace lookup rewrites &config, &::config, and ns::secret.
        err_cfg = RuntimeError('No symbol "config" in current context.')
        self.assertEqual(query['sdk_retry_anonymous_namespace']('&config', err_cfg),
                         "&'(anonymous namespace)::config'")
        self.assertEqual(query['sdk_retry_anonymous_namespace']('&::config', err_cfg),
                         "&'(anonymous namespace)::config'")
        err_sec = RuntimeError('No symbol "secret" in specified context.')
        self.assertEqual(query['sdk_retry_anonymous_namespace']('&ns::secret', err_sec),
                         "&'ns::(anonymous namespace)::secret'")

        # Bare ARM register retry.
        self.assertEqual(query['sdk_retry_arm_register']('r0 + 4', RuntimeError('No symbol "r0" in current context.')),
                         '$r0 + 4')
        self.assertEqual(query['sdk_retry_arm_register']('pc + 4', RuntimeError('No symbol "pc" in current context.')),
                         '$pc + 4')
        self.assertIsNone(query['sdk_retry_arm_register']('foo', RuntimeError('No symbol "foo" in current context.')))

        # $runtime / @runtime / $runtime_delta / @runtime_delta pseudo-variables.
        self.assertEqual(watch_pseudos('@runtime + @runtime_delta'),
                         ({'runtime', 'runtime_delta'}, '$runtime + $runtime_delta'))
        self.assertEqual(watch_pseudos('$runtime_delta'), ({'runtime_delta'}, '$runtime_delta'))

        # Non-BMP UTF-16 surrogate pair decoding in sdk_string_literal.
        wt = SimpleNamespace(name='wchar_t', sizeof=4, strip_typedefs=lambda: wt, unqualified=lambda: wt)
        warr = SimpleNamespace(code=2, sizeof=8, target=lambda: wt, range=lambda: (0, 1), strip_typedefs=lambda: warr)

        class WVal:
            type = warr

            def __getitem__(self, i):
                return [0x1F600, 0][i]

        self.assertEqual(query['sdk_string_literal'](WVal()), ('wchar *', '"😀"'))

    def test_sdk_all_34_offline_watch_intrinsics_match_stock(self):
        mem_base = 0x82002000
        narrow_buf = bytearray(0x100)
        narrow_buf[0x00:0x0c] = b'Hello_World\0'
        narrow_buf[0x10:0x1c] = b'hello_world\0'
        narrow_buf[0x20:0x26] = b'World\0'
        narrow_buf[0x30:0x37] = 'h\u00e9llo\0'.encode('utf-8')
        wide_h = 'Hello_World\0'.encode('utf-16-le')
        wide_l = 'hello_world\0'.encode('utf-16-le')
        wide_w = 'World\0'.encode('utf-16-le')
        wide_surr = 'ab\U0001F600cd\0'.encode('utf-16-le')
        narrow_buf[0x40:0x40 + len(wide_h)] = wide_h
        narrow_buf[0x60:0x60 + len(wide_l)] = wide_l
        narrow_buf[0x80:0x80 + len(wide_w)] = wide_w
        narrow_buf[0xa0:0xa0 + len(wide_surr)] = wide_surr

        def read_mem(addr, size):
            off = addr - mem_base
            if off < 0 or off + size > len(narrow_buf):
                raise RuntimeError('unmapped')
            return bytes(narrow_buf[off:off + size])

        class MockType:
            def __init__(self, name, code, size):
                self.name, self.code, self.sizeof = name, code, size

            def strip_typedefs(self):
                return self

            def pointer(self):
                return MockType(self.name + '*', 3, 4)

        class MockValue:
            def __init__(self, v, t=None):
                self._v, self.type = v, t or MockType('int', 1, 4)

            def cast(self, t):
                return MockValue(self._v, t)

            def __int__(self):
                return int(self._v)

        def eval_simple(expr):
            s = expr.strip()
            if s.startswith(('(char*)', '(char *)', '(wchar_t*)', '(wchar_t *)')):
                s = s.split(')', 1)[1].strip()
            if s.startswith("'") and s.endswith("'"):
                return MockValue(ord(s[1:-1]))
            return MockValue(int(s, 0))

        request = dict(
            sdk_text=True,
            saved_ranges=[(mem_base, mem_base + len(narrow_buf))],
            saved_stack_functions=['main', 'ns::worker(int)'],
        )
        query = dict(request=request, max_stack_frames=64)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        gdb = SimpleNamespace(
            TYPE_CODE_INT=1, TYPE_CODE_ARRAY=2, TYPE_CODE_PTR=3, TYPE_CODE_BOOL=4,
            error=RuntimeError, GdbError=RuntimeError, MemoryError=RuntimeError,
            Value=MockValue,
            lookup_type=lambda n: MockType(n, 4 if n == 'bool' else 1, 2 if n in ('wchar_t', 'short') else 4),
            parse_and_eval=eval_simple,
            selected_inferior=lambda: SimpleNamespace(read_memory=read_mem),
        )
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        exec_intr = query['sdk_exec_intrinsic']
        self.assertEqual(len(query['SDK_INTRINSICS']), 34)

        p_h, p_l, p_w, p_u = hex(mem_base), hex(mem_base + 0x10), hex(mem_base + 0x20), hex(mem_base + 0x30)
        w_h, w_l, w_w, w_s = hex(mem_base + 0x40), hex(mem_base + 0x60), hex(mem_base + 0x80), hex(mem_base + 0xa0)
        for name, args, expected in (
            ('__IsFunctionOnStack', ['"main"'], ('bool', 1)),
            ('__IsFunctionOnStack', ['"ns::worker"'], ('bool', 1)),
            ('__IsFunctionOnStack', ['"nope"'], ('bool', 0)),
            ('__bitcount', ['0x55'], ('u64', 4)),
            ('__bitcount', ['-1'], ('u64', 64)),
            ('__log2', ['16'], ('u64', 4)),
            ('memcmp', [p_h, p_l, '5'], ('i32', -1)),
            ('memcmp', ['0', p_h, '4'], ('i32', -1)),
            ('memcmp', [p_h, '0', '4'], ('i32', 1)),
            ('strlen', [p_h], ('u32', 11)),
            ('strnlen', [p_h, '5'], ('u32', 5)),
            ('strcmp', [p_h, p_l], ('i32', -1)),
            ('strncmp', [p_h, '"HelX"', '3'], ('i32', 0)),
            ('stricmp', [p_h, p_l], ('i32', 0)),
            ('strnicmp', ['"AbCd"', '"aBcX"', '3'], ('i32', 0)),
            ('_strcmpi', [p_h, p_l], ('i32', 0)),
            ('_stricmp', [p_h, p_l], ('i32', 0)),
            ('_strncnt', [p_u, '3'], ('u64', 2)),
            ('strchr', [p_h, '95'], ('cptr', mem_base + 5)),
            ('strchr', [p_h, '0'], ('cptr', mem_base + 11)),
            ('strrchr', [p_h, '108'], ('cptr', mem_base + 9)),
            ('strspn', [p_h, '"Helo"'], ('u32', 5)),
            ('strcspn', [p_h, '"_"'], ('u32', 5)),
            ('strpbrk', [p_h, '"W_"'], ('cptr', mem_base + 5)),
            ('strstr', [p_h, p_w], ('cptr', mem_base + 6)),
            ('wcslen', [w_h], ('u32', 11)),
            ('wcsnlen', [w_h, '4'], ('u32', 4)),
            ('wcscmp', [w_h, w_l], ('i32', -1)),
            ('wcsncmp', [w_h, w_h, '5'], ('i32', 0)),
            ('wcsicmp', [w_h, w_l], ('i32', 0)),
            ('wcsnicmp', [w_h, w_l, '5'], ('i32', 0)),
            ('_wcscmpi', [w_h, w_l], ('i32', 0)),
            ('_wcsncnt', [w_s, '10'], ('u64', 5)),
            ('_wcsnicmp', [w_h, w_l, '5'], ('i32', 0)),
            ('wcschr', [w_h, '95'], ('wptr', mem_base + 0x40 + 10)),
            ('wcsrchr', [w_h, '108'], ('wptr', mem_base + 0x40 + 18)),
            ('wcsspn', [w_h, w_h], ('u32', 11)),
            ('wcscspn', [w_h, w_w], ('u32', 2)),
            ('wcspbrk', [w_h, w_w], ('wptr', mem_base + 0x40 + 4)),
            ('wcsstr', [w_h, w_w], ('wptr', mem_base + 0x40 + 12)),
        ):
            with self.subTest(intrinsic=name, args=args):
                self.assertEqual(exec_intr(name, args), expected)
        with self.assertRaisesRegex(RuntimeError, '__log2'):
            exec_intr('__log2', ['0'])

    def test_sdk_general_cast_rewriter_bigints_vectors_memptrs_and_neg_zero(self):
        query = dict(request=dict(sdk_text=True, saved_ranges=[(0x82001000, 0x82001100)]))
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        known_tags = {'struct Box', 'enum Mode', 'short'}

        class MockType:
            def __init__(self, name, code, size, *, is_vector=False, target=None, extent=0):
                self.name, self.code, self.sizeof = name, code, size
                self.is_vector, self._target, self._extent = is_vector, target, extent

            def strip_typedefs(self):
                return self

            def unqualified(self):
                return self

            def target(self):
                return self._target

            def range(self):
                return (0, self._extent - 1)

            def __str__(self):
                return self.name

        def lookup(name):
            if name in known_tags:
                return MockType(name, 1, 2 if name == 'short' else 4)
            raise RuntimeError(f'No type named {name}.')

        gdb = SimpleNamespace(
            TYPE_CODE_INT=1, TYPE_CODE_FLT=2, TYPE_CODE_ARRAY=3, TYPE_CODE_PTR=4,
            TYPE_CODE_STRUCT=5, TYPE_CODE_UNION=6, TYPE_CODE_MEMBERPTR=7, TYPE_CODE_METHODPTR=8,
            error=RuntimeError, GdbError=RuntimeError, MemoryError=RuntimeError, lookup_type=lookup,
        )
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)

        # Expression-wide bare C tag rewriter & C++ *_cast rewriter.
        self.assertEqual(
            query['sdk_retry_bare_c_tags']('1 + (Mode)8', RuntimeError('No symbol "Mode" in current context.')),
            '1 + (enum Mode)8',
        )
        self.assertEqual(
            query['sdk_retry_bare_c_tags']('sizeof(Box) + sizeof(Mode)', RuntimeError('A syntax error in expression')),
            'sizeof(struct Box) + sizeof(enum Mode)',
        )
        self.assertEqual(
            query['sdk_rewrite_cpp_casts']('sizeof(static_cast<double>(reinterpret_cast<int>(x)))'),
            'sizeof(((double)(((int)(x)))))',
        )

        # long128 / unsigned long128 / long256 formatting matches Unicorn.
        raw_128 = int.from_bytes(bytes.fromhex('efcdab89674523011032547698badcfe'), 'little', signed=True)
        self.assertEqual(
            query['sdk_synthetic_bigint_format'](('long128', 16, True, False, raw_128), 10),
            ('long128', '-1512366075204170947332355369683137041'),
        )
        self.assertEqual(
            query['sdk_synthetic_bigint_format'](('long128', 16, True, False, raw_128), 16),
            ('long128', '0xfedcba98765432100123456789abcdef'),
        )
        self.assertEqual(
            query['sdk_synthetic_bigint_format'](('unsigned long128', 16, False, False, raw_128), 10),
            ('unsigned long128', '338770000845734292516042252062085074415'),
        )
        self.assertEqual(
            query['sdk_synthetic_bigint_format'](('long256', 32, True, False, 42), 10, int_format='x'),
            ('long256', '0x000000000000000000000000000000000000000000000000000000000000002a'),
        )

        # NEON vector without saved address renders elements cleanly.
        int_t = MockType('int', 1, 4)
        vec_t = MockType('int32x4_t', 3, 16, is_vector=True, target=int_t, extent=4)

        class VecElem:
            type = int_t

            def __init__(self, n):
                self._n = n

            def __int__(self):
                return self._n

        class VecVal:
            type = vec_t
            address = None

            def __getitem__(self, i):
                return VecElem((i + 1) * 10)

        self.assertEqual(query['sdk_typed_array_presentation'](VecVal(), 10), ('int32x4_t', '{10, 20, 30, 40}'))

        # Member pointers: null -> 'nullptr', non-null -> offset + label.
        class MPVal:
            def __init__(self, t, raw, text):
                self.type, self.bytes, self.address, self._text = t, raw, None, text

            def __str__(self):
                return self._text

        mptr_t = MockType('int C::*', 7, 4)
        null_mp = MPVal(mptr_t, b'\xff\xff\xff\xff', 'NULL')
        val_mp = MPVal(mptr_t, b'\x08\x00\x00\x00', '&C::field')
        self.assertEqual(query['sdk_member_pointer_presentation'](null_mp), ('int C::*', 'nullptr'))
        self.assertEqual(query['sdk_member_pointer_presentation'](val_mp), ('int C::*', '0x00000008 {C::field}'))
        meth_t = MockType('void (C::*)()', 8, 8)
        null_meth = MPVal(meth_t, bytes(8), 'NULL')
        self.assertEqual(query['sdk_member_pointer_presentation'](null_meth), ('void (C::*)()', 'nullptr'))

        # Computed -0.0 sign preservation without extra parse_and_eval calls.
        for expr in ('-0.0', '-0.0f', '-(float)0', '(-1.0) * 0.0', '0.0 / -1.0', '-0.0 + -0.0'):
            self.assertEqual(query['sdk_expr_zero_sign'](expr), -1, expr)
        self.assertEqual(query['sdk_expr_zero_sign']('0.0'), 1)

    def test_sdk_qualified_overloads_function_set_template_sigs_and_volatile_dwarf(self):
        # Paren/template-safe splitting & signature parsing.
        query = dict(request={'sdk_text': True, 'depth': 1}, max_property_children=64)
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        fn_code = object()
        obj = object()
        void_t = SimpleNamespace(code=object(), name='void', sizeof=0, strip_typedefs=lambda: void_t,
                                 unqualified=lambda: void_t, __str__=lambda s: 'void')
        c_type = SimpleNamespace(code=fn_code, fields=lambda: [], target=lambda: void_t,
                                 strip_typedefs=lambda: c_type, unqualified=lambda: c_type,
                                 __str__=lambda s: 'void (void)')
        c_val1 = SimpleNamespace(type=c_type, address=0x81001000)
        c_val2 = SimpleNamespace(type=c_type, address=0x81002000)
        c_sym1 = SimpleNamespace(print_name='helper', symtab=SimpleNamespace(objfile=obj), value=lambda: c_val1)
        c_sym2 = SimpleNamespace(print_name='helper', symtab=SimpleNamespace(objfile=obj), value=lambda: c_val2)
        q_sym1 = SimpleNamespace(print_name='ns::work(int)', symtab=SimpleNamespace(objfile=obj), value=lambda: c_val1)
        q_sym2 = SimpleNamespace(print_name='ns::work(long)', symtab=SimpleNamespace(objfile=obj), value=lambda: c_val2)
        by_pc = {0x81001000: c_sym1, 0x81002000: c_sym2, 0x81003000: q_sym1, 0x81004000: q_sym2}

        def decode_line(name):
            if name == 'helper':
                return ('', [SimpleNamespace(pc=0x81001000), SimpleNamespace(pc=0x81002000)])
            if name == 'ns::work':
                return ('', [SimpleNamespace(pc=0x81003000), SimpleNamespace(pc=0x81004000)])
            return ('', [])

        gdb = SimpleNamespace(
            TYPE_CODE_FUNC=fn_code, TYPE_CODE_PTR=object(), error=RuntimeError, GdbError=RuntimeError,
            decode_line=decode_line,
            block_for_pc=lambda pc: SimpleNamespace(function=by_pc.get(pc), superblock=None),
        )
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)

        self.assertEqual(query['sdk_split_top_level']('int, void (*)(int, int), Pair<int, char>', ','),
                         ['int', ' void (*)(int, int)', ' Pair<int, char>'])
        self.assertEqual(query['sdk_parse_signature_head']('ns::Box<int, 2>::get(void (*)(int, int)) const'),
                         ('ns::Box<int, 2>::get', 'void (*)(int, int)', ' const'))

        # Duplicate plain C functions emit '{Function set}'; qualified C++ overloads emit '{Overloaded function set}'.
        c_cands = query['sdk_overload_candidates']('helper', c_val1)
        self.assertEqual(len(c_cands), 2)
        self.assertEqual(query['sdk_overload_property']('helper', c_cands, 'value')['value'], '{Function set}')

        q_val1 = SimpleNamespace(type=c_type, address=0x81003000)
        q_val2 = SimpleNamespace(type=c_type, address=0x81004000)
        q_sym1.value = lambda: q_val1
        q_sym2.value = lambda: q_val2
        q_cands = query['sdk_overload_candidates']('ns::work', q_val1)
        self.assertEqual(len(q_cands), 2)
        self.assertEqual(query['sdk_overload_property']('ns::work', q_cands, 'value')['value'],
                         '{Overloaded function set}')

        # DWARF 5 + DW_AT_count + volatile-wrapped array static binding.
        def attr(value, form='DW_FORM_data1'):
            return SimpleNamespace(value=value, form=form)

        class Die:
            def __init__(self, offset, tag, attrs, children=(), refs=None, parent=None, cu=None):
                self.offset, self.tag, self.attributes = offset, tag, attrs
                self._children, self._refs, self._parent, self.cu = children, refs or {}, parent, cu

            def iter_children(self):
                return iter(self._children)

            def get_parent(self):
                return self._parent

            def get_DIE_from_attribute(self, name):
                return self._refs[name]

        try:
            from elftools.dwarf.structs import DWARFStructs
        except ImportError:
            self.skipTest('pyelftools is required for DWARF 5 struct test')
        unit = SimpleNamespace(cu_offset=0, header=SimpleNamespace(version=5),
                               structs=DWARFStructs(little_endian=True, dwarf_format=32, address_size=4, dwarf_version=5))
        top = Die(0, 'DW_TAG_compile_unit', {'DW_AT_language': attr(0x002a)}, cu=unit)  # C++17
        unit.get_top_DIE = lambda: top
        anon_s = Die(10, 'DW_TAG_structure_type', {'DW_AT_byte_size': attr(4)}, parent=top, cu=unit)
        subrange = Die(11, 'DW_TAG_subrange_type', {'DW_AT_count': attr(3)}, cu=unit)
        arr_d = Die(12, 'DW_TAG_array_type', {}, children=(subrange,), refs={'DW_AT_type': anon_s}, cu=unit)
        vol_d = Die(13, 'DW_TAG_volatile_type', {}, refs={'DW_AT_type': arr_d}, cu=unit)
        var_d = Die(14, 'DW_TAG_variable', {
            'DW_AT_name': attr(b'vitems'), 'DW_AT_decl_file': attr(1), 'DW_AT_decl_line': attr(5),
            'DW_AT_location': attr(b'\x03\x00\x40\x00\x81', form='DW_FORM_exprloc'),
        }, refs={'DW_AT_type': vol_d}, parent=top, cu=unit)
        unit.iter_DIEs = lambda: iter((top, anon_s, arr_d, vol_d, var_d))
        debug = SimpleNamespace(iter_CUs=lambda: (unit,), line_program_for_CU=lambda cu: object())
        layout = ('struct', 4, (('word', 0),))
        with patch('coreview_gdb.dwarf_source_path', return_value='/src/v.cpp'):
            bindings = dwarf_anonymous_static_bindings(debug, {10: (layout, '__unnamed_type_1')})
        self.assertIn('vitems', bindings)
        self.assertEqual(bindings['vitems'][4][(None,)], (0, layout, '__unnamed_type_1', ((3, 4),),
                                                          (1, False, False, False, True, False)))

    def test_sulpha_nrbf_round_trips_datastore_profiles_snapshots_and_dotnet_records(self):
        from sulpha import FRAME, datastore, datastore_header
        from sulpha_nrbf import parse as parse_nrbf

        def tlv(tag, payload):
            size = len(payload)
            if size < 0x80:
                return bytes((tag, size)) + payload
            width = (size.bit_length() + 7) // 8
            return bytes((tag, 0x80 | width)) + size.to_bytes(width, 'big') + payload

        def pkt(agent, body, req=1):
            return FRAME.pack(agent, req, len(body)) + body

        def prop(pid, kind, name, mn=None, mx=None):
            body = tlv(129, bytes((pid,))) + tlv(131, bytes((kind,))) + tlv(143, name)
            if mn is not None:
                body += tlv(146, mn)
            if mx is not None:
                body += tlv(147, mx)
            return tlv(48, body)

        voice_props = (prop(1, 142, b'Name')
                       + prop(2, 3, b'State', (0).to_bytes(4, 'big'), (2).to_bytes(4, 'big'))
                       + prop(3, 7, b'Gain')
                       + prop(4, 254, b'Blob'))
        voice_ev = tlv(48, tlv(129, b'\x01') + tlv(140, b'\x01') + tlv(134, b'\x01')
                       + tlv(143, b'Voice') + tlv(49, voice_props))
        tick_ev = tlv(48, tlv(129, b'\x03') + tlv(143, b'Tick') + tlv(49, prop(1, 3, b'Count')))
        cmd_ev = tlv(48, tlv(129, b'\x01') + tlv(143, b'Mute') + tlv(49, prop(1, 3, b'VoiceId')))
        st_rows = (tlv(48, tlv(129, (0).to_bytes(4, 'big')) + tlv(143, b'Stopped'))
                   + tlv(48, tlv(129, (1).to_bytes(4, 'big')) + tlv(143, b'Playing')))
        st_item = tlv(48, tlv(129, b'\x01') + tlv(143, b'VoiceState') + tlv(152, b'\x00') + tlv(49, st_rows))
        ver = tlv(164, tlv(129, b'\x01') + tlv(129, b'\x02') + tlv(129, b'\x03'))
        agent = (tlv(143, b'NgsAgent') + tlv(144, b'Audio agent') + ver
                 + tlv(177, voice_ev + tick_ev) + tlv(182, cmd_ev) + tlv(183, st_item))
        guid_bytes = bytes.fromhex('112233445566778899aabbccddeeff00')

        def ts_tlv(sec):
            return tlv(96, tlv(128, int((1.0 + sec) * 1_000_000_000).to_bytes(8, 'big')))

        raw = bytearray(struct.pack('<4sI', b'SULP', 1000))
        raw.extend(pkt(1, tlv(100, tlv(131, guid_bytes) + tlv(123, agent))))
        create_ev = (tlv(124, tlv(129, b'\x01') + tlv(49, tlv(1, b'Hero\x00') + tlv(2, (1).to_bytes(4, 'big'))
                                                      + tlv(3, struct.pack('>f', 0.5)) + tlv(4, b'\xde\xad')))
                     + tlv(125, tlv(138, (42).to_bytes(4, 'big')) + tlv(139, (0).to_bytes(4, 'big'))))
        raw.extend(pkt(1, ts_tlv(0.0) + tlv(120, create_ev)))
        raw.extend(pkt(1, ts_tlv(1.0) + tlv(120, tlv(124, tlv(129, b'\x03') + tlv(49, tlv(1, (7).to_bytes(4, 'big')))))))
        raw.extend(pkt(1, ts_tlv(2.0) + tlv(120, tlv(124, tlv(129, b'\x03') + tlv(49, tlv(1, (9).to_bytes(4, 'big')))))))

        full = BytesIO()
        self.assertEqual(write_datastore(BytesIO(raw), full), 3)
        full.seek(0)
        trimmed = BytesIO()
        self.assertEqual(select_datastore(full, trimmed, (1.0, 2.0), sdk_selection=True), 2)

        trimmed.seek(0)
        raw_header = parse_nrbf(trimmed)
        self.assertEqual(trimmed.tell(), raw_header['EventsOffset'])
        trimmed.seek(0)
        meta = datastore_header(trimmed)
        self.assertEqual(meta['Version'], '1.0.3')
        self.assertGreater(meta['SnapshotSize'], 0)

        trimmed.seek(0)
        rows = list(datastore(trimmed, {}, include_snapshot=True))
        profiles = {r['agent_id']: r for r in rows if r['kind'] == 'profile'}
        self.assertEqual(profiles[1]['guid'], '11223344-5566-7788-99aa-bbccddeeff00')
        self.assertEqual(profiles[1]['version'], '1.2.3')
        self.assertEqual(profiles[1]['commands'][1]['name'], 'Mute')
        self.assertEqual(profiles[1]['string_tables'][1]['entries'], {0: 'Stopped', 1: 'Playing'})
        snaps = [r for r in rows if r['kind'] == 'snapshot']
        self.assertEqual(len(snaps), 1)
        self.assertEqual(snaps[0]['node'], 42)
        self.assertEqual({p['name']: p['value'] for p in snaps[0]['properties']},
                         {'Name': 'Hero\x00', 'State': 1, 'Gain': 0.5, 'Blob': b'\xde\xad'})

        # Exercise .NET BinaryFormatter array & null-run records (0x0d, 0x0e, 0x0f, 0x10, 0x11) and UTF-8 Char.
        nrbf = bytearray(struct.pack('<Biiii', 0, 1, -1, 1, 0))
        nrbf.extend(struct.pack('<Bi', 4, 1))
        nrbf.extend(net_string('Demo') + struct.pack('<i', 4))
        for field_name in ('objs', 'strs', 'bytes', 'ch'):
            nrbf.extend(net_string(field_name))
        nrbf.extend(bytes((5, 6, 7, 0)))  # ObjectArray, StringArray, PrimitiveArray, Primitive
        nrbf.extend(bytes((2, 3)))  # Byte primitive array, Char primitive
        nrbf.extend(struct.pack('<BiBiBi', 9, 2, 9, 3, 9, 4))
        nrbf.extend('é'.encode('utf-8'))
        # Object array with ObjectNullMultiple256 (0x0d) + boxed Int32 (0x08) + ObjectNullMultiple (0x0e)
        nrbf.extend(struct.pack('<BiiBBBBiBi', 16, 2, 5, 13, 2, 8, 8, 99, 14, 2))
        # String array with BinaryObjectString (0x06), ObjectNull (0x0a), and MemberReference back to string (0x09)
        nrbf.extend(struct.pack('<BiiBi', 17, 3, 3, 6, 5) + net_string('hi') + struct.pack('<BBi', 10, 9, 5))
        # ArraySinglePrimitive of Byte (0x0f)
        nrbf.extend(struct.pack('<BiiB', 15, 4, 3, 2) + b'\x01\x02\x03')
        nrbf.append(11)  # MessageEnd
        nrbf.extend(b'TAIL')
        stream = BytesIO(nrbf)
        parsed = parse_nrbf(stream)
        self.assertEqual(parsed, {'objs': [None, None, 99, None, None], 'strs': ['hi', None, 'hi'],
                                  'bytes': [1, 2, 3], 'ch': 'é'})
        self.assertEqual(stream.read(), b'TAIL')


if __name__ == '__main__':
    unittest.main()
