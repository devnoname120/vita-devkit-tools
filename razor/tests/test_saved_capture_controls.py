from contextlib import redirect_stdout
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
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))

from core_heap import check_neighbors, heap_report, mspace_address
from core_heap_bins import BinCheck
from core_heap_text import heap_sdk_text
from core_disassembly import CodeMemory, CodeRange, DisassemblyStream, elf_code_ranges, patched_import_slot
from core_exceptions import describe_stop
from core_fibers import serve_fiber, write_unwind_elf
from core_gpu import gpu_activity, gpu_snapshot
from coreview_gdb import (GDB_QUERY, RESULT, gdb_symbol_file, result as gdb_query_result, watch_character,
                          watch_expression, watch_integer, watch_source_line)
from debug_memory import search_saved_memory
from parse_core import (Core, Note, Segment, Symbols, app_info, app_list, budget_info, decode, decode_corefile, decode_files,
                        decode_libraries, decode_memory_blocks, decode_modules, decode_process, decode_system,
                        decode_threads, device_info, event_log_info,
                        external_processes, module_metadata, object_summary, saved_deadlocks, saved_sync_objects,
                        screenshot_info, screenshot_png, ult_objects, ult_runtimes, user_data)
from psp2coreview import DumpView, unwind_function_start
from sulpha import (FILE, FRAME, SulphaServer, SulphaWindow, bookmark_rows, capture, command_payload, datastore_bookmarks,
                    field, filter_argument, filter_payload, main as sulpha_main, ngs_graph, ngs_voice_output)
from sulpha_audio import Packet, Timeline, analysis_peak_block_frames, collect_pcm
from sulpha_datastore import EVENT, net_string, select_datastore, snapshot_state, write_datastore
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

    def test_saved_thread_gdb_loads_runtime_unwind_without_shadowing_user_symbols(self):
        with TemporaryDirectory() as directory:
            scratch = Path(directory)
            view = DumpView(scratch, StringIO(), [], None)
            thread = dict(uid=9)
            local_module = dict(uid=3, name='title')
            saved_module = dict(uid=4, name='SceLibKernel')
            user_elf = scratch / 'title.elf'
            carrier = scratch / 'unwind-00000004.elf'
            view.info = dict(modules=[local_module, saved_module], threads=[thread])
            view.module_symbols = {3: user_elf}
            view.symbols = [(user_elf, None)]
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
                self.assertLess(commands.index(f'file "{user_elf}"'),
                                commands.index(f'add-symbol-file "{carrier}"'))
                self.assertLess(commands.index(f'add-symbol-file "{carrier}"'),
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
        value.assert_called_once_with('array', sdk_text=True)
        self.assertEqual(output.getvalue(), 'array value\n' + ''.join(f'  [{i}]: {i}\n' for i in range(130)))
        self.assertEqual([call.args for call in query.call_args_list], [('children',), ('children',)])
        self.assertEqual([call.kwargs for call in query.call_args_list],
                         [dict(expression='array', first=64, count=64, sdk_text=True),
                          dict(expression='array', first=128, count=2, sdk_text=True)])
        output.seek(0)
        output.truncate()
        view.show_property_value(row)
        self.assertTrue(output.getvalue().endswith('  [63]: 63\n  66 more children (use var children)\n'))

    def test_sdk_character_previews_are_bounded_by_capture_and_declaration(self):
        character = SimpleNamespace(code=3, name='char')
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
                              TYPE_CODE_STRUCT=6, TYPE_CODE_UNION=7, MemoryError=MemoryError,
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
        request.update(sdk_text=True, saved_ranges=[(0x1000, 0x1001)])
        child = context['child_value'](value, range(3), 1, 0)
        self.assertEqual((child['name'], child['available']), ('[1]', False))
        value.__getitem__.assert_not_called()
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
        gdb = SimpleNamespace(TYPE_CODE_PTR=1, TYPE_CODE_INT=3)
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        render = query['sdk_integral_presentation']
        self.assertEqual(render(value, 16), ('_Wchart*', '0x00008000 {0x4402}'))
        value.dereference.assert_called_once_with()
        value.dereference.reset_mock()
        request['saved_ranges'] = [(0x8000, 0x8001)]
        self.assertEqual(render(value, 10), ('_Wchart*', '0x00008000'))
        child = query['child_value'](value, [None], 0, 0)
        self.assertFalse(child['available'])
        self.assertIsNone(child['value'])
        self.assertEqual(render(Pointer(0), 10), ('_Wchart*', '0x00000000 <Bad Ptr>'))
        self.assertEqual(query['child_value'](Pointer(0), [None], 0, 0)['value'], 'Error fetching value from target.')
        value.dereference.assert_not_called()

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
                return 'unsigned char **'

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
        with patch.dict(sys.modules, gdb=SimpleNamespace(TYPE_CODE_PTR=1, TYPE_CODE_VOID=3, TYPE_CODE_INT=2)):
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
        self.assertEqual(display(value, target, 10), ('unsigned char**', '0x00008000'))
        self.assertFalse(query['child_value'](value, [None], 0, 0)['available'])
        value.dereference.assert_not_called()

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
        gdb = SimpleNamespace(TYPE_CODE_PTR=1, TYPE_CODE_ARRAY=2, TYPE_CODE_INT=3,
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

    def test_sdk_wide_watch_reads_only_the_declared_utf16_units(self):
        view = DumpView(None, StringIO(), [], None)
        row = dict(name='sample', type='_Wchart [2]', value=None, available=True, children=[], child_count=2,
                   string_address=0x8000, string_extent=4, first_index=0, character_type='_Wchart',
                   character_signed=False)
        view.core = Mock()
        view.core.memory_chunks.return_value = [(0x8000, memoryview(b'\x02\x44\x01\x00'))]
        with patch.object(view, 'gdb_query', return_value=row) as query:
            rendered = view.value_property('sample, su', sdk_text=True)
        query.assert_called_once_with('watch-utf16', expression='sample')
        view.core.memory_chunks.assert_called_once_with(0x8000, 0x8004)
        self.assertEqual(rendered['type'], '_Wchart[2]')
        self.assertEqual(rendered['value'], '"\u4402\x01...')
        self.assertEqual([child['value'] for child in rendered['children']], ["17410 L'\u4402'", "1 L'\x01'"])
        self.assertEqual(watch_expression('sample, su'), ('sample, su', None))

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
        value = BoolValue(0)
        value.address = None
        self.assertEqual(render('ready', value, 0)['value'], 'false')
        request.update(sdk_text=False, saved_ranges=[(0x8000, 0x8001)])
        self.assertEqual(render('ready', BoolValue(1), 0)['value'], '0x1')
        BoolValue.format_string.assert_called_once_with(raw=True, max_elements=16, format='x')
        read.assert_not_called()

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
            (5, 10, 'x', 'Read | 0x00000004 (0x00000005)'),
            (4, 16, None, ' (0x00000004)'),
            (12, 10, None, '12'),
            (0x8000, 10, 'i', ' (32768)'),
        ):
            with self.subTest(number=number, radix=radix, specifier=specifier):
                self.assertEqual(render(EnumValue(number), radix, specifier), ('enum Mode', text))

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
        query['sdk_value_presentation'] = lambda value, radix, depth: ('int', str(value))
        render = query['sdk_record_presentation']
        self.assertEqual(render(RecordValue(), 10, 0), ('volatile Fields', '{ debt=-19 }'))
        read_field.assert_called_once_with(field)
        read_field.reset_mock()
        for position in (29, 32):
            field.bitpos = position
            self.assertIsNone(render(RecordValue(), 10, 0))
        read_field.assert_not_called()

    def test_sdk_record_pointer_uses_named_placeholders_without_reading_partial_storage(self):
        class Type:
            def __init__(self, spelling, code, size):
                self.spelling, self.code, self.sizeof = spelling, code, size

            def __str__(self):
                return self.spelling

            def strip_typedefs(self):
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
        child = query['child_value'](value, [field], 0, 0)
        self.assertEqual((child['name'], child['value'], child['available']),
                         ('item', 'Error fetching value from target.', False))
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
        view.module_symbols[0xfffffff0] = Path('/tmp/fixture.elf')
        view.run('module list --sdk-text', Path('.'))
        view.run('module list', Path('.'))
        self.assertEqual(output.getvalue(),
                         'No core file loaded.\n'
                         '# ID         Name  Load Address       Size       Symbols\n'
                         '0 4294967280 α🎮   0x0000000081000004 0x00000070 /tmp/fixture.elf\n'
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
            raw = dict(filename='src/game.c', local_file=r'C:\build\game.c', line=10)
            frames = [dict(index=0, sdk_index=3), dict(index=1, sdk_index=4)]
            sdk = dict(filename=r'C:\build\game.c', line=11)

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
            self.assertEqual(context['sdk_source'], sdk)
            self.assertEqual(project.call_args_list, [call(frames)] * 3)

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

    def test_sdk_saved_nonfinite_float_preserves_nan_kind_and_requires_full_width(self):
        read = Mock()
        query = dict(request={'saved_ranges': [(0x8000, 0x8008)]})
        definitions = GDB_QUERY.split("\ntry:\n    mode = request['mode']", 1)[0]
        gdb = SimpleNamespace(selected_inferior=lambda: SimpleNamespace(read_memory=read))
        with patch.dict(sys.modules, gdb=gdb):
            exec(definitions, query)
        classify = query['sdk_saved_float_special']
        for width, bits, expected in (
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
                read.assert_called_once_with(0x8000, width)
        read.reset_mock()
        self.assertIsNone(classify(0x8001, 8))
        self.assertIsNone(classify(None, 4))
        read.assert_not_called()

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
        self.assertEqual(query.call_args_list, [call('value', expression=addr, depth=0, radix=10,
                                                     scalar='character_or_pointer')
                                                for addr in ('0x61000030','0x61000040')])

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
        with patch.object(view, 'gdb_query', return_value=dict(available=True, scalar=0, byte_size=4, pointer=True)):
            self.assertEqual(view.value_property('null_pointer, md')['value'], '0x00000000 <Bad Ptr>')
        self.assertEqual(watch_expression('(first, m)'), ('(first, m)', None))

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
              patch('sulpha_datastore.datastore', return_value=iter(rows)),
              patch('sulpha_datastore.header', side_effect=header),
              patch('sulpha_datastore.snapshot_state', wraps=snapshot_state) as snapshot):
            self.assertEqual(select_datastore(source, output, (9e-7, 19e-7), sdk_selection=True), 3)
        self.assertEqual((completed['FirstEventTime'], completed['LastEventTime']), (10, 25))
        self.assertEqual(completed['BookmarksCount'], 0)
        self.assertGreater(completed['SnapshotSize'], 0)
        self.assertEqual(snapshot.call_args.args[0][2][1]['properties'][1]['value'], 'At start')
        begin, stop = completed['SnapshotOffset'], completed['AgentOffset']
        self.assertIn(b'SulphaTool.TraceNode+Snapshot', output.getvalue()[begin:stop])


if __name__ == '__main__':
    unittest.main()
