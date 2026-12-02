from contextlib import closing, redirect_stdout
import csv
import gzip
from hashlib import sha256
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
from random import Random
import struct
import sys
import tempfile
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from controller_capture import (Controller, RECORD, RecordFilter, capture_events, capture_stream, playlist_order,
                                decode_pad_state, decode_touch_state, encode_pad_state, encode_touch_state,
                                random_entries, record_fields, records, typed_console_events, write_bundle)
from collect_crash import wait_for_crash
from console_output import channel, console_rows, registered_console, write_console
from crash_server import CrashStore, Requests, crash_metadata, load_minidump
from dbgp_objects import synchronization_objects
from deci4p_client import PA_EVENTS
from deci4p_host import (PROTOCOL_CTRLP, PROTOCOL_DCMP, PROTOCOL_DRFP, PROTOCOL_LOADP, PROTOCOL_TTYP, TTYP_ACK, TTYP_PACKET,
                         ChannelLog, ConsoleCache, ConsoleInputPipe, ConsoleLogs, CtrlpClient, Deci4pStream, DrfpServer,
                         TargetManager, TtyServer, console_log_mapping, loadp_command, packet_event)
from deci4p_wire import encode_packet, encode_string
from devkit_console import NODE_CP, NODE_PC, NODE_VITA_SDIO, PROTOCOL_TSMP, packets, tsmp
from dump_analysis import analysis
from event_capture import (BootEventConsole, NETWORK_CLOCK_TAG, POWER_PROBE_TAG, SCHEMA_QUERY,
                           SCHEMA_SYNC_TAG, capture_cp_frames, capture_host_events, encode_capture,
                           event_filter, main as event_main, merge_captures, network_cp_frames, read_capture, record_document,
                           query_viewer_schemas, require_powered_off)
from event_filters import FilterState
from event_host import HOST_PROVIDER
from event_reports import event_values
from event_schema import decode_capture
from packet_log import CapturedStream
from pamp_wire import HEADER as PAMP_HEADER, PROTOCOL as PAMP, STARTED, STOPPED, TRACE_DATA
from core_bridge import Segment, decode_tty
from psp2coreview import DumpView
from rep import ReplayImage
from rep_compile import SurfaceAllocations
from sgx_pds import HALT, dependent_sampler_registers, dependent_texture_words
from sulpha import capture, ngs_graph
from sulpha_datastore import write_datastore
from tm_network import MANAGEMENT_NODE, TSMP_HEADER, unit_packet


def tlv(tag, payload):
    return bytes((tag, len(payload))) + payload


def packet(agent, message):
    return struct.pack('>BBH', agent, 1, len(message)) + message


class DevKitFormats(unittest.TestCase):
    def test_performance_analysis_subscription_only_publishes_native_notices(self):
        events = StringIO()
        stream = Deci4pStream(None, None, events)
        primary, peer, monitor = bytearray(), bytearray(), bytearray()
        stream.subscribers = {1: ('monitor', monitor)}

        def packet(opcode, sequence, payload):
            return PAMP_HEADER.pack(opcode, sequence, len(payload), 0) + payload

        start = packet(STARTED, 1, struct.pack('<I', 2))
        data = packet(TRACE_DATA, 2, struct.pack('<I', 7) + b'\x00\xff')
        stop = packet(STOPPED, 3, struct.pack('<I', 3))
        stream.record('<<', 0xa100, 0x4000, PAMP, start)
        self.assertFalse(monitor)
        self.assertEqual(events.getvalue(), '')
        stream.subscribers.update({2: (PA_EVENTS, primary), 3: (PA_EVENTS, peer)})
        stream.record('>>', 0x4000, 0xa100, PAMP, start)
        for frame in (start, data, stop, packet(8, 4, bytes(12)), stop[:-1]):
            stream.record('<<', 0xa100, 0x4000, PAMP, frame)

        self.assertEqual(primary, peer)
        self.assertFalse(monitor)
        self.assertEqual(events.getvalue(), '')
        a, b, c = map(json.loads, primary.splitlines())
        self.assertEqual([(row['kind'], row['sequence']) for row in (a, b, c)],
                         [('trace_started', 1), ('trace_data', 2), ('trace_stopped', 3)])
        self.assertEqual((a['reason'], c['reason']), (2, 3))
        self.assertEqual((b['stream_word'], b['data_bytes'], b['data_hex']), (7, 2, '00ff'))
        self.assertEqual((a['source_node'], a['destination_node'], a['protocol'], a['direction']),
                         (0xa100, 0x4000, PAMP, '<<'))

    def test_event_filter_revisions_change_the_rules_at_packet_arrival(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / 'filters.db'
            with closing(FilterState(state_path)) as writer, closing(FilterState(state_path)) as reader:
                deny = event_filter('0xffff:0xffff=off')
                allow = event_filter('0x2711:1=on')
                with patch('event_filters.time.time_ns', side_effect=(10_000, 20_000)):
                    first = writer.replace(1, [deny])
                    second = writer.replace(1, [deny, allow])
                self.assertEqual(deny, (None, None, False))
                self.assertEqual(reader.get(1), second)
                self.assertEqual(reader.changes(1, first['revision']), [second])
                self.assertEqual(reader.get(2)['rules'], [])
                title = b'TEST00001\0\0\0'
                sample = struct.pack('<H2xII12sHHIIIIQQII', 1, 64, 10, title, 10001, 1,
                                     5, 6, 50, 500, 42, 123456, 0, 0)
                payload = tsmp(6, 12, 0, sample)[16:]
                frames = [(timestamp, (NODE_CP, 0, PROTOCOL_TSMP, payload)) for timestamp in (5, 15, 25)]
                captured = capture_cp_frames(frames, 1, filter_at=lambda stamp: reader.get(1, stamp)['rules'])
                self.assertEqual(len(captured['events']), 2)

    def test_loadp_lifecycle_events_preserve_wire_fields(self):
        # Saved AppMgr load-execute exchange on a DevKit.
        spawn = bytes.fromhex('00840000 7d2f0500 2d61c301 00000000 b5220700')
        created = bytes.fromhex('00800000 7d2f0500 b5220700 a3d7c501 00000000')
        killed = bytes.fromhex('00820000 7d2f0500 a961c301 00000000')
        self.assertEqual(packet_event('<<', PROTOCOL_LOADP, spawn),
                         dict(kind='process_load_exec', action=0, pid=0x52f7d, replacement_pid=0x722b5,
                              ticks_us=0x1c3612d))
        self.assertEqual(packet_event('<<', PROTOCOL_LOADP, created),
                         dict(kind='process_created', action=0, parent_pid=0x52f7d, pid=0x722b5,
                              ticks_us=0x1c5d7a3))
        self.assertEqual(packet_event('<<', PROTOCOL_LOADP, killed),
                         dict(kind='process_kill', action=0, pid=0x52f7d, ticks_us=0x1c361a9))
        self.assertEqual(packet_event('<<', PROTOCOL_LOADP, b'\x02' + created[1:])['action'], 2)

        result = 0x3003b
        failed = b'\x00\x85' + spawn[2:] + struct.pack('<I', result)
        self.assertEqual(packet_event('<<', PROTOCOL_LOADP, failed),
                         dict(kind='process_load_exec_failed', action=0, pid=0x52f7d, replacement_pid=0x722b5,
                              ticks_us=0x1c3612d, result=result))
        self.assertIsNone(packet_event('<<', PROTOCOL_LOADP, failed[:-1]))
        unloaded = struct.pack('<BBHIIQ', 3, 0x91, 0, 0x52f7d, 0x40010001, 0x1c361a9)
        self.assertEqual(packet_event('<<', PROTOCOL_LOADP, unloaded),
                         dict(kind='module_unloaded', action=3, pid=0x52f7d, module=0x40010001,
                              ticks_us=0x1c361a9))

        for opcode, kind in ((0x83, 'process_loading'), (0x92, 'module_loading')):
            path = 'host0:/fixture/λ.suprx'
            payload = struct.pack('<BBHI', 0, opcode, 0, 75) + encode_string(path)
            self.assertEqual(packet_event('<<', PROTOCOL_LOADP, payload),
                             dict(kind=kind, progress=75, path=path))
            self.assertIsNone(packet_event('<<', PROTOCOL_LOADP, payload[:-1]))
            self.assertIsNone(packet_event('>>', PROTOCOL_LOADP, payload))

    def test_loadp_thread_overrides_set_native_attribute_bits(self):
        packet = loadp_command('launch-suspended', ['host0:/fixture.self'],
                               options=dict(priority=123, stack_size=0x60000))
        self.assertEqual(struct.unpack_from('<BBH5I', packet), (3, 0, 0, 0x600, 0, 123, 0x60000, 0))
        with self.assertRaisesRegex(ValueError, 'priority'):
            loadp_command('launch', ['host0:/fixture.self'], options=dict(priority=63))
        with self.assertRaisesRegex(ValueError, 'stack size'):
            loadp_command('launch', ['host0:/fixture.self'], options=dict(stack_size=256))
        with self.assertRaisesRegex(ValueError, 'SELF path'):
            loadp_command('launch', ['VSDK00001'], options=dict(priority=123))

    def test_stock_crash_upload_preserves_binary_data_and_comment(self):
        boundary = b'---psvitacorefile'
        # Include boundary-like bytes with a suffix inside the dump.
        dump = b'\x00\x81\xff\r\n' + boundary + b'not-a-delimiter\r\x00'
        filename = 'psp2core-fixture.psp2dmp'
        comment = 'First line\n第二行'
        body = (boundary + b'\r\nContent-Disposition: form-data; name="corefile"; filename="'
                + filename.encode() + b'"\r\nContent-Type: application/octet-stream\r\n\r\n' + dump
                + b'\r\n' + boundary + b'\r\nContent-Disposition: form-data; name="comment"; '
                b'filename="psp2core-fixture-comment.txt"\r\nContent-Type: text/plain\r\n\r\n'
                + comment.encode() + b'\r\n' + boundary + b'--\r\n')
        headers = {'Content-Type': 'multipart/form-data; boundary=-psvitacorefile'}
        auth = {'Authorization': 'Bearer local-key'}
        route = '/sdk-upload/stock-key/ABCD00001/1.00'

        with tempfile.TemporaryDirectory() as directory, ThreadingHTTPServer(('127.0.0.1', 0), Requests) as server:
            server.authorization = b'Bearer local-key'
            server.sdk_upload_token = b'stock-key'
            server.store = CrashStore(Path(directory))
            worker = Thread(target=server.serve_forever)
            worker.start()

            def request(method, path, payload=None, request_headers=None):
                client = HTTPConnection(*server.server_address, timeout=5)
                try:
                    client.request(method, path, payload, request_headers or {})
                    reply = client.getresponse()
                    return reply.status, reply.read()
                finally:
                    client.close()

            try:
                with patch('crash_server.crash_location', return_value=('game', 1, 0x81000000, 0x81000020, 3, None)):
                    self.assertEqual(request('POST', route.replace('stock-key', 'wrong'), body, headers)[0], 404)
                    self.assertEqual(request('POST', route, body[:-10], headers)[0], 400)
                    first = request('POST', route, body, headers)
                    self.assertEqual(first[0], 200)
                    self.assertEqual(request('POST', route, b'\r\n' + body, headers), first)
                report = json.loads(first[1])
                self.assertEqual(report['sha256'], sha256(dump).hexdigest())
                record = f"/reports/{report['id']}"
                self.assertEqual(request('GET', record)[0], 401)
                self.assertEqual(request('GET', record + '/dump', request_headers=auth), (200, dump))
                meta = json.loads(request('GET', record, request_headers=auth)[1])
                self.assertEqual((meta['filename'], meta['comment']), (filename, comment))
                groups = json.loads(request('GET', '/groups', request_headers=auth)[1])
                self.assertEqual([group['count'] for group in groups], [1])
                code, report_page = request('GET', '/reports?title=ABCD00001&reason=0x3&limit=1',
                                            request_headers=auth)
                self.assertEqual(code, 200)
                self.assertEqual([item['id'] for item in json.loads(report_page)], [report['id']])
                code, group_csv = request('GET', '/groups?order=recent&format=csv', request_headers=auth)
                self.assertEqual(code, 200)
                self.assertIn(b'ABCD00001,1.00,game,1,32,3,,1', group_csv)
                self.assertEqual(request('GET', '/groups?limit=1&limit=2', request_headers=auth)[0], 400)
            finally:
                server.shutdown()
                worker.join()

    def test_dump_script_selects_native_ids_and_reads_a_right_aligned_console_tail(self):
        raw_tty = struct.pack('<III', 8, 0, 4096) + b'\0' * (4096 - 16) + b'last debug line\n'
        output, mirror = StringIO(), StringIO()
        view = DumpView(Path('.'), output, (), None, mirror)
        fault = dict(uid=0x40010003, stop_reason=0x30002, name='worker', registers=None, pc=0x81002000,
                     entry=0x81001000, status=4, priority=96, affinity=3)
        other = dict(fault, uid=0x40010005, stop_reason=0, name='main')
        suspended = dict(fault, uid=0x40010007, stop_reason=0x10002, name='suspended')
        view.info = dict(threads=[suspended, fault, other], modules=[], segments=[], TTY_INFO=decode_tty(raw_tty),
                         PROCESS_INFO=dict(pid=0x51234, path='host0:/test.self'))
        view.thread = 2
        for command in ('~', 'select id:0x40010005', 'var tid', 'thread select #', '$tid',
                        '||', 'process tty', '.echo "saved console"'):
            self.assertTrue(view.run(command, Path('.')))
        self.assertEqual(view.thread, 1)
        marked = [line.split()[2] for line in output.getvalue().splitlines() if line.startswith('#')]
        self.assertEqual(marked, ['0x40010003'])
        self.assertFalse(view.run('.quit', Path('.')))
        self.assertIn('\n0x40010005\n0x40010003\nhost0:/test.self\nlast debug line\nsaved console\n', output.getvalue())
        self.assertEqual(output.getvalue(), mirror.getvalue())

    def test_crash_metadata_rejects_an_extra_compression_wrapper(self):
        wrapped = gzip.compress(gzip.compress(b'\x7fELF\x01\x01' + bytes(256)))
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'Expected Vita ELF core data inside gzip'):
                crash_metadata(wrapped, 512, Path(directory))

    def test_load_minidump_accepts_the_uploader_memoryview(self):
        header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01', 4, 40, 1, 0, 52, 0, 0,
                             52, 32, 0, 0, 0, 0)
        for payload in (header, gzip.compress(header)):
            with memoryview(payload) as view:
                self.assertEqual(load_minidump(view).notes, [])

    def test_dump_script_saves_adjacent_segments_and_preserves_files_on_failure(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            view = DumpView(directory, StringIO(), (), None)
            view.info = dict(threads=[], modules=[])
            view.core = SimpleNamespace(segments=[Segment(0x81000000, b'ABCD', 6),
                                                  Segment(0x81000004, b'EFGH', 6),
                                                  Segment(0x81000009, b'JK', 6)])
            view.run('process save-mem "two segments.bin" 0x81000002 l6', directory)
            selected = directory / 'two segments.bin'
            self.assertEqual(selected.read_bytes(), b'CDEFGH')
            with self.assertRaisesRegex(ValueError, '0x81000008 is absent'):
                view.run('write-mem missing.bin 0x81000007 0x8100000a', directory)
            self.assertFalse((directory / 'missing.bin').exists())
            with self.assertRaises(FileExistsError):
                view.run('write-mem "two segments.bin" 0x81000000 l4', directory)
            self.assertEqual(selected.read_bytes(), b'CDEFGH')

    def test_boot_capture_refuses_power_on_and_ignores_unrelated_power_replies(self):
        def reply(tag, state):
            return encode_packet(NODE_CP, NODE_PC, PROTOCOL_TSMP,
                                 struct.pack('<BBHIIII', 4, 1, 0, tag, 0, 0, state))

        data = iter((reply(POWER_PROBE_TAG + 1, 0), reply(POWER_PROBE_TAG, 0x100)))
        sent = []
        link = SimpleNamespace(write=sent.append, read=lambda _: next(data))
        with self.assertRaisesRegex(ValueError, 'requires the DevKit off'):
            require_powered_off(link)
        self.assertEqual(sent, [tsmp(4, 0, POWER_PROBE_TAG)])

    def test_boot_schema_sync_requests_only_event_definitions_once(self):
        sent = []
        console = BootEventConsole(SimpleNamespace(write=sent.append))
        announcement = struct.pack('<BBHIIIHxxB3x', 2, 1, 0, PROTOCOL_TSMP, 0, 0, NODE_VITA_SDIO, 1)
        console.dcmp(NODE_VITA_SDIO, announcement)
        console.dcmp(NODE_VITA_SDIO, announcement)
        requests = [(src, dst, payload) for data in sent for src, dst, protocol, payload in packets(bytearray(data))
                    if protocol == PROTOCOL_TSMP]
        self.assertEqual(requests, [(NODE_PC, NODE_VITA_SDIO,
                                     struct.pack('<BBHIII', 6, 4, 0, SCHEMA_SYNC_TAG, 0, 4))])

    def test_native_event_file_round_trips_headers_payloads_and_schemas(self):
        events = [dict(title_id='NPXS10999', target_id=2, category=1, type=7,
                       timestamp_us=63930606700000000, duration_ms=15, payload_hex='010000007f')]
        schemas = [dict(title_id='NPXS10999', key=0, xml='<events/>')]
        capture = dict(version=1, events=events, schemas=schemas, extra_sections={})
        data = encode_capture(capture)
        self.assertEqual(read_capture(data), capture)
        with self.assertRaisesRegex(ValueError, 'schema extent'):
            read_capture(data[:-1])

    def test_cp_capture_keeps_native_clock_header_and_applies_ordered_filters(self):
        title = b'NPXS19999\0'
        xml = (b'<root><categories><category id="10001" name="system">'
               b'<event id="1" name="process_spawn"><field name="titleid" type="decistring" display_as="cp_utf8"/>'
               b'</event></category></categories></root>')
        padded_xml = xml + bytes(-len(xml) % 4)
        schema = struct.pack('<IIII12sI', 0, 1, 24 + len(padded_xml), 10, title, len(xml)) + padded_xml
        event = (struct.pack('<II12sHHIIIIQQII', 72, 10, title, 10001, 1, 5, 6, 50, 500, 42,
                             123456, 0, 8)
                 + struct.pack('<I4s', 4, b'abc'))
        unrelated = event[:20] + struct.pack('<H', 20000) + event[22:]
        source = [
            (51_000_000, (0x6000, 0, 0x2000, b'\x07\x01' + bytes(10) + struct.pack('<III', 0, 50, 0))),
            (None, (0x6000, 0, 0x2000, b'\x07\x05' + bytes(10) + schema)),
            (None, (0x6000, 0, 0x2000, b'\x06\x0c' + bytes(10) + struct.pack('<H2x', 2)
                    + unrelated + event)),
        ]
        filters = [event_filter('*:*=off'), event_filter('0x2711:1=on')]
        capture = capture_cp_frames(source, 3, filters)
        decoded = decode_capture(read_capture(encode_capture(capture)))
        spawn, = decoded['events']
        self.assertEqual(spawn['timestamp_us'], 62_135_596_851_000_500)
        self.assertEqual(spawn['event_name'], 'process_spawn')
        self.assertEqual(spawn['fields'][0]['value'], 'abc')
        self.assertEqual([(row['name'], row['value']) for row in spawn['header_fields']],
                         [('pid', 5), ('tid', 6), ('cptime', 62_135_596_850_000_500),
                          ('systemtime', 123456), ('localtime', 42)])

    def test_inline_cp_schema_applies_before_the_next_event_without_a_query_reply(self):
        title = b'NPXS19999\0'

        def schema(event_name):
            xml = (f'<root><categories><category id="10001" name="system">'
                   f'<event id="1" name="{event_name}"/></category></categories></root>').encode()
            return struct.pack('<II12sI', 24 + len(xml), 10, title, len(xml)) + xml

        def frame(command, body):
            return None, (0x6000, 0, 0x2000, command + bytes(10) + body)

        first = schema('before')
        padding = bytes(-len(first) % 4)
        first = struct.pack('<I', len(first) + len(padding)) + first[4:] + padding
        event = struct.pack('<H2xII12sHHIIIIQQII', 1, 64, 10, title, 10001, 1,
                            5, 6, 50, 500, 42, 123456, 0, 0)
        changed = frame(b'\x06\x0b', schema('after'))
        sample = frame(b'\x06\x0c', event)
        source = [frame(b'\x07\x05', struct.pack('<II', 0, 1) + first),
                  sample, changed, sample, changed, sample]
        schema_events = []
        raw = encode_capture(capture_cp_frames(source, 1, on_schema=schema_events.append))
        self.assertEqual(raw, encode_capture(capture_cp_frames(source, 1)))
        self.assertEqual([(row['source'], row['packet_index']) for row in schema_events],
                         [('query', 0), ('notification', 2), ('notification', 4)])
        self.assertTrue(all((row['kind'], row['target_id'], row['title_id']) ==
                            ('event_viewer_schema', 1, 'NPXS19999') for row in schema_events))
        self.assertEqual(schema_events[1]['xml'], schema_events[2]['xml'])
        decoded = decode_capture(read_capture(raw))
        self.assertEqual([row['key'] for row in decoded['schemas']], [0, 1])
        self.assertEqual([row['event_name'] for row in decoded['events']], ['before', 'after', 'after'])
        unknown = decode_capture(read_capture(encode_capture(capture_cp_frames([sample, changed, sample], 1))))
        self.assertEqual([row['key'] for row in unknown['schemas']], [1])
        self.assertIn('decode_error', unknown['events'][0])
        self.assertEqual(unknown['events'][1]['event_name'], 'after')
        with self.assertRaisesRegex(ValueError, 'schema extent'):
            capture_cp_frames([frame(b'\x06\x0b', schema('after')[:-1])], 1)

        errors = []
        not_ready = frame(b'\x07\x05', struct.pack('<II', 0x15, 0))
        clock_refused = frame(b'\x07\x01', struct.pack('<I', 0x17))
        with self.assertRaisesRegex(ValueError, 'schema request returned 0x15'):
            capture_cp_frames([not_ready], 1)
        report = capture_cp_frames([changed, not_ready, clock_refused, sample], 1, on_query_error=errors.append)
        self.assertEqual([row['result'] for row in errors], [0x15, 0x17])
        self.assertEqual([(row['query'], row['packet_index']) for row in errors], [('schema', 1), ('clock', 2)])
        self.assertEqual(decode_capture(report)['events'][0]['event_name'], 'after')

    def test_event_recorder_schema_callback_journal_keeps_wire_order(self):
        def definition(xml):
            return struct.pack('<II12sI', 24 + len(xml), 10, b'NPXS19999\0', len(xml)) + xml

        def wire(command, body):
            return encode_packet(NODE_CP, NODE_PC, PROTOCOL_TSMP, command + bytes(10) + body)

        query = definition(b'<root><categories /></root>')
        padding = bytes(-len(query) % 4)
        query = struct.pack('<I', len(query) + len(padding)) + query[4:] + padding
        sent = [
            wire(b'\x07\x05', struct.pack('<II', 0, 1) + query),
            wire(b'\x07\x05', struct.pack('<II', 0x2001, 0)),
            wire(b'\x07\x01', struct.pack('<I', 0x17)),
            wire(b'\x06\x0b', definition(b'<root><categories /></root>')),
        ]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, callbacks, schemas, errors, capture, control = [
                root / name for name in ('input.cp', 'callbacks.jsonl', 'schemas.jsonl',
                                         'errors.jsonl', 'capture.psp2event', 'control.psp2event')]
            source.write_bytes(b''.join(sent))
            arguments = ['event_capture.py', 'record', '--cp-stream', str(source), '--target-id', '41']
            with (patch.object(sys, 'argv', arguments + ['--schema-callbacks', str(callbacks),
                   '--schema-events', str(schemas), '--query-errors', str(errors), str(capture)]),
                  redirect_stdout(StringIO())):
                event_main()
            schema_rows = [json.loads(line) for line in schemas.read_bytes().splitlines()]
            error_rows = [json.loads(line) for line in errors.read_bytes().splitlines()]
            joined = [json.loads(line) for line in callbacks.read_bytes().splitlines()]
            self.assertEqual(joined, [schema_rows[0], error_rows[0], schema_rows[1]])
            self.assertEqual([row['packet_index'] for row in joined], [0, 1, 3])
            self.assertEqual(error_rows[0]['result'], 0x2001)
            self.assertEqual(error_rows[1]['query'], 'clock')
            self.assertEqual(schema_rows[1]['source'], 'notification')
            with (patch.object(sys, 'argv', arguments + ['--query-errors', str(root / 'control.jsonl'), str(control)]),
                  redirect_stdout(StringIO())):
                event_main()
            self.assertEqual(capture.read_bytes(), control.read_bytes())

    def test_tcp_event_capture_preserves_update_order_and_filters_other_units(self):
        def payload(kind, code, unit, tag=0):
            return TSMP_HEADER.pack(kind, code, 0, unit, tag)

        events = [
            payload(7, 1, 1, NETWORK_CLOCK_TAG),
            payload(6, 11, 1),
            payload(6, 12, 1),
            payload(7, 5, 1, NETWORK_CLOCK_TAG + 1),
        ]
        incoming = [events[0], payload(6, 12, 2), events[1], events[2], payload(7, 5, 1, 19), events[-1]]
        sent = []
        link = SimpleNamespace(unit=1, sendall=sent.append,
                               notifications=lambda _: ((0, MANAGEMENT_NODE, PROTOCOL_TSMP, data)
                                                        for data in incoming))
        frames = [frame for _, frame in network_cp_frames(link, .5)]
        self.assertEqual(frames, [(NODE_CP, MANAGEMENT_NODE, PROTOCOL_TSMP, data) for data in events])
        self.assertEqual(sent, [unit_packet(7, 0, 1, NETWORK_CLOCK_TAG),
                                unit_packet(7, 4, 1, NETWORK_CLOCK_TAG + 1, SCHEMA_QUERY)])

    def test_standalone_schema_query_reassembles_selected_reply_and_reports_owned_refusal(self):
        def schema(title, value):
            xml = f'<root><provider name="{value}"/></root>'.encode()
            padded = xml + bytes(-len(xml) % 4)
            return struct.pack('<II12sI', 24 + len(padded), len(title), title, len(xml)) + padded

        selected, tag, target_id = 9, 52, 41
        first, second = b'NPXS19999', b'NPXS20000'
        identity = '09' * 16
        link = Mock(unit=selected, tag=tag)
        link.pending = [unit_packet(6, 11, selected, 0, schema(first, 'before query'))]
        body = struct.pack('<II', 0, 2) + schema(first, 'stale') + schema(second, 'queried')

        def reply(*args, **kwargs):
            fragment = TSMP_HEADER.pack(7, 5, 1, selected, tag) + body[:37]
            link.pending.extend([
                encode_packet(0, MANAGEMENT_NODE, PROTOCOL_TSMP, fragment),
                unit_packet(6, 11, selected, 0, schema(first, 'current')),
                unit_packet(6, 11, 1, 0, schema(second, 'foreign')),
                unit_packet(7, 5, selected, tag, body[37:]),
            ])

        link.tsmp.side_effect = reply
        with patch('event_capture.NetworkLink') as native:
            native.return_value.__enter__.return_value = link
            rows = query_viewer_schemas('fixture.invalid', 8540, selected, 2, target_id, hardware_id=identity)
        link.connect_notifications.assert_called_once_with(
            selected, 'Event Viewer schema query', protocols=(), hardware_id=identity)
        link.tsmp.assert_called_once_with(7, 4, selected, data=SCHEMA_QUERY, keep_reply=True)
        self.assertEqual([(r['title_id'], r['source'], r['packet_index']) for r in rows],
                         [(HOST_PROVIDER, 'host', 0), (first.decode(), 'notification', 3),
                          (second.decode(), 'query', 5)])
        self.assertIn('current', rows[1]['xml'])
        self.assertIn('queried', rows[2]['xml'])
        self.assertTrue(all(r['target_id'] == target_id for r in rows))

        link.pending = []
        link.tsmp.side_effect = lambda *_args, **_kwargs: link.pending.append(
            unit_packet(7, 5, selected, tag, struct.pack('<II', 0x2001, 0)))
        session = dict(host='fixture.invalid', port=8540, unit=selected)
        with (patch('event_capture.NetworkLink') as native,
              patch('event_capture.target_sessions', return_value={identity: [session]}) as sessions,
              patch.object(sys, 'argv', ['event_capture.py', 'query-schemas', '--socket', 'owned.sock',
                                        '--target-id', '0x29']), redirect_stdout(StringIO()) as out):
            native.return_value.__enter__.return_value = link
            self.assertEqual(event_main(), 1)
            sessions.assert_called_once_with((Path('owned.sock'),), 5)
        refusal = json.loads(out.getvalue().splitlines()[1])
        self.assertEqual(refusal, dict(kind='event_query_error', source='query', query='schema',
                                       unit=selected, request_tag=tag, result=0x2001, target_id=target_id,
                                       packet_index=1, observed_us=None))

    def test_cp_capture_reassembles_schema_replies_before_applying_them(self):
        title = b'NPXS19999\0'

        def snapshot(name):
            xml = (f'<root><categories><category id="10001" name="system">'
                   f'<event id="1" name="{name}"/></category></categories></root>').encode()
            padded = xml + bytes(-len(xml) % 4)
            return struct.pack('<IIII12sI', 0, 1, 24 + len(padded), 10, title, len(xml)) + padded

        def reply(tag, flags, body):
            return None, (NODE_CP, NODE_PC, PROTOCOL_TSMP, TSMP_HEADER.pack(7, 5, flags, 1, tag) + body)

        sample = struct.pack('<H2xII12sHHIIIIQQII', 1, 64, 10, title, 10001, 1,
                             5, 6, 50, 500, 42, 123456, 0, 0)
        event = None, (NODE_CP, NODE_PC, PROTOCOL_TSMP, TSMP_HEADER.pack(6, 12, 0, 1, 0) + sample)
        old, new = snapshot('before'), snapshot('after')
        source = [reply(1, 0, old), event, reply(2, 1, new[:10]), event,
                  reply(3, 0, old), reply(2, 1, new[10:41]), reply(2, 0, new[41:]), event]
        schema_events = []
        decoded = decode_capture(read_capture(encode_capture(
            capture_cp_frames(source, 1, on_schema=schema_events.append))))
        self.assertEqual([row['packet_index'] for row in schema_events], [0, 4, 6])
        self.assertEqual([row['key'] for row in decoded['schemas']], [0, 2])
        self.assertEqual([row['event_name'] for row in decoded['events']], ['before', 'before', 'after'])
        with self.assertRaisesRegex(ValueError, 'Incomplete CP Event Viewer schema reply'):
            capture_cp_frames([reply(2, 1, new[:10])], 1)
        incomplete_events = []
        incomplete = struct.pack('<II', 0, 2) + old[8:]
        with self.assertRaisesRegex(ValueError, 'Truncated CP Event Viewer schema header'):
            capture_cp_frames([reply(2, 0, incomplete)], 1, on_schema=incomplete_events.append)
        self.assertEqual(incomplete_events, [])

    def test_late_snapshot_cannot_replace_a_newer_inline_schema(self):
        title = b'NPXS19999\0'

        def definition(name):
            xml = (f'<root><categories><category id="10001" name="system">'
                   f'<event id="1" name="{name}"/></category></categories></root>').encode()
            padded = xml + bytes(-len(xml) % 4)
            return struct.pack('<II12sI', 24 + len(padded), 10, title, len(xml)) + padded

        def frame(kind, code, body, flags=0):
            return None, (NODE_CP, NODE_PC, PROTOCOL_TSMP, TSMP_HEADER.pack(kind, code, flags, 1, 67) + body)

        old = struct.pack('<II', 0, 1) + definition('before')
        update = frame(6, 11, definition('after'))
        event = frame(6, 12, struct.pack('<H2xII12sHHIIIIQQII', 1, 64, 10, title, 10001, 1,
                                       5, 6, 50, 500, 42, 123456, 0, 0))
        for baseline_known in (False, True):
            for earlier_event in (False, True):
                with self.subTest(baseline_known=baseline_known, earlier_event=earlier_event):
                    source = [frame(7, 5, old)] if baseline_known else []
                    source.append(frame(7, 5, old[:44], flags=1))
                    if earlier_event:
                        source.append(event)
                    source.extend([update, event, frame(7, 5, old[44:]), event])
                    schema_events = []
                    capture = capture_cp_frames(source, 1, on_schema=schema_events.append)
                    accepted = (['query'] if baseline_known else []) + ['notification']
                    self.assertEqual([row['source'] for row in schema_events], accepted)
                    decoded = decode_capture(read_capture(encode_capture(capture)))
                    self.assertEqual([row['key'] for row in decoded['schemas']], [0, int(earlier_event)])
                    names = (['before'] if earlier_event else []) + ['after', 'after']
                    self.assertEqual([row['event_name'] for row in decoded['events']], names)

    def test_host_schema_callback_identifies_its_explicit_local_origin(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'file-events.jsonl'
            log.touch()
            args = SimpleNamespace(host_events=log, cp_stream=None, host=None, seconds=None,
                                   target_id=7, filter=[])
            reports = []
            capture = record_document(args, None, on_schema=reports.append)
            self.assertEqual(encode_capture(capture), encode_capture(record_document(args, None)))
            schema, = capture['schemas']
            self.assertEqual(capture['events'], [])
            self.assertEqual(reports, [dict(kind='event_viewer_schema', title_id=HOST_PROVIDER, target_id=7,
                                            xml=schema['xml'], source='host', packet_index=None,
                                            observed_us=None)])

    def test_host_capture_keeps_completed_drfp_io_and_real_result_codes(self):
        logs, replies = [], []
        data = bytes(range(256)) * 256 + b'end'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'test.bin').touch()
            server = DrfpServer(root, replies.append, lambda _: None, logs.append)
            try:
                server.receive(struct.pack('<4I', 4, 1, 3, 0x80) + encode_string('test.bin'))
                server.receive(struct.pack('<3IB3xQI', 10, 2, 1, 1, 0, 65536) + data[:65536])
                server.receive(struct.pack('<3IB3xQI', 10, 3, 1, 0, 65536, 3) + data[65536:])
                server.receive(struct.pack('<4IQI', 8, 4, 1, 0, 0, len(data)))
                server.receive(struct.pack('<3I', 6, 5, 1))
                server.receive(struct.pack('<4I', 4, 6, 1, 0x80) + encode_string('missing.bin'))
                self.assertEqual((root / 'test.bin').read_bytes(), data)
            finally:
                server.close()
        document = capture_host_events(map(json.dumps, logs), 7, [event_filter('1:6=off')])
        first, write, read, missing = decode_capture(read_capture(encode_capture(document)))['events']
        self.assertEqual(first['title_id'], HOST_PROVIDER)
        self.assertEqual(first['target_id'], 7)
        self.assertEqual(first['event_name'], 'open')
        self.assertEqual([field['value'] for field in write['fields'][:4]], [1, 0, len(data), len(data)])
        self.assertEqual([field['value'] for field in read['fields'][:4]], [1, 0, len(data), len(data)])
        self.assertEqual(missing['fields'][-1]['fields'][0]['value'], 0x11002)

    def test_host0_settings_affect_new_paths_and_keep_open_files(self):
        replies, events = [], []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original, alternate = root / 'original', root / 'alternate root'
            for place, contents in ((original, b'first'), (alternate, b'second')):
                (place / 'MixedDir').mkdir(parents=True)
                (place / 'MixedDir' / 'Mixed.TXT').write_bytes(contents)
            host = TargetManager.__new__(TargetManager)
            server = DrfpServer(original, replies.append, lambda _: None)
            host.servers = {PROTOCOL_DRFP: server}
            host.stream = SimpleNamespace(emit=events.append)
            try:
                self.assertEqual(host.command('fscase'), 'ok off')
                # Default mode falls back case-insensitively on case-sensitive filesystems.
                real_lexists = os.path.lexists
                exact_entries = {
                    (original / 'MixedDir').resolve(),
                    (original / 'MixedDir' / 'Mixed.TXT').resolve(),
                }
                def case_sensitive_lexists(path):
                    resolved = Path(path)
                    if resolved == original.resolve():
                        return True
                    return resolved in exact_entries and real_lexists(path)
                with patch('deci4p_host.os.path.lexists', side_effect=case_sensitive_lexists):
                    self.assertEqual(server.host_path('mixeddir/mixed.txt'),
                                     original.resolve() / 'MixedDir' / 'Mixed.TXT')
                self.assertEqual(host.command('fscase on'), 'ok on')
                server.receive(struct.pack('<4I', 4, 1, 1, 0x80) + encode_string('mixeddir/mixed.txt'))
                self.assertEqual(struct.unpack_from('<I', replies[-1], 8)[0], 0x11002)
                self.assertEqual(host.command('fscase off'), 'ok off')
                server.receive(struct.pack('<4I', 4, 2, 1, 0x80) + encode_string('mixeddir/mixed.txt'))
                rc, handle = struct.unpack_from('<2I', replies[-1], 8)
                self.assertEqual(rc, 0)
                self.assertEqual(host.command(f'file-serving-root {alternate}'), f'ok {alternate.resolve()}')
                self.assertEqual(server.host_path('mixeddir/mixed.txt').read_bytes(), b'second')
                self.assertEqual(os.read(server.file(handle)[0], 8), b'first')
                self.assertEqual(host.command('fscase inherit'), 'ok inherit')
                self.assertEqual([row['kind'] for row in events], ['file_serving_case_changed',
                                 'file_serving_case_changed', 'file_serving_root_changed',
                                 'file_serving_case_changed'])
            finally:
                server.close()

    def test_console_cache_indexes_packets_across_eviction_and_clear(self):
        events = []
        host = TargetManager.__new__(TargetManager)
        host.console_cache = ConsoleCache(events.append)
        tty = TtyServer(3, None, lambda _: None, host.console_cache)

        def send(data):
            tty.receive(TTYP_PACKET.pack(0x1000, 0, 0, 0x12345, 0x40010003,
                                         0, 0x27187340e6, len(data)) + data)

        send(b'Old packet')
        self.assertEqual(host.command('console-cache-index'), 'ok 1')
        self.assertEqual(host.command('cache-size 2'), 'ok 2')
        for packet in (b'first', b'second', b'\xfffinal'):
            send(packet)
        result = json.loads(host.command('console-cache 1')[3:])
        self.assertEqual((result['first_index'], result['next_index']), (2, 4))
        self.assertEqual([item['index'] for item in result['packets']], [2, 3])
        self.assertEqual(result['packets'][1]['data_hex'], 'ff66696e616c')
        self.assertEqual(result['packets'][1]['tid'], 0x40010003)
        self.assertEqual(result['packets'][1]['pa_ticks'], 0x27187340e6)
        self.assertEqual(host.command('console-cache-clear'), 'ok 4')
        self.assertEqual(json.loads(host.command('console-cache')[3:])['packets'], [])
        self.assertEqual([item['kind'] for item in events], ['console_cache_updated'] * 3
                         + ['console_cache_cleared'])

    def test_console_echo_requires_a_matching_ack_and_uses_the_shared_cache(self):
        host = TargetManager.__new__(TargetManager)
        host.stream = Deci4pStream(None, None)
        host.console_cache = ConsoleCache(host.stream.emit)
        host.console_cache.resize(2)
        console, cache = bytearray(), bytearray()
        host.stream.subscribers = {object(): ('console', console), object(): ('cache', cache)}
        host.stream.console_clock = (1000, 10000)
        pid, tid, tag = 12, 15, 42
        text = 'café\r\n'.encode()
        sender = Mock()
        pipe = ConsoleInputPipe(sender, Mock(), host.echo_console_input)
        pipe.echo = True
        pipe.attach(Mock())
        packet = TTYP_PACKET.pack(0, 0, 0, pid, tid, tag, 0, len(text)) + text
        pipe.forward(packet)
        sender.assert_called_once_with(packet)
        pipe.receive(TTYP_PACKET.pack(0, TTYP_ACK, 0, pid, tid + 1, tag, 0, 0))
        self.assertFalse(console or cache)
        ack = TTYP_PACKET.pack(0, TTYP_ACK, 0, pid, tid, tag, 0, 0)
        with patch('deci4p_host.time.monotonic_ns', return_value=12000):
            pipe.receive(ack)
            pipe.receive(ack)
        row = json.loads(console)
        self.assertEqual((row['pid'], row['tid'], row['pa_ticks']), (pid, tid, 1666))
        self.assertTrue(row['echo'])
        self.assertEqual(row['protocol'], PROTOCOL_TTYP)
        self.assertEqual(row['data_hex'], text.hex())
        self.assertEqual(json.loads(cache)['index'], 0)
        self.assertEqual(host.console_cache.packets[0].data, text)
        pipe.detach()
        self.assertFalse(pipe.echo)

    def test_console_selects_standard_streams_for_one_process(self):
        capture = ''.join(json.dumps(dict(kind='console_output', port=port, pid=pid, text=text)) + '\n'
                          for port, pid, text in ((0, 1, 'stdout'), (1, 1, 'stderr'), (2, 1, 'user'),
                                                  (0, 2, 'other process'), (0x90, 1, 'kernel')))
        rows = console_rows(StringIO(capture), 'stdonly', pid=1)
        self.assertEqual([event['text'] for event in rows], ['stdout', 'stderr'])
        rows = console_rows(StringIO(capture), channel('STREAM_KERNEL0'), pid=1)
        self.assertEqual([event['text'] for event in rows], ['kernel'])

    def test_console_view_replaces_the_first_match_after_stream_and_pid_selection(self):
        import re

        sample = dict(kind='console_output', port=0, pid=20, tid=2, pa_ticks=7,
                      text='count=17 and count=19', data_hex=b'count=17 and count=19'.hex())
        rows = [dict(sample, pid=99), dict(sample, port=0x90), sample, dict(sample, text='skip')]
        capture = StringIO(''.join(json.dumps(row) + '\n' for row in rows))
        filtered = list(console_rows(capture, 'stdonly', pid=20, pattern=re.compile(r'count=(\d+)'),
                                     replacement=r'tick \1'))
        self.assertEqual(filtered, [dict(sample, text='tick 17 and count=19')])
        self.assertEqual(filtered[0]['data_hex'], sample['data_hex'])

    def test_console_cache_preserves_the_capture_time_label_across_pid_reuse(self):
        from console_processes import ConsoleProcesses

        processes = ConsoleProcesses('all')
        cache = ConsoleCache(processes=processes)
        cache.resize(2)
        processes.loaded(dict(pid=20, parent_pid=2, path='host0:/original.self'))
        cache.append(0, 0x1000, 20, b'first')
        processes.forget(20)
        processes.loaded(dict(pid=20, parent_pid=2, path='host0:/replacement.self'))
        cache.append(0, 0x1000, 20, b'second')
        records = cache.read(0)['packets']
        self.assertEqual([row['process_name'] for row in records], ['original.self', 'replacement.self'])
        self.assertEqual([row['pid'] for row in records], [20, 20])

    def test_decoded_cp_and_kernel_console_lanes_are_cached_and_selectable(self):
        manager = TargetManager.__new__(TargetManager)
        manager.stream = Deci4pStream(None, None)
        manager.custom_protocols = set()
        manager.console_cache = ConsoleCache()
        manager.console_cache.resize(4)
        manager.observe_console_processes = Mock()
        manager.servers = {}
        for protocol, text in ((0x80030081, b'CP message'), (0x80030090, b'kernel 0'),
                               (0x90030081, b'kernel 1 alias')):
            payload = TTYP_PACKET.pack(0x8000, 0, 0, 5, 9, 0, 11, len(text)) + text
            manager.receive(0xa000, 0x4000, protocol, 0, payload)
        rows = manager.console_cache.read(0)['packets']
        self.assertEqual([(row['port'], row['text'], row['pa_ticks']) for row in rows],
                         [(0x81, 'CP message', 11), (0x90, 'kernel 0', 11), (0x91, 'kernel 1 alias', 11)])
        self.assertEqual(manager.console_cache.query({'port': 0x91})['packets'], [rows[2]])
        manager.console_cache.query({'port': 0x90}, clear=True)
        self.assertEqual(manager.console_cache.read(0)['packets'], [rows[0], rows[2]])

    def test_console_cli_supports_literal_case_insensitive_whole_word_search(self):
        import subprocess

        viewer = Path(__file__).resolve().parents[2] / 'devkit' / 'console_output.py'
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'console.jsonl'
            sample = dict(kind='console_output', port=0, pid=20, tid=2, pa_ticks=7)
            source.write_text(''.join(json.dumps(dict(sample, text=text)) + '\n' for text in
                                      ('a NEEDLE[1] hit\n', 'prefixneedle[1] hit\n', 'other needle1 hit\n')))
            result = subprocess.run([sys.executable, '-B', str(viewer), str(source), '--match', 'needle[1]',
                                     '--literal', '--ignore-case', '--whole-word', '--replace', 'matched'],
                                    capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'a matched hit\n', b''))

    def test_registered_console_is_a_read_only_console_subscriber(self):
        from tm_targets import TargetRegistry

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'targets.sqlite3'
            identity = '1' * 32
            TargetRegistry(path).register([dict(hardware_id=identity, name='Kit', host='relay', port=8542, unit=9)])
            text = b'normal application output\n'
            payload = TTYP_PACKET.pack(0x1000, 0, 0, 20, 11, 3, 12345, len(text)) + text
            with patch('tm_network.NetworkLink') as connect:
                link = connect.return_value.__enter__.return_value
                link.notifications.return_value = [(0xa000, 0x4000, PROTOCOL_TTYP, payload),
                                                   (0xa000, 0x4000, PROTOCOL_TTYP + 2, payload)]
                received, = registered_console('Kit', path, 'stdonly')
            self.assertEqual((received['pid'], received['tid'], received['pa_ticks'], received['text']),
                             (20, 11, 12345, text.decode()))
            connect.assert_called_once_with('relay', 8542)
            link.connect.assert_called_once_with(9, 'Console Output', hardware_id=identity)
            self.assertEqual([request.args for request in link.register_protocol.call_args_list],
                             [(PROTOCOL_TTYP,), (PROTOCOL_TTYP + 1,)])
            link.notifications.assert_called_once_with(None)
            connect.return_value.__exit__.assert_called_once()

    def test_console_logs_combine_fixed_streams_and_split_processes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            streams = [console_log_mapping('stdio=stdout,stderr'), console_log_mapping('kern=kernel0')]
            stream = Deci4pStream(None, None)
            stream.console_logs = ConsoleLogs(path, 16, 2, streams, processes=True)
            with closing(stream.console_logs):
                for port, pid, data in ((0, 7, b'out\n'), (1, 7, b'err\n'),
                                        (0, 8, b'another\n'), (0x90, 0, b'kernel\n')):
                    packet = TTYP_PACKET.pack(0x1000, 0, 0, pid, 0, 0, 123, len(data)) + data
                    stream.record('<<', 0xa000, 0x4000, PROTOCOL_TTYP + port, packet)
            self.assertEqual((path / 'stdio.log').read_bytes(), b'out\nerr\nanother\n')
            self.assertEqual((path / 'kern.log').read_bytes(), b'kernel\n')
            self.assertEqual((path / 'pid-00000007.log').read_bytes(), b'out\nerr\n')
            self.assertEqual((path / 'pid-00000008.log').read_bytes(), b'another\n')
            self.assertFalse((path / 'pid-00000000.log').exists())

    def test_monitor_combines_typed_events_without_an_event_file(self):
        stream = Deci4pStream(None, None)
        monitor, loading = bytearray(), bytearray()
        stream.subscribers = {object(): ('monitor', monitor), object(): ('loading', loading)}
        stream.record('<<', 0xa100, 0x4000, PROTOCOL_DCMP, bytes((2, 4, 0, 0, 0x8f, 1, 0, 1)))
        stream.record('<<', 0xa100, 0x4000, PROTOCOL_LOADP, struct.pack('<BBHIIQ', 0, 0x80, 0, 0, 14, 1000))
        stream.record('<<', 0xa100, 0x4000, PROTOCOL_DRFP, struct.pack('<II', 8, 42))
        stream.emit(dict(kind='target_idle', queue='title'))
        self.assertEqual([json.loads(row)['kind'] for row in monitor.splitlines()],
                         ['device_state', 'process_created', 'file_request', 'target_idle'])
        self.assertEqual(json.loads(loading)['pid'], 14)

    def test_console_combined_log_matches_sdk_last_lf_and_byte_threshold(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            route = console_log_mapping('stdio=stdout,stderr')
            with closing(ConsoleLogs(path, 0, 3, [route], False, whole_lines=True)) as logs:
                for port, text in ((0, 'first'), (1, 'second\n'), (0, ' line\nthird\nremaining')):
                    logs.write(dict(port=port, pid=1, text=text))
                complete = 'second\nfirst line\nthird\n'
                self.assertEqual((path / 'stdio.log').read_text(encoding='utf-8'), complete)
                logs.write(dict(port=0, pid=1, text=' tail\0discarded'))
                logs.write(dict(port=1, pid=1, text='λ' * 127))
                self.assertEqual((path / 'stdio.log').read_text(encoding='utf-8'), complete)
                logs.write(dict(port=1, pid=1, text='!'))
                expected = complete + 'λ' * 127 + '!'
                self.assertEqual((path / 'stdio.log').read_text(encoding='utf-8'), expected)
            self.assertEqual((path / 'stdio.log').read_text(encoding='utf-8'), expected)

    def test_typed_console_output_routes_streams_and_preserves_raw_ticks(self):
        text = b'alpha "\0\xce\xbb"<&>\r\n'
        ticks = (1 << 53) + 9
        native = TTYP_PACKET.pack(0x1000, 0, 0, 7, 9, 0, ticks, len(text)) + text
        user = packet_event('<<', 0x80030001, native)
        kernel = packet_event('<<', 0x90030083, native)
        self.assertEqual((user['port'], kernel['port']), (1, 0x93))
        self.assertEqual(user['data_hex'], text.hex())
        self.assertIsNone(packet_event('<<', 0x80030001, native[:-1]))
        self.assertIsNone(packet_event('>>', 0x80030001, native))

        source = StringIO(''.join(json.dumps(row) + '\n' for row in (kernel, user)))
        out, err = StringIO(), StringIO()
        write_console(console_rows(source, 'user'), 'text', out, err)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(), text.decode())

        out = StringIO()
        write_console([user], 'xml', out, err)
        self.assertIn(f'<timestamp>{ticks}</timestamp>', out.getvalue())
        self.assertIn('<text>alpha "λ"&lt;&amp;&gt;\r\n</text>', out.getvalue())

    def test_console_cache_selects_and_clears_channels_without_changing_raw_bytes(self):
        host = TargetManager.__new__(TargetManager)
        host.console_cache = ConsoleCache()
        host.console_cache.resize(8)
        host.console_cache.append(2, 0x1000, 7, b'error=12 error=34\n')
        host.console_cache.append(2, 0x1000, 8, b'error=56\n')
        host.console_cache.append(3, 0x1000, 7, b'error=78\n')
        options = dict(port=2, pid=7, match=r'error=(\d+)', replacement=r'failure \1')
        result = json.loads(host.command('console-cache-query ' + json.dumps(options))[3:])
        self.assertEqual(result['next_index'], 3)
        packet, = result['packets']
        self.assertEqual(packet['text'], 'failure 12 error=34\n')
        self.assertEqual(bytes.fromhex(packet['data_hex']), b'error=12 error=34\n')
        self.assertTrue(host.command('console-cache-query {"match":"("}').startswith('error '))
        self.assertEqual(host.command('console-cache-clear {"port":2,"pid":7}'), 'ok {"next_index": 3}')
        self.assertEqual([packet['index'] for packet in host.console_cache.read(0)['packets']], [1, 2])

    def test_console_channel_log_rotates_without_truncating_the_shared_log(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'TTYP2.log'
            combined = StringIO()
            tty = TtyServer(2, combined, lambda _: None, channel_log=ChannelLog(path, 40, 2))
            for index in range(4):
                data = f'message {index}\n'.encode()
                tty.receive(struct.pack('<HBBI', 0x1000, 0, 0, 7) + bytes(16)
                            + struct.pack('<I', len(data)) + data)
            tty.close()
            self.assertTrue(path.read_text().endswith('message 3\n'))
            self.assertTrue(path.with_suffix('.log.1').read_text().endswith('message 2\n'))
            self.assertTrue(path.with_suffix('.log.2').read_text().endswith('message 1\n'))
            self.assertFalse(path.with_suffix('.log.3').exists())
            self.assertEqual(combined.getvalue().count('message '), 4)

    def test_controller_playlist_order_and_generated_records(self):
        files = ['A', 'B', 'C']
        shuffled = list(playlist_order(files, 2, 'shuffle', Random(1)))
        self.assertNotEqual(shuffled[:3], files)
        self.assertEqual(sorted(shuffled[:3]), files)
        self.assertEqual(sorted(shuffled[3:]), files)
        self.assertEqual(list(playlist_order(['A', 'B'], 1, 'random', Random(5))), ['B', 'B'])

        args = (.4, 5, [(0x2000, 1), (0x1000, 0)], {0: (1, 80, 80)},
                {0: (1, {'active_area': (1, 2, 10, 20), 'min_force': 1})})
        generated = list(random_entries(*args, Random(11)))
        self.assertEqual(generated, list(random_entries(*args, Random(11))))
        self.assertEqual(list(records(b''.join(generated))), generated)
        self.assertEqual([RECORD.unpack_from(row)[2] for row in generated],
                         [0, 0, 200000, 200000, 400000, 400000])
        self.assertEqual(struct.unpack_from('<I', generated[0], 28)[0], 0x2000)
        self.assertEqual(generated[0][32], 80)
        self.assertEqual(struct.unpack_from('<I', generated[1], 32)[0], 1)
        self.assertEqual(struct.unpack_from('<I', generated[-2], 28)[0], 0)
        self.assertEqual(struct.unpack_from('<I', generated[-1], 32)[0], 0)

    def test_event_schema_versions_decode_nested_fields_and_preserve_payloads(self):
        xml = """<root>
          <types>
            <type name="metrics">
              <field name="delta" type="int16" endian="big"/>
              <field name="ratio" type="float"/>
              <field name="flags" type="uint8" display_as="set">
                <bit value="0" eng="busy"/><bit value="3" eng="ready"/>
              </field>
            </type>
          </types>
          <categories>
            <category id="0x12" name="measurements">
              <event id="6" name="sample">
                <field name="mode" type="uint8" display_as="enum">
                  <item value="0x2" eng="MODE"/><item value="" eng="Unknown"/>
                </field>
                <field name="metrics" type="metrics"/>
                <field name="message" type="decistring" display_as="cp_utf8"/>
                <field name="name" type="string"/>
                <field name="serial" type="array" length="4" display_as="cp_acp"/>
                <display format="{mode} {metrics.delta}"/>
              </event>
            </category>
          </categories>
        </root>"""
        payload = (b'\2' + struct.pack('>h', -513) + struct.pack('<fB', 0.75, 9) +
                   struct.pack('<I', 3) + b'\xc3\xa9\0\xff' + b'O\0K\0\0\0' + b'A\xe9\0\xff')
        event = dict(title_id='TEST00001', target_id=2, category=18, type=6,
                     timestamp_us=0, duration_ms=0, payload_hex=payload.hex())
        schemas = [dict(title_id=event['title_id'], key=key, xml=xml.replace('MODE', label))
                   for key, label in ((0, 'original'), (1, 'updated'))]
        capture = dict(version=1, events=[event, event, dict(event, payload_hex='01')], schemas=schemas)
        native = encode_capture(capture)
        decoded = decode_capture(read_capture(native))
        first, second, damaged = decoded['events']
        self.assertEqual((first['schema_key'], second['schema_key']), (0, 1))
        self.assertEqual((first['fields'][0]['label'], second['fields'][0]['label']), ('original', 'updated'))
        self.assertEqual(first['display_format'], '{mode} {metrics.delta}')
        fields = first['fields']
        self.assertEqual([field['value'] for field in fields[1]['fields']], [-513, 0.75, 9])
        self.assertEqual(fields[1]['fields'][2]['labels'], ['busy', 'ready'])
        self.assertEqual([field['value'] for field in fields[2:]], ['é', 'OK', 'Aé'])
        self.assertEqual(fields[2]['bytes'], 8)
        self.assertIn('truncated field', damaged['decode_error'])
        self.assertEqual(encode_capture(decoded), native)

    def test_event_export_can_use_stock_numeric_and_calendar_display_values(self):
        xml = """<root><categories><category id="18"><event id="6">
          <field name="raw" type="uint8" display_as="hex"/>
          <field name="padded" type="uint16" display_as="0hex"/>
          <field name="signed" type="int16" display_as="0hex"/>
          <field name="cp" type="uint64" display_as="filetime" timezone="local"/>
          <field name="wall" type="uint64" display_as="unixtime" timezone="local"/>
          <field name="empty" type="uint64" display_as="unixtime" timezone="local"/>
          <display format="{raw} {padded} {wall}"/>
          </event></category></categories></root>"""
        payload = struct.pack('<BHhQQQ', 0xa7, 0x2a, -2, 63930743667123456, 1795146868, 0)
        event = dict(title_id='TEST00001', target_id=2, category=18, type=6, timestamp_us=0,
                     duration_ms=0, payload_hex=payload.hex())
        native = encode_capture(dict(version=1, events=[event],
                                     schemas=[dict(title_id=event['title_id'], key=0, xml=xml)]))
        columns = ['field.raw', 'field.padded', 'field.signed', 'field.cp', 'field.wall', 'field.empty', 'details']
        with tempfile.TemporaryDirectory() as directory:
            source, stock, default = [Path(directory, name) for name in ('input.psp2event', 'stock.csv', 'default.csv')]
            source.write_bytes(native)
            switches = [word for column in columns for word in ('--column', column)]
            with patch.object(sys, 'argv', ['event_capture.py', 'export', str(source), str(stock),
                                           *switches, '--sdk-values', '--match', '0x002A']):
                event_main()
            with patch.object(sys, 'argv', ['event_capture.py', 'export', str(source), str(default), *switches]):
                event_main()
            with stock.open(newline='') as report:
                self.assertEqual(list(csv.reader(report)), [
                    columns,
                    ['0xA7', '0x002A', '0xFFFFFFFFFFFFFFFE', '2026.11.20 03:54:27.123',
                     '2026.11.20 03:54:28.000', '', '0xA7 0x002A 2026.11.20 03:54:28.000'],
                ])
            with default.open(newline='') as report:
                self.assertEqual(list(csv.reader(report)), [
                    columns,
                    ['167', '0x2a', '-0x2', '63930743667123456', '1795146868', '0', '167 0x2a 1795146868'],
                ])
            self.assertEqual(source.read_bytes(), native)

    def test_event_export_renders_the_active_nested_type_template_in_sdk_mode(self):
        xml = """<root><types><type name="stat">
          <field name="mode" type="uint32" display_as="set" eng="Mode">
            <bit value="" eng="none"/><bit value="7" eng="W"/><bit value="15" eng="File"/>
          </field>
          <field name="size" type="uint64" eng="Size"/>
          <display format="{mode}, {size}"/>
          </type></types><categories><category id="18"><event id="6">
          <field name="stat" type="stat" eng="File Info"/>
          <display format="Found: {stat}"/>
          </event></category></categories></root>"""
        event = dict(title_id='TEST00001', target_id=2, category=18, type=6,
                     timestamp_us=0, duration_ms=0, payload_hex=struct.pack('<IQ', 0x8080, 123).hex())
        empty = dict(event, payload_hex=struct.pack('<IQ', 0, 0).hex())
        schemas = [dict(title_id=event['title_id'], key=0, xml=xml),
                   dict(title_id=event['title_id'], key=1, xml=xml.replace('{mode}, {size}', '{size}: {mode}'))]
        native = encode_capture(dict(version=1, events=[event, empty], schemas=schemas))
        document = decode_capture(read_capture(native))
        original, revised = document['events']
        first = event_values(0, original, sdk_values=True)
        self.assertEqual(first['field.stat'], 'Mode=[File | W], Size=[123]')
        self.assertEqual(first['field.stat.mode'], 'File | W')
        self.assertEqual(first['field.stat.size'], '123')
        self.assertEqual(first['details'], 'Found: Mode=[File | W], Size=[123]')
        self.assertEqual(event_values(1, revised, sdk_values=True)['details'], 'Found: Size=[0]: Mode=[none]')
        self.assertEqual(event_values(0, original)['details'], 'Found: {stat}')
        self.assertEqual(event_values(0, original)['field.stat.mode'], 'W, File')
        self.assertEqual(encode_capture(document), native)

    def test_event_viewer_stock_bookmarks_map_display_rows_to_capture_rows(self):
        event = dict(title_id='TEST00001', target_id=2, category=18, type=6,
                     timestamp_us=0, duration_ms=0, payload_hex='')
        native = encode_capture(dict(version=1, events=[dict(event, timestamp_us=i) for i in range(5)]))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture, order, sdk, bookmarks, exported, report = [
                root / name for name in ('source.psp2event', 'order.json', 'stock.bin',
                                         'bookmarks.json', 'new.bin', 'report.csv')]
            capture.write_bytes(native)
            order.write_text('[4, 2, 0, 3]')
            value = struct.pack('<III', 2, 0, 2)
            sdk.write_bytes(value)
            with patch.object(sys, 'argv', ['event_capture.py', 'bookmarks', str(capture), str(bookmarks),
                                           '--view-order', str(order), '--import-sdk-binary', str(sdk)]):
                event_main()
            self.assertEqual(json.loads(bookmarks.read_bytes()), dict(version=1, rows=[0, 4],
                                                                    capture_sha256=sha256(native).hexdigest()))
            with patch.object(sys, 'argv', ['event_capture.py', 'export', str(capture), str(report),
                                           '--bookmarks', str(bookmarks), '--column', 'index']):
                event_main()
            with report.open(newline='') as output:
                self.assertEqual(list(csv.reader(output)), [['index'], ['0'], ['4']])
            with patch.object(sys, 'argv', ['event_capture.py', 'bookmarks', str(capture), str(bookmarks),
                                           '--view-order', str(order), '--export-sdk-binary', str(exported)]):
                event_main()
            self.assertEqual(exported.read_bytes(), value)
            order.write_text('[0, 1, 2, 3]')
            with patch.object(sys, 'argv', ['event_capture.py', 'bookmarks', str(capture), str(bookmarks),
                                           '--view-order', str(order), '--export-sdk-binary', str(root / 'missing.bin')]):
                with self.assertRaisesRegex(ValueError, 'A bookmark is outside the supplied view order'):
                    event_main()
            self.assertFalse((root / 'missing.bin').exists())
            self.assertEqual((capture.read_bytes(), sdk.read_bytes()), (native, value))

    def test_host_merge_rebases_cp_provider_changes_after_interleaving(self):
        xml = ('<root><categories><category id="9" name="target"><event id="1" name="marker">'
               '<field name="{name}" type="uint32"/></event></category></categories></root>')
        event = dict(title_id='TEST00001', target_id=1, category=9, type=1, timestamp_us=1,
                     duration_ms=0, payload_hex='04000000')
        target = dict(version=1, events=[event, dict(event, timestamp_us=3)], schemas=[
            dict(title_id='TEST00001', key=0, xml=xml.format(name='before')),
            dict(title_id='TEST00001', key=1, xml=xml.format(name='after')),
        ])
        close = dict(kind='file_serving', title_id=HOST_PROVIDER, category=1, type=6,
                     timestamp_us=2, duration_ms=0, payload_hex='0100000000000000')
        mixed = merge_captures(target, capture_host_events([json.dumps(close)], 1))
        first, second, third = decode_capture(read_capture(encode_capture(mixed)))['events']
        self.assertEqual(second['event_name'], 'close')
        self.assertEqual((first['schema_key'], third['schema_key']), (0, 2))
        self.assertEqual((first['fields'][0]['name'], third['fields'][0]['name']), ('before', 'after'))

    def test_native_gpu_dump_dispatch_uses_the_sidecar_reader(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'renamed.bin'
            path.write_bytes(struct.pack('<4sIII', b'rzr\x01', 8, 0x01304000, 0))
            proc = SimpleNamespace(returncode=0, stdout='{}')
            with patch('dump_analysis.find_spec', return_value=True), \
                    patch('dump_analysis.subprocess.run', return_value=proc) as run:
                self.assertEqual(analysis(path), {})
                self.assertEqual(run.call_args.args[0][3:], ['gpu-dump', str(path), '--json'])

    def test_gpucrash_process_dump_dispatch_accepts_native_timestamped_name(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'psp2core-0000000042-GPUCRASH.psp2dmp'
            path.write_bytes(b'\x7fELF' + bytes(8))
            proc = SimpleNamespace(returncode=0, stdout='{}')
            with patch('dump_analysis.find_spec', return_value=True), \
                    patch('dump_analysis.subprocess.run', return_value=proc) as run:
                self.assertEqual(analysis(path), {})
                argv = run.call_args.args[0]
                self.assertIn('psp2_gpucrash_parse.cli', argv[2])
                self.assertEqual(argv[3:], ['analyze', str(path), '--json'])

    def test_core_analysis_identifies_a_renamed_gpu_dump_by_its_elf_note(self):
        def dump(name):
            payload = b'GPU_INFO\0 in ordinary process memory'
            payload += bytes(-len(payload) % 4)
            kind = 0x2000 if name == b'GPU_INFO' else 0x2001
            note = struct.pack('<III16sI', 16, 4, kind, name, 5)
            header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01', 4, 40, 1,
                                 0, 52, 0, 0, 52, 32, 2, 0, 0, 0)
            data_start = len(header) + 64
            load = struct.pack('<8I', 1, data_start, 0x81000000, 0, len(payload), len(payload), 4, 4)
            notes = struct.pack('<8I', 4, data_start + len(payload), 0, 0, len(note), len(note), 0, 4)
            return header + load + notes + payload + note

        with tempfile.TemporaryDirectory() as work, patch('dump_analysis.find_spec', return_value=True), \
                patch('dump_analysis.subprocess.run', return_value=SimpleNamespace(returncode=0, stdout='{}')) as run:
            path = Path(work) / 'saved-session.psp2dmp'
            for encoded in (dump(b'GPU_INFO'), gzip.compress(dump(b'GPU_INFO'))):
                path.write_bytes(encoded)
                self.assertEqual(analysis(path), {})
                self.assertIn('psp2_gpucrash_parse.cli', run.call_args.args[0][2])
            path.write_bytes(gzip.compress(dump(b'GPU_ACT_INFO')))
            self.assertEqual(analysis(path), {})
            self.assertIn('psp2_core_parse.cli', run.call_args.args[0][2])

    def test_gpu_sidecar_directory_requires_one_distinct_consistent_candidate(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            core = root / 'recorded-process.psp2dmp'
            core.write_bytes(b'\x7fELF')
            header = struct.pack('<4sII', b'rzr\x01', 8, 0x01304000)
            names = ('00-sidecar', '01-copy.bin', '02-other.bin')
            for name, payload in zip(names, (header + b'a', header + b'a', header + b'b')):
                (root / name).write_bytes(payload)
            (root / 'notes.txt').write_text('capture notes')
            (root / 'subdirectory').mkdir()
            verdicts = dict(zip(names, ('consistent', 'consistent', 'mismatch')))
            digest = sha256(header + b'a').hexdigest()
            changed = False

            def upstream(parser, arguments):
                self.assertEqual(parser, 'psp2_gpucrash_parse')
                if arguments[0] == 'gpu-dump':
                    candidate = Path(arguments[1])
                    self.assertEqual(list(arguments[2:]), ['--core-dump', str(core), '--json'])
                    return dict(sha256=sha256(candidate.read_bytes()).hexdigest(),
                                correlation=dict(status=verdicts[candidate.name]))
                self.assertEqual(list(arguments), ['analyze', str(core), '--json', '--gpu-dump', str(root / names[0])])
                return dict(diagnosis=dict(gpu_dump=dict(sha256='f' * 64 if changed else digest,
                                                         correlation=dict(status='consistent'))))

            with patch('dump_analysis.has_gpu_info_note', return_value=True), \
                    patch('dump_analysis.find_spec', return_value=True), \
                    patch('dump_analysis.run_parser', side_effect=upstream):
                result = analysis(core, gpu_dump_dir=root)['gpu_sidecar_selection']
                self.assertEqual(result['selected'], str(root / names[0]))
                self.assertEqual([Path(row['path']).name for row in result['candidates']], list(names))
                for verdict in ('inconclusive', 'consistent'):
                    verdicts[names[2]] = verdict
                    with self.subTest(verdict=verdict), self.assertRaisesRegex(ValueError, 'No unique consistent'):
                        analysis(core, gpu_dump_dir=root)
                verdicts[names[2]] = 'mismatch'
                changed = True
                with self.assertRaisesRegex(ValueError, 'changed during final analysis'):
                    analysis(core, gpu_dump_dir=root)

    def test_crash_collector_ignores_other_processes_and_reports_debugger_stops(self):
        pid = 0x10009

        def stop(process, reason):
            payload = bytearray(100)
            struct.pack_into('<II', payload, 0, 88, process)
            struct.pack_into('<I', payload, 0x44, reason)
            return 0xc0, payload

        events = iter((stop(pid + 1, 0x30003), stop(pid, 0x30003)))
        port = SimpleNamespace(pid=pid, read_event=lambda _: next(events))
        self.assertEqual(wait_for_crash(port, 100), 0x30003)
        port.read_event = lambda _: stop(pid, 0x20004)
        with self.assertRaisesRegex(ValueError, 'debugger reason 0x20004'):
            wait_for_crash(port, 100)

    def test_fragment_dma_resolves_a_dependent_texture_descriptor(self):
        gxp = bytearray(0xb8)
        struct.pack_into('<II', gxp, 0x80, 4, 0x1c)
        struct.pack_into('<II', gxp, 0x90, 1, 0x1c)
        for part in range(4):
            struct.pack_into('<HH', gxp, 0xa0 + part * 4, 4 + part, part)
        struct.pack_into('<4H', gxp, 0xb0, 19, 0, 8, 4)
        registers = dependent_sampler_registers(gxp)
        self.assertEqual(registers, {1: [8, 9, 10, 11]})
        descriptor = (0x83e60290, 0x01030003, 0x7070a000, 0xc0000000)
        blocks = {0x1000: struct.pack('<6I', 0x3000, 0x0803, 0, 0, 0x07000103, HALT),
                  0x2000: struct.pack('<6I', 0x00008004, 2, 0, 0, 0x07000185, HALT),
                  0x3000: struct.pack('<4I', *descriptor)}

        def read_gpu(address, size):
            for start, block in blocks.items():
                if start <= address and address + size <= start + len(block):
                    return block[address - start:address - start + size]
            raise ValueError('outside test memory')

        memory = SimpleNamespace(read_gpu=read_gpu)
        with patch('sgx_pds.captured_shader', return_value=(0, 0, b'', (0x81000000, None))):
            match, = dependent_texture_words(memory, ((0x1000, 16), (0x2000, 16)),
                                             [], {0x81000000: registers})
        self.assertEqual(match, (1, (0x3000, 0x3004, 0x3008, 0x300c), descriptor))

    def test_sdk_controller_file_keeps_non_controller_data(self):
        pad = struct.pack('<IIQBB6xII8B', 40, 2, 50_000, 0, 0, 16, 0x4000, *([128] * 8))
        screenshot = b'screenshot-bytes'
        table = 8 + 4 + 16 + 24
        body = table + 12 + 2 * 16
        data = (struct.pack('<4s6I', b'CTRL', 3, 2, 0, 0, 0, 0)
                + struct.pack('<IQIQ', 1, table, 2, body)
                + struct.pack('<QI', 2, 16)
                + struct.pack('<IQIIQI', 0, body, len(pad), 1, body + len(pad), len(screenshot))
                + pad + screenshot)
        version, events = capture_events(data)
        self.assertEqual(version, 3)
        self.assertEqual(list(records(events[0][1])), [pad])
        self.assertEqual(events[1], (1, screenshot, b''))
        bad_pad = pad[:24] + struct.pack('<I', 0x4000) + pad[28:]
        with self.assertRaisesRegex(ValueError, 'Invalid pad or touch record'):
            list(records(bad_pad))

    def test_controller_playback_preserves_extended_ports_in_mixed_files(self):
        legacy = struct.pack('<IIQBB6xII8B', 40, 1, 0, 0, 0, 16, 0, *([128] * 8))
        extended = (struct.pack('<IIQBB2xHBB', 40, 2, 0, 0, 0, 4, 3, 2)
                    + legacy[24:])
        normalized_legacy = legacy[:20] + b'\x04\x00\x00\x00' + legacy[24:]
        normalized_extended = extended[:23] + b'\x00' + extended[24:]
        player = Controller(None)

        with patch.object(player, 'request', return_value=0) as request:
            player.play(records(legacy + extended))
        self.assertEqual([call.args[0] for call in request.call_args_list], [8, 0x28, 10])
        self.assertEqual(request.call_args_list[1].args[1],
                         struct.pack('<II', 2, 8) + normalized_legacy + normalized_extended)

    def test_controller_stdin_advances_through_native_index_without_seeking(self):
        first = struct.pack('<IIQBB6xII8B', 40, 1, 0, 0, 0, 16, 0, *([128] * 8))
        second = struct.pack('<IIQBB2xHBB', 40, 2, 0, 0, 0, 4, 3, 2) + first[24:]
        for version in (1, 2, 3):
            header = struct.pack('<4sI', b'CTRL', version)
            if version == 1:
                data = header + first + second
            else:
                header += struct.pack('<I', 2) + bytes(16 if version == 3 else 0)
                table = len(header) + 24
                payload = table + 12 + 3 * 16
                data = (header + struct.pack('<IQIQ', 1, table, 2, payload)
                        + struct.pack('<QI', 3, 16)
                        + struct.pack('<IQIIQIIQI', 0, payload, 40, 1, payload + 40, 4,
                                      0, payload + 44, 40)
                        + first + b'PNG!' + second)
            with patch('builtins.print'), patch.object(Controller, 'request', return_value=0) as request:
                Controller(None).play_stream(capture_stream(BytesIO(data)))
            self.assertEqual([call.args[0] for call in request.call_args_list], [8, 0x0c, 0x28, 10])
            self.assertEqual(request.call_args_list[1].args[1][8:], first)
            self.assertEqual(request.call_args_list[2].args[1][8:], second[:23] + b'\0' + second[24:])

    def test_record_filters_use_inclusive_deadzone_and_last_emitted_axes(self):
        def pad(timestamp, lx, port=0):
            return struct.pack('<IIQBB2xHBBII8B', 40, 0, timestamp, 0, 0, 4, port, 1,
                               16, 0, lx, 128, 96, 160, lx, 128, 96, 160)

        reduce = RecordFilter(32, 2, extended=True)
        self.assertEqual(reduce.apply(pad(0, 160))[32:], bytes([128] * 8))
        self.assertEqual(reduce.apply(pad(1, 161))[32:], bytes([161, 128, 128, 128] * 2))
        self.assertIsNone(reduce.apply(pad(2, 163)))
        self.assertEqual(reduce.apply(pad(3, 164))[32], 164)
        self.assertEqual(reduce.apply(pad(4, 164, 1))[32], 164)
        self.assertIsNone(reduce.apply(pad(5, 164, 1)))
        self.assertEqual(reduce.last(), pad(5, 164, 1)[:32] + bytes([164, 128, 128, 128] * 2))

    def test_controller_queries_and_rapid_fire_use_native_ctrlp_packets(self):
        def packet(code, tag, body):
            return struct.pack('<HHI', 8 + len(body), code, tag) + body

        port_reply = struct.pack('<IIHBBHBB', 0, 2, 4, 0, 1, 4, 2, 3)
        panel_reply = struct.pack('<I8hBB30x', 0, -10, 14, 1919, 959, 0, 108, 1919, 889, 3, 240)
        replies = iter((packet(0x27, 0, bytes(4)), packet(0x25, 1, port_reply), packet(0x17, 2, panel_reply),
                        packet(0x2b, 3, bytes(4)), packet(0x13, 4, bytes(4)), packet(0x15, 5, bytes(4))))
        sent = []
        controller = Controller(SimpleNamespace(timeout=1, send=sent.append, receive=lambda _: next(replies)))
        self.assertEqual(controller.ports(), [dict(port=0, device_type=1, device='built-in'),
                                              dict(port=2, device_type=3, device='DualShock 4')])
        self.assertEqual(controller.panel_info(1), dict(panel=1, active_area=(-10, 14, 1919, 959),
                                                        display_area=(0, 108, 1919, 889), min_force=3, max_force=240))
        controller.set_pad(0x4000, (144, 128, 120, 200), port=2, device_type=3)
        controller.set_rapid_fire(12, 0x4000, 0x4000, 0x8000, 3, 2, 4)
        controller.clear_rapid_fire(12)
        self.assertEqual(sent, [packet(0x24, 1, b''), packet(0x16, 2, struct.pack('<I', 1)),
                                packet(0x2a, 3, struct.pack('<III8BHBB', 0, 16, 0x4000,
                                                            144, 128, 120, 200, 144, 128, 120, 200, 4, 2, 3)),
                                packet(0x12, 4, struct.pack('<8I', 0, 12, 0x4000, 0x4000, 0x8000, 3, 2, 4)),
                                packet(0x14, 5, struct.pack('<II', 0, 12))])
        self.assertEqual(controller.notifications, [(0x27, bytes(4))])

    def test_controller_rejects_inconsistent_query_sizes(self):
        controller = Controller(None)
        with patch.object(controller, 'exchange', return_value=(0, struct.pack('<IHBB', 2, 4, 0, 1))):
            with self.assertRaisesRegex(ValueError, 'CTRLP port count disagrees'):
                controller.ports()
        with patch.object(controller, 'exchange', return_value=(0, bytes(46))):
            with self.assertRaisesRegex(ValueError, 'Invalid CTRLP touch-panel descriptor length'):
                controller.panel_info(0)

    def test_controller_state_preserves_independent_wide_axes_and_touch_slots(self):
        axes, wide = [128, 129, 1, 2], [255, 0, 172, 173]
        state = encode_pad_state(0x4100, axes, wide)
        self.assertEqual(state, bytes.fromhex('100000000041000080810102ff00acad'))
        self.assertEqual(decode_pad_state(state), dict(buttons=0x4100, axes=axes, wide_axes=wide))
        controller = Controller(None)
        with patch.object(controller, 'request') as request:
            controller.set_pad(0x4100, axes, wide_axes=wide, port=2)
        request.assert_called_once_with(0x2a, bytes(4) + state + bytes.fromhex('04000200'))

        contacts = [(1, 50, 200, 300), (2, 120, 700, 500)]
        touch = encode_touch_state(0x80, 2, contacts)
        self.assertEqual(touch[:36], bytes.fromhex('5400000080000000020000000c00000001320000c8002c01'
                                                   '0c00000002780000bc02f401'))
        info = decode_touch_state(touch)
        self.assertEqual((info['status'], info['report_count']), (0x80, 2))
        self.assertEqual(encode_touch_state(info['status'], info['report_count'],
                                            [tuple(item.values()) for item in info['reports']]), touch)
        with patch.object(controller, 'play') as play:
            controller.touch(1, contacts, duration_us=250000)
        begin, release = map(record_fields, play.call_args.args[0])
        self.assertEqual((begin['port'], begin['reports'][:2]), (1, info['reports'][:2]))
        self.assertEqual((release['timestamp_us'], release['report_count']), (250000, 0))

    def test_ds3_pairing_uses_stock_register_and_verified_usb_host_write(self):
        address = bytes.fromhex('02123456789a')
        old_host = bytes.fromhex('02aabbccddee')
        host = bytes.fromhex('001122334455')
        expected_wire = bytes.fromhex('44002000010000009a7856341202000008050000eeddccbbaa0200004c056802000000001b000000')
        expected_wire += b'PLAYSTATION(R)3 Controller\0\0'
        reply = bytes.fromhex('2400210001000000000000005544332211000000') + bytes(16)
        pipe = Mock(timeout=5)
        pipe.receive.return_value = reply
        device = Mock()
        device.ctrl_transfer.side_effect = [bytes(4) + address + bytes(8), bytes(2) + old_host,
                                            8, bytes(2) + host]

        self.assertEqual(Controller(pipe).pair_ds3(device), dict(controller='02:12:34:56:78:9a',
                                                                 previous_host='02:aa:bb:cc:dd:ee',
                                                                 host='00:11:22:33:44:55'))
        pipe.send.assert_called_once_with(expected_wire)
        self.assertEqual(device.ctrl_transfer.call_args_list, [
            call(0xa1, 1, 0x03f2, 0, 18, timeout=2000),
            call(0xa1, 1, 0x03f5, 0, 8, timeout=2000),
            call(0x21, 9, 0x03f5, 0, b'\x01\x00' + host, timeout=2000),
            call(0xa1, 1, 0x03f5, 0, 8, timeout=2000),
        ])

    def test_ds3_pairing_rolls_back_both_sides_on_incomplete_write(self):
        address = bytes.fromhex('02123456789a')
        old_host = bytes.fromhex('02aabbccddee')
        host = bytes.fromhex('001122334455')
        pipe = Mock(timeout=5)
        pipe.receive.side_effect = [bytes.fromhex('2400210001000000000000005544332211000000') + bytes(16),
                                    bytes.fromhex('0c0023000200000000000000')]
        device = Mock()
        device.ctrl_transfer.side_effect = [bytes(4) + address + bytes(8), bytes(2) + old_host,
                                            7, bytes(2) + host, 8, bytes(2) + old_host]
        with self.assertRaisesRegex(ValueError, 'Incomplete DualShock 3'):
            Controller(pipe).pair_ds3(device)
        self.assertEqual(pipe.send.call_args.args[0], bytes.fromhex('10002200020000009a78563412020000'))
        self.assertEqual(device.ctrl_transfer.call_args_list[-2],
                         call(0x21, 9, 0x03f5, 0, b'\x01\x00' + old_host, timeout=2000))

    def test_ds3_link_key_does_not_appear_in_text_or_packet_logs(self):
        fixture_key = b'\xa5' * 16
        public = bytes.fromhex('2400210001000000000000005544332211000000')
        payload = public + fixture_key
        log, events = StringIO(), StringIO()
        stream = Deci4pStream(None, log, events)
        stream.record('<<', 0xa100, 0x4000, PROTOCOL_CTRLP, payload)
        CtrlpClient(lambda _: None, log.write).receive(payload)
        self.assertIn('[link key redacted]', log.getvalue())
        self.assertNotIn('a5a5a5a5', log.getvalue())
        self.assertEqual(events.getvalue(), '')

        wire, captured = Mock(), Mock()
        frame = encode_packet(0xa100, 0x4000, PROTOCOL_CTRLP, payload)
        CapturedStream(wire, captured).sendall(frame)
        wire.sendall.assert_called_once_with(frame)
        self.assertEqual(captured.packet.call_args.args[2], frame[:-16] + bytes(16))

    def test_native_controller_bundle_orders_and_preserves_sidecars(self):
        output = BytesIO()
        text = 'console output'.encode('utf-16-le')
        write_bundle(output, [(1.2, 2, text), (0.6, 1, b'image')])
        version, events = capture_events(output.getvalue())
        self.assertEqual(version, 3)
        self.assertEqual(events, [(1, b'image', struct.pack('<d', 0.6)),
                                  (2, text, struct.pack('<d', 1.2))])

    def test_vcp_metadata_uses_the_selected_native_frame_and_releases_it(self):
        from vcp_capture import frame_with_metadata

        service = Mock()
        info = struct.pack('<7I', 0x11, 0, 0x24567, 123, 2, 9, 0)
        service.request.side_effect = [RuntimeError('application has no frame'), info,
                                       struct.pack('<3I', 0x15, 0, 8) + b'x' * 64,
                                       struct.pack('<3I', 0x15, 0, 1) + b'y' * 8, info]
        metadata, pixels = frame_with_metadata(service, (0, 1))
        self.assertEqual(metadata, dict(selector=1, process_id=0x24567, vcount=123, width=2, height=9,
                                        pixel_format=0, pixel_format_name='A8B8G8R8'))
        self.assertEqual(pixels, b'x' * 64 + b'y' * 8)
        self.assertEqual([request.args for request in service.request.call_args_list],
                         [(0x10, 1), (0x10, 0x10001), (0x14, 0, 8), (0x14, 8, 1), (0x10, 0x10000)])

        service.reset_mock()
        service.request.side_effect = [info, bytes(12), RuntimeError('release refused')]
        with self.assertRaisesRegex(ValueError, 'VCP row 0'):
            frame_with_metadata(service, (1,))
        self.assertEqual(service.request.call_args.args, (0x10, 0x10000))

    def test_vcp_sdk_output_creates_nested_path_and_saves_only_the_image(self):
        from vcp_capture import main

        raw = bytes.fromhex('2156a94cf1a20508')
        info = struct.pack('<7I', 0x11, 0, 0x24567, 123, 2, 1, 0)
        row = struct.pack('<3I', 0x15, 0, 1) + raw
        with tempfile.TemporaryDirectory() as temp, patch('vcp_capture.SocketVcp') as socket_vcp:
            root = Path(temp)
            stock = root / 'missing' / 'nested' / 'Stock.PNG'
            default = root / 'default.unknown'
            for output, options in ((stock, ['--sdk-output']), (default, [])):
                service = socket_vcp.return_value
                service.reset_mock()
                service.request.side_effect = [info, row, info]
                argv = ['vcp_capture.py', '--socket', '/tmp/vcp-test.sock', '--view', 'system',
                        *options, str(output)]
                with patch.object(sys, 'argv', argv), patch('sys.stdout', new=StringIO()):
                    main()
                self.assertTrue(output.read_bytes().startswith(b'\x89PNG\r\n\x1a\n'))
                self.assertEqual(service.request.call_args_list,
                                 [call(0x10, 0x10001), call(0x14, 0, 1), call(0x10, 0x10000)])
                service.close.assert_called_once()
            self.assertEqual(list(stock.parent.iterdir()), [stock])
            self.assertEqual(default.with_suffix('.raw').read_bytes(), raw)

    def test_vcp_sdk_output_matches_stock_extension_selection(self):
        from vcp_capture import write_screenshot

        try:
            from PIL import Image
        except ImportError:
            self.skipTest('BMP and JPEG output requires Pillow')
        raw = bytes.fromhex('2156a94cf1a20508')
        cases = (
            ('frame', 'BMP'), ('frame.other', 'BMP'), ('frame.raw', 'BMP'),
            ('frame.BMP', 'BMP'), ('frame.PNG', 'PNG'), ('.png', 'PNG'),
            ('frame.JPG', 'JPEG'), ('frame.JpEg', 'JPEG'),
        )
        with tempfile.TemporaryDirectory() as temp:
            for name, expected in cases:
                with self.subTest(name=name):
                    output = Path(temp) / name
                    write_screenshot(output, 2, 1, raw, sdk_output=True)
                    with Image.open(output) as image:
                        self.assertEqual((image.format, image.size), (expected, (2, 1)))
                        if expected != 'JPEG':
                            self.assertEqual(image.convert('RGB').tobytes(), bytes.fromhex('2156a9f1a205'))

    def test_vcp_rejects_unsupported_pixel_format_and_releases_the_selected_head(self):
        from vcp_capture import frame_with_metadata

        for stream in (False, True):
            with self.subTest(stream=stream):
                service = Mock()
                info = struct.pack('<7I', 0x11, 0, 0x24567, 123, 2, 9, 1)
                service.request.side_effect = [info, info]
                with self.assertRaisesRegex(ValueError, 'unsupported VCP pixel format 0x1'):
                    frame_with_metadata(service, (3,), stream=stream)
                self.assertEqual(service.request.call_args_list,
                                 [call(0x10, 0x30001), call(0x10, 0x30000)])
                service.send.assert_not_called()

    def test_vcp_sdk_stream_inflates_pixels_and_checks_terminal_byte_count(self):
        from vcp_capture import frame_with_metadata

        service = Mock()
        info = struct.pack('<7I', 0x11, 0, 10, 33, 2, 2, 0)
        service.request.side_effect = [info, info]
        header = struct.Struct('<4I')
        raw = b'a' * 12 + b'b' * 4
        compressed = zlib.compress(raw, 1)
        service.reply.side_effect = [header.pack(0x17, 0, len(raw), 0) + compressed[:7],
                                     header.pack(0x17, 0, 0, len(compressed)) + compressed[7:]]
        metadata, pixels = frame_with_metadata(service, (0,), stream=True)
        self.assertEqual((metadata['vcount'], pixels), (33, raw))
        service.send.assert_called_once_with(struct.pack('<I', 0x16))
        self.assertEqual([request.args for request in service.reply.call_args_list], [(0x16,), (0x16,)])
        self.assertEqual([request.args for request in service.request.call_args_list], [(0x10, 1), (0x10, 0)])

        service.request.side_effect = [info, info]
        service.reply.side_effect = [header.pack(0x17, 0, 0, len(compressed)) + compressed[:-1]]
        with self.assertRaisesRegex(ValueError, 'ended before the complete frame'):
            frame_with_metadata(service, (0,), stream=True)
        self.assertEqual(service.request.call_args.args, (0x10, 0))

        overflow = zlib.compress(raw + b'c')
        service.request.side_effect = [info, info]
        service.reply.side_effect = [header.pack(0x17, 0, 0, len(overflow)) + overflow]
        with self.assertRaisesRegex(ValueError, 'Invalid VCP screenshot stream extent'):
            frame_with_metadata(service, (0,), stream=True)
        self.assertEqual(service.request.call_args.args, (0x10, 0))

    def test_vcp_usb_stream_drains_complete_buffered_packets_without_waiting_for_more_usb_data(self):
        from vcp_capture import PROTOCOL_VCP, UsbVcp

        service = UsbVcp.__new__(UsbVcp)
        service.link = Mock()
        service.node, service.timeout = 0xa100, 1
        replies = [struct.pack('<4I', 0x17, 0, count, final) + b'x' * count
                   for count, final in ((4, 0), (4, 1))]
        service.buffer = bytearray(b''.join(encode_packet(service.node, 0x4000, PROTOCOL_VCP, reply)
                                           for reply in replies))
        self.assertEqual([service.reply(0x16), service.reply(0x16)], replies)
        service.link.read.assert_not_called()

    def test_controller_console_sidecar_uses_monotonic_times_and_stream_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'console.jsonl'
            rows = [dict(kind='console_output', time_monotonic_ns=ticks, text=text, pid=pid,
                         port=port, process_name=name) for ticks, text, pid, port, name in (
                (99_000_000_000, 'before', 20, 0, 'game'),
                (100_125_000_000, 'other', 30, 0, 'other'),
                (100_250_000_000, 'game Ω', 20, 0, 'game'),
                (100_500_000_000, 'stderr', 20, 1, 'game'),
                (102_000_000_000, 'after', 20, 0, 'game'),
            )]
            log.write_text(''.join(json.dumps(row) + '\n' for row in rows) + '{"partial', encoding='utf-8')
            selected = list(typed_console_events(log, 100, 101, 0, pid=20, name='game'))
            output = BytesIO()
            write_bundle(output, selected)
            self.assertEqual(capture_events(output.getvalue()),
                             (3, [(2, 'game Ω'.encode('utf-16-le'), struct.pack('<d', 0.25))]))

    def test_sulpha_profile_names_a_binary_event_property(self):
        prop = tlv(48, tlv(129, b'\x01') + tlv(131, b'\xfe') + tlv(143, b'PCM'))
        event = tlv(48, tlv(129, b'\x03') + tlv(143, b'Samples') + tlv(49, prop))
        agent = packet(2, tlv(100, tlv(123, tlv(143, b'Mixer') + tlv(177, event))))
        raw = b'\x01\x23\x45\x67'
        samples = packet(2, tlv(96, tlv(128, b'\x12')) +
                         tlv(120, tlv(124, tlv(129, b'\x03') + tlv(49, tlv(1, raw)))))
        profiles, row = list(capture(BytesIO(struct.pack('<4sI', b'SULP', 1000) + agent + samples)))
        self.assertEqual((profiles['name'], row['event'], row['timestamp']), ('Mixer', 'Samples', 18))
        self.assertEqual(row['properties'], [{'id': 1, 'name': 'PCM', 'value': raw}])

    def test_sulpha_datastore_preserves_binary_events_across_timestamp_sorting(self):
        prop = tlv(129, b'\x01') + tlv(131, b'\xfe') + tlv(143, b'PCM')
        events = tlv(129, b'\x01') + tlv(143, b'Frame') + tlv(49, tlv(48, prop))
        agent = tlv(143, b'Test Audio') + tlv(177, tlv(48, events))
        raw = bytearray(struct.pack('<4sI', b'SULP', 1000))
        raw.extend(packet(1, tlv(100, tlv(131, bytes(16)) + tlv(123, agent))))
        samples = ((300, b'\x00\xff\x10'), (100, b'\xff\x80'), (100, b'\x00\x81'))
        for timestamp, data in samples:
            clock = tlv(96, tlv(128, timestamp.to_bytes(2, 'big')))
            values = tlv(124, tlv(129, b'\x01') + tlv(49, tlv(1, data)))
            raw.extend(packet(1, clock + tlv(120, values)))
        output = BytesIO()
        self.assertEqual(write_datastore(BytesIO(raw), output), 3)

        expected = b''
        for index, (timestamp, data) in enumerate(samples[1:] + samples[:1]):
            payload = struct.pack('<IBI', 1, 1, len(data)) + data
            expected += struct.pack('<IQQBB', 22 + len(payload), index, timestamp // 100, 1, 1) + payload
        self.assertIn(expected + struct.pack('<QQ', 0, 1), output.getvalue())

    def test_sulpha_ngs_graph_preserves_sparse_updates_and_scopes_patch_destinations(self):
        synth, module, pcm = 'NGS Synth Trace', 'NGS Module Trace', 'NGS PCM Audio Capture'
        events = []

        def emit(agent, event, node, parent, *properties, action='update'):
            events.append(dict(kind='event', agent=agent, event=event, node=node, parent=parent,
                               node_action=action, timestamp=len(events),
                               properties=[dict(id=i, name=name, value=value) for i, name, value in properties]))

        emit(synth, 'Synth', 1, 0)
        emit(synth, 'Rack', 2, 1)
        emit(synth, 'Voice', 3, 2, (6, 'InstanceUId', 21), (3, 'ActiveState', 1), (2, 'PauseState', 0),
             (9, 'Name', 'Player'))
        emit(synth, 'Synth', 8, 0)
        emit(synth, 'Rack', 9, 8)
        emit(synth, 'Voice', 10, 9, (6, 'InstanceUId', 42))
        emit(synth, 'Output', 11, 3, (2, 'OutputVoiceUId', 42), (5, 'State', 1))
        emit(synth, 'Voice', 4, 2, (6, 'InstanceUId', 42))
        emit(module, 'Parametric Equalizer', 5, 4, (3, 'Frequency', 1000.0), (7, 'Frequency', 2000.0))
        emit(pcm, 'PCM Sink Register', 6, 5, (1, 'SinkId', 7))
        emit(synth, 'Voice', 3, 2, (2, 'PauseState', 2))
        emit(synth, 'Voice', 12, 2, (6, 'InstanceUId', 42))
        emit(synth, 'Voice', 12, None, action='destroy')
        emit(synth, 'Output', 11, 3, (5, 'State', 0))
        emit(pcm, 'PCM Source Update', 6, None, action='destroy')

        for layout in ('raw', 'datastore'):
            with self.subTest(layout=layout):
                records = [dict(row) for row in events]
                if layout == 'datastore':
                    for row in records:
                        row['node_state'] = int(row.pop('node_action') == 'destroy')
                        row['dotnet_time'] = 100 + row['timestamp']
                self.assertIsNone(ngs_graph(records, 6)['routes'][0]['destination_voice'])
                paused = ngs_graph(records, 10)
                self.assertEqual(paused['routes'][0]['destination_voice'], 4)
                nodes = {node['node']: node for node in paused['nodes']}
                self.assertIn(dict(id=9, name='Name', value='Player'), nodes[3]['properties'])
                self.assertEqual([p['value'] for p in nodes[5]['properties']], [1000.0, 2000.0])
                self.assertEqual((nodes[6]['kind'], nodes[6]['parent']), ('pcm_sink', 5))
                self.assertEqual(paused['voice_transitions'][-1]['state']['pause_state'], 2)
                if layout == 'datastore':
                    self.assertEqual(paused['voice_transitions'][-1]['dotnet_time'], 110)
                self.assertIsNone(ngs_graph(records, 11)['routes'][0]['destination_voice'])
                self.assertEqual(ngs_graph(records, 12)['routes'][0]['destination_voice'], 4)
                final = ngs_graph(records)
                self.assertFalse(final['routes'][0]['connected'])
                self.assertNotIn(6, [node['node'] for node in final['nodes']])
                with self.assertRaisesRegex(ValueError, 'outside the capture'):
                    ngs_graph(records, len(records))

    def test_overlapping_surface_views_keep_offsets_and_earliest_bytes(self):
        first = SimpleNamespace(read_cpu=lambda address, size: b'A' * size)
        second = SimpleNamespace(read_cpu=lambda address, size: b'B' * size)
        image = ReplayImage()
        surfaces = SurfaceAllocations(image, [(0x1000, 64, first), (0x1020, 64, second)])
        self.assertEqual(surfaces.locate(0x1000, 64), (0, 0))
        self.assertEqual(surfaces.locate(0x1020, 64), (0, 32))
        self.assertEqual(image.allocations[0].data, b'A' * 64 + b'B' * 32)

    def test_mutex_record_decodes_owner_and_waiters(self):
        pid, uid, owner, waiter = 0x10009, 0x40020001, 0x40010001, 0x40010003
        mutex = (struct.pack('<5I32sIIiiII', 0x30, 80, 0x30, uid, pid, b'frame_mutex',
                             0, 0, 0, 1, owner, 1) + struct.pack('<IIi', pid, waiter, 100))
        obj, = synchronization_objects(struct.pack('<I', pid) + mutex, pid)
        self.assertEqual((obj['id'], obj['owner_tid']), (uid, owner))
        self.assertEqual(obj['waiters'], [dict(pid=pid, tid=waiter)])
        self.assertEqual(obj['ceiling_priority'], 100)

    def test_dbgp_event_flags_and_simple_events_preserve_distinct_fields(self):
        pid = 0x10009
        waiters = [(pid, 0x40010001), (0x1000b, 0x40010007)]
        slot_data = b''.join(struct.pack('<II', *waiter) for waiter in waiters)
        flag = struct.pack('<5I32s5I', 0x20, 80, 0x20, 0x40010003, pid, b'flag', 0x80000, 7, 0x25, 0x65, 2)
        simple = struct.pack('<5I32sIIQI', 0x51, 80, 0x51, 0x40010005, pid, b'event',
                             0, 0x5000000, 0x1122334455667788, 2)
        data = struct.pack('<I', pid) + flag + slot_data + simple + slot_data
        flag_row, simple_row = synchronization_objects(data, pid)
        self.assertEqual((flag_row['reference_count'], flag_row['initial_pattern'], flag_row['pattern']), (7, 0x25, 0x65))
        self.assertEqual((simple_row['pattern'], simple_row['user_data']), (0x5000000, 0x1122334455667788))
        self.assertNotIn('reference_count', simple_row)
        for row in (flag_row, simple_row):
            self.assertEqual(row['wait_count'], 2)
            self.assertEqual(row['waiters'], [dict(pid=process, tid=thread) for process, thread in waiters])

    def test_dbgp_pipe_event_and_lightweight_condition_follow_waiters(self):
        pid = 0x10009
        pipe = struct.pack('<III32s6I', 0x50, 0x20001, pid, b'pipe', 0, 0, 64, 64, 0, 1)
        pipe += struct.pack('<IIIQ', pid, 0x20003, 0x12, 0x1122334455667788)
        cond = struct.pack('<II32s4I', 0xa1, 0x20005, b'condition', 0, 0, 0x20007, 1)
        cond += struct.pack('<4I', pid, 0x20009, 0x81004000, 0x81003000)
        data = struct.pack('<I', pid) + struct.pack('<II', 0x50, len(pipe)) + pipe
        data += struct.pack('<II', 0xa1, len(cond)) + cond
        pipe_obj, cond_obj = synchronization_objects(data, pid)
        self.assertEqual(pipe_obj['waiters'], [dict(pid=pid, tid=0x20003)])
        self.assertEqual((pipe_obj['event_pattern'], pipe_obj['event_user_data']), (0x12, 0x1122334455667788))
        self.assertEqual((cond_obj['work'], cond_obj['mutex_work']), (0x81004000, 0x81003000))
        self.assertEqual(cond_obj['waiters'], [dict(pid=pid, tid=0x20009)])

    def test_dbgp_ult_queue_retains_item_padding_and_waiter_references(self):
        pid = 0x10009
        body = struct.pack('<II32s8I', 0x52, 0x81000000, b'ult-queue',
                           0, 0x81001000, 0x81002000, 5, 1, 0, 2, 0x81003000)
        body += b'first\x01\x02\x03other\0\0\0'
        data = struct.pack('<3I', pid, 0x52, len(body)) + body
        row, = synchronization_objects(data, pid)
        self.assertEqual(row['kind'], 'ult_queue')
        self.assertEqual(row['waiters'], [dict(thread_ref=0x81003000)])
        self.assertEqual(row['queue_data'], [b'first'.hex(), b'other'.hex()])
        truncated = struct.pack('<3I', pid, 0x52, len(body) - 1) + body[:-1]
        with self.assertRaisesRegex(ValueError, 'ULT queue data'):
            list(synchronization_objects(truncated, pid))
