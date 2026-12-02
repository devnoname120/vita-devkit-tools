from contextlib import nullcontext, redirect_stdout
from io import BytesIO, StringIO
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from event_capture import capture_sdk_events, encode_capture, main as events_main, read_capture
from sdk_host_events import sdk_host_event_viewer, sdk_host_query_errors
from tm_network import main as network_main


def record(body):
    return struct.pack('<4I', 0, len(body), 0, 0) + body


def query_error(target_id, result):
    return record(struct.pack('<4I', 1, 0x56aec0a5, target_id, result))


def schema(target_id, title_id, xml):
    title = title_id.encode('utf-16-le') + bytes(2)
    data = xml.encode('utf-8')
    return record(struct.pack('<4I', 1, 0x2b3546d4, target_id, len(title) // 2)
                  + title + struct.pack('<I', len(data)) + data)


def notification(target_id, event_target_id, payload=b'\x80\x00\xfe', *, size=None, length=None, title=b'_TMSERVER_'):
    header = struct.pack('<I12sIHHQII', 36 + len(payload) if size is None else size,
                         title, event_target_id, 1, 8, 63_900_000_000_000_123, 36, 0xa1b2c3d4)
    return record(struct.pack('<3I', 1, 0x2e87902e, target_id) + header
                  + struct.pack('<I', len(payload) if length is None else length) + payload)


class SdkHostQueryErrorTests(unittest.TestCase):
    def test_native_stream_selects_the_original_sdk_target(self):
        unrelated = record(struct.pack('<4I', 0, 0x56aec0a5, 41, 2))
        stream = unrelated + query_error(42, 17) + query_error(41, 0x80040280) + query_error(41, 0)
        self.assertEqual(list(sdk_host_query_errors(BytesIO(stream), 41)), [
            dict(kind='event_query_error', source='sdk_host', target_id=41, result=0x80040280, message_offset=64),
            dict(kind='event_query_error', source='sdk_host', target_id=41, result=0, message_offset=96),
        ])
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'native IPC.dat'
            source.write_bytes(stream)
            with (patch.object(sys, 'argv', ['event_capture.py', 'sdk-query-errors', str(source), '--target-id', '42']),
                  patch('event_capture.NetworkLink') as connect, redirect_stdout(StringIO()) as output):
                events_main()
            connect.assert_not_called()
            self.assertEqual(json.loads(output.getvalue()), dict(
                kind='event_query_error', source='sdk_host', target_id=42, result=17, message_offset=32))

    def test_follow_waits_for_a_complete_frame_and_keeps_its_offset(self):
        first = query_error(41, 1)
        second = query_error(41, 2)
        for partial_size in (7, 20, 31):
            with self.subTest(partial_size=partial_size):
                stream = BytesIO(first + second[:partial_size])
                self.assertEqual([row['result'] for row in sdk_host_query_errors(stream, 41, follow=True)], [1])
                self.assertEqual(stream.tell(), len(first))
                stream.seek(0, 2)
                stream.write(second[partial_size:])
                stream.seek(len(first))
                self.assertEqual([row['result'] for row in sdk_host_query_errors(stream, 41, follow=True)], [2])
                self.assertEqual(list(sdk_host_query_errors(stream, 41, follow=True)), [])

    def test_offline_reader_reports_incomplete_native_records(self):
        for data, message in ((query_error(41, 1)[:15], 'Truncated SDK IPC header'),
                              (query_error(41, 1)[:-1], 'Truncated SDK IPC body'),
                              (record(struct.pack('<3I', 1, 0x56aec0a5, 41)), 'Truncated SDK Event Viewer query error')):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                list(sdk_host_query_errors(BytesIO(data)))

    def test_monitor_keeps_sdk_ids_separate_from_the_owned_unit(self):
        identity = '35' * 16
        session = dict(host='fixture.invalid', port=8540, unit=7, hardware_id=identity)
        cp = Mock(unit=7)
        cp.target_events.return_value = []
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / 'host.bin'
            binary.write_bytes(query_error(42, 0x2012) + query_error(41, 0x2001))
            debug, producer = socket.socketpair()
            argv = ['tm_network.py', 'monitor', '/owned.sock', '--seconds', '.2',
                    '--sdk-event-viewer-query-errors', str(binary), '41']
            with (debug, producer, patch.object(sys, 'argv', argv),
                  patch('tm_network.target_sessions', return_value={identity: [session]}),
                  patch('deci4p_client.subscribe', return_value=debug),
                  patch('tm_network.NetworkLink', return_value=nullcontext(cp)), redirect_stdout(StringIO()) as output):
                network_main()
        self.assertEqual(json.loads(output.getvalue()), dict(
            kind='event_query_error', source='sdk_host', target_id=41, result=0x2001, message_offset=32))
        cp.connect_notifications.assert_called_once_with(7, protocols=(), hardware_id=identity)
        cp.register_protocol.assert_not_called()

    def test_schema_revisions_are_read_with_query_errors_in_ipc_order(self):
        title = 'NPXS🙂'
        first, second = '<root>最初</root>\r\n', '<root>更新</root>\0'
        other = schema(42, title, second)
        before, after = schema(41, title, first), schema(41, title, second)
        error = query_error(41, 0x2001)
        stream = before + other + error + after
        expected = [
            dict(kind='event_viewer_schema', source='sdk_host', target_id=41, title_id=title, xml=first,
                 message_offset=0),
            dict(kind='event_query_error', source='sdk_host', target_id=41, result=0x2001,
                 message_offset=len(before + other)),
            dict(kind='event_viewer_schema', source='sdk_host', target_id=41, title_id=title, xml=second,
                 message_offset=len(stream) - len(after)),
        ]
        self.assertEqual(list(sdk_host_event_viewer(BytesIO(stream), 41)), expected)
        self.assertEqual(list(sdk_host_query_errors(BytesIO(stream), 41)), expected[1:2])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'schema and error IPC.bin'
            path.write_bytes(stream)
            with (patch.object(sys, 'argv', ['event_capture.py', 'sdk-callbacks', str(path), '--target-id', '41']),
                  redirect_stdout(StringIO()) as output):
                events_main()
            self.assertEqual(list(map(json.loads, output.getvalue().splitlines())), expected)

    def test_xml_fields_cannot_cross_a_frame_boundary(self):
        header = struct.pack('<4I', 1, 0x2b3546d4, 41, 2)
        for body, error in ((header + b'A\0B\0', 'Unterminated SDK Event Viewer provider name'),
                            (header + b'A\0\0\0' + struct.pack('<I', 200) + b'xml',
                             'Truncated SDK Event Viewer XML notification')):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                list(sdk_host_event_viewer(BytesIO(record(body) + query_error(41, 1))))

    def test_native_events_import_with_schema_revisions_for_one_sdk_target(self):
        title = '_TMSERVER_'
        first = schema(41, title, '<root>first</root>')
        before = notification(41, 41)
        foreign = notification(42, 41, size=3)
        change = schema(41, title, '<root>second</root>\0')
        error = query_error(41, 0x2001)
        after = notification(41, 19, b'')
        data = first + before + foreign + change + error + after
        rows = list(sdk_host_event_viewer(BytesIO(data), 41))
        self.assertEqual([row['kind'] for row in rows], ['event_viewer_schema', 'event_viewer_notification',
                         'event_viewer_schema', 'event_query_error', 'event_viewer_notification'])
        self.assertEqual(rows[1], dict(kind='event_viewer_notification', source='sdk_host', target_id=41,
                         event_target_id=41, message_offset=len(first), title_id=title, category=1, type=8,
                         timestamp_us=63_900_000_000_000_123, duration_ms=36, payload_hex='8000fe'))
        self.assertEqual(rows[-1]['message_offset'], len(data) - len(after))
        self.assertEqual(list(sdk_host_query_errors(BytesIO(data), 41)), rows[3:4])
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'sdk-ipc.bin'
            destination = Path(directory) / 'sdk.psp2event'
            source.write_bytes(data)
            argv = ['event_capture.py', 'sdk-import', str(source), str(destination), '--target-id', '41']
            with patch.object(sys, 'argv', argv), patch('event_capture.NetworkLink') as connect:
                events_main()
            connect.assert_not_called()
            capture = read_capture(destination.read_bytes())
        self.assertEqual(capture['schemas'], [dict(title_id=title, key=0, xml='<root>first</root>'),
                                             dict(title_id=title, key=1, xml='<root>second</root>')])
        self.assertEqual(capture['events'], [
            dict(title_id=title, target_id=41, category=1, type=8, timestamp_us=63_900_000_000_000_123,
                 duration_ms=36, payload_hex='8000fe'),
            dict(title_id=title, target_id=19, category=1, type=8, timestamp_us=63_900_000_000_000_123,
                 duration_ms=36, payload_hex='')])

    def test_schema_index_is_the_current_event_count_and_replaces_the_same_slot(self):
        title = '_TMSERVER_'
        unusual_title = b'_TMSERVER_\0X'
        data = (notification(41, 41, title=unusual_title) + schema(41, title, '<root>first</root>')
                + schema(41, 'NPXS19999', '<root>other</root>')
                + schema(41, title, '<root>second</root>\0unused') + notification(41, 41))
        capture = capture_sdk_events(BytesIO(data), 41)
        self.assertEqual(capture['schemas'], [
            dict(title_id='NPXS19999', key=1, xml='<root>other</root>'),
            dict(title_id=title, key=1, xml='<root>second</root>')])
        self.assertEqual(read_capture(encode_capture(capture))['events'][0]['title_id'], unusual_title.decode())

    def test_event_lengths_are_bounded_by_the_native_frame(self):
        for data in (record(struct.pack('<3I', 1, 0x2e87902e, 41)), notification(41, 41, size=3),
                     notification(41, 41, length=4), notification(41, 41, length=2)):
            with self.subTest(data=data), self.assertRaisesRegex(ValueError, 'Invalid SDK Event Viewer event extent'):
                list(sdk_host_event_viewer(BytesIO(data + query_error(41, 1)), 41))
        data = notification(41, 41)
        stream = BytesIO(data[:-1])
        self.assertEqual(list(sdk_host_event_viewer(stream, 41, follow=True)), [])
        self.assertEqual(stream.tell(), 0)
        stream.seek(0, 2)
        stream.write(data[-1:])
        stream.seek(0)
        self.assertEqual(next(sdk_host_event_viewer(stream, 41, follow=True))['payload_hex'], '8000fe')

    def test_monitor_replays_native_schema_callbacks_for_one_sdk_target(self):
        identity = '35' * 16
        session = dict(host='fixture.invalid', port=8540, unit=7, hardware_id=identity)
        cp = Mock(unit=7)
        cp.target_events.return_value = []
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / 'sdk-host.bin'
            binary.write_bytes(schema(41, '_TMSERVER_', '<root>one</root>') +
                               schema(42, '_TMSERVER_', '<root>foreign</root>') +
                               query_error(41, 0x2001) + notification(41, 41) +
                               schema(41, '_TMSERVER_', '<root>two</root>'))
            debug, producer = socket.socketpair()
            argv = ['tm_network.py', 'monitor', '/owned.sock', '--seconds', '.2',
                    '--sdk-event-viewer-callbacks', str(binary), '41']
            with (debug, producer, patch.object(sys, 'argv', argv),
                  patch('tm_network.target_sessions', return_value={identity: [session]}),
                  patch('deci4p_client.subscribe', return_value=debug),
                  patch('tm_network.NetworkLink', return_value=nullcontext(cp)), redirect_stdout(StringIO()) as output):
                network_main()
        rows = list(map(json.loads, output.getvalue().splitlines()))
        self.assertEqual([row['kind'] for row in rows], ['event_viewer_schema', 'event_query_error',
                         'event_viewer_notification', 'event_viewer_schema'])
        self.assertEqual([row['xml'] for row in rows if 'xml' in row], ['<root>one</root>', '<root>two</root>'])
        self.assertTrue(all(row['target_id'] == 41 and 'unit' not in row for row in rows))
        cp.register_protocol.assert_not_called()
