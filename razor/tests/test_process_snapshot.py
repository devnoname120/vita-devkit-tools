from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from dbgp import DBGP, REPLY, DebugPort, lifecycle_notice
from deci4p_host import packet_event
from gdb_bridge import Target
from process_snapshot import (breakpoint_snapshot, format_all_thread_table, format_breakpoint_table,
                              format_thread_table, main,
                              module_metadata_path, object_summary, parse_processes,
                              pid_or_name, process_resources, read_memory, snapshot, socket_pid)
from tm_diagnostics import SOCKET_INFO, SOCKET_LIST, socket_info


# The DBGP reply from a stock psp2ctrl plist on a 3.65 DevKit.
STOCK_REPLY = bytes.fromhex(
    '01 20 01 00 00 00 00 00 00 00 00 00 01 00 00 00'
    ' 84 00 00 00 bb 11 02 00 07 00 00 00'
    ' 53 63 65 53 68 65 6c 6c 00 00 00 00 00 00 00 00'
    ' 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00'
    ' 7f 00 00 00 08 00 00 00 dd 11 06 81 2b 2f a0 e6 ff ff ff ff'
    ' 14 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00'
    ' 19 00 00 00 76 73 30 3a 76 73 68 2f 73 68 65 6c 6c 2f 73 68'
    ' 65 6c 6c 2e 73 65 6c 66 00 00 00 00 5c b6 51 81 5c 8b 54 81'
    ' 5c 8b 54 81 3c b2 54 81'
)


class ProcessSnapshotTests(unittest.TestCase):
    def test_sdk_memory_dump_retains_stock_grouping_and_partial_row(self):
        data = bytes(range(15)) + b'A~'
        pipe = Mock(timeout=1)
        pipe.receive.return_value = STOCK_REPLY
        with patch('process_snapshot.DebugPort') as constructor, redirect_stdout(StringIO()) as display:
            port = constructor.return_value
            port.suspend.return_value = True
            port.read.return_value = data
            read_memory(pipe, 'SCESHELL', 0x81001000, len(data), None, sdk_text=True)
            constructor.assert_called_once_with(pipe, 0x211bb)
            port.read.assert_called_once_with(0x81001000, len(data))
            port.detach.assert_called_once_with(True)
        self.assertEqual(display.getvalue(),
                         '81001000  00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 41     |...............A|\n'
                         '81001010  7e                                                   |~|\n')

    def test_stock_breakpoint_report_case_insensitive_selection_and_empty_header(self):
        with patch('process_snapshot.DebugPort') as constructor:
            port = constructor.return_value
            port.points.return_value = [{'id': 0x20000, 'address': 0x81001004}]
            pipe = Mock(timeout=1)
            pipe.receive.return_value = STOCK_REPLY
            report = breakpoint_snapshot(pipe, 'sceshell')
            self.assertEqual(report['pid'], 0x211bb)
            constructor.assert_called_once_with(pipe, 0x211bb)
            port.detach.assert_called_once_with(False)
        self.assertEqual(format_breakpoint_table(report).splitlines()[1],
                         '0x000211bb 0x00020000 0x81001004')
        self.assertEqual(format_breakpoint_table(dict(report, software_breakpoints=[])), 'PID BPID Address')

    def test_sdk_thread_tables_preserve_decimal_user_and_hex_kernel_ids(self):
        rows = [{'tid': 0x40010003, 'name': 'Thread'}]
        processes = [{'pid': 31, 'parent_pid': 65536, 'name': 'Process', 'path': 'host0:x', 'threads': rows}]
        self.assertEqual(format_all_thread_table(processes).splitlines()[1].split(),
                         ['0x0000001f', '0x00010000', 'Process', '1073807363', 'Thread', 'host0:x'])
        self.assertEqual(format_thread_table(rows).splitlines()[1], '0x40010003 Thread ')
        self.assertEqual(format_thread_table([]), '')
        self.assertEqual(format_all_thread_table([]), '')
        with patch('process_snapshot.Pipe'), patch('process_snapshot.all_thread_names', return_value=processes):
            with patch.object(sys, 'argv', ['process_snapshot', '/tmp/test.sock', '--all-threads', '--sdk-table']):
                with redirect_stdout(StringIO()) as output:
                    main()
        self.assertEqual(output.getvalue(), format_all_thread_table(processes) + '\n')

    def test_prx_metadata_path_matches_sdk_character_count(self):
        path = 'host0:/λ.suprx'
        raw = path.encode('utf-8')
        data = b'PATH' + struct.pack('<II', 12 + len(raw), len(path)) + raw
        self.assertEqual(module_metadata_path(data), path)
        self.assertIsNone(module_metadata_path(data[:-1]))
        self.assertIsNone(module_metadata_path(b'OTHER BLOCK'))

    def test_pobjects_uses_one_stopped_snapshot_and_restores_the_original_state(self):
        pid, tid = 0x211bb, 0x40010003
        with patch('process_snapshot.DebugPort') as constructor:
            port = constructor.return_value
            port.suspend.return_value = True
            port.thread_info.return_value = [dict(thread_id=tid)]
            port.read_registers.side_effect = lambda thread, ids: (bytes(16),) * len(ids)
            port.synchronization_objects.return_value = dict(objects=[], unsupported=[])
            port.module_records.return_value = []
            pipe = Mock(timeout=1)
            pipe.receive.return_value = STOCK_REPLY
            report = process_resources(pipe, 'sceshell')
            self.assertEqual(report['process']['pid'], pid)
            self.assertEqual(report['threads'][0]['registers']['REG_USR0'], '0' * 32)
            self.assertEqual(report['modules'], [])
            port.attach.assert_called_once_with()
            port.suspend.assert_called_once_with()
            port.detach.assert_called_once_with(True)

            port.reset_mock()
            port.suspend.return_value = False
            port.libraries.side_effect = ValueError('bad libraries packet')
            with self.assertRaisesRegex(ValueError, 'bad libraries packet'):
                process_resources(pipe, hex(pid))
            port.detach.assert_called_once_with(False)

    def test_pobjects_yaml_cli_preserves_sdk_waiter_order_and_quoting(self):
        report = dict(threads=[], modules=[], libraries=[], memory_blocks=[], files=[],
                      stack_usage=dict(threads=[], fibers=[]),
                      application_objects=dict(sections=[], fibers=[], ult_runtimes=[]), unsupported=[],
                      objects=[dict(kind='message_pipe', id=3, name="pipe: 'test'", attributes=0, pid=5,
                                    capacity=8, free=4, send_wait_count=1,
                                    waiters=[dict(pid=5, tid=9), dict(pid=5, tid=7)])])
        with patch('process_snapshot.Pipe'), patch('process_snapshot.process_resources', return_value=report):
            with patch.object(sys, 'argv', ['process_snapshot', '/tmp/fixture.sock', '--pobjects-yaml', '0x5']):
                with redirect_stdout(StringIO()) as out:
                    main()
        self.assertIn("""
MessagePipes:
  - Attributes: 0x0
    Name: 'pipe: ''test'''
    Id: 0x3
    ProcessId: 0x5
    BufferByteSize: 8
    FreeBufferByteSize: 4
    ReceiveProcessThreads:
      - PID: 0x5
        TID: 0x7
    SendProcessThreads:
      - PID: 0x5
        TID: 0x9
Mutexes:
""", out.getvalue())

    def test_socket_selection_uses_native_pid_or_case_insensitive_name(self):
        processes = Mock(return_value=[dict(pid=0x10100, name='SocketFixture')])
        self.assertEqual(socket_pid(pid_or_name('0x010100'), processes), 0x10100)
        processes.assert_not_called()
        self.assertEqual(socket_pid(pid_or_name('socketfixture'), processes), 0x10100)
        with self.assertRaisesRegex(ValueError, 'Expected one process'):
            socket_pid(pid_or_name('missing'), processes)

    def test_empty_socket_list_allows_the_stock_record_stride(self):
        pid = 0x10100
        self.assertEqual(socket_info(SOCKET_LIST.pack(pid, 0, SOCKET_INFO.size), pid), [])
        with self.assertRaisesRegex(ValueError, 'Invalid DBGP socket list'):
            socket_info(SOCKET_LIST.pack(pid, 1, 0) + bytes(SOCKET_INFO.size), pid)

    def test_sdk_socket_report_formats_native_flags_state_and_virtual_ports(self):
        record = SOCKET_INFO.pack(b'fixture', 0x10100, 6, 10, 32, 29, 0,
                                  bytes.fromhex('0100007f'), bytes(4), 101, 0, 7, 0, 10, 0x20001)
        reply = SOCKET_LIST.pack(0x10100, 1, SOCKET_INFO.size) + record
        with patch('process_snapshot.Pipe'), patch('process_snapshot.DebugPort') as port:
            port.return_value.request.return_value = reply
            with patch.object(sys, 'argv', ['process_snapshot', '/tmp/test.sock', '--sockets', '0x10100',
                                             '--sdk-text']):
                with redirect_stdout(StringIO()) as output:
                    main()
        self.assertEqual(output.getvalue().splitlines()[0].split(),
                         ['ID:', '6', '(tcp2p,32)', '*.*...', 'R-Q:', '29', 'S-Q:', '0',
                          'STATE_CLOSING', 'fixture'])
        self.assertEqual(output.getvalue().splitlines()[1].split(), ['Local:', '127.0.0.1:101:v7', 'Remote:', '*:0'])

    def test_sdk_object_summary_distinguishes_shared_and_lightweight_counts(self):
        report = dict(objects=[
            dict(kind='semaphore', attributes=0x80000),
            dict(kind='semaphore', attributes=0x20),
            dict(kind='lightweight_mutex', attributes=0x80000),
            dict(kind='ult_mutex', attributes=0x80000),
        ], unsupported=['simple_event'])
        table = [line.split() for line in object_summary(report).splitlines() if line.strip()]
        self.assertEqual(table[0], ['Total', 'Shared', 'Exclusive'])
        self.assertIn(['Semaphores', '2', '1', '1'], table)
        self.assertIn(['LightWeightMutexes', '1', '-', '1'], table)
        self.assertNotIn(['SimpleEvents', '0', '0', '0'], table)
        self.assertEqual(table[-1], ['Totals:', '3', '1', '2'])

    def test_stop_notice_exposes_native_process_threads_and_clock(self):
        pid, tid, clock = 0x211bb, 0x40010003, 0x1200000023
        process = bytearray(STOCK_REPLY[16:])
        struct.pack_into('<II', process, 0x44, 0x20004, 7)
        thread = bytearray(struct.pack('<II32s33I', 172, tid, b'capture', *([0] * 33)))
        struct.pack_into('<I', thread, 0x9c, 0x81061220)
        body = process + struct.pack('<III', 0, tid, 1) + thread + struct.pack('<Q', clock)
        frame = struct.pack('<BBBBII', 1, 0x10, 0xc0, 0, 0, 0) + body
        event = packet_event('<<', DBGP, frame)
        self.assertEqual((event['kind'], event['pid'], event['tid'], event['ticks_us']),
                         ('dbgp_stop', pid, tid, clock))
        self.assertTrue(event['process']['is_process_info_complete'])
        self.assertEqual(event['process']['stop_reason'],
                         dict(reason=0x20004, data=7, sdk_code=0x20004, attributes=0, break_or_watch_id=7,
                              sdk_name='STOP_REASON_SOFTWARE_BRKPT', sdk_attribute_name='STOP_NOTIF_REASON_ATTR_READ'))
        row, = event['threads']
        self.assertEqual((row['thread_id'], row['name'], row['pc']), (tid, 'capture', 0x81061220))
        remote = Mock()
        target = Target(Mock(pid=pid), remote)
        self.assertIsNone(target.last_stop_payload)
        target.stopped_event(0xc0, body)
        self.assertEqual(target.monitor('stop-info'), b'OK')
        saved = b''.join(bytes.fromhex(call.args[0][1:].decode()) for call in remote.send.call_args_list)
        self.assertEqual(json.loads(saved), dict(pid=pid, stop=event, sdk_title='Software breakpoint',
                                                 gdb_signal=dict(number=5, name='SIGTRAP', generic=False)))
        # The PRX-load stop has a native reason but no distinct GDB signal or SDK exception title.
        remote.reset_mock()
        struct.pack_into('<II', process, 0x44, 0x20006, 0x40010008)
        prx_body = process + body[len(process):]
        self.assertTrue(target.stopped_event(0xc0, prx_body).startswith(b'T05'))
        self.assertEqual(target.monitor('stop-info'), b'OK')
        saved = b''.join(bytes.fromhex(call.args[0][1:].decode()) for call in remote.send.call_args_list)
        self.assertEqual(json.loads(saved), dict(pid=pid, stop=lifecycle_notice(0xc0, prx_body), sdk_title=None,
                                                 gdb_signal=dict(number=5, name='SIGTRAP', generic=True)))
        self.assertIsNone(lifecycle_notice(0xc0, body[:-8])['ticks_us'])
        self.assertIsNone(packet_event('<<', DBGP, frame[:-1]))

    def test_process_id_cli_selects_the_stock_snapshot_record_and_handles_absence(self):
        for pid, expected in ((0x211bb, 'SceShell'), (0xffffffff, None)):
            with self.subTest(pid=pid), patch('process_snapshot.Pipe') as pipe, redirect_stdout(StringIO()) as out:
                stream = pipe.return_value.__enter__.return_value
                stream.timeout = 1
                stream.receive.return_value = STOCK_REPLY
                with patch.object(sys, 'argv', ['process_snapshot', '/tmp/fixture.sock', '--process', hex(pid)]):
                    main()
                row = json.loads(out.getvalue())['process']
                self.assertEqual(row['name'] if row is not None else None, expected)
                stream.send.assert_called_once_with(bytes.fromhex('00 20 00 00'))

    def test_stock_request_and_reply(self):
        notice = struct.pack('<BBBBII', 1, 0x10, 0xd1, 0, 0, 0)
        pipe = Mock(timeout=1)
        pipe.receive.side_effect = [notice, STOCK_REPLY]
        events = []
        self.assertEqual(snapshot(pipe, events=events), [
            dict(pid=0x211bb, name='SceShell', path='vs0:vsh/shell/shell.self',
                 parent_pid=0xffffffff, attributes=7, state='running', cpu_affinity=8, entry=0x810611dd,
                 attribute_names=['loaded', 'debug_state', 'system'], parameter=0x7f,
                 fingerprint=0xe6a02f2b, is_process_info_complete=True,
                 stop_reason=dict(reason=0, data=0, sdk_code=0, attributes=0, sdk_name='STOP_REASON_NOTHING',
                                  sdk_attribute_name='STOP_NOTIF_REASON_ATTR_READ'),
                 unwind=dict(exidx_start=0x8151b65c, exidx_end=0x81548b5c,
                             extab_start=0x81548b5c, extab_end=0x8154b23c)),
        ])
        pipe.send.assert_called_once_with(bytes.fromhex('00 20 00 00'))
        self.assertEqual(events, [(0xd1, b'')])

    def test_manual_suspend_preserves_native_process_threads_and_unsuspended_count(self):
        pid, tid, pc = 0x211bb, 0x40010003, 0x81061220
        thread = bytearray(struct.pack('<II32s33I', 172, tid, b'capture', *([0] * 33)))
        struct.pack_into('<I', thread, 0x9c, pc)
        body = struct.pack('<II', 1, 1) + STOCK_REPLY[16:] + thread + bytes(4)
        pipe = Mock(timeout=1)
        pipe.receive.side_effect = [REPLY.pack(1, 0x20, 0x21, 0, 0, 0, 0) + body,
                                    REPLY.pack(1, 0x20, 0x21, 0, 0, 0, 0x20056)]
        port = DebugPort(pipe, pid)
        remote = Mock()
        target = Target(port, remote)

        def monitor_report():
            remote.reset_mock()
            self.assertEqual(target.monitor('suspend-info'), b'OK')
            return json.loads(b''.join(bytes.fromhex(call.args[0][1:].decode())
                                       for call in remote.send.call_args_list))

        self.assertEqual(monitor_report(), dict(pid=pid, suspend=None, result=None, already_suspended=None))
        self.assertTrue(port.suspend())
        report = port.last_suspend()
        self.assertEqual(report['process']['pid'], pid)
        self.assertEqual([(row['thread_id'], row['pc']) for row in report['threads']], [(tid, pc)])
        self.assertEqual(report['unsuspended_thread_count'], 1)
        self.assertEqual(report['unsuspended_thread_ids'], [])
        self.assertEqual(report['unsuspended_thread_id_slots'], [0])
        self.assertEqual(monitor_report(), dict(pid=pid, suspend=report, result=0, already_suspended=False))
        self.assertFalse(port.suspend())
        self.assertIsNone(port.last_suspend())
        self.assertEqual(monitor_report(), dict(pid=pid, suspend=None, result=0x20056, already_suspended=True))
        self.assertEqual(pipe.send.call_count, 2)

    def test_variable_records_with_optional_unwind_tail(self):
        second = bytearray(STOCK_REPLY[16:-16])
        struct.pack_into('<III', second, 0, len(second), 0x30505, 0x10001)
        first, other = parse_processes(struct.pack('<I', 2) + STOCK_REPLY[16:] + second)
        self.assertEqual((first['pid'], other['pid'], other['state']),
                         (0x211bb, 0x30505, 'debug_suspended'))
        self.assertNotIn('unwind', other)
        self.assertEqual(parse_processes(bytes(4)), [])

    def test_rejects_inconsistent_count_record_size_and_path(self):
        data = STOCK_REPLY[12:]
        for offset, value, expected in (
                (0, 2, 'count'),
                (4, 131, 'extent'),
                (4 + 0x54, 131, 'extent'),
                (4 + 0x58 + 24, 1, 'terminator')):
            wrong = bytearray(data)
            struct.pack_into('<I', wrong, offset, value)
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, expected):
                parse_processes(wrong)
        with self.assertRaisesRegex(ValueError, 'Trailing bytes'):
            parse_processes(data + bytes(4))

    def test_reports_native_error_before_parsing_body(self):
        pipe = Mock(timeout=1)
        pipe.receive.return_value = struct.pack('<BBBBII', 1, 0x20, 1, 0, 0, 0x20011)
        with self.assertRaisesRegex(ValueError, '0x20011 \(SDBGP_RESULT_ILLEGAL_PROCESS_ID: process not found\)'):
            snapshot(pipe)
