from collections import deque
from pathlib import Path
import socket
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from dbgp import PROCESS_NOT_FOUND, DbgpError
from gdb_bridge import Target, serve_multiple
from gdb_multi import MultiTarget


class MultiTargetTests(unittest.TestCase):
    pid = 0x10006
    peer = 0x10007
    tid = 0x40010003

    def setup_targets(self):
        events = deque()
        remote = Mock()
        pipe = self.pipe()
        targets = {}
        for pid, marker in ((self.pid, b'A'), (self.peer, b'B')):
            port = Mock(pid=pid, pipe=pipe, events=events)
            port.read_event.side_effect = lambda _: events.popleft()
            port.read.return_value = marker
            port.threads.return_value = {self.tid: 'Main'}
            port.application_objects.return_value = {'fibers': []}
            targets[pid] = Target(port, remote)
        self.a, self.b = targets.values()
        self.events = events
        return MultiTarget(targets, remote, 0x2000)

    def pipe(self):
        reader, writer = socket.socketpair()
        self.addCleanup(reader.close)
        self.addCleanup(writer.close)
        return SimpleNamespace(sock=reader, timeout=1)

    def breakpoint(self, pid):
        payload = bytearray(100)
        struct.pack_into('<II', payload, 0, 88, pid)
        struct.pack_into('<II', payload, 0x44, 0x20004, 3)
        struct.pack_into('<III', payload, 88, 0, self.tid, 0)
        return 0xc0, bytes(payload)

    @staticmethod
    def exit(pid):
        return 0xc8, struct.pack('<IiQ', pid, 37, 9000)

    def test_multiprocess_ids_route_equal_native_thread_ids_to_different_processes(self):
        session = self.setup_targets()
        self.assertIn(b';multiprocess+', session.command(b'qSupported:multiprocess+;swbreak+'))
        self.assertEqual(session.command(b'?'), b'T05thread:p10006.40010003;')
        self.assertEqual(session.command(b'qfThreadInfo'), b'mp10006.40010003,p10007.40010003')
        self.assertEqual(session.command(b'qsThreadInfo'), b'l')
        self.assertEqual(session.command(b'm81000000,1'), b'41')
        self.assertEqual(session.command(b'Hgp10007.40010003'), b'OK')
        self.assertEqual(session.command(b'qC'), b'QCp10007.40010003')
        self.assertEqual(session.command(b'm81000000,1'), b'42')
        self.assertEqual(session.command(b'D;10007'), b'OK')
        self.b.port.detach.assert_called_once_with(True)
        self.a.port.detach.assert_not_called()
        self.assertEqual(session.command(b'qC'), b'QCp10006.40010003')
        self.assertEqual(session.command(b'qAttached:10007'), b'E01')

    def test_continue_both_processes_stops_peer_before_reporting_the_native_breakpoint(self):
        session = self.setup_targets()
        self.b.port.resume.side_effect = lambda: self.events.append(self.breakpoint(self.peer))
        self.assertEqual(session.command(b'vCont;c'), b'T05thread:p10007.40010003;swbreak:;')
        self.a.port.resume.assert_called_once_with()
        self.b.port.resume.assert_called_once_with()
        self.a.port.suspend.assert_called_once_with()
        self.b.port.suspend.assert_not_called()

    def test_continue_rolls_back_a_peer_when_starting_another_process_fails(self):
        session = self.setup_targets()
        self.b.port.resume.side_effect = DbgpError(self.peer, 0x20, 0x22, 0x20050)
        with self.assertRaises(DbgpError):
            session.command(b'vCont;c')
        self.a.port.resume.assert_called_once_with()
        self.a.port.suspend.assert_called_once_with()

    def test_failed_attachment_releases_processes_already_attached_by_this_session(self):
        pipe = self.pipe()
        first, second = Mock(pid=self.pid, pipe=pipe), Mock(pid=self.peer, pipe=pipe)
        first.suspend.return_value = True
        second.attach.side_effect = DbgpError(self.peer, 0x20, 0x10, 0x20052)

        def request_attach(_, session):
            session.command(b'vAttach;10007')

        with (patch('gdb_bridge.DebugPort', side_effect=(first, second)),
              patch('gdb_bridge.serve_commands', side_effect=request_attach)):
            with self.assertRaises(DbgpError):
                serve_multiple(None, pipe, (self.pid, self.peer))
        first.detach.assert_called_once_with(True)
        second.detach.assert_not_called()

    def test_exit_during_peer_suspend_is_queued_behind_the_valid_stop(self):
        session = self.setup_targets()
        self.b.port.resume.side_effect = lambda: self.events.append(self.breakpoint(self.peer))

        def exit_during_suspend():
            self.events.append(self.exit(self.pid))
            raise DbgpError(self.pid, 0x20, 0x20, PROCESS_NOT_FOUND)

        self.a.port.suspend.side_effect = exit_during_suspend
        self.assertEqual(session.command(b'vCont;c'), b'T05thread:p10007.40010003;swbreak:;')
        self.assertEqual(session.command(b'qfThreadInfo'), b'mp10007.40010003')
        self.assertEqual(session.command(b'Hgp10006.40010003'), b'E01')
        self.assertEqual(session.command(b'c'), b'W25;process:10006')
        self.b.port.resume.assert_called_once_with()

    def test_exit_during_resume_reports_native_result_after_stopping_running_peer(self):
        session = self.setup_targets()
        session.command(b'Hcp10007.40010003')

        def exit_during_resume():
            self.events.append(self.exit(self.peer))
            raise DbgpError(self.peer, 0x20, 0x22, PROCESS_NOT_FOUND)

        self.b.port.resume.side_effect = exit_during_resume
        self.assertEqual(session.command(b'vCont;c'), b'W25;process:10007')
        self.a.port.suspend.assert_called_once_with()
        self.assertIsNone(session.continue_selection)
        self.assertEqual(session.command(b'qC'), b'QCp10006.40010003')
        self.assertEqual(session.command(b'D;10006'), b'OK')
        self.a.port.detach.assert_called_once_with(True)

    def test_multiprocess_exit_retains_full_native_word_and_pid(self):
        session = self.setup_targets()
        session.command(b'qSupported:multiprocess+')
        self.events.append((0xc8, struct.pack('<IiQ', self.peer, -257, 9000)))
        self.assertEqual(session.command(b'?'), b'Wfffffeff;process:10007')
        self.assertEqual(session.command(b'qfThreadInfo'), b'mp10006.40010003')

    def test_peer_breakpoint_during_a_step_keeps_its_breakpoint_reason(self):
        session = self.setup_targets()
        self.a.port.registers.return_value = struct.pack('<17I', *([0] * 15), 0x81004000, 0x20)
        self.a.port.breakpoint.return_value = 6
        self.a.port.resume.side_effect = lambda: self.events.append(self.breakpoint(self.peer))
        with patch('gdb_bridge.next_instruction', return_value=(0x81004002, True)):
            reply = session.command(b'vCont;s:p10006.40010003')
        self.assertEqual(reply, b'T05thread:p10007.40010003;swbreak:;')
        self.assertEqual(self.a.last_stop, b'S05')
        self.a.port.suspend.assert_called_once_with()
        self.a.port.clear_point.assert_called_once_with(6, False)

    def test_step_omits_breakpoint_reason_only_for_its_own_temporary_point(self):
        for triggered, expected in ((3, b''), (4, b'swbreak:;')):
            with self.subTest(triggered=triggered):
                session = self.setup_targets()
                self.a.port.registers.return_value = struct.pack('<17I', *([0] * 15), 0x81004000, 0x20)
                self.a.port.breakpoint.return_value = 3
                opcode, payload = self.breakpoint(self.pid)
                payload = bytearray(payload)
                struct.pack_into('<I', payload, 0x48, triggered)
                self.a.port.resume.side_effect = lambda: self.events.append((opcode, bytes(payload)))
                with patch('gdb_bridge.next_instruction', return_value=(0x81004002, True)):
                    reply = session.command(b'vCont;s:p10006.40010003')
                self.assertEqual(reply, b'T05thread:p10006.40010003;' + expected)
                self.a.port.clear_point.assert_called_once_with(3, False)

    def test_thread_pagination_discards_exited_processes_and_retains_exit_notices(self):
        session = self.setup_targets()
        session.packet_size = 20
        self.assertEqual(session.command(b'qfThreadInfo'), b'mp10006.40010003')
        self.events.append(self.exit(self.peer))
        self.assertEqual(session.command(b'qsThreadInfo'), b'l')
        self.assertEqual(session.command(b'?'), b'W25;process:10007')
        self.b.port.detach.assert_not_called()
        self.assertEqual(session.command(b'qAttached:10007'), b'E01')

    def test_extended_session_can_attach_a_configured_process_after_the_last_exit(self):
        session = self.setup_targets()
        session.targets.pop(self.peer)
        session.attach = lambda pid: session.targets.__setitem__(pid, self.b)
        self.assertEqual(session.command(b'!'), b'OK')
        self.events.append(self.exit(self.pid))
        self.assertEqual(session.command(b'?'), b'W25;process:10006')
        self.assertFalse(session.finished)
        self.assertEqual(session.command(b'qfThreadInfo'), b'l')
        self.assertEqual(session.command(b'vAttach;10007'), b'T05thread:p10007.40010003;')
        self.assertEqual(session.command(b'D;10007'), b'OK')
        self.assertTrue(session.finished)

    def test_explicit_detach_tolerates_peer_exit_between_request_and_reply(self):
        session = self.setup_targets()
        self.b.port.detach.side_effect = DbgpError(self.peer, 0x20, 0x12, PROCESS_NOT_FOUND)
        self.assertEqual(session.command(b'D;10007'), b'OK')
        self.assertTrue(self.b.finished)
        self.a.port.detach.assert_not_called()
        self.assertEqual(session.command(b'qC'), b'QCp10006.40010003')

    def test_detaching_one_process_preserves_the_other_process_stop_reason(self):
        session = self.setup_targets()
        self.events.append(self.breakpoint(self.pid))
        stop = b'T05thread:p10006.40010003;swbreak:;'
        self.assertEqual(session.command(b'?'), stop)
        self.assertEqual(session.command(b'D;10007'), b'OK')
        self.assertEqual(session.command(b'?'), stop)

    def test_failed_peer_suspend_ends_the_session_instead_of_reporting_all_stop(self):
        session = self.setup_targets()
        self.b.port.resume.side_effect = lambda: self.events.append(self.breakpoint(self.peer))
        self.a.port.suspend.side_effect = DbgpError(self.pid, 0x20, 0x20, 0x20051)
        with self.assertRaisesRegex(ConnectionError, 'Could not restore all-stop state'):
            session.command(b'vCont;c')

    def test_interrupt_reports_exit_received_while_suspending_processes(self):
        session = self.setup_targets()
        session.remote.byte.return_value = 3

        def interrupted_exit():
            self.events.append(self.exit(self.pid))
            raise DbgpError(self.pid, 0x20, 0x20, PROCESS_NOT_FOUND)

        self.a.port.suspend.side_effect = interrupted_exit

        def readiness(readers, _, __, timeout=None):
            return ([session.remote.connection] if timeout is None else []), [], []

        with patch('gdb_multi.select', side_effect=readiness):
            self.assertEqual(session.command(b'vCont;c'), b'W25;process:10006')
        self.b.port.suspend.assert_called_once_with()
