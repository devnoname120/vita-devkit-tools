from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
import socket
import struct
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from console_output import console_rows
from console_processes import ConsoleProcesses, is_game_process, process_label
from dbgp_objects import PROCESS_INFO
from deci4p_host import (DBGP_HDR, NODE_PC, NODE_VITA_SDIO, NODE_VITA_USB, PROTOCOL_DBGP, PROTOCOL_DCMP,
                         PROTOCOL_LOADP, PROTOCOL_TTYP, TTYP_PACKET, ApplicationJob, ConsoleLogs,
                         ConsoleProcessJob, CpConsole, Deci4pStream, TargetManager, console_log_mapping, serve_link)
from deci4p_wire import HEADER, encode_packet
from process_snapshot import PROCESS_LIST_REQUEST


SHELL = 0x211bb
GAME = 0x32f11
CHILD = 0x43210
UNKNOWN = 0x54321


def native_process(pid, path, parent=0xffffffff):
    name = b'kernel-name-is-not-the-label'
    path = path.encode() + b'\0'
    padded = path + bytes(-len(path) % 4)
    return PROCESS_INFO.pack(PROCESS_INFO.size + len(padded), pid, 7, name,
                             0, 8, 0, 0, parent, 20, 0, 0, 0, len(path)) + padded


def process_reply(*records):
    return DBGP_HDR.pack(1, 0x20, 1, 0, 0, 0) + struct.pack('<I', len(records)) + b''.join(records)


class ConsoleProcessesTests(unittest.TestCase):
    def test_runner_feed_preserves_console_loading_and_debug_order(self):
        stream = Deci4pStream(None, None)
        runner, console = bytearray(), bytearray()
        stream.subscribers = {object(): ('run', runner), object(): ('console', console)}
        record = TTYP_PACKET.pack(0x1000, 0, 0, GAME, 0, 0, 123, 1) + b'k'
        replace = struct.pack('<BBHIQI', 0, 0x84, 0, GAME, 124, CHILD)
        stream.record('<<', NODE_VITA_SDIO, NODE_PC, PROTOCOL_TTYP, record)
        stream.record('<<', NODE_VITA_USB, NODE_PC, PROTOCOL_LOADP, replace)
        dbg_exit = DBGP_HDR.pack(1, 0x10, 0xc8, 0, 0, 0) + struct.pack('<IiQ', GAME, 0, 130)
        stream.record('<<', NODE_VITA_USB, NODE_PC, PROTOCOL_DBGP, dbg_exit)
        stream.record('<<', NODE_VITA_SDIO, NODE_PC, PROTOCOL_TTYP, record)
        error = struct.pack('<BBHII', 2, 7, 0, 0x123, 0)
        stream.record('<<', NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP, error)
        self.assertEqual([json.loads(line)['kind'] for line in runner.splitlines()],
                         ['console_output', 'process_load_exec', 'dbgp_process_exited', 'console_output',
                          'target_system_error'])
        self.assertEqual([json.loads(line)['kind'] for line in console.splitlines()],
                         ['console_output', 'console_output'])

    def test_sdk_classification_uses_path_and_parent_instead_of_name_heuristics(self):
        for path, parent, inherited, expected in (
                ('/app0/eboot.bin', 0, False, True), ('ux0:app/TEST00001/eboot.bin', 0, False, True),
                ('app0:/eboot.bin', 0, False, False),
                ('ux0:app/TEST00001/EBOOT.BIN', 0, False, False), ('host0:/fixture.self', 0, False, True),
                ('/host/tools/debug.self', 0, False, True), ('ux0:/debug/self', 2, True, True),
                ('/app0/eboot.bin', 1, True, False), ('/system/app/eboot.bin', 2, True, False),
                ('host0:/common/lib/library.self', 2, True, False), ('/eboot.bin', 0, False, False)):
            with self.subTest(path=path, parent=parent):
                self.assertEqual(is_game_process(path, parent, inherited), expected)
        self.assertEqual(process_label('host0:/path/fixture.self'), 'fixture.self')
        self.assertEqual(process_label('/top.self'), '')

    def test_known_and_game_filters_preserve_fixed_output_and_expose_pid_fallback(self):
        for selection, expected in (('all', {SHELL, GAME, CHILD, UNKNOWN}),
                                    ('known', {SHELL, GAME, CHILD}), ('games', {GAME, CHILD})):
            with self.subTest(selection=selection), TemporaryDirectory() as directory:
                out = Path(directory)
                events = StringIO()
                stream = Deci4pStream(None, None, events)
                stream.console_processes = ConsoleProcesses(selection)
                stream.console_logs = ConsoleLogs(out, 0, 3, [console_log_mapping('all-out=stdout')], True)
                manager = TargetManager(stream, SimpleNamespace(host0=out), NODE_VITA_USB)
                try:
                    reply = process_reply(native_process(SHELL, 'vs0:vsh/shell/shell.self'),
                                          native_process(GAME, 'host0:/game.self'),
                                          native_process(CHILD, 'ux0:/debug/task.self', GAME))
                    manager.receive(NODE_VITA_USB, NODE_PC, PROTOCOL_DBGP, 0, reply)
                    for pid in (SHELL, GAME, CHILD, UNKNOWN):
                        data = f'{pid:#x}\n'.encode()
                        body = TTYP_PACKET.pack(0x1000, 0, 0, pid, 0, 0, 123, len(data)) + data
                        stream.record('<<', NODE_VITA_USB, NODE_PC, PROTOCOL_TTYP, body)
                finally:
                    stream.console_logs.close()
                    manager.close()
                self.assertEqual({int(path.stem.split('-')[1], 16) for path in out.glob('pid-*.log')}, expected)
                self.assertEqual((out / 'all-out.log').read_text(),
                                 ''.join(f'{pid:#x}\n' for pid in (SHELL, GAME, CHILD, UNKNOWN)))
                events.seek(0)
                child, = console_rows(events, 'all', name='task.self')
                self.assertTrue(child['process_game'])
                events.seek(0)
                shell, = console_rows(events, 'all', pid=SHELL)
                self.assertEqual(shell['process_name'], 'shell.self')
                self.assertFalse(shell['process_game'])
                events.seek(0)
                unknown, = console_rows(events, 'all', pid=UNKNOWN)
                self.assertFalse(unknown['process_known'])
                self.assertEqual(unknown['process_name'], f'0x{UNKNOWN:08x}')

    def test_refresh_respects_dbgp_owner_and_managed_queue(self):
        with TemporaryDirectory() as directory:
            wire = Mock()
            stream = Deci4pStream(wire, None, StringIO())
            stream.console_processes = ConsoleProcesses('games')
            manager = TargetManager(stream, SimpleNamespace(host0=Path(directory)), NODE_VITA_USB)
            self.addCleanup(manager.close)
            manager.announced[PROTOCOL_DBGP] = 3
            raw = Mock()
            manager.pipe(PROTOCOL_DBGP, raw)
            self.assertIsNone(manager.console_refresh_due())
            notice = DBGP_HDR.pack(1, 0x10, 0xc6, 0, 0, 0) + struct.pack('<IIQ', SHELL, GAME, 8)
            manager.receive(NODE_VITA_USB, NODE_PC, PROTOCOL_DBGP, 0, notice)
            self.assertEqual(raw.sendall.call_args.args[0][4:], notice)
            manager.dbgp_pipe.detach()
            manager.title_operations.pending.append(None)
            self.assertIsNone(manager.console_refresh_due())
            manager.title_operations.pending.clear()
            manager.dbgp.job = ApplicationJob(GAME, 'app-suspend')
            self.assertIsNone(manager.console_refresh_due())
            manager.dbgp.job = None
            wire.sendall.assert_not_called()
            manager.run_timers()
            self.assertIsInstance(manager.dbgp.job, ConsoleProcessJob)
            self.assertEqual(wire.sendall.call_args.args[0][HEADER.size:], PROCESS_LIST_REQUEST)
            manager.receive(NODE_VITA_USB, NODE_PC, PROTOCOL_DBGP, 0, notice)
            self.assertIsInstance(manager.dbgp.job, ConsoleProcessJob)
            reply = process_reply(native_process(GAME, 'host0:/game.self'))
            manager.receive(NODE_VITA_USB, NODE_PC, PROTOCOL_DBGP, 0, reply)
            self.assertIsNone(manager.dbgp.job)
            self.assertTrue(stream.console_processes.rows[GAME].game)

    def test_missing_console_snapshot_releases_dbgp_and_does_not_forward_late_reply_to_debugger(self):
        with TemporaryDirectory() as directory:
            stream = Deci4pStream(Mock(), None)
            stream.console_processes = ConsoleProcesses('all')
            manager = TargetManager(stream, SimpleNamespace(host0=Path(directory)), NODE_VITA_USB)
            self.addCleanup(manager.close)
            manager.announced[PROTOCOL_DBGP] = 3
            with patch('deci4p_host.time.monotonic', return_value=1):
                manager.run_timers()
            with patch('deci4p_host.time.monotonic', return_value=4):
                manager.run_timers()
            self.assertTrue(manager.dbgp_idle())
            raw = Mock()
            pipe = manager.pipe(PROTOCOL_DBGP, raw)
            reply = process_reply(native_process(GAME, 'host0:/game.self'))
            manager.receive(NODE_VITA_USB, NODE_PC, PROTOCOL_DBGP, 0, reply)
            raw.sendall.assert_not_called()
            pipe.forward(PROCESS_LIST_REQUEST)
            manager.receive(NODE_VITA_USB, NODE_PC, PROTOCOL_DBGP, 0, reply)
            self.assertEqual(raw.sendall.call_args.args[0][4:], reply)
            stream.console_processes.observe(CHILD)
            self.assertIsNone(manager.console_refresh_due())

    def test_process_exit_removes_identity_before_pid_reuse(self):
        with TemporaryDirectory() as directory:
            stream = Deci4pStream(Mock(), None)
            stream.console_processes = ConsoleProcesses('known')
            manager = TargetManager(stream, SimpleNamespace(host0=Path(directory)), NODE_VITA_USB)
            self.addCleanup(manager.close)
            reply = process_reply(native_process(GAME, 'host0:/old.self'))
            manager.receive(NODE_VITA_USB, NODE_PC, PROTOCOL_DBGP, 0, reply)
            exit_notice = struct.pack('<BBHIIQ', 0, 0x81, 0, GAME, 0, 10)
            manager.receive(NODE_VITA_USB, NODE_PC, PROTOCOL_LOADP, 0, exit_notice)
            event = dict(pid=GAME)
            stream.console_processes.annotate(event)
            self.assertEqual(event['process_name'], f'0x{GAME:08x}')
            self.assertFalse(stream.console_processes.includes(event))

    def test_load_metadata_survives_an_older_snapshot_until_native_path_arrives(self):
        catalog = ConsoleProcesses('known')
        loading = dict(pid=GAME, path='host0:/folder/load.self', parent_pid=0xffffffff)
        catalog.loaded(loading)
        catalog.snapshot([])
        self.assertEqual(catalog.rows[GAME].name, 'load.self')
        catalog.snapshot([dict(loading, path='host0:folder/native.self')])
        catalog.loaded(loading)
        self.assertEqual(catalog.rows[GAME].name, 'native.self')
        catalog.snapshot([])
        self.assertNotIn(GAME, catalog.rows)

    def test_cp_console_uses_the_usb_process_catalog_and_filters_duplicate_output(self):
        with TemporaryDirectory() as directory:
            usb_host, usb_target = socket.socketpair()
            cp_host, cp_target = socket.socketpair()
            with usb_host, usb_target, cp_host, cp_target:
                usb_target.settimeout(2)
                cp_target.settimeout(2)
                events = StringIO()
                stream = Deci4pStream(usb_host, None, events)
                stream.console_processes = ConsoleProcesses('games')
                manager = TargetManager(stream, SimpleNamespace(host0=Path(directory)), NODE_VITA_USB)
                console = CpConsole(cp_host, stream)
                manager.cp_console = console
                console.connect()
                server = Thread(target=serve_link, args=(usb_host, None, stream, manager, cp_host),
                                kwargs={'cp_console': console}, daemon=True)
                server.start()

                def announce(protocol, node):
                    return struct.pack('<BBHIIIH2xB3x', 2, 1, 0, protocol, 1, 65536, node, 1)

                with cp_target.makefile('rb') as cp_rx, usb_target.makefile('rb') as usb_rx:
                    def read(rx):
                        size, _, _, protocol, _ = HEADER.unpack(rx.read(HEADER.size))
                        return protocol, rx.read((size & 0xffffff) - HEADER.size)

                    self.assertEqual(read(cp_rx), (PROTOCOL_DCMP, b'\0\1\0\0'))
                    self.assertEqual(read(cp_rx), (PROTOCOL_DCMP, b'\0\0\0\0'))
                    for protocol in (PROTOCOL_DBGP, PROTOCOL_TTYP, PROTOCOL_TTYP):
                        cp_target.sendall(encode_packet(NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP,
                                                        announce(protocol, NODE_VITA_SDIO)))
                    self.assertEqual(read(cp_rx), (PROTOCOL_DCMP, struct.pack('<BBHI', 0, 4, 0, PROTOCOL_TTYP)))
                    usb_target.sendall(encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP,
                                                     announce(PROTOCOL_DBGP, NODE_VITA_USB)))
                    for _ in range(3):
                        if read(usb_rx) == (PROTOCOL_DBGP, PROCESS_LIST_REQUEST):
                            break
                    else:
                        self.fail('USB metadata query missing')
                    reply = process_reply(native_process(GAME, 'host0:/fixture/game.self'))
                    usb_target.sendall(encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DBGP, reply))
                    # A second USB request is a synchronization point after the catalog update.
                    usb_target.sendall(encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP,
                                                     announce(PROTOCOL_LOADP, NODE_VITA_USB)))
                    self.assertEqual(read(usb_rx), (PROTOCOL_DCMP, struct.pack('<BBHI', 0, 4, 0, PROTOCOL_LOADP)))
                    data = b'one physical console packet\n'
                    record = TTYP_PACKET.pack(0x1000, 0, 0, GAME, 0, 0, 123, len(data)) + data
                    frame = encode_packet(NODE_VITA_SDIO, NODE_PC, PROTOCOL_TTYP, record)
                    usb_target.sendall(frame)
                    cp_target.sendall(frame)
                    usb_target.sendall(encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP,
                                                     announce(PROTOCOL_LOADP, NODE_VITA_USB)))
                    self.assertEqual(read(usb_rx), (PROTOCOL_DCMP, struct.pack('<BBHI', 0, 4, 0, PROTOCOL_LOADP)))
                    cp_target.sendall(encode_packet(NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP,
                                                    announce(PROTOCOL_TTYP + 1, NODE_VITA_SDIO)))
                    self.assertEqual(read(cp_rx), (PROTOCOL_DCMP, struct.pack('<BBHI', 0, 4, 0, PROTOCOL_TTYP + 1)))
                    # Acknowledged writes are routed through CP rather than USB.
                    manager.send_console_input(record)
                    self.assertEqual(read(cp_rx), (PROTOCOL_TTYP, record))
                    cp_target.shutdown(socket.SHUT_WR)
                    usb_target.shutdown(socket.SHUT_WR)
                    server.join(timeout=2)
                    self.assertFalse(server.is_alive())
                manager.close()
                events.seek(0)
                event, = console_rows(events, 'all')
                self.assertEqual(event['process_name'], 'game.self')
                self.assertTrue(event['process_game'])
