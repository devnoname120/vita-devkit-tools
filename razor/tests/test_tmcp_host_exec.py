from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from queue import Empty, Queue
import socket
import struct
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from deci4p_client import connect as local_control
from deci4p_host import (NODE_PC, NODE_VITA_SDIO, NODE_VITA_USB, PROTOCOL_DCMP, Deci4pStream,
                         TargetManager, serve_link)
from deci4p_wire import HEADER, encode_packet
from host_compat import local_socket, runtime_temp_dir
from tm_network import NetworkLink, read_packet
from tm_relay import RelayServer, serve_cp_control
from tm_reports import main as reports_main
from tm_targets import TargetRegistry
from tmcp_host_exec import (
    PROTOCOL_TMCP,
    TMCP_CREATE_RES,
    TMCP_CWD_EXE_DIR,
    TMCP_CWD_EXPLICIT,
    TMCP_CWD_HOST0,
    TMCP_ERR_DISABLED,
    TMCP_ERR_INVALID,
    TMCP_ERR_OK,
    TMCP_ERR_SPAWN_FAILED,
    TMCP_ERR_UNSUPPORTED,
    TMCP_EXIT_NOTIFY,
    TMCP_FLAG_DETACHED,
    TMCP_HOST_PROCESS_CREATE,
    TMCP_HOST_PROCESS_CREATE_RES,
    TMCP_HOST_PROCESS_EXIT,
    TMCP_UNSUPPORTED_RES,
    TmcpServer,
    decode_exit_notify,
    decode_host_process_create,
    encode_exit_notify,
    encode_host_process_create,
    encode_tmcp_string,
)


PROBE_EXT = '.cmd' if os.name == 'nt' else '.py'


def write_probe_script(path: Path) -> Path:
    """Create an executable script that records cwd, argv, sid/pid and exits with a chosen code."""
    path.parent.mkdir(parents=True, exist_ok=True)
    script = path.with_suffix('.py') if os.name == 'nt' and path.suffix.lower() == '.cmd' else path
    script.write_text(
        f'#!{sys.executable}\n'
        'import json, os, sys\n'
        'out = sys.argv[1]\n'
        'code = int(sys.argv[2]) if len(sys.argv) > 2 else 0\n'
        'payload = {\n'
        '    "cwd": os.path.realpath(os.getcwd()),\n'
        '    "argv": sys.argv[1:],\n'
        '    "pid": os.getpid(),\n'
        '    "sid": os.getsid(0) if hasattr(os, "getsid") else None,\n'
        '}\n'
        'with open(out, "w", encoding="utf-8") as fh:\n'
        '    json.dump(payload, fh)\n'
        'sys.exit(code)\n',
        encoding='utf-8',
    )
    if script != path:
        path.write_text(f'@"{sys.executable}" "%~dpn0.py" %*\r\n', encoding='utf-8')
    else:
        path.chmod(0o755)
    return path


def dcmp_protocol_status(protocol: int, node: int, status: int, version: int = 0x1000000, limit: int = 0x20000) -> bytes:
    return struct.pack('<BBHIIIH2xB3x', 2, 1, 0, protocol, version, limit, node, status)


def dcmp_no_protocol(original_packet: bytes) -> bytes:
    return bytes((3, 2, 0, 0)) + original_packet


class TmcpHostExecTests(unittest.TestCase):
    def test_wire_codec_round_trip_and_unsupported_opcode(self):
        wire = encode_host_process_create(0x1234, TMCP_FLAG_DETACHED | TMCP_CWD_EXPLICIT,
                                          'bin/tool.py', '--flag "a b"', 'work')
        self.assertEqual(decode_host_process_create(wire),
                         (0x1234, TMCP_FLAG_DETACHED | TMCP_CWD_EXPLICIT, 'bin/tool.py', '--flag "a b"', 'work'))

        sent = []
        with tempfile.TemporaryDirectory() as folder:
            server = TmcpServer(Path(folder), sent.append)
            server.receive(struct.pack('<BBH', 0x22, 0, 0x5678))
            server.receive(b'\x10\x00')  # short packet ignored cleanly
        self.assertEqual(len(sent), 1)
        self.assertEqual(len(sent[0]), TMCP_UNSUPPORTED_RES.size)
        self.assertEqual(TMCP_UNSUPPORTED_RES.unpack(sent[0]), (0x23, 0, 0x5678, TMCP_ERR_UNSUPPORTED))

    def test_malformed_requests_return_invalid_error_7(self):
        cases = {
            'truncated_flags': struct.pack('<BBH', TMCP_HOST_PROCESS_CREATE, 0, 1) + b'\x00\x00',
            'zero_length_exe': struct.pack('<BBHII', TMCP_HOST_PROCESS_CREATE, 0, 2, 0, 0),
            'missing_nul': (struct.pack('<BBHI', TMCP_HOST_PROCESS_CREATE, 0, 3, 0)
                            + struct.pack('<I', 3) + b'abc\x00'
                            + encode_tmcp_string('') + encode_tmcp_string('')),
            'truncated_string': (struct.pack('<BBHI', TMCP_HOST_PROCESS_CREATE, 0, 4, 0)
                                 + struct.pack('<I', 8) + b'hi\x00'),
            'invalid_utf8': (struct.pack('<BBHI', TMCP_HOST_PROCESS_CREATE, 0, 5, 0)
                             + struct.pack('<I', 3) + b'\xff\xfe\x00\x00'
                             + encode_tmcp_string('') + encode_tmcp_string('')),
            'invalid_cwd_mode_6': encode_host_process_create(6, 0x6, 'tool.py', '', ''),
            'empty_exe': encode_host_process_create(7, 0, '', '', ''),
            'empty_explicit_cwd': encode_host_process_create(8, TMCP_CWD_EXPLICIT, 'tool.py', '', ''),
            'unmatched_quote_args': encode_host_process_create(9, 0, 'tool.py', '"unterminated', ''),
        }
        with tempfile.TemporaryDirectory() as folder:
            sent = []
            server = TmcpServer(Path(folder), sent.append, enabled=True)
            for idx, (label, payload) in enumerate(cases.items(), 1):
                with self.subTest(case=label):
                    sent.clear()
                    server.receive(payload)
                    self.assertEqual(len(sent), 1)
                    self.assertEqual(TMCP_CREATE_RES.unpack(sent[0]),
                                     (TMCP_HOST_PROCESS_CREATE_RES, 0, idx, TMCP_ERR_INVALID, 0, 0))

    def test_path_traversal_is_rejected_and_shell_metacharacters_are_not_executed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve() / 'host0'
            root.mkdir()
            outside = Path(folder).resolve() / 'outside.py'
            write_probe_script(outside)
            escape_link = root / 'escape_link'
            escape_link.symlink_to(Path(folder).resolve())

            tool = write_probe_script(root / 'bin' / f'probe{PROBE_EXT}')
            marker = root / 'shell_pwned'
            out_file = root / 'result.json'
            sent = []
            server = TmcpServer(root, sent.append, enabled=True)

            traversal_cases = (
                (1, 0, '../outside.py', '', ''),
                (2, 0, 'bin/../../outside.py', '', ''),
                (3, 0, r'bin\..\..\outside.py', '', ''),
                (4, 0, 'host0:/../outside.py', '', ''),
                (5, 0, 'escape_link/outside.py', '', ''),
                (6, 0, '/../etc/passwd', '', ''),
                (7, 0, f'{root}/../outside.py', '', ''),
                (8, TMCP_CWD_EXPLICIT, f'bin/probe{PROBE_EXT}', '', '../'),
                (9, TMCP_CWD_EXPLICIT, f'bin/probe{PROBE_EXT}', '', 'escape_link'),
            )
            for tag, flags, exe, args, cwd in traversal_cases:
                with self.subTest(tag=tag, exe=exe, cwd=cwd):
                    sent.clear()
                    server.receive(encode_host_process_create(tag, flags, exe, args, cwd))
                    self.assertEqual(len(sent), 1)
                    self.assertEqual(TMCP_CREATE_RES.unpack(sent[0]),
                                     (TMCP_HOST_PROCESS_CREATE_RES, 0, tag, TMCP_ERR_INVALID, 0, 0))

            # Verify arguments are never executed through a shell.
            sent.clear()
            shell_arg = f'$(touch {marker});touch {marker}'
            server.receive(encode_host_process_create(
                10, 0, f'bin/probe{PROBE_EXT}', f'"{out_file}" 0 "{shell_arg}"', ''))
            self.assertEqual(len(sent), 1)
            op, resv, tag, result, host_err, pid = TMCP_CREATE_RES.unpack(sent[0])
            self.assertEqual((op, resv, tag, result, host_err), (TMCP_HOST_PROCESS_CREATE_RES, 0, 10, TMCP_ERR_OK, 0))
            self.assertGreater(pid, 0)

            deadline = time.monotonic() + 5
            while len(sent) < 2 and time.monotonic() < deadline:
                server.poll()
                time.sleep(0.02)
            self.assertEqual(len(sent), 2)
            self.assertEqual(decode_exit_notify(sent[1]), (10, pid, 0, 0))
            self.assertFalse(marker.exists())
            data = json.loads(out_file.read_text(encoding='utf-8'))
            self.assertEqual(data['argv'], [str(out_file), '0', shell_arg])
            self.assertEqual(Path(data['cwd']), root)
            self.assertEqual(tool.parent, root / 'bin')

    def test_disabled_gate_default_refuses_without_spawning_and_spawn_failure_returns_2e002(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            probe = write_probe_script(root / 'probe.py')
            marker = root / 'spawned.json'
            sent = []
            server = TmcpServer(root, sent.append)
            self.assertFalse(server.is_enabled())

            # Disabled gate MUST return 0x2E001 and spawn nothing.
            server.receive(encode_host_process_create(0x41, 0, 'probe.py', f'"{marker}" 0', ''))
            self.assertEqual(len(sent), 1)
            self.assertEqual(TMCP_CREATE_RES.unpack(sent[0]),
                             (TMCP_HOST_PROCESS_CREATE_RES, 0, 0x41, TMCP_ERR_DISABLED, 0, 0))
            self.assertFalse(server.has_active_processes())
            self.assertFalse(marker.exists())
            self.assertTrue(probe.is_file())

            # Enable and verify missing executable returns 0x2E002 with nonzero errno.
            server.set_enabled(True)
            sent.clear()
            server.receive(encode_host_process_create(0x42, 0, 'missing_binary', '', ''))
            self.assertEqual(len(sent), 1)
            op, resv, tag, result, host_err, pid = TMCP_CREATE_RES.unpack(sent[0])
            self.assertEqual((op, resv, tag, result, pid),
                             (TMCP_HOST_PROCESS_CREATE_RES, 0, 0x42, TMCP_ERR_SPAWN_FAILED, 0))
            self.assertNotEqual(host_err, 0)

    def test_all_three_cwd_modes_detached_flag_and_exit_code(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            exe_dir = root / 'tools' / 'sub'
            explicit_dir = root / 'custom_cwd'
            explicit_dir.mkdir(parents=True)
            write_probe_script(exe_dir / f'probe{PROBE_EXT}')

            sent = []
            server = TmcpServer(root, sent.append, enabled=True)
            cases = (
                (0x101, TMCP_CWD_HOST0, f'tools\\sub\\probe{PROBE_EXT}', '', root, False, 0),
                (0x102, TMCP_CWD_EXE_DIR, f'host0:/tools/sub/probe{PROBE_EXT}', '', exe_dir, False, 7),
                (0x103, TMCP_CWD_EXPLICIT | TMCP_FLAG_DETACHED, f'tools/sub/probe{PROBE_EXT}', 'custom_cwd', explicit_dir, True, 42),
            )
            for tag, flags, exe, cwd_arg, expected_cwd, detached, exit_code in cases:
                with self.subTest(tag=hex(tag), flags=hex(flags)):
                    sent.clear()
                    out_file = root / f'out_{tag:x}.json'
                    server.receive(encode_host_process_create(
                        tag, flags, exe, f'"{out_file}" {exit_code}', cwd_arg))
                    self.assertEqual(len(sent), 1)
                    op, resv, reply_tag, result, host_err, pid = TMCP_CREATE_RES.unpack(sent[0])
                    self.assertEqual((op, resv, reply_tag, result, host_err),
                                     (TMCP_HOST_PROCESS_CREATE_RES, 0, tag, TMCP_ERR_OK, 0))
                    self.assertGreater(pid, 0)

                    deadline = time.monotonic() + 5
                    while len(sent) < 2 and time.monotonic() < deadline:
                        server.poll()
                        time.sleep(0.02)
                    self.assertEqual(len(sent), 2)
                    self.assertEqual(decode_exit_notify(sent[1]), (tag, pid, 0, exit_code))
                    data = json.loads(out_file.read_text(encoding='utf-8'))
                    self.assertEqual(Path(data['cwd']), expected_cwd)
                    if hasattr(os, 'getsid'):
                        if detached:
                            self.assertEqual(data['sid'], data['pid'])
                        else:
                            self.assertEqual(data['sid'], os.getsid(0))

    def test_dcmp_no_protocol_queues_exit_notification_and_replays_on_protocol_ready(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            sent_frames = []

            class DummySocket:
                def sendall(self, data):
                    sent_frames.append(data)

            stream = Deci4pStream(DummySocket(), None)
            manager = TargetManager(stream, SimpleNamespace(host0=root), NODE_VITA_USB)

            # Simulate a bounced 0x81 exit notification via DCMP 3/2 (NO_SUCH_PROTOCOL).
            exit_payload = encode_exit_notify(0x2222, 0x3333, 0, 19)
            orig_packet = encode_packet(NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP, exit_payload)
            manager.receive(NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP, 0, dcmp_no_protocol(orig_packet))
            self.assertEqual(list(manager.tmcp.pending_exits), [(0x2222, 0x3333, 0, 19)])
            self.assertEqual(sent_frames, [])

            # When DCMP 2/1 announces 0x2E000 ready (status=1), host sends DCMP 0/4 then replays 0x81.
            manager.receive(NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP, 0,
                            dcmp_protocol_status(PROTOCOL_TMCP, NODE_VITA_SDIO, 1))
            decoded = []
            decoder = Deci4pStream(None, None)
            for frame in sent_frames:
                decoded.extend(decoder.packets(frame))
            tmcp_packets = [(src, dst, proto, payload) for src, dst, proto, _, payload in decoded
                            if proto == PROTOCOL_TMCP]
            self.assertEqual(tmcp_packets, [(NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP, exit_payload)])
            self.assertEqual(list(manager.tmcp.pending_exits), [])

            # Another bounce followed by DCMP 2/0 (disconnect) clears queued notifications.
            manager.receive(NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP, 0, dcmp_no_protocol(orig_packet))
            self.assertEqual(len(manager.tmcp.pending_exits), 1)
            manager.receive(NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP, 0, bytes((2, 0, 0, 0, 0, 0, 0, 0)))
            self.assertEqual(list(manager.tmcp.pending_exits), [])

    def test_deci4p_host_loopback_control_toggle_and_cp_sdio_tmcp_channel(self):
        with tempfile.TemporaryDirectory(dir=runtime_temp_dir()) as folder:
            root = Path(folder).resolve()
            registry_path = root / 'targets.sqlite3'
            control_path = root / 'host.sock'
            write_probe_script(root / f'probe{PROBE_EXT}')
            out_file = root / 'cp_probe.json'

            host_usb, target_usb = socket.socketpair()
            host_cp, target_cp = socket.socketpair()
            listener = local_socket()
            listener.bind(str(control_path))
            listener.listen(4)
            try:
                stream = Deci4pStream(host_usb, None)
                args = SimpleNamespace(host0=root, registry=registry_path)
                manager = TargetManager(stream, args, NODE_VITA_USB)
                worker = threading.Thread(
                    target=serve_link,
                    args=(host_usb, listener, stream, manager, host_cp),
                    daemon=True,
                )
                worker.start()

                # Announce TMCP on CP-SDIO (0xA000) with status=1; host opens it via DCMP 0/4 on CP.
                target_cp.sendall(encode_packet(
                    NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP,
                    dcmp_protocol_status(PROTOCOL_TMCP, NODE_VITA_SDIO, 1)))
                _, src, dst, proto, payload = read_packet(target_cp, time.monotonic() + 2)
                self.assertEqual((src, dst, proto, payload),
                                 (NODE_PC, NODE_VITA_SDIO, PROTOCOL_DCMP, struct.pack('<BBHI', 0, 4, 0, PROTOCOL_TMCP)))

                # Default disabled: request over CP-SDIO returns 0x2E001 without spawning.
                target_cp.sendall(encode_packet(
                    NODE_VITA_SDIO, NODE_PC, PROTOCOL_TMCP,
                    encode_host_process_create(0x55, 0, f'probe{PROBE_EXT}', f'"{out_file}" 13', '')))
                _, src, dst, proto, payload = read_packet(target_cp, time.monotonic() + 2)
                self.assertEqual((src, dst, proto), (NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP))
                self.assertEqual(TMCP_CREATE_RES.unpack(payload),
                                 (TMCP_HOST_PROCESS_CREATE_RES, 0, 0x55, TMCP_ERR_DISABLED, 0, 0))
                self.assertFalse(out_file.exists())

                # Toggle via control socket and verify persistence in registry.
                sock, reply = local_control(control_path, 'hostexec', 2)
                sock.close()
                self.assertEqual(reply, 'ok disabled')

                sock, reply = local_control(control_path, 'hostexec enable', 2)
                sock.close()
                self.assertEqual(reply, 'ok enabled')
                self.assertTrue(TargetRegistry(registry_path).host_exec_enabled())

                # Now the same request succeeds and asynchronously emits 0x81 on CP-SDIO.
                target_cp.sendall(encode_packet(
                    NODE_VITA_SDIO, NODE_PC, PROTOCOL_TMCP,
                    encode_host_process_create(0x56, 0, f'probe{PROBE_EXT}', f'"{out_file}" 13', '')))
                _, src, dst, proto, payload = read_packet(target_cp, time.monotonic() + 2)
                self.assertEqual((src, dst, proto), (NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP))
                op, resv, tag, result, host_err, pid = TMCP_CREATE_RES.unpack(payload)
                self.assertEqual((op, resv, tag, result, host_err),
                                 (TMCP_HOST_PROCESS_CREATE_RES, 0, 0x56, TMCP_ERR_OK, 0))
                self.assertGreater(pid, 0)

                _, src, dst, proto, exit_pkt = read_packet(target_cp, time.monotonic() + 5)
                self.assertEqual((src, dst, proto), (NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP))
                self.assertEqual(decode_exit_notify(exit_pkt), (0x56, pid, 0, 13))
                self.assertEqual(Path(json.loads(out_file.read_text(encoding='utf-8'))['cwd']), root)

                # Disable via tm_reports.py syncing live control socket + registry.
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    self.assertEqual(reports_main([
                        '--registry', str(registry_path), '--socket', str(control_path), 'hostexec', 'disable'
                    ]), 0)
                    self.assertEqual(reports_main([
                        '--registry', str(registry_path), '--socket', str(control_path), 'hostexec'
                    ]), 0)
                self.assertEqual(out.getvalue(), 'Launching host processes: disabled\n')
                self.assertEqual(err.getvalue(), '')
                self.assertFalse(TargetRegistry(registry_path).host_exec_enabled())

                target_usb.close()
                target_cp.close()
                worker.join(timeout=3)
            finally:
                target_usb.close()
                target_cp.close()
                worker.join(timeout=3)
                listener.close()
                host_usb.close()
                host_cp.close()

    def test_end_to_end_shared_relay_sdio_tmcp_with_deci4p_host_and_reports_cli(self):
        with tempfile.TemporaryDirectory(dir=runtime_temp_dir()) as folder:
            root = Path(folder).resolve()
            registry_path = root / 'targets.sqlite3'
            relay_control = root / 'relay.sock'
            host_control = root / 'host.sock'
            write_probe_script(root / f'run{PROBE_EXT}')
            out_file = root / 'relay_probe.json'

            direct_relay, direct_target = socket.socketpair()
            to_cp, from_cp = Queue(), Queue()
            closed = threading.Event()

            def cp_read(timeout):
                try:
                    return from_cp.get(timeout=timeout)
                except Empty:
                    return b''

            cp_link = SimpleNamespace(ok=True, read=cp_read, write=to_cp.put, close=closed.set)
            usb_link = SimpleNamespace(
                fileno=direct_relay.fileno,
                recv=direct_relay.recv,
                sendall=direct_relay.sendall,
                close=direct_relay.close,
            )

            with (RelayServer(('127.0.0.1', 0), shared=True, registry=registry_path) as relay,
                  serve_cp_control(relay, relay_control),
                  patch('tm_relay.connected_usb', return_value=True),
                  patch('tm_relay.UsbLink', return_value=usb_link),
                  patch('tm_relay.ConsoleUsbLink', return_value=cp_link)):
                relay_thread = threading.Thread(target=relay.serve_forever, daemon=True)
                relay_thread.start()
                host_listener = local_socket()
                host_listener.bind(str(host_control))
                host_listener.listen(4)
                try:
                    with NetworkLink(*relay.server_address, timeout=2) as link:
                        link.connect(1, 'tmcp-host')
                        link.register_protocol(PROTOCOL_TMCP)

                        # Relay polls SDIO with DCMP 0/0, Vita announces 0x2E000 on 0xA000, relay opens with 0/4.
                        self.assertEqual(
                            to_cp.get(timeout=2),
                            encode_packet(NODE_PC, NODE_VITA_SDIO, PROTOCOL_DCMP, bytes((0, 0, 0, 0))),
                        )
                        from_cp.put(encode_packet(
                            NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP,
                            dcmp_protocol_status(PROTOCOL_TMCP, NODE_VITA_SDIO, 1)))
                        self.assertEqual(
                            to_cp.get(timeout=2),
                            encode_packet(NODE_PC, NODE_VITA_SDIO, PROTOCOL_DCMP,
                                          struct.pack('<BBHI', 0, 4, 0, PROTOCOL_TMCP)),
                        )

                        stream = Deci4pStream(link, None)
                        manager = TargetManager(stream, SimpleNamespace(host0=root, registry=registry_path),
                                                NODE_VITA_USB)
                        host_thread = threading.Thread(
                            target=serve_link,
                            args=(link, host_listener, stream, manager),
                            daemon=True,
                        )
                        host_thread.start()
                        try:
                            # Enable via tm_reports.py --relay-control (persists into registry_path).
                            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                                self.assertEqual(reports_main([
                                    '--relay-control', str(relay_control), 'hostexec', 'enable'
                                ]), 0)
                                self.assertEqual(reports_main([
                                    '--relay-control', str(relay_control), 'hostexec'
                                ]), 0)
                            self.assertEqual(out.getvalue(), 'Launching host processes: enabled\n')
                            self.assertEqual(err.getvalue(), '')

                            # Send TMCP 0x10 from simulated Vita on SDIO (0xA000) through relay to deci4p_host.
                            from_cp.put(encode_packet(
                                NODE_VITA_SDIO, NODE_PC, PROTOCOL_TMCP,
                                encode_host_process_create(0x99, 0, f'run{PROBE_EXT}', f'"{out_file}" 5', '')))

                            # Receive 0x11 create response and 0x81 exit notification back on CP-SDIO!
                            reply_frame = to_cp.get(timeout=3)
                            _, src, dst, proto, _ = HEADER.unpack_from(reply_frame)
                            self.assertEqual((src, dst, proto), (NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP))
                            op, resv, tag, result, host_err, pid = TMCP_CREATE_RES.unpack(reply_frame[HEADER.size:])
                            self.assertEqual((op, resv, tag, result, host_err),
                                             (TMCP_HOST_PROCESS_CREATE_RES, 0, 0x99, TMCP_ERR_OK, 0))
                            self.assertGreater(pid, 0)

                            exit_frame = to_cp.get(timeout=5)
                            _, src, dst, proto, _ = HEADER.unpack_from(exit_frame)
                            self.assertEqual((src, dst, proto), (NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP))
                            self.assertEqual(decode_exit_notify(exit_frame[HEADER.size:]), (0x99, pid, 0, 5))
                            self.assertEqual(Path(json.loads(out_file.read_text(encoding='utf-8'))['cwd']), root)

                            # End-to-end DCMP 3/2 -> DCMP 2/1 replay across shared relay and deci4p_host.
                            from_cp.put(encode_packet(
                                NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP,
                                dcmp_no_protocol(exit_frame)))
                            deadline = time.monotonic() + 2
                            while not manager.tmcp.pending_exits and time.monotonic() < deadline:
                                time.sleep(0.02)
                            self.assertEqual(list(manager.tmcp.pending_exits), [(0x99, pid, 0, 5)])

                            from_cp.put(encode_packet(
                                NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP,
                                dcmp_protocol_status(PROTOCOL_TMCP, NODE_VITA_SDIO, 1)))
                            reopen_frame = to_cp.get(timeout=2)
                            self.assertEqual(
                                reopen_frame,
                                encode_packet(NODE_PC, NODE_VITA_SDIO, PROTOCOL_DCMP,
                                              struct.pack('<BBHI', 0, 4, 0, PROTOCOL_TMCP)),
                            )
                            replayed_frame = to_cp.get(timeout=2)
                            _, src, dst, proto, _ = HEADER.unpack_from(replayed_frame)
                            self.assertEqual((src, dst, proto), (NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP))
                            self.assertEqual(decode_exit_notify(replayed_frame[HEADER.size:]), (0x99, pid, 0, 5))
                        finally:
                            link.socket.shutdown(socket.SHUT_RDWR)
                            host_thread.join(timeout=3)
                            manager.close()
                finally:
                    host_listener.close()
                    direct_target.close()
                    direct_relay.close()
                    relay.shutdown()
                    relay_thread.join(timeout=3)

    def test_managed_target_preserves_registry_argument_for_host_exec_setting(self):
        from managed_target import managed_target

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            registry_path = root / 'targets.sqlite3'
            identity = '55' * 16
            registry = TargetRegistry(registry_path)
            registry.register([dict(hardware_id=identity, name='Kit', host='fixture.invalid', port=8540, unit=1)])
            registry.set_host_exec_enabled(True)
            seen = []
            host = SimpleNamespace(poll=lambda: None, terminate=lambda: None, wait=lambda **_: 0)

            def fake_popen(command, *, stdout, stderr, start_new_session):
                seen.append(command)
                stdout.write('connected to fixture\n')
                stdout.flush()
                return host

            with (patch('managed_target.subprocess.Popen', side_effect=fake_popen),
                  patch('pathlib.Path.is_socket', return_value=True)):
                with managed_target('Kit', root, registry, notify=None):
                    pass
                with managed_target('Kit', root, registry_path, notify=None):
                    pass
            self.assertEqual(len(seen), 2)
            for cmd in seen:
                self.assertEqual(cmd[cmd.index('--registry') + 1], str(registry_path))
                self.assertEqual(cmd[cmd.index('--target') + 1], identity)
            self.assertTrue(TargetRegistry(registry_path).host_exec_enabled())


if __name__ == '__main__':
    unittest.main()
