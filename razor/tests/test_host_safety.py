from contextlib import redirect_stderr
import io
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))

from dbgp import SYSTEM as DBGP_SYSTEM
from dbgp_objects import PROCESS_INFO, STOP_THREAD_INFO
from deci4p_host import (
    Deci4pStream,
    DumpJob,
    LOADP_CREATE_PROCESS,
    LOADP_HDR,
    LOADP_KILL_PROCESS,
    LOADP_LAUNCH_TITLE,
    NODE_VITA_USB,
    PROTOCOL_DBGP,
    PROTOCOL_LOADP,
    TargetManager,
)
from deci4p_wire import HEADER


class _DummySock:
    def __init__(self, *, fail_send=None):
        self.sent = []
        self.fail_send = fail_send

    def sendall(self, data):
        if self.fail_send is not None:
            raise self.fail_send
        self.sent.append(bytes(data))


def _unpack_sent_packets(raw_frames):
    packets = []
    for frame in raw_frames:
        word, src, dst, protocol, _ = HEADER.unpack_from(frame)
        size = word & 0xffffff
        packets.append((src, dst, protocol, frame[HEADER.size:size]))
    return packets


def _build_stop_frame(pid=0x62867, tid=0x62869, name=b'BioShock', reason=0x30002, pc=0x81061220):
    path = b'host0:/app/eboot.bin\0'
    padded_path = path + bytes((4 - len(path) % 4) % 4)
    proc_size = PROCESS_INFO.size + len(padded_path)
    proc = PROCESS_INFO.pack(
        proc_size, pid, 0x1, name.ljust(32, b'\0')[:32],
        0, 0x7, 0x81000000, 0, 0,
        20, reason, 0, 0, len(path),
    ) + padded_path
    thread = bytearray(STOP_THREAD_INFO.pack(STOP_THREAD_INFO.size, tid, b'main'.ljust(32, b'\0'), *([0] * 33)))
    # Set thread stop_reason code (words[19] -> offset 40 + 19*4 = 0x74) and PC (offset 0x9c).
    struct.pack_into('<I', thread, 0x74, reason)
    struct.pack_into('<I', thread, 0x9c, pc)
    body = proc + struct.pack('<III', 0, tid, 1) + bytes(thread) + struct.pack('<Q', 0x123456)
    return struct.pack('<BBBBII', 1, DBGP_SYSTEM, 0xc0, 0, 0, 0) + body


class HostStopAndCleanupTests(unittest.TestCase):
    def _make_manager(self, root, *, kill_on_exit=False, sock=None):
        sock = sock if sock is not None else _DummySock()
        log = io.StringIO()
        stream = Deci4pStream(sock, log)
        args = SimpleNamespace(host0=root, kill_on_exit=kill_on_exit, kill_on_exit_wait=0.0)
        return TargetManager(stream, args, NODE_VITA_USB), sock, log

    def test_unhandled_dbgp_stop_warns_to_stderr_and_clears_on_kill(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager, _, log = self._make_manager(Path(tmp))
            frame = _build_stop_frame(pid=0x62867, tid=0x62869, name=b'BioShock', reason=0x30002, pc=0x81061220)
            err = io.StringIO()
            with redirect_stderr(err):
                manager.receive(NODE_VITA_USB, 0x4000, PROTOCOL_DBGP, 0, frame)

            warning = err.getvalue()
            self.assertIn('warning: DBGP stopped pid 0x62867 (BioShock) tid 0x62869 pc 0x81061220', warning)
            self.assertIn('STOP_REASON_EXCEPTION_UNDEF (0x30002)', warning)
            self.assertIn('kill 0x62867', warning)
            self.assertIn('warning: DBGP stopped pid 0x62867', log.getvalue())
            self.assertIn(0x62867, manager.dbgp.stopped_pids)

            # DBGP killed notice clears stopped_pids.
            killed = struct.pack('<BBBBII', 1, DBGP_SYSTEM, 0xca, 0, 0, 0) + struct.pack('<IQ', 0x62867, 999)
            manager.receive(NODE_VITA_USB, 0x4000, PROTOCOL_DBGP, 0, killed)
            self.assertNotIn(0x62867, manager.dbgp.stopped_pids)

            # LOADP killed notice also clears stopped_pids.
            with redirect_stderr(io.StringIO()):
                manager.receive(NODE_VITA_USB, 0x4000, PROTOCOL_DBGP, 0, frame)
            self.assertIn(0x62867, manager.dbgp.stopped_pids)
            manager.receive(NODE_VITA_USB, 0x4000, PROTOCOL_LOADP, 0,
                            LOADP_HDR.pack(0, 0x82, 0) + struct.pack('<I', 0x62867))
            self.assertNotIn(0x62867, manager.dbgp.stopped_pids)

    def test_dbgp_stop_is_silent_when_debugger_pipe_attached(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager, _, _ = self._make_manager(Path(tmp))
            pipe_client = _DummySock()
            manager.dbgp_pipe.client = pipe_client
            frame = _build_stop_frame(pid=0x62867)
            err = io.StringIO()
            with redirect_stderr(err):
                manager.receive(NODE_VITA_USB, 0x4000, PROTOCOL_DBGP, 0, frame)

            self.assertEqual(err.getvalue(), '')
            self.assertTrue(pipe_client.sent)
            self.assertNotIn(0x62867, manager.dbgp.stopped_pids)

    def test_dbgp_stop_is_silent_during_active_pdump_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager, _, _ = self._make_manager(Path(tmp))
            manager.dbgp.job = DumpJob(pid=0x62867, arguments=b'', snapshot=True)
            frame = _build_stop_frame(pid=0x62867)
            err = io.StringIO()
            with redirect_stderr(err):
                manager.receive(NODE_VITA_USB, 0x4000, PROTOCOL_DBGP, 0, frame)

            self.assertEqual(err.getvalue(), '')
            self.assertIn(0x62867, manager.dbgp.stopped_pids)

    def test_kill_on_exit_kills_remaining_launched_pids_and_skips_exited(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager, sock, log = self._make_manager(Path(tmp), kill_on_exit=True)
            manager.loadp.opened()

            # Process 0x62867 created via LOADP_CREATE_PROCESS reply (0x01)
            manager.receive(NODE_VITA_USB, 0x4000, PROTOCOL_LOADP, 0,
                            LOADP_HDR.pack(0, LOADP_CREATE_PROCESS + 1, 0) + struct.pack('<II', 0, 0x62867))
            # Process 0x62868 launched via LOADP_LAUNCH_TITLE reply (0x07)
            manager.receive(NODE_VITA_USB, 0x4000, PROTOCOL_LOADP, 0,
                            LOADP_HDR.pack(0, LOADP_LAUNCH_TITLE + 1, 0) + struct.pack('<II', 0, 0x62868))
            # Process 0x62868 exits cleanly (notice 0x81)
            manager.receive(NODE_VITA_USB, 0x4000, PROTOCOL_LOADP, 0,
                            LOADP_HDR.pack(0, 0x81, 0) + struct.pack('<II', 0x62868, 0))
            self.assertEqual(manager.loadp.live_pids, {0x62867})

            manager.close()

            sent_loadp = [payload for _, _, proto, payload in _unpack_sent_packets(sock.sent)
                          if proto == PROTOCOL_LOADP]
            self.assertEqual(sent_loadp, [LOADP_HDR.pack(0, LOADP_KILL_PROCESS, 0) + struct.pack('<I', 0x62867)])
            self.assertIn('LOADP kill-on-exit pid 0x62867', log.getvalue())
            self.assertEqual(manager.loadp.live_pids, set())

    def test_default_exit_does_not_kill_launched_pids(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager, sock, _ = self._make_manager(Path(tmp), kill_on_exit=False)
            manager.loadp.opened()
            manager.receive(NODE_VITA_USB, 0x4000, PROTOCOL_LOADP, 0,
                            LOADP_HDR.pack(0, LOADP_CREATE_PROCESS + 1, 0) + struct.pack('<II', 0, 0x62867))
            manager.close()
            self.assertEqual(sock.sent, [])

    def test_kill_on_exit_tolerates_dead_link(self):
        for exc in (OSError('broken pipe'), RuntimeError('USB write failed')):
            with self.subTest(exc=type(exc).__name__), tempfile.TemporaryDirectory() as tmp:
                manager, _, _ = self._make_manager(Path(tmp), kill_on_exit=True, sock=_DummySock(fail_send=exc))
                manager.loadp.opened()
                manager.loadp.live_pids.add(0x62867)
                manager.close()
                self.assertEqual(manager.loadp.live_pids, set())


class ErrorFormattingTests(unittest.TestCase):
    def test_rdrfp_error_formats_command_and_result_symbols(self):
        from app_data import MOUNT, OPENDIR, RdrfpError, STAT, UNLINK
        from error_names import describe
        import psp2ctrl_fs_text

        err = RdrfpError(UNLINK, 0x12002)
        self.assertEqual(err.opcode, UNLINK)
        self.assertEqual(err.result, 0x12002)
        self.assertEqual(
            str(err),
            'RDRFP command 0x20 (UNLINK) failed with result 0x00012002 (RDRFP_ERROR_ENOENT)',
        )
        self.assertEqual(
            str(RdrfpError(OPENDIR, 0x1200d)),
            'RDRFP command 0x14 (OPENDIR) failed with result 0x0001200d (RDRFP_ERROR_EACCES)',
        )
        self.assertEqual(
            str(RdrfpError(MOUNT, 0x12080)),
            'RDRFP command 0x28 (MOUNT_APP_DATA) failed with result 0x00012080 (title passcode mismatch)',
        )
        self.assertEqual(
            str(RdrfpError(STAT, 0x80010002)),
            'RDRFP command 0x0e (STAT) failed with result 0x80010002 (SCE_ERROR_ERRNO_ENOENT)',
        )
        self.assertEqual(
            str(RdrfpError(0x99, 0x12345)),
            'RDRFP command 0x99 failed with result 0x00012345',
        )
        self.assertEqual(describe(0x120c0, rdrfp=True), '0x120c0 (RDRFP_ERROR_ENOTSUP)')
        self.assertEqual(describe(0x12002), '0x12002')
        self.assertEqual(psp2ctrl_fs_text.error_text(0x12002), '[ERROR]: RDRFP_ERROR_ENOENT 0x12002')
        self.assertEqual(psp2ctrl_fs_text.error_text(0x120c0), '[ERROR]: RDRFP_ERROR_ENOTSUP 0x120c0')

    def test_vcp_error_formats_symbolic_result_preserving_hex_prefix(self):
        from error_names import describe
        from vcp_capture import check

        self.assertEqual(describe(0x2b002, vcp=True), '0x2b002 (VCP_RESULT_NO_FRAME)')
        self.assertEqual(describe(0x2b011, vcp=True), '0x2b011 (VCP_RESULT_BUSY)')
        self.assertEqual(describe(8, vcp=True), '0x8 (VCP_ERROR_COMMAND)')
        self.assertEqual(describe(0x2b002), '0x2b002')
        with self.assertRaises(RuntimeError) as ctx:
            check(0x10, struct.pack('<II', 0x11, 0x2b002))
        self.assertEqual(str(ctx.exception), 'VCP 0x10 failed: 0x2b002 (VCP_RESULT_NO_FRAME)')


if __name__ == '__main__':
    unittest.main()
