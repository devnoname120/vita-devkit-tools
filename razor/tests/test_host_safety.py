from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'devkit'))
sys.path.insert(0, str(REPO / 'profile'))

from dbgp import SYSTEM as DBGP_SYSTEM
from dbgp_objects import PROCESS_INFO, STOP_THREAD_INFO
from deci4p_host import (
    Deci4pStream,
    DumpJob,
    LOADP_CREATE_PROCESS,
    LOADP_HDR,
    LOADP_KILL_PROCESS,
    LOADP_LAUNCH_TITLE,
    NODE_PC,
    NODE_VITA_USB,
    PROTOCOL_DBGP,
    PROTOCOL_DCMP,
    PROTOCOL_LOADP,
    TargetManager,
    UsbLink,
    UsbLinkLost,
    listener_socket,
    serve_usb,
)
from deci4p_wire import HEADER, encode_packet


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

    def test_rdrfp_error_hint_and_pfs_missing_libfuse_message(self):
        from app_data import MKDIR, OPEN, RdrfpError, STAT, rdrfp_error_hint
        import pfs_mount

        hint_einval = rdrfp_error_hint(RdrfpError(OPEN, 0x12016))
        self.assertIsNotNone(hint_einval)
        self.assertIn('deci4p_unlock.skprx', hint_einval)
        self.assertIsNotNone(rdrfp_error_hint(RdrfpError(MKDIR, 0x1200d)))
        self.assertIsNone(rdrfp_error_hint(RdrfpError(STAT, 0x12002)))

        # mfusepy raises OSError('Unable to find libfuse') when libfuse3 is missing on Linux.
        real_import = __import__

        def fake_import(name, *args, **kwargs):
            if name == 'mfusepy':
                raise OSError('Unable to find libfuse')
            return real_import(name, *args, **kwargs)

        with patch('builtins.__import__', side_effect=fake_import):
            with patch('pfs_mount.sys.platform', 'linux'):
                with self.assertRaisesRegex(ValueError, 'libfuse3'):
                    pfs_mount.mount_fuse(Mock(), Path('/tmp/mnt'), False)
            with patch('pfs_mount.sys.platform', 'darwin'):
                with self.assertRaisesRegex(ValueError, '--backend nfs'):
                    pfs_mount.mount_fuse(Mock(), Path('/tmp/mnt'), False)
            with patch('pfs_mount.sys.platform', 'win32'):
                with self.assertRaisesRegex(ValueError, 'vita-devkit files'):
                    pfs_mount.mount_fuse(Mock(), Path('/tmp/mnt'), False)


class StreamResyncAndUsbRecoveryTests(unittest.TestCase):
    def test_deci4p_stream_resyncs_past_ascii_fake_headers_and_midstream_corruption(self):
        log = io.StringIO()
        stream = Deci4pStream(None, log)
        real1 = encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP, b'\x02\x04\x00\x00\x0f\x01\x00\x00')
        real2 = encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP, b'\x02\x04\x00\x00\x0f\x02\x00\x00')

        # 1) Stale ASCII fps.txt residue + fake 0x40 magic with plausible size but non-zero reserved/garbage nodes.
        fake_magic = HEADER.pack((0x40 << 24) | 24, 0x3936, 0x2030, 0x30203020, 0x30203020) + b'12345678'
        stale_ascii = b'96 0 0 0 0 0 0 3\n120 0 @ 0 0 0\n' + fake_magic
        got1 = list(stream.packets(stale_ascii + real1))
        self.assertEqual(len(got1), 1)
        self.assertEqual(got1[0][2], PROTOCOL_DCMP)
        self.assertEqual(got1[0][4], b'\x02\x04\x00\x00\x0f\x01\x00\x00')
        self.assertTrue(stream.synced)
        self.assertIn('skipped', log.getvalue())

        # 2) Already-synced stream hit by mid-packet corruption resyncs instead of raising ValueError.
        got2 = list(stream.packets(b'96 0 0 0 0 0 0 3\n' + real2))
        self.assertEqual(len(got2), 1)
        self.assertEqual(got2[0][4], b'\x02\x04\x00\x00\x0f\x02\x00\x00')
        self.assertIn('framing lost', log.getvalue())

        # 3) Lookahead rejects a bogus plausible header when the bytes after it are not a valid header,
        #    while still accepting valid packets with non-zero attributes / fragment_sequence (5th word).
        stream2 = Deci4pStream(None, io.StringIO())
        bogus_plausible = encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP, b'AAAA')
        frag_packet = encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP, b'\x02\x04\x00\x00\x0f\x03\x00\x00', 0x1234567f)
        got3 = list(stream2.packets(bogus_plausible + b'NOT_A_HEADER_0123456789' + frag_packet + real1))
        self.assertEqual(len(got3), 2)
        self.assertEqual(got3[0][3], 0x1234567f)
        self.assertEqual(got3[0][4], b'\x02\x04\x00\x00\x0f\x03\x00\x00')
        self.assertEqual(got3[1][4], b'\x02\x04\x00\x00\x0f\x01\x00\x00')

    def test_usblink_drains_stale_in_on_attach_and_raises_link_lost_on_write_error(self):
        class FakeUSBError(OSError):
            pass

        class FakeUSBTimeoutError(FakeUSBError):
            pass

        stale_chunks = [b'stale1', b'', FakeUSBError('pipe stalled'), b'stale2']
        resets = []
        halts = []

        class FakeInEp:
            bEndpointAddress = 0x81
            bmAttributes = 2
            wMaxPacketSize = 512

            def read(self, _size, _timeout):
                if stale_chunks:
                    item = stale_chunks.pop(0)
                    if isinstance(item, Exception):
                        raise item
                    return item
                raise FakeUSBTimeoutError('timeout')

        class FakeOutEp:
            bEndpointAddress = 0x02
            bmAttributes = 2
            wMaxPacketSize = 512
            fail_with = None

            def write(self, _data, _timeout):
                if self.fail_with is not None:
                    raise self.fail_with

        in_ep = FakeInEp()
        out_ep = FakeOutEp()
        iface = SimpleNamespace(bInterfaceNumber=0, bInterfaceClass=0xff)
        config = {(0, 0): iface}
        device = SimpleNamespace(
            bus=2,
            address=5,
            get_active_configuration=lambda: config,
            set_configuration=lambda: (_ for _ in ()).throw(AssertionError('must not call set_configuration')),
            is_kernel_driver_active=lambda _i: False,
            reset=lambda: resets.append(True),
            clear_halt=lambda ep: halts.append(ep.bEndpointAddress),
        )
        fake_core = SimpleNamespace(USBError=FakeUSBError, USBTimeoutError=FakeUSBTimeoutError)
        fake_util = SimpleNamespace(
            find_descriptor=lambda parent, **kw: (
                iface if parent is config else
                next((ep for ep in (in_ep, out_ep) if kw['custom_match'](ep)), None)
            ),
            endpoint_direction=lambda addr: 0x80 if addr & 0x80 else 0x00,
            endpoint_type=lambda attr: attr & 3,
            ENDPOINT_IN=0x80,
            ENDPOINT_OUT=0x00,
            ENDPOINT_TYPE_BULK=2,
            claim_interface=lambda _dev, _i: None,
            dispose_resources=lambda _dev: None,
        )
        fake_usb = SimpleNamespace(core=fake_core, util=fake_util)
        with (patch.dict(sys.modules, {'usb': fake_usb, 'usb.core': fake_core, 'usb.util': fake_util}),
              patch.object(UsbLink, 'read_endpoint', lambda self: None)):
            link = UsbLink(device=device, drain=True)
            try:
                self.assertEqual(link.read_size, 32768)
                self.assertEqual(link.drained_bytes, 12)
                self.assertEqual(halts, [0x81])
                out_ep.fail_with = FakeUSBTimeoutError('timed out')
                with self.assertRaises(UsbLinkLost):
                    link.sendall(b'hello')
                self.assertEqual(resets, [True])
                out_ep.fail_with = FakeUSBError('errno 5')
                with self.assertRaises(UsbLinkLost):
                    link.sendall(b'hello')
            finally:
                link.worker.close()
                link.close()

    def test_async_usb_bulk_in_reader_and_console_usblink_sizing_and_drain(self):
        import ctypes
        import errno as _errno
        import devkit_console
        from host_compat import AsyncUsbBulkInReader, VITA_USB_READ_SIZE
        import usb.backend.libusb1 as libusb1
        import usb.core

        # Mocked / non-libusb1 devices cleanly fall back (create returns None).
        self.assertIsNone(AsyncUsbBulkInReader.create(SimpleNamespace(), SimpleNamespace(bEndpointAddress=0x81), 32768))

        # Exercise AsyncUsbBulkInReader with real libusb1 _libusb_transfer structs + fake C functions.
        class FakeLib:
            def __init__(self, script):
                self.script = list(script)
                self.allocated = []
                self.freed = []
                self.submitted = []
                self.cancelled = 0

            def libusb_alloc_transfer(self, _iso):
                t = libusb1._libusb_transfer()
                ptr = ctypes.pointer(t)
                self.allocated.append((t, ptr))
                return ptr

            def libusb_free_transfer(self, ptr):
                self.freed.append(ctypes.addressof(ptr.contents))

            def libusb_submit_transfer(self, ptr):
                self.submitted.append(ptr)
                return 0

            def libusb_cancel_transfer(self, ptr):
                self.cancelled += 1
                return 0

            def libusb_handle_events_timeout_completed(self, _ctx, _tv, _completed):
                if not self.submitted:
                    return 0
                ptr = self.submitted.pop(0)
                t = ptr.contents
                if self.script:
                    status, payload = self.script.pop(0)
                else:
                    status, payload = (libusb1.LIBUSB_TRANSFER_CANCELLED, b'')
                t.status = status
                t.actual_length = len(payload)
                if payload:
                    ctypes.memmove(t.buffer, payload, len(payload))
                t.callback(ptr)
                return 0

        # 1) Normal multi-chunk delivery in FIFO order followed by cancel on stopping.
        stopping = threading.Event()
        delivered = []
        lib1 = FakeLib([
            (libusb1.LIBUSB_TRANSFER_COMPLETED, b'chunk-1'),
            (libusb1.LIBUSB_TRANSFER_COMPLETED, b''),  # ZLP skipped
            (libusb1.LIBUSB_TRANSFER_COMPLETED, b'chunk-2'),
        ])
        reader1 = AsyncUsbBulkInReader(lib1, 1, 2, 0x81, 1024, 2, libusb1)

        def on_chunk(data):
            delivered.append(data)
            if len(delivered) == 2:
                stopping.set()
                reader1.cancel()

        reader1.run(on_chunk, stopping)
        self.assertEqual(delivered, [b'chunk-1', b'chunk-2'])
        self.assertEqual(len(lib1.freed), 2)
        self.assertGreaterEqual(lib1.cancelled, 1)

        # 2) Transfer error raises usb.core.USBError and still frees every allocated transfer.
        lib2 = FakeLib([
            (libusb1.LIBUSB_TRANSFER_ERROR, b''),
            (libusb1.LIBUSB_TRANSFER_CANCELLED, b''),
        ])
        reader2 = AsyncUsbBulkInReader(lib2, 1, 2, 0x81, 1024, 2, libusb1)
        with self.assertRaises(usb.core.USBError) as ctx:
            reader2.run(lambda _chunk: None, threading.Event())
        self.assertEqual(ctx.exception.errno, _errno.EIO)
        self.assertEqual(len(lib2.freed), 2)

        # 3) devkit_console.UsbLink uses 32 KiB + drain + ZLP for 0x04cd, and 512 B for CP 0x0432.
        writes = []
        halts = []
        stale = [b'abcd', usb.core.USBError('stall', -9, _errno.EPIPE), b'efgh']

        class FakeIn:
            bEndpointAddress = 0x81
            bmAttributes = 2
            wMaxPacketSize = 512

            def read(self, _size, timeout=250):
                if stale:
                    item = stale.pop(0)
                    if isinstance(item, Exception):
                        raise item
                    return item
                raise usb.core.USBTimeoutError('timeout', -7, _errno.ETIMEDOUT)

        class FakeOut:
            bEndpointAddress = 0x02
            bmAttributes = 2
            wMaxPacketSize = 512

            def write(self, data, timeout=1000):
                writes.append(bytes(data))

        in_ep, out_ep = FakeIn(), FakeOut()
        iface = SimpleNamespace(bInterfaceNumber=0, bInterfaceClass=0xff)
        config = {(0, 0): iface}
        dev = SimpleNamespace(
            bus=2, address=5,
            get_active_configuration=lambda: config,
            is_kernel_driver_active=lambda _i: False,
            clear_halt=lambda ep: halts.append(ep.bEndpointAddress),
        )
        fake_util = SimpleNamespace(
            find_descriptor=lambda parent, **kw: (
                iface if parent is config else
                next((ep for ep in (in_ep, out_ep) if kw['custom_match'](ep)), None)
            ),
            endpoint_direction=lambda addr: 0x80 if addr & 0x80 else 0x00,
            endpoint_type=lambda attr: attr & 3,
            ENDPOINT_IN=0x80, ENDPOINT_OUT=0x00, ENDPOINT_TYPE_BULK=2,
            claim_interface=lambda _d, _i: None,
            dispose_resources=lambda _d: None,
        )
        with (patch('usb.util.find_descriptor', side_effect=fake_util.find_descriptor),
              patch('usb.util.claim_interface', side_effect=fake_util.claim_interface),
              patch('usb.util.dispose_resources', side_effect=fake_util.dispose_resources),
              patch.object(devkit_console.UsbLink, 'read_endpoint', lambda self: None)):
            vita_link = devkit_console.UsbLink(0x054C, 0x04CD, device=dev, drain=True)
            try:
                self.assertEqual(vita_link.read_size, VITA_USB_READ_SIZE)
                self.assertEqual(vita_link.drained_bytes, 8)
                self.assertEqual(halts, [0x81])
                vita_link.write(b'x' * 512)
                self.assertEqual(writes, [b'x' * 512, b''])
            finally:
                vita_link.close()
            cp_link = devkit_console.UsbLink(0x054C, 0x0432, device=dev, drain=False)
            try:
                self.assertEqual(cp_link.read_size, 512)
                self.assertEqual(cp_link.drained_bytes, 0)
            finally:
                cp_link.close()

    def test_serve_usb_reattaches_after_drop_and_preserves_control_and_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root1 = root / 'root1'
            root2 = root / 'root2'
            root1.mkdir()
            root2.mkdir()
            sock_path = Path(tempfile.gettempdir()) / f'reattach-{os.getpid()}-{id(self) & 0xffff:04x}.sock'
            control = listener_socket(sock_path, 4)

            class FakeUsbLink:
                def __init__(self, label, *, drain=False):
                    self.label = label
                    self.drained_bytes = 0
                    self.host, self.peer = socket.socketpair()
                    self.closed = False

                def describe(self):
                    return self.label

                def fileno(self):
                    return self.host.fileno()

                def recv(self, size):
                    return self.host.recv(size)

                def sendall(self, _data):
                    pass

                def drop(self):
                    self.peer.close()

                def close(self):
                    self.closed = True
                    self.host.close()
                    self.peer.close()

            link1 = FakeUsbLink('fake-link-1')
            link2 = FakeUsbLink('fake-link-2')
            attached1 = threading.Event()
            attached2 = threading.Event()
            waiting_entered = threading.Event()
            allow_reattach = threading.Event()
            calls = []

            def factory(product, drain=False):
                calls.append((product, drain))
                if len(calls) == 1:
                    attached1.set()
                    return link1
                if not allow_reattach.is_set():
                    waiting_entered.set()
                    raise RuntimeError('no 054c:04cd on this machine')
                if not attached2.is_set():
                    attached2.set()
                    return link2
                raise KeyboardInterrupt

            args = SimpleNamespace(
                cp_usb=False,
                cp_title_status=False,
                cp_console=False,
                wait_for_ready=False,
                no_reconnect=False,
                host0=root1,
                fscase='off',
                vita_node=NODE_VITA_USB,
                launch=['host0:/once.bin'],
                launch_after=0.0,
                tty_log=io.StringIO(),
                events_file=None,
                kill_on_exit=False,
            )
            log = io.StringIO()

            def run_server():
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    try:
                        serve_usb(args, control, log, link_factory=factory, sleep=lambda _s: time.sleep(0.02))
                    except KeyboardInterrupt:
                        pass

            def send_cmd(cmd: str) -> str:
                from host_compat import local_socket
                with local_socket() as client:
                    client.settimeout(2.0)
                    client.connect(str(sock_path))
                    client.sendall((cmd + '\n').encode())
                    return client.recv(4096).decode().strip()

            worker = threading.Thread(target=run_server, daemon=True)
            worker.start()
            try:
                self.assertTrue(attached1.wait(2.0))
                # Update file-serving-root on link 1.
                self.assertEqual(send_cmd(f'file-serving-root {root2}'), f'ok {root2.resolve()}')
                # Simulate USB drop (EOF on link 1).
                link1.drop()
                self.assertTrue(waiting_entered.wait(3.0))
                # Control socket stays alive and answers cleanly while waiting to reattach.
                self.assertIn('waiting to reattach', send_cmd('launchstatus'))
                # Allow link 2 to reattach.
                allow_reattach.set()
                self.assertTrue(attached2.wait(3.0))
                # Preserved updated host0 root and did not re-arm one-shot --launch.
                self.assertEqual(send_cmd('file-serving-root'), f'ok {root2.resolve()}')
                self.assertIsNone(args.launch)
                # Drop link 2 -> next factory call raises KeyboardInterrupt to end cleanly.
                link2.drop()
                worker.join(timeout=3.0)
                self.assertFalse(worker.is_alive())
            finally:
                link1.close()
                link2.close()
                control.close()
                if sock_path.exists():
                    sock_path.unlink()


class VcpTimeoutAndRecoveryTests(unittest.TestCase):
    def test_socket_vcp_enforces_total_wall_clock_timeout_and_skips_stale_replies(self):
        from host_compat import local_socket
        from vcp_capture import SocketVcp, frame_with_metadata

        sock_path = Path(tempfile.gettempdir()) / f'vcp-to-{os.getpid()}-{id(self) & 0xffff:04x}.sock'
        if sock_path.exists():
            sock_path.unlink()
        server = local_socket()
        server.bind(str(sock_path))
        server.listen(4)
        mode = ['slow']
        stop = threading.Event()

        def handle(conn):
            try:
                line = b''
                while not line.endswith(b'\n'):
                    ch = conn.recv(1)
                    if not ch:
                        return
                    line += ch
                conn.sendall(b'ok pipe 0x2b000\n')
                busy_once = True
                while not stop.is_set():
                    hdr = conn.recv(4)
                    if len(hdr) < 4:
                        return
                    n, = struct.unpack('<I', hdr)
                    req = conn.recv(n)
                    op, first, _ = struct.unpack_from('<III', req)
                    if mode[0] == 'slow':
                        if op == 0x10 and (first & 1):
                            # 2x64 frame -> 8 strips of 8 rows
                            rep = struct.pack('<7I', 0x11, 0, 0x100, 1, 2, 64, 0)
                            conn.sendall(struct.pack('<I', len(rep)) + rep)
                        elif op == 0x14:
                            time.sleep(0.12)
                            rep = struct.pack('<3I', 0x15, 0, 8) + bytes(2 * 8 * 4)
                            conn.sendall(struct.pack('<I', len(rep)) + rep)
                        elif op == 0x10:
                            rep = struct.pack('<7I', 0x11, 0, 0x100, 1, 2, 64, 0)
                            conn.sendall(struct.pack('<I', len(rep)) + rep)
                    elif mode[0] == 'stale_and_busy':
                        if op == 0x10 and (first & 1) and busy_once:
                            busy_once = False
                            # First send a stale 0x15 strip frame, then a VCP_RESULT_BUSY reply.
                            stale = struct.pack('<3I', 0x15, 0, 1) + bytes(8)
                            busy = struct.pack('<2I', 0x11, 0x2b011)
                            conn.sendall(struct.pack('<I', len(stale)) + stale)
                            conn.sendall(struct.pack('<I', len(busy)) + busy)
                        elif op == 0x10 and not (first & 1):
                            rep = struct.pack('<7I', 0x11, 0, 0x100, 1, 2, 1, 0)
                            conn.sendall(struct.pack('<I', len(rep)) + rep)
                        elif op == 0x10 and (first & 1):
                            rep = struct.pack('<7I', 0x11, 0, 0x100, 1, 2, 1, 0)
                            conn.sendall(struct.pack('<I', len(rep)) + rep)
                        elif op == 0x14:
                            rep = struct.pack('<3I', 0x15, 0, 1) + b'\x11\x22\x33\x44\x55\x66\x77\x88'
                            conn.sendall(struct.pack('<I', len(rep)) + rep)
            except OSError:
                pass
            finally:
                conn.close()

        def accept_loop():
            server.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = server.accept()
                except OSError:
                    continue
                threading.Thread(target=handle, args=(conn,), daemon=True).start()

        thread = threading.Thread(target=accept_loop, daemon=True)
        thread.start()
        try:
            # 1) Total wall-clock timeout fires around ~0.3 s even though each strip is 0.12 s (< 0.3 s).
            started = time.monotonic()
            vcp = SocketVcp(sock_path, timeout=0.3)
            try:
                with self.assertRaises(TimeoutError):
                    frame_with_metadata(vcp, (0,))
            finally:
                vcp.close()
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 0.85)

            # 2) Skips stale 0x15 reply and recovers from VCP_RESULT_BUSY (0x2b011).
            mode[0] = 'stale_and_busy'
            vcp2 = SocketVcp(sock_path, timeout=2.0)
            try:
                report, pixels = frame_with_metadata(vcp2, (0,))
                self.assertEqual((report['width'], report['height']), (2, 1))
                self.assertEqual(bytes(pixels), b'\x11\x22\x33\x44\x55\x66\x77\x88')
            finally:
                vcp2.close()
        finally:
            stop.set()
            server.close()
            thread.join(timeout=2)
            if sock_path.exists():
                sock_path.unlink()


class VitaProfSymbolsFallbackTests(unittest.TestCase):
    @staticmethod
    def _build_minimal_arm_elf(path: Path) -> None:
        """Build a tiny valid 32-bit little-endian ARM ELF with PT_LOAD, .text, .symtab, .strtab."""
        # Section names (.shstrtab)
        shstrtab = b'\0.text\0.symtab\0.strtab\0.shstrtab\0'
        # Symbol names (.strtab)
        strtab = b'\0$t\0hot_func\0other_func\0'

        ehdr_size = 52
        phdr_size = 32
        text_off = ehdr_size + phdr_size  # 84
        text_bytes = b'\x00' * 0x100
        symtab_off = text_off + len(text_bytes)
        # 4 Elf32_Sym entries (16 bytes each): null, $t mapping, hot_func (Thumb bit set), other_func
        sym_fmt = '<IIIBBH'
        symtab = b''.join((
            struct.pack(sym_fmt, 0, 0, 0, 0, 0, 0),
            struct.pack(sym_fmt, 1, 0x81000000, 0, 0x00, 0, 1),          # $t (filtered out)
            struct.pack(sym_fmt, 4, 0x81000011, 0x20, 0x12, 0, 1),       # GLOBAL STT_FUNC @ 0x81000010
            struct.pack(sym_fmt, 13, 0x81000040, 0x20, 0x12, 0, 1),      # GLOBAL STT_FUNC @ 0x81000040
        ))
        strtab_off = symtab_off + len(symtab)
        shstrtab_off = strtab_off + len(strtab)
        shdr_off = (shstrtab_off + len(shstrtab) + 3) & ~3
        pad = b'\0' * (shdr_off - (shstrtab_off + len(shstrtab)))

        # ELF32 header
        ehdr = struct.pack(
            '<16sHHIIIIIHHHHHH',
            b'\x7fELF\x01\x01\x01' + b'\0' * 9,
            2, 40, 1, 0x81000000, ehdr_size, shdr_off, 0,
            ehdr_size, phdr_size, 1, 40, 5, 4,
        )
        # Program header: PT_LOAD vaddr=0x81000000 memsz=0x100
        phdr = struct.pack('<IIIIIIII', 1, text_off, 0x81000000, 0x81000000, len(text_bytes), 0x100, 5, 0x1000)
        # Section headers: null, .text (idx 1), .symtab (idx 2), .strtab (idx 3), .shstrtab (idx 4)
        sh_fmt = '<IIIIIIIIII'
        shdrs = b''.join((
            struct.pack(sh_fmt, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            struct.pack(sh_fmt, 1, 1, 0x6, 0x81000000, text_off, len(text_bytes), 0, 0, 4, 0),
            struct.pack(sh_fmt, 7, 2, 0, 0, symtab_off, len(symtab), 3, 2, 4, 16),
            struct.pack(sh_fmt, 15, 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0),
            struct.pack(sh_fmt, 23, 3, 0, 0, shstrtab_off, len(shstrtab), 0, 0, 1, 0),
        ))
        path.write_bytes(ehdr + phdr + text_bytes + symtab + strtab + shstrtab + pad + shdrs)

    def test_symbols_loads_with_pyelftools_when_nm_missing_and_summarize_warns_on_bad_elf(self):
        import vita_prof

        with tempfile.TemporaryDirectory() as tmp:
            elf = Path(tmp) / 'app.elf'
            self._build_minimal_arm_elf(elf)
            # Point nm to a nonexistent path to force pure-Python pyelftools loading.
            syms = vita_prof.Symbols(elf, nm='/nonexistent/arm-vita-eabi-nm')
            self.assertEqual((syms.link_base, syms.end), (0x81000000, 0x81000100))
            self.assertEqual(syms.lookup(0x81000014), 'hot_func')
            self.assertEqual(syms.lookup(0x81000048), 'other_func')

            # Corrupt ELF does not crash summarize(); it warns and falls back to raw PCs.
            bad_elf = Path(tmp) / 'corrupt.elf'
            bad_elf.write_bytes(b'NOT_AN_ELF')
            args = SimpleNamespace(elf=bad_elf, top=10)
            samples = [(0, 1000, 0x81000014, 0, 0x40001, 0x60001)]
            names = [name for name, _ in vita_prof.RECORDS]
            err = io.StringIO()
            with redirect_stderr(err):
                report = vita_prof.summarize(samples, names, args, 0x81000000)
            self.assertIn('warning: could not load symbols', err.getvalue())
            self.assertIn('0x81000014', report)


if __name__ == '__main__':
    unittest.main()
