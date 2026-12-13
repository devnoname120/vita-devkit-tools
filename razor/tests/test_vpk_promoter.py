"""Unit tests for clean-room head.bin synthesis, VPK staging/promotion, and CTRL --v3."""
from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

REPO = Path(__file__).resolve().parents[2]
DEVKIT = REPO / 'devkit'
PROMOTER_DIR = DEVKIT / 'vpk_promoter'
for _p in (str(DEVKIT), str(PROMOTER_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import controller_capture  # noqa: E402
from host_compat import local_socket  # noqa: E402
import stage  # noqa: E402
import vpk_promote  # noqa: E402


def make_param_sfo(entries: dict[str, str | int]) -> bytes:
    """Build a minimal valid PS Vita param.sfo (PSF) binary."""
    items = sorted(entries.items())
    key_table = bytearray()
    val_table = bytearray()
    index_entries = []
    for name, value in items:
        key_off = len(key_table)
        key_table.extend(name.encode('utf-8') + b'\0')
        while len(val_table) % 4:
            val_table.append(0)
        val_off = len(val_table)
        if isinstance(value, int):
            fmt = 0x0404
            raw = struct.pack('<I', value)
            max_len = 4
            val_table.extend(raw)
        else:
            fmt = 0x0204
            raw = value.encode('utf-8') + b'\0'
            max_len = (len(raw) + 3) & ~3
            val_table.extend(raw.ljust(max_len, b'\0'))
        index_entries.append((key_off, fmt, len(raw), max_len, val_off))

    while len(key_table) % 4:
        key_table.append(0)
    keys_off = 20 + len(index_entries) * 16
    vals_off = keys_off + len(key_table)
    out = bytearray(struct.pack('<4sIIII', b'\0PSF', 0x00000101, keys_off, vals_off, len(index_entries)))
    for entry in index_entries:
        out.extend(struct.pack('<HHIII', *entry))
    out.extend(key_table)
    out.extend(val_table)
    return bytes(out)


def make_vpk(path: Path, title_id: str = 'TEST00001', *, content_id: str | None = None,
             extra_files: dict[str, bytes] | None = None) -> Path:
    sfo_entries: dict[str, str | int] = {'TITLE_ID': title_id, 'TITLE': 'Test App', 'CATEGORY': 'gd'}
    if content_id is not None:
        sfo_entries['CONTENT_ID'] = content_id
    with zipfile.ZipFile(path, 'w') as zf:
        zf.writestr('sce_sys/param.sfo', make_param_sfo(sfo_entries))
        zf.writestr('eboot.bin', b'SCE\0' + bytes(60))
        if extra_files:
            for name, data in extra_files.items():
                zf.writestr(name, data)
    return path


class MockHostServer:
    """Minimal loopback deci4p_host control socket for testing promote_on_socket()."""

    def __init__(self, initial_root: Path, *, promoter_lines: list[str], exit_code: int | None = 0,
                 launch_ok: bool = True, spawn_ok: bool = True):
        self.root = initial_root
        self.root_history: list[str] = []
        self.commands: list[str] = []
        self.staged_snapshot: dict[str, bool] = {}
        self.promoter_lines = promoter_lines
        self.exit_code = exit_code
        self.launch_ok = launch_ok
        self.spawn_ok = spawn_ok
        self.launch_payloads: list[list] = []
        self.promoter_log_text: str | None = None
        self.ops: dict[str, dict] = {}
        self.subscribers: list = []
        self.sock_path = Path(tempfile.gettempdir()) / f'vpk-test-{os.getpid()}-{id(self) & 0xffff:04x}.sock'
        if self.sock_path.exists():
            self.sock_path.unlink()
        self.server = local_socket()
        self.server.bind(str(self.sock_path))
        self.server.listen(16)
        self.server.settimeout(0.2)
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _emit_run(self, event: dict) -> None:
        payload = (json.dumps(event) + '\n').encode('utf-8')
        for sub in list(self.subscribers):
            try:
                sub.sendall(payload)
            except OSError:
                pass

    def _serve(self) -> None:
        while not self.stop_event.is_set():
            try:
                conn, _ = self.server.accept()
            except OSError:
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn) -> None:
        try:
            data = b''
            while b'\n' not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            line = data.split(b'\n', 1)[0].decode('utf-8').strip()
            self.commands.append(line)
            if line == 'events run':
                conn.sendall(b'ok events run\n')
                self.subscribers.append(conn)
                self.stop_event.wait(10)
                return
            if line == 'file-serving-root':
                conn.sendall(f'ok {self.root}\n'.encode('utf-8'))
            elif line.startswith('file-serving-root '):
                new_root = line.split(' ', 1)[1].strip()
                self.root = Path(new_root)
                self.root_history.append(new_root)
                conn.sendall(f'ok {self.root}\n'.encode('utf-8'))
            elif line.startswith('target-submit '):
                payload = json.loads(line.split(' ', 1)[1])
                op = payload[1]
                token = f'op-{len(self.ops) + 1}'
                if op == 'launch':
                    self.launch_payloads.append(payload)
                    # Verify staged files are actually present when LOADP launches promoter.bin.
                    self.staged_snapshot = {
                        'promoter': (self.root / 'promoter.bin').is_file(),
                        'eboot': (self.root / 'package' / 'eboot.bin').is_file(),
                        'sfo': (self.root / 'package' / 'sce_sys' / 'param.sfo').is_file(),
                        'head': (self.root / 'package' / 'sce_sys' / 'package' / 'head.bin').is_file(),
                    }
                    if self.promoter_log_text is not None:
                        (self.root / 'promoter.log').write_text(self.promoter_log_text, encoding='utf-8')
                    if self.launch_ok:
                        self.ops[token] = {'id': token, 'done': True, 'success': True, 'pid': 0x52001}
                        threading.Thread(target=self._run_promoter_events, daemon=True).start()
                    else:
                        self.ops[token] = {'id': token, 'done': True, 'success': False, 'loadp_result': 0x3000a}
                elif op == 'spawn-app':
                    if self.spawn_ok:
                        self.ops[token] = {'id': token, 'done': True, 'success': True, 'pid': 0x61002}
                    else:
                        self.ops[token] = {'id': token, 'done': True, 'success': False, 'loadp_result': 0x30012}
                conn.sendall(f'ok {token}\n'.encode('utf-8'))
            elif line.startswith('title-operation-status '):
                token = line.split(' ', 1)[1].strip()
                conn.sendall(f'ok {json.dumps(self.ops[token])}\n'.encode('utf-8'))
            else:
                conn.sendall(b'error unsupported\n')
        finally:
            if conn not in self.subscribers:
                conn.close()

    def _run_promoter_events(self) -> None:
        for text in self.promoter_lines:
            self._emit_run({'kind': 'console_output', 'port': 0, 'pid': 0x52001, 'text': text + '\n'})
        if self.exit_code is not None:
            self._emit_run({'kind': 'process_exit', 'pid': 0x52001, 'exit_code': self.exit_code, 'ticks_us': 1234})

    def close(self) -> None:
        self.stop_event.set()
        for sub in list(self.subscribers):
            try:
                sub.close()
            except OSError:
                pass
        self.server.close()
        self.thread.join(timeout=2)
        if self.sock_path.exists():
            self.sock_path.unlink()


class VpkPromoterTests(unittest.TestCase):
    def test_clean_room_head_bin_structure_and_hmacs(self):
        head = stage.build_head_bin('VPKT99901')
        self.assertEqual(len(head), 0x430)
        self.assertEqual(head[:4], b'\x7fPKG')
        self.assertEqual(struct.unpack_from('>HHIIII', head, 4), (0x0000, 0x0001, 0x280, 11, 0x190, 3))
        self.assertEqual(head[0x30:0x60].rstrip(b'\0'), b'EP9000-VPKT99901_00-0000000000000000')
        self.assertEqual(head[0xc0:0xc4], b'\x7fext')
        self.assertEqual(struct.unpack_from('>IIQIII', head, 0xd0), (0x100, 0x410, 0xde0, 0, 0xc0000002, 0x420))
        self.assertEqual(head[0x100:0x110], stage.package_hash(head[:0x100]))
        self.assertEqual(head[0x410:0x420], stage.package_hash(head[0x280:0x3d0]))
        self.assertEqual(head[0x420:0x430], stage.package_hash(head[:0x420]))

        # Custom CONTENT_ID respected and invalid TITLE_ID rejected.
        custom = stage.build_head_bin('VPKT99901', 'UP0000-VPKT99901_00-CUSTOMCONTENTID1')
        self.assertEqual(custom[0x30:0x60].rstrip(b'\0'), b'UP0000-VPKT99901_00-CUSTOMCONTENTID1')
        self.assertEqual(custom[0x420:0x430], stage.package_hash(custom[:0x420]))
        with self.assertRaises(ValueError):
            stage.build_head_bin('bad-id')

        # patch_head_template round-trips cleanly.
        patched = stage.patch_head_template(head, 'ABCD12345')
        self.assertEqual(patched, stage.build_head_bin('ABCD12345'))

    def test_stage_package_from_vpk_and_unpacked_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vpk = make_vpk(root / 'demo.vpk', 'DEMO12345')
            promoter = root / 'promoter.bin'
            promoter.write_bytes(b'SCE\0dummy')

            # Stage from VPK with synthesized head.bin
            out1 = root / 'stage1'
            info = stage.stage_package(vpk, out1, promoter=promoter)
            self.assertEqual(info['title_id'], 'DEMO12345')
            self.assertEqual(info['head_source'], 'synthesized')
            self.assertEqual((out1 / 'package' / 'sce_sys' / 'package' / 'head.bin').read_bytes(),
                             stage.build_head_bin('DEMO12345'))
            self.assertTrue((out1 / 'promoter.bin').is_file())

            # Existing output rejected unless overwrite=True
            with self.assertRaises(FileExistsError):
                stage.stage_package(vpk, out1)
            info2 = stage.stage_package(vpk, out1, overwrite=True)
            self.assertEqual(info2['title_id'], 'DEMO12345')

            # Stage from unpacked directory preserves existing head.bin unless rebuild_head=True
            app_dir = root / 'unpacked'
            (app_dir / 'sce_sys' / 'package').mkdir(parents=True)
            (app_dir / 'sce_sys' / 'param.sfo').write_bytes(make_param_sfo({'TITLE_ID': 'DIRX00001'}))
            (app_dir / 'eboot.bin').write_bytes(b'SCE\0dir')
            sentinel = b'EXISTING_HEAD' + bytes(0x430 - 13)
            (app_dir / 'sce_sys' / 'package' / 'head.bin').write_bytes(sentinel)

            out2 = root / 'stage2'
            keep_info = stage.stage_package(app_dir, out2)
            self.assertEqual(keep_info['head_source'], 'existing')
            self.assertEqual((out2 / 'package' / 'sce_sys' / 'package' / 'head.bin').read_bytes(), sentinel)

            rebuilt = stage.stage_package(app_dir, out2, rebuild_head=True, overwrite=True)
            self.assertEqual(rebuilt['head_source'], 'synthesized')
            self.assertEqual((out2 / 'package' / 'sce_sys' / 'package' / 'head.bin').read_bytes(),
                             stage.build_head_bin('DIRX00001'))

            # Reject path traversal VPK
            evil = root / 'evil.vpk'
            with zipfile.ZipFile(evil, 'w') as zf:
                zf.writestr('../escape.bin', b'nope')
                zf.writestr('sce_sys/param.sfo', make_param_sfo({'TITLE_ID': 'EVIL00001'}))
                zf.writestr('eboot.bin', b'SCE\0')
            with self.assertRaises(ValueError):
                stage.stage_package(evil, root / 'evil_out')

    def test_promote_on_socket_success_restores_host0_and_launches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            orig_host0 = root / 'orig_host0'
            orig_host0.mkdir()
            vpk = make_vpk(root / 'app.vpk', 'PROM00001')
            promoter = root / 'promoter.bin'
            promoter.write_bytes(b'SCE\0promoter')

            mock = MockHostServer(
                orig_host0,
                promoter_lines=[
                    '[vpk-promoter] copying package',
                    '[vpk-promoter] copy: 0x00000000',
                    '[vpk-promoter] PAF: 0x00000000 module: 0x00000000',
                    '[vpk-promoter] module: 0x00000000',
                    '[vpk-promoter] init: 0x00000000',
                    '[vpk-promoter] promote: 0x00000000',
                    '[vpk-promoter] result query: 0x00000000 operation: 0x00000000',
                    '[vpk-promoter] exit: 0x00000000',
                    '[vpk-promoter] finished',
                ],
                exit_code=0,
            )
            try:
                seen = []
                with patch.object(vpk_promote.time, 'sleep', return_value=None):
                    result = vpk_promote.promote_on_socket(
                        mock.sock_path, vpk, promoter=promoter, launch_after=True, on_message=seen.append
                    )
                self.assertTrue(result['success'], result)
                self.assertEqual(result['title_id'], 'PROM00001')
                self.assertEqual(result['head_source'], 'synthesized')
                self.assertEqual(result['promote_result'], 0)
                self.assertEqual(result['operation_result'], 0)
                self.assertEqual(result['exit_code'], 0)
                self.assertEqual(result['launched_pid'], 0x61002)
                self.assertEqual(mock.staged_snapshot, {'promoter': True, 'eboot': True, 'sfo': True, 'head': True})
                # Switched to temporary staging root and restored original root afterward.
                self.assertEqual(len(mock.root_history), 2)
                self.assertEqual(Path(mock.root_history[-1]).resolve(), orig_host0.resolve())
                self.assertGreaterEqual(len(seen), 5)
            finally:
                mock.close()

    def test_promote_on_socket_failure_and_consoleless_exit_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            orig_host0 = root / 'orig_host0'
            orig_host0.mkdir()
            vpk = make_vpk(root / 'app.vpk', 'FAIL00001')
            promoter = root / 'promoter.bin'
            promoter.write_bytes(b'SCE\0promoter')

            # Failure with 0x8010111C
            mock_fail = MockHostServer(
                orig_host0,
                promoter_lines=[
                    '[vpk-promoter] promote: 0x8010111C',
                    '[vpk-promoter] result query: 0x00000000 operation: 0x8010111C',
                    '[vpk-promoter] finished',
                ],
                exit_code=1,
            )
            try:
                result = vpk_promote.promote_on_socket(mock_fail.sock_path, vpk, promoter=promoter)
                self.assertFalse(result['success'])
                self.assertEqual(result['promote_result'], 0x8010111C)
                self.assertIn('head.bin', result['error'])
                self.assertEqual(Path(mock_fail.root_history[-1]).resolve(), orig_host0.resolve())
            finally:
                mock_fail.close()

            # Console-less success (only LOADP process_exit == 0 observed)
            mock_quiet = MockHostServer(orig_host0, promoter_lines=[], exit_code=0)
            try:
                result = vpk_promote.promote_on_socket(mock_quiet.sock_path, vpk, promoter=promoter)
                self.assertTrue(result['success'])
                self.assertEqual(result['exit_code'], 0)
            finally:
                mock_quiet.close()

            # Console-less failure reads host0:/promoter.log fallback for status codes and error hint.
            mock_log = MockHostServer(orig_host0, promoter_lines=[], exit_code=1)
            mock_log.promoter_log_text = (
                '[vpk-promoter] copying package: host0:/package -> ux0:data/vpk-promoter-package\n'
                '[vpk-promoter] copy: 0x80010002 (0 files)\n'
                '[vpk-promoter] finished\n'
            )
            try:
                result = vpk_promote.promote_on_socket(mock_log.sock_path, vpk, promoter=promoter)
                self.assertFalse(result['success'])
                self.assertEqual(result['copy_result'], 0x80010002)
                self.assertIn('missing or empty', result['error'])
            finally:
                mock_log.close()

    def test_promote_on_socket_via_rdrfp_uploads_tree_and_replaces_stale_target(self):
        import errno as _errno
        import stat as _stat
        import app_data
        import deci4p_client

        class FakeRdrfpPipe:
            """In-memory RDRFP responder backed by a real temporary directory."""

            def __init__(self, ux0_root: Path):
                self.ux0_root = ux0_root
                self.timeout = 5.0
                self.replies: list[bytes] = []
                self.files: dict[int, tuple[Path, bytearray]] = {}
                self.dirs: dict[int, tuple[Path, list[Path] | None]] = {}
                self.next_handle = 1

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def _resolve(self, vita_path: str) -> Path:
                drive, _, rest = vita_path.partition(':')
                assert drive == 'ux0', f'unexpected drive in {vita_path!r}'
                parts = [p for p in rest.split('/') if p]
                return self.ux0_root.joinpath(*parts)

            @staticmethod
            def _decode_str(data: bytes, offset: int) -> tuple[str, int]:
                length, = struct.unpack_from('<I', data, offset)
                raw = data[offset + 4:offset + 4 + length]
                return raw.rstrip(b'\0').decode('utf-8'), offset + 4 + ((length + 3) & ~3)

            @staticmethod
            def _stat_blob(path: Path) -> bytes:
                st = path.stat()
                mode = _stat.S_IFDIR | 0o777 if path.is_dir() else _stat.S_IFREG | 0o666
                return app_data.FILE_STAT.pack(mode, 0, 0, 0 if path.is_dir() else st.st_size, 0, 0, 0)

            def _reply(self, opcode: int, tag: int, result: int = 0, body: bytes = b'') -> None:
                self.replies.append(struct.pack('<III', opcode + 1, tag, result) + body)

            def send(self, packet: bytes) -> None:
                opcode, tag = struct.unpack_from('<II', packet)
                body = packet[8:]
                if opcode == app_data.OPTIONS:
                    opt = struct.pack('<III', app_data.FS_OPT_MAX_CONCURRENT, 4, 1)
                    self._reply(opcode, tag, 0, struct.pack('<I', 1) + opt)
                elif opcode == app_data.MKDIR:
                    path_text, _ = self._decode_str(body, 4)
                    target = self._resolve(path_text)
                    if target.exists():
                        self._reply(opcode, tag, app_data.RDRFP + _errno.EEXIST)
                    else:
                        target.mkdir()
                        self._reply(opcode, tag, 0)
                elif opcode == app_data.OPENDIR:
                    path_text, _ = self._decode_str(body, 0)
                    target = self._resolve(path_text)
                    if not target.exists():
                        self._reply(opcode, tag, app_data.RDRFP + _errno.ENOENT)
                    elif not target.is_dir():
                        self._reply(opcode, tag, app_data.RDRFP + _errno.ENOTDIR)
                    else:
                        handle = self.next_handle
                        self.next_handle += 1
                        self.dirs[handle] = (target, sorted(target.iterdir()))
                        self._reply(opcode, tag, 0, struct.pack('<I', handle))
                elif opcode == app_data.READDIR:
                    handle, _, _ = struct.unpack_from('<III', body)
                    target, pending = self.dirs[handle]
                    if not pending:
                        payload = struct.pack('<I', 0) + self._stat_blob(target) + struct.pack('<II', 0, 0)
                        self._reply(opcode, tag, 0, payload)
                    else:
                        rows = bytearray()
                        for entry in pending:
                            raw_name = entry.name.encode('utf-8') + b'\0'
                            row = self._stat_blob(entry) + struct.pack('<I', len(raw_name)) + raw_name
                            rows.extend(row.ljust((len(row) + 7) & ~7, b'\0'))
                        self.dirs[handle] = (target, [])
                        payload = (struct.pack('<I', 0) + self._stat_blob(target)
                                   + struct.pack('<II', len(pending), len(rows)) + bytes(rows))
                        self._reply(opcode, tag, 0, payload)
                elif opcode == app_data.CLOSEDIR:
                    handle, = struct.unpack_from('<I', body)
                    self.dirs.pop(handle)
                    self._reply(opcode, tag, 0)
                elif opcode == app_data.UNLINK:
                    path_text, _ = self._decode_str(body, 0)
                    target = self._resolve(path_text)
                    if not target.exists():
                        self._reply(opcode, tag, app_data.RDRFP + _errno.ENOENT)
                    else:
                        target.unlink()
                        self._reply(opcode, tag, 0)
                elif opcode == app_data.RMDIR:
                    path_text, _ = self._decode_str(body, 0)
                    target = self._resolve(path_text)
                    target.rmdir()
                    self._reply(opcode, tag, 0)
                elif opcode == app_data.OPEN:
                    flags, _mode = struct.unpack_from('<II', body)
                    path_text, _ = self._decode_str(body, 8)
                    target = self._resolve(path_text)
                    if (flags & app_data.EXCLUSIVE) and target.exists():
                        self._reply(opcode, tag, app_data.RDRFP + _errno.EEXIST)
                    else:
                        target.write_bytes(b'')
                        handle = self.next_handle
                        self.next_handle += 1
                        self.files[handle] = (target, bytearray())
                        self._reply(opcode, tag, 0, struct.pack('<I', handle) + self._stat_blob(target))
                elif opcode == app_data.WRITE:
                    handle, _flags, offset, length = struct.unpack_from('<IIQI', body)
                    chunk = body[20:20 + length]
                    target, buf = self.files[handle]
                    if len(buf) < offset + len(chunk):
                        buf.extend(b'\0' * (offset + len(chunk) - len(buf)))
                    buf[offset:offset + len(chunk)] = chunk
                    self._reply(opcode, tag, 0, struct.pack('<I', len(chunk)))
                elif opcode == app_data.CLOSE:
                    handle, = struct.unpack_from('<I', body)
                    target, buf = self.files.pop(handle)
                    target.write_bytes(bytes(buf))
                    self._reply(opcode, tag, 0)
                else:
                    raise AssertionError(f'unexpected RDRFP opcode {opcode:#x}')

            def receive(self, _deadline: float) -> bytes:
                return self.replies.pop(0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            orig_host0 = root / 'orig_host0'
            orig_host0.mkdir()
            ux0_root = root / 'ux0'
            vpk = make_vpk(root / 'rdrfp.vpk', 'RDRF00001', extra_files={'assets/data.bin': b'HELLO_VITA'})
            promoter = root / 'promoter.bin'
            promoter.write_bytes(b'SCE\0promoter')

            for case_name, setup_stale in (
                ('stale_dir', lambda pkg: (pkg.mkdir(parents=True), (pkg / 'old.txt').write_bytes(b'stale'))),
                ('stale_file', lambda pkg: (pkg.parent.mkdir(parents=True, exist_ok=True), pkg.write_bytes(b'file'))),
            ):
                with self.subTest(case=case_name):
                    ux0_case = ux0_root / case_name
                    pkg_dest = ux0_case / 'data' / 'vpk-promoter-package'
                    setup_stale(pkg_dest)
                    mock = MockHostServer(
                        orig_host0,
                        promoter_lines=[
                            '[vpk-promoter] using package: ux0:data/vpk-promoter-package',
                            '[vpk-promoter] promote: 0x00000000',
                            '[vpk-promoter] result query: 0x00000000 operation: 0x00000000',
                            '[vpk-promoter] finished',
                        ],
                        exit_code=0,
                    )
                    try:
                        with patch.object(deci4p_client, 'Pipe', return_value=FakeRdrfpPipe(ux0_case)):
                            result = vpk_promote.promote_on_socket(
                                mock.sock_path, vpk, promoter=promoter, via_rdrfp=True
                            )
                        self.assertTrue(result['success'], result)
                        self.assertEqual(mock.launch_payloads,
                                         [[None, 'launch', 'host0:/promoter.bin', 'ux0:data/vpk-promoter-package']])
                        self.assertFalse((pkg_dest / 'old.txt').exists())
                        self.assertEqual((pkg_dest / 'assets' / 'data.bin').read_bytes(), b'HELLO_VITA')
                        self.assertEqual((pkg_dest / 'eboot.bin').read_bytes(), b'SCE\0' + bytes(60))
                        self.assertEqual((pkg_dest / 'sce_sys' / 'package' / 'head.bin').read_bytes(),
                                         stage.build_head_bin('RDRF00001'))
                    finally:
                        mock.close()

    def test_find_or_build_promoter_invalidates_stale_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = root / 'cache'
            cache.mkdir()
            stale_bin = cache / 'promoter.bin'
            stale_bin.write_bytes(b'OLD_BINARY')
            src_dir = root / 'src'
            src_dir.mkdir()
            (src_dir / 'main.c').write_text('int main(void) { return 0; }\n', encoding='utf-8')
            (src_dir / 'CMakeLists.txt').write_text('project(p)\n', encoding='utf-8')

            builds: list[list[str]] = []

            def fake_run(cmd, **_kwargs):
                builds.append(cmd)
                if '--build' in cmd:
                    build_dir = Path(cmd[cmd.index('--build') + 1])
                    (build_dir / 'promoter.bin').write_bytes(b'NEW_BINARY')
                return subprocess.CompletedProcess(cmd, 0, '', '')

            with patch.object(vpk_promote, 'promoter_cache_dir', return_value=cache), \
                 patch.object(vpk_promote, 'PROMOTER_SRC_DIR', src_dir), \
                 patch.object(vpk_promote, 'vitasdk_root', return_value=root / 'sdk'), \
                 patch.object(vpk_promote.shutil, 'which', return_value='/usr/bin/cmake'), \
                 patch.object(vpk_promote.subprocess, 'run', side_effect=fake_run), \
                 patch.dict(os.environ, {}, clear=False):
                os.environ.pop('VITA_VPK_PROMOTER', None)
                rebuilt = vpk_promote.find_or_build_promoter()
                self.assertEqual(rebuilt.read_bytes(), b'NEW_BINARY')
                self.assertEqual(len(builds), 2)
                # Second call reuses the freshly stamped cache without rebuilding.
                reused = vpk_promote.find_or_build_promoter()
                self.assertEqual(reused, rebuilt)
                self.assertEqual(len(builds), 2)

    def test_cli_stage_only_and_dispatcher_aliases(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vpk = make_vpk(root / 'cli.vpk', 'CLIV00001')
            out = root / 'staged'
            proc = subprocess.run(
                [sys.executable, str(DEVKIT / 'vpk_promote.py'), '--stage-only', str(out), str(vpk)],
                capture_output=True, text=True, check=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload['title_id'], 'CLIV00001')
            self.assertEqual(payload['head_source'], 'synthesized')
            self.assertTrue((out / 'package' / 'sce_sys' / 'package' / 'head.bin').is_file())

        # Verify vita-devkit / vita-retail CLI dispatchers expose promote & vpk-install.
        from vita_devkit_tools import cli
        self.assertEqual(cli.resolve_tool('promote', aliases=cli.ALIASES).name, 'vpk_promote.py')
        self.assertEqual(cli.resolve_tool('vpk-install', aliases=cli.ALIASES).name, 'vpk_promote.py')
        self.assertEqual(cli.resolve_tool('promote', aliases=cli.RETAIL_ALIASES, prog='vita-retail').name, 'vpk_promote.py')

    def test_controller_capture_v3_flag_on_record_and_random(self):
        pad_record = controller_capture.ctrlp_pad_record(0, 1000, 0x4000, (128, 128, 128, 128))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sock = root / 'dummy.sock'
            rec_out = root / 'rec_v3.ctrl'

            def fake_record(self, channels, seconds, out, on_start=None, **kwargs):
                out.write(controller_capture.FILE_HEADER.pack(b'CTRL', 1))
                out.write(pad_record)
                return 0.0, 0.1

            class DummyPipe:
                def __init__(self, *args, **kwargs):
                    self.sock = None

                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    return False

            with patch.object(controller_capture, 'Pipe', DummyPipe), \
                    patch.object(controller_capture.Controller, 'record', fake_record):
                controller_capture.main(['record', '--socket', str(sock), '--seconds', '0.1', '--v3', str(rec_out)])
            version, events = controller_capture.capture_events(rec_out.read_bytes())
            self.assertEqual(version, 3)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0][0], 0)
            self.assertEqual(events[0][1], pad_record)

            # random --v3 requires --capture
            with self.assertRaises(SystemExit):
                controller_capture.main(['random', '--socket', str(sock), '--seconds', '0.1',
                                         '--button', 'cross=1', '--v3'])

            # random --capture ... --v3 emits CTRL v3
            rand_out = root / 'rand_v3.ctrl'
            with patch.object(controller_capture, 'Pipe', DummyPipe), \
                    patch.object(controller_capture.Controller, 'play', return_value=None):
                controller_capture.main(['random', '--socket', str(sock), '--seconds', '0.1', '--rate', '10',
                                         '--button', 'cross=1', '--seed', '7', '--capture', str(rand_out), '--v3'])
            version, events = controller_capture.capture_events(rand_out.read_bytes())
            self.assertEqual(version, 3)
            self.assertGreater(len(events), 0)
            self.assertTrue(all(kind == 0 for kind, _, _ in events))


if __name__ == '__main__':
    unittest.main()
