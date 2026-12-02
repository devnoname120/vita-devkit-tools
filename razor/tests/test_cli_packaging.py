"""Tests for uv packaging, vita_devkit_tools CLI dispatch, and USB backend fallback."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / 'devkit') not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / 'devkit'))

import host_compat
from vita_devkit_tools import cli


class CliPackagingTests(unittest.TestCase):
    def test_runtime_root_and_tool_discovery_find_all_entrypoints(self):
        root = cli.runtime_root()
        self.assertTrue((root / 'devkit' / 'devkit_console.py').is_file())
        tools = cli.discover_tools(root)
        self.assertGreaterEqual(len(tools), 60)
        for alias, rel in cli.ALIASES.items():
            with self.subTest(alias=alias):
                resolved = cli.resolve_tool(alias, root)
                self.assertEqual(resolved, root / rel)
        self.assertEqual(cli.resolve_tool('shader-perf', root), root / 'razor' / 'shader_perf.py')
        self.assertEqual(cli.resolve_tool('devkit_console', root), root / 'devkit' / 'devkit_console.py')
        self.assertEqual(cli.resolve_tool('devkit/tm_reports.py', root), root / 'devkit' / 'tm_reports.py')
        with self.assertRaises(SystemExit):
            cli.resolve_tool('definitely-not-a-tool', root)

    def test_list_and_doctor_commands_succeed_without_hardware(self):
        buf = StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.cmd_list(), 0)
        text = buf.getvalue()
        self.assertIn('devkit/', text)
        self.assertIn('profile/', text)
        self.assertIn('razor/', text)
        self.assertIn('psp2ctrl', text)

        doc_out = StringIO()
        fake_libusb1 = SimpleNamespace(get_backend=lambda: object())
        fake_usb = SimpleNamespace(backend=SimpleNamespace(libusb1=fake_libusb1))
        with (redirect_stdout(doc_out),
              patch.dict(sys.modules, {'usb': fake_usb, 'usb.backend': fake_usb.backend,
                                       'usb.backend.libusb1': fake_libusb1}),
              patch('vita_devkit_tools.cli.importlib.import_module', return_value=object())):
            self.assertEqual(cli.cmd_doctor(check_usb=False), 0)
        self.assertIn('libusb1 backend', doc_out.getvalue())

    def test_usb_find_falls_back_on_no_backend_error(self):
        class FakeNoBackendError(Exception):
            pass

        calls = []
        fallback_backend = object()

        def fake_find(**kwargs):
            calls.append(kwargs)
            if 'backend' not in kwargs:
                raise FakeNoBackendError('No backend available')
            return 'matched-device'

        fake_core = SimpleNamespace(find=fake_find, NoBackendError=FakeNoBackendError)
        fake_usb = SimpleNamespace(core=fake_core)
        with patch.dict(sys.modules, {'usb': fake_usb, 'usb.core': fake_core}), \
                patch.object(host_compat, 'usb_fallback_backend', return_value=fallback_backend):
            self.assertEqual(host_compat.usb_find(idVendor=0x054C, idProduct=0x0432), 'matched-device')
        self.assertEqual(calls, [
            {'idVendor': 0x054C, 'idProduct': 0x0432},
            {'backend': fallback_backend, 'idVendor': 0x054C, 'idProduct': 0x0432},
        ])


if __name__ == '__main__':
    unittest.main()
