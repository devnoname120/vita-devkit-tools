"""Tests for uv packaging, vita_devkit_tools CLI dispatch, and USB backend fallback."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / 'devkit') not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / 'devkit'))

import host_compat
import retail_vita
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

    def test_retail_vita_cross_platform_operations_and_retry(self):
        self.assertEqual(retail_vita.vita_basename('ur0:data/retail-debug/cp.txt'), 'cp.txt')
        self.assertEqual(retail_vita.vita_basename('ux0:foo.bin'), 'foo.bin')
        with self.assertRaises(retail_vita.RetailVitaError):
            retail_vita.vita_basename('ux0:/')

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / 'work'
            host0 = Path(tmp) / 'host0'
            local_src = Path(tmp) / 'plugin.skprx'
            local_src.write_bytes(b'PRXDATA')

            now = [100.0]
            usb_states = [True]
            spawns = []
            stopped = []
            sent = []
            stderr_buf = StringIO()

            def monotonic():
                return now[0]

            def sleep(dt):
                now[0] += dt

            def fake_spawn(tools_dir, h0, sock, w, log_out):
                attempt = len(spawns) + 1
                spawns.append((h0, sock, w))
                if attempt == 1:
                    log_out.write_text('usb stuck, resetting\n', encoding='utf-8')
                    return SimpleNamespace(pid=41001, poll=lambda: 1)
                (w / 'deci4p.log').write_text('protocol 0x80030007\nprotocol 0x11100\n', encoding='utf-8')
                return SimpleNamespace(pid=41002, poll=lambda: None)

            def fake_send(sock, *words):
                sent.append(words)
                tty = work / 'tty.log'
                existing = tty.read_text(encoding='utf-8') if tty.exists() else ''
                if words[:2] == ('power', 'copy'):
                    src, dst = words[2], words[3]
                    if src.endswith('config.txt') and dst.startswith('host0:/'):
                        (host0 / dst.split('/', 1)[1]).write_bytes(
                            b'*KERNEL\r\nur0:tai/retail-cp.skprx\r\nur0:tai/other.skprx\r\n'
                        )
                    elif src == retail_vita.REPORT_PATH and dst.startswith('host0:/'):
                        (host0 / 'cp.txt').write_text('boot=ok\ncomplete 12ms\n', encoding='utf-8')
                    tty.write_text(existing + f'[KTTY0] [retail-cp] copy {src} -> {dst}: 0x00000000 (10 bytes)\n',
                                   encoding='utf-8')
                elif words[:2] == ('power', 'list'):
                    target = words[2]
                    tty.write_text(
                        existing
                        + f'[KTTY0] [retail-cp] list {target}: 128 2026-01-01 config.txt\n'
                        + f'[KTTY0] [retail-cp] list {target}: 1 entries\n',
                        encoding='utf-8',
                    )
                elif words == ('power', 'reset'):
                    usb_states[:] = [False, True]
                elif words == ('power', 'uninstall'):
                    usb_states[:] = [False]
                return 'ok'

            def usb_present():
                if len(usb_states) > 1:
                    return usb_states.pop(0)
                return usb_states[0]

            client = retail_vita.RetailVitaClient(
                work=work,
                host0=host0,
                usb_present=usb_present,
                probe_socket=lambda sock: len(spawns) >= 2 and (work / 'deci4p.log').exists(),
                send_cmd=fake_send,
                spawn_host=fake_spawn,
                stop_pid=lambda pid: stopped.append(pid),
                sleep=sleep,
                monotonic=monotonic,
                stderr=stderr_buf,
            )

            with patch.object(retail_vita, 'pid_is_running', return_value=True):
                # First ensure_host retries after attempt 1 exits, then succeeds on attempt 2.
                fetched = client.get('ur0:tai/config.txt')
                self.assertEqual(fetched, host0 / 'config.txt')
                self.assertEqual(len(spawns), 2)
                self.assertIn('usb stuck, resetting', stderr_buf.getvalue())

                # Subsequent commands reuse the running host without respawning.
                client.put(local_src, 'ur0:tai/plugin.skprx')
                self.assertEqual((host0 / 'plugin.skprx').read_bytes(), b'PRXDATA')
                self.assertEqual(len(spawns), 2)

                entries = client.list_dir('ur0:tai')
                self.assertEqual(entries, ['128 2026-01-01 config.txt', '1 entries'])

                client.word(['memory'])
                self.assertIn(('power', 'memory'), sent)

                # Reset waits for USB drop & reconnect and polls cp.txt until ^complete.
                elapsed = client.reset()
                self.assertGreaterEqual(elapsed, 1)

                # Uninstall removes only the retail-cp.skprx line, preserves CRLF, and stops host.
                client.uninstall()
                edited = (work / 'config.txt').read_bytes()
                self.assertEqual(edited, b'*KERNEL\r\nur0:tai/other.skprx\r\n')
                self.assertIn(41002, stopped)
                self.assertFalse((work / 'deci4p.pid').exists())

    def test_unified_three_cli_dispatch_and_power_helpers(self):
        import importlib

        root = cli.runtime_root()
        cli.ensure_submodule_paths(root)
        for table in (cli.ALIASES, cli.RETAIL_ALIASES, cli.ANALYZE_ALIASES):
            for verb, rel in table.items():
                with self.subTest(verb=verb, rel=rel):
                    if rel.startswith('module:'):
                        mod_name, _, func_name = rel.removeprefix('module:').partition(':')
                        mod = importlib.import_module(mod_name)
                        self.assertTrue(callable(getattr(mod, func_name or 'main', None)),
                                        f'missing module target {rel} for {verb}')
                    else:
                        self.assertTrue((root / rel).is_file(), f'missing target {rel} for {verb}')

        # Power verb translation for DevKit vs Retail
        self.assertEqual(cli.translate_power_args(['state']), ['--state'])
        self.assertEqual(cli.translate_power_args(['off']), ['--power', 'off', '--wait', 'off'])
        self.assertEqual(cli.translate_power_args(['off', '--timeout', '15']),
                         ['--power', 'off', '--wait', 'off', '--timeout', '15'])
        self.assertEqual(cli.translate_power_args(['off', '--no-wait']), ['--power', 'off', '--no-wait'])
        self.assertEqual(cli.translate_power_args(['off', '--no-wait', '--timeout', '5']),
                         ['--power', 'off', '--no-wait', '--timeout', '5'])
        self.assertEqual(cli.translate_power_args(['off', '--wait', 'off']),
                         ['--power', 'off', '--wait', 'off'])
        self.assertEqual(cli.translate_power_args(['off', '--follow']), ['--power', 'off', '--follow'])
        self.assertEqual(cli.translate_power_args(['--socket', '/tmp/cp.sock', 'off']),
                         ['--power', 'off', '--wait', 'off', '--socket', '/tmp/cp.sock'])
        self.assertEqual(cli.translate_power_args(['--control', '/tmp/cp.sock', 'state']),
                         ['--state', '--socket', '/tmp/cp.sock'])
        self.assertEqual(cli.translate_power_args(['off', '--control=/tmp/cp.sock', '--no-wait']),
                         ['--power', 'off', '--socket=/tmp/cp.sock', '--no-wait'])
        self.assertEqual(cli.translate_power_args(['--power', 'cycle', '--timeout', '5']),
                         ['--power', 'cycle', '--timeout', '5'])
        self.assertEqual(cli.translate_power_args(['cycle', '--timeout', '5']), ['--power', 'cycle', '--timeout', '5'])
        self.assertEqual(cli.translate_power_args(['state'], retail=True), ['--retail', '--state'])
        self.assertEqual(cli.translate_power_args(['off'], retail=True), ['--retail', '--power', 'off'])
        self.assertEqual(cli.translate_power_args(['reset', '--timeout', '200'], retail=True),
                         ['--retail', '--power', 'reset', '--timeout', '200'])
        with self.assertRaisesRegex(SystemExit, 'DevKit CP board'):
            cli.translate_power_args(['cycle'], retail=True)

        # vita-devkit, vita-retail, and vita-analyze help + dispatch routing
        for fn, expected in (
            (cli.main, 'Live DevKit operations'),
            (cli.main_retail, 'Live retail PS Vita operations'),
            (cli.main_analyze, 'Hardware-agnostic offline analysis'),
        ):
            buf = StringIO()
            with redirect_stdout(buf):
                fn(['--help'])
            self.assertIn(expected, buf.getvalue())

        dispatched = []
        with patch.object(cli, 'run_script', side_effect=lambda rel, argv=None: dispatched.append((rel, argv))):
            cli.main(['power', 'off', '--wait', 'off'])
            cli.main_retail(['--work', '/tmp/r', 'ls', 'ur0:tai'])
            cli.main_retail(['console', '--follow'])
            cli.main_retail(['host', '--host0', '/tmp/h'])
            cli.main_retail(['power', 'state'])
            cli.main_analyze(['occam', 'cap.rzr', '--sqlite', 'out.db'])
            cli.main_analyze(['core', 'analyze', 'crash.psp2dmp'])
            cli.main_analyze(['gpucrash', 'analyze', 'gpu.psp2dmp'])

        self.assertEqual(dispatched, [
            ('devkit/devkit_console.py', ['--power', 'off', '--wait', 'off']),
            ('devkit/retail_vita.py', ['--work', '/tmp/r', 'list', 'ur0:tai']),
            ('devkit/devkit_console.py', ['--retail', '--follow']),
            ('devkit/deci4p_host.py', ['--usb', '--host0', '/tmp/h']),
            ('devkit/devkit_console.py', ['--retail', '--state']),
            ('razor/occam.py', ['cap.rzr', '--sqlite', 'out.db']),
            ('module:psp2_core_parse.cli:main', ['analyze', 'crash.psp2dmp']),
            ('module:psp2_gpucrash_parse.cli:main', ['analyze', 'gpu.psp2dmp']),
        ])

        # Cross-CLI guardrails give clear guidance when misrouted
        with self.assertRaisesRegex(SystemExit, 'vita-analyze occam'):
            cli.main_retail(['occam'])
        with self.assertRaisesRegex(SystemExit, 'vita-devkit ctrl'):
            cli.main_retail(['ctrl'])
        with self.assertRaisesRegex(SystemExit, 'vita-retail get'):
            cli.main_analyze(['get'])
        with self.assertRaisesRegex(SystemExit, 'vita-devkit power'):
            cli.main_analyze(['power'])

    def test_normalize_socket_argv_and_linux_doctor_udev_hint(self):
        import argparse
        import os
        import sys
        from types import SimpleNamespace

        from host_compat import normalize_socket_argv

        # Positional-socket parser accepting --socket / --control before or after action.
        parser = argparse.ArgumentParser(prog='files')
        parser.add_argument('socket', type=Path)
        parser.add_argument('--socket', '--control', dest='_socket_opt')
        parser.add_argument('--debug', action='store_true')
        parser.add_argument('--timeout', type=int)

        self.assertEqual(
            normalize_socket_argv(parser, ['--socket', '/tmp/a.sock', 'ls', 'ux0:'], allow_trailing=True),
            ['/tmp/a.sock', 'ls', 'ux0:'],
        )
        self.assertEqual(
            normalize_socket_argv(parser, ['ls', 'ux0:', '--control=/tmp/a.sock'], allow_trailing=True),
            ['/tmp/a.sock', 'ls', 'ux0:'],
        )
        # Trailing --socket after target is preserved untouched when allow_trailing=False.
        self.assertEqual(
            normalize_socket_argv(
                parser,
                ['--debug', '--control', '/tmp/a.sock', 'host0:/app.bin', '--socket', 'app-arg'],
                allow_trailing=False,
            ),
            ['/tmp/a.sock', '--debug', 'host0:/app.bin', '--socket', 'app-arg'],
        )
        self.assertEqual(
            normalize_socket_argv(
                parser,
                ['/tmp/a.sock', 'host0:/app.bin', '--control', 'app-arg'],
                allow_trailing=False,
            ),
            ['/tmp/a.sock', 'host0:/app.bin', '--control', 'app-arg'],
        )
        # stop_tokens stops scanning before launch/spawn app args.
        self.assertEqual(
            normalize_socket_argv(
                parser,
                ['--timeout', '10', '--socket', '/tmp/a.sock', 'launch', 'host0:/app.bin', '--control', 'x'],
                allow_trailing=True,
                stop_tokens=('launch', 'spawn'),
            ),
            ['/tmp/a.sock', '--timeout', '10', 'launch', 'host0:/app.bin', '--control', 'x'],
        )

        # Linux doctor --usb prints copy-pasteable udev rules when /dev/bus/usb lacks write permission.
        fake_dev = SimpleNamespace(bus=1, address=7)

        def fake_usb_find(find_all=False, idVendor=None, idProduct=None):
            return [fake_dev] if idProduct == 0x0432 else []

        buf = StringIO()
        with patch.object(sys, 'platform', 'linux'), \
             patch('host_compat.usb_find', side_effect=fake_usb_find), \
             patch.object(os.path, 'exists', return_value=True), \
             patch.object(os, 'access', return_value=False), \
             redirect_stdout(buf):
            cli.cmd_doctor(check_usb=True)
        out = buf.getvalue()
        self.assertIn('NO WRITE PERMISSION on /dev/bus/usb/001/007', out)
        self.assertIn('99-psvita-devkit.rules', out)
        self.assertIn('ATTR{idProduct}=="0432"', out)
        self.assertIn('ATTR{idProduct}=="04cd"', out)

    def test_submoduled_core_and_gpucrash_parsers_cli_dispatch(self):
        for verb, expected in (('core', 'psp2-core-parse'), ('gpucrash', '0.')):
            buf = StringIO()
            with redirect_stdout(buf):
                with self.assertRaises(SystemExit) as cm:
                    cli.main_analyze([verb, '--version'])
            self.assertEqual(cm.exception.code, 0)
            self.assertIn(expected, buf.getvalue())


    def test_cli_exits_cleanly_on_broken_pipe(self):
        import os
        import subprocess
        # Simulate `vita-devkit doctor | grep -q ...` under `set -o pipefail`: closing stdout early
        # (both unbuffered and default block-buffered pipe) must exit 0 with no BrokenPipeError.
        repo = str(Path(__file__).resolve().parents[2])
        for unbuffered in ('1', '0'):
            env = dict(os.environ)
            if unbuffered == '1':
                env['PYTHONUNBUFFERED'] = '1'
            else:
                env.pop('PYTHONUNBUFFERED', None)
            proc = subprocess.Popen(
                [sys.executable, '-c', 'from vita_devkit_tools.cli import main; main(["doctor"])'],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=repo,
                env=env,
            )
            assert proc.stdout is not None and proc.stderr is not None
            if unbuffered == '1':
                first_line = proc.stdout.readline()
                self.assertTrue(first_line)
            proc.stdout.close()
            stderr = proc.stderr.read().decode('utf-8', errors='replace')
            proc.stderr.close()
            rc = proc.wait(timeout=10)
            self.assertEqual(rc, 0, stderr)
            self.assertNotIn('BrokenPipeError', stderr)


if __name__ == '__main__':
    unittest.main()
