from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import shlex
from socket import socketpair
import struct
import subprocess
from tempfile import TemporaryDirectory
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'profile'))
from dtrace_script import DTRACEACT_SYSTEM, abort_for_host_core, main, trace_option, watch_target_exit
from vita_prof import Dof, DtraceError, Dtracep, DtraceStatus, IOC_CONF, IOC_GO, IOC_STOP, RecordDescriptor


RUNNER = Path(__file__).resolve().parents[2] / 'profile/dtrace_script.py'


class DtraceHostExitTests(unittest.TestCase):
    def test_core_is_a_valueless_host_option_registered_once(self):
        for value in ('', '0'):
            with self.subTest(value=value), self.assertRaisesRegex(DtraceError, 'core takes no value'):
                trace_option(f'core={value}')
        with TemporaryDirectory() as directory:
            program = Path(directory) / 'program.dof'
            program.write_bytes(Dof().image())
            with patch.object(sys, 'argv', ['dtrace_script', '--read-program', str(program), '-x', 'core',
                                            '-x', 'core']), redirect_stdout(StringIO()) as stdout, \
                    patch('dtrace_script.atexit.register') as register:
                self.assertIsNone(main())
        register.assert_called_once_with(abort_for_host_core)
        self.assertIn('"kind":"program"', stdout.getvalue())

    def test_host_core_exit_prints_the_stock_diagnostic(self):
        with redirect_stderr(StringIO()) as stderr, patch('dtrace_script.os.abort') as abort:
            abort_for_host_core()
        self.assertEqual(stderr.getvalue(), 'libdtrace DEBUG: [ forcing coredump ]\n')
        abort.assert_called_once_with()

    def test_capture_connection_setup_uses_signed_exit_minus_two(self):
        with TemporaryDirectory() as directory:
            fixture = Path(directory)
            program = fixture / 'program.dof'
            program.write_bytes(Dof().image())
            arguments = [str(RUNNER), '--socket', str(fixture / 'missing.sock'), '--dof', str(program)]
            result = subprocess.run([sys.executable, '-B', *arguments], capture_output=True, text=True, timeout=4)
            self.assertEqual(result.returncode, 254, result.stderr)
            self.assertIn('dtrace_script: [Errno 2]', result.stderr)
            with patch.object(sys, 'argv', arguments), patch('dtrace_script.Dtracep'), \
                    patch('dtrace_script.trace', side_effect=DtraceError('native OPEN refused')):
                with self.assertRaisesRegex(DtraceError, 'native OPEN refused'):
                    main()

    def test_detached_compiler_fatal_status_two_is_preserved(self):
        with TemporaryDirectory() as directory:
            fixture = Path(directory)
            source = fixture / 'program.d'
            source.write_text('BEGIN { trace(1); }\n')
            compiler = fixture / 'compiler.py'
            tool = shlex.join([sys.executable, '-B', str(compiler)])
            arguments = [sys.executable, '-B', str(RUNNER), '--socket', str(fixture / 'unused.sock'),
                         '--script', str(source), '--compiler', tool]
            for code, expected in ((2, 2), (9, 1)):
                with self.subTest(code=code):
                    compiler.write_text(f'raise SystemExit({code})\n')
                    result = subprocess.run(arguments, capture_output=True, text=True, timeout=4)
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertIn(f'non-zero exit status {code}', result.stderr)

    def test_stock_option_refusals_use_one_and_usage_errors_use_two(self):
        cases = (
            (('-x', 'unsupported-safe-option=1'), 1, "argument -x: Invalid DTrace option"),
            (('-x', 'cleanrate=bad'), 1, 'argument -x: Invalid DTrace interval'),
            (('-x', 'aggrate=20fsec'), 1, 'argument -x: Invalid DTrace interval'),
            (('-x', 'aggsize=4\u212a'), 1, 'argument -x: Invalid value for specified option'),
            (('-x', 'aggsize=k'), 1, 'argument -x: Invalid value for specified option'),
            (('-x', 'cpu=abc'), 1, 'argument -x: Invalid value for specified option'),
            (('-b', 'invalid'), 1, 'argument -b/--bufsize: Invalid value for specified option'),
            (('--bufsize=invalid',), 1, 'argument -b/--bufsize: Invalid value for specified option'),
            (('-x',), 2, 'argument -x: expected one argument'),
            (('-b',), 2, 'argument -b/--bufsize: expected one argument'),
            (('--unknown-safe-option',), 2, 'unrecognized arguments: --unknown-safe-option'),
        )
        for arguments, code, message in cases:
            with self.subTest(arguments=arguments):
                result = subprocess.run([sys.executable, '-B', str(RUNNER), *arguments],
                                        capture_output=True, text=True, timeout=4)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertTrue(result.stderr.startswith('usage: '))
                self.assertIn(message, result.stderr)

    def test_source_core_is_propagated_once_including_compile_failure(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'program.d'
            source.write_text('#pragma D option core\nBEGIN { trace(1); }\n')
            base = [str(RUNNER), '--socket', '/unused', '--script', str(source), '--compiler', 'dtrace-compile']
            for explicit, status in ((False, 0), (True, 0), (False, 2)):
                with self.subTest(explicit=explicit, status=status):
                    argv = [*base, '-x', 'core'] if explicit else base

                    def compile_program(command, *, check, env):
                        Path(env['PSP2_DTRACE_HOST_OPTIONS_OUT']).write_bytes(b'core\n')
                        if status:
                            raise subprocess.CalledProcessError(status, command)
                        Path(command[-1]).write_bytes(Dof().image())

                    with patch.object(sys, 'argv', argv), patch('dtrace_script.atexit.register') as register, \
                            patch('dtrace_script.subprocess.run', side_effect=compile_program), \
                            patch('dtrace_script.Dtracep') as target, redirect_stderr(StringIO()), \
                            patch('dtrace_script.trace', return_value=0) as trace_runner:
                        self.assertEqual(main(), status)
                        register.assert_called_once_with(abort_for_host_core)
                        if status:
                            target.assert_not_called()
                        else:
                            self.assertEqual(trace_runner.call_args.args[6], {})

    def test_bound_target_exit_subscribes_before_validation_and_drains(self):
        pid = 401645
        notice = {'kind': 'process_exit', 'pid': pid, 'exit_code': 0, 'ticks_us': 39_099_009}
        descriptor = RecordDescriptor(1, 4, 4, 4, 0, 0, 0)
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'exit.d'
            source.write_text('BEGIN { trace(41); }\nEND { trace(42); }\n')
            argv = [str(RUNNER), '--socket', '/unused', '--script', str(source),
                    '--compiler', 'dtrace-compile', '--target-pid', str(pid), '--stop-on-target-exit']
            query, capture = Mock(spec=Dtracep), Mock(spec=Dtracep)
            query.sock, capture.sock = Mock(), Mock()
            capture.handle, capture.enable.return_value = 1, 2
            capture.check.side_effect = Dtracep.check.__get__(capture)
            capture.ioctl.side_effect = lambda command, _: (
                0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
            capture.status.return_value = DtraceStatus(*([0] * 10), False, False)
            capture.eprobe.side_effect = lambda epid, **_: (epid, 8, [descriptor])
            capture.probe.side_effect = lambda identifier: dict(
                id=identifier, provider='dtrace', module='', function='', name=('BEGIN', 'END')[identifier - 1])
            capture.snapshot.side_effect = lambda cpu, aggregation=False: (
                0, struct.pack('<4I', 1, 41, 2, 42) if cpu == 0 and not aggregation else b'', 0, 0)

            reader, writer = socketpair()
            with reader, writer:
                subscribe = Mock(return_value=reader)
                control = SimpleNamespace(MAX_PAYLOAD=0x11000, subscribe=subscribe)

                def lookup(requested):
                    self.assertEqual(requested, pid)
                    subscribe.assert_called_once_with(Path('/unused'), 'loading')
                    return {'pid': pid}

                def compile_program(command, *, check, env):
                    self.assertIn(f'$target={pid}', command)
                    Path(command[-1]).write_bytes(Dof().image())
                    rows = ({**notice, 'pid': pid + 1}, {**notice, 'kind': 'process_load_exec'}, notice)
                    writer.sendall(''.join(json.dumps(row) + '\n' for row in rows).encode())

                query.process_info.side_effect = lookup
                with patch.object(sys, 'argv', argv), patch.dict(sys.modules, deci4p_client=control), \
                        patch('dtrace_script.Dtracep', side_effect=(query, capture)), \
                        patch('dtrace_script.subprocess.run', side_effect=compile_program), \
                        redirect_stdout(StringIO()) as output:
                    self.assertEqual(main(), 0)
                self.assertEqual(reader.fileno(), -1)
            bound, begin, end, summary = map(json.loads, output.getvalue().splitlines())
            self.assertEqual(bound, {'kind': 'target_process', 'pid': pid})
            self.assertEqual([row['probe']['name'] for row in (begin, end)], ['BEGIN', 'END'])
            self.assertEqual([row['fields'][0]['value'] for row in (begin, end)], [41, 42])
            self.assertEqual(summary['stop_reason'], 'target-exit')
            self.assertEqual(summary['target_event'], notice)
            query.sock.close.assert_called_once_with()
            capture.close.assert_called_once_with()
            capture.sock.close.assert_called_once_with()
            self.assertEqual(capture.ioctl.call_args_list.count(call(IOC_STOP, bytes(4))), 1)
            self.assertEqual(capture.status.call_count, 2)
            self.assertEqual(capture.snapshot.call_count, 8)

    def test_bound_target_exit_reassembles_partial_kill_notices(self):
        reader, writer = socketpair()
        expect = {'kind': 'process_kill', 'pid': 456, 'ticks_us': 100}
        frame = (json.dumps(expect) + '\n').encode()
        with reader, writer, ExitStack() as stack, patch.dict(
            sys.modules,
            deci4p_client=SimpleNamespace(MAX_PAYLOAD=0x11000, subscribe=Mock(return_value=reader)),
        ):
            notice = watch_target_exit(stack, '/unused', 456)
            self.assertIsNone(notice())
            writer.sendall(frame[:10])
            self.assertIsNone(notice())
            writer.sendall(frame[10:])
            self.assertEqual(notice(), expect)

    def test_ordered_dofs_consume_explicit_host_options(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            program = Dof().image()
            for name in ('0001.dof', '0002.dof'):
                (root / name).write_bytes(program)
            host_options = root / 'host-options'
            host_options.write_bytes(b'core\n')
            argv = [str(RUNNER), '--socket', '/unused', '--dof', str(root / '0001.dof'),
                    '--dof', str(root / '0002.dof'), '--host-options', str(host_options)]
            with patch.object(sys, 'argv', argv), patch('dtrace_script.atexit.register') as register, \
                    patch('dtrace_script.Dtracep') as target, patch('dtrace_script.trace') as trace_runner:
                main()
                register.assert_called_once_with(abort_for_host_core)
                self.assertEqual(trace_runner.call_args.args[1], (program, program))
                self.assertEqual(trace_runner.call_args.args[6], {})
                target.reset_mock()
                host_options.write_bytes(b'core\ninvalid\n')
                with self.assertRaisesRegex(ValueError, 'Invalid DTrace host options'):
                    main()
                target.assert_not_called()

    def test_cli_w_flag_executes_formatted_system_command_and_stays_inert_without_w_or_formatter(self):
        probe = dict(id=10, provider='dtrace', module='', function='', name='BEGIN')
        layout = [
            RecordDescriptor(3, 4, 4, 4, 1, 0, 10),
            RecordDescriptor(DTRACEACT_SYSTEM, 8, 8, 8, 2, 0, 11),
            RecordDescriptor(3, 8, 16, 8, 3, 0, 12),
        ]
        event_data = struct.pack('<IiQQ', 1, 41, 0, 0)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            program = root / 'program.dof'
            program.write_bytes(Dof().image())
            text_out = root / 'display.txt'
            marker = root / 'flushed.txt'
            cmd = (f'"{sys.executable}" -c "import shutil,sys;shutil.copyfile(sys.argv[1],sys.argv[2])"'
                   f' "{text_out}" "{marker}" 0')
            formats = {1: b'head=%d|', 2: cmd.encode(), 3: b'tail'}

            def make_dt():
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 1
                dt.check.side_effect = Dtracep.check.__get__(dt)
                dt.ioctl.side_effect = lambda command, _: (
                    0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
                dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
                dt.eprobe.return_value = (10, len(event_data), layout)
                dt.probe.return_value = probe
                dt.format_string.side_effect = formats.__getitem__
                packets = iter((event_data, b''))
                dt.snapshot.side_effect = lambda cpu, aggregation=False: (
                    0, next(packets, b'') if cpu == 0 and not aggregation else b'', 0, 0)
                return dt

            def fake_formatter(*_args, **_kwargs):
                fmt = Mock()
                fmt.__enter__ = Mock(return_value=fmt)
                fmt.__exit__ = Mock(return_value=False)
                fmt.render.side_effect = [(1, 'head=41|'), (1, 'tail')]
                fmt.render_system.return_value = (1, cmd)
                return fmt

            # 1. CLI with -w + --formatter + --text-out: flushes text_out before executing host shell command.
            argv_w = [str(RUNNER), '--socket', '/unused', '--dof', str(program), '-w', '-q',
                      '--formatter', '/unused/dtrace-format', '--text-out', str(text_out)]
            with patch.object(sys, 'argv', argv_w), patch('dtrace_script.Dtracep', return_value=make_dt()), \
                    patch('dtrace_script.Formatter', side_effect=fake_formatter), \
                    patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)), \
                    redirect_stdout(StringIO()):
                self.assertEqual(main(), 0)
            self.assertEqual(marker.read_text(encoding='utf-8'), 'head=41|')
            self.assertEqual(text_out.read_text(encoding='utf-8'), 'head=41|tail\n')

            # 2. CLI without -w (with --formatter): stays inert (0 host shell commands).
            marker.unlink()
            text_out2 = root / 'display_no_w.txt'
            argv_no_w = [str(RUNNER), '--socket', '/unused', '--dof', str(program), '-q',
                         '--formatter', '/unused/dtrace-format', '--text-out', str(text_out2)]
            with patch.object(sys, 'argv', argv_no_w), patch('dtrace_script.Dtracep', return_value=make_dt()), \
                    patch('dtrace_script.Formatter', side_effect=fake_formatter), \
                    patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)), \
                    patch('dtrace_script.subprocess.run', side_effect=AssertionError('must not run without -w')), \
                    redirect_stdout(StringIO()):
                self.assertEqual(main(), 0)
            self.assertFalse(marker.exists())

            # 3. CLI with -w but without --formatter: stays inert (no formatted command string).
            argv_no_fmt = [str(RUNNER), '--socket', '/unused', '--dof', str(program), '-w']
            with patch.object(sys, 'argv', argv_no_fmt), patch('dtrace_script.Dtracep', return_value=make_dt()), \
                    patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)), \
                    patch('dtrace_script.subprocess.run', side_effect=AssertionError('must not run without formatter')), \
                    redirect_stdout(StringIO()):
                self.assertEqual(main(), 0)
            self.assertFalse(marker.exists())
