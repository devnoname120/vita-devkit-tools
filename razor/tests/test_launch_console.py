from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout, suppress
from io import StringIO
import json
import os
from pathlib import Path
try:
    import pty
except ImportError:
    pty = None
import socket
from socketserver import StreamRequestHandler
from tempfile import TemporaryDirectory
try:
    import termios
except ImportError:
    termios = None
from threading import Event, Thread
import subprocess
import struct
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from xml.etree import ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from dbgp import DBGP, PROCESS, PROCESS_SUSPENDED, REPLY, REQUEST, SDK_REGISTER_NAMES, SYSTEM, THREAD, lifecycle_notice
from dbgp_objects import PROCESS_INFO, STOP_THREAD_INFO, STOP_THREADS
from deci4p_host import PROTOCOL_TTYP, TTYP_ACK, TTYP_PACKET, loadp_command
from host_compat import ThreadingUnixStreamServer, runtime_temp_dir
from launch_console import OwnedProcess, RunEvents, main as launch_main, managed_command
from loading_progress import ColdLoadingReport
from managed_target import legacy_target, managed_target
from process_snapshot import PROCESS_LIST_REQUEST
from tm_targets import TargetRegistry


RUNNER = Path(__file__).resolve().parents[2] / 'devkit' / 'launch_console.py'
PARENT, CHILD, UNRELATED = 0x34001, 0x34002, 0x33333
MAIN_THREAD = 0x40010003


def console(port, pid, text):
    return dict(kind='console_output', port=port, pid=pid, tid=2, pa_ticks=10, text=text)


BEFORE = [console(0, PARENT, 'parent\n'), console(1, UNRELATED, 'unrelated\n')]
AFTER = [dict(kind='process_load_exec', pid=PARENT, replacement_pid=CHILD),
         console(0, PARENT, 'old\n'), console(0, CHILD, 'current\n'),
         console(1, CHILD, 'stderr\n'), console(2, CHILD, 'user\n'), console(0x81, 0, 'cp\n')]
EXIT = dict(kind='process_exit', pid=CHILD, exit_code=23)


def process_record(pid, attributes=0x30001, reason=0x30002):
    path = b'host0:/game.self\0'
    return PROCESS_INFO.pack(PROCESS_INFO.size + len(path) + (-len(path) % 4),
                             pid, attributes, b'game.self', 1, 0xf, 0x81000000,
                             0x12345678, 0, 20, reason, 0, 0, len(path)) + path + bytes(-len(path) % 4)


def stop(pid):
    words = [0] * 33
    words[28:30] = (1, 0x81000008)
    thread = STOP_THREAD_INFO.pack(STOP_THREAD_INFO.size, MAIN_THREAD, b'fixture main', *words)
    body = process_record(pid) + STOP_THREADS.pack(0, MAIN_THREAD, 1) + thread
    return lifecycle_notice(0xc0, body) | dict(protocol=DBGP, direction='<<')


class RunHost(ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path, expected_input, after, *, disconnect=False, debug=None, release=False):
        self.stream = None
        self.quit = Event()
        self.input_pipe = Event()
        self.first_input = Event()
        self.status_requests = 0
        self.expected_input = expected_input
        self.after = after
        self.disconnect = disconnect
        self.release = release
        self.release_requests = []
        self.debug = debug
        self.debug_requests = []
        self.preload_requests = []
        self.preload_replies = {}
        self.kill_args = []
        self.forwarded = b''
        self.command_args = None
        self.host0 = Path(path).parent / 'host0'
        self.errors = []
        super().__init__(str(path), Handler)

    def emit(self, *records):
        self.stream.sendall(''.join(json.dumps(record) + '\n' for record in records).encode())

    def handle_error(self, request, client_address):
        self.errors.append(sys.exc_info()[1])


class Handler(StreamRequestHandler):
    def handle(self):
        command = self.rfile.readline().decode().rstrip('\n')
        if command == 'prepare-session-release':
            if not self.server.release:
                self.wfile.write(b'error session release requires an opted-in local registered host owned by this user\n')
                return
            self.server.release_requests.append(command)
            self.reply('session-release ready')
            release = self.rfile.readline().decode().rstrip('\n')
            if release:
                assert release == 'release-session' and self.server.command_args is not None
                self.server.release_requests.append(release)
                self.reply('session-release complete')
        elif command == 'events run':
            self.server.stream = self.request
            self.reply('events run')
            self.server.quit.wait(8)
        elif command == 'file-serving-root':
            self.reply(str(self.server.host0))
        elif command.startswith('file-serving-root '):
            self.server.host0 = Path(command.removeprefix('file-serving-root ').strip())
            self.reply(str(self.server.host0))
        elif command.startswith('target-submit '):
            args = json.loads(command.partition(' ')[2])
            if args[1] == 'kill':
                self.server.kill_args.append(args)
                if self.server.debug and self.server.debug.get('preload'):
                    self.server.preload_requests.append(tuple(args[1:]))
                self.reply('fixture-kill')
            elif args[1] in ('moduleload', 'modulestart'):
                self.preload_request(args[1:])
            else:
                self.server.command_args = args
                self.server.emit(*BEFORE)
                self.reply('fixture-launch')
        elif command == 'title-operation-status fixture-kill':
            self.reply(json.dumps(dict(done=True, success=True)))
        elif command.startswith('title-operation-status fixture-prx-'):
            self.reply(json.dumps(self.server.preload_replies[command.split()[-1]]))
        elif command.startswith('title-operation-status '):
            self.server.status_requests += 1
            if self.server.status_requests == 1:
                self.reply(json.dumps(dict(done=False)))
            else:
                if self.server.debug is None:
                    self.server.emit(*self.server.after)
                    if self.server.expected_input is None:
                        self.server.emit(EXIT)
                self.reply(json.dumps(dict(done=True, success=True, pid=PARENT, main_thread=MAIN_THREAD)))
                if self.server.disconnect:
                    self.server.stream.shutdown(socket.SHUT_WR)
        elif command == f'pipe {DBGP:#x}':
            self.dbgp()
        elif command == f'pipe {PROTOCOL_TTYP:#x}':
            self.reply(f'pipe {PROTOCOL_TTYP:#x}')
            self.server.input_pipe.set()
            while length := self.rfile.read(4):
                payload = self.rfile.read(struct.unpack('<I', length)[0])
                _, kind, _, pid, tid, tag, _, size = TTYP_PACKET.unpack_from(payload)
                data = payload[TTYP_PACKET.size:]
                assert kind == 0 and size == len(data)
                self.server.forwarded += data
                self.server.first_input.set()
                ack = TTYP_PACKET.pack(0, TTYP_ACK, 0, pid, tid, tag, 0, 0)
                self.wfile.write(struct.pack('<I', len(ack)) + ack)
                if self.server.forwarded == self.server.expected_input:
                    self.server.emit(EXIT)
        else:
            raise ValueError(f'Unexpected fixture command {command!r}')

    def reply(self, text):
        self.wfile.write(f'ok {text}\n'.encode())

    def native_reply(self, group, opcode, result=0, body=b''):
        packet = REPLY.pack(1, group, opcode, 0, 0, 0, result) + body
        self.wfile.write(struct.pack('<I', len(packet)) + packet)

    def preload_request(self, args):
        operation, pid, value = args
        assert self.server.debug.get('preload') and pid == hex(PARENT)
        self.server.preload_requests.append(tuple(args))
        failures = self.server.debug.get('preload_failure')
        token = f'fixture-prx-{len(self.server.preload_replies)}'
        code = 0x3000a if failures == (operation, value) else 0
        module = (0x4001f001 + len(self.server.preload_replies) if operation == 'moduleload' else int(value, 0))
        result = dict(done=True, success=not code, loadp_result=code)
        if not code:
            result.update(pid=PARENT, module=module)
            if operation == 'modulestart':
                self.server.emit(console(0, PARENT, f'initializer {value}\n'))
        self.server.preload_replies[token] = result
        self.reply(token)

    def dbgp(self):
        options = self.server.debug
        if options.get('busy'):
            self.wfile.write(b'error protocol already has a pipe client\n')
            return
        self.reply(f'pipe {DBGP:#x}')
        while length := self.rfile.read(4):
            message = self.rfile.read(struct.unpack('<I', length)[0])
            if message == PROCESS_LIST_REQUEST:
                self.server.debug_requests.append(('snapshot',))
                row = options.get('snapshot', process_record(PARENT))
                self.native_reply(PROCESS, 1, body=struct.pack('<I', 1) + row)
                continue
            version, group, op, _, pid = REQUEST.unpack_from(message)
            assert version == 1
            arguments = tuple(word[0] for word in struct.iter_unpack('<I', message[REQUEST.size:]))
            if options.get('preload'):
                self.server.preload_requests.append((group, op, pid, arguments))
                if group == THREAD:
                    assert arguments == (MAIN_THREAD,)
                    body = struct.pack('<III', pid, MAIN_THREAD, 16) if op == 0x10 else struct.pack('<II', pid, MAIN_THREAD)
                    self.native_reply(group, op + 1, body=body)
                    continue
            if (group, op) == (SYSTEM, 4):
                tid, count, *registers = arguments
                assert tid == MAIN_THREAD and count == len(registers)
                self.server.debug_requests.append(('registers', pid, count))
                if options.get('register_fallback') and count == len(SDK_REGISTER_NAMES):
                    self.native_reply(group, op + 1, 7)
                else:
                    values = b''.join(struct.pack('<I12x', register) for register in registers)
                    self.native_reply(group, op + 1, body=struct.pack('<III', pid, tid, count) + values)
                continue
            assert group == PROCESS
            self.server.debug_requests.append((op, pid, arguments))
            if op == 0x10:
                self.native_reply(SYSTEM, 0xc2, body=struct.pack('<IIQ', pid, MAIN_THREAD, 10))
                self.native_reply(group, op + 1, options.get('attach_result', 0))
            elif op == 0x20 and options.get('preload'):
                previous_resumes = [r for r in self.server.debug_requests if r[0] == 0x22]
                self.native_reply(group, op + 1, 0 if previous_resumes else PROCESS_SUSPENDED)
            elif op == 0x22:
                self.native_reply(group, op + 1, body=struct.pack('<II', pid, 0))
                if options.get('preload') and len([r for r in self.server.debug_requests if r[0] == 0x22]) == 1:
                    continue
                self.server.emit(*(self.server.after if pid == PARENT else options['after_child']))
            elif op == 0x12:
                self.native_reply(group, op + 1)
                if options.get('preload') and arguments == (1,):
                    self.server.emit(*self.server.after)
            else:
                raise ValueError(f'Unexpected fixture DBGP opcode {op:#x}')


@contextmanager
def fixture(expected_input=None, after=AFTER, *, disconnect=False, debug=None, release=False):
    with TemporaryDirectory(dir=runtime_temp_dir()) as directory:
        root = Path(directory)
        sock = root / 'sock'
        with RunHost(sock, expected_input, after, disconnect=disconnect, debug=debug, release=release) as host:
            thread = Thread(target=host.serve_forever, daemon=True)
            thread.start()
            try:
                yield root, host, [sys.executable, '-B', str(RUNNER), str(sock)]
            finally:
                host.quit.set()
                host.shutdown()
                thread.join(2)


class LaunchConsoleTests(unittest.TestCase):
    def test_psp2run_compat_absolute_self_and_application_arguments(self):
        with fixture(None, AFTER) as (root, host, exe):
            executable = root / 'host0' / 'app with spaces.self'
            executable.parent.mkdir()
            executable.touch()
            title_args = ['/w', '-r', '--elf', '--', 'with spaces', '', 'β']
            command = [*exe[:-1], '--psp2run-compat', '--socket', exe[-1], '/p', '/d', '/q']
            result = subprocess.run([*command, '--', str(executable), *title_args],
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 23, result.stderr)
            self.assertIn(b'current', result.stdout)
            self.assertEqual(host.command_args[1:], ['launch', 'host0:/app with spaces.self', *title_args])

    def test_psp2run_da_uses_one_prepared_session_and_requires_host_opt_in(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled), fixture(release=enabled) as (root, host, exe):
                executable = root / 'host0' / 'fixture.self'
                executable.parent.mkdir()
                executable.touch()
                result = subprocess.run([*exe[:-1], '--psp2run-compat', '--socket', exe[-1], '/da', '/w',
                                         '--', str(executable)], capture_output=True, timeout=5)
                if enabled:
                    self.assertEqual(result.returncode, 23, result.stderr)
                    self.assertEqual(host.command_args[1:], ['launch', 'host0:/fixture.self'])
                    self.assertEqual(host.release_requests, ['prepare-session-release', 'release-session'])
                else:
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(b'opted-in local registered host', result.stderr)
                    self.assertIsNone(host.command_args)

    def test_psp2run_da_leaves_the_borrowed_host_after_a_launch_error(self):
        with fixture(release=True) as (root, host, exe):
            missing = root / 'host0' / 'missing.self'
            missing.parent.mkdir()
            result = subprocess.run([*exe[:-1], '--psp2run-compat', '--socket', exe[-1], '/da', '/w',
                                     '--', str(missing)], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(host.release_requests, ['prepare-session-release'])
            self.assertIsNone(host.command_args)

    def test_psp2run_compat_wait_input_and_scope_mapping(self):
        output, errors = StringIO(), StringIO()
        output.reconfigure = errors.reconfigure = lambda **_options: None
        with patch('launch_console.run', return_value=0) as run:
            with (redirect_stdout(output), redirect_stderr(errors),
                  patch('launch_console.host_self_path', return_value=(Path('/tmp/a'), 'host0:/a')),
                  patch('psp2run_compat.sys.stdin', StringIO())):
                self.assertEqual(launch_main(['--psp2run-compat', '--socket', 'fixture.sock', '/c', '/i-', '/nr',
                                              '/y', '0000000032', '/z4', '/eone', '/e', '-two', 'a']), 0)
            args = run.call_args.args[0]
            self.assertFalse(args.spawn or args.reboot or args.keys)
            self.assertEqual((args.timeout, args.last_event_timeout, args.input, args.exit_on_text),
                             (32, 4, Path('-'), ['one', '-two']))
            run.reset_mock()
            with (redirect_stdout(output), redirect_stderr(errors),
                  patch('launch_console.legacy_target', return_value=('1' * 32, None)) as select_target,
                  patch('launch_console.managed_target', return_value=nullcontext(Path('fixture.sock'))) as connect,
                  patch('launch_console.host_self_path', return_value=(Path('/tmp/a'), 'host0:/a'))):
                self.assertEqual(launch_main(['--psp2run-compat', '--host0', '/tmp', '/tNamed kit', '/d', '/w',
                                              '/r0xFFFFFFFF', '/k', 'a', '/no-option']), 0)
            self.assertEqual(select_target.call_args.args[:2], ('Named kit', None))
            self.assertTrue(connect.call_args.kwargs['reboot'])
            self.assertTrue(connect.call_args.kwargs['force_connect'])
            self.assertEqual(run.call_args.args[0].arguments, ['/no-option'])

    def test_psp2run_compat_unmapped_connections_fail_before_running(self):
        cases = [
            (['--host0', '/tmp', '/w', 'a'], 'Never-disconnect mode requires'),
            (['--host0', '/tmp', '/d', 'a'], 'requires /w, /p, /c, or a timeout'),
            (['--socket', 'unused.sock', '/tOther', 'a'], 'require a scoped registered launch'),
            (['--socket', 'unused.sock', '/i-', 'a'], '/i requires /c'),
            (['--socket', 'unused.sock', '/aIgnored', 'a'], 'Stock /a never matches'),
            (['--socket', 'unused.sock', '/r0x100000000', 'a'], 'unsigned 32-bit suffix'),
            (['--socket', 'unused.sock', '/y0', 'a'], 'positive signed 32-bit seconds'),
        ]
        with patch('launch_console.run') as run, patch('launch_console.managed_target') as connect:
            for arguments, expected in cases:
                with self.subTest(arguments=arguments):
                    stderr = StringIO()
                    with redirect_stderr(stderr), self.assertRaises(SystemExit) as failure:
                        launch_main(['--psp2run-compat', *arguments])
                    self.assertEqual(failure.exception.code, 2)
                    self.assertIn(expected, stderr.getvalue())
            run.assert_not_called()
            connect.assert_not_called()

    def test_sdk_help_modes_and_standalone_aliases(self):
        cases = (
            (['--sdk-help'], {'full', 'compatibility'}),
            (['--sdk-help', 'full'], {'full'}),
            (['--sdk-help=compatibility'], {'compatibility'}),
        ) + tuple(([option], {'full', 'compatibility'}) for option in ('/?', '/help', '/h'))
        with patch('launch_console.run') as run, patch('launch_console.managed_target') as connect:
            for arguments, modes in cases:
                with self.subTest(arguments=arguments):
                    stdout, stderr = StringIO(), StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr), self.assertRaises(SystemExit) as exit_call:
                        launch_main(arguments)
                    self.assertEqual(exit_call.exception.code, 0)
                    self.assertEqual(stderr.getvalue(), '')
                    help_text = stdout.getvalue()
                    for mode in ('full', 'compatibility'):
                        self.assertEqual(f'psp2run {mode} mode' in help_text, mode in modes)
                    if 'full' in modes:
                        self.assertIn('/forceConnect', help_text)
                        self.assertIn('/prx:FILE', help_text)
                        self.assertIn('--mapping-file FILE', help_text)
                    if 'compatibility' in modes:
                        self.assertIn('/da', help_text)
                        self.assertIn('start the registered host with --allow-control-release.', help_text)
                        self.assertIn('/rNUMBER', help_text)
            run.assert_not_called()
            connect.assert_not_called()

    def test_sdk_help_switches_are_forwarded_after_the_title(self):
        stdout, stderr = StringIO(), StringIO()
        stdout.reconfigure = stderr.reconfigure = lambda **_options: None
        title_args = ['/?', '/help', '/h', '--sdk-help', 'full']
        with patch('launch_console.run', return_value=23) as run, redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(launch_main(['unused.sock', 'host0:/fixture.self', *title_args]), 23)
        self.assertEqual(run.call_args.args[0].arguments, title_args)
        self.assertEqual(stdout.getvalue(), '')

    def test_legacy_target_uses_name_environment_then_connected_and_available_rules(self):
        with fixture() as (root, _, exe):
            first, second = '1' * 32, '2' * 32
            path = root / 'registry.sqlite3'
            TargetRegistry(path).register([dict(hardware_id=first, name='First kit', host='one', port=8540, unit=1),
                                           dict(hardware_id=second, name=first, host='two', port=8540, unit=2)])
            with patch.dict(os.environ, {'PSP2TARGET': first}):
                self.assertEqual(legacy_target('', path), (second, None))
                self.assertEqual(legacy_target('First kit', path), (first, None))

            control = Path(exe[-1])
            active = dict(hardware_id=second, unit=2, file_serving_root=str(root))
            with (patch.dict(os.environ, {'PSP2TARGET': ''}),
                  patch('managed_target.target_sessions', return_value={second: [active]}) as sessions,
                  patch('managed_target.registered_target_state') as probe):
                self.assertEqual(legacy_target(None, path, control=control), (second, active))
                probe.assert_not_called()
                sessions.assert_called_once_with((control,), 5, details=True)
                probe.side_effect = [dict(connection_state_code=2), dict(connection_state_code=0)]
                self.assertEqual(legacy_target(None, path), (second, None))

    def test_legacy_runner_borrows_the_matching_control_socket(self):
        with fixture(b'', [console(0, PARENT, 'leave running\n')]) as (root, host, exe):
            stdout, stderr = StringIO(), StringIO()
            stdout.reconfigure = stderr.reconfigure = lambda **_options: None
            with (patch.dict(os.environ, {'SOCK': exe[-1]}),
                  patch('launch_console.legacy_target', return_value=('1' * 32, dict(file_serving_root=str(root)))),
                  patch('launch_console.managed_target') as managed, redirect_stdout(stdout), redirect_stderr(stderr)):
                result = launch_main(['--target', '--legacy-target', '--force-connect', '--exit-on-text', 'leave running',
                                      'host0:/fixture.self'])
            self.assertEqual(result, -1)
            self.assertEqual(host.command_args[1:], ['launch', 'host0:/fixture.self'])
            self.assertEqual(host.kill_args, [])
            managed.assert_not_called()

    def test_owned_pid_waits_for_a_matching_dbgp_replacement_start(self):
        process = OwnedProcess(PARENT)
        request = dict(kind='dbgp_process_load_exec', parent_pid=PARENT, pid=CHILD)
        process.observe(request)
        process.observe(dict(kind='dbgp_process_started', parent_pid=UNRELATED, pid=CHILD))
        self.assertEqual(process.pid, PARENT)
        process.observe(dict(kind='dbgp_process_load_exec_result', parent_pid=PARENT, pid=CHILD, result=2))
        process.observe(dict(kind='dbgp_process_started', parent_pid=PARENT, pid=CHILD))
        self.assertEqual(process.pid, PARENT)
        process.observe(request)
        process.observe(dict(kind='process_exit', pid=PARENT))
        process.observe(dict(kind='dbgp_process_started', parent_pid=PARENT, pid=CHILD))
        self.assertEqual(process.pid, CHILD)
        self.assertFalse(process.ended)
        process.observe(dict(kind='dbgp_process_exited', pid=CHILD))
        self.assertTrue(process.ended)

    def test_registered_foreground_owns_the_link_and_cleans_up_only_its_replacement(self):
        replacement = dict(kind='process_load_exec', pid=PARENT, replacement_pid=CHILD)
        after = [dict(kind='process_kill', pid=UNRELATED), replacement, console(0, CHILD, 'cleanup marker\n')]
        for wants_exit in (True, False):
            with self.subTest(wants_exit=wants_exit), fixture(None if wants_exit else b'', after) as (root, host, exe):
                scope, registry = [], root / 'registry.sqlite3'

                @contextmanager
                def connection(target, host0, database, *, reboot, force_connect, notify):
                    self.assertEqual((target, host0, database, reboot),
                                     ('' if wants_exit else 'Test Kit', root, registry, False))
                    self.assertEqual(force_connect, not wants_exit)
                    scope.append('opened')
                    if notify is not None:
                        notify('registered host opened')
                    try:
                        yield Path(exe[-1])
                    finally:
                        scope.append('closed')

                stdout, stderr = StringIO(), StringIO()
                stdout.reconfigure = stderr.reconfigure = lambda **_options: None
                args = ['--target'] if wants_exit else ['--target', 'Test Kit']
                args += ['--registry', str(registry), '--host0', str(root), '--reboot', '--no-reboot']
                transcript = root / 'scoped.xml'
                args += ['--log', str(transcript)]
                if not wants_exit:
                    args += ['--force-connect', '--no-progress', '--exit-on-text', 'cleanup marker']
                args += ['host0:/game.self']
                with (patch('launch_console.managed_target', connection), redirect_stdout(stdout),
                      redirect_stderr(stderr)):
                    self.assertEqual(launch_main(args), 23 if wants_exit else -1)
                self.assertEqual(scope, ['opened', 'closed'])
                self.assertEqual(stdout.getvalue(), '')
                self.assertEqual('registered host opened' in stderr.getvalue(), wants_exit)
                if not wants_exit:
                    self.assertIn('Launch observer ended with AbortString', stderr.getvalue())
                recorded = ElementTree.parse(transcript)
                self.assertEqual(recorded.findtext('options/target'), '' if wants_exit else 'Test Kit')
                self.assertEqual(recorded.findtext('options/reboot'), 'False')
                self.assertEqual(recorded.findtext('options/force_connect'), None if wants_exit else 'True')
                self.assertEqual(recorded.findtext('options/exit_behavior'), 'IfConnected')
                expected = [] if wants_exit else [['kill', hex(CHILD)]]
                self.assertEqual([request[1:] for request in host.kill_args], expected)
                self.assertFalse(host.errors)

    def test_registered_no_wait_modes_require_a_persistent_host_before_connecting(self):
        for option in ('--spawn', '--suspended'):
            with self.subTest(option=option):
                result = subprocess.run([sys.executable, '-B', str(RUNNER), '--target', 'Test Kit',
                                         '--host0', '/path/never-opened', option, 'host0:/game.self'],
                                        capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 2)
                self.assertIn(b'require an existing socket', result.stderr)

    def test_force_connect_requires_a_new_registered_host(self):
        result = subprocess.run([sys.executable, '-B', str(RUNNER), '/path/never-opened.sock',
                                 '--force-connect', 'host0:/game.self'], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b'--force-connect require a leading --target', result.stderr)

    def test_managed_target_passes_force_to_its_owned_registered_host(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            registry = root / 'registry.sqlite3'
            identity = '71' * 16
            TargetRegistry(registry).register([dict(hardware_id=identity, name='Kit', host='fixture.invalid',
                                                     port=8540, unit=7)])
            host = SimpleNamespace(poll=lambda: None, terminate=lambda: None, wait=lambda **_: 0)

            def start(command, *, stdout, stderr, start_new_session):
                self.assertEqual(command[command.index('--target') + 1], identity)
                self.assertEqual(command.count('--force-connect'), 1)
                stdout.write('connected to fixture\n')
                stdout.flush()
                return host

            with (patch('managed_target.subprocess.Popen', side_effect=start) as child,
                  patch('pathlib.Path.is_socket', return_value=True),
                  managed_target('Kit', root, registry, force_connect=True, notify=None) as control):
                self.assertEqual(control.name, 'control.sock')
                child.assert_called_once()

    def test_tcp_loading_connects_only_the_power_observer_before_opening_the_host(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            registry = root / 'registry.sqlite3'
            identity = '71' * 16
            TargetRegistry(registry).register([dict(hardware_id=identity, name='Kit', host='fixture.invalid',
                                                     port=8540, unit=7)])
            cp = Mock(unit=9, connected=True)
            cp.socket.getsockname.return_value = ('192.0.2.10', 44100)
            link = Mock()
            link.__enter__ = Mock(return_value=cp)
            link.__exit__ = Mock(return_value=False)
            loading = ColdLoadingReport(Path('-'), root / 'loading.jsonl')
            host = Mock()
            host.poll.return_value = None

            def start(command, *, stdout, stderr, start_new_session):
                link.__exit__.assert_called_once()
                self.assertEqual(command[command.index('--events') + 1], str(loading.title_events))
                stdout.write('connected to fixture\n')
                stdout.flush()
                return host

            with (patch('managed_target.NetworkLink', return_value=link),
                  patch('managed_target.execute_power', return_value=dict(commands=['on'],
                                                                            initial_state='off', state='on')) as power,
                  patch('managed_target.subprocess.Popen', side_effect=start),
                  patch('managed_target.connect', return_value=(Mock(), 'ok loadp open fixture')),
                  patch('pathlib.Path.is_socket', return_value=True),
                  managed_target('Kit', root, registry, reboot=True, notify=None, loading=loading)):
                cp.connect_notifications.assert_called_once_with(7, protocols=(), hardware_id=identity)
                cp.registered_unit.assert_not_called()
                power.assert_called_once_with(cp, 9, 'reboot', 60, observe_request=loading.power_request,
                                              observe_notice=loading.power_notice)
            host.terminate.assert_called_once_with()

    def test_live_loading_flushes_during_the_owned_load_and_before_launch_ack(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            report = ColdLoadingReport(Path('-'), root / 'completed.jsonl', live_path=root / 'live.jsonl')
            report.title_events = root / 'title-events.jsonl'
            report.title_events.touch()
            cp = Mock(unit=9, connected=True)
            cp.socket.getsockname.return_value = ('192.0.2.10', 44100)
            report.start(cp, 9)
            self.addCleanup(report.close_live)
            report.acknowledge_power(0x100, 17)
            report.power_notice(9, 0, bytes.fromhex('0204000001000000'))
            report.power_notice(9, 0, bytes.fromhex('0204000001010000'))
            report.power_request(0x100, 17)

            def live_rows():
                return [json.loads(line) for line in report.live_path.read_text().splitlines()]

            owned = dict(kind='target_operation_sdk_progress', queue='title', task='Loading', request_id=0,
                         id='owned', path='host0:fixture.self', operation='launch')
            final = json.dumps(dict(owned, phase='load_reply', percent=100))
            status_count = 0

            def command(_socket, request):
                nonlocal status_count
                if request.startswith('target-submit '):
                    self.assertEqual([row['percent'] for row in live_rows()], [0, 2, 50])
                    return owned['id']
                self.assertEqual(request, 'title-operation-status owned')
                status_count += 1
                if status_count == 1:
                    rows = [dict(owned, id='other', phase='process_loading', percent=99),
                            dict(owned, phase='start', percent=0), dict(owned, phase='target_ready', percent=50),
                            dict(owned, phase='process_loading', percent=58, native_percent=16)]
                    report.title_events.write_text(''.join(json.dumps(row) + '\n' for row in rows) + final[:12])
                    return '{"done":false}'
                with report.title_events.open('a') as file:
                    file.write(final[12:] + '\n')
                return '{"done":true,"success":true,"pid":327689,"id":"owned"}'

            def wait(_timeout):
                rows = live_rows()
                self.assertEqual([row['percent'] for row in rows], [0, 2, 50, 58])
                self.assertEqual(rows[-1]['id'], owned['id'])
                self.assertFalse(report.output.exists())
                return []

            with patch('launch_console.command', side_effect=command):
                managed_command('fixture.sock', SimpleNamespace(read=wait), 'launch', ['host0:/fixture.self'],
                                2, loading=report)
            live = live_rows()
            self.assertEqual([row['percent'] for row in live], [0, 2, 50, 58, 100])
            self.assertEqual([row['id'] for row in live[-2:]], [owned['id'], owned['id']])
            self.assertEqual(len({row['loading_id'] for row in live}), 1)
            self.assertFalse(report.output.exists())
            report.write()
            completed = [json.loads(line) for line in report.output.read_text().splitlines()]
            self.assertEqual([(row['phase'], row['percent']) for row in live],
                             [(row['phase'], row['percent']) for row in completed])
            report.close_live()

    def test_debug_takes_dbgp_lease_before_issuing_a_create_only_launch(self):
        with fixture(debug={'busy': True}) as (_, host, exe):
            result = subprocess.run([*exe, '--debug', 'host0:/game.self'],
                                    capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b'already has a pipe client', result.stderr)
            self.assertIsNone(host.command_args)
            self.assertFalse(host.errors)
        with fixture(debug={'attach_result': 0x20052}) as (_, host, exe):
            result = subprocess.run([*exe, '--debug', 'host0:/game.self'],
                                    capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b'0x20052', result.stderr)
            self.assertEqual(host.command_args[1], 'launch-suspended')
            self.assertEqual(host.debug_requests, [(0x10, PARENT, (4,))])
            self.assertFalse(host.errors)

    def test_debug_create_only_combination_detaches_without_resuming_the_entry_thread(self):
        with fixture(debug={}) as (_, host, exe):
            result = subprocess.run([*exe, '--debug', '--suspended', 'host0:/game.self'],
                                    capture_output=True, timeout=8)
            self.assertEqual((result.returncode, result.stderr), (0, b''))
            self.assertEqual(host.debug_requests, [(0x10, PARENT, (4,)), (0x12, PARENT, (0,))])
            self.assertFalse(host.errors)

    def test_prx_preload_loads_all_then_starts_all_while_the_main_thread_is_held(self):
        paths = ('host0:/first file.suprx', 'host0:/second.suprx')
        main = console(0, PARENT, 'title main\n')
        exit_record = dict(kind='process_exit', pid=PARENT, exit_code=23)
        for flags in ([], ['--debug'], ['--suspended']):
            with self.subTest(flags=flags), fixture(after=[main, exit_record], debug={'preload': True}) as (root, host, exe):
                xml = root/'prx.xml'
                result = subprocess.run([*exe, *flags, '--console', 'stdonly', '--log', str(xml),
                                         '--prx', paths[0], '--prx', paths[1], 'host0:/game.self'],
                                        capture_output=True, timeout=8)
                suspended = '--suspended' in flags
                expected = b'parent\ninitializer 0x4001f001\ninitializer 0x4001f002\n'
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (0 if suspended else 23, expected if suspended else expected + b'title main\n', b''))
                self.assertEqual(host.command_args[1:], ['launch-suspended', 'host0:/game.self'])
                commands = [(PROCESS, 0x10, PARENT, (4,)), (PROCESS, 0x20, PARENT, ()),
                            (THREAD, 0x10, PARENT, (MAIN_THREAD,)), (PROCESS, 0x22, PARENT, (0,)),
                            ('moduleload', hex(PARENT), paths[0]), ('moduleload', hex(PARENT), paths[1]),
                            ('modulestart', hex(PARENT), '0x4001f001'), ('modulestart', hex(PARENT), '0x4001f002'),
                            (PROCESS, 0x20, PARENT, ()), (THREAD, 0x12, PARENT, (MAIN_THREAD,))]
                if '--debug' in flags:
                    commands.append((PROCESS, 0x22, PARENT, (0,)))
                else:
                    commands.append((PROCESS, 0x12, PARENT, (int(not suspended),)))
                self.assertEqual(host.preload_requests, commands)
                self.assertEqual([node.text for node in ElementTree.parse(xml).findall('options/prxs/prx')], list(paths))
                self.assertFalse(host.kill_args)
                self.assertFalse(host.errors)

    def test_prx_errors_kill_only_the_acknowledged_title_before_releasing_its_main_thread(self):
        for operation, value in (('moduleload', 'host0:/module.suprx'), ('modulestart', '0x4001f001')):
            with self.subTest(operation=operation), fixture(
                    debug={'preload': True, 'preload_failure': (operation, value)}) as (_, host, exe):
                result = subprocess.run([*exe, '--prx', 'host0:/module.suprx', 'host0:/game.self'],
                                        capture_output=True, timeout=8)
                self.assertEqual(result.returncode, 1)
                self.assertIn(operation.encode(), result.stderr)
                self.assertIn(b'LOADP 0x3000a', result.stderr)
                self.assertEqual([job[1:] for job in host.kill_args], [['kill', hex(PARENT)]])
                self.assertEqual(host.preload_requests[-3:], [(operation, hex(PARENT), value),
                    ('kill', hex(PARENT)), (PROCESS, 0x12, PARENT, (0,))])
                self.assertNotIn((THREAD, 0x12, PARENT, (MAIN_THREAD,)), host.preload_requests)
                self.assertFalse(host.errors)

    def test_debug_resumes_the_loadp_main_tid_and_only_the_confirmed_replacement(self):
        after = [dict(kind='dbgp_process_load_exec', parent_pid=UNRELATED, pid=UNRELATED + 1),
                 dict(kind='dbgp_process_started', parent_pid=PARENT, pid=CHILD),
                 dict(kind='dbgp_process_load_exec', parent_pid=PARENT, pid=CHILD),
                 dict(kind='dbgp_process_started', parent_pid=UNRELATED, pid=CHILD),
                 dict(kind='dbgp_process_started', parent_pid=PARENT, pid=CHILD),
                 dict(kind='process_exit', pid=PARENT, exit_code=71),
                 dict(kind='process_load_exec', pid=PARENT, replacement_pid=CHILD)]
        child = [console(0, CHILD, 'replaced\n'), dict(kind='dbgp_process_exited', pid=CHILD, exit_code=23)]
        with fixture(after=after, debug={'after_child': child}) as (_, host, exe):
            result = subprocess.run([*exe, '--debug', '--console', 'stdonly', 'host0:/game.self'],
                                    capture_output=True, timeout=8)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (23, b'parent\nreplaced\n', b''))
            self.assertEqual(host.debug_requests, [(0x10, PARENT, (4,)), (0x22, PARENT, (1, MAIN_THREAD)),
                                                   (0x10, CHILD, (4,)), (0x22, CHILD, (0,))])
            self.assertFalse(host.errors)

    def test_kill_requires_opt_in_owned_stop_and_a_fresh_matching_process_snapshot(self):
        for attributes, kill in ((0x30001, True), (0x30003, False), (0x10001, False)):
            with self.subTest(attributes=attributes), fixture(
                    after=[stop(UNRELATED), stop(PARENT)],
                    debug={'snapshot': process_record(PARENT, attributes)}) as (root, host, exe):
                log = root/'debug.xml'
                args = ['--debug', '--kill', '--log', str(log), 'host0:/game.self']
                result = subprocess.run([*exe, *args], capture_output=True, timeout=8)
                self.assertEqual(result.returncode, 255)
                self.assertEqual(host.command_args[1], 'launch-suspended')
                self.assertEqual([job[1:] for job in host.kill_args], [['kill', hex(PARENT)]] if kill else [])
                self.assertEqual(host.debug_requests,
                                 [(0x10, PARENT, (4,)), (0x22, PARENT, (1, MAIN_THREAD)),
                                  ('snapshot',), (0x12, PARENT, (0,))])
                self.assertEqual(b'owned native stop no longer matches' in result.stderr, not kill)
                self.assertIn(b'Launch observer ended with StopNotification', result.stderr)
                xml = ElementTree.parse(log)
                self.assertEqual([e.text for e in xml.findall('command_line/arg')], [exe[-1], *args])
                self.assertEqual(xml.findtext('options/debug'), 'True')
                self.assertEqual(xml.findtext('options/kill_on_exception'), 'True')
                self.assertEqual(xml.findtext('exit_reason'), 'StopNotification')
                self.assertFalse(host.errors)
        with fixture() as (_, host, exe):
            result = subprocess.run([*exe, '--kill', 'host0:/game.self'], capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b'--kill requires --debug', result.stderr)
            self.assertIsNone(host.command_args)
            self.assertFalse(host.errors)

    def test_kill_ignores_unrelated_native_stops_and_incomplete_selected_records(self):
        with fixture(after=[stop(UNRELATED), dict(kind='dbgp_stop', pid=PARENT)], debug={}) as (_, host, exe):
            result = subprocess.run([*exe, '--debug', '--kill', 'host0:/game.self'],
                                    capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 255)
            self.assertIn(b'owned native stop no longer matches', result.stderr)
            self.assertEqual(host.debug_requests,
                             [(0x10, PARENT, (4,)), (0x22, PARENT, (1, MAIN_THREAD)), (0x12, PARENT, (0,))])
            self.assertFalse(host.kill_args)
            self.assertFalse(host.errors)

    def test_stop_report_keeps_native_payload_and_reads_only_the_matching_owned_threads(self):
        with fixture(after=[stop(UNRELATED), stop(PARENT)], debug={'register_fallback': True}) as (root, host, exe):
            report = root / 'stopped.json'
            result = subprocess.run([*exe, '--debug', '--kill', '--stop-report', str(report),
                                     'host0:/game.self'], capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 255)
            self.assertEqual(result.stdout, b'')
            observed = json.loads(report.read_bytes())
            self.assertEqual(observed['native_stop'], stop(PARENT))
            self.assertTrue(observed['matches_live_process'])
            registers, = observed['register_snapshots']
            self.assertEqual(registers['thread_id'], MAIN_THREAD)
            self.assertEqual(registers['registers']['REG_USR15'], struct.pack('<I12x', 0x1000f).hex())
            self.assertEqual(registers['registers']['REG_NEON15'], struct.pack('<I12x', 0x6000f).hex())
            self.assertNotIn('REG_FPEXC', registers['registers'])
            self.assertEqual(host.debug_requests[2:-1], [('snapshot',), ('registers', PARENT, len(SDK_REGISTER_NAMES)),
                                                         ('registers', PARENT, 35), ('snapshot',)])
            self.assertEqual([job[1:] for job in host.kill_args], [['kill', hex(PARENT)]])
            self.assertFalse(host.errors)
        with fixture(after=[stop(PARENT)], debug={'snapshot': process_record(PARENT, 0x30003)}) as (root, host, exe):
            report = root / 'stale.json'
            result = subprocess.run([*exe, '--debug', '--stop-report', str(report), 'host0:/game.self'],
                                    capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 255)
            observed = json.loads(report.read_bytes())
            self.assertFalse(observed['matches_live_process'])
            self.assertEqual(observed['register_snapshots'], [])
            self.assertEqual(host.debug_requests[2:], [('snapshot',), (0x12, PARENT, (0,))])
            self.assertFalse(host.errors)

    def test_selected_pid_follows_replacement_and_xml_transcript_records_all_streams(self):
        with fixture() as (root, host, exe):
            log = root / 'transcript.XML'
            result = subprocess.run([*exe, '--console', 'stdonly', '--log', str(log),
                                     'host0:/game.self', '-titleid', 'GTEST0001'],
                                    capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (23, b'parent\ncurrent\n', b'stderr\n'))
            self.assertEqual(host.command_args[1:], ['launch', 'host0:/game.self', '-titleid', 'GTEST0001'])
            self.assertTrue(log.read_bytes().startswith(b'<?xml'))
            transcript = ElementTree.parse(log).getroot()
            self.assertEqual([node.text.strip() for node in transcript.findall('chunk/text')],
                             ['parent', 'unrelated', 'old', 'current', 'stderr', 'user', 'cp'])
            self.assertEqual(transcript.findtext('exit_code'), '23')
            self.assertEqual([node.text for node in transcript.findall('options/command_line/arg')],
                             ['-titleid', 'GTEST0001'])
            self.assertFalse(host.errors)

    def test_spawn_and_suspended_wait_for_their_native_launch_result_only(self):
        for flag, operation in (('--spawn', 'launch'), ('--suspended', 'launch-suspended')):
            with self.subTest(flag=flag), fixture(expected_input=b'no input') as (root, host, exe):
                log = root / 'no-wait.xml'
                result = subprocess.run([*exe, flag, '--console', 'stdonly', '--log', str(log),
                                         '--input', '-', 'host0:/game.self'], input=b'ignored\n',
                                        capture_output=True, timeout=5)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (0, b'parent\ncurrent\n', b'stderr\n'))
                self.assertEqual(host.command_args[1], operation)
                self.assertGreaterEqual(host.status_requests, 2)
                self.assertFalse(host.input_pipe.is_set())
                transcript = ElementTree.parse(log).getroot()
                self.assertEqual(transcript.findtext('options/' + flag[2:]), 'True')
                self.assertIsNone(transcript.find('exit_reason'))
                self.assertFalse(host.errors)

    def test_self_launch_passes_thread_overrides_with_appmgr_mapping(self):
        with fixture() as (root, host, exe):
            result = subprocess.run([
                *exe, '--suspended', '--priority', '123', '--stack-size', '0x60000',
                '--working-directory', 'host0:/app', '--mapping-file', 'host0:/fixture.psp2path',
                'host0:/fixture.self', '--priority', 'app argument',
            ], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            _, operation, *params, options = host.command_args
            self.assertEqual(operation, 'launch-suspended')
            self.assertEqual(params, ['host0:/fixture.self', '--priority', 'app argument'])
            packet = loadp_command(operation, params, options=options)
            self.assertEqual(struct.unpack_from('<BBH5I', packet),
                             (3, 0, 0, 0x600, 0, 123, 0x60000, 2))
            appmgr = struct.pack('<I1024s1024s16x', 0x814, b'host0:/fixture.psp2path', b'host0:/app')
            self.assertTrue(packet.endswith(appmgr))
            self.assertFalse(host.errors)

    def test_raw_device_keeps_a_title_shaped_self_and_host_relative_app_options(self):
        with fixture() as (root, host, exe):
            result = subprocess.run([
                *exe, '--suspended', '--device', 'raw', '--priority', '123',
                '--working-directory', 'work dir', '--mapping-file', '/launch/maps/test.psp2path',
                'VSDK00007', 'app argument',
            ], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            _, operation, *params, options = host.command_args
            self.assertEqual(params, ['VSDK00007', 'app argument'])
            self.assertTrue(options['raw_path'])
            packet = loadp_command(operation, params, options=options)
            self.assertEqual(struct.unpack_from('<BBH5I', packet), (3, 0, 0, 0x200, 0, 123, 0, 1))
            appmgr = struct.pack('<I1024s1024s16x', 0x814, b'host0:/launch/maps/test.psp2path', b'host0:work dir')
            self.assertTrue(packet.endswith(appmgr))
            self.assertFalse(host.errors)

    def test_load_process_ex_argument_string_keeps_windows_tokens_in_the_loadp_packet(self):
        line = r'  --name "player name" "" "say \"hi\"" "C:\a b\\"' + ' 音\u3000'
        expected = ['--name', 'player name', '', 'say "hi"', 'C:\\a b\\', '音\u3000']
        for action, flags in (('--spawn', 2), ('--suspended', 3)):
            with self.subTest(action=action), fixture() as (root, host, exe):
                target = 'host0:/fixture.self'
                result = subprocess.run([*exe, action, '--priority', '123', '--stack-size', '0x60000',
                                         '--working-directory', 'work dir', '--mapping-file', 'fixture.psp2path',
                                         '--sdk-args', line, target], capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                _, operation, *params, options = host.command_args
                self.assertEqual(params, [target, *expected])
                encoded = bytearray(struct.pack('<BBH5I', flags, 0, 0, 0x600, 0, 123, 0x60000, len(expected)))
                for value in (target, *expected):
                    data = value.encode('utf-8') + b'\0'
                    encoded += struct.pack('<I', len(data)) + data + bytes(-len(data) % 4)
                encoded += struct.pack('<I1024s1024s16x', 0x814, b'host0:fixture.psp2path', b'host0:work dir')
                self.assertEqual(loadp_command(operation, params, options=options), encoded)
                self.assertFalse(host.errors)

    def test_load_process_ex_empty_and_conflicting_argument_sources(self):
        with fixture() as (root, host, exe):
            target = 'host0:/fixture.self'
            result = subprocess.run([*exe, '--spawn', '--sdk-args=', target], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(host.command_args[1:], ['launch', target])
            original = host.command_args
            result = subprocess.run([*exe, '--spawn', '--sdk-args=', target, 'title argument'],
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b'--sdk-args cannot be combined', result.stderr)
            self.assertEqual(host.command_args, original)
            self.assertFalse(host.errors)

    def test_rejects_invalid_thread_overrides_before_opening_the_owner(self):
        with TemporaryDirectory(dir=runtime_temp_dir()) as temp:
            exe = [sys.executable, '-B', str(RUNNER), str(Path(temp) / 'unused.sock')]
            cases = [('--priority', '63', 'host0:/fixture.self', b'priority must be in 64..191'),
                     ('--stack-size', '0x100001', 'host0:/fixture.self', b'stack size must be in'),
                     ('--priority', '123', 'VSDK00007', b'require a SELF path')]
            for flag, value, target, diagnostic in cases:
                with self.subTest(flag=flag, value=value, target=target):
                    result = subprocess.run([*exe, flag, value, target], capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn(diagnostic, result.stderr)

    def test_host_path_uses_current_or_selected_root_and_preserves_arguments(self):
        with fixture() as (root, host, exe):
            original = host.host0
            original.mkdir()
            outside = root / 'outside.self'
            outside.write_bytes(b'fixture')
            link = original / 'escape.self'
            link.symlink_to(outside)
            result = subprocess.run([*exe, '--spawn', '--host-path', str(link)], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b'under the active host0 root', result.stderr)
            self.assertIsNone(host.command_args)

            selected = root / ('new root' if os.name == 'nt' else 'new root ')
            executable = selected / 'app' / 'some game.self'
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b'fixture')
            transcript_path = root / 'host-path.xml'
            result = subprocess.run([*exe, '--host-path', '--fsroot', str(selected), '--log', str(transcript_path),
                                     '--spawn', str(executable), 'argument with spaces'],
                                    capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stderr), (0, b''))
            self.assertEqual(host.host0, selected.resolve())
            self.assertEqual(host.command_args[1:], ['launch', 'host0:/app/some game.self', 'argument with spaces'])
            transcript = ElementTree.parse(transcript_path)
            self.assertEqual(transcript.findtext('options/executable'), str(executable.resolve()))
            self.assertEqual(transcript.findtext('options/fsroot'), str(selected.resolve()))
            self.assertFalse(host.errors)

    def test_explicit_sdk_devices_select_the_native_executable_and_transcript_device(self):
        for device, target, expected in (('sd0', '/sample.self', 'sd0:/sample.self'),
                                          ('sd0', 'sd0:/sample.self', 'sd0:/sample.self'),
                                          ('raw', 'host0:/sample.self', 'host0:/sample.self'),
                                          ('host0', 'sample.self', 'host0:/sample.self')):
            with self.subTest(device=device, target=target), fixture() as (root, host, exe):
                log = root / 'launch.xml'
                if device == 'host0':
                    host.host0.mkdir()
                    source = host.host0 / target
                    source.write_bytes(b'fixture')
                    target = str(source)
                result = subprocess.run([*exe, '--device', device, '--log', str(log),
                                         target, 'first argument'], capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 23, result.stderr)
                self.assertEqual(host.command_args[1:], ['launch', expected, 'first argument'])
                transcript = ElementTree.parse(log)
                self.assertEqual(transcript.findtext('options/device'), 'DEVICE_' + device.upper())
                self.assertEqual(transcript.findtext('options/exit_behavior'), 'Never')

    def test_native_exit_takes_priority_over_stop_kill_error_and_text_in_one_batch(self):
        batch = [dict(kind='dbgp_stop', pid=PARENT), dict(kind='process_kill', pid=PARENT),
                 dict(kind='target_system_error'), console(0, PARENT, 'end here'),
                 dict(kind='dbgp_process_exited', pid=PARENT, exit_code=41)]
        with fixture(expected_input=b'no input', after=batch) as (root, host, exe):
            log = root/'priority.xml'
            result = subprocess.run([*exe, '--exit-on-text', 'end here', '--log', str(log),
                                     'host0:/game.self'], capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stderr), (41, b''))
            transcript = ElementTree.parse(log)
            self.assertEqual(transcript.findtext('exit_reason'), 'ProcessExit')
            self.assertEqual(transcript.findtext('exit_code'), '41')
            self.assertFalse(host.errors)

    def test_dbgp_replacement_does_not_change_console_pid_until_loadp(self):
        batch = [dict(kind='dbgp_process_load_exec', parent_pid=PARENT, pid=CHILD),
                 dict(kind='process_exit', pid=PARENT, exit_code=71),
                 console(0, CHILD, 'early child\n'), console(0, PARENT, 'parent before loadp\n'),
                 dict(kind='process_load_exec', pid=PARENT, replacement_pid=CHILD),
                 console(0, CHILD, 'child after loadp\n'),
                 dict(kind='dbgp_process_load_exec_result', parent_pid=UNRELATED, pid=UNRELATED, result=2),
                 dict(kind='dbgp_process_exited', pid=CHILD, exit_code=28)]
        with fixture(expected_input=b'no input', after=batch) as (_, host, exe):
            result = subprocess.run([*exe, '--console', 'process', 'host0:/game.self'],
                                    capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (28, b'parent\nparent before loadp\nchild after loadp\n', b''))
            self.assertFalse(host.errors)

    def test_selected_native_stop_and_load_exec_failure_report_wait_reasons(self):
        for batch, reason in (([dict(kind='dbgp_stop', pid=UNRELATED), dict(kind='dbgp_stop', pid=PARENT)],
                               'StopNotification'),
                              ([dict(kind='dbgp_process_load_exec', parent_pid=PARENT, pid=CHILD),
                                dict(kind='dbgp_process_load_exec_result', parent_pid=PARENT, pid=CHILD,
                                     result=0x3000b)], 'TargetError')):
            with self.subTest(reason=reason), fixture(expected_input=b'no input', after=batch) as (root, host, exe):
                log = root/'run.xml'
                result = subprocess.run([*exe, '--log', str(log), 'host0:/game.self'],
                                        capture_output=True, timeout=5)
                self.assertEqual((result.returncode, result.stderr),
                                 (255, f'Launch observer ended with {reason}\n'.encode()))
                self.assertEqual(ElementTree.parse(log).findtext('exit_reason'), reason)
                self.assertFalse(host.errors)

    def test_disconnect_finishes_the_xml_report(self):
        with fixture(expected_input=b'no input', after=[], disconnect=True) as (root, host, exe):
            log = root/'run.xml'
            result = subprocess.run([*exe, '--log', str(log), 'host0:/game.self'], capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stderr),
                             (255, b'Launch observer ended with TargetError\n'))
            self.assertEqual(ElementTree.parse(log).findtext('exit_reason'), 'TargetError')
            self.assertFalse(host.errors)

    def test_idle_deadline_counts_stock_console_and_native_activity_classes(self):
        for mode in ('none', 'stdonly'):
            with self.subTest(mode=mode):
                host, target = socket.socketpair()
                with host, target:
                    args = SimpleNamespace(console=mode, last_event_timeout=3)
                    events = RunEvents(host, args, 10)

                    def emit(at, *records):
                        target.sendall(''.join(json.dumps(row) + '\n' for row in records).encode())
                        with patch('launch_console.time.monotonic', return_value=at):
                            self.assertEqual(len(events.read(0)), len(records))

                    emit(11, console(1, UNRELATED, 'unselected'), dict(kind='process_loading'))
                    self.assertEqual(events.last_event, 10 if mode == 'none' else 11)
                    events.watch_activity = True
                    emit(12, dict(kind='module_loading'), dict(kind='dbgp_thread_created', pid=UNRELATED))
                    self.assertEqual(events.last_event, 12)
                    emit(13, dict(kind='process_load_exec_failed'), dict(kind='dbgp_coredump_progress'))
                    self.assertEqual(events.last_event, 12)
                    with patch('launch_console.time.monotonic', return_value=14.9):
                        self.assertAlmostEqual(events.remaining(None), .1)
                        self.assertAlmostEqual(events.remaining(14.95), .05)
                    with patch('launch_console.time.monotonic', return_value=15):
                        self.assertEqual(events.remaining(None), 0)

    def test_xml_stdout_selects_all_streams_and_user_text_selects_user_ports(self):
        with fixture() as (_, host, exe):
            result = subprocess.run([*exe, '--tty-format', 'xml', 'host0:/game.self'],
                                    capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stderr), (23, b''))
            self.assertTrue(result.stdout.startswith(b'\xef\xbb\xbf<?xml'))
            xml = ElementTree.fromstring(result.stdout)
            self.assertEqual(len(xml.findall('chunk')), 7)
            self.assertEqual(xml.findall('chunk/stream')[-1].text, 'STREAM_CP')
            self.assertFalse(host.errors)
        with fixture() as (_, host, exe):
            result = subprocess.run([*exe, '--console', 'user', 'host0:/game.self'], capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (23, b'parent\nold\ncurrent\nuser\n', b'unrelated\nstderr\n'))
            self.assertFalse(host.errors)

    def test_all_text_mode_and_explicit_csv_file(self):
        with fixture() as (root, host, exe):
            log = root / 'all.xml'
            result = subprocess.run([*exe, '--console', 'all', '--log', str(log), '--log-format', 'csv',
                                     'host0:/game.self'], capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (23, b'parent\nold\ncurrent\nuser\ncp\n', b'unrelated\nstderr\n'))
            self.assertTrue(log.read_bytes().startswith(b'Sink ID, Process ID, Thread ID, Time (Ticks), Text\r\n'))
            self.assertFalse(host.errors)

    def test_exit_text_matches_console_chunks_only_within_the_same_stream(self):
        after = [console(0, PARENT, 'split-'), console(1, PARENT, 'marker'), console(0, PARENT, 'marker')]
        with fixture(after=after) as (root, host, exe):
            log = root / 'run.xml'
            result = subprocess.run([*exe, '--exit-on-text', 'split-marker', '--log', str(log),
                                     'host0:/game.self'], capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout), (255, b''))
            self.assertEqual(result.stderr, b'Launch observer ended with AbortString\n')
            xml = ElementTree.parse(log)
            self.assertEqual(len(xml.findall('chunk')), 5)
            self.assertEqual(xml.findtext('exit_reason'), 'AbortString')
            self.assertFalse(host.errors)

    def test_file_input_normalizes_unicode_lines_and_csv_stdout_records_all_streams(self):
        expected = 'λ\r\nsecond\r\nlast\r\n'.encode()
        with fixture(expected) as (root, host, exe):
            text = root / 'input.txt'
            text.write_bytes('λ\nsecond\r\nlast'.encode('utf-16'))
            result = subprocess.run([*exe, '--console', 'stdonly', '--input', str(text),
                                     '--tty-format', 'csv', 'host0:/game.self'],
                                    capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stderr), (23, b''))
            self.assertIn(b'STREAM_CP,0,2,10,"cp\n"\r\n', result.stdout)
            self.assertIn(b'STREAM_STDERR,209715,2,10,"unrelated\n"\r\n', result.stdout)
            self.assertEqual(host.forwarded, expected)
            self.assertFalse(host.errors)

    def test_target_exit_during_input_helper_finalization_keeps_stderr_quiet(self):
        with fixture(b'final\r\n') as (root, host, exe):
            marker = root / 'finalizing'
            source = root / 'input.txt'
            source.write_text('final', encoding='utf-8')
            (root / 'sitecustomize.py').write_text("""\
import atexit
import os
from pathlib import Path
import sys
import time

if Path(sys.argv[0]).name == 'console_input.py':
    @atexit.register
    def hold_at_shutdown():
        Path(os.environ['INPUT_FINALIZER']).touch()
        time.sleep(3)
""", encoding='utf-8')
            original_emit = host.emit

            def emit(*records):
                if records == (EXIT,):
                    deadline = time.monotonic() + 2
                    while not marker.exists() and time.monotonic() < deadline:
                        time.sleep(.005)
                    self.assertTrue(marker.exists(), 'Input helper did not start Python finalization')
                original_emit(*records)

            pythonpath = os.pathsep.join(filter(None, (str(root), os.environ.get('PYTHONPATH'))))
            env = dict(os.environ, PYTHONPATH=pythonpath, INPUT_FINALIZER=str(marker))
            with patch.object(host, 'emit', side_effect=emit):
                result = subprocess.run([*exe, '--input', str(source), 'host0:/game.self'],
                                        env=env, capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stderr), (23, b''))
            self.assertEqual(host.forwarded, b'final\r\n')
            self.assertFalse(host.errors)

    def test_piped_input_and_absolute_observation_timeout(self):
        with fixture(b'input\r\n') as (_, host, exe):
            result = subprocess.run([*exe, '--console', 'process', '--input', '-', 'host0:/game.self'],
                                    input=b'input', capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (23, b'parent\ncurrent\nuser\n', b'stderr\n'))
            self.assertEqual(host.forwarded, b'input\r\n')
            self.assertFalse(host.errors)
        with fixture(b'not sent') as (_, host, exe):
            result = subprocess.run([*exe, '--timeout', '.1', 'host0:/game.self'], capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (255, b'', b'Launch observer ended with Timeout\n'))
            self.assertFalse(host.errors)

    def test_early_exit_does_not_open_shared_input(self):
        with fixture() as (root, host, exe):
            text = root / 'input.txt'
            text.write_text('do not send\n')
            result = subprocess.run([*exe, '--input', str(text), 'host0:/game.self'],
                                    capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stderr), (23, b''))
            self.assertFalse(host.input_pipe.is_set())
            self.assertFalse(host.errors)

    @unittest.skipIf(pty is None or termios is None, 'requires POSIX pty and termios')
    def test_key_input_arrives_before_exit_and_restores_terminal(self):
        expected = b'x\x08\r\n'
        with fixture(expected) as (_, host, exe):
            master, slave = pty.openpty()
            try:
                original = termios.tcgetattr(slave)
                child = subprocess.Popen([*exe, '--keys', 'host0:/game.self'], stdin=slave,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    self.assertTrue(host.input_pipe.wait(2))
                    self.assertNotEqual(termios.tcgetattr(slave), original)
                    os.write(master, b'x')
                    self.assertTrue(host.first_input.wait(2))
                    self.assertEqual(host.forwarded, b'x')
                    os.write(master, b'\x7f\r')
                    stdout, stderr = child.communicate(timeout=5)
                    self.assertEqual((child.returncode, stdout, stderr), (23, b'', b''))
                    self.assertEqual(host.forwarded, expected)
                    restored = termios.tcgetattr(slave)
                    restored[3] &= ~getattr(termios, 'PENDIN', 0)
                    original[3] &= ~getattr(termios, 'PENDIN', 0)
                    self.assertEqual(restored, original)
                    self.assertFalse(host.errors)
                finally:
                    if child.poll() is None:
                        with suppress(ProcessLookupError):
                            child.terminate()
                        child.communicate(timeout=4)
            finally:
                os.close(master)
                os.close(slave)
