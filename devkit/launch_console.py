#!/usr/bin/env python3
"""Launch a DevKit title and follow its native output through a control socket."""
import argparse
from contextlib import closing, contextmanager, ExitStack, nullcontext, suppress
from datetime import datetime, timedelta
import json
import math
import os
from pathlib import Path
from secrets import token_hex
from select import select
import signal
import subprocess
import sys
from tempfile import SpooledTemporaryFile
import time
from xml.etree import ElementTree

try:
    import termios
except ImportError:
    termios = None

from console_output import ConsoleWriter
from dbgp import ATTACH_STOP_ON_APP_MGR_LOAD_EXEC, DBGP, KERNEL_PID, DbgpError, DebugPort
from deci4p_client import Pipe, connect, control_reply, subscribe
from host_compat import normalize_socket_argv
from loading_progress import ColdLoadingReport
from managed_target import legacy_target, managed_target
from psp2ctrl_args import split_load_process_args
from process_snapshot import sdk_thread_registers, snapshot
from psp2run_compat import compatibility_arguments
from psp2run_help import HELP_ALIASES, MODES as HELP_MODES, SdkHelp
from title_lifecycle import LOAD_DEVICE_PREFIX, command, loadp_is_title, validate_load_thread_overrides


MODES = {'none': 'None', 'user': 'User', 'process': 'Debug', 'stdonly': 'StdOnly', 'all': 'All'}
WAIT_PRIORITY = {name: index for index, name in enumerate((
    'ProcessExit', 'TargetError', 'ProcessKilled', 'StopNotification', 'AbortString', 'Timeout'))}
LOADING_ACTIVITY = {'process_created', 'process_exit', 'process_kill', 'process_loading', 'process_load_exec',
                    'module_loaded', 'module_unloaded', 'module_loading'}
DEBUG_ACTIVITY = {'dbgp_process_started', 'dbgp_process_exited', 'dbgp_process_killed', 'dbgp_process_load_exec',
                  'dbgp_stop', 'dbgp_thread_created', 'dbgp_thread_exited', 'dbgp_module_loaded',
                  'dbgp_module_unloaded', 'dbgp_application_suspended', 'dbgp_application_resumed'}
THREAD_STATUS_DORMANT = 0x10


def display_console(mode, format, event, pid):
    port = event['port']
    if format != 'text' or mode == 'all':
        return True
    if mode == 'user':
        return 0 <= port <= 7
    if event['pid'] != pid:
        return False
    return mode == 'process' and 0 <= port <= 7 or mode == 'stdonly' and port in (0, 1)


def seconds(value):
    try:
        duration = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError('Expected positive finite seconds') from error
    if not math.isfinite(duration) or duration <= 0:
        raise argparse.ArgumentTypeError('Expected positive finite seconds')
    return duration


def prx_path(value):
    device, separator, path = value.partition(':')
    if not device or not separator or not path or '\0' in value:
        raise argparse.ArgumentTypeError('Expected a device-prefixed PRX path such as host0:/module.suprx')
    return value


class RunEvents:
    def __init__(self, sock, args, started, debug_pipe=None):
        self.sock = sock
        self.debug_pipe = debug_pipe
        self.pending = b''
        self.last_event = started
        self.idle_timeout = args.last_event_timeout
        self.console_activity = args.console != 'none'
        self.watch_activity = False

    def activity(self, event):
        if event == 'console_output':
            return self.console_activity
        return self.watch_activity and (event in LOADING_ACTIVITY or event in DEBUG_ACTIVITY)

    def remaining(self, absolute_deadline):
        deadline = absolute_deadline if absolute_deadline is not None else math.inf
        if self.idle_timeout is not None:
            deadline = min(deadline, self.last_event + self.idle_timeout)
        return min(.2, deadline - time.monotonic())

    def read(self, timeout):
        sockets = [self.sock]
        if self.debug_pipe is not None:
            sockets.append(self.debug_pipe.sock)
        readable, _, _ = select(sockets, [], [], timeout)
        if self.sock not in readable:
            if readable:
                # The host also publishes these native notices on the typed
                # subscription. Drain the leased pipe without replaying them.
                self.debug_pipe.receive(time.monotonic() + self.debug_pipe.timeout)
            return []
        data = self.sock.recv(65536)
        if not data:
            raise ConnectionError('The host closed the launch and console event subscription')
        lines = (self.pending + data).split(b'\n')
        self.pending = lines.pop()
        if self.idle_timeout is not None and any(self.activity(json.loads(line).get('kind')) for line in lines):
            self.last_event = time.monotonic()
        return lines


def managed_command(socket, events, operation, params, timeout, buffered=None, *, loading=None):
    client = 'console-' + token_hex(8)
    token = command(socket, 'target-submit ' + json.dumps([client, operation, *params]))
    if loading is not None:
        loading.operation = token
    deadline = time.monotonic() + timeout
    try:
        while True:
            result = json.loads(command(socket, 'title-operation-status ' + token))
            if loading is not None:
                loading.read_title_events()
            if result['done']:
                return result
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f'{operation} operation {token} is still pending')
            lines = events.read(min(.2, remaining))
            if buffered is not None:
                for line in lines:
                    buffered.write(line + b'\n')
    except (KeyboardInterrupt, OSError, ValueError):
        with suppress(OSError, ValueError):
            command(socket, 'target-cancel-client ' + client)
        raise


def launch(args, events, buffered):
    options = {name: value for name in ('working_directory', 'mapping_file', 'priority', 'stack_size')
               if (value := getattr(args, name, None)) is not None}
    if args.device == 'raw' and loadp_is_title(args.target):
        options['raw_path'] = True
    operation = 'launch-suspended' if args.suspended or args.debug or args.prx else 'launch'
    params = [args.target, *args.arguments]
    if options:
        params.append(options)
    observer = {} if args.sdk_loading is None or args.sdk_loading.live_path is None else dict(loading=args.sdk_loading)
    result = managed_command(args.socket, events, operation, params, args.launch_timeout, buffered, **observer)
    pid = result.get('pid')
    if not result.get('success') or type(pid) is not int or not 0 < pid < 0xffffffff:
        raise ValueError(f'Launch refused or returned no PID: {result}')
    if args.managed and pid <= KERNEL_PID:
        raise ValueError(f'Expected a user process ID for an owned launch, got {pid:#x}')
    if args.sdk_loading is not None:
        args.sdk_loading.operation = result['id']
    return result


def host_self_path(socket, target, root=None):
    source = Path(target).expanduser().resolve(strict=True)
    if root is None:
        root = Path(command(socket, 'file-serving-root')).resolve(strict=True)
    if not source.is_file() or not source.is_relative_to(root):
        raise ValueError(f'Expected an executable file under the active host0 root {root}')
    return source, 'host0:/' + source.relative_to(root).as_posix()


def preload_module(args, events, buffered, pid, path, *, expected_module=None):
    operation = 'moduleload' if expected_module is None else 'modulestart'
    operand = path if expected_module is None else hex(expected_module)
    result = managed_command(args.socket, events, operation, [hex(pid), operand], args.launch_timeout, buffered)
    if not result.get('success'):
        code = result.get('loadp_result')
        suffix = f' (LOADP {code:#x})' if type(code) is int else ''
        raise ValueError(f'{operation} for {path!r} in PID {pid:#x} failed{suffix}: {result}')
    module = result.get('module')
    if (result.get('pid') != pid or type(module) is not int or not 0 < module < 0xffffffff
            or (expected_module is not None and module != expected_module)):
        raise ValueError(f'{operation} for {path!r} returned an invalid PID or module ID: {result}')
    return module


class RunDebugger:
    """Control the acknowledged launch and confirmed DBGP replacements."""

    def __init__(self, pipe):
        self.pipe = pipe
        self.ports = {}
        self.pid = None
        self.replacement = None

    def attach(self, pid):
        port = DebugPort(self.pipe, pid)
        port.attach(ATTACH_STOP_ON_APP_MGR_LOAD_EXEC)
        self.ports[pid] = port
        self.pid = pid
        return port

    def attach_launch(self, launch, *, require_main_thread):
        pid, tid = launch['pid'], launch.get('main_thread')
        if pid <= KERNEL_PID or (require_main_thread and (type(tid) is not int or not 0 < tid < 0xffffffff)):
            raise ValueError(f'Debug start requires an application PID and LOADP main thread: {launch}')
        return self.attach(pid), tid

    def start(self, launch, *, suspended):
        port, tid = self.attach_launch(launch, require_main_thread=not suspended)
        if not suspended:
            port.resume((tid,))
        port.events.clear()

    def preload(self, launch, args, events, buffered):
        port, tid = self.attach_launch(launch, require_main_thread=True)
        if port.suspend():
            raise ValueError('PRX preload requires the process to be stopped at creation')
        if port.suspend_thread(tid) != THREAD_STATUS_DORMANT:
            raise ValueError(f'PRX preload requires the main thread {tid:#x} to be dormant')

        # LOADP needs a running process. The separate thread hold keeps the
        # application entry stopped during both module passes.
        port.resume()
        modules = [preload_module(args, events, buffered, port.pid, path) for path in args.prx]
        for path, module in zip(args.prx, modules):
            preload_module(args, events, buffered, port.pid, path, expected_module=module)

        # DBGP can release a thread hold only while the process is stopped.
        if not port.suspend():
            raise ValueError('The process stopped while running its PRX initializers')
        port.resume_thread(tid)
        if not args.suspended:
            if args.debug:
                port.resume()
            else:
                # Release the AppMgr attachment as the title resumes. A main
                # that immediately loads a replacement must not hit its flag-4 stop.
                port.detach(True)
                del self.ports[port.pid]
        port.events.clear()

    def observe(self, event, *, active):
        kind = event.get('kind')
        pid = event.get('pid')
        if kind in ('process_exit', 'process_kill', 'dbgp_process_exited', 'dbgp_process_killed'):
            self.ports.pop(pid, None)
        if not active:
            return
        parent = event.get('parent_pid')
        if (kind == 'dbgp_process_load_exec' and parent == self.pid
                and type(pid) is int and KERNEL_PID < pid < 0xffffffff and parent != pid):
            self.replacement = parent, pid
        elif kind == 'dbgp_process_started' and self.replacement == (parent, pid):
            self.replacement = None
            port = self.attach(pid)
            port.resume()
            port.events.clear()

    def owns(self, pid):
        return self.pid == pid and pid in self.ports

    def stopped(self, notice):
        pid = notice.get('pid')
        process = notice.get('process')
        if (not self.owns(pid) or notice.get('protocol') != DBGP or notice.get('direction') != '<<'
                or not isinstance(process, dict) or process.get('pid') != pid
                or not process.keys() >= {'path', 'fingerprint', 'stop_reason'}):
            return False
        port = self.ports[pid]
        rows = snapshot(self.pipe, events=port.events)
        port.events.clear()
        return any(row['pid'] == pid and row['state'] == 'debug_suspended' and row['attributes'] & 0x20000
                   and row['path'] == process['path'] and row['fingerprint'] == process['fingerprint']
                   and row['stop_reason'] == process['stop_reason'] for row in rows)

    def stop_report(self, notice):
        report = dict(native_stop=notice, matches_live_process=False, register_snapshots=[])
        try:
            report['matches_live_process'] = self.stopped(notice)
        except (OSError, ValueError) as error:
            report['verification_error'] = str(error)
        if report['matches_live_process']:
            port = self.ports[notice['pid']]
            for thread in notice['threads']:
                tid = thread['thread_id']
                registers = dict(thread_id=tid)
                try:
                    registers['registers'] = sdk_thread_registers(port, tid)
                except (OSError, ValueError) as error:
                    registers['error'] = str(error)
                report['register_snapshots'].append(registers)
            port.events.clear()
        return report

    def close(self):
        for pid, port in self.ports.items():
            try:
                port.detach(False)
            except DbgpError as error:
                if error.result != 0x20011:  # The target may already have exited.
                    print(f'Debug detach for {pid:#x}: {error}', file=sys.stderr)
            except (OSError, ValueError) as error:
                print(f'Debug detach for {pid:#x}: {error}', file=sys.stderr)
        self.ports.clear()


@contextmanager
def forward_input(args):
    if args.input is None and not args.keys:
        yield None
        return
    entry = Path(__file__).with_name('console_input.py')
    cmd = [sys.executable, '-B', str(entry), '--socket', str(args.input_socket or args.socket)]
    cmd.extend(['--keys'] if args.keys else ['--file', str(args.input), '--lines'])
    terminal = sys.stdin.fileno() if args.keys and termios is not None else None
    saved = termios.tcgetattr(terminal) if terminal is not None else None
    child = subprocess.Popen(cmd)
    try:
        yield child
    finally:
        try:
            if child.poll() is None:
                # The runner restores the terminal after reaping the helper.
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        finally:
            if saved is not None:
                termios.tcsetattr(terminal, termios.TCSANOW, saved)


class OwnedProcess:
    def __init__(self, pid):
        self.pid = pid
        self.pending = None
        self.ended = False

    def replace(self, pid):
        self.pid = pid
        self.pending = None
        self.ended = False

    def observe(self, event):
        kind, pid = event.get('kind'), event.get('pid')
        if kind == 'process_load_exec' and pid == self.pid:
            replacement = event.get('replacement_pid')
            if type(replacement) is int and KERNEL_PID < replacement < 0xffffffff:
                self.replace(replacement)
        elif kind == 'dbgp_process_load_exec' and event.get('parent_pid') == self.pid:
            if type(pid) is int and KERNEL_PID < pid < 0xffffffff and pid != self.pid:
                self.pending = pid
        elif event.get('parent_pid') == self.pid and pid == self.pending and pid is not None:
            if kind == 'dbgp_process_started':
                self.replace(pid)
            elif kind == 'dbgp_process_load_exec_result' and event.get('result'):
                self.pending = None
        elif pid == self.pid and kind in ('process_exit', 'process_kill', 'dbgp_process_exited', 'dbgp_process_killed'):
            self.ended = True


class Observer:
    def __init__(self, args, pid, display, transcript, debugger=None):
        self.args = args
        self.pid = self.console_pid = pid
        self.display = display
        self.transcript = transcript
        self.debugger = debugger
        self.result = None
        self.owned = OwnedProcess(pid) if args.managed else None
        self.buffer_started = False
        self.stop = None
        self.fragments = {}
        self.match_size = max(map(len, args.exit_on_text), default=0)

    def finish(self, reason, code=-1):
        if self.result is None or WAIT_PRIORITY[reason] <= WAIT_PRIORITY[self.result[0]]:
            self.result = reason, code

    def console(self, event):
        if self.transcript is not None:
            self.transcript.write(event)
        if display_console(self.args.console, self.args.tty_format, event, self.console_pid):
            self.display.write(event)
        if self.match_size:
            port = event['port']
            combined = self.fragments.get(port, '') + event['text']
            if any(marker in combined for marker in self.args.exit_on_text):
                self.finish('AbortString')
            self.fragments[port] = combined[-self.match_size:]

    def replace(self, previous, replacement, *, loading):
        if type(replacement) is not int or not 0 < replacement < 0xffffffff:
            return
        if previous == self.pid:
            self.pid = replacement
        if loading and previous == self.console_pid:
            self.console_pid = replacement

    def consume(self, lines, *, cleanup=False):
        for line in lines:
            event = json.loads(line)
            kind = event.get('kind')
            pid = event.get('pid')
            if self.owned is not None:
                self.owned.observe(event)
            if self.debugger is not None and not cleanup:
                self.debugger.observe(event, active=self.result is None)
            if kind == 'console_output':
                if not cleanup:
                    self.console(event)
            elif kind == 'process_load_exec':
                self.replace(pid, event['replacement_pid'], loading=True)
            elif kind == 'dbgp_process_load_exec':
                self.replace(event.get('parent_pid'), pid, loading=False)
            elif kind == 'target_system_error':
                self.finish('TargetError')
            elif kind == 'process_load_exec_failed' and event.get('replacement_pid') == self.pid:
                self.finish('TargetError')
            elif pid == self.pid:
                if kind in ('process_exit', 'dbgp_process_exited'):
                    raw = event['exit_code']
                    self.finish('ProcessExit', raw - (1 << 32) if raw >= (1 << 31) else raw)
                elif kind in ('process_kill', 'dbgp_process_killed'):
                    self.finish('ProcessKilled')
                elif kind == 'dbgp_stop':
                    self.finish('StopNotification')
                    self.stop = event
                elif kind == 'dbgp_process_load_exec_result' and event['result']:
                    self.finish('TargetError')

    def observe(self, events, buffered, deadline):
        events.watch_activity = True
        # A short title can exit while its managed result is still in flight.
        # Check queued events before opening the target's shared input channel.
        buffered.seek(0)
        self.buffer_started = True
        self.consume(buffered)
        if self.args.spawn or self.args.suspended:
            with suppress(ConnectionError):
                self.consume(events.read(0))
            return None, 0
        try:
            self.consume(events.read(0))
            if self.result is not None:
                return self.result
            if events.remaining(deadline) <= 0:
                return 'Timeout', -1
            with forward_input(self.args) as reader:
                while self.result is None:
                    remaining = events.remaining(deadline)
                    input_error = reader is not None and reader.poll() not in (None, 0)
                    # Queued native outcomes take priority over a deadline or
                    # input failure observed in the same poll.
                    self.consume(events.read(0 if input_error else max(remaining, 0)))
                    if self.result is None and input_error:
                        raise ValueError(f'Target console input stopped with status {reader.returncode}')
                    if self.result is None and events.remaining(deadline) <= 0:
                        return 'Timeout', -1
        except ConnectionError:
            self.finish('TargetError')
        return self.result


def xml_strings(group, tag, values):
    collection = ElementTree.Element(group)
    for value in values:
        ElementTree.SubElement(collection, tag).text = value
    return collection


def time_span(duration):
    integral = int(duration)
    fraction = round((duration - integral) * 10_000_000)
    integral += fraction // 10_000_000
    days, seconds = divmod(integral, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    result = f'{days}.' if days else ''
    result += f'{hours:02d}:{minutes:02d}:{seconds:02d}'
    if fraction % 10_000_000:
        result += f'.{fraction % 10_000_000:07d}'
    return result


def log_options(args, wall_start):
    options = ElementTree.Element('options')
    ElementTree.SubElement(options, 'executable').text = str(getattr(args, 'host_executable', args.target))
    options.append(xml_strings('command_line', 'arg', args.arguments))
    prefix, colon, _ = args.target.partition(':')
    device_mode = args.device or (prefix.lower() if colon else 'raw')
    device = 'DEVICE_' + (device_mode.upper() if device_mode in LOAD_DEVICE_PREFIX else 'RAW')
    fields = {'working_directory': args.working_directory, 'mapping_file': args.mapping_file,
              'target': args.registered_target if args.registered_target is not None else str(args.socket),
              'reboot': str(args.reboot), 'spawn': str(args.spawn), 'console_channels': MODES[args.console]}
    if getattr(args, 'force_connect', False):
        fields['force_connect'] = 'True'
    if args.timeout is not None:
        deadline = str(args.timeout)
        with suppress(OverflowError):
            deadline = (wall_start + timedelta(seconds=args.timeout)).isoformat(timespec='seconds')
        fields['timeout'] = deadline
    if args.last_event_timeout is not None:
        fields['last_event_timeout'] = time_span(args.last_event_timeout)
    for key, value in fields.items():
        if value is not None:
            ElementTree.SubElement(options, key).text = value
    if args.prx:
        options.append(xml_strings('prxs', 'prx', args.prx))
    options.append(xml_strings('exit_text', 'text', args.exit_on_text))
    disconnect = 'IfConnected' if args.managed else 'Never'
    if getattr(args, 'disconnect_after', False):
        disconnect = 'Always'
    for key, value in (('exit_behavior', disconnect), ('device', device),
                       ('fsroot', str(args.fsroot) if args.fsroot is not None else None), ('suspended', str(args.suspended)),
                       ('send_key_strokes', str(args.keys)), ('kill_on_exception', str(args.kill)),
                       ('debug', str(args.debug))):
        if value is not None:
            ElementTree.SubElement(options, key).text = value
    return options


def kill_owned_stop(args, events, debugger, notice):
    try:
        if not debugger.stopped(notice):
            print('Target stopped, but the owned native stop no longer matches', file=sys.stderr)
            return
        pid = notice['pid']
        killed = managed_command(args.socket, events, 'kill', [hex(pid)], args.launch_timeout)
        if not killed.get('success'):
            print(f'DevKit refused kill of {pid:#x}: {killed}', file=sys.stderr)
        return killed.get('success', False)
    except (OSError, ValueError) as error:
        print(f'Cannot confirm or kill the owned stopped target: {error}', file=sys.stderr)


@contextmanager
def defer_interrupt(enabled):
    if not enabled or not hasattr(signal, 'pthread_sigmask'):
        yield
        return
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def stop_owned_title(args, events, buffered, observer):
    with suppress(OSError, ValueError):
        if not observer.buffer_started:
            buffered.seek(0)
            observer.consume(buffered, cleanup=True)
        observer.consume(events.read(0), cleanup=True)
    if observer.owned.ended:
        return
    stop_launch_pid(args, events, observer.owned.pid)


def stop_launch_pid(args, events, pid):
    pid = hex(pid)
    try:
        result = managed_command(args.socket, events, 'kill', [pid], args.launch_timeout)
        if not result.get('success') and result.get('loadp_result') != 0x30012:
            raise ValueError(f'DevKit refused cleanup of {pid}: {result}')
    except (OSError, ValueError) as error:
        print(f'Cleanup of the owned title {pid} failed: {error}', file=sys.stderr)


@contextmanager
def launched_process(args, events, buffered, display, transcript, debugger):
    observer = None
    pending_preloads = bool(args.prx)
    try:
        with defer_interrupt(args.managed or pending_preloads):
            loaded = launch(args, events, buffered)
            observer = Observer(args, loaded['pid'], display, transcript, debugger if args.debug else None)
        if pending_preloads:
            debugger.preload(loaded, args, events, buffered)
            pending_preloads = False
        yield loaded, observer
    finally:
        if pending_preloads and observer is not None:
            with defer_interrupt(True):
                stop_launch_pid(args, events, loaded['pid'])
        elif args.managed and observer is not None:
            with defer_interrupt(True):
                stop_owned_title(args, events, buffered, observer)


def run(args):
    started = time.monotonic()
    wall_start = datetime.now().astimezone()
    deadline = started + args.timeout if args.timeout is not None else None
    with ExitStack() as stack:
        sock = stack.enter_context(subscribe(args.socket, 'run'))
        debug_stack = stack.enter_context(ExitStack())
        debug_pipe = debug_stack.enter_context(Pipe(args.socket, DBGP)) if args.debug or args.prx else None
        debugger = debug_stack.enter_context(closing(RunDebugger(debug_pipe))) if debug_pipe is not None else None
        buffered = stack.enter_context(SpooledTemporaryFile(max_size=1 << 20))
        display = stack.enter_context(closing(ConsoleWriter(args.tty_format, sys.stdout, sys.stderr)))
        transcript = None
        if args.log is not None:
            file = stack.enter_context(args.log.open('w', encoding='utf-8', newline=''))
            format = args.log_format or ('xml' if args.log.suffix.lower() == '.xml' else 'csv')
            # The SDK file writer uses a StreamWriter without a BOM. Its
            # stdout XML formatter instead writes directly to a stream.
            transcript = stack.enter_context(closing(ConsoleWriter(format, file, file, xml_bom=False)))
            if format == 'xml':
                transcript.metadata(xml_strings('command_line', 'arg', args.command_line))
                transcript.metadata(log_options(args, wall_start))
        events = RunEvents(sock, args, started, debug_pipe)
        loaded, observer = stack.enter_context(launched_process(args, events, buffered, display, transcript, debugger))
        if args.debug and not args.prx:
            debugger.start(loaded, suspended=args.suspended)
        if args.prx and not args.debug:
            debug_stack.close()
            events.debug_pipe = None
        reason, result = observer.observe(events, buffered, deadline)
        if args.debug and reason == 'StopNotification':
            if args.stop_report is not None:
                try:
                    report = debugger.stop_report(observer.stop)
                    args.stop_report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
                except OSError as error:
                    print(f'Cannot write the native stop report: {error}', file=sys.stderr)
            if args.kill:
                killed = kill_owned_stop(args, events, debugger, observer.stop)
                if killed and observer.owned is not None and observer.owned.pid == observer.stop['pid']:
                    observer.owned.ended = True
        if reason is not None and transcript is not None and transcript.format == 'xml':
            exit_reason = ElementTree.Element('exit_reason')
            exit_reason.text = reason
            transcript.metadata(exit_reason)
            if reason == 'ProcessExit':
                exit_code = ElementTree.Element('exit_code')
                exit_code.text = str(result)
                transcript.metadata(exit_code)
        if reason is not None and reason != 'ProcessExit':
            print(f'Launch observer ended with {reason}', file=sys.stderr)
        return result


@contextmanager
def release_after_run(path, timeout):
    before = path.stat()
    sock, reply = connect(path, 'prepare-session-release', timeout)
    with sock:
        if reply != 'ok session-release ready' or not os.path.samestat(before, path.stat()):
            raise ValueError('The registered control socket changed while preparing session release')
        yield
        if not os.path.samestat(before, path.stat()):
            raise ValueError('The registered control socket changed during the launch')
        sock.sendall(b'release-session\n')
        reply = control_reply(sock)
        if reply != 'ok session-release complete':
            raise ValueError(reply.removeprefix('error '))


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    original_arguments = arguments
    if arguments[:1] == ['--psp2run-compat']:
        arguments = compatibility_arguments(arguments[1:], Path(sys.argv[0]).name)
    if len(arguments) == 1 and arguments[0] in HELP_ALIASES:
        arguments = ['--sdk-help']
    managed = bool(arguments and (arguments[0] == '--target' or arguments[0].startswith('--target=')))
    parser = argparse.ArgumentParser(description=__doc__,
                                     epilog='Put --target first to start a temporary registered debug host. '
                                            'Start with --psp2run-compat for SDK compatibility options.')
    parser.add_argument('--sdk-help', nargs='?', const='all', choices=HELP_MODES, action=SdkHelp,
                        help='show stock psp2run switches and Linux equivalents. Standalone /?, /help and /h '
                             'show both modes')
    if managed:
        parser.set_defaults(socket=None)
    else:
        parser.add_argument('socket', type=Path, help='control socket of an existing debug host')
        parser.add_argument('--socket', '--control', dest='_socket_opt', metavar='SOCKET',
                            help='control socket of an existing debug host (alternative to positional SOCKET)')
    parser.add_argument('--target', nargs='?', const='', metavar='KIT', dest='registered_target',
                        help='open a registered DevKit by name or hardware ID. Omit KIT for the default')
    parser.add_argument('--legacy-target', action='store_true',
                        help='use PSP2TARGET and the legacy connected/available target fallback')
    parser.add_argument('--registry', type=Path, help='use this target registry instead of the user registry')
    parser.add_argument('--host0', type=Path, metavar='DIRECTORY', help='directory served by the temporary debug host')
    parser.add_argument('--force-connect', action='store_true',
                        help='disconnect other clients when opening an in-use registered DevKit')
    parser.add_argument('--disconnect-after', action='store_true',
                        help='release the registered session after the run, like compatibility /da')
    parser.add_argument('--reboot', action=argparse.BooleanOptionalAction, default=False,
                        help='reboot the registered DevKit before opening the host')
    parser.add_argument('--no-progress', action='store_true', help='hide managed connection and reboot progress')
    parser.add_argument('--sdk-loading-progress', nargs=2, type=Path, metavar=('POWER_SOURCE', 'REPORT_JSONL'),
                        help='save a Loading trace from the initiating TCP link (-) or a local relay --events JSONL')
    parser.add_argument('--sdk-loading-live', type=Path, metavar='LIVE_JSONL',
                        help='stream Loading progress during the operation. Requires --sdk-loading-progress - REPORT_JSONL')
    parser.add_argument('--console', choices=MODES, default='none', help='text console streams to display')
    parser.add_argument('--tty-format', choices=('text', 'csv', 'xml'), default='text',
                        help='stdout format. CSV and XML include every stream')
    parser.add_argument('--log', type=Path, help='write an independent console transcript')
    parser.add_argument('--log-format', choices=('csv', 'xml'), help='defaults to XML for .xml paths or CSV')
    parser.add_argument('--timeout', type=seconds, help='maximum elapsed time to observe this run')
    parser.add_argument('--last-event-timeout', type=seconds, metavar='SECONDS',
                        help='stop watching after this long without native activity')
    parser.add_argument('--launch-timeout', type=seconds, default=30, help='seconds to wait for native LOADP')
    wait = parser.add_mutually_exclusive_group()
    wait.add_argument('--spawn', action='store_true', help='launch and return when LOADP acknowledges')
    wait.add_argument('--suspended', action='store_true', help='create a stopped title and return after LOADP replies')
    parser.add_argument('--debug', action='store_true', help='reserve DBGP and attach to the entry-stopped title')
    parser.add_argument('--prx', action='append', type=prx_path, default=[], metavar='DEVICE_PATH',
                        help='load and start a PRX before the initial main thread runs. Repeat in load order')
    parser.add_argument('--kill', action='store_true', help='terminate this runner\'s PID after its native debugger stop')
    parser.add_argument('--stop-report', type=Path, metavar='JSON',
                        help='save the selected debugger stop with live thread registers when available')
    parser.add_argument('--working-directory', help='set the AppMgr app0 directory')
    parser.add_argument('--mapping-file', help='native .psp2path file on the DevKit')
    parser.add_argument('--sdk-args', metavar='COMMAND_LINE',
                        help='parse a single argument string as the SDK LoadProcessEx API does')
    parser.add_argument('--priority', type=lambda value: int(value, 0), metavar='VALUE',
                        help='override the SELF main thread priority (64..191)')
    parser.add_argument('--stack-size', type=lambda value: int(value, 0), metavar='BYTES',
                        help='override the SELF main thread stack size (0x1000..0x100000)')
    parser.add_argument('--fsroot', type=Path, metavar='DIRECTORY',
                        help='set the host0 root on the running host before launch')
    parser.add_argument('--host-path', action='store_true',
                        help='resolve TARGET as a host executable under the active host0 directory')
    parser.add_argument('--device', choices=LOAD_DEVICE_PREFIX, help='select the SDK executable device')
    parser.add_argument('--exit-on-text', action='append', default=[], help='stop watching when a stream contains this text')
    parser.add_argument('--input-socket', type=Path, help='alternate host serving native TTYP0 input')
    input_mode = parser.add_mutually_exclusive_group()
    input_mode.add_argument('--input', nargs='?', const=Path('-'), type=Path, metavar='FILE',
                            help='send file lines with CRLF. Omit FILE or use - for stdin')
    input_mode.add_argument('--keys', action='store_true', help='forward terminal keystrokes immediately')
    parser.add_argument('target', help='DevKit SELF path or installed title ID')
    parser.add_argument('arguments', nargs=argparse.REMAINDER, help='arguments passed to the title')
    if not managed:
        arguments = normalize_socket_argv(parser, arguments, allow_trailing=False)
    args = parser.parse_args(arguments)
    if args.sdk_args is not None:
        if args.arguments:
            parser.error('--sdk-args cannot be combined with arguments after TARGET')
        args.arguments = split_load_process_args(args.sdk_args)
    args.command_line = original_arguments
    args.managed = managed
    args.sdk_loading = None
    if args.sdk_loading_live is not None and (args.sdk_loading_progress is None or args.sdk_loading_progress[0] != Path('-')):
        parser.error('--sdk-loading-live requires --sdk-loading-progress - REPORT_JSONL')
    if args.sdk_loading_progress is not None:
        if not managed or not args.reboot:
            parser.error('--sdk-loading-progress requires a leading --target and --reboot')
        options = {} if args.sdk_loading_live is None else dict(live_path=args.sdk_loading_live)
        args.sdk_loading = ColdLoadingReport(*args.sdk_loading_progress, **options)
    if args.registered_target is not None and not managed:
        parser.error('Put --target first when opening a registered DevKit')
    if managed and (args.spawn or args.suspended):
        parser.error('--spawn and --suspended require an existing socket to keep serving host0:')
    if not managed and (args.registry is not None or args.host0 is not None or args.reboot or args.legacy_target
                        or args.force_connect):
        parser.error('--registry, --host0, --reboot, --legacy-target and --force-connect require a leading --target')
    if args.log is None and args.log_format is not None:
        parser.error('--log-format requires --log')
    if args.spawn and (args.timeout is not None or args.last_event_timeout is not None):
        parser.error('--spawn cannot be combined with observation timeouts')
    if args.kill and not args.debug:
        parser.error('--kill requires --debug')
    if args.stop_report is not None:
        if not args.debug or args.spawn or args.suspended:
            parser.error('--stop-report requires a waiting --debug run')
        if args.log is not None and args.stop_report.resolve() == args.log.resolve():
            parser.error('--stop-report and --log require separate paths')
    if args.keys and not sys.stdin.isatty():
        parser.error('--keys requires a terminal on stdin')
    if any(not marker for marker in args.exit_on_text):
        parser.error('--exit-on-text requires a nonempty string')
    if args.host_path and args.device in ('sd0', 'raw'):
        parser.error('--host-path requires the host0 device')
    if args.device == 'sd0':
        prefix, colon, _ = args.target.partition(':')
        if colon and prefix.lower() != 'sd0':
            parser.error('--device sd0 needs a path on sd0:')
        if not colon:
            args.target = LOAD_DEVICE_PREFIX['sd0'] + args.target
    if args.device == 'host0' and not args.target.lower().startswith('host0:'):
        args.host_path = True
    try:
        validate_load_thread_overrides(args.priority, args.stack_size)
    except ValueError as error:
        parser.error(str(error))
    if ((args.priority is not None or args.stack_size is not None) and args.device != 'raw'
            and not args.host_path and loadp_is_title(args.target)):
        parser.error('--priority and --stack-size require a SELF path')
    try:
        if args.input is not None and args.input != Path('-'):
            with args.input.open('rb'):
                pass
        new_root = args.fsroot.expanduser().resolve(strict=True) if args.fsroot is not None else None
        if new_root is not None and not new_root.is_dir():
            raise ValueError('The file-serving root must be a directory')
        args.fsroot = new_root
        sys.stdout.reconfigure(encoding='utf-8', newline='')
        sys.stderr.reconfigure(encoding='utf-8', newline='')
        scope = nullcontext(args.socket)
        if managed:
            host0 = new_root or (args.host0.expanduser() if args.host0 is not None else None)
            selected, session = args.registered_target, None
            if args.legacy_target:
                control = Path(value) if (value := os.environ.get('SOCK')) else None
                selected, session = legacy_target(selected, args.registry, control=control)
                if not args.registered_target:
                    args.registered_target = os.environ.get('PSP2TARGET') or selected
                if (session is not None and not args.reboot
                        and (host0 is None or new_root is not None
                             or host0.resolve() == Path(session['file_serving_root']))):
                    args.managed = False
                    scope = nullcontext(control)
                if session is not None and host0 is None:
                    host0 = Path(session['file_serving_root'])
            if args.managed:
                notify = None if args.no_progress else lambda text: print(text, file=sys.stderr, flush=True)
                options = {} if args.sdk_loading is None else dict(loading=args.sdk_loading)
                if args.disconnect_after:
                    options['allow_control_release'] = True
                scope = managed_target(selected, host0, args.registry, reboot=args.reboot,
                                       force_connect=args.force_connect, notify=notify, **options)
        with ExitStack() as stack:
            args.socket = stack.enter_context(scope)
            if args.disconnect_after:
                stack.enter_context(release_after_run(args.socket, args.launch_timeout))
            if args.host_path:
                args.host_executable, args.target = host_self_path(args.socket, args.target, new_root)
            if new_root is not None and not args.managed:
                # The receiver strips trailing whitespace from the command text.
                confirmed = command(args.socket, f'file-serving-root {new_root}/.')
                if Path(confirmed) != new_root:
                    raise ValueError(f'The debug host did not confirm file-serving root {new_root}')
            result = run(args)
            if args.sdk_loading is not None:
                try:
                    args.sdk_loading.write()
                except (OSError, ValueError) as error:
                    print(f'Cannot write cold loading progress: {error}', file=sys.stderr)
            return result
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError) as error:
        parser.exit(1, f'{parser.prog}: {error}\n')
    finally:
        if args.sdk_loading is not None:
            args.sdk_loading.close_live()


if __name__ == '__main__':
    status = main()
    sys.exit(status & 0xff if isinstance(status, int) else status)
