#!/usr/bin/env python3
"""Run managed DevKit title, process and core-dump commands."""
from __future__ import annotations

import argparse
from collections import deque
from contextlib import nullcontext, suppress
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import secrets
from socket import timeout as SocketTimeout
import struct
import sys
import time
from typing import Callable

from deci4p_client import connect, subscribe
from deci4p_wire import WORD, encode_string, read_string
from host_compat import normalize_socket_argv


# psp2tm 3.60 waits for a separate DCMP result when LOADP starts a system tool.
LIVE_AREA = {'open': 0x20, 'activate': 0x22, 'close': 0x24, 'reopen': 0x26}
INSTALLED_APP_OPCODES = {'spawn-app': 0x06, 'kill-app': 0x08}
SAVE_DATA = {'sd-install': 0x36, 'sd-format': 0x38}
TOOLS = {'install': 0x30, 'uninstall': 0x32, 'pair': 0x34, **SAVE_DATA}
PROGRESS = {0x30: 0x0a, 0x32: 0x0c, 0x34: 0x0e, 0x36: 0x10, 0x38: 0x12}
FINISHED = {0x30: 0x0b, 0x32: 0x0d, 0x34: 0x0f, 0x36: 0x11, 0x38: 0x13}
CP_TITLE_STATUS_OPCODES = frozenset(
    code for opcode in TOOLS.values() for code in (PROGRESS[opcode], FINISHED[opcode])
)
HEADER = struct.Struct('<BBH')
DCMP_PROGRESS = struct.Struct('<BBHIII')
TITLE_ID = re.compile(r'[A-Z0-9]{9}')
# The firmware save-data formatter distinguishes title IDs from paths.
SAVE_DATA_TITLE_ID = re.compile(r'[A-Za-z]{4}[0-9]{5}')
CLIENT_ID = re.compile(r'[A-Za-z0-9_.-]{1,64}')
LOADP_PATH_MAX = 0x400
LOAD_DEVICE_PREFIX = {'host0': 'host0:', 'sd0': 'sd0:', 'raw': ''}
COMMAND_INTERRUPTED = 0x80040280  # TMAPI_COMMS_ERR_INTERRUPT in Target Manager
TOOL_NO_FILE = 0x103  # DCMP completion status mapped to TMAPI_COMMS_ERR_NO_FILE
COMPLETED_HISTORY = 256
MODULE_COMMANDS = {'moduleload': 0x10, 'modulestart': 0x12,
                   'modulestop': 0x14, 'moduleunload': 0x16}
LOADP_SEGMENT = struct.Struct('<4I')
LOADP_UNWIND = struct.Struct('<4I')
LOADP_PROCESS_NOTICES = {
    0x80: ('process_created', struct.Struct('<IIQ'), ('parent_pid', 'pid', 'ticks_us')),
    0x81: ('process_exit', struct.Struct('<IIQ'), ('pid', 'exit_code', 'ticks_us')),
    0x82: ('process_kill', struct.Struct('<IQ'), ('pid', 'ticks_us')),
    0x84: ('process_load_exec', struct.Struct('<IQI'), ('pid', 'ticks_us', 'replacement_pid')),
    0x85: ('process_load_exec_failed', struct.Struct('<IQII'),
           ('pid', 'ticks_us', 'replacement_pid', 'result')),
}
LOADP_PROCESS_LOADING = 0x83
LOADP_PROGRESS_NOTICES = {LOADP_PROCESS_LOADING: 'process_loading', 0x92: 'module_loading'}


def loadp_is_title(text):
    return len(text) == 9 and text.isalnum() and text == text.upper()


def module_segments(payload, offset, *, include_empty=False):
    count, = WORD.unpack_from(payload, offset)
    if count > 4:
        raise ValueError('Invalid LOADP module segment count')
    start = offset + WORD.size
    end = start + count * LOADP_SEGMENT.size
    if end > len(payload):
        raise ValueError('Truncated LOADP module segments')
    return [dict(attributes=flags, start=address, size=size, align=alignment)
            for flags, address, size, alignment in LOADP_SEGMENT.iter_unpack(
                payload[start:end])
            if include_empty or size]


def process_load_info(payload):
    # PSP2TM reads the path after the advertised segments. Native 3.65
    # sends four segment slots, zero TLS words and an unspecified parent.
    pid, sdk, fingerprint, entry, tls_base, tls_size, tls_data, parent, tid, priority, stack_size = (
        struct.unpack_from('<7I12xIIiI', payload, 8))
    segments = module_segments(payload, 0x60, include_empty=True)
    path, tail = read_string(payload, 0x64 + len(segments) * LOADP_SEGMENT.size)
    unwind = None
    if tail != len(payload):
        if len(payload) != tail + LOADP_UNWIND.size:
            raise ValueError('Invalid LOADP process unwind extent')
        unwind = dict(zip(('exidx_start', 'exidx_end', 'extab_start', 'extab_end'),
                          LOADP_UNWIND.unpack_from(payload, tail)))
    # The SDK's IProcessLoadInfo getters return zero for both properties.
    return dict(pid=pid, sdk_version=sdk, fingerprint=fingerprint, entry=entry, cpu_affinity=0,
                application_id=0, tls_base=tls_base,
                tls_size=tls_size, tls_data=tls_data, parent_pid=parent, main_thread=tid,
                main_thread_priority=priority, main_thread_stack_size=stack_size,
                name=payload[0x40:0x5a].partition(b'\0')[0].decode('utf-8', errors='replace'),
                segments=segments, path=path, unwind=unwind)


def module_load_info(payload):
    if len(payload) < 148:
        raise ValueError('Truncated LOADP module load details')
    pid, module, version, sdk, fingerprint, flags, entry, stop, exit_entry = struct.unpack_from('<9I', payload, 8)
    path, tail = read_string(payload, 144)
    if len(payload) != tail + LOADP_UNWIND.size:
        raise ValueError('Invalid LOADP module unwind extent')
    unwind = dict(zip(('exidx_start', 'exidx_end', 'extab_start', 'extab_end'),
                      LOADP_UNWIND.unpack_from(payload, tail)))
    # Stock TM Server reads the low halfword of the version and flags slots.
    return dict(pid=pid, id=module, version=version, sdk_module_version=version & 0xffff,
                sdk_version=sdk, flags=flags & 0xffff, fingerprint=fingerprint,
                start_entry=entry, stop_entry=stop, exit_entry=exit_entry, path=path,
                name=payload[44:70].partition(b'\0')[0].decode('utf-8', errors='replace'),
                segments=module_segments(payload, 76), unwind=unwind)


def module_notice(payload, opcode):
    if opcode == 0x91:
        if len(payload) != 20:
            raise ValueError('Invalid LOADP module-unload notice extent')
        pid, module, ticks = struct.unpack_from('<IIQ', payload, 4)
        return dict(kind='module_unloaded', action=payload[0], pid=pid, module=module, ticks_us=ticks)
    if len(payload) < 124:
        raise ValueError('Truncated LOADP module-load notice')
    pid, module, ticks, version, name, fingerprint = struct.unpack_from('<IIQH26sI', payload, 4)
    path, tail = read_string(payload, 120)
    if tail + WORD.size > len(payload):
        raise ValueError('Truncated LOADP module notice metadata size')
    size, = WORD.unpack_from(payload, tail)
    start = tail + WORD.size
    if len(payload) != start + ((size + 3) & ~3):
        raise ValueError('Invalid LOADP module notice metadata extent')
    return dict(kind='module_loaded', action=payload[0], pid=pid, module=module, ticks_us=ticks, version=version,
                name=name.partition(b'\0')[0].decode('utf-8', errors='replace'),
                fingerprint=fingerprint, segments=module_segments(payload, 52), path=path,
                metadata_hex=payload[start:start + size].hex())


def process_notice(payload, opcode):
    if opcode in LOADP_PROGRESS_NOTICES:
        progress, = WORD.unpack_from(payload, HEADER.size)
        path, end = read_string(payload, HEADER.size + WORD.size)
        if end != len(payload):
            raise ValueError('Invalid LOADP loading progress extent')
        return dict(kind=LOADP_PROGRESS_NOTICES[opcode], progress=progress, path=path)
    if opcode in LOADP_PROCESS_NOTICES:
        kind, layout, fields = LOADP_PROCESS_NOTICES[opcode]
        values = layout.unpack_from(payload, HEADER.size)
        # The stock loading callback takes nAction from the first header byte.
        return dict(kind=kind, action=payload[0], **dict(zip(fields, values)))
    return None


def save_data_payload(operation, target, options):
    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {'userid', 'raw', 'all_users'}:
        raise ValueError('Invalid save data options')
    userid = options.get('userid')
    raw = options.get('raw', False)
    all_users = options.get('all_users', False)
    if type(raw) is not bool or type(all_users) is not bool:
        raise ValueError('Save data scope flags must be booleans')
    if userid is not None and (type(userid) is not int or not 0 <= userid < 64):
        raise ValueError('Save data user ID must be a slot in 0–63')
    if sum((userid is not None, raw, all_users)) > 1:
        raise ValueError('Select only one save data scope')
    if operation == 'sd-install':
        if all_users or not target:
            raise ValueError('Specify a DevKit save data directory and at most one user')
    elif raw:
        if target is not None:
            raise ValueError('Raw save data format takes no title ID')
    elif not target or not SAVE_DATA_TITLE_ID.fullmatch(target):
        raise ValueError('Expected a save data title ID with four letters and five digits, such as VSDK00007')
    path = encode_string(target or '')
    if WORD.unpack_from(path)[0] > LOADP_PATH_MAX:
        raise ValueError('Save data path exceeds the DevKit LOADP limit')
    mode = 1 if raw else 4 if all_users else 2 if userid is None else 0
    return struct.pack('<IB3x', mode, userid or 0) + path


def request_payload(operation, target, *, options=None):
    if operation == 'install':
        if not target:
            raise ValueError('Specify a DevKit package path such as host0:/app.pkg')
        body = encode_string(target)
        if WORD.unpack_from(body)[0] > LOADP_PATH_MAX:
            raise ValueError('Package path exceeds the DevKit LOADP limit')
    elif operation == 'pair':
        if target is not None:
            raise ValueError('Controller pairing takes no argument')
        body = b''
    elif operation in LIVE_AREA and target in (None, ''):
        # Stock sends a fixed-width zero title field for the APP_HOME operation.
        body = bytes(16)
    elif operation in LIVE_AREA or operation == 'uninstall':
        if not target or not TITLE_ID.fullmatch(target):
            raise ValueError('Expected a title ID such as VSDK00007')
        body = encode_string(target)
    elif operation in SAVE_DATA:
        body = save_data_payload(operation, target, options)
    else:
        raise ValueError('Unknown title operation')
    opcode = TOOLS[operation] if operation in TOOLS else LIVE_AREA[operation]
    return HEADER.pack(0, opcode, 0) + body


def validate_load_thread_overrides(priority, stack_size):
    if priority is not None and (type(priority) is not int or not 64 <= priority <= 191):
        raise ValueError('Main thread priority must be in 64..191')
    if stack_size is not None and (type(stack_size) is not int or not 0x1000 <= stack_size <= 0x100000):
        raise ValueError('Main thread stack size must be in 0x1000..0x100000 bytes')


def validate_client(client):
    if not CLIENT_ID.fullmatch(client):
        raise ValueError('Client ID must be 1–64 letters, digits, dots, underscores or hyphens')
    return client


def dcmp_tool_status(payload):
    if len(payload) < DCMP_PROGRESS.size or payload[0] != 2:
        return None
    _, opcode, _, status, value, length = DCMP_PROGRESS.unpack_from(payload)
    start = DCMP_PROGRESS.size
    if not 0 < length <= len(payload) - start or payload[start + length - 1] != 0:
        return None
    return opcode, status, value, payload[start:start + length - 1].decode('utf-8', 'replace')


@dataclass
class Operation:
    client: str
    report: dict
    ready: Callable[[], bool]
    dispatch: Callable[[], None]
    loadp_opcode: int | None
    early_completion: tuple[int, int, str] | None = None
    sdk_loading_path: str | None = None
    sdk_loading_percent: int = -1


class TitleOperations:
    """Manage waiting clients while retaining the native command until its reply."""

    def __init__(self, loadp, emit=None):
        self.loadp = loadp
        self.loadp.when_idle = self.pump
        self.active = None
        self.pending = deque()
        self.completed = {}
        self.emit = emit
        self.busy = False

    def publish_busy(self):
        busy = self.active is not None or bool(self.pending)
        if busy != self.busy:
            self.busy = busy
            if self.emit is not None:
                self.emit(dict(kind='target_busy' if busy else 'target_idle', queue='title'))

    def publish_operation(self, kind, report):
        if self.emit is not None:
            self.emit(dict(kind=kind, queue='title', **report))

    def clear(self):
        self.pending.clear()
        self.active = None
        self.publish_busy()

    def start(self, operation, target):
        payload = request_payload(operation, target)
        if self.active is not None or self.pending:
            raise ValueError('A target operation is already active')
        if not self.loadp.open:
            raise ValueError('The DevKit has not opened LOADP')
        if self.loadp.waiting is not None or self.loadp.queue:
            raise ValueError('LOADP has an outstanding request')
        return self.submit(payload, operation, target)

    def submit(self, payload, operation, target, client=None):
        return self.enqueue(operation, target, client, self.loadp_idle,
                            lambda: self.loadp.request(payload, f'{operation} {target!r}', self.accepted),
                            loadp_opcode=payload[1])

    def enqueue(self, operation, target, client, ready, dispatch, *, loadp_opcode=None):
        token = secrets.token_hex(8)
        client = token if client is None else validate_client(client)
        report = dict(id=token, operation=operation, target=target, done=False,
                      sent=False, target_pending=False)
        self.pending.append(Operation(client, report, ready, dispatch, loadp_opcode))
        self.publish_busy()
        self.pump()
        return token

    def loadp_idle(self):
        return self.loadp.open and self.loadp.waiting is None and not self.loadp.queue

    def pump(self):
        if self.active is not None or not self.pending or not self.pending[0].ready():
            return
        self.active = self.pending.popleft()
        self.active.report.update(sent=True, target_pending=True)
        target = self.active.report['target']
        if (self.active.loadp_opcode == 0 and self.active.report['operation'] in ('launch', 'launch-suspended')
                and isinstance(target, str) and target.startswith('host0:')):
            # This queue dispatches only after LOADP is ready. Stock's
            # already-on readiness child completes before sending the load.
            self.active.sdk_loading_path = 'host0:' + target[6:].removeprefix('/')
            self.publish_sdk_loading('start', 0)
            self.publish_sdk_loading('target_ready', 50)
        self.active.dispatch()

    def publish_sdk_loading(self, phase, percent, **fields):
        active = self.active
        if (active.sdk_loading_path is None or active.report.get('cancelled')
                or percent <= active.sdk_loading_percent):
            return
        active.sdk_loading_percent = percent
        self.publish_operation('target_operation_sdk_progress',
                               dict(id=active.report['id'], operation=active.report['operation'],
                                    task='Loading', request_id=0, path=active.sdk_loading_path,
                                    phase=phase, percent=percent, **fields))

    def receive_loadp_loading(self, payload):
        active = self.active
        if (active is None or active.sdk_loading_path is None or len(payload) < 8
                or payload[1] != LOADP_PROCESS_LOADING):
            return
        try:
            notice = process_notice(payload, LOADP_PROCESS_LOADING)
        except (ValueError, struct.error):
            return
        if notice['path'] == active.sdk_loading_path:
            percent = notice['progress']
            self.publish_sdk_loading('process_loading', 50 + min(percent, 100) // 2, native_percent=percent)

    def status(self, token):
        if self.active is not None and self.active.report['id'] == token:
            return self.active.report
        for operation in self.pending:
            if operation.report['id'] == token:
                return operation.report
        if token in self.completed:
            return self.completed[token]
        raise ValueError('Unknown or expired target operation ID')

    def remember(self, report):
        self.completed[report['id']] = report
        if len(self.completed) > COMPLETED_HISTORY:
            del self.completed[next(iter(self.completed))]

    def cancel(self, client=None):
        """Interrupt the current host wait, or all waits belonging to one client."""
        if client is not None:
            validate_client(client)
        affected = []
        active = self.active
        if (active is not None and not active.report['done']
                and (client is None or client == active.client)):
            affected.append(active)
        if client is not None:
            kept = deque()
            for operation in self.pending:
                if operation.client == client:
                    affected.append(operation)
                else:
                    kept.append(operation)
            self.pending = kept
        for operation in affected:
            report = operation.report
            report.update(done=True, success=False, cancelled=True, host_result=COMMAND_INTERRUPTED)
            if operation is not active:
                self.remember(report)
            self.publish_operation('target_operation_cancelled', report)
        self.publish_busy()
        self.pump()
        return [operation.report['id'] for operation in affected]

    def complete(self, **result):
        report = self.active.report
        report['target_pending'] = False
        if report.get('cancelled'):
            report['target_result'] = result
        else:
            report.update(done=True, **result)
        self.remember(report)
        self.active = None
        self.publish_operation('target_operation_complete', report)
        self.publish_busy()
        self.pump()

    def accepted(self, payload):
        active = self.active
        result = active.report
        opcode = active.loadp_opcode
        code, = WORD.unpack_from(payload, HEADER.size)
        result['loadp_result'] = code
        self.publish_sdk_loading('load_reply', 100)
        operation = result.get('operation')
        if code == 0 and operation in INSTALLED_APP_OPCODES and opcode == INSTALLED_APP_OPCODES[operation]:
            # Stock AppSpawn and AppKill check the returned title before publishing the PID.
            native = 'AppSpawn' if operation == 'spawn-app' else 'AppKill'
            try:
                title, _ = read_string(payload, HEADER.size + 2 * WORD.size)
            except ValueError:
                self.complete(success=False, error=f'Invalid native {native} reply title')
                return
            if title != result['target']:
                self.complete(success=False, error=f'Native {native} reply did not echo the requested title')
                return
            pid, = WORD.unpack_from(payload, HEADER.size + WORD.size)
            self.complete(success=True, pid=pid)
            return
        if code or opcode not in FINISHED:
            extra = {}
            if code == 0 and len(payload) >= HEADER.size + 2 * WORD.size:
                if opcode in (0x00, 0x06):
                    extra['pid'], = WORD.unpack_from(payload, HEADER.size + WORD.size)
                    if opcode == 0x00 and len(payload) >= 0x40:
                        extra['entry'], = WORD.unpack_from(payload, 0x14)
                        extra['main_thread'], = WORD.unpack_from(payload, 0x34)
                        if len(payload) >= 0x64:
                            try:
                                extra['process_info'] = process_load_info(payload)
                            except (ValueError, struct.error) as error:
                                extra['process_info_error'] = str(error)
                elif opcode in MODULE_COMMANDS.values() and len(payload) >= HEADER.size + 3 * WORD.size:
                    extra['pid'], extra['module'] = struct.unpack_from('<II', payload, HEADER.size + WORD.size)
                    if opcode == MODULE_COMMANDS['moduleload'] and len(payload) > 16:
                        try:
                            extra['module_info'] = module_load_info(payload)
                        except (ValueError, struct.error) as error:
                            extra['module_info_error'] = str(error)
            self.complete(success=code == 0, **extra)
        elif len(payload) < HEADER.size + 2 * WORD.size:
            self.complete(success=False, error='Incomplete LOADP tool launch reply')
        else:
            result['tool_pid'], = WORD.unpack_from(payload, HEADER.size + WORD.size)
            if active.early_completion is not None:
                self.finished(*active.early_completion)

    def finished(self, status, code, message):
        # The SDK uses the first completion word as the command result and preserves the second as raw detail.
        self.complete(success=status == 0, dcmp_status=status, tool_result=code,
                      message=message)

    def receive_dcmp(self, payload):
        active = self.active
        if active is None or active.loadp_opcode not in FINISHED:
            return
        notice = dcmp_tool_status(payload)
        if notice is None:
            return
        opcode, status, value, message = notice
        if opcode == PROGRESS.get(active.loadp_opcode):
            active.report['progress'] = dict(kind=status & 0xff, percent=(status >> 8) & 0xff,
                                             flags=status >> 16, value=value, message=message)
            self.publish_operation('target_operation_progress', active.report)
            return True
        elif opcode == FINISHED[active.loadp_opcode]:
            if 'tool_pid' in active.report:
                self.finished(status, value, message)
            else:
                active.early_completion = status, value, message
            return True


def command(path, request):
    if '\n' in request or '\r' in request:
        raise ValueError('A control request must occupy one line')
    sock, response = connect(path, request, timeout=5)
    with sock:
        return response[3:]


def wait_operation(path, token, timeout):
    until = time.monotonic() + timeout
    while True:
        result = json.loads(command(path, 'title-operation-status ' + token))
        if result['done']:
            return result
        if time.monotonic() >= until:
            raise TimeoutError(f'Target operation {token} is still pending')
        time.sleep(.2)


def wait_operation_events(events, token, timeout, on_progress):
    deadline = None if timeout is None else time.monotonic() + timeout
    with events.makefile(encoding='utf-8') as stream:
        while True:
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f'Target operation {token} is still pending')
                events.settimeout(remaining)
            try:
                line = stream.readline()
            except SocketTimeout as error:
                raise TimeoutError(f'Target operation {token} is still pending') from error
            if not line:
                raise ConnectionError(f'The debug host closed the event stream for target operation {token}')
            report = json.loads(line)
            if report.get('id') != token:
                continue
            if report['kind'] == 'target_operation_progress':
                on_progress(report['progress'])
            elif report['kind'] in ('target_operation_complete', 'target_operation_cancelled'):
                del report['kind'], report['queue']
                return report


def run_operation(path, request, client, timeout, submit_only, *, quiet=False, announce=True, on_progress=None):
    subscription = subscribe(path, 'operations', 5) if on_progress is not None and not submit_only else nullcontext()
    with subscription as events:
        token = command(path, request)
        if submit_only:
            return dict(id=token, client=client or token)
        if announce:
            print(f'Target operation {token}', file=sys.stderr, flush=True)
        try:
            result = (wait_operation_events(events, token, timeout, on_progress) if events is not None
                      else wait_operation(path, token, timeout))
        except KeyboardInterrupt:
            with suppress(OSError, ValueError):
                command(path, 'target-cancel-client ' + (client or token))
            raise
    if quiet and result.get('dcmp_status') == TOOL_NO_FILE:
        return dict(result, success=True, ignored_missing=True)
    return result


def process_target(socket, name_or_pid):
    try:
        int(name_or_pid, 0)
    except ValueError:
        from dbgp import DBGP
        from deci4p_client import Pipe
        from process_snapshot import select_process

        with Pipe(socket, DBGP) as pipe:
            process = select_process(pipe, name_or_pid, case_insensitive=True)
        return hex(process['pid'])
    return name_or_pid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('socket', type=Path, help='deci4p_host.py --control socket')
    parser.add_argument('--socket', '--control', dest='_socket_opt', metavar='SOCKET',
                        help='deci4p_host.py --control socket (alternative to positional SOCKET)')
    parser.add_argument('--timeout', type=float, help='seconds to wait for the native result')
    parser.add_argument('--client', type=validate_client, metavar='ID',
                        help='queue the command under this client ID')
    parser.add_argument('--submit-only', action='store_true', help='queue the command and return its ID')
    actions = parser.add_subparsers(dest='operation', required=True)
    install = actions.add_parser('install', help='install a native SDK PKG')
    install.add_argument('target', metavar='PACKAGE')
    uninstall = actions.add_parser('uninstall', help='uninstall a native SDK package')
    uninstall.add_argument('target', metavar='TITLE_ID')
    uninstall.add_argument('--quiet', action='store_true', help='treat an absent title as success')
    for package_action in (install, uninstall):
        package_action.add_argument('--also-on', action='append', type=Path, metavar='SOCKET',
                                    help='repeat this operation on another managed target socket')
    for action in LIVE_AREA:
        child = actions.add_parser(action)
        child.add_argument('target', metavar='TITLE_ID', nargs='?', help='omit to select APP_HOME')
    actions.add_parser('pair', help='start the firmware controller pairing tool')
    for action, help_text in (('sd-install', 'import a save data directory on the DevKit'),
                              ('sd-format', 'erase native save data for the selected scope')):
        child = actions.add_parser(action, help=help_text)
        scope = child.add_mutually_exclusive_group()
        scope.add_argument('--userid', type=lambda value: int(value, 0), metavar='SLOT',
                           help='use the specified user slot (0–63) instead of the current user')
        if action == 'sd-install':
            child.add_argument('target', metavar='DIRECTORY', help='DevKit path such as host0:/save')
            scope.add_argument('--raw', action='store_true', help='import the raw save data directory')
        else:
            child.add_argument('target', metavar='TITLE_ID', nargs='?')
            scope.add_argument('--all-users', action='store_true', help='erase this title for all users')
            scope.add_argument('--raw', action='store_true', help='erase all data under ux0:data/savedata/')
    for action, help_text in (('launch', 'launch a SELF or installed title'),
                              ('spawn', 'start a bare process from a SELF')):
        child = actions.add_parser(action, help=help_text)
        child.add_argument('--suspended', action='store_true', help='create the SELF stopped for debugging')
        child.add_argument('--device', choices=LOAD_DEVICE_PREFIX,
                           help='prefix a SELF path with the selected SDK device')
        child.add_argument('--priority', type=lambda value: int(value, 0), metavar='VALUE',
                           help='override the SELF main thread priority (64..191)')
        child.add_argument('--stack-size', type=lambda value: int(value, 0), metavar='BYTES',
                           help='override the SELF main thread stack size (0x1000..0x100000)')
        if action == 'launch':
            child.epilog = 'Place launch options before the target. Arguments after the target go to the application.'
            child.add_argument('-d', '--working-directory', help='Vita device path for the app0 directory')
            child.add_argument('-M', '--mapping-file', help='host0: or sd0: path to a native .psp2path file')
        child.add_argument('target')
        child.add_argument('arguments', nargs=argparse.REMAINDER)
    actions.add_parser('kill', help='end a process or title').add_argument('target', metavar='PID_OR_TITLE_ID')
    pkill = actions.add_parser('pkill', help='end a process by PID or process name')
    pkill.add_argument('target', metavar='PID_OR_NAME')
    for action, alias, help_text in (('app-suspend', 'psuspend', 'put a running title into the AppMgr suspended state'),
                                     ('app-resume', 'presume', 'resume an AppMgr-suspended title')):
        actions.add_parser(action, aliases=[alias], help=help_text).add_argument('target', metavar='PID_OR_NAME')
    for name, help_text in (('pdump', 'dump a stopped process'),
                            ('snapshot', 'suspend a running process, dump it, and resume it')):
        dump = actions.add_parser(name, help=help_text)
        dump.add_argument('target', metavar='PID_OR_NAME')
        dump.add_argument('level', choices=('full', 'mini'), nargs='?',
                          default='mini' if name == 'snapshot' else None)
        output = dump.add_mutually_exclusive_group()
        output.add_argument('--directory', help='output directory under host0:')
        output.add_argument('--destination', choices=('system', 'host', 'media'),
                            help='native destination selector (default: host)')
    for action in MODULE_COMMANDS:
        child = actions.add_parser(action)
        if action == 'moduleload':
            child.add_argument('--device', choices=LOAD_DEVICE_PREFIX,
                               help='prefix a PRX path with the selected SDK device')
        child.add_argument('pid')
        child.add_argument('target', metavar='PATH' if action == 'moduleload' else 'MODULE_ID')
    query = actions.add_parser('status', help='read the result or progress of an operation')
    query.add_argument('target', metavar='ID')
    actions.add_parser('busy', help='check whether this host has managed title operations')
    actions.add_parser('watch-busy', help='watch the managed title queue for busy and idle changes')
    actions.add_parser('cancel-current', help='interrupt the current managed target wait')
    actions.add_parser('cancel-client', help='interrupt all managed commands from one client').add_argument(
        'target', type=validate_client, metavar='CLIENT_ID')
    actions.add_parser('cancel-dump', help='ask the DevKit to cancel a native dump task').add_argument(
        'target', metavar='ID')
    args = parser.parse_args(normalize_socket_argv(parser, allow_trailing=True, stop_tokens=('launch', 'spawn')))
    long_operation = args.operation in ('install', 'pdump', 'snapshot') or args.operation in SAVE_DATA
    timeout = args.timeout if args.timeout is not None else (180 if long_operation else 30)
    if not math.isfinite(timeout) or timeout <= 0:
        parser.error('--timeout must be positive and finite')

    if args.operation in ('cancel-current', 'cancel-client'):
        request = 'target-' + args.operation
        if args.operation == 'cancel-client':
            request += ' ' + args.target
        print(json.dumps(dict(cancelled=json.loads(command(args.socket, request)))))
        return 0

    if args.operation == 'cancel-dump':
        print(command(args.socket, 'target-cancel-dump ' + args.target))
        return 0

    if args.operation == 'status':
        result = json.loads(command(args.socket, 'title-operation-status ' + args.target))
        print(json.dumps(result, indent=2))
        return 0 if result.get('success', True) else 1
    if args.operation == 'busy':
        print(command(args.socket, 'target-busy'))
        return 0
    if args.operation == 'watch-busy':
        with subscribe(args.socket, 'operations', timeout) as sock, sock.makefile(encoding='utf-8') as changes:
            for line in changes:
                if json.loads(line)['kind'] in ('target_busy', 'target_idle'):
                    print(line, end='', flush=True)
        return 0

    target = getattr(args, 'target', None)
    if (device := getattr(args, 'device', None)) is not None:
        target = LOAD_DEVICE_PREFIX[device] + target
    if args.operation in ('pkill', 'psuspend', 'presume', 'app-suspend', 'app-resume', 'pdump', 'snapshot'):
        target = process_target(args.socket, target)
        args.operation = {'pkill': 'kill', 'psuspend': 'app-suspend', 'presume': 'app-resume'}.get(
            args.operation, args.operation)
    if args.operation in SAVE_DATA:
        options = {name: value for name in ('userid', 'raw', 'all_users')
                   if (value := getattr(args, name, None)) is not None}
        request_payload(args.operation, target, options=options)
        parameters = [] if target is None else [target]
        request = 'target-submit ' + json.dumps([args.client, args.operation, *parameters, options])
    elif ((args.operation in LIVE_AREA or args.operation in TOOLS)
            and args.client is None and not args.submit_only):
        request_payload(args.operation, target)
        request = 'title-operation ' + json.dumps([args.operation, target])
    else:
        parameters = [] if target is None else [target]
        if args.operation in MODULE_COMMANDS:
            parameters.insert(0, args.pid)
        elif args.operation in ('pdump', 'snapshot'):
            if args.level is not None:
                parameters.append(args.level)
            if args.directory is not None:
                parameters.extend(('--directory', args.directory))
            if args.destination is not None:
                parameters.extend(('--destination', args.destination))
        parameters.extend(getattr(args, 'arguments', ()))
        options = {name: value for name in ('working_directory', 'mapping_file', 'priority', 'stack_size')
                   if (value := getattr(args, name, None)) is not None}
        if args.operation in ('launch', 'spawn') and device == 'raw' and loadp_is_title(target):
            options['raw_path'] = True
        if options:
            parameters.append(options)
        operation = args.operation + '-suspended' if getattr(args, 'suspended', False) else args.operation
        request = 'target-submit ' + json.dumps([args.client, operation, *parameters])
    try:
        extra_sockets = getattr(args, 'also_on', None)
        quiet = getattr(args, 'quiet', False)
        if extra_sockets:
            paths = dict.fromkeys(path.resolve() for path in (args.socket, *extra_sockets))
            results = {}
            for path in paths:
                try:
                    results[str(path)] = run_operation(path, request, args.client, timeout, args.submit_only,
                                                       quiet=quiet)
                except (OSError, ValueError) as error:
                    results[str(path)] = dict(success=False, error=str(error))
            success = all(result.get('success', True) for result in results.values())
            print(json.dumps(dict(success=success, targets=results), indent=2))
            return 0 if success else 1
        result = run_operation(args.socket, request, args.client, timeout, args.submit_only, quiet=quiet)
        if args.submit_only:
            print(json.dumps(result))
            return 0
        print(json.dumps(result, indent=2))
        return 0 if result['success'] else 1
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    from host_compat import configure_utf8_stdio
    configure_utf8_stdio()
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        sys.exit(f'title_lifecycle: {error}')
