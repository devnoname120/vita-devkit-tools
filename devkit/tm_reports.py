#!/usr/bin/env python3
"""Discover and run Target Manager commands on saved targets and existing control sockets."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from dataclasses import dataclass
from difflib import get_close_matches
import errno
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import signal
import sqlite3
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Lock, current_thread, main_thread
from time import monotonic_ns, time_ns

from psp2ctrl_help import COMMANDS
from psp2ctrl_args import split_sdk_args
from title_lifecycle import INSTALLED_APP_OPCODES


@dataclass(frozen=True)
class Report:
    options: tuple[str, ...]
    description: str
    operands: tuple[str, ...] = ()
    tool: str = 'process_snapshot.py'
    optional_operands: tuple[str, ...] = ()


POWER_ACTIONS = {'on': 'on', 'off': 'off', 'suspend': 'standby', 'reboot': 'reboot',
                 'on-locked': 'on-lock-screen', 'reboot-locked': 'reboot-lock-screen'}
RELAY_ARGUMENTS = {'get-logging-level': (0,), 'set-logging-level': (1,), 'pcap': (0, 1, 3), 'netlog': (1,)}
REPORTS = {
    **{name: Report((), f'Submit {operation} to the selected registered DevKits.',
                    tool='tm_network.py', optional_operands=('[DEVKIT ...]',))
       for name, operation in POWER_ACTIONS.items()},
    'battery': Report((), 'Read the nine battery fields in stock text format.',
                      tool='battery_monitor.py', optional_operands=('[DEVKIT]',)),
    'breakpoints': Report(('--sdk-text', '--breakpoints'), 'List native software breakpoints for a process.',
                          ('PID_OR_NAME',), optional_operands=('[DEVKIT]',)),
    'console': Report((), 'Follow read-only console output until Ctrl-C or the subscription closes.',
                      tool='console_output.py', optional_operands=('[CHANNEL]', '[FORMAT]', '[DEVKIT]')),
    'cp': Report((), 'Copy between the host and the DevKit. Existing files are replaced.',
                 ('SOURCE', 'DESTINATION'), tool='app_data.py'),
    'cpio': Report((), 'Copy the manifest paths relative to the current directory.',
                   ('VITA_ROOT', 'MANIFEST'), tool='app_data.py'),
    'coredump': Report((), 'Print a saved Target Manager core dump report.',
                       ('FILE',), tool='core_bridge.py'),
    'coredump-object-summary': Report(('--object-summary',), 'Print synchronization-object totals from a saved dump.',
                                      ('FILE',), tool='core_bridge.py'),
    'default': Report((), 'Show or select the saved default DevKit.', tool='tm_network.py',
                      optional_operands=('[DEVKIT]',)),
    'devices': Report((), 'List native storage devices and byte counts as JSON.',
                      optional_operands=('[DEVKIT]',)),
    'extract-userdata': Report(('--extract-userdata',), 'Export the saved callback payload to a new local file.',
                               ('PSP2DMP', 'FILE'), tool='core_bridge.py'),
    'fscase': Report((), 'Set host0 case sensitivity with an ignorecase or casesensitive prefix.',
                     ('MODE',), optional_operands=('[DEVKIT ...]',)),
    'find': Report((), 'Read the stock DevKit inventory from the specified SDK relay hosts.',
                   ('HOST',), tool='tm_network.py', optional_operands=('[HOST ...]',)),
    'fsinfo': Report(('options', '--sdk-text'), 'Read native file-serving options.', tool='app_data.py'),
    'fsroot': Report((), 'Set the supplied owner\'s host0 directory.',
                     ('PATH',), optional_operands=('[DEVKIT ...]',)),
    'get-network': Report((), 'Read the selected network emulation profile as SDK YAML.',
                          ('INTERFACE', 'CONFIG'), tool='tm_network.py', optional_operands=('[FILE]',)),
    'get-setting': Report((), 'Read the boot and latest values of a DevKit registry setting.',
                          ('SETTING',), optional_operands=('[DEVKIT]',)),
    'get-swinfo': Report((), 'Get the value of the DevKit software info setting.',
                         ('KEY',), optional_operands=('[DEVKIT]',)),
    'heapdump': Report((), 'Report an owned process or saved SceLibc heap in stock text.',
                        ('[view|check]', '{-p PID_OR_NAME|-c COREFILE}', '[MSPACE]'),
                        tool='heapdump.py'),
    'info': Report((), 'Print portable target information in the stock text layout.',
                   optional_operands=('[DEVKIT ...]',)),
    'ipconfig': Report((), 'Read one native network interface in stock text format.', ('INTERFACE',),
                      tool='tm_network.py'),
    'kernelthreads': Report(('--kernel-threads', '--sdk-table'), 'List native kernel thread IDs and names.',
                            optional_operands=('[DEVKIT]',)),
    'kill-app': Report((), 'Terminate one installed title and print the native process ID.',
                       ('TITLE',), tool='title_lifecycle.py', optional_operands=('[DEVKIT]',)),
    'lactivate': Report((), 'Activate the LiveArea of APP_HOME or one title.', tool='title_lifecycle.py',
                        optional_operands=('[TITLE]',)),
    'lclose': Report((), 'Close the LiveArea of APP_HOME or one title.', tool='title_lifecycle.py',
                     optional_operands=('[TITLE]',)),
    'list': Report((), 'List saved DevKits with live fields from supplied registered owners.', tool='tm_network.py'),
    'lopen': Report((), 'Open the LiveArea of APP_HOME or one title.', tool='title_lifecycle.py',
                    optional_operands=('[TITLE]',)),
    'lreopen': Report((), 'Reopen the LiveArea of APP_HOME or one title.', tool='title_lifecycle.py',
                      optional_operands=('[TITLE]',)),
    'ls': Report((), 'List native directory entries as JSON.', ('PATH',)),
    'mkdir': Report((), 'Create a directory on the DevKit.', ('PATH',), tool='app_data.py'),
    'mount-fs': Report((), 'Mount the SDK shared save area on the supplied DevKit.',
                       ('DEVICE',), tool='app_data.py', optional_operands=('[DEVKIT]',)),
    'mount-title': Report((), 'Mount one installed title with its authorized passcode.',
                          ('TITLE', 'PASSCODE'), tool='app_data.py', optional_operands=('[DEVKIT]',)),
    'mv': Report((), 'Rename a file or directory on the DevKit.', ('SOURCE', 'DESTINATION'), tool='app_data.py'),
    'name': Report((), 'Change the selected DevKit nickname and cache the confirmed value.',
                   ('NICKNAME',), tool='tm_network.py', optional_operands=('[DEVKIT]',)),
    'netstat': Report((), 'Read the native DNS servers and network stack counters in stock text format.',
                      tool='tm_network.py'),
    'pdump': Report((), 'Capture one process in the requested existing host0 directory.',
                     ('PID_OR_NAME', 'PATH', '{mini|full}'), tool='title_lifecycle.py',
                     optional_operands=('[DEVKIT]',)),
    'pkg-install': Report((), 'Install a local package from the selected owners\' served roots.',
                          ('PATH',), tool='package_targets.py', optional_operands=('[DEVKIT ...]',)),
    'pkg-uninstall': Report((), 'Uninstall a title and retain its native completion result.',
                            ('TITLE',), tool='package_targets.py', optional_operands=('[DEVKIT ...]',)),
    'pair-ds3': Report((), 'Pair a USB DualShock 3 with the selected DevKit.',
                       tool='controller_capture.py', optional_operands=('[DEVKIT]',)),
    'pair-ds4': Report((), 'Run the native DualShock 4 pairing tool on the selected DevKit.',
                       tool='title_lifecycle.py', optional_operands=('[DEVKIT]',)),
    'pkill': Report((), 'Terminate the one selected process.', ('PID_OR_NAME',),
                    tool='title_lifecycle.py', optional_operands=('[DEVKIT]',)),
    'plist': Report(('--table',), 'List native processes, parent IDs and paths.', optional_operands=('[DEVKIT]',)),
    'pmemory': Report((), 'Read a process memory range as a stock hex dump.',
                      ('PID_OR_NAME', 'ADDRESS', 'SIZE'), optional_operands=('[DEVKIT]',)),
    'pobjects': Report(('--pobjects-yaml',), 'Print a process resource snapshot as SDK YAML.',
                       ('PID_OR_NAME',), optional_operands=('[DEVKIT]',)),
    'pobjects-summary': Report(('--objects-summary',), 'Print synchronization-object totals.',
                               ('PID_OR_NAME',), optional_operands=('[DEVKIT]',)),
    'power': Report((), 'Read one native CP rail-current and thermal sample without changing power state.',
                    tool='battery_monitor.py'),
    'presume': Report((), 'Resume one AppMgr-suspended process.', ('PID_OR_NAME',),
                      tool='title_lifecycle.py', optional_operands=('[DEVKIT]',)),
    'resync-settings': Report((), 'Request the selected DevKits to refresh settings on the next boot.',
                              tool='tm_network.py', optional_operands=('[DEVKIT ...]',)),
    'protocol-info': Report((), 'Read the registered owner protocol route and registration in stock text format.',
                            ('PROTOCOL',), tool='tm_network.py', optional_operands=('[DEVKIT]',)),
    'psockets': Report(('--sdk-text', '--sockets'), 'List native sockets owned by a process.',
                       ('PID_OR_NAME',), optional_operands=('[DEVKIT]',)),
    'psuspend': Report((), 'Put one process into the AppMgr-suspended state.', ('PID_OR_NAME',),
                       tool='title_lifecycle.py', optional_operands=('[DEVKIT]',)),
    'rm': Report((), 'Unlink matching files or recursively remove one DevKit directory.',
                 ('PATH',), tool='app_data.py'),
    'rmdir': Report((), 'Remove matching empty directories on the DevKit.', ('PATH',), tool='app_data.py'),
    'screenshot': Report((), 'Save the app or system display to the requested image file.',
                         ('APP_OR_SYSTEM', 'FILE'), tool='vcp_capture.py', optional_operands=('[DEVKIT]',)),
    'sd-install': Report((), 'Import a savedata directory under the active host0 root.',
                         ('SAVEDATA_DIR',), tool='title_lifecycle.py', optional_operands=('[DEVKIT]',)),
    'sd-format': Report((), 'Format save data with the selected scope on a DevKit.',
                         tool='title_lifecycle.py', optional_operands=('[TITLE_ID]', '[DEVKIT]')),
    'set-battery-charge': Report((), 'Set the emulated charge and print the nine stock battery fields.',
                                 ('LEVEL',), tool='battery_monitor.py', optional_operands=('[DEVKIT]',)),
    'set-network': Report((), 'Apply a network emulation config number or SDK YAML profile.',
                          ('INTERFACE', '{CONFIG|FILE}'), tool='tm_network.py'),
    'set-setting': Report((), 'Write an integer or string setting on the selected DevKit.',
                          ('{string|integer}', 'SETTING'), tool='tm_network.py',
                          optional_operands=('[VALUE]', '[DEVKIT]')),
    'settings': Report((), 'List the current DevKit settings in stock text format.',
                       optional_operands=('[DEVKIT]',)),
    'settings-xml': Report((), 'Save the selected owner\'s native settings layout.',
                            ('FILE',), optional_operands=('[DEVKIT]',)),
    'snapshot': Report((), 'Extract a saved core framebuffer using the stock filename format.',
                       ('COREFILE', 'FILE'), tool='core_bridge.py'),
    'spawn-app': Report((), 'Launch one installed title and print the native process ID.',
                        ('TITLE',), tool='title_lifecycle.py', optional_operands=('[DEVKIT]',)),
    'stat': Report((), 'List native metadata for matching file or directory names as JSON.', ('PATH',)),
    'swinfo': Report((), 'List DevKit software information in stock text format.',
                     optional_operands=('[DEVKIT]',)),
    'touch': Report((), 'Set access and modification times for matching Vita paths.',
                    ('PATH',), tool='app_data.py'),
    'threadlist': Report(('--all-threads', '--sdk-table'), 'List native threads with their owning processes.',
                         optional_operands=('[DEVKIT]',)),
    'unmount-fs': Report((), 'Unmount the SDK shared save area on the supplied DevKit.',
                         ('DEVICE',), tool='app_data.py', optional_operands=('[DEVKIT]',)),
    'unmount-title': Report((), 'Unmount one installed title.',
                            ('TITLE',), tool='app_data.py', optional_operands=('[DEVKIT]',)),
    'voltages': Report((), 'Read one native CP voltage sample in stock text format.', tool='battery_monitor.py'),
}
FILE_R_FLAGS = {'cp': '[-R]', 'cpio': '[-r]', 'rm': '[-R]'}
FILE_SETTINGS = ('fscase', 'fsroot')
FILE_TITLE_MOUNTS = ('mount-title', 'unmount-title')
FILE_AREA_MOUNTS = ('mount-fs', 'unmount-fs')
PACKAGE_COMMANDS = ('pkg-install', 'pkg-uninstall')
PROCESS_REPORTS = ('breakpoints', 'kernelthreads', 'plist', 'pmemory', 'pobjects', 'pobjects-summary',
                   'psockets', 'threadlist')
PROCESS_ACTIONS = {'pkill': 'kill', 'psuspend': 'app-suspend', 'presume': 'app-resume'}
PAIR_COMMANDS = ('pair-ds3', 'pair-ds4')
CONTROLLER_STREAM_COMMANDS = ('record', 'recordex', 'playback')
UPDATE_COMMANDS = ('update', 'recover-cp', 'update-cp')
LIVEAREA_COMMANDS = ('lopen', 'lactivate', 'lclose', 'lreopen')
ROSTER_REPORTS = frozenset(
    name for name, report in REPORTS.items()
    if report.optional_operands == ('[DEVKIT]',)
    and name not in ('default', 'devices', 'name', 'sd-install', 'set-battery-charge')
)
HELP = frozenset(('help', 'interactive'))
COMMAND_NAMES = frozenset(entry.name for entry in COMMANDS)
ALIASES = {alias: entry.name for entry in COMMANDS for alias in entry.aliases if alias not in COMMAND_NAMES}
PUBLIC_COMMAND_NAMES = tuple(sorted(entry.name for entry in COMMANDS if not entry.hidden))
UNKNOWN_COMMAND_HINTS = {
    'ps': ('plist', 'list processes'),
    'launch': ('spawn-app', 'launch an installed title'),
    'run': ('spawn-app', 'launch an installed title'),
    'start': ('spawn-app', 'launch an installed title'),
    'stop': ('kill-app', 'terminate an installed title, or pkill for a process'),
    'threads': ('threadlist', 'list threads'),
    'dir': ('ls', 'list files'),
    'pull': ('cp', 'copy files between host and DevKit'),
    'push': ('cp', 'copy files between host and DevKit'),
    'get': ('cp', 'copy files between host and DevKit'),
    'put': ('cp', 'copy files between host and DevKit'),
    'install': ('pkg-install', 'install a package'),
    'uninstall': ('pkg-uninstall', 'uninstall a title'),
    'poweroff': ('off', 'power off a DevKit'),
    'shutdown': ('off', 'power off a DevKit'),
    'poweron': ('on', 'power on a DevKit'),
    'restart': ('reboot', 'reboot a DevKit'),
    'shot': ('screenshot', 'capture a screenshot'),
    'dump': ('pdump', 'capture a process core dump'),
}


def unknown_command_message(name):
    hint = UNKNOWN_COMMAND_HINTS.get(name)
    if hint is not None:
        target, description = hint
        return f"Unknown command {name!r} (use '{target}' to {description}). Run 'tm_reports.py help'."
    if name not in COMMAND_NAMES:
        matches = get_close_matches(name, PUBLIC_COMMAND_NAMES, n=3, cutoff=0.6)
        if matches:
            suggestions = ', '.join(repr(match) for match in matches)
            return f"Unknown command {name!r}. Did you mean {suggestions}? Run 'tm_reports.py help'."
    return f"Unknown command {name!r}. Run 'tm_reports.py help'."


def canonical(name):
    name = name.casefold()
    return ALIASES.get(name, name)


def prepare(args):
    if not args:
        return 'help', []
    name, *operands = args
    name = name.lstrip('-/')
    command, _, attached = name.lstrip(':').partition(':')
    if attached := attached.lstrip(':'):
        operands.insert(0, attached)
    return canonical(command or name), operands


def show_help(args):
    selected = args[0].casefold() if len(args) == 1 else ''
    entries = COMMANDS if selected == 'internal' else [
        entry for entry in COMMANDS if selected == entry.name or selected in entry.aliases]
    if not entries:
        entries = [entry for entry in COMMANDS if not entry.hidden]
    print('tm_reports.py [--socket SOCKET] COMMAND [ARG ...]')
    print('Stock psp2ctrl 3.60.0.2 commands with Linux routes')
    print()
    for entry in entries:
        print(f'  {entry.name} {entry.options}'.rstrip())
        report = REPORTS.get(entry.name)
        if (entry.name == 'default' and entry.options) or (entry.name == 'find' and not entry.options):
            report = None
        if report:
            scope = () if report.tool == 'core_bridge.py' or entry.name in ('default', 'find') else (
                ('[--socket SOCKET]',) if entry.name in ('list', 'heapdump', *FILE_SETTINGS, *PACKAGE_COMMANDS,
                                                       'name', 'protocol-info', 'resync-settings', 'set-battery-charge',
                                                       'set-setting', 'touch',
                                                       *POWER_ACTIONS)
                else ('--socket', 'SOCKET'))
            leading = (FILE_R_FLAGS[entry.name],) if entry.name in FILE_R_FLAGS else ()
            if entry.name in PACKAGE_COMMANDS:
                leading = ('[--progress]', '[--quiet]') if entry.name == 'pkg-uninstall' else ('[--progress]',)
            if entry.name in ('sd-format', 'sd-install'):
                leading = (('[/userid:SLOT | /raw | /allusers]',) if entry.name == 'sd-format' else
                           ('[--progress | --plan]', '[/userid:SLOT | /raw]'))
            words = ('tm_reports.py', *scope, entry.name, *leading, *report.operands,
                     *report.optional_operands)
            print(f"      {' '.join(words)}")
            print(f'      {report.description}')
            if entry.name in ('devices', 'ls', 'stat'):
                print('      Add --sdk-fs-text for the legacy en-US text report.')
            if entry.name == 'devices':
                print('      Repeat --devices-socket SOCKET for explicitly owned DevKits and use '
                      'registered names, hardware IDs or wildcard selectors.')
                print('      Use --sdk-fs-text with those sockets to print one combined table.')
            if entry.name == 'info':
                print('      Repeat --target-socket SOCKET to select from an owned roster, or '
                      'use --registry FILE to select an explicit saved roster without an owner socket.')
            if entry.name == 'list':
                print('      Use --registry FILE for a saved roster and --target-socket SOCKET for additional owners.')
            if entry.name == 'default':
                print('      Use --registry FILE to read an explicit saved roster.')
            if entry.name in PROCESS_REPORTS:
                print('      With a single --socket, DEVKIT identifies that owner. Use --registry FILE for saved names.')
            if entry.name in ROSTER_REPORTS or entry.name in ('console', 'sd-install', 'sd-format'):
                print('      Repeat --target-socket SOCKET to route DEVKIT to a supplied owner.')
            if entry.name in (*FILE_SETTINGS, *PACKAGE_COMMANDS):
                print('      Repeat --target-socket SOCKET to select from explicitly supplied registered owners.')
            if entry.name in ('name', 'resync-settings', 'set-battery-charge', 'set-setting', *POWER_ACTIONS):
                print('      Use --registry FILE for saved targets or repeat --target-socket for an owned roster.')
            if entry.name == 'off':
                print('      Use off --power-events JSONL [DEVKIT ...] to record managed forced-off attempts.')
            if entry.name == 'touch':
                print('      With no control socket, use the powered-on default from the saved registry.')
            if entry.name in ('get-network', 'ipconfig', 'netstat', 'protocol-info', 'power', 'voltages'):
                print(f'      For JSON use {entry.route}.')
            if entry.name == 'set-network':
                print(f'      For standalone use {entry.route}.')
                print(f'      {entry.note}')
            if entry.name in (*FILE_TITLE_MOUNTS, *FILE_AREA_MOUNTS):
                print(f'      For standalone use {entry.route}.')
            if entry.name == 'sd-install':
                print(f'      For a native DevKit directory use {entry.route}.')
                print('      Add --plan before the scope flags to check the served backup without submitting.')
        else:
            for line in (entry.route, entry.note):
                if line:
                    print(f'      {line}')
            if selected == 'monitor' and entry.name == 'monitor':
                print()
                monitor_arguments().print_help()
        if entry.aliases:
            print(f"      Stock alias {' '.join(entry.aliases)}")
    print()
    print('Run external routes with their Linux CLI arguments.')


class PromptConnections:
    def __init__(self, stack, socket, target_sockets, registry, host0):
        self.stack = stack
        self.primary = socket
        self.borrowed = tuple(target_sockets)
        self.registry = registry
        self.host0 = host0
        self.managed = {}
        self.cache_sizes = {}

    def sockets(self):
        from tm_targets import TargetRegistry

        primary = self.primary
        paths = self.borrowed + tuple(path for path, _ in self.managed.values())
        if primary is None and self.managed:
            default = TargetRegistry(self.registry).default()
            session = self.managed.get(default['hardware_id']) if default else None
            primary = (session or next(iter(self.managed.values())))[0]
            paths = tuple(path for path in paths if path != primary)
        return primary, paths

    def connect(self, identity):
        from managed_target import managed_target

        if self.host0 is None:
            self.host0 = Path(self.stack.enter_context(TemporaryDirectory(prefix='vita-prompt-host0-')))
        scope = ExitStack()
        options = {'console_cache_size': self.cache_sizes[identity]} if identity in self.cache_sizes else {}
        path = scope.enter_context(managed_target(identity, self.host0, self.registry, notify=None, **options))
        self.stack.callback(scope.close)
        self.managed[identity] = path, scope

    def disconnect(self, identity, path):
        if identity in self.managed:
            _, scope = self.managed.pop(identity)
            scope.close()
            return

        from launch_console import release_after_run
        from tm_network import target_sessions

        original = path.stat()
        if identity not in target_sessions((path,), 5):
            raise ValueError('The control socket no longer serves the selected DevKit')
        with release_after_run(path, 5):
            if not os.path.samestat(original, path.stat()):
                raise ValueError('The control socket changed before session release')
        if self.primary is not None and Path(self.primary).resolve() == path:
            self.primary = None
        self.borrowed = tuple(item for item in self.borrowed if item.resolve() != path)

    def select_targets(self, selectors):
        from tm_targets import TargetRegistry, select_target_list

        primary, others = self.sockets()
        paths = ((Path(primary),) if primary is not None else ()) + others
        owners = report_owners(paths)
        records = {row['hardware_id']: row for row in TargetRegistry(self.registry).targets()}
        for identity in owners:
            records.setdefault(identity, dict(hardware_id=identity, name='', is_default=False))
        if self.primary is not None and len(paths) == 1 and len(owners) == 1:
            selected_id, = owners
            records = {identity: dict(row, is_default=identity == selected_id) for identity, row in records.items()}
        targets, invalid = select_target_list(records.values(), selectors)
        for selector in invalid:
            print(f'Invalid target: {selector}', file=sys.stderr)
        return targets, owners

    def set_cache_size(self, text, selectors, *, defer=False):
        from title_lifecycle import command

        try:
            # The SDK daemon clamps the unsigned entry count to this floor.
            count = max(4096, stock_uint32(text))
        except ValueError:
            print(f'[ERROR]: Invalid arg: {text}', file=sys.stderr)
            return 255
        targets, owners = self.select_targets(selectors)
        if not targets:
            print('[ERROR]: No target found' if selectors else '[ERROR]: Empty target list', file=sys.stderr)
            return 255
        for target in targets:
            identity = target['hardware_id']
            owner = owners.get(identity)
            try:
                if owner is not None:
                    if command(owner[0], f'cache-size {count}') != str(count):
                        raise ValueError('The owner did not confirm the console cache size')
                elif not defer:
                    raise ValueError('No supplied control socket for this DevKit')
            except (OSError, ValueError) as error:
                print(f'[ERROR]: Failed to update target {target["name"] or identity}', file=sys.stderr)
                print(error, file=sys.stderr)
                return 255
            if defer:
                self.cache_sizes[identity] = count
        return 0

    def run(self, operation, selectors):
        from devkit_console import LinkLost
        from tm_network import force_disconnect_registered

        targets, owners = self.select_targets(selectors)
        if not targets:
            print('[INFO] No DevKits found', file=sys.stderr)
            return 255
        succeeded = False
        for target in targets:
            identity = target['hardware_id']
            owner = owners.get(identity)
            label = target.get('cached_name') or target['name'] or identity
            try:
                if operation == 'connect':
                    if owner is None and identity not in self.managed:
                        self.connect(identity)
                elif identity in self.managed:
                    self.disconnect(identity, self.managed[identity][0])
                elif owner is not None:
                    self.disconnect(identity, owner[0])
                elif operation == 'force-disconnect':
                    force_disconnect_registered(target)
                else:
                    print(f'[INFO] You are not connected to: {label}')
            except (LinkLost, OSError, ValueError) as error:
                print(f'[ERROR]: Operation failed on target {label}', file=sys.stderr)
                print(error, file=sys.stderr)
            else:
                succeeded = True
        return 0 if succeeded else 255


def end_prompt(signum, _frame):
    raise SystemExit(128 + signum)


def interactive(socket, *, sdk_quoting=False, sdk_fs_text=False, target_sockets=(), registry=None, host0=None,
                relay_control=None):
    discovery = {}
    mapped = None

    def release_pfs():
        if mapped is not None:
            try:
                stock_unmap_pfs([], mapped, cleanup=True)
            except (OSError, ValueError) as error:
                print(f'[ERROR]: {error}', file=sys.stderr)

    with ExitStack() as stack:
        if current_thread() is main_thread():
            from host_compat import safe_signals
            for signum in safe_signals('SIGHUP', 'SIGTERM'):
                previous = signal.signal(signum, end_prompt)
                stack.callback(signal.signal, signum, previous)
            for signum in safe_signals('SIGBREAK'):
                previous = signal.signal(signum, signal.default_int_handler)
                stack.callback(signal.signal, signum, previous)
        connections = PromptConnections(stack, socket, target_sockets, registry, host0)
        stack.callback(release_pfs)
        while True:
            try:
                print('tm-reports> ', end='', flush=True)
                line = sys.stdin.readline()
                if not line:
                    return 0
                try:
                    words = split_sdk_args(line) if sdk_quoting else shlex.split(line)
                except ValueError as error:
                    print(f'Invalid command line: {error}', file=sys.stderr)
                    continue
                if words or sdk_quoting:
                    # Blank stock input resolves to an unrecognized command.
                    words = words or ['']
                    operation, selectors = prepare(words)
                    if operation in ('connect', 'disconnect', 'force-disconnect') or (operation == 'cache-size' and selectors):
                        try:
                            if operation == 'cache-size':
                                connections.set_cache_size(selectors[0], selectors[1:], defer=True)
                            else:
                                connections.run(operation, selectors)
                        except (OSError, ValueError, sqlite3.Error) as error:
                            print(f'{operation}: {error}', file=sys.stderr)
                        continue
                    primary, others = connections.sockets()
                    if operation in ('map', 'unmap'):
                        try:
                            if operation == 'map':
                                mapped = stock_map_pfs(primary, selectors, registry=registry, target_sockets=others)
                            elif stock_unmap_pfs(selectors, mapped):
                                mapped = None
                        except (OSError, ValueError, sqlite3.Error) as error:
                            print(f'[ERROR]: {error}', file=sys.stderr)
                        continue
                    dispatch(words, primary, sdk_quoting=sdk_quoting, sdk_fs_text=sdk_fs_text, in_prompt=True,
                             target_sockets=others, registry=registry, discovery=discovery,
                             relay_control=relay_control)
            except KeyboardInterrupt:
                print()


def stock_uint32(value):
    if re.fullmatch(r'0[xX][0-9A-Fa-f]+', value):
        number = int(value, 16)
    elif re.fullmatch(r'[+-]?[0-9]+', value.strip()):
        number = int(value, 10)
    else:
        raise ValueError(f'Expected a decimal or hexadecimal unsigned integer, got {value!r}')
    if not 0 <= number < 1 << 32:
        raise ValueError(f'Expected a 32-bit unsigned integer, got {value!r}')
    return number


def stock_logging_level(text):
    try:
        if text.lower().startswith('0x'):
            number = stock_uint32(text)
            return number - (1 << 32) if number >= 1 << 31 else number
        decimal = text.strip(' \t\n\r\v\f')
        if re.fullmatch(r'[+-]?[0-9]+', decimal):
            number = int(decimal)
            if -(1 << 31) <= number < 1 << 31:
                return number
    except ValueError:
        pass
    raise ValueError(f'Invalid argument, expected integer : {text}')


def stock_relay_command(operation, operands, relay):
    from tm_network import LOG_LEVELS, cp_control_request, netlog

    if len(operands) not in RELAY_ARGUMENTS[operation]:
        print(f"Invalid arguments for {operation!r}. Run 'tm_reports.py help {operation}'.", file=sys.stderr)
        return 255
    if relay is None:
        raise ValueError('Select the running relay with --relay-control SOCKET')
    if operation == 'get-logging-level':
        level = cp_control_request(relay, 5, action='logging-level')['level']
        if type(level) is not int or not 0 <= level < len(LOG_LEVELS):
            raise ValueError('The relay returned an invalid logging level')
        print(f'LOG_LEVEL_{LOG_LEVELS[level].upper()} ({level})')
    elif operation == 'set-logging-level':
        requested = stock_logging_level(operands[0])
        maximum = len(LOG_LEVELS) - 1
        level = min(max(requested, 0), maximum)
        if level != requested:
            bound = 'minimum' if requested < 0 else 'maximum'
            print(f'[INFO] Logging level outside of acceptible range, using {bound} value of {level}')
        cp_control_request(relay, 5, action='logging-level', level=level)
    elif operation == 'netlog':
        if not operands[0]:
            raise ValueError('Specify a packet log filename')
        netlog(relay, 5, Path(operands[0]), message_stream=sys.stdout)
    else:
        request = {'action': 'pcap'}
        if operands:
            if not operands[0]:
                raise ValueError('Specify a packet log filename')
            request['file'] = str(Path(operands[0]).resolve())
        if len(operands) == 3:
            if not operands[1]:
                raise ValueError('Specify an alternate packet log filename')
            count = stock_uint32(operands[2])
            if count == 0:
                raise ValueError('Invalid size')
            request.update(alternate=str(Path(operands[1]).resolve()), rotate_bytes=count << 20)
        cp_control_request(relay, 5, **request)
    return 0


def stock_hostexec(operands, *, relay_control=None, registry=None, socket=None, target_sockets=()):
    from title_lifecycle import command
    from tm_network import cp_control_request
    from tm_targets import TargetRegistry

    if len(operands) > 1:
        print("Invalid arguments for 'hostexec'. Run 'tm_reports.py help hostexec'.", file=sys.stderr)
        return 255
    desired = None
    if len(operands) == 1:
        value = operands[0].lower()
        if value == 'enable':
            desired = True
        elif value == 'disable':
            desired = False
        else:
            print('[ERROR]: Invalid argument, expected either "enable" or "disable".', file=sys.stderr)
            return 255
    host_sockets = tuple(dict.fromkeys(
        ([Path(socket)] if socket is not None else []) + [Path(path) for path in target_sockets]))
    if desired is None:
        if relay_control is not None:
            reply = cp_control_request(relay_control, 5, action='host-exec')
            enabled = reply.get('enabled') if isinstance(reply, dict) else None
            if type(enabled) is not bool:
                raise ValueError('The relay returned an invalid hostexec state')
        elif registry is not None:
            enabled = TargetRegistry(registry).host_exec_enabled()
        elif host_sockets:
            state = command(host_sockets[0], 'hostexec')
            if state not in ('enabled', 'disabled'):
                raise ValueError('The debug host returned an invalid hostexec state')
            enabled = state == 'enabled'
        else:
            enabled = TargetRegistry(None).host_exec_enabled()
        print(f'Launching host processes: {"enabled" if enabled else "disabled"}')
        return 0
    if relay_control is not None:
        cp_control_request(relay_control, 5, action='host-exec', enabled=desired)
        if registry is not None:
            TargetRegistry(registry).set_host_exec_enabled(desired)
    elif registry is not None:
        TargetRegistry(registry).set_host_exec_enabled(desired)
    elif not host_sockets:
        TargetRegistry(None).set_host_exec_enabled(desired)
    mode = 'enable' if desired else 'disable'
    expected = 'enabled' if desired else 'disabled'
    for path in host_sockets:
        if command(path, f'hostexec {mode}') != expected:
            raise ValueError('The debug host did not confirm the hostexec state')
    return 0


def stock_memory(socket, selector, address, size):
    from dbgp import DBGP
    from deci4p_client import Pipe
    from process_snapshot import read_memory

    location, length = stock_uint32(address), stock_uint32(size)
    try:
        selector = str(stock_uint32(selector))
    except ValueError:
        pass  # The SDK looks up a process name if PID parsing fails.
    with Pipe(socket, DBGP) as pipe:
        read_memory(pipe, selector, location, length, None, sdk_text=True)


def stock_interface_id(selector):
    from tm_diagnostics import INTERFACES

    name = selector.lower()
    if name in INTERFACES:
        return INTERFACES.index(name) + 1
    try:
        return stock_uint32(selector)
    except ValueError as error:
        raise ValueError('Not a valid interface name or index.') from error


def stock_network_report(socket, operation, *operands):
    from dbgp import DBGP
    from deci4p_client import Pipe
    from tm_diagnostics import (NetworkDiagnostics, sdk_interface_text,
                                sdk_network_system_text, sdk_resolver_text)

    interface_id = stock_interface_id(operands[0]) if operation == 'ipconfig' else None
    with Pipe(socket, DBGP) as pipe:
        diagnostics = NetworkDiagnostics.for_pipe(pipe)
        if interface_id is not None:
            sys.stdout.write(sdk_interface_text(diagnostics.interface_by_id(interface_id), interface_id))
        else:
            sys.stdout.write(sdk_resolver_text(diagnostics.resolver()))
            sys.stdout.write(sdk_network_system_text(diagnostics.system()))
    return 0


def stock_network_emulation(socket, interface, config, output=None):
    from dbgp import DBGP
    from deci4p_client import Pipe
    from tm_diagnostics import NetworkDiagnostics, sdk_emulation_yaml

    interface_id, option = stock_interface_id(interface), stock_uint32(config)
    if output is not None and (not output or '\0' in output):
        raise ValueError('Specify a network emulation profile output file')
    with Pipe(socket, DBGP) as pipe:
        parameters = NetworkDiagnostics.for_pipe(pipe).emulation_parameters_by_id(interface_id, option)
    profile = sdk_emulation_yaml(parameters)
    if output is None:
        sys.stdout.write(profile)
    else:
        replace_report_file(Path(os.path.abspath(output)), profile.encode('utf-8'))
    return 0


def stock_set_network_emulation(socket, interface, config):
    from dbgp import DBGP
    from deci4p_client import Pipe
    from tm_diagnostics import EMULATION_SIZE, NetworkDiagnostics, read_sdk_emulation

    interface_id = stock_interface_id(interface)
    profile = Path(config)
    # A real file takes precedence over a numeric name in the SDK plug-in.
    if profile.is_file():
        option, parameters = 0, read_sdk_emulation(profile)
    else:
        option, parameters = stock_uint32(config), bytes(EMULATION_SIZE)
    with Pipe(socket, DBGP) as pipe:
        NetworkDiagnostics.for_pipe(pipe).set_emulation_by_id(interface_id, option, parameters)
    return 0


def owned_target_session(socket, selector, timeout=5, *, registry=None, sdk_selector=False):
    from tm_network import target_sessions
    from tm_targets import TargetRegistry

    if selector in ('*', '@'):
        raise ValueError("This command does not support '*'")
    sessions = target_sessions((socket,), timeout)
    if not sessions:
        raise ValueError('Select a control socket opened for a registered DevKit')
    identity, (session,) = next(iter(sessions.items()))
    if selector is not None and selector.casefold() != identity:
        saved = TargetRegistry(registry)
        if sdk_selector:
            query = selector.casefold()
            known = saved.targets()
            matches = [target for target in known if target['hardware_id'] == query]
            if query and not matches:
                matches = [target for target in known if query in (
                    target['name'].casefold(), (target.get('cached_name') or '').casefold())]
            if not matches:
                raise ValueError(f"No target found called '{selector}'")
            if len(matches) != 1:
                raise ValueError(f"Target {selector!r} is ambiguous. Use its hardware ID.")
            target, = matches
        else:
            target = saved.get(selector)
        if target['hardware_id'] != identity:
            raise ValueError('The requested DevKit differs from the one on the control socket')
    return identity, session


@contextmanager
def checked_cp_session(identity, session, timeout=5, *, exact_unit=True):
    from tm_network import NetworkLink

    if not {'host', 'port', 'unit'} <= session.keys():
        raise ValueError('The active DevKit session did not report its endpoint and unit')
    unit = session['unit']
    with NetworkLink(session['host'], session['port'], timeout) as link:
        if exact_unit:
            if link.hardware_id(unit) != identity:
                raise ValueError('The DevKit hardware ID changed since the debug host connected')
        else:
            unit = link.registered_unit(identity, unit)
        yield link, unit


@contextmanager
def registered_cp(socket, selector):
    with checked_cp_session(*owned_target_session(socket, selector)) as cp:
        yield cp


def stock_battery(socket, selector=None):
    from battery_monitor import FIELDS, Monitor, sdk_battery_text

    identity, session = owned_target_session(socket, selector)
    if type(session.get('unit')) is not int:
        raise ValueError('The owned session did not report a valid DevKit unit')
    with checked_cp_session(identity, session) as (link, unit):
        link.connect(unit, hardware_id=identity, exact_unit=True)
        monitor = Monitor(timeout=link.timeout, exchange=link.cp_exchange)
        values = monitor.battery(range(len(FIELDS)))
    sys.stdout.write(sdk_battery_text(values))
    return 0


def stock_channel_report(socket, name):
    from battery_monitor import (Monitor, format_power, format_voltages,
                                 sdk_power_text, sdk_voltages_text)

    if name == 'power':
        operation, command, decode, render = 'power', 2, format_power, sdk_power_text
    else:
        operation, command, decode, render = 'voltage', 18, format_voltages, sdk_voltages_text
    identity, session = owned_target_session(socket, None)
    with checked_cp_session(identity, session) as (link, unit):
        link.connect(unit, hardware_id=identity, exact_unit=True)
        monitor = Monitor(timeout=link.timeout, exchange=link.cp_exchange)
        channels = monitor.config()['channels']
        sequence, result, data = monitor.query_channel(command)
    if result:
        raise ValueError(f'Error querying {operation} data: native CP result {result:#x}')
    sys.stdout.write(render(sequence, decode(channels, data)))
    return 0


def run_stock_progress(socket, request, client, timeout, submit_only, *, quiet=False, output):
    from title_lifecycle import run_operation

    phase, progress_bar = None, None

    def display(progress):
        nonlocal phase, progress_bar
        if phase != progress['kind']:
            if progress_bar is not None:
                progress_bar(100)
            print(file=output)
            suffix = f" ({progress['value']} seconds)" if progress['value'] else ''
            print(progress['message'] + suffix, end='', file=output, flush=True)
            progress_bar = stock_discovery_progress(output)
            phase = progress['kind']
        percent = min(100, progress['percent'])
        progress_bar(percent)
        if percent == 100:
            print(file=output, flush=True)

    report = run_operation(socket, request, client, timeout, submit_only, quiet=quiet, announce=False,
                           on_progress=display)
    if progress_bar is not None:
        progress_bar(100)
        print(file=output, flush=True)
    return report


def stock_title_tool(socket, request, label, activity):
    report = run_stock_progress(socket, request, None, None, False, output=sys.stdout)
    if report.get('success'):
        return 0
    if 'dcmp_status' in report:
        print(f'[ERROR]: {label}: Description:"{report["message"]}" '
              f'Result:0x{report["dcmp_status"]:x} RawResult:0x{report["tool_result"]:x}', file=sys.stderr)
    elif report.get('loadp_result'):
        print(f'[ERROR]: {label}: LOADP {activity} failed ({report["loadp_result"]:#x})', file=sys.stderr)
    else:
        message = report.get('error') or f'{activity.capitalize()} was cancelled'
        print(f'[ERROR]: {label}: {message}', file=sys.stderr)
    return 255


def stock_tool_target_name(identity, registry):
    from tm_targets import TargetRegistry

    with suppress(ValueError):
        target = TargetRegistry(registry).get(identity)
        return target.get('cached_name') or target['name'] or identity
    return identity


def stock_map_pfs(socket, operands, *, registry=None, target_sockets=()):
    from pfs_map import map_pfs

    if not 1 <= len(operands) <= 2:
        raise ValueError('Expected map MOUNTPOINT [nopoweron]')
    no_wake = len(operands) == 2
    if no_wake and operands[1].casefold() != 'nopoweron':
        raise ValueError('Invalid option')
    mountpoint = Path(operands[0]).expanduser().resolve(strict=True)
    if not mountpoint.is_dir() or os.path.ismount(mountpoint):
        raise ValueError('Expected a local directory that is not already a mount point')
    if target_sockets:
        socket, _ = select_open_owner(socket, target_sockets, registry, None)
    if socket is None:
        arguments = [str(mountpoint), '--target=']
        if registry is not None:
            arguments.extend(('--registry', str(registry)))
        if not no_wake:
            arguments.append('--power-on')
    else:
        arguments = [str(socket), str(mountpoint)]
    process = map_pfs(arguments, mountpoint)
    print(f'PFS mounted at {mountpoint}')
    return mountpoint, process


def stock_unmap_pfs(operands, mapped=None, *, cleanup=False):
    from pfs_map import unmap_pfs
    from pfs_mount import unmount

    if len(operands) > 1:
        raise ValueError('Expected unmap [MOUNTPOINT]')
    tracked_path, process = mapped if mapped is not None else (None, None)
    if cleanup and (process is None or process.poll() is not None):
        return True
    if operands:
        mountpoint = Path(operands[0]).expanduser().resolve(strict=True)
        unmount(mountpoint)
    else:
        mountpoint = unmap_pfs(expected=tracked_path if cleanup else None)
    if mountpoint == tracked_path and process is not None:
        with suppress(subprocess.TimeoutExpired):
            process.wait(timeout=5)
    return mountpoint == tracked_path


def stock_pair_controller(socket, name, selector=None, *, registry=None):
    from controller_capture import pair_ds3

    identity, session = owned_target_session(socket, selector, registry=registry, sdk_selector=True)
    with checked_cp_session(identity, session) as (link, unit):
        if link.power_state(unit) != 0x100:
            print('[ERROR]: Target not powered on!', file=sys.stderr)
            return 255
    if name == 'pair-ds3':
        pair_ds3(socket)
        print("Please disconnect the controller's USB cable.")
        return 0
    return stock_title_tool(socket, 'title-operation ["pair", null]',
                            stock_tool_target_name(identity, registry), 'pairing')


def stock_record_options(operands):
    if len(operands) > 4:
        raise ValueError('Invalid number of arguments')
    channels = 3
    devices = {'all': 3, 'controller': 1, 'touch': 2}
    filters = {'filter': 0, 'deadzone': 32}
    limits = {'filter': 255, 'deadzone': 127}
    warnings = {
        'filter': 'Error parsing noise reduction, using the current noise reduction :',
        'deadzone': 'Error parsing dead zone width, using the default dead zone width:',
    }
    index = 0
    for operand in operands:
        name, equals, value = operand.casefold().partition('=')
        if not equals and name in devices:
            channels = devices[name]
        elif equals and name in filters:
            value = value.strip()
            try:
                number = int(value) if re.fullmatch(r'[+-]?[0-9]+', value) else -1
            except ValueError:
                number = -1
            if 0 <= number <= limits[name]:
                filters[name] = number
            else:
                print(f'{warnings[name]} {filters[name]}', file=sys.stderr)
        else:
            break
        index += 1
    return channels, filters['filter'], filters['deadzone'], operands[index:]


def stock_controller_stream(socket, name, operands, *, registry, target_sockets, in_prompt):
    from controller_capture import main as controller_main

    playback = name == 'playback'
    option = '--input' if playback else '--output'
    file = '-'
    if operands[:1] == [option]:
        if len(operands) < 2:
            raise ValueError(f'{option} requires a capture filename')
        file, operands = operands[1], operands[2:]
    if in_prompt and file == '-':
        raise ValueError(f'Use {option} FILE inside the prompt')
    if file != '-':
        file = os.fspath(Path(file).expanduser().absolute())
        if not playback and os.path.lexists(file):
            raise ValueError(f'Capture already exists at {file}')
    if playback:
        selectors = operands
        arguments = ['play']
    else:
        channels, noise, deadzone, selectors = stock_record_options(operands)
        arguments = ['record', '--sdk-filters', '--channels', str(channels),
                     '--filter', str(noise), '--deadzone', str(deadzone)]
        if name == 'recordex':
            arguments.append('--extended')
    if len(selectors) > 1:
        raise ValueError('Invalid number of arguments')
    selector = selectors[0] if selectors else None
    if target_sockets:
        socket, selector = select_open_owner(socket, target_sockets, registry, selector)
    if selector is not None:
        owned_target_session(socket, selector, registry=registry, sdk_selector=True)
    controller_main([*arguments, '--socket', os.fspath(socket), file])
    return 0


def stock_target_endpoint(socket, sockets, registry, selector):
    if socket is not None and not sockets:
        identity, session = owned_target_session(socket, selector, registry=registry, sdk_selector=True)
        return identity, session, True
    target, session, owned = select_cp_target(registry, socket, sockets, selector)
    return target['hardware_id'], session, owned


def stock_activate(file, socket, target_sockets, registry, relay_control):
    from tm_activation import activate_managed
    from tm_network import activate_file, activation_input
    from tm_targets import TargetRegistry

    source = activation_input(Path(file))
    if relay_control is None:
        raise ValueError('Select the matching local CP relay with --relay-control SOCKET')
    target = select_exact_target(TargetRegistry(registry).targets(), None)
    identity = target['hardware_id']
    paths = ((Path(socket),) if socket is not None else ()) + tuple(target_sockets)
    owner = report_owners(paths).get(identity) if paths else None
    if paths and owner is None:
        raise ValueError(f'No supplied control socket for default DevKit {target["name"] or identity}')

    bar = None

    def progress(percent):
        nonlocal bar
        if bar is None:
            print('\nUpdate Activation', end='')
            bar = stock_discovery_progress(sys.stdout)
        bar(percent)

    try:
        if owner is None:
            activate_managed(source, target['host'], target['port'], target['unit'], relay_control, 5, 120,
                             expected_hardware_id=identity, progress=progress)
        else:
            activate_file(source, owner[0], relay_control, 5, 120,
                          expected_hardware_id=identity, progress=progress)
    finally:
        if bar is not None:
            print(flush=True)
    return 0


def stock_protocol_info(socket, protocol, selector=None, *, registry=None, target_sockets=()):
    protocol = stock_uint32(protocol)
    identity, session, owned = stock_target_endpoint(socket, target_sockets, registry, selector)
    with checked_cp_session(identity, session, exact_unit=owned) as (link, unit):
        # Like the stock temporary target reference, the observer need not register a protocol.
        link.connect(unit, hardware_id=identity, exact_unit=True)
        info = link.protocol_info(protocol)
    if not info['available']:
        raise ValueError(f'DevKit has not announced protocol {protocol:#x}')
    registration = info['registration'] or {}
    print(f"-\n  Version: {info['version']}\n  VersionLimit: {info['version_limit']}\n"
          f"  NodeID: {info['node']}\n  Time: {registration.get('seconds_registered', 0)}\n"
          f"  ConnectionInfo: {registration.get('client', '')}")
    return 0


def stock_protocol_register(socket, protocol, selector=None, *, registry=None, target_sockets=()):
    from time import strftime
    from tm_network import watch_protocol

    protocol = stock_uint32(protocol)
    if not sys.stdin.isatty():
        raise ValueError('Protocol registration needs a terminal for key input')
    identity, session, owned = stock_target_endpoint(socket, target_sockets, registry, selector)
    label = stock_tool_target_name(identity, registry)

    def emit(event):
        print(f"[{strftime('%X')}][{label}][CustomProtocol]{event['message']}", flush=True)

    with checked_cp_session(identity, session, exact_unit=owned) as (link, unit):
        link.connect(unit, hardware_id=identity, exact_unit=True)
        watch_protocol(link, protocol, None, emit, sdk_callbacks=True)
    return 0


def stock_update_firmware(name, operands, socket, sockets, registry):
    from cp_firmware import recovery_file
    from system_update import inspect_pup, update_file

    inspect = operands[:1] == ['--inspect']
    if inspect:
        operands = operands[1:]
    usb_port = None
    if name != 'update' and operands[:1] == ['--usb-path']:
        if len(operands) < 2 or inspect:
            raise ValueError('Use --inspect or --usb-path PATH')
        usb_port, operands = operands[1], operands[2:]
    if not 1 <= len(operands) <= 2 or (inspect and len(operands) != 1):
        raise ValueError('Invalid number of arguments')
    file = Path(os.path.abspath(Path(operands[0]).expanduser()))
    if not file.is_file():
        raise ValueError(f'File not found! {file}')

    if inspect:
        if name == 'update':
            image = inspect_pup(file)
            report = dict(version=image.version, worker_offset=image.worker_offset, worker_bytes=image.worker_bytes)
        else:
            report = recovery_file(name, file)
    else:
        if name != 'update' and usb_port is None:
            raise ValueError('Specify --usb-path PATH for the local CP mini-USB interface')
        selector = operands[1] if len(operands) == 2 else None
        identity, session, _ = stock_target_endpoint(socket, sockets, registry, selector)
        if name == 'update':
            if not {'host', 'port', 'unit'} <= session.keys():
                raise ValueError('The selected target has no usable SDK TCP endpoint')
            report = update_file(file, session['host'], session['port'], session['unit'],
                                 expected_hardware_id=identity)
        else:
            report = recovery_file(name, file, usb_port=usb_port, expected_hardware_id=identity)
    print(json.dumps(report, indent=2))
    return 0


def stock_setting(socket, key, selector=None):
    with registered_cp(socket, selector) as (link, unit):
        boot = link.setting(key, at_boot=True, unit=unit)
        latest = link.setting(key, unit=unit)

    kind = boot['type']
    if kind not in (0, 1, 2):
        print('<unknown>')
        return 255
    if latest['type'] != kind:
        raise ValueError('The setting has different native types at boot and now')
    if kind == 1:
        # Stock calls ToString() on the COM byte array in both phases.
        print('<binary>:System.Byte[]')
    else:
        label, value_type = ('integer', int) if kind == 0 else ('string', str)
        before, after = boot['value'], latest['value']
        if not isinstance(before, value_type) or not isinstance(after, value_type):
            raise ValueError(f'Invalid {label} setting value')
        value = str(before) if before == after else f'{before} -> {after}'
        print(f'<{label}>:{value}')
    return 0


def stock_swinfo(socket, key, selector=None):
    with registered_cp(socket, selector) as (link, unit):
        rows, _ = link.properties([key], runtime=True, unit=unit)
    if len(rows) != 1 or rows[0]['name'] != key:
        raise ValueError(f'Target replied without the requested software info {key!r}')
    print_stock_field(rows[0])
    return 0


def print_stock_field(field):
    kind, value = field['type'], field['value']
    if kind == 0:
        if not isinstance(value, int):
            raise ValueError('Invalid integer software info value')
        formatted = f'<integer>:0x{value:x}'
    elif kind == 1:
        formatted = '<binary>:System.Byte[]'
    elif kind == 2:
        formatted = f'<string>:{value}'
    else:
        formatted = '<unknown>'
    print(f"{field['name']}\n{formatted}\n")


def replace_report_file(destination, contents):
    with TemporaryDirectory(dir=destination.parent) as directory:
        staged = Path(directory) / 'report'
        staged.write_bytes(contents)
        staged.replace(destination)


def stock_settings_xml(socket, file, selector=None, *, registry=None):
    if not file:
        raise ValueError('Specify a settings XML output file')
    destination = Path(os.path.abspath(file))
    with checked_cp_session(*owned_target_session(socket, selector, registry=registry)) as (link, unit):
        layout = link.settings_layout(unit)
    replace_report_file(destination, layout)
    return 0


def stock_collection(socket, operation, selector=None):
    with registered_cp(socket, selector) as (link, unit):
        if operation == 'settings':
            rows = link.settings(unit=unit)
        else:
            rows, _ = link.properties([], runtime=True, unit=unit)
    for row in rows:
        print_stock_field(row)
    return 0


def stock_screenshot(socket, view, output, selector=None):
    view = view.lower()
    if view not in ('app', 'system'):
        raise ValueError('Invalid capture type. Select app or system')
    if not output or '\0' in output:
        raise ValueError('Specify a screenshot file')
    output = os.path.abspath(output)
    if selector is not None:
        owned_target_session(socket, selector)
    script = Path(__file__).with_name(REPORTS['screenshot'].tool)
    result = subprocess.run([sys.executable, '-B', str(script), '--socket', str(socket), '--view', view,
                             '--sdk-stream', '--sdk-output', '--', output], stdout=subprocess.DEVNULL)
    return 0 if result.returncode == 0 else 255


def filesystem_report(socket, operation, *operands):
    from app_data import AppData, RDRFP, stat_files
    from deci4p_client import Pipe

    if operation == 'devices' and operands:
        owned_target_session(socket, operands[0])
    with Pipe(socket, RDRFP) as pipe:
        device = AppData(pipe)
        if operation == 'devices':
            result = device.devices()
        elif operation == 'ls':
            result = device.listdir(operands[0])
        elif any(char in operands[0] for char in '*?'):
            result = stat_files(device, operands[0])
        else:
            result = device.stat(operands[0])
    print(json.dumps(result))
    return 0


def device_report(socket, name, identity, *, powered_on=True):
    from app_data import AppData, RDRFP, RdrfpError
    from deci4p_client import Pipe
    from psp2ctrl_fs_text import device_error_text

    report = dict(hardware_id=identity, name=name)
    if not powered_on:
        report['devices'] = None
        return report
    try:
        with Pipe(socket, RDRFP) as pipe:
            report['devices'] = AppData(pipe).devices()
    except RdrfpError as error:
        report['result'] = error.result
        print(device_error_text(name, error.result), file=sys.stderr)
    return report


def stock_device_report(socket, cp, identity=''):
    from tm_network import TARGET_NAME

    with cp as (link, unit):
        name = link.setting(TARGET_NAME, unit=unit)['value']
        if not isinstance(name, str):
            raise ValueError('The DevKit name is not a string setting')
        powered_on = link.power_state(unit) == 0x100
        if powered_on and not (name or identity):
            identity = link.hardware_id(unit)
    return device_report(socket, name, identity, powered_on=powered_on)


def report_owners(sockets, *, details=False):
    from tm_network import target_sessions

    options = {'details': True} if details else {}
    owners = {}
    for path in dict.fromkeys(path.resolve() for path in sockets):
        try:
            sessions = target_sessions((path,), 5, **options)
        except (OSError, ValueError) as error:
            print(f'{path}: {error}', file=sys.stderr)
            continue
        if not sessions:
            print(f'{path}: no registered DevKit session', file=sys.stderr)
            continue
        identity, (session,) = next(iter(sessions.items()))
        if identity in owners:
            raise ValueError(f'More than one control socket supplied for DevKit {identity}')
        owners[identity] = path, session
    return owners


def selected_devices(selectors, sockets, registry, *, sdk_fs_text=False):
    from devkit_console import LinkLost
    from psp2ctrl_fs_text import devices_text
    from tm_targets import TargetRegistry, select_target_list

    targets, invalid = select_target_list(TargetRegistry(registry).targets(), selectors)
    for selector in invalid:
        print(f'Invalid target: {selector}', file=sys.stderr)
    if not targets:
        print('[INFO] No DevKits found', file=sys.stderr)
        return 255

    owners = report_owners(sockets)
    rows = []
    completed = False
    for target in targets:
        identity, name = target['hardware_id'], target['name']
        try:
            owner = owners.get(identity)
            if owner is None:
                raise ValueError('No supplied control socket for this DevKit')
            path, session = owner
            if sdk_fs_text:
                row = stock_device_report(path, checked_cp_session(identity, session), identity)
            else:
                row = device_report(path, name, identity)
        except (LinkLost, OSError, ValueError, struct.error) as error:
            row = dict(hardware_id=identity, name=name, error=str(error))
            label = target.get('cached_name', name) if sdk_fs_text else name
            print(f'[ERROR]: Operation failed on target {label or identity}: {error}', file=sys.stderr)
        else:
            completed = True  # A native result code completes this target's stock action.
        rows.append(row)
    if sdk_fs_text:
        sys.stdout.write(devices_text(rows))
    else:
        print(json.dumps(rows))
    return 0 if completed else 255


def stock_info(socket, selectors, sockets, registry):
    from tm_network import attach_target_sessions, registered_target_info, sdk_target_text
    from tm_targets import TargetRegistry, select_target_list

    if socket is None and not sockets and registry is None:
        raise ValueError('Select an existing control socket or provide --registry for an explicit saved roster')
    saved = TargetRegistry(registry).targets()
    if socket is not None and not sockets:
        owners = report_owners((Path(socket),), details=True)
        if not owners:
            raise ValueError('Select a control socket opened for a registered DevKit')
        identity, (_, session) = next(iter(owners.items()))
        target = next((row for row in saved if row['hardware_id'] == identity), None)
        if target is None:
            target = dict(hardware_id=identity, name='', host=session.get('host', ''))
        targets, invalid = select_target_list([dict(target, is_default=True)], selectors)
        targets = [target] if targets else []
    else:
        targets, invalid = select_target_list(saved, selectors)
        owners = report_owners(sockets, details=True) if sockets and targets else {}
    for selector in invalid:
        print(f'Invalid target: {selector}', file=sys.stderr)
    if not targets:
        print('[INFO] No DevKits found', file=sys.stderr)
        return 255

    completed = False
    for target in targets:
        identity = target['hardware_id']
        owner = owners.get(identity)
        if owner is None and sockets:
            error = 'No supplied control socket for this DevKit'
        else:
            if owner is None:
                report = registered_target_info(target, 5)
            else:
                _, session = owner
                report = registered_target_info(target, 5, session=session)
                if 'query_error' not in report:
                    attach_target_sessions(report, {identity: [session]})
            sys.stdout.write(sdk_target_text(report))
            error = report.get('query_error')
        if error:
            name = target.get('cached_name', target['name']) or identity
            print(f'[ERROR]: Operation failed on target {name}: {error}', file=sys.stderr)
        else:
            completed = True
    return 0 if completed else 255


def stock_list(socket, sockets, registry):
    from tm_network import registered_target_info, roster_table
    from tm_targets import TargetRegistry

    targets = sorted(TargetRegistry(registry).targets(), key=lambda target: target['internal_id'])
    if not targets:
        return 0
    paths = ((Path(socket),) if socket is not None else ()) + tuple(sockets)
    owners = report_owners(paths)
    rows = []
    for target in targets:
        owner = owners.get(target['hardware_id'])
        if owner is None:
            rows.append(dict(target, name=target.get('cached_name', target['name'])))
        else:
            _, session = owner
            rows.append(registered_target_info(target, 5, summary=True, session=session))
    sys.stdout.write(roster_table(rows))
    return 0


def stock_default_target(registry, selector=None):
    from tm_targets import TargetRegistry, TargetSelectionError

    registry = TargetRegistry(registry)
    if selector is not None:
        try:
            registry.default(selector, sdk_selector=True)
        except TargetSelectionError:
            print(f'Invalid DevKit: {selector}', file=sys.stderr)
            return 255
        return 0
    target = registry.default()
    if target is None:
        print('[ERROR]: Empty target list', file=sys.stderr)
        return 255
    name = target.get('cached_name') or target['name']
    padding = ' ' * (32 - len(name.encode('utf-16-le', errors='surrogatepass')) // 2)
    print(f"  {target['hardware_id']} {name}{padding} {target['host']}")
    return 0


def stock_delete_targets(registry, selectors):
    from tm_targets import TargetRegistry

    removed, invalid = TargetRegistry(registry).unregister_target_list(selectors)
    for selector in invalid:
        print(f'Invalid target: {selector}', file=sys.stderr)
    if not removed:
        print('[INFO] No DevKits found', file=sys.stderr)
        return 255
    return 0


def remember_discovery(discovery, inventory, default_port):
    if discovery is not None:
        for endpoint in inventory:
            if 'error' not in endpoint:
                port = endpoint.get('port', default_port)
                discovery[endpoint['host'], port] = dict(endpoint, port=port)


def stock_add_targets(registry, selectors, discovery):
    from devkit_console import LinkLost
    from tm_network import inventory_row, inventory_target, stock_table, verify_inventory_registration
    from tm_targets import HARDWARE_ID, TargetRegistry

    if not selectors:
        print("Invalid arguments for 'add'. Run 'tm_reports.py help add'.", file=sys.stderr)
        return 255
    registry = TargetRegistry(registry)
    discovery = discovery or {}
    rows = []
    for selector in selectors:
        identity = selector.lower()
        try:
            if not HARDWARE_ID.fullmatch(identity):
                raise ValueError('A DevKit hardware ID must be 32 hexadecimal digits')
            known = next((row for row in registry.targets() if row['hardware_id'] == identity), None)
            if known is not None:
                endpoint = discovery.get((known['host'], known['port']), known)
                unit = next((row for row in endpoint.get('units', ())
                             if str(row.get('hardware_id', '')).lower() == identity),
                            dict(known, name=known.get('cached_name', known['name'])))
            else:
                host, port, number = inventory_target(list(discovery.values()), identity)
                endpoint = discovery[host, port]
                unit = next(row for row in endpoint['units'] if row.get('unit') == number
                            and str(row.get('hardware_id', '')).lower() == identity)
                target = verify_inventory_registration(host, port, number, identity, 5, name=unit.get('name') or None)
                registry.register([target], only_new=True)
            rows.append(('ADDED', *inventory_row(endpoint, unit)))
        except (LinkLost, OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'[ERROR]: Error adding {selector}', file=sys.stderr)
            print(f'[ERROR]: {error}', file=sys.stderr)
    sys.stdout.write(stock_table(rows))
    return 0 if rows else 255


def stock_pop_targets(registry, selectors, discovery):
    from devkit_console import LinkLost
    from tm_network import PORT, discover_inventory, inventory_row, stock_table, verify_inventory_registration
    from tm_targets import HARDWARE_ID, TargetRegistry

    registry = TargetRegistry(registry)
    registered = {row['hardware_id'] for row in registry.targets()}
    rows = []
    for host in selectors or ('127.0.0.1',):
        try:
            endpoint, = discover_inventory([host], PORT, 5, connections=True)
            if 'error' in endpoint:
                raise ValueError(endpoint['error'])
            remember_discovery(discovery, [endpoint], PORT)
            if not endpoint['units']:
                suffix = f' on {host}' if selectors else ''
                print(f'[INFO] No DevKits found{suffix}!', file=sys.stderr)
            for unit in endpoint['units']:
                identity = str(unit.get('hardware_id', '')).lower()
                if not HARDWARE_ID.fullmatch(identity):
                    raise ValueError(f"Could not verify hardware ID for unit {unit['unit']}")
                added = False
                if identity not in registered:
                    target = verify_inventory_registration(host, endpoint.get('port', PORT), unit['unit'],
                                                           identity, 5, name=unit.get('name') or None)
                    added = bool(registry.register([target], only_new=True))
                    registered.add(identity)
                rows.append(('ADDED' if added else 'SKIPPED', *inventory_row(endpoint, unit)))
        except (LinkLost, OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'[ERROR]: Error checking {host}', file=sys.stderr)
            print(f'[ERROR]: {error}', file=sys.stderr)
            if not selectors:
                return 255
    sys.stdout.write(stock_table(rows))
    return 0


def stock_find_hosts(hosts, discovery=None):
    from tm_network import PORT, discover_inventory, inventory_table

    def report_probe(_percent, endpoints):
        for endpoint in endpoints:
            host = endpoint['host']
            if 'error' in endpoint:
                print(f'[ERROR]: Failure checking {host}', file=sys.stderr)
                print(f"[ERROR]: {endpoint['error']}", file=sys.stderr)
            elif not endpoint['units']:
                print(f'[INFO] No DevKits found on {host}!')

    inventory = discover_inventory(hosts, PORT, 5, report_probe, connections=True)
    remember_discovery(discovery, inventory, PORT)
    sys.stdout.write(inventory_table(inventory))
    return 0


def stock_discovery_progress(output):
    columns = 0

    def progress(percent):
        nonlocal columns
        width = (percent + 1) // 2
        print('=' * (width - columns), end='', file=output, flush=True)
        columns = width

    print('\n0        20        40        60        80       100\n'
          '|____.____|____.____|____.____|____.____|____.____|', file=output)
    print('=', end='', file=output, flush=True)
    return progress


def stock_find_all(discovery=None):
    from tm_network import PORT, discover, discover_inventory, inventory_table

    progress = stock_discovery_progress(sys.stderr)
    try:
        hosts = discover(('255.255.255.255',), PORT, 5, masked_rule=True, progress=progress)
        inventory = discover_inventory(hosts, PORT, 5, connections=True)
    except (OSError, ValueError, struct.error) as error:
        print(f'\n[ERROR]: {error}', file=sys.stderr)
        return 255
    progress(100)
    remember_discovery(discovery, inventory, PORT)
    sys.stderr.write('\n\n')
    sys.stdout.write(inventory_table(inventory) or '[INFO] No DevKits found!\n')
    return 0


def stock_discover(operands, discovery=None):
    from ipaddress import IPv4Address
    from socket import inet_aton

    from tm_network import PORT, discover, discover_inventory, discovery_rule, inventory_table

    if len(operands) not in (2, 3):
        print("Invalid arguments for 'discover'. Run 'tm_reports.py help discover'.", file=sys.stderr)
        return 255
    try:
        start, end, *masks = [IPv4Address(inet_aton(word)) for word in operands]
    except (OSError, ValueError):
        print('An invalid IP address was specified.', file=sys.stderr)
        return 255
    if (not masks or int(end)) and start >= end:
        print('[ERROR]: Start address must be less than end address.', file=sys.stderr)
        return 255
    mask = masks[0] if masks else IPv4Address(0)
    try:
        if not int(end) and not int(mask):
            # The stock plug-in accepts an explicit zero end and mask.
            # An unmasked range with that end has no unicast destinations.
            progress = stock_discovery_progress(sys.stdout)
            hosts = []
        else:
            bounds, addresses, interval = discovery_rule(str(start), str(end), str(mask))
            progress = stock_discovery_progress(sys.stdout)
            timeout = 5 + (int(bounds[1]) - int(bounds[0]) + 1) * interval if interval else 5
            hosts = discover(addresses, PORT, timeout, bounds, probe_interval=interval,
                             masked_rule=not interval, progress=progress)
        inventory = discover_inventory(hosts, PORT, 5, connections=True)
    except (OSError, ValueError, struct.error) as error:
        print(f'[ERROR]: {error}', file=sys.stderr)
        return 255
    progress(100)
    remember_discovery(discovery, inventory, PORT)
    sys.stdout.write('\n' + inventory_table(inventory))
    return 0


def stock_console(socket, operands, *, target_sockets=(), registry=None):
    from console_output import filter_console, subscribed_console, write_console

    selection, output = 'all', 'text'
    if operands and operands[0].lower() in ('all', 'user'):
        selection, operands = operands[0].lower(), operands[1:]
    if operands and operands[0].lower() in ('text', 'csv', 'xml'):
        output, operands = operands[0].lower(), operands[1:]
    if len(operands) > 1:
        raise ValueError('Invalid number of arguments')
    selector = operands[0] if operands else None
    if target_sockets:
        socket, selector = select_open_owner(socket, target_sockets, registry, selector)
    if selector is not None:
        owned_target_session(socket, selector)
    with subscribed_console(socket) as records:
        write_console(filter_console(records, selection), output, sys.stdout, sys.stderr)
    return 0


def monitor_arguments():
    from tm_network import add_monitor_source_arguments

    class MonitorArguments(argparse.ArgumentParser):
        def error(self, message):
            raise ValueError(message)

    parser = MonitorArguments(prog='monitor', add_help=False, allow_abbrev=False)
    parser.add_argument('targets', metavar='DEVKIT', nargs='*', help='registered names or hardware IDs')
    add_monitor_source_arguments(parser)
    return parser


def stock_monitor(socket, sockets, registry, selectors):
    from tm_network import monitor_sources, monitor_target_sessions
    from tm_targets import TargetRegistry

    if not sys.stdin.isatty():
        raise ValueError('Monitor needs a terminal for key input')
    options = monitor_arguments().parse_intermixed_args(selectors)
    saved = TargetRegistry(registry)
    paths = ((Path(socket),) if socket is not None else ()) + tuple(sockets)
    with ExitStack() as resources:
        sources = monitor_sources(options, resources)
        monitor_target_sessions(
            paths, 5, None, lambda event: print(json.dumps(event, separators=(',', ':')), flush=True),
            event_viewer=True, registry=saved, name_registry=saved,
            progress_registry=saved if options.server_progress_events is None else None,
            passive_selectors=options.targets or ('',), follow_registered=True, restrict_initial_owners=True,
            **sources,
        )
    return 255  # The stock command returns false after its terminal key.


def stock_snapshot(corefile, file):
    from core_bridge import Core, screenshot_image
    from vcp_capture import sdk_screenshot_suffix

    core = Core(Path(os.path.abspath(corefile)).read_bytes(), include_segments=False)
    note = core.note('SCREENSHOT_INFO')
    if note is None:
        raise ValueError('The dump contains no SCREENSHOT_INFO note')
    output = Path(file)
    data = screenshot_image(note, sdk_screenshot_suffix(output), sdk_output=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('xb') as stream:
        stream.write(data)
    return 0


def stock_livearea(socket, name, title=None):
    from title_lifecycle import request_payload, run_operation

    operation = name[1:]
    request_payload(operation, title)
    request = 'title-operation ' + json.dumps([operation, title])
    result = run_operation(socket, request, None, 30, False, announce=False)
    if not result['success']:
        print('[ERROR]: ' + json.dumps(result, separators=(',', ':')), file=sys.stderr)
        return 255
    return 0


def stock_installed_app(socket, operation, title, devkit=None, *, registry=None):
    from title_lifecycle import TITLE_ID, run_operation

    if not TITLE_ID.fullmatch(title):
        raise ValueError('Expected an installed title ID such as VSDK00007')
    if devkit is not None:
        owned_target_session(socket, devkit, registry=registry)
    request = 'target-submit ' + json.dumps([None, operation, title])
    result = run_operation(socket, request, None, 30, False, announce=False)
    if not result['success']:
        print('[ERROR]: ' + json.dumps(result, separators=(',', ':')), file=sys.stderr)
        return 255
    print(f"[INFO]: PID={result['pid']:#x}")
    return 0


def select_owned_process(socket, selector):
    from dbgp import DBGP
    from deci4p_client import Pipe
    from process_snapshot import select_process

    with Pipe(socket, DBGP) as pipe:
        return select_process(pipe, selector, case_insensitive=True, pid_parser=stock_uint32)


def stock_process_control(socket, name, selector, devkit=None, *, registry=None):
    from process_snapshot import ProcessSelectionError
    from title_lifecycle import run_operation

    if devkit is not None:
        owned_target_session(socket, devkit, registry=registry)
    try:
        process = select_owned_process(socket, selector)
    except ProcessSelectionError as error:
        if error.count:
            raise
        output = sys.stdout if name == 'psuspend' else sys.stderr
        print(f'[ERROR]: No matching process found! {selector}', file=output)
        return 255
    pid = process['pid']
    if not 0 < pid <= 0xffffffff:
        raise ValueError('Expected a positive native process ID')
    request = 'target-submit ' + json.dumps([None, PROCESS_ACTIONS[name], hex(pid)])
    result = run_operation(socket, request, None, 30, False, announce=False)
    if not result['success']:
        print('[ERROR]: ' + json.dumps(result, separators=(',', ':')), file=sys.stderr)
        return 255
    return 0


def stock_heapdump(socket, operands):
    from core_heap import ADDRESS_LIMIT, stock_mspace_address

    mode = 'both'
    if operands and operands[0].lower() in ('view', 'check'):
        mode, operands = operands[0].lower(), operands[1:]
    if len(operands) not in (2, 3):
        print("Invalid arguments for 'heapdump'. Run 'tm_reports.py help heapdump'.", file=sys.stderr)
        return 255
    source_flag, source, *mspace = operands
    source_flag = source_flag.lower()
    if source_flag not in ('-p', '-c'):
        print(f"[ERROR] Invalid argument to heapdump, '{operands[0]}'", file=sys.stderr)
        return 255
    saved = source_flag == '-c'
    address = hex(stock_mspace_address(mspace[0])) if mspace else None
    if saved:
        script = Path(__file__).with_name('heapdump.py')
        args = ['--core', os.path.abspath(source), '--sdk-text', mode]
        if address is not None:
            args.extend(('--mspace', address))
    else:
        if socket is None:
            print('Select an existing control socket with --socket or SOCK.', file=sys.stderr)
            return 255
        try:
            pid = stock_uint32(source)
        except ValueError:
            pid = select_owned_process(socket, source)['pid']
        if not 0 < pid < ADDRESS_LIMIT:
            raise ValueError('Expected a positive native process ID')
        script = Path(__file__).with_name('heapdump.py')
        args = [str(socket), hex(pid), '--sdk-text', mode]
        if address is not None:
            args.extend(('--mspace', address))
    result = subprocess.run([sys.executable, '-B', str(script), *args])
    return 0 if result.returncode == 0 else 255


def stock_pdump(socket, selector, directory, level, devkit=None, *, registry=None):
    from dbgp import core_dump_arguments
    from title_lifecycle import command, process_target, run_operation

    folder = Path(os.path.abspath(directory))
    if not directory or not folder.is_dir():
        raise ValueError('Destination path is not a folder')
    level = level.lower()
    if level not in ('mini', 'full'):
        raise ValueError('Unexpected core dump type')
    if devkit is not None:
        owned_target_session(socket, devkit, registry=registry)
    served = Path(command(socket, 'file-serving-root'))
    if not served.is_absolute() or not served.is_dir():
        raise ValueError('The owner did not report an existing host0 root')
    root, folder = served.resolve(strict=True), folder.resolve(strict=True)
    if not folder.is_relative_to(root):
        raise ValueError(f'Core dump directory must be under the active host0 root {root}')
    native = 'host0:/' + '/'.join(folder.relative_to(root).parts)
    core_dump_arguments(level, native)
    try:
        selector = str(stock_uint32(selector))
    except ValueError:
        pass
    pid = process_target(socket, selector)
    if not 0 < int(pid, 0) <= 0xffffffff:
        raise ValueError('Expected a positive native process ID')
    # The stock pdump temporarily suspends a running process and preserves pre-existing stops.
    request = 'target-submit ' + json.dumps([None, 'snapshot', pid, level, '--directory', native])
    result = run_operation(socket, request, None, 180, False)
    print(json.dumps(dict(result, command='pdump', level=level, directory=str(folder)), separators=(',', ':')))
    return 0 if result['success'] else 255


def stock_coredump(path):
    import zlib

    from core_target_report import format_saved_coredump
    from core_bridge import Core

    progress = None

    def load_progress(_phase, percent, **_details):
        nonlocal progress
        if progress is None:
            print('\nLoading', end='', file=sys.stderr)
            progress = stock_discovery_progress(sys.stderr)
        progress(percent)

    try:
        core = Core(Path(path).read_bytes(), sdk_progress=load_progress)
    except zlib.error as error:
        raise ValueError(f'Unable to decompress the saved core dump: {error}') from error
    else:
        if progress is not None:
            progress(100)
    finally:
        if progress is not None:
            print(file=sys.stderr, flush=True)
    complete = core.complete and all(len(segment.data) == segment.file_size for segment in core.segments)
    report = format_saved_coredump(core) if complete else None
    if report is None:
        print('[INFO]: The dump file contains incomplete process information.', file=sys.stderr)
        return 0
    sys.stdout.write(report)
    return 0


def saved_core_report(report, operands):
    from core_bridge import Core, decode, object_summary, user_data

    option, = report.options
    core_path, *destination = operands
    core = Core(Path(core_path).read_bytes(), include_segments=False)
    if option == '--object-summary':
        print(object_summary(decode(core)))
        return 0
    if option == '--extract-userdata':
        data = core.note('USER_INFO')
        if data is None:
            raise ValueError('The dump contains no USER_INFO note')
        payload = user_data(data)
        with Path(destination[0]).open('xb') as output:
            output.write(payload)
        return 0
    raise ValueError(f'Unsupported saved core report option: {option}')


def stock_filesystem_report(socket, operation, *operands):
    from app_data import AppData, RDRFP, RdrfpError
    from deci4p_client import Pipe
    from psp2ctrl_fs_text import devices_text, error_text, print_directory, print_stat

    if operation == 'devices':
        selector = operands[0] if operands else None
        sys.stdout.write(devices_text([stock_device_report(socket, registered_cp(socket, selector))]))
        return 0
    try:
        with Pipe(socket, RDRFP) as pipe:
            device = AppData(pipe)
            if operation == 'ls':
                print_directory(device, operands[0])
            else:
                return print_stat(device, operands[0])
    except RdrfpError as error:
        print(error_text(error.result), file=sys.stderr)
        return 255
    return 0


def stock_title_mount(socket, operation, title, *operands, registry=None):
    from app_data import AppData, MOUNT, RDRFP, UNMOUNT, mount_payload
    from deci4p_client import Pipe

    passcode = None
    if operation == 'mount-title':
        text, *operands = operands
        try:
            passcode = text.encode('utf-8')
        except UnicodeError:
            raise ValueError('The mount passcode must be valid UTF-8') from None
    payload = mount_payload(title, passcode)
    if operands:
        owned_target_session(socket, operands[0], registry=registry)
    with Pipe(socket, RDRFP) as pipe:
        AppData(pipe).command(MOUNT if passcode is not None else UNMOUNT, payload)
    return 0


def stock_fs_mount(socket, operation, device, selector=None, *, registry=None):
    from app_data import AppData, RDRFP
    from deci4p_client import Pipe

    if device.lower() != 'ux0':
        print('[ERROR]: Invalid mount type', file=sys.stderr)
        return 255
    if selector is not None:
        owned_target_session(socket, selector, registry=registry)
    with Pipe(socket, RDRFP) as pipe:
        AppData(pipe).mount_savedata(operation == 'mount-fs')
    return 0


def savedata_archive_members(root, relative, case_sensitive):
    from deci4p_host import DRFP_ERROR_BASE, DrfpError, DrfpServer

    host = DrfpServer(root, None, None)
    host.case_sensitive = case_sensitive
    members = {}
    for name in ('savedata.psvimg', 'savedata.psvmd'):
        try:
            path = host.host_path(f'{relative}/{name}').resolve(strict=True)
            if not path.is_relative_to(root):
                members[name] = dict(error='outside_host0')
                continue
            if not path.is_file():
                members[name] = dict(error='not_a_regular_file')
                continue
            digest = sha256()
            with path.open('rb') as source:
                initial = os.fstat(source.fileno())
                for chunk in iter(partial(source.read, 1 << 20), b''):
                    digest.update(chunk)
                final = os.fstat(source.fileno())
            if (initial.st_size, initial.st_mtime_ns) != (final.st_size, final.st_mtime_ns):
                members[name] = dict(error='changed_during_read')
            else:
                members[name] = dict(bytes=final.st_size, sha256=digest.hexdigest())
        except FileNotFoundError:
            members[name] = dict(error='missing')
        except DrfpError as error:
            members[name] = dict(error='missing' if error.code == (DRFP_ERROR_BASE | errno.ENOENT) else str(error))
        except (OSError, RuntimeError) as error:
            members[name] = dict(error=str(error))
    return members


def stock_save_user_id(option):
    value = option.removeprefix('/userid:').strip(' \t\n\r\v\f')
    if not re.fullmatch(r'[+-]?[0-9]+', value):
        raise ValueError('Invalid user ID specified')
    try:
        return stock_uint32(value)
    except ValueError:
        raise ValueError('Invalid user ID specified') from None


def stock_sd_format(socket, operands, *, registry=None, target_sockets=()):
    from title_lifecycle import request_payload
    from tm_network import target_sessions

    options = {}
    at = 0
    for option in operands:
        if option == '/raw':
            if options:
                raise ValueError('Cannot use /raw mode and specify /userid or /allusers as raw mode applies to current user')
            options['raw'] = True
            at += 1
            break
        if option == '/allusers':
            if 'userid' in options:
                raise ValueError('Cannot specify /allusers and also /raw or /userid')
            options['all_users'] = True
        elif option.startswith('/userid:'):
            if 'all_users' in options:
                raise ValueError('Cannot specify /userid and also /raw or /allusers')
            options['userid'] = stock_save_user_id(option)
        else:
            break
        at += 1
    remaining = operands[at:]
    title = None
    if not options.get('raw'):
        if not remaining or not remaining[0]:
            raise ValueError('No title id specified')
        title, *remaining = remaining
    if len(remaining) > 1:
        raise ValueError('Invalid number of arguments')
    request_payload('sd-format', title, options=options)
    selector = remaining[0] if remaining else None
    if target_sockets:
        socket, selector = select_open_owner(socket, target_sockets, registry, selector)
    if selector is not None:
        identity, _ = owned_target_session(socket, selector, registry=registry, sdk_selector=True)
    else:
        identity = next(iter(target_sessions((socket,), 5)), None)
    label = stock_tool_target_name(identity, registry) if identity is not None else str(socket)
    args = [None, 'sd-format', *([title] if title is not None else []), options]
    return stock_title_tool(socket, 'target-submit ' + json.dumps(args), label, 'save data format')


def stock_sd_install(socket, operands, *, registry=None, target_sockets=()):
    from title_lifecycle import HEADER, command, request_payload, run_operation

    plan = bool(operands and operands[0] == '--plan')
    progress = bool(operands and operands[0] == '--progress')
    if plan or progress:
        operands = operands[1:]

    raw = False
    userid = None
    first_path = 0
    for option in operands:
        if option == '/raw':
            if userid is not None:
                raise ValueError('Cannot use /raw mode and specify /userid')
            raw = True
        elif option.startswith('/userid:'):
            if raw:
                raise ValueError('Cannot use /raw mode and specify /userid')
            userid = stock_save_user_id(option)
        else:
            break
        first_path += 1
    if first_path == len(operands) or not operands[first_path]:
        raise ValueError('No path specified')
    location, *selectors = operands[first_path:]
    if len(selectors) > 1:
        raise ValueError('Invalid number of arguments')
    selector = selectors[0] if selectors else None
    if target_sockets:
        socket, selector = select_open_owner(socket, target_sockets, registry, selector)
    if selector is not None:
        owned_target_session(socket, selector, registry=registry)
    folder = Path(location)
    if not folder.is_dir():
        raise ValueError(f'Path not found! {location}')
    served = Path(command(socket, 'file-serving-root'))
    if not served.is_absolute() or not served.is_dir():
        raise ValueError('The owner did not report an existing host0 root')
    root, folder = served.resolve(strict=True), folder.resolve(strict=True)
    if not folder.is_relative_to(root):
        raise ValueError(f'Save data directory must be under the active host0 root {root}')
    relative = '/'.join(folder.relative_to(root).parts)
    native = 'host0:/' + relative
    options = {'raw': True} if raw else {'userid': userid} if userid is not None else {}
    payload = request_payload('sd-install', native, options=options)
    if plan:
        mode, slot = struct.unpack_from('<IB', payload, HEADER.size)
        report = dict(operation='sd-install', source=str(folder), host0=str(root), native_path=native,
                      mode=mode, user_slot=slot if userid is not None else None, loadp_payload=payload.hex())
        if not raw:
            modes = {'inherit': None, 'on': True, 'off': False}
            case = command(socket, 'fscase')
            if case not in modes:
                raise ValueError('The owner did not report a valid host0 case mode')
            members = savedata_archive_members(root, relative, modes[case])
            report.update(archive_members=members,
                          archive_members_present=all('sha256' in record for record in members.values()))
        print(json.dumps(report, separators=(',', ':')))
        return 0
    request = 'target-submit ' + json.dumps([None, 'sd-install', native, options])
    result = (run_stock_progress(socket, request, None, 180, False, output=sys.stderr) if progress
              else run_operation(socket, request, None, 180, False, announce=False))
    print(json.dumps(result, separators=(',', ':')))
    return 0 if result['success'] else 255


def stock_copy_text(source, destination, count):
    print(f"[INFO]: `{source}' -> `{destination}'")
    if count is not None:
        print('.' * (1 + count // (1024 * 1024)) + ' Success')


def stock_manifest_copy_text(source, destination, count, *, host_root, reverse):
    if reverse:
        destination = Path(destination).relative_to(host_root).as_posix()
    else:
        source = Path(source).relative_to(host_root).as_posix()
    stock_copy_text(source, destination, count)


def stock_remove_text(path, directory, *, recursive):
    label = ('removed directory:' if directory else 'removed :') if recursive else 'Removed'
    print(f"[INFO]: {label} `{path}'")


def stock_touch_text(path):
    print(f"[INFO]: Touched `{path}'")


def stock_file_operation(socket, operation, operands, *, option_r=False):
    from app_data import (AppData, NoMatchingFiles, RDRFP, RdrfpError, copy_file_tree,
                          copy_manifest, remove_files, split_device_path, target_matches, touch_files)
    from deci4p_client import Pipe
    from psp2ctrl_fs_text import error_text

    try:
        with Pipe(socket, RDRFP) as pipe:
            device = AppData(pipe)
            if operation == 'cp':
                copy_file_tree(device, *operands, recursive=option_r, replace=True,
                               on_copy=stock_copy_text, stock_order=True)
            elif operation == 'cpio':
                target, manifest = operands
                host_root = Path.cwd()
                report = partial(stock_manifest_copy_text, host_root=host_root, reverse=option_r)
                copy_manifest(device, target, Path(manifest), host_root, reverse=option_r,
                              replace=True, on_copy=report, stock_order=True)
            elif operation == 'rm':
                remove_files(device, *operands, recursive=option_r,
                             on_remove=partial(stock_remove_text, recursive=option_r))
            elif operation == 'mkdir':
                device.mkdir(*operands)
            elif operation == 'mv':
                device.rename(*operands)
            elif operation == 'touch':
                touch_files(device, *operands, stock_order=True, on_touch=stock_touch_text)
            else:
                source = operands[0]
                drive, path = split_device_path(source)
                if not path.name:
                    raise ValueError('Specify a directory below the Vita device root')
                parent = drive + ':/' + '/'.join(path.parent.parts)
                names = target_matches(device, parent, path.name)
                if not names:
                    print(f"[ERROR]: Cannot remove `{source}': No such directory.", file=sys.stderr)
                    return 255
                for name in names:
                    removed = parent.rstrip('/') + '/' + name
                    device.rmdir(removed)
                    print(f"[INFO]: Removed `{removed}'")
    except NoMatchingFiles:
        print(f"[ERROR]: Cannot remove `{operands[0]}': No such file or directory.", file=sys.stderr)
        return 255
    except RdrfpError as error:
        print(error_text(error.result), file=sys.stderr)
        return 255
    return 0


def stock_touch(socket, sockets, registry, path):
    from devkit_console import WAIT_STATES
    from managed_target import managed_target
    from tm_targets import TargetRegistry

    if socket is None and sockets:
        socket, _ = select_open_owner(socket, sockets, registry, None)
    if socket is not None:
        return stock_file_operation(socket, 'touch', [path])
    target = select_exact_target(TargetRegistry(registry).targets(), None)
    identity = target['hardware_id']
    with checked_cp_session(identity, target, exact_unit=False) as (link, unit):
        if link.power_state(unit) != WAIT_STATES['on']:
            raise ValueError('Target not powered on!')
    with TemporaryDirectory(prefix='vita-touch-host0-') as folder:
        with managed_target(identity, Path(folder), registry, notify=None) as socket:
            return stock_file_operation(socket, 'touch', [path])


def supplied_target_records(socket, sockets, registry):
    from tm_targets import TargetRegistry

    paths = ((Path(socket),) if socket is not None else ()) + tuple(sockets)
    owners = report_owners(paths)
    records = {row['hardware_id']: row for row in TargetRegistry(registry).targets()
               if row['hardware_id'] in owners}
    for identity in owners:
        records.setdefault(identity, dict(hardware_id=identity, name='', is_default=False))
    if socket is not None and not sockets:
        records = {identity: dict(row, is_default=True) for identity, row in records.items()}
    return list(records.values()), owners


def supplied_targets(socket, sockets, registry, selectors):
    from tm_targets import select_target_list

    if socket is not None and not sockets and not selectors:
        return {str(socket): (str(socket), socket)}
    records, owners = supplied_target_records(socket, sockets, registry)
    selected, invalid = select_target_list(records, selectors)
    for selector in invalid:
        print(f'Invalid target: {selector}', file=sys.stderr)
    return {row['hardware_id']: (row['name'] or row['hardware_id'], owners[row['hardware_id']][0])
            for row in selected}


def select_exact_target(records, selector):
    from tm_targets import match_units

    if selector in ('*', '@'):
        raise ValueError("This command does not support '*'")
    if selector is None:
        default = next((target for target in records if target['is_default']), None)
        if default is None:
            raise ValueError('Empty target list')
        return default
    key = match_units(selector)
    selected = [target for target in records if target['hardware_id'] == key]
    if not selected and key:
        selected = [target for target in records if any(
            name and match_units(name) == key for name in (target['name'], target.get('cached_name')))]
    if not selected:
        raise ValueError(f"No target found called '{selector}'")
    if len(selected) != 1:
        raise ValueError(f'Target {selector!r} is ambiguous. Use its hardware ID.')
    target, = selected
    return target


def select_open_owner(socket, sockets, registry, selector):
    from tm_targets import TargetRegistry

    if selector is None and socket is not None:
        return socket, None
    if selector in ('*', '@'):
        raise ValueError("This command does not support '*'")
    paths = ((Path(socket),) if socket is not None else ()) + tuple(sockets)
    owners = report_owners(paths)
    saved = {row['hardware_id']: row for row in TargetRegistry(registry).targets()}
    for identity in owners:
        saved.setdefault(identity, dict(hardware_id=identity, name='', is_default=False))
    target = select_exact_target(saved.values(), selector)
    identity = target['hardware_id']
    owner = owners.get(identity)
    if owner is None:
        raise ValueError(f'No supplied control socket for DevKit {target["name"] or identity}')
    # Carry the CPID into the command's own owner check as well.
    return owner[0], identity


def select_cp_target(registry, socket, sockets, selector):
    from tm_targets import TargetRegistry

    if selector in ('*', '@'):
        raise ValueError("This command does not support '*'")
    if socket is not None or sockets:
        records, owners = supplied_target_records(socket, sockets, registry)
    else:
        records, owners = TargetRegistry(registry).targets(), {}
    target = select_exact_target(records, selector)
    owner = owners.get(target['hardware_id'])
    return target, owner[1] if owner is not None else target, owner is not None


def stock_target_name(registry, socket, sockets, nickname, selector=None):
    from tm_network import target_nickname
    from tm_targets import TargetRegistry

    target, session, owned = select_cp_target(registry, socket, sockets, selector)
    identity = target['hardware_id']
    with checked_cp_session(identity, session, exact_unit=owned) as (link, unit):
        current, _ = target_nickname(link, unit, nickname)
    if 'internal_id' in target:
        TargetRegistry(registry).cached_name(identity, name=current)
    return 0


def stock_set_setting(registry, socket, sockets, setting_type, key, value='', selector=None):
    target, session, owned = select_cp_target(registry, socket, sockets, selector)
    if setting_type == 'integer':
        kind, value = 0, stock_uint32(value)
    elif setting_type == 'string':
        kind = 2
    else:
        print('Unrecognized setting type', file=sys.stderr)
        return 255
    with checked_cp_session(target['hardware_id'], session, exact_unit=owned) as (link, unit):
        link.set_setting(key, kind, value, unit)
    return 0


def stock_set_battery_charge(registry, socket, sockets, value, selector=None):
    from battery_monitor import FIELD_IDS, FIELDS, Monitor, sdk_battery_text

    digits = value.removesuffix('%').strip(' \t\n\r\v\f')
    if not re.fullmatch(r'[+-]?[0-9]+', digits):
        raise ValueError('Invalid percentage')
    try:
        level = int(digits)
    except ValueError as error:
        raise ValueError('Invalid percentage') from error
    if not 0 <= level <= 100:
        raise ValueError('Invalid percentage')
    target, session, owned = select_cp_target(registry, socket, sockets, selector)
    identity = target['hardware_id']
    with checked_cp_session(identity, session, exact_unit=owned) as (link, unit):
        link.connect(unit, hardware_id=identity, exact_unit=True)
        monitor = Monitor(timeout=link.timeout, exchange=link.cp_exchange)
        monitor.write_values({FIELD_IDS['BATTERY_SOC']: level})
        values = monitor.battery(range(len(FIELDS)))
    sys.stdout.write(sdk_battery_text(values))
    return 0


def stock_resync_settings(registry, socket, sockets, selectors):
    from devkit_console import LinkLost
    from tm_network import SETTING_RESYNC_KEY
    from tm_targets import TargetRegistry, select_target_list

    if socket is not None or sockets:
        records, owners = supplied_target_records(socket, sockets, registry)
    else:
        records, owners = TargetRegistry(registry).targets(), {}
    selected, invalid = select_target_list(records, selectors)
    for selector in invalid:
        print(f'Invalid target: {selector}', file=sys.stderr)
    if not selected:
        print('[INFO] No DevKits found', file=sys.stderr)
        return 255
    succeeded = False
    for target in selected:
        identity = target['hardware_id']
        owner = owners.get(identity)
        session = owner[1] if owner is not None else target
        try:
            with checked_cp_session(identity, session, exact_unit=owner is not None) as (link, unit):
                link.set_setting(SETTING_RESYNC_KEY, 0, 0x80, unit)
        except (LinkLost, OSError, ValueError, struct.error) as error:
            label = target.get('cached_name') or target['name'] or identity
            print(f'[ERROR]: Operation failed on target {label}', file=sys.stderr)
            print(error, file=sys.stderr)
        else:
            succeeded = True
    return 0 if succeeded else 255


def power_targets(name, selectors, socket, sockets, registry):
    from devkit_console import LinkLost
    from tm_network import POWER_TRANSITION_TIMEOUT, execute_power
    from tm_targets import TargetRegistry, select_target_list

    power_events = None
    if name == 'off' and selectors[:1] == ['--power-events']:
        if len(selectors) < 2:
            raise ValueError('Expected off --power-events JSONL [DEVKIT ...]')
        power_events = Path(selectors[1])
        selectors = selectors[2:]
    if socket is not None or sockets:
        records, owners = supplied_target_records(socket, sockets, registry)
    else:
        records, owners = TargetRegistry(registry).targets(), {}
    selected, invalid = select_target_list(records, selectors)
    for selector in invalid:
        print(f'Invalid target: {selector}', file=sys.stderr)
    if not selected:
        print('No DevKits', file=sys.stderr)
        return 255

    cancelled = Event()
    operation = POWER_ACTIONS[name]
    journal_lock = Lock()

    def record_forced_off(identity, unit, tag, reason):
        event = dict(kind='target_forced_power_off', source='target_manager', operation='off', fallback='syscon-off',
                     hardware_id=identity, unit=unit, request_tag=tag, reason=reason,
                     utc_us=time_ns() // 1000, time_monotonic_ns=monotonic_ns())
        with journal_lock:
            try:
                journal.write(json.dumps(event, separators=(',', ':')) + '\n')
                journal.flush()
            except OSError as error:
                print(f'[ERROR]: Could not record forced-off attempt: {error}', file=sys.stderr)

    def power(target):
        identity = target['hardware_id']
        label = target.get('cached_name') or target['name'] or identity
        result = dict(hardware_id=identity, name=label)
        owner = owners.get(identity)
        session = owner[1] if owner is not None else target
        try:
            with checked_cp_session(identity, session, exact_unit=owner is not None) as (link, unit):
                options = {} if journal is None else dict(observe_forced_off=partial(record_forced_off, identity, unit))
                change = execute_power(link, unit, operation, POWER_TRANSITION_TIMEOUT,
                                       cancelled=cancelled, sdk_off=name == 'off', **options)
        except (LinkLost, OSError, ValueError, struct.error) as error:
            return dict(result, success=False, error=str(error))
        return dict(result, success=True, **change)

    with (power_events.open('a', encoding='utf-8') if power_events is not None else nullcontext()) as journal, \
            ThreadPoolExecutor() as workers:
        try:
            results = list(workers.map(power, selected))
        except KeyboardInterrupt:
            cancelled.set()
            workers.shutdown(cancel_futures=True)
            return 130
    success = all(result['success'] for result in results)
    print(json.dumps(dict(operation=name, success=success, targets=results), separators=(',', ':')))
    return 0 if success else 255


def stock_file_setting(operation, value, selectors, socket, sockets, registry):
    from title_lifecycle import command

    if operation == 'fscase':
        prefix = value.lower()
        mode = next((mode for option, mode in (('ignorecase', 'off'), ('casesensitive', 'on'))
                     if option.startswith(prefix)), None)
        request = 'fscase ' + mode if mode is not None else None
    else:
        # Append /. to preserve whitespace in the last path component after control parsing.
        request = f'file-serving-root {os.path.abspath(value)}/.' if value and not any(
            character in value for character in '\r\n\0') else None
    if request is None:
        print(f'[ERROR]: Invalid arg: {value}', file=sys.stderr)
        return 255

    targets = supplied_targets(socket, sockets, registry, selectors)
    if not targets:
        print('[ERROR]: No target found' if selectors else '[ERROR]: Empty target list', file=sys.stderr)
        return 255
    for label, path in targets.values():
        try:
            command(path, request)
        except (OSError, ValueError) as error:
            print(f'[ERROR]: Failed to update target {label}', file=sys.stderr)
            print(error, file=sys.stderr)
            return 255
    return 0


def stock_package(name, operands, socket, sockets, registry):
    from package_targets import execute_requests, map_package
    from title_lifecycle import command, request_payload

    operation = name.removeprefix('pkg-')
    progress = operands[0] == '--progress'
    if progress:
        operands = operands[1:]
    quiet = operation == 'uninstall' and bool(operands and operands[0] == '--quiet')
    values = operands[1:] if quiet else operands
    if not values:
        print('[ERROR]: Insufficient arguments.', file=sys.stderr)
        return 255
    value, *selectors = values
    if operation == 'install':
        source = Path(os.path.abspath(Path(value).expanduser()))
        if not source.is_file():
            print(f'[ERROR]: File not found! {source}', file=sys.stderr)
            return 255
    else:
        request_payload(operation, value)
    if socket is None and not sockets:
        print('Select an existing control socket with --socket or --target-socket.', file=sys.stderr)
        return 255

    requests = []
    for identity, (label, path) in supplied_targets(socket, sockets, registry, selectors).items():
        operand = value
        if operation == 'install':
            try:
                root = command(path, 'file-serving-root')
                _, _, operand = map_package(source, root)
                request_payload(operation, operand)
            except (OSError, ValueError) as error:
                raise ValueError(f'{label}: {error}') from error
        requests.append((identity, path, operand))
    runner = {'operation_runner': partial(run_stock_progress, output=sys.stderr)} if progress else {}
    # FPKG/MAIN uninstall shares the same 180 s budget as install/sd-format/sd-install:
    # large titles or DevKits with a multi-use USB cable attached can exceed 30 s.
    report = execute_requests(operation, requests, 180, quiet=quiet, **runner)
    print(json.dumps(dict(operation=operation, **report), separators=(',', ':')))
    return 0 if report['success'] else 255


def dispatch(args, socket, *, sdk_quoting=False, sdk_fs_text=False, target_sockets=(), registry=None,
             discovery=None, host0=None, relay_control=None, in_prompt=False):
    name, operands = prepare(args)
    if name == 'help':
        show_help(operands)
        return 0
    if name == 'interactive' and not operands:
        return interactive(socket, sdk_quoting=sdk_quoting, sdk_fs_text=sdk_fs_text,
                           target_sockets=target_sockets, registry=registry, host0=host0,
                           relay_control=relay_control)
    if name == 'activate':
        from devkit_console import LinkLost

        if len(operands) != 1:
            print("Invalid arguments for 'activate'. Run 'tm_reports.py help activate'.", file=sys.stderr)
            return 255
        try:
            return stock_activate(operands[0], socket, target_sockets, registry, relay_control)
        except (LinkLost, OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'[ERROR]: {error}', file=sys.stderr)
            return 255
    if name in UPDATE_COMMANDS:
        from devkit_console import LinkLost

        try:
            return stock_update_firmware(name, operands, socket, target_sockets, registry)
        except (LinkLost, OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'[ERROR]: {error}', file=sys.stderr)
            return 255
    if name in ('map', 'unmap'):
        try:
            if name == 'map':
                stock_map_pfs(socket, operands, registry=registry, target_sockets=target_sockets)
            else:
                stock_unmap_pfs(operands)
            return 0
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'[ERROR]: {error}', file=sys.stderr)
            return 255
    if name in ('protocol-info', 'protocol-register'):
        from devkit_console import LinkLost

        try:
            if not 1 <= len(operands) <= 2:
                print(f"Invalid arguments for {name!r}. Run 'tm_reports.py help {name}'.", file=sys.stderr)
                return 255
            action = stock_protocol_register if name == 'protocol-register' else stock_protocol_info
            return action(socket, *operands, registry=registry, target_sockets=target_sockets)
        except (LinkLost, OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'[ERROR]: {error}', file=sys.stderr)
            return 255
    if name in CONTROLLER_STREAM_COMMANDS:
        if socket is None and not target_sockets:
            print('Select an existing control socket with --socket or SOCK.', file=sys.stderr)
            return 255
        try:
            return stock_controller_stream(socket, name, operands, registry=registry,
                                           target_sockets=target_sockets, in_prompt=in_prompt)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'[ERROR]: {error}', file=sys.stderr)
            return 255
    if name == 'monitor':
        from devkit_console import LinkLost

        try:
            return stock_monitor(socket, target_sockets, registry, operands)
        except (LinkLost, OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'monitor: {error}', file=sys.stderr)
            return 255
    if name in RELAY_ARGUMENTS:
        try:
            return stock_relay_command(name, operands, relay_control)
        except (OSError, ValueError, KeyError) as error:
            print(f'[ERROR]: {error}', file=sys.stderr)
            return 255
    if name == 'hostexec':
        try:
            return stock_hostexec(operands, relay_control=relay_control, registry=registry,
                                  socket=socket, target_sockets=target_sockets)
        except (OSError, ValueError, sqlite3.Error, KeyError) as error:
            print(f'[ERROR]: {error}', file=sys.stderr)
            return 255
    if name in ('disconnect', 'force-disconnect', 'cache-size'):
        try:
            with ExitStack() as stack:
                connection = PromptConnections(stack, socket, target_sockets, registry, None)
                if name == 'cache-size':
                    if not operands:
                        print("Invalid arguments for 'cache-size'. Run 'tm_reports.py help cache-size'.", file=sys.stderr)
                        return 255
                    return connection.set_cache_size(operands[0], operands[1:])
                return connection.run(name, operands)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name in POWER_ACTIONS:
        try:
            return power_targets(name, operands, socket, target_sockets, registry)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name == 'find':
        if operands:
            return stock_find_hosts(operands, discovery)
        return stock_find_all(discovery)
    if name == 'discover':
        return stock_discover(operands, discovery)
    if name in ('add', 'pop'):
        try:
            action = stock_add_targets if name == 'add' else stock_pop_targets
            return action(registry, operands, discovery)
        except (OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name == 'delete':
        try:
            return stock_delete_targets(registry, operands)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'delete: {error}', file=sys.stderr)
            return 255
    if name == 'resync-settings':
        try:
            return stock_resync_settings(registry, socket, target_sockets, operands)
        except (OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name == 'heapdump':
        try:
            return stock_heapdump(socket, operands)
        except (OSError, ValueError, struct.error) as error:
            print(f'heapdump: {error}', file=sys.stderr)
            return 255
    if name in FILE_SETTINGS and operands:
        try:
            return stock_file_setting(name, operands[0], operands[1:], socket, target_sockets, registry)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name in PACKAGE_COMMANDS and operands:
        try:
            return stock_package(name, operands, socket, target_sockets, registry)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name == 'sd-format' or (name == 'sd-install' and operands):
        if socket is None and not target_sockets:
            print('Select an existing control socket with --socket or SOCK.', file=sys.stderr)
            return 255
        try:
            action = stock_sd_install if name == 'sd-install' else stock_sd_format
            return action(socket, operands, registry=registry, target_sockets=target_sockets)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'[ERROR]: {error}' if name == 'sd-format' else f'{name}: {error}', file=sys.stderr)
            return 255
    if name == 'info' or (name == 'devices' and target_sockets):
        try:
            if name == 'info':
                return stock_info(socket, operands, target_sockets, registry)
            paths = ((Path(socket),) if socket is not None else ()) + tuple(target_sockets)
            return selected_devices(operands, paths, registry, sdk_fs_text=sdk_fs_text)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    report = REPORTS.get(name)
    if (report is None and name not in HELP) or name in (*FILE_SETTINGS, *PACKAGE_COMMANDS):
        print(unknown_command_message(name), file=sys.stderr)
        return 255
    option_r = name in FILE_R_FLAGS and len(operands) == len(report.operands) + 1
    if option_r:
        if operands[0].casefold() != '-r':
            print(f"[ERROR]: Invalid argument to {name}, '{operands[0]}'", file=sys.stderr)
            return 255
        operands = operands[1:]
    if report is None or not len(report.operands) <= len(operands) <= len(report.operands + report.optional_operands):
        print(f"Invalid arguments for {name!r}. Run 'tm_reports.py help {name}'.", file=sys.stderr)
        return 255
    if name == 'snapshot':
        try:
            return stock_snapshot(*operands)
        except (OSError, ValueError, struct.error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name == 'coredump':
        try:
            return stock_coredump(*operands)
        except (OSError, ValueError, struct.error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name in ('coredump-object-summary', 'extract-userdata'):
        try:
            return saved_core_report(report, operands)
        except (OSError, ValueError, struct.error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name in ('default', 'list'):
        try:
            return stock_default_target(registry, *operands) if name == 'default' else stock_list(
                socket, target_sockets, registry)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name == 'touch':
        from devkit_console import LinkLost

        try:
            return stock_touch(socket, target_sockets, registry, *operands)
        except (LinkLost, OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'[ERROR]: {error}', file=sys.stderr)
            return 255
    if name in ('name', 'set-setting', 'set-battery-charge'):
        from devkit_console import LinkLost

        try:
            action = {'name': stock_target_name, 'set-setting': stock_set_setting,
                      'set-battery-charge': stock_set_battery_charge}[name]
            return action(registry, socket, target_sockets, *operands)
        except (LinkLost, OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'[ERROR]: {error}', file=sys.stderr)
            return 255
    if name in ROSTER_REPORTS and target_sockets:
        required = len(report.operands)
        selector = operands[required] if len(operands) > required else None
        try:
            socket, identity = select_open_owner(socket, target_sockets, registry, selector)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'[ERROR]: {error}', file=sys.stderr)
            return 255
        if identity is not None:
            operands = [*operands[:required], identity]
    if socket is None and not (target_sockets and name == 'console'):
        print('Select an existing control socket with --socket or SOCK.', file=sys.stderr)
        return 255
    if name in PROCESS_REPORTS and len(operands) > len(report.operands):
        *operands, selector = operands
        try:
            owned_target_session(socket, selector, registry=registry, sdk_selector=True)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'[ERROR]: {error}', file=sys.stderr)
            return 255
    if name in LIVEAREA_COMMANDS:
        try:
            return stock_livearea(socket, name, *operands)
        except (OSError, ValueError) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name in PROCESS_ACTIONS:
        try:
            return stock_process_control(socket, name, *operands, registry=registry)
        except (OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name in INSTALLED_APP_OPCODES:
        try:
            return stock_installed_app(socket, name, *operands, registry=registry)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name == 'pdump':
        try:
            return stock_pdump(socket, *operands, registry=registry)
        except (OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'pdump: {error}', file=sys.stderr)
            return 255
    if name in (*FILE_TITLE_MOUNTS, *FILE_AREA_MOUNTS):
        try:
            mount = stock_title_mount if name in FILE_TITLE_MOUNTS else stock_fs_mount
            return mount(socket, name, *operands, registry=registry)
        except (OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name in ('cp', 'cpio', 'mkdir', 'mv', 'rm', 'rmdir'):
        try:
            return stock_file_operation(socket, name, operands, option_r=option_r)
        except (OSError, ValueError, struct.error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name == 'console':
        try:
            return stock_console(socket, operands, target_sockets=target_sockets, registry=registry)
        except (OSError, ValueError, KeyError, AttributeError, sqlite3.Error) as error:
            print(f'console: {error}', file=sys.stderr)
            return 255
    if name in (*PAIR_COMMANDS, 'battery', 'power', 'voltages', 'get-setting', 'get-swinfo', 'settings', 'settings-xml',
                'swinfo', 'screenshot', 'devices', 'ls', 'stat'):
        from devkit_console import LinkLost

        try:
            if name in PAIR_COMMANDS:
                return stock_pair_controller(socket, name, *operands, registry=registry)
            if name == 'battery':
                return stock_battery(socket, *operands)
            if name in ('power', 'voltages'):
                return stock_channel_report(socket, name)
            if name == 'get-setting':
                return stock_setting(socket, *operands)
            if name == 'get-swinfo':
                return stock_swinfo(socket, *operands)
            if name == 'settings-xml':
                return stock_settings_xml(socket, *operands, registry=registry)
            if name in ('settings', 'swinfo'):
                return stock_collection(socket, name, *operands)
            if name == 'screenshot':
                return stock_screenshot(socket, *operands)
            if sdk_fs_text:
                return stock_filesystem_report(socket, name, *operands)
            return filesystem_report(socket, name, *operands)
        except (LinkLost, OSError, ValueError, sqlite3.Error, struct.error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name == 'pmemory':
        try:
            stock_memory(socket, *operands)
        except (OSError, ValueError) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
        return 0
    if name in ('get-network', 'set-network', 'ipconfig', 'netstat'):
        try:
            if name == 'get-network':
                return stock_network_emulation(socket, *operands)
            if name == 'set-network':
                return stock_set_network_emulation(socket, *operands)
            return stock_network_report(socket, name, *operands)
        except (OSError, ValueError) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    script = Path(__file__).with_name(report.tool)
    options = list(report.options)
    if operands:
        options[-1] += '=' + operands[0]
    try:
        result = subprocess.run([sys.executable, str(script), str(socket), *options])
        return 0 if result.returncode == 0 else 255
    except OSError as error:
        print(f'Cannot start {name}: {error}', file=sys.stderr)
        return 255


def main(argv=None):
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False, description=__doc__)
    parser.add_argument('--socket', '--control', dest='socket', type=Path, default=os.environ.get('SOCK') or None)
    parser.add_argument('--target-socket', '--devices-socket', dest='target_sockets', action='append', type=Path,
                        default=[], metavar='SOCKET', help='supply an existing owned socket for target selection')
    parser.add_argument('--registry', type=Path, help='read target selectors from this registration database')
    parser.add_argument('--host0', type=Path, help='serve this directory from hosts opened inside interactive')
    parser.add_argument('--relay-control', type=Path, help='use the local relay CP-control socket')
    parser.add_argument('--sdk-quoting', action='store_true', help='use stock Windows quoting in the interactive prompt')
    parser.add_argument('--sdk-fs-text', action='store_true', help='use legacy en-US text for devices, ls and stat')
    options, words = parser.parse_known_args(argv)
    if words[:1] == ['--']:
        words = words[1:]
    name, operands = prepare(words)
    if options.sdk_quoting and (name != 'interactive' or operands):
        parser.error('--sdk-quoting requires interactive')
    if options.sdk_fs_text and name not in ('devices', 'ls', 'stat', 'interactive', 'help'):
        parser.error('--sdk-fs-text requires devices, ls, stat or interactive')
    if options.host0 is not None and (name != 'interactive' or operands):
        parser.error('--host0 requires interactive')
    if options.relay_control is not None and name not in ('activate', 'hostexec', 'interactive', *RELAY_ARGUMENTS):
        parser.error('--relay-control requires activate, hostexec, a relay logging command or interactive')
    if options.target_sockets and name not in ('activate', 'devices', 'hostexec', 'info', 'list', 'interactive', 'disconnect', 'force-disconnect',
                                              'name', 'resync-settings', 'cache-size',
                                              'set-battery-charge', 'set-setting', 'console', 'monitor', 'sd-install',
                                              'sd-format', 'protocol-register', 'map', 'touch', *CONTROLLER_STREAM_COMMANDS,
                                              *UPDATE_COMMANDS,
                                              *ROSTER_REPORTS,
                                              *FILE_SETTINGS, *PACKAGE_COMMANDS, *POWER_ACTIONS):
        parser.error('--target-socket requires a command that selects a DevKit or interactive')
    if options.registry is not None and name not in ('activate', 'add', 'pop', 'cache-size', 'default', 'delete', 'disconnect',
                                                     'force-disconnect', 'hostexec', 'info', 'list', 'name',
                                                     'pdump', 'resync-settings', 'set-battery-charge', 'set-setting',
                                                     'settings-xml',
                                                     *INSTALLED_APP_OPCODES,
                                                     'interactive', 'monitor', 'sd-install', 'sd-format', *PAIR_COMMANDS,
                                                     'protocol-info', 'protocol-register', 'map', 'unmap', 'touch',
                                                     *CONTROLLER_STREAM_COMMANDS, *UPDATE_COMMANDS,
                                                     *FILE_SETTINGS, *FILE_TITLE_MOUNTS,
                                                     *FILE_AREA_MOUNTS, *PACKAGE_COMMANDS, *PROCESS_ACTIONS,
                                                     *PROCESS_REPORTS, *POWER_ACTIONS
                                                     ) and not options.target_sockets:
        parser.error('--registry requires a registered target report, interactive or --target-socket')
    try:
        return dispatch(words, options.socket, sdk_quoting=options.sdk_quoting, sdk_fs_text=options.sdk_fs_text,
                        target_sockets=options.target_sockets, registry=options.registry, host0=options.host0,
                        relay_control=options.relay_control)
    except KeyboardInterrupt:
        if name in ('activate', 'monitor', 'netlog', 'map', 'protocol-register', 'sd-format', 'sd-install', *PAIR_COMMANDS, *PACKAGE_COMMANDS,
                    *CONTROLLER_STREAM_COMMANDS, *UPDATE_COMMANDS):
            return 130
        if name != 'console':
            raise
        return 0


if __name__ == '__main__':
    from host_compat import configure_utf8_stdio
    configure_utf8_stdio()
    sys.exit(main())
