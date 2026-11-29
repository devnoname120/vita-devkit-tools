#!/usr/bin/env python3
"""Discover and run Target Manager commands through an existing control socket."""
import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import errno
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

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


REPORTS = {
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
    'coredump-object-summary': Report(('--object-summary',), 'Print synchronization-object totals from a saved dump.',
                                      ('FILE',), tool='parse_core.py'),
    'default': Report((), 'Show the saved default DevKit in stock text format.', tool='tm_network.py'),
    'devices': Report((), 'List native storage devices and byte counts as JSON.',
                      optional_operands=('[DEVKIT]',)),
    'extract-userdata': Report(('--extract-userdata',), 'Export the saved callback payload to a new local file.',
                               ('PSP2DMP', 'FILE'), tool='parse_core.py'),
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
    'netstat': Report((), 'Read the native DNS servers and network stack counters in stock text format.',
                      tool='tm_network.py'),
    'pdump': Report((), 'Capture one process in the requested existing host0 directory.',
                     ('PID_OR_NAME', 'PATH', '{mini|full}'), tool='title_lifecycle.py',
                     optional_operands=('[DEVKIT]',)),
    'pkg-install': Report((), 'Install a local package from the selected owners\' served roots.',
                          ('PATH',), tool='package_targets.py', optional_operands=('[DEVKIT ...]',)),
    'pkg-uninstall': Report((), 'Uninstall a title and retain its native completion result.',
                            ('TITLE',), tool='package_targets.py', optional_operands=('[DEVKIT ...]',)),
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
    'set-network': Report((), 'Apply a network emulation config number or SDK YAML profile.',
                          ('INTERFACE', '{CONFIG|FILE}'), tool='tm_network.py'),
    'settings': Report((), 'List the current DevKit settings in stock text format.',
                       optional_operands=('[DEVKIT]',)),
    'settings-xml': Report((), 'Save the selected owner\'s native settings layout.',
                            ('FILE',), optional_operands=('[DEVKIT]',)),
    'snapshot': Report((), 'Extract a saved core framebuffer using the stock filename format.',
                       ('COREFILE', 'FILE'), tool='parse_core.py'),
    'spawn-app': Report((), 'Launch one installed title and print the native process ID.',
                        ('TITLE',), tool='title_lifecycle.py', optional_operands=('[DEVKIT]',)),
    'stat': Report((), 'List native metadata for matching file or directory names as JSON.', ('PATH',)),
    'swinfo': Report((), 'List DevKit software information in stock text format.',
                     optional_operands=('[DEVKIT]',)),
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
LIVEAREA_COMMANDS = ('lopen', 'lactivate', 'lclose', 'lreopen')
HELP = frozenset(('help', 'interactive'))
COMMAND_NAMES = frozenset(entry.name for entry in COMMANDS)
ALIASES = {alias: entry.name for entry in COMMANDS for alias in entry.aliases if alias not in COMMAND_NAMES}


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
            scope = () if report.tool == 'parse_core.py' or entry.name in ('default', 'find') else (
                ('[--socket SOCKET]',) if entry.name in ('list', 'heapdump', *FILE_SETTINGS, *PACKAGE_COMMANDS)
                else ('--socket', 'SOCKET'))
            leading = (FILE_R_FLAGS[entry.name],) if entry.name in FILE_R_FLAGS else ()
            if entry.name == 'pkg-uninstall':
                leading = ('[--quiet]',)
            if entry.name == 'sd-install':
                leading = ('[/userid:SLOT | /raw]',)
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
                print('      An optional DEVKIT must identify SOCKET. Use --registry FILE to resolve saved names.')
            if entry.name in (*FILE_SETTINGS, *PACKAGE_COMMANDS):
                print('      Repeat --target-socket SOCKET to select from explicitly supplied registered owners.')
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
        if entry.aliases:
            print(f"      Stock alias {' '.join(entry.aliases)}")
    print()
    print('Run external routes with their Linux CLI arguments.')


def interactive(socket, *, sdk_quoting=False, sdk_fs_text=False, target_sockets=(), registry=None):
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
                # An empty Win32 command resolves to the executable name,
                # which has no command in the plug-in table.
                dispatch(words or [''], socket, sdk_quoting=sdk_quoting, sdk_fs_text=sdk_fs_text,
                         target_sockets=target_sockets, registry=registry)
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
def checked_cp_session(identity, session, timeout=5):
    from tm_network import NetworkLink

    if not {'host', 'port', 'unit'} <= session.keys():
        raise ValueError('The active DevKit session did not report its endpoint and unit')
    unit = session['unit']
    with NetworkLink(session['host'], session['port'], timeout) as link:
        if link.hardware_id(unit) != identity:
            raise ValueError('The DevKit hardware ID changed since the debug host connected')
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


def stock_protocol_info(socket, protocol, selector=None):
    protocol = stock_uint32(protocol)
    identity, session = owned_target_session(socket, selector)
    with checked_cp_session(identity, session) as (link, unit):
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


def stock_default_target(registry):
    from tm_targets import TargetRegistry

    target = TargetRegistry(registry).default()
    if target is None:
        print('[ERROR]: Empty target list', file=sys.stderr)
        return 255
    name = target.get('cached_name') or target['name']
    padding = ' ' * (32 - len(name.encode('utf-16-le', errors='surrogatepass')) // 2)
    print(f"  {target['hardware_id']} {name}{padding} {target['host']}")
    return 0


def stock_find_hosts(hosts):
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
    sys.stdout.write(inventory_table(inventory))
    return 0


def stock_console(socket, operands):
    from console_output import filter_console, subscribed_console, write_console

    selection, output = 'all', 'text'
    if operands and operands[0].lower() in ('all', 'user'):
        selection, operands = operands[0].lower(), operands[1:]
    if operands and operands[0].lower() in ('text', 'csv', 'xml'):
        output, operands = operands[0].lower(), operands[1:]
    if len(operands) > 1:
        raise ValueError('Invalid number of arguments')
    if operands:
        owned_target_session(socket, operands[0])
    with subscribed_console(socket) as records:
        write_console(filter_console(records, selection), output, sys.stdout, sys.stderr)
    return 0


def stock_snapshot(corefile, file):
    from parse_core import Core, screenshot_image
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
    from core_heap import ADDRESS_LIMIT, mspace_address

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
    address = None
    if mspace:
        value = mspace[0]
        hexadecimal = r'\+?(?:0[xX])?[0-9a-fA-F]+' if saved else r'(?:0[xX])?[0-9a-fA-F]+'
        if not (re.fullmatch(r'[+-]?[0-9]+', value.strip()) or re.fullmatch(hexadecimal, value)):
            raise ValueError(f'Expected a decimal or hexadecimal mspace address, got {value!r}')
        address = hex(mspace_address(value, allow_zero=saved))
    if saved:
        script = Path(__file__).with_name('parse_core.py')
        heap = '--heap=' + address if address is not None else '--heap'
        args = [heap, '--heap-sdk-text', mode, '--', os.path.abspath(source)]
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


def saved_core_report(report, operands):
    script = Path(__file__).with_name(report.tool)
    option, = report.options
    core, *destination = operands
    if destination:
        option += '=' + destination[0]
    result = subprocess.run([sys.executable, '-B', str(script), option, '--', core])
    return 0 if result.returncode == 0 else 255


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


def stock_sd_install(socket, operands, *, registry=None):
    from title_lifecycle import HEADER, command, request_payload, run_operation

    plan = bool(operands and operands[0] == '--plan')
    if plan:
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
            value = option.removeprefix('/userid:').strip(' \t\n\r\v\f')
            if not re.fullmatch(r'[+-]?[0-9]+', value):
                raise ValueError('Invalid user ID specified')
            try:
                userid = stock_uint32(value)
            except ValueError:
                raise ValueError('Invalid user ID specified') from None
        else:
            break
        first_path += 1
    if first_path == len(operands) or not operands[first_path]:
        raise ValueError('No path specified')
    location, *selectors = operands[first_path:]
    if len(selectors) > 1:
        raise ValueError('Invalid number of arguments')
    if selectors:
        owned_target_session(socket, selectors[0], registry=registry)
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
    result = run_operation(socket, request, None, 180, False, announce=False)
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


def stock_file_operation(socket, operation, operands, *, option_r=False):
    from app_data import (AppData, NoMatchingFiles, RDRFP, RdrfpError, copy_file_tree,
                          copy_manifest, remove_files, split_device_path, target_matches)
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


def supplied_targets(socket, sockets, registry, selectors):
    from tm_targets import TargetRegistry, select_target_list

    if socket is not None and not sockets and not selectors:
        return {str(socket): (str(socket), socket)}
    paths = ((Path(socket),) if socket is not None else ()) + tuple(sockets)
    owners = report_owners(paths)
    records = {row['hardware_id']: row for row in TargetRegistry(registry).targets()
               if row['hardware_id'] in owners}
    for identity in owners:
        records.setdefault(identity, dict(hardware_id=identity, name='', is_default=False))
    if socket is not None and not sockets:
        records = {identity: dict(row, is_default=True) for identity, row in records.items()}
    selected, invalid = select_target_list(list(records.values()), selectors)
    for selector in invalid:
        print(f'Invalid target: {selector}', file=sys.stderr)
    return {row['hardware_id']: (row['name'] or row['hardware_id'], owners[row['hardware_id']][0])
            for row in selected}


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
    quiet = operation == 'uninstall' and operands[0] == '--quiet'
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
    report = execute_requests(operation, requests, 30 if operation == 'uninstall' else 180, quiet=quiet)
    print(json.dumps(dict(operation=operation, **report), separators=(',', ':')))
    return 0 if report['success'] else 255


def dispatch(args, socket, *, sdk_quoting=False, sdk_fs_text=False, target_sockets=(), registry=None):
    name, operands = prepare(args)
    if name == 'help':
        show_help(operands)
        return 0
    if name == 'interactive' and not operands:
        return interactive(socket, sdk_quoting=sdk_quoting, sdk_fs_text=sdk_fs_text,
                           target_sockets=target_sockets, registry=registry)
    if name == 'find':
        if operands:
            return stock_find_hosts(operands)
        print("For subnet discovery, run 'tm_network.py find --sdk-table'.", file=sys.stderr)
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
    if name == 'sd-install' and operands:
        if socket is None:
            print('Select an existing control socket with --socket or SOCK.', file=sys.stderr)
            return 255
        try:
            return stock_sd_install(socket, operands, registry=registry)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name == 'info' or (name == 'devices' and target_sockets):
        try:
            if name == 'info':
                return stock_info(socket, operands, target_sockets, registry)
            return selected_devices(operands, target_sockets, registry, sdk_fs_text=sdk_fs_text)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    report = REPORTS.get(name)
    if (report is None and name not in HELP) or name in (*FILE_SETTINGS, *PACKAGE_COMMANDS):
        print(f"Unknown command {name!r}. Run 'tm_reports.py help'.", file=sys.stderr)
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
    if name in ('coredump-object-summary', 'extract-userdata'):
        try:
            return saved_core_report(report, operands)
        except OSError as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if name in ('default', 'list'):
        try:
            return stock_default_target(registry) if name == 'default' else stock_list(
                socket, target_sockets, registry)
        except (OSError, ValueError, sqlite3.Error) as error:
            print(f'{name}: {error}', file=sys.stderr)
            return 255
    if socket is None:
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
            return stock_console(socket, operands)
        except (OSError, ValueError, KeyError, AttributeError, sqlite3.Error) as error:
            print(f'console: {error}', file=sys.stderr)
            return 255
    if name in ('battery', 'power', 'voltages', 'protocol-info', 'get-setting', 'get-swinfo', 'settings', 'settings-xml',
                'swinfo', 'screenshot', 'devices', 'ls', 'stat'):
        from devkit_console import LinkLost

        try:
            if name == 'battery':
                return stock_battery(socket, *operands)
            if name in ('power', 'voltages'):
                return stock_channel_report(socket, name)
            if name == 'protocol-info':
                return stock_protocol_info(socket, *operands)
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
    parser.add_argument('--socket', type=Path, default=os.environ.get('SOCK') or None)
    parser.add_argument('--target-socket', '--devices-socket', dest='target_sockets', action='append', type=Path,
                        default=[], metavar='SOCKET', help='supply an existing owned socket to a target-list command')
    parser.add_argument('--registry', type=Path, help='read target selectors from this registration database')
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
    if options.target_sockets and name not in ('devices', 'info', 'list', 'interactive', *FILE_SETTINGS, *PACKAGE_COMMANDS):
        parser.error('--target-socket requires a target-list command or interactive')
    if options.registry is not None and name not in ('default', 'info', 'list', 'pdump', 'settings-xml',
                                                     *INSTALLED_APP_OPCODES,
                                                     'interactive', 'sd-install', *FILE_SETTINGS, *FILE_TITLE_MOUNTS,
                                                     *FILE_AREA_MOUNTS, *PACKAGE_COMMANDS, *PROCESS_ACTIONS,
                                                     *PROCESS_REPORTS
                                                     ) and not options.target_sockets:
        parser.error('--registry requires a registered target report, interactive or --target-socket')
    try:
        return dispatch(words, options.socket, sdk_quoting=options.sdk_quoting, sdk_fs_text=options.sdk_fs_text,
                        target_sockets=options.target_sockets, registry=options.registry)
    except KeyboardInterrupt:
        if name != 'console':
            raise
        return 0


if __name__ == '__main__':
    sys.exit(main())
