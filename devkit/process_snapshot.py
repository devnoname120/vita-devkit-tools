#!/usr/bin/env python3
"""Inspect live DevKit processes, thread names, modules and libraries through DBGP."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import struct
import sys
from tempfile import NamedTemporaryFile
import time

from dbgp import (ARM_CORE_REGISTERS, ARM_FPSCR, ARM_QUAD_REGISTERS, DBGP, KERNEL_PID, PROCESS, PROCESS_NOTICES,
                  REPLY, SDK_REGISTER_NAMES, SYSTEM, DbgpError, DebugPort)
from dbgp_objects import (OBJECT_SUMMARY_TYPES, PROCESS_INFO, SYNC_OBJECTS, format_object_summary,
                          format_sdk_table, process_record)
from deci4p_client import Pipe
from deci4p_wire import WORD
from error_names import describe
from host_compat import normalize_socket_argv
from pobjects_yaml import format_pobjects
from tm_diagnostics import NET_GROUP, format_socket_report, socket_info


PROCESS_LIST_REQUEST = bytes((0, PROCESS, 0, 0))


def parse_processes(data):
    if len(data) < WORD.size:
        raise ValueError('Truncated DBGP process count')
    count, = WORD.unpack_from(data)
    offset = WORD.size
    if count > (len(data) - offset) // (PROCESS_INFO.size + WORD.size):
        raise ValueError('Invalid DBGP process count')
    processes = []
    for _ in range(count):
        process, offset = process_record(data, offset)
        processes.append(process)
    if offset != len(data):
        raise ValueError('Trailing bytes in DBGP process list')
    return processes


def snapshot(pipe, *, events=None):
    pipe.send(PROCESS_LIST_REQUEST)
    deadline = time.monotonic() + pipe.timeout
    while True:
        reply = pipe.receive(deadline)
        if len(reply) < REPLY.size:
            raise ValueError('Truncated DBGP process snapshot reply')
        version, group, opcode, _, _, _, result = REPLY.unpack_from(reply)
        if version != 1:
            raise ValueError(f'Unexpected DBGP version {version}')
        if group == SYSTEM and opcode >= 0xc0:
            if events is not None and opcode in PROCESS_NOTICES:
                events.append((opcode, reply[REPLY.size:]))
            continue
        if (group, opcode) != (PROCESS, 1):
            raise ValueError(f'Unexpected DBGP reply {group:#04x}/{opcode:#04x}')
        if result:
            raise ValueError(f'DBGP process snapshot failed with result {describe(result, dbgp=True)}')
        return parse_processes(reply[REPLY.size:])


def module_metadata_path(data):
    if len(data) < 12 or data[:4] != b'PATH':
        return None
    block_size, string_size = struct.unpack_from('<II', data, 4)
    if not 12 + string_size <= block_size <= len(data):
        return None
    # The stock BinaryReader counts UTF-16 characters, which can occupy several UTF-8 bytes.
    encoded = data[12:block_size].decode('utf-8', errors='replace').encode('utf-16le')
    return encoded[:2 * string_size].decode('utf-16le', errors='replace').partition('\0')[0]


def module_snapshot(port, metadata_ids):
    rows = []
    for module in port.module_records():
        row = dict(module, name=module['name'].decode('utf-8', errors='replace'))
        if metadata_ids is None or module['uid'] in metadata_ids:
            metadata = port.module_metadata(module['uid'])
            row['metadata_hex'] = metadata.hex()
            if (path := module_metadata_path(metadata)) is not None:
                row['path'] = path
        rows.append(row)
    missing = (metadata_ids or set()) - {module['uid'] for module in rows}
    if missing:
        raise ValueError('Unknown module ID(s) ' + ', '.join(f'{uid:#x}' for uid in sorted(missing)))
    return rows


def library_snapshot(port):
    port.attach()
    resume = False
    try:
        resume = port.suspend()
        return port.libraries()
    finally:
        port.detach(resume)


def thread_names(port):
    return [dict(tid=tid, name=name) for tid, name in port.threads().items()]


def all_thread_names(pipe):
    rows = []
    for process in snapshot(pipe):
        row = {key: process[key] for key in ('pid', 'parent_pid', 'name', 'path')}
        try:
            row['threads'] = thread_names(DebugPort(pipe, row['pid']))
        except DbgpError as error:
            if error.result != 0x20011:
                raise
            # The process can exit between listing processes and threads.
            row['thread_error'] = str(error)
        rows.append(row)
    return rows


class ProcessSelectionError(ValueError):
    def __init__(self, selector, count):
        self.count = count
        super().__init__(f'Expected one process matching {selector!r}, found {count}')


def select_process(pipe, selector, *, case_insensitive=False, pid_parser=None):
    processes = snapshot(pipe)
    try:
        wanted = int(selector, 0) if pid_parser is None else pid_parser(selector)
    except ValueError:
        if case_insensitive:
            selector_key = selector.casefold()
            matches = [row for row in processes if row['name'].casefold() == selector_key]
        else:
            matches = [row for row in processes if row['name'] == selector]
    else:
        matches = [row for row in processes if row['pid'] == wanted]
    if len(matches) != 1:
        raise ProcessSelectionError(selector, len(matches))
    return matches[0]


def format_process_table(processes):
    if not processes:
        return ''
    rows = [('PID', 'PPID', 'Name', 'Path')]
    rows.extend((f"0x{process['pid']:08x}", f"0x{process['parent_pid']:08x}",
                 process['name'], process['path']) for process in processes)
    return format_sdk_table(rows, pad_right=True)


def format_all_thread_table(processes):
    if not processes:
        return ''
    rows = [('PID', 'PPID', 'Name', 'TID', 'ThrName', 'Path')]
    for process in processes:
        rows.extend((f"0x{process['pid']:08x}", f"0x{process['parent_pid']:08x}", process['name'],
                     str(thread['tid']), thread['name'], process['path'])
                    for thread in process.get('threads', ()))
    return format_sdk_table(rows, pad_right=True)


def format_thread_table(threads):
    if not threads:
        return ''
    rows = [('TID', 'ThrName')]
    rows.extend((f"0x{thread['tid']:08x}", thread['name']) for thread in threads)
    return format_sdk_table(rows, pad_right=True)


def breakpoint_snapshot(pipe, selector):
    process = select_process(pipe, selector, case_insensitive=True)
    pid = process['pid']
    port = DebugPort(pipe, pid)
    port.attach()
    try:
        points = port.points()
    finally:
        # The native list request restores the run state it observed.
        port.detach(False)
    return dict(pid=pid, name=process['name'], software_breakpoints=points)


def format_breakpoint_table(report):
    pid = f"0x{report['pid']:08x}"
    rows = [('PID', 'BPID', 'Address')]
    rows.extend((pid, f"0x{point['id']:08x}", f"0x{point['address']:08x}")
                for point in report['software_breakpoints'])
    return format_sdk_table(rows, pad_right=True)


def object_snapshot(pipe, selector, *, summary=False):
    process = select_process(pipe, selector)
    port = DebugPort(pipe, process['pid'])
    port.attach()
    resume = False
    try:
        resume = port.suspend()
        kinds = tuple(OBJECT_SUMMARY_TYPES if summary else SYNC_OBJECTS)
        return dict(pid=process['pid'], name=process['name'], **port.synchronization_objects(kinds))
    finally:
        port.detach(resume)


def sdk_thread_registers(port, tid):
    ids = tuple(SDK_REGISTER_NAMES)
    try:
        registers = port.read_registers(tid, ids)
    except DbgpError as error:
        if error.result not in (7, 0x20020):
            raise
        # The stock writer retries with the legacy register bank.
        ids = (*ARM_CORE_REGISTERS, ARM_FPSCR, 0x30000, *ARM_QUAD_REGISTERS)
        registers = port.read_registers(tid, ids)
    return {SDK_REGISTER_NAMES[reg]: value.hex() for reg, value in zip(ids, registers)}


def process_resources(pipe, selector):
    """Capture the native resource groups used by the SDK pobjects command."""
    process = select_process(pipe, selector, case_insensitive=True)
    port = DebugPort(pipe, process['pid'])
    port.attach()
    resume = False
    try:
        resume = port.suspend()
        threads = port.thread_info()
        for thread in threads:
            thread['registers'] = sdk_thread_registers(port, thread['thread_id'])
        objects = port.synchronization_objects()
        return dict(process=process, threads=threads, modules=module_snapshot(port, None),
                    stack_usage=port.stack_usage(), libraries=port.libraries(),
                    memory_blocks=port.memory_blocks(), files=port.open_files(),
                    application_objects=port.application_objects(), **objects)
    finally:
        port.detach(resume)


def object_summary(report):
    groups = defaultdict(list)
    for value in report['objects']:
        groups[value['kind']].append(value)
    collections = {collection: groups[SYNC_OBJECTS[code][0]]
                   for code, (collection, _) in OBJECT_SUMMARY_TYPES.items()
                   if SYNC_OBJECTS[code][0] not in report['unsupported']}
    return '\n' + format_object_summary(collections)


def read_memory(pipe, selector, address, size, output, *, sdk_text=False):
    if not 0 <= address < 1 << 32 or not 0 < size <= (1 << 32) - address:
        raise ValueError('Expected a nonempty memory range within the 32-bit address space')
    process = select_process(pipe, selector, case_insensitive=sdk_text)
    port = DebugPort(pipe, process['pid'])
    port.attach()
    resume = False
    try:
        resume = port.suspend()
        for offset in range(0, size, 0x10000):
            data = port.read(address + offset, min(0x10000, size - offset))
            if output is not None:
                output.write(data)
                continue
            for at in range(0, len(data), 16):
                row = data[at:at + 16]
                characters = ''.join(chr(value) if 32 <= value <= 126 else '.' for value in row)
                location = address + offset + at
                if sdk_text:
                    groups = [''.join(f' {value:02x}' for value in group)
                              for group in (row[:8], row[8:])]
                    padding = ' ' * (3 * (17 - len(row)))
                    print(f'{location:08x} {groups[0]} {groups[1]} {padding} |{characters}|')
                else:
                    print(f'{location:08x}  {row.hex(" "):47}  {characters}')
    finally:
        port.detach(resume)


def uid(value):
    result = int(value, 0)
    if not 0 < result <= 0xffffffff:
        raise argparse.ArgumentTypeError('Expected a nonzero 32-bit native ID')
    return result


def pid_or_name(value):
    try:
        result = int(value, 0)
    except ValueError:
        if value:
            return value
        raise argparse.ArgumentTypeError('Expected a native PID or process name') from None
    if not 0 < result <= 0xffffffff:
        raise argparse.ArgumentTypeError('Expected a nonzero 32-bit native ID')
    return result


def socket_pid(selection, processes):
    if isinstance(selection, int):
        return selection
    matches = [row for row in processes() if row['name'].casefold() == selection.casefold()]
    if len(matches) != 1:
        raise ValueError(f'Expected one process matching {selection!r}, found {len(matches)}')
    return matches[0]['pid']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('socket', type=Path, help='control socket of deci4p_host.py')
    parser.add_argument('--socket', '--control', dest='_socket_opt', metavar='SOCKET',
                        help='control socket of deci4p_host.py (alternative to positional SOCKET)')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--table', action='store_true', help='print the native SDK process listing table')
    group.add_argument('--process', type=uid, metavar='PID', help='select one native process record by ID')
    group.add_argument('--modules', type=uid, metavar='PID', help='list native module records for a process')
    group.add_argument('--libraries', type=uid, metavar='PID',
                       help='briefly stop a debuggable process and read the native library/export table')
    group.add_argument('--threads', type=uid, metavar='PID', help='list native thread IDs and names for a process')
    group.add_argument('--kernel-threads', dest='threads', action='store_const', const=KERNEL_PID,
                       help='list native kernel thread IDs and names')
    group.add_argument('--all-threads', action='store_true',
                       help='join native thread names with process names and paths')
    group.add_argument('--breakpoints', metavar='PID_OR_NAME', help="list a process's software breakpoints")
    group.add_argument('--objects', metavar='PID_OR_NAME', help='snapshot native synchronization objects as JSON')
    group.add_argument('--pobjects', metavar='PID_OR_NAME', help='snapshot the stock pobjects resource groups as JSON')
    group.add_argument('--pobjects-yaml', metavar='PID_OR_NAME', help='print the SDK pobjects resource report')
    group.add_argument('--objects-summary', metavar='PID_OR_NAME',
                       help='print the SDK synchronization-object summary table')
    group.add_argument('--sockets', type=pid_or_name, metavar='PID_OR_NAME',
                       help="list a process's native socket records")
    group.add_argument('--memory', nargs=3, metavar=('PID_OR_NAME', 'ADDRESS', 'SIZE'),
                       help='read memory from one debuggable process')
    parser.add_argument('--sdk-table', action='store_true', help='print a thread listing in the SDK text format')
    parser.add_argument('--sdk-text', action='store_true', help='print a socket or breakpoint listing in SDK text')
    parser.add_argument('--memory-output', type=Path, metavar='FILE', help='save the exact bytes to a new file')
    parser.add_argument('--module-metadata', type=uid, metavar='ID', action='append', default=[],
                        help='include native metadata bytes for a module, repeat for more IDs')
    args = parser.parse_args(normalize_socket_argv(parser, allow_trailing=True))
    if args.module_metadata and args.modules is None:
        parser.error('--module-metadata requires --modules')
    if args.memory_output is not None and args.memory is None:
        parser.error('--memory-output requires --memory')
    if args.memory_output is not None and args.memory_output.exists():
        parser.error(f'Memory output already exists at {args.memory_output}')
    if args.sdk_table and args.threads is None and not args.all_threads:
        parser.error('--sdk-table requires --threads, --kernel-threads or --all-threads')
    if args.sdk_text and args.sockets is None and args.breakpoints is None:
        parser.error('--sdk-text requires --sockets or --breakpoints')
    with Pipe(args.socket, DBGP) as pipe:
        if args.table:
            table = format_process_table(snapshot(pipe))
            if table:
                print(table)
            return
        if args.process is not None:
            report = dict(process=next((row for row in snapshot(pipe) if row['pid'] == args.process), None))
        elif args.modules is not None:
            report = dict(pid=args.modules,
                          modules=module_snapshot(DebugPort(pipe, args.modules), set(args.module_metadata)))
        elif args.libraries is not None:
            report = dict(pid=args.libraries, libraries=library_snapshot(DebugPort(pipe, args.libraries)))
        elif args.threads is not None:
            report = dict(pid=args.threads, threads=thread_names(DebugPort(pipe, args.threads)))
        elif args.all_threads:
            report = dict(processes=all_thread_names(pipe))
        elif args.breakpoints is not None:
            report = breakpoint_snapshot(pipe, args.breakpoints)
        elif args.objects is not None:
            report = object_snapshot(pipe, args.objects)
        elif args.pobjects is not None:
            report = process_resources(pipe, args.pobjects)
        elif args.pobjects_yaml is not None:
            report = process_resources(pipe, args.pobjects_yaml)
            if report['unsupported']:
                print('Unavailable object types: ' + ', '.join(report['unsupported']), file=sys.stderr)
            print(format_pobjects(report), end='')
            return
        elif args.objects_summary is not None:
            report = object_snapshot(pipe, args.objects_summary, summary=True)
            if report['unsupported']:
                print('Unavailable object types: ' + ', '.join(report['unsupported']), file=sys.stderr)
            print(object_summary(report))
            return
        elif args.sockets is not None:
            pid = socket_pid(args.sockets, lambda: snapshot(pipe))
            report = dict(pid=pid, sockets=socket_info(DebugPort(pipe, pid).request(NET_GROUP, 2), pid))
        elif args.memory is not None:
            selector, address, size = args.memory
            address, size = int(address, 0), int(size, 0)
            if args.memory_output is None:
                read_memory(pipe, selector, address, size, None)
            else:
                with NamedTemporaryFile(dir=args.memory_output.parent, prefix='.process-memory-') as output:
                    read_memory(pipe, selector, address, size, output)
                    output.flush()
                    os.link(output.name, args.memory_output)
            return
        else:
            report = dict(processes=snapshot(pipe))
    if args.sdk_table:
        table = (format_all_thread_table(report['processes']) if args.all_threads
                 else format_thread_table(report['threads']))
        if table:
            print(table)
        return
    if args.sdk_text:
        listing = (format_breakpoint_table(report) if args.breakpoints is not None
                   else format_socket_report(report['sockets']))
        if listing:
            print(listing)
        return
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    from host_compat import configure_utf8_stdio
    configure_utf8_stdio()
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'process_snapshot: {error}')
