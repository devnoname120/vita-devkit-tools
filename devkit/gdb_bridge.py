#!/usr/bin/env python3
"""Expose a single DevKit process to GDB through the existing DBGP pipe."""
import argparse
from collections import deque
from contextlib import contextmanager
import json
from select import select
import shlex
import socket
import struct
import sys
import time
from xml.etree import ElementTree as ET

from arm_step import next_instruction
from core_exceptions import stable_stop_title
from dbgp import (ARM_CORE_REGISTERS, ARM_FPSCR, ARM_QUAD_REGISTERS, ATTACH_STOP_ON_APP_MGR_LOAD_EXEC,
                  ATTACH_STOP_ON_CHILD_PROCESS_LOAD, ATTACH_STOP_ON_PRX_LOAD, DBGP, KERNEL_PID,
                  PROCESS_EXIT_SPAWN, PROCESS_EXIT_TO_SPAWN, PROCESS_NOT_FOUND,
                  PROCESS_STARTED, PROCESS_SUSPENDED, SDK_REGISTER_NAMES, STOP_SIGNALS,
                  THREAD_ALREADY_EXPLICITLY_SUSPENDED, THREAD_NOT_EXPLICITLY_SUSPENDED, THREAD_NOT_FOUND,
                  DbgpError, DebugPort, lifecycle_notice)
from dbgp_objects import stop_reason_properties
from deci4p_client import Pipe
from gdb_multi import MultiTarget
from process_snapshot import module_snapshot, snapshot


MAX_PACKET = 0x2000
ESCAPE = b'$#}*'
WATCH_TYPES = {2: 'write', 3: 'read', 4: 'access'}
WATCH_TAG = {'write': 'watch', 'read': 'rwatch', 'access': 'awatch'}
DEBUG_SUSPEND_REASON = 0x10001
WATCHPOINT_REASON = 0x20001
SOFTWARE_BREAKPOINT_REASON = 0x20004
PRX_STOP_REASON = 0x20006
GDB_TRAP = 5
GDB_SIGNAL_NAMES = {4: 'SIGILL', GDB_TRAP: 'SIGTRAP', 8: 'SIGFPE', 11: 'SIGSEGV'}
VFP_UNUSED = struct.pack('<Q', 0x7ff8dead7f80dead)
CORE_NAMES = (*(f'r{index}' for index in range(13)), 'sp', 'lr', 'pc', 'cpsr')
CORE_REGISTERS = tuple((name, register, 0, 4) for name, register in zip(CORE_NAMES, ARM_CORE_REGISTERS))
# DBGP transports two adjacent D registers in each 128-bit Q register.
VFP_REGISTERS = tuple((f'd{index}', ARM_QUAD_REGISTERS[index // 2], 8 * (index % 2), 8)
                      for index in range(32)) + (('fpscr', ARM_FPSCR, 0, 4),)
REGISTERS = CORE_REGISTERS + VFP_REGISTERS
SYSTEM_REGISTERS = tuple((SDK_REGISTER_NAMES[register], register, 0, 4) for register in
                         (0x20002, *range(0x30000, 0x30004), *range(0x40000, 0x40005)))


def target_description(*, system_registers=False):
    target = ET.Element('target', version='1.0')
    ET.SubElement(target, 'architecture').text = 'arm'
    feature = ET.SubElement(target, 'feature', name='org.gnu.gdb.arm.core')
    for name in CORE_NAMES:
        kind = {'sp': 'data_ptr', 'pc': 'code_ptr'}.get(name, 'uint32')
        ET.SubElement(feature, 'reg', name=name, bitsize='32', type=kind)
    feature = ET.SubElement(target, 'feature', name='org.gnu.gdb.arm.vfp')
    for name, _, _, size in VFP_REGISTERS:
        kind = 'ieee_double' if size == 8 else 'uint32'
        ET.SubElement(feature, 'reg', name=name, bitsize=str(size * 8), type=kind)
    if system_registers:
        feature = ET.SubElement(target, 'feature', name='org.gnu.gdb.arm.vita.system')
        for name, _, _, size in SYSTEM_REGISTERS:
            ET.SubElement(feature, 'reg', name=name, bitsize=str(size * 8), type='uint32',
                          group='general', attrib={'save-restore': 'no'})
    return ET.tostring(target)


class Remote:
    def __init__(self, connection):
        self.connection = connection

    def byte(self):
        value = self.connection.recv(1)
        if not value:
            raise EOFError('GDB disconnected')
        return value[0]

    def receive(self):
        while True:
            first = self.byte()
            if first == 3:
                return b'\x03'
            if first != ord('$'):
                continue
            data = bytearray()
            while (value := self.byte()) != ord('#'):
                if len(data) >= MAX_PACKET:
                    raise ValueError('Oversized GDB packet')
                data.append(value)
            digits = bytes((self.byte(), self.byte()))
            if digits != f'{sum(data) & 255:02x}'.encode():
                self.connection.sendall(b'-')
                continue
            self.connection.sendall(b'+')
            decoded = bytearray()
            escape = False
            for value in data:
                if escape:
                    decoded.append(value ^ 0x20)
                    escape = False
                elif value == ord('}'):
                    escape = True
                else:
                    decoded.append(value)
            if escape:
                raise ValueError('Truncated escape in GDB packet')
            return bytes(decoded)

    def send(self, payload):
        frame = bytearray()
        for value in payload:
            if value in ESCAPE:
                frame.extend((ord('}'), value ^ 0x20))
            else:
                frame.append(value)
        self.connection.sendall(b'$' + frame + f'#{sum(frame) & 255:02x}'.encode())


class Target:
    def __init__(self, port, remote, attach_flags=0, *, system_registers=False, single_process=True):
        self.port = port
        self.remote = remote
        self.attach_flags = attach_flags
        self.system_registers = system_registers
        self.single_process = single_process
        self.thread = None
        self.points = {}
        self.manual_breakpoints = set()
        self.breakpoint_stop = None
        self.last_stop = b'S05'
        self.last_native_stop = None
        self.last_stop_payload = None
        self.prx_stopped = False
        self.client_multiprocess = False
        self.finished = False
        self.fibers = {}
        self.fiber_ids = {}
        self.held_threads = set()
        self.replacement = None
        self.parent_exit = None
        self.startup_thread = None

    def threads(self):
        threads = self.port.threads()
        try:
            objects = self.port.application_objects()
        except DbgpError as error:
            if error.result != 8:  # Older firmware lacks the application-object request.
                raise
            objects = {'fibers': []}
        self.fibers.clear()
        for fiber in objects['fibers']:
            key = fiber['address']
            identifier = self.fiber_ids.setdefault(key, 0xf0000000 + len(self.fiber_ids))
            if identifier in threads:
                raise ValueError('DBGP OS thread ID overlaps the GDB fiber ID range')
            self.fibers[identifier] = fiber
            name = fiber['name'] or f"{key:#x}"
            threads[identifier] = f'Fiber {name}'
        return threads

    def execution_thread(self):
        tid = self.pick_thread()
        fiber = self.fibers.get(tid)
        if fiber is None:
            return tid
        if fiber.get('thread_registers') is None or fiber['thread_id'] not in self.port.threads():
            raise ValueError('The selected fiber is suspended')
        return fiber['thread_id']

    def normalize_thread_id(self, tid):
        # GDB can echo a high-bit synthetic fiber ID as signed hexadecimal.
        candidate = tid + (1 << 32)
        return candidate if tid < -1 and candidate in self.fibers else tid

    def pick_thread(self):
        if self.thread is None:
            threads = self.port.threads()
            if not threads:
                raise ValueError('The attached process has no reported threads')
            self.thread = next(iter(threads))
        return self.thread

    def modules_xml(self):
        libraries = ET.Element('library-list', version='1.0')
        for name, segments in self.port.modules():
            module = ET.SubElement(libraries, 'library', name=name.decode(errors='replace'))
            for _, address, _ in segments:
                ET.SubElement(module, 'segment', address=hex(address))
        return ET.tostring(libraries)

    def read_registers(self, registers):
        tid = self.pick_thread()
        fiber = self.fibers.get(tid)
        if fiber is not None and 'thread_registers' not in fiber:
            values = fiber['registers']
            saved = {f'r{index}': word for index, word in enumerate(values['r4_r11'], 4)}
            saved.update({f'd{index}': word for index, word in enumerate(values['d8_d15'], 8)})
            saved.update(sp=values['sp'], lr=values['lr'], pc=values['lr'], fpscr=values['fpscr'])
            return ''.join(saved[name].to_bytes(size, 'little').hex() if name in saved else 'xx' * size
                           for name, _, _, size in registers).encode()
        ids = tuple(dict.fromkeys(register for _, register, _, _ in registers))
        values = dict(zip(ids, self.port.read_registers(self.execution_thread(), ids)))
        parts = []
        for _, register, offset, size in registers:
            data = values[register][offset:offset + size]
            parts.append('xx' * size if register in ARM_QUAD_REGISTERS and data == VFP_UNUSED else data.hex())
        return ''.join(parts).encode()

    def write_registers(self, registers, payload):
        if len(payload) != 2 * sum(size for _, _, _, size in registers):
            return b'E01'
        tid = self.execution_thread()
        cursor = 0
        writes = []
        for _, register, offset, size in registers:
            value = payload[cursor:cursor + 2 * size]
            if value != b'xx' * size:
                data = bytes.fromhex(value.decode('ascii'))
                if len(data) != size:
                    return b'E01'
                writes.append((register, offset, data))
            cursor += 2 * size
        ids = tuple(dict.fromkeys(register for register, _, _ in writes))
        if not ids:
            return b'OK'
        widths = {register: 16 if register in ARM_QUAD_REGISTERS else 4 for register in ids}
        original = {register: data[:widths[register]] for register, data in
                    zip(ids, self.port.read_registers(tid, ids))}
        updates = {register: bytearray(data) for register, data in original.items()}
        for register, offset, data in writes:
            updates[register][offset:offset + len(data)] = data
        self.port.write_registers(tid, {register: data for register, data in updates.items()
                                        if data != original[register]})
        return b'OK'

    def auxv_data(self):
        # Provide AT_ENTRY (9) from Vita's process entry point so GNU GDB can
        # place inferior function-call return breakpoints in executable .text
        # (Vita's stack is non-executable, and relocated host0:/ SELFs have no
        # static link-time entry matching runtime ASLR).
        entry = 0
        pipe = getattr(self.port, 'pipe', None)
        if pipe is not None:
            try:
                processes = snapshot(pipe, events=getattr(self.port, 'events', None))
                row = next((item for item in processes if item['pid'] == self.port.pid), None)
                if row and row.get('entry'):
                    entry = row['entry']
            except (OSError, ValueError, DbgpError):
                entry = 0
        if not entry and hasattr(self.port, 'thread_info'):
            try:
                for thread in self.port.thread_info():
                    if thread.get('entry') and 'preload' not in thread.get('name', '').lower():
                        entry = thread['entry']
                        break
            except (OSError, ValueError, DbgpError):
                entry = 0
        if not entry:
            return b''
        return struct.pack('<IIII', 9, entry, 0, 0)

    def transfer(self, packet):
        _, object_type, operation, annex, bounds = packet.split(b':', 4)
        if operation != b'read':
            return b''
        if (object_type, annex) == (b'features', b'target.xml'):
            data = target_description(system_registers=self.system_registers)
        elif (object_type, annex) == (b'libraries', b''):
            data = self.modules_xml()
        elif (object_type, annex) == (b'auxv', b''):
            data = self.auxv_data()
        else:
            return b''
        offset, size = (int(value, 16) for value in bounds.split(b','))
        if offset < 0 or size <= 0:
            raise ValueError('Invalid GDB transfer extent')
        # Count data bytes before RSP quoting. Leave space for escapes.
        end = min(offset + min(size, (MAX_PACKET - 1) // 2), len(data))
        return (b'm' if end < len(data) else b'l') + data[offset:end]

    def monitor(self, command):
        args = shlex.split(command)
        if not args:
            return b''
        if args[0] == 'pipeline':
            from a9_pipeline import analyze

            if len(args) not in (3, 4) or len(args) == 4 and args[3] not in ('arm', 'thumb'):
                raise ValueError('Expected monitor pipeline ADDRESS BYTE_COUNT [arm|thumb]')
            address, size = (int(value, 0) for value in args[1:3])
            raw = self.port.read(address, size)
            result = list(analyze(raw, address, len(args) == 4 and args[3] == 'thumb'))
        elif args[0] == 'search-memory':
            from debug_memory import search_memory

            result = search_memory(self.port, args[1:])
        elif args[0] == 'allocate-data':
            if len(args) != 2:
                raise ValueError('Expected monitor allocate-data SIZE')
            size = int(args[1], 0)
            result = dict(pid=self.port.pid, size=size, address=self.port.allocate_data_page(size))
        elif args[0] == 'allocate-executable':
            if len(args) != 2:
                raise ValueError('Expected monitor allocate-executable SIZE')
            size = int(args[1], 0)
            result = dict(pid=self.port.pid, size=size, address=self.port.allocate_executable_page(size))
        elif args[0] == 'save-mem':
            from debug_memory import save_memory

            result = save_memory(self.port, args[1:])
        elif args[0] == 'load-mem':
            from debug_memory import load_memory

            result = load_memory(self.port, args[1:])
        elif args[0] == 'nop-instructions':
            from debug_memory import nop_instructions

            if args[1:2] == ['--elf'] and (not self.single_process or self.finished):
                raise ValueError('An ELF-mapped NOP requires one active debugger process')
            result = nop_instructions(self.port, args[1:], lambda: self.port.registers(self.execution_thread()))
        elif args[0] in ('suspend-thread', 'resume-thread'):
            if len(args) != 2:
                raise ValueError(f'Expected monitor {args[0]} TARGET_THREAD_ID')
            tid = int(args[1], 0)
            if tid in self.fibers:
                raise ValueError('Thread control requires a native OS thread ID')
            result = dict(thread=tid)
            if args[0] == 'suspend-thread':
                result['previous_status'] = self.port.suspend_thread(tid)
                self.held_threads.add(tid)
                result['held'] = True
            else:
                self.port.resume_thread(tid)
                self.held_threads.discard(tid)
                result['held'] = False
        elif args == ['capabilities']:
            result = self.port.capabilities()
        elif args == ['breakpoints']:
            result = dict(pid=self.port.pid, software_breakpoints=self.port.points(),
                          hardware_watchpoints=self.port.points(watch=True))
        elif args == ['breakpoints', '--collections']:
            result = self.port.point_collections()
        elif args[0] == 'set-thread-breakpoint':
            if len(args) != 4 or args[3] not in ('arm', 'thumb'):
                raise ValueError('Expected monitor set-thread-breakpoint TID ADDRESS arm|thumb')
            tid, address = int(args[1], 0), int(args[2], 0)
            if tid not in self.port.threads():
                raise ValueError('Expected a native thread in the attached process')
            thumb = args[3] == 'thumb'
            if thumb:
                address &= ~1
            if not 0 <= address <= 0xffffffff or address % (2 if thumb else 4):
                raise ValueError('Expected an instruction-aligned 32-bit address')
            result = dict(tid=tid, address=address, **self.port.set_breakpoint(address, thumb, tid))
            self.manual_breakpoints.add(result['id'])
        elif args[0] == 'set-watchpoint':
            if len(args) != 3:
                raise ValueError('Expected monitor set-watchpoint ADDRESS ATTRIBUTES')
            address, attributes = int(args[1], 0), int(args[2], 0)
            result = dict(id=self.port.set_watchpoint(address, attributes), address=address, attributes=attributes)
        elif args[0] in ('clear-breakpoint', 'clear-watchpoint'):
            if len(args) != 2:
                raise ValueError(f'Expected monitor {args[0]} ID')
            number = int(args[1], 0)
            if not 0 < number < 0xffffffff:
                raise ValueError('Expected a native point ID')
            watch = args[0] == 'clear-watchpoint'
            self.port.clear_point(number, watch)
            self.points = {point: value for point, value in self.points.items()
                           if value != number or (point[0] in WATCH_TYPES) != watch}
            if not watch:
                self.manual_breakpoints.discard(number)
            return b'OK'
        elif args in (['clear-breakpoints'], ['clear-watchpoints']):
            watch = args[0] == 'clear-watchpoints'
            self.port.clear_points(watch=watch)
            kinds = WATCH_TYPES if watch else (0,)
            self.points = {point: number for point, number in self.points.items() if point[0] not in kinds}
            if not watch:
                self.manual_breakpoints.clear()
            return b'OK'
        elif args == ['stop-reason']:
            result = dict(pid=self.port.pid, native_stop=self.last_native_stop)
        elif args == ['stop-info']:
            stop = lifecycle_notice(0xc0, self.last_stop_payload) if self.last_stop_payload is not None else None
            result = dict(pid=self.port.pid, stop=stop)
            if stop is not None:
                native = stop['process']['stop_reason']
                reason = native['reason']
                signal = STOP_SIGNALS.get(reason, GDB_TRAP)
                generic = reason not in STOP_SIGNALS and reason not in (WATCHPOINT_REASON, SOFTWARE_BREAKPOINT_REASON)
                result['sdk_title'] = stable_stop_title(native['sdk_code'])
                result['gdb_signal'] = dict(number=signal, name=GDB_SIGNAL_NAMES[signal], generic=generic)
        elif args == ['suspend-info']:
            native_result = self.port.suspend_result
            result = dict(pid=self.port.pid, suspend=self.port.last_suspend(), result=native_result,
                          already_suspended=(native_result == PROCESS_SUSPENDED
                                             if native_result is not None else None))
        elif args == ['resume-info']:
            result = dict(pid=self.port.pid, resume=self.port.last_resume())
        elif args[0] == 'registers':
            result = self.register_report(args[1:])
        elif args == ['fibers']:
            result = self.port.application_objects()
        elif args[0] == 'modules':
            metadata_ids = {int(value, 0) for value in args[1:]}
            result = dict(pid=self.port.pid, modules=module_snapshot(self.port, metadata_ids))
        elif args == ['libraries']:
            result = dict(pid=self.port.pid, libraries=self.port.libraries())
        elif args == ['objects']:
            result = self.port.synchronization_objects()
        elif args == ['deadlock']:
            result = self.port.deadlocks()
        elif args == ['files']:
            result = dict(pid=self.port.pid, files=self.port.open_files())
        elif args == ['memory-blocks']:
            result = dict(pid=self.port.pid, memory_blocks=self.port.memory_blocks())
        elif args == ['stack-usage']:
            result = dict(pid=self.port.pid, **self.port.stack_usage())
        elif args == ['thread-info']:
            result = dict(pid=self.port.pid, threads=self.port.thread_info())
        else:
            return b''
        data = (json.dumps(result, indent=2) + '\n').encode()
        for index in range(0, len(data), 1024):
            self.remote.send(b'O' + data[index:index + 1024].hex().encode())
        return b'OK'

    def register_report(self, arguments):
        tid = int(arguments[0], 0) if arguments else self.execution_thread()
        if tid not in self.port.threads():
            raise ValueError('Select a native thread in the attached process')
        names = {name: number for number, name in SDK_REGISTER_NAMES.items()}
        selected = []
        for request in arguments[1:]:
            register = names.get(request.upper())
            if register is None:
                try:
                    register = int(request, 0)
                except ValueError:
                    raise ValueError(f'Unknown SDK register {request!r}') from None
            if register not in SDK_REGISTER_NAMES:
                raise ValueError(f'Unknown SDK register {request!r}')
            selected.append(register)
        selected = selected or list(SDK_REGISTER_NAMES)
        values = self.port.read_registers(tid, selected)
        rows = []
        for register, value in zip(selected, values):
            size = 16 if register in ARM_QUAD_REGISTERS else 4
            number = int.from_bytes(value[:size], 'little')
            rows.append(dict(id=register, name=SDK_REGISTER_NAMES[register], value=f'0x{number:0{2 * size}x}',
                             data_hex=value.hex()))
        return dict(pid=self.port.pid, tid=tid, registers=rows)

    def exec_event(self, opcode, payload):
        if opcode != PROCESS_EXIT_TO_SPAWN and self.replacement is None:
            return None
        notice = lifecycle_notice(opcode, payload)
        parent, child, ticks = notice['parent_pid'], notice['pid'], notice['ticks_us']
        if opcode == PROCESS_EXIT_TO_SPAWN:
            if parent == self.port.pid and KERNEL_PID < child < 0xffffffff and child != parent:
                self.replacement = dict(parent_pid=parent, pid=child, request_ticks_us=ticks)
                self.parent_exit = None
            return None
        if (parent, child) != (self.port.pid, self.replacement['pid']):
            return None
        if opcode == PROCESS_EXIT_SPAWN:
            if notice['result']:
                self.replacement = None
                if self.parent_exit is not None:
                    self.finished = True
                    return self.parent_exit
            return None
        port = DebugPort(self.port.pipe, child)
        port.events = self.port.events
        port.attach(self.attach_flags)
        replacement = self.replacement
        self.replace_process(port)
        held_on_entry = not port.suspend()
        tid = self.pick_thread()
        self.startup_thread = tid
        self.last_native_stop = dict(replacement, kind='appmgr_load_exec', start_ticks_us=ticks,
                                     held_on_entry=held_on_entry, tid=tid)
        return f'T05thread:{tid:x};'.encode()

    def replace_process(self, port):
        self.port = port
        self.last_stop_payload = None
        self.breakpoint_stop = None
        self.manual_breakpoints.clear()
        self.replacement = self.parent_exit = None
        self.points.clear()
        self.held_threads.clear()
        self.fibers.clear()
        self.fiber_ids.clear()
        self.thread = self.startup_thread = None
        self.prx_stopped = False
        self.finished = False

    def child_event(self, payload):
        notice = lifecycle_notice(PROCESS_STARTED, payload)
        parent, child = notice['parent_pid'], notice['pid']
        if parent != self.port.pid or not KERNEL_PID < child < 0xffffffff or child == parent:
            return None
        # PROCESS_STARTED is also sent for children that start normally. Check
        # the native process state before attaching so those children keep running.
        processes = snapshot(self.port.pipe, events=self.port.events)
        process = next((row for row in processes if row['pid'] == child), None)
        if (process is None or process['parent_pid'] != parent or process['state'] != 'debug_suspended'
                or process['stop_reason']['reason'] != DEBUG_SUSPEND_REASON
                or 'attached' in process['attribute_names']):
            return None
        port = DebugPort(self.port.pipe, child)
        port.events = self.port.events
        try:
            port.attach(self.attach_flags)
        except DbgpError as error:
            if error.result in (0x20011, 0x20052, 0x20053):  # Gone, attached, or non-debuggable.
                return None
            raise
        confirmed = False
        try:
            entry = process['entry'] & ~1
            threads = [row['thread_id'] for row in port.thread_info() if row['entry'] & ~1 == entry]
            if not entry or len(threads) != 1:
                return None
            tid = threads[0]
            pc, = struct.unpack_from('<I', port.registers(tid), 15 * 4)
            if pc & ~1 != entry:
                return None
            confirmed = True
            try:
                self.detach(True)
            except DbgpError as error:
                if error.result != 0x20011:  # The parent may have exited after starting the child.
                    raise
            self.replace_process(port)
            self.thread = self.startup_thread = tid
            self.last_native_stop = dict(kind='child_load', parent_pid=parent, pid=child, tid=tid,
                                         start_ticks_us=notice['ticks_us'], held_on_entry=True)
            return f'T05thread:{tid:x};'.encode()
        finally:
            if self.port is not port:
                port.detach(confirmed)

    def stopped_event(self, opcode, payload, *, multiprocess=False):
        follow = self.attach_flags & ATTACH_STOP_ON_APP_MGR_LOAD_EXEC
        if follow and (opcode in (PROCESS_EXIT_TO_SPAWN, PROCESS_EXIT_SPAWN)
                       or opcode == PROCESS_STARTED and self.replacement is not None):
            return self.exec_event(opcode, payload)
        if opcode == PROCESS_STARTED and self.attach_flags & ATTACH_STOP_ON_CHILD_PROCESS_LOAD:
            return self.child_event(payload)
        if opcode in (0xc8, 0xca):
            if len(payload) < 8 or struct.unpack_from('<I', payload)[0] != self.port.pid:
                return None
            status = struct.unpack_from('<I', payload, 4)[0] if opcode == 0xc8 else 0
            if not (multiprocess or self.client_multiprocess):
                status &= 0xff
            reply = f'W{status:02x}'.encode()
            if self.replacement is not None:
                self.parent_exit = reply
                return None
            self.finished = True
            return reply
        if opcode != 0xc0:
            return None
        if len(payload) < 88:
            raise ValueError('Truncated DBGP stop notification')
        process_size, pid = struct.unpack_from('<II', payload)
        if pid != self.port.pid:
            return None
        if not 88 <= process_size <= len(payload) - 12:
            raise ValueError('Invalid DBGP stop record extent')
        self.last_stop_payload = payload
        tid, = struct.unpack_from('<I', payload, process_size + 4)
        self.thread = None if tid in (0, 0xffffffff) else tid
        reason, detail, attributes = struct.unpack_from('<2I4xI', payload, 0x44)
        self.last_native_stop = dict(reason=reason, detail=detail, tid=tid,
                                     **stop_reason_properties(reason, detail, attributes, process=True))
        if reason == SOFTWARE_BREAKPOINT_REASON and detail in self.manual_breakpoints and self.thread is not None:
            self.breakpoint_stop = (tid, detail)
        self.prx_stopped = reason == PRX_STOP_REASON
        if self.prx_stopped:
            self.last_native_stop['module_id'] = detail
        signal = STOP_SIGNALS.get(reason, GDB_TRAP)
        reply = f'T{signal:02x}thread:{self.pick_thread():x};'
        if reason == WATCHPOINT_REASON:
            # The stop reason identifies the watchpoint by its DBGP slot ID.
            for (kind, start, _), number in self.points.items():
                if kind in WATCH_TYPES and number == detail:
                    reply += f'{WATCH_TAG[WATCH_TYPES[kind]]}:{start:x};'
                    break
        elif reason == SOFTWARE_BREAKPOINT_REASON:
            reply += 'swbreak:;'
        return reply.encode()

    def wait(self):
        while True:
            if not self.port.events:
                readable, _, _ = select([self.port.pipe.sock, self.remote.connection], [], [])
                if self.port.pipe.sock not in readable:
                    command = self.remote.byte()
                    if command in (ord('+'), ord('-')):
                        continue
                    if command != 3:
                        raise ValueError('Expected a GDB interrupt while the target was running')
                    self.port.suspend()
                    return b'S02'
            event = self.port.read_event(time.monotonic() + self.port.pipe.timeout)
            if event is not None:
                reply = self.stopped_event(*event)
                if reply is not None:
                    return reply

    @contextmanager
    def continuing(self, only=()):
        port = self.port
        to_hold = set()
        if only:
            native_threads = set(port.threads())
            requested = set(only)
            if not requested <= native_threads:
                raise ValueError('Select native threads in the attached process')
            if requested & self.held_threads:
                raise ValueError('Release explicitly suspended threads before selecting them for continue')
            # The SDK resume array is for stepping over breakpoints. Native
            # holds keep the unselected threads stopped during an RSP continue.
            to_hold = native_threads - requested - self.held_threads
        temporary = set()
        running = False
        try:
            for tid in sorted(to_hold):
                try:
                    port.suspend_thread(tid)
                except DbgpError as error:
                    if error.result not in (THREAD_ALREADY_EXPLICITLY_SUSPENDED, THREAD_NOT_FOUND):
                        raise
                else:
                    self.held_threads.add(tid)
                    temporary.add(tid)
            if self.startup_thread is not None:
                port.resume((self.startup_thread,))
                self.startup_thread = None
            elif (self.breakpoint_stop and self.breakpoint_stop[1] in self.manual_breakpoints
                  and self.breakpoint_stop[0] not in self.held_threads):
                port.resume((self.breakpoint_stop[0],))
                self.breakpoint_stop = None
            else:
                port.resume()
            running = True
            self.prx_stopped = False
            yield
            running = False
        finally:
            if temporary and not running and not self.finished and self.port is port:
                self.release_holds(temporary)

    def run(self, only=(), *, wait=None):
        with self.continuing(only):
            self.last_stop = (wait or self.wait)()
        return self.last_stop

    def step(self, *, wait=None, only=()):
        thread = self.execution_thread()
        if thread in self.held_threads:
            raise ValueError(f'Resume held thread {thread:#x} before single-stepping it')
        registers = self.port.registers(thread)
        address, thumb = next_instruction(registers, self.port.read)
        pc, = struct.unpack_from('<I', registers, 15 * 4)
        if address == pc & ~1:
            raise ValueError('Software single-step cannot stop on the instruction it is stepping')
        port = self.port
        temporary = None
        previous_stop = self.last_native_stop
        if not any(kind == 0 and start & ~1 == address for kind, start, _ in self.points):
            try:
                temporary = self.port.breakpoint(address, thumb, thread)
            except DbgpError as error:
                if error.result != 3:  # The native table already has this thread/address pair.
                    raise
        try:
            reply = self.run(only, wait=wait)
            native_stop = self.last_native_stop
            if (temporary is not None and native_stop is not None and native_stop is not previous_stop
                    and native_stop.get('tid') == thread
                    and native_stop.get('reason') == SOFTWARE_BREAKPOINT_REASON and native_stop.get('detail') == temporary):
                reply = reply.replace(b'swbreak:;', b'')
            self.last_stop = reply
            return self.last_stop
        finally:
            if temporary is not None and not self.finished and self.port is port:
                try:
                    port.clear_point(temporary, False)
                except DbgpError as error:
                    if error.result != PROCESS_NOT_FOUND:
                        raise

    def point(self, packet):
        kind, address, size = (int(value, 16) for value in packet[1:].split(b','))
        key = kind, address, size
        if kind not in WATCH_TYPES and (kind != 0 or size not in (2, 3, 4)):
            return b''
        if packet.startswith(b'z'):
            if key in self.points:
                self.port.clear_point(self.points[key], kind != 0)
                del self.points[key]
        elif key not in self.points:
            if kind == 0:
                self.points[key] = self.port.breakpoint(address & ~1, size in (2, 3))
            else:
                self.points[key] = self.port.watchpoint(address, size, WATCH_TYPES[kind])
        return b'OK'

    def release_holds(self, threads):
        failures = []
        for tid in sorted(threads):
            try:
                self.port.resume_thread(tid)
            except DbgpError as error:
                if error.result == PROCESS_NOT_FOUND:
                    self.held_threads.clear()
                    return
                if error.result not in (THREAD_NOT_FOUND, THREAD_NOT_EXPLICITLY_SUSPENDED):
                    failures.append(error)
                    continue
            self.held_threads.discard(tid)
        if failures:
            raise failures[0]

    def detach(self, resume):
        try:
            try:
                if self.held_threads:
                    # Thread control requires a process-wide stop.
                    self.port.suspend()
                    self.release_holds(self.held_threads)
            finally:
                try:
                    # Only PROC resume releases the loader's PRX rendezvous.
                    if self.prx_stopped:
                        self.port.resume()
                        self.prx_stopped = False
                finally:
                    self.port.detach(resume)
        except DbgpError as error:
            if error.result != PROCESS_NOT_FOUND:
                raise
        self.held_threads.clear()
        self.finished = True

    def command(self, packet):
        if packet.startswith(b'qSupported'):
            # GDB advertises multiprocess+ when it can read variable-width W replies.
            self.client_multiprocess = b'multiprocess+' in packet.partition(b':')[2].split(b';')
            return b'PacketSize=2000;qXfer:features:read+;qXfer:libraries:read+;qXfer:auxv:read+;swbreak+'
        if packet.startswith(b'qXfer:'):
            return self.transfer(packet)
        if packet in (b'?', b'\x03'):
            return self.last_stop
        if packet == b'qAttached':
            return b'1'
        if packet == b'qfThreadInfo':
            threads = self.threads()
            return b'm' + ','.join(f'{tid:x}' for tid in threads).encode() if threads else b'l'
        if packet == b'qsThreadInfo':
            return b'l'
        if packet == b'qC':
            return f'QC{self.pick_thread():x}'.encode()
        if packet.startswith(b'qThreadExtraInfo,'):
            tid = int(packet.split(b',')[1], 16)
            return self.threads().get(self.normalize_thread_id(tid), '').encode().hex().encode()
        if packet.startswith(b'qRcmd,'):
            return self.monitor(bytes.fromhex(packet[6:].decode('ascii')).decode('ascii'))
        if packet[:2] in (b'Hg', b'Hc'):
            tid = self.normalize_thread_id(int(packet[2:], 16))
            if tid > 0:
                self.thread = tid
            return b'OK'
        if packet.startswith(b'T'):
            threads = self.threads()
            return b'OK' if self.normalize_thread_id(int(packet[1:], 16)) in threads else b'E01'
        if packet == b'g':
            return self.read_registers(REGISTERS)
        if packet.startswith(b'p'):
            index = int(packet[1:], 16)
            # GDB fetches the appended registers individually after the base g reply.
            registers = REGISTERS + SYSTEM_REGISTERS if self.system_registers else REGISTERS
            return (self.read_registers(registers[index:index + 1])
                    if 0 <= index < len(registers) else b'E01')
        if packet.startswith(b'P'):
            index, payload = packet[1:].split(b'=', 1)
            register = int(index, 16)
            if not 0 <= register < len(REGISTERS):
                return b'E01'
            return self.write_registers(REGISTERS[register:register + 1], payload)
        if packet.startswith(b'G'):
            return self.write_registers(REGISTERS, packet[1:])
        if packet.startswith(b'm'):
            address, size = (int(value, 16) for value in packet[1:].split(b','))
            if not 0 < size <= MAX_PACKET // 2:
                return b'E01'
            return self.port.read(address, size).hex().encode()
        if packet.startswith((b'M', b'X')):
            extent, payload = packet[1:].split(b':', 1)
            address, size = (int(value, 16) for value in extent.split(b','))
            data = bytes.fromhex(payload.decode('ascii')) if packet[:1] == b'M' else payload
            if size != len(data) or not 0 <= address < 1 << 32:
                return b'E01'
            if data:
                self.port.write(address, data)
            return b'OK'
        if packet.startswith((b'Z', b'z')):
            return self.point(packet)
        if packet == b'vCont?':
            return b'vCont;c;s'
        if packet == b's' or packet.startswith(b'vCont;s'):
            action = packet.partition(b';')[2].partition(b';')[0]
            selector = action.partition(b':')[2]
            if selector and int(selector, 16) > 0:
                self.thread = int(selector, 16)
            return self.step()
        if packet == b'c':
            return self.run()
        if packet.startswith(b'vCont;c'):
            selected = []
            all_threads = False
            for action in packet[6:].split(b';'):
                verb, _, selector = action.partition(b':')
                if verb != b'c':
                    return b''
                tid = int(selector, 16) if selector else -1
                if tid == -1:
                    all_threads = True
                else:
                    selected.append(tid or self.execution_thread())
            return self.run(() if all_threads else selected)
        if packet == b'D':
            self.detach(True)
            return b'OK'
        return b''


def serve_commands(remote, target):
    try:
        while not target.finished:
            try:
                reply = target.command(remote.receive())
            except ValueError as error:
                print(f'GDB bridge: {error}', file=sys.stderr, flush=True)
                reply = b'E01'
            remote.send(reply)
    except EOFError:
        pass


def serve(connection, port, attach_flags=0, *, system_registers=False):
    remote = Remote(connection)
    target = Target(port, remote, attach_flags, system_registers=system_registers)
    port.attach(attach_flags)
    resume_on_error = False
    try:
        resume_on_error = port.suspend()
        serve_commands(remote, target)
    finally:
        if not target.finished:
            # A loader stop requested by this session belongs to the bridge.
            target.detach(resume_on_error or target.port is not port)


def serve_multiple(connection, pipe, pids, attach_flags=0, *, system_registers=False):
    remote = Remote(connection)
    events, targets, resume = deque(), {}, {}

    def attach(pid):
        if pid not in pids:
            raise ValueError(f'PID {pid:#x} is outside the debugging session')
        port = DebugPort(pipe, pid)
        port.events = events
        target = Target(port, remote, attach_flags, system_registers=system_registers, single_process=False)
        port.attach(attach_flags)
        try:
            resume[pid] = port.suspend()
        except (OSError, ValueError):
            try:
                target.detach(False)
            except (OSError, ValueError) as error:
                print(f'GDB bridge detach: {error}', file=sys.stderr, flush=True)
            raise
        targets[pid] = target

    try:
        attach(pids[0])
        serve_commands(remote, MultiTarget(targets, remote, MAX_PACKET, attach=attach))
    finally:
        failures = []
        for pid, target in targets.items():
            try:
                if not target.finished:
                    target.detach(resume.get(pid, False))
            except (OSError, ValueError) as error:
                failures.append(error)
        if failures:
            if sys.exc_info()[0] is None:
                raise failures[0]
            for failure in failures:
                print(f'GDB bridge detach: {failure}', file=sys.stderr, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', '--control', dest='socket', required=True, help='Unix control socket of deci4p_host')
    parser.add_argument('--pid', type=lambda text: int(text, 0), required=True)
    parser.add_argument('--also-pid', type=lambda text: int(text, 0), action='append', default=[],
                        help='add an existing debuggable PID to the all-stop session, repeatable')
    parser.add_argument('--port', type=int, default=0, help='TCP port on loopback, 0 selects a free port')
    parser.add_argument('--system-registers', action='store_true',
                        help='expose ten read-only SDK registers to GDB info registers')
    parser.add_argument('--stop-on-prx-load', action='store_true',
                        help='request a native stop when the attached title loads a PRX')
    parser.add_argument('--follow-child-load', action='store_true',
                        help='switch to a debuggable child held at its native entry stop')
    parser.add_argument('--follow-appmgr-exec', action='store_true',
                        help='attach to the replacement process at its AppMgr load-exec stop')
    args = parser.parse_args()
    pids = (args.pid, *args.also_pid)
    if any(not 0x10006 <= pid <= 0xffffffff for pid in pids) or len(set(pids)) != len(pids):
        parser.error('--pid and --also-pid must identify distinct debuggable user processes')
    if args.also_pid and (args.follow_child_load or args.follow_appmgr_exec):
        parser.error('An explicit multi-process session cannot follow a loader handoff')
    if not 0 <= args.port <= 65535:
        parser.error('--port must be in [0, 65535]')
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', args.port))
        listener.listen(1)
        print(f'GDB ready on 127.0.0.1:{listener.getsockname()[1]} for PID {args.pid:#x}', flush=True)
        connection, _ = listener.accept()
        with connection, Pipe(args.socket, DBGP) as pipe:
            attach_flags = ATTACH_STOP_ON_PRX_LOAD if args.stop_on_prx_load else 0
            if args.follow_child_load:
                attach_flags |= ATTACH_STOP_ON_CHILD_PROCESS_LOAD
            if args.follow_appmgr_exec:
                attach_flags |= ATTACH_STOP_ON_APP_MGR_LOAD_EXEC
            if args.also_pid:
                serve_multiple(connection, pipe, pids, attach_flags,
                               system_registers=args.system_registers)
            else:
                serve(connection, DebugPort(pipe, args.pid), attach_flags,
                      system_registers=args.system_registers)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'gdb_bridge: {error}')
