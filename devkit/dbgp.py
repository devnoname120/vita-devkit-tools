"""One process session over Sony's DECI4p debugger protocol."""
from collections import deque
import struct
import time

from core_libraries import decode_libraries
from dbgp_objects import (SYNC_OBJECTS, application_objects, deadlock_cycles, file_descriptors, memory_blocks,
                          stack_usage, stop_notification, suspend_snapshot, synchronization_objects, thread_info)
from deci4p_wire import encode_string, read_string
from error_names import describe

DBGP = 0x20000
KERNEL_PID = 0x10005
ATTACH_STOP_ON_PRX_LOAD = 1
ATTACH_STOP_ON_CHILD_PROCESS_LOAD = 2
ATTACH_STOP_ON_APP_MGR_LOAD_EXEC = 4
SYSTEM, PROCESS, THREAD, MODULE = 0x10, 0x20, 0x30, 0x40
FILE = 0x60
COREDUMP = 0x80
COREDUMP_START, COREDUMP_CANCEL = 0, 2
COREDUMP_DONE, COREDUMP_PROGRESS = 0x20, 0x22
COREDUMP_CANCELLED = 0x200e2
COREDUMP_LEVELS = {'full': 0, 'mini': 1}
COREDUMP_DESTINATIONS = {'system': 0, 'host': 1, 'media': 2}
REQUEST = struct.Struct('<BBBBI')
REPLY = struct.Struct('<BBBBHHI')
THREAD_NAME = struct.Struct('<I32s')
MODULE_INFO = struct.Struct('<4IBxH4I28s4I')
MODULE_SEGMENT = struct.Struct('<5I')
MODULE_UNWIND = struct.Struct('<4I')
BREAKPOINT_INFO = struct.Struct('<8I')
WATCHPOINT_INFO = struct.Struct('<4I')
POINT_COLLECTIONS = (
    ('hardware_watchpoints', 0x30, True),
    ('software_watchpoints', 0x38, None),
    ('hardware_breakpoints', 0x40, None),
    ('software_breakpoints', 0x48, False),
)
POINT_LIST_ALL = struct.pack('<I', 0xffffffff)
DBGP_COMMAND_NOT_SUPPORTED = 8
SDK_COMMAND_NOT_SUPPORTED = '0x80040223'
PROCESS_SUSPENDED = 0x20056
PROCESS_NOT_FOUND = 0x20011
RESUME_FAILED_THREADS = 0x20057
THREAD_NOT_FOUND = 0x20012
THREAD_NOT_EXPLICITLY_SUSPENDED = 0x20060
THREAD_ALREADY_EXPLICITLY_SUSPENDED = 0x20061
THREAD_IN_SYSCALL = 0x80000000
ARM_CORE_REGISTERS = (*range(0x10000, 0x10010), 0x20000)
ARM_QUAD_REGISTERS = tuple(range(0x60000, 0x60010))
ARM_FPSCR = 0x20001
SDK_REGISTER_NAMES = {
    **{reg: f'REG_USR{index}' for index, reg in enumerate(ARM_CORE_REGISTERS[:-1])},
    0x20000: 'REG_USR_CPSR',
    ARM_FPSCR: 'REG_FPSCR',
    0x20002: 'REG_FPEXC',
    0x30000: 'REG_TPIDRURO',
    0x30001: 'REG_TPIDRURW',
    0x30002: 'REG_CPACR',
    0x30003: 'REG_DACR',
    0x40000: 'REG_DBGDSCR',
    0x40001: 'REG_IFSR',
    0x40002: 'REG_IFAR',
    0x40003: 'REG_DFSR',
    0x40004: 'REG_DFAR',
    **{reg: f'REG_NEON{index}' for index, reg in enumerate(ARM_QUAD_REGISTERS)},
}
APPLICATION_CONTROL = {'app-suspend': 0x24, 'app-resume': 0x26}
PROCESS_STARTED = 0xc6
PROCESS_EXIT_TO_SPAWN, PROCESS_EXIT_SPAWN = 0xd4, 0xd5
PROCESS_NOTICES = (0xc0, PROCESS_STARTED, 0xc8, 0xca, 0xd0, 0xd1,
                   PROCESS_EXIT_TO_SPAWN, PROCESS_EXIT_SPAWN)
STOP_SIGNALS = {0x30002: 4, 0x30003: 11, 0x30004: 11, 0x60080: 8}
LIFECYCLE_NOTICES = {
    0xc2: ('dbgp_thread_created', '<IIQ', ('pid', 'tid', 'ticks_us')),
    0xc4: ('dbgp_thread_exited', '<IIiQ', ('pid', 'tid', 'exit_code', 'ticks_us')),
    PROCESS_STARTED: ('dbgp_process_started', '<IIQ', ('parent_pid', 'pid', 'ticks_us')),
    0xc8: ('dbgp_process_exited', '<IiQ', ('pid', 'exit_code', 'ticks_us')),
    0xca: ('dbgp_process_killed', '<IQ', ('pid', 'ticks_us')),
    0xce: ('dbgp_module_unloaded', '<IIQ', ('pid', 'module', 'ticks_us')),
    0xd0: ('dbgp_application_suspended', '<IQ', ('pid', 'ticks_us')),
    0xd1: ('dbgp_application_resumed', '<IQ', ('pid', 'ticks_us')),
    PROCESS_EXIT_TO_SPAWN: ('dbgp_process_load_exec', '<IQI', ('parent_pid', 'ticks_us', 'pid')),
    PROCESS_EXIT_SPAWN: ('dbgp_process_load_exec_result', '<IQII', ('parent_pid', 'ticks_us', 'pid', 'result')),
}


def lifecycle_notice(opcode, payload):
    if opcode == 0xc0:
        return stop_notification(payload)
    if opcode == 0xcc:
        layout = struct.Struct('<IIQH26sII')
        path_at = layout.size + 4 * MODULE_SEGMENT.size
        if len(payload) < path_at + 4:
            raise ValueError('Truncated DBGP module-load notice')
        pid, module, ticks, version, name, fingerprint, count = layout.unpack_from(payload)
        if count > 4:
            raise ValueError('Invalid DBGP module-load segment count')
        segments = []
        for length, attributes, address, size, alignment in MODULE_SEGMENT.iter_unpack(
                payload[layout.size:layout.size + count * MODULE_SEGMENT.size]):
            if length != MODULE_SEGMENT.size:
                raise ValueError('Invalid DBGP module-load segment extent')
            segments.append(dict(attributes=attributes, start=address, size=size, align=alignment))
        path, offset = read_string(payload, path_at)
        if offset + 4 > len(payload):
            raise ValueError('Truncated DBGP module metadata length')
        size, = struct.unpack_from('<I', payload, offset)
        offset += 4
        if offset + ((size + 3) & ~3) != len(payload):
            raise ValueError('Invalid DBGP module metadata extent')
        return dict(kind='dbgp_module_loaded', action=0, pid=pid, module=module, ticks_us=ticks,
                    version=version, name=name.split(b'\0', 1)[0].decode('utf-8', 'replace'),
                    fingerprint=fingerprint, segments=segments, path=path,
                    metadata_hex=payload[offset:offset + size].hex())
    if opcode not in LIFECYCLE_NOTICES:
        return None
    kind, layout, fields = LIFECYCLE_NOTICES[opcode]
    legacy_exit = opcode == 0xc8 and len(payload) == 8
    if legacy_exit:
        # Stock accepts the older PID/status-only process-exit body.
        payload = bytes(payload) + bytes(8)
    if len(payload) != struct.calcsize(layout):
        raise ValueError(f'Invalid DBGP {kind} notice length')
    notice = dict(kind=kind, **dict(zip(fields, struct.unpack(layout, payload))))
    if opcode in (0xc4, 0xc8):
        # The SDK callbacks expose nExitCode as UInt32.
        notice['sdk_exit_code'] = notice['exit_code'] & 0xffffffff
    if legacy_exit:
        notice['timestamp_recorded'] = False
    if opcode in (PROCESS_STARTED, 0xc8, 0xca, 0xce):
        # The stock debug callback supplies nAction for these notices.
        notice['action'] = 0
    return notice


def core_dump_arguments(level=None, directory=None, *, destination=None):
    """Encode the native destination, optional directory, and capture level."""
    if level is not None and level not in COREDUMP_LEVELS:
        raise ValueError('Core dump level must be full or mini')
    if directory is None:
        destination = 'host' if destination is None else destination
        if destination not in COREDUMP_DESTINATIONS:
            raise ValueError('Core dump destination must be system, host or media')
        body = struct.pack('<II', COREDUMP_DESTINATIONS[destination], 0)
    else:
        if destination is not None:
            raise ValueError('Choose either a core dump destination or an output directory')
        if not directory:
            raise ValueError('Specify a native core dump output directory')
        # The native path destination adds the host0: device prefix itself.
        if directory.lower().startswith('host0:'):
            directory = directory[6:] or '/'
        if ':' in directory:
            raise ValueError('Core dump output directory must be under host0:')
        body = struct.pack('<I', 10) + encode_string(directory)
    if level is not None:
        body += struct.pack('<I', COREDUMP_LEVELS[level])
    return body


def core_dump_notice(payload):
    if len(payload) < 20:
        raise ValueError('Truncated DBGP core dump completion')
    pid, _, _, result, length = struct.unpack_from('<5I', payload)
    if length > len(payload) - 20:
        raise ValueError('Invalid DBGP core dump path length')
    path = payload[20:20 + length].split(b'\0', 1)[0].decode('utf-8', 'replace')
    return pid, result, path


# A failed DBGP request. Result names come from error_names (e.g. 0x20011: the PID is the kernel's, 0x10005,
# or names no live process).
class DbgpError(ValueError):
    def __init__(self, pid, group, opcode, result, payload=b''):
        self.result = result
        self.payload = payload
        super().__init__(f'DBGP {group:#04x}/{opcode:#04x} failed for PID {pid:#x}: '
                         + describe(result, dbgp=True))


class DebugPort:
    def __init__(self, pipe, pid):
        self.pipe = pipe
        self.pid = pid
        self.events = deque()
        self._suspend_response = None
        self._resume_response = None

    def packet(self, deadline):
        reply = self.pipe.receive(deadline)
        if len(reply) < REPLY.size:
            raise ValueError('Truncated DBGP reply')
        version, group, opcode, _, _, _, result = REPLY.unpack_from(reply)
        if version != 1:
            raise ValueError(f'Unexpected DBGP version {version}')
        return group, opcode, result, reply[REPLY.size:]

    def request(self, group, opcode, body=b''):
        self.pipe.send(REQUEST.pack(1, group, opcode, 0, self.pid) + body)
        deadline = time.monotonic() + self.pipe.timeout
        while True:
            reply_group, reply_opcode, result, payload = self.packet(deadline)
            if (reply_group, reply_opcode) == (group, opcode + 1):
                if result:
                    raise DbgpError(self.pid, group, opcode, result, payload)
                return payload
            if reply_group == SYSTEM and reply_opcode in PROCESS_NOTICES:
                self.events.append((reply_opcode, payload))
            elif reply_opcode & 1:
                raise ValueError(f'Unexpected DBGP reply {reply_group:#04x}/{reply_opcode:#04x}')

    def read_event(self, deadline):
        if self.events:
            return self.events.popleft()
        group, opcode, _, payload = self.packet(deadline)
        if group == SYSTEM and opcode in PROCESS_NOTICES:
            return opcode, payload
        return None

    def attach(self, flags=0):
        if not 0 <= flags <= 7:
            raise ValueError('Expected a native attach flag mask from 0 to 7')
        self.request(PROCESS, 0x10, struct.pack('<I', flags))

    def suspend(self):
        """Return false if the target was already suspended."""
        self._suspend_response = None
        try:
            payload = self.request(PROCESS, 0x20)
        except DbgpError as error:
            self._suspend_response = error.result, error.payload
            if error.result != PROCESS_SUSPENDED:
                raise
            return False
        self._suspend_response = 0, payload
        return True

    @property
    def suspend_result(self):
        """Return the last native suspend result, or None before a reply."""
        return self._suspend_response[0] if self._suspend_response is not None else None

    def last_suspend(self):
        """Decode the last process-suspend reply, if it stopped the process."""
        if self.suspend_result != 0:
            return None
        return suspend_snapshot(self._suspend_response[1], self.pid)

    def resume(self, threads=()):
        """Resume the process, identifying any stopped threads to move off their breakpoints."""
        threads = tuple(threads)
        self._resume_response = None
        try:
            payload = self.request(PROCESS, 0x22, struct.pack(f'<{len(threads) + 1}I', len(threads), *threads))
        except DbgpError as error:
            if error.result == RESUME_FAILED_THREADS:
                self._resume_response = threads, error.result, error.payload
            raise
        self._resume_response = threads, 0, payload

    def last_resume(self):
        if self._resume_response is None:
            return None
        threads, result, payload = self._resume_response
        if len(payload) < 8:
            raise ValueError('Truncated DBGP resume reply')
        pid, count = struct.unpack_from('<II', payload)
        if pid != self.pid or len(payload) != 8 + count * 4:
            raise ValueError('Invalid DBGP resume reply extent or process')
        return dict(result=result, breakpoint_thread_ids=threads,
                    failed_thread_ids=struct.unpack_from(f'<{count}I', payload, 8))

    def detach(self, resume):
        self.request(PROCESS, 0x12, struct.pack('<I', resume))

    def capabilities(self):
        data = self.request(SYSTEM, 0)
        if len(data) < 28:
            raise ValueError('Truncated DBGP system configuration')
        size, count, software, hardware, software_watches, watches, version = struct.unpack_from('<7I', data)
        if size != len(data) or size != count * 4:
            raise ValueError('Invalid DBGP system configuration extent')
        return dict(software_breakpoints=software, hardware_breakpoints=hardware,
                    software_watchpoints=software_watches,
                    hardware_watchpoints=watches, firmware_sdk_version=f'{version:#010x}')

    def suspend_thread(self, tid):
        if not 0 < tid <= 0xffffffff:
            raise ValueError('Expected a native DBGP thread ID')
        data = self.request(THREAD, 0x10, struct.pack('<I', tid))
        if len(data) != 12:
            raise ValueError('Invalid DBGP thread suspend reply size')
        pid, thread, previous_status = struct.unpack('<III', data)
        if (pid, thread) != (self.pid, tid):
            raise ValueError('DBGP suspend reply names a different process or thread')
        return previous_status

    def resume_thread(self, tid):
        if not 0 < tid <= 0xffffffff:
            raise ValueError('Expected a native DBGP thread ID')
        data = self.request(THREAD, 0x12, struct.pack('<I', tid))
        if data != struct.pack('<II', self.pid, tid):
            raise ValueError('Invalid DBGP thread resume reply')

    def dump_minidump(self, deadline):
        header = REQUEST.pack(1, COREDUMP, COREDUMP_START, 0, self.pid)
        self.pipe.send(header + bytes(4) + core_dump_arguments('mini'))
        task_id = None
        while True:
            group, opcode, result, payload = self.packet(deadline)
            if group == COREDUMP and opcode == COREDUMP_START + 1:
                if result:
                    raise DbgpError(self.pid, COREDUMP, COREDUMP_START, result)
                if len(payload) != 8:
                    raise ValueError('Invalid DBGP core dump start reply')
                pid, task_id = struct.unpack('<II', payload)
                if pid != self.pid:
                    raise ValueError('DBGP core dump started for a different process')
            if group == COREDUMP and opcode == COREDUMP_DONE:
                pid, result, path = core_dump_notice(payload)
                completed_task, = struct.unpack_from('<I', payload, 4)
                if pid == self.pid and task_id in (None, completed_task):
                    if result:
                        raise DbgpError(pid, COREDUMP, COREDUMP_DONE, result)
                    return path
            if group == SYSTEM and opcode in PROCESS_NOTICES:
                self.events.append((opcode, payload))

    def modules(self):
        for module in self.module_records():
            yield module['name'], [(segment['attributes'], segment['start'], segment['size'])
                                   for segment in module['segments']]

    def module_records(self):
        data = self.request(MODULE, 0)
        if len(data) < 8:
            raise ValueError('Truncated DBGP module list')
        pid, count = struct.unpack_from('<II', data)
        if pid != self.pid or count > (len(data) - 8) // MODULE_INFO.size:
            raise ValueError('Invalid DBGP module list')
        offset = 8
        for _ in range(count):
            start = offset + MODULE_INFO.size
            if start > len(data):
                raise ValueError('Truncated DBGP module record')
            (size, uid, sdk, version, kind, flags, entry, reference_count, stop, exit_address, name, _,
             state, fingerprint, segment_count) = MODULE_INFO.unpack_from(data, offset)
            tail = start + segment_count * MODULE_SEGMENT.size
            end = offset + size
            if not tail <= end <= len(data):
                raise ValueError('Invalid DBGP module record size')
            segments = []
            for entry_size, permissions, address, length, alignment in MODULE_SEGMENT.iter_unpack(data[start:tail]):
                if entry_size != MODULE_SEGMENT.size or address + length > 1 << 32:
                    raise ValueError('Invalid DBGP module segment')
                segments.append(dict(attributes=permissions, start=address, size=length, align=alignment))
            module = dict(uid=uid, name=name.partition(b'\0')[0], sdk_version=sdk,
                          version=version, version_major=(version >> 8) & 0xff, version_minor=version & 0xff,
                          type=kind, flags=flags, status=state, fingerprint=fingerprint, start_entry=entry,
                          reference_count=reference_count, stop_entry=stop, exit_entry=exit_address,
                          segments=segments)
            if end - tail >= MODULE_UNWIND.size:
                module['unwind'] = dict(zip(('exidx_start', 'exidx_end', 'extab_start', 'extab_end'),
                                            MODULE_UNWIND.unpack_from(data, tail)))
            yield module
            offset = end

    def module_metadata(self, module):
        if not 0 < module <= 0xffffffff:
            raise ValueError('Expected a native DBGP module ID')
        data = self.request(MODULE, 2, struct.pack('<I', module))
        if len(data) < 12:
            raise ValueError('Truncated DBGP module metadata')
        pid, uid, length = struct.unpack_from('<3I', data)
        if (pid, uid) != (self.pid, module) or len(data) != 12 + ((length + 3) & ~3):
            raise ValueError('Invalid DBGP module metadata extent or identity')
        return data[12:12 + length]

    def libraries(self):
        return decode_libraries(self.request(MODULE, 0x10), expected_pid=self.pid)

    def threads(self):
        data = self.request(THREAD, 0x14)
        if len(data) < 4:
            raise ValueError('Truncated DBGP thread list')
        count, = struct.unpack_from('<I', data)
        if len(data) != 4 + count * THREAD_NAME.size:
            raise ValueError('Invalid DBGP thread list length')
        return {tid: name.split(b'\0', 1)[0].decode('utf-8', errors='replace')
                for tid, name in THREAD_NAME.iter_unpack(data[4:])}

    def application_objects(self):
        return application_objects(self.request(THREAD, 0x30))

    def open_files(self):
        return list(file_descriptors(self.request(FILE, 2), self.pid))

    def memory_blocks(self):
        return memory_blocks(self.request(PROCESS, 0x40), self.pid)

    def allocate_data_page(self, size):
        """Allocate a read/write tool-memory block in the attached process."""
        if not 0 < size <= 0xffffffff or size % 0x100000:
            raise ValueError('DBGP data allocation size must be a positive multiple of 1 MiB')
        data = self.request(PROCESS, 0x32, struct.pack('<I', size))
        return self._allocated_page_address(data, size, 'data')

    def allocate_executable_page(self, size):
        """Request a native read/execute tool-memory block in the attached process."""
        if not 0 <= size <= 0xffffffff:
            raise ValueError('DBGP executable allocation size must fit in 32 bits')
        data = self.request(PROCESS, 0x30, struct.pack('<I', size))
        return self._allocated_page_address(data, size, 'executable')

    def _allocated_page_address(self, data, size, kind):
        if len(data) != 8:
            raise ValueError(f'Invalid DBGP {kind} allocation response')
        pid, address = struct.unpack('<II', data)
        if pid != self.pid or not 0 < address <= (1 << 32) - size:
            raise ValueError(f'Invalid DBGP {kind} allocation address or process')
        return address

    def stack_usage(self):
        return dict(threads=list(stack_usage(self.request(THREAD, 0x16))),
                    fibers=list(stack_usage(self.request(THREAD, 0x32), fibers=True)))

    def thread_info(self):
        return list(thread_info(self.request(THREAD, 2), self.pid))

    def synchronization_objects(self, kinds=tuple(SYNC_OBJECTS)):
        if not kinds or any(kind not in SYNC_OBJECTS for kind in kinds):
            raise ValueError('Invalid DBGP synchronization object kind')

        def get(selected):
            # 3.65 DBGP reads the first type at offset 32 including DECI4p:
            # PID, count, reserved word, then the requested kinds.
            request = struct.pack(f'<{2 + len(selected)}I', len(selected), 0, *selected)
            return list(synchronization_objects(self.request(THREAD, 0x20, request), self.pid))

        try:
            return dict(objects=get(kinds), unsupported=[])
        except DbgpError as error:
            if error.result != 7 or len(kinds) == 1:
                raise
        objects, unsupported = [], []
        for kind in kinds:
            try:
                objects.extend(get((kind,)))
            except DbgpError as error:
                if error.result != 7:
                    raise
                unsupported.append(SYNC_OBJECTS[kind][0])
        return dict(objects=objects, unsupported=unsupported)

    def deadlocks(self):
        report = self.synchronization_objects((0x30, 0x31, 0x90))
        graph = deadlock_cycles(self.pid, self.thread_info(), report['objects'])
        return dict(pid=self.pid, unsupported=report['unsupported'], **graph)

    def registers(self, tid):
        values = self.read_registers(tid, ARM_CORE_REGISTERS)
        return b''.join(value[:4] for value in values)

    def read_registers(self, tid, ids):
        data = self.request(SYSTEM, 4, struct.pack(f'<{len(ids) + 2}I', tid, len(ids), *ids))
        if len(data) != 12 + len(ids) * 16 or struct.unpack_from('<III', data) != (self.pid, tid, len(ids)):
            raise ValueError('Invalid DBGP ARM register reply')
        return tuple(data[offset:offset + 16] for offset in range(12, len(data), 16))

    def read_registers_into(self, tid, ids, buffer):
        """Fill the caller's buffer with the requested 128-bit native slots in order."""
        out = memoryview(buffer).cast('B')
        size = 16 * len(ids)
        if out.readonly or len(out) < size:
            raise ValueError('Expected a writable 16-byte slot for each requested register')
        out[:size] = b''.join(self.read_registers(tid, ids))
        return size

    def write_registers(self, tid, values):
        if not values:
            return
        for register, data in values.items():
            size = 16 if register in ARM_QUAD_REGISTERS else 4
            if (register not in (*ARM_CORE_REGISTERS, *ARM_QUAD_REGISTERS, ARM_FPSCR)
                    or len(data) != size):
                raise ValueError('Invalid DBGP register write')
        slots = b''.join(data.ljust(16, b'\0') for data in values.values())
        self._write_register_slots(tid, tuple(values), slots)

    def write_register_buffer(self, tid, ids, buffer):
        """Write 128-bit native slots in order, returning the acknowledged register count."""
        slots = memoryview(buffer).cast('B')
        count = len(ids)
        writable = (*ARM_CORE_REGISTERS, *ARM_QUAD_REGISTERS, ARM_FPSCR)
        if len(slots) != 16 * count or any(register not in writable for register in ids):
            raise ValueError('Invalid DBGP register buffer or register ID')
        # The firmware adds register mask bits, so duplicate IDs can carry into another bit.
        if len(set(ids)) != count:
            raise ValueError('DBGP register writes require unique IDs')
        if not count:
            return 0
        if any(register in (*ARM_CORE_REGISTERS, ARM_FPSCR) for register in ids):
            thread = next((row for row in self.thread_info() if row['thread_id'] == tid), None)
            if thread is None:
                raise ValueError('Expected a thread in the attached process')
            # 3.65 marks the syscall return frame changed on a register write,
            # even when the supplied values equal the saved ones.
            if thread['status'] & THREAD_IN_SYSCALL:
                raise ValueError('Stop the thread in user mode before writing a CPU register buffer')
        return self._write_register_slots(tid, ids, slots)

    def _write_register_slots(self, tid, ids, slots):
        count = len(ids)
        body = struct.pack(f'<{count + 2}I', tid, count, *ids) + slots
        reply = self.request(SYSTEM, 6, body)
        if reply != struct.pack('<III', self.pid, tid, count):
            raise ValueError('Invalid DBGP ARM register write reply')
        return count

    def read(self, address, size):
        if not 0 <= address < 1 << 32 or not 0 < size <= min(0x10000, (1 << 32) - address):
            raise ValueError('Invalid DBGP memory extent')
        data = self.request(SYSTEM, 0x10, struct.pack('<II', address, size))
        if len(data) < 8 + size or struct.unpack_from('<II', data) != (self.pid, size):
            raise ValueError('Invalid DBGP memory response')
        return data[8:8 + size]

    def read_into(self, address, buffer):
        """Read directly into a caller-owned contiguous, writable buffer."""
        out = memoryview(buffer).cast('B')
        if out.readonly:
            raise ValueError('Expected a writable memory buffer')
        out[:] = self.read(address, len(out))
        return len(out)

    def write(self, address, payload):
        payload = memoryview(payload).cast('B')
        if not 0 <= address < 1 << 32 or not 0 < len(payload) <= min(0x10000, (1 << 32) - address):
            raise ValueError('Invalid DBGP memory extent')
        data = self.request(SYSTEM, 0x12, struct.pack('<II', address, len(payload)) + payload)
        if len(data) < 8 or struct.unpack_from('<II', data) != (self.pid, len(payload)):
            raise ValueError('Invalid DBGP write response')

    def breakpoint(self, address, thumb, tid=0xffffffff):
        return self.set_breakpoint(address, thumb, tid)['id']

    def set_breakpoint(self, address, thumb, tid=0xffffffff):
        info = struct.pack('<8I', 32, 0, tid, address, thumb, 0, 0, 0)
        data = self.request(SYSTEM, 0x4a, info)
        if len(data) != 16:
            raise ValueError('Invalid DBGP breakpoint reply')
        pid, number, bits, opcode = struct.unpack('<4I', data)
        if pid != self.pid:
            raise ValueError('DBGP breakpoint was created for the wrong process')
        return dict(id=number, original_opcode_bits=bits, original_opcode=opcode)

    def watchpoint(self, address, size, access):
        word, offset = address & ~3, address & 3
        if size <= 0 or size + offset > 4:
            raise ValueError('A DBGP watchpoint must fit one aligned four-byte word')
        byte_mask = ((1 << size) - 1) << offset
        control = {'read': 0x10, 'write': 0x20, 'access': 0x30}[access] | byte_mask
        return self.set_watchpoint(word, control)

    def set_watchpoint(self, address, attributes):
        if not 0 <= address <= 0xfffffffc or address & 3:
            raise ValueError('Expected a word-aligned 32-bit watchpoint address')
        if not 0 <= attributes <= 0x7ff:
            raise ValueError('Expected SDK watchpoint attributes in bits 0–10')
        address_mask = attributes >> 6
        if address_mask in (1, 2):
            raise ValueError('ARM hardware watchpoint address masks 1 and 2 are reserved')
        if address_mask and attributes & 0xf != 0xf:
            raise ValueError('A masked hardware watchpoint requires all four byte lanes')
        data = self.request(SYSTEM, 0x32, struct.pack('<4I', 16, 0, address, attributes))
        if len(data) != 8:
            raise ValueError('Invalid DBGP watchpoint reply')
        pid, number = struct.unpack('<2I', data)
        if pid != self.pid:
            raise ValueError('DBGP watchpoint was created for the wrong process')
        return number

    def clear_point(self, number, watch):
        self.request(SYSTEM, 0x34 if watch else 0x4c, struct.pack('<I', number))

    def clear_points(self, watch=False):
        self.clear_point(0xffffffff, watch)

    def points(self, watch=False):
        opcode = 0x30 if watch else 0x48
        layout = WATCHPOINT_INFO if watch else BREAKPOINT_INFO
        data = self.request(SYSTEM, opcode, POINT_LIST_ALL)
        if len(data) < 8:
            raise ValueError('Truncated DBGP point list')
        pid, count = struct.unpack_from('<2I', data)
        if pid != self.pid or len(data) != 8 + count * layout.size:
            raise ValueError('Invalid DBGP point list extent or process')
        records = []
        for length, number, *fields in layout.iter_unpack(data[8:]):
            if length != layout.size:
                raise ValueError('Invalid DBGP point record size')
            if watch:
                address, control = fields
                records.append(dict(id=number, address=address, control=control,
                                    attributes=control, byte_mask=control & 0xf,
                                    load_access=bool(control & 0x10), store_access=bool(control & 0x20)))
            else:
                tid, address, attributes, value, extent, extension = fields
                records.append(dict(id=number, tid=tid, address=address, attributes=attributes,
                                    data=value, extension_size=extent, extension=extension, hit_count=0))
        return records

    def point_collections(self):
        capabilities = self.capabilities()
        version = capabilities['firmware_sdk_version']
        collections = {}
        for name, opcode, watch in POINT_COLLECTIONS:
            collection = dict(command=f'{SYSTEM:02x}/{opcode:02x}', max_slots=capabilities[name],
                              state='unverified', dbgp_result=None, sdk_hresult=None, count=None, points=None)
            collections[name] = collection
            # Both unhandled list selectors return a defined rejection on the
            # audited 3.65 dispatch. Other firmware's reply layouts are unknown.
            if watch is None and version != '0x03650011':
                continue
            try:
                if watch is None:
                    reply = self.request(SYSTEM, opcode, POINT_LIST_ALL)
                    collection.update(state='unrecognized_reply', dbgp_result=0, reply_hex=reply.hex())
                else:
                    points = self.points(watch=watch)
                    collection.update(state='available', dbgp_result=0, sdk_hresult='0x00000000',
                                      count=len(points), points=points)
            except DbgpError as error:
                collection.update(state='error', dbgp_result=error.result)
                if error.result == DBGP_COMMAND_NOT_SUPPORTED:
                    collection['sdk_hresult'] = SDK_COMMAND_NOT_SUPPORTED
                    if watch is None and not error.payload:
                        collection['state'] = 'unsupported'
                if error.payload:
                    collection['reply_hex'] = error.payload.hex()
        return dict(pid=self.pid, firmware_sdk_version=version, collections=collections)
