"""Decode live thread-manager and application objects returned by DBGP."""
import struct

from deci4p_wire import WORD, read_string


FIBER = struct.Struct('<II32siIIII')
FIBER_CONTEXT = struct.Struct('<11I8Q')
OBJECT_SECTION = struct.Struct('<III')
ULT_RUNTIME = struct.Struct('<II32sIII')
ULT = struct.Struct('<II32si6I')
FILE_DESCRIPTOR = struct.Struct('<6IQQI28x')
MEMORY_BLOCK = struct.Struct('<II32s8I')
STACK_USAGE = struct.Struct('<4I')
THREAD_INFO = struct.Struct('<II32s42I')
STOP_THREAD_INFO = struct.Struct('<II32s33I')
STOP_THREADS = struct.Struct('<III')
SUSPEND_COUNTS = struct.Struct('<II')
PROCESS_INFO = struct.Struct('<III32s8I4x2I')
UNWIND = struct.Struct('<4I')
PROCESS_ATTRIBUTES = {
    0x1: 'loaded',
    0x2: 'debug_state',
    0x4: 'system',
    0x8: 'suspended',
    0x10000: 'debuggable',
    0x20000: 'attached',
    0x1000000: 'fiber_state',
}
SDK_STOP_REASONS = {
    0: 'NOTHING',
    0x10001: 'SUSPEND_PROCESS', 0x10002: 'SUSPEND_THREAD',
    0x10003: 'APPLICATION_IS_SUSPENDED', 0x10004: 'APPMGR_DETECTED_HUNGUP',
    0x10005: 'SPONTANEOUS_EXIT', 0x10006: 'STACK_OVERFLOW',
    0x10007: 'SYSCALL_ERROR_ILLEGAL_CONTEXT', 0x10008: 'SYSCALL_ERROR_CRITICAL_USAGE',
    0x10009: 'SYSCALL_ERROR_ILLEGAL_NUMBER',
    0x20001: 'HARDWARE_WATCHPOINT', 0x20002: 'SOFTWARE_WATCHPOINT',
    0x20003: 'HARDWARE_BRKPT', 0x20004: 'SOFTWARE_BRKPT',
    0x20005: 'STARTUP_FAILED', 0x20006: 'PRX_STOP_INIT', 0x20007: 'DTRACE_BRKPT',
    0x30002: 'EXCEPTION_UNDEF', 0x30003: 'EXCEPTION_PREFETCH_ABORT', 0x30004: 'EXCEPTION_DATA_ABORT',
    0x40001: 'FPU_VFP', 0x40002: 'FPU_NEON', 0x60080: 'INT_DIV0', 0x70000: 'GPU_EXCEPTION',
    0x80000: 'UNRECOVERABLE_ERROR_LOW', 0x800ff: 'UNRECOVERABLE_ERROR_HIGH',
}
SDK_STOP_ATTRIBUTES = {0: 'STOP_NOTIF_REASON_ATTR_READ', 1: 'STOP_NOTIF_READON_ATTR_WRITE'}
SDK_APPLICATION_OBJECT_TYPES = {0x10: 'APP_OBJECT_TYPE_FIBER', 0x20: 'APP_OBJECT_TYPE_RUNTIME'}
SDK_THREAD_INSIDE_SYSCALL = 0x80000000
SDK_THREAD_STATUS = {
    0x001: 'THREAD_STATUS_RUNNING', 0x002: 'THREAD_STATUS_READY',
    0x004: 'THREAD_STATUS_STANDBY', 0x008: 'THREAD_STATUS_WAITING',
    0x010: 'THREAD_STATUS_DORMANT', 0x020: 'THREAD_STATUS_DELETED',
    0x040: 'THREAD_STATUS_DEAD', 0x080: 'THREAD_STATUS_STAGNANT',
    0x100: 'THREAD_STATUS_VM_SUSPENDED',
    SDK_THREAD_INSIDE_SYSCALL: 'THREAD_STATUS_INSIDE_SYSCALL',
}
SDK_WAIT_TYPES = {
    0x1: 'WAITTYPE_DELAY', 0x2: 'WAITTYPE_WAITTHEND',
    0x4: 'WAITTYPE_SIGNAL', 0x8: 'WAITTYPE_WAITTHSUSPEND',
    0x10: 'WAITTYPE_EVENTFLAG', 0x20: 'WAITTYPE_SEMAPHORE',
    0x40: 'WAITTYPE_MUTEX', 0x80: 'WAITTYPE_RW_LOCK',
    0x100: 'WAITTYPE_COND_SIGNAL', 0x200: 'WAITTYPE_COND_MUTEX',
    0x1000: 'WAITTYPE_FAST_MUTEX', 0x2000: 'WAITTYPE_FAST_MUTEX_SPIN',
    0x10000: 'WAITTYPE_EVENT', 0x20000: 'WAITTYPE_MP_EVENTS', 0x40000: 'WAITTYPE_MSG_PIPE',
    0x100000: 'WAITTYPE_LW_MUTEX', 0x200000: 'WAITTYPE_LW_COND_SIGNAL',
    0x400000: 'WAITTYPE_LW_COND_LW_MUTEX', 0x1000000: 'WAITTYPE_EXCEPTION_VM',
}
SDK_WAIT_DETAILS = {
    0x1: ('Delay', {'delay_time': 0}),
    0x4: ('Signal', {'option': 0}),
    0x10: ('EventFlag', {'bit_pattern': 0, 'wait_mode': 1}),
    0x20: ('Semaphore', {'need_count': 0}),
    0x40: ('Mutex', {'lock_count': 0, 'condition_id': 1}),
    0x80: ('RWLock', {'mode': 0}),
    0x200: ('Condition', {'mutex_id': 0, 'condition_id': 8}),
    0x10000: ('Event', {'wait_pattern': 0}),
    0x20000: ('WaitMultipleEvents', {'address_of_wait_event_list': 0, 'number_of_wait_events': 1, 'wait_mode': 2}),
    0x40000: ('MessagePipe', {'remaining_size': 0, 'original_size': 1, 'wait_mode': 2}),
    0x100000: ('LightWeightMutex', {'lock_count': 0, 'lightweight_condition_id': 1}),
    0x400000: ('LightWeightCondition', {'lightweight_mutex_id': 0, 'lightweight_condition_id': 8}),
    0x1000000: ('ExceptionForVM', {'type_mask': 0}),
}

# Record names and fields following the name, including the number of waiters.
KERNEL_SYNC_OBJECTS = {
    0x10: ('semaphore', 20, 'IIiiiI', 'attributes reserved initial count maximum wait_count'),
    0x20: ('event_flag', 20, 'IIIII', 'attributes reference_count initial_pattern pattern wait_count'),
    0x30: ('mutex', 20, 'IIiiII', 'attributes reserved initial count owner_tid wait_count'),
    0x31: ('lightweight_mutex', 16, 'IIiiII', 'attributes work initial count owner_tid wait_count'),
    0x50: ('message_pipe', 20, '6I', 'attributes reserved capacity free send_wait_count receive_wait_count'),
    0x51: ('simple_event', 20, 'IIQI', 'attributes pattern user_data wait_count'),
    0x60: ('callback', 24, 'IIIIii', 'attributes reserved function common notify_count notify_argument'),
    0x81: ('timer', 20, 'IIiQQQQiiI', 'attributes reserved active base current scheduled interval type repeat wait_count'),
    0x90: ('rwlock', 20, '4I', 'attributes reserved read_wait_count write_wait_count'),
    0xa0: ('condition', 20, '4I', 'attributes reserved mutex wait_count'),
    0xa1: ('lightweight_condition', 16, '4I', 'attributes reserved mutex wait_count'),
}

ULT_SYNC_OBJECTS = {
    0x12: ('ult_semaphore', 16, '4I', 'attributes waiting_pool count wait_count'),
    0x32: ('ult_mutex', 16, '6I', 'attributes waiting_pool locked owner_thread_type owner_thread_ref wait_count'),
    0x42: ('ult_queue_data_pool', 16, '5Ii', 'attributes data_capacity data_used data_size queue_capacity queue_used'),
    0x43: ('ult_waiting_queue_pool', 16, 'IiIi', 'thread_capacity thread_free object_capacity object_used'),
    0x52: ('ult_queue', 16, '7I',
           'attributes waiting_pool data_pool data_size send_wait_count receive_wait_count data_count'),
    0x92: ('ult_rwlock', 16, '6I', 'attributes waiting_pool state readers read_wait_count write_wait_count'),
    0xa2: ('ult_condition', 16, '3I', 'attributes mutex wait_count'),
}
SYNC_OBJECTS = {**KERNEL_SYNC_OBJECTS, **ULT_SYNC_OBJECTS}

# SDK collection names and psp2ctrl display labels, in report order.
OBJECT_SUMMARY_TYPES = {
    0x10: ('Semaphores', 'Semaphores'), 0x20: ('Events', 'Events'), 0x30: ('Mutexes', 'Mutexes'),
    0x50: ('MessagePipes', 'MessagePipes'), 0x81: ('Timers', 'Timers'), 0x90: ('RWLocks', 'RWLocks'),
    0xa0: ('ConditionalVariables', 'CondVars'), 0x51: ('SimpleEvents', 'SimpleEvents'),
    0x31: ('LightWeightMutexes', 'LightWeightMutexes'),
    0xa1: ('LightWeightConditionalVariables', 'LightWeightCondVars'),
}
SHARED_OWNERSHIP = 0x80000  # SDK eSyncPrimAttributes
DEADLOCK_WAIT_TYPES = {'mutex': 0x40, 'rwlock': 0x80, 'lightweight_mutex': 0x100000}

SYNC_TAILS = {
    0x30: ('i', 'ceiling_priority'),
    0x50: ('IQ', 'event_pattern event_user_data'),
    0x81: ('IQ', 'event_pattern event_user_data'),
    0x90: ('Ii', 'owner_tid lock_count'),
    0x92: ('I', 'writer_thread_ref'),
    0xa1: ('II', 'work mutex_work'),
}


def label(raw):
    return raw.partition(b'\0')[0].decode('utf-8', errors='replace')


def format_sdk_table(rows, *, pad_right, pad_last=True):
    # The SDK uses String.Length, which counts UTF-16 code units.
    lengths = [[len(cell.encode('utf-16-le')) // 2 for cell in row] for row in rows]
    widths = [max(column) for column in zip(*lengths)]
    lines = []
    for row, sizes in zip(rows, lengths):
        cells = []
        for index, (cell, size, width) in enumerate(zip(row, sizes, widths)):
            padding = ' ' * (width - size) if pad_last or index < len(widths) - 1 else ''
            cells.append(cell + padding if pad_right else padding + cell)
        lines.append(' '.join(cells))
    return '\n'.join(lines)


def format_object_summary(collections):
    rows = [('', 'Total', 'Shared', 'Exclusive')]
    total, shared_total = 0, 0
    for collection, title in OBJECT_SUMMARY_TYPES.values():
        if collection not in collections:
            continue
        records = collections[collection]
        lightweight = collection.startswith('LightWeight')
        shared = 0 if lightweight else sum(bool(record['attributes'] & SHARED_OWNERSHIP) for record in records)
        count = len(records)
        total += count
        shared_total += shared
        rows.append((title, str(count), '-' if lightweight else str(shared), str(count - shared)))
    rows.extend((('-------', '', '', ''), ('Totals:', str(total), str(shared_total), str(total - shared_total))))
    return format_sdk_table(rows, pad_right=False)


def deadlock_cycles(pid, threads, objects):
    """Find cycles in the stopped process's native wait targets and owners."""
    by_tid = {row['thread_id']: row for row in threads}
    by_target = {}
    for tid, row in by_tid.items():
        target = row.get('wait_target')
        if target is not None and (target & 0xffffffff) not in (0, 0xffffffff):
            by_target.setdefault((row['wait_type'], target & 0xffffffff), []).append(tid)
    waiting = {}
    ambiguous = set()
    for obj in objects:
        owner, kind = obj.get('owner_tid'), obj['kind']
        wait_type = DEADLOCK_WAIT_TYPES.get(kind)
        if owner not in by_tid or wait_type is None:
            continue
        # Stock follows the thread's wait target. Older callers can still
        # supply the object's waiter list when they lack that field.
        native_waiters = by_target.get((wait_type, obj['id']), ())
        older_waiters = [entry['tid'] for entry in obj.get('waiters', ())
                         if entry.get('pid') == pid and entry.get('tid') in by_tid
                         and 'wait_target' not in by_tid[entry['tid']]
                         and by_tid[entry['tid']]['wait_type'] == wait_type]
        for tid in (*native_waiters, *older_waiters):
            edge = dict(waiter_tid=tid, waiter_name=by_tid[tid]['name'], owner_tid=owner,
                        owner_name=by_tid[owner]['name'], object_kind=kind, object_id=obj['id'],
                        object_name=obj['name'], wait_timeout=by_tid[tid]['wait_timeout'])
            if waiting.setdefault(tid, edge) != edge:
                ambiguous.add(tid)
    for tid in ambiguous:
        del waiting[tid]
    visited, reaches_cycle, cycles = set(), set(), []
    for tid in sorted(waiting):
        positions = {}
        while tid in waiting and tid not in visited:
            if tid in positions:
                members = list(positions)[positions[tid]:]
                start = members.index(min(members))
                cycles.append([waiting[member] for member in members[start:] + members[:start]])
                reaches_cycle.add(tid)
                break
            positions[tid] = len(positions)
            tid = waiting[tid]['owner_tid']
        if tid in reaches_cycle:
            reaches_cycle.update(positions)
        visited.update(positions)
    cycle_members = {edge['waiter_tid'] for cycle in cycles for edge in cycle}
    return dict(cycles=cycles, blocked_by_cycles=[waiting[tid] for tid in sorted(reaches_cycle - cycle_members)],
                ambiguous_threads=sorted(ambiguous))


def register_context(data, offset):
    fpscr, *words = FIBER_CONTEXT.unpack_from(data, offset)
    return dict(fpscr=fpscr, r4_r11=words[:8], sp=words[8], lr=words[9], d8_d15=words[10:])


def iter_records(data, offset, end, count, minimum):
    if count > (end - offset) // minimum:
        raise ValueError('Invalid DBGP object record count')
    for _ in range(count):
        if offset + minimum > end:
            raise ValueError('Truncated DBGP object record')
        size, = struct.unpack_from('<I', data, offset)
        if not minimum <= size <= end - offset:
            raise ValueError('Invalid DBGP object record extent')
        yield offset, offset + size
        offset += size
    if offset != end:
        raise ValueError('Trailing bytes in DBGP object section')


def file_descriptors(data, expected_pid):
    """Decode the 3.65 DBGP 60/03 open-file descriptor list."""
    if len(data) < 8:
        raise ValueError('Truncated DBGP open-file list')
    pid, count = struct.unpack_from('<II', data)
    if pid != expected_pid:
        raise ValueError('DBGP open-file list belongs to a different process')
    # Each path adds a length word and at least one aligned word for its NUL.
    for start, end in iter_records(data, 8, len(data), count, FILE_DESCRIPTOR.size + 16):
        _, handle, attributes, flags, owner, mode, position, length, priority = FILE_DESCRIPTOR.unpack_from(data, start)
        paths = data[start + FILE_DESCRIPTOR.size:end]
        resolved, position_after_resolved = read_string(paths)
        opened, position_after_opened = read_string(paths, position_after_resolved)
        if position_after_opened != len(paths):
            raise ValueError('Trailing bytes in DBGP open-file descriptor')
        yield dict(handle=handle, attributes=attributes, flags=flags, open_process=owner, mode=mode,
                   file_pointer=position, file_length=length, priority=priority,
                   open_path=opened, resolved_path=resolved)


def process_records(data, expected_pid, record):
    if len(data) < 8:
        raise ValueError('Truncated DBGP process object list')
    pid, count = struct.unpack_from('<II', data)
    if pid != expected_pid or len(data) != 8 + count * record.size:
        raise ValueError('Invalid DBGP process object list')
    for row in record.iter_unpack(data[8:]):
        if row[0] != record.size:
            raise ValueError('Invalid DBGP process object record size')
        yield row


def memory_block(row):
    _, uid, name, kind, base, size, attributes, reserved, mapped, low, high = row
    return dict(uid=uid, name=label(name), type=kind, attributes=attributes, base=base, size=size,
                # IMemoryBlock.UserId is a zero-valued SDK getter, independent of the native PUID.
                user_id=0, mapped_size=mapped, head_free=low, tail_free=high,
                fields=(attributes, reserved, mapped, low, high))


def memory_blocks(data, expected_pid):
    return [memory_block(row) for row in process_records(data, expected_pid, MEMORY_BLOCK)]


def stack_usage(data, *, fibers=False):
    if len(data) < 4:
        raise ValueError('Truncated DBGP stack-usage list')
    count, = struct.unpack_from('<I', data)
    end = 4 + count * STACK_USAGE.size
    # The firmware can append one reserved word to its fiber list.
    tail = data[end:]
    if end > len(data) or (tail and (not fibers or tail != bytes(4))):
        raise ValueError('Invalid DBGP stack-usage list length')
    key = 'fiber_id' if fibers else 'thread_id'
    for size, identifier, peak, current in STACK_USAGE.iter_unpack(data[4:end]):
        if size != STACK_USAGE.size:
            raise ValueError('Invalid DBGP stack-usage record')
        yield {key: identifier, 'peak_stack_use': None if peak == 0xffffffff else peak,
               'current_stack_use': None if current == 0xffffffff else current}


def stop_reason_properties(code, data, attributes, *, process=False):
    # The SDK normalizes this GPU fault in the process view only.
    sdk_code = 0x70000 if process and code == 0x50001 else code
    label = SDK_STOP_REASONS.get(sdk_code)
    if label is None and 0x80000 <= sdk_code <= 0x800ff:
        label = 'UNRECOVERABLE_ERROR'
    fields = dict(sdk_code=sdk_code, attributes=attributes,
                  sdk_name='STOP_REASON_' + label if label is not None else None,
                  sdk_attribute_name=SDK_STOP_ATTRIBUTES.get(attributes))
    if 0x20001 <= code <= 0x20004:
        fields['break_or_watch_id'] = data
    elif code in (0x20005, 0x20006):
        fields['prx_module_id'] = data
    return fields


def extended_wait_detail(wait_type, words):
    details = SDK_WAIT_DETAILS.get(wait_type)
    if details is None or len(words) != 9:
        return None
    interface, fields = details
    output = {name: words[index] for name, index in fields.items()}
    if wait_type in (1, 4):  # SDK DelayTime and Signal.Option use two words.
        output[next(iter(fields))] |= words[1] << 32
    if 'lock_count' in output:
        output['lock_count'] = (output['lock_count'] ^ 0x80000000) - 0x80000000
    return dict(interface='IWaitDetail' + interface, **output)


def thread_record(row):
    _, tid, name, *words = row
    fields = ('initial_attributes', 'attributes', 'status', 'entry', 'stack_base', 'stack_size',
              'stack_used_size', 'argument_size', 'argument_address', 'initial_priority', 'priority',
              'initial_affinity', 'affinity', 'last_cpu', 'wait_type', 'wait_target')
    info = dict(thread_id=tid, name=label(name), **dict(zip(fields, words[:16])))
    for key in ('initial_priority', 'priority', 'last_cpu', 'wait_target'):
        info[key] = (info[key] ^ 0x80000000) - 0x80000000
    # The scheduler state before debug suspend can carry the syscall bit.
    status = info['status']
    info.update(sdk_thread_state=SDK_THREAD_STATUS.get(status & ~SDK_THREAD_INSIDE_SYSCALL),
                inside_syscall=bool(status & SDK_THREAD_INSIDE_SYSCALL),
                sdk_wait_state=SDK_WAIT_TYPES.get(info['wait_type']))
    # The SDK's StackAddressTop getter returns the low bound from the wire record.
    info.update(stack_top=info['stack_base'] + info['stack_size'], sdk_stack_address_top=info['stack_base'],
                run_clocks=words[16] | words[17] << 32,
                stop_reason=dict(code=words[19], details=words[20:23],
                                 **stop_reason_properties(words[19], words[20], words[22])),
                exit_status=(words[23] ^ 0x80000000) - 0x80000000,
                interrupt_preemptions=words[24], thread_preemptions=words[25],
                releases=words[26], cpu_changes=words[27], context_valid=bool(words[28]),
                vector_floating_point_mode=words[28], pc=words[29],
                wait_timeout=words[30], wait_detail=words[31] | words[32] << 32,
                wait_details=words[33:], extended_wait=extended_wait_detail(words[14], words[33:]))
    return info


def thread_info(data, expected_pid):
    return map(thread_record, process_records(data, expected_pid, THREAD_INFO))


def process_record(data, offset=0):
    path_start = offset + PROCESS_INFO.size
    if path_start > len(data):
        raise ValueError('Truncated DBGP process record')
    (size, pid, attributes, name, parameter, affinity, entry, fingerprint,
     parent, stop_size, reason, stop_data, stop_attributes, path_size) = PROCESS_INFO.unpack_from(data, offset)
    end = offset + size
    path_end = path_start + path_size
    unwind_start = path_start + ((path_size + 3) & ~3)
    if (stop_size != 20 or not path_size or end > len(data)
            or end - unwind_start not in (0, UNWIND.size)):
        raise ValueError('Invalid DBGP process record extent')
    path = data[path_start:path_end]
    if path[-1:] != b'\0' or b'\0' in path[:-1]:
        raise ValueError('Invalid DBGP process path terminator')
    # The SDK's DEBUG_STATE attribute is set while the process is running.
    state = None
    if attributes & 0x8:
        state = 'suspended'
    elif attributes & 0x2:
        state = 'running'
    elif attributes & 0x1:
        state = 'debug_suspended'
    process = dict(pid=pid, name=label(name), path=path[:-1].decode('utf-8', 'replace'),
                   parent_pid=parent, attributes=attributes, state=state, entry=entry, cpu_affinity=affinity,
                   attribute_names=[name for flag, name in PROCESS_ATTRIBUTES.items() if attributes & flag],
                   parameter=parameter, fingerprint=fingerprint, is_process_info_complete=True,
                   stop_reason=dict(reason=reason, data=stop_data,
                                    **stop_reason_properties(reason, stop_data, stop_attributes, process=True)))
    if end != unwind_start:
        exidx_start, exidx_end, extab_start, extab_end = UNWIND.unpack_from(data, unwind_start)
        process['unwind'] = dict(exidx_start=exidx_start, exidx_end=exidx_end,
                                 extab_start=extab_start, extab_end=extab_end)
    return process, end


def stop_notification(data):
    process, offset = process_record(data)
    if len(data) - offset < STOP_THREADS.size:
        raise ValueError('Truncated DBGP stop-thread header')
    stop_status, tid, count = STOP_THREADS.unpack_from(data, offset)
    offset += STOP_THREADS.size
    if count > (len(data) - offset) // STOP_THREAD_INFO.size:
        raise ValueError('Invalid DBGP stop-thread count')
    threads = []
    for _ in range(count):
        if len(data) - offset < STOP_THREAD_INFO.size:
            raise ValueError('Truncated DBGP stop-thread record')
        size, = WORD.unpack_from(data, offset)
        layout = {STOP_THREAD_INFO.size: STOP_THREAD_INFO, THREAD_INFO.size: THREAD_INFO}.get(size)
        if layout is None or offset + size > len(data):
            raise ValueError('Invalid DBGP stop-thread extent')
        threads.append(thread_record(layout.unpack_from(data, offset)))
        offset += size
    if len(data) - offset not in (0, 8):
        raise ValueError('Invalid DBGP stop timestamp extent')
    ticks = struct.unpack_from('<Q', data, offset)[0] if offset < len(data) else None
    return dict(kind='dbgp_stop', pid=process['pid'], tid=tid, ticks_us=ticks,
                status=stop_status, process=process, threads=threads)


def suspend_snapshot(data, expected_pid):
    if len(data) < SUSPEND_COUNTS.size:
        raise ValueError('Truncated DBGP suspend counts')
    count, unsuspended_count = SUSPEND_COUNTS.unpack_from(data)
    process, offset = process_record(data, SUSPEND_COUNTS.size)
    if process['pid'] != expected_pid:
        raise ValueError('Mismatched DBGP suspend PID')
    end = offset + count * STOP_THREAD_INFO.size
    if end + unsuspended_count * WORD.size != len(data):
        raise ValueError('Invalid DBGP suspend record extent')
    threads = []
    for row in STOP_THREAD_INFO.iter_unpack(data[offset:end]):
        if row[0] != STOP_THREAD_INFO.size:
            raise ValueError('Invalid DBGP suspend thread record size')
        threads.append(thread_record(row))
    # Stock copies these wire slots verbatim, including zero placeholders
    # left by firmware 3.65 when it writes the actual IDs to a scratch buffer.
    slots = [tid for tid, in WORD.iter_unpack(data[end:])]
    unsuspended = [tid for tid in slots if tid not in (0, 0xffffffff)]
    return dict(process=process, threads=threads, unsuspended_thread_count=unsuspended_count,
                unsuspended_thread_ids=unsuspended, unsuspended_thread_id_slots=slots)


def application_objects(data):
    if len(data) < 8:
        raise ValueError('Truncated DBGP application object response')
    count, _ = struct.unpack_from('<II', data)
    fibers, runtimes, sections = [], [], []
    offset = 8
    for _ in range(count):
        if offset + OBJECT_SECTION.size > len(data):
            raise ValueError('Truncated DBGP application object section')
        size, kind, items = OBJECT_SECTION.unpack_from(data, offset)
        end = offset + size
        if size < OBJECT_SECTION.size or end > len(data):
            raise ValueError('Invalid DBGP application object section')
        sections.append(dict(type=kind, sdk_type=SDK_APPLICATION_OBJECT_TYPES.get(kind), count=items))
        start = offset + OBJECT_SECTION.size
        if kind == 0x10:
            for pos, stop in iter_records(data, start + 4, end, items, FIBER.size + FIBER_CONTEXT.size):
                _, address, name, state, context, extent, entry, tid = FIBER.unpack_from(data, pos)
                registers = register_context(data, pos + FIBER.size)
                fiber = dict(address=address, name=label(name), state=state, context=context,
                             context_bytes=extent, entry=entry, thread_id=tid, registers=registers)
                thread = pos + FIBER.size + FIBER_CONTEXT.size
                if stop != thread:
                    if stop - thread != 4 + FIBER_CONTEXT.size or struct.unpack_from('<I', data, thread)[0] != stop - thread:
                        raise ValueError('Invalid DBGP running fiber context')
                    # Stock IFiber2 exposes WorkerInfo only when State is RUNNING.
                    if state == 1:
                        fiber['thread_registers'] = register_context(data, thread + 4)
                fibers.append(fiber)
        elif kind == 0x20:
            for pos, stop in iter_records(data, start, end, items, ULT_RUNTIME.size):
                _, address, name, worker_threads, capacity, used = ULT_RUNTIME.unpack_from(data, pos)
                if used > capacity or stop - pos != ULT_RUNTIME.size + used * ULT.size:
                    raise ValueError('Invalid DBGP ULT runtime extent')
                threads = []
                for record in ULT.iter_unpack(data[pos + ULT_RUNTIME.size:stop]):
                    size, addr, title, state, entry, entry_arg, tid, exit_code, app_object, fiber = record
                    if size != ULT.size:
                        raise ValueError('Invalid DBGP ULThread record extent')
                    thread = dict(address=addr, name=label(title), state=state, thread_id=tid,
                                  app_object_index=app_object, fiber_index=fiber)
                    if state != -1:  # The firmware leaves these words unset for a corrupt object.
                        thread.update(entry=entry, entry_arg=entry_arg, exit_code=exit_code)
                    threads.append(thread)
                runtimes.append(dict(address=address, name=label(name), worker_threads=worker_threads,
                                     capacity=capacity, threads=threads))
        offset = end
    if any(data[offset:]):
        raise ValueError('Trailing bytes in DBGP application objects')
    # The ULT records refer to positions in the same reply's fiber collection.
    for runtime in runtimes:
        for thread in runtime['threads']:
            index = thread['fiber_index']
            thread['fiber_address'] = fibers[index]['address'] if index < len(fibers) else None
    return dict(sections=sections, fibers=fibers, ult_runtimes=runtimes)


def synchronization_objects(data, pid):
    if len(data) < 4 or struct.unpack_from('<I', data)[0] != pid:
        raise ValueError('Invalid DBGP synchronization object response')
    offset = 4
    while offset != len(data):
        if offset + 16 > len(data):
            raise ValueError('Truncated DBGP synchronization object')
        kind, length, object_type, identifier = struct.unpack_from('<4I', data, offset)
        end = offset + 8 + length
        if length < 8 or end > len(data) or kind != object_type or kind not in SYNC_OBJECTS:
            raise ValueError('Invalid DBGP synchronization object')
        name, name_at, layout, fields = SYNC_OBJECTS[kind]
        attributes = struct.Struct('<' + layout)
        fixed_end = offset + name_at + 32 + attributes.size
        if end < fixed_end:
            raise ValueError('Truncated DBGP synchronization object fields')
        values = dict(zip(fields.split(), attributes.unpack_from(data, offset + name_at + 32)))
        values.pop('reserved', None)
        item = dict(kind=name, id=identifier, name=label(data[offset + name_at:offset + name_at + 32]),
                    **values)
        ult = kind in ULT_SYNC_OBJECTS
        if ult:
            item.update(pid=pid, address=identifier)
            # Keep the earlier JSON keys as aliases for clients of this parser.
            if kind == 0x32:
                item['recursive_lock_count'] = item['owner_thread_type']
            elif kind == 0x42:
                item['available_data_count'] = item['data_used']
        elif name_at >= 20:
            item['pid'], = struct.unpack_from('<I', data, offset + 16)
        if kind == 0x60:
            item['owner_tid'], = struct.unpack_from('<I', data, offset + 20)
        waiter = struct.Struct('<I' if ult or kind == 0x31 else '<II')
        count = sum(value for key, value in values.items() if key.endswith('wait_count'))
        wait_end = fixed_end + count * waiter.size
        if wait_end > end:
            raise ValueError('Truncated DBGP synchronization object waiters')
        waiters = waiter.iter_unpack(data[fixed_end:wait_end])
        if ult:
            item['waiters'] = [dict(thread_ref=thread) for thread, in waiters]
        elif kind == 0x31:
            item['waiters'] = [dict(pid=pid, tid=thread) for thread, in waiters]
        else:
            item['waiters'] = [dict(pid=process, tid=thread) for process, thread in waiters]
        tail = data[wait_end:end]
        if kind == 0x52:
            size, count = item['data_size'], item['data_count']
            stride = (size + 3) & ~3
            if (count and not size) or count * stride > len(tail):
                raise ValueError('Truncated DBGP ULT queue data')
            item['queue_data'] = [tail[index * stride:index * stride + size].hex() for index in range(count)]
            tail = tail[count * stride:]
        elif kind in SYNC_TAILS:
            layout, fields = SYNC_TAILS[kind]
            fields_layout = struct.Struct('<' + layout)
            if len(tail) >= fields_layout.size:
                item.update(zip(fields.split(), fields_layout.unpack_from(tail)))
                tail = tail[fields_layout.size:]
        if tail:
            item['unparsed_tail_hex'] = tail.hex()
        yield item
        offset = end
