"""Render a captured process resource report in the psp2ctrl pobjects format."""
from collections import defaultdict
import struct

from dbgp_objects import SDK_THREAD_STATUS

THREAD_HEX = (
    ('InitialAttributes', 'initial_attributes'), ('Attributes', 'attributes'),
    ('Status', 'status'), ('EntryAddress', 'entry'), ('StackAddressTop', 'sdk_stack_address_top'),
    ('StackSize', 'stack_size'), ('StackUsedSize', 'stack_used_size'),
    ('InitialPriority', 'initial_priority'), ('Priority', 'priority'),
    ('InitialCPUAffinityMask', 'initial_affinity'), ('CPUAffinityMask', 'affinity'),
    ('LastCPUId', 'last_cpu'), ('WaitStateType', 'wait_type'), ('WaitTargetId', 'wait_target'),
    ('ClockRun', 'run_clocks'), ('ExitStatus', 'exit_status'),
)
THREAD_COUNTS = (
    ('PreemptedByInterruptionCount', 'interrupt_preemptions'),
    ('PreemptedByThreadCount', 'thread_preemptions'),
    ('VoluntarilyReleaseCount', 'releases'), ('ChangeCPUCount', 'cpu_changes'),
)
WAIT_FIELDS = {
    'Condition': 'MutexId:mutex_id:x8 ConditionId:condition_id:x8',
    'Delay': 'DelayTime:delay_time',
    'Event': 'WaitPattern:wait_pattern:x8',
    'EventFlag': 'BitPattern:bit_pattern:x8 WaitMode:wait_mode:x8',
    'ExceptionForVM': 'TypeMask:type_mask:x8',
    'LightWeightCondition': 'LightWeightMutexId:lightweight_mutex_id:x8 LightWeightConditionId:lightweight_condition_id:x8',
    'LightWeightMutex': 'LightWeightConditionId:lightweight_condition_id:x8 LockCount:lock_count',
    'MessagePipe': 'OriginalSize:original_size RemainingSize:remaining_size WaitMode:wait_mode:x8',
    'Mutex': 'ConditionId:condition_id:x8 LockCount:lock_count',
    'RWLock': 'Mode:mode:x8',
    'Semaphore': 'NeedCount:need_count',
    'Signal': 'Option:option:x16',
    'WaitMultipleEvents': 'AddressOfWaitEventList:address_of_wait_event_list:x8 NumberOfWaitEvents:number_of_wait_events WaitMode:wait_mode:x8',
}
KERNEL_GROUPS = (
    ('Callbacks', 'callback', 'ThreadId:owner_tid:x CallbackFunction:function:x CommonArgumentAddress:common:x '
     'NotifyArg:notify_argument:x NotifyCount:notify_count', ()),
    ('ConditionalVariables', 'condition', 'AssociatedMutexId:mutex:x', ('ProcessThreads',)),
    ('LightWeightConditionalVariables', 'lightweight_condition',
     'WorkAddress:work:x MutexWorkAddress:mutex_work:x AssociatedMutexId:mutex:x', ('ProcessThreads',)),
    ('EventFlags', 'event_flag', 'InitialValue:initial_pattern Value:pattern', ('ProcessThreads',)),
    ('LightWeightMutexes', 'lightweight_mutex',
     'InitialValue:initial ThreadOwnerId:owner_tid:x WorkAddress:work:x', ('Threads',)),
    ('MessagePipes', 'message_pipe',
     'BufferByteSize:capacity FreeBufferByteSize:free EventPattern:event_pattern:x UserData:event_user_data:x',
     ('ReceiveProcessThreads', 'SendProcessThreads')),
    ('Mutexes', 'mutex', 'InitialValue:initial Value:count ThreadOwnerId:owner_tid:x CeilingPriority:ceiling_priority',
     ('ProcessThreads',)),
    ('ReadWriteLocks', 'rwlock', 'WriteOwnerId:owner_tid:x LockCount:lock_count',
     ('ReadProcessThreads', 'WriteProcessThreads')),
    ('Semaphores', 'semaphore', 'InitialValue:initial Value:count MaxValue:maximum', ('ProcessThreads',)),
    ('Timers', 'timer', 'ActiveState:active:x TimeBase:base:x TimeCurrent:current:x TimeSchedule:scheduled:x '
     'TimeInterval:interval:x Repeat:repeat:x EventType:type:x EventPattern:event_pattern:x UserData:event_user_data:x',
     ('ProcessThreads',)),
    ('SimpleEvents', 'simple_event', 'Pattern:pattern:x UserData:user_data:x', ('ProcessThreads',)),
)
ULT_GROUPS = (
    ('UltConditionalVariables', 'ult_condition', 'Attributes:attributes AssociatedMutexId:mutex:x', ('Threads',)),
    ('UltReadWriteLocks', 'ult_rwlock', 'Attributes:attributes LockStatus:state NumLockingReaders:readers '
     'WaitingQueueResourcePoolId:waiting_pool:x WriteOwnerId:writer_thread_ref:ref', ('ReadThreads', 'WriteThreads')),
    ('UltQueues', 'ult_queue', 'Attributes:attributes NumData:data_count DataSize:data_size '
     'QueueDataResourcePoolId:data_pool:x WaitingQueueResourcePoolId:waiting_pool:x', ('PopThreads', 'PushThreads')),
    ('UltWaitingQueueResourcePools', 'ult_waiting_queue_pool',
     'NumAvailableWaiters:thread_free NumAvailableSyncObjects:object_free '
     'MaxNumWaiters:thread_capacity MaxNumSyncObjects:object_capacity', ()),
    ('UltQueueDataResourcePools', 'ult_queue_data_pool',
     'Attributes:attributes NumAvailableDataResources:data_free NumAvailableQueueObjects:queue_free '
     'DataSize:data_size MaxNumQueueObjects:queue_capacity MaxNumDataResources:data_capacity', ()),
    ('UltMutexes', 'ult_mutex', 'Attributes:attributes LockStatus:lock_status RecursiveLockCount:recursive_lock_count '
     'ThreadOwnerId:thread_owner:ref WaitingQueueResourcePoolId:waiting_pool:x', ('Threads',)),
    ('UltSemaphores', 'ult_semaphore',
     'Attributes:attributes NumCurrentResources:count WaitingQueueResourcePoolId:waiting_pool:x', ('Threads',)),
)
FILES = ('Id:handle:x Attributes:attributes:x Flags:flags:x OpenProcess:open_process:x Mode:mode:x '
         'FileOffset:file_pointer:x FileLength:file_length:x OpenPath:open_path:yaml')
MEMORY_BLOCKS = ('Id:uid:x Name:name:yaml Type:type:x HeaderAddress:base:x BlockSize:size:x '
                 'Attributes:attributes:x AllocatedSize:mapped_size:x LowSize:head_free:x HighSize:tail_free:x')


def escape(value):
    if value and (':' in value or "'" in value or value[0] in '#!%&*][{}@>,|`'):
        return "'" + value.replace("'", "''") + "'"
    return value


def hexword(value, width=0, bits=32):
    if value < 0:
        value &= (1 << bits) - 1
    return f'0x{value:0{width}x}'


def thread_ref(value):
    return hexword(value) + (' # ULT' if value & 0x80000000 else ' # Kernel' if value else '')


def fields(lines, row, definition, indent, *, item=False):
    for column in definition.split():
        name, key, *style = column.split(':')
        if (value := row.get(key)) is None:
            continue
        if style:
            mode = style[0]
            if mode.startswith('x'):
                width = int(mode[1:] or 0)
                value = hexword(value, width, 64 if width == 16 else 32)
            elif mode == 'yaml':
                value = escape(value)
            elif mode == 'ref':
                value = thread_ref(value)
        prefix = ' ' * (indent - 2) + '- ' if item else ' ' * indent
        lines.append(f'{prefix}{name}: {value}')
        item = False


def register_lines(lines, registers):
    values = {name: struct.unpack('<4I', bytes.fromhex(value)) for name, value in registers.items()}

    def word(name):
        return hexword(values.get(name, (0xffffffff,))[0], 8)

    lines.append('    Registers: {')
    for start in range(4):
        lines.append('        ' + ''.join(f'R{index}:{" " * (3 - len(str(index)))}{word(f"REG_USR{index}")}, '
                                         for index in range(start, 16, 4)))
    for names in (('CPSR', 'FPEXC', 'TPIDRURW', 'DBGDSCR'), ('IFSR', 'IFAR', 'DFSR', 'DFAR')):
        lines.append('        ' + ''.join(f'{name}:  {word("REG_USR_CPSR" if name == "CPSR" else "REG_" + name)}, '
                                         for name in names))
    lines.extend(('      }', '    NEON: '))
    for index in range(16):
        words = values.get(f'REG_NEON{index}')
        text = '0x' + ' '.join(f'{value:08x}' for value in reversed(words)) if words else '0xFFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF'
        lines.append(f'       NEON{index}:{" " * (3 - len(str(index)))}{text}')


def stop_reason(lines, reason, indent):
    prefix = ' ' * indent
    code = reason['sdk_code']
    reason_name = reason['sdk_name'] or code
    if 0x80000 <= code <= 0x800ff:
        reason_name = f'STOP_REASON_UNRECOVERABLE_ERROR (0x{code:x})'
    lines.extend((f'{prefix}StopReason:', f'{prefix}  Code: {reason_name}'))
    fields(lines, reason, 'BreakOrWatchId:break_or_watch_id:x PrxModuleId:prx_module_id:x', indent + 2)
    lines.append(f"{prefix}  Attributes: {reason['sdk_attribute_name'] or reason['attributes']}")


def threads(lines, entries):
    lines.append('Threads:')
    for thread in entries:
        fields(lines, thread, 'ThreadId:thread_id:x8 Name:name:yaml', 4, item=True)
        for name, key in THREAD_HEX:
            if (value := thread.get(key)) is None:
                continue
            if key == 'status':
                signed = (value ^ 0x80000000) - 0x80000000
                value = SDK_THREAD_STATUS.get(value, signed)
            else:
                value = hexword(value, 8)
            lines.append(f'    {name}: {value}')
        for name, key in THREAD_COUNTS:
            if key in thread:
                lines.append(f'    {name}: {thread[key]}')
        fields(lines, thread, 'VectorFloatingPointMode:vector_floating_point_mode:x8 PC:pc:x8 WaitTimeout:wait_timeout:x8', 4)
        if wait := thread['extended_wait']:
            kind = wait['interface'].removeprefix('IWaitDetail')
            lines.append(f'    WaitDetail{kind}:')
            fields(lines, wait, WAIT_FIELDS[kind], 6)
        stop_reason(lines, thread['stop_reason'], 4)
        if thread['registers'] is not None:
            register_lines(lines, thread['registers'])


def modules(lines, entries):
    lines.append('Modules:')
    for module in entries:
        sdk = module['sdk_version']
        flags = module['flags']
        descriptions = [label for flag, label in (
            (0x4000, 'process main module'), (0x1000, 'system module'), (0x500, 'shared text module'),
        ) if flag & flags]
        lines.extend((f"  - Name: {escape(module['name'])}",
                      f"    Version: {module['version_major']}.{module['version_minor']}",
                      f'    SDK Version: {sdk >> 24:x}.{sdk >> 12 & 0xfff:x}.{sdk >> 4 & 0xff:x}.{sdk & 0xf:x}',
                      f'    Flags: {hexword(flags, 4)} {",".join(descriptions)}'))
        fields(lines, module, 'Start:start_entry:x8 End:stop_entry:x8 Path:path:yaml', 4)


def libraries(lines, entries):
    lines.append('Libraries:')
    for library in entries:
        fields(lines, library, 'Id:uid:x Name:name:yaml Attributes:attributes ModuleId:module:x ReferenceCount:reference_count:x',
               4, item=True)
        for key, title in (('functions', 'ExportedFns'), ('variables', 'ExportedVariables')):
            lines.append(f'    {title}: ')
            for nid, address in library[key]:
                lines.extend((f'      - Address: {hexword(address)}', f'        NID: {hexword(nid)}'))


def waiters(lines, row, groups, *, ult):
    entries = row['waiters']
    if len(groups) == 1:
        buckets = [entries]
    elif groups and row['kind'] in ('message_pipe', 'ult_queue'):
        boundary = row['send_wait_count']
        buckets = [entries[boundary:], entries[:boundary]]
    else:
        boundary = row.get('read_wait_count', 0)
        buckets = [entries[:boundary], entries[boundary:]]
    for title, members in zip(groups, buckets):
        if not members:
            continue
        lines.append(f'    {title}:')
        for member in members:
            if ult:
                lines.append(f"      - Thread: {thread_ref(member['thread_ref'])}")
            elif title == 'Threads':
                lines.append(f"      - Thread: {hexword(member['tid'])}")
            else:
                fields(lines, member, 'PID:pid:x TID:tid:x', 8, item=True)


def objects(lines, collections, definitions, *, ult=False):
    for title, kind, definition, groups in definitions:
        lines.append(f'{title}:')
        for row in collections[kind]:
            if ult:
                fields(lines, row, 'Id:id:x Name:name:yaml', 4, item=True)
            else:
                fields(lines, row, 'Attributes:attributes:x Name:name:yaml Id:id:x ProcessId:pid:x', 4, item=True)
            if kind == 'lightweight_mutex' and not row['work']:
                lines.append('    WorkAddress: Unmapped')
                continue
            if kind == 'ult_mutex':
                row = dict(row, lock_status=row['locked'], thread_owner=row['owner_thread_ref'])
            elif kind == 'ult_waiting_queue_pool':
                row = dict(row, thread_free='Unsupported' if row['thread_free'] == -1 else row['thread_free'],
                           object_free='Unsupported' if row['object_used'] == -1 else row['object_capacity'] - row['object_used'])
            elif kind == 'ult_queue_data_pool':
                # psp2ctrl uses MaxResourceCount for this displayed subtraction.
                row = dict(row, data_free=row['available_data_count'],
                           queue_free='Unsupported' if row['queue_used'] == -1 else row['data_capacity'] - row['queue_used'])
            fields(lines, row, definition, 4)
            waiters(lines, row, groups, ult=ult)


def stack(lines, title, id_key, entries, *, missing=0xffffffff):
    lines.append(f'{title}:')
    field = 'ThreadId' if id_key == 'thread_id' else 'FiberId'
    for row in entries:
        usage = (missing if row[key] is None else row[key] for key in ('peak_stack_use', 'current_stack_use'))
        peak, current = usage
        lines.extend((f'  - {field}: {hexword(row[id_key])}', f'    PeakStackUse: {hexword(peak)}',
                      f'    CurrentStackUse: {hexword(current)}'))


def app_objects(lines, report):
    lines.append('AppObjects:')
    fibers, runtimes = iter(report['fibers']), iter(report['ult_runtimes'])
    for index, section in enumerate(report['sections']):
        type_ = section['type']
        lines.extend((f'  - Index: {index}', f"    Type: {section['sdk_type'] or type_}"))
        count = section['count']
        if not count:
            continue
        if type_ == 0x10:
            lines.append('    Fibers:')
            states = {0: 'FIBER_STATE_INITALIZED', 1: 'FIBER_STATE_RUNNING', 2: 'FIBER_STATE_SUSPENDED'}
            for local_index in range(count):
                row = next(fibers)
                row = dict(row, fpscr=row['registers']['fpscr'], state=states.get(row['state'], row['state']))
                lines.append(f'      - Index: {local_index}')
                fields(lines, row, 'Address:address:x AddrContext:context:x ContextSize:context_bytes:x Entry:entry:x '
                       'FPSCR:fpscr:x Name:name:yaml State:state ThreadId:thread_id:x', 8)
        elif type_ == 0x20:
            lines.append('    UltRuntimes:')
            states = ('INITIALIZED', 'EXECUTION', 'EXECUTABLE', 'WAIT', 'TERMINATED', 'DELETED')
            for _ in range(count):
                row = next(runtimes)
                fields(lines, row, 'Address:address:x MaxUlthreads:capacity:x Name:name:yaml WorkerThreads:worker_threads:x', 8, item=True)
                lines.append('        Ulthreads:')
                for thread in row['threads']:
                    state = thread['state']
                    thread = dict(thread, state='ULTHREAD_STATE_' + states[state] if 0 <= state < len(states) else state)
                    fields(lines, thread, 'Address:address:x Entry:entry:x EntryArg:entry_arg:x ExitCode:exit_code:x '
                           'Name:name:yaml State:state ThreadId:thread_id:x', 12, item=True)
                    lines.append('            Fiber:')
                    fields(lines, thread, 'AppObjectIndex:app_object_index FiberIndex:fiber_index', 16)


def process_resources(lines, report):
    collections = defaultdict(list)
    for row in report['objects']:
        collections[row['kind']].append(row)
    stack(lines, 'StackUse', 'thread_id', report['stack_usage']['threads'])
    objects(lines, collections, ULT_GROUPS, ult=True)
    libraries(lines, report['libraries'])
    for title, rows, definition in (
        ('MemoryBlocks', report['memory_blocks'], MEMORY_BLOCKS), ('Files', report['files'], FILES),
    ):
        lines.append(f'{title}:')
        for row in rows:
            fields(lines, row, definition, 4, item=True)
    app_objects(lines, report['application_objects'])
    stack(lines, 'FiberStackInfo', 'fiber_id', report['stack_usage']['fibers'], missing=0)
    objects(lines, collections, KERNEL_GROUPS)


def format_pobjects(report):
    lines = []
    threads(lines, report['threads'])
    modules(lines, report['modules'])
    process_resources(lines, report)
    return '\n'.join(lines) + '\n'
