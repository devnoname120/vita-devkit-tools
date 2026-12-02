"""Render the Target Manager coredump report from native saved notes."""

import re
import struct

from core_exceptions import select_exception_thread
from dbgp_objects import SDK_APPLICATION_OBJECT_TYPES, extended_wait_detail, stop_reason_properties
from core_bridge import decode, user_data
from pobjects_yaml import fields, modules, process_resources, stop_reason, threads


DEVICE_FIELDS = (
    'ActiveAppID:active_app_id:x AudioBGMOutPortOwnerPID:background_audio_pid:x '
    'AudioInputOutPortOwnerPID:audio_input_pid:x AudioMainOutPortOwnerPID:main_audio_pid:x '
    'AudioSoundExclusivePID:exclusive_sound_pid:x AudioVoiceOutPortOwnerPID:voice_audio_pid:x '
    'BackRenderPortOwnerAppID:background_render_app_id:x '
    'BluetoothRemoteControllerAppID:bluetooth_remote_controller_app_id:x '
    'DeviceBackPortOwnerPID:back_port_owner_pid:x DisplayOwnerPID0:display_owner_0:x '
    'DisplayOwnerPID1:display_owner_1:x InputDeviceOwnerPID:input_owner_pid:x '
    'ShellPID:shell_pid:x SystemChatOwnerAppID:system_chat_app_id:x'
)
APPLICATION_FIELDS = (
    'ApplicationId:app_id:x AppPath:path:yaml BudgetId:budget_id:x LaunchMode:launch_mode:x '
    'MaxDirLevel:directory_limit:x MaxOpenedFiles:fd_limit:x Name:name:yaml ParentAppId:parent_app_id:x '
    'ParentProcessId:parent_pid:x ProcessAttribute:process_attributes:x ProcessId:pid:x'
)
EXTERNAL_FIELDS = (
    'Attribute:flags:x BudgetId:budget_id:x CPUAffinity:cpu_affinity:x EntryAddress:entry:x '
    'EXIDXEnd:exidx_end:x EXIDXStart:exidx_start:x EXTABEnd:extab_end:x EXTABStart:extab_start:x '
    'Fingerprint:fingerprint:x Name:name:yaml ParentProcessId:parent_pid:x Path:path:yaml '
    'Priority:priority:x ProcessId:pid:x'
)
SEGMENT_FIELDS = (
    'Base:physical_base:x FreeSize:free_size:x MinimumFreeSize:minimum_free_size:x '
    'NumberOfUnits:number_of_units:x Size:size:x'
)

# The live and saved readers use different names for some psp2ctrl
# process-resource properties. Both projections share the same renderer.
KERNEL_OBJECTS = (
    ('CALLBACK_INFO', 'callback', 'thread:owner_tid entry:function notify_arg:notify_argument'),
    ('CONDVAR_INFO', 'condition', ''),
    ('LWCONDVAR_INFO', 'lightweight_condition', ''),
    ('EVENTFLAG_INFO', 'event_flag', 'current_pattern:pattern'),
    ('LWMUTEX_INFO', 'lightweight_mutex', 'initial_count:initial owner:owner_tid'),
    ('MESG_PIPE_INFO', 'message_pipe', 'buffer_size:capacity free_size:free pattern:event_pattern '
     'send_waiters:send_wait_count'),
    ('MUTEX_INFO', 'mutex', 'initial_count:initial current_count:count owner:owner_tid'),
    ('RWLOCK_INFO', 'rwlock', 'owner:owner_tid read_waiters:read_wait_count'),
    ('SEMAPHORE_INFO', 'semaphore', 'initial_count:initial current_count:count maximum_count:maximum'),
    ('TIMER_INFO', 'timer', 'base_time:base current_time:current schedule:scheduled pattern:event_pattern'),
    ('SMPL_EVENT_INFO', 'simple_event', 'event_user_data:user_data'),
)
ULT_OBJECTS = (
    ('ULT_COND_INFO', 'ult_condition', ''),
    ('ULT_RWLOCK_INFO', 'ult_rwlock', 'num_readers:readers writer_thread:writer_thread_ref '
     'read_waiters:read_wait_count'),
    ('ULT_QUEUE_INFO', 'ult_queue', 'send_waiters:send_wait_count'),
    ('ULT_WQPOOL_INFO', 'ult_waiting_queue_pool', 'free_threads:thread_free used_objects:object_used'),
    ('ULT_Q_POOL_INFO', 'ult_queue_data_pool', 'available_data:available_data_count used_queues:queue_used'),
    ('ULT_MUTEX_INFO', 'ult_mutex', 'owner_thread:owner_thread_ref'),
    ('ULT_SEMA_INFO', 'ult_semaphore', ''),
)


def readable_rows(decoded, note):
    rows = decoded.get(note)
    return rows if isinstance(rows, list) else ()


def renamed(row, names):
    pairs = (name.split(':') for name in names.split())
    return {target: row[source] for source, target in pairs if source in row}


def process_objects(decoded):
    for note, kind, aliases in KERNEL_OBJECTS:
        for row in readable_rows(decoded, note):
            waiters = [dict(tid=waiter['thread'], **renamed(waiter, 'process:pid')) for waiter in row['waiters']]
            yield dict(row | renamed(row, aliases + ' process:pid'), kind=kind, id=row['uid'], waiters=waiters)
    for note, kind, aliases in ULT_OBJECTS:
        for row in readable_rows(decoded, note):
            record = dict(row | renamed(row, aliases), kind=kind, id=row['address'],
                          waiters=[dict(thread_ref=waiter) for waiter in row['waiters']])
            for key in ('thread_free', 'object_used', 'queue_used'):
                if record.get(key) == 0xffffffff:
                    record[key] = -1
            yield record


def application_objects(decoded):
    fibers = [dict(row, context_bytes=row['context_size'], thread_id=row['thread'],
                   registers=dict(fpscr=row['fpscr'])) for row in readable_rows(decoded, 'FIBER_INFO')]
    runtimes = readable_rows(decoded, 'ULT_INFO')
    sections = [dict(type=kind, sdk_type=SDK_APPLICATION_OBJECT_TYPES[kind], count=len(rows))
                for kind, rows in ((0x10, fibers), (0x20, runtimes)) if rows]
    fiber_indexes = {row['address']: index for index, row in enumerate(fibers)}

    def ulthread(row):
        result = dict(row, thread_id=row['thread'])
        if row['fiber'] in fiber_indexes:
            result.update(app_object_index=0, fiber_index=fiber_indexes[row['fiber']])
        return result

    return dict(sections=sections, fibers=fibers,
                ult_runtimes=[dict(row, threads=[ulthread(thread) for thread in row['threads']]) for row in runtimes])


def saved_process_resources(decoded):
    return dict(objects=list(process_objects(decoded)), libraries=readable_rows(decoded, 'LIBRARY_INFO'),
                memory_blocks=readable_rows(decoded, 'MEM_BLK_INFO'),
                files=[dict(row, handle=row['uid'], open_process=row['process'],
                            file_pointer=row['position'] & 0xffffffffffffffff,
                            file_length=row['size'] & 0xffffffffffffffff)
                       for row in readable_rows(decoded, 'FILE_INFO')],
                application_objects=application_objects(decoded),
                stack_usage=dict(threads=[dict(thread_id=row['uid'], peak_stack_use=row['stack']['peak_used'],
                                               current_stack_use=row['stack']['used'])
                                          for row in decoded['threads'] if row['stack'] is not None],
                                 fibers=[]))


def saved_reason(row, *, process=False):
    return stop_reason_properties(row['stop_reason'], row['stop_reason_detail'], 0, process=process)


def saved_registers(row):
    if row is None:
        return None
    words = {f'REG_USR{index}': value for index, value in enumerate(row['r'])}
    words['REG_USR_CPSR'] = row['cpsr']
    for key in ('fpexc', 'tpidrurw', 'ifsr', 'ifar', 'dfsr', 'dfar'):
        if row.get(key) is not None:
            words['REG_' + key.upper()] = row[key]
    registers = {name: struct.pack('<I12x', value).hex() for name, value in words.items()}
    for index in range(0, len(row['d']), 2):
        registers[f'REG_NEON{index // 2}'] = struct.pack('<QQ', *row['d'][index:index + 2]).hex()
    return registers


def saved_thread(row):
    # The saved thread layout places this word immediately before PC.
    mode = row['words'][0x98 // 4] if len(row['words']) > 0x98 // 4 else None
    return dict(row, thread_id=row['uid'], sdk_stack_address_top=row['stack_base'], stack_used_size=0,
                wait_target=row['wait_id'], **renamed(row, 'thread_releases:releases'),
                vector_floating_point_mode=mode, stop_reason=saved_reason(row),
                extended_wait=extended_wait_detail(row['wait_type'], row.get('wait_detail', ())),
                registers=saved_registers(row['registers']))


def system_lines(lines, decoded):
    system = decoded.get('SYSTEM_INFO', {})
    if 'firmware_word' in system:
        platform = 'PS TV' if system['is_dolce'] else 'PlayStation(R)Vita'
        sdk = system['firmware_word']
        lines.extend((f'PlatformType: {platform}', f'SDKVersion: {sdk >> 24:x}.{sdk >> 12 & 0xfff:03x}.000'))
    if 'revisions' in (build := decoded.get('BUILD_VER_INFO', {})):
        for key, label in (('system', 'SysRevision'), ('shell', 'VshRevision')):
            lines.append(f"{label}: {build['revisions'][key]}")
    fields(lines, system, 'VshBuildNumber:vsh_build_number', 0)
    if 'gpi' in system:
        lines.append(f"GPI Switch:  0x{system['gpi']:08x}")


def saved_stop(lines, decoded, process):
    lines.append('StopNotification:')
    if fault := select_exception_thread(decoded['threads']):
        fields(lines, fault, 'ThreadId:uid:x8', 2)
    lines.append('  ProcessInfo:')
    fields(lines, process, 'Id:pid:x Name:name:yaml Path:path:yaml Attributes:flags:x Entry:entry:x '
           'ParentProcessId:parent_pid:x Fingerprint:fingerprint:x', 4)
    stop_reason(lines, saved_reason(process, process=True), 4)
    module_lines, thread_lines = [], []
    modules(module_lines, decoded['modules'])
    threads(thread_lines, [saved_thread(row) for row in decoded['threads']])
    lines.extend('    ' + line for line in module_lines)
    lines.extend('  ' + line for line in thread_lines)


def user_and_console(lines, core, decoded):
    if 'USER_INFO' in decoded and 'error' not in decoded['USER_INFO']:
        data = user_data(core.note('USER_INFO'))
        lines.append('UserData: |' if data else 'UserData:')
        for at in range(0, len(data), 16):
            row = data[at:at + 16]
            left, right = (''.join(f' {byte:02x}' for byte in part) for part in (row[:8], row[8:]))
            ascii_text = ''.join(chr(byte) if 32 <= byte <= 126 else '.' for byte in row)
            lines.append(f'  {at:08x} {left} {right} {" " * (3 * (17 - len(row)))} |{ascii_text}|')
    console = decoded.get('TTY_INFO2', decoded.get('TTY_INFO'))
    if isinstance(console, str):
        lines.append('ConsoleOutput: |' if console else 'ConsoleOutput:')
        if console:
            lines.extend('  ' + line for line in re.split(r'\r?\n|\r', console))


def target_resources(lines, decoded):
    lines.append('DeviceInfo:')
    if 'active_app_id' in (device := decoded.get('DEVICE_INFO', {})):
        fields(lines, device, DEVICE_FIELDS, 4, item=True)
        for key, title, item in (('rendering_pids', 'RenderProcessIDs', 'RenderProcessID'),
                                 ('touch_pids', 'TouchProcessIDs', 'TouchProcessID')):
            lines.append(f'    {title}:')
            lines.extend(f'      - {item}: {pid:#x}' for pid in device[key])
    lines.append('Applications:')
    for row in readable_rows(decoded, 'APP_LIST_INFO'):
        fields(lines, row, APPLICATION_FIELDS, 4, item=True)
    lines.append('ExternalProcesses:')
    for row in readable_rows(decoded, 'EXTNL_PROC_INFO'):
        fields(lines, row | row['unwind'], EXTERNAL_FIELDS, 4, item=True)
        stop_reason(lines, saved_reason(row, process=True), 4)
    lines.append('BudgetInfo:')
    for budget in readable_rows(decoded, 'BUDGET_INFO'):
        fields(lines, budget, 'BudgetId:uid:x Name:name', 4, item=True)
        lines.append('    Partitions:')
        for partition in budget['partitions']:
            fields(lines, partition, 'BudgetId:uid:x Name:name:yaml Type:type:x', 8, item=True)
            lines.append('        Segments:')
            for segment in partition['segments']:
                fields(lines, segment, SEGMENT_FIELDS, 12, item=True)
                lines.append('            FreeCounts:')
                lines.extend(f'              - FreeCount: {count:#x}' for count in segment['free_count'])


def format_saved_coredump(core):
    """Format the saved fields of the stock psp2ctrl coredump command."""
    decoded = decode(core)
    process = decoded.get('PROCESS_INFO', {})
    if 'pid' not in process:
        return None
    lines = []
    system_lines(lines, decoded)
    if duration := process.get('process_time_us'):
        lines.append(f'Process Time: {duration} usec')
    process_resources(lines, saved_process_resources(decoded))
    saved_stop(lines, decoded, process)
    lines.append('MemoryRanges:')
    for row in decoded['segments']:
        fields(lines, row, 'Address:address:x Length:size:x', 4, item=True)
    user_and_console(lines, core, decoded)
    target_resources(lines, decoded)
    return '\n'.join(lines) + '\n'
