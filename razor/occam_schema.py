"""Schema-8 performance counter catalog and export documentation for Razor CPU exports."""

# Standard ARM Cortex-A9 PMU events (ARMv7-A/Cortex-A9 TRM) matching the
# 58-row PerformanceCounter table emitted by Razor CPU Schema-8 exports.
DEFAULT_PERFORMANCE_COUNTERS = (
    (0, 'Software increment', '', False),
    (1, 'I-cache miss', '', False),
    (2, 'Instruction uTLB miss', '', False),
    (3, 'D-cache miss', '', False),
    (4, 'D-cache access', '', False),
    (5, 'Data uTLB miss', '', False),
    (6, 'Data read', '', False),
    (7, 'Data write', '', False),
    (8, 'Not used 08', '', False),
    (9, 'Exception taken', '', False),
    (10, 'Exception return', '', False),
    (11, 'Context ID write', '', False),
    (12, 'Software change to PC', '', False),
    (13, 'Immediate branch', '', False),
    (14, 'Not used 0E', '', False),
    (15, 'Unaligned access', '', False),
    (16, 'Branch mispredicted/not predicted', '', False),
    (17, 'Reserved 11', '', False),
    (18, 'Branch predicted', '', False),
    (64, 'Java bytecode executed', 'Approximate', False),
    (65, 'Software Java bytecode executed', 'Approximate', False),
    (66, 'Java_backward branches executed', 'Approximate', False),
    (80, 'SCU coherent linefill miss', 'Precise', False),
    (81, 'SCU coherent linefill hit', 'Precise', False),
    (96, 'I-cache stall cycles', 'Approximate', True),
    (97, 'D-cache stall cycles', 'Approximate', True),
    (98, 'Main TLB miss stall cycles', 'Approximate', True),
    (99, 'STREX passed', 'Precise', False),
    (100, 'STREX failed', 'Precise', False),
    (101, 'Data eviction', 'Precise', False),
    (102, 'Issue stage does not dispatch', 'Precise', True),
    (103, 'Issue stage empty', 'Precise', True),
    (104, 'Instructions executed', 'Approximate', False),
    (110, 'Predictable function returns', 'Approximate', False),
    (112, 'Main execution unit instructions', 'Approximate', False),
    (113, 'Second execution unit instructions', 'Approximate', False),
    (114, 'Load store instructions', 'Approximate', False),
    (115, 'FP instructions', 'Approximate', False),
    (116, 'NEON instructions', 'Approximate', False),
    (128, 'PLD stall cycles', 'Approximate', True),
    (129, 'Core stall due to memory write', 'Approximate', True),
    (130, 'I-side main TLB stall cycles', 'Approximate', True),
    (131, 'D-side main TLB stall cycles', 'Approximate', True),
    (132, 'I-side uTLB stall cycles', 'Approximate', True),
    (133, 'D-side uTLB stall cycles', 'Approximate', True),
    (134, 'DMB stall cycles', 'Approximate', True),
    (138, 'Integer core clock enabled', 'Approximate', True),
    (139, 'Data engine clock enabled', 'Approximate', True),
    (144, 'ISB instructions', 'Precise', False),
    (145, 'DSB instructions', 'Precise', False),
    (146, 'DMB instructions', 'Approximate', False),
    (147, 'External interrupts', 'Approximate', False),
    (160, 'PLE cache line request completed', 'Precise', False),
    (161, 'PLE cache line request skipped', 'Precise', False),
    (162, 'PLE FIFO flush', 'Precise', False),
    (163, 'PLE request completed', 'Precise', False),
    (164, 'PLE FIFO overflow', 'Precise', False),
    (165, 'PLE request programmed', 'Precise', False),
)


def default_performance_counters():
    """Return the default 58-entry ARM Cortex-A9 PMU counter catalog keyed by ID."""
    return {
        counter_id: dict(
            PerformanceCounterId=counter_id,
            PerformanceCounterName=name,
            Precision=precision,
            IsCycleCount=is_cycle_count,
        )
        for counter_id, name, precision, is_cycle_count in DEFAULT_PERFORMANCE_COUNTERS
    }


TABLE_DOCUMENTATION = {
    'CpuCapture': 'PS Vita CPU capture metadata and timing parameters.',
    'StaticAnalysisCapture': 'Static executable analysis export metadata.',
    'PerformanceCounter': 'Hardware performance monitor counter definitions.',
    'WarningType': 'Catalog of capture warning types and configured thresholds.',
    'Warning': 'Warnings triggered during capture analysis.',
    'HitCount': 'Aggregated program counter sample counts per address in the game process.',
    'ObjectType': 'Types of scheduled and profiled execution objects.',
    'FrameType': 'Types of frame boundary markers dividing a capture.',
    'FiberUltIncident': 'State transition reasons for Fiber and ULT execution bars.',
    'ThreadIncident': 'Scheduler state transition reasons for physical threads.',
    'Syscall': 'Kernel system call definitions and argument signatures.',
    'Module': 'Executable and PRX modules associated with the capture.',
    'ModuleSource': 'Source file paths referenced by each module.',
    'Function': 'Functions discovered in captured or analyzed modules.',
    'FunctionSource': 'Source file line-number mappings for function instruction addresses.',
    'Frame': 'Time intervals representing frames of a given frame type.',
    'ScheduledObject': 'Unified directory of processes, threads, fibers, and ULTs.',
    'Process': 'Processes observed during the capture.',
    'Thread': 'Physical OS threads observed during the capture.',
    'Fiber': 'User-mode fibers observed during the capture.',
    'Ult': 'User-level threads (ULTs) observed during the capture.',
    'ThreadBar': 'Intervals during which a physical thread ran on a CPU core.',
    'FiberBar': 'Intervals during which a fiber ran on a carrier thread.',
    'UltBar': 'Intervals during which a ULT ran on a carrier thread.',
    'KernelObject': 'Named kernel synchronization or OS objects per process.',
    'SyscallBar': 'Intervals during which a thread executed a kernel system call.',
    'ThreadPriorityChange': 'Thread scheduling priority change events.',
    'UserMarkerBar': 'Timed user marker scopes recorded via libScePerf.',
    'UserMarkerBarPerformanceCounterDelta': 'PMU counter deltas recorded across a user marker bar.',
    'UserMarkerRecord': 'Hierarchical summary records for user marker scopes.',
    'FunctionRecord': 'Hierarchical call-tree timing and count summary records.',
    # SQLite views
    'ContextSwitchPerThread': 'Total scheduled run intervals per thread across the capture.',
    'ContextSwitchPerFrame': 'Total scheduled run intervals across all threads per non-dummy frame.',
    'ContextSwitchPerThreadPerFrame': 'Scheduled run intervals per thread within each non-dummy frame.',
    'GameThreadLikeObject': 'Threads, fibers, and ULTs belonging to the profiled game process.',
    'FunctionStats': 'Aggregated inclusive/exclusive timing and call counts per function in the game process.',
    'UnknownFunction': 'Function records whose addresses have no matching entry in the Function table.',
    'SmallHotFunction': 'Game process functions ordered by ascending size and descending call frequency.',
    'FunctionHitCount': 'Total PC sample hits aggregated per game process function.',
    'SmallHotFunctionHitCount': 'Sampled game process functions ordered by ascending size and descending hit count.',
    'UserMarkerStats': 'Aggregated inclusive/exclusive timing and call counts per user marker name.',
    'UserMarkerBarDelta': 'PMU counter deltas joined with user marker bar and counter metadata.',
    'UserMarkerBarDeltaPercentage': 'Cycle-based PMU counter deltas expressed as a percentage of marker cycle count.',
    'SyscallBarVerbose': 'System call intervals joined with syscall signatures and resolved kernel object names.',
}

_CAPTURE_FIELD_DOCS = {
    'ExportSchemaVersion': 'Export schema version number.',
    'CaptureTitle': 'Display title of the capture.',
    'ExecutablePath': 'Path to the profiled or analyzed executable.',
    'SessionKey': 'Unique identifier for the capture session.',
    'CaptureId': 'Primary key uniquely identifying this capture.',
    'CaptureFilePath': 'File path of the source capture archive.',
    'CaptureFileSize': 'Size of the source capture file in bytes.',
    'CaptureFileCreationTime': 'Capture file creation timestamp in Unix epoch seconds.',
    'CaptureAppVersion': 'Packed 32-bit version number of the capture application.',
    'ComputerName': 'Host computer name where the capture was recorded.',
    'UserName': 'User name that recorded the capture.',
    'PlatformName': 'Target platform name.',
    'CaptureLength': 'Total capture duration in timestamp clock ticks.',
    'KernelProcessId': 'Process ID of the kernel process.',
    'GameProcessId': 'Process ID of the profiled game process.',
    'ClockRate': 'Timestamp clock frequency in Hz.',
    'CpuClockRate': 'Nominal CPU core clock frequency in Hz.',
}

FIELD_DOCUMENTATION = {
    'CpuCapture': _CAPTURE_FIELD_DOCS,
    'StaticAnalysisCapture': _CAPTURE_FIELD_DOCS,
    'PerformanceCounter': {
        'PerformanceCounterId': 'Primary key identifying the hardware PMU event.',
        'PerformanceCounterName': 'Human-readable name of the performance counter.',
        'Precision': 'Reported counting precision classification (Precise, Approximate, or empty).',
        'IsCycleCount': 'Non-zero if the counter measures CPU clock cycles.',
    },
    'WarningType': {
        'WarningTypeId': 'Primary key identifying the warning type.',
        'Name': 'Short display name of the warning type.',
        'Description': 'Detailed explanation of the warning condition.',
        'Severity': 'Warning severity level.',
        'Threshold': 'Configured threshold value when applicable.',
        'IsEnabled': 'Non-zero if this warning type is enabled.',
        'HasThreshold': 'Non-zero if this warning type uses a numeric threshold.',
    },
    'Warning': {
        'WarningId': 'Primary key identifying this warning instance.',
        'WarningTypeId': 'Foreign key referencing WarningType.WarningTypeId.',
        'Description': 'Description of the detected warning condition.',
        'Suggestion': 'Recommended diagnostic or corrective action.',
    },
    'HitCount': {
        'Address': 'Sampled instruction address (primary key).',
        'HitCount': 'Number of program counter samples recorded at this address.',
    },
    'ObjectType': {
        'ObjectTypeId': 'Primary key identifying the object type.',
        'ObjectTypeName': 'Name of the execution object type.',
    },
    'FrameType': {
        'FrameTypeId': 'Primary key identifying the frame type.',
        'FrameTypeName': 'Name of the frame boundary type.',
    },
    'FiberUltIncident': {
        'FiberUltIncidentId': 'Primary key identifying the Fiber/ULT state transition.',
        'FiberUltIncidentName': 'Name of the Fiber/ULT transition incident.',
    },
    'ThreadIncident': {
        'ThreadIncidentId': 'Primary key identifying the thread scheduler transition.',
        'ThreadIncidentName': 'Name of the thread state transition incident.',
    },
    'Syscall': {
        'SyscallId': 'Primary key identifying the system call.',
        'SyscallName': 'Name of the system call.',
        'ArgCount': 'Number of documented arguments.',
        'ReturnType': 'Return value type signature.',
        'Arg0': 'Declaration of argument 0.',
        'Arg1': 'Declaration of argument 1.',
        'Arg2': 'Declaration of argument 2.',
        'Arg3': 'Declaration of argument 3.',
    },
    'Module': {
        'ModuleId': 'Primary key identifying the module.',
        'ModuleName': 'File name of the module.',
        'ModulePath': 'Full path of the module.',
        'ModuleTime': 'Module build/modification timestamp in Unix epoch seconds.',
        'PrxName': 'Internal PRX or module name.',
        'PrxVersion': 'Packed PRX version number.',
    },
    'ModuleSource': {
        'ModuleSourceId': 'Primary key identifying the module-to-source entry.',
        'ModuleId': 'Foreign key referencing Module.ModuleId.',
        'SourceFileName': 'Path of a source file belonging to the module.',
    },
    'Function': {
        'FunctionAddress': 'Start address of the function (primary key).',
        'ModuleId': 'Foreign key referencing Module.ModuleId.',
        'FunctionName': 'Symbol name of the function.',
        'FunctionSize': 'Size of the function in bytes.',
        'SourceFileName': 'Primary source file associated with the function.',
    },
    'FunctionSource': {
        'FunctionSourceId': 'Primary key identifying the line mapping row.',
        'FunctionAddress': 'Foreign key referencing Function.FunctionAddress.',
        'SourceFileName': 'Source file path for this line entry.',
        'LineNumber': 'One-based source line number.',
        'LineAddress': 'Instruction address corresponding to the source line.',
    },
    'Frame': {
        'Start': 'Frame start time in timestamp clock ticks.',
        'Stop': 'Frame end time in timestamp clock ticks.',
        'FrameId': 'Primary key identifying the frame.',
        'FrameTypeId': 'Foreign key referencing FrameType.FrameTypeId.',
    },
    'ScheduledObject': {
        'ObjectId': 'Primary key identifying the scheduled object.',
        'ObjectTypeId': 'Foreign key referencing ObjectType.ObjectTypeId.',
        'ProcessId': 'Foreign key referencing Process.ProcessId.',
        'ObjectName': 'Display name of the scheduled object.',
    },
    'Process': {
        'ProcessId': 'Primary key identifying the process.',
        'ProcessName': 'Name or title ID of the process.',
        'CpuCoreCount': 'Number of CPU cores on which the process executed.',
    },
    'Thread': {
        'ProcessThreadId': 'Primary key combining ProcessId and ThreadId.',
        'ProcessId': 'Foreign key referencing Process.ProcessId.',
        'ThreadId': 'OS thread ID within the process.',
        'ThreadName': 'Display name of the thread.',
        'IsKernelIdle': 'Non-zero if this thread is a kernel idle thread.',
    },
    'Fiber': {
        'ProcessFiberId': 'Primary key combining ProcessId and FiberId.',
        'ProcessId': 'Foreign key referencing Process.ProcessId.',
        'FiberId': 'Fiber identifier within the process.',
        'FiberName': 'Display name of the fiber.',
    },
    'Ult': {
        'ProcessUltId': 'Primary key combining ProcessId and UltId.',
        'ProcessId': 'Foreign key referencing Process.ProcessId.',
        'UltId': 'ULT identifier within the process.',
        'UltName': 'Display name of the ULT.',
    },
    'ThreadBar': {
        'Start': 'Interval start time in timestamp clock ticks.',
        'Stop': 'Interval end time in timestamp clock ticks.',
        'ThreadBarId': 'Primary key identifying the thread run interval.',
        'ProcessThreadId': 'Foreign key referencing Thread.ProcessThreadId.',
        'CpuCoreId': 'Zero-based CPU core index (0-3).',
        'StartThreadIncidentPriority': 'Thread priority when the run interval started.',
        'StartThreadIncidentId': 'Foreign key referencing ThreadIncident for interval start.',
        'StopThreadIncidentId': 'Foreign key referencing ThreadIncident for interval end.',
    },
    'FiberBar': {
        'Start': 'Interval start time in timestamp clock ticks.',
        'Stop': 'Interval end time in timestamp clock ticks.',
        'ProcessThreadId': 'Carrier thread ProcessThreadId.',
        'StartFiberUltIncidentId': 'Foreign key referencing FiberUltIncident for interval start.',
        'StopFiberUltIncidentId': 'Foreign key referencing FiberUltIncident for interval end.',
        'FiberBarId': 'Primary key identifying the fiber run interval.',
        'ProcessFiberId': 'Foreign key referencing Fiber.ProcessFiberId.',
    },
    'UltBar': {
        'Start': 'Interval start time in timestamp clock ticks.',
        'Stop': 'Interval end time in timestamp clock ticks.',
        'ProcessThreadId': 'Carrier thread ProcessThreadId.',
        'StartFiberUltIncidentId': 'Foreign key referencing FiberUltIncident for interval start.',
        'StopFiberUltIncidentId': 'Foreign key referencing FiberUltIncident for interval end.',
        'UltBarId': 'Primary key identifying the ULT run interval.',
        'ProcessUltId': 'Foreign key referencing Ult.ProcessUltId.',
    },
    'KernelObject': {
        'ProcessKernelObjectId': 'Primary key combining ProcessId and KernelObjectId.',
        'ProcessId': 'Foreign key referencing Process.ProcessId.',
        'KernelObjectId': 'OS handle/UID of the kernel object.',
        'KernelObjectName': 'Name assigned to the kernel object.',
    },
    'SyscallBar': {
        'Start': 'Syscall entry time in timestamp clock ticks.',
        'Stop': 'Syscall return time in timestamp clock ticks.',
        'SyscallBarId': 'Primary key identifying the syscall interval.',
        'ProcessThreadId': 'Foreign key referencing Thread.ProcessThreadId.',
        'SyscallId': 'Foreign key referencing Syscall.SyscallId.',
        'ReturnValue': 'Raw return value register from the syscall.',
        'ArgValue0': 'Raw value of syscall argument 0.',
        'ArgValue1': 'Raw value of syscall argument 1.',
        'ArgValue2': 'Raw value of syscall argument 2.',
        'ArgValue3': 'Raw value of syscall argument 3.',
    },
    'ThreadPriorityChange': {
        'ThreadPriorityChangeId': 'Primary key identifying the priority change event.',
        'ProcessThreadId': 'Foreign key referencing Thread.ProcessThreadId.',
        'TimeStamp': 'Event time in timestamp clock ticks.',
        'NewPriority': 'Priority value after the change.',
        'OldPriority': 'Priority value before the change.',
    },
    'UserMarkerBar': {
        'Start': 'Marker begin time in timestamp clock ticks.',
        'Stop': 'Marker end time in timestamp clock ticks.',
        'UserMarkerBarId': 'Primary key identifying the user marker interval.',
        'UserMarkerName': 'Name label of the user marker.',
        'ScheduledObjectTypeId': 'ObjectTypeId of the thread, fiber, or ULT owning this marker.',
        'ScheduledObjectId': 'ObjectId of the thread, fiber, or ULT owning this marker.',
        'StackLevel': 'Zero-based nesting depth of the marker.',
        'CycleCount': 'CPU cycle count elapsed during the marker.',
    },
    'UserMarkerBarPerformanceCounterDelta': {
        'UserMarkerBarPerformanceCounterDeltaId': 'Primary key identifying the counter delta record.',
        'UserMarkerBarId': 'Foreign key referencing UserMarkerBar.UserMarkerBarId.',
        'PerformanceCounterId': 'Foreign key referencing PerformanceCounter.PerformanceCounterId.',
        'Delta': 'Observed performance counter increment across the marker.',
    },
    'UserMarkerRecord': {
        'UserMarkerRecordId': 'Primary key identifying the user marker hierarchy node.',
        'ParentUserMarkerRecordId': 'Parent UserMarkerRecordId (0 for root).',
        'ObjectName': 'Name of this hierarchy node.',
        'ObjectTypeId': 'ObjectTypeId of this hierarchy node.',
        'ObjectId': 'Identifier of the process, thread, fiber, ULT, or marker.',
        'ScheduledObjectTypeId': 'ObjectTypeId of the owning scheduled context.',
        'ScheduledObjectId': 'ObjectId of the owning scheduled context.',
        'InclusiveTime': 'Inclusive active time in timestamp clock ticks.',
        'ExclusiveTime': 'Exclusive active time in timestamp clock ticks.',
        'InclusiveCallCount': 'Total inclusive marker entries.',
        'ExclusiveCallCount': 'Own marker entries at this node.',
        'InclusiveClusterSwitchCount': 'Inclusive cluster switch count.',
        'ExclusiveClusterSwitchCount': 'Exclusive cluster switch count.',
        'InclusiveContextSwitchCount': 'Inclusive context switch count.',
        'ExclusiveContextSwitchCount': 'Exclusive context switch count.',
    },
    'FunctionRecord': {
        'FunctionRecordId': 'Primary key identifying the call-tree hierarchy node.',
        'ParentFunctionRecordId': 'Parent FunctionRecordId (0 for root).',
        'ObjectName': 'Name of this hierarchy node.',
        'ObjectTypeId': 'ObjectTypeId of this hierarchy node.',
        'ObjectId': 'Function address or owning container identifier.',
        'ScheduledObjectTypeId': 'ObjectTypeId of the owning scheduled context.',
        'ScheduledObjectId': 'ObjectId of the owning scheduled context.',
        'InclusiveTime': 'Inclusive active time in timestamp clock ticks.',
        'ExclusiveTime': 'Exclusive active time in timestamp clock ticks.',
        'InclusiveCallCount': 'Total inclusive function invocations.',
        'ExclusiveCallCount': 'Own function invocations at this node.',
        'InclusiveSyscallCount': 'Inclusive system calls made within this subtree.',
        'ExclusiveSyscallCount': 'System calls made directly by this node.',
        'InclusiveInterruptCount': 'Inclusive interrupts taken within this subtree.',
        'ExclusiveInterruptCount': 'Interrupts taken directly within this node.',
        'InclusiveHitCount': 'Inclusive PC sample hits within this subtree.',
        'ExclusiveHitCount': 'PC sample hits attributed directly to this node.',
    },
    # SQLite views
    'ContextSwitchPerThread': {
        'ProcessId': 'Process ID owning the thread.',
        'ThreadId': 'OS thread ID.',
        'ThreadName': 'Display name of the thread.',
        'ThreadBarCount': 'Count of ThreadBar intervals for this thread.',
    },
    'ContextSwitchPerFrame': {
        'FrameTypeName': 'Name of the frame boundary type.',
        'FrameStart': 'Frame start time in timestamp clock ticks.',
        'ThreadBarCount': 'Count of ThreadBar intervals enclosed by the frame.',
    },
    'ContextSwitchPerThreadPerFrame': {
        'FrameTypeName': 'Name of the frame boundary type.',
        'FrameStart': 'Frame start time in timestamp clock ticks.',
        'ProcessId': 'Process ID owning the thread.',
        'ThreadId': 'OS thread ID.',
        'ThreadName': 'Display name of the thread.',
        'ThreadBarCount': 'Count of ThreadBar intervals for this thread in this frame.',
    },
    'GameThreadLikeObject': {
        'ObjectId': 'ScheduledObject.ObjectId belonging to the game process.',
        'ObjectTypeId': 'ObjectTypeId of the game thread, fiber, or ULT.',
        'ProcessId': 'Game process ID.',
        'ObjectName': 'Display name of the thread, fiber, or ULT.',
    },
    'FunctionStats': {
        'FunctionAddress': 'Start address of the function.',
        'InclusiveTime': 'Total inclusive active time across game contexts in clock ticks.',
        'ExclusiveTime': 'Total exclusive active time across game contexts in clock ticks.',
        'CallCount': 'Total invocations across game contexts.',
        'SyscallCount': 'Total direct syscalls made by this function across game contexts.',
    },
    'UnknownFunction': {
        'FunctionAddress': 'Address of an invoked function absent from the Function table.',
        'FunctionName': 'Recorded display label for the unresolved function.',
    },
    'SmallHotFunction': {
        'FunctionAddress': 'Start address of the function.',
        'FunctionName': 'Symbol name of the function.',
        'FunctionSize': 'Size of the function in bytes.',
        'CallCount': 'Total invocations across game contexts.',
        'ExclusiveTime': 'Total exclusive active time in clock ticks.',
    },
    'FunctionHitCount': {
        'FunctionAddress': 'Start address of the function.',
        'HitCount': 'Total PC sample hits falling within the function address range.',
    },
    'SmallHotFunctionHitCount': {
        'FunctionAddress': 'Start address of the function.',
        'FunctionName': 'Symbol name of the function.',
        'FunctionSize': 'Size of the function in bytes.',
        'HitCount': 'Total PC sample hits falling within the function address range.',
    },
    'UserMarkerStats': {
        'UserMarkerName': 'Name label of the user marker.',
        'InclusiveTime': 'Total inclusive active time across game contexts in clock ticks.',
        'ExclusiveTime': 'Total exclusive active time across game contexts in clock ticks.',
        'CallCount': 'Total marker invocations across game contexts.',
    },
    'UserMarkerBarDelta': {
        'UserMarkerBarId': 'Identifier of the user marker bar.',
        'UserMarkerName': 'Name label of the user marker.',
        'Start': 'Marker start time in timestamp clock ticks.',
        'Stop': 'Marker end time in timestamp clock ticks.',
        'StackLevel': 'Zero-based nesting depth of the marker.',
        'PerformanceCounterName': 'Name of the PMU counter.',
        'Delta': 'Observed PMU counter delta across the marker.',
    },
    'UserMarkerBarDeltaPercentage': {
        'UserMarkerBarId': 'Identifier of the user marker bar.',
        'UserMarkerName': 'Name label of the user marker.',
        'Start': 'Marker start time in timestamp clock ticks.',
        'Stop': 'Marker end time in timestamp clock ticks.',
        'StackLevel': 'Zero-based nesting depth of the marker.',
        'PerformanceCounterName': 'Name of the cycle-based PMU counter.',
        'Delta': 'Observed PMU counter delta across the marker.',
        'Percentage': 'Counter delta as a percentage of UserMarkerBar.CycleCount.',
    },
    'SyscallBarVerbose': {
        'ProcessThreadId': 'Calling thread ProcessThreadId.',
        'SyscallId': 'System call identifier.',
        'SyscallName': 'Resolved system call name.',
        'Start': 'Syscall entry time in timestamp clock ticks.',
        'Stop': 'Syscall return time in timestamp clock ticks.',
        'ArgCount': 'Number of documented syscall arguments.',
        'ReturnType': 'Syscall return type signature.',
        'ReturnValue': 'Raw return register value.',
        'ReturnValueKernelObject': 'Resolved KernelObject name matching ReturnValue, if any.',
        'Arg0': 'Declaration of argument 0.',
        'ArgValue0': 'Raw value of argument 0.',
        'ArgValueKernelObject0': 'Resolved KernelObject name matching ArgValue0, if any.',
        'Arg1': 'Declaration of argument 1.',
        'ArgValue1': 'Raw value of argument 1.',
        'ArgValueKernelObject1': 'Resolved KernelObject name matching ArgValue1, if any.',
        'Arg2': 'Declaration of argument 2.',
        'ArgValue2': 'Raw value of argument 2.',
        'ArgValueKernelObject2': 'Resolved KernelObject name matching ArgValue2, if any.',
        'Arg3': 'Declaration of argument 3.',
        'ArgValue3': 'Raw value of argument 3.',
        'ArgValueKernelObject3': 'Resolved KernelObject name matching ArgValue3, if any.',
    },
}

VIEW_FIELDS = {
    view: tuple(FIELD_DOCUMENTATION[view])
    for view in (
        'ContextSwitchPerThread',
        'ContextSwitchPerFrame',
        'ContextSwitchPerThreadPerFrame',
        'GameThreadLikeObject',
        'FunctionStats',
        'UnknownFunction',
        'SmallHotFunction',
        'FunctionHitCount',
        'SmallHotFunctionHitCount',
        'UserMarkerStats',
        'UserMarkerBarDelta',
        'UserMarkerBarDeltaPercentage',
        'SyscallBarVerbose',
    )
}


def add_export_documentation(tables, ordered_tables, columns_fn, views, *,
                             include_views=False, view_tables=(), doc_tables=()):
    """Populate schema-8 TableDocumentation and FieldDocumentation for exported tables."""
    if tables.get('TableDocumentation') or tables.get('FieldDocumentation'):
        return tables
    schema = next((row.get('ExportSchemaVersion')
                   for name in ('CpuCapture', 'StaticAnalysisCapture')
                   for row in tables.get(name, ())), None)
    if schema != 8:
        return tables
    table_docs = []
    field_docs = []
    field_id = 1
    doc_set = set(doc_tables)
    for table in ordered_tables:
        if table in doc_set:
            continue
        rows = tables.get(table)
        if not rows:
            continue
        types = list(columns_fn(table))
        if include_views and table in view_tables:
            names = [name for name, _ in types]
        else:
            names = [name for name, _ in types if any(name in row and row[name] is not None for row in rows)]
        if not names:
            continue
        table_docs.append(dict(TableName=table, Description=TABLE_DOCUMENTATION[table]))
        descriptions = FIELD_DOCUMENTATION[table]
        for name in names:
            field_docs.append(dict(
                FieldDocumentationId=field_id,
                TableName=table,
                FieldName=name,
                Description=descriptions[name],
            ))
            field_id += 1
    if include_views:
        for view in views:
            table_docs.append(dict(TableName=view, Description=TABLE_DOCUMENTATION[view]))
            descriptions = FIELD_DOCUMENTATION[view]
            for name in VIEW_FIELDS[view]:
                field_docs.append(dict(
                    FieldDocumentationId=field_id,
                    TableName=view,
                    FieldName=name,
                    Description=descriptions[name],
                ))
                field_id += 1
    if table_docs:
        tables = dict(tables, TableDocumentation=table_docs, FieldDocumentation=field_docs)
    return tables
