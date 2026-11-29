"""SQLite query views defined by the stock Razor export schemas."""


def syscall_view(kernel_objects):
    columns = ('ProcessThreadId, SyscallBar.SyscallId, SyscallName, Start, Stop, '
               'ArgCount, ReturnType, ReturnValue')
    joins = ('SyscallBar JOIN Syscall ON SyscallBar.SyscallId = Syscall.SyscallId '
             'JOIN Process ON Process.ProcessId = (ProcessThreadId >> 32)')
    slots = [('ReturnValue', 'ReturnValueKernelObject', None)]
    slots.extend((f'ArgValue{i}', f'ArgValueKernelObject{i}', i) for i in range(4))
    for field, label, index in slots:
        if index is not None:
            columns += f', Arg{index}, {field}'
        if kernel_objects:
            columns += f', {label}.KernelObjectName AS {label}'
            condition = f'ArgCount > {index} AND ' if index is not None else ''
            joins += (f' LEFT JOIN KernelObject {label} ON {condition}'
                      f'SyscallBar.{field} = {label}.KernelObjectId AND {label}.ProcessId = Process.ProcessId')
        else:
            columns += f', NULL AS {label}'
    return f'SELECT {columns} FROM {joins}'


VIEWS = {
    'ContextSwitchPerThread': (('ThreadBar', 'Thread'), '''
        SELECT ProcessId, ThreadId, ThreadName, COUNT(ThreadBar.Start) ThreadBarCount
        FROM ThreadBar, Thread WHERE Thread.ProcessThreadId = ThreadBar.ProcessThreadId
        GROUP BY ThreadBar.ProcessThreadId
    '''),
    'ContextSwitchPerFrame': (('Frame', 'FrameType', 'ThreadBar'), '''
        SELECT FrameTypeName, Frame.Start FrameStart, COUNT(ThreadBar.Start) ThreadBarCount
        FROM Frame, ThreadBar, FrameType
        WHERE Frame.FrameTypeId <> 3 AND Frame.FrameTypeId = FrameType.FrameTypeId
        AND ThreadBar.Start >= Frame.Start AND ThreadBar.Stop <= Frame.Stop
        GROUP BY FrameStart
    '''),
    'ContextSwitchPerThreadPerFrame': (('Frame', 'FrameType', 'ThreadBar', 'Thread'), '''
        SELECT FrameTypeName, Frame.Start FrameStart, ProcessId, ThreadId, ThreadName, COUNT(ThreadBar.Start) ThreadBarCount
        FROM Frame, ThreadBar, FrameType, Thread
        WHERE Frame.FrameTypeId <> 3 AND Frame.FrameTypeId = FrameType.FrameTypeId
        AND Thread.ProcessThreadId = ThreadBar.ProcessThreadId
        AND ThreadBar.Start >= Frame.Start AND ThreadBar.Stop <= Frame.Stop
        GROUP BY FrameStart, ThreadBar.ProcessThreadId
    '''),
    'GameThreadLikeObject': (('CpuCapture', 'ScheduledObject'), '''
        SELECT * FROM ScheduledObject
        WHERE ProcessId = (SELECT GameProcessId FROM CpuCapture LIMIT 1) AND ObjectId != ProcessId
    '''),
    'FunctionStats': (('FunctionRecord', 'GameThreadLikeObject'), '''
        SELECT ObjectId AS FunctionAddress, SUM(InclusiveTime) InclusiveTime, SUM(ExclusiveTime) ExclusiveTime,
        SUM(ExclusiveCallCount) CallCount, SUM(ExclusiveSyscallCount) SyscallCount
        FROM FunctionRecord WHERE ScheduledObjectId IN (SELECT ObjectId FROM GameThreadLikeObject)
        GROUP BY ObjectId
    '''),
    'UnknownFunction': (('FunctionRecord', 'Function'), '''
        SELECT DISTINCT ObjectId AS FunctionAddress, ObjectName AS FunctionName FROM FunctionRecord
        WHERE ObjectTypeId = 6 AND ObjectId NOT IN (SELECT FunctionAddress FROM Function)
    '''),
    'SmallHotFunction': (('Function', 'FunctionStats'), '''
        SELECT Function.FunctionAddress, FunctionName, FunctionSize, CallCount, ExclusiveTime FROM Function
        JOIN FunctionStats ON Function.FunctionAddress = FunctionStats.FunctionAddress
        ORDER BY FunctionSize ASC, CallCount DESC, ExclusiveTime DESC
    '''),
    'FunctionHitCount': (('Function', 'HitCount'), '''
        SELECT FunctionAddress, SUM(HitCount) HitCount FROM Function, HitCount
        WHERE Address >= FunctionAddress AND Address < FunctionAddress + FunctionSize GROUP BY FunctionAddress
    '''),
    'SmallHotFunctionHitCount': (('Function', 'FunctionHitCount'), '''
        SELECT Function.FunctionAddress, FunctionName, FunctionSize, HitCount FROM Function
        JOIN FunctionHitCount ON Function.FunctionAddress = FunctionHitCount.FunctionAddress
        ORDER BY FunctionSize ASC, HitCount DESC
    '''),
    'UserMarkerStats': (('UserMarkerRecord', 'GameThreadLikeObject'), '''
        SELECT ObjectName AS UserMarkerName, SUM(InclusiveTime) InclusiveTime, SUM(ExclusiveTime) ExclusiveTime,
        SUM(ExclusiveCallCount) CallCount FROM UserMarkerRecord
        WHERE ScheduledObjectId IN (SELECT ObjectId FROM GameThreadLikeObject) GROUP BY ObjectName
    '''),
    'UserMarkerBarDelta': (('UserMarkerBar', 'UserMarkerBarPerformanceCounterDelta', 'PerformanceCounter'), '''
        SELECT UserMarkerBar.UserMarkerBarId, UserMarkerName, Start, Stop, StackLevel, PerformanceCounterName, Delta
        FROM UserMarkerBar, UserMarkerBarPerformanceCounterDelta, PerformanceCounter
        WHERE UserMarkerBar.UserMarkerBarId = UserMarkerBarPerformanceCounterDelta.UserMarkerBarId
        AND UserMarkerBarPerformanceCounterDelta.PerformanceCounterId = PerformanceCounter.PerformanceCounterId
        ORDER BY UserMarkerBar.UserMarkerBarId, Start
    '''),
    'UserMarkerBarDeltaPercentage': (('UserMarkerBar', 'UserMarkerBarPerformanceCounterDelta', 'PerformanceCounter'), '''
        SELECT UserMarkerBar.UserMarkerBarId, UserMarkerName, Start, Stop, StackLevel, PerformanceCounterName, Delta,
        round(Delta * 100.00 / CycleCount, 2) Percentage
        FROM UserMarkerBar, UserMarkerBarPerformanceCounterDelta, PerformanceCounter
        WHERE UserMarkerBar.UserMarkerBarId = UserMarkerBarPerformanceCounterDelta.UserMarkerBarId
        AND UserMarkerBarPerformanceCounterDelta.PerformanceCounterId = PerformanceCounter.PerformanceCounterId
        AND PerformanceCounter.IsCycleCount <> 0
        ORDER BY UserMarkerBar.UserMarkerBarId, Start
    '''),
    'SyscallBarVerbose': (('SyscallBar', 'Syscall', 'Process'), None),
}
VIEW_TABLES = {dependency for prerequisites, _ in VIEWS.values() for dependency in prerequisites
               if dependency not in VIEWS} | {'KernelObject'}


def write_views(db, tables, schema):
    available = set(tables)
    for name, (required, query) in VIEWS.items():
        if schema != 8 and not available.issuperset(required):
            continue
        if query is None:
            query = syscall_view('KernelObject' in available)
        db.execute(f'CREATE VIEW "{name}" AS {query.strip()}')
        available.add(name)
