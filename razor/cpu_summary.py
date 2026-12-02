"""Summarize observed CPU scheduling and complete frames in a Razor capture."""
from collections import Counter, defaultdict

DEFAULT_UTILIZATION_THRESHOLD = 90
WARNING_TYPES = (
    (1, 0, 'User core utilization',
     'Average utilization of the user cores is approaching maximum.\n\n'
     'The threshold for this warning indicates what percentage of average use to display this warning after.'),
    (4, 2, 'LibScePerf version unsupported',
     'The libScePerf used by a captured process is unsupported by the Razor version that made the capture. '
     'This tends to occur when the libScePerf version is newer than Razor.\n\n'
     'As a result, functionality from libScePerf (such as markers, custom frame sync) will be unavailable.'),
    (6, 2, 'Detected change in CPU frequency',
     'Switching CPU frequency during a capture may result in the loss of performance data.'),
    (7, 2, 'Application was suspended',
     'Suspending the application during a capture may result in the loss of performance data, '
     'and switching CPU frequency will not be detected.'),
)


def scheduler_kind(thread, kernel):
    if not thread:
        return 'unidentified_ticks'
    if thread.get('IsKernelIdle'):
        return 'idle_ticks'
    if thread['ProcessId'] != kernel:
        return 'user_ticks'
    return 'kernel_ticks' if 'IsKernelIdle' in thread else 'unidentified_ticks'


def core_percentages(totals):
    """PSP2Razor 1012B2E0 divides both busy categories by observed core time."""
    if totals['unidentified_ticks']:
        return dict(user_busy_percent=None, kernel_busy_percent=None, busy_percent=None)
    observed = sum(totals.values())
    user = totals['user_ticks'] / observed * 100.0 if observed else 0.0
    kernel = totals['kernel_ticks'] / observed * 100.0 if observed else 0.0
    return dict(user_busy_percent=user, kernel_busy_percent=kernel, busy_percent=user + kernel)


def user_core_utilization(tables):
    """Return the stock full-capture mean for Vita user cores 0–2."""
    capture, = tables['CpuCapture']
    kernel = capture['KernelProcessId']
    threads = {thread['ProcessThreadId']: thread for thread in tables.get('Thread', ())}
    totals = [Counter() for _ in range(3)]
    for bar in tables.get('ThreadBar', ()):
        core = bar['CpuCoreId']
        if not 0 <= core < len(totals):
            continue
        duration = bar['Stop'] - bar['Start']
        if duration < 0:
            return None
        totals[core][scheduler_kind(threads.get(bar.get('ProcessThreadId')), kernel)] += duration
    utilization = 0.0
    for core in totals:
        busy = core_percentages(core)['busy_percent']
        if busy is None:
            return None
        utilization += busy
    return utilization / len(totals)


def warning_definitions(threshold=DEFAULT_UTILIZATION_THRESHOLD, settings=None):
    types = {kind: dict(WarningTypeId=kind, Name=name, Description=description, Severity=severity,
                        Threshold=threshold if kind == 1 else 0, IsEnabled=True, HasThreshold=kind == 1)
             for kind, severity, name, description in WARNING_TYPES}
    for kind, rule in (settings or {}).items():
        types[kind]['Severity'] = rule['severity']
        types[kind]['IsEnabled'] = rule['enabled']
    return types


def evaluate_warnings(tables, capture_info, threshold=DEFAULT_UTILIZATION_THRESHOLD, *, settings=None):
    """Add schema-8 warning definitions and whole-capture warning rows."""
    types = warning_definitions(threshold, settings)
    tables['CpuCapture'][0]['ExportSchemaVersion'] = 8
    tables['WarningType'] = list(types.values())
    warnings = []
    report = {}

    def record(kind, fired, description, suggestion, required):
        configured = types[kind]
        # Stock applies enablement to the displayed summary. The native
        # schema preserves the condition result and the configured type.
        report[kind] = dict(type_id=kind, name=configured['Name'], severity=configured['Severity'],
                            enabled=configured['IsEnabled'], displayed=bool(fired and configured['IsEnabled']),
                            result='unavailable' if fired is None else 'triggered' if fired else 'clear')
        if fired is None:
            report[kind]['required'] = required
        elif fired:
            warnings.append(dict(WarningId=len(warnings) + 1, WarningTypeId=kind,
                                 Description=description, Suggestion=suggestion))

    # PSP2Razor 1019D860 appends the recorded capture-info warnings before
    # 100F8070 tests the scheduler-derived utilization warning.
    supported = capture_info.get('libsceperf_supported')
    lib_version = capture_info.get('libsceperf_version')
    record(4, None if supported is None else not supported,
           f'LibScePerf v{lib_version} is not supported. '
           'libScePerf functionality (markers, custom frame sync) will be unavailable.',
           'LibScePerf in use by the captured process is unsupported by the Razor version that made the capture.',
           'PSCI libScePerf support field')
    record(6, capture_info.get('cpu_frequency_changed'), 'Detected change in CPU frequency.\n',
           types[6]['Description'], 'PSCI v4 or later frequency-change field')
    record(7, capture_info.get('application_suspended'), 'Application was suspended.\n',
           types[7]['Description'], 'PSCI v5 application-suspend field')
    utilization = user_core_utilization(tables) if tables.get('ThreadBar') else None
    record(1, None if utilization is None else utilization >= threshold,
           f'User core utilization is at or exceeds {threshold}%',
           f'Average utilization of user cores has reached the specified threshold of {threshold}%. '
           'See <b>Hardware Summary</b> for details.', 'scheduler intervals with thread identities')
    report[1].update(utilization_percent=utilization, threshold=threshold)
    if warnings:
        tables['Warning'] = warnings
    return dict(capture_info_version=capture_info.get('version'), conditions=list(report.values()))


def window_arg(value):
    try:
        start, stop = (int(bound, 0) for bound in value.split(':'))
    except ValueError as error:
        raise ValueError('Expected START:STOP in capture-relative PA ticks') from error
    if not 0 <= start < stop:
        raise ValueError('Expected 0 <= START < STOP')
    return start, stop


def interval_ticks(ranges):
    total = end = 0
    for start, stop in sorted(ranges):
        total += max(0, stop - max(start, end))
        end = max(end, stop)
    return total


def thread_selected(thread, pid, tid):
    return ((pid is None or thread.get('ProcessId') == pid)
            and (tid is None or thread.get('ThreadId') == tid))


def thread_visibility(include, exclude):
    """Apply Occam's enabled include list before its per-process exclusions."""
    included, excluded = defaultdict(set), defaultdict(set)
    for pairs, index in ((include, included), (exclude, excluded)):
        for pid, tid in pairs:
            index[pid].add(tid)

    def visible(thread):
        pid, tid = thread.get('ProcessId'), thread.get('ThreadId')
        return tid in included[pid] if pid in included else tid not in excluded.get(pid, ())

    return visible


def thread_filter(tid, include_threads, exclude_threads):
    include, exclude = sorted(set(include_threads)), sorted(set(exclude_threads))
    if not include and not exclude:
        return None, None
    if tid is not None:
        raise ValueError('Thread visibility filters and --tid focus are separate modes')
    return dict(include=include, exclude=exclude), thread_visibility(include, exclude)


def syscall_intervals(tables, threads, window, pid, tid, *, visible=None):
    start, stop = window if window is not None else (0, (1 << 64) - 1)
    for bar in tables.get('SyscallBar', ()):
        thread = threads.get(bar.get('ProcessThreadId'))
        if thread is None or not thread_selected(thread, pid, tid):
            continue
        if visible is not None and not visible(thread):
            continue
        first, last = max(start, bar['Start']), min(stop, bar['Stop'])
        if first < last:
            yield bar, thread, first, last


def syscall_summary(tables, window, pid, tid, *, visible=None):
    """Rank intersecting syscall intervals by syscall and physical thread."""
    threads = {row['ProcessThreadId']: row for row in tables.get('Thread', ())}
    names = {row['SyscallId']: row.get('SyscallName') for row in tables.get('Syscall', ())}
    grouped = defaultdict(Counter)
    for bar, _, first, last in syscall_intervals(tables, threads, window, pid, tid, visible=visible):
        row = grouped[bar['ProcessThreadId'], bar['SyscallId']]
        row['duration_ticks'] += last - first
        row['calls'] += 1

    # PSP2Razor 101A0400 supplies PA range length as the runtime
    # denominator. 100FB830 only increments counts for positive overlap.
    extent = window[1] - window[0] if window is not None else tables['CpuCapture'][0].get('CaptureLength')
    if extent is None:
        extent = max((row['Stop'] for row in tables.get('ThreadBar', ())), default=0)
    calls = sum(row['calls'] for row in grouped.values())
    total_ticks = sum(row['duration_ticks'] for row in grouped.values())
    rows = []
    for (owner, syscall), data in sorted(grouped.items()):
        thread = threads[owner]
        rows.append(dict(syscall_id=syscall, name=names.get(syscall), pid=thread['ProcessId'],
                         tid=thread['ThreadId'], thread_name=thread.get('ThreadName'),
                         runtime_percent=data['duration_ticks'] / extent * 100.0 if extent else 0.0,
                         call_percent=data['calls'] / calls * 100.0, **data))
    return dict(range_ticks=extent, calls=calls, duration_ticks=total_ticks,
                by_runtime=sorted(rows, key=lambda row: -row['duration_ticks'])[:10],
                by_calls=sorted(rows, key=lambda row: -row['calls'])[:10])


def process_object_names(tables):
    objects = defaultdict(set)
    for row in tables.get('KernelObject', ()):
        if name := row.get('KernelObjectName'):
            objects[row['ProcessId'], row['KernelObjectId']].add(name)
    return {key: next(iter(names)) for key, names in objects.items() if len(names) == 1}


def syscall_object_labels(bar, process, arg_count, objects):
    labels = dict(ReturnValueKernelObject=objects.get((process, bar.get('ReturnValue'))))
    for index in range(4):
        value = bar.get(f'ArgValue{index}')
        labels[f'ArgValueKernelObject{index}'] = (objects.get((process, value))
                                                if arg_count is not None and index < arg_count else None)
    return labels


def syscall_search(tables, query, window, pid, tid, *, visible=None):
    """Find saved calls by name or schema SyscallId, with verbose labels."""
    threads = {row['ProcessThreadId']: row for row in tables.get('Thread', ())}
    calls = {row['SyscallId']: row for row in tables.get('Syscall', ())}
    objects = process_object_names(tables)

    try:
        identifier = int(query, 0)
    except ValueError:
        identifier = None
    matches = []
    for bar, thread, first, last in syscall_intervals(tables, threads, window, pid, tid, visible=visible):
        syscall = bar['SyscallId']
        signature = calls.get(syscall, {})
        name = signature.get('SyscallName')
        if syscall != identifier and name != query:
            continue
        process = thread['ProcessId']
        count = signature.get('ArgCount')
        record = dict(bar, SyscallName=name, ProcessId=process, ThreadId=thread['ThreadId'],
                      ThreadName=thread.get('ThreadName'), ArgCount=count, ReturnType=signature.get('ReturnType'),
                      selected_start_ticks=first, selected_stop_ticks=last,
                      **syscall_object_labels(bar, process, count, objects))
        for index in range(4):
            record[f'Arg{index}'] = signature.get(f'Arg{index}')
        matches.append(record)
    matches.sort(key=lambda row: (row['Start'], row['SyscallBarId']))
    return dict(query=query, range=window, pid=pid, tid=tid, matches=matches)


def marker_search(tables, query, window, pid, tid, order='time', limit=None, *,
                  include_threads=(), exclude_threads=()):
    """Find saved marker bars and optionally order them by full span."""
    filters, visible = thread_filter(tid, include_threads, exclude_threads)
    owners = {(row.get('ObjectTypeId'), row['ObjectId']): dict(row) for row in tables.get('ScheduledObject', ())}
    for kind, table, key, name in (
        (2, 'Process', 'ProcessId', 'ProcessName'),
        (3, 'Thread', 'ProcessThreadId', 'ThreadName'),
        (4, 'Fiber', 'ProcessFiberId', 'FiberName'),
        (5, 'Ult', 'ProcessUltId', 'UltName'),
    ):
        for row in tables.get(table, ()):
            owner = owners.setdefault((kind, row[key]), {})
            owner.update(row)
            if name in row:
                owner['ObjectName'] = row[name]

    start, stop = window if window is not None else (0, (1 << 64) - 1)
    matches = []
    for bar in tables.get('UserMarkerBar', ()):
        if bar.get('UserMarkerName') != query:
            continue
        begin, end = bar['Start'], bar['Stop']
        # Occam tests the two original bar endpoints against the selected
        # window, then orders the matching bars by their full duration.
        if begin >= stop or end <= start:
            continue
        kind = bar['ScheduledObjectTypeId']
        owner = owners.get((kind, bar['ScheduledObjectId']), {})
        if not thread_selected(owner, pid, tid):
            continue
        # The SDK's filtered marker finder searches physical thread vectors.
        if visible is not None and (kind != 3 or owner.get('ThreadId') is None or not visible(owner)):
            continue
        matches.append(dict(bar, ObjectName=owner.get('ObjectName'), ProcessId=owner.get('ProcessId'),
                            ThreadId=owner.get('ThreadId'), duration_ticks=end - begin,
                            selected_start_ticks=max(start, begin), selected_stop_ticks=min(stop, end)))
    matches.sort(key=lambda row: (row['Start'], row['UserMarkerBarId']))
    if order == 'longest':
        matches.sort(key=lambda row: -row['duration_ticks'])
    result = dict(query=query, range=window, pid=pid, tid=tid, order=order, matches=matches[:limit])
    if filters:
        result['thread_filter'] = filters
    return result


def frames_in_range(tables, clock, start, stop, *, whole_capture=False):
    names = {row['FrameTypeId']: row['FrameTypeName'] for row in tables.get('FrameType', ())}
    counts = Counter()
    frames = defaultdict(list)
    for row in tables.get('Frame', ()):
        kind = row['FrameTypeId']
        if kind == 3:  # Stock excludes the synthetic Dummy Sync stream.
            continue
        counts[kind] += 1
        begin, end = row['Start'], row['Stop']
        if start <= begin <= end <= stop:
            frames[kind].append(dict(id=row['FrameId'], start_ticks=begin, stop_ticks=end,
                                     duration_ticks=end - begin,
                                     fps=clock / (end - begin) if clock and end > begin else None))
    for kind, rows in sorted(frames.items()):
        rows.sort(key=lambda row: (row['start_ticks'], row['id']))
        # 100F8890 uses the full stream extent for the unselected view and
        # the sum of complete frame durations for a selected range.
        duration = (rows[-1]['stop_ticks'] - rows[0]['start_ticks'] if whole_capture
                    else sum(row['duration_ticks'] for row in rows))
        shortest = min(rows if whole_capture else reversed(rows), key=lambda row: row['duration_ticks'])
        longest = sorted((row for row in rows if row is not shortest),
                         key=lambda row: -row['duration_ticks'])[:10]
        nearest = min(rows, key=lambda row: abs(row['duration_ticks'] - duration // len(rows)))
        yield dict(type_id=kind, type=names.get(kind), count=len(rows), capture_count=counts[kind],
                   duration_ticks=duration, shortest=shortest, longest=longest,
                   mean_duration_ticks=duration / len(rows), nearest_to_mean=nearest,
                   mean_fps=clock * len(rows) / duration if clock and duration else None)


def summarize(tables, window=None, pid=None, tid=None, *, thread_order='runtime',
              include_threads=(), exclude_threads=()):
    filters, visible = thread_filter(tid, include_threads, exclude_threads)
    capture, = tables['CpuCapture']
    threads = {row['ProcessThreadId']: row for row in tables.get('Thread', ())}
    processes = {row['ProcessId']: row for row in tables.get('Process', ())}
    bars = tables.get('ThreadBar', ())
    clock = capture.get('ClockRate')
    vita = capture.get('PlatformName') == 'PSP2'
    kernel = capture.get('KernelProcessId', 0x10005 if vita else None)
    game = capture.get('GameProcessId')
    process_types = {game: 'captured', kernel: 'kernel'}
    if window is None:
        last_bar = max((row['Stop'] for row in bars), default=0)
        last_frame = max((row['Stop'] for row in tables.get('Frame', ())), default=0)
        start, stop = 0, max(capture.get('CaptureLength') or 0, last_bar, last_frame)
    else:
        start, stop = window

    times = defaultdict(Counter)
    core_spans = defaultdict(list)
    activity = defaultdict(Counter)
    thread_cores = defaultdict(set)
    idle_first_run = {}
    for bar in bars:
        core, owner = bar['CpuCoreId'], bar.get('ProcessThreadId')
        thread = threads.get(owner)
        if thread and thread.get('IsKernelIdle'):
            run = bar['Start'], core
            if owner not in idle_first_run or run < idle_first_run[owner]:
                idle_first_run[owner] = run
        first, last = max(start, bar['Start']), min(stop, bar['Stop'])
        if first >= last:
            continue
        span = last - first
        core_spans[core].append((first, last))
        if not thread:
            times[core]['unidentified_ticks'] += span
            continue
        if not thread_selected(thread, pid, tid) or (visible is not None and not visible(thread)):
            times[core]['filtered_ticks'] += span
            continue
        times[core][scheduler_kind(thread, kernel)] += span
        activity[owner]['scheduled_ticks'] += span
        activity[owner]['observed_runs'] += 1
        activity[owner]['run_starts'] += bar['Start'] >= start
        thread_cores[owner].add(core)

    core_count = 4 if vita else max((row.get('CpuCoreCount') or 0 for row in processes.values()), default=0)
    groups = ('user_ticks', 'kernel_ticks', 'idle_ticks', 'filtered_ticks', 'unidentified_ticks')
    cores = []
    for core in sorted(set(range(core_count)) | core_spans.keys()):
        detail = {group: times[core][group] for group in groups}
        observed = sum(detail.values())
        covered = interval_ticks(core_spans[core])
        identified = observed - detail['unidentified_ticks']
        busy = detail['user_ticks'] + detail['kernel_ticks']
        role = ('system' if core == 3 else 'user') if vita and 0 <= core <= 3 else None
        cores.append(dict(core=core, role=role, **detail, observed_ticks=observed, busy_ticks=busy,
                          **core_percentages(times[core]), covered_ticks=covered, overlap_ticks=observed - covered,
                          coverage=covered / (stop - start) if stop > start else None,
                          observed_busy_percent=100 * busy / identified if identified else None))

    grouped = defaultdict(Counter)
    process_cores = defaultdict(set)
    process_idle = defaultdict(Counter)
    thread_rows = []
    ordered_by = 'scheduled_ticks' if thread_order == 'runtime' else 'run_starts'
    total = sum(data['scheduled_ticks'] for data in activity.values())
    for owner, data in sorted(activity.items(), key=lambda item: (-item[1][ordered_by], item[0])):
        thread = threads[owner]
        process = thread['ProcessId']
        grouped[process].update(data)
        grouped[process]['active_threads'] += 1
        process_cores[process].update(thread_cores[owner])
        idle_scope = None
        if vita and process == kernel:
            if owner in idle_first_run:
                idle_scope = 'system' if idle_first_run[owner][1] == 3 else 'user'
                process_idle[process][idle_scope] += data['scheduled_ticks']
            elif 'IsKernelIdle' not in thread:
                process_idle[process]['unknown'] += data['scheduled_ticks']
        thread_rows.append(dict(pid=process, tid=thread['ThreadId'], name=thread.get('ThreadName'),
                                process_type=process_types.get(process, 'other'), kernel_idle_scope=idle_scope,
                                cores=sorted(thread_cores[owner]),
                                scheduled_share_percent=data['scheduled_ticks'] / total * 100.0,
                                **data))
    process_rows = []
    for key, data in sorted(grouped.items(), key=lambda item: (-item[1]['scheduled_ticks'], item[0])):
        row = dict(pid=key, name=processes.get(key, {}).get('ProcessName'),
                   process_type=process_types.get(key, 'other'),
                   cores=sorted(process_cores[key]), core_count=len(process_cores[key]),
                   scheduled_share_percent=data['scheduled_ticks'] / total * 100.0, **data)
        if vita and key == kernel:
            idle = process_idle[key]
            row.update(kernel_user_idle_ticks=idle['user'], kernel_system_idle_ticks=idle['system'],
                       kernel_active_ticks=data['scheduled_ticks'] - sum(idle.values()))
            if idle['unknown']:
                row['kernel_unclassified_ticks'] = idle['unknown']
        process_rows.append(row)
    # PSP2Razor 100F8070 averages percentages, giving an empty core zero.
    core_usage = {}
    if vita:
        for role in ('user', 'system'):
            values = [core['busy_percent'] for core in cores if core['role'] == role]
            core_usage[role] = (sum(values) / len(values)) if None not in values else None
    summary = dict(start_ticks=start, stop_ticks=stop, clock_hz=clock, pid=pid, tid=tid, cores=cores,
                   core_usage_percent=core_usage, total_scheduled_ticks=total, thread_order=thread_order,
                   processes=process_rows, threads=thread_rows,
                   frames=list(frames_in_range(tables, clock, start, stop, whole_capture=window is None)))
    if tables.get('SyscallBar'):
        summary['syscalls'] = syscall_summary(tables, window, pid, tid, visible=visible)
    if filters:
        summary['thread_filter'] = filters
    return summary


def reverse_hierarchy(tables, query, *, marker=False):
    table = 'UserMarkerRecord' if marker else 'FunctionRecord'
    key, parent_key = table + 'Id', 'Parent' + table + 'Id'
    rows = {row[key]: row for row in tables.get(table, ())}
    if not rows:
        raise ValueError(f'This capture has no {table} hierarchy')
    address = None
    if not marker:
        try:
            address = int(query, 0)
        except ValueError:
            pass
    scoped_types = {7} if marker else {6}
    occurrences = []
    for identifier, row in rows.items():
        if row['ObjectTypeId'] not in scoped_types or (row['ObjectName'] != query and row['ObjectId'] != address):
            continue
        parents, visited = [], {identifier}
        parent = row.get(parent_key)
        while parent:
            if parent in visited or parent not in rows:
                raise ValueError(f'Invalid parent chain for {table} {identifier}')
            visited.add(parent)
            ancestor = rows[parent]
            parents.append({name: ancestor[name] for name in ('ObjectId', 'ObjectTypeId', 'ObjectName')})
            parent = ancestor.get(parent_key)
        occurrences.append(dict(record=row, callers=parents))
    return dict(query=query, table=table, occurrences=occurrences)
