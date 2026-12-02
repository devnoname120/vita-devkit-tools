#!/usr/bin/env python3
"""Export saved RZR CPU events and convert Razor schema-5 and schema-8 exports."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from contextlib import closing, nullcontext
import csv
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
from shutil import copyfileobj
import sqlite3
from struct import unpack_from
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import monotonic
import xml.etree.ElementTree as ET

from cpu_archive import sampling_time_metadata
from cpu_summary import DEFAULT_UTILIZATION_THRESHOLD, evaluate_warnings, warning_definitions
from cpu_trace import (CPU_CYCLE_QUARTER_PA_TICKS, DECLARED_CPU_CLOCK_RATES, KERNEL_PID, PA_CLOCK_HZ,
                       valid_pa_quarter_ticks)
from occam_cli import (command_parser, diagnostic, parse_presentation, pause_before_exit, phase_time, presentation,
                       show_version, trace_parameters)
from occam_schema import add_export_documentation, default_performance_counters
from occam_views import VIEWS, VIEW_TABLES, write_views
from rzr import CPU, CPU_FRAME_TYPES, GPU, GPU_TRACE, Document


SCHEMA_VERSION = 8
SUPPORTED_SCHEMAS = (5, 8)
UINT64 = (1 << 64) - 1
UINT32 = (1 << 32) - 1
SYSCALL_ID_OFFSET = 0x75
SYSCALL_ID_MASK = 0x913bd57f
OBJECT_TYPES = ('None', 'All Processes', 'Process', 'Thread', 'Fiber', 'ULT',
                'Function', 'User Marker', 'Function Marker', 'Other')
THREAD_INCIDENTS = ('Running', 'Preempted', 'Sleep', 'Exited', 'Wait', 'None', 'Preempt', 'Owe Preempt',
                    'Turnstile', 'Sleep Q', 'Sleep Q Timeout', 'Relinquish', 'Need Reschedule', 'Idle',
                    'Interrupt Wait', 'Suspend', 'Remote Preempt', 'Remote Wake Idle')
FIBER_ULT_INCIDENTS = ('Unknown', 'Initialize', 'Start', 'Stop', 'Finalize', 'Create', 'Start From Initialized',
                       'Start From Executable', 'Yield', 'Wait', 'Wait Complete', 'Exit', 'Joined', 'Unknown', 'Unknown')
CAPTURE_TABLES = ('CpuCapture', 'StaticAnalysisCapture')
CAPTURE_FIELDS = ('ExportSchemaVersion sCaptureTitle sExecutablePath SessionKey CaptureId sCaptureFilePath '
                  'CaptureFileSize CaptureFileCreationTime CaptureAppVersion sComputerName sUserName '
                  'sPlatformName CaptureLength KernelProcessId GameProcessId ClockRate CpuClockRate')
# Prefix s = text, b = bool. Ids and addresses use hexadecimal in XML, all numeric SQLite fields are INTEGER.
# Column order matches Razor schema 8; PRIMARY_KEYS lists tables whose primary key is not the first column.
FIELDS = {
    'CpuCapture': CAPTURE_FIELDS,
    'StaticAnalysisCapture': CAPTURE_FIELDS,
    'PerformanceCounter': 'PerformanceCounterId sPerformanceCounterName sPrecision bIsCycleCount',
    'WarningType': 'WarningTypeId sName sDescription Severity Threshold bIsEnabled bHasThreshold',
    'Warning': 'WarningId WarningTypeId sDescription sSuggestion',
    'HitCount': 'Address HitCount',
    'ObjectType': 'ObjectTypeId sObjectTypeName',
    'FrameType': 'FrameTypeId sFrameTypeName',
    'FiberUltIncident': 'FiberUltIncidentId sFiberUltIncidentName',
    'ThreadIncident': 'ThreadIncidentId sThreadIncidentName',
    'Syscall': 'SyscallId sSyscallName ArgCount sReturnType sArg0 sArg1 sArg2 sArg3',
    'Module': 'ModuleId sModuleName sModulePath ModuleTime sPrxName PrxVersion',
    'ModuleSource': 'ModuleSourceId ModuleId sSourceFileName',
    'Function': 'FunctionAddress ModuleId sFunctionName FunctionSize sSourceFileName',
    'FunctionSource': 'FunctionSourceId FunctionAddress sSourceFileName LineNumber LineAddress',
    'Frame': 'Start Stop FrameId FrameTypeId',
    'ScheduledObject': 'ObjectId ObjectTypeId ProcessId sObjectName',
    'Process': 'ProcessId sProcessName CpuCoreCount',
    'Thread': 'ProcessThreadId ProcessId ThreadId sThreadName bIsKernelIdle',
    'Fiber': 'ProcessFiberId ProcessId FiberId sFiberName',
    'Ult': 'ProcessUltId ProcessId UltId sUltName',
    'ThreadBar': ('Start Stop ThreadBarId ProcessThreadId CpuCoreId StartThreadIncidentPriority '
                  'StartThreadIncidentId StopThreadIncidentId'),
    'FiberBar': 'Start Stop ProcessThreadId StartFiberUltIncidentId StopFiberUltIncidentId FiberBarId ProcessFiberId',
    'UltBar': 'Start Stop ProcessThreadId StartFiberUltIncidentId StopFiberUltIncidentId UltBarId ProcessUltId',
    'KernelObject': 'ProcessKernelObjectId ProcessId KernelObjectId sKernelObjectName',
    'SyscallBar': 'Start Stop SyscallBarId ProcessThreadId SyscallId ReturnValue ArgValue0 ArgValue1 ArgValue2 ArgValue3',
    'ThreadPriorityChange': 'ThreadPriorityChangeId ProcessThreadId TimeStamp NewPriority OldPriority',
    'UserMarkerBar': 'Start Stop UserMarkerBarId sUserMarkerName ScheduledObjectTypeId ScheduledObjectId StackLevel CycleCount',
    'UserMarkerBarPerformanceCounterDelta': 'UserMarkerBarPerformanceCounterDeltaId UserMarkerBarId PerformanceCounterId Delta',
    'UserMarkerRecord': ('UserMarkerRecordId ParentUserMarkerRecordId sObjectName ObjectTypeId ObjectId '
                         'ScheduledObjectTypeId ScheduledObjectId InclusiveTime ExclusiveTime InclusiveCallCount '
                         'ExclusiveCallCount InclusiveClusterSwitchCount ExclusiveClusterSwitchCount '
                         'InclusiveContextSwitchCount ExclusiveContextSwitchCount'),
    'FunctionRecord': ('FunctionRecordId ParentFunctionRecordId sObjectName ObjectTypeId ObjectId '
                       'ScheduledObjectTypeId ScheduledObjectId InclusiveTime ExclusiveTime InclusiveCallCount '
                       'ExclusiveCallCount InclusiveSyscallCount ExclusiveSyscallCount InclusiveInterruptCount '
                       'ExclusiveInterruptCount InclusiveHitCount ExclusiveHitCount'),
    'TableDocumentation': 'sTableName sDescription',
    'FieldDocumentation': 'FieldDocumentationId sTableName sFieldName sDescription',
}
PRIMARY_KEYS = {
    'CpuCapture': 'CaptureId',
    'StaticAnalysisCapture': 'CaptureId',
    'Frame': 'FrameId',
    'ThreadBar': 'ThreadBarId',
    'FiberBar': 'FiberBarId',
    'UltBar': 'UltBarId',
    'SyscallBar': 'SyscallBarId',
    'UserMarkerBar': 'UserMarkerBarId',
}
DOC_TABLES = ('TableDocumentation', 'FieldDocumentation')
XML_GROUPS = {name + 's' for name in FIELDS}
HEX_FIELDS = {'SessionKey', 'ReturnValue', 'ArgValue0', 'ArgValue1', 'ArgValue2', 'ArgValue3'}

# XML hierarchy for groups that aren't immediate children of the capture.
PARENTS = {
    'ModuleSource': ('Module', 'ModuleId'),
    'Function': ('Module', 'ModuleId'),
    'FunctionSource': ('Function', 'FunctionAddress'),
    'Thread': ('Process', 'ProcessId'),
    'KernelObject': ('Process', 'ProcessId'),
    'Fiber': ('Process', 'ProcessId'),
    'Ult': ('Process', 'ProcessId'),
    'ThreadBar': ('Thread', 'ProcessThreadId'),
    'SyscallBar': ('Thread', 'ProcessThreadId'),
    'ThreadPriorityChange': ('Thread', 'ProcessThreadId'),
    'FiberBar': ('Thread', 'ProcessThreadId'),
    'UltBar': ('Thread', 'ProcessThreadId'),
    'UserMarkerBarPerformanceCounterDelta': ('UserMarkerBar', 'UserMarkerBarId'),
    'FunctionRecord': ('FunctionRecord', 'ParentFunctionRecordId'),
    'UserMarkerRecord': ('UserMarkerRecord', 'ParentUserMarkerRecordId'),
}


def columns(table):
    for field in FIELDS[table].split():
        if field[0] in 'sb':
            yield field[1:], field[0]
        else:
            kind = 'x' if field.endswith(('Id', 'Address')) or field in HEX_FIELDS else 'd'
            yield field, kind


def primary_key(table):
    return PRIMARY_KEYS.get(table) or next(columns(table))[0]


def as_uint(text, base):
    value = int(text, base)
    if not 0 <= value <= UINT64:
        raise ValueError(f'Unsigned value out of range: {text}')
    return value


def decode_xml(table, attributes):
    row = {}
    types = dict(columns(table))
    if set(attributes).difference(types):
        raise ValueError(f'Unknown {table} fields: {", ".join(sorted(set(attributes).difference(types)))}')
    for name, value in attributes.items():
        kind = types[name]
        if kind == 's':
            row[name] = value
        elif kind == 'b':
            if value.lower() not in ('true', 'false', '1', '0'):
                raise ValueError(f'Invalid {table}.{name} boolean {value!r}')
            row[name] = value.lower() in ('true', '1')
        else:
            row[name] = as_uint(value, 16 if kind == 'x' else 10)
    return row


def encode_xml(table, row):
    encoded = {}
    for name, kind in columns(table):
        if name in row and row[name] is not None:
            value = row[name]
            encoded[name] = (hex(value) if kind == 'x' else
                             str(bool(value)) if kind == 'b' else str(value))
    return encoded


def read_xml(path):
    root = ET.parse(path).getroot()
    captures = [node for node in root if node.tag in CAPTURE_TABLES]
    if root.tag != 'RazorExport' or len(captures) != 1:
        raise ValueError('Expected a Razor XML export with one CPU or static analysis capture')
    tables = defaultdict(list)
    capture, = captures
    for node in capture.iter():
        if node.tag in FIELDS:
            tables[node.tag].append(decode_xml(node.tag, node.attrib))
        elif node.attrib or (not len(node) and node.tag not in XML_GROUPS):
            raise ValueError(f'Unknown Razor XML element {node.tag}')
    docs = root.find('ExportDocumentation')
    if docs is not None:
        for node in docs.findall('ElementDocumentation'):
            tables['TableDocumentation'].append(dict(TableName=node.attrib['ElementName'],
                                                     Description=node.attrib['Description']))
            for field in node.findall('AttributeDocumentation'):
                a = field.attrib
                tables['FieldDocumentation'].append(
                    dict(FieldDocumentationId=as_uint(a['FieldDocumentationId'], 16),
                         TableName=a['ElementName'], FieldName=a['AttributeName'], Description=a['Description']))
    return dict(tables)


def read_sqlite(path):
    tables = {}
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        available = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table in FIELDS.keys() & available:
            fields = dict(columns(table))
            cursor = db.execute(f'SELECT * FROM "{table}"')
            names = [column[0] for column in cursor.description]
            if set(names).difference(fields):
                raise ValueError(f'Unknown {table} columns: {", ".join(sorted(set(names).difference(fields)))}')
            tables[table] = [
                {name: (value & UINT64 if isinstance(value, int) else value)
                 for name, value in zip(names, record) if value is not None}
                for record in cursor
            ]
    return tables


def write_xml(tables, output, *, stock_context_bars=False):
    root = ET.Element('RazorExport', {
        'xmlns:xsi': 'http://www.w3.org/2001/XMLSchema-instance',
        'xsi:noNamespaceSchemaLocation': 'RazorExport.xsd',
    })
    capture_kind, header = capture_header(tables)
    parents = PARENTS
    empty_fibers = set()
    if stock_context_bars:
        if capture_kind != 'CpuCapture':
            raise ValueError('Stock XML context bars require a CPU capture')
        # PSP2Razor's XML visitor (102C8030) skips children of Ult nodes.
        # The retained SDK exports place each FiberBar under its Fiber.
        tables = {name: rows for name, rows in tables.items() if name != 'UltBar'}
        parents = dict(PARENTS, FiberBar=('Fiber', 'ProcessFiberId'))
        empty_fibers = {row['ProcessFiberId'] for row in tables.get('Fiber', ()) if row.get('SavedFiberName') == ''}
    capture = ET.SubElement(root, capture_kind, encode_xml(capture_kind, header))
    nodes = {}
    for table, rows in tables.items():
        if table in (*CAPTURE_TABLES, *DOC_TABLES):
            continue
        key = primary_key(table)
        for row in rows:
            address = table, row[key]
            if address in nodes:
                raise ValueError(f'Duplicate {table} key {row[key]}')
            if table == 'Fiber' and row[key] in empty_fibers:
                row = dict(row, FiberName='')
            elif (table == 'ScheduledObject' and row[key] in empty_fibers
                  and row.get('ObjectTypeId') == 4):
                row = dict(row, ObjectName='')
            nodes[address] = ET.Element(table, encode_xml(table, row))
    groups = {}
    for table in FIELDS:
        if table in (*CAPTURE_TABLES, *DOC_TABLES):
            continue
        key = primary_key(table)
        for row in tables.get(table, ()):
            current = nodes[table, row[key]]
            parent = capture
            if table == 'UserMarkerBar':
                owner_table = {3: 'Thread', 4: 'Fiber', 5: 'Ult'}.get(row['ScheduledObjectTypeId'])
                parent = nodes.get((owner_table, row['ScheduledObjectId']), capture)
            elif table in parents:
                parent_table, parent_key = parents[table]
                if parent_table != table or row[parent_key]:
                    parent = nodes.get((parent_table, row[parent_key]))
                    if parent is None:
                        raise ValueError(f'{table} {row[key]} refers to a missing {parent_table}')
                    if current is parent:
                        raise ValueError(f'{table} {row[key]} is its own parent')
            name = table + 's'
            group = groups.get((parent, name))
            if group is None:
                group = groups[parent, name] = ET.SubElement(parent, name)
            group.append(current)
    if len(nodes) + 1 != sum(node.tag in FIELDS for node in capture.iter()):
        raise ValueError('Razor export has a cycle in its record hierarchy')
    if tables.get('TableDocumentation'):
        docs = ET.SubElement(root, 'ExportDocumentation')
        doc_nodes = {row['TableName']: ET.SubElement(
            docs, 'ElementDocumentation', ElementName=row['TableName'], Description=row['Description'])
            for row in tables['TableDocumentation']}
        for row in tables.get('FieldDocumentation', ()):
            if row['TableName'] in doc_nodes and row['TableName'] not in DOC_TABLES:
                ET.SubElement(doc_nodes[row['TableName']], 'AttributeDocumentation',
                              FieldDocumentationId=hex(row['FieldDocumentationId']), ElementName=row['TableName'],
                              AttributeName=row['FieldName'], Description=row['Description'])
    output.write(b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n')
    ET.ElementTree(root).write(output, encoding='utf-8', xml_declaration=False)


def signed(value):
    return value - (1 << 64) if isinstance(value, int) and value >= (1 << 63) else value


def write_sqlite(tables, path, ddl=None):
    # Build the DB off-path so an invalid input cannot leave a partial export.
    # link() publishes it exclusively on the same filesystem.
    # Close temporary files before sqlite3.connect() / os.link() for Windows compatibility.
    work_file = NamedTemporaryFile(dir=path.parent, prefix='.occam-', suffix='.sqlite', delete=False)
    work_path = Path(work_file.name)
    work_file.close()
    try:
        with closing(sqlite3.connect(work_path)) as db, db:
            created = set()
            for table, rows in tables.items():
                types = list(columns(table))
                names = [name for name, kind in types if any(name in row for row in rows)]
                if not names:
                    continue
                if table in VIEW_TABLES:
                    names = [name for name, _ in types]
                decl = ', '.join(
                    f'"{name}" {"TEXT" if kind == "s" else "INTEGER"}'
                    for name, kind in types if name in names)
                key = primary_key(table)
                db.execute(f'CREATE TABLE "{table}" ({decl}, PRIMARY KEY ("{key}"))')
                quoted = ', '.join(f'"{name}"' for name in names)
                params = ', '.join('?' for _ in names)
                db.executemany(f'INSERT INTO "{table}" ({quoted}) VALUES ({params})',
                               (tuple(signed(row.get(name)) for name in names) for row in rows))
                created.add(table)
            schema = next((header.get('ExportSchemaVersion') for table in CAPTURE_TABLES
                           for header in tables.get(table, ())), None)
            write_views(db, created, schema)
        if ddl is None:
            os.link(work_path, path)
            return
        script_file = NamedTemporaryFile(dir=ddl.parent, prefix='.occam-', suffix='.sql',
                                         mode='w', encoding='utf-8', delete=False)
        script_path = Path(script_file.name)
        try:
            with script_file, closing(sqlite3.connect(work_path)) as db:
                for statement in db.iterdump():
                    script_file.write(statement + '\n')
            os.link(work_path, path)
            try:
                os.link(script_path, ddl)
            except OSError:
                # Roll back our database if publishing the companion file fails.
                try:
                    if path.samefile(work_path):
                        path.unlink()
                except FileNotFoundError:
                    pass
                raise
        finally:
            script_path.unlink(missing_ok=True)
    finally:
        work_path.unlink(missing_ok=True)


def write_schema(output):
    output.write(f'Razor CPU export schemas {", ".join(map(str, SUPPORTED_SCHEMAS))}\n\n')
    encoding = {'s': 'SQLite TEXT, XML string', 'x': 'SQLite INTEGER, XML hexadecimal',
                'd': 'SQLite INTEGER, XML decimal', 'b': 'SQLite INTEGER, XML boolean'}
    for table in FIELDS:
        output.write(f'{table}\n')
        pk = primary_key(table)
        for name, kind in columns(table):
            key = ' (primary key)' if name == pk else ''
            output.write(f'  {name} [{encoding[kind]}]{key}\n')
        if table in PARENTS:
            parent, field = PARENTS[table]
            output.write(f'  XML parent {parent} via {field}\n')
        output.write('\n')
    output.write('SQLite views\n')
    for name, (required, _) in VIEWS.items():
        output.write(f'  {name} ({", ".join(required)})\n')


def save_archive(source, destination):
    with source.open('rb') as reader:
        if reader.read(4) != b'rzrA':
            raise ValueError('save-as requires a native RZR capture')
        reader.seek(0)
        with mmap.mmap(reader.fileno(), 0, access=mmap.ACCESS_READ) as data:
            document = Document(data)
            if not any(document.find(tag) for tag in (CPU, GPU, GPU_TRACE)):
                raise ValueError('save-as requires a native CPU or GPU capture section')
        with NamedTemporaryFile(dir=destination.parent, prefix='.occam-') as writer:
            copyfileobj(reader, writer)
            writer.flush()
            os.link(writer.name, destination)


def capture_header(tables):
    captures = [(kind, row) for kind in CAPTURE_TABLES for row in tables.get(kind, ())]
    if len(captures) != 1 or captures[0][1].get('ExportSchemaVersion') not in SUPPORTED_SCHEMAS:
        raise ValueError('Expected one Razor CPU or static analysis export of schema 5 or 8')
    return captures[0]


def export_capture(tables):
    return capture_header(tables)[1]


def schema_catalog(path, table):
    with path.open('rb') as stream:
        is_database = stream.read(16) == b'SQLite format 3\0'
    tables = (read_sqlite if is_database else read_xml)(path)
    export_capture(tables)
    key = primary_key(table)
    return {row[key]: row for row in tables.get(table, [])}


def syscall_schema_id(nid):
    # PSP2Razor 102A3CD0 / 102A3D00 use this ID in both tables.
    return ((nid + SYSCALL_ID_OFFSET) & UINT32) ^ SYSCALL_ID_MASK


def stock_syscall_projection(tables, catalog):
    """Use the supplied SDK definition map for stock syscall identities."""
    unknown = syscall_schema_id(0)
    if unknown not in catalog:
        raise ValueError('Stock syscall projection requires a catalog with the NID-zero Unknown row')
    projected = dict(tables, Syscall=list(catalog.values()))
    missing = Counter()
    if 'SyscallBar' in tables:
        bars = []
        for row in tables['SyscallBar']:
            identifier = row['SyscallId']
            if identifier not in catalog:
                nid = ((identifier ^ SYSCALL_ID_MASK) - SYSCALL_ID_OFFSET) & UINT32
                missing[nid] += 1
                row = dict(row, SyscallId=unknown)
            bars.append(row)
        projected['SyscallBar'] = bars
    report = dict(unknown_syscall_id=unknown, fallback_nids=[
        dict(nid=nid, intervals=count) for nid, count in sorted(missing.items())])
    return projected, report


def stock_thread_projection(tables):
    """Omit native thread metadata that has no running bars or exported dependents."""
    owners = {row['ProcessThreadId'] for row in tables.get('Thread', ())}
    scheduled = {row.get('ProcessThreadId') for row in tables.get('ThreadBar', ())}
    # The stock process model skips empty scheduler vectors at 101A2420.
    # Keep additional owners when a partial capture has real dependent data.
    referenced = {row.get('ProcessThreadId')
                  for name in ('SyscallBar', 'ThreadPriorityChange', 'FiberBar', 'UltBar')
                  for row in tables.get(name, ())}
    for name in ('UserMarkerBar', 'UserMarkerRecord', 'FunctionRecord'):
        for row in tables.get(name, ()):
            if row.get('ScheduledObjectTypeId') == 3:
                referenced.add(row['ScheduledObjectId'])
            if row.get('ObjectTypeId') == 3:
                referenced.add(row['ObjectId'])
    unscheduled = owners - scheduled
    omitted = unscheduled - referenced
    projected = dict(tables)
    if omitted:
        projected['Thread'] = [row for row in tables['Thread'] if row['ProcessThreadId'] not in omitted]
        if 'ScheduledObject' in tables:
            projected['ScheduledObject'] = [row for row in tables['ScheduledObject']
                                            if row['ObjectTypeId'] != 3 or row['ObjectId'] not in omitted]
    return projected, dict(omitted_thread_rows=len(omitted),
                           unscheduled_threads_with_records=len(unscheduled & referenced))


def stock_fiber_label_projection(tables):
    """Preserve explicitly empty native Fiber labels as in stock Occam exports."""
    empty_fibers = {row['ProcessFiberId'] for row in tables.get('Fiber', ()) if row.get('SavedFiberName') == ''}
    if not empty_fibers:
        return tables
    projected = dict(tables)
    projected['Fiber'] = [
        dict(row, FiberName='') if row['ProcessFiberId'] in empty_fibers else row
        for row in tables['Fiber']
    ]
    if 'ScheduledObject' in tables:
        projected['ScheduledObject'] = [
            dict(row, ObjectName='') if row.get('ObjectTypeId') == 4 and row['ObjectId'] in empty_fibers else row
            for row in tables['ScheduledObject']
        ]
    return projected


def indexed_types(prefix, values):
    return [{prefix + 'Id': index, prefix + 'Name': name} for index, name in enumerate(values)]


def thread_incident_types():
    return indexed_types('ThreadIncident', THREAD_INCIDENTS) + [
        dict(ThreadIncidentId=255, ThreadIncidentName='Unknown')]


# Occam SQLite/XML FunctionRecord tables store scalar integer ticks, not
# uncertainty intervals, so occam.py defaults to estimated/projected clock
# timing while pft.py retains strict measured bounds in its own JSON/JSONL.
def add_pft_records(tables, paths, digest, cpu_hz, skipped, *, estimate_time=True, selection=None,
                    range_anchors=None, module_history=None, anchored_calls=None):
    names = {row['ProcessId']: row['ProcessName'] for row in tables.get('Process', [])}
    threads = {row['ProcessThreadId']: row for row in tables.get('Thread', [])}
    fibers = {row['ProcessFiberId']: row for row in tables.get('Fiber', [])}
    ults = {row['ProcessUltId']: row for row in tables.get('Ult', [])}
    scope_fields = {4: 'fiber_id', 5: 'ult_id'}
    used_segments, index, nodes = set(), {}, []
    selected_nodes = set()
    locate = selection is not None or range_anchors is not None or anchored_calls is not None
    anchors, timeline, function_plot = anchored_calls or (None, None, None)
    if anchors is not None:
        from cpu_timeline import ult_migration_carrier_spans

        logical_runs = anchors.logical_bars[2] if anchors.logical_bars is not None else {}
        ult_runs = {identity: ([a for _, a, _ in runs], runs) for (kind, identity), runs in logical_runs.items() if kind == 5}
    if function_plot is not None:
        from cpu_timeline import (function_plot_child_spans, interrupted_fiber_plot_details, interrupted_plot_details,
                                  interrupted_plot_runs, logical_function_plot_details, recovered_irq_elapsed_plot,
                                  ult_migration_plot_details, ult_same_run_active_span)
        from pft import TRACE_ADDR_NACC, TRACE_EXCEPTION, TRACE_EXCEPTION_RET, TRACE_ON

        context_edges, plot_contexts = defaultdict(set), defaultdict(list)
        for kind, name in ((4, 'Fiber'), (5, 'Ult')):
            for context in tables.get(name + 'Bar', ()):
                carrier = context.get('ProcessThreadId')
                context_edges[carrier].update((context['Start'], context['Stop']))
                plot_contexts[3, carrier].append(context)
                plot_contexts[kind, context[f'Process{name}Id']].append(context)
        context_edges = {owner: sorted(ticks) for owner, ticks in context_edges.items()}
        thread_runs = defaultdict(list)
        for row in tables.get('ThreadBar', ()):
            thread_runs[row.get('ProcessThreadId')].append((row['Start'], row['Stop'], row['CpuCoreId'],
                                                            row.get('StopThreadIncidentId')))
        for runs in thread_runs.values():
            runs.sort(key=lambda run: (run[0], run[1]))
        syscall_bars = defaultdict(list)
        for row in tables.get('SyscallBar', ()):
            syscall_bars[row.get('ProcessThreadId')].append((row['Start'], row['Stop']))
    per_call_rate = False
    estimated_values = False
    exception_counts = (('exclusive_syscalls', 'ExclusiveSyscallCount', 'InclusiveSyscallCount'),
                        ('exclusive_interrupts', 'ExclusiveInterruptCount', 'InclusiveInterruptCount'))
    has_exception_counts = False

    def node(parent, kind, object_id, name, scope_kind, scope_id):
        key = parent, kind, object_id
        if key not in index:
            index[key] = len(nodes) + 1
            nodes.append(dict(FunctionRecordId=index[key], ParentFunctionRecordId=parent,
                              ObjectName=name, ObjectTypeId=kind, ObjectId=object_id,
                              ScheduledObjectTypeId=scope_kind, ScheduledObjectId=scope_id,
                              ExclusiveCallCount=0, InclusiveCallCount=0,
                              exclusive_units=0, inclusive_units=0, inclusive_known=True, exclusive_known=True,
                              sum_child_cycles=kind != 6))
        return index[key]

    for path in paths:
        with path.open() as stream:
            header = json.loads(next(stream, 'null'))
            events = map(json.loads, stream)
            if module_history is not None:
                header, events = module_history.select(header, events)
            elif isinstance(header, dict) and header.get('kind') == 'pft_metadata' and header.get('version') == 2:
                raise ValueError('Version 2 PFT calls require --module-map and --pft-map-window')
            if not isinstance(header, dict) or (
                header.get('kind'), header.get('version'), header.get('format'), header.get('capture_sha256')
            ) != ('pft_metadata', 1, 'rzr', digest):
                raise ValueError(f'{path} does not belong to this native RZR capture')
            segments = set(header['segments'])
            if used_segments & segments:
                raise ValueError('PFT reports contain overlapping native segments')
            used_segments.update(segments)
            rate_field = None
            clock_source = header.get('cpu_clock_source')
            track_mixed_rate_children = function_plot is not None and clock_source == 'pa_markers'
            if not cpu_hz:
                if clock_source == 'pa_markers':
                    rate_field = 'cpu_clock_hz'
                elif estimate_time and clock_source == 'ptm_timestamp_estimate':
                    rate_field = 'estimated_cpu_clock_hz'
                per_call_rate |= rate_field is not None
            inferred_rate = rate_field == 'estimated_cpu_clock_hz'
            quarter_prefix = 'estimated_' if inferred_rate else ''
            allowed_rates = CPU_CYCLE_QUARTER_PA_TICKS if inferred_rate else DECLARED_CPU_CLOCK_RATES
            inclusive_field = f'{quarter_prefix}inclusive_pa_quarter_ticks'
            exclusive_field = f'{quarter_prefix}exclusive_pa_quarter_ticks'
            active = {}
            entries = {}
            plot_frames, plot_epoch = {}, 0
            plot_cuts = {}
            plotted_segments = set()
            for event in events:
                kind = event['kind']
                if function_plot is not None and event.get('segment') in segments:
                    plotted_segments.add(event['segment'])
                if kind in ('boundary', 'fiber_switch'):
                    plot_epoch += 1
                    if function_plot is not None:
                        code = event.get('code')
                        handler = kind == 'boundary' and (code == TRACE_ADDR_NACC or (
                            code in (TRACE_EXCEPTION, TRACE_EXCEPTION_RET, TRACE_ON) and 'resume_pc' in event))
                        if not handler:
                            scope = (event.get('pid'), event.get('tid'))
                            plot_cuts[scope if None not in scope else None] = plot_epoch
                    continue
                if event.get('segment') not in segments:
                    raise ValueError('PFT event belongs to an undeclared native segment')
                call = event['call_id']
                if kind == 'call':
                    if call in active:
                        raise ValueError('Duplicate PFT invocation ID')
                    if locate:
                        entries[call] = event
                    if function_plot is not None:
                        plot_parent = plot_frames.get(event['parent_call_id'])
                        if plot_parent is not None:
                            plot_parent[1][call] = None
                            if track_mixed_rate_children or event.get('fiber_id') is not None or event.get('ult_id') is not None:
                                plot_parent[2][call] = None
                        plot_frames[call] = plot_epoch, {}, {}
                    if 'pid' not in event or 'tid' not in event or event.get('fiber_context_unknown'):
                        active[call] = None
                        skipped['unattributed_pft_call'] += 1
                        continue
                    pid = event['pid']
                    thread = (pid << 32) | event['tid']
                    if pid not in names or thread not in threads:
                        raise ValueError('PFT thread is absent from the native capture')
                    fiber_id, ult_id = event.get('fiber_id'), event.get('ult_id')
                    if ult_id is not None:
                        if fiber_id is not None:
                            raise ValueError('PFT invocation has both a fiber and a ULT identity')
                        identity = (pid << 32) | ult_id
                        if identity not in ults:
                            raise ValueError('PFT ULT is absent from the native capture')
                        scope, name = 5, ults[identity]['UltName']
                    elif fiber_id is not None:
                        identity = (pid << 32) | fiber_id
                        if identity not in fibers:
                            raise ValueError('PFT fiber is absent from the native capture')
                        scope, name = 4, fibers[identity]['FiberName']
                    else:
                        scope, identity, name = 3, thread, threads[thread]['ThreadName']
                    parent_call = event['parent_call_id']
                    if parent_call is None:
                        root = node(0, 1, 0, 'Processes', 0, 0)
                        process = node(root, 2, pid, names[pid], 1, 0)
                        parent = node(process, scope, identity, name, 2, pid)
                    else:
                        parent = active.get(parent_call)
                        if not parent or (nodes[parent - 1]['ScheduledObjectTypeId'],
                                          nodes[parent - 1]['ScheduledObjectId']) != (scope, identity):
                            raise ValueError('PFT invocation refers to an inactive or unrelated parent')
                    address = event['target']
                    active[call] = node(parent, 6, address, event.get('symbol') or f'{address:#x}', scope, identity)
                elif kind in ('return', 'incomplete_call'):
                    if call not in active:
                        raise ValueError('PFT return has no matching invocation')
                    function = active.pop(call)
                    entry = entries.pop(call) if locate else None
                    plot_frame = plot_frames.pop(call, None)
                    if function is None:
                        continue
                    record = nodes[function - 1]
                    field = scope_fields.get(record['ScheduledObjectTypeId'])
                    if field is not None and (event.get(field) is None or (
                            event['pid'] << 32 | event[field]) != record['ScheduledObjectId']):
                        raise ValueError('PFT return or interruption belongs to a different logical thread')
                    if selection is not None:
                        if kind == 'incomplete_call':
                            skipped['incomplete_pft_source_invocations'] += 1
                            continue
                        if not selection.include(entry, event):
                            skipped['pft_calls_outside_window'] += 1
                            continue
                        selected_nodes.add(function)
                    for source, exclusive_column, _ in exception_counts:
                        if source in event:
                            count = event[source]
                            if type(count) is not int or count < 0:
                                raise ValueError('PFT invocation has an invalid exception count')
                            record[exclusive_column] = record.get(exclusive_column, 0) + count
                            has_exception_counts = True
                    if kind == 'incomplete_call':
                        skipped['incomplete_pft_call'] += 1
                        record['inclusive_known'] = record['exclusive_known'] = False
                        continue
                    if event['function'] != record['ObjectId']:
                        raise ValueError('PFT return target disagrees with its invocation')
                    if range_anchors is not None:
                        range_anchors.observe(entry, event)
                    if anchors is not None:
                        endpoints = anchors.endpoints(entry, event)
                        kind_id = record['ScheduledObjectTypeId']
                        if plot_frame is not None and (kind_id == 4 or track_mixed_rate_children and kind_id == 3):
                            plot_parent = plot_frames.get(entry['parent_call_id'])
                            core = entry.get('core')
                            if (plot_parent is not None and entry.get('symbol')
                                    and (entry.get('pid'), entry.get('tid')) == (event.get('pid'), event.get('tid'))
                                    and core in range(4) and core == event.get('core')
                                    and entry.get('context_id') == event.get('context_id')
                                    and event['target'] == entry['return_address'] and not event.get('before_interrupt')
                                    and not event.get('matched_resume_address') and not event.get('fiber_context_unknown')):
                                ticks = tuple(t - anchors.base for t in endpoints) if endpoints is not None else None
                                plot_parent[2][call] = dict(ticks=ticks, core=core, cycles=event.get('cycles'),
                                                            source=event.get('cycle_source'))
                        if endpoints is None:
                            if anchors.endpoint_ranges(entry, event) is None:
                                skipped['pft_timeline_endpoints_unavailable'] += 1
                            else:
                                skipped['pft_timeline_bounded_endpoints'] += 1
                        elif endpoints[0] < endpoints[1]:
                            begin, end = (value - anchors.base for value in endpoints)
                            bar = dict(Start=begin, Stop=end, ProcessId=entry['pid'], ThreadId=entry['tid'],
                                       FunctionAddress=record['ObjectId'], FunctionName=record['ObjectName'],
                                       ScheduledObjectTypeId=record['ScheduledObjectTypeId'],
                                       ScheduledObjectId=record['ScheduledObjectId'],
                                       EntryCore=entry.get('core'), ReturnCore=event.get('core'),
                                       ReturnThreadId=event.get('tid'), CallId=call,
                                       ParentCallId=entry['parent_call_id'], ActiveCycleCount=event.get('cycles'),
                                       ExclusiveCycleCount=event.get('exclusive_cycles'))
                            if 'elapsed_pa_raw_companion_edges' in event:
                                bar['RawPaCompanionEdges'] = event['elapsed_pa_raw_companion_edges']
                            migration = None
                            if kind_id == 5:
                                migration = ult_migration_carrier_spans(bar, entry, event, anchors,
                                                                        ult_runs.get(bar['ScheduledObjectId']))
                            if timeline is not None:
                                timeline.append(dict(bar, PftCarrierSpans=migration[0]) if migration is not None else bar)
                            plot_details = None
                            first_segment = entry.get('source_segment', entry['segment'])
                            if plot_frame is not None:
                                scope = bar['ProcessId'], bar['ThreadId']
                                owner = bar['ScheduledObjectId']
                                no_cut = max(plot_cuts.get(scope, 0), plot_cuts.get(None, 0)) <= plot_frame[0]
                                counted_irq = no_cut and event.get('cycle_source') == 'ptm_exception_boundaries'
                                if plot_frame[0] == plot_epoch or counted_irq:
                                    if record['ScheduledObjectTypeId'] == 3:
                                        spans = function_plot_child_spans(bar, entry, event, plot_frame[1].values(),
                                                                         context_edges.get(owner, ()))
                                        if spans is not None:
                                            plot_details = dict(ChildSpans=spans)
                                    else:
                                        plot_details = logical_function_plot_details(bar, entry, event, plot_frame[1], anchors)
                                if no_cut and first_segment != event['segment']:
                                    if bar['ScheduledObjectTypeId'] == 3:
                                        runs = interrupted_plot_runs(bar, entry, event, anchors, thread_runs.get(owner, ()),
                                                                    context_edges.get(owner, ()), plotted_segments)
                                        if runs is not None:
                                            plot_details = interrupted_plot_details(bar, entry, event, plot_frame[1].values(),
                                                                                    runs, syscall_bars.get(owner, ()),
                                                                                    child_witnesses=plot_frame[2].values())
                                    elif bar['ScheduledObjectTypeId'] == 4:
                                        plot_details = interrupted_fiber_plot_details(bar, entry, event, anchors, thread_runs,
                                                                                     context_edges, plot_contexts, plotted_segments,
                                                                                     plot_frame[1], child_witnesses=plot_frame[2].values())
                                if plot_details is None and kind_id == 3 and 'observed_active_prefix_segment' in event:
                                    plot_details = recovered_irq_elapsed_plot(
                                        bar, entry, event, anchors, thread_runs.get(owner, ()),
                                        context_edges.get(owner, ()), plotted_segments)
                                if kind_id == 5:
                                    if migration is not None:
                                        plot_details = ult_migration_plot_details(bar, migration, plot_frame[2].values())
                                        child_spans = plot_details['RunningSpans']
                                    else:
                                        child_spans = ult_same_run_active_span(bar, entry, event, anchors)
                                    plot_parent = plot_frames.get(entry['parent_call_id'])
                                    if plot_parent is not None and child_spans is not None:
                                        plot_parent[2][call] = event['cycles'], child_spans
                            if plot_details is not None:
                                plotted = dict(bar, **plot_details, EntrySegment=first_segment,
                                               ReturnSegment=event['segment'], ContextId=entry.get('context_id'))
                                function_plot.append(plotted)
                                plot_parent = plot_frames.get(entry['parent_call_id'])
                                if plot_parent is not None and entry.get('symbol') and not plotted.get('InclusiveOnly'):
                                    plot_parent[1][call] = plotted
                    record['ExclusiveCallCount'] += 1
                    inclusive, exclusive = event.get('cycles'), event.get('exclusive_cycles')
                    own_spans = inclusive is None and event.get('exclusive_cycle_source') == 'ptm_veneer_parent_spans'
                    if inclusive is not None and inclusive < 0:
                        raise ValueError('PFT invocation has invalid cycle counts')
                    if exclusive is not None and (exclusive < 0 or
                            (not own_spans and (inclusive is None or exclusive > inclusive))):
                        raise ValueError('PFT invocation has invalid cycle counts')
                    if rate_field is not None and (inclusive_field in event or exclusive_field in event):
                        inclusive_units = event.get(inclusive_field)
                        exclusive_units = event.get(exclusive_field)
                        if own_spans:
                            valid_inclusive = inclusive_units is None and exclusive_units is not None
                        else:
                            valid_inclusive = (type(inclusive_units) is int and inclusive is not None
                                               and valid_pa_quarter_ticks(inclusive, inclusive_units,
                                                                          inferred=inferred_rate))
                        if event.get(rate_field) is not None or not valid_inclusive:
                            raise ValueError('PFT invocation has invalid inclusive PA timing')
                        if exclusive_units is not None and (type(exclusive_units) is not int or exclusive is None
                                or not valid_pa_quarter_ticks(exclusive, exclusive_units, inferred=inferred_rate)
                                or (inclusive_units is not None and exclusive_units > inclusive_units)):
                            raise ValueError('PFT invocation has invalid exclusive PA timing')
                        estimated_values |= clock_source == 'ptm_timestamp_estimate'
                    else:
                        multiplier = 1 if cpu_hz else None
                        if rate_field is not None and (rate := event.get(rate_field)) is not None:
                            if type(rate) is not int or rate not in allowed_rates:
                                raise ValueError('PFT invocation has an unsupported CPU clock rate')
                            multiplier = CPU_CYCLE_QUARTER_PA_TICKS[rate]
                            estimated_values |= clock_source == 'ptm_timestamp_estimate' and inclusive is not None
                        inclusive_units = inclusive * multiplier if inclusive is not None and multiplier is not None else None
                        exclusive_units = exclusive * multiplier if exclusive is not None and multiplier is not None else None
                    if inclusive_units is None:
                        record['inclusive_known'] = False
                    else:
                        record['inclusive_units'] += inclusive_units
                    if exclusive_units is None:
                        record['exclusive_known'] = False
                    else:
                        record['exclusive_units'] += exclusive_units
                else:
                    raise ValueError(f'Unrecognized PFT history event {kind}')
            if active:
                raise ValueError('PFT history ends within an invocation')
    if selection is not None and used_segments != selection.segment_sizes.keys():
        raise ValueError('PFT range selection requires invocation history for every native trace segment')
    clock_rate = tables['CpuCapture'][0]['ClockRate']
    timing_divisor = cpu_hz or (4 * PA_CLOCK_HZ if per_call_rate else None)
    for record in reversed(nodes):
        record['InclusiveCallCount'] += record['ExclusiveCallCount']
        if record['sum_child_cycles']:
            record['inclusive_units'] += record['exclusive_units']
        parent_id = record['ParentFunctionRecordId']
        parent = nodes[parent_id - 1] if parent_id else None
        if has_exception_counts:
            for _, exclusive_column, inclusive_column in exception_counts:
                own_count = record.setdefault(exclusive_column, 0)
                total = record.get(inclusive_column, 0) + own_count
                record[inclusive_column] = total
                if parent is not None:
                    parent[inclusive_column] = parent.get(inclusive_column, 0) + total
        if parent_id:
            parent['InclusiveCallCount'] += record['InclusiveCallCount']
            if parent['sum_child_cycles']:
                parent['inclusive_units'] += record['inclusive_units']
                parent['inclusive_known'] &= record['inclusive_known']
                parent['exclusive_known'] &= record['exclusive_known']
        if timing_divisor and record['inclusive_known']:
            record['InclusiveTime'] = record['inclusive_units'] * clock_rate // timing_divisor
        if timing_divisor and record['exclusive_known']:
            record['ExclusiveTime'] = record['exclusive_units'] * clock_rate // timing_divisor
        for field in ('inclusive_known', 'exclusive_known', 'exclusive_units', 'inclusive_units', 'sum_child_cycles'):
            del record[field]
    if nodes:
        if selection is not None:
            keep = {root_id for root_id, row in enumerate(nodes, 1) if not row['ParentFunctionRecordId']}
            for identifier in selected_nodes:
                while identifier and identifier not in keep:
                    keep.add(identifier)
                    identifier = nodes[identifier - 1]['ParentFunctionRecordId']
            nodes = [row for row in nodes if row['FunctionRecordId'] in keep]
        tables['FunctionRecord'] = nodes
    if estimated_values:
        # The SDK exports Warning and WarningType in schema 8.
        tables['CpuCapture'][0]['ExportSchemaVersion'] = 8
        warning_types = tables.setdefault('WarningType', [])
        warnings = tables.setdefault('Warning', [])
        warning_type = max((row['WarningTypeId'] for row in warning_types), default=0) + 1
        warning_id = max((row['WarningId'] for row in warnings), default=0) + 1
        description = 'Some PFT function times use CPU rates estimated from PTM timestamp intervals.'
        warning_types.append(dict(WarningTypeId=warning_type, Name='Estimated PFT clock',
                                  Description=description, Severity=2, Threshold=0,
                                  IsEnabled=True, HasThreshold=False))
        warnings.append(dict(WarningId=warning_id, WarningTypeId=warning_type, Description=description))


def add_marker(tables, event, counters, perf_counters):
    is_fiber = 'fiber_id' in event
    identity = (event['pid'] << 32) | (event['fiber_id'] if is_fiber else event['tid'])
    rows = tables['UserMarkerBar']
    marker_id = len(rows) + 1
    rows.append(dict(UserMarkerBarId=marker_id, Start=event['start_ticks'], Stop=event['stop_ticks'],
                     UserMarkerName=event['name'], ScheduledObjectTypeId=4 if is_fiber else 3,
                     ScheduledObjectId=identity, StackLevel=event['stack_level'],
                     CycleCount=event['cycle_count']))
    for counter_id, value in zip(event['counter_event_ids'], event['counter_deltas']):
        if counter_id not in counters:
            tables['PerformanceCounter'].append(perf_counters.get(
                counter_id, dict(PerformanceCounterId=counter_id,
                                 PerformanceCounterName=f'ARM PMU event {counter_id:#04x}')))
            counters.add(counter_id)
        deltas = tables['UserMarkerBarPerformanceCounterDelta']
        deltas.append(dict(UserMarkerBarPerformanceCounterDeltaId=len(deltas) + 1,
                           UserMarkerBarId=marker_id, PerformanceCounterId=counter_id, Delta=value))


def add_marker_records(tables, skipped, *, window=None, pid=None, tid=None):
    selected = window is not None or pid is not None or tid is not None
    first, last = window if window is not None else (0, UINT64)
    bars = defaultdict(list)
    for bar in tables['UserMarkerBar']:
        bars[bar['ScheduledObjectTypeId'], bar['ScheduledObjectId']].append(bar)
    schedules = defaultdict(list)
    saved_schedules = set()
    threads = {row['ProcessThreadId']: row for row in tables.get('Thread', ())}
    for object_type, table in ((3, 'Thread'), (4, 'Fiber'), (5, 'Ult')):
        for span in tables.get(table + 'Bar', ()):
            key = object_type, span[f'Process{table}Id']
            saved_schedules.add(key)
            thread = threads.get(span.get('ProcessThreadId'), {})
            if tid is not None and thread.get('ThreadId') != tid:
                if not thread:
                    skipped['marker_schedule_without_thread'] += 1
                continue
            schedules[key].append((span['Start'], span['Stop']))
    records, index = [], {}

    def record(parent, kind, object_id, name, owner_type, owner_id):
        key = parent['UserMarkerRecordId'] if parent else 0, kind, object_id, name
        if key not in index:
            item = dict(UserMarkerRecordId=len(records) + 1, ParentUserMarkerRecordId=key[0],
                        ObjectName=name, ObjectTypeId=kind, ObjectId=object_id,
                        ScheduledObjectTypeId=owner_type, ScheduledObjectId=owner_id,
                        InclusiveCallCount=0, ExclusiveCallCount=0,
                        InclusiveClusterSwitchCount=0, ExclusiveClusterSwitchCount=0)
            records.append(item)
            index[key] = item
        return index[key]

    def runtime(item, duration, switches):
        for name in ('Inclusive', 'Exclusive'):
            for metric, value in (('Time', duration), ('ContextSwitchCount', switches)):
                field = name + metric
                item[field] = item.get(field, 0) + value

    root = record(None, 1, 0, 'Processes', 0, 0)
    process_names = {row['ProcessId']: row['ProcessName'] for row in tables['Process']}
    if not selected:
        for identity, name in process_names.items():
            record(root, 2, identity, name, 1, 0)
    for owner in tables['ScheduledObject']:
        owner_type, owner_id = owner['ObjectTypeId'], owner['ObjectId']
        process_id = owner['ProcessId']
        if owner_type not in (3, 4, 5) or (pid is not None and process_id != pid):
            continue
        if tid is not None and owner_type == 3 and threads.get(owner_id, {}).get('ThreadId') != tid:
            continue
        key = owner_type, owner_id
        intervals = sorted(schedules.get(key, ()))
        markers = sorted(bars.get(key, ()), key=lambda bar: (bar['Start'], bar['StackLevel'], -bar['Stop']))
        # The stock marker tree walks physical threads. A logical branch
        # requires a captured marker belonging to that context.
        if owner_type in (4, 5) and not markers:
            continue
        if selected:
            markers = [bar for bar in markers if bar['Start'] < last and first < bar['Stop']]
            if markers and key not in saved_schedules:
                skipped['marker_schedule_unavailable'] += len(markers)
        if not intervals and not markers:
            continue
        have_runtime = bool(intervals)
        if any(left > right for left, right in intervals) or any(
                right > following[0] for (_, right), following in zip(intervals, intervals[1:])):
            skipped['invalid_marker_schedule'] += 1
            have_runtime = False
        if selected and (not have_runtime or not any(begin < last and first < end for begin, end in intervals)):
            continue
        process = record(root, 2, process_id, process_names[process_id], 1, 0)
        scope = record(process, owner_type, owner_id, owner['ObjectName'], 2, process_id)
        if have_runtime:
            if selected:
                runs = [(begin, end) for begin, end in intervals if max(begin, first) < min(end, last)]
                duration = sum(min(end, last) - max(begin, first) for begin, end in runs)
                switches = sum(begin >= first for begin, _ in runs)
            else:
                duration = sum(end - begin for begin, end in intervals)
                switches = len(intervals)
            runtime(scope, duration, switches)
            if owner_type == 3:
                runtime(process, duration, switches)
                runtime(root, duration, switches)
                if selected:
                    # The in-memory model leaves exclusive switch totals
                    # at zero on the root and the process containers.
                    process['ExclusiveContextSwitchCount'] = 0
                    root['ExclusiveContextSwitchCount'] = 0
        stops = [stop for _, stop in intervals]
        stack = []
        for marker in markers:
            start, stop, depth = marker['Start'], marker['Stop'], marker['StackLevel']
            if start == stop:
                # Occam retains zero-length markers in the bars only.
                continue
            while stack and (stack[-1][0] >= depth or start >= stack[-1][1]):
                stack.pop()
            if stop < start or (stack and stop > stack[-1][1]):
                skipped['invalid_marker_nesting'] += 1
                continue
            ticks, switches = 0, 0
            if have_runtime:
                left, right = max(start, first), min(stop, last)
                pos = bisect_right(stops, left)
                while pos < len(intervals) and intervals[pos][0] < right:
                    begin, end = intervals[pos]
                    overlap = min(end, right) - max(begin, left)
                    if overlap > 0:
                        ticks += overlap
                        # A run starting at the marker start counts in the
                        # stock selected tree (100FEB30).
                        switches += left <= begin if selected else start < begin
                    pos += 1
            if selected and not ticks:
                continue
            ancestors = [scope, process, root]
            ancestors.extend(item for _, _, item in stack)
            parent = stack[-1][2] if stack else scope
            item = record(parent, 7, 0, marker['UserMarkerName'], owner_type, owner_id)
            item['ExclusiveCallCount'] += 1
            item['InclusiveCallCount'] += 1
            for ancestor in ancestors:
                ancestor['InclusiveCallCount'] += 1
            if have_runtime:
                runtime(item, ticks, switches)
                if stack:
                    parent['ExclusiveTime'] -= ticks
                    if selected:
                        parent['ExclusiveContextSwitchCount'] -= switches
                else:
                    scope['ExclusiveTime'] -= ticks
                    if selected:
                        scope['ExclusiveContextSwitchCount'] -= switches
                    if owner_type == 3:
                        process['ExclusiveTime'] -= ticks
                        root['ExclusiveTime'] -= ticks
            stack.append((depth, stop, item))
    if selected:
        all_owners = {(row['ObjectTypeId'], row['ObjectId']) for row in tables['ScheduledObject']}
        for key in bars.keys() - all_owners:
            count = sum(bar['Start'] < last and first < bar['Stop'] for bar in bars[key])
            if count:
                skipped['marker_owner_unavailable'] += count
    tables['UserMarkerRecord'] = records


def marker_thread_arg(value):
    try:
        pid, tid = (int(part, 0) for part in value.split(':'))
    except ValueError as error:
        raise ValueError('Expected PID:TID') from error
    if not (0 <= pid <= 0xffffffff and 0 <= tid <= 0xffffffff):
        raise ValueError('Process and thread IDs must fit in 32 bits')
    return pid, tid


def marker_thread_tables(tables, include, exclude):
    from cpu_summary import thread_visibility

    required = {'UserMarkerBar', 'ThreadBar', 'Process', 'Thread', 'ScheduledObject'}
    if not required.issubset(tables):
        raise ValueError('Marker thread filters require saved marker and scheduler bars with their owners')
    visible = thread_visibility(include, exclude)
    threads = [row for row in tables['Thread'] if visible(row)]
    owners = {row['ProcessThreadId'] for row in threads}
    return dict(tables, Thread=threads,
                ThreadBar=[row for row in tables['ThreadBar'] if row.get('ProcessThreadId') in owners],
                ScheduledObject=[row for row in tables['ScheduledObject']
                                 if row['ObjectTypeId'] != 3 or row['ObjectId'] in owners],
                UserMarkerBar=[row for row in tables['UserMarkerBar']
                               if row['ScheduledObjectTypeId'] == 3 and row['ScheduledObjectId'] in owners])


def add_fiber(tables, fibers, scope, pid, obj_id, name):
    identity = (pid << 32) | obj_id
    if (scope, identity) not in fibers:
        fibers.add((scope, identity))
        label = name or f'{scope} {obj_id:#x}'
        row = dict(ProcessId=pid, **{f'Process{scope}Id': identity, f'{scope}Id': obj_id, f'{scope}Name': label})
        if scope == 'Fiber' and name == '':
            # An explicit empty native label is distinct from an absent name.
            row['SavedFiberName'] = name
        tables[scope].append(row)
        tables['ScheduledObject'].append(dict(ObjectId=identity, ObjectTypeId=4 if scope == 'Fiber' else 5,
                                              ProcessId=pid, ObjectName=label))
    return identity


def add_sample_symbols(tables, hits, elf_specs, recorded_code, sample_configs, *,
                       include_overlaps=False, elf_digests=None):
    from pft import image_functions, load_image

    anchors = ()
    if recorded_code is not None:
        from cpu_archive import read_footer
        from cpu_trace import raw_bounds

        with recorded_code.open('rb') as trace, mmap.mmap(trace.fileno(), 0, access=mmap.ACCESS_READ) as raw:
            start, end = raw_bounds(raw)
            if not start:
                raise ValueError('--recorded-code requires a native 2WAR capture')
            footer = read_footer(raw, end)
            native = footer.get('ptm_config', {})
            fields = ('pid', 'etmcr', 'mode', 'timestamp_period', 'counter_period')
            if not any(all(config[field] == native.get(field) for field in fields) for config in sample_configs):
                raise ValueError('The recorded code and RZR sampling configuration disagree')
            anchors = [(region['address'], raw[region['file_offset']:region['file_offset'] + region['bytes']])
                       for region in footer['code']]

    addresses = sorted({address & ~1 for address in hits})
    functions, owners, modules, image_ranges = {}, {}, {}, []
    for module_id, spec in enumerate(elf_specs, 1):
        elf, delta, executable, section_relative = load_image(spec, anchors,
                                                              expected_sha256=(elf_digests or {}).get(spec))
        spans = [(segment.address + delta, segment.address + delta + segment.filesz)
                 for segment in executable]
        image_ranges.extend(spans)
        modules[module_id] = dict(ModuleId=module_id, ModuleName=elf.path.name, ModulePath=str(elf.path))
        for address, name, size in image_functions(elf, delta, executable, section_relative):
            end = min(address + max(size, 1),
                      max(stop for start, stop in spans if start <= address < stop))
            first, last = bisect_left(addresses, address), bisect_left(addresses, end)
            if first == last:
                continue
            functions.setdefault(address, dict(FunctionAddress=address, ModuleId=module_id,
                                               FunctionName=name, FunctionSize=size))
            for pc in addresses[first:last]:
                if owners.get(pc, -1) < address:
                    owners[pc] = address
    image_ranges.sort()
    if any(stop > following for (_, stop), (following, _) in zip(image_ranges, image_ranges[1:])):
        raise ValueError('Executable regions overlap in the sample address space')
    if not owners:
        if any(spec not in (elf_digests or {}) for spec in elf_specs):
            raise ValueError('No saved sample addresses match the supplied ELF function ranges')
        return
    selected = functions if include_overlaps else set(owners.values())
    tables['Function'] = [functions[address] for address in sorted(selected)]
    tables['Module'] = [modules[module_id] for module_id in sorted({row['ModuleId'] for row in tables['Function']})]


def read_rzr(path, syscalls=None, pft_paths=(), pft_cpu_hz=None, *,
             perf_counters=None, sample_elfs=(), recorded_code=None, pft_estimated_time=True,
             warning_report=None, utilization_threshold=DEFAULT_UTILIZATION_THRESHOLD, warning_settings=None,
             function_catalog=False, function_images=None,
             pft_window_query=None, pft_window_threads=None, sample_timing=None, elf_digests=None, pft_module_window=None,
             pft_module_report=None, pft_timeline_calls=None, thread_plot_details=False, pft_function_bars=None,
             include_native_modules=False, include_native_functions=False, pft_stock_plot=None):
    """Project the decoded events available in a native PSP2 CPU dataset."""
    syscalls = syscalls if syscalls is not None else {}
    counters_catalog = default_performance_counters()
    if perf_counters:
        counters_catalog.update(perf_counters)
    raw = path.read_bytes()
    capture = Document(raw)
    cpu = capture.find(CPU)
    if cpu is None or capture.platform() != 'PSP2':
        raise ValueError('Expected a native PSP2 CPU RZR capture')
    digest = hashlib.sha256(raw)
    info = capture.cpu_capture_info()
    metadata = dict(ExportSchemaVersion=SCHEMA_VERSION, CaptureTitle=path.name,
                    CaptureId=int.from_bytes(digest.digest()[:8], 'little'),
                    CaptureFilePath=str(path), CaptureFileSize=len(raw),
                    PlatformName='PSP2', KernelProcessId=KERNEL_PID,
                    # Stock PSCI defaults are nominal and apply to older archives.
                    ClockRate=info.get('timestamp_clock_hz', PA_CLOCK_HZ),
                    CpuClockRate=info.get('cpu_clock_hz', 333_000_000))
    metadata.update(capture.capture_metadata())
    processes = capture.find(0x01203000, cpu)
    targets = [section for section in capture.children(processes) if section.tag == 0x01203001] if processes else []
    if len(targets) > 1:
        raise ValueError('This RZR export supports captures with one profiled process')
    if targets:
        _, _, pid, _ = capture.fields(targets[0], 0x81203002, '<QQII')
        metadata['GameProcessId'] = pid
    module_history = None
    if pft_module_window is not None:
        from pft_maps import WindowCallHistory
        if len(pft_paths) != 1 or sample_elfs or recorded_code is not None:
            raise ValueError('PFT map export needs one call report and executable images from the module map')
        manifest, index = pft_module_window
        module_history = WindowCallHistory(capture, manifest, index, metadata.get('GameProcessId'))
        if pft_module_report is not None:
            pft_module_report.update(module_history.provenance[index], index=index, pid=module_history.pid,
                                     capture_sha256=module_history.digest)
    # PSP2Razor 102BC9C0 emits these schema definitions independently of bars.
    tables = defaultdict(list, CpuCapture=[metadata],
                         PerformanceCounter=[counters_catalog[cid] for cid in sorted(counters_catalog)],
                         ObjectType=indexed_types('ObjectType', OBJECT_TYPES),
                         ThreadIncident=thread_incident_types())
    frame_types = dict(enumerate(CPU_FRAME_TYPES))
    for target in targets:
        for kind, ticks in capture.cpu_frame_boundaries(target):
            frame_types.setdefault(kind, f'Unknown ({kind})')
            for start, stop in zip(ticks, ticks[1:]):
                tables['Frame'].append(dict(FrameId=len(tables['Frame']) + 1, Start=start,
                                            Stop=stop, FrameTypeId=kind))
    tables['FrameType'] = [dict(FrameTypeId=kind, FrameTypeName=name) for kind, name in sorted(frame_types.items())]
    fibers = set()
    context_names = {(pid, address): name for pid, _, record in capture.cpu_participants()
                     for address, name, _ in capture.cpu_fibers(record)}
    object_names = {}
    for pid, _, process in capture.cpu_participants():
        for object_id, name, _ in capture.cpu_named_objects(process):
            if object_names.setdefault((pid, object_id), name) != name:
                raise ValueError(f'Conflicting native object names for process {pid:#x}, object {object_id:#x}')
    if object_names:
        tables['KernelObject'] = [dict(ProcessKernelObjectId=pid << 32 | identifier, ProcessId=pid,
                                       KernelObjectId=identifier, KernelObjectName=name)
                                  for (pid, identifier), name in sorted(object_names.items())]
    observed_contexts = set()
    for process in capture.cpu_processes():
        pid, name = process['pid'], process['name']
        tables['Process'].append(dict(ProcessId=pid, ProcessName=name))
        tables['ScheduledObject'].append(dict(ObjectId=pid, ObjectTypeId=2, ProcessId=pid, ObjectName=name))
        for thread in process['threads']:
            tid, name = thread['tid'], thread['name']
            identity = (pid << 32) | tid
            tables['Thread'].append(dict(ProcessThreadId=identity, ProcessId=pid, ThreadId=tid, ThreadName=name,
                                         IsKernelIdle=pid == KERNEL_PID and 'SceKernelIdleThread_' in name))
            tables['ScheduledObject'].append(dict(ObjectId=identity, ObjectTypeId=3, ProcessId=pid, ObjectName=name))
    skipped = defaultdict(int)
    hits = Counter()
    sample_configs = []
    for config, address_hits in capture.pc_samples():
        if config['pid'] != metadata.get('GameProcessId'):
            # The schema's HitCount table has no process key.
            skipped['pc_sample_addresses_other_process'] += len(address_hits)
            continue
        hits.update(address_hits)
        sample_configs.append(config)
    if hits:
        tables['HitCount'] = [dict(Address=address, HitCount=count) for address, count in sorted(hits.items())]
    if sample_timing is not None and sample_configs:
        sample_timing.update(capture.pc_sampling_timing())
    if sample_elfs:
        if not hits and any(spec not in (elf_digests or {}) for spec in sample_elfs):
            raise ValueError('No native PC sample hits to symbolize with --elf')
        if hits:
            add_sample_symbols(tables, hits, sample_elfs, recorded_code, sample_configs,
                               include_overlaps=function_catalog, elf_digests=elf_digests)
    if function_catalog or module_history is not None or (hits and not sample_elfs):
        from function_report import pc_sample_images, project_archived_functions

        executables = module_history.images if module_history is not None else capture.cpu_executables()
        if hits and module_history is None:
            try:
                executables = pc_sample_images(tables, executables)
            except ValueError:
                skipped['unsupported_pc_sample_images'] += 1
                executables = ()
        if function_images is not None:
            function_images.extend(executables)
            executables = function_images
        project_archived_functions(tables, executables)
    if include_native_modules and not sample_elfs:
        from function_report import project_archived_modules, project_native_executable_catalog

        images = module_history.images if module_history is not None else capture.cpu_executables(header_only=True)
        if include_native_functions and not (function_catalog or module_history is not None or hits):
            project_native_executable_catalog(tables, images, skipped)
        else:
            project_archived_modules(tables, images)

    syscall_rows = {}
    counters = set(counters_catalog)
    fiber_spans = set()
    process_cores = defaultdict(set)
    known_threads = {row['ProcessThreadId'] for row in tables['Thread']}
    for event in capture.cpu_events():
        tid = event['tid']
        thread = (event['pid'] << 32) | tid if tid is not None else None
        if event['kind'] == 'scheduled':
            if (thread in known_threads and 0 <= event['core'] < 4
                    and event['start_ticks'] < event['stop_ticks']):
                process_cores[event['pid']].add(event['core'])
            rows = tables['ThreadBar']
            rows.append(dict(ThreadBarId=len(rows) + 1, Start=event['start_ticks'], Stop=event['stop_ticks'],
                             ProcessThreadId=thread, CpuCoreId=event['core'],
                             StartThreadIncidentId=event['start_incident'], StopThreadIncidentId=event['stop_incident'],
                             StartThreadIncidentPriority=event['priority'] & 0xffffffff))
            if thread_plot_details:
                # PSP2Razor 1017A461 and 1017A497 read the two words in the graph.
                priority, affinity = unpack_from('<iI', bytes.fromhex(event['raw']), 20)
                rows[-1].update(PlotPriority=priority, PlotAffinityMask=affinity)
        elif event['kind'] == 'thread_priority':
            rows = tables['ThreadPriorityChange']
            rows.append(dict(ThreadPriorityChangeId=len(rows) + 1, ProcessThreadId=thread, TimeStamp=event['ticks'],
                             NewPriority=event['new_priority'], OldPriority=event['old_priority']))
        elif event['kind'] == 'syscall':
            if thread is None:
                # The fiber's syscall view aliases the associated thread bar.
                continue
            nid = event['nid']
            identifier = syscall_schema_id(nid)
            if identifier not in syscall_rows:
                encoded_nid = ~(nid + 0x162b09c8) & UINT32
                syscall_rows[identifier] = syscalls.get(
                    identifier, dict(SyscallId=identifier, SyscallName=f'syscall_{encoded_nid:#x}'))
            rows = tables['SyscallBar']
            rows.append(dict(SyscallBarId=len(rows) + 1, Start=event['start_ticks'], Stop=event['stop_ticks'],
                             ProcessThreadId=thread, SyscallId=identifier, ReturnValue=event['return_value'],
                             **{f'ArgValue{i}': value for i, value in enumerate(event['arguments'])}))
        elif event['kind'] in ('fiber', 'ult'):
            scope = 'Fiber' if event['kind'] == 'fiber' else 'Ult'
            obj_id = event['object_id']
            pid = event['pid']
            key = pid, obj_id
            observed_contexts.add(key)
            name = object_names.get(key) if scope == 'Ult' else None
            identity = add_fiber(tables, fibers, scope, pid, obj_id, name or context_names.get(key))
            if thread not in known_threads:
                skipped['fiber_or_ult_without_thread'] += 1
                continue
            span_key = scope, event['raw']
            if span_key in fiber_spans:
                continue
            fiber_spans.add(span_key)
            bars = tables[scope + 'Bar']
            ids = {f'{scope}BarId': len(bars) + 1, f'Process{scope}Id': identity}
            bars.append(dict(Start=event['start_ticks'], Stop=event['stop_ticks'],
                             ProcessThreadId=thread, StartFiberUltIncidentId=event['start_incident'],
                             StopFiberUltIncidentId=event['stop_incident'], **ids))
        elif event['kind'] == 'user_marker':
            add_marker(tables, event, counters, counters_catalog)
        else:
            skipped[event['kind']] += 1
    for (pid, address), name in context_names.items():
        if (pid, address) not in observed_contexts and (pid, address) not in object_names:
            add_fiber(tables, fibers, 'Fiber', pid, address, name)
    # PSP2Razor 100C99D0 counts the process's cores with nonzero thread runtime.
    for process in tables['Process']:
        process['CpuCoreCount'] = len(process_cores.get(process['ProcessId'], ()))
    # PSP2Razor 100FC210 checks the selected title's typed context list.
    if any(row['ProcessId'] == metadata.get('GameProcessId')
           for table in ('Fiber', 'Ult') for row in tables.get(table, ())):
        tables['FiberUltIncident'] = indexed_types('FiberUltIncident', FIBER_ULT_INCIDENTS)
    if syscall_rows:
        tables['Syscall'] = list(syscall_rows.values())
    # PSP2Razor 101A2420 uses the latest scheduling-bar stop for the model extent.
    metadata['CaptureLength'] = max((row['Stop'] for row in tables.get('ThreadBar', ())), default=0)
    evaluated_warnings = evaluate_warnings(tables, info, utilization_threshold, settings=warning_settings)
    if warning_report is not None:
        warning_report.update(evaluated_warnings)
    if warning_count := len(tables.get('Warning', ())):
        # The stock CPU visitor allocates warning IDs before source IDs.
        for table in ('ModuleSource', 'FunctionSource'):
            key = table + 'Id'
            for row in tables.get(table, ()):
                row[key] += warning_count
    pft_selection = None
    if pft_window_query is not None:
        from cpu_hierarchy import PftWindow, function_thread_filter
        window, report = pft_window_query
        segments = module_history.selected_segments if module_history is not None else None
        _, visible_thread = function_thread_filter(tables, *pft_window_threads) if pft_window_threads else (None, None)
        game = tables['CpuCapture'][0].get('GameProcessId')
        logical_game = game if pft_window_threads and pft_window_threads[0] in (None, game) else None
        pft_selection = PftWindow(capture, tables, window, segments, visible_thread=visible_thread,
                                  logical_game=logical_game)
        if module_history is not None:
            stable = module_history.windows[module_history.index]
            if not stable.start <= pft_selection.start < pft_selection.stop <= stable.stop:
                raise ValueError('PFT analysis range extends outside the selected stable map window')
    if pft_paths:
        anchored_calls = None
        if pft_timeline_calls is not None or pft_function_bars is not None:
            from cpu_hierarchy import PftWindow

            segments = module_history.selected_segments if module_history is not None else None
            logical = tables.get('UltBar') or (pft_function_bars is not None and tables.get('FiberBar'))
            plot_scope = dict(logical_game=metadata.get('GameProcessId'), visible_thread=lambda _: True) if logical else {}
            anchored_calls = (PftWindow(capture, tables, (0, UINT64), segments, **plot_scope),
                              pft_timeline_calls, pft_function_bars)
        add_pft_records(tables, pft_paths, digest.hexdigest(), pft_cpu_hz, skipped,
                        estimate_time=pft_estimated_time, range_anchors=pft_selection,
                        module_history=module_history, anchored_calls=anchored_calls)
        if pft_stock_plot is not None:
            from cpu_timeline import apply_stock_function_chart_coordinates

            decoder, query, mode, stock_graph = pft_stock_plot
            apply_stock_function_chart_coordinates(capture, decoder, pft_paths[0], pft_function_bars,
                                                   anchored_calls[0], query, mode, tables=tables,
                                                   stock_trees=stock_graph.get('invocations', ()),
                                                   syscall_intervals=stock_graph.get('syscall_intervals'))
    if pft_selection is not None:
        pft_selection.finish_anchors()
        selected = {'CpuCapture': [dict(metadata)], **{name: tables[name] for name in
                    ('Process', 'Thread', 'Fiber', 'Ult', 'ThreadBar') if name in tables}}
        gaps = defaultdict(int)
        add_pft_records(selected, pft_paths, digest.hexdigest(), pft_cpu_hz, gaps,
                        estimate_time=pft_estimated_time, selection=pft_selection, module_history=module_history)
        report.update(records=selected.get('FunctionRecord', ()), gaps=dict(gaps))
        if (logical_runtime := pft_selection.logical_runtime(tables)) is not None:
            report['logical_runtime'] = logical_runtime
    if 'UserMarkerBar' in tables:
        add_marker_records(tables, skipped)
    return dict(tables), dict(skipped)


def pft_report(args, directory, *, chart_graph=None, stock_query=None, function_query=None, estimated_time=None):
    output = Path(directory) / 'calls.jsonl'
    tool = Path(__file__).with_name('pft.py').resolve()
    command = [sys.executable, str(tool), str(args.input), '--decoder', str(args.pft_decoder),
               '--elapsed-cycles', '--calls', str(output)]
    if args.module_map is not None:
        command.extend(('--module-map', str(args.module_map)))
    for image in args.elf:
        command.extend(('--elf', image))
    if args.recorded_code:
        command.extend(('--recorded-code', str(args.recorded_code)))
    if getattr(args, 'pft_pa_raw', None) is not None:
        command.extend(('--pa-raw', str(args.pft_pa_raw)))
    infer_clock = args.pft_estimated_time if estimated_time is None else estimated_time
    if infer_clock:
        command.append('--infer-clock')
    elif args.pft_clock_markers:
        command.append('--clock-markers')
    ranged_hierarchy = args.range is not None and any(
        query is not None for query in (args.forward_function, args.reverse_function, stock_query))
    if (args.timeline is not None or ranged_hierarchy or function_query is not None
            or getattr(args, 'pft_pa_raw', None) is not None) and (
            infer_clock or args.pft_clock_markers):
        command.append('--elapsed-pa')
    if chart_graph is not None:
        command.extend(('--stock-callgraph', stock_query if stock_query is not None else function_query))
        if stock_query is not None or args.function_plot_stock_coordinates == 'wait-clock':
            command.append('--stock-callgraph-range-effects')
    result = subprocess.run(command, stdout=subprocess.PIPE if chart_graph is not None else subprocess.DEVNULL)
    if result.returncode:
        raise ValueError('Could not produce the invocation history from this native RZR')
    if chart_graph is not None:
        chart_graph.update(json.loads(result.stdout)['stock_callgraph'])
    return output


def write_view_report(path, summary, *, disassemble=False):
    views = {
        'function_ranking': ('functions', 'FunctionAddress'),
        'marker_ranking': ('markers', 'UserMarkerName'),
        'syscall_search': ('matches', 'SyscallBarId'),
        'marker_search': ('matches', 'UserMarkerBarId'),
        'function_search': ('matches', 'CallId'),
        'syscall_plot': ('points', 'SyscallBarId'),
        'thread_plot': ('points', 'ThreadBarId'),
        'function_plot': ('points', 'CallId'),
        'function_chart': ('rows', 'name'),
        'ult_wait_plot': ('points', 'WaitUltBarId'),
        'ult_yield_plot': ('points', 'YieldUltBarId'),
        'marker_plot': ('points', 'UserMarkerBarId'),
        'marker_chart': ('rows', 'name'),
        'forward_hierarchy': ('records', 'ObjectName'),
        'reverse_hierarchy': ('records', 'ObjectName'),
        'static_disassembly': ('disassembly', 'address'),
        'function_drilldown': ('disassembly', 'address') if disassemble else ('source_lines', 'source_file'),
    }
    report, = ((summary[name][rows], header) for name, (rows, header) in views.items() if name in summary)
    rows, header = report
    fields = list(dict.fromkeys(key for row in rows for key in row)) or [header]
    with path.open('x', encoding='utf-8', newline='') as output:
        writer = csv.DictWriter(output, fields, delimiter='\t' if path.suffix.lower() == '.tsv' else ',')
        writer.writeheader()
        for row in rows:
            writer.writerow({key: json.dumps(value, ensure_ascii=False, separators=(',', ':'))
                             if isinstance(value, (list, tuple, dict)) else value for key, value in row.items()})


def main(argv=None, *, elf_digests=None):
    raw_arguments = sys.argv[1:] if argv is None else argv
    options, argv = parse_presentation(raw_arguments)
    quiet_capture = (options.quiet and argv and argv[0] in ('load', 'cpu-trace')
                     and '--help' not in argv and '-h' not in argv)
    with presentation(options, suppress_progress=quiet_capture) as log:
        options.log_stream = log
        try:
            trace_parameters(options, raw_arguments)
            if options.version:
                show_version()
                return
            return command(argv, options, elf_digests=elf_digests)
        except (OSError, ValueError, KeyError, sqlite3.Error, ET.ParseError, subprocess.CalledProcessError) as error:
            if log is not None:
                print(f'occam: {error}', file=log, flush=True)
            raise
        finally:
            if options.pause and not options.quiet:
                pause_before_exit()


def command(argv, options, *, elf_digests=None):
    if argv and argv[0].startswith('--help='):
        argv = ['help', argv[0].split('=', 1)[1], *argv[1:]]
    if argv and argv[0] == 'help':
        if len(argv) == 1:
            argv = ['--help']
        elif len(argv) == 2 and argv[1] in ('load', 'cpu-trace', 'export', 'config', 'schema', 'save-as'):
            argv = [argv[1], '--help']
        else:
            raise ValueError('Choose one of load, cpu-trace, export, config, schema or save-as for help')
    if options.debug:
        commands = ('load', 'cpu-trace', 'export', 'config', 'schema', 'save-as')
        operation = argv[0] if argv and argv[0] in commands else 'inspect'
        diagnostic(options, f'command {operation}', level=2)
    if argv and argv[0] in ('load', 'cpu-trace'):
        from occam_control import main as control_main
        return control_main(argv[0], argv[1:], options=options)
    if argv and argv[0] == 'config':
        from occam_config import main as config_main
        return config_main(argv[1:], options=options)
    if argv and argv[0] == 'schema':
        ap = command_parser(options, prog='occam.py schema', description='Describe the supported Razor export schema.')
        ap.add_argument('output', type=Path, nargs='?', help='write to a new file instead of stdout')
        args = ap.parse_args(argv[1:])
        with args.output.open('x', encoding='utf-8') if args.output else nullcontext(sys.stdout) as output:
            write_schema(output)
        return
    if argv and argv[0] == 'save-as':
        ap = command_parser(options, prog='occam.py save-as', description='Save an existing native Razor capture to a new file.')
        ap.add_argument('input', type=Path)
        ap.add_argument('output', type=Path)
        args = ap.parse_args(argv[1:])
        save_archive(args.input, args.output)
        return
    explicit_export = bool(argv and argv[0] == 'export')
    ap = command_parser(options, prog='occam.py export' if explicit_export else None,
                        description=__doc__, epilog='Commands: load, cpu-trace, export, config, schema, save-as, help.')
    ap.add_argument('input', type=Path, help='native CPU .rzr, VitaSDK ELF/SELF or Razor XML/SQLite export')
    if explicit_export:
        ap.add_argument('output', type=Path, nargs='?', help='new export file')
    ap.add_argument('--syscall-catalog', type=Path,
                    help='Razor export supplying syscall names and signatures for native RZR or static input')
    ap.add_argument('--stock-syscall-ids', action='store_true',
                    help='use the SDK Unknown ID for native NIDs missing from the supplied stock catalog '
                         '(default when the catalog has the NID-zero Unknown row)')
    ap.add_argument('--stock-thread-rows', action='store_true',
                    help='omit native threads with only metadata from XML or SQLite export (default for native RZR)')
    ap.add_argument('--counter-catalog', type=Path,
                    help='Razor CPU export supplying native CPU counter names and precision')
    ap.add_argument('--pft-calls', type=Path, action='append', default=[],
                    help='invocation history from pft.py --calls on the same native RZR; may be repeated')
    ap.add_argument('--pft-decoder', type=Path, metavar='PTM_DECODE',
                    help='decode native PFT, or read its clocks with --pft-calls and --stock-function-range')
    ap.add_argument('--module-map', type=Path, metavar='MAP.JSON',
                    help='use the witnessed executable map with --pft-decoder or version 2 --pft-calls')
    ap.add_argument('--pft-map-window', type=int, metavar='INDEX',
                    help='export PFT calls and symbols from one zero-based PA map window')
    pft_clock = ap.add_mutually_exclusive_group()
    pft_clock.add_argument('--pft-cpu-hz', type=int,
                           help='recorded constant CPU frequency, to convert PFT cycles to export ticks')
    pft_clock.add_argument('--pft-estimated-time', action='store_true',
                           help='export estimated PFT times with a warning; infer them with --pft-decoder '
                                '(default unless --pft-cpu-hz or --pft-clock-markers is set)')
    pft_clock.add_argument('--pft-clock-markers', action='store_true',
                           help='use recorded CPU clock markers with --pft-decoder')
    ap.add_argument('--pft-pa-raw', type=Path, metavar='CAPTURE.raw',
                    help='use matched original PAMP blocks for missing PFT timing with --pft-decoder')
    ap.add_argument('--elf', action='append', default=[], metavar='ELF[=TEXT_BASE]',
                    help='matching ELF for native PC samples, --pft-decoder or static SELF symbols')
    ap.add_argument('--recorded-code', type=Path,
                    help='matching native 2WAR capture with module-info anchors for relocatable ELFs')
    from cpu_hierarchy import hierarchy_report
    from cpu_static import static_code_range
    from cpu_summary import marker_search, summarize, syscall_search, window_arg
    from function_report import MARKER_RANK_FIELDS, RANK_FIELDS, function_drilldown, function_ranking, marker_ranking
    from cpu_timeline import CHART_TIME_METRICS, FUNCTION_CHART_COUNTERS, MARKER_CHART_COUNTERS
    ap.add_argument('--summary', action='store_true', help='include CPU scheduling and frame statistics')
    ap.add_argument('--timeline', type=Path, metavar='TRACE.json',
                    help='write selected native CPU bars and time-anchored PFT calls as a Perfetto trace')
    ap.add_argument('--include-thread', action='append', type=marker_thread_arg, metavar='PID:TID', default=[],
                    help='show only these physical threads in summaries, timelines, marker searches, function hierarchies and supported plots')
    ap.add_argument('--exclude-thread', action='append', type=marker_thread_arg, metavar='PID:TID', default=[],
                    help='hide this thread in supported reports and marker searches unless an include list applies')
    priority_cores = ap.add_mutually_exclusive_group()
    priority_cores.add_argument('--timeline-priority-cores', action='store_true',
                                help='also put recorded priority changes on their physical thread’s running CPU lane')
    priority_cores.add_argument('--timeline-stock-priority-cores', action='store_true',
                                help='also place priority changes on SDK display lanes, including labeled fallback')
    ap.add_argument('--find-syscall', metavar='NAME_OR_ID', help='find saved syscall intervals and kernel object labels')
    ap.add_argument('--plot-syscall', metavar='NAME_OR_ID',
                    help='report start times and range-clipped durations for each occurrence of one syscall')
    ap.add_argument('--plot-thread', action='store_true',
                    help='report start times and range-clipped running durations for selected physical threads')
    ap.add_argument('--thread-plot-core', type=int, choices=range(4), metavar='CORE',
                    help='limit --plot-thread to the selected recorded CPU core (0–3)')
    ap.add_argument('--plot-function', metavar='NAME_OR_ADDRESS',
                    help='plot witnessed PFT calls in a range for one --tid or visible threads of the captured process')
    ap.add_argument('--function-plot-metric', choices=('inclusive-time', 'exclusive-time', 'duration'),
                    help='select inclusive, self, or elapsed function time (default inclusive-time)')
    chart_coordinates = ap.add_mutually_exclusive_group()
    chart_coordinates.add_argument('--function-plot-stock-ties', dest='function_plot_stock_coordinates',
                                   action='store_const', const='ties',
                                   help='apply the SDK chart clock to verified logical invocations and same-run entry ties')
    chart_coordinates.add_argument('--function-plot-stock-irq-clock', dest='function_plot_stock_coordinates',
                                   action='store_const', const='irq-clock',
                                   help='apply the SDK chart clock to proved same-core IRQ calls across runs')
    chart_coordinates.add_argument('--function-plot-stock-wait-clock', dest='function_plot_stock_coordinates',
                                   action='store_const', const='wait-clock',
                                   help='apply the SDK chart clock to proved blocking callers across runs')
    ap.add_argument('--thread-plot-details', action='store_true',
                    help='include recorded priority and any saved CPU affinity in the thread plot')
    ap.add_argument('--plot-ult-wait', type=lambda value: int(value, 0), metavar='ULT_ID',
                    help='report durations between recorded ULT wait and resume boundaries')
    ap.add_argument('--plot-ult-yield', type=lambda value: int(value, 0), metavar='ULT_ID',
                    help='report recorded ULT yield-to-resume latency and its physical thread owners')
    ap.add_argument('--ult-wait-pa', type=Path, metavar='CAPTURE.raw',
                    help='split matching plotted or timeline ULT waits at their original recorded wakeups')
    ap.add_argument('--plot-marker', metavar='NAME',
                    help='plot recorded intervals of this physical-thread user marker')
    ap.add_argument('--marker-plot-metric', choices=('inclusive-time', 'exclusive-time', 'duration'),
                    help='plot running time or clipped elapsed duration (default inclusive-time)')
    ap.add_argument('--marker-plot-counters', action='store_true',
                    help='include full-marker hardware cycle counts and saved PMU counter deltas')
    charts = ap.add_mutually_exclusive_group()
    charts.add_argument('--function-chart', nargs='?', const='', metavar='NAME_OR_ADDRESS',
                        help='show collapsed function bars by name and address')
    charts.add_argument('--marker-chart', nargs='?', const='', metavar='NAME',
                        help='show collapsed user-marker bars by name')
    chart_metrics = tuple(dict.fromkeys((*CHART_TIME_METRICS, *FUNCTION_CHART_COUNTERS, *MARKER_CHART_COUNTERS)))
    ap.add_argument('--chart-metric', choices=chart_metrics,
                    help='select the collapsed bar value (default inclusive-time)')
    ap.add_argument('--plot-order', choices=('length', 'time'),
                    help='order plot rows by decreasing duration or start time (default length)')
    ap.add_argument('--find-marker', metavar='NAME', help='find saved timeline bars for this exact user marker name')
    ap.add_argument('--find-function', metavar='NAME_OR_ADDRESS',
                    help='find witnessed function invocations by name or address, longest elapsed span first')
    ap.add_argument('--marker-order', choices=('time', 'longest'),
                    help='order matching marker bars by start time or full duration')
    ap.add_argument('--rank-functions', choices=(*RANK_FIELDS, 'small-hot', 'small-hot-hits', 'small-hot-calls'),
                    help='rank saved function hits or invocation statistics')
    ap.add_argument('--rank-markers', choices=MARKER_RANK_FIELDS,
                    help='rank the game’s saved marker statistics or rebuilt chart context switches')
    ap.add_argument('--marker-view', choices=('export', 'summary'),
                    help='select the marker ranking model (default export)')
    ap.add_argument('--include-marker-thread', action='append', type=marker_thread_arg, metavar='PID:TID', default=[],
                    help='include only these physical threads for each specified process in marker plots and rebuilt reports')
    ap.add_argument('--exclude-marker-thread', action='append', type=marker_thread_arg, metavar='PID:TID', default=[],
                    help='exclude these physical threads from marker plots and rebuilt reports')
    ap.add_argument('--limit', type=int, metavar='COUNT', help='limit rankings or matching marker bars')
    ap.add_argument('--drilldown', metavar='NAME_OR_ADDRESS', help='group saved waypoints by function source line')
    ap.add_argument('--disassemble', action='store_true', help='include mapped ARM, Thumb and data in the drilldown')
    ap.add_argument('--static-code', type=static_code_range, metavar='START:STOP:ISA',
                    help='disassemble a stripped ELF or unencrypted SELF range as arm or thumb')
    static_stock = ap.add_mutually_exclusive_group()
    static_stock.add_argument('--static-stock-bounds', action='store_true',
                              help='export stock min/max sizes for split DWARF-only functions in static XML or SQLite '
                                   '(default for linked ELF/SELF when pyelftools is installed)')
    static_stock.add_argument('--static-stock-obj-addresses', action='store_true',
                              help='use stock section-relative symbol addresses in static OBJ XML or SQLite exports '
                                   '(default for relocatable ARM OBJ)')
    ap.add_argument('--evaluate-warnings', action='store_true',
                    help='include the schema-8 PSP2 CPU warning evaluation report in JSON output')
    ap.add_argument('--utilization-threshold', type=int, metavar='PERCENT',
                    help='override the configured user-core utilization warning threshold (0-100)')
    ap.add_argument('--range', type=window_arg, metavar='START:STOP', help='analysis window in PA ticks')
    ap.add_argument('--pid', type=lambda value: int(value, 0), help='limit analysis to a process ID')
    ap.add_argument('--tid', type=lambda value: int(value, 0), help='limit analysis to a thread ID')
    ap.add_argument('--thread-order', choices=('runtime', 'context-switches'),
                    help='rank summary threads by runtime or context switches (default runtime)')
    ap.add_argument('--report', type=Path, metavar='REPORT.csv|REPORT.tsv',
                    help='export the rows of one selected lookup, plot, hierarchy, rank or drilldown report')
    ap.add_argument('--xml-stock-context-bars', action='store_true',
                    help='nest fiber intervals under Fiber and omit ULT intervals as in stock CPU XML '
                         '(default for CPU XML exports)')
    hierarchy = ap.add_mutually_exclusive_group()
    hierarchy.add_argument('--forward-function', nargs='?', const='', metavar='NAME_OR_ADDRESS',
                           help='show the function tree or the descendants of a function')
    hierarchy.add_argument('--forward-marker', nargs='?', const='', metavar='NAME',
                           help='show the marker tree or the descendants of a marker')
    hierarchy.add_argument('--reverse-function', metavar='NAME_OR_ADDRESS', help='list recorded callers of a function')
    hierarchy.add_argument('--reverse-marker', metavar='NAME', help='list enclosing scopes of a user marker')
    ap.add_argument('--stock-function-range', action='store_true',
                    help='use a witnessed native function range for hierarchy or chart counters '
                         '(default for ranged native function chart counters)')
    out = ap.add_mutually_exclusive_group()
    out.add_argument('--xml', type=Path, help='write Razor XML')
    out.add_argument('--sqlite', type=Path, help='write Razor tables to SQLite')
    ap.add_argument('--ddl', action='store_true', help='write a reloadable .sql companion to the SQLite export')
    if explicit_export:
        out.add_argument('-f', '--format', choices=('xml', 'sqlite'), help='choose the export format')
    args = ap.parse_args(argv[1:] if explicit_export else argv)
    queries = (args.forward_function, args.forward_marker, args.reverse_function, args.reverse_marker)
    query = next((value for value in queries if value is not None), None)
    marker_query = args.forward_marker is not None or args.reverse_marker is not None
    function_query = query is not None and not marker_query
    chart_requested = args.function_chart is not None or args.marker_chart is not None
    chart_metric = args.chart_metric or 'inclusive-time'
    chart_counters = FUNCTION_CHART_COUNTERS if args.function_chart is not None else MARKER_CHART_COUNTERS
    if args.chart_metric is not None and not chart_requested:
        ap.error('--chart-metric requires --function-chart or --marker-chart')
    if chart_requested and chart_metric not in CHART_TIME_METRICS and chart_metric not in chart_counters:
        ap.error(f'--chart-metric {chart_metric} is unavailable for this chart')
    function_chart_counts = args.function_chart is not None and chart_metric in FUNCTION_CHART_COUNTERS
    function_chart_times = args.function_chart is not None and not function_chart_counts
    function_bar_query = next((value for value in (args.plot_function, args.find_function,
                                                   args.function_chart if function_chart_times else None)
                               if value is not None), None)
    stock_range_query = args.forward_function or (args.function_chart if function_chart_counts else None)
    reverse_query = args.reverse_function is not None or args.reverse_marker is not None
    if args.marker_view is not None and args.rank_markers is None:
        ap.error('--marker-view requires --rank-markers')
    marker_chart = args.rank_markers == 'context-switches'
    marker_thread_filter = None
    if args.include_marker_thread or args.exclude_marker_thread:
        rebuilt_rank = marker_chart or args.marker_view == 'summary'
        if (not (marker_query or rebuilt_rank or args.plot_marker is not None or args.marker_chart is not None)
                or (args.rank_markers and not rebuilt_rank)):
            ap.error('Marker thread filters require a marker plot, hierarchy or rebuilt ranking')
        marker_thread_filter = dict(include=sorted(set(args.include_marker_thread)),
                                    exclude=sorted(set(args.exclude_marker_thread)))
    if marker_chart and args.marker_view is not None:
        ap.error('--rank-markers context-switches uses the marker chart; omit --marker-view')
    if any(value is not None for value in (args.range, args.pid, args.tid)) and not (
            args.summary or args.timeline is not None or query is not None
            or args.find_syscall is not None or args.find_marker is not None or args.find_function is not None
            or args.plot_syscall is not None or args.plot_thread or args.plot_marker is not None
            or args.plot_ult_wait is not None or args.plot_ult_yield is not None or args.plot_function is not None
            or args.marker_view == 'summary' or marker_chart or chart_requested):
        ap.error('--range, --pid and --tid require --summary, --timeline, a hierarchy, lookup or plot query, '
                 '--marker-view summary, or --rank-markers context-switches')
    if args.marker_order is not None and args.find_marker is None:
        ap.error('--marker-order requires --find-marker')
    if args.plot_order is not None and not args.plot_thread and all(
            value is None for value in (args.plot_syscall, args.plot_marker, args.plot_ult_wait, args.plot_ult_yield,
                                        args.plot_function)):
        ap.error('--plot-order requires a plot query')
    thread_filters = bool(args.include_thread or args.exclude_thread)
    pft_requested = bool(args.pft_calls or args.pft_decoder)
    # Default PFT timing in Occam to estimated clock conversion unless a fixed
    # rate or clock markers are requested; strict measured bounds stay in pft.py.
    use_pft_estimated_time = args.pft_estimated_time or (
        pft_requested and args.pft_cpu_hz is None and not args.pft_clock_markers)
    auto_stock_function_range = bool(
        function_chart_counts and args.range is not None and args.pft_decoder is not None
        and (args.tid is not None or thread_filters)
        and (bool(stock_range_query) or (query is None and args.tid is not None))
        and not (args.elf or args.recorded_code or args.module_map or args.function_plot_stock_coordinates)
        and (not args.pft_calls or (len(args.pft_calls) == 1 and (
            thread_filters or (args.function_chart and args.tid is not None
                               and args.forward_function is None and args.reverse_function is None))))
    )
    use_stock_function_range = bool(args.stock_function_range or auto_stock_function_range)
    stock_logical_history = bool(use_stock_function_range and thread_filters and len(args.pft_calls) == 1)
    saved_stock_plot = (args.function_plot_stock_coordinates == 'ties' and len(args.pft_calls) == 1
                        and function_bar_query is not None)
    saved_irq_range = bool(use_stock_function_range and function_chart_counts and args.function_chart
                           and args.tid is not None and len(args.pft_calls) == 1
                           and args.forward_function is None and args.reverse_function is None)
    if args.pft_calls and args.pft_decoder and not (stock_logical_history or saved_stock_plot or saved_irq_range):
        ap.error('Combine --pft-calls and --pft-decoder with one saved history for a stock range or stock-timing query')
    if args.plot_thread and args.tid is None and not thread_filters:
        ap.error('--plot-thread requires --tid or thread visibility filters')
    if args.timeline_priority_cores and args.timeline is None:
        ap.error('--timeline-priority-cores requires --timeline')
    if args.timeline_stock_priority_cores and args.timeline is None:
        ap.error('--timeline-stock-priority-cores requires --timeline')
    if thread_filters:
        if not (args.summary or args.timeline is not None or args.plot_syscall is not None or args.plot_thread
                or args.plot_ult_wait is not None or args.plot_ult_yield is not None
                or function_bar_query is not None or args.find_marker is not None or function_query
                or function_chart_counts):
            ap.error('Thread visibility filters require a summary, timeline, supported plot, search or function hierarchy')
        if args.tid is not None:
            ap.error('Thread visibility filters and --tid focus are separate modes')
    if args.thread_plot_details and not args.plot_thread:
        ap.error('--thread-plot-details requires --plot-thread')
    if args.thread_plot_core is not None and not args.plot_thread:
        ap.error('--thread-plot-core requires --plot-thread')
    if args.plot_function is not None:
        if args.range is None or (args.tid is None and not thread_filters) or not (args.pft_calls or args.pft_decoder):
            ap.error('--plot-function requires --range, --tid or thread filters, and --pft-calls or --pft-decoder')
        if args.pft_decoder and not (saved_stock_plot or use_pft_estimated_time or args.pft_clock_markers):
            ap.error('--plot-function with --pft-decoder requires --pft-estimated-time or --pft-clock-markers')
    if function_chart_times:
        if not (args.pft_calls or args.pft_decoder):
            ap.error('Function chart times require native RZR timing and --pft-calls or --pft-decoder')
        if args.pft_decoder and not (saved_stock_plot or use_pft_estimated_time or args.pft_clock_markers):
            ap.error('Function chart times with --pft-decoder require --pft-estimated-time or --pft-clock-markers')
    if function_chart_counts and args.range is not None and not use_stock_function_range:
        ap.error('Selected function chart counters require --stock-function-range with native RZR timing')
    if args.find_function is not None:
        if not (args.pft_calls or args.pft_decoder):
            ap.error('--find-function requires --pft-calls or --pft-decoder')
        if args.pft_decoder and not (saved_stock_plot or use_pft_estimated_time or args.pft_clock_markers):
            ap.error('--find-function with --pft-decoder requires --pft-estimated-time or --pft-clock-markers')
    if args.function_plot_metric is not None and args.plot_function is None:
        ap.error('--function-plot-metric requires --plot-function')
    if args.function_plot_stock_coordinates and (function_bar_query is None or args.pft_decoder is None
                                                 or args.elf or args.recorded_code or args.module_map):
        ap.error(f'--function-plot-stock-{args.function_plot_stock_coordinates} requires a function plot or search '
                 'and --pft-decoder with archived code')
    if (args.function_plot_stock_coordinates and args.plot_function is not None
            and args.find_function is not None and args.plot_function != args.find_function):
        ap.error('A function plot and search with stock coordinates require the same query')
    if args.function_plot_stock_coordinates and function_chart_times and (
            not args.function_chart or args.function_chart != function_bar_query):
        ap.error('Stock coordinates require a named function chart matching any concurrent plot or search')
    if args.ult_wait_pa is not None and args.plot_ult_wait is None and args.timeline is None:
        ap.error('--ult-wait-pa requires --plot-ult-wait or --timeline')
    if args.marker_plot_metric is not None and args.plot_marker is None:
        ap.error('--marker-plot-metric requires --plot-marker')
    if args.marker_plot_counters and args.plot_marker is None:
        ap.error('--marker-plot-counters requires --plot-marker')
    if args.thread_order is not None and not args.summary:
        ap.error('--thread-order requires --summary')
    return_started_chart = bool(use_stock_function_range and function_chart_counts
                                and query is None and args.tid is not None)
    if use_stock_function_range and ((not stock_range_query and not return_started_chart) or args.range is None
                                     or (args.tid is None and not thread_filters)
                                     or not args.pft_decoder or args.elf or args.recorded_code or args.module_map
                                     or args.function_plot_stock_coordinates):
        ap.error('--stock-function-range requires a named --forward-function or a function counter chart, '
                 '--range, --tid or thread filters, '
                 'and --pft-decoder with archived code')
    pft_window = {} if (query is not None and args.range is not None and not marker_query
                        and not use_stock_function_range) else None
    if pft_window is not None and not (args.pft_calls or args.pft_decoder):
        ap.error('Clipping PFT calls needs native RZR timing and --pft-calls or --pft-decoder')
    if args.limit is not None and (not (args.rank_functions or args.rank_markers or args.find_marker is not None
                                       or args.find_function is not None or chart_requested)
                                   or args.limit < 1):
        ap.error('--limit requires a chart, ranking or marker/function search and a positive count')
    if args.disassemble and not args.drilldown:
        ap.error('--disassemble requires --drilldown')
    if args.utilization_threshold is not None and not 0 <= args.utilization_threshold <= 100:
        ap.error('--utilization-threshold must be a percentage from 0 to 100')
    if explicit_export:
        if args.xml or args.sqlite:
            if args.output is not None:
                ap.error('Choose the output path once')
        else:
            from occam_config import defaults
            output_format = args.format or defaults()['export.format']
            path = args.output or args.input.with_suffix('.xml' if output_format == 'xml' else '.db')
            setattr(args, output_format, path)
    if args.xml_stock_context_bars and args.xml is None:
        ap.error('--xml-stock-context-bars requires XML output')
    if args.stock_syscall_ids and (not args.syscall_catalog or not (args.xml or args.sqlite)):
        ap.error('--stock-syscall-ids requires --syscall-catalog and XML or SQLite output')
    if args.stock_thread_rows and not (args.xml or args.sqlite):
        ap.error('--stock-thread-rows requires XML or SQLite output')
    if args.ddl and args.sqlite is None:
        ap.error('--ddl requires a SQLite export')
    sql_script = args.sqlite.with_name(args.sqlite.name + '.sql') if args.ddl else None
    outputs = (args.input, args.xml, args.sqlite, sql_script)
    if args.report is not None:
        if args.report.suffix.lower() not in ('.csv', '.tsv'):
            ap.error('--report requires a .csv or .tsv file')
        views = (query, args.find_syscall, args.find_marker, args.find_function, args.plot_syscall, args.plot_marker,
                 args.plot_ult_wait, args.plot_ult_yield, args.plot_function, args.rank_functions, args.rank_markers,
                 args.drilldown, args.static_code, args.function_chart, args.marker_chart, True if args.plot_thread else None)
        if sum(view is not None for view in views) != 1:
            ap.error('--report requires exactly one lookup, plot, rank, hierarchy or drilldown query')
        if any(args.report.resolve() == path.resolve() for path in outputs if path):
            ap.error('--report requires a separate file')
    if args.timeline is not None and any(args.timeline.resolve() == path.resolve()
                                         for path in (*outputs, args.report) if path):
        ap.error('--timeline requires a separate file')
    pft_module_window = None
    if args.module_map is not None or args.pft_map_window is not None:
        if (args.module_map is None or args.pft_map_window is None or args.pft_map_window < 0
                or (args.pft_decoder is None and len(args.pft_calls) != 1)):
            ap.error('Specify --module-map MAP.JSON, --pft-map-window INDEX and --pft-decoder or one --pft-calls report')
        if args.elf or args.recorded_code:
            ap.error('PFT map window export uses its own executable images')
        pft_module_window = args.module_map, args.pft_map_window
    if args.pft_cpu_hz is not None and (args.pft_cpu_hz <= 0 or not pft_requested):
        ap.error('--pft-cpu-hz must be positive and requires --pft-calls or --pft-decoder')
    if args.pft_estimated_time and not pft_requested:
        ap.error('--pft-estimated-time requires --pft-calls or --pft-decoder')
    if args.pft_clock_markers and not args.pft_decoder:
        ap.error('--pft-clock-markers requires --pft-decoder')
    if args.pft_pa_raw is not None and (not args.pft_decoder or not use_pft_estimated_time or args.module_map):
        ap.error('--pft-pa-raw requires --pft-decoder and --pft-estimated-time with native archived slices')
    if args.recorded_code and not (args.elf or args.pft_decoder):
        ap.error('--recorded-code requires --elf or --pft-decoder')
    load_start = monotonic()
    with args.input.open('rb') as stream:
        header = stream.read(18)
    magic = header[:16]
    is_relocatable_obj = (len(header) >= 18 and header.startswith(b'\x7fELF\x01\x01\x01')
                          and header[16:18] == b'\x01\0')
    if function_chart_counts and magic.startswith(b'rzrA') and not use_stock_function_range:
        ap.error('Native function chart counters require --stock-function-range. '
                 'For whole-capture counters use a stock XML or SQLite export.')
    if args.stock_syscall_ids and not magic.startswith(b'rzrA'):
        ap.error('--stock-syscall-ids requires a native CPU RZR')
    if args.stock_thread_rows and not magic.startswith(b'rzrA'):
        ap.error('--stock-thread-rows requires a native CPU RZR')
    if args.find_function is not None and not magic.startswith(b'rzrA'):
        ap.error('--find-function requires a native CPU RZR')
    if args.ult_wait_pa is not None and not magic.startswith(b'rzrA'):
        ap.error('--ult-wait-pa requires a native RZR to establish its PA origin')
    skipped = None
    images = [] if args.drilldown else None
    warning_report = {} if args.evaluate_warnings else None
    sample_timing = {}
    pft_timeline_calls = [] if args.timeline is not None else None
    pft_function_bars = [] if function_bar_query is not None or saved_irq_range else None
    chart_mode = args.function_plot_stock_coordinates
    chart_graph = {} if ((use_stock_function_range and stock_range_query and not (stock_logical_history or saved_irq_range))
                         or chart_mode == 'irq-clock'
                         or (chart_mode == 'wait-clock' and args.pft_clock_markers)) else None
    stock_range_records = None
    stock_logical_range = None
    return_started_counts = None
    return_started_source = None
    pft_module_report = {} if pft_module_window is not None else None
    warning_rules, threshold = None, DEFAULT_UTILIZATION_THRESHOLD
    if (args.evaluate_warnings or args.utilization_threshold is not None) and not magic.startswith(b'rzrA'):
        ap.error('--evaluate-warnings and --utilization-threshold require a native PSP2 CPU RZR')
    if magic.startswith(b'rzrA'):
        from occam_config import warning_settings
        warning_rules, threshold = warning_settings()
        if args.utilization_threshold is not None:
            threshold = args.utilization_threshold
    diagnostic(options, f'opening {args.input}')
    static_input = magic.startswith((b'\x7fELF', b'SCE\0'))
    if args.static_code is not None and not static_input:
        ap.error('--static-code requires an ELF, OBJ or SELF image')
    if args.static_stock_bounds and (not static_input or not (args.xml or args.sqlite)):
        ap.error('--static-stock-bounds requires a static ELF or SELF XML/SQLite export')
    if args.static_stock_obj_addresses and (not static_input or not (args.xml or args.sqlite)):
        ap.error('--static-stock-obj-addresses requires a static OBJ XML/SQLite export')
    # Default static SQLite/XML exports to Sony's stock bounds (linked ELF/SELF)
    # or section-relative OBJ addresses (relocatable ARM OBJ).
    use_static_stock_obj_addresses = bool(
        args.static_stock_obj_addresses or (
            static_input and (args.xml or args.sqlite) and is_relocatable_obj
            and not args.static_stock_bounds
            and (not args.elf or Path(args.elf[0]).resolve() == args.input.resolve())
        )
    )
    use_static_stock_bounds = bool(
        args.static_stock_bounds or (
            static_input and (args.xml or args.sqlite) and not is_relocatable_obj
            and not use_static_stock_obj_addresses
            and importlib.util.find_spec('elftools') is not None
        )
    )
    static_export = {} if use_static_stock_bounds or use_static_stock_obj_addresses else None
    if magic.startswith(b'rzrA'):
        syscalls = schema_catalog(args.syscall_catalog, 'Syscall') if args.syscall_catalog else None
        counters = schema_catalog(args.counter_catalog, 'PerformanceCounter') if args.counter_catalog else None
        stock_query = stock_range_query if use_stock_function_range else None
        decode_calls = args.pft_decoder and not (stock_logical_history or saved_stock_plot or saved_irq_range)
        with TemporaryDirectory(prefix='occam-pft-') if decode_calls else nullcontext() as scratch:
            calls = ([pft_report(args, scratch, chart_graph=chart_graph, stock_query=stock_query,
                                 function_query=function_bar_query, estimated_time=use_pft_estimated_time)]
                     if scratch is not None else args.pft_calls)
            tables, skipped = read_rzr(args.input, syscalls, calls, args.pft_cpu_hz, perf_counters=counters,
                                       sample_elfs=() if args.pft_decoder or args.drilldown else args.elf,
                                       recorded_code=args.recorded_code,
                                       pft_estimated_time=use_pft_estimated_time, warning_report=warning_report,
                                       utilization_threshold=threshold, warning_settings=warning_rules,
                                       function_catalog=bool(args.rank_functions or args.drilldown),
                                       function_images=images,
                                       pft_window_query=(args.range, pft_window) if pft_window is not None else None,
                                       pft_window_threads=(args.pid, args.tid, args.include_thread, args.exclude_thread)
                                       if function_query and thread_filters else None,
                                       sample_timing=sample_timing, elf_digests=elf_digests,
                                       pft_module_window=pft_module_window, pft_module_report=pft_module_report,
                                       pft_timeline_calls=pft_timeline_calls,
                                       thread_plot_details=args.thread_plot_details, pft_function_bars=pft_function_bars,
                                       include_native_modules=bool(args.xml or args.sqlite),
                                       include_native_functions=not (args.elf or args.recorded_code),
                                       pft_stock_plot=(args.pft_decoder, function_bar_query, chart_mode, chart_graph or {})
                                       if chart_mode else None)
            stock_capture = Document(args.input.read_bytes()) if use_stock_function_range else None
            if return_started_chart:
                from cpu_timeline import stock_return_started_wait, stock_return_started_window

                chart_pid = args.pid if args.pid is not None else tables['CpuCapture'][0].get('GameProcessId')
                if chart_pid is not None:
                    physical_counts = stock_return_started_window(
                        stock_capture, tables, calls[0], args.pft_decoder, args.range, chart_pid, args.tid)
                    if physical_counts is not None:
                        return_started_counts = {symbol: (count, 0, 0) for symbol, count in physical_counts.items()}
                        return_started_source = 'stock_return_started'
                    else:
                        def load_wait_graph(address):
                            if chart_graph is not None and chart_graph.get('address') == address:
                                return chart_graph
                            wait_graph = {}
                            work = Path(scratch) / 'wait-graph'
                            work.mkdir()
                            pft_report(args, work, chart_graph=wait_graph, stock_query=hex(address),
                                       estimated_time=use_pft_estimated_time)
                            return wait_graph

                        return_started_counts = stock_return_started_wait(
                            stock_capture, tables, calls[0], args.pft_decoder, args.range,
                            chart_pid, args.tid, load_wait_graph)
                        if return_started_counts is not None:
                            return_started_source = ('stock_return_started_irq' if any(
                                row[2] for row in return_started_counts.values()) else 'stock_return_started_wait')
            if saved_irq_range:
                from cpu_timeline import stock_saved_irq_range_counts

                chart_pid = args.pid if args.pid is not None else tables['CpuCapture'][0].get('GameProcessId')
                return_started_counts = stock_saved_irq_range_counts(
                    stock_capture, tables, calls[0], args.pft_decoder, pft_function_bars, args.function_chart,
                    args.range, chart_pid, args.tid)
                if return_started_counts is None:
                    raise ValueError('Saved stock counters need a verified physical IRQ window and complete child events')
                return_started_source = 'stock_irq_clipped_counters'
            elif stock_logical_history:
                from cpu_hierarchy import stock_logical_selected_records
                stock_range_records, stock_range_details, stock_logical_range = stock_logical_selected_records(
                    stock_capture, tables, calls[0], args.pft_decoder, stock_range_query,
                    args.range, args.pid, include_threads=args.include_thread, exclude_threads=args.exclude_thread)
            elif use_stock_function_range and return_started_counts is None:
                from cpu_hierarchy import stock_selected_pft_records

                if not stock_range_query:
                    raise ValueError('The return-started window needs named call and return edges in one complete '
                                     'physical slice, a verified blocking wait, or witnessed IRQ resumptions. '
                                     'Use a named function chart for verified subtree ranges.')
                stock_range_records, stock_range_details = stock_selected_pft_records(
                    stock_capture, tables, calls[0], args.pft_decoder,
                    chart_graph['invocations'], args.range, args.pid, args.tid, chart_graph['syscall_intervals'],
                    include_threads=args.include_thread, exclude_threads=args.exclude_thread,
                    interrupt_pa_ticks=chart_graph.get('interrupt_pa_ticks', {}))
    elif static_input:
        if args.counter_catalog or pft_requested or args.recorded_code:
            ap.error('Counter catalogs and PFT options require native RZR input')
        if len(args.elf) > 1:
            ap.error('Specify one matching ELF for static analysis')
        from cpu_static import read_static
        tables = read_static(args.input, Path(args.elf[0]) if args.elf else None,
                             include_symbols=(args.static_code is None or bool(args.drilldown or args.rank_functions)
                                              or static_export is not None),
                             stock_export=static_export if use_static_stock_bounds else None,
                             stock_obj_export=static_export if use_static_stock_obj_addresses else None)
        tables.update(ObjectType=indexed_types('ObjectType', OBJECT_TYPES),
                      FrameType=indexed_types('FrameType', CPU_FRAME_TYPES), ThreadIncident=thread_incident_types(),
                      WarningType=list(warning_definitions().values()))
        if args.syscall_catalog:
            tables['Syscall'] = list(schema_catalog(args.syscall_catalog, 'Syscall').values())
    else:
        if args.syscall_catalog or args.counter_catalog or pft_requested or (args.elf and not args.drilldown):
            ap.error('Catalogs and PFT options require native RZR input. ELF maps on exports require --drilldown')
        tables = (read_sqlite if magic == b'SQLite format 3\0' else read_xml)(args.input)
        if tables.get('HitCount'):
            dummy = [(row['Start'], row['Stop']) for row in tables.get('Frame', ())
                     if row.get('FrameTypeId') == 3 and 'Start' in row and 'Stop' in row]
            span = dummy[0] if len(dummy) == 1 else None
            sample_timing = sampling_time_metadata(None, span, 'exported_dummy_sync')
    capture = export_capture(tables)
    phase_time(options, 'load', load_start)
    if args.summary and 'CpuCapture' not in tables:
        ap.error('--summary requires a recorded CPU capture')
    if args.timeline and 'CpuCapture' not in tables:
        ap.error('--timeline requires a recorded CPU capture')
    if args.find_syscall is not None and 'CpuCapture' not in tables:
        ap.error('--find-syscall requires a recorded CPU capture')
    if args.plot_syscall is not None and 'CpuCapture' not in tables:
        ap.error('--plot-syscall requires a recorded CPU capture')
    if args.plot_thread and 'CpuCapture' not in tables:
        ap.error('--plot-thread requires a recorded CPU capture')
    if args.plot_ult_wait is not None and 'CpuCapture' not in tables:
        ap.error('--plot-ult-wait requires a recorded CPU capture')
    if args.plot_ult_yield is not None and not {'CpuCapture', 'UltBar'}.issubset(tables):
        ap.error('--plot-ult-yield requires a CPU capture with saved ULT bars')
    if args.plot_marker is not None and 'CpuCapture' not in tables:
        ap.error('--plot-marker requires a recorded CPU capture')
    if chart_requested and 'CpuCapture' not in tables:
        ap.error('A collapsed chart requires a recorded CPU capture')
    if args.find_marker is not None and 'CpuCapture' not in tables:
        ap.error('--find-marker requires a recorded CPU capture')
    marker_source = tables
    marker_window = args.range
    if marker_thread_filter is not None:
        marker_source = marker_thread_tables(tables, **marker_thread_filter)
        if marker_window is None:
            marker_window = (0, UINT64)
    hierarchy = None
    if query is not None:
        if 'CpuCapture' not in tables:
            ap.error('A hierarchy query requires a recorded CPU capture')
        hierarchy_tables = marker_source if marker_query else tables
        hierarchy_skips = defaultdict(int)
        marker_rebuilt = False
        saved_bars = {'UserMarkerBar', 'ThreadBar', 'Process', 'Thread', 'ScheduledObject'}.issubset(tables)
        if marker_query and args.range is not None and not saved_bars:
            ap.error('A selected marker range requires saved marker bars, scheduler bars and their owners')
        if marker_query and saved_bars and (any(value is not None for value in (marker_window, args.pid, args.tid))
                                           or not tables.get('UserMarkerRecord')):
            hierarchy_tables = dict(marker_source)
            add_marker_records(hierarchy_tables, hierarchy_skips, window=marker_window, pid=args.pid, tid=args.tid)
            marker_rebuilt = True
        if pft_window is not None:
            hierarchy_tables = dict(tables, FunctionRecord=pft_window['records'])
            hierarchy_skips.update(pft_window['gaps'])
        if stock_range_records is not None:
            hierarchy_tables = dict(tables, FunctionRecord=stock_range_records)
            if 'stock_thread_ranges' in stock_range_details:
                # Stock accumulates running time only for the PFT scopes
                # processed by the selected hierarchy builder.
                owners = {row['pid'] << 32 | row['tid'] for row in stock_range_details['stock_thread_ranges']}
                hierarchy_tables['ThreadBar'] = [row for row in tables.get('ThreadBar', ())
                                                 if row['ProcessThreadId'] in owners]
        hierarchy = hierarchy_report(hierarchy_tables, query, marker=marker_query, reverse=reverse_query,
                                     window=args.range, pid=args.pid, tid=args.tid,
                                     rebuilt=marker_rebuilt or stock_range_records is not None,
                                     include_threads=args.include_thread if function_query else (),
                                     exclude_threads=args.exclude_thread if function_query else (),
                                     logical_range=pft_window.get('logical_runtime') if pft_window is not None
                                     else stock_logical_range)
        if marker_query and marker_thread_filter is not None:
            hierarchy['scope']['thread_filter'] = marker_thread_filter
        if pft_window is not None:
            hierarchy['range_model'] = 'complete_invocations'
        if stock_range_records is not None:
            hierarchy['range_model'] = 'stock_right_clipped'
            hierarchy.update(stock_range_details)
        if hierarchy_skips:
            hierarchy['selection_gaps'] = dict(hierarchy_skips)
    ranking = function_ranking(tables, args.rank_functions, args.limit) if args.rank_functions else None
    markers = None
    if args.rank_markers:
        marker_tables = marker_source
        selection_gaps = defaultdict(int)
        rank_view = 'chart' if marker_chart else args.marker_view or 'export'
        marker_pid = args.pid
        if marker_chart or (rank_view == 'summary' and any(value is not None for value in (marker_window, args.pid, args.tid))):
            required = {'UserMarkerBar', 'ThreadBar', 'Process', 'Thread', 'ScheduledObject'}
            if not required.issubset(marker_source):
                ap.error('A selected marker rank requires saved marker and scheduler bars with their owners')
            marker_tables = dict(marker_source)
            if marker_chart:
                marker_tables['UserMarkerBar'] = [bar for bar in marker_source['UserMarkerBar']
                                                  if bar['ScheduledObjectTypeId'] == 3]
                game = marker_source['CpuCapture'][0].get('GameProcessId')
                if game is None:
                    ap.error('The marker chart requires the recorded game process ID')
                if marker_pid is None:
                    marker_pid = game
            add_marker_records(marker_tables, selection_gaps, window=marker_window, pid=marker_pid, tid=args.tid)
        markers = marker_ranking(marker_tables, args.rank_markers, args.limit, view=rank_view)
        if rank_view != 'export':
            markers['scope'] = dict(range=args.range, pid=marker_pid, tid=args.tid)
            if marker_thread_filter is not None:
                markers['scope']['thread_filter'] = marker_thread_filter
        if selection_gaps:
            markers['selection_gaps'] = dict(selection_gaps)
    drilldown = None
    if args.drilldown:
        specs = args.elf or ([str(args.input)] if magic.startswith(b'\x7fELF') else [])
        static_self = args.input if magic.startswith(b'SCE\0') else None
        drilldown = function_drilldown(tables, args.drilldown, images, specs, args.disassemble, static_self=static_self)
    export_tables = dict(tables, **static_export) if static_export else tables
    if skipped is not None and not args.elf and (args.xml or args.sqlite) and 'Function' in export_tables:
        # The SDK function source property emits an explicit empty name when unavailable.
        functions = [row if 'SourceFileName' in row else dict(row, SourceFileName='')
                     for row in export_tables['Function']]
        export_tables = dict(export_tables, Function=functions)
    # Default Occam SQLite/XML exports to Sony's stock projections for full
    # Occam schema compliance (empty native fiber labels, stock syscall catalog
    # fallback, metadata-only thread pruning, and stock CPU XML context layout).
    # Non-schema-compliant measured uncertainty intervals stay in pft.py only.
    if magic.startswith(b'rzrA') and (args.xml or args.sqlite):
        export_tables = stock_fiber_label_projection(export_tables)
    stock_syscalls = None
    if magic.startswith(b'rzrA') and (args.xml or args.sqlite) and syscalls is not None and (
            args.stock_syscall_ids or syscall_schema_id(0) in syscalls):
        export_tables, stock_syscalls = stock_syscall_projection(export_tables, syscalls)
    stock_threads = None
    if magic.startswith(b'rzrA') and (args.xml or args.sqlite):
        export_tables, stock_threads = stock_thread_projection(export_tables)
    use_xml_stock_context_bars = bool(
        args.xml_stock_context_bars or (args.xml is not None and 'CpuCapture' in export_tables))
    reported_tables = export_tables
    if args.xml:
        export_start = monotonic()
        diagnostic(options, f'writing XML to {args.xml}')
        xml_tables = export_tables
        if magic.startswith(b'rzrA') or static_input:
            doc_source = ({name: rows for name, rows in export_tables.items() if name != 'UltBar'}
                          if use_xml_stock_context_bars else export_tables)
            xml_tables = add_export_documentation(doc_source, FIELDS, columns, VIEWS,
                                                  include_views=False, doc_tables=DOC_TABLES)
        # Construct the entire hierarchy before publishing the output.
        from io import BytesIO
        xml = BytesIO()
        write_xml(xml_tables, xml, stock_context_bars=use_xml_stock_context_bars)
        with args.xml.open('xb') as output:
            output.write(xml.getvalue())
        reported_tables = xml_tables
        phase_time(options, 'export', export_start)
    if args.sqlite:
        export_start = monotonic()
        diagnostic(options, f'writing SQLite to {args.sqlite}')
        sqlite_tables = export_tables
        if magic.startswith(b'rzrA') or static_input:
            sqlite_tables = add_export_documentation(export_tables, FIELDS, columns, VIEWS,
                                                     include_views=True, view_tables=VIEW_TABLES,
                                                     doc_tables=DOC_TABLES)
        write_sqlite(sqlite_tables, args.sqlite, sql_script)
        reported_tables = sqlite_tables
        phase_time(options, 'export', export_start)
    diagnostic(options, f'loaded {len(tables)} tables containing {sum(map(len, tables.values()))} rows', level=2)
    summary = dict(capture=capture, rows={name: len(reported_tables[name]) for name in FIELDS if name in reported_tables})
    if use_xml_stock_context_bars:
        summary['xml_stock_context_bars'] = {'omitted_ult_bars': len(export_tables.get('UltBar', ()))}
        summary['rows'].pop('UltBar', None)
    if stock_syscalls is not None:
        summary['stock_syscall_ids'] = stock_syscalls
    if stock_threads is not None:
        summary['stock_thread_rows'] = stock_threads
    if use_static_stock_bounds:
        summary['static_stock_bounds'] = True
    if use_static_stock_obj_addresses:
        summary['static_stock_obj_addresses'] = True
    if pft_module_report:
        summary['pft_map_window'] = pft_module_report
    if sample_timing:
        summary['pc_sampling_timing'] = sample_timing
    if args.summary:
        summary['cpu'] = summarize(tables, args.range, args.pid, args.tid,
                                   thread_order=args.thread_order or 'runtime',
                                   include_threads=args.include_thread, exclude_threads=args.exclude_thread)
    pa_origin, raw_waits = None, ()
    if args.ult_wait_pa is not None:
        from cpu_timeline import read_ult_waits
        from pft_maps import native_target_clock

        pa_origin, *_ = native_target_clock(Document(args.input.read_bytes()))
        raw_waits = read_ult_waits(args.ult_wait_pa)
    if args.timeline is not None:
        from cpu_timeline import export_timeline

        summary['timeline'] = export_timeline(args.timeline, tables, args.range, args.pid, args.tid,
                                             pft_calls=pft_timeline_calls, priority_cores=args.timeline_priority_cores,
                                             stock_priority_cores=args.timeline_stock_priority_cores,
                                             include_threads=args.include_thread, exclude_threads=args.exclude_thread,
                                             raw_ult_waits=raw_waits, ult_pa_origin=pa_origin)
    if args.find_syscall is not None:
        summary['syscall_search'] = syscall_search(tables, args.find_syscall, args.range, args.pid, args.tid)
    if args.plot_syscall is not None:
        from cpu_timeline import syscall_plot_report

        summary['syscall_plot'] = syscall_plot_report(tables, args.plot_syscall, args.range, args.pid, args.tid,
                                                     order=args.plot_order or 'length',
                                                     include_threads=args.include_thread,
                                                     exclude_threads=args.exclude_thread)
    if args.plot_thread:
        from cpu_timeline import thread_plot_report

        summary['thread_plot'] = thread_plot_report(tables, args.range, args.pid, args.tid,
                                                   order=args.plot_order or 'length', details=args.thread_plot_details,
                                                   core=args.thread_plot_core,
                                                   include_threads=args.include_thread,
                                                   exclude_threads=args.exclude_thread)
    if args.plot_function is not None:
        from cpu_timeline import function_plot_report

        summary['function_plot'] = function_plot_report(tables, pft_function_bars, args.plot_function,
                                                        args.range, args.pid, args.tid,
                                                        order=args.plot_order or 'length',
                                                        metric=args.function_plot_metric,
                                                        include_threads=args.include_thread,
                                                        exclude_threads=args.exclude_thread)
    if args.plot_ult_wait is not None:
        from cpu_timeline import ult_wait_plot_report

        summary['ult_wait_plot'] = ult_wait_plot_report(tables, args.plot_ult_wait, args.range, args.pid, args.tid,
                                                       order=args.plot_order or 'length', raw_waits=raw_waits,
                                                       pa_origin=pa_origin, include_threads=args.include_thread,
                                                       exclude_threads=args.exclude_thread)
    if args.plot_ult_yield is not None:
        from cpu_markers import ULT_YIELD
        from cpu_timeline import ult_transition_plot_report

        summary['ult_yield_plot'] = ult_transition_plot_report(tables, args.plot_ult_yield, args.range, args.pid,
                                                              args.tid, incident=ULT_YIELD,
                                                              order=args.plot_order or 'length',
                                                              include_threads=args.include_thread,
                                                              exclude_threads=args.exclude_thread)
    if args.plot_marker is not None:
        from cpu_timeline import marker_plot_report

        plot_pid = args.pid
        if marker_thread_filter is not None and plot_pid is None:
            plot_pid = tables['CpuCapture'][0].get('GameProcessId')
            if plot_pid is None:
                ap.error('A filtered marker plot requires the recorded game process ID or --pid')
        summary['marker_plot'] = marker_plot_report(marker_source, args.plot_marker, args.range, plot_pid, args.tid,
                                                   order=args.plot_order or 'length',
                                                   metric=args.marker_plot_metric or 'inclusive-time',
                                                   counters=args.marker_plot_counters)
        if marker_thread_filter is not None:
            summary['marker_plot']['thread_filter'] = marker_thread_filter
    if chart_requested:
        from cpu_timeline import function_chart_report, marker_chart_report

        chart_pid = args.pid if args.pid is not None else tables['CpuCapture'][0].get('GameProcessId')
        if chart_pid is None:
            ap.error('A collapsed chart requires the recorded game process ID or --pid')
        if args.function_chart is not None:
            records = stock_range_records if stock_range_records is not None else tables.get('FunctionRecord')
            if function_chart_counts and records is None and return_started_counts is None:
                ap.error('Function chart counters require saved or verified selected function records')
            report = function_chart_report(tables, pft_function_bars, records, args.function_chart, args.range,
                                           chart_pid, args.tid, metric=chart_metric, limit=args.limit,
                                           include_threads=args.include_thread, exclude_threads=args.exclude_thread,
                                           return_started_counts=return_started_counts,
                                           logical_scopes=stock_logical_range[0] if stock_logical_range else ())
            if return_started_counts is not None:
                report['source'] = return_started_source
            elif stock_range_records is not None and function_chart_counts:
                report['source'] = 'stock_right_clipped'
                if stock_logical_range is not None:
                    report['logical_scope'] = stock_range_details['stock_logical_scope']
            elif function_chart_counts:
                report['source'] = 'saved_function_records'
            else:
                report['source'] = 'witnessed_function_bars'
                if chart_mode is not None:
                    report['stock_coordinates'] = chart_mode
            summary['function_chart'] = report
        else:
            records, selection_gaps = (), defaultdict(int)
            if chart_metric in MARKER_CHART_COUNTERS:
                required = {'UserMarkerBar', 'ThreadBar', 'Process', 'Thread', 'ScheduledObject'}
                if not required.issubset(marker_source):
                    ap.error('Marker chart counters require saved marker and scheduler bars with their owners')
                physical = dict(marker_source, UserMarkerBar=[row for row in marker_source['UserMarkerBar']
                                                             if row['ScheduledObjectTypeId'] == 3])
                add_marker_records(physical, selection_gaps, window=marker_window, pid=chart_pid, tid=args.tid)
                records = physical['UserMarkerRecord']
            report = marker_chart_report(marker_source, records, args.marker_chart, args.range, chart_pid, args.tid,
                                         metric=chart_metric, limit=args.limit)
            if marker_thread_filter is not None:
                report['thread_filter'] = marker_thread_filter
            if selection_gaps:
                report['selection_gaps'] = dict(selection_gaps)
            summary['marker_chart'] = report
    if args.find_marker is not None:
        summary['marker_search'] = marker_search(tables, args.find_marker, args.range, args.pid, args.tid,
                                                 args.marker_order or 'time', args.limit,
                                                 include_threads=args.include_thread,
                                                 exclude_threads=args.exclude_thread)
    if args.find_function is not None:
        from cpu_timeline import function_search_report

        summary['function_search'] = function_search_report(tables, pft_function_bars, args.find_function, args.range,
                                                            args.pid, args.tid, limit=args.limit,
                                                            include_threads=args.include_thread,
                                                            exclude_threads=args.exclude_thread)
    if warning_report is not None:
        summary['warning_evaluation'] = warning_report
    if hierarchy is not None:
        summary['reverse_hierarchy' if reverse_query else 'forward_hierarchy'] = hierarchy
    if ranking is not None:
        summary['function_ranking'] = ranking
    if markers is not None:
        summary['marker_ranking'] = markers
    if drilldown is not None:
        summary['function_drilldown'] = drilldown
    if args.static_code is not None:
        from cpu_static import disassemble_static
        summary['static_disassembly'] = disassemble_static(args.input, args.static_code)
    if skipped is not None:
        summary.update(source='native RZR event projection', unexported_saved_events=skipped)
    if args.report is not None:
        diagnostic(options, f'writing selected rows to {args.report}')
        write_view_report(args.report, summary, disassemble=args.disassemble)
    requested_report = (args.summary or args.timeline is not None
                        or args.find_syscall is not None or args.find_marker is not None
                        or args.find_function is not None or args.plot_syscall is not None
                        or args.plot_thread or args.plot_marker is not None or args.plot_ult_wait is not None
                        or args.plot_ult_yield is not None
                        or args.plot_function is not None
                        or chart_requested or warning_report is not None or hierarchy is not None or ranking is not None
                        or markers is not None or drilldown is not None or args.static_code is not None)
    if not options.quiet or requested_report or not (args.xml or args.sqlite):
        print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, KeyError, sqlite3.Error, ET.ParseError, subprocess.CalledProcessError) as error:
        sys.exit(f'occam: {error}')
