"""Rank saved PSP2 function data and inspect its source and machine code."""
from bisect import bisect_right, bisect_left
from collections import defaultdict
from itertools import accumulate
import os
from pathlib import Path
import re
import shutil
import subprocess

from cpu_archive import CODE_ARM, CODE_DATA, CODE_THUMB, executable_symbol_owners, module_range_overlaps, saved_executable
from cpu_static import EncryptedSelfSegment, executable_code, object_image, static_image_functions
from pft import image_functions, image_instruction_ranges, load_image


RANK_FIELDS = {'hits': 'HitCount', 'calls': 'CallCount',
               'inclusive-time': 'InclusiveTime', 'exclusive-time': 'ExclusiveTime'}
MARKER_RANK_FIELDS = {name: RANK_FIELDS[name] for name in ('calls', 'inclusive-time', 'exclusive-time')}
MARKER_RANK_FIELDS['context-switches'] = 'ContextSwitchCount'
MARKER_TOTALS = {'InclusiveTime': 'InclusiveTime', 'ExclusiveTime': 'ExclusiveTime',
                 'CallCount': 'ExclusiveCallCount'}
PFT_TOTALS = dict(MARKER_TOTALS, SyscallCount='ExclusiveSyscallCount')


def archived_module_row(image):
    row = dict(ModuleId=image['id'], ModuleName=image['name'], ModulePath=image['path'])
    for source, column in (('module_time', 'ModuleTime'), ('process', 'PrxName'), ('prx_version', 'PrxVersion')):
        if source in image:
            row[column] = image[source]
    return row


def project_archived_modules(tables, executables):
    """Keep recorded EXEM metadata even when a module has no usable symbol catalog."""
    modules = {row['ModuleId']: row for row in tables.get('Module', ())}
    for _, image in executables:
        modules.setdefault(image['id'], archived_module_row(image))
    if modules:
        tables['Module'] = list(modules.values())


def project_native_executable_catalog(tables, executables, skipped):
    """Export available native symbols while keeping recoverable module headers."""
    headers, symbols = [], []
    for data, header in executables:
        headers.append((None, header))
        try:
            image = saved_executable(data)
        except ValueError:
            skipped['unavailable_executable_symbol_catalog'] += 1
        else:
            symbols.append((None, image))
    project_archived_modules(tables, headers)
    project_archived_functions(tables, symbols)


def project_archived_functions(tables, executables):
    """Populate symbol and line tables from saved EXEM4 records."""
    images = [image for _, image in executables]
    functions = {row['FunctionAddress']: row for row in tables.get('Function', ())}
    modules = {row['ModuleId']: row for row in tables.get('Module', ())}
    source_id = max((row[table + 'Id'] for table in ('ModuleSource', 'FunctionSource')
                     for row in tables.get(table, ())), default=0) + 1
    owned = defaultdict(set)
    for index, address, name, size in executable_symbol_owners(images):
        if address in functions:
            continue
        image = images[index]
        row = dict(FunctionAddress=address, ModuleId=image['id'], FunctionName=name, FunctionSize=size)
        if source := image['function_files'].get(address):
            row['SourceFileName'] = source
        functions[address] = row
        owned[index].add(address)
    for index, image in enumerate(images):
        if index not in owned:
            continue
        module_id = image['id']
        modules.setdefault(module_id, archived_module_row(image))
        for name in dict.fromkeys(image['sources']):
            rows = tables.setdefault('ModuleSource', [])
            rows.append(dict(ModuleSourceId=source_id, ModuleId=module_id, SourceFileName=name))
            source_id += 1
        for function, address, line, path in image['lines']:
            if function in owned[index]:
                rows = tables.setdefault('FunctionSource', [])
                rows.append(dict(FunctionSourceId=source_id, FunctionAddress=function,
                                 SourceFileName=path, LineNumber=line, LineAddress=address))
                source_id += 1
    if functions:
        tables['Function'] = list(functions.values())
        tables['Module'] = list(modules.values())


def pc_sample_images(tables, executables):
    """Select saved symbols with an unambiguous sampled process and address space."""
    pid = tables['CpuCapture'][0].get('GameProcessId')
    processes = tables.get('Process', ())
    name = next((row['ProcessName'] for row in processes if row['ProcessId'] == pid), None)
    if not name or sum(row['ProcessName'] == name for row in processes) != 1:
        return []
    executables = list(executables)
    candidates = [(blob, image) for blob, image in executables if image['process'] == name]
    if not candidates:
        # Native EXEM records store the module's PRX name (e.g. 'razor_test'),
        # while the process table records the title ID (e.g. 'NPXS10999').
        other_processes = {row['ProcessName'] for row in processes if row['ProcessId'] != pid}
        candidates = [(blob, image) for blob, image in executables
                      if image['process'] not in other_processes]
    overlaps = module_range_overlaps((image['id'], image['regions']) for _, image in candidates)
    ambiguous = {module for overlap in overlaps for module in overlap['ids']}
    return [(blob, image) for blob, image in candidates if image['id'] not in ambiguous]


def game_owner_totals(tables, records, identity, fields):
    game = tables['CpuCapture'][0].get('GameProcessId')
    if game is None:
        raise ValueError('The capture has no recorded game process ID')
    # PSP2Razor 102AB020 defines GameThreadLikeObject for the flat SQL views.
    owners = {row['ObjectId'] for row in tables.get('ScheduledObject', ())
              if row.get('ProcessId') == game and row['ObjectId'] != game}
    totals = defaultdict(dict)
    for record in records:
        if record.get('ScheduledObjectId') in owners:
            row = totals[record[identity]]
            for target, source in fields.items():
                if source in record:
                    row[target] = row.get(target, 0) + record[source]
    return totals


def summary_marker_totals(records):
    from cpu_hierarchy import tree_index

    by_id, children = tree_index(records, 'UserMarkerRecordId', 'ParentUserMarkerRecordId')
    groups, previous_scope = defaultdict(dict), {}
    todo = list(reversed(children[0]))
    while todo:
        identifier = todo.pop()
        record = by_id[identifier]
        todo.extend(reversed(children.get(identifier, ())))
        if record['ObjectTypeId'] != 7:
            continue
        name = record['ObjectName']
        row = groups[name]
        # The stock Summary View parses the hexadecimal ID in the
        # structural scope label and retains the last scope per name.
        scope = record.get('ScheduledObjectId', 0) & 0xffffffff
        for target, source in MARKER_TOTALS.items():
            if source in record and (target != 'InclusiveTime' or previous_scope.get(name) != scope):
                row[target] = row.get(target, 0) + record[source]
        previous_scope[name] = scope
    return groups


def marker_ranking(tables, metric, limit=None, *, view='export'):
    """Rank the export, Summary View, or rebuilt marker chart totals."""
    records = tables.get('UserMarkerRecord', ())
    if not records:
        raise ValueError('The capture has no saved user-marker summaries')
    if view == 'chart':
        physical = (row for row in records if row['ObjectTypeId'] == 7 and row['ScheduledObjectTypeId'] == 3)
        totals = game_owner_totals(tables, physical, 'ObjectName', {'ContextSwitchCount': 'ExclusiveContextSwitchCount'})
    elif view == 'summary':
        totals = summary_marker_totals(records)
    else:
        totals = game_owner_totals(tables, records, 'ObjectName', MARKER_TOTALS)
    field = MARKER_RANK_FIELDS[metric]
    rows = [dict(UserMarkerName=name, **aggregate) for name, aggregate in totals.items() if field in aggregate]
    rows.sort(key=lambda row: (-row[field], row['UserMarkerName']))
    report = dict(metric=metric, clock_hz=tables['CpuCapture'][0].get('ClockRate'), markers=rows[:limit])
    if view != 'export':
        report['view'] = view
    return report


def function_ranking(tables, metric, limit=None):
    functions = tables.get('Function', ())
    if not functions:
        raise ValueError('The capture has no function symbol table')
    samples = tables.get('HitCount', ())
    if metric == 'small-hot':
        if samples and tables.get('FunctionRecord'):
            raise ValueError('Choose small-hot-hits or small-hot-calls for a capture with both types of data')
        metric = 'small-hot-hits' if samples else 'small-hot-calls'
    if metric in ('hits', 'small-hot-hits'):
        if not samples:
            raise ValueError('The capture has no saved PC samples')
        # PSP2Razor 102AAF70 counts every hit whose address is in the
        # declared extent, independently for each function.
        addresses, counts = zip(*sorted((row['Address'], row['HitCount']) for row in samples))
        prefix = [0, *accumulate(counts)]
        rows = []
        for function in functions:
            start, size = function['FunctionAddress'], function['FunctionSize']
            first = bisect_left(addresses, start)
            last = bisect_left(addresses, start + size, first)
            if first < last:
                rows.append(dict(function, HitCount=prefix[last] - prefix[first]))
        if metric == 'small-hot-hits':
            rows.sort(key=lambda row: (row['FunctionSize'], -row['HitCount'], row['FunctionAddress']))
        else:
            rows.sort(key=lambda row: (-row['HitCount'], row['FunctionAddress']))
        return dict(metric=metric, total_sample_hits=prefix[-1], functions=rows[:limit])

    records = tables.get('FunctionRecord', ())
    if not records:
        raise ValueError('The capture has no saved function invocation summaries')
    totals = game_owner_totals(tables, records, 'ObjectId', PFT_TOTALS)
    rows = [dict(function, **totals[address]) for function in functions
            if (address := function['FunctionAddress']) in totals]
    if metric == 'small-hot-calls':
        rows.sort(key=lambda row: (row['FunctionSize'], *descending(row, 'CallCount'),
                                   *descending(row, 'ExclusiveTime'), row['FunctionAddress']))
    else:
        field = RANK_FIELDS[metric]
        rows = [row for row in rows if field in row]
        rows.sort(key=lambda row: (-row[field], row['FunctionAddress']))
    return dict(metric=metric, clock_hz=tables['CpuCapture'][0].get('ClockRate'), functions=rows[:limit])


def descending(row, name):
    return name not in row, -row.get(name, 0)


def select_function(tables, query):
    try:
        pc = int(query, 0) & ~1
    except ValueError:
        pc = None
    functions = tables.get('Function', ())
    if pc is None:
        matches = [row for row in functions if row['FunctionName'] == query]
    else:
        matches = [row for row in functions if row['FunctionAddress'] == pc]
        if not matches:
            matches = [row for row in functions if row['FunctionAddress'] < pc
                       < row['FunctionAddress'] + row['FunctionSize']]
    if not matches:
        raise ValueError(f'No saved function matches {query!r}')
    if len(matches) != 1:
        addresses = ', '.join(f"{row['FunctionAddress']:#x}" for row in matches)
        raise ValueError(f'Function {query!r} matches more than one symbol at {addresses}')
    return matches[0]


def image_for_function(function, specs, static=False):
    address, size = function['FunctionAddress'], function['FunctionSize']
    matches = []
    for spec in specs:
        path = Path(spec)
        object_file = False
        if static and path.is_file():
            with path.open('rb') as stream:
                header = stream.read(18)
            object_file = header[:7] == b'\x7fELF\x01\x01\x01' and header[16:] == b'\x01\x00'
        if object_file:
            source, delta = None, 0
            source_sections = {}
            symbols, regions, ranges = object_image(path.read_bytes(), source_sections)
            owners = {index for start, name, length, kind, _, index in symbols
                      if kind == 2 and start == address and length == size and name == function['FunctionName']}
            if len(owners) != 1:
                continue
            index, = owners
            if index in source_sections:
                section, delta = source_sections[index]
                source = path, section
        else:
            elf, delta, segments, relative = load_image(spec, link_addresses=static)
            functions = static_image_functions if static else image_functions
            if not any(start == address and length == size
                       for start, _, length in functions(elf, delta, segments, relative)):
                continue
            regions = [(segment.address + delta, elf.extent(segment.offset, segment.filesz, 'executable bytes'))
                       for segment in segments]
            ranges = list(image_instruction_ranges(elf, delta, segments, relative))
            source = (elf.path, None) if {'.debug_line', '.zdebug_line'} & elf.sections.keys() else None
        if not any(base <= address < address + size <= base + len(data) for base, data in regions):
            continue
        matches.append((source, delta, regions, ranges))
    if len(matches) != 1:
        raise ValueError('Supply one matching ELF symbol and load address for the selected function')
    return matches[0]


def elf_locations(source, delta, addresses, *, optional=False):
    path, section = source
    sdk = Path(os.environ.get('VITASDK', '/usr/local/vitasdk')) / 'bin' / 'arm-vita-eabi-addr2line'
    tool = next((found for name in (str(sdk), 'arm-vita-eabi-addr2line', 'llvm-addr2line', 'addr2line')
                 if (found := shutil.which(name))), None)
    if not tool:
        if optional or section is not None:
            return {}
        raise ValueError('Source lookup requires arm-vita-eabi-addr2line, llvm-addr2line or addr2line')
    ordered = sorted(addresses)
    command = [tool, '-e', str(path)]
    if section is not None:
        command.extend(('-j', section))
    output = subprocess.run(command, check=True, capture_output=True, text=True,
                            input=''.join(f'{address - delta:#x}\n' for address in ordered))
    locations = output.stdout.splitlines()
    if len(locations) != len(ordered):
        raise ValueError('addr2line returned an unexpected number of source locations')
    result = {}
    for address, location in zip(ordered, locations):
        match = re.fullmatch(r'(.+):([0-9]+)(?: \(discriminator [0-9]+\))?', location)
        if match and match[1] != '??' and int(match[2]):
            result[address] = match[1], int(match[2])
    return result


def disassembly(start, stop, regions, ranges):
    try:
        import capstone
    except ImportError as error:
        raise ValueError('Install the Python capstone module to disassemble ARM and Thumb code') from error
    engines = {CODE_ARM: capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
               CODE_THUMB: capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)}
    for first, last, mode in sorted(ranges):
        first, last = max(start, first), min(stop, last)
        if first >= last:
            continue
        for base, data in regions:
            left, right = max(first, base), min(last, base + len(data))
            if left >= right:
                continue
            code = data[left - base:right - base]
            if mode == CODE_DATA:
                yield dict(address=left, bytes=code.hex(), kind='data')
                continue
            if mode not in engines:
                continue
            kind = 'arm' if mode == CODE_ARM else 'thumb'
            cursor = left
            for insn in engines[mode].disasm(code, left):
                yield dict(address=insn.address, bytes=insn.bytes.hex(), kind=kind,
                           mnemonic=insn.mnemonic, operands=insn.op_str)
                cursor = insn.address + insn.size
            if cursor < right:
                yield dict(address=cursor, bytes=code[cursor - left:].hex(), kind='undecoded')


def function_drilldown(tables, query, executables=(), elf_specs=(), decode=False, *, static_self=None):
    function = select_function(tables, query)
    static = 'StaticAnalysisCapture' in tables
    start = function['FunctionAddress']
    stop = start + function['FunctionSize']
    source_rows = sorted((row for row in tables.get('FunctionSource', ())
                          if row['FunctionAddress'] == start and start <= row['LineAddress'] < stop),
                         key=lambda row: row['LineAddress'])
    by_address = defaultdict(set)
    for row in source_rows:
        by_address[row['LineAddress']].add((row['SourceFileName'], row['LineNumber']))
    points = sorted(by_address)
    hits = {row['Address']: row['HitCount'] for row in tables.get('HitCount', ())
            if start <= row['Address'] < stop}
    regions, ranges = [], []
    signature = start, function['FunctionName'], function['FunctionSize']
    for blob, image in executables:
        if (image['id'] == function['ModuleId'] and signature in image['symbols']
                and any(row['address'] <= start < row['address'] + row['bytes'] for row in image['regions'])):
            regions = [(r['address'], blob[r['file_offset']:r['file_offset'] + r['bytes']]) for r in image['regions']]
            ranges = [(address, address + size, kind) for address, size, kind in image['instruction_ranges']]
            break
    source = None
    if elf_specs:
        source, delta, local_regions, local_ranges = image_for_function(function, elf_specs, static=static)
        if static_self is not None:
            try:
                saved = executable_code(static_self, start, stop)
            except EncryptedSelfSegment:
                pass
            else:
                regions, ranges = [(start, saved)], local_ranges
        for base, data in regions:
            first, last = max(start, base), min(stop, base + len(data))
            for local_base, local in local_regions:
                left, right = max(first, local_base), min(last, local_base + len(local))
                if left < right and (data[left - base:right - base] != local[left - local_base:right - local_base]):
                    container = 'SELF' if static_self is not None else 'native archive'
                    raise ValueError(f'Supplied ELF bytes differ from the selected function in the {container}')
        if not regions:
            regions, ranges = local_regions, local_ranges
    code = list(disassembly(start, stop, regions, ranges)) if decode else []
    if decode and not code:
        if regions and static:
            raise ValueError('No ARM or Thumb mapping for the selected function. Use --static-code START:STOP:ISA '
                             'with the file-backed code.')
        raise ValueError('Disassembly requires saved mapped code or a matching ELF')
    addresses = set(hits).union(row['address'] for row in code if row['kind'] in ('arm', 'thumb'))
    locations = (elf_locations(source, delta, addresses | {start}, optional=bool(source_rows))
                 if source is not None and (static or not source_rows) else {})
    source_mapping = 'elf_dwarf' if locations else 'saved_line_addresses' if source_rows else None
    for address in addresses:
        if address in locations:
            continue
        index = bisect_right(points, address) - 1
        if index >= 0 and len(candidates := by_address[points[index]]) == 1:
            locations[address] = next(iter(candidates))
    lines = defaultdict(lambda: dict(addresses=[], waypoint_hits=0))
    for address, candidates in by_address.items():
        for location in candidates:
            lines[location]['addresses'].append(address)
    for address, location in sorted(locations.items()):
        lines[location]['addresses'].append(address)
        lines[location]['waypoint_hits'] += hits.get(address, 0)
    for row in code:
        address = row['address']
        row['waypoint_hits'] = hits.get(address, 0)
        if address in locations:
            row['source_file'], row['line'] = locations[address]
    return dict(function=function, waypoint_hits=[dict(address=address, hits=count)
                                                 for address, count in sorted(hits.items())],
                source_mapping=source_mapping,
                source_lines=[dict(source_file=path, line=line, addresses=sorted(set(data['addresses'])),
                                   waypoint_hits=data['waypoint_hits'])
                              for (path, line), data in sorted(lines.items())],
                unresolved_waypoint_hits=sum(count for address, count in hits.items() if address not in locations),
                disassembly=code)
