"""Project local Vita executable symbols into Razor's static-analysis schema."""
from collections import defaultdict
from dataclasses import dataclass, field
import hashlib
from heapq import heappop, heappush
from io import BytesIO
from pathlib import Path, PurePosixPath, PureWindowsPath
import struct
from typing import Optional
import zlib

from pft import ELF_MAPPING_TYPES, ELF_SYMBOL, image_functions, instruction_ranges
from elf32 import Elf


# The SDK symbol-table loader at 0x103127E0 assigns up to 512 entries to each worker.
STOCK_ELF_SYMBOL_BATCH = 512


class EncryptedSelfSegment(ValueError):
    """The SELF segment does not expose file-backed instruction bytes."""


@dataclass
class StaticSources:
    statements: list = field(default_factory=list)
    ranges: dict = field(default_factory=dict)
    unbound: Optional[dict] = None


def object_image(data, source_sections=None, stock_functions=None):
    """Read unrelocated executable sections, functions and EABI mapping symbols."""
    if len(data) < 52:
        raise ValueError('Truncated ARM ELF object header')
    header = struct.unpack_from('<16sHHIIIIIHHHHHH', data)
    if (header[0][:7] != b'\x7fELF\x01\x01\x01' or header[1:4] != (1, 40, 1)
            or header[8] != 52 or header[11] != 40 or header[6] < 52):
        raise ValueError('Invalid ARM ELF relocatable header')

    def extent(offset, size):
        if offset + size > len(data):
            raise ValueError('ARM ELF object placement exceeds the file')
        return data[offset:offset + size]

    start, count = header[6], header[12]
    section = struct.Struct('<10I')
    if count == 0:
        count = section.unpack(extent(start, section.size))[5]
    sections = tuple(section.iter_unpack(extent(start, count * section.size)))
    executable = {index: row for index, row in enumerate(sections)
                  if index and row[1] == 1 and row[2] & 4 and row[5]}
    spans = sorted((row[3], row[3] + row[5]) for row in executable.values())
    if any(left[1] > right[0] for left, right in zip(spans, spans[1:])):
        raise ValueError('Link the object first to give its executable sections distinct addresses')
    labels = []
    if source_sections is not None or stock_functions is not None:
        name_index = sections[0][6] if header[13] == 0xffff else header[13]
        if 0 < name_index < len(sections) and sections[name_index][1] == 3:
            names = extent(sections[name_index][4], sections[name_index][5])

            def section_name(offset):
                end = names.find(b'\0', offset)
                if end < 0:
                    raise ValueError('Invalid ARM ELF object section name')
                return names[offset:end].decode('utf-8', 'replace')

            labels = [section_name(row[0]) for row in sections]
            if source_sections is not None and any(label in ('.debug_line', '.zdebug_line') and row[5]
                   for label, row in zip(labels, sections)):
                source_sections.update({index: (labels[index], row[3]) for index, row in executable.items()
                                        if labels[index] and labels.count(labels[index]) == 1})
    stock_table = None
    if stock_functions is not None:
        symtabs = [index for index, row in enumerate(sections) if row[1] == 2]
        if len(symtabs) != 1 or not labels or labels[symtabs[0]] != '.symtab':
            raise ValueError('Stock OBJ address projection requires one named .symtab')
        stock_table, = symtabs
    batch_functions = defaultdict(dict) if stock_functions is not None else None
    symbols = []
    for table, (_, kind, _, _, offset, table_size, link, _, _, stride) in enumerate(sections):
        if kind != 2:
            continue
        if (stride != ELF_SYMBOL.size or table_size % stride or not 0 < link < len(sections)
                or sections[link][1] != 3):
            raise ValueError('Invalid ARM ELF object symbol table')
        names = extent(sections[link][4], sections[link][5])
        records = ELF_SYMBOL.iter_unpack(extent(offset, table_size))
        for ordinal, (name, value, size, info, _, index) in enumerate(records):
            kind = info & 15
            if kind not in (0, 2) or index not in executable or (kind == 2 and not size):
                continue
            member = executable[index]
            address = value & ~1 if kind == 2 else value
            if address >= member[5] or address + size > member[5]:
                continue
            end = names.find(b'\0', name)
            if end <= name:
                if kind == 2:
                    raise ValueError('Invalid ARM ELF object function name')
                continue
            label = names[name:end].decode('utf-8', 'replace')
            if kind == 0 and label.split('.', 1)[0] not in ELF_MAPPING_TYPES:
                continue
            symbols.append((member[3] + address, label, size, kind, bool(value & 1), index))
            if table == stock_table and kind == 2:
                # The SDK prepends equal-address symbols in worker input order.
                batch_functions[address][ordinal // STOCK_ELF_SYMBOL_BATCH] = label, size
    if stock_functions is not None:
        for address, batch in batch_functions.items():
            winners = set(batch.values())
            if len(winners) != 1:
                raise ValueError(f'Stock OBJ address {address:#x} has different symbols in parallel SDK batches')
            stock_functions[address], = winners
    regions = [(row[3], extent(row[4], row[5])) for row in executable.values()]
    ends = {index: row[3] + row[5] for index, row in executable.items()}
    return symbols, regions, list(instruction_ranges(symbols, ends.__getitem__))


def object_functions(data):
    symbols, _, _ = object_image(data)
    for address, name, size, kind, _, _ in symbols:
        if kind == 2:
            yield address, name, size


def linked_dwarf(elf, *, required=False):
    if not {'.debug_info', '.zdebug_info'} & elf.sections.keys():
        return
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:
        if required:
            raise ValueError('--static-stock-bounds requires pyelftools to read the linked DWARF') from error
        return

    # A linked ELF with --emit-relocs already has resolved DWARF addresses.
    return ELFFile(BytesIO(elf.data)).get_dwarf_info(relocate_dwarf_sections=False, follow_links=False)


def dwarf_subprogram_name(die):
    visited = set()
    while die is not None and die.offset not in visited:
        visited.add(die.offset)
        attrs = die.attributes
        name = (attrs.get('DW_AT_linkage_name') or attrs.get('DW_AT_MIPS_linkage_name')
                or attrs.get('DW_AT_name'))
        if name is not None and isinstance(name.value, bytes) and name.value:
            return name.value.decode('utf-8', 'replace')
        reference = next((key for key in ('DW_AT_abstract_origin', 'DW_AT_specification') if key in attrs),
                         None)
        die = die.get_DIE_from_attribute(reference) if reference is not None else None
    return None


def dwarf_function_extents(debug):
    """Read concrete contiguous subprogram ranges from linked DWARF."""
    from elftools.dwarf.descriptions import describe_form_class

    for unit in debug.iter_CUs():
        for die in unit.iter_DIEs():
            if die.tag != 'DW_TAG_subprogram' or 'DW_AT_ranges' in die.attributes:
                continue
            low = die.attributes.get('DW_AT_low_pc')
            high = die.attributes.get('DW_AT_high_pc')
            if low is None or high is None or type(low.value) is not int or type(high.value) is not int:
                continue
            start = low.value & ~1
            encoding = describe_form_class(high.form)
            if encoding == 'address':
                stop = high.value
            elif encoding == 'constant':
                stop = start + high.value
            else:
                continue
            if name := dwarf_subprogram_name(die):
                yield start, stop, name


def linked_code_ranges(entries, base, executable):
    from elftools.dwarf.ranges import BaseAddressEntry, RangeEntry

    spans = []
    for entry in entries:
        if isinstance(entry, BaseAddressEntry):
            base = entry.base_address
            continue
        if not isinstance(entry, RangeEntry) or (not entry.is_absolute and base is None):
            return ()
        origin = 0 if entry.is_absolute else base
        start, stop = origin + entry.begin_offset, origin + entry.end_offset
        if start == stop:
            continue
        if not any(seg.address <= start < stop <= seg.address + seg.filesz for seg in executable):
            return ()
        spans.append((start, stop))
    merged = []
    for start, stop in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = merged[-1][0], max(stop, merged[-1][1])
        else:
            merged.append((start, stop))
    return tuple(merged)


def dwarf_symbol_ranges(debug, symbols, executable, unbound=None):
    """Bind separate linked DWARF fragments to unique sized ELF symbols."""
    from elftools.common.exceptions import DWARFError, ELFError

    table = debug.range_lists() if symbols or unbound is not None else None
    if table is None:
        return {}
    choices = defaultdict(set)
    for unit in debug.iter_CUs():
        attr = unit.get_top_DIE().attributes.get('DW_AT_low_pc')
        base = attr.value if attr is not None and type(attr.value) is int else None
        for die in unit.iter_DIEs():
            attr = die.attributes.get('DW_AT_ranges')
            declaration = die.attributes.get('DW_AT_declaration')
            if die.tag != 'DW_TAG_subprogram' or attr is None or (declaration is not None and declaration.value):
                continue
            name = dwarf_subprogram_name(die)
            candidates = symbols.get(name, ())
            if not name or (not candidates and unbound is None):
                continue
            try:
                ranges = linked_code_ranges(table.get_range_list_at_offset(attr.value, unit), base, executable)
            except (ELFError, DWARFError, NotImplementedError):
                continue
            if not ranges:
                continue
            entry = die.attributes.get('DW_AT_entry_pc')
            entry = entry.value & ~1 if entry is not None and type(entry.value) is int else None
            owners = [address for address in candidates if (entry is None or entry == address)
                      and any(start <= address < stop for start, stop in ranges)]
            if len(owners) == 1:
                choices[owners[0]].add(ranges)
            elif unbound is not None and not candidates and len(ranges) > 1 and (
                    entry is None or any(start <= entry < stop for start, stop in ranges)):
                unbound.setdefault(ranges[0][0], set()).add((name, ranges))
    return {owner: ranges for owner, variants in choices.items() if len(variants) == 1
            for ranges in variants if len(ranges) > 1}


def dwarf_source_path(header, file_index, comp_dir):
    modern = header['version'] >= 5
    index = file_index if modern else file_index - 1
    files = header.get('file_entry') or ()
    if not 0 <= index < len(files):
        return None
    entry = files[index]
    if not isinstance(entry.name, bytes) or not entry.name:
        return None
    directory = ''
    if entry.dir_index is not None and (modern or entry.dir_index != 0):
        index = entry.dir_index if modern else entry.dir_index - 1
        directories = header.get('include_directory') or ()
        if not 0 <= index < len(directories) or not isinstance(directories[index], bytes):
            return None
        directory = directories[index].decode('utf-8', 'replace')
    filename = entry.name.decode('utf-8', 'replace')
    parts = (comp_dir, directory, filename)
    windows = any(PureWindowsPath(part).drive or '\\' in part for part in parts)
    path_type = PureWindowsPath if windows else PurePosixPath
    return str(path_type(*parts))


def dwarf_statement_locations(debug):
    """Emit statement addresses directly from linked DWARF line programs."""
    if debug.debug_line_sec is None:
        return
    from elftools.common.exceptions import ELFError, DWARFError

    for unit in debug.iter_CUs():
        try:
            program = debug.line_program_for_CU(unit)
            entries = program.get_entries() if program is not None else ()
        except (ELFError, DWARFError, NotImplementedError):
            # A line program can be unavailable while symbol extents are still usable.
            continue
        comp_dir = unit.get_top_DIE().attributes.get('DW_AT_comp_dir')
        directory = comp_dir.value.decode('utf-8', 'replace') if (
            comp_dir is not None and isinstance(comp_dir.value, bytes)) else ''
        paths = {}
        for entry in entries:
            state = entry.state
            if state is None or state.end_sequence or not state.is_stmt or not state.line or state.line < 0:
                continue
            if state.file not in paths:
                paths[state.file] = dwarf_source_path(program.header, state.file, directory)
            if path := paths[state.file]:
                yield state.address, state.line, path


def static_image_functions(elf, delta, executable, section_relative, sources=None):
    """Prefer typed symbol sizes and supplement missing functions from DWARF."""
    known = set()
    symbols = defaultdict(set)
    for address, name, size in image_functions(elf, delta, executable, section_relative):
        if size:
            if sources is not None and address not in known:
                symbols[name].add(address - delta)
            known.add(address)
            yield address, name, size
    debug = linked_dwarf(elf, required=sources is not None and sources.unbound is not None)
    if debug is None:
        return
    for start, stop, name in dwarf_function_extents(debug):
        address = start + delta
        if address not in known and any(segment.address <= start < stop <= segment.address + segment.filesz
                                        for segment in executable):
            known.add(address)
            yield address, name, stop - start
    if sources is not None:
        sources.statements.extend((address + delta, line, path) for address, line, path in dwarf_statement_locations(debug))
        for address, ranges in dwarf_symbol_ranges(debug, symbols, executable, sources.unbound).items():
            sources.ranges[address + delta] = [(start + delta, stop + delta) for start, stop in ranges]


def static_functions(reference, sources=None):
    with reference.open('rb') as stream:
        header = stream.read(18)
    if len(header) != 18 or header[:7] != b'\x7fELF\x01\x01\x01':
        raise ValueError(f'Expected unstripped ARM ELF32 symbols at {reference}')
    kind, = struct.unpack_from('<H', header, 16)
    if kind == 1:
        yield from object_functions(reference.read_bytes())
        return
    if kind not in (2, 3, 0xfe00, 0xfe04):
        raise ValueError(f'{reference} is not an executable or shared Vita ELF')
    elf = Elf(reference, kind)
    executable = [segment for segment in elf.loads if segment.flags & 1 and segment.filesz]
    if not executable:
        raise ValueError(f'{reference} has no executable load segments')
    yield from static_image_functions(elf, 0, executable, kind in (0xfe00, 0xfe04), sources)


def self_extent(data):
    if len(data) < 0x80:
        raise ValueError('Truncated Vita SELF header')
    version, _, kind = struct.unpack_from('<IHH', data, 4)
    header_size, elf_size, file_size = struct.unpack_from('<3Q', data, 16)
    if version != 3 or kind != 1 or not 0x80 <= header_size <= file_size == len(data):
        raise ValueError('Invalid Vita SELF extent or header version')
    return header_size, elf_size


def executable_code(path, start, stop):
    """Read a file-backed executable range at its link-time address."""
    raw = path.read_bytes()

    def extent(offset, size, limit=None):
        if offset + size > (len(raw) if limit is None else limit):
            raise ValueError('Executable table or segment exceeds the file extent')
        return raw[offset:offset + size]

    packaged = raw.startswith(b'SCE\0')
    if packaged:
        header_size, elf_size = self_extent(raw)
        header_at, program_at, _, segment_at = struct.unpack_from('<4Q', raw, 0x40)
    elif raw.startswith(b'\x7fELF\x01\x01\x01') and struct.unpack('<H', extent(16, 2))[0] == 1:
        _, regions, _ = object_image(raw)
        matches = [data[start - base:stop - base] for base, data in regions
                   if base <= start < stop <= base + len(data)]
        if len(matches) != 1:
            raise ValueError('Choose an address range within one executable ELF section')
        return matches[0]
    else:
        header_at = 0
        header_size = elf_size = len(raw)
    header = struct.unpack('<16sHHIIIIIHHHHHH', extent(header_at, 52, header_size))
    if (header[0][:7] != b'\x7fELF\x01\x01\x01' or header[1] not in (2, 3, 0xfe00, 0xfe04)
            or header[2:4] != (40, 1) or header[8:10] != (52, 32) or not header[10]):
        raise ValueError('Expected an ARM executable program-header table')
    if not packaged:
        program_at = header[5]
    headers = extent(program_at, header[10] * 32, header_size)
    segments = (extent(segment_at, header[10] * 32, header_size) if packaged else None)
    candidates = []
    for index, (kind, file_at, base, _, size, mem_size, flags, _) in enumerate(struct.iter_unpack('<8I', headers)):
        if kind != 1 or not flags & 1:
            continue
        if file_at + size > elf_size or size > mem_size or base + mem_size > 1 << 32:
            raise ValueError('Invalid executable program segment extent')
        if base <= start < stop <= base + size:
            candidates.append((index, file_at, base, size))
    if len(candidates) != 1:
        raise ValueError('Choose an address range within one file-backed executable segment')
    index, file_at, base, size = candidates[0]
    first, last = start - base, stop - base
    if not packaged:
        return extent(file_at + first, last - first)
    data_at, data_size, compression, encryption = struct.unpack_from('<4Q', segments, 32 * index)
    if encryption != 2:
        raise EncryptedSelfSegment('Static code inspection requires an unencrypted SELF segment')
    if data_at < header_size:
        raise ValueError('SELF segment storage overlaps the header')
    payload = extent(data_at, data_size)
    if compression == 1 and data_size >= size:
        return payload[first:last]
    if compression != 2:
        raise ValueError('Invalid SELF segment compression or byte count')
    decoder = zlib.decompressobj()
    output = bytearray()
    at = 0
    try:
        while not decoder.eof:
            decoded = decoder.decompress(payload, 65536)
            tail = decoder.unconsumed_tail
            end = at + len(decoded)
            if end > size or (not decoded and not tail and not decoder.eof):
                raise ValueError('Invalid SELF zlib segment extent')
            left, right = max(first, at), min(last, end)
            if left < right:
                output.extend(decoded[left - at:right - at])
            at, payload = end, tail
    except zlib.error as error:
        raise ValueError(f'Invalid SELF zlib segment: {error}') from error
    if at != size or any(decoder.unused_data):
        raise ValueError('SELF zlib output disagrees with the program header')
    return bytes(output)


def add_static_source_tables(tables, sources, module_id):
    functions = tables['Function']
    spans = []
    for row in functions:
        owner = row['FunctionAddress']
        extents = sources.ranges.get(owner, ((owner, owner + row['FunctionSize']),))
        spans.extend((start, stop, owner) for start, stop in extents)
    spans.sort()
    active, index = [], 0
    rows, function_paths = [], {}
    for address, line, path in sorted(set(sources.statements)):
        while index < len(spans) and spans[index][0] <= address:
            _, stop, owner = spans[index]
            heappush(active, (stop, owner))
            index += 1
        while active and active[0][0] <= address:
            heappop(active)
        if len(active) == 1:
            _, function = active[0]
            rows.append(dict(FunctionAddress=function, LineAddress=address, LineNumber=line, SourceFileName=path))
            function_paths.setdefault(function, set()).add(path)
    if not rows:
        return
    rows.sort(key=lambda row: (row['FunctionAddress'], row['LineAddress'], row['LineNumber'], row['SourceFileName']))
    paths = sorted({row['SourceFileName'] for row in rows})
    tables['ModuleSource'] = [dict(ModuleSourceId=index, ModuleId=module_id, SourceFileName=path)
                              for index, path in enumerate(paths, 1)]
    tables['FunctionSource'] = [dict(FunctionSourceId=index, **row)
                                for index, row in enumerate(rows, len(paths) + 1)]
    for row in functions:
        names = function_paths.get(row['FunctionAddress'])
        if names and len(names) == 1:
            row['SourceFileName'], = names


def static_function_tables(tables, functions, sources, module_id):
    if not functions:
        return
    tables['Function'] = [dict(FunctionAddress=address, ModuleId=module_id, FunctionName=name,
                               FunctionSize=size, SourceFileName='')
                          for address, (name, size) in sorted(functions.items())]
    if sources.statements:
        add_static_source_tables(tables, sources, module_id)


def read_static(path, symbols=None, *, include_symbols=True, stock_export=None, stock_obj_export=None):
    data = path.read_bytes()
    if data.startswith(b'SCE\0'):
        self_extent(data)
    reference = symbols
    if reference is None and include_symbols and data.startswith(b'\x7fELF'):
        reference = path
    functions = {}
    sources = StaticSources(unbound={} if stock_export is not None else None)
    if stock_obj_export is not None:
        if len(data) < 18 or data[16:18] != b'\x01\0' or not data.startswith(b'\x7fELF\x01\x01\x01'):
            raise ValueError('--static-stock-obj-addresses requires a relocatable ARM ELF object')
        if symbols is not None and symbols.resolve() != path.resolve():
            raise ValueError('Stock OBJ address projection uses the input object symbol table')
        exported_functions = {}
        image, _, _ = object_image(data, stock_functions=exported_functions)
        for address, name, size, kind, _, _ in image:
            if kind == 2:
                functions.setdefault(address, (name, size))
    elif reference is not None:
        for address, name, size in static_functions(reference, sources):
            if size:
                functions.setdefault(address, (name, size))

    digest = hashlib.sha256(data).digest()
    module_id = int.from_bytes(digest[:8], 'little')
    capture_id = int.from_bytes(digest[8:16], 'little')
    capture = dict(ExportSchemaVersion=8, CaptureTitle=path.name, ExecutablePath=str(path.resolve()),
                   SessionKey=module_id, CaptureId=capture_id, CaptureFilePath='', CaptureFileSize=0xffffffff,
                   CaptureFileCreationTime=0, CaptureAppVersion=0, ComputerName='', UserName='',
                   PlatformName='', CaptureLength=0, KernelProcessId=0, GameProcessId=0, ClockRate=0,
                   CpuClockRate=0)
    module = dict(ModuleId=module_id, ModuleName=path.name, ModulePath=str(path.resolve()),
                  ModuleTime=path.stat().st_mtime_ns // 1_000_000_000, PrxName=path.name, PrxVersion=0)
    tables = dict(StaticAnalysisCapture=[capture], Module=[module])
    static_function_tables(tables, functions, sources, module_id)
    if stock_obj_export is not None:
        static_function_tables(stock_obj_export, exported_functions, StaticSources(), module_id)
    if sources.unbound:
        exported = dict(functions)
        source_map = StaticSources(sources.statements, dict(sources.ranges))
        for address, variants in sources.unbound.items():
            if address not in exported and len(variants) == 1:
                (name, ranges), = variants
                # The SDK's static function export stores one min/max size.
                # Source rows still use the real fragments, and this table is
                # separate from the function catalog used for analysis.
                exported[address] = name, ranges[-1][1] - address
                source_map.ranges[address] = ranges
        static_function_tables(stock_export, exported, source_map, module_id)
    return tables


def static_code_range(value):
    first, last, isa = value.split(':')
    start, stop = int(first, 0), int(last, 0)
    isa = isa.lower()
    if isa not in ('arm', 'thumb') or not 0 <= start < stop <= 1 << 32 or start % (4 if isa == 'arm' else 2):
        raise ValueError('Expected a nonempty aligned static range START:STOP:arm or START:STOP:thumb')
    return start, stop, isa


def disassemble_static(path, selection):
    from cpu_archive import CODE_ARM, CODE_THUMB
    from function_report import disassembly

    start, stop, isa = selection
    raw = executable_code(path, start, stop)
    spans = [(start, stop, CODE_ARM if isa == 'arm' else CODE_THUMB)]
    return dict(start=start, stop=stop, instruction_set=isa,
                disassembly=list(disassembly(start, stop, [(start, raw)], spans)))
