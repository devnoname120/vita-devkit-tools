"""Structured source, frame and value queries for the offline Core View."""
import ast
from bisect import bisect_left
import csv
from dataclasses import dataclass
import inspect
from itertools import groupby
import json
import ntpath
import operator
import posixpath
import re
import struct
from typing import Optional


RESULT = '__PSP2COREVIEW_QUERY__'
MAX_STACK_FRAMES = 1024
MAX_PROPERTY_CHILDREN = 64
WATCH_FLOAT = {'f': 8, 'e': 8, 'g': 8, 'hf': 4, 'he': 4, 'hg': 4}
WATCH_INT_HEX = {'x', 'X', 'hx', 'hX', 'lx', 'lX'}
WATCH_SIGNED = {'d', 'i', 'hi', 'li'}
WATCH_UNSIGNED = {'u', 'hu', 'lu'}
WATCH_OCTAL = {'o', 'ho', 'lo'}
WATCH_INTEGER = {'b', 'hb', 'lb', 'hr'} | WATCH_INT_HEX | WATCH_SIGNED | WATCH_UNSIGNED | WATCH_OCTAL
WATCH_ENUM_FORMAT = WATCH_INTEGER - {'hr'}
WATCH_ENUM_EXTENDED = WATCH_ENUM_FORMAT | {'c', 'hr'} | set(WATCH_FLOAT)
WATCH_MEMORY = {'mf16': ('<e', 4), 'mf32': ('<f', 8), 'mf64': ('<d', 16)}
WATCH_MEMORY_GROUPS = {'m': 1, 'ma': 0, 'mw': 2, 'md': 4, 'mq': 8, 'mu': 2}
WATCH_STRING = {'sej': 'euc_jp', 'ssj': 'cp932', 's': 'utf-8', 's8': 'utf-8'}


def linked_dwarf_versions(elf):
    debug = elf.sections.get('.debug_info')
    if debug is None or debug.kind != 1 or debug.flags & 0x802 or not debug.size:
        return set()
    versions = set()
    at, end = debug.offset, debug.offset + debug.size
    while at < end:
        if end - at < 11:
            return set()
        size, version = struct.unpack_from('<IH', elf.data, at)
        if not 2 <= version <= 5 or not 7 <= size < 0xfffffff0 or at + 4 + size > end:
            return set()
        # DWARF 5 moves the unit type and address size ahead of the abbreviation offset.
        if version == 5 and (size < 9 or elf.data[at + 6:at + 8] != b'\x01\x04'):
            return set()
        versions.add(version)
        at += 4 + size
    return versions


def linked_arm_velf(elf, sections, symbol_tables):
    """Check the absolute symbol and DWARF layout of a linked ARM VELF."""
    if (elf.data[18:20] != b'\x28\x00' or any(seg.filesz and seg.offset < 18 for seg in elf.loads)
            or not linked_dwarf_versions(elf)):
        return False

    linked_function = False
    for index in symbol_tables:
        table = sections[index]
        symbols = memoryview(elf.data)[table.offset:table.offset + table.size]
        for _, address, size, info, _, owner in struct.iter_unpack('<IIIBBH', symbols):
            if not 0 < owner < len(sections):
                continue
            section = sections[owner]
            if not section.flags & 2 or not section.size:
                continue
            function = info & 15 == 2
            if function:
                address &= ~1
            if not section.address <= address <= address + size <= section.address + section.size <= 1 << 32:
                return False
            if function and section.flags & 4:
                linked_function = True
    return linked_function


def gdb_symbol_file(path, destination):
    """Give GDB a private view of a recognized linked Vita debug image."""
    from core_bridge import Elf

    try:
        with path.open('rb') as stream:
            header = stream.read(18)
        if header[:7] != b'\x7fELF\x01\x01\x01' or header[16:18] != b'\x04\xfe':
            return path
        elf = Elf(path, 0xfe04)
    except (OSError, ValueError):
        return path

    sections = (None, *elf.sections.values())
    table, = struct.unpack_from('<I', elf.data, 32)
    table_end = table + 40 * len(sections)
    if any(seg.filesz and table < seg.offset + seg.filesz and seg.offset < table_end for seg in elf.loads):
        return path
    if any(section.kind != 8 and section.size and table < section.offset + section.size
           and section.offset < table_end for section in elf.sections.values()):
        return path
    debug_relocations = []
    symbol_tables = set()
    relocation_kind = None
    for index, rel in enumerate(sections[1:], 1):
        named_debug = rel.name.startswith(('.rela.debug_', '.rel.debug_'))
        linked_debug = (rel.kind in (4, 9) and 0 < rel.info < len(sections)
                        and sections[rel.info].name.startswith(('.debug_', '.zdebug_')))
        if not named_debug and not linked_debug:
            continue
        entry_size = {4: 12, 9: 8}.get(rel.kind)
        if (entry_size is None or rel.flags & ~0x40 or rel.entry_size != entry_size or rel.size % entry_size
                or not 0 < rel.info < len(sections) or not 0 < rel.link < len(sections)):
            return path
        if relocation_kind is not None and relocation_kind != rel.kind:
            return path
        relocation_kind = rel.kind
        if rel.kind == 4 and rel.flags:
            return path
        target, syms = sections[rel.info], sections[rel.link]
        prefix = '.rela' if rel.kind == 4 else '.rel'
        if (not named_debug or rel.name != prefix + target.name or target.kind != 1 or target.flags & 0x802
                or syms.kind != 2 or syms.entry_size != 16 or syms.size % 16):
            return path

        relocations = memoryview(elf.data)[rel.offset:rel.offset + rel.size]
        for offset, info, *addends in struct.iter_unpack('<IIi' if rel.kind == 4 else '<II', relocations):
            symbol = info >> 8
            if info & 0xff != 2 or offset + 4 > target.size or symbol >= syms.size // 16:
                return path
            value, owner = struct.unpack_from('<I6xH', elf.data, syms.offset + symbol * 16 + 4)
            if not 0 < owner < len(sections):
                return path
            section = sections[owner]
            stored, = struct.unpack_from('<I', elf.data, target.offset + offset)
            if rel.kind == 4:
                # Linked SNC ABS32 symbols are relative to their section.
                if stored != (section.address + value + addends[0]) & 0xffffffff:
                    return path
            elif not section.address <= stored <= section.address + section.size <= 1 << 32:
                return path
        debug_relocations.append(index)
        symbol_tables.add(rel.link)
    if not debug_relocations:
        return path

    data = bytearray(elf.data)
    if relocation_kind == 9:
        if not linked_arm_velf(elf, sections, symbol_tables):
            return path
        # VitaSDK packs an executable with absolute symbols. The executable
        # header tells GDB to interpret the original linked addresses correctly.
        struct.pack_into('<H', data, 16, 2)
    else:
        for index in debug_relocations:
            start = table + index * 40
            data[start:start + 40] = bytes(40)
    destination.write_bytes(data)
    return destination


def vita_gdb_relocation_sites(elf):
    """Read the long-form VitaSDK relocation destinations without applying them."""
    kinds = {2, 3, 10, 28, 29, 38, 41, 42, 43, 44, 47, 48}  # Four-byte ARM relocations.
    section = elf.sections.get('.sce.rel')
    regions = [part for part in elf.segments if part.kind == 0x60000000]
    if (section is None or section.kind != 0x60000000 or section.size % 12 or len(regions) != 1
            or (regions[0].offset, regions[0].filesz) != (section.offset, section.size)
            or elf.segments != elf.loads + regions):
        return None
    sites = set()
    data = memoryview(elf.data)[section.offset:section.offset + section.size]
    for info, _, offset in struct.iter_unpack('<III', data):
        source, target = (info >> 4) & 15, (info >> 16) & 15
        kind = (info >> 8) & 255
        if (info & 15 or info >> 20 or kind not in kinds or target >= len(elf.loads)
                or (source >= len(elf.loads) and source != 15) or offset + 4 > elf.loads[target].memsz):
            return None
        sites.add(elf.loads[target].address + offset)
    return sites


def saved_gdb_unwind_code(core, modules, module, symbols, addresses):
    """Supply four-byte instruction probes for GDB's private unwind view."""
    from core_disassembly import elf_code_ranges
    from core_bridge import Elf, Segment, sdk_elf_fingerprint

    try:
        elf = Elf(symbols.elf, 0xfe04)
        fingerprint = sdk_elf_fingerprint(symbols.elf, 0xfe04)
    except (OSError, ValueError):
        return ()
    if not fingerprint or fingerprint != module.get('fingerprint') or 5 not in linked_dwarf_versions(elf):
        return ()
    if len(elf.loads) != len(module['segments']) or len(elf.loads) != len(symbols.ranges):
        return ()
    text = elf.sections.get('.text')
    if text is None or text.kind != 1 or text.flags & 7 != 6:
        return ()
    text_loads = []
    for load, segment, (start, end, bias) in zip(elf.loads, module['segments'], symbols.ranges):
        if (not 0 <= start < end <= 1 << 32 or start != segment['start']
                or end != start + segment['size'] or end != start + load.memsz
                or start + bias != load.address or load.flags & 7 != segment['attributes'] & 7):
            return ()
        if load.flags & 7 == 5 and elf.mapped(text, load):
            text_loads.append((bias, segment))
    if len(text_loads) != 1:
        return ()
    (bias, text_load), = text_loads
    sites = vita_gdb_relocation_sites(elf)
    if sites is None:
        return ()
    try:
        regions = list(elf_code_ranges(elf, mapping_only=True))
    except ValueError:
        return ()
    other_ranges = [(s['start'], s['start'] + s['size']) for row in modules for s in row['segments']
                    if s is not text_load]
    missing = {}
    conflicting = set()
    for pc in sorted(set(addresses)):
        address = pc & ~1
        linked = address + bias
        mode = 'thumb' if pc & 1 else 'arm'
        if not text.address <= linked < linked + 4 <= text.address + text.size or address % (2 if pc & 1 else 4):
            continue
        if any(start < address + 4 and address < end for start, end in other_ranges):
            continue
        if any(pos in sites for pos in range(linked - 3, linked + 4)):
            continue
        spans = [region for region in regions if region.start <= linked < linked + 4 <= region.end]
        if len(spans) != 1 or spans[0].mode != mode:
            continue
        offset = text.offset + linked - text.address
        data = elf.data[offset:offset + 4]
        captured = [core.read(address + i, 1) for i in range(4)]
        if any(byte is not None and byte[0] != expected for byte, expected in zip(captured, data)):
            conflicting.update(range(address, address + 4))
            continue
        missing.update((address + i, expected) for i, (byte, expected) in enumerate(zip(captured, data))
                       if byte is None)
    segments = []
    for _, group in groupby(enumerate(sorted(missing.keys() - conflicting)), key=lambda row: row[1] - row[0]):
        offsets = [address for _, address in group]
        segments.append(Segment(offsets[0], bytes(missing[address] for address in offsets), 5))
    return segments


def sdk_float_word_special(bits, width):
    fraction_width, exponent_width = {2: (10, 5), 4: (23, 8), 8: (52, 11)}[width]
    exponent_mask = ((1 << exponent_width) - 1) << fraction_width
    if bits & exponent_mask != exponent_mask:
        return None
    fraction = bits & ((1 << fraction_width) - 1)
    if fraction:
        return 'QNaN' if fraction & (1 << (fraction_width - 1)) else 'SNaN'
    return '-INF' if bits & (1 << (width * 8 - 1)) else '+INF'


def watch_cp1252(byte):
    try:
        return bytes([byte]).decode('cp1252')
    except UnicodeDecodeError:
        # Windows maps the unassigned CP1252 bytes to their control codes.
        return chr(byte)


def watch_character(value, signed, radix=10, *, number_only=False):
    byte = value & 0xff
    number = byte - 256 if signed and byte >= 0x80 else byte
    text = f'0x{byte:02X}' if radix == 16 else str(number)
    if not byte or number_only:
        return text
    glyph = watch_cp1252(byte) if byte >= 0x20 else ''
    return f"{text} '{glyph}'"


def watch_wide_character(word, signed, radix):
    number = word - 0x10000 if signed and word & 0x8000 else word
    text = f'0x{word:04x}' if radix == 16 else str(number)
    if word:
        character = word.to_bytes(2, 'little').decode('utf-16-le', errors='replace')
        text += f" L'{character}'"
    return text


def watch_float(value, precision, specifier='hf'):
    if value != value:
        return 'QNaN'
    if abs(value) == float('inf'):
        return '-INF' if value < 0 else '+INF'
    mantissa, exponent = f'{value:.{precision}e}'.split('e')
    exponent = int(exponent)
    notation = specifier[-1]
    if notation == 'e' or abs(exponent) > precision:
        if notation == 'g':
            mantissa = mantissa.rstrip('0').rstrip('.')
        return f'{mantissa}e{exponent:+04d}'
    sign = '-' if mantissa.startswith('-') else ''
    digits = mantissa.lstrip('-').replace('.', '')
    if exponent < 0:
        integer = '0'
        fraction = ('0' * (-exponent - 1) + digits)[:precision]
    else:
        integer, fraction = digits[:exponent + 1], digits[exponent + 1:] or '0'
    text = f'{sign}{integer}.{fraction}'
    return text.rstrip('0').rstrip('.') if notation == 'g' else text


GDB_QUERY = '\n'.join(inspect.getsource(fn) for fn in (
    sdk_float_word_special, watch_cp1252, watch_character, watch_wide_character, watch_float)) + '\n' + r'''
import gdb
import json
import re

CHARACTER_TYPES = ('char', 'signed char', 'unsigned char')
MAX_WATCH_BOUND = 50000

def location(frame):
    sal = frame.find_sal()
    if sal.symtab is None or not sal.line:
        return None
    end = sal.last
    return dict(filename=sal.symtab.filename, local_file=sal.symtab.fullname(), line=sal.line,
                pc_start=int(sal.pc), pc_end=int(end) if end is not None else None)

def function_scope(pc):
    block = gdb.block_for_pc(pc)
    while block is not None and block.function is None:
        block = block.superblock
    return None if block is None else (block.start, block.end, block.function.linkage_name)

def document_location(frame):
    data = location(frame)
    if data is None:
        return None
    line = data['line']
    first = line
    sal = frame.find_sal()
    try:
        previous = None
        for entry in sal.symtab.linetable():
            if entry.pc > sal.pc:
                break
            if entry.pc == sal.pc and entry.line == line:
                if (not getattr(entry, 'is_stmt', True) and previous is not None
                        and 0 < previous.line < line
                        and function_scope(previous.pc) == function_scope(entry.pc)):
                    first = previous.line + 1
                break
            previous = entry
    except (AttributeError, TypeError, gdb.error):
        pass
    data['source_range'] = dict(begin=dict(line=first, column=0), end=dict(line=line, column=-1))
    return data

def stack_frames():
    types = {
        getattr(gdb, name): name
        for name in ('NORMAL_FRAME', 'DUMMY_FRAME', 'INLINE_FRAME', 'TAILCALL_FRAME',
                     'SIGTRAMP_FRAME', 'ARCH_FRAME', 'SENTINEL_FRAME') if hasattr(gdb, name)
    }
    result = []
    frame = gdb.newest_frame()
    while frame is not None:
        try:
            source = location(frame)
        except gdb.error:
            source = None
        result.append(dict(index=len(result), pc=int(frame.pc()), function=frame.name(),
                           frame_type=types.get(frame.type()), source=source))
        if len(result) == max_stack_frames:
            break
        older = frame.older()
        if older is None:
            result[-1]['unwind_stop'] = gdb.frame_stop_reason_string(frame.unwind_stop_reason())
        frame = older
    return result

def sdk_record_target(value):
    type_ = value.type.strip_typedefs()
    if type_.code == gdb.TYPE_CODE_PTR:
        target = type_.target()
        if target.strip_typedefs().code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
            return target
    return None

def sdk_is_reference(type_):
    code = type_.strip_typedefs().code
    return code in (getattr(gdb, 'TYPE_CODE_REF', None), getattr(gdb, 'TYPE_CODE_RVALUE_REF', None))

def sdk_unwrap_reference(value, *, require_record=False):
    if not sdk_is_reference(value.type):
        return None
    try:
        reference = value.referenced_value()
        type_ = reference.type.strip_typedefs()
        if require_record and type_.code not in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
            return None
        size = getattr(type_, 'sizeof', None)
        if not size:
            return None
        addr = reference.address
        if addr is None:
            return None
        address = int(addr)
        limit = saved_memory_limit(address)
        return reference if limit is not None and address + size <= limit else None
    except (gdb.error, AttributeError, TypeError, ValueError):
        return None

def sdk_record_reference(value):
    return sdk_unwrap_reference(value, require_record=True)

def sdk_is_static_field(field):
    if hasattr(field, 'bitpos'):
        return field.bitpos is None
    return hasattr(field, 'is_base_class') or type(field).__name__ == 'Field'

def sdk_instance_fields(record_type):
    return [field for field in record_type.fields() if not sdk_is_static_field(field)]

def sdk_dynamic_child(value, record):
    if request.get('omit_dynamic_type'):
        return None
    try:
        type_ = value.type.strip_typedefs()
        pointer = type_.code == gdb.TYPE_CODE_PTR
        stored = getattr(value, 'address', None)
        if pointer and stored is not None:
            slot = int(stored)
            limit = saved_memory_limit(slot)
            if limit is None or slot + type_.sizeof > limit:
                return None
        if not pointer and stored is None:
            return None
        address = int(value) if pointer else int(stored)
        limit = saved_memory_limit(address)
        if limit is None or address + record.sizeof > limit:
            return None
        dynamic = getattr(value, 'dynamic_type', None)
        if dynamic is None:
            return None
        dynamic = dynamic.strip_typedefs()
        if dynamic == type_:
            return None
        derived = dynamic.target().strip_typedefs() if pointer else dynamic
        if derived.code != gdb.TYPE_CODE_STRUCT or not derived.sizeof:
            return None
        if derived.unqualified() == record.unqualified():
            return None
        projected = value.cast(dynamic).dereference() if pointer else value.cast(dynamic)
        address = int(projected.address)
        limit = saved_memory_limit(address)
        if limit is None or address + derived.sizeof > limit:
            return None
        return f'[{sdk_record_name(derived, derived)}]', projected
    except (gdb.error, AttributeError, TypeError, ValueError):
        return None

def property_keys(value, *, nested=False):
    type_ = value.type.strip_typedefs()
    if request.get('sdk_text'):
        reference = sdk_unwrap_reference(value)
        if reference is not None:
            value = reference
            type_ = value.type.strip_typedefs()
        elif sdk_is_reference(value.type):
            return ()
        target = sdk_record_target(value)
        if target is not None:
            type_ = target.strip_typedefs()
    if type_.code == gdb.TYPE_CODE_ARRAY:
        first, last = type_.range()
        return range(first, last + 1)
    if type_.code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
        fields = sdk_instance_fields(type_)
        if request.get('sdk_text') and type_.code == gdb.TYPE_CODE_STRUCT:
            dynamic = sdk_dynamic_child(value, type_)
            if dynamic is not None:
                fields.insert(0, dynamic)
        return fields
    if type_.code == gdb.TYPE_CODE_PTR and type_.target().strip_typedefs().code not in (
            gdb.TYPE_CODE_VOID, gdb.TYPE_CODE_FUNC):
        return (None,)
    return ()

def read_property_child(value, field):
    if isinstance(field, tuple):
        return field[1], None
    if request.get('sdk_text'):
        reference = sdk_unwrap_reference(value)
        if reference is not None:
            value = reference
    if request.get('sdk_text') and (field is None or isinstance(field, int)):
        container = value.type.strip_typedefs()
        target = container.target()
        wide = sdk_wchar_type(target)
        scalar_type = target.strip_typedefs()
        numeric = (sdk_float_width(scalar_type) is not None or
                   (sdk_boolean_type(scalar_type) and (field is None or value.address is not None)) or
                   ((field is None or request.get('omit_address')) and sdk_named_enum_type(scalar_type)) or
                   ((field is None or request.get('omit_address'))
                    and not wide and sdk_integral_type(scalar_type)))
        indirect = field is None and sdk_indirect_target(value) is not None
        aggregate = request.get('omit_address') and scalar_type.code in (
            gdb.TYPE_CODE_ARRAY, getattr(gdb, 'TYPE_CODE_STRUCT', None), getattr(gdb, 'TYPE_CODE_UNION', None))
        width = 2 if wide else 0
        if numeric or indirect or aggregate:
            width = scalar_type.sizeof
        elif scalar_type.unqualified().name in CHARACTER_TYPES:
            width = 1
        if width:
            address = int(value) if field is None else value.address
            if field is not None and address is not None:
                address = int(address) + (field - container.range()[0]) * width
            limit = saved_memory_limit(address) if address else None
            if limit is None or address + width > limit:
                text = 'Error fetching value from target.' if (numeric or indirect) and address == 0 else None
                if indirect:
                    type_name = sdk_watch_type_name(target, strip_record_tag=True)
                else:
                    type_name = str(target)
                    if wide:
                        type_name = sdk_wchar_spelling(type_name)
                return None, dict(type=type_name, address=None, value=text,
                                  available=False, child_count=0, children=[])
    if field is not None and not isinstance(field, int) and request.get('sdk_text'):
        target = sdk_record_target(value)
        if target is not None:
            pointee = saved_record_pointee(value, target, int(value))
            if pointee is None:
                missing = sdk_record_presentation(None, request.get('radix', 10), 0, missing_type=field.type)
                type_name, text = missing or (str(field.type), 'Error fetching value from target.')
                return None, dict(type=type_name, address=None, value=text,
                                  available=False, child_count=0, children=[])
            value = pointee
    return (value.dereference() if field is None else value[field]), None

def saved_static_child_path(path, field):
    if path is None or field is None or isinstance(field, tuple):
        return None
    if isinstance(field, int):
        return (*path, field)
    return (*path, field.name) if field.name else None

def child_value(value, keys, index, depth, static_path=None):
    field = keys[index]
    if field is None:
        name = '*'
    elif isinstance(field, int):
        name = '[' + str(field) + ']'
    elif isinstance(field, tuple):
        name = field[0]
    else:
        name = field.name or ''
    try:
        child, missing = read_property_child(value, field)
        if missing is not None:
            info = dict(name=name, **missing)
        else:
            hide_address = request.get('omit_address') and child.type.strip_typedefs().code in (
                gdb.TYPE_CODE_ARRAY, gdb.TYPE_CODE_PTR, gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION)
            info = value_details(name, child, depth, include_address=not hide_address, nested=True,
                                 static_path=saved_static_child_path(static_path, field))
    except gdb.error as error:
        info = dict(name=name, value=None, available=False, error=str(error))
    return dict(info, index=index)

SDK_SIGNED_FORMATS = ('d', 'i', 'hi', 'li')
SDK_UNSIGNED_FORMATS = ('u', 'hu', 'lu')
SDK_OCTAL_FORMATS = ('o', 'ho', 'lo')
SDK_BINARY_FORMATS = ('b', 'hb', 'lb')
SDK_HEX_FORMATS = ('x', 'X', 'hx', 'hX', 'lx', 'lX')
SDK_INT_FORMATS = set(SDK_SIGNED_FORMATS + SDK_UNSIGNED_FORMATS + SDK_OCTAL_FORMATS
                      + SDK_BINARY_FORMATS + SDK_HEX_FORMATS)
SDK_FLOAT_FORMATS = {'f': 8, 'e': 8, 'g': 8, 'hf': 4, 'he': 4, 'hg': 4}
SDK_ELEM_FORMATS = SDK_INT_FORMATS | {'c', 'hr'} | set(SDK_FLOAT_FORMATS)

def sdk_watch_integer(value, size, specifier):
    bits = {'h': 16, 'l': 32}.get(specifier[0], size * 8)
    mask_bits = bits if specifier in SDK_SIGNED_FORMATS else min(bits, size * 8)
    unsigned = value & ((1 << mask_bits) - 1)
    if specifier in SDK_BINARY_FORMATS:
        return f'0b{unsigned:0{bits}b}'
    if specifier in SDK_SIGNED_FORMATS:
        return str(unsigned - (1 << bits) if unsigned >= (1 << (bits - 1)) else unsigned)
    if specifier in SDK_UNSIGNED_FORMATS:
        return str(unsigned)
    if specifier in SDK_OCTAL_FORMATS:
        return f'0o{unsigned:o}'
    if specifier == 'hr':
        return sdk_format_hr_code(value, size)
    return f'0x{unsigned:0{bits // 4}{specifier[-1]}}'

_sdk_error_names_fn = None

def sdk_lookup_hr_name(code32):
    global _sdk_error_names_fn
    req = globals().get('request', {})
    custom = req.get('hr_error_names')
    if custom and code32 in custom:
        return custom[code32]
    if _sdk_error_names_fn is None:
        _sdk_error_names_fn = False
        devkit_dir = req.get('hr_devkit_dir')
        if devkit_dir:
            import sys as _sys
            if devkit_dir not in _sys.path:
                _sys.path.insert(0, devkit_dir)
            try:
                from error_names import names as _en
                _sdk_error_names_fn = _en
            except ImportError:
                _sdk_error_names_fn = False
    if _sdk_error_names_fn:
        found = _sdk_error_names_fn(code32)
        if found:
            return found[0]
    return None

def sdk_format_hr_code(bits, size):
    code32 = bits & 0xffffffff
    name = sdk_lookup_hr_name(code32)
    if name is not None:
        return f'{name} (0x{code32:08x})'
    width = size if size in (1, 2, 4, 8) else 4
    masked = bits & ((1 << (width * 8)) - 1)
    return f'0x{masked:0{width * 2}x}'

def sdk_format_bits_as_float(bits, size, specifier):
    width = size if size in (2, 4, 8) else 4
    masked = bits & ((1 << (width * 8)) - 1)
    special = sdk_float_word_special(masked, width)
    if special is not None:
        return special
    import struct as _struct
    value, = _struct.unpack({2: '<e', 4: '<f', 8: '<d'}[width], masked.to_bytes(width, 'little'))
    return watch_float(value, SDK_FLOAT_FORMATS[specifier], specifier)

def sdk_format_element(value, radix, specifier, *, is_float=False, is_bool=False):
    type_ = value.type.strip_typedefs()
    size = 1 if is_bool else type_.sizeof
    if specifier in SDK_INT_FORMATS:
        raw = sdk_saved_raw_int(value, size) if (is_float or is_bool) else sdk_value_int(value)
        return sdk_watch_integer(raw, size, specifier)
    if specifier in SDK_FLOAT_FORMATS:
        if is_float:
            return sdk_float_value_text(value, size, specifier=specifier)
        raw = sdk_saved_raw_int(value, size)
        return sdk_format_bits_as_float(raw, size, specifier)
    if specifier == 'c':
        if is_float or is_bool:
            return watch_character(sdk_saved_raw_int(value, size), False, radix)
        return watch_character(sdk_value_int(value), character_signed(value.type), radix)
    if specifier == 'hr':
        raw = sdk_saved_raw_int(value, size) if (is_float or is_bool) else sdk_value_int(value)
        return sdk_format_hr_code(raw, size)
    return None

def sdk_value_int(value):
    try:
        return int(value)
    except (gdb.error, ValueError, TypeError):
        raw_bytes = getattr(value, 'bytes', None)
        if raw_bytes is not None:
            data = bytes(raw_bytes)
            type_ = value.type.strip_typedefs()
            signed = getattr(type_, 'is_signed', True)
            return int.from_bytes(data, 'little', signed=bool(signed))
        raise

def sdk_saved_raw_int(value, size):
    try:
        address = value.address
    except (AttributeError, gdb.error):
        address = None
    if address is not None:
        addr = int(address)
        limit = saved_memory_limit(addr)
        if limit is not None and addr + size <= limit:
            try:
                raw = bytes(gdb.selected_inferior().read_memory(addr, size))
                if len(raw) == size:
                    return int.from_bytes(raw, 'little')
            except gdb.MemoryError:
                pass
    raw_bytes = getattr(value, 'bytes', None)
    if raw_bytes is not None:
        try:
            data = bytes(raw_bytes)
            if len(data) == size:
                return int.from_bytes(data, 'little')
        except (gdb.error, TypeError, ValueError):
            pass
    type_ = value.type.strip_typedefs()
    if type_.code == getattr(gdb, 'TYPE_CODE_FLT', None) and size in (2, 4, 8):
        import struct as _struct
        return int.from_bytes(_struct.pack({2: '<e', 4: '<f', 8: '<d'}[size], float(value)), 'little')
    if type_.code == getattr(gdb, 'TYPE_CODE_BOOL', None):
        return int(bool(int(value)))
    return sdk_value_int(value)

def sdk_integral_value(value, radix, *, int_format=None):
    number = sdk_value_int(value)
    if int_format is not None:
        if int_format in SDK_ELEM_FORMATS:
            return sdk_format_element(value, radix, int_format)
        return sdk_watch_integer(number, value.type.sizeof, int_format)
    if radix != 16:
        return str(number)
    size = value.type.sizeof
    return f'0x{number & ((1 << (size * 8)) - 1):0{size * 2}x}'

def sdk_integral_type(type_):
    return type_.code == gdb.TYPE_CODE_INT and type_.sizeof in (2, 4, 8, 16, 32)

def sdk_nullptr_type(type_):
    base = type_.strip_typedefs()
    nullptr_code = getattr(gdb, 'TYPE_CODE_NULLPTR', None)
    if nullptr_code is not None and base.code == nullptr_code:
        return True
    unq = base.unqualified() if hasattr(base, 'unqualified') else base
    name = (getattr(unq, 'name', None) or '').strip()
    return name in ('nullptr_t', 'std::nullptr_t', 'decltype(nullptr)')

def sdk_nullptr_presentation(value, *, int_format=None):
    if not sdk_nullptr_type(value.type):
        return None
    name = sdk_watch_type_name(value.type)
    if int_format is not None and int_format in SDK_INT_FORMATS:
        return name, sdk_watch_integer(0, value.type.sizeof or 4, int_format)
    return name, 'nullptr'

def sdk_member_pointer_presentation(value, *, include_address=True, int_format=None):
    type_ = value.type.strip_typedefs()
    memberptr_code = getattr(gdb, 'TYPE_CODE_MEMBERPTR', None)
    methodptr_code = getattr(gdb, 'TYPE_CODE_METHODPTR', None)
    if type_.code not in (memberptr_code, methodptr_code) or type_.code is None:
        return None
    type_name = str(value.type)
    raw = None
    raw_bytes = getattr(value, 'bytes', None)
    if raw_bytes is not None:
        try:
            raw = bytes(raw_bytes)
        except (gdb.error, TypeError, ValueError):
            raw = None
    if raw is None:
        try:
            addr = value.address
            if addr is not None:
                a = int(addr)
                limit = saved_memory_limit(a)
                size = type_.sizeof
                if limit is not None and size and a + size <= limit:
                    raw = bytes(gdb.selected_inferior().read_memory(a, size))
        except (gdb.error, AttributeError, ValueError):
            raw = None
    if type_.code == memberptr_code:
        if raw is not None and len(raw) >= 4:
            offset = int.from_bytes(raw[:4], 'little', signed=True)
        else:
            rendered = str(value).strip()
            if rendered in ('NULL', '0', 'nullptr'):
                offset = -1
            else:
                return type_name, rendered
        if offset == -1:
            if int_format in SDK_INT_FORMATS:
                return type_name, sdk_watch_integer(-1, 4, int_format)
            return type_name, 'nullptr'
        if int_format in SDK_INT_FORMATS:
            return type_name, sdk_watch_integer(offset, 4, int_format)
        prefix = f'0x{offset & 0xffffffff:08x}' if include_address else ''
        label = None
        try:
            rendered = str(value).strip()
            if rendered.startswith('&'):
                label = rendered[1:]
        except (gdb.error, ValueError):
            pass
        if label:
            return type_name, (prefix + ' ' if prefix else '') + '{' + label + '}'
        return type_name, prefix or str(offset)
    # TYPE_CODE_METHODPTR (ARM EABI: {ptr, adj}, adj & 1 == virtual)
    if raw is not None and len(raw) >= 8:
        import struct as _struct
        ptr, adj = _struct.unpack('<II', raw[:8])
        if ptr == 0 and (adj & 1) == 0:
            if int_format in SDK_INT_FORMATS:
                return type_name, sdk_watch_integer(0, 4, int_format)
            return type_name, 'nullptr'
        prefix = f'0x{ptr:08x}' if include_address else ''
        if (adj & 1) == 0 and (ptr & ~1) != 0:
            block_for_pc = getattr(gdb, 'block_for_pc', None)
            if block_for_pc is not None:
                try:
                    block = block_for_pc(ptr & ~1)
                    while block is not None and block.function is None:
                        block = block.superblock
                    if block is not None and block.function is not None:
                        return type_name, (prefix + ' ' if prefix else '') + '{' + block.function.print_name + '}'
                except (gdb.error, AttributeError, TypeError, ValueError):
                    pass
        rendered = str(value).strip()
        if rendered.startswith('&'):
            return type_name, (prefix + ' ' if prefix else '') + '{' + rendered[1:] + '}'
        return type_name, prefix or rendered
    rendered = str(value).strip()
    if rendered in ('NULL', '0', 'nullptr'):
        return type_name, 'nullptr'
    return type_name, rendered

def sdk_array_leaf(type_):
    while type_.strip_typedefs().code == gdb.TYPE_CODE_ARRAY:
        type_ = type_.strip_typedefs().target()
    return type_

def sdk_array_preview(value, radix, capacity=None, *, include_address=True, typed=False, strict=False,
                      int_format=None):
    type_ = value.type.strip_typedefs()
    is_vector = bool(getattr(type_, 'is_vector', False))
    try:
        address = value.address
    except (AttributeError, gdb.error):
        address = None
    if address is None and not is_vector:
        return None
    if address is None:
        include_address = False
    prefix = f'0x{int(address):08x} {{' if include_address and address is not None else '{'
    # The stock evaluator reserves three characters from its 150-character array budget.
    budget = 147 if capacity is None else min(147, capacity - len(prefix) - 1)
    if budget < (2 if strict else 3):
        return None
    items = []
    used = 0
    first, last = type_.range()
    check_saved = not include_address and address is not None
    if check_saved:
        base = int(address)
        saved_end = saved_memory_limit(base)
        width = type_.target().strip_typedefs().sizeof
    fmt_kw = {'int_format': int_format} if int_format is not None else {}
    for index in range(first, last + 1):
        available = budget - used - (2 if items else 0)
        if available < 1:
            break
        if check_saved and (saved_end is None or base + (index - first + 1) * width > saved_end):
            return None
        child = value[index]
        child_type = child.type.strip_typedefs()
        if child_type.code == gdb.TYPE_CODE_ARRAY:
            elem = child_type.target()
            elem_strip = elem.strip_typedefs()
            elem_base = elem_strip.unqualified() if hasattr(elem_strip, 'unqualified') else elem_strip
            if (typed and int_format is None
                    and (getattr(elem_base, 'name', None) in CHARACTER_TYPES or sdk_wchar_type(elem))):
                proj = (sdk_wchar_presentation(child, radix, include_address=include_address)
                        if sdk_wchar_type(elem)
                        else sdk_character_presentation(child, radix, include_address=include_address))
                text = proj[1] if proj is not None else None
            else:
                # The native temporary element buffer loses one byte before
                # dispatch, and the array wrapper reserves one beyond its braces.
                child_capacity = available - 2 if strict else available
                text = sdk_array_preview(child, radix, child_capacity, include_address=include_address, typed=typed,
                                         strict=strict, **fmt_kw)
        elif typed:
            float_width = sdk_float_width(child_type)
            if float_width is not None:
                if int_format is not None:
                    text = sdk_format_element(child, radix, int_format, is_float=True)
                else:
                    text = sdk_float_value_text(child, float_width)
            else:
                if sdk_boolean_type(child_type) and int_format is not None:
                    text = sdk_format_element(child, radix, int_format, is_bool=True)
                elif strict and sdk_boolean_type(child_type):
                    projection = sdk_boolean_presentation(child, False, require_saved=not is_vector)
                    if projection is None:
                        return None
                    text = projection[1]
                elif strict and child_type.code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
                    # The native array renderer reserves one byte in its
                    # temporary record buffer.
                    projection = sdk_record_presentation(child, radix, 0, include_address=include_address,
                                                         capacity=available - 1, **fmt_kw)
                    if projection is None:
                        return None
                    text = projection[1]
                elif child_type.code == gdb.TYPE_CODE_PTR:
                    projection = sdk_value_presentation(child, radix, include_address=include_address,
                                                        record_member=True, **fmt_kw)
                    if projection is None and strict:
                        return None
                    text = projection[1] if projection is not None else child.format_string(raw=True, max_elements=16)
                else:
                    projection = sdk_enum_presentation(child, radix, int_format,
                                                       include_number=not request.get('enum_names_only'))
                    projection = projection or sdk_value_presentation(child, radix, include_address=include_address,
                                                                      **fmt_kw)
                    if projection is None and strict:
                        return None
                    text = projection[1] if projection is not None else child.format_string(raw=True, max_elements=16)
        else:
            text = sdk_integral_value(child, radix, **fmt_kw)
        if text is None:
            break
        size = len(text.encode('utf-8'))
        if size > available - int(strict):
            break
        # The native formatter inserts a separator only after it has
        # emitted text. A leading names-only enum can render nothing.
        if strict and not items and not text:
            continue
        used += size + (2 if items else 0)
        items.append(text)
    else:
        return prefix + ', '.join(items) + '}'
    if strict and budget == 2:
        # The native wrapper can still emit its braces when the remaining
        # body budget cannot hold an ellipsis.
        return prefix + '}'
    while items and used + 5 > budget:
        used -= len(items.pop().encode('utf-8')) + (2 if items else 0)
    items.append('...')
    return prefix + ', '.join(items) + '}'

def sdk_integral_presentation(value, radix, *, include_address=True, int_format=None):
    type_ = value.type.strip_typedefs()
    fmt_kw = {'int_format': int_format} if int_format is not None else {}
    if sdk_integral_type(type_):
        return str(value.type), sdk_integral_value(value, radix, **fmt_kw)
    pointer = type_.code == gdb.TYPE_CODE_PTR
    target = type_.target().strip_typedefs() if pointer else type_
    if pointer and sdk_integral_type(target):
        name = str(value.type).replace(' *', '*')
        address = int(value)
        prefix = f'0x{address:08x}' if include_address else ''
        separator = ' ' if prefix else ''
        if address == 0:
            return name, prefix + separator + '<Bad Ptr>'
        limit = saved_memory_limit(address)
        if limit is None or address + target.sizeof > limit:
            return name, prefix
        try:
            preview = sdk_integral_value(value.dereference(), radix, **fmt_kw)
        except gdb.MemoryError:
            return name, prefix
        return name, prefix + separator + '{' + preview + '}'
    if target.code != gdb.TYPE_CODE_ARRAY:
        return None
    if not sdk_integral_type(sdk_array_leaf(target).strip_typedefs()):
        return None
    name = str(value.type).replace(' [', '[').replace(' (*)', '(*)')
    if pointer and not include_address:
        address = int(value)
        if not address:
            return name, '<Bad Ptr>'
        if saved_memory_limit(address) is None:
            return name, None
    try:
        preview = sdk_array_preview(value.dereference() if pointer else value, radix,
                                    include_address=include_address, **fmt_kw)
    except gdb.MemoryError:
        preview = None
    if preview is None and include_address:
        return None
    return name, preview

def sdk_named_enum_type(type_):
    return type_.code == getattr(gdb, 'TYPE_CODE_ENUM', None) and type_.sizeof in (1, 2, 4, 8)

def sdk_enum_presentation(value, radix, specifier=None, *, include_number=True, number_only=False):
    type_ = value.type.strip_typedefs()
    if not sdk_named_enum_type(type_):
        return None
    size = type_.sizeof
    mask_all = (1 << (size * 8)) - 1
    raw = int(value)
    bits = raw & mask_all
    fields = list(type_.fields())
    is_signed = getattr(type_, 'is_signed', None)
    if is_signed is None:
        is_signed = raw < 0 or any(getattr(f, 'enumval', 0) < 0 for f in fields)
    signed_val = bits - (1 << (size * 8)) if is_signed and bits >= (1 << (size * 8 - 1)) else bits

    def numeric(val_bits):
        masked = val_bits & mask_all
        s_val = masked - (1 << (size * 8)) if is_signed and masked >= (1 << (size * 8 - 1)) else masked
        if specifier is not None:
            if specifier in SDK_INT_FORMATS:
                return sdk_watch_integer(s_val, size, specifier)
            if specifier in SDK_FLOAT_FORMATS:
                return sdk_format_bits_as_float(masked, size, specifier)
            if specifier == 'c':
                return watch_character(masked, is_signed, radix)
            if specifier == 'hr':
                return sdk_format_hr_code(masked, size)
        if radix == 16:
            return f'0x{masked:0{size * 2}x}'
        return str(s_val)

    text = numeric(bits)
    if number_only:
        return str(value.type), text
    enumerators = {}
    for field in fields:
        enumerators.setdefault(field.enumval & mask_all, field.name)
    exact = enumerators.get(bits)
    if bits == 0 and exact is None:
        return str(value.type), text
    if bits & (bits - 1) == 0:
        name = exact or ''
        return str(value.type), f'{name} ({text})' if include_number else name

    # Stock Watch visits single-bit enumerators in ascending bit order and
    # renders all remaining bits together in the requested radix.
    names = []
    pending = remainder = bits
    while pending:
        bit = pending & -pending
        if bit in enumerators:
            names.append(enumerators[bit])
            remainder ^= bit
        pending ^= bit
    if remainder:
        names.append(numeric(remainder))
    mask = ' | '.join(names)
    if exact:
        mask = f'{exact} {{ {mask} }}'
    if include_number and remainder != bits:
        mask += f' ({text})'
    return str(value.type), mask

def saved_memory_limit(address):
    return next((end for start, end in request.get('saved_ranges', ()) if start <= address < end), None)

def sdk_boolean_type(type_):
    return type_.code == getattr(gdb, 'TYPE_CODE_BOOL', None) and type_.sizeof == 1

def sdk_boolean_presentation(value, number_only, *, require_saved=False):
    type_ = value.type.strip_typedefs()
    if not sdk_boolean_type(type_):
        return None
    try:
        address = value.address
    except gdb.error:
        address = None
    data = b''
    if address is not None and saved_memory_limit(int(address)) is not None:
        try:
            data = bytes(gdb.selected_inferior().read_memory(int(address), 1))
        except gdb.MemoryError:
            pass
    if require_saved and len(data) != 1:
        return None
    # GDB can normalize bool before converting it to an integer. Only a saved
    # backing byte can justify displaying a noncanonical representation.
    number = data[0] if len(data) == 1 else int(bool(int(value)))
    if number > 1:
        text = str(number) if number_only else f'true ({number})'
    else:
        text = 'true' if number else 'false'
    return str(value.type), text

def sdk_float_width(type_):
    return int(type_.sizeof) if type_.code == getattr(gdb, 'TYPE_CODE_FLT', None) and type_.sizeof in (2, 4, 8) else None

def sdk_float_has_negative_bit(value, width):
    try:
        address = value.address
    except (AttributeError, gdb.error):
        address = None
    if address is not None:
        addr = int(address)
        limit = saved_memory_limit(addr)
        if limit is not None and addr + width <= limit:
            try:
                raw = bytes(gdb.selected_inferior().read_memory(addr, width))
                if len(raw) == width:
                    return bool(raw[-1] & 0x80)
            except gdb.MemoryError:
                pass
    raw_bytes = getattr(value, 'bytes', None)
    if raw_bytes is not None:
        try:
            raw = bytes(raw_bytes)
            if len(raw) == width:
                return bool(raw[-1] & 0x80)
        except (gdb.error, TypeError, ValueError):
            pass
    return False

def sdk_split_top_level_op(source, ops):
    depth = 0
    in_str = None
    esc = False
    i = 0
    n = len(source)
    best = None
    while i < n:
        ch = source[i]
        if in_str is not None:
            if esc:
                esc = False
            elif ch == '\\':
                esc = True
            elif ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        elif depth == 0 and ch in ops:
            # Skip unary +/- right after start or another operator.
            prev = source[:i].rstrip()
            if ch in '+-' and (not prev or prev[-1] in '+-*/%&|^~!=<>?,:([]' or prev.endswith('e') or prev.endswith('E')):
                if not (ch in '+-' and prev and prev[-1] in 'eE' and re.search(r'[0-9.][eE]$', prev)):
                    i += 1
                    continue
                i += 1
                continue
            best = (i, ch)
        i += 1
    return best

def sdk_strip_outer_parens(source):
    s = source.strip()
    while s.startswith('(') and s.endswith(')'):
        depth = 0
        matched = True
        for idx, ch in enumerate(s):
            if ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
                if depth == 0 and idx < len(s) - 1:
                    matched = False
                    break
        if matched and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s

def sdk_parse_float_literal(text):
    s = text.strip()
    m = re.fullmatch(r'((?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][+-]?[0-9]+)?)[fFlLdD]?', s)
    if m is None:
        return None
    try:
        return float(m[1])
    except ValueError:
        return None

def sdk_expr_zero_sign(expression, depth=0):
    """Pure static sign analysis for constant zero-valued float expressions (no gdb.parse_and_eval)."""
    if depth > 12:
        return 0
    s = sdk_strip_outer_parens(expression)
    if not s:
        return 0
    cast = re.match(r'^\(\s*(?:const\s+|volatile\s+)*(?:float|double|__fp16|long\s+double)\s*\)\s*(.+)\Z', s, re.DOTALL)
    if cast is not None:
        return sdk_expr_zero_sign(cast[1], depth + 1)
    addsub = sdk_split_top_level_op(s, ('+', '-'))
    if addsub is not None:
        pos, op = addsub
        left_s, right_s = s[:pos].strip(), s[pos + 1:].strip()
        ls = sdk_expr_zero_sign(left_s, depth + 1)
        rs = sdk_expr_zero_sign(right_s, depth + 1)
        if op == '+' and ls == -1 and rs == -1:
            return -1
        if op == '-' and ls == -1 and rs == 1:
            return -1
        return 0
    muldiv = sdk_split_top_level_op(s, ('*', '/'))
    if muldiv is not None:
        pos, op = muldiv
        left_s, right_s = s[:pos].strip(), s[pos + 1:].strip()
        ls = sdk_expr_zero_sign(left_s, depth + 1)
        rs = sdk_expr_zero_sign(right_s, depth + 1)
        if ls in (-1, 1) and rs in (-1, 1):
            return -1 if (ls * rs) < 0 else 1
        return 0
    if s.startswith('-') and not s.startswith('--'):
        inner_sign = sdk_expr_zero_sign(s[1:], depth + 1)
        return -inner_sign if inner_sign in (-1, 1) else 0
    if s.startswith('+'):
        return sdk_expr_zero_sign(s[1:], depth + 1)
    lit = sdk_parse_float_literal(s)
    if lit is not None:
        return 1
    return 0

def sdk_default_float_number(value, expression):
    number = float(value)
    if number != 0:
        return number
    if hasattr(value, 'type'):
        width = sdk_float_width(value.type.strip_typedefs())
        if width is not None and sdk_float_has_negative_bit(value, width):
            return -0.0
    # GNU GDB can canonicalize unary floating-point minus to positive zero.
    # A confirmed integer zero casts to positive zero. Use symbol types to
    # prove the operand without evaluating the expression again.
    atom = r'([A-Za-z_]\w*|[0-9]+)'
    grammar = rf'\s*-\s*\(\s*(?:float|double)\s*\)\s*\(\s*{atom}\s*(?:[+-]\s*{atom}\s*)?\)\s*'
    if re.fullmatch(grammar, expression) is not None:
        # Inspect the same macro scope as the expression parser. Normalize the
        # whitespace of the verified grammar before using a debugger command.
        try:
            expanded = gdb.execute('macro expand ' + ' '.join(expression.split()), to_string=True)
        except (AttributeError, gdb.error):
            return number
        prefix = 'expands to: '
        if not expanded.startswith(prefix):
            return number
        match = re.fullmatch(grammar, expanded[len(prefix):])
        if match is None:
            return number
        for operand in match.groups():
            if operand is None or operand.isdecimal():
                continue
            try:
                symbol, _ = gdb.lookup_symbol(operand)
                if (symbol is None or not (symbol.is_variable or symbol.is_argument)
                        or symbol.type.strip_typedefs().code not in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_CHAR,
                                                                     gdb.TYPE_CODE_BOOL)):
                    return number
            except (AttributeError, gdb.error):
                return number
        return -0.0
    if expression and sdk_expr_zero_sign(expression) == -1:
        return -0.0
    return number

def sdk_saved_float_special(address, width):
    limit = saved_memory_limit(address) if address is not None else None
    if limit is None or address + width > limit:
        return None
    try:
        content = gdb.selected_inferior().read_memory(address, width)
    except gdb.MemoryError:
        return None
    if len(content) != width:
        return None
    return sdk_float_word_special(int.from_bytes(content, 'little'), width)

def sdk_float_value_text(value, width, *, specifier=None, expression=''):
    try:
        address = value.address
    except (AttributeError, gdb.error):
        address = None
    special = sdk_saved_float_special(int(address) if address is not None else None, width)
    if special is None:
        raw_bytes = getattr(value, 'bytes', None)
        if raw_bytes is not None:
            try:
                raw = bytes(raw_bytes)
                if len(raw) == width:
                    special = sdk_float_word_special(int.from_bytes(raw, 'little'), width)
            except (gdb.error, TypeError, ValueError):
                pass
    if special is not None:
        return special
    number = sdk_default_float_number(value, expression) if expression else float(value)
    if number == 0.0 and sdk_float_has_negative_bit(value, width):
        number = -0.0
    if specifier is not None and specifier in SDK_FLOAT_FORMATS:
        return watch_float(number, SDK_FLOAT_FORMATS[specifier], specifier)
    return watch_float(number, {2: 4, 4: 8, 8: 16}[width], 'f')

def sdk_scalar_pointer_presentation(value, radix, *, include_address=True, int_format=None):
    type_ = value.type.strip_typedefs()
    if type_.code != getattr(gdb, 'TYPE_CODE_PTR', None):
        return None
    target = type_.target().strip_typedefs()
    enumeration = sdk_named_enum_type(target)
    boolean = sdk_boolean_type(target)
    width = target.sizeof if enumeration or boolean else sdk_float_width(target)
    if width is None:
        return None
    address = int(value)
    prefix = f'0x{address:08x} ' if include_address else ''
    name = sdk_type_spacing(str(value.type))
    limit = saved_memory_limit(address) if address else None
    if limit is None or address + width > limit:
        return name, prefix + '<Bad Ptr>'
    try:
        pointee = value.dereference()
        if enumeration or boolean:
            if enumeration:
                if int_format is not None:
                    preview = sdk_enum_presentation(
                        pointee, radix, int_format,
                        include_number=not globals().get('request', {}).get('enum_names_only'))
                else:
                    preview = sdk_enum_presentation(
                        pointee, radix, include_number=not globals().get('request', {}).get('enum_names_only'))
                if preview is None:
                    return None
                text = preview[1]
            elif int_format is not None:
                text = sdk_format_element(pointee, radix, int_format, is_bool=True)
            else:
                preview = sdk_boolean_presentation(pointee, False, require_saved=True)
                if preview is None:
                    return None
                text = preview[1]
        elif int_format is not None:
            text = sdk_format_element(pointee, radix, int_format, is_float=True)
        else:
            text = sdk_float_value_text(pointee, width)
    except gdb.MemoryError:
        return name, prefix + '<Bad Ptr>'
    return name, prefix + '{' + text + '}'

def sdk_typed_array_presentation(value, radix, *, include_address=True, int_format=None):
    type_ = value.type.strip_typedefs()
    pointer = type_.code == gdb.TYPE_CODE_PTR
    if pointer:
        type_ = type_.target().strip_typedefs()
    if type_.code != gdb.TYPE_CODE_ARRAY:
        return None
    is_vector = bool(getattr(type_, 'is_vector', False))
    element = sdk_array_leaf(type_)
    leaf = element.strip_typedefs()
    record = leaf.code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION)
    ptr_elem = leaf.code == gdb.TYPE_CODE_PTR
    leaf_unq = leaf.unqualified() if hasattr(leaf, 'unqualified') else leaf
    nested_string = (type_.target().strip_typedefs().code == gdb.TYPE_CODE_ARRAY
                     and (getattr(leaf_unq, 'name', None) in CHARACTER_TYPES or sdk_wchar_type(element)))
    floating = sdk_float_width(leaf) is not None
    if not (floating or sdk_named_enum_type(leaf) or sdk_boolean_type(leaf) or record
            or ptr_elem or nested_string or (is_vector and sdk_integral_type(leaf))):
        return None
    try:
        address = int(value) if pointer else value.address
    except (AttributeError, gdb.error):
        address = None
    if address is None:
        if not is_vector or pointer:
            return None
    else:
        if pointer and not address:
            return None
        address = int(address)
        limit = saved_memory_limit(address)
        extent = type_.sizeof
        if limit is None or extent is None or not 0 < extent <= limit - address:
            return None
    fmt_kw = {'int_format': int_format} if int_format is not None else {}
    try:
        array = value.dereference() if pointer else value
        preview = sdk_array_preview(array, radix, include_address=include_address and address is not None,
                                    typed=True, strict=True, **fmt_kw)
    except gdb.MemoryError:
        return None
    name = sdk_record_name(value.type, leaf) if record else str(value.type)
    return (sdk_type_spacing(name), preview) if preview is not None else None

def sdk_wchar_spelling(spelling):
    alias = globals().get('request', {}).get('intrinsic_wchar_alias')
    return re.sub(r'\b' + re.escape(alias) + r'\b', 'wchar_t', spelling) if alias else spelling

def sdk_wchar_type(type_):
    unqualified = type_.unqualified() if hasattr(type_, 'unqualified') else type_
    name = getattr(unqualified, 'name', None)
    intrinsic = globals().get('request', {}).get('intrinsic_wchar_alias')
    return ((name == 'wchar_t' or (intrinsic is not None and name == intrinsic)) and getattr(unqualified, 'sizeof', None) == 2
            and unqualified.strip_typedefs().code == getattr(gdb, 'TYPE_CODE_INT', None))

def sdk_wchar_presentation(value, radix, *, include_address=True, int_format=None, counted=False):
    type_ = value.type.strip_typedefs()
    pointer = type_.code == getattr(gdb, 'TYPE_CODE_PTR', None)
    array = type_.code == getattr(gdb, 'TYPE_CODE_ARRAY', None)
    element = type_.target() if pointer or array else value.type
    if not sdk_wchar_type(element):
        return None
    name = sdk_type_spacing(sdk_wchar_spelling(str(value.type)))
    if not pointer and not array:
        unit = int(value) & 0xffff
        signed = unit - 0x10000 if unit & 0x8000 else unit
        if int_format is not None:
            if int_format in SDK_INT_FORMATS:
                return name, sdk_watch_integer(signed, 2, int_format)
            return name, sdk_format_element(value, radix, int_format)
        text = f'0x{unit:04X}' if radix == 16 else str(signed)
        if unit:
            glyph = unit.to_bytes(2, 'little').decode('utf-16-le', errors='replace')
            text += f" L'{glyph}'"
        return name, text

    address = int(value) if pointer else value.address
    if address is None:
        return None
    number = int(address)
    text_addr = f'0x{number:08x}' if include_address else ''
    prefix = text_addr + ' ' if text_addr else ''
    if pointer and number == 0:
        return name, prefix + '<Bad Ptr>'
    limit = saved_memory_limit(number)
    if limit is None:
        return name, prefix + '<Bad Ptr>'
    # The preview holds at most 200 complete UTF-16 units and respects the
    # declared extent of an array as well as the captured address interval.
    max_bytes = 200 * 2
    extent = min(limit - number, max_bytes, type_.sizeof if array else max_bytes) & ~1
    if extent < 2:
        return name, text_addr
    try:
        data = bytes(gdb.selected_inferior().read_memory(number, extent))
    except gdb.MemoryError:
        return name, text_addr
    nul = next((i for i in range(0, len(data), 2) if data[i:i + 2] == bytes(2)), None)
    text = data[:nul].decode('utf-16-le', errors='replace')
    return name, prefix + '"' + text + ('"' if nul is not None or counted else '...')

def sdk_character_presentation(value, radix, *, include_address=True, respect_array_extent=True, count=None,
                               int_format=None, encoding='utf-8'):
    type_ = value.type.strip_typedefs()
    pointer = type_.code == gdb.TYPE_CODE_PTR
    array = type_.code == gdb.TYPE_CODE_ARRAY
    element = type_.target().strip_typedefs() if pointer or array else type_
    name = element.unqualified().name
    if pointer and element.code == gdb.TYPE_CODE_VOID:
        return str(value.type).replace(' *', '*'), (f'0x{int(value):08x}' if include_address else '')
    if name not in CHARACTER_TYPES:
        return None
    type_name = str(value.type)
    if name == 'signed char':
        type_name = type_name.replace('signed char', 'char', 1)
    if not pointer and not array:
        byte = int(value) & 0xff
        signed = byte - 256 if byte >= 0x80 and character_signed(element) else byte
        if int_format is not None:
            if int_format in SDK_INT_FORMATS:
                return type_name, sdk_watch_integer(signed, 1, int_format)
            return type_name, sdk_format_element(value, radix, int_format)
        text = f'0x{byte:02X}' if radix == 16 else str(signed)
        if byte:
            glyph = ''
            if byte >= 0x20:
                try:
                    glyph = bytes([byte]).decode('cp1252')
                except UnicodeDecodeError:
                    glyph = chr(byte)
            text += f" '{glyph}'"
        return type_name, text

    type_name = type_name.replace(' *', '*').replace(' [', '[')
    base = value.address if array else value
    if base is None:
        return None
    number = int(base)
    address = f'0x{number:08x}' if include_address else ''
    prefix = address + ' ' if address else ''
    if not number and (pointer or not respect_array_extent):
        return type_name, prefix + '<Bad Ptr>'
    limit = saved_memory_limit(number)
    if limit is None:
        return type_name, address
    maximum = 200 if count is None else count
    extent = type_.sizeof if array and respect_array_extent else maximum
    if extent is None or extent <= 0:
        return type_name, address
    # A counted preview closes the quote after the captured prefix. The
    # default preview uses an ellipsis if the terminator was not captured.
    try:
        data = bytes(gdb.selected_inferior().read_memory(number, min(limit - number, extent, maximum)))
        if not data and not respect_array_extent:
            return type_name, address
        content, terminator, _ = data.partition(bytes(1))
        text = content.decode(encoding, errors='replace')
    except gdb.MemoryError:
        return type_name, address
    return type_name, prefix + '"' + text + ('"' if terminator or count is not None else '...')

def sdk_function_pointer_presentation(value, *, include_address=True):
    type_ = value.type.strip_typedefs()
    if type_.code != getattr(gdb, 'TYPE_CODE_PTR', None):
        return None
    prototype = type_.target().strip_typedefs()
    if prototype.code != getattr(gdb, 'TYPE_CODE_FUNC', None):
        return None
    address = int(value)
    type_name = sdk_watch_type_name(value.type)
    prefix = f'0x{address:08x}' if include_address else ''
    if address:
        block_for_pc = getattr(gdb, 'block_for_pc', None)
        if block_for_pc is not None:
            try:
                block = block_for_pc(address & ~1)
                while block is not None and block.function is None:
                    block = block.superblock
                function = block.function if block is not None else None
                if function is not None:
                    fn_addr = function.value().address
                    if fn_addr is not None and (int(fn_addr) & ~1) == (address & ~1):
                        _, params, display = sdk_function_declaration(str(prototype), prototype, pointer=False)
                        fn_name = function.print_name.partition('(')[0]
                        label = f'{fn_name}({display if display is not None else params})'
                        return type_name, (prefix + ' ' if prefix else '') + '{' + label + '}'
            except (gdb.error, AttributeError, TypeError, ValueError):
                pass
    return type_name, prefix

def sdk_value_presentation(value, radix, depth=0, *, number_only=False, include_address=True, record_member=False,
                           int_format=None):
    fmt_kw = {'int_format': int_format} if int_format is not None else {}
    type_ = value.type.strip_typedefs()
    nullptr_proj = sdk_nullptr_presentation(value, **fmt_kw)
    if nullptr_proj is not None:
        return nullptr_proj
    mptr_proj = sdk_member_pointer_presentation(value, include_address=include_address, **fmt_kw)
    if mptr_proj is not None:
        return mptr_proj
    if record_member or int_format is not None:
        width = sdk_float_width(type_)
        if width is not None:
            if int_format is not None:
                return str(value.type), sdk_format_element(value, radix, int_format, is_float=True)
            return str(value.type), sdk_float_value_text(value, width)
        if sdk_boolean_type(type_) and int_format is not None:
            return str(value.type), sdk_format_element(value, radix, int_format, is_bool=True)
        req = globals().get('request', {})
        presentation = (sdk_enum_presentation(value, radix, int_format,
                                              include_number=not req.get('enum_names_only'),
                                              number_only=number_only)
                        or sdk_scalar_pointer_presentation(value, radix, include_address=include_address, **fmt_kw)
                        or sdk_function_pointer_presentation(value, include_address=include_address))
        if presentation is not None:
            return presentation
    base = (sdk_boolean_presentation(value, number_only)
            or sdk_wchar_presentation(value, radix, include_address=include_address, **fmt_kw)
            or sdk_integral_presentation(value, radix, include_address=include_address, **fmt_kw)
            or sdk_character_presentation(value, radix, include_address=include_address, **fmt_kw)
            or sdk_record_presentation(value, radix, depth, include_address=include_address, **fmt_kw))
    if base is not None:
        return base
    if record_member:
        typed_arr = sdk_typed_array_presentation(value, radix, include_address=include_address, **fmt_kw)
        if typed_arr is not None:
            return typed_arr
        target = sdk_record_target(value)
        if target is not None:
            return sdk_record_pointer_presentation(value, target, radix, depth=depth,
                                                   include_address=include_address, **fmt_kw)
        pointer = sdk_indirect_target(value)
        if pointer is not None:
            return sdk_indirect_pointer_presentation(value, pointer, radix, include_address=include_address, **fmt_kw)
    return None

def sdk_indirect_target(value):
    outer = value.type.strip_typedefs()
    if outer.code != gdb.TYPE_CODE_PTR:
        return None
    pointer = outer.target().strip_typedefs()
    if pointer.code != gdb.TYPE_CODE_PTR or pointer.sizeof != 4:
        return None
    cursor = pointer
    for _ in range(12):
        target = cursor.target()
        element = target.strip_typedefs()
        if element.code == gdb.TYPE_CODE_PTR and element.sizeof == 4:
            cursor = element
            continue
        if (element.code in (gdb.TYPE_CODE_VOID, getattr(gdb, 'TYPE_CODE_FUNC', None),
                             getattr(gdb, 'TYPE_CODE_ARRAY', None),
                             getattr(gdb, 'TYPE_CODE_STRUCT', None),
                             getattr(gdb, 'TYPE_CODE_UNION', None))
                or element.unqualified().name in CHARACTER_TYPES
                or sdk_wchar_type(target)
                or sdk_integral_type(element) or sdk_float_width(element) is not None
                or sdk_boolean_type(element) or sdk_named_enum_type(element)
                or sdk_nullptr_type(target)):
            return pointer
        return None
    return None

def sdk_indirect_pointer_presentation(value, pointer, radix, *, include_address=True, int_format=None, depth=0):
    if pointer is None:
        return None
    target = pointer.target()
    element = target.strip_typedefs()
    nested_ptr = element.code == gdb.TYPE_CODE_PTR and element.sizeof == 4
    func_ptr = element.code == getattr(gdb, 'TYPE_CODE_FUNC', None)
    array_ptr = element.code == getattr(gdb, 'TYPE_CODE_ARRAY', None)
    scalar_ptr = (sdk_float_width(element) is not None or sdk_boolean_type(element)
                  or sdk_named_enum_type(element))
    record_ptr = element.code in (getattr(gdb, 'TYPE_CODE_STRUCT', None), getattr(gdb, 'TYPE_CODE_UNION', None))
    address = int(value)
    text = f'0x{address:08x}' if include_address else ''
    prefix = text + ' ' if text else ''
    if record_ptr:
        name = sdk_type_spacing(sdk_record_name(value.type, element))
    elif func_ptr:
        name = sdk_watch_type_name(value.type)
    else:
        name = sdk_character_type_name(value.type) or sdk_type_spacing(sdk_wchar_spelling(str(value.type)))
    if address == 0:
        return name, prefix + '<Bad Ptr>'
    if depth >= 12:
        return name, prefix + '{...}'
    limit = saved_memory_limit(address)
    missing = prefix + '<Bad Ptr>'
    if limit is None or address + pointer.sizeof > limit:
        return name, missing
    fmt_kw = {'int_format': int_format} if int_format is not None else {}
    try:
        pointee = value.dereference()
        if nested_ptr:
            nested = sdk_indirect_pointer_presentation(pointee, element, radix, include_address=include_address,
                                                       depth=depth + 1, **fmt_kw)
        elif func_ptr:
            nested = sdk_function_pointer_presentation(pointee, include_address=include_address)
        elif scalar_ptr:
            nested = sdk_scalar_pointer_presentation(pointee, radix, include_address=include_address, **fmt_kw)
        elif record_ptr:
            nested = sdk_record_pointer_presentation(pointee, target, radix, include_address=include_address, **fmt_kw)
        elif array_ptr:
            nested = (sdk_typed_array_presentation(pointee, radix, include_address=include_address, **fmt_kw)
                      or sdk_integral_presentation(pointee, radix, include_address=include_address, **fmt_kw))
        else:
            nested = sdk_value_presentation(pointee, radix, include_address=include_address, **fmt_kw)
    except gdb.MemoryError:
        return name, missing
    if nested is None or nested[1] is None:
        return name, text
    inner = nested[1]
    if not nested_ptr and not func_ptr and not scalar_ptr and not record_ptr and not array_ptr and element.code != gdb.TYPE_CODE_VOID:
        if not include_address and inner == '':
            inner = '<Bad Ptr>'
        elif include_address and re.fullmatch(r'0x[0-9a-f]{8}', inner):
            inner += ' <Bad Ptr>'
    return name, prefix + '{' + inner + '}'

def sdk_indirect_hex_preview(value):
    pointer = sdk_indirect_target(value)
    if pointer is None or pointer.target().strip_typedefs().unqualified().name not in CHARACTER_TYPES:
        return False
    if value.is_optimized_out or getattr(value, 'is_unavailable', False):
        return False
    address = int(value)
    limit = saved_memory_limit(address) if address else None
    return limit is not None and address + pointer.sizeof <= limit

def sdk_character_type_name(type_):
    original = type_
    alias = False
    compound = (gdb.TYPE_CODE_PTR, getattr(gdb, 'TYPE_CODE_ARRAY', None),
                getattr(gdb, 'TYPE_CODE_REF', None), getattr(gdb, 'TYPE_CODE_RVALUE_REF', None))
    while True:
        alias = alias or type_.code == getattr(gdb, 'TYPE_CODE_TYPEDEF', None)
        base = type_.strip_typedefs()
        if base.code not in compound:
            break
        type_ = base.target()
    if base.code not in (getattr(gdb, 'TYPE_CODE_INT', None), getattr(gdb, 'TYPE_CODE_CHAR', None)):
        return None
    base = base.unqualified()
    if base.name not in CHARACTER_TYPES or base.sizeof != 1:
        return None
    name = str(original)
    if not alias and base.name == 'signed char':
        name = name.replace('signed char', 'char', 1)
    if name.startswith('const volatile '):
        name = 'volatile const ' + name[len('const volatile '):]
    return sdk_type_spacing(name).replace(' &', '&')

def sdk_function_declaration(name, prototype, *, pointer, declarator=None):
    # The evaluated prototype can differ from the declaration at the address.
    # Keep its GDB parameter spellings for symbol lookup and format the Watch text separately.
    parts, display = [], []
    character_parameters = False
    sdk = request.get('sdk_text')
    for parameter in prototype.fields():
        spelling = str(parameter.type)
        if parameter.type.strip_typedefs().code == gdb.TYPE_CODE_PTR:
            spelling = spelling.replace(' *', '*')
        parts.append(spelling)
        typed = sdk_character_type_name(parameter.type) if sdk else None
        character_parameters = character_parameters or typed is not None
        if typed is not None:
            display.append(typed)
        elif sdk:
            display.append(sdk_watch_type_name(parameter.type, strip_record_tag=True))
        else:
            display.append(spelling)
    if str(prototype).endswith('...)'):
        parts.append('...')
        display.append('...')
    parameters = ', '.join(parts) or 'void'
    displayed = ', '.join(display) or 'void'
    result = prototype.target()
    result_name = str(result)
    typed_result = sdk_character_type_name(result) if sdk else None
    if typed_result is None and sdk:
        normalized_result = sdk_watch_type_name(result, strip_record_tag=True)
        if normalized_result != result_name:
            typed_result = normalized_result
    if declarator is not None:
        return (typed_result or result_name) + f' ({declarator})(' + displayed + ')', parameters, (
            displayed if character_parameters else None)
    suffix = ' (*)(' if pointer else ' ('
    if name.startswith(result_name + suffix) or (typed_result is not None and
                                                  name.startswith(result_name + suffix.lstrip())):
        name = (typed_result or result_name) + suffix + displayed + ')'
    return name, parameters, displayed if character_parameters else None

def sdk_function_reference(value, type_, row):
    pointer = type_.code == gdb.TYPE_CODE_PTR
    prototype = type_.target().strip_typedefs() if pointer else type_
    if prototype.code not in (gdb.TYPE_CODE_FUNC, gdb.TYPE_CODE_VOID):
        return
    address = int(value) if pointer else row['address']
    if address is None:
        return
    parameters = None
    if prototype.code == gdb.TYPE_CODE_FUNC:
        row['type'], parameters, _ = sdk_function_declaration(row['type'], prototype, pointer=pointer)
    row['value'] = f'0x{address:08x}'
    row['sdk_function'] = (address, parameters)

def sdk_union_members_fit(value, record, fields):
    address = value.address
    if address is None:
        return False
    start = int(address)
    limit = saved_memory_limit(start)
    if limit is None or start + record.sizeof > limit:
        return False
    ptr_code = getattr(gdb, 'TYPE_CODE_PTR', None)
    arr_code = getattr(gdb, 'TYPE_CODE_ARRAY', None)
    char_code = getattr(gdb, 'TYPE_CODE_CHAR', None)
    union_code = getattr(gdb, 'TYPE_CODE_UNION', None)

    def member_fits(member_type, depth=0):
        if ((member_type.code == gdb.TYPE_CODE_INT and member_type.sizeof in (1, 2, 4, 8, 16, 32))
                or (char_code is not None and member_type.code == char_code)
                or sdk_float_width(member_type) is not None
                or sdk_boolean_type(member_type)
                or sdk_named_enum_type(member_type)):
            return True
        if ptr_code is not None and member_type.code == ptr_code:
            return True
        if arr_code is not None and member_type.code == arr_code and depth < 2:
            return member_fits(sdk_array_leaf(member_type).strip_typedefs(), depth + 1)
        if depth < 2 and member_type.code in (gdb.TYPE_CODE_STRUCT, union_code):
            for child in sdk_instance_fields(member_type):
                child_type = child.type.strip_typedefs()
                position = getattr(child, 'bitpos', None)
                if position is None or position < 0 or not member_fits(child_type, depth + 1):
                    return False
                if child.bitsize:
                    if position + child.bitsize > member_type.sizeof * 8:
                        return False
                elif position % 8 or position // 8 + child_type.sizeof > member_type.sizeof:
                    return False
            return True
        return False

    for field in fields:
        member_type = field.type.strip_typedefs()
        position = getattr(field, 'bitpos', None)
        if field.bitsize:
            if position is None or position < 0 or position + field.bitsize > record.sizeof * 8:
                return False
        elif position != 0 or member_type.sizeof > record.sizeof:
            return False
        if not member_fits(member_type):
            return False
    return True

def sdk_bind_anonymous_static():
    request_binding = request.get('sdk_anonymous_static_candidates')
    if request_binding is None:
        return None
    root, path, candidates = request_binding
    try:
        symbol, member = gdb.lookup_symbol(root)
        if (symbol is None or member or not symbol.is_variable or symbol.needs_frame
                or symbol.addr_class != gdb.SYMBOL_LOC_STATIC or symbol.print_name != root):
            return None
        objfile = symbol.symtab.objfile.filename
        entry = candidates.get(objfile)
        if entry is None:
            return None
        address, size, file, line, definitions, *pointer = entry
        if (symbol.symtab.filename.replace('\\', '/').rsplit('/', 1)[-1] != file or symbol.line != line):
            return None
        value = symbol.value()
        actual = value.address
        if (actual is None or int(actual) != address or value.type.sizeof != size
                or value.type.objfile.filename != objfile):
            return None
        code = value.type.code
        array_code = getattr(gdb, 'TYPE_CODE_ARRAY', None)
        if pointer:
            address, extent, levels = pointer
            target = value.type
            for _ in range(levels):
                if target.code != gdb.TYPE_CODE_PTR or target.sizeof != 4 or target.objfile.filename != objfile:
                    return None
                target = target.target()
            if (target.code not in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION)
                    or target.sizeof != extent or target.objfile.filename != objfile):
                return None
        elif (code not in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION, array_code)
              and (code != getattr(gdb, 'TYPE_CODE_TYPEDEF', None)
                   or value.type.strip_typedefs().code != array_code)):
            return None
        request['sdk_bound_anonymous_static'] = objfile, address, definitions
        return path
    except (gdb.error, AttributeError, TypeError, ValueError):
        return None

def sdk_anonymous_record_layout(type_):
    objfile = getattr(type_, 'objfile', None)
    if objfile is None or type_.name is not None or type_.tag is not None:
        return None
    kind = {gdb.TYPE_CODE_STRUCT: 'struct', gdb.TYPE_CODE_UNION: 'union'}.get(type_.code)
    if kind is None:
        return None
    fields = type_.fields()
    if any(field.bitsize for field in fields):
        return None
    return kind, type_.sizeof, tuple((field.name, field.bitpos) for field in fields)

def sdk_anonymous_record_name(type_, name, static_path=None, address=None):
    if name not in ('struct {...}', 'union {...}', '{...}'):
        return name
    records = request.get('sdk_anonymous_records', {})
    binding = request.get('sdk_bound_anonymous_static') if static_path is not None else None
    objfile = getattr(type_, 'objfile', None)
    if objfile is None:
        return name
    definitions = records.get(objfile.filename, {})
    if not definitions and (binding is None or binding[0] != objfile.filename):
        return name
    layout = sdk_anonymous_record_layout(type_)
    if layout is None:
        return name
    if binding is not None and binding[0] == objfile.filename:
        key = tuple(None if isinstance(part, int) else part for part in static_path)
        item = binding[2].get(key)
        if item is not None and len(item) == 4 and layout == item[1]:
            displacement, _, label, bounds = item
            indices = [part for part in static_path if isinstance(part, int)]
            if len(indices) == len(bounds) and all(0 <= index < count for index, (count, _) in zip(indices, bounds)):
                displacement += sum(index * stride for index, (_, stride) in zip(indices, bounds))
                if address == binding[1] + displacement:
                    return label
    return definitions.get(layout, name)

def sdk_static_watch_type_name(type_, name, static_path, address):
    binding = request.get('sdk_bound_anonymous_static')
    if binding is None or static_path is None:
        return name
    objfile, base, definitions = binding
    dimensions = []
    try:
        if type_.code == getattr(gdb, 'TYPE_CODE_TYPEDEF', None):
            type_ = type_.strip_typedefs()
        while type_.code == gdb.TYPE_CODE_ARRAY:
            low, high = type_.range()
            element = type_.target()
            count, stride = high - low + 1, element.sizeof
            if (type_.objfile.filename != objfile or low != 0 or count <= 0
                    or stride <= 0 or type_.sizeof != count * stride):
                return name
            dimensions.append((count, stride))
            type_ = element
        if type_.objfile.filename != objfile:
            return name
        key = tuple(None if isinstance(part, int) else part for part in static_path)
        item = definitions.get(key + (None,) * len(dimensions))
        if item is None:
            return name
        # GDB can represent a const array qualifier on its element, or omit
        # it after indexing. The exact DWARF path supplies the original text.
        wrapped = len(item) == 5
        if not wrapped and not dimensions:
            return name
        record = type_.unqualified() if wrapped else type_
        if sdk_anonymous_record_layout(record) != item[1]:
            return name
    except (gdb.error, AttributeError, TypeError, ValueError):
        return name
    displacement, _, label, bounds = item[:4]
    indices = [part for part in static_path if isinstance(part, int)]
    prior, current = bounds[:len(indices)], bounds[len(indices):]
    if tuple(dimensions) != current or any(not 0 <= index < count for index, (count, _) in zip(indices, prior)):
        return name
    displacement += sum(index * stride for index, (_, stride) in zip(indices, prior))
    if address != base + displacement:
        return name
    if wrapped:
        wrapper = item[4]
        if len(wrapper) == 6:
            rank, alias, outer_const, inner_const, outer_vol, inner_vol = wrapper
        else:
            rank, alias, outer_const, inner_const = wrapper
            outer_vol = inner_vol = False
        whole_array = len(current) == rank
        if whole_array and alias:
            return name
        prefix_vol = 'volatile ' * (inner_vol + (whole_array and outer_vol))
        prefix_const = 'const ' * (inner_const + (whole_array and outer_const))
        label = prefix_vol + prefix_const + label
    return label + ''.join(f'[{count}]' for count, _ in current)

def sdk_record_name(type_, record):
    name = str(type_)
    keywords = ('union ',) if record.code == gdb.TYPE_CODE_UNION else ('struct ', 'class ')
    for keyword in keywords:
        if name.startswith((keyword, 'const ' + keyword, 'volatile ' + keyword,
                            'const volatile ' + keyword, 'volatile const ' + keyword)):
            name = name.replace(keyword, '', 1)
            break
    return sdk_anonymous_record_name(type_, name)

def saved_record_pointee(value, target, address):
    size = target.sizeof
    limit = saved_memory_limit(address) if address else None
    if size is None or size <= 0 or limit is None or address + size > limit:
        return None
    try:
        return value.dereference()
    except gdb.MemoryError:
        return None

def sdk_addressless_record_type(type_, depth=0):
    record = type_.strip_typedefs()
    if (sdk_integral_type(record) or sdk_float_width(record) is not None
            or sdk_boolean_type(record) or sdk_named_enum_type(record)
            or sdk_nullptr_type(record)):
        return True
    if record.unqualified().name in CHARACTER_TYPES:
        return True
    ptr_code = getattr(gdb, 'TYPE_CODE_PTR', None)
    arr_code = getattr(gdb, 'TYPE_CODE_ARRAY', None)
    func_code = getattr(gdb, 'TYPE_CODE_FUNC', None)
    struct_union = (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION)
    if record.code in (ptr_code, arr_code):
        target = record.target()
        element = target.strip_typedefs().unqualified()
        if record.code == ptr_code:
            if (element.code == getattr(gdb, 'TYPE_CODE_VOID', None)
                    or (func_code is not None and element.code == func_code)
                    or sdk_wchar_type(target)
                    or sdk_float_width(element) is not None
                    or sdk_boolean_type(element)
                    or sdk_named_enum_type(element)):
                return True
            if element.code in struct_union:
                return depth < 2 and sdk_addressless_record_type(target, depth + 1)
            if element.code == ptr_code and getattr(element, 'sizeof', None) == 4:
                return depth < 2 and sdk_addressless_record_type(target, depth + 1)
        elif sdk_wchar_type(target):
            return True
        leaf = sdk_array_leaf(target) if record.code == arr_code else target
        leaf_type = leaf.strip_typedefs()
        if record.code == arr_code:
            if (sdk_float_width(leaf_type) is not None or sdk_boolean_type(leaf_type)
                    or sdk_named_enum_type(leaf_type) or leaf_type.code == ptr_code
                    or leaf_type.unqualified().name in CHARACTER_TYPES or sdk_wchar_type(leaf)):
                return True
            if leaf_type.code in struct_union:
                return depth < 2 and sdk_addressless_record_type(leaf, depth + 1)
        return (element.name in CHARACTER_TYPES or
                (sdk_integral_type(leaf_type) and not sdk_wchar_type(leaf)))
    if depth > 2 or record.code not in struct_union:
        return False
    fields = sdk_instance_fields(record)
    return all(sdk_addressless_record_type(field.type, depth + 1) for field in fields)

def sdk_record_pointer_presentation(value, target, radix, *, depth=0, include_address=True, int_format=None,
                                    capacity=None):
    address = int(value)
    pointee = saved_record_pointee(value, target, address)
    inner_cap = (capacity - 11) if (capacity is not None and include_address) else capacity
    fmt_kw = {'int_format': int_format} if int_format is not None else {}
    cap_kw = {'capacity': inner_cap} if inner_cap is not None else {}
    preview = sdk_record_presentation(pointee, radix, depth, missing_type=target, include_address=include_address,
                                      **cap_kw, **fmt_kw)
    name = sdk_record_name(value.type, target.strip_typedefs()).replace(' *', '*')
    if not include_address:
        return name, preview[1] if preview is not None else None
    text = f'0x{address:08x}'
    if preview is not None:
        text += ' ' + preview[1]
    return name, text

def sdk_record_presentation(value, radix, depth, *, missing_type=None, include_address=True, capacity=None,
                            int_format=None):
    type_ = value.type if value is not None else missing_type
    record = type_.strip_typedefs()
    is_union = record.code == gdb.TYPE_CODE_UNION
    if record.code != gdb.TYPE_CODE_STRUCT and not is_union:
        return None
    fields = sdk_instance_fields(record)
    type_name = sdk_record_name(type_, record)
    if not fields:
        return type_name, '{...}'
    if not include_address and value is not None:
        address = value.address
        limit = saved_memory_limit(int(address)) if address is not None else None
        size = record.sizeof
        if size is None or size <= 0 or limit is None or int(address) + size > limit:
            value = None
    if is_union and value is not None and not sdk_union_members_fit(value, record, fields):
        return None
    if depth > 2 or (capacity is not None and capacity < 7):
        return type_name, '{...}'
    parts = []
    # Stock reserves three bytes for the wrapper and emits two braces.
    budget = 149 if capacity is None else min(149, capacity - 1)
    used = 4  # Opening and closing braces, each with its space.
    fmt_kw = {'int_format': int_format} if int_format is not None else {}
    try:
        for field in fields:
            fname = field.name or ''
            name_size = len(fname.encode('utf-8'))
            if used + name_size + 1 > budget:
                break
            if field.bitsize:
                element = field.type.strip_typedefs()
                bitpos = getattr(field, 'bitpos', None)
                allowed = (element.code in (gdb.TYPE_CODE_INT, getattr(gdb, 'TYPE_CODE_CHAR', None),
                                            getattr(gdb, 'TYPE_CODE_BOOL', None),
                                            getattr(gdb, 'TYPE_CODE_ENUM', None))
                           and element.sizeof in (1, 2, 4, 8))
                if (not allowed or bitpos is None or bitpos < 0
                        or bitpos + field.bitsize > record.sizeof * 8):
                    return None
            if value is None:
                presentation = sdk_record_presentation(None, radix, depth + 1, missing_type=field.type,
                                                       include_address=include_address, **fmt_kw)
                presentation = presentation or (None, '???')
            else:
                member = value[field]
                if capacity is not None and field.type.strip_typedefs().code in (gdb.TYPE_CODE_STRUCT,
                                                                                gdb.TYPE_CODE_UNION):
                    remaining = budget - used - name_size - 1 - bool(parts)
                    presentation = sdk_record_presentation(member, radix, depth + 1,
                                                           include_address=include_address, capacity=remaining,
                                                           **fmt_kw)
                else:
                    presentation = sdk_value_presentation(member, radix, depth + 1, include_address=include_address,
                                                          record_member=True, **fmt_kw)
            if presentation is None:
                return None
            text = presentation[1]
            if not include_address:
                if text is None:
                    text = '???'
                elif text == '':
                    member_type = field.type.strip_typedefs()
                    ptr_code = getattr(gdb, 'TYPE_CODE_PTR', None)
                    is_void_or_func_ptr = (
                        ptr_code is not None and member_type.code == ptr_code
                        and member_type.target().strip_typedefs().code in (
                            getattr(gdb, 'TYPE_CODE_VOID', None), getattr(gdb, 'TYPE_CODE_FUNC', None)))
                    if not is_void_or_func_ptr and not sdk_named_enum_type(member_type):
                        text = '<Bad Ptr>'
            part = f'{fname}={text}'
            size = len(part.encode('utf-8')) + bool(parts)
            if used + size > budget:
                break
            parts.append(part)
            used += size
        else:
            return type_name, '{ ' + ' '.join(parts) + ' }'
    except gdb.MemoryError:
        return None
    while parts and used + 4 > budget:
        used -= len(parts.pop().encode('utf-8')) + bool(parts)
    parts.append('...')
    return type_name, '{ ' + ' '.join(parts) + ' }'

def sdk_type_spacing(name):
    return name.replace(' *', '*').replace(' &', '&').replace(' [', '[').replace(' (*)', '(*)')

def sdk_watch_type_name(type_, *, strip_record_tag=False):
    name = sdk_anonymous_record_name(type_, sdk_wchar_spelling(str(type_)))
    if name == 'signed char':
        return 'char'
    sdk_active = request.get('sdk_text') or strip_record_tag
    if sdk_active:
        character_type = sdk_character_type_name(type_)
        if character_type is not None:
            return character_type
    ptr_code = getattr(gdb, 'TYPE_CODE_PTR', None)
    arr_code = getattr(gdb, 'TYPE_CODE_ARRAY', None)
    ref_code = getattr(gdb, 'TYPE_CODE_REF', None)
    rref_code = getattr(gdb, 'TYPE_CODE_RVALUE_REF', None)
    func_code = getattr(gdb, 'TYPE_CODE_FUNC', None)
    typedef_code = getattr(gdb, 'TYPE_CODE_TYPEDEF', None)
    compound = tuple(c for c in (ptr_code, arr_code, ref_code, rref_code) if c is not None)
    leaf = type_.strip_typedefs()
    if func_code is not None and leaf.code == func_code:
        return sdk_function_declaration(name, leaf, pointer=False)[0]
    wrapped = leaf.code in compound
    if wrapped:
        is_typedef = typedef_code is not None and type_.code == typedef_code
        layers = []
        cursor = leaf
        while cursor.code in compound:
            layers.append(cursor)
            cursor = cursor.target().strip_typedefs()
        leaf = cursor
        if func_code is not None and leaf.code == func_code and not is_typedef and '(' in name:
            if len(layers) == 1 and layers[0].code == ptr_code:
                return sdk_function_declaration(name, leaf, pointer=True)[0]
            # Build multi-level declarator: e.g. void (**)(int), void (*[2])(int)
            decl = ''
            for layer in layers:
                if layer.code == ptr_code:
                    decl = '*' + decl
                elif layer.code == ref_code:
                    decl = '&' + decl
                elif layer.code == rref_code:
                    decl = '&&' + decl
                elif layer.code == arr_code:
                    try:
                        low, high = layer.range()
                        extent = str(high - low + 1) if high >= low else ''
                    except (AttributeError, gdb.error):
                        extent = ''
                    decl = f'{decl}[{extent}]'
            if decl:
                return sdk_function_declaration(name, leaf, pointer=False, declarator=decl)[0]
    if ((strip_record_tag or (request.get('sdk_text') and request.get('mode') == 'type'))
            and getattr(leaf, 'tag', None)
            and leaf.code in (getattr(gdb, 'TYPE_CODE_STRUCT', None), getattr(gdb, 'TYPE_CODE_UNION', None))):
        name = sdk_record_name(type_, leaf)
    if sdk_active and name.startswith('const volatile '):
        name = 'volatile const ' + name[len('const volatile '):]
    return sdk_type_spacing(name) if wrapped and leaf.code != func_code else name

def sdk_unexpanded_address(value):
    type_ = value.type.strip_typedefs()
    if type_.code == gdb.TYPE_CODE_PTR:
        element = type_.target().strip_typedefs().unqualified()
        if element.code == gdb.TYPE_CODE_FUNC:
            return None
        target = sdk_record_target(value)
        if target is not None:
            name = sdk_record_name(value.type, target.strip_typedefs())
        else:
            pointer = sdk_indirect_target(value)
            leaf = pointer.target().strip_typedefs() if pointer is not None else None
            if leaf is not None and leaf.code in (getattr(gdb, 'TYPE_CODE_STRUCT', None),
                                                  getattr(gdb, 'TYPE_CODE_UNION', None)):
                name = sdk_record_name(value.type, leaf)
            else:
                name = sdk_character_type_name(value.type) or str(value.type)
        address = int(value)
    elif type_.code == gdb.TYPE_CODE_ARRAY and value.address is not None:
        element = type_.target().strip_typedefs().unqualified()
        name, address = str(value.type), int(value.address)
    else:
        return None
    name = sdk_type_spacing(sdk_wchar_spelling(name))
    if element.name == 'signed char':
        name = name.replace('signed char', 'char', 1)
    return name, f'0x{address:08x}'

def sdk_string_literal(value):
    type_ = value.type.strip_typedefs()
    if type_.code != gdb.TYPE_CODE_ARRAY or not type_.sizeof:
        return None
    element = type_.target().strip_typedefs().unqualified()
    try:
        if element.name == 'char' and element.sizeof == 1:
            text = value.string(encoding='utf-8', errors='replace', length=type_.sizeof)
            return 'char *', '"' + text.partition(chr(0))[0] + '"'
        if element.name != 'wchar_t' or element.sizeof not in (2, 4):
            return None
        # GDB can evaluate L literals with a 32-bit C++ wchar_t. Values
        # that already fit a Vita UTF-16 unit retain their literal bits.
        first, last = type_.range()
        units = bytearray()
        mask = (1 << (element.sizeof * 8)) - 1
        for index in range(first, last + 1):
            unit = int(value[index]) & mask
            if not unit:
                break
            if unit > 0x10ffff:
                return None
            if unit > 0xffff:
                cp = unit - 0x10000
                units.extend((0xd800 | (cp >> 10)).to_bytes(2, 'little'))
                units.extend((0xdc00 | (cp & 0x3ff)).to_bytes(2, 'little'))
            else:
                units.extend(unit.to_bytes(2, 'little'))
        return 'wchar *', '"' + units.decode('utf-16-le', errors='replace') + '"'
    except gdb.error:
        return None

def sdk_synthetic_bigint_format(info, radix, *, include_address=True, int_format=None):
    type_name, byte_size, signed, is_ptr, payload = info
    bits = byte_size * 8
    mask = (1 << bits) - 1

    def fmt_val(raw_int):
        u = raw_int & mask
        s = u - (1 << bits) if signed and u >= (1 << (bits - 1)) else u
        if int_format is not None:
            if int_format in SDK_INT_FORMATS:
                return sdk_watch_integer(s, byte_size, int_format)
            if int_format in SDK_FLOAT_FORMATS:
                return sdk_format_bits_as_float(u, 8, int_format)
            if int_format == 'c':
                return watch_character(u, signed, radix)
            if int_format == 'hr':
                return sdk_format_hr_code(u, 4)
        if radix == 16:
            return f'0x{u:0{byte_size * 2}x}'
        return str(s)

    if not is_ptr:
        return type_name, fmt_val(payload)
    addr = payload & 0xffffffff
    prefix = f'0x{addr:08x}' if include_address else ''
    sep = ' ' if prefix else ''
    if addr == 0:
        return type_name + '*', prefix + sep + '<Bad Ptr>'
    limit = saved_memory_limit(addr)
    if limit is None or addr + byte_size > limit:
        return type_name + '*', prefix + sep + '<Bad Ptr>'
    try:
        raw = bytes(gdb.selected_inferior().read_memory(addr, byte_size))
    except gdb.MemoryError:
        return type_name + '*', prefix + sep + '<Bad Ptr>'
    val = int.from_bytes(raw, 'little', signed=signed)
    return type_name + '*', prefix + sep + '{' + fmt_val(val) + '}'

def value_details(name, value, depth, *, render=True, no_auto_expand=False, include_address=True, nested=False,
                  static_path=None):
    if not nested and request.get('sdk_synthetic_bool') is not None:
        flag = bool(request['sdk_synthetic_bool'])
        ef = request.get('enum_format')
        radix = request.get('radix', 10)
        if ef in SDK_INT_FORMATS:
            val_text = sdk_watch_integer(1 if flag else 0, 1, ef)
        elif ef in SDK_FLOAT_FORMATS:
            val_text = sdk_format_bits_as_float(1 if flag else 0, 1, ef)
        elif ef == 'c':
            val_text = watch_character(1 if flag else 0, False, radix)
        elif ef == 'hr':
            val_text = sdk_format_hr_code(1 if flag else 0, 1)
        else:
            val_text = 'true' if flag else 'false'
        return dict(name=name, type='bool', address=None, value=val_text, available=True, children=[], child_count=0)
    if not nested and request.get('sdk_synthetic_nullptr') is not None:
        tname, val_text = request['sdk_synthetic_nullptr']
        ef = request.get('enum_format')
        if ef in SDK_INT_FORMATS:
            val_text = sdk_watch_integer(-1 if '::*' in tname and '(' not in tname else 0, 4, ef)
        return dict(name=name, type=tname, address=None, value=val_text, available=True, children=[], child_count=0)
    if not nested and request.get('sdk_synthetic_bigint') is not None:
        info = request['sdk_synthetic_bigint']
        radix = request.get('radix', 10)
        ef = request.get('enum_format')
        elem_fmt = ef if ef in SDK_ELEM_FORMATS else None
        tname, val_text = sdk_synthetic_bigint_format(info, radix, include_address=include_address, int_format=elem_fmt)
        addr = info[4] & 0xffffffff if info[3] else None
        return dict(name=name, type=tname, address=addr, value=val_text, available=True, children=[], child_count=0)
    keys = property_keys(value, nested=nested)
    name_type = sdk_wchar_spelling(str(value.type))
    prototype = value.type.strip_typedefs()
    if request.get('sdk_text') or request.get('sdk_context') or request.get('enum_format'):
        name_type = sdk_watch_type_name(value.type, strip_record_tag=True)
    result = dict(name=name, type=name_type, address=None, children=[], child_count=len(keys))
    direct_function = (render and include_address and request.get('sdk_text') and not request.get('scalar')
                       and prototype.code == getattr(gdb, 'TYPE_CODE_FUNC', None))
    reference = sdk_unwrap_reference(value) if (request.get('sdk_text') or request.get('enum_format')) else None
    if reference is not None:
        value = reference
        prototype = value.type.strip_typedefs()
    if not direct_function and (value.is_optimized_out or getattr(value, 'is_unavailable', False)):
        result.update(value=None, available=False)
        return result
    try:
        address = value.address
    except gdb.error:
        address = None
    if address is not None:
        result['address'] = int(address)
        if direct_function:
            # GDB's generic formatter reads the lazy function value from code
            # memory. A direct function reference only needs its address and type.
            sdk_function_reference(value, prototype, result)
            result['available'] = True
            return result
    elif direct_function and (value.is_optimized_out or getattr(value, 'is_unavailable', False)):
        result.update(value=None, available=False)
        return result
    if not render:
        result.update(value=None, available=True)
        return result
    if address is None and include_address and request.get('sdk_text') and not no_auto_expand:
        literal = sdk_string_literal(value)
        if literal is not None:
            result.update(type=literal[0], value=literal[1], available=True, child_count=0)
            return result
    radix = request.get('radix', 10)
    enum_format = request.get('enum_format')
    int_format = enum_format if enum_format in SDK_ELEM_FORMATS else (
        'x' if request.get('indirect_hex') and nested else None)
    fmt_kw = {'int_format': int_format} if int_format is not None else {}
    sdk = None
    if not include_address:
        if no_auto_expand:
            sdk = sdk_unexpanded_address(value)
            if sdk is not None:
                sdk = sdk[0], ''
            elif prototype.code == getattr(gdb, 'TYPE_CODE_PTR', None) and prototype.target().strip_typedefs().code == getattr(gdb, 'TYPE_CODE_FUNC', None):
                sdk = sdk_watch_type_name(value.type, strip_record_tag=True), ''
            elif prototype.code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
                sdk = sdk_record_presentation(value, radix, 0, include_address=False, **fmt_kw)
            else:
                sdk = sdk_enum_presentation(value, radix, enum_format or int_format,
                                            include_number=not request.get('enum_names_only'), number_only=True)
                if sdk is not None and enum_format:
                    result['enum_formatted'] = True
                if sdk is None:
                    sdk = sdk_boolean_presentation(value, True)
                if sdk is None:
                    width = sdk_float_width(prototype)
                    if width is not None:
                        sdk = str(value.type), (
                            sdk_format_element(value, radix, int_format, is_float=True)
                            if int_format is not None
                            else sdk_float_value_text(value, width, expression=name))
                    else:
                        sdk = sdk_value_presentation(value, radix, number_only=True, include_address=False, **fmt_kw)
        else:
            sdk = sdk_enum_presentation(value, radix, enum_format or int_format,
                                        include_number=not request.get('enum_names_only'))
            if sdk is not None and enum_format:
                result['enum_formatted'] = True
            if sdk is None:
                sdk = (sdk_nullptr_presentation(value, **fmt_kw)
                       or sdk_member_pointer_presentation(value, include_address=False, **fmt_kw)
                       or sdk_boolean_presentation(value, False)
                       or sdk_function_pointer_presentation(value, include_address=False)
                       or sdk_wchar_presentation(value, radix, include_address=False, **fmt_kw)
                       or sdk_character_presentation(value, radix, include_address=False, **fmt_kw)
                       or sdk_integral_presentation(value, radix, include_address=False, **fmt_kw)
                       or sdk_scalar_pointer_presentation(value, radix, include_address=False, **fmt_kw)
                       or sdk_typed_array_presentation(value, radix, include_address=False, **fmt_kw)
                       or sdk_indirect_pointer_presentation(value, sdk_indirect_target(value), radix,
                                                            include_address=False, **fmt_kw))
            if sdk is None:
                width = sdk_float_width(prototype)
                if width is not None:
                    sdk = str(value.type), (
                        sdk_format_element(value, radix, int_format, is_float=True)
                        if int_format is not None
                        else sdk_float_value_text(value, width, expression=name))
            if sdk is None:
                target = sdk_record_target(value)
                if target is not None:
                    sdk = sdk_record_pointer_presentation(value, target, radix, include_address=False, **fmt_kw)
                else:
                    sdk = sdk_record_presentation(value, radix, 0, include_address=False, **fmt_kw)
            if sdk is None and int_format is not None:
                sdk = sdk_value_presentation(value, radix, include_address=False, int_format=int_format)
            if sdk is not None and sdk[1] == '':
                ptr_code = getattr(gdb, 'TYPE_CODE_PTR', None)
                is_empty_ok = (
                    (ptr_code is not None and prototype.code == ptr_code
                     and prototype.target().strip_typedefs().code in (
                         getattr(gdb, 'TYPE_CODE_VOID', None), getattr(gdb, 'TYPE_CODE_FUNC', None)))
                    or sdk_named_enum_type(prototype))
                if not is_empty_ok:
                    sdk = sdk[0], '<Bad Ptr>'
    elif request.get('sdk_text') or enum_format:
        sdk = sdk_unexpanded_address(value) if no_auto_expand else None
        if sdk is None and no_auto_expand and prototype.code == getattr(gdb, 'TYPE_CODE_PTR', None) and prototype.target().strip_typedefs().code == getattr(gdb, 'TYPE_CODE_FUNC', None):
            sdk = sdk_watch_type_name(value.type, strip_record_tag=True), f'0x{int(value):08x}'
        sdk = sdk or sdk_enum_presentation(value, radix, enum_format or int_format,
                                           include_number=not request.get('enum_names_only'),
                                           number_only=no_auto_expand)
        if sdk is not None and enum_format:
            result['enum_formatted'] = True
        elif sdk is None and request.get('sdk_text'):
            sdk = sdk_value_presentation(value, radix, number_only=no_auto_expand, **fmt_kw)
            sdk = (sdk or sdk_scalar_pointer_presentation(value, radix, **fmt_kw)
                   or sdk_typed_array_presentation(value, radix, **fmt_kw))
            if sdk is None:
                target = sdk_record_target(value)
                if target is not None:
                    sdk = sdk_record_pointer_presentation(value, target, radix, **fmt_kw)
                else:
                    pointer = sdk_indirect_target(value)
                    if pointer is not None:
                        sdk = sdk_indirect_pointer_presentation(value, pointer, radix, **fmt_kw)
        if (nested and request.get('sdk_text') and not no_auto_expand and sdk is not None
                and prototype.code == gdb.TYPE_CODE_PTR and re.fullmatch(r'0x[0-9a-f]{8}', sdk[1] or '')):
            target_type = prototype.target().strip_typedefs()
            if target_type.unqualified().name in CHARACTER_TYPES or sdk_integral_type(target_type):
                sdk = sdk[0], sdk[1] + ' <Bad Ptr>'
    if sdk is not None:
        result.update(type=name_type if reference is not None else sdk[0], value=sdk[1], available=sdk[1] is not None)
    else:
        try:
            options = {'format': 'x'} if radix == 16 else {}
            result.update(value=value.format_string(raw=True, max_elements=16, **options), available=True)
        except AttributeError:
            if radix == 16:
                raise gdb.GdbError('This GDB does not support hexadecimal value formatting')
            result.update(value=str(value), available=True)
        if request.get('sdk_text') and not request.get('scalar'):
            width = sdk_float_width(value.type.strip_typedefs())
            if width is not None:
                # Check the saved encoding before converting to a Python
                # float, where a signaling NaN can be quieted.
                special = sdk_saved_float_special(result['address'], width)
                if special is not None:
                    result['value'] = special
                else:
                    number = sdk_default_float_number(value, name)
                    if -float('inf') < number < float('inf'):
                        result['sdk_float'] = (number, width)
    if static_path is not None:
        result['type'] = sdk_anonymous_record_name(value.type, result['type'], static_path, result['address'])
    if depth:
        result['children'] = [child_value(value, keys, index, depth - 1, static_path)
                              for index in range(min(len(keys), max_property_children))]
    return result

def character_signed(type_):
    type_ = type_.strip_typedefs().unqualified()
    signed = getattr(type_, 'is_signed', None)
    if signed is None:
        signed = int(gdb.Value(-1).cast(type_)) < 0
    # Watch displays plain char as signed even when the active target ABI
    # treats plain char as unsigned.
    return type_.name == 'char' or signed

def watch_string_value(name, value, wide=False, count=None):
    result = value_details(name, value, 0, render=False)
    if not result['available']:
        return result
    type_ = value.type.strip_typedefs()
    if type_.code not in (gdb.TYPE_CODE_ARRAY, gdb.TYPE_CODE_PTR):
        if wide and (type_.code != gdb.TYPE_CODE_INT or type_.sizeof != 2):
            raise gdb.GdbError('The wide Watch format requires a 16-bit integer, pointer, or array')
        number = int(value)
        result.update(scalar=number & 0xffff if wide else number, character_signed=character_signed(type_))
        return result
    target = type_.target()
    element = target.strip_typedefs().unqualified()
    if wide:
        if element.code != gdb.TYPE_CODE_INT or element.sizeof != 2:
            raise gdb.GdbError('The wide Watch format requires a saved 16-bit integer pointer or array')
    elif element.sizeof != 1 or element.name not in CHARACTER_TYPES:
        raise gdb.GdbError('The UTF-8 Watch format requires a character pointer or array')
    sdk_narrow = not wide and request.get('sdk_text')
    preview = request.get('preview', True)
    if type_.code == gdb.TYPE_CODE_ARRAY:
        extent = int(type_.sizeof)
        address = result['address']
        if address is None:
            if wide:
                raise gdb.GdbError('The wide Watch array requires a saved address')
            result['child_count'] = 0
            if not preview:
                return result
            # GDB can supply a debugger-owned literal without a saved address.
            encoding = request.get('string_encoding', 'utf-8')
            text = value.string(encoding=encoding, errors='replace', length=extent)
            text = text.partition(chr(0))[0]
            if sdk_narrow:
                text = '"' + text + '"'
                if element.name == 'char':
                    result['type'] = 'char *'
            result['value'] = text
            return result
        first_index = type_.range()[0]
    else:
        address, extent, first_index = int(value), None, None
    if sdk_narrow and not address and count is None:
        result['child_count'] = 0
    if sdk_narrow and preview:
        # The SDK's explicit count controls the preview independently of the
        # original declaration, and the child metadata retains the typed range.
        encoding = request.get('string_encoding', 'utf-8')
        result['type'], text = sdk_character_presentation(
            value, 10, include_address=False, respect_array_extent=False, count=count, encoding=encoding)
        result['value'] = text or '<Bad Ptr>'
    if wide and count is not None:
        result['string_units'] = count
        if count == 0:
            result['value'] = '<Bad Ptr>'
    result.update(string_address=address, string_extent=extent, first_index=first_index,
                  character_signed=character_signed(target), character_type=sdk_wchar_spelling(str(target)))
    return result

def local_symbols(frame):
    seen = set()
    block = frame.block()
    while block is not None and not block.is_global and not block.is_static:
        for symbol in block:
            if (symbol.is_argument or symbol.is_variable) and symbol.name not in seen:
                seen.add(symbol.name)
                yield symbol
        block = block.superblock

def local_value(frame, symbol, index, depth):
    try:
        info = value_details(symbol.name, frame.read_var(symbol), depth)
    except gdb.error as error:
        info = dict(name=symbol.name, type=str(symbol.type), value=None, available=False, error=str(error))
    return dict(info, index=index, argument=symbol.is_argument)

def select_item(items, index, label):
    if not 0 <= index < len(items):
        raise gdb.GdbError('Unavailable ' + label + ' index ' + str(index))
    return items[index]

def query_property_keys(value, *, nested=False):
    if (request.get('sdk_text') and value.type.strip_typedefs().code == gdb.TYPE_CODE_ARRAY
            and not value.is_optimized_out and not getattr(value, 'is_unavailable', False)
            and value.address is None and sdk_string_literal(value) is not None):
        # Stock Watch exposes debugger-owned literals as strings with no children.
        return ()
    return property_keys(value, nested=nested)

def counted_array(value, count, *, require_complete=True):
    container = value.type.strip_typedefs()
    pointer = container.code == gdb.TYPE_CODE_PTR
    if not pointer and container.code != getattr(gdb, 'TYPE_CODE_ARRAY', None):
        raise gdb.GdbError('A counted Watch array requires a saved pointer or array')
    element = container.target()
    type_ = element.strip_typedefs()
    if type_.code in (getattr(gdb, 'TYPE_CODE_VOID', None), getattr(gdb, 'TYPE_CODE_FUNC', None)):
        raise gdb.GdbError('A counted Watch array requires a complete saved element type')
    width = element.sizeof
    if width is None or width <= 0:
        raise gdb.GdbError('A counted Watch array requires a complete saved element type')
    base = value if pointer else value.address
    if base is None:
        raise gdb.GdbError('A counted Watch array requires saved storage')
    address = int(base)
    if count:
        end = address + count * width
        limit = saved_memory_limit(address) if require_complete else 1 << 32
        if limit is None or end > min(limit, 1 << 32):
            raise gdb.GdbError('The counted Watch array extends beyond the saved memory range')
    return base.cast(element.array(0, count - 1).pointer()).dereference()

def counted_details(expression, source, array, count, *, include_address):
    row = value_details(expression, array, 0, render=False)
    address = source.address
    row.update(type=sdk_watch_type_name(source.type, strip_record_tag=True),
               address=int(address) if address is not None else None)
    if not row['available']:
        return row
    base = array.address
    int_format = request.get('enum_format') if request.get('enum_format') in SDK_ELEM_FORMATS else None
    fmt_kw = {'int_format': int_format} if int_format is not None else {}
    if request.get('no_auto_expand'):
        row['value'] = f'0x{int(base):08x}' if include_address else ''
    elif not count:
        row['value'] = (f'0x{int(base):08x} ' if include_address else '') + '{...}'
    else:
        source_type = source.type.strip_typedefs()
        target = source_type.target() if source_type.code in (gdb.TYPE_CODE_PTR, gdb.TYPE_CODE_ARRAY) else None
        element = target.strip_typedefs().unqualified() if target is not None else None
        if int_format in SDK_INT_FORMATS and element is not None and element.name in CHARACTER_TYPES:
            rendered = sdk_character_presentation(source, request.get('radix', 10), include_address=include_address,
                                                  respect_array_extent=False, count=count)
            row['value'] = rendered[1] if rendered is not None else None
        elif int_format in SDK_INT_FORMATS and target is not None and sdk_wchar_type(target):
            rendered = sdk_wchar_presentation(array, request.get('radix', 10), include_address=include_address,
                                              counted=True)
            row['value'] = rendered[1] if rendered is not None else None
        else:
            row['value'] = sdk_array_preview(array, request.get('radix', 10), include_address=include_address,
                                             typed=True, **fmt_kw)
        row['available'] = row['value'] is not None
    keys = query_property_keys(array)
    if request['depth']:
        row['children'] = [child_value(array, keys, index, 0)
                           for index in range(min(len(keys), max_property_children))]
    return row

def sdk_sizeof_result(expression, value):
    opening = re.match(r'\s*sizeof\b\s*', expression)
    if opening is None or 'R"' in expression:
        return value
    type_ = value.type.strip_typedefs()
    if type_.code != gdb.TYPE_CODE_INT or type_.sizeof != 4:
        return value
    # Project only a complete sizeof operand. Leave a surrounding C
    # expression's result type and all operand evaluation to GDB.
    text = expression[opening.end():].strip()
    if not text:
        return value

    def scan_balanced(source, start, open_char, close_char):
        depth = 0
        tokens = r""""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|/\*[\s\S]*?\*/|//[^\n]*|[()\[\]]"""
        for token in re.finditer(tokens, source[start:]):
            ch = token[0]
            if ch == open_char:
                depth += 1
            elif ch == close_char:
                depth -= 1
                if depth == 0:
                    return start + token.end()
        return None

    def consume_postfix(source, pos):
        n = len(source)
        while pos < n:
            pos += re.match(r'\s*', source[pos:]).end()
            if pos >= n:
                break
            member = re.match(r'(?:\.|->)\s*[A-Za-z_]\w*', source[pos:])
            if member is not None:
                pos += member.end()
                continue
            if source[pos] == '[':
                end = scan_balanced(source, pos, '[', ']')
                if end is None or not source[pos + 1:end - 1].strip():
                    return None
                pos = end
                continue
            break
        return pos

    cast_body = re.compile(
        r'\s*(?:(?:const|volatile|struct|union|enum|signed|unsigned|short|long)\s+)*'
        r'(?:(?:::)?[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)'
        r'(?:\s+(?:const|volatile|int|long|short|char|double))*'
        r'(?:\s*\*+(?:\s*(?:const|volatile))?|\s*\(\s*\*+\s*\)(?:\s*\[\s*\d*\s*\])+)+\s*'
    )
    pos = 0
    saw_unary = False
    while pos < len(text):
        pos += re.match(r'\s*', text[pos:]).end()
        if pos < len(text) and text[pos] in '*&+-~!':
            if text[pos:pos + 2] in ('++', '--', '->'):
                return value
            if text[pos] == '!' and int(value) != 1:
                return value
            saw_unary = True
            pos += 1
            continue
        if saw_unary and pos < len(text) and text[pos] == '(':
            end = scan_balanced(text, pos, '(', ')')
            if end is None:
                return value
            rest = text[end:].lstrip()
            if rest and not rest.startswith(('.', '->', '[')) and cast_body.fullmatch(text[pos + 1:end - 1]):
                pos = end
                continue
        break

    pos += re.match(r'\s*', text[pos:]).end()
    if pos >= len(text):
        return value
    if text[pos] == '(':
        end = scan_balanced(text, pos, '(', ')')
        if end is None:
            return value
        pos = end
    else:
        primary = re.match(
            r"(?:(?:::)?[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*"
            r"|(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?[fFlL]?"
            r"|[0-9]+[eE][+-]?[0-9]+[fFlL]?"
            r"|0[xX][0-9a-fA-F]+(?:[uU](?:ll|LL|[lL])?|(?:ll|LL|[lL])[uU]?)?"
            r"|[0-9]+(?:[uU](?:ll|LL|[lL])?|(?:ll|LL|[lL])[uU]?)?"
            r"|'(?:[^'\\]|\\(?:['\"?\\abfnrtv]|[0-7]{1,3}|x[0-9a-fA-F]+))')",
            text[pos:])
        if primary is None:
            return value
        pos += primary.end()
    pos = consume_postfix(text, pos)
    if pos is not None and pos == len(text):
        return value.cast(gdb.lookup_type('unsigned int'))
    return value

SDK_SCAN_TOKEN_RE = re.compile(
    r""""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|/\*[\s\S]*?\*/|//[^\n]*""")

def sdk_decode_c_escapes(text, *, wide=False):
    out = []
    i = 0
    n = len(text)
    simple = {'a': 7, 'b': 8, 'f': 12, 'n': 10, 'r': 13, 't': 9, 'v': 11,
              '\\': 92, "'": 39, '"': 34, '?': 63}
    while i < n:
        ch = text[i]
        if ch != '\\' or i + 1 >= n:
            cp = ord(ch)
            if wide:
                if cp > 0xffff:
                    adj = cp - 0x10000
                    out.append(0xd800 | (adj >> 10))
                    out.append(0xdc00 | (adj & 0x3ff))
                else:
                    out.append(cp)
            else:
                out.extend(ch.encode('utf-8'))
            i += 1
            continue
        nxt = text[i + 1]
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
        elif nxt == 'x':
            m = re.match(r'[0-9a-fA-F]+', text[i + 2:])
            if m is None:
                out.append(ord('x'))
                i += 2
            else:
                val = int(m[0], 16)
                out.append((val & 0xffff) if wide else (val & 0xff))
                i += 2 + len(m[0])
        elif nxt in ('u', 'U'):
            digits = 4 if nxt == 'u' else 8
            hexpart = text[i + 2:i + 2 + digits]
            if len(hexpart) == digits and re.fullmatch(r'[0-9a-fA-F]+', hexpart):
                cp = int(hexpart, 16)
                if wide:
                    if cp > 0xffff:
                        adj = cp - 0x10000
                        out.append(0xd800 | (adj >> 10))
                        out.append(0xdc00 | (adj & 0x3ff))
                    else:
                        out.append(cp)
                else:
                    out.extend(chr(cp).encode('utf-8', errors='replace'))
                i += 2 + digits
            else:
                out.append(ord(nxt))
                i += 2
        elif '0' <= nxt <= '7':
            m = re.match(r'[0-7]{1,3}', text[i + 1:])
            val = int(m[0], 8)
            out.append((val & 0xffff) if wide else (val & 0xff))
            i += 1 + len(m[0])
        else:
            out.append(ord(nxt))
            i += 2
    return out if wide else bytes(out)

def sdk_rewrite_outside_literals(expression, transform):
    out = []
    pos = 0
    for m in SDK_SCAN_TOKEN_RE.finditer(expression):
        out.append(transform(expression[pos:m.start()]))
        out.append(m[0])
        pos = m.end()
    out.append(transform(expression[pos:]))
    return ''.join(out)

def sdk_missing_wchar_cast(expression):
    lookup = getattr(gdb, 'lookup_type', None)
    if lookup is None or 'wchar_t' not in expression:
        return None
    try:
        short = lookup('short').strip_typedefs().unqualified()
        if short.code != gdb.TYPE_CODE_INT or short.sizeof != 2 or not short.name:
            return None
    except gdb.error:
        return None
    rewritten = sdk_rewrite_outside_literals(
        expression, lambda chunk: re.sub(r'(?<![.\w$:])(?<!->)\bwchar_t\b', 'short', chunk))
    if rewritten == expression:
        return None
    try:
        value = sdk_sizeof_result(expression, gdb.parse_and_eval(rewritten))
    except gdb.error:
        return None
    # Verify shape when expression is a single leading cast to wchar_t / wchar_t* / wchar_t** / (*)[N].
    lead = re.fullmatch(
        r'\s*(?P<deref>\*)?\s*\(\s*(?:(?:const|volatile)\s+)*wchar_t\s*'
        r'(?:(?P<pointer>\*{1,2})|(?P<array>\(\s*\*\s*\)\s*\[\s*\d+\s*\]))?\s*\)\s*[^+\-*/%&|^<>?:=,]+\s*',
        expression)
    if lead is not None and bool(lead['deref']) == bool(lead['array']):
        shape = gdb.TYPE_CODE_ARRAY if lead['array'] else gdb.TYPE_CODE_PTR if lead['pointer'] else gdb.TYPE_CODE_INT
        type_ = value.type.strip_typedefs()
        if type_.code != shape:
            return None
        element = type_ if shape == gdb.TYPE_CODE_INT else type_.target().strip_typedefs()
        if lead['pointer'] == '**':
            if element.code != gdb.TYPE_CODE_PTR:
                return None
            element = element.target().strip_typedefs()
        if element.unqualified() != short:
            return None
        request['intrinsic_wchar_alias'] = short.name
        return value
    t = value.type.strip_typedefs()
    while t.code in (gdb.TYPE_CODE_PTR, getattr(gdb, 'TYPE_CODE_ARRAY', None)):
        t = t.target().strip_typedefs()
    if t.unqualified() == short:
        request['intrinsic_wchar_alias'] = short.name
    return value

def sdk_rewrite_wide_char_literals(expression):
    """Replace L'...' character literals with ((short)0xNNNN) on C cores lacking wchar_t."""
    pat = re.compile(
        r""""(?:[^"\\]|\\.)*"|/\*[\s\S]*?\*/|//[^\n]*|L'((?:[^'\\]|\\.)+)'|'(?:[^'\\]|\\.)*'|"""
        r'L"((?:[^"\\]|\\.)*)"')
    changed = False

    def repl(m):
        nonlocal changed
        if m[1] is not None:
            units = sdk_decode_c_escapes(m[1], wide=True)
            if units:
                changed = True
                return f'((short)0x{units[-1]:04x})'
        return m[0]

    rewritten = pat.sub(repl, expression)
    return rewritten if changed else None

def sdk_parse_expression(expression):
    wide_literal = (request.get('mode') in ('value', 'child', 'children') and request.get('sdk_text')
                    and not request.get('no_auto_expand')
                    and re.fullmatch(r'\s*L"(?:[^"\\]|\\.)*"\s*', expression))
    if wide_literal:
        # Stock consumes the entire hex escape and stores one UTF-16 unit.
        # Match other escapes as pairs so an escaped slash never starts one.
        expression = re.sub(r'\\x([0-9a-fA-F]{5,})|\\.',
                            lambda token: r'\x' + token[1][-4:] if token[1] else token[0], expression)
    try:
        return sdk_sizeof_result(expression, gdb.parse_and_eval(expression))
    except gdb.error as original:
        msg = str(original)
        if (request.get('sdk_text') or request.get('sdk_context') or request.get('enum_format')
                or request.get('mode') in ('type', 'watch-utf16')) and msg in (
                'No symbol "wchar_t" in current context.', 'No type named wchar_t.'):
            value = sdk_missing_wchar_cast(expression)
            if value is not None:
                return value
        if msg == 'No type named wchar_t.':
            # Handle standalone L'...' on C cores without wchar_t.
            wchr = re.fullmatch(r"\s*L'((?:[^'\\]|\\.)+)'\s*", expression)
            if wchr is not None and getattr(gdb, 'lookup_type', None) is not None:
                units = sdk_decode_c_escapes(wchr[1], wide=True)
                if units:
                    try:
                        short = gdb.lookup_type('short').strip_typedefs().unqualified()
                        if short.code == gdb.TYPE_CODE_INT and short.sizeof == 2 and short.name:
                            request['intrinsic_wchar_alias'] = short.name
                            val = units[-1]
                            signed = val - 0x10000 if val & 0x8000 else val
                            return gdb.Value(signed).cast(short)
                    except gdb.error:
                        pass
            # Handle sizeof(L"...") on C cores without wchar_t (2-byte UTF-16LE Vita wchar_t).
            sz_wstr = re.fullmatch(r'\s*sizeof\s*\(\s*((?:L"(?:[^"\\]|\\.)*"\s*)+)\)\s*', expression)
            if sz_wstr is not None and getattr(gdb, 'lookup_type', None) is not None:
                total_units = 0
                for part in re.findall(r'L"((?:[^"\\]|\\.)*)"', sz_wstr[1]):
                    total_units += len(sdk_decode_c_escapes(part, wide=True))
                return gdb.Value((total_units + 1) * 2).cast(gdb.lookup_type('unsigned int'))
            # Handle embedded L'...' on C cores without wchar_t.
            rewritten_wc = sdk_rewrite_wide_char_literals(expression)
            if rewritten_wc is not None:
                try:
                    return sdk_sizeof_result(expression, gdb.parse_and_eval(rewritten_wc))
                except gdb.error:
                    pass
            if hasattr(gdb, 'with_parameter') and (wide_literal or re.search(r'L"(?:[^"\\]|\\.)*"', expression)):
                # C cores can lack a wchar_t typedef. Temporarily use GDB's C++
                # builtin for the literal, then restore the expression context.
                # GDB's C++ parser can emit a narrow byte for an escaped backslash.
                # Three octal digits emit the wide unit without swallowing later digits.
                cpp_expression = re.sub(r'\\.', lambda token: r'\134' if token[0] == r'\\' else token[0], expression)
                try:
                    with gdb.with_parameter('language', 'c++'):
                        value = gdb.parse_and_eval(cpp_expression)
                except gdb.error:
                    raise original from None
                if not wide_literal or sdk_string_literal(value) is not None:
                    return value
                raise
        if msg != 'Argument to arithmetic operation not a number or boolean.':
            raise
        reg_pat = re.compile(r'(?<![\w$])\$(pc|lr)(?![\w$])')
        if '"' in expression or "'" in expression or not reg_pat.search(expression):
            raise
        try:
            frame = gdb.selected_frame()
            regs = {}
            if re.search(r'(?<![\w$])\$pc(?![\w$])', expression):
                address = int(frame.pc())
                cpsr = int(frame.read_register('cpsr'))
                # GDB's $pc is a code pointer at the aligned address. The SDK integer
                # operand includes the selected ARM frame's Thumb state in bit zero.
                regs['pc'] = (address & ~1) | ((cpsr >> 5) & 1)
            if re.search(r'(?<![\w$])\$lr(?![\w$])', expression):
                regs['lr'] = int(frame.read_register('lr')) & 0xffffffff
        except (gdb.error, ValueError, TypeError):
            raise original from None
        return gdb.parse_and_eval(reg_pat.sub(lambda m: f'((unsigned int){regs[m[1]]:#x})', expression))

def sdk_split_top_level(text, sep=','):
    parts = []
    start = 0
    paren = bracket = angle = 0
    in_str = None
    esc = False
    for i, ch in enumerate(text):
        if in_str is not None:
            if esc:
                esc = False
            elif ch == '\\':
                esc = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == '(':
            paren += 1
        elif ch == ')':
            paren = max(0, paren - 1)
        elif ch == '[':
            bracket += 1
        elif ch == ']':
            bracket = max(0, bracket - 1)
        elif ch == '<':
            angle += 1
        elif ch == '>':
            if not (i > 0 and text[i - 1] == '-'):
                angle = max(0, angle - 1)
        elif ch == sep and paren == 0 and bracket == 0 and angle == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return parts

def sdk_parse_signature_head(name):
    """Split a qualified/templated function signature into (function, parameters, qualifiers)."""
    text = name.strip()
    qualifiers = ''
    qmatch = re.search(r'((?:\s+(?:const|volatile))+)\Z', text)
    if qmatch is not None:
        qualifiers = qmatch[1]
        text = text[:qmatch.start()].rstrip()
    if not text.endswith(')'):
        return None
    # Walk backwards to find the matching opening '(' of the parameter list.
    depth = 0
    open_pos = None
    for i in range(len(text) - 1, -1, -1):
        ch = text[i]
        if ch == ')':
            depth += 1
        elif ch == '(':
            depth -= 1
            if depth == 0:
                open_pos = i
                break
    if open_pos is None:
        return None
    func = text[:open_pos].rstrip()
    params = text[open_pos + 1:-1]
    if not func or ';' in params or '\n' in params:
        return None
    # Validate qualified identifier with optional balanced template arguments.
    angle = 0
    cleaned = []
    for ch in func:
        if ch == '<':
            angle += 1
        elif ch == '>':
            angle -= 1
            if angle < 0:
                return None
        elif angle == 0:
            cleaned.append(ch)
    if angle != 0 or not re.fullmatch(r'(?:::)?(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*', ''.join(cleaned)):
        return None
    return func, params, qualifiers

def sdk_signature_value(name, symbol):
    value = symbol.value()
    providers = request.get('saved_signature_providers')
    if providers:
        # The native signature selector takes the first type match in the
        # provider vector. Require agreement with the complete GDB candidate set.
        # GDB's symbol and line lookup labels omit the global C++ qualifier.
        global_name = name[2:] if name.startswith('::') else name
        ordered = sdk_function_candidates(global_name, value, providers=providers, ordered_only=True)
        for label, candidate in ordered:
            if label == symbol.print_name:
                return candidate
    return value

def sdk_function_signature(expression):
    lookup = getattr(gdb, 'lookup_global_symbol', None)
    if lookup is None:
        return None
    name = expression.strip()
    parsed = sdk_parse_signature_head(name)
    if parsed is None:
        return None
    func_name, params_text, qualifiers = parsed
    # The expression parser can pick the last overload even with a specified
    # parameter list. Prefer an exact function symbol from the loaded ELF.
    try:
        symbol = lookup(name)
        if symbol is not None and symbol.is_function:
            return sdk_signature_value(func_name, symbol)
        symbol = lookup(func_name)
        if symbol is None or not symbol.is_function:
            return None
        spelling = params_text.strip()
        parameters = [] if spelling in ('', 'void') else sdk_split_top_level(spelling, ',')
        types = []
        for parameter in parameters:
            p = parameter.strip()
            if p == '...':
                types.append('...')
                continue
            try:
                types.append(str(gdb.lookup_type(p).strip_typedefs()))
            except gdb.error:
                # Complex parameter types like function pointers (void (*)(int, int))
                # cannot always be looked up via gdb.lookup_type; normalize text.
                if not any(ch in p for ch in '(*&<['):
                    raise
                types.append(' '.join(p.split()))
        canonical = func_name + '(' + ', '.join(types) + ')' + qualifiers
        symbol = lookup(canonical)
        if symbol is not None and symbol.is_function:
            return sdk_signature_value(func_name, symbol)
        # Try matching against decode_line overloads by normalized signature.
        decode_line = getattr(gdb, 'decode_line', None)
        block_for_pc = getattr(gdb, 'block_for_pc', None)
        if decode_line is not None and block_for_pc is not None:
            norm_want = re.sub(r'\s+', '', canonical[2:] if canonical.startswith('::') else canonical)
            rem, locs = decode_line(func_name[2:] if func_name.startswith('::') else func_name)
            if not rem and locs:
                for loc in locs:
                    block = block_for_pc(loc.pc & ~1)
                    while block is not None and block.function is None:
                        block = block.superblock
                    if block is not None and block.function is not None:
                        cand_norm = re.sub(r'\s+', '', block.function.print_name)
                        if cand_norm == norm_want:
                            return sdk_signature_value(func_name, block.function)
    except gdb.error:
        return None
    raise gdb.GdbError('No overload of function has the specified parameter types')

SDK_C_KEYWORDS = frozenset((
    'auto', 'bool', '_Bool', 'char', 'const', 'double', 'enum', 'extern', 'float', 'int', 'long',
    'register', 'restrict', 'short', 'signed', 'sizeof', 'static', 'struct', 'typedef', 'union',
    'unsigned', 'void', 'volatile', 'wchar_t', 'offsetof', 'class',
    'static_cast', 'reinterpret_cast', 'const_cast', 'dynamic_cast',
    'long128', 'u_long128', 'long256', 'u_long256', 'nullptr', 'true', 'false',
))

def sdk_lookup_tag_type(spelling):
    name = ' '.join(spelling.strip().split())
    if not name:
        raise gdb.GdbError('Expected a type name')
    while True:
        stripped = re.sub(r'^(?:const|volatile)\s+', '', name)
        stripped = re.sub(r'\s+(?:const|volatile)$', '', stripped)
        if stripped == name:
            break
        name = stripped
    try:
        return gdb.lookup_type(name)
    except gdb.error as original:
        if not name.startswith(('struct ', 'union ', 'enum ', 'class ')):
            for keyword in ('struct ', 'union ', 'enum ', 'class '):
                try:
                    return gdb.lookup_type(keyword + name)
                except gdb.error:
                    pass
        raise original from None

def sdk_find_member_bitpos(record_type, member_name):
    bases = []
    for field in record_type.fields():
        position = getattr(field, 'bitpos', None)
        if position is None:
            continue
        if getattr(field, 'is_base_class', False):
            bases.append((position, field.type.strip_typedefs()))
            continue
        if field.name == member_name:
            return position, field.type
        if field.name is None:
            inner = field.type.strip_typedefs()
            if inner.code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
                found = sdk_find_member_bitpos(inner, member_name)
                if found is not None:
                    return position + found[0], found[1]
    for position, base_type in bases:
        if base_type.code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
            found = sdk_find_member_bitpos(base_type, member_name)
            if found is not None:
                return position + found[0], found[1]
    return None

def sdk_parse_int_literal(text):
    s = text.strip()
    if re.fullmatch(r'0[xX][0-9a-fA-F]+', s):
        return int(s, 16)
    if re.fullmatch(r'0[bB][01]+', s):
        return int(s, 2)
    if re.fullmatch(r'0[0-7]+', s):
        return int(s, 8)
    if re.fullmatch(r'[0-9]+', s):
        return int(s, 10)
    return None

def sdk_eval_offsetof(type_text, member_text):
    record = sdk_lookup_tag_type(type_text).strip_typedefs()
    if record.code not in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION) or not record.sizeof:
        raise gdb.GdbError(f'offsetof requires a complete struct or union type: {type_text.strip()}')
    parts = [part.strip() for part in member_text.strip().split('.')]
    seg_re = re.compile(r'^([A-Za-z_]\w*)((?:\s*\[\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|0[0-7]*|[1-9][0-9]*)\s*\])*)$')
    if not parts or any(seg_re.fullmatch(part) is None for part in parts):
        raise gdb.GdbError(f'Invalid member designator in offsetof: {member_text.strip()}')
    total_bits = 0
    current = record
    for index, part in enumerate(parts):
        if current.code not in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
            raise gdb.GdbError(f'Member {part!r} requires a struct or union type')
        m = seg_re.fullmatch(part)
        member_name, subs = m[1], m[2]
        found = sdk_find_member_bitpos(current, member_name)
        if found is None:
            raise gdb.GdbError(f'There is no member named {member_name}.')
        bitpos, field_type = found
        total_bits += bitpos
        current = field_type.strip_typedefs()
        for sub in re.findall(r'\[\s*([^\]]+?)\s*\]', subs):
            idx = sdk_parse_int_literal(sub)
            if idx is None or idx < 0 or current.code != gdb.TYPE_CODE_ARRAY:
                raise gdb.GdbError(f'Invalid array subscript in offsetof: {part}')
            elem = current.target()
            total_bits += idx * elem.sizeof * 8
            current = elem.strip_typedefs()
    return total_bits // 8

def sdk_offsetof_expression(expression):
    if 'offsetof' not in expression or getattr(gdb, 'lookup_type', None) is None:
        return expression
    token_re = re.compile(
        r""""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|/\*[\s\S]*?\*/|//[^\n]*|\boffsetof\b\s*\(""")
    out = []
    pos = 0
    while True:
        match = token_re.search(expression, pos)
        if match is None:
            out.append(expression[pos:])
            return ''.join(out)
        if not match[0].endswith('(') or not match[0].startswith('offsetof'):
            out.append(expression[pos:match.end()])
            pos = match.end()
            continue
        out.append(expression[pos:match.start()])
        depth = 1
        comma = None
        cursor = match.end()
        scan_re = re.compile(r""""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|/\*[\s\S]*?\*/|//[^\n]*|[(),]""")
        end = None
        for tok in scan_re.finditer(expression, cursor):
            ch = tok[0]
            if ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
                if depth == 0:
                    end = tok.end()
                    break
            elif ch == ',' and depth == 1:
                if comma is not None:
                    raise gdb.GdbError('offsetof expects two arguments')
                comma = tok.start()
        if end is None or comma is None:
            raise gdb.GdbError('Invalid offsetof expression')
        type_text = expression[cursor:comma]
        member_text = expression[comma + 1:end - 1]
        offset = sdk_eval_offsetof(type_text, member_text)
        out.append(f'((unsigned int){offset})')
        pos = end

def sdk_rewrite_cpp_casts(expression):
    """Rewrite C++ *_cast<T>(x) expressions to C casts ((T)(x)) on fallback (e.g. C frames / sizeof)."""
    cast_re = re.compile(
        r""""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|/\*[\s\S]*?\*/|//[^\n]*|"""
        r'(?<![\w$])(?:static_cast|reinterpret_cast|const_cast|dynamic_cast)\s*<')
    changed = False
    text = expression
    for _ in range(16):
        found = None
        for m in cast_re.finditer(text):
            if m[0].endswith('<') and not m[0].startswith(('"', "'", '/')):
                found = m
        if found is None:
            break
        # Scan balanced <...>
        i = found.end()
        n = len(text)
        angle = 1
        paren = 0
        while i < n and angle > 0:
            ch = text[i]
            if ch == '(':
                paren += 1
            elif ch == ')':
                paren = max(0, paren - 1)
            elif paren == 0:
                if ch == '<':
                    angle += 1
                elif ch == '>':
                    angle -= 1
            i += 1
        if angle != 0:
            break
        type_text = text[found.end():i - 1].strip()
        while i < n and text[i].isspace():
            i += 1
        if i >= n or text[i] != '(':
            break
        arg_start = i + 1
        i += 1
        depth = 1
        in_str = None
        esc = False
        while i < n and depth > 0:
            ch = text[i]
            if in_str is not None:
                if esc:
                    esc = False
                elif ch == '\\':
                    esc = True
                elif ch == in_str:
                    in_str = None
            elif ch in ('"', "'"):
                in_str = ch
            elif ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
            i += 1
        if depth != 0:
            break
        arg_text = text[arg_start:i - 1].strip()
        text = text[:found.start()] + f'(({type_text})({arg_text}))' + text[i:]
        changed = True
    return text if changed else None

def sdk_eval_long_int(expression):
    """Handle Sony builtin long128 / unsigned long128 / long256 / unsigned long256."""
    if 'long128' not in expression and 'long256' not in expression:
        return None, expression
    # First rewrite sizeof(long128/long256 [*|[N]]) anywhere in expression.
    sz_re = re.compile(
        r'\bsizeof\s*\(\s*(?:(?:const|volatile)\s+)*'
        r'(?:(?P<sign>unsigned|signed)\s+)?(?P<base>u_long128|long128|u_long256|long256)'
        r'(?:\s+(?:const|volatile))*\s*(?P<ptr>\*+)?\s*(?P<arr>\[\s*\d+\s*\])?\s*\)')
    def sz_repl(m):
        if m['ptr']:
            size = 4
        else:
            size = 16 if '128' in m['base'] else 32
            if m['arr']:
                cnt = int(re.search(r'\d+', m['arr'])[0])
                size *= cnt
        return f'((unsigned int){size})'
    rewritten = sdk_rewrite_outside_literals(expression, lambda chunk: sz_re.sub(sz_repl, chunk))
    if rewritten != expression:
        if 'long128' not in rewritten and 'long256' not in rewritten:
            return None, rewritten
        expression = rewritten
    cast_re = re.fullmatch(
        r'\s*(?P<deref>\*)?\s*\(\s*(?:(?:const|volatile)\s+)*'
        r'(?:(?P<sign>unsigned|signed)\s+)?(?P<base>u_long128|long128|u_long256|long256)'
        r'(?:\s+(?:const|volatile))*\s*(?P<ptr>\*)?\s*\)\s*(?P<operand>.+?)\s*',
        expression, re.DOTALL)
    if cast_re is None:
        return None, expression
    deref = bool(cast_re['deref'])
    ptr = bool(cast_re['ptr'])
    if deref and not ptr:
        return None, expression
    base = cast_re['base']
    byte_size = 16 if '128' in base else 32
    unsigned = cast_re['sign'] == 'unsigned' or base.startswith('u_')
    signed = not unsigned
    canonical = ('unsigned ' if unsigned else '') + ('long128' if byte_size == 16 else 'long256')
    operand_val = evaluate_watch_expression(cast_re['operand'], True)
    if deref:
        addr = int(operand_val) & 0xffffffff
        limit = saved_memory_limit(addr)
        if limit is None or addr + byte_size > limit:
            raise gdb.GdbError(f'Cannot read {canonical} at {addr:#010x}')
        raw = bytes(gdb.selected_inferior().read_memory(addr, byte_size))
        payload = int.from_bytes(raw, 'little', signed=signed)
        request['sdk_synthetic_bigint'] = (canonical, byte_size, signed, False, payload)
    elif ptr:
        addr = int(operand_val) & 0xffffffff
        request['sdk_synthetic_bigint'] = (canonical, byte_size, signed, True, addr)
    else:
        payload = sdk_value_int(operand_val)
        request['sdk_synthetic_bigint'] = (canonical, byte_size, signed, False, payload)
    return gdb.Value(0), expression

SDK_INTRINSICS = frozenset((
    '__IsFunctionOnStack', '__bitcount', '__log2', 'memcmp',
    'strlen', 'strnlen', 'strcmp', 'strncmp', 'stricmp', 'strnicmp', '_strcmpi', '_stricmp', '_strncnt',
    'strchr', 'strrchr', 'strspn', 'strcspn', 'strpbrk', 'strstr',
    'wcslen', 'wcsnlen', 'wcscmp', 'wcsncmp', 'wcsicmp', 'wcsnicmp', '_wcscmpi', '_wcsncnt', '_wcsnicmp',
    'wcschr', 'wcsrchr', 'wcsspn', 'wcscspn', 'wcspbrk', 'wcsstr',
))
SDK_INTRINSIC_CALL_RE = re.compile(
    r""""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|/\*[\s\S]*?\*/|//[^\n]*|"""
    r'(?<![.\w$:])(?<!->)(?:::)?(' + '|'.join(sorted(SDK_INTRINSICS, key=len, reverse=True)) + r')\s*\(')

def sdk_read_intrinsic_narrow(arg_expr, max_bytes=65536):
    """Return (address_or_None, bytes_without_nul) for a narrow string arg without target calls."""
    s = arg_expr.strip()
    if re.fullmatch(r'(?:"(?:[^"\\]|\\.)*"\s*)+', s):
        raw = b''.join(sdk_decode_c_escapes(part, wide=False) for part in re.findall(r'"((?:[^"\\]|\\.)*)"', s))
        return None, raw.partition(b'\0')[0][:max_bytes]
    val = evaluate_watch_expression(s, True)
    t = val.type.strip_typedefs()
    if t.code == gdb.TYPE_CODE_ARRAY:
        addr = val.address
        if addr is None:
            raw = val.string(encoding='latin1', errors='replace', length=t.sizeof).encode('latin1')
            return None, raw.partition(b'\0')[0][:max_bytes]
        addr = int(addr) & 0xffffffff
    else:
        addr = int(val) & 0xffffffff
    if max_bytes == 0:
        return addr, b''
    if addr == 0:
        return 0, None
    limit = saved_memory_limit(addr)
    if limit is None:
        return addr, None
    to_read = min(limit - addr, max_bytes)
    if to_read <= 0:
        return addr, b''
    try:
        data = bytes(gdb.selected_inferior().read_memory(addr, to_read))
    except gdb.MemoryError:
        return addr, None
    return addr, data.partition(b'\0')[0]

def sdk_read_intrinsic_wide(arg_expr, max_units=32768):
    """Return (address_or_None, list_of_u16_without_nul) for a wide string arg without target calls."""
    s = arg_expr.strip()
    if re.fullmatch(r'(?:[LuU]"(?:[^"\\]|\\.)*"\s*)+', s):
        units = []
        for part in re.findall(r'[LuU]"((?:[^"\\]|\\.)*)"', s):
            units.extend(sdk_decode_c_escapes(part, wide=True))
        if 0 in units:
            units = units[:units.index(0)]
        return None, units[:max_units]
    val = evaluate_watch_expression(s, True)
    t = val.type.strip_typedefs()
    if t.code == gdb.TYPE_CODE_ARRAY:
        addr = val.address
        if addr is None:
            first, last = t.range()
            units = []
            for idx in range(first, last + 1):
                u = int(val[idx]) & 0xffff
                if u == 0:
                    break
                units.append(u)
            return None, units[:max_units]
        addr = int(addr) & 0xffffffff
    else:
        addr = int(val) & 0xffffffff
    if max_units == 0:
        return addr, []
    if addr == 0:
        return 0, None
    limit = saved_memory_limit(addr)
    if limit is None:
        return addr, None
    to_read = min(limit - addr, max_units * 2) & ~1
    if to_read <= 0:
        return addr, []
    try:
        data = bytes(gdb.selected_inferior().read_memory(addr, to_read))
    except gdb.MemoryError:
        return addr, None
    units = []
    for off in range(0, len(data), 2):
        u = data[off] | (data[off + 1] << 8)
        if u == 0:
            break
        units.append(u)
    return addr, units

def sdk_read_intrinsic_bytes(arg_expr, count):
    s = arg_expr.strip()
    if count == 0:
        return b''
    if re.fullmatch(r'(?:"(?:[^"\\]|\\.)*"\s*)+', s):
        raw = b''.join(sdk_decode_c_escapes(part, wide=False) for part in re.findall(r'"((?:[^"\\]|\\.)*)"', s)) + b'\0'
        return raw[:count] if len(raw) >= count else None
    val = evaluate_watch_expression(s, True)
    t = val.type.strip_typedefs()
    addr = int(val.address) if t.code == gdb.TYPE_CODE_ARRAY and val.address is not None else (int(val) & 0xffffffff)
    if addr == 0:
        return None
    limit = saved_memory_limit(addr)
    if limit is None or addr + count > limit:
        return None
    try:
        return bytes(gdb.selected_inferior().read_memory(addr, count))
    except gdb.MemoryError:
        return None

def sdk_intrinsic_arg_int(arg_expr):
    return sdk_value_int(evaluate_watch_expression(arg_expr.strip(), True))

def sdk_intrinsic_lookup_bool_type():
    for name in ('bool', '_Bool', 'int'):
        try:
            return gdb.lookup_type(name), name
        except gdb.error:
            continue
    return None, 'int'

def sdk_intrinsic_lookup_wchar_ptr():
    try:
        wt = gdb.lookup_type('wchar_t')
        if wt.sizeof == 2:
            return wt.pointer(), 'wchar_t*'
    except gdb.error:
        pass
    short = gdb.lookup_type('short').strip_typedefs().unqualified()
    if short.name:
        request['intrinsic_wchar_alias'] = short.name
    return short.pointer(), 'short*'

def sdk_exec_intrinsic(name, args):
    """Execute one of Sony's 34 offline Watch intrinsics. Returns (kind, value)."""
    def require_argc(expected):
        if len(args) != expected:
            raise gdb.GdbError(f'{name} expects {expected} argument(s)')

    def cmp_norm(a, b):
        return -1 if a < b else (1 if a > b else 0)

    def ascii_lower(data):
        return bytes(b + 32 if 65 <= b <= 90 else b for b in data)

    def wide_lower(units):
        return [ord(chr(u).lower()) if u < 0xd800 or u > 0xdfff else u for u in units]

    if name == '__IsFunctionOnStack':
        require_argc(1)
        _, raw = sdk_read_intrinsic_narrow(args[0])
        if raw is None:
            raise gdb.GdbError('Unable to read function name for __IsFunctionOnStack')
        target = raw.decode('utf-8', errors='replace')
        stack_names = list(request.get('saved_stack_functions', ()))
        newest = getattr(gdb, 'newest_frame', None)
        if newest is not None:
            try:
                f = newest()
                seen = 0
                while f is not None and seen < max_stack_frames:
                    fn = f.name()
                    if fn:
                        stack_names.append(fn)
                    try:
                        sym = f.function()
                        if sym is not None:
                            if getattr(sym, 'print_name', None):
                                stack_names.append(sym.print_name)
                            if getattr(sym, 'name', None):
                                stack_names.append(sym.name)
                    except (gdb.error, AttributeError):
                        pass
                    f = f.older()
                    seen += 1
            except (gdb.error, AttributeError):
                pass
        matched = False
        for fn in stack_names:
            bare = fn.split('!', 1)[-1]
            if target in (fn, bare, fn.partition('(')[0], bare.partition('(')[0]):
                matched = True
                break
        return 'bool', 1 if matched else 0

    if name == '__bitcount':
        require_argc(1)
        u = sdk_intrinsic_arg_int(args[0]) & 0xffffffffffffffff
        return 'u64', bin(u).count('1')

    if name == '__log2':
        require_argc(1)
        u = sdk_intrinsic_arg_int(args[0]) & 0xffffffffffffffff
        if u == 0:
            raise gdb.GdbError('__log2(0) is undefined')
        return 'u64', u.bit_length() - 1

    if name == 'memcmp':
        require_argc(3)
        n = sdk_intrinsic_arg_int(args[2]) & 0xffffffff
        if n == 0:
            return 'i32', 0
        b1 = sdk_read_intrinsic_bytes(args[0], n)
        if b1 is None:
            return 'i32', -1
        b2 = sdk_read_intrinsic_bytes(args[1], n)
        if b2 is None:
            return 'i32', 1
        return 'i32', cmp_norm(b1, b2)

    if name == 'strlen':
        require_argc(1)
        _, s = sdk_read_intrinsic_narrow(args[0])
        if s is None:
            raise gdb.GdbError('Unable to read string from saved memory')
        return 'u32', len(s)

    if name == 'strnlen':
        require_argc(2)
        n = sdk_intrinsic_arg_int(args[1]) & 0xffffffff
        if n == 0:
            return 'u32', 0
        _, s = sdk_read_intrinsic_narrow(args[0], max_bytes=min(n, 65536))
        if s is None:
            raise gdb.GdbError('Unable to read string from saved memory')
        return 'u32', min(len(s), n)

    if name == '_strncnt':
        require_argc(2)
        n = sdk_intrinsic_arg_int(args[1]) & 0xffffffff
        if n == 0:
            return 'u64', 0
        _, s = sdk_read_intrinsic_narrow(args[0], max_bytes=min(n, 65536))
        if s is None:
            raise gdb.GdbError('Unable to read string from saved memory')
        chunk = s[:n]
        return 'u64', sum(1 for b in chunk if (b & 0xc0) != 0x80)

    if name in ('strcmp', 'stricmp', '_strcmpi', '_stricmp'):
        require_argc(2)
        _, s1 = sdk_read_intrinsic_narrow(args[0])
        _, s2 = sdk_read_intrinsic_narrow(args[1])
        if s1 is None or s2 is None:
            raise gdb.GdbError('Unable to read string from saved memory')
        if name != 'strcmp':
            s1, s2 = ascii_lower(s1), ascii_lower(s2)
        return 'i32', cmp_norm(s1, s2)

    if name in ('strncmp', 'strnicmp'):
        require_argc(3)
        n = sdk_intrinsic_arg_int(args[2]) & 0xffffffff
        if n == 0:
            return 'i32', 0
        _, s1 = sdk_read_intrinsic_narrow(args[0], max_bytes=min(n, 65536))
        _, s2 = sdk_read_intrinsic_narrow(args[1], max_bytes=min(n, 65536))
        if s1 is None or s2 is None:
            raise gdb.GdbError('Unable to read string from saved memory')
        s1, s2 = s1[:n], s2[:n]
        if name == 'strnicmp':
            s1, s2 = ascii_lower(s1), ascii_lower(s2)
        return 'i32', cmp_norm(s1, s2)

    if name in ('strchr', 'strrchr'):
        require_argc(2)
        addr, s = sdk_read_intrinsic_narrow(args[0])
        if s is None or addr is None:
            raise gdb.GdbError('Unable to read string from saved memory')
        ch = sdk_intrinsic_arg_int(args[1]) & 0xff
        if ch == 0:
            return 'cptr', (addr + len(s)) & 0xffffffff
        idx = s.find(ch) if name == 'strchr' else s.rfind(ch)
        return 'cptr', ((addr + idx) & 0xffffffff) if idx >= 0 else 0

    if name in ('strspn', 'strcspn'):
        require_argc(2)
        _, s = sdk_read_intrinsic_narrow(args[0])
        _, accept = sdk_read_intrinsic_narrow(args[1])
        if s is None or accept is None:
            raise gdb.GdbError('Unable to read string from saved memory')
        charset = set(accept)
        want = name == 'strspn'
        count = 0
        for b in s:
            if (b in charset) != want:
                break
            count += 1
        return 'u32', count

    if name == 'strpbrk':
        require_argc(2)
        addr, s = sdk_read_intrinsic_narrow(args[0])
        _, accept = sdk_read_intrinsic_narrow(args[1])
        if s is None or accept is None or addr is None:
            raise gdb.GdbError('Unable to read string from saved memory')
        charset = set(accept)
        for idx, b in enumerate(s):
            if b in charset:
                return 'cptr', (addr + idx) & 0xffffffff
        return 'cptr', 0

    if name == 'strstr':
        require_argc(2)
        addr, haystack = sdk_read_intrinsic_narrow(args[0])
        _, needle = sdk_read_intrinsic_narrow(args[1])
        if haystack is None or needle is None or addr is None:
            raise gdb.GdbError('Unable to read string from saved memory')
        if not needle:
            return 'cptr', addr & 0xffffffff
        idx = haystack.find(needle)
        return 'cptr', ((addr + idx) & 0xffffffff) if idx >= 0 else 0

    if name == 'wcslen':
        require_argc(1)
        _, u = sdk_read_intrinsic_wide(args[0])
        if u is None:
            raise gdb.GdbError('Unable to read wide string from saved memory')
        return 'u32', len(u)

    if name == 'wcsnlen':
        require_argc(2)
        n = sdk_intrinsic_arg_int(args[1]) & 0xffffffff
        if n == 0:
            return 'u32', 0
        _, u = sdk_read_intrinsic_wide(args[0], max_units=min(n, 32768))
        if u is None:
            raise gdb.GdbError('Unable to read wide string from saved memory')
        return 'u32', min(len(u), n)

    if name == '_wcsncnt':
        require_argc(2)
        n = sdk_intrinsic_arg_int(args[1]) & 0xffffffff
        if n == 0:
            return 'u64', 0
        _, u = sdk_read_intrinsic_wide(args[0], max_units=min(n, 32768))
        if u is None:
            raise gdb.GdbError('Unable to read wide string from saved memory')
        chunk = u[:n]
        return 'u64', len(chunk) - sum(1 for unit in chunk if 0xd800 <= unit <= 0xdbff)

    if name in ('wcscmp', 'wcsicmp', '_wcscmpi'):
        require_argc(2)
        _, u1 = sdk_read_intrinsic_wide(args[0])
        _, u2 = sdk_read_intrinsic_wide(args[1])
        if u1 is None or u2 is None:
            raise gdb.GdbError('Unable to read wide string from saved memory')
        if name != 'wcscmp':
            u1, u2 = wide_lower(u1), wide_lower(u2)
        return 'i32', cmp_norm(u1, u2)

    if name in ('wcsncmp', 'wcsnicmp', '_wcsnicmp'):
        require_argc(3)
        n = sdk_intrinsic_arg_int(args[2]) & 0xffffffff
        if n == 0:
            return 'i32', 0
        _, u1 = sdk_read_intrinsic_wide(args[0], max_units=min(n, 32768))
        _, u2 = sdk_read_intrinsic_wide(args[1], max_units=min(n, 32768))
        if u1 is None or u2 is None:
            raise gdb.GdbError('Unable to read wide string from saved memory')
        u1, u2 = u1[:n], u2[:n]
        if name != 'wcsncmp':
            u1, u2 = wide_lower(u1), wide_lower(u2)
        return 'i32', cmp_norm(u1, u2)

    if name in ('wcschr', 'wcsrchr'):
        require_argc(2)
        addr, u = sdk_read_intrinsic_wide(args[0])
        if u is None or addr is None:
            raise gdb.GdbError('Unable to read wide string from saved memory')
        ch = sdk_intrinsic_arg_int(args[1]) & 0xffff
        if ch == 0:
            return 'wptr', (addr + len(u) * 2) & 0xffffffff
        if name == 'wcschr':
            idx = u.index(ch) if ch in u else -1
        else:
            idx = len(u) - 1 - u[::-1].index(ch) if ch in u else -1
        return 'wptr', ((addr + idx * 2) & 0xffffffff) if idx >= 0 else 0

    if name in ('wcsspn', 'wcscspn'):
        require_argc(2)
        _, u = sdk_read_intrinsic_wide(args[0])
        _, accept = sdk_read_intrinsic_wide(args[1])
        if u is None or accept is None:
            raise gdb.GdbError('Unable to read wide string from saved memory')
        charset = set(accept)
        want = name == 'wcsspn'
        count = 0
        for unit in u:
            if (unit in charset) != want:
                break
            count += 1
        return 'u32', count

    if name == 'wcspbrk':
        require_argc(2)
        addr, u = sdk_read_intrinsic_wide(args[0])
        _, accept = sdk_read_intrinsic_wide(args[1])
        if u is None or accept is None or addr is None:
            raise gdb.GdbError('Unable to read wide string from saved memory')
        charset = set(accept)
        for idx, unit in enumerate(u):
            if unit in charset:
                return 'wptr', (addr + idx * 2) & 0xffffffff
        return 'wptr', 0

    if name == 'wcsstr':
        require_argc(2)
        addr, h = sdk_read_intrinsic_wide(args[0])
        _, ndl = sdk_read_intrinsic_wide(args[1])
        if h is None or ndl is None or addr is None:
            raise gdb.GdbError('Unable to read wide string from saved memory')
        if not ndl:
            return 'wptr', addr & 0xffffffff
        nlen = len(ndl)
        for idx in range(len(h) - nlen + 1):
            if h[idx:idx + nlen] == ndl:
                return 'wptr', (addr + idx * 2) & 0xffffffff
        return 'wptr', 0

    raise gdb.GdbError(f'Unknown Watch intrinsic {name}')

def sdk_intrinsic_to_value(kind, val):
    if kind == 'bool':
        try:
            t = gdb.lookup_type('bool')
            if t.code == getattr(gdb, 'TYPE_CODE_BOOL', None):
                return gdb.Value(1 if val else 0).cast(t)
        except gdb.error:
            pass
        request['sdk_synthetic_bool'] = bool(val)
        return gdb.Value(1 if val else 0)
    if kind == 'i32':
        return gdb.Value(val).cast(gdb.lookup_type('int'))
    if kind == 'u32':
        return gdb.Value(val & 0xffffffff).cast(gdb.lookup_type('unsigned int'))
    if kind == 'u64':
        return gdb.Value(val & 0xffffffffffffffff).cast(gdb.lookup_type('unsigned long long'))
    if kind == 'cptr':
        return gdb.Value(val & 0xffffffff).cast(gdb.lookup_type('char').pointer())
    if kind == 'wptr':
        wt, _ = sdk_intrinsic_lookup_wchar_ptr()
        return gdb.Value(val & 0xffffffff).cast(wt)
    return gdb.Value(val)

def sdk_intrinsic_to_expr(kind, val):
    if kind == 'bool':
        _, bname = sdk_intrinsic_lookup_bool_type()
        return f'(({bname}){1 if val else 0})'
    if kind == 'i32':
        return f'((int){val})'
    if kind == 'u32':
        return f'((unsigned int){val & 0xffffffff}U)'
    if kind == 'u64':
        return f'((unsigned long long){val & 0xffffffffffffffff}ULL)'
    if kind == 'cptr':
        return f'((char*){val & 0xffffffff:#x}U)'
    if kind == 'wptr':
        _, wname = sdk_intrinsic_lookup_wchar_ptr()
        return f'(({wname}){val & 0xffffffff:#x}U)'
    return str(val)

def sdk_eval_intrinsics(expression):
    """Evaluate all Sony offline Watch intrinsics innermost-first with zero target calls."""
    if '(' not in expression or getattr(gdb, 'lookup_type', None) is None:
        return None, expression
    text = expression
    for _ in range(32):
        # Find the last (innermost) intrinsic call in text.
        matches = [m for m in SDK_INTRINSIC_CALL_RE.finditer(text) if m[1] is not None]
        if not matches:
            return None, text
        chosen = None
        for m in reversed(matches):
            # Scan balanced (...) starting from m.end() - 1
            i = m.end()
            n = len(text)
            depth = 1
            in_str = None
            esc = False
            while i < n and depth > 0:
                ch = text[i]
                if in_str is not None:
                    if esc:
                        esc = False
                    elif ch == '\\':
                        esc = True
                    elif ch == in_str:
                        in_str = None
                elif ch in ('"', "'"):
                    in_str = ch
                elif ch == '(':
                    depth += 1
                elif ch == ')':
                    depth -= 1
                i += 1
            if depth != 0:
                continue
            body = text[m.end():i - 1]
            # Pick innermost call whose arguments have no nested intrinsic calls.
            if not any(sub[1] is not None for sub in SDK_INTRINSIC_CALL_RE.finditer(body)):
                chosen = (m.start(), i, m[1], body)
                break
        if chosen is None:
            return None, text
        start, end, name, body = chosen
        args = [] if not body.strip() else sdk_split_top_level(body, ',')
        kind, val = sdk_exec_intrinsic(name, args)
        if not text[:start].strip() and not text[end:].strip():
            return sdk_intrinsic_to_value(kind, val), text
        text = text[:start] + sdk_intrinsic_to_expr(kind, val) + text[end:]
    return None, text

def sdk_retry_bare_c_tags(expression, original):
    lookup = getattr(gdb, 'lookup_type', None)
    message = str(original)
    if lookup is None:
        # Mock environment fallback matching scalar leading enum tag retry.
        cast = re.match(r'\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)(?=\s*\S)', expression)
        if cast is None or message != f'No symbol "{cast[1]}" in current context.':
            return None
        tag = cast.start(1)
        return expression[:tag] + 'enum ' + expression[tag:]
    # Scan all cast / sizeof type positions anywhere in the expression.
    type_ctx = re.compile(
        r'(?:sizeof\s*)?\(\s*(?:(?:const|volatile)\s+)*(?P<tag>[A-Za-z_]\w*)'
        r'(?:\s*(?:(?:const|volatile)\s*)*(?:\*+|\(\s*\*+\s*\)(?:\s*\[\s*\d*\s*\])*|\[\s*\d*\s*\])*\s*)\)')
    missing_match = re.fullmatch(r'No (?:symbol "|type named )([A-Za-z_]\w*)(?:" in current context\.|\.)', message)
    missing_tag = missing_match[1] if missing_match else None
    is_syntax = message.startswith(('A syntax error in expression', 'No type named ', 'No symbol '))
    if not is_syntax and missing_tag is None:
        return None
    replacements = []
    # Collect spans outside string/char literals and comments.
    literal_spans = [(m.start(), m.end()) for m in SDK_SCAN_TOKEN_RE.finditer(expression)]
    def in_literal(pos):
        return any(a <= pos < b for a, b in literal_spans)
    for m in type_ctx.finditer(expression):
        tag_start = m.start('tag')
        tag = m['tag']
        if in_literal(tag_start) or tag in SDK_C_KEYWORDS:
            continue
        if re.search(r'\b(?:struct|union|enum|class)\s+$', expression[:tag_start]):
            continue
        if missing_tag is not None and tag != missing_tag:
            continue
        # Only rewrite a non-sizeof cast if something follows ')' or it's a pointer/array cast.
        if not m[0].lstrip().startswith('sizeof'):
            after = expression[m.end():].lstrip()
            if not after:
                continue
        # Skip if tag already resolves as a typedef/type without keyword.
        try:
            lookup(tag)
            continue
        except gdb.error:
            pass
        for keyword in ('enum ', 'struct ', 'union ', 'class '):
            try:
                lookup(keyword + tag)
            except gdb.error:
                continue
            replacements.append((tag_start, keyword))
            break
    if not replacements:
        return None
    out = expression
    for pos, keyword in reversed(replacements):
        out = out[:pos] + keyword + out[pos:]
    return out

def sdk_retry_anonymous_namespace(expression, original):
    message = str(original)
    match = re.fullmatch(r'No symbol "([A-Za-z_]\w*)" in (?:current|specified) context\.', message)
    if match is None:
        return None
    missing = match[1]
    lookup_global = getattr(gdb, 'lookup_global_symbol', None)
    lookup_sym = getattr(gdb, 'lookup_symbol', None)
    if lookup_global is None and lookup_sym is None:
        return None
    # Check qualified prefix::missing -> 'prefix::(anonymous namespace)::missing' first.
    qual_match = re.search(rf'(?:(?:::)?(?:[A-Za-z_]\w*::)+){re.escape(missing)}\b', expression)
    if qual_match is not None:
        full = qual_match[0]
        prefix = full[:-len(missing)].lstrip(':')
        candidate = f'{prefix}(anonymous namespace)::{missing}'
        found = None
        for fn in (lookup_global, lookup_sym):
            if fn is not None:
                try:
                    res = fn(candidate)
                    sym = res[0] if isinstance(res, tuple) else res
                    if sym is not None:
                        found = candidate
                        break
                except gdb.error:
                    pass
        if found is not None:
            return sdk_rewrite_outside_literals(
                expression, lambda chunk: chunk.replace(full, f"'{found}'"))
    anon = f'(anonymous namespace)::{missing}'
    exists = False
    for fn in (lookup_global, lookup_sym):
        if fn is not None:
            try:
                res = fn(anon)
                sym = res[0] if isinstance(res, tuple) else res
                if sym is not None:
                    exists = True
                    break
            except gdb.error:
                pass
    if not exists:
        return None
    pat = re.compile(rf'(?<![.\w$:])(?<!->)(?:::)?{re.escape(missing)}(?![\w$])')
    rewritten = sdk_rewrite_outside_literals(expression, lambda chunk: pat.sub(f"'{anon}'", chunk))
    return rewritten if rewritten != expression else None

SDK_ARM_REGISTERS = frozenset(
    [f'r{i}' for i in range(16)]
    + ['sp', 'lr', 'pc', 'cpsr', 'fpscr']
    + [f's{i}' for i in range(32)]
    + [f'd{i}' for i in range(32)]
    + [f'q{i}' for i in range(16)]
)

def sdk_eval_synthetic_nulls(expression):
    """Handle nullptr and null C++ member-pointer casts when GDB's parser lacks them."""
    s = expression.strip()
    if s == 'nullptr':
        request['sdk_synthetic_nullptr'] = ('nullptr_t', 'nullptr')
        return gdb.Value(0)
    # Null member pointer casts: (int C::*)0, (void (C::*)())0, (int C::*)nullptr
    mptr = re.fullmatch(
        r'\(\s*(?P<type>[^;]+::\*[^;]*)\s*\)\s*(?:0|nullptr|NULL)\s*', s)
    if mptr is not None:
        tname = ' '.join(mptr['type'].split())
        request['sdk_synthetic_nullptr'] = (tname, 'nullptr')
        return gdb.Value(0)
    return None

def sdk_rewrite_nullptr_keyword(expression, original):
    if str(original) != 'No symbol "nullptr" in current context.':
        return None
    rewritten = sdk_rewrite_outside_literals(
        expression, lambda chunk: re.sub(r'(?<![.\w$:])(?<!->)\bnullptr\b(?![\w$])', '((void*)0)', chunk))
    return rewritten if rewritten != expression else None

def sdk_retry_arm_register(expression, original):
    message = str(original)
    match = re.fullmatch(r'No symbol "([A-Za-z_]\w*)" in current context\.', message)
    if match is None:
        return None
    reg = match[1]
    if reg.lower() not in SDK_ARM_REGISTERS:
        return None
    pat = re.compile(rf'(?<![.\w$@:])(?<!->)\b{re.escape(reg)}\b(?![\w$])')
    rewritten = sdk_rewrite_outside_literals(expression, lambda chunk: pat.sub(f'${reg.lower()}', chunk))
    return rewritten if rewritten != expression else None

def evaluate_watch_expression(expression, sdk):
    if not sdk:
        return gdb.parse_and_eval(expression)
    specified = sdk_function_signature(expression)
    if specified is not None:
        return specified
    expression = sdk_offsetof_expression(expression)
    intrinsic_val, expression = sdk_eval_intrinsics(expression)
    if intrinsic_val is not None:
        return intrinsic_val
    bigint_val, expression = sdk_eval_long_int(expression)
    if bigint_val is not None:
        return bigint_val
    current = expression
    first_error = None
    for _ in range(6):
        try:
            return sdk_parse_expression(current)
        except gdb.error as error:
            if first_error is None:
                first_error = error
            syn_null = sdk_eval_synthetic_nulls(current)
            if syn_null is not None:
                return syn_null
            # Try rewriters in priority order: C++ *_cast, nullptr keyword, bare C tags,
            # anonymous namespace lookup, bare ARM registers.
            rewritten = (sdk_rewrite_cpp_casts(current)
                         or sdk_rewrite_nullptr_keyword(current, error)
                         or sdk_retry_bare_c_tags(current, error)
                         or sdk_retry_anonymous_namespace(current, error)
                         or sdk_retry_arm_register(current, error))
            if rewritten is None or rewritten == current:
                raise first_error from None
            current = rewritten
            # After rewriting C++ casts, re-check long128/long256 synthetic casts.
            bigint_val, current = sdk_eval_long_int(current)
            if bigint_val is not None:
                return bigint_val
    raise first_error from None

def parse_expression(expression, *, bound=False):
    if 'saved_thread_id' in request:
        native_id = gdb.Value(request['saved_thread_id']).cast(gdb.lookup_type('unsigned long'))
        gdb.set_convenience_variable('tid', native_id)
    if 'saved_process_id' in request:
        native_id = gdb.Value(request['saved_process_id']).cast(gdb.lookup_type('unsigned int'))
        gdb.set_convenience_variable('tpid', native_id)
    if 'saved_frame_index' in request:
        native_index = gdb.Value(request['saved_frame_index']).cast(gdb.lookup_type('int'))
        gdb.set_convenience_variable('frame', native_index)
    if 'saved_module_base' in request:
        native_base = gdb.Value(request['saved_module_base']).cast(gdb.lookup_type('void').pointer())
        gdb.set_convenience_variable('module_base_address', native_base)
    if 'saved_runtime' in request:
        native_rt = gdb.Value(float(request['saved_runtime'])).cast(gdb.lookup_type('double'))
        gdb.set_convenience_variable('runtime', native_rt)
    if 'saved_runtime_delta' in request:
        native_rtd = gdb.Value(float(request['saved_runtime_delta'])).cast(gdb.lookup_type('double'))
        gdb.set_convenience_variable('runtime_delta', native_rtd)
    sdk = (bound or request.get('sdk_context') or request.get('sdk_text') or request.get('enum_format')
           or request.get('mode') == 'type')
    try:
        return evaluate_watch_expression(expression, sdk)
    except gdb.error as original:
        alias = request.get('sdk_bound_expression' if bound else 'sdk_pseudo_expression')
        if alias is None:
            raise
        message = str(original)
        if not message.startswith(('A syntax error in expression', 'Unknown address space specifier:')):
            if ("Left operand of '@'" in message
                    or re.search(r'[\w)\]]\s*@(?:module_base_address|runtime_delta|runtime|tpid|tid|frame)\b',
                                 expression)):
                raise
        # Let the original GDB expression take precedence, including its @
        # artificial-array operator. Retry only in SDK context.
        return evaluate_watch_expression(alias, sdk)

def watch_count():
    bound = request.get('array_bound')
    if bound is None:
        return request.get('array_count')
    value = parse_expression(bound, bound=True)
    if value.type.strip_typedefs().code not in (
            gdb.TYPE_CODE_INT, gdb.TYPE_CODE_CHAR, gdb.TYPE_CODE_ENUM, gdb.TYPE_CODE_BOOL):
        raise gdb.GdbError('A saved Watch array bound must evaluate to an integer')
    return min(int(value) & 0xffffffff, MAX_WATCH_BOUND)

def sdk_overload_candidates(expression, value, *, type_only=False):
    if (not request.get('sdk_text') or request.get('scalar') or request.get('raw_array')
            or request.get('omit_address') or request.get('array_bound') is not None
            or request.get('array_count') is not None or request.get('indirect_hex')):
        return ()
    name = expression.strip()
    providers = request.get('saved_overload_providers')
    if name.startswith('::'):
        # The explicit global scope requires the exact provider vector,
        # including for the type-only query.
        if not providers:
            return ()
        return sdk_function_candidates(name[2:], value, providers=providers, ordered_only=True)
    return sdk_function_candidates(name, value, providers=providers if not type_only else None,
                                   type_only=type_only)

def sdk_function_candidates(name, value, *, providers, type_only=False, ordered_only=False):
    decode_line = getattr(gdb, 'decode_line', None)
    if decode_line is None or not re.fullmatch(r'(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*', name):
        return ()
    if value.type.strip_typedefs().code != gdb.TYPE_CODE_FUNC:
        return ()

    def symbol_at(address):
        block = gdb.block_for_pc(address & ~1)
        while block is not None and block.function is None:
            block = block.superblock
        return block.function if block is not None else None

    try:
        selected_address = value.address
        if selected_address is None:
            return ()
        selected_address = int(selected_address)
        selected = symbol_at(selected_address)
        if selected is None or selected.symtab is None:
            return ()
        group = selected.print_name.partition('(')[0]
        if '::' in name:
            if group != name and not group.endswith('::' + name):
                return ()
        elif group.split('::')[-1] != name:
            return ()
        remainder, locations = decode_line(name)
        if remainder or not locations:
            return ()
        if group != name:
            providers = None
        if ordered_only and not providers:
            return ()
        candidates = {}
        cross_elf = False
        saw_plain_c = False
        for location in locations:
            symbol = symbol_at(location.pc)
            if symbol is None or symbol.symtab is None:
                return ()
            candidate = symbol.print_name
            if candidate.partition('(')[0] != group:
                continue
            if not type_only and symbol.symtab.objfile != selected.symtab.objfile:
                if not providers:
                    return ()
                cross_elf = True
            function = symbol.value()
            address = function.address
            if address is None or function.type.strip_typedefs().code != gdb.TYPE_CODE_FUNC:
                return ()
            if '(' not in candidate:
                saw_plain_c = True
                _, params, display = sdk_function_declaration(
                    sdk_wchar_spelling(str(function.type)), function.type.strip_typedefs(), pointer=False)
                candidate = f'{candidate}({display if display is not None else params})'
            candidates.setdefault((candidate, int(address)), function)
        if len(candidates) <= 1 or not any(address == selected_address for _, address in candidates):
            return ()
        request['sdk_function_set'] = bool(saw_plain_c)
        if cross_elf or ordered_only:
            return sdk_order_saved_overloads(candidates, providers)
        if not saw_plain_c and not type_only and len({label for label, _ in candidates}) != len(candidates):
            return ()
        if providers and len(providers) == 1:
            ordered = sdk_order_saved_overloads(candidates, providers)
            if ordered:
                return ordered
        return tuple((label, function) for (label, _), function in candidates.items())
    except (gdb.error, AttributeError, TypeError, ValueError):
        pass
    return ()

def sdk_order_saved_overloads(candidates, providers):
    pc = gdb.selected_frame().pc() & ~1
    active, other = [], []
    for text, members in providers:
        order = active if any(start <= pc < end for start, end in text) else other
        order.append(members)
    if len(active) > 1:
        return ()
    # Core View visits the PC's provider first and the remaining registered
    # modules in their saved enumeration order. Within a provider, the
    # linked CU and DIE order is used when the complete GDB lookup agrees.
    addresses = [address for group in active + other for address in group]
    exact = {address & ~1: (label, function) for (label, address), function in candidates.items()}
    if not len(addresses) == len(candidates) == len(exact) or set(addresses) != set(exact):
        return ()
    return tuple(exact[address] for address in addresses)

def sdk_overload_property(expression, candidates, mode):
    def child(index):
        signature, function = candidates[index]
        address = int(function.address)
        type_name, _, display = sdk_function_declaration(sdk_wchar_spelling(str(function.type)),
                                                         function.type.strip_typedefs(), pointer=False)
        if display is not None:
            name, _, suffix = signature.partition('(')
            signature = f'{name}({display})' + suffix.rpartition(')')[2]
        return dict(index=index, name=f'[{index}]', type=type_name, address=address,
                    value=f'0x{address:08x} {{{signature}}}', available=True, children=[], child_count=0)

    keys = range(len(candidates))
    set_label = '{Function set}' if request.get('sdk_function_set') else '{Overloaded function set}'
    if mode in ('value', 'type'):
        return dict(name=expression, type='', address=None, value=set_label,
                    available=True, child_count=0 if mode == 'type' else len(keys),
                    children=[child(i) for i in keys[:max_property_children]]
                    if mode == 'value' and request['depth'] else [])
    for index in request.get('property_path', ()):
        select_item(keys, index, 'property path child')
        keys = range(0)
    first = request['first']
    if mode == 'child':
        return child(select_item(keys, first, 'property child'))
    if not 0 <= first <= len(keys):
        raise gdb.GdbError('Unavailable property child index ' + str(first))
    return dict(count=len(keys), first=first, children=[child(i) for i in keys[first:first + request['count']]])

def sdk_dynamic_type_for_t(value):
    """Resolve RTTI dynamic type for ', t' when pointee/object memory is captured and nd is absent."""
    if not request.get('sdk_text') or request.get('omit_dynamic_type'):
        return None
    try:
        type_ = value.type.strip_typedefs()
        if sdk_is_reference(value.type):
            ref = sdk_unwrap_reference(value, require_record=True)
            if ref is None:
                return None
            dynamic = getattr(ref, 'dynamic_type', None)
            if dynamic is None:
                return None
            dyn_base = dynamic.strip_typedefs()
            if dyn_base != ref.type.strip_typedefs() and dyn_base.code == gdb.TYPE_CODE_STRUCT:
                return sdk_watch_type_name(dyn_base.unqualified(), strip_record_tag=True)
            return None
        if type_.code == gdb.TYPE_CODE_PTR:
            target = type_.target().strip_typedefs()
            if target.code != gdb.TYPE_CODE_STRUCT or not target.sizeof:
                return None
            stored = getattr(value, 'address', None)
            if stored is not None:
                slot = int(stored)
                slot_limit = saved_memory_limit(slot)
                if slot_limit is None or slot + type_.sizeof > slot_limit:
                    return None
            addr = int(value)
            if addr == 0:
                return None
            limit = saved_memory_limit(addr)
            if limit is None or addr + target.sizeof > limit:
                return None
            dynamic = getattr(value, 'dynamic_type', None)
            if dynamic is None:
                return None
            dyn_base = dynamic.strip_typedefs()
            if dyn_base != type_ and dyn_base.code == gdb.TYPE_CODE_PTR:
                return sdk_watch_type_name(dyn_base, strip_record_tag=True)
            return None
        if type_.code == gdb.TYPE_CODE_STRUCT and type_.sizeof:
            stored = getattr(value, 'address', None)
            if stored is None:
                return None
            addr = int(stored)
            limit = saved_memory_limit(addr)
            if limit is None or addr + type_.sizeof > limit:
                return None
            dynamic = getattr(value, 'dynamic_type', None)
            if dynamic is None:
                return None
            dyn_base = dynamic.strip_typedefs()
            if dyn_base != type_ and dyn_base.code == gdb.TYPE_CODE_STRUCT:
                return sdk_watch_type_name(dyn_base.unqualified(), strip_record_tag=True)
    except (gdb.error, AttributeError, TypeError, ValueError):
        return None
    return None

try:
    mode = request['mode']
    if mode == 'frames':
        data = stack_frames()
    elif mode == 'source':
        data = document_location(gdb.selected_frame())
    elif mode in ('locals', 'local'):
        frame = gdb.selected_frame()
        symbols = list(local_symbols(frame))
        depth = request['depth']
        if mode == 'locals':
            data = [local_value(frame, symbol, index, depth) for index, symbol in enumerate(symbols)]
        else:
            index = request['index']
            data = local_value(frame, select_item(symbols, index, 'local'), index, depth)
    else:
        expr = request['expression']
        value = parse_expression(expr)
        static_path = sdk_bind_anonymous_static()
        overloads = (sdk_overload_candidates(expr, value, type_only=mode == 'type')
                     if mode in ('value', 'type', 'child', 'children') else ())
        count = watch_count()
        counted_source = value if count is not None else None
        saved_string = mode == 'watch-utf16' or (mode == 'watch-utf8' and request.get('sdk_text'))
        # The explicit preview reads only the captured prefix. Keep the
        # existing resolved-bound ceiling for typed arrays spanning holes.
        allow_partial = saved_string and count is not None and count <= MAX_WATCH_BOUND
        array = counted_array(value, count, require_complete=not allow_partial) if count is not None else None
        array_int_format = request.get('enum_format') in SDK_ELEM_FORMATS
        if array is not None and (not request.get('scalar') or array_int_format) and mode != 'type':
            value = array
        include_address = not request.get('omit_address')
        if overloads:
            data = sdk_overload_property(expr, overloads, mode)
        elif mode == 'type':
            syn_bool = request.get('sdk_synthetic_bool')
            syn_null = request.get('sdk_synthetic_nullptr')
            bigint = request.get('sdk_synthetic_bigint')
            if syn_bool is not None:
                data = dict(name=expr, type='bool', value='bool', address=None, available=True,
                            children=[], child_count=0)
            elif syn_null is not None:
                tname = syn_null[0]
                data = dict(name=expr, type=tname, value=tname, address=None, available=True,
                            children=[], child_count=0)
            elif bigint is not None:
                tname = bigint[0] + ('*' if bigint[3] else '')
                data = dict(name=expr, type=tname, value=tname, address=None, available=True,
                            children=[], child_count=0)
            else:
                name = sdk_watch_type_name(value.type)
                if static_path is not None:
                    try:
                        address = value.address
                    except gdb.error:
                        address = None
                    if address is not None:
                        name = sdk_static_watch_type_name(value.type, name, static_path, int(address))
                        name = sdk_anonymous_record_name(value.type, name, static_path, int(address))
                display_value = name
                ref_codes = tuple(c for c in (getattr(gdb, 'TYPE_CODE_REF', None),
                                              getattr(gdb, 'TYPE_CODE_RVALUE_REF', None)) if c is not None)
                if (request.get('sdk_text') and hasattr(value.type, 'strip_typedefs')
                        and value.type.strip_typedefs().code in ref_codes):
                    unwrapped = value.type.strip_typedefs().target().strip_typedefs().unqualified()
                    display_value = sdk_watch_type_name(unwrapped, strip_record_tag=True)
                dynamic_display = sdk_dynamic_type_for_t(value)
                if dynamic_display is not None:
                    display_value = dynamic_display
                data = dict(name=expr, type=name, value=display_value, address=None, available=True,
                            children=[], child_count=0)
        elif mode in ('watch-utf8', 'watch-utf16'):
            data = watch_string_value(expr, value, wide=mode == 'watch-utf16', count=count)
        elif mode == 'value' and array is not None and (not request.get('scalar') or array_int_format):
            if array_int_format:
                request['sdk_text'] = True
            data = counted_details(expr, counted_source, array, count, include_address=include_address)
            if array_int_format:
                data['indirect_formatted'] = True
        elif mode == 'value':
            syn_bool = request.get('sdk_synthetic_bool')
            syn_null = request.get('sdk_synthetic_nullptr')
            bigint = request.get('sdk_synthetic_bigint')
            synthetic = bigint is not None or syn_null is not None or syn_bool is not None
            indirect_hex = request.get('indirect_hex') and array is None and not synthetic and sdk_indirect_hex_preview(value)
            eval_val = value
            if not synthetic and (request.get('sdk_text') or request.get('enum_format')) and sdk_is_reference(value.type):
                unwrapped_ref = sdk_unwrap_reference(value)
                if unwrapped_ref is not None:
                    eval_val = unwrapped_ref
            proto_type = eval_val.type.strip_typedefs()
            proto_code = proto_type.code
            ef = request.get('enum_format')
            void_ptr_scalar = (proto_code == gdb.TYPE_CODE_PTR
                               and proto_type.target().strip_typedefs().code == getattr(gdb, 'TYPE_CODE_VOID', None)
                               and (ef in ('hr', 'c') or ef in SDK_FLOAT_FORMATS))
            composite_int = (not synthetic and array is None and array_int_format and not void_ptr_scalar
                             and not (eval_val.is_optimized_out or getattr(eval_val, 'is_unavailable', False))
                             and proto_code in (gdb.TYPE_CODE_PTR, gdb.TYPE_CODE_ARRAY,
                                                gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION))
            if indirect_hex or composite_int:
                request['sdk_text'] = True
            scalar = request.get('scalar')
            if request.get('collect_children') and (count is None or count <= max_property_children):
                # Each child has its own ordinary formatting. Keep the
                # parent address conversion for the memory view only.
                request.pop('scalar', None)
                data = value_details(expr, value, 0, render=False, static_path=static_path)
                if data['available']:
                    child_source = array if array is not None else value
                    keys = query_property_keys(child_source)
                    data['child_count'] = len(keys)
                    limit = len(keys)
                    if child_source.type.strip_typedefs().code == gdb.TYPE_CODE_ARRAY:
                        limit = min(limit, max_property_children)
                    data['children'] = [child_value(child_source, keys, index, 0, static_path)
                                        for index in range(limit)]
            else:
                data = value_details(expr, value, 1 if (indirect_hex or composite_int) else request['depth'],
                                     no_auto_expand=request.get('no_auto_expand', False),
                                     include_address=include_address, static_path=static_path)
            if array is not None:
                data['child_count'] = count
            if synthetic or indirect_hex or (composite_int and data['available']):
                data['indirect_formatted'] = True
                if composite_int and include_address and proto_code == gdb.TYPE_CODE_PTR and not request.get('no_auto_expand'):
                    if proto_type.target().strip_typedefs().code == getattr(gdb, 'TYPE_CODE_FUNC', None):
                        if '{' not in (data.get('value') or ''):
                            sdk_function_reference(eval_val, proto_type, data)
            elif scalar and data['available'] and not data.get('enum_formatted'):
                if scalar == 'signed_integer' and eval_val.type.strip_typedefs().unqualified().name == 'char':
                    # The stock evaluator promotes plain char as signed.
                    eval_val = eval_val.cast(gdb.lookup_type('signed char'))
                type_ = eval_val.type.strip_typedefs()
                if scalar == 'character_or_pointer' and type_.code != gdb.TYPE_CODE_PTR:
                    if (type_.code not in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_CHAR)
                            or eval_val.type.unqualified().name in ('wchar_t', '_Wchart')):
                        raise gdb.GdbError('Expected a narrow character value, integer or saved string pointer')
                    data['character_signed'] = character_signed(eval_val.type)
                if scalar == 'float' and type_.code != gdb.TYPE_CODE_FLT:
                    if type_.code != gdb.TYPE_CODE_INT or type_.sizeof not in (2, 4, 8):
                        raise gdb.GdbError('Expected a floating-point value or a 16-, 32-, or 64-bit integer bit pattern')
                    bits = sdk_value_int(eval_val)
                    data.update(scalar=bits, float_bits=True)
                    special = sdk_float_word_special(bits, type_.sizeof)
                    if special is not None:
                        data['float_bits_special'] = special
                elif scalar == 'float' and type_.code == gdb.TYPE_CODE_FLT:
                    width = int(type_.sizeof)
                    special = sdk_saved_float_special(data.get('address'), width) if width in (2, 4, 8) else None
                    if special is None and width in (2, 4, 8) and getattr(eval_val, 'bytes', None) is not None:
                        try:
                            raw = bytes(eval_val.bytes)
                            if len(raw) == width:
                                special = sdk_float_word_special(int.from_bytes(raw, 'little'), width)
                        except (gdb.error, TypeError, ValueError):
                            pass
                    if special is not None:
                        data.update(scalar=0, float_bits=True, float_bits_special=special)
                    else:
                        fval = sdk_default_float_number(eval_val, expr)
                        data['scalar'] = fval
                        if fval == 0.0 and str(fval) == '-0.0':
                            data['float_negative_zero'] = True
                elif scalar == 'address' and type_.code == gdb.TYPE_CODE_ARRAY and data['address'] is not None:
                    data.update(scalar=data['address'], type=sdk_watch_type_name(eval_val.type, strip_record_tag=True))
                elif scalar != 'float' and type_.code == getattr(gdb, 'TYPE_CODE_FLT', None) and type_.sizeof in (2, 4, 8):
                    data['scalar'] = sdk_saved_raw_int(eval_val, type_.sizeof)
                elif scalar != 'float' and type_.code == getattr(gdb, 'TYPE_CODE_BOOL', None) and type_.sizeof == 1:
                    data['scalar'] = sdk_saved_raw_int(eval_val, 1)
                else:
                    data['scalar'] = float(eval_val) if scalar == 'float' else sdk_value_int(eval_val)
                data['byte_size'] = int(eval_val.type.sizeof)
                data['pointer'] = type_.code == gdb.TYPE_CODE_PTR
                if scalar == 'character':
                    if type_.code in (getattr(gdb, 'TYPE_CODE_FLT', None), getattr(gdb, 'TYPE_CODE_BOOL', None)):
                        data['character_signed'] = False
                    else:
                        data['character_signed'] = character_signed(eval_val.type)
            elif request.get('sdk_text') and data['available'] and not request.get('no_auto_expand'):
                type_ = eval_val.type.strip_typedefs()
                if type_.code == gdb.TYPE_CODE_PTR:
                    if include_address:
                        if '{' not in (data.get('value') or ''):
                            sdk_function_reference(eval_val, type_, data)
                    elif type_.target().strip_typedefs().code == getattr(gdb, 'TYPE_CODE_FUNC', None):
                        if '{' not in (data.get('value') or ''):
                            sdk_function_reference(eval_val, type_, data)
                            data['value'] = ''
        else:
            property_path = request.get('property_path', ())
            for depth, index in enumerate(property_path):
                field = select_item(query_property_keys(value, nested=bool(depth)), index, 'property path child')
                value, missing = read_property_child(value, field)
                static_path = saved_static_child_path(static_path, field)
                if missing is not None or value.is_optimized_out or getattr(value, 'is_unavailable', False):
                    raise gdb.GdbError('Saved value is unavailable at property path child ' + str(index))
            keys = query_property_keys(value, nested=bool(property_path))
            first = request['first']
            if mode == 'child':
                select_item(keys, first, 'property child')
                data = child_value(value, keys, first, 1, static_path)
            else:
                if not 0 <= first <= len(keys):
                    raise gdb.GdbError('Unavailable property child index ' + str(first))
                stop = min(first + request['count'], len(keys))
                data = dict(count=len(keys), first=first, children=[
                    child_value(value, keys, index, 0, static_path) for index in range(first, stop)])
    response = dict(data=data)
except (gdb.error, RuntimeError, TypeError, ValueError) as error:
    response = dict(error=str(error))
print(result_marker + json.dumps(response, ensure_ascii=True))
'''


def command(mode, **fields):
    request = {'mode': mode, **fields}
    script = (f'request = {request!r}\nresult_marker = {RESULT!r}\n'
              f'max_stack_frames = {MAX_STACK_FRAMES}\nmax_property_children = {MAX_PROPERTY_CHILDREN}\n')
    script += GDB_QUERY
    return f'python exec({script!r})'


def finish_sdk_float_rows(row):
    if 'sdk_float' in row:
        number, width = row.pop('sdk_float')
        # The stock implicit display uses the fixed/scientific formatter
        # with 5, 9 or 17 significant digits, independent of the integer radix.
        row['value'] = watch_float(number, {2: 4, 4: 8, 8: 16}[width], 'f')
    for child in row.get('children', ()):
        finish_sdk_float_rows(child)


def result(output):
    record = next((line for line in output.splitlines() if line.startswith(RESULT)), None)
    if record is None:
        raise ValueError('GDB did not produce structured debugger data')
    value = json.loads(record[len(RESULT):])
    if 'error' in value:
        raise ValueError(value['error'])
    data = value['data']
    for row in data if isinstance(data, list) else (data,):
        if isinstance(row, dict):
            finish_sdk_float_rows(row)
    return data


def watch_expression(expression, *, sdk_text=False):
    if sdk_text:
        expression, options = sdk_watch_expression(expression)
        return expression, options.label
    closing = {'(': ')', '[': ']', '{': '}'}
    stack = []
    commas = []
    for match in WATCH_TOKENS.finditer(expression):
        token = match[0]
        if token in closing:
            stack.append(closing[token])
        elif token in (')', ']', '}'):
            if not stack or token != stack.pop():
                return expression, None
        elif token == ',' and not stack:
            commas.append(match.start())
    if commas and not stack:
        start = commas[-1]
        text = expression[:start].rstrip()
        suffix = expression[start + 1:].strip()
        if suffix not in WATCH_INT_HEX:
            suffix = suffix.lower()
        if text and (suffix in WATCH_INTEGER or suffix in WATCH_FLOAT
                     or suffix in WATCH_MEMORY or suffix in WATCH_MEMORY_GROUPS or suffix in WATCH_STRING
                     or suffix in ('c', 'stacktrace', 't')):
            return text, suffix
    return expression, None


@dataclass(frozen=True)
class WatchOptions:
    label: Optional[str] = None
    format: Optional[str] = None
    count: Optional[int] = None
    bound: Optional[str] = None
    omit_address: bool = False
    omit_dynamic_type: bool = False
    enum_names_only: bool = False
    raw: int = 0
    bare_string: bool = False

    @property
    def counted(self):
        return self.count is not None or self.bound is not None

    def evaluation(self):
        flags = {}
        if self.count is not None:
            flags['array_count'] = self.count
        if self.bound is not None:
            flags['array_bound'] = self.bound
        if self.omit_dynamic_type:
            flags['omit_dynamic_type'] = True
        if self.raw:
            flags['raw_array'] = self.raw
        return flags

    def property_flags(self):
        flags = self.evaluation()
        if self.omit_address:
            flags['omit_address'] = True
        if self.enum_names_only:
            flags['enum_names_only'] = True
        return flags


WATCH_TOKENS = re.compile(
    r'''R"(?P<delimiter>[^\s()\\]{0,16})\([\s\S]*?\)(?P=delimiter)"|'''
    r'''"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|/\*[\s\S]*?\*/|//[^\n]*|[\[\](){},]''')
WATCH_PLAIN_FORMATS = WATCH_INTEGER | WATCH_FLOAT.keys() | WATCH_MEMORY.keys() | WATCH_MEMORY_GROUPS.keys() | (
    WATCH_STRING.keys() | {'c', 'su', 'stacktrace', 't'})
WATCH_FORMAT_PREFIX = re.compile(
    r'(?P<modifiers>na(?:nd)?|nd(?:na)?)?(?P<names>en)?'
    r'(?:(?P<count>[0-9]+)|\[(?P<bound>.*)\])?[ \t]*(?P<raw>!!?)?[ \t]*(?P<format>\w*)\Z',
    re.DOTALL)


def sdk_watch_options(suffix):
    """Parse the options for a saved Watch property, including array bounds."""
    suffix = suffix.strip()
    match = WATCH_FORMAT_PREFIX.fullmatch(suffix)
    if not suffix or match is None:
        return None
    token = match['format']
    style = 'stacktrace' if token.lower() == 'stacktrace' else token
    bare_string = style in ('sb', 's8b', 'sub', 'ssjb', 'sejb')
    if bare_string:
        style = style[:-1]
    if style == 'mb':
        style = 'm'
    if style and style not in WATCH_PLAIN_FORMATS:
        return None
    modifiers = match['modifiers'] or ''
    omit_address = 'na' in modifiers
    bound = match['bound']
    if bound is not None and not bound.strip():
        raise ValueError('A saved Watch array bound must contain an expression')
    count = int(match['count']) if match['count'] is not None else None
    if count is not None and count > 0xffffffff:
        raise ValueError('A saved Watch array count must fit in 32 bits')
    label = suffix
    if not (modifiers or match['names'] or count is not None or bound is not None or match['raw']):
        label = style + ('b' if bare_string else '')
    if omit_address and modifiers == 'na' and style in WATCH_MEMORY_GROUPS and not (
            match['names'] or count is not None or bound is not None or match['raw']):
        label = 'na ' + style
    return WatchOptions(label, style or None, count, bound, omit_address, 'nd' in modifiers,
                        bool(match['names']), len(match['raw'] or ''), bare_string)


def sdk_watch_expression(expression):
    """Separate a Watch suffix after the last unquoted, top-level comma."""
    closing = {'(': ')', '[': ']', '{': '}'}
    stack = []
    commas = []
    for match in WATCH_TOKENS.finditer(expression):
        token = match[0]
        if token in closing:
            stack.append(closing[token])
        elif token in (')', ']', '}'):
            if not stack or token != stack.pop():
                return expression, WatchOptions()
        elif token == ',' and not stack:
            commas.append(match.start())
    if commas and not stack:
        start = commas[-1]
        text = expression[:start].rstrip()
        if text:
            suffix = expression[start + 1:]
            options = sdk_watch_options(suffix)
            if options is not None:
                return text, options
            if suffix.lstrip().startswith('view('):
                raise ValueError('Named visualizers require a native visualizer configuration')
    return expression, WatchOptions()


WATCH_PSEUDOS = re.compile(
    r'''"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|/\*[\s\S]*?\*/|//[^\n]*|'''
    r'(?<![$@])[$@](module_base_address|runtime_delta|runtime|tpid|tid|frame)\b')


def watch_pseudos(expression):
    """Find saved context references and their alternate SDK spelling."""
    names = set()

    def canonical(match):
        name = match[1]
        if name is None:
            return match[0]
        names.add(name)
        return f'${name}'

    return names, WATCH_PSEUDOS.sub(canonical, expression)


def dwarf_line_intervals(program, *, with_predecessor=False):
    predecessor = previous = None
    for entry in program.get_entries() if program is not None else ():
        state = entry.state
        if state is None:
            continue
        if previous is not None and previous.address < state.address:
            interval = (previous, state.address)
            yield interval + (predecessor,) if with_predecessor else interval
        predecessor, previous = (None, None) if state.end_sequence else (previous, state)


def dwarf_line_at(program, address):
    return next((state for state, end in dwarf_line_intervals(program) if state.address <= address < end), None)


def watch_source_line(program, address):
    state = dwarf_line_at(program, address)
    return state.line if state is not None and state.line and state.line > 0 else None


def contiguous_dwarf_range(attrs):
    from elftools.dwarf.descriptions import describe_form_class

    low, high = attrs.get('DW_AT_low_pc'), attrs.get('DW_AT_high_pc')
    if low is None or high is None:
        return None
    start = low.value & ~1
    high_kind = describe_form_class(high.form)
    if high_kind not in ('constant', 'address'):
        return None
    end = start + high.value if high_kind == 'constant' else high.value
    return (start, end) if start < end else None


def dwarf_source_path(unit, program, file_index):
    """Return the recorded path without consulting the local filesystem."""
    files = program.header.file_entry
    directories = program.header.include_directory
    if not 0 < file_index <= len(files):
        return None
    file = files[file_index - 1]
    name = file.name.decode('utf-8', 'replace').replace('\\', '/')
    if ntpath.isabs(name):
        return name.replace('/', '\\') if ntpath.splitdrive(name)[0] else name
    directory = unit.get_top_DIE().attributes.get('DW_AT_comp_dir')
    root = directory.value.decode('utf-8', 'replace').replace('\\', '/') if directory else ''
    if file.dir_index:
        if file.dir_index > len(directories):
            return None
        include = directories[file.dir_index - 1].decode('utf-8', 'replace').replace('\\', '/')
        root = include if ntpath.isabs(include) else posixpath.join(root, include)
    filename = posixpath.join(root, name)
    return filename.replace('/', '\\') if ntpath.splitdrive(filename)[0] else filename


def dwarf_inline_entry_line(unit, program, address):
    statements = {(state.file, state.line) for entry in program.get_entries()
                  if (state := entry.state) is not None and state.address == address
                  and state.is_stmt and not state.end_sequence}
    if len(statements) < 2:
        return None
    declarations = set()
    for die in unit.iter_DIEs():
        if die.tag != 'DW_TAG_inlined_subroutine':
            continue
        attrs = die.attributes
        bounds = contiguous_dwarf_range(attrs)
        if bounds is None or bounds[0] != address or 'DW_AT_abstract_origin' not in attrs:
            continue
        origin = die.get_DIE_from_attribute('DW_AT_abstract_origin')
        if origin.cu is not unit:
            continue
        file = origin.attributes.get('DW_AT_decl_file')
        line = origin.attributes.get('DW_AT_decl_line')
        if file is not None and line is not None and (file.value, line.value) in statements:
            declarations.add((file.value, line.value))
    return declarations.pop() if len(declarations) == 1 else None


def dwarf_address_source(path, address):
    """Resolve the line-table row for a direct address in a linked ELF."""
    try:
        from elftools.common.exceptions import DWARFError, ELFError
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return None
    address &= ~1
    matches = set()
    try:
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            if all(elf.get_section_by_name(name) is None for name in ('.debug_info', '.zdebug_info')):
                return None
            debug = elf.get_dwarf_info(relocate_dwarf_sections=False, follow_links=False)
            for unit in debug.iter_CUs():
                program = debug.line_program_for_CU(unit)
                if program is None or program.header.version not in (2, 3, 4, 5):
                    continue
                state = dwarf_line_at(program, address)
                if state is not None and state.line and state.line > 0:
                    # Stock direct lookup can select the inline declaration at an exact entry.
                    declaration = dwarf_inline_entry_line(unit, program, address) if state.address == address else None
                    file, line = declaration or (state.file, state.line)
                    filename = dwarf_source_path(unit, program, file)
                    if filename is not None:
                        matches.add((filename, line))
    except (AttributeError, DWARFError, ELFError, IndexError, KeyError, OSError, TypeError, ValueError):
        return None
    if len(matches) == 1:
        filename, line = matches.pop()
        return dict(filename=filename, line=line)
    return None


def stock_frame_sources(path, requests):
    """Find the linked return-PC and inline caller source rows used in SDK stack lists."""
    try:
        from elftools.common.exceptions import DWARFError, ELFError
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return {}
    addresses = sorted({request[0] for request in requests.values()})
    matches = {index: set() for index in requests}
    uncertain_range = set()
    try:
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            if elf['e_type'] != 0xfe04 or elf.get_section_by_name('.debug_info') is None:
                return {}
            debug = elf.get_dwarf_info(relocate_dwarf_sections=False, follow_links=False)
            for unit in debug.iter_CUs():
                program = debug.line_program_for_CU(unit)
                if program is None or program.header.version not in (2, 3, 4, 5):
                    continue
                direct = {}
                for state, end, prior in dwarf_line_intervals(program, with_predecessor=True):
                    # A non-statement can extend backward through a line gap
                    # when its predecessor has the same SDK lexical scope.
                    # These cases are single-line regardless of that scope.
                    single_line = bool(state.is_stmt or (prior is not None and
                                       (not prior.line or not state.line or state.line - prior.line <= 1)))
                    for pc in addresses[bisect_left(addresses, state.address):bisect_left(addresses, end)]:
                        direct[pc] = state.file, state.line, single_line
                if not direct:
                    continue
                calls = []
                for die in unit.iter_DIEs():
                    if die.tag != 'DW_TAG_inlined_subroutine':
                        continue
                    attrs = die.attributes
                    bounds = contiguous_dwarf_range(attrs)
                    if bounds and 'DW_AT_call_file' in attrs and 'DW_AT_call_line' in attrs:
                        calls.append((*bounds, attrs['DW_AT_call_file'].value, attrs['DW_AT_call_line'].value))
                for index, (pc, basename, inline, has_inline_child, older) in requests.items():
                    if pc not in direct or (inline and has_inline_child):
                        continue
                    active = [(start, file, line) for start, end, file, line in calls if start <= pc < end]
                    if not inline and (has_inline_child or active):
                        # A physical caller uses the recorded call site. The SDK
                        # skips an inline body at its exact older-frame entry.
                        candidates = {(file, line, True) for start, file, line in active
                                      if has_inline_child or (older and pc == start)}
                    else:
                        candidates = {direct[pc]}
                    for file, line, single_line in candidates:
                        filename = dwarf_source_path(unit, program, file)
                        if line and filename and filename.replace('\\', '/').rsplit('/', 1)[-1] == basename:
                            matches[index].add((filename, line))
                            if not single_line:
                                uncertain_range.add(index)
    except (AttributeError, DWARFError, ELFError, IndexError, KeyError, OSError, TypeError, ValueError):
        return {}
    rows = {}
    for index, choices in matches.items():
        if len(choices) == 1:
            (filename, line), = choices
            row = rows[index] = dict(filename=filename, line=line)
            if index not in uncertain_range:
                row['source_range'] = dict(begin=dict(line=line, column=0), end=dict(line=line, column=-1))
    return rows


def stock_linked_inline_scopes(path):
    """Read ARM inline ranges without reapplying linked debug relocations."""
    try:
        from elftools.common.exceptions import DWARFError, ELFError
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return ()
    try:
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            if elf['e_type'] != 0xfe04 or elf.get_section_by_name('.rela.debug_info') is None:
                return ()
            debug = elf.get_dwarf_info(relocate_dwarf_sections=False, follow_links=False)
            scopes = []
            for unit in debug.iter_CUs():
                unit_scopes = []
                for die in unit.iter_DIEs():
                    if die.tag != 'DW_TAG_inlined_subroutine':
                        continue
                    bounds = contiguous_dwarf_range(die.attributes)
                    if bounds is None or 'DW_AT_abstract_origin' not in die.attributes:
                        continue
                    origin = die.get_DIE_from_attribute('DW_AT_abstract_origin')
                    name = origin.attributes.get('DW_AT_name')
                    if name is not None and name.value:
                        unit_scopes.append((*bounds, name.value.decode('utf-8', 'replace')))
                if unit_scopes:
                    program = debug.line_program_for_CU(unit)
                    files = program.header.file_entry if program is not None else ()
                    lines = tuple((state.address, end, files[state.file - 1].name.decode('utf-8', 'replace'),
                                   state.line) for state, end in dwarf_line_intervals(program)
                                  if 0 < state.file <= len(files) and state.line and state.line > 0)
                    scopes.extend((*scope, lines) for scope in unit_scopes)
            return tuple(scopes)
    except (AttributeError, DWARFError, ELFError, IndexError, KeyError, OSError, TypeError, ValueError):
        return ()


def _dwarf_qualified_die_name(die):
    """Build qualified C/C++ name from a DIE (following specification/abstract_origin and parent scopes)."""
    decl = die
    seen = {die.offset}
    for _ in range(8):
        if 'DW_AT_name' in decl.attributes:
            break
        target_attr = ('DW_AT_specification' if 'DW_AT_specification' in decl.attributes
                       else 'DW_AT_abstract_origin' if 'DW_AT_abstract_origin' in decl.attributes
                       else None)
        if target_attr is None:
            break
        nxt = decl.get_DIE_from_attribute(target_attr)
        if nxt is None or nxt.offset in seen:
            break
        seen.add(nxt.offset)
        decl = nxt
    name_attr = decl.attributes.get('DW_AT_name')
    if name_attr is None or not name_attr.value:
        return None, decl
    parts = [name_attr.value.decode('utf-8', 'replace')]
    parent = decl.get_parent()
    while parent is not None and parent.tag != 'DW_TAG_compile_unit':
        if parent.tag in ('DW_TAG_namespace', 'DW_TAG_class_type',
                          'DW_TAG_structure_type', 'DW_TAG_union_type'):
            pname = parent.attributes.get('DW_AT_name')
            if pname is not None and pname.value:
                parts.append(pname.value.decode('utf-8', 'replace'))
            elif parent.tag == 'DW_TAG_namespace':
                parts.append('(anonymous namespace)')
        parent = parent.get_parent()
    return '::'.join(reversed(parts)), decl


def watch_source_function(path, address, *, parameters=None, include_line=True):
    """Resolve a typed function and direct PC from an already linked local ELF."""
    try:
        from elftools.common.exceptions import DWARFError, ELFError
        from elftools.dwarf.datatype_cpp import describe_cpp_datatype
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return None

    pc = address & ~1
    try:
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            if all(elf.get_section_by_name(name) is None for name in ('.debug_info', '.zdebug_info')):
                return None
            # SNC's ELF already contains linked addresses in the debug sections.
            debug = elf.get_dwarf_info(relocate_dwarf_sections=False, follow_links=False)
            for unit in debug.iter_CUs():
                for die in unit.iter_DIEs():
                    if die.tag != 'DW_TAG_subprogram':
                        continue
                    attrs = die.attributes
                    bounds = contiguous_dwarf_range(attrs)
                    if bounds is None:
                        continue
                    start, end = bounds
                    if not start <= pc < end:
                        continue
                    qualified, decl = _dwarf_qualified_die_name(die)
                    if not qualified:
                        continue
                    signature = parameters
                    if signature is None:
                        def collect_params(target_die):
                            types = []
                            for param in target_die.iter_children():
                                if param.tag == 'DW_TAG_unspecified_parameters':
                                    types.append('...')
                                elif (param.tag == 'DW_TAG_formal_parameter'
                                      and 'DW_AT_artificial' not in param.attributes):
                                    if 'DW_AT_type' not in param.attributes:
                                        return None
                                    types.append(describe_cpp_datatype(param).replace(' *', '*').replace(' &', '&'))
                            return types
                        types = collect_params(die)
                        if types is None:
                            return None
                        if not types and decl is not die:
                            decl_types = collect_params(decl)
                            if decl_types is not None:
                                types = decl_types
                        signature = ', '.join(types) or 'void'
                    declaration = f'{qualified}({signature})'
                    # The literal address decides whether the stock entry branch runs.
                    if not include_line or address == start:
                        return declaration
                    line = watch_source_line(debug.line_program_for_CU(unit), pc)
                    return f'{declaration} Line {line}' if line is not None else None
    except (AttributeError, DWARFError, ELFError, IndexError, KeyError, OSError, TypeError, ValueError):
        return None
    return None


def dwarf_overload_definitions(path):
    """Collect direct global, namespace, and class overload definitions in linked DWARF CU order."""
    try:
        from elftools.common.exceptions import DWARFError, ELFError
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return {}

    definitions = {}
    try:
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            if elf.get_section_by_name('.debug_info') is None:
                return {}
            debug = elf.get_dwarf_info(relocate_dwarf_sections=False, follow_links=False)
            for unit in debug.iter_CUs():
                if unit.header.version not in (2, 3, 4, 5):
                    continue
                functions = {}

                def visit(parent_die, prefix):
                    for die in parent_die.iter_children():
                        if die.tag in ('DW_TAG_namespace', 'DW_TAG_class_type',
                                       'DW_TAG_structure_type', 'DW_TAG_union_type'):
                            pname = die.attributes.get('DW_AT_name')
                            if pname is not None and pname.value:
                                seg = pname.value.decode('utf-8', 'replace')
                                visit(die, (*prefix, seg))
                            continue
                        if die.tag != 'DW_TAG_subprogram':
                            continue
                        attrs = die.attributes
                        bounds = contiguous_dwarf_range(attrs)
                        if bounds is None:
                            continue
                        qualified, decl = _dwarf_qualified_die_name(die)
                        if not qualified:
                            continue
                        decl_attrs = decl.attributes
                        linkage = (attrs.get('DW_AT_linkage_name') or attrs.get('DW_AT_MIPS_linkage_name')
                                   or decl_attrs.get('DW_AT_linkage_name')
                                   or decl_attrs.get('DW_AT_MIPS_linkage_name'))
                        external = attrs.get('DW_AT_external') or decl_attrs.get('DW_AT_external')
                        if linkage is None or not linkage.value.startswith(b'_Z'):
                            continue
                        if external is None or not external.value:
                            continue
                        functions.setdefault(qualified, []).append(bounds[0])
                        if '::' in qualified:
                            short = qualified.rsplit('::', 1)[-1]
                            if not prefix and short == qualified:
                                pass

                visit(unit.get_top_DIE(), ())
                for name, ordered in functions.items():
                    definitions.setdefault(name, []).append(tuple(ordered))
    except (AttributeError, DWARFError, ELFError, IndexError, KeyError, OSError, TypeError, ValueError):
        return {}
    return definitions


def dwarf_anonymous_scope(parent, cpp, allocated=None):
    names = []
    while parent.tag != 'DW_TAG_compile_unit':
        if not cpp or parent.tag not in ('DW_TAG_namespace', 'DW_TAG_structure_type',
                                         'DW_TAG_union_type', 'DW_TAG_class_type'):
            return None
        attrs = parent.attributes
        if any(attr in attrs for attr in ('DW_AT_declaration', 'DW_AT_specification',
                                         'DW_AT_abstract_origin', 'DW_AT_extension')):
            return None
        spelling = attrs.get('DW_AT_name')
        if spelling is None or not spelling.value:
            # The native walker allocates an anonymous owner's name before
            # visiting its member types. Retain that qualified parent name.
            owner_name = allocated.get(parent.offset) if allocated else None
            return (*owner_name, *reversed(names)) if owner_name is not None else None
        name = spelling.value.decode('utf-8')
        if not re.fullmatch(r'[A-Za-z_]\w*', name):
            return None
        names.append(name)
        parent = parent.get_parent()
    return tuple(reversed(names))


def dwarf_member_offset(member, union):
    from elftools.dwarf.descriptions import describe_form_class
    from elftools.dwarf.dwarf_expr import DWARFExprParser

    location = member.attributes.get('DW_AT_data_member_location')
    if location is None:
        return 0 if union else None
    if describe_form_class(location.form) == 'constant':
        return location.value
    ops = DWARFExprParser(member.cu.structs).parse_expr(location.value)
    return ops[0].args[0] if len(ops) == 1 and ops[0].op_name == 'DW_OP_plus_uconst' else None


def _decode_static_char_literal(body):
    simple = {'a': 7, 'b': 8, 'f': 12, 'n': 10, 'r': 13, 't': 9, 'v': 11,
              '\\': 92, "'": 39, '"': 34, '?': 63}
    if not body:
        raise ValueError
    if body[0] != '\\':
        if len(body) != 1:
            raise ValueError
        return ord(body)
    if len(body) < 2:
        raise ValueError
    nxt = body[1]
    if nxt in simple and len(body) == 2:
        return simple[nxt]
    if nxt == 'x' and len(body) >= 3 and re.fullmatch(r'[0-9a-fA-F]+', body[2:]):
        return int(body[2:], 16) & 0xff
    if '0' <= nxt <= '7' and re.fullmatch(r'[0-7]{1,3}', body[1:]):
        return int(body[1:], 8) & 0xff
    raise ValueError


def saved_static_expression_path(expression):
    """Resolve named members, arrows, and constant integer subscripts in a static lvalue."""
    part = r'\.([A-Za-z_]\w*)|[ \t]*->[ \t]*([A-Za-z_]\w*)|\[([^\[\]]+)\]'
    qualified = r'(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*'
    root = rf'(?:(?P<root>{qualified})|\([ \t]*\*[ \t]*(?P<indirect>{qualified})[ \t]*\)(?=[ \t]*->))'
    arrow = r'(?:[ \t]*->[ \t]*(?P<referent>[A-Za-z_]\w*))?'
    match = re.fullmatch(rf'{root}{arrow}(?P<tail>(?:{part})*)', expression.strip())
    if match is None:
        return None
    def quotient(left, right):
        if right == 0 or (left == -0x80000000 and right == -1):
            raise ValueError
        magnitude = abs(left) // abs(right)
        # C integer division truncates toward zero, including for remainder.
        return -magnitude if (left < 0) != (right < 0) else magnitude

    def shift(left, right, *, leftward):
        if not 0 <= right < 32 or (leftward and left < 0):
            raise ValueError
        # Stock Watch and GDB both use arithmetic right shift for signed int.
        return left << right if leftward else left >> right

    operations = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
                  ast.Div: quotient, ast.Mod: lambda left, right: left - quotient(left, right) * right,
                  ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor,
                  ast.LShift: lambda left, right: shift(left, right, leftward=True),
                  ast.RShift: lambda left, right: shift(left, right, leftward=False)}
    unary = {ast.UAdd: operator.pos, ast.USub: operator.neg, ast.Invert: operator.invert}

    def fold(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            value = node.value
        elif isinstance(node, ast.BinOp) and type(node.op) in operations:
            value = operations[type(node.op)](fold(node.left), fold(node.right))
        elif isinstance(node, ast.UnaryOp) and type(node.op) in unary:
            value = unary[type(node.op)](fold(node.operand))
        else:
            raise ValueError
        if not -0x80000000 <= value <= 0x7fffffff:
            raise ValueError
        return value

    def normalize_index_expr(text):
        if re.search(r'\+\+|--|\*\*|//|&&|\|\||[<>]=|==|!=|[\"\n\r]', text):
            raise ValueError
        # Replace single-quoted C char literals with integer values.
        text = re.sub(r"'((?:[^'\\]|\\.)+)'", lambda m: str(_decode_static_char_literal(m[1])), text)
        if "'" in text:
            raise ValueError
        # Validate allowed tokens only (hex, binary, octal, decimal, operators, parens, whitespace).
        if not re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|0[bB][01]+|[0-9]+|[+*/%~&|^<>() \t-])+', text):
            raise ValueError
        # Reject invalid octal digits (e.g. 08, 09) and >10-digit decimal tokens.
        if re.search(r'\b0[0-7]*[89][0-9]*\b|\b[1-9][0-9]{10,}\b', text):
            raise ValueError
        # Convert C octal literals (00, 01, 077) to Python 0o syntax for ast.parse.
        text = re.sub(r'\b0([0-7]+)\b', lambda m: '0o' + m[1], text)
        return text

    path = []
    if match['referent'] is not None:
        path.extend(('*->' if match['indirect'] else '->', match['referent']))
    for field, arrow_field, index in re.findall(part, match['tail']):
        if field:
            path.append(field)
            continue
        if arrow_field:
            path.extend(('->', arrow_field))
            continue
        index = index.strip()
        try:
            # Fold only metadata using the supported C integer operations.
            # GDB evaluates the original expression and supplies its address.
            normalized = normalize_index_expr(index)
            position = fold(ast.parse(normalized, mode='eval').body)
        except (SyntaxError, ValueError, RecursionError):
            return None
        if position < 0:
            return None
        path.append(position)
    return match['root'] or match['indirect'], tuple(path)


_DWARF_CPP_LANGS = frozenset((0x0004, 0x0019, 0x001a, 0x0021, 0x002a, 0x002b))
_DWARF_C_LANGS = frozenset((0x0001, 0x0002, 0x000c, 0x001d))
_DWARF_SUPPORTED_LANGS = _DWARF_CPP_LANGS | _DWARF_C_LANGS


def dwarf_anonymous_static_bindings(debug, ambiguous):
    """Index exact address-backed variable and member paths for ambiguous types."""
    from elftools.common.exceptions import DWARFError
    from elftools.dwarf.descriptions import describe_form_class
    from elftools.dwarf.dwarf_expr import DWARFExprParser

    aggregates = ('DW_TAG_structure_type', 'DW_TAG_union_type', 'DW_TAG_class_type')

    def storage_shape(type_, *, peel_element_quals=False):
        """Return the element, total size and fixed row-major extents."""
        if type_.tag in aggregates:
            size = type_.attributes.get('DW_AT_byte_size')
            return (type_, size.value, ()) if size is not None and size.value > 0 else None
        if type_.tag != 'DW_TAG_array_type' or type_.cu.header.version not in (2, 3, 4, 5):
            return None
        language = type_.cu.get_top_DIE().attributes.get('DW_AT_language')
        attrs = type_.attributes
        if language is None or language.value not in _DWARF_SUPPORTED_LANGS:
            return None
        if any(attr in attrs for attr in ('DW_AT_byte_stride', 'DW_AT_bit_stride', 'DW_AT_stride_size')):
            return None
        ordering = attrs.get('DW_AT_ordering')
        if ordering is not None and (describe_form_class(ordering.form) != 'constant' or ordering.value != 0):
            return None
        element = type_.get_DIE_from_attribute('DW_AT_type')
        if peel_element_quals:
            seen_q = set()
            while element.tag in ('DW_TAG_const_type', 'DW_TAG_volatile_type') and element.offset not in seen_q:
                seen_q.add(element.offset)
                element = element.get_DIE_from_attribute('DW_AT_type')
        size = element.attributes.get('DW_AT_byte_size')
        if element.tag not in aggregates or size is None or size.value <= 0:
            return None
        counts = []
        for dimension in type_.iter_children():
            bounds = dimension.attributes
            if dimension.tag != 'DW_TAG_subrange_type':
                return None
            if any(attr in bounds for attr in ('DW_AT_byte_stride', 'DW_AT_bit_stride', 'DW_AT_stride_size')):
                return None
            low = bounds.get('DW_AT_lower_bound')
            if low is not None and (describe_form_class(low.form) != 'constant' or low.value != 0):
                return None
            cnt = bounds.get('DW_AT_count')
            high = bounds.get('DW_AT_upper_bound')
            if cnt is not None:
                if describe_form_class(cnt.form) != 'constant' or cnt.value <= 0:
                    return None
                counts.append(cnt.value)
            elif high is not None:
                if describe_form_class(high.form) != 'constant' or high.value < 0:
                    return None
                counts.append(high.value + 1)
            else:
                return None
        if not counts:
            return None
        stride = size.value
        extents = []
        for count in reversed(counts):
            extents.append((count, stride))
            stride *= count
        declared_size = attrs.get('DW_AT_byte_size')
        if stride > 1 << 32 or (declared_size is not None and declared_size.value != stride):
            return None
        return element, stride, tuple(reversed(extents))

    def wrapped_array_shape(type_):
        original = type_
        outer_const = False
        outer_vol = False
        alias = False
        seen = set()
        while type_.tag in ('DW_TAG_const_type', 'DW_TAG_volatile_type') and type_.offset not in seen:
            seen.add(type_.offset)
            if type_.tag == 'DW_TAG_const_type':
                outer_const = True
            else:
                outer_vol = True
            type_ = type_.get_DIE_from_attribute('DW_AT_type')
        if type_.tag == 'DW_TAG_typedef':
            alias = True
            while type_.tag == 'DW_TAG_typedef':
                name = type_.attributes.get('DW_AT_name')
                if (type_.offset in seen or type_.cu.cu_offset != original.cu.cu_offset
                        or name is None or not name.value):
                    return None
                seen.add(type_.offset)
                type_ = type_.get_DIE_from_attribute('DW_AT_type')
            while type_.tag in ('DW_TAG_const_type', 'DW_TAG_volatile_type') and type_.offset not in seen:
                seen.add(type_.offset)
                if type_.tag == 'DW_TAG_const_type':
                    outer_const = True
                else:
                    outer_vol = True
                type_ = type_.get_DIE_from_attribute('DW_AT_type')
        if type_.tag != 'DW_TAG_array_type':
            return None
        element = type_.get_DIE_from_attribute('DW_AT_type')
        inner_const = False
        inner_vol = False
        el_cursor = element
        el_seen = set()
        while el_cursor.tag in ('DW_TAG_const_type', 'DW_TAG_volatile_type') and el_cursor.offset not in el_seen:
            el_seen.add(el_cursor.offset)
            if el_cursor.tag == 'DW_TAG_const_type':
                inner_const = True
            else:
                inner_vol = True
            el_cursor = el_cursor.get_DIE_from_attribute('DW_AT_type')
        if not (outer_const or outer_vol or alias or inner_const or inner_vol):
            return None
        shape = storage_shape(type_, peel_element_quals=inner_const or inner_vol)
        if shape is None:
            return None
        leaf, _, bounds = shape
        if any(die.cu.cu_offset != original.cu.cu_offset for die in (type_, element, leaf)):
            return None
        if outer_vol or inner_vol:
            return (*shape, (len(bounds), alias, outer_const, inner_const, outer_vol, inner_vol))
        return (*shape, (len(bounds), alias, outer_const, inner_const))

    def path_shape(type_):
        shape = storage_shape(type_)
        return (*shape, None) if shape is not None else wrapped_array_shape(type_)

    def member_paths(shape, path=(), displacement=0, bounds=(), ancestors=()):
        element, _, extents, wrappers = shape
        if element.offset in ancestors:
            return
        # One placeholder per dimension keeps metadata independent of array length.
        path += (None,) * len(extents)
        bounds += extents
        if element.offset in ambiguous:
            layout, label = ambiguous[element.offset]
            entry = (displacement, layout, label, bounds)
            yield path, entry if wrappers is None else (*entry, wrappers)
        # Member lookup after indexing uses the aggregate's field declaration.
        # Its wrappers describe the selected field independently of this array.
        size = element.attributes['DW_AT_byte_size'].value
        fields = [field for field in element.iter_children() if field.tag == 'DW_TAG_member']
        names = [field.attributes['DW_AT_name'].value for field in fields if 'DW_AT_name' in field.attributes]
        if len(set(names)) != len(names):
            return
        for field in fields:
            attrs = field.attributes
            if 'DW_AT_bit_size' in attrs or 'DW_AT_name' not in attrs or 'DW_AT_type' not in attrs:
                continue
            spelling = attrs['DW_AT_name'].value.decode('utf-8')
            if not re.fullmatch(r'[A-Za-z_]\w*', spelling):
                continue
            child = field.get_DIE_from_attribute('DW_AT_type')
            child_shape = path_shape(child)
            if child_shape is None:
                continue
            width = child_shape[1]
            offset = dwarf_member_offset(field, element.tag == 'DW_TAG_union_type')
            if offset is not None and 0 <= offset < offset + width <= size:
                yield from member_paths(child_shape, (*path, spelling), displacement + offset, bounds,
                                        (*ancestors, element.offset))

    bindings, record_paths = {}, {}
    for unit in debug.iter_CUs():
        if unit.header.version not in (2, 3, 4, 5):
            continue
        try:
            program = debug.line_program_for_CU(unit)
        except (DWARFError, IndexError, KeyError, ValueError):
            continue
        if program is None:
            continue
        parser = DWARFExprParser(unit.structs)
        for die in unit.iter_DIEs():
            attrs = die.attributes
            location = attrs.get('DW_AT_location')
            if die.tag != 'DW_TAG_variable' or location is None or location.form != 'DW_FORM_exprloc':
                continue
            try:
                ops = parser.parse_expr(location.value)
                if len(ops) != 1 or ops[0].op_name != 'DW_OP_addr' or 'DW_AT_abstract_origin' in attrs:
                    continue
                declared = (die.get_DIE_from_attribute('DW_AT_specification')
                            if 'DW_AT_specification' in attrs else die)
                parent = declared.get_parent()
                declaration = declared.attributes
                if (declared.cu.cu_offset != unit.cu_offset
                        or any(attr in declaration for attr in ('DW_AT_specification', 'DW_AT_abstract_origin'))):
                    continue
                static_member = declared.tag == 'DW_TAG_member'
                if static_member:
                    member_flag = declaration.get('DW_AT_declaration')
                    if (parent.tag not in ('DW_TAG_structure_type', 'DW_TAG_class_type')
                            or member_flag is None or not member_flag.value
                            or any(attr in declaration for attr in (
                                'DW_AT_location', 'DW_AT_data_member_location', 'DW_AT_const_value',
                                'DW_AT_bit_size', 'DW_AT_bit_offset', 'DW_AT_data_bit_offset'))):
                        continue
                elif (declared.tag != 'DW_TAG_variable'
                      or parent.tag not in ('DW_TAG_compile_unit', 'DW_TAG_namespace')):
                    continue
                scope = dwarf_anonymous_scope(parent, True)
                name = declaration['DW_AT_name'].value.decode('utf-8')
                if scope is None or not re.fullmatch(r'[A-Za-z_]\w*', name):
                    continue
                type_ = declared.get_DIE_from_attribute('DW_AT_type')
                if 'DW_AT_type' in attrs:
                    defined_type = die.get_DIE_from_attribute('DW_AT_type')
                    if defined_type.offset != type_.offset:
                        # GCC may omit the declaration's redundant outer
                        # const on an out-of-class array definition.
                        if (not static_member or type_.tag != 'DW_TAG_const_type'
                                or defined_type.tag != 'DW_TAG_array_type'
                                or type_.cu.cu_offset != unit.cu_offset
                                or defined_type.cu.cu_offset != unit.cu_offset
                                or type_.get_DIE_from_attribute('DW_AT_type').offset != defined_type.offset):
                            continue
                        type_ = defined_type
                pointer = type_.tag == 'DW_TAG_pointer_type'
                levels = 0
                if pointer:
                    pointee = type_
                    while pointee.tag == 'DW_TAG_pointer_type' and levels < 2:
                        width = pointee.attributes.get('DW_AT_byte_size')
                        if width is None or width.value != 4 or pointee.cu.cu_offset != unit.cu_offset:
                            break
                        pointee = pointee.get_DIE_from_attribute('DW_AT_type')
                        levels += 1
                    while (pointee.tag in ('DW_TAG_const_type', 'DW_TAG_volatile_type')
                           and pointee.cu.cu_offset == unit.cu_offset):
                        pointee = pointee.get_DIE_from_attribute('DW_AT_type')
                    if pointee.tag not in aggregates or pointee.cu.cu_offset != unit.cu_offset:
                        continue
                    shape = path_shape(pointee)
                else:
                    shape = path_shape(type_)
                if shape is None:
                    continue
                size = 4 if pointer else shape[1]
                # GDB attributes an out-of-class static member to its definition.
                source = attrs if static_member else {}
                line = (source.get('DW_AT_decl_line') or declaration['DW_AT_decl_line']).value
                file_index = (source.get('DW_AT_decl_file') or declaration['DW_AT_decl_file']).value
                file = dwarf_source_path(unit, program, file_index)
                if not file or line <= 0 or size <= 0:
                    continue
                qualified = '::'.join((*scope, name))
                if type_.offset not in record_paths:
                    paths = {}
                    prefix = (('->',) if levels == 1 else ('*->',)) if pointer else ()
                    for path, record in member_paths(shape, prefix):
                        paths[path] = None if path in paths else record
                    record_paths[type_.offset] = {p: record for p, record in paths.items() if record is not None}
                if qualified in bindings:
                    bindings[qualified] = None
                else:
                    entry = (ops[0].args[0], size, ntpath.basename(file), line, record_paths[type_.offset])
                    bindings[qualified] = (*entry, shape[1], levels) if pointer else entry
            except (AttributeError, DWARFError, IndexError, KeyError, RecursionError, TypeError, ValueError):
                continue
    return {name: row for name, row in bindings.items() if row is not None and row[4]}


def dwarf_anonymous_records(path, *, with_statics=False):
    """Read native names and exact static bindings for anonymous records."""
    empty = ({}, {}) if with_statics else {}
    try:
        from elftools.common.exceptions import DWARFError, ELFError
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return empty

    records, identities = {}, {}
    multiple_supported = True
    total = 0
    try:
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            if elf.get_section_by_name('.debug_info') is None:
                return empty
            debug = elf.get_dwarf_info(relocate_dwarf_sections=False, follow_links=False)
            units = list(debug.iter_CUs())
            if elf.get_section_by_name('.debug_types') is not None and hasattr(debug, 'iter_TUs'):
                try:
                    units.extend(debug.iter_TUs())
                except (AttributeError, DWARFError, KeyError, ValueError):
                    pass
            for unit in units:
                unit_attrs = unit.get_top_DIE().attributes
                if (unit.header.version not in (2, 3, 4, 5) or 'DW_AT_dwo_name' in unit_attrs
                        or 'DW_AT_GNU_dwo_name' in unit_attrs):
                    return empty
                language = unit_attrs.get('DW_AT_language')
                language = language.value if language is not None else None
                cpp = language in _DWARF_CPP_LANGS
                c_lang = language in _DWARF_C_LANGS
                scopes, ordinals, allocated = {}, {}, {}
                for die in unit.iter_DIEs():
                    if die.tag not in ('DW_TAG_structure_type', 'DW_TAG_union_type', 'DW_TAG_class_type'):
                        continue
                    attrs = die.attributes
                    name = attrs.get('DW_AT_name')
                    if name is not None and name.value:
                        continue
                    if ('DW_AT_declaration' in attrs or 'DW_AT_specification' in attrs
                            or 'DW_AT_abstract_origin' in attrs or 'DW_AT_byte_size' not in attrs
                            or not ('DW_AT_decl_file' in attrs and 'DW_AT_decl_line' in attrs)):
                        continue
                    parent = die.get_parent()
                    if parent is None:
                        continue
                    scope = dwarf_anonymous_scope(parent, cpp, allocated)
                    if scope is None or scopes.setdefault(scope, parent.offset) != parent.offset:
                        continue
                    # The runtime scope is per CU and per named owner. It
                    # contributes both an ordinal and the original name prefix.
                    ordinal = ordinals.get(parent.offset, 0) + 1
                    ordinals[parent.offset] = ordinal
                    name_path = (*scope, f'__unnamed_type_{ordinal}')
                    allocated[die.offset] = name_path
                    label = '::'.join(name_path)
                    multiple_supported = multiple_supported and (cpp or c_lang)
                    total += 1
                    kind = 'union' if die.tag == 'DW_TAG_union_type' else 'struct'
                    size = attrs['DW_AT_byte_size'].value
                    members = []
                    valid = True
                    for member in die.iter_children():
                        if cpp and member.tag in ('DW_TAG_structure_type', 'DW_TAG_union_type', 'DW_TAG_class_type'):
                            nested_name = member.attributes.get('DW_AT_name')
                            if nested_name is None or not nested_name.value:
                                continue
                        if member.tag == 'DW_TAG_subprogram':
                            continue
                        if member.tag != 'DW_TAG_member' or 'DW_AT_bit_size' in member.attributes:
                            valid = False
                            break
                        if 'DW_AT_name' not in member.attributes:
                            valid = False
                            break
                        field = member.attributes['DW_AT_name'].value.decode('utf-8')
                        offset = dwarf_member_offset(member, kind == 'union')
                        if not field or offset is None or not 0 <= offset < size:
                            valid = False
                            break
                        members.append((field, offset * 8))
                    if not valid or not members:
                        continue
                    layout = (kind, size, tuple(members))
                    # GDB identifies the object file and layout. Equal layouts
                    # within that object provide no reliable definition identity.
                    records[layout] = None if layout in records else label
                    if with_statics:
                        identities[die.offset] = (layout, label)
            if total > 1 and not multiple_supported:
                return empty
            ambiguous = {offset: (layout, label) for offset, (layout, label) in identities.items()
                         if records[layout] is None}
            statics = dwarf_anonymous_static_bindings(debug, ambiguous) if ambiguous else {}
    except (AttributeError, DWARFError, ELFError, IndexError, KeyError, OSError, TypeError, ValueError):
        return empty
    names = {layout: label for layout, label in records.items() if label is not None}
    return (names, statics) if with_statics else names


def watch_integer(value, size, specifier):
    # The Vita Watch formatter's short and long overrides are 16 and 32 bits.
    bits = {'h': 16, 'l': 32}.get(specifier[0], size * 8)
    mask_bits = bits if specifier in WATCH_SIGNED else min(bits, size * 8)
    unsigned = value & ((1 << mask_bits) - 1)
    if specifier in ('b', 'hb', 'lb'):
        return f'0b{unsigned:0{bits}b}'
    if specifier in WATCH_SIGNED:
        return str(unsigned - (1 << bits) if unsigned >= (1 << (bits - 1)) else unsigned)
    if specifier in WATCH_UNSIGNED:
        return str(unsigned)
    if specifier in WATCH_OCTAL:
        return f'0o{unsigned:o}'
    if specifier == 'hr':
        return f'0x{value & 0xffffffff:08X}'
    return f'0x{unsigned:0{bits // 4}{specifier[-1]}}'


def watch_memory_text(address, data, specifier, *, include_address=True):
    address_text = f'0x{address & 0xffffffff:08x} ' if include_address else ''
    if not data:
        return address_text + '<Bad Ptr>'
    width = WATCH_MEMORY_GROUPS[specifier]
    lanes = [data[start:start + width] for start in range(0, len(data) - width + 1, width)] if width else []
    numbers = ' '.join(lane[::-1].hex() for lane in lanes)
    if numbers and include_address:
        numbers = ' ' + numbers
    if specifier in ('m', 'ma'):
        characters = ''.join(watch_cp1252(byte) if byte >= 0x20 else '.' for byte in data)
        return address_text + numbers + ' ' + characters
    if specifier == 'mu':
        characters = ''.join(lane.decode('utf-16-le', errors='replace').replace('\0', '.') for lane in lanes)
        return address_text + numbers + ' ' + characters
    return address_text + numbers


def watch_float_memory_text(address, data, specifier, *, include_address=True):
    prefix = f'0x{address & 0xffffffff:08x} ' if include_address else ''
    if not data:
        return prefix + '<Bad Ptr>'
    layout, precision = WATCH_MEMORY[specifier]
    width = struct.calcsize(layout)
    lanes = []
    scratch = ''
    # The stock renderer reuses one 33-byte buffer. Special values append
    # to it, and the scientific formatter tests capacity before clearing it.
    for offset in range(0, len(data) - width + 1, width):
        lane = data[offset:offset + width]
        special = sdk_float_word_special(int.from_bytes(lane, 'little'), width)
        if special is not None:
            if len(scratch) + len(special) < 33:
                scratch += special
        else:
            value, = struct.unpack(layout, lane)
            text = watch_float(value, precision)
            if 'e' not in text or 32 - len(scratch) >= precision + 3:
                scratch = text
        lanes.append(scratch)
    return prefix + ', '.join(lanes)


def watch_error_table(path):
    """Load named 32-bit results, with optional user-supplied display IDs."""
    codes = {}
    with path.open(encoding='utf-8-sig', newline='') as source:
        reader = csv.reader(source, skipinitialspace=True)
        for fields in reader:
            if not fields:
                continue
            location = f'{path}:{reader.line_num}'
            if len(fields) < 2:
                raise ValueError(f'{location}: Expected VALUE,NAME or DISPLAY_ID,VALUE,NAME')
            display_id, value, name = ((None, *fields) if len(fields) == 2 else fields[:3])
            try:
                code = int(value.strip(), 0)
            except ValueError:
                raise ValueError(f'{location}: Expected a signed or unsigned 32-bit error code') from None
            if not -(1 << 31) <= code < 1 << 32:
                raise ValueError(f'{location}: Expected a signed or unsigned 32-bit error code')
            name = name.strip()
            if not name:
                raise ValueError(f'{location}: Expected an error name')
            item = dict(name=name) if display_id is None else dict(display_id=display_id.strip(), name=name)
            records = codes.setdefault(code & 0xffffffff, [])
            if item not in records:
                records.append(item)
    return codes
