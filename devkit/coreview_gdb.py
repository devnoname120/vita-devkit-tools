"""Structured source, frame and value queries for the offline Core View."""
from bisect import bisect_left
import csv
import json
import math
import ntpath
import posixpath
import re
import struct


RESULT = '__PSP2COREVIEW_QUERY__'
MAX_STACK_FRAMES = 1024
MAX_PROPERTY_CHILDREN = 64
WATCH_FLOAT = {'f': 8, 'e': 8, 'g': 8, 'hf': 4, 'he': 4, 'hg': 4}
WATCH_INT_HEX = {'x', 'X', 'hx', 'hX', 'lx', 'lX'}
WATCH_SIGNED = {'d', 'i', 'hi', 'li'}
WATCH_UNSIGNED = {'u', 'hu', 'lu'}
WATCH_OCTAL = {'o', 'ho', 'lo'}
WATCH_INTEGER = {'b', 'hb', 'lb', 'hr'} | WATCH_INT_HEX | WATCH_SIGNED | WATCH_UNSIGNED | WATCH_OCTAL
WATCH_ENUM_FORMAT = {'i', 'u', 'x'}
WATCH_MEMORY = {'mf16': ('<8e', 4), 'mf32': ('<4f', 8), 'mf64': ('<2d', 16)}
WATCH_MEMORY_GROUPS = {'m': 1, 'ma': 0, 'mw': 2, 'md': 4, 'mq': 8, 'mu': 2}
WATCH_STRING = {'sej': 'euc_jp', 'ssj': 'shift_jis', 's': 'utf-8', 's8': 'utf-8'}


def gdb_symbol_file(path, destination):
    """Give GDB a private copy of an SNC ELF with redundant debug RELA omitted."""
    from parse_core import Elf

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
    remove = []
    for index, rel in enumerate(sections[1:], 1):
        named_debug = rel.name.startswith(('.rela.debug_', '.rel.debug_'))
        linked_debug = (rel.kind in (4, 9) and 0 < rel.info < len(sections)
                        and sections[rel.info].name.startswith(('.debug_', '.zdebug_')))
        if not named_debug and not linked_debug:
            continue
        if (rel.kind != 4 or rel.flags or rel.entry_size != 12 or rel.size % 12
                or not 0 < rel.info < len(sections) or not 0 < rel.link < len(sections)):
            return path
        target, syms = sections[rel.info], sections[rel.link]
        if (not named_debug or rel.name != '.rela' + target.name or target.kind != 1 or target.flags & 0x802
                or syms.kind != 2 or syms.entry_size != 16 or syms.size % 16):
            return path

        # In a linked SNC file, ABS32 refers to a section-relative symbol.
        # Only omit a table if every field already contains its linked result.
        relocations = memoryview(elf.data)[rel.offset:rel.offset + rel.size]
        for offset, info, addend in struct.iter_unpack('<IIi', relocations):
            symbol = info >> 8
            if info & 0xff != 2 or offset + 4 > target.size or symbol >= syms.size // 16:
                return path
            value, owner = struct.unpack_from('<I6xH', elf.data, syms.offset + symbol * 16 + 4)
            if not 0 < owner < len(sections):
                return path
            resolved = (sections[owner].address + value + addend) & 0xffffffff
            if struct.unpack_from('<I', elf.data, target.offset + offset)[0] != resolved:
                return path
        remove.append(index)
    if not remove:
        return path

    data = bytearray(elf.data)
    for index in remove:
        start = table + index * 40
        data[start:start + 40] = bytes(40)
    destination.write_bytes(data)
    return destination


GDB_QUERY = '''
import gdb
import json

CHARACTER_TYPES = ('char', 'signed char', 'unsigned char')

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

def property_keys(value):
    type_ = value.type.strip_typedefs()
    if request.get('sdk_text'):
        target = sdk_record_target(value)
        if target is not None:
            type_ = target.strip_typedefs()
    if type_.code == gdb.TYPE_CODE_ARRAY:
        first, last = type_.range()
        return range(first, last + 1)
    if type_.code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
        return [field for field in type_.fields() if field.name is not None]
    if type_.code == gdb.TYPE_CODE_PTR and type_.target().strip_typedefs().code not in (
            gdb.TYPE_CODE_VOID, gdb.TYPE_CODE_FUNC):
        return (None,)
    return ()

def child_value(value, keys, index, depth):
    field = keys[index]
    if field is None:
        name = '*'
    elif isinstance(field, int):
        name = '[' + str(field) + ']'
    else:
        name = field.name
    try:
        if request.get('sdk_text') and (field is None or isinstance(field, int)):
            container = value.type.strip_typedefs()
            target = container.target()
            wide = sdk_wchar_type(target)
            scalar_type = target.strip_typedefs()
            numeric = field is None and not wide and sdk_integral_type(scalar_type)
            indirect = field is None and sdk_indirect_target(value) is not None
            width = 2 if wide else 0
            if numeric or indirect:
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
                    type_name = str(target).replace(' *', '*') if indirect else str(target)
                    return dict(name=name, type=type_name, index=index, address=None, value=text,
                                available=False, child_count=0, children=[])
        if field is not None and not isinstance(field, int) and request.get('sdk_text'):
            target = sdk_record_target(value)
            if target is not None:
                pointee = saved_record_pointee(value, target, int(value))
                if pointee is None:
                    missing = sdk_record_presentation(None, request.get('radix', 10), 0, missing_type=field.type)
                    type_name, text = missing or (str(field.type), 'Error fetching value from target.')
                    return dict(name=name, type=type_name, index=index, address=None, value=text,
                                available=False, child_count=0, children=[])
                value = pointee
        child = value.dereference() if field is None else value[field]
        info = value_details(name, child, depth)
    except gdb.error as error:
        info = dict(name=name, value=None, available=False, error=str(error))
    return dict(info, index=index)

def sdk_integral_value(value, radix):
    number = int(value)
    if radix != 16:
        return str(number)
    size = value.type.sizeof
    return f'0x{number & ((1 << (size * 8)) - 1):0{size * 2}x}'

def sdk_integral_type(type_):
    return type_.code == gdb.TYPE_CODE_INT and type_.sizeof in (2, 4, 8)

def sdk_array_preview(value, radix, capacity=None):
    address = value.address
    if address is None:
        return None
    prefix = f'0x{int(address):08x} {{'
    # The stock evaluator reserves three characters from its 150-character array budget.
    budget = 147 if capacity is None else min(147, capacity - len(prefix) - 1)
    if budget < 3:
        return None
    items = []
    used = 0
    first, last = value.type.strip_typedefs().range()
    for index in range(first, last + 1):
        available = budget - used - (2 if items else 0)
        if available < 1:
            break
        child = value[index]
        if child.type.strip_typedefs().code == gdb.TYPE_CODE_ARRAY:
            text = sdk_array_preview(child, radix, available)
        else:
            text = sdk_integral_value(child, radix)
        if text is None or len(text) > available:
            break
        used += len(text) + (2 if items else 0)
        items.append(text)
    else:
        return prefix + ', '.join(items) + '}'
    while items and used + 5 > budget:
        used -= len(items.pop()) + (2 if items else 0)
    items.append('...')
    return prefix + ', '.join(items) + '}'

def sdk_integral_presentation(value, radix):
    type_ = value.type.strip_typedefs()
    if sdk_integral_type(type_):
        return str(value.type), sdk_integral_value(value, radix)
    pointer = type_.code == gdb.TYPE_CODE_PTR
    target = type_.target().strip_typedefs() if pointer else type_
    if pointer and sdk_integral_type(target):
        name = str(value.type).replace(' *', '*')
        address = int(value)
        prefix = f'0x{address:08x}'
        if address == 0:
            return name, prefix + ' <Bad Ptr>'
        limit = saved_memory_limit(address)
        if limit is None or address + target.sizeof > limit:
            return name, prefix
        try:
            preview = sdk_integral_value(value.dereference(), radix)
        except gdb.MemoryError:
            return name, prefix
        return name, prefix + ' {' + preview + '}'
    if target.code != gdb.TYPE_CODE_ARRAY:
        return None
    element = target
    while element.code == gdb.TYPE_CODE_ARRAY:
        element = element.target().strip_typedefs()
    if not sdk_integral_type(element):
        return None
    try:
        preview = sdk_array_preview(value.dereference() if pointer else value, radix)
    except gdb.MemoryError:
        return None
    if preview is None:
        return None
    return str(value.type).replace(' [', '[').replace(' (*)', '(*)'), preview

def sdk_enum_presentation(value, radix, specifier=None):
    type_ = value.type.strip_typedefs()
    if type_.code != gdb.TYPE_CODE_ENUM or type_.sizeof not in (2, 4) or not type_.tag:
        return None
    number = int(value)
    if not 0 <= number < 1 << 32:
        return None

    def numeric(bits):
        if specifier == 'x' or (specifier is None and radix == 16):
            return f'0x{bits:08x}'
        if specifier == 'i' and bits >= 1 << 31:
            bits -= 1 << 32
        return str(bits)

    enumerators = {}
    for field in type_.fields():
        enumerators.setdefault(field.enumval, field.name)
    exact = enumerators.get(number)
    text = numeric(number)
    if number == 0:
        return str(value.type), f'{exact} ({text})' if exact else text
    if number & (number - 1) == 0:
        return str(value.type), f'{exact or ""} ({text})'

    # Stock Watch visits single-bit enumerators in ascending bit order and
    # renders all remaining bits together in the requested radix.
    names = []
    pending = remainder = number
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
    if remainder != number:
        mask += f' ({text})'
    return str(value.type), mask

def saved_memory_limit(address):
    return next((end for start, end in request.get('saved_ranges', ()) if start <= address < end), None)

def sdk_boolean_presentation(value, number_only):
    type_ = value.type.strip_typedefs()
    if type_.code != getattr(gdb, 'TYPE_CODE_BOOL', None) or type_.sizeof != 1:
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
    # GDB can normalize bool before converting it to an integer. Only a saved
    # backing byte can justify displaying a noncanonical representation.
    number = data[0] if len(data) == 1 else int(bool(int(value)))
    if number > 1:
        text = str(number) if number_only else f'true ({number})'
    else:
        text = 'true' if number else 'false'
    return str(value.type), text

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
    bits = int.from_bytes(content, 'little')
    fraction_width, exponent_width = (23, 8) if width == 4 else (52, 11)
    exponent_mask = ((1 << exponent_width) - 1) << fraction_width
    if bits & exponent_mask != exponent_mask:
        return None
    fraction = bits & ((1 << fraction_width) - 1)
    if fraction:
        return 'QNaN' if fraction & (1 << (fraction_width - 1)) else 'SNaN'
    return '-INF' if bits >> (width * 8 - 1) else '+INF'

def sdk_wchar_type(type_):
    unqualified = type_.unqualified()
    return (unqualified.name == 'wchar_t' and unqualified.sizeof == 2
            and unqualified.strip_typedefs().code == gdb.TYPE_CODE_INT)

def sdk_wchar_presentation(value, radix):
    type_ = value.type.strip_typedefs()
    pointer = type_.code == gdb.TYPE_CODE_PTR
    array = type_.code == gdb.TYPE_CODE_ARRAY
    element = type_.target() if pointer or array else value.type
    if not sdk_wchar_type(element):
        return None
    name = str(value.type).replace(' *', '*').replace(' [', '[')
    if not pointer and not array:
        unit = int(value) & 0xffff
        signed = unit - 0x10000 if unit & 0x8000 else unit
        text = f'0x{unit:04X}' if radix == 16 else str(signed)
        if unit:
            glyph = unit.to_bytes(2, 'little').decode('utf-16-le', errors='replace')
            text += f" L'{glyph}'"
        return name, text

    address = int(value) if pointer else value.address
    if address is None:
        return None
    address = int(address)
    prefix = f'0x{address:08x}'
    if pointer and address == 0:
        return name, prefix + ' <Bad Ptr>'
    limit = saved_memory_limit(address)
    if limit is None:
        return name, prefix
    # The preview holds at most 200 complete UTF-16 units and respects the
    # declared extent of an array as well as the captured address interval.
    max_bytes = 200 * 2
    extent = min(limit - address, max_bytes, type_.sizeof if array else max_bytes) & ~1
    if extent < 2:
        return name, prefix
    try:
        data = bytes(gdb.selected_inferior().read_memory(address, extent))
    except gdb.MemoryError:
        return name, prefix
    nul = next((i for i in range(0, len(data), 2) if data[i:i + 2] == bytes(2)), None)
    text = data[:nul].decode('utf-16-le', errors='replace')
    return name, prefix + ' "' + text + ('"' if nul is not None else '...')

def sdk_character_presentation(value, radix):
    type_ = value.type.strip_typedefs()
    pointer = type_.code == gdb.TYPE_CODE_PTR
    array = type_.code == gdb.TYPE_CODE_ARRAY
    element = type_.target().strip_typedefs() if pointer or array else type_
    name = element.unqualified().name
    if pointer and element.code == gdb.TYPE_CODE_VOID:
        return str(value.type).replace(' *', '*'), f'0x{int(value):08x}'
    if name not in CHARACTER_TYPES:
        return None
    type_name = str(value.type)
    if name == 'signed char':
        type_name = type_name.replace('signed char', 'char', 1)
    if not pointer and not array:
        byte = int(value) & 0xff
        signed = byte - 256 if byte >= 0x80 and character_signed(element) else byte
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
    address = f'0x{number:08x}'
    if pointer and number == 0:
        return type_name, address + ' <Bad Ptr>'
    limit = saved_memory_limit(number)
    if limit is None:
        return type_name, address
    extent = type_.sizeof if array else 200
    if extent is None or extent <= 0:
        return type_name, address
    # The stock byte-string preview copies up to 200 bytes and adds a closing
    # quote only when it finds a terminator inside the selected saved span.
    try:
        data = bytes(gdb.selected_inferior().read_memory(number, min(limit - number, extent, 200)))
        content, terminator, _ = data.partition(bytes(1))
        text = content.decode('utf-8', errors='replace')
    except gdb.MemoryError:
        return type_name, address
    return type_name, address + ' "' + text + ('"' if terminator else '...')

def sdk_value_presentation(value, radix, depth=0, *, number_only=False):
    return (sdk_boolean_presentation(value, number_only) or sdk_wchar_presentation(value, radix)
            or sdk_integral_presentation(value, radix)
            or sdk_character_presentation(value, radix)
            or sdk_record_presentation(value, radix, depth))

def sdk_indirect_target(value):
    outer = value.type.strip_typedefs()
    if outer.code != gdb.TYPE_CODE_PTR:
        return None
    pointer = outer.target().strip_typedefs()
    if pointer.code != gdb.TYPE_CODE_PTR or pointer.sizeof != 4:
        return None
    element = pointer.target().strip_typedefs()
    if (element.code == gdb.TYPE_CODE_VOID or element.unqualified().name in CHARACTER_TYPES
            or sdk_integral_type(element)):
        return pointer
    return None

def sdk_indirect_pointer_presentation(value, pointer, radix):
    address = int(value)
    prefix = f'0x{address:08x}'
    name = str(value.type).replace(' *', '*')
    if address == 0:
        return name, prefix + ' <Bad Ptr>'
    limit = saved_memory_limit(address)
    if limit is None or address + pointer.sizeof > limit:
        return name, prefix
    try:
        # Use the established leaf formatter once. The type guard excludes a
        # deeper pointer chain and all reads use captured address intervals.
        nested = sdk_value_presentation(value.dereference(), radix)
    except gdb.MemoryError:
        return name, prefix
    if nested is not None:
        prefix += ' {' + nested[1] + '}'
    return name, prefix

def sdk_indirect_hex_preview(value):
    pointer = sdk_indirect_target(value)
    if pointer is None or pointer.target().strip_typedefs().unqualified().name not in CHARACTER_TYPES:
        return False
    if value.is_optimized_out or getattr(value, 'is_unavailable', False):
        return False
    address = int(value)
    limit = saved_memory_limit(address) if address else None
    return limit is not None and address + pointer.sizeof <= limit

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
        # Stock displays the evaluated prototype, even when an explicit cast
        # supplies different parameters from the function's symbol.
        parts = []
        for parameter in prototype.fields():
            spelling = str(parameter.type)
            if parameter.type.strip_typedefs().code == gdb.TYPE_CODE_PTR:
                spelling = spelling.replace(' *', '*')
            parts.append(spelling)
        if str(prototype).endswith('...)'):
            parts.append('...')
        parameters = ', '.join(parts) or 'void'
        declarator = ' (*)(' if pointer else ' ('
        prefix = str(prototype.target()) + declarator
        if row['type'].startswith(prefix):
            row['type'] = prefix + parameters + ')'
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
    for field in fields:
        member_type = field.type.strip_typedefs()
        if field.bitsize or getattr(field, 'bitpos', None) != 0 or member_type.sizeof > record.sizeof:
            return False
        if member_type.code == gdb.TYPE_CODE_INT and member_type.sizeof in (4, 8):
            continue
        if member_type.code != gdb.TYPE_CODE_STRUCT:
            return False
        for child in member_type.fields():
            child_type = child.type.strip_typedefs()
            position = getattr(child, 'bitpos', None)
            if (child.name is None or child.bitsize or position is None or position < 0 or position % 8
                    or child_type.code != gdb.TYPE_CODE_INT or child_type.sizeof not in (4, 8)
                    or position // 8 + child_type.sizeof > member_type.sizeof):
                return False
    return True

def sdk_record_name(type_, record):
    name = str(type_)
    keyword = 'union ' if record.code == gdb.TYPE_CODE_UNION else 'struct '
    if name.startswith((keyword, 'const ' + keyword, 'volatile ' + keyword,
                        'const volatile ' + keyword, 'volatile const ' + keyword)):
        return name.replace(keyword, '', 1)
    return name

def saved_record_pointee(value, target, address):
    size = target.sizeof
    limit = saved_memory_limit(address) if address else None
    if size is None or size <= 0 or limit is None or address + size > limit:
        return None
    try:
        return value.dereference()
    except gdb.MemoryError:
        return None

def sdk_record_pointer_presentation(value, target, radix):
    address = int(value)
    pointee = saved_record_pointee(value, target, address)
    preview = sdk_record_presentation(pointee, radix, 0, missing_type=target)
    name = sdk_record_name(value.type, target.strip_typedefs()).replace(' *', '*')
    text = f'0x{address:08x}'
    if preview is not None:
        text += ' ' + preview[1]
    return name, text

def sdk_record_presentation(value, radix, depth, *, missing_type=None):
    type_ = value.type if value is not None else missing_type
    record = type_.strip_typedefs()
    is_union = record.code == gdb.TYPE_CODE_UNION
    if record.code != gdb.TYPE_CODE_STRUCT and not is_union:
        return None
    fields = record.fields()
    if not fields or len(fields) > max_property_children or any(field.name is None for field in fields):
        return None
    if is_union and value is not None and not sdk_union_members_fit(value, record, fields):
        return None
    type_name = sdk_record_name(type_, record)
    if depth > 2:
        return type_name, '{...}'
    parts = []
    budget = 149  # Stock reserves three of 150 bytes for the wrapper and emits two braces.
    used = 4  # Opening and closing braces, each with its space.
    try:
        for field in fields:
            if used + len(field.name.encode('utf-8')) + 1 > budget:
                break
            if field.bitsize:
                element = field.type.strip_typedefs()
                word, shift = divmod(field.bitpos, 32)
                if (element.code != gdb.TYPE_CODE_INT or element.sizeof != 4 or word < 0
                        or shift + field.bitsize > 32 or (word + 1) * 4 > record.sizeof):
                    return None
            if value is None:
                presentation = sdk_record_presentation(None, radix, depth + 1, missing_type=field.type)
                presentation = presentation or (None, '???')
            else:
                presentation = sdk_value_presentation(value[field], radix, depth + 1)
            if presentation is None:
                return None
            part = f'{field.name}={presentation[1]}'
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

def sdk_unexpanded_address(value):
    type_ = value.type.strip_typedefs()
    if type_.code == gdb.TYPE_CODE_PTR:
        element = type_.target().strip_typedefs().unqualified()
        if element.code == gdb.TYPE_CODE_FUNC:
            return None
        target = sdk_record_target(value)
        name = sdk_record_name(value.type, target.strip_typedefs()) if target is not None else str(value.type)
        address = int(value)
    elif type_.code == gdb.TYPE_CODE_ARRAY and value.address is not None:
        element = type_.target().strip_typedefs().unqualified()
        name, address = str(value.type), int(value.address)
    else:
        return None
    name = name.replace(' *', '*').replace(' [', '[').replace(' (*)', '(*)')
    if element.name == 'signed char':
        name = name.replace('signed char', 'char', 1)
    return name, f'0x{address:08x}'

def value_details(name, value, depth, *, render=True, no_auto_expand=False):
    keys = property_keys(value)
    result = dict(name=name, type=str(value.type), address=None, children=[], child_count=len(keys))
    if value.is_optimized_out or getattr(value, 'is_unavailable', False):
        result.update(value=None, available=False)
        return result
    try:
        address = value.address
    except gdb.error:
        address = None
    if address is not None:
        result['address'] = int(address)
    if not render:
        result.update(value=None, available=True)
        return result
    radix = request.get('radix', 10)
    enum_format = request.get('enum_format')
    sdk = None
    if request.get('sdk_text') or enum_format:
        sdk = sdk_unexpanded_address(value) if no_auto_expand else None
        sdk = sdk or sdk_enum_presentation(value, radix, enum_format)
        if sdk is not None and enum_format:
            result['enum_formatted'] = True
        elif sdk is None and request.get('sdk_text'):
            sdk = sdk_value_presentation(value, radix, number_only=no_auto_expand)
            if sdk is None:
                target = sdk_record_target(value)
                if target is not None:
                    sdk = sdk_record_pointer_presentation(value, target, radix)
                else:
                    pointer = sdk_indirect_target(value)
                    if pointer is not None:
                        sdk = sdk_indirect_pointer_presentation(value, pointer, radix)
    if sdk is not None:
        result.update(type=sdk[0], value=sdk[1], available=True)
    else:
        try:
            options = {'format': 'x'} if radix == 16 else {}
            result.update(value=value.format_string(raw=True, max_elements=16, **options), available=True)
        except AttributeError:
            if radix == 16:
                raise gdb.GdbError('This GDB does not support hexadecimal value formatting')
            result.update(value=str(value), available=True)
    if depth:
        result['children'] = [child_value(value, keys, index, depth - 1)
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

def watch_string_value(name, value, wide=False):
    result = value_details(name, value, 0, render=False)
    if not result['available']:
        return result
    type_ = value.type.strip_typedefs()
    if type_.code not in (gdb.TYPE_CODE_ARRAY, gdb.TYPE_CODE_PTR):
        if wide:
            raise gdb.GdbError('The wide Watch format requires a saved 16-bit pointer or array')
        result.update(scalar=int(value), character_signed=character_signed(type_))
        return result
    target = type_.target()
    element = target.strip_typedefs().unqualified()
    if wide:
        if element.sizeof != 2 or element.name != 'unsigned short':
            raise gdb.GdbError('The wide Watch format requires a saved unsigned 16-bit pointer or array')
    elif element.sizeof != 1 or element.name not in CHARACTER_TYPES:
        raise gdb.GdbError('The UTF-8 Watch format requires a character pointer or array')
    if type_.code == gdb.TYPE_CODE_ARRAY:
        extent = int(type_.sizeof)
        address = result['address']
        if address is None:
            if wide:
                raise gdb.GdbError('The wide Watch array requires a saved address')
            # GDB can supply a debugger-owned literal without a saved address.
            text = value.string(encoding='utf-8', errors='replace', length=extent)
            result.update(value=text.partition(chr(0))[0], child_count=0)
            return result
        first_index = type_.range()[0]
    else:
        address, extent, first_index = int(value), None, None
    result.update(string_address=address, string_extent=extent, first_index=first_index,
                  character_signed=character_signed(target), character_type=str(target))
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
        value = gdb.parse_and_eval(expr)
        if mode in ('watch-utf8', 'watch-utf16'):
            data = watch_string_value(expr, value, wide=mode == 'watch-utf16')
        elif mode == 'value':
            indirect_hex = request.get('indirect_hex') and sdk_indirect_hex_preview(value)
            if indirect_hex:
                request['sdk_text'] = True
            data = value_details(expr, value, 1 if indirect_hex else request['depth'],
                                 no_auto_expand=request.get('no_auto_expand', False))
            scalar = request.get('scalar')
            if indirect_hex:
                data['indirect_formatted'] = True
            elif scalar and data['available'] and not data.get('enum_formatted'):
                if scalar == 'signed_integer' and value.type.strip_typedefs().unqualified().name == 'char':
                    # The stock evaluator promotes plain char as signed.
                    value = value.cast(gdb.lookup_type('signed char'))
                type_ = value.type.strip_typedefs()
                if scalar == 'character_or_pointer' and type_.code != gdb.TYPE_CODE_PTR:
                    if (type_.code not in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_CHAR)
                            or value.type.unqualified().name in ('wchar_t', '_Wchart')):
                        raise gdb.GdbError('Expected a narrow character value, integer or saved string pointer')
                    data['character_signed'] = character_signed(value.type)
                if scalar == 'float' and type_.code != gdb.TYPE_CODE_FLT:
                    if type_.code != gdb.TYPE_CODE_INT or type_.sizeof not in (2, 4, 8):
                        raise gdb.GdbError('Expected a floating-point value or a 16-, 32-, or 64-bit integer bit pattern')
                    data.update(scalar=int(value), float_bits=True)
                else:
                    data['scalar'] = float(value) if scalar == 'float' else int(value)
                data['byte_size'] = int(value.type.sizeof)
                data['pointer'] = type_.code == gdb.TYPE_CODE_PTR
                if scalar == 'character':
                    data['character_signed'] = character_signed(value.type)
            elif request.get('sdk_text') and data['available']:
                type_ = value.type.strip_typedefs()
                if type_.code in (gdb.TYPE_CODE_FUNC, gdb.TYPE_CODE_PTR):
                    sdk_function_reference(value, type_, data)
                elif type_.code == gdb.TYPE_CODE_FLT and type_.sizeof in (4, 8):
                    width = int(type_.sizeof)
                    # Preserve the original NaN kind before converting through
                    # a Python float, which may quiet a signaling NaN.
                    special = sdk_saved_float_special(data['address'], width)
                    if special is not None:
                        data['value'] = special
                    else:
                        number = float(value)
                        if -float('inf') < number < float('inf'):
                            data['sdk_float'] = (number, width)
        else:
            keys = property_keys(value)
            first = request['first']
            if mode == 'child':
                select_item(keys, first, 'property child')
                data = child_value(value, keys, first, 1)
            else:
                if not 0 <= first <= len(keys):
                    raise gdb.GdbError('Unavailable property child index ' + str(first))
                stop = min(first + request['count'], len(keys))
                data = dict(count=len(keys), first=first, children=[
                    child_value(value, keys, index, 0) for index in range(first, stop)])
    response = dict(data=data)
except (gdb.error, RuntimeError, TypeError, ValueError) as error:
    response = dict(error=str(error))
print(result_marker + json.dumps(response, ensure_ascii=True))
'''


def command(mode, **fields):
    request = {'mode': mode, **fields}
    script = (f'request = {request!r}\nresult_marker = {RESULT!r}\n'
              f'max_stack_frames = {MAX_STACK_FRAMES}\nmax_property_children = {MAX_PROPERTY_CHILDREN}\n') + GDB_QUERY
    return f'python exec({script!r})'


def result(output):
    record = next((line for line in output.splitlines() if line.startswith(RESULT)), None)
    if record is None:
        raise ValueError('GDB did not produce structured debugger data')
    value = json.loads(record[len(RESULT):])
    if 'error' in value:
        raise ValueError(value['error'])
    data = value['data']
    if isinstance(data, dict) and 'sdk_float' in data:
        number, width = data.pop('sdk_float')
        # The stock implicit display uses the fixed/scientific formatter
        # with 9 or 17 significant digits, independent of the integer radix.
        data['value'] = watch_float(number, {4: 8, 8: 16}[width], 'f')
    return data


def watch_expression(expression, *, sdk_text=False):
    text, _, suffix = expression.rpartition(',')
    suffix = suffix.strip()
    if suffix not in WATCH_INT_HEX:
        suffix = suffix.lower()
    if text and (suffix in WATCH_INTEGER or suffix in WATCH_FLOAT or (sdk_text and suffix == 'su')
                 or suffix in WATCH_MEMORY or suffix in WATCH_MEMORY_GROUPS or suffix in WATCH_STRING
                 or suffix in ('c', 'stacktrace')):
        return text.rstrip(), suffix
    return expression, None


def dwarf_line_intervals(program):
    previous = None
    for entry in program.get_entries() if program is not None else ():
        state = entry.state
        if state is None:
            continue
        if previous is not None and previous.address < state.address:
            yield previous, state.address
        previous = None if state.end_sequence else state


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
                if program is None or program.header.version not in (2, 3, 4):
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
    try:
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            if elf['e_type'] != 0xfe04 or elf.get_section_by_name('.debug_info') is None:
                return {}
            debug = elf.get_dwarf_info(relocate_dwarf_sections=False, follow_links=False)
            for unit in debug.iter_CUs():
                program = debug.line_program_for_CU(unit)
                if program is None or program.header.version not in (2, 3, 4):
                    continue
                direct = {pc: (state.file, state.line) for state, end in dwarf_line_intervals(program)
                          for pc in addresses[bisect_left(addresses, state.address):bisect_left(addresses, end)]}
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
                        candidates = {(file, line) for start, file, line in active
                                      if has_inline_child or (older and pc == start)}
                    else:
                        candidates = {direct[pc]}
                    for file, line in candidates:
                        filename = dwarf_source_path(unit, program, file)
                        if line and filename and filename.replace('\\', '/').rsplit('/', 1)[-1] == basename:
                            matches[index].add((filename, line))
    except (AttributeError, DWARFError, ELFError, IndexError, KeyError, OSError, TypeError, ValueError):
        return {}
    return {index: dict(filename=filename, line=line) for index, choices in matches.items() if len(choices) == 1
            for filename, line in choices}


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
                    name = attrs.get('DW_AT_name')
                    if bounds is None or name is None:
                        continue
                    start, end = bounds
                    if not start <= pc < end:
                        continue
                    linkage = attrs.get('DW_AT_linkage_name') or attrs.get('DW_AT_MIPS_linkage_name')
                    if linkage is not None and linkage.value != name.value:
                        continue
                    signature = parameters
                    if signature is None:
                        types = []
                        for param in die.iter_children():
                            if param.tag == 'DW_TAG_unspecified_parameters':
                                types.append('...')
                            elif param.tag == 'DW_TAG_formal_parameter' and 'DW_AT_artificial' not in param.attributes:
                                if 'DW_AT_type' not in param.attributes:
                                    return None
                                types.append(describe_cpp_datatype(param))
                        signature = ', '.join(types) or 'void'
                    declaration = f"{name.value.decode('utf-8', 'replace')}({signature})"
                    # The literal address decides whether the stock entry branch runs.
                    if not include_line or address == start:
                        return declaration
                    line = watch_source_line(debug.line_program_for_CU(unit), pc)
                    return f'{declaration} Line {line}' if line is not None else None
    except (AttributeError, DWARFError, ELFError, IndexError, KeyError, OSError, TypeError, ValueError):
        return None
    return None


def watch_integer(value, size, specifier):
    # The Vita Watch formatter's short and long overrides are 16 and 32 bits.
    bits = {'h': 16, 'l': 32}.get(specifier[0], size * 8)
    if specifier in WATCH_UNSIGNED or specifier in WATCH_OCTAL:
        # These overrides zero-extend a narrower source, even if it is signed.
        bits = min(bits, size * 8)
    unsigned = value & ((1 << bits) - 1)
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


def watch_memory_text(address, data, specifier):
    address_text = f'0x{address & 0xffffffff:08x} '
    if not data:
        return address_text + '<Bad Ptr>'
    width = WATCH_MEMORY_GROUPS[specifier]
    lanes = [data[start:start + width] for start in range(0, len(data) - width + 1, width)] if width else []
    numbers = ''.join(' ' + lane[::-1].hex() for lane in lanes)
    if specifier in ('m', 'ma'):
        characters = ''.join(watch_cp1252(byte) if byte >= 0x20 else '.' for byte in data)
        return address_text + numbers + ' ' + characters
    if specifier == 'mu':
        characters = ''.join(lane.decode('utf-16-le', errors='replace').replace('\0', '.') for lane in lanes)
        return address_text + numbers + ' ' + characters
    return address_text + numbers


def sdk_error_table(path):
    """Read the SDK Error Code Viewer table without installing the viewer."""
    codes = {}
    with path.open(encoding='utf-8-sig', newline='') as source:
        for fields in csv.reader(source, skipinitialspace=True):
            if not fields:
                continue
            if len(fields) < 3 or re.fullmatch(r'0[xX][0-9a-fA-F]{8}', fields[1].strip()) is None:
                raise ValueError(f'Invalid SDK error table row: {fields}')
            display_id, value, name = (item.strip() for item in fields[:3])
            item = dict(display_id=display_id, name=name)
            records = codes.setdefault(int(value, 16), [])
            if item not in records:
                records.append(item)
    return codes


def watch_float(value, precision, specifier='hf'):
    if math.isnan(value):
        return 'QNaN'
    if math.isinf(value):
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
