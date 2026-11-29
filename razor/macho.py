"""Executable regions and function symbols from a 32-bit ARM Mach-O."""
from pathlib import Path
import struct

from cpu_archive import Archive, CODE_ARM, CODE_THUMB, CODE_DATA


ARM = 12
MACH_HEADER = struct.Struct('<7I')
SECTION = struct.Struct('<16s16s9I')
NLIST = struct.Struct('<IBBHI')
DATA_IN_CODE = struct.Struct('<IHH')
N_ARM_THUMB_DEF = 0x0008
S_SYMBOL_STUBS = 0x08
S_INSTRUCTIONS = 0x80000400
INDIRECT_SYMBOL_FLAGS = 0xc0000000  # INDIRECT_SYMBOL_LOCAL and INDIRECT_SYMBOL_ABS.


def arm_slice(data):
    magic = data[:4]
    if magic == b'\xce\xfa\xed\xfe':
        return 0, len(data)
    if magic not in (b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf'):
        raise ValueError('Expected a little-endian ARM Mach-O or universal binary')
    row = struct.Struct('>IIQQII' if magic[-1] == 0xbf else '>5I')
    if len(data) < 8:
        raise ValueError('Truncated universal Mach-O header')
    count, = struct.unpack_from('>I', data, 4)
    if count > (len(data) - 8) // row.size:
        raise ValueError('Truncated universal Mach-O architecture table')
    for index in range(count):
        cpu, _, offset, size, *_ = row.unpack_from(data, 8 + index * row.size)
        if cpu == ARM:
            if offset + size > len(data):
                raise ValueError('ARM slice exceeds the Mach-O file')
            return offset, offset + size
    raise ValueError('Universal Mach-O contains no 32-bit ARM slice')


def macho_image(spec):
    path, data, regions, symbols, _ = macho_executable(spec)
    return path, data, regions, symbols


def symbol_name(names, index):
    end = names.find(b'\0', index)
    return names[index:end].decode('utf-8', errors='replace') if end > index else ''


def macho_executable(spec):
    path, sep, address = spec.rpartition('=')
    path = Path(path if sep else spec)
    data = path.read_bytes()
    start, end = arm_slice(data)
    reader = Archive(data, start, end)
    magic, cpu, _, _, count, size, _ = MACH_HEADER.unpack_from(data, reader.skip(MACH_HEADER.size))
    if (magic, cpu) != (0xfeedface, ARM):
        raise ValueError(f'{path}: expected a 32-bit ARM Mach-O')
    commands = Archive(data, reader.position, reader.position + size)
    if commands.end > end or count > size // 8:
        raise ValueError(f'{path}: invalid Mach-O load commands')
    regions, sections, symbols = [], [None], []
    stubs, data_ranges = [], []
    symtab = indirect_symbols = data_in_code = None
    for _ in range(count):
        command, length = commands.unpack('II')
        offset = commands.skip(length - 8)
        entry = Archive(data, offset, commands.position)
        if command == 1:  # LC_SEGMENT
            name, vm, vmsize, offset, length, _, protection, count_sections, _ = entry.unpack('16s8I')
            if length > vmsize or start + offset + length > end:
                raise ValueError(f'{path}: invalid Mach-O segment {name!r}')
            executable = bool(protection & 4 and length)
            if executable:
                regions.append((vm, length, start + offset))
                if offset == 0:
                    data_ranges.append((vm, vm + min(MACH_HEADER.size + size, length)))
            for _ in range(count_sections):
                fields = SECTION.unpack_from(data, entry.skip(SECTION.size))
                begin, section_size, file_offset = fields[2:5]
                flags, first_stub, stub_size = fields[8:11]
                stop = begin + section_size
                is_stub = flags & 0xff == S_SYMBOL_STUBS
                is_code = bool(flags & S_INSTRUCTIONS or is_stub)
                sections.append((begin, stop) if executable and is_code else None)
                if not executable or not section_size:
                    continue
                if is_stub and vm <= begin < stop <= vm + length:
                    if (not stub_size or section_size % stub_size
                            or file_offset != offset + begin - vm):
                        raise ValueError(f'{path}: invalid Mach-O symbol stub layout')
                    stubs.append((begin, stop, start + file_offset, first_stub, stub_size))
                elif not is_code and max(begin, vm) < min(stop, vm + length):
                    data_ranges.append((max(begin, vm), min(stop, vm + length)))
        elif command == 2:  # LC_SYMTAB
            symtab = entry.unpack('4I')
        elif command == 0xb:  # LC_DYSYMTAB
            indirect_symbols = entry.unpack('18I')[12:14]
        elif command == 0x29:  # LC_DATA_IN_CODE
            data_in_code = entry.unpack('II')
    if not regions:
        raise ValueError(f'{path}: no file-backed executable Mach-O segment')
    base = min(virtual for virtual, _, _ in regions)
    delta = int(address, 0) - base if sep else 0
    regions = [(virtual + delta, size, offset) for virtual, size, offset in regions]
    if any(virtual < 0 or virtual + size > 1 << 32 for virtual, size, _ in regions):
        raise ValueError(f'{path}: Mach-O execution address exceeds the address space')
    if symtab is not None:
        offset, count, strings, string_size = symtab
        if start + offset + count * NLIST.size > end or start + strings + string_size > end:
            raise ValueError(f'{path}: invalid Mach-O symbol table')
        symbol_data = memoryview(data)[start + offset:start + offset + count * NLIST.size]
        names = data[start + strings:start + strings + string_size]
        for string_index, kind, index, desc, value in NLIST.iter_unpack(symbol_data):
            if (kind & 0xee) != 0x0e or index >= len(sections) or sections[index] is None:
                continue
            begin, stop = sections[index]
            mode = CODE_THUMB if value & 1 or desc & N_ARM_THUMB_DEF else CODE_ARM
            value &= ~1
            if begin <= value < stop and (name := symbol_name(names, string_index)):
                symbols.append((value + delta, stop + delta, mode, name))
    # Bound address-based symbols by their section and by the next symbol.
    ends = {}
    for value, stop, _, _ in symbols:
        ends[value] = stop
    ordered = sorted(ends)
    for current, following in zip(ordered, ordered[1:]):
        ends[current] = min(ends[current], following)
    instructions = [(value, ends[value], mode) for value, _, mode, _ in symbols]
    instructions.extend((begin + delta, stop + delta, CODE_DATA) for begin, stop in data_ranges)
    functions = [(value, name, ends[value] - value) for value, _, _, name in symbols]
    indirect = None
    if stubs and symtab is not None and indirect_symbols is not None:
        offset, count_indirect = indirect_symbols
        if start + offset + count_indirect * 4 > end:
            raise ValueError(f'{path}: invalid Mach-O indirect symbol table')
        indirect = start + offset
    for begin, stop, file_offset, first_stub, stub_size in stubs:
        count_stubs = (stop - begin) // stub_size
        if indirect is not None and first_stub + count_stubs > count_indirect:
            raise ValueError(f'{path}: Mach-O symbol stubs exceed the indirect symbol table')
        for slot in range(count_stubs):
            address = begin + delta + slot * stub_size
            if stub_size == 4:
                opcode, = struct.unpack_from('<I', data, file_offset + slot * stub_size)
                if opcode & 0xff7ff000 == 0xe51ff000:  # A32 LDR PC, [PC, #+/-imm12].
                    instructions.append((address, address + stub_size, CODE_ARM))
            if indirect is not None and address not in ends:
                index, = struct.unpack_from('<I', data, indirect + (first_stub + slot) * 4)
                if index & INDIRECT_SYMBOL_FLAGS:
                    continue
                if index >= len(symbol_data) // NLIST.size:
                    raise ValueError(f'{path}: invalid Mach-O indirect symbol index')
                string_index, = struct.unpack_from('<I', symbol_data, index * NLIST.size)
                if name := symbol_name(names, string_index):
                    # The stub transfers to the imported body. A sized stub
                    # symbol changes the stock Occam call-graph boundaries.
                    functions.append((address, name, 0))
    if data_in_code is not None:
        offset, size = data_in_code
        if start + offset + size > end or size % DATA_IN_CODE.size:
            raise ValueError(f'{path}: invalid Mach-O data-in-code table')
        entries = memoryview(data)[start + offset:start + offset + size]
        for offset, length, _ in DATA_IN_CODE.iter_unpack(entries):
            if start + offset + length > end:
                raise ValueError(f'{path}: Mach-O data-in-code entry exceeds the slice')
            for address, region_size, file_offset in regions:
                begin = start + offset - file_offset
                if 0 <= begin and begin + length <= region_size:
                    instructions.append((address + begin, address + begin + length, CODE_DATA))
                    break
    return path, data, regions, functions, instructions
