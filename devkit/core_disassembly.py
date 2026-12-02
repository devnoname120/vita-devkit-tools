"""A saved Core View instruction cursor over captured or matching ELF bytes."""

from bisect import bisect_right
from collections import defaultdict, deque
from dataclasses import dataclass
from itertools import chain
import struct

from arm_step import NOP_ENCODINGS
from core_bridge import Elf


ELF_SYMBOL = struct.Struct('<IIIBBH')
MAPPING_SYMBOLS = {b'$a': 'arm', b'$t': 'thumb', b'$d': 'data'}
MAX_INSTRUCTIONS = 4096
IMPORT_SECTIONS = ('.vitalink.fstubs.', '.text.fstubs.')
IMPORT_SLOT = struct.Struct('<4I')


@dataclass(frozen=True)
class CodeRange:
    start: int
    end: int
    mode: str


def patched_import_slot(code):
    if code is None:
        return False
    first, second, third, pad = IMPORT_SLOT.unpack(code)
    if pad != 0:
        return False
    if first & 0xfff0f000 == 0xe300c000:  # movw ip, immediate
        return ((second == 0xef000000 and third == 0xe12fff1e)  # svc 0; bx lr
                or (second & 0xfff0f000 == 0xe340c000 and third == 0xe12fff1c))  # movt ip; bx ip
    # The unresolved ARM import uses sub ip, pc, #8; mov pc, #0; nop.
    return (first, second, third) == (0xe24fc008, 0xe3a0f000, 0xe1a00000)


def elf_code_ranges(elf, *, mapping_only=False):
    """Yield sections' EABI ARM, Thumb and literal-data address ranges."""
    sections = [None, *elf.sections.values()]
    maps, functions = defaultdict(dict), defaultdict(dict)
    for name in ('.symtab', '.dynsym'):
        table = elf.sections.get(name)
        if table is None:
            continue
        if not 0 < table.link < len(sections) or table.entry_size != ELF_SYMBOL.size or table.size % ELF_SYMBOL.size:
            raise ValueError(f'{elf.path}: invalid {name} for code mapping')
        strings = sections[table.link]
        names = elf.extent(strings.offset, strings.size, 'symbol names')
        entries = elf.extent(table.offset, table.size, name)
        for offset, raw_address, size, info, _, index in ELF_SYMBOL.iter_unpack(entries):
            kind = info & 15
            if mapping_only and info != 0:  # EABI mapping symbols are local STT_NOTYPE symbols.
                continue
            if kind not in (0, 2) or not 0 < index < len(sections):
                continue
            section = sections[index]
            if not section.flags & 4:
                continue
            address = raw_address & ~1 if kind == 2 else raw_address
            if not section.address <= address < section.address + section.size:
                continue
            if kind == 2:
                functions[index].setdefault(address, (size, 'thumb' if raw_address & 1 else 'arm'))
            else:
                end = names.find(b'\0', offset)
                mode = MAPPING_SYMBOLS.get(names[offset:end].split(b'.', 1)[0]) if end > offset else None
                if mode is not None:
                    existing = maps[index].get(address)
                    if mapping_only and existing is not None and existing != (0, mode):
                        mode = None
                    maps[index][address] = (0, mode)

    for index in sorted(maps.keys() | functions.keys()):
        section = sections[index]
        entries = sorted((maps[index] or functions[index]).items())
        ends = [address for address, _ in entries[1:]] + [section.address + section.size]
        for (start, (size, mode)), end in zip(entries, ends):
            if mode is not None:
                yield CodeRange(start, min(end, start + size) if size else end, mode)


class CodeMemory:
    def __init__(self, core, symbols, *, mapping_only=False, loaded_symbols=()):
        self.core = core
        self.mapping_only = mapping_only
        self.files = []
        self.ranges = []
        self.imports = {}

        def parse_elf(path):
            with path.open('rb') as stream:
                header = stream.read(18)
            if len(header) != 18:
                raise ValueError(f'{path}: incomplete ELF header')
            return Elf(path, struct.unpack_from('<H', header, 16)[0])

        for elf, layout in chain(((parse_elf(path), layout) for path, layout in symbols), loaded_symbols):
            ranges = list(elf_code_ranges(elf, mapping_only=mapping_only))
            for start, end, bias in layout.ranges:
                load = next((seg for seg in elf.loads if seg.address == start + bias and seg.flags & 1), None)
                if load is None or not load.filesz:
                    continue
                end = min(start + load.filesz, end)
                data = memoryview(elf.data)[load.offset:load.offset + end - start]
                self.files.append((start, end, data))
                for region in ranges:
                    if start <= region.start - bias < end:
                        self.ranges.append(CodeRange(region.start - bias, min(end, region.end - bias), region.mode))
                if mapping_only:
                    continue
                for section in elf.sections.values():
                    address = section.address - bias
                    if (not section.name.startswith(IMPORT_SECTIONS) or address % IMPORT_SLOT.size
                            or not start <= address < address + section.size <= end):
                        continue
                    limit = address + section.size - IMPORT_SLOT.size + 1
                    for slot in range(address, limit, IMPORT_SLOT.size):
                        if patched_import_slot(core.read(slot, IMPORT_SLOT.size)):
                            # The loader replaces the link-time NIDs with three ARM words.
                            self.imports[slot] = CodeRange(slot, slot + 12, 'arm')
        self.ranges.sort(key=lambda region: region.start)
        self.starts = [region.start for region in self.ranges]
        self.previous_ends = []
        if mapping_only:
            limit = 0
            for region in self.ranges:
                self.previous_ends.append(limit)
                limit = max(limit, region.end)

    def region(self, address):
        slot = address & ~(IMPORT_SLOT.size - 1)
        if slot in self.imports:
            region = self.imports[slot]
            return region if address < region.end else CodeRange(region.end, slot + IMPORT_SLOT.size, 'data')
        index = bisect_right(self.starts, address) - 1
        if index >= 0 and address < self.ranges[index].end:
            if self.mapping_only and address < self.previous_ends[index]:
                return None
            return self.ranges[index]
        return None

    def captured_range_end(self, address):
        limit = max((segment.address + len(segment.data) for segment in self.core.segments
                     if segment.address <= address < segment.address + len(segment.data)), default=address)
        if limit == address:
            limit = max((end for start, end, _ in self.files if start <= address < end), default=address)
        index = bisect_right(self.starts, address)
        return min(limit, self.starts[index]) if index < len(self.starts) else limit

    def read(self, address, size):
        saved = self.core.read(address, size)
        if saved is not None:
            return saved, 'dump'
        parts = [self.core.read(address + offset, 1) for offset in range(size)]
        if all(part is not None for part in parts):
            return b''.join(parts), 'dump'
        for start, end, data in self.files:
            if start <= address and address + size <= end:
                code = bytes(data[address - start:address - start + size])
                if any(part is not None and part[0] != byte for part, byte in zip(parts, code)):
                    raise ValueError(f'Partial dump bytes disagree with the symbol ELF at {address:#010x}')
                return code, 'symbol ELF'
        raise ValueError(f'Instruction bytes unavailable at {address:#010x}')


class DisassemblyStream:
    def __init__(self, memory, address, mode=None, *, fetch=None):
        if not 0 <= address <= 0xffffffff:
            raise ValueError('Expected a 32-bit instruction address')
        if address & 1:
            if mode == 'arm':
                raise ValueError('An odd instruction address selects Thumb')
            mode = 'thumb'
        self.address = address & ~1
        self.memory = memory
        self.fetch = memory.read if fetch is None else fetch
        self.fallback = None
        region = memory.region(self.address)
        if region is None and mode and not getattr(memory, 'mapping_only', False):
            # A saved PC or explicit mode establishes the forward anchor.
            self.fallback = CodeRange(self.address, memory.captured_range_end(self.address), mode)
        elif region is not None and mode and mode != region.mode:
            raise ValueError(f'Instruction mode conflicts with ELF mapping at {self.address:#010x}')
        region = self.code_region(self.address)
        if region.mode == 'thumb':
            self.thumb_predecessors(region, self.address, 0)
        self.instruction(self.address, region)
        try:
            import capstone
        except ImportError as error:
            raise ValueError('Structured disassembly requires the Capstone Python package') from error
        self.engines = {name: capstone.Cs(capstone.CS_ARCH_ARM, code) for name, code in
                        (('arm', capstone.CS_MODE_ARM), ('thumb', capstone.CS_MODE_THUMB))}

    def code_region(self, address):
        region = self.memory.region(address)
        if region is None and self.fallback and self.fallback.start <= address < self.fallback.end:
            region = self.fallback
        if region is None:
            raise ValueError(f'No proven code range at {address:#010x}')
        if region.mode == 'data':
            raise ValueError(f'ELF mapping identifies literal data at {address:#010x}')
        return region

    def instruction(self, address, region):
        size = 2 if region.mode == 'thumb' else 4
        if address % size:
            raise ValueError(f'Unaligned {region.mode} instruction at {address:#010x}')
        if address < region.start or address + size > region.end:
            raise ValueError(f'Incomplete instruction at {address:#010x}')
        data, source = self.fetch(address, size)
        if size == 2 and data[1] & 0xf8 in (0xe8, 0xf0, 0xf8):
            if address + 4 > region.end:
                raise ValueError(f'Incomplete Thumb-2 instruction at {address:#010x}')
            data, source = self.fetch(address, 4)
        return data, source

    def thumb_predecessors(self, region, address, count):
        previous = deque(maxlen=count)
        cursor = region.start
        while cursor < address:
            previous.append(cursor)
            data, _ = self.instruction(cursor, region)
            cursor += len(data)
        if cursor != address:
            raise ValueError(f'{address:#010x} is inside a Thumb-2 instruction')
        return previous

    def move_backwards(self, count):
        self.check_count(count)
        remaining, cursor = count, self.address
        while remaining:
            try:
                region = self.code_region(cursor - 1)
                if region.mode == 'thumb':
                    previous = self.thumb_predecessors(region, cursor, remaining)
                    cursor, moved = previous[0], len(previous)
                else:
                    cursor, moved = cursor - 4, 1
                    self.instruction(cursor, region)
                remaining -= moved
            except ValueError as error:
                raise ValueError(f'Cannot move back {count} instructions from {self.address:#010x}: {error}') from error
        self.address = cursor
        return cursor

    def move_forwards(self, count):
        self.check_count(count)
        cursor = self.address
        try:
            for _ in range(count):
                data, _ = self.instruction(cursor, self.code_region(cursor))
                cursor += len(data)
        except ValueError as error:
            raise ValueError(f'Cannot move forward {count} instructions from {self.address:#010x}: {error}') from error
        self.address = cursor
        return cursor

    @staticmethod
    def check_count(count):
        if not 0 <= count <= MAX_INSTRUCTIONS:
            raise ValueError(f'Instruction count must be between 0 and {MAX_INSTRUCTIONS}')

    def read(self, count):
        self.check_count(count)
        start = self.address
        rows, stop = [], None
        for _ in range(count):
            address = self.address
            try:
                region = self.code_region(address)
                data, source = self.instruction(address, region)
            except ValueError as error:
                stop = str(error)
                break
            decoded = next(self.engines[region.mode].disasm(data, address, count=1), None)
            opcode, operands = ('<undecoded>', '') if decoded is None else (decoded.mnemonic, decoded.op_str)
            rows.append(dict(address=address, opcode=opcode, operands=operands, size=len(data),
                             bytes=data.hex(), mode=region.mode, source=source))
            self.address += len(data)
        return dict(address=start, next_address=self.address, instructions=rows, stop=stop)


def captured_nop_plan(core, symbols, address, count=1):
    """Plan NOP encodings for bytes present in the dump and its matching ELF."""
    DisassemblyStream.check_count(count)
    memory = CodeMemory(core, symbols if count else (), mapping_only=True)
    return verified_nop_plan(memory, address, count, memory.core.read, source='dump')


def verified_nop_plan(memory, address, count, read, *, source):
    """Determine NOP encodings using matching ELF ranges and observed bytes."""
    DisassemblyStream.check_count(count)
    if not 0 <= address <= 0xffffffff:
        raise ValueError('Expected a 32-bit instruction address')
    begin = address & ~1
    if count == 0:
        return dict(address=begin, end=begin, bytes=0, instructions=[], original_hex='', replacement_hex='')
    if not memory.mapping_only:
        raise ValueError('NOP planning requires verified ELF mapping symbols')
    spans = [entry for entry in memory.files if entry[0] <= begin < entry[1]]
    if len(spans) != 1:
        raise ValueError(f'No unique executable ELF segment at {begin:#010x}')
    span, = spans
    start, end, linked = span

    def fetch(at, size):
        if not start <= at < at + size <= end:
            raise ValueError(f'Instruction leaves the selected executable ELF segment at {at:#010x}')
        if any(other is not span and other[0] < at + size and at < other[1] for other in memory.files):
            raise ValueError(f'Overlapping executable ELF segments at {at:#010x}')
        code = read(at, size)
        if code is None:
            parts = [read(at + offset, 1) for offset in range(size)]
            if any(part is None for part in parts):
                raise ValueError(f'Incomplete {kind} instruction bytes at {at:#010x}')
            code = b''.join(parts)
        if len(code) != size:
            raise ValueError(f'Incomplete {kind} instruction bytes at {at:#010x}')
        if code != linked[at - start:at + size - start]:
            raise ValueError(f'{kind.capitalize()} instruction bytes disagree with the symbol ELF at {at:#010x}')
        return code, source

    kind = 'saved' if source == 'dump' else 'live'
    stream = DisassemblyStream(memory, address, fetch=fetch)
    report = stream.read(count)
    if report['stop'] is not None:
        raise ValueError(report['stop'])
    rows = report['instructions']
    for row in rows:
        if row['opcode'] == '<undecoded>':
            raise ValueError(f"Cannot decode saved instruction at {row['address']:#010x}")
        row['replacement'] = NOP_ENCODINGS[row['mode'] == 'thumb', row['size']].hex()
    return dict(address=begin, end=stream.address, bytes=stream.address - begin, instructions=rows,
                original_hex=''.join(row['bytes'] for row in rows),
                replacement_hex=''.join(row['replacement'] for row in rows))
