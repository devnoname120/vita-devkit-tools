"""Structural analysis of little-endian SGX USSE programs."""
from bisect import bisect_right
from collections import Counter
import struct


INSTRUCTION = struct.Struct('<II')
PHASE_MASK = 0xff700000
PHASE_OPCODE = 0xfa400000
PROGRAM_TRAILER = 0xdeadc0de
DIRECT_PROGRAM = 0xa50c0001
LINKED_PROGRAM = 0xa50c0002
FAMILIES = {
    0x00: 'VMAD2', 0x01: 'V32NMAD', 0x02: 'V16NMAD', 0x03: 'VMAD/VDP',
    0x06: 'VCOMP', 0x07: 'VMOV', 0x08: 'VPCK', 0x09: 'VTST', 0x0f: 'VTSTMSK',
    0x10: 'SOP2', 0x11: 'SOP3', 0x12: 'SOP2M', 0x13: 'I8MAD', 0x14: 'I16MAD',
    0x15: 'I32MAD', 0x19: 'I8MAD2', 0x1a: 'I32MAD2', 0x1c: 'SMP',
    0x1d: 'buffer_load_or_store', 0x1e: 'buffer_load_or_store', 0x1f: 'special',
}


def is_phase(high):
    return (high & PHASE_MASK) == PHASE_OPCODE


def is_absolute_branch(high):
    # The flow-control branch encoding with the relative selector clear.
    return high & 0xf87001c0 == 0xf8000000


def is_direct_absolute_branch(low, high):
    return high & 0xf87801c0 == 0xf8000000 and not low & ~0xfffff


def is_link_save(low, high):
    return high & ~0x07080803 == 0xf8000100 and not low & ~0x0fe00000


def is_link_restore(low, high):
    return high & ~0x07020800 == 0xf80000c0 and not low & ~0xc0003f80


def is_extended_moe(high):
    return high & 0xf8700000 == 0xf8500000


def phase_target(low, high):
    if high & 0x40000 and ((high >> 8) & 7) != 7:
        return low & 0xfffff
    return None


def is_immediate_phase(high):
    return high & 0xfff40000 == 0xfa440000


def instruction_ends(high):
    if not high & 0x40000:
        return False
    family = high >> 27
    if family != 31:
        return family in (3, 6, 7, 8, 10, 11, 12, 13, 14, 16, 17, 18, 19, 20, 22, 23, 24, 25)
    kind = (high >> 20) & 3
    return (kind == 3 or (kind == 2 and (high >> 24) & 7 in (3, 4)) or
            (kind == 0 and high & 0x1c0 == 0x140))


def captured_program(data, entry):
    """Find the native compiled range and optional GXM trailer from its PDS launch."""
    if not 0 <= entry <= len(data) - INSTRUCTION.size or entry % INSTRUCTION.size:
        raise ValueError('USSE entry lies outside its captured allocation')

    def relative_branch(low, high):
        if high & 0xf83001c0 != 0xf8000040:
            return None
        return ((low & 0xfffff) ^ 0x80000) - 0x80000

    def scan(start, end, minimum, next_pc, detect_phase):
        found_phase = False
        for address in range(start, end, INSTRUCTION.size):
            low, high = INSTRUCTION.unpack_from(data, address)
            jump = relative_branch(low, high)
            if jump is not None:
                target = address + jump * INSTRUCTION.size
                minimum, next_pc = min(minimum, target), max(next_pc, target)
            if detect_phase and is_immediate_phase(high) and (high >> 8) & 7 == 7:
                found_phase = True
        return minimum, next_pc, found_phase

    minimum = first_checked = next_checked = pc = entry
    found_phase = False
    while 0 <= minimum <= pc <= len(data) - INSTRUCTION.size:
        if minimum < first_checked:
            start, end = minimum, first_checked
            first_checked = minimum
            minimum, pc, _ = scan(start, end, minimum, pc, False)
            continue
        if next_checked < pc:
            start, next_checked = next_checked, pc
            minimum, pc, crossed_phase = scan(start, next_checked, minimum, pc, True)
            found_phase |= crossed_phase
            continue
        low, high = INSTRUCTION.unpack_from(data, pc)
        jump = relative_branch(low, high)
        next_checked = pc + INSTRUCTION.size
        if jump is not None:
            target = pc + jump * INSTRUCTION.size
            minimum, pc = min(minimum, target), max(next_checked, target)
            continue
        if is_immediate_phase(high) and (high >> 8) & 7 == 7:
            found_phase = True
        elif found_phase and instruction_ends(high):
            trailer = None
            if next_checked + 16 <= len(data):
                magic, source, program, kind = struct.unpack_from('<4I', data, next_checked)
                if magic == PROGRAM_TRAILER and kind in (DIRECT_PROGRAM, LINKED_PROGRAM):
                    trailer = program, source if kind == LINKED_PROGRAM else None
            return minimum, next_checked, trailer
        pc = next_checked
    raise ValueError('USSE program has no reachable end in its captured allocation')


def captured_shader(memory, pages, launch):
    page, pc = launch & 15, (launch >> 1) & 0x7ffff8
    if page >= len(pages) or not pages[page]:
        raise ValueError(f'USSE page {page} is missing from the scene')
    address = pages[page] + pc
    cpu = memory.cpu_address(address, 8)
    index = bisect_right(memory.starts, cpu) - 1
    if index < 0 or memory.ranges[index][1] <= cpu:
        raise ValueError(f'USSE code at {address:#010x} is missing from the scene')
    low, high, _ = memory.ranges[index]
    # Keep the scan inside the capture section, mapped range and USSE page.
    mapped = [(start, start + length) for gpu, start, length in memory.mappings
              if gpu <= address < gpu + length and start + address - gpu == cpu]
    low = max(low, min(start for start, _ in mapped), cpu - pc)
    high = min(high, max(end for _, end in mapped), cpu - pc + 0x800000)
    low += (cpu - low) % 8
    data = memory.read_cpu(low, high - low)
    start, end, trailer = captured_program(data, cpu - low)
    return address, address + low + start - cpu, data[start:end], trailer


def prepare_for_timing(data, entry_word=0):
    """Remove compiler setup instructions as PSP2Razor does before analysis."""
    setup = struct.pack('<6I', 0xa00c0000, 0x48830282, 0xa0000000, 0xe9833084, 0, 0xf9200000)
    extended = INSTRUCTION.pack(0, 0xf8000940) + setup
    flush = INSTRUCTION.pack(0, 0xf8040140)
    ignored = INSTRUCTION.pack(0xfffff, 0xfa440200)

    code = bytearray(data)
    offset = 4 * entry_word
    if offset + INSTRUCTION.size <= len(code):
        if is_immediate_phase(INSTRUCTION.unpack_from(code, offset)[1]):
            offset += INSTRUCTION.size
        for prologue in (setup, extended):
            if code.startswith(prologue, offset):
                end = offset + len(prologue)
                if code.startswith(flush, end):
                    end += len(flush)
                code[offset:end] = ignored * ((end - offset) // INSTRUCTION.size)
                break

    entered_phase = False
    for index in range(0, len(code), INSTRUCTION.size):
        _, high = INSTRUCTION.unpack_from(code, index)
        entered_phase |= is_immediate_phase(high) and (high >> 8) & 7 != 2
        if entered_phase and instruction_ends(high):
            # After the end flag, the host looks ahead at most two instructions.
            after_end = index + INSTRUCTION.size
            following = after_end + INSTRUCTION.size
            if (following + INSTRUCTION.size <= len(code) and
                    is_immediate_phase(INSTRUCTION.unpack_from(code, following)[1])):
                code[after_end:following] = ignored
            break
    return bytes(code)


def vertex_output_stores(instance_pa, vertex_pa, vertices_per_instance, output_words):
    """Encode the SGX543 vertex export sequence from PSP2Razor 1044CEB0."""
    if (not 0 <= instance_pa < 128 or not 0 <= vertex_pa < 128 or
            not 0 < vertices_per_instance <= 0xffffffff or not 0 < output_words <= 128):
        raise ValueError('Vertex output does not fit the USSE instruction fields')

    def limm(temp, value):
        return ((temp << 21) | (value & 0x1fffff),
                0xfca00002 | ((value >> 21) & 31) << 4 | (value >> 26) << 12)

    # Form the flat vertex index in r1. The two I32MAD2 operations
    # account for the low and high halves of the multiply.
    instructions = [
        limm(1, vertices_per_instance),
        (0xa0000080 | instance_pa | vertex_pa << 14, 0xd0800006),
        (0xa0600080 | vertex_pa << 14, 0xd0900006),
        limm(1, 4 * output_words),
    ]
    address_offset = len(instructions) * INSTRUCTION.size
    instructions.extend((
        limm(0, 0),                    # Relocated result base, biased by the first index.
        (0xa000c080, 0xd0800006),        # Byte address from the flat index and result stride.
        (0xa040c080, 0xd0900006),
    ))
    # Store each output register at its word offset relative to r0.
    instructions.extend((0x90000000 | (0x100 | word) << 7 | word, 0xf0a20004)
                        for word in range(output_words))
    return b''.join(INSTRUCTION.pack(lo, hi) for lo, hi in instructions), address_offset


def analyze(data):
    """Report stored instruction families and phase scheduling fields."""
    counts = Counter()
    phases = []
    for index, (low, high) in enumerate(INSTRUCTION.iter_unpack(data)):
        if is_phase(high):
            counts['PHAS'] += 1
            phases.append(dict(instruction=index, immediate=bool(high & 0x40000),
                               ends_thread=bool(high & 0x80000), wait_condition=(high >> 8) & 7,
                               temporary_count_code=high & 255, next_page_instruction=phase_target(low, high)))
        else:
            family = high >> 27
            counts[FAMILIES.get(family, f'opcode_{family:#04x}')] += 1
    return dict(instruction_families=dict(counts), phase_instructions=phases)
