"""Read-only GDB contexts and unwind information from a saved Vita core."""

from bisect import bisect_right
from hashlib import sha256
from pathlib import Path
import struct
import sys

from gdb_bridge import MAX_PACKET, REGISTERS, Remote, target_description


def prel31(address, word):
    offset = word & 0x7fffffff
    return address + offset - (0x80000000 if offset & 0x40000000 else 0)


def contains_code(module, start, end):
    return any(segment['attributes'] & 1 and segment['start'] <= start < end
               <= segment['start'] + segment['size'] for segment in module['segments'])


def saved_ehabi_entries(core, module, addresses):
    unwind = module.get('unwind', {})
    exidx_start, exidx_end = unwind.get('exidx_start', 0), unwind.get('exidx_end', 0)
    extab_start, extab_end = unwind.get('extab_start', 0), unwind.get('extab_end', 0)
    if not 0 < exidx_start < exidx_end <= 1 << 32:
        return None
    if exidx_start % 4 or (exidx_end - exidx_start) % 8:
        return None
    data = core.read(exidx_start, exidx_end - exidx_start)
    if data is None:
        return None
    entries = [(prel31(exidx_start + i * 8, offset), opcode)
               for i, (offset, opcode) in enumerate(struct.iter_unpack('<II', data))]
    starts = [start & ~1 for start, _ in entries]
    if any(a >= b for a, b in zip(starts, starts[1:])):
        return None
    matched = []
    for address in addresses:
        index = bisect_right(starts, address) - 1
        if not 0 <= index < len(entries) - 1:
            return None
        if not contains_code(module, starts[index], starts[index + 1]):
            return None
        start, opcode = entries[index]
        if opcode & 0x80000000:
            # An inline recipe needs only the captured EXIDX entry.
            encoding = opcode.to_bytes(4, 'big')
        elif opcode not in (0, 1):
            if extab_start % 4 or not 0 < extab_start < extab_end <= 1 << 32:
                return None
            extab = prel31(exidx_start + index * 8 + 4, opcode)
            if extab % 4 or not extab_start <= extab < extab + 8 <= extab_end:
                return None
            words = core.read(extab, 8)
            if words is None:
                return None
            encoding = struct.pack('>II', *struct.unpack('<II', words))
        else:
            return None
        matched.append((start, encoding))
    return matched


def saved_caller_pop(encoding, sp, r7):
    # The short contiguous-pop form consumes saved registers directly at SP.
    if len(encoding) == 4 and encoding[0] == 0x80 and encoding[1] & 0xf8 == 0xa8:
        if encoding[2:] == b'\xb0\xb0' and not sp & 3:
            return sp, tuple(f'r{i}' for i in range(4, 5 + (encoding[1] & 7))) + ('lr',)
        return None
    # The other supported forms adjust VSP before restoring an integer mask.
    if len(encoding) == 8 and encoding[:3] == b'\x81\x01\x97' and encoding[6:] == b'\xb0\xb0':
        base = r7
        adjustment, bank, mask = encoding[3:6]
    elif len(encoding) == 4 and encoding[0] == 0x80:
        base = sp
        adjustment, bank, mask = encoding[1:]
    else:
        return None
    if base & 3 or base < sp or adjustment >= 0x40:
        return None
    if bank != 0x84:
        if len(encoding) != 4 or bank & 0xf8 != 0xa8 or mask != 0xb0:
            return None
        mask = (1 << ((bank & 7) + 1)) - 1
    names = tuple(f'r{i + 4}' for i in range(8) if mask & 1 << i) + ('lr',)
    return base + 4 * (adjustment + 1), names


def read_saved_register_pop(core, sp, stack_end, saved):
    if saved is None:
        return None
    pop, names = saved
    cfa = pop + len(names) * 4
    if not sp <= pop < cfa <= stack_end:
        return None
    words = core.read(pop, cfa - pop)
    if words is None:
        return None
    restored = dict(zip(names, struct.unpack('<' + 'I' * len(names), words)))
    return cfa, restored


def saved_caller_rule(core, module, pc, sp, stack_end, r7):
    entries = saved_ehabi_entries(core, module, (pc,))
    if entries is None:
        return None
    _, encoding = entries[0]
    saved = saved_caller_pop(encoding, sp, r7)
    popped = read_saved_register_pop(core, sp, stack_end, saved)
    if popped is None:
        return None
    cfa, restored = popped
    return pc, sp, cfa, cfa, restored


def has_terminal_exidx_entry(core, module, pc):
    unwind = module.get('unwind', {})
    start, end = unwind.get('exidx_start', 0), unwind.get('exidx_end', 0)
    extab_start = unwind.get('extab_start')
    if (not 0 < start < end <= 1 << 32 or start & 3 or end - start != 8
            or extab_start is None or extab_start != unwind.get('extab_end')):
        return False
    entry = core.read(start, 8)
    if entry is None:
        return False
    offset, opcode = struct.unpack('<II', entry)
    return opcode == 1 and contains_code(module, pc, prel31(start, offset) & ~1)


def saved_wait_unwind_rules(core, modules, thread):
    """Recover a captured wait wrapper and its caller's DWARF frame base."""
    registers = thread.get('registers')
    if not registers or len(registers['r']) != 16:
        return None
    sp, link, pc = registers['r'][13:16]
    stack_base, stack_size = thread.get('stack_base', 0), thread.get('stack_size', 0)
    stack_end = stack_base + stack_size
    if not link & 1 or sp & 3 or not 0 < stack_base <= sp < sp + 8 <= stack_end <= 1 << 32:
        return None

    def executable_module(address):
        instruction = address & ~1
        width = 2 if address & 1 else 4
        if not instruction or instruction % width:
            return None
        matches = [module for module in modules if contains_code(module, instruction, instruction + width)]
        return matches[0] if len(matches) == 1 else None

    current_pc, link_pc = pc & ~1, link & ~1
    wait = executable_module(current_pc | bool(registers['cpsr'] & 32))
    if wait is None or executable_module(link) is not wait:
        return None
    entries = saved_ehabi_entries(core, wait, (current_pc, link_pc))
    if entries is None:
        return None
    (current, entering), (resumed, leaving) = entries
    # The initial finish preserves SP and LR. The Thumb wrapper either
    # restores low integer registers and LR or adjusts SP and restores a
    # contiguous register range.
    if current == resumed or entering != bytes.fromhex('80 b0 b0 b0') or not resumed & 1:
        return None
    r7 = registers['r'][7]
    if leaving[:3] == b'\x81\x01\xb1' and leaving[4:] == b'\x84\x00\xb0\xb0':
        mask = leaving[3]
        if not 0 < mask < 16:
            return None
        saved = sp, tuple(f'r{i}' for i in range(4) if mask & 1 << i) + ('lr',)
    elif len(leaving) == 4 and leaving[0] == 0x80 and leaving[2] & 0xf8 == 0xa8:
        saved = saved_caller_pop(leaving, sp, r7)
    else:
        return None
    wrapper = read_saved_register_pop(core, sp, stack_end, saved)
    if wrapper is None:
        return None
    caller_sp, wrapper_registers = wrapper
    caller = wrapper_registers['lr']
    caller_pc = caller & ~1
    caller_module = executable_module(caller)
    if caller_module is None or caller_pc in (current_pc, link_pc):
        return None
    # A symbol file can name a function whose instructions were omitted from
    # the dump. In that case GDB's prologue heuristic can compute incorrect
    # variable addresses. Require the caller's recorded CFA recipe as well.
    r7 = wrapper_registers.get('r7', r7)
    first = saved_caller_rule(core, caller_module, caller_pc, caller_sp, stack_end, r7)
    wrapper_rule = (link_pc, sp, sp, caller_sp, wrapper_registers)
    if first is None:
        # A complete terminal-only EXIDX table can coexist with linked
        # DWARF frame data. Recover the wrapper, with no guessed caller CFA.
        if core.read(link_pc, 2) is None and has_terminal_exidx_entry(core, caller_module, caller_pc):
            return (wrapper_rule,)
        return None
    _, _, cfa, _, restored = first
    older = restored['lr']
    older_pc = older & ~1
    older_module = executable_module(older)
    seen = (current_pc, link_pc, caller_pc)
    if older_module is None or older_pc in seen:
        return None
    rules = (wrapper_rule, first)
    # A nested runtime wrapper can also be missing its instruction bytes.
    # Use its captured recipe before returning control to the GDB unwinder.
    continuation = saved_caller_rule(core, older_module, older_pc, cfa, stack_end, restored.get('r7', r7))
    if continuation is not None:
        next_link = continuation[-1]['lr']
        if (next_link & ~1) not in (*seen, older_pc) and executable_module(next_link) is not None:
            rules += (continuation,)
    return rules


SAVED_WAIT_UNWINDER = r'''
try:
    import gdb.unwinder
except ImportError:
    pass
else:
    class SavedWaitFrameId:
        def __init__(self, sp, pc):
            self.sp, self.pc = sp, pc

    class SavedWaitUnwinder(gdb.unwinder.Unwinder):
        def __init__(self):
            super().__init__('captured-wait-unwind')

        def __call__(self, frame):
            pc = frame.read_register('pc')
            sp = frame.read_register('sp')
            rule = saved_wait_rules.get((int(pc) & ~1, int(sp)))
            if rule is None:
                return None
            frame_base, caller_sp, registers = rule
            caller = registers['lr']
            info = frame.create_unwind_info(SavedWaitFrameId(gdb.Value(frame_base).cast(sp.type), pc))
            for name in preserved_registers:
                try:
                    saved = frame.read_register(name)
                    if name in registers:
                        saved = gdb.Value(registers[name]).cast(saved.type)
                    elif name == 'cpsr':
                        saved = gdb.Value((int(saved) & ~32) | ((caller & 1) << 5)).cast(saved.type)
                    info.add_saved_register(name, saved)
                except (gdb.error, ValueError):
                    pass
            info.add_saved_register('sp', gdb.Value(caller_sp).cast(sp.type))
            info.add_saved_register('pc', gdb.Value(caller & ~1).cast(pc.type))
            info.add_saved_register('lr', gdb.Value(caller).cast(frame.read_register('lr').type))
            return info

    gdb.unwinder.register_unwinder(None, SavedWaitUnwinder(), replace=True)
'''


def saved_wait_unwind_command(core, modules, thread, unwind_code=()):
    rules = saved_wait_unwind_rules(core, modules, thread)
    if rules is None:
        return None
    if len(rules) == 1:
        # GDB needs the caller's instruction probe to select its DWARF
        # unwinder. The private view contains only exact approved ELF bytes.
        pc = rules[0][-1]['lr'] & ~1
        if not all(core.read(address, 1) is not None or any(
                part.address <= address < part.address + len(part.data) for part in unwind_code)
                   for address in range(pc, pc + 4)):
            return None
    rules_by_frame = {(pc, sp): (base, caller_sp, saved) for pc, sp, base, caller_sp, saved in rules}
    registers = [name for name, *_ in REGISTERS if name not in ('pc', 'sp', 'lr')]
    script = f'saved_wait_rules = {rules_by_frame!r}\npreserved_registers = {registers!r}\n' + SAVED_WAIT_UNWINDER
    return f'python exec({script!r})'


def saved_registers(fiber):
    if fiber['state'] != 2 or not fiber['sp'] or not fiber['lr']:
        raise ValueError('The fiber has no saved suspended context')
    return {
        **{f'r{i}': value for i, value in enumerate(fiber['r4_r11'], 4)},
        **{f'd{i}': value for i, value in enumerate(fiber['d8_d15'], 8)},
        'sp': fiber['sp'], 'lr': fiber['lr'], 'fpscr': fiber['fpscr'],
    }


def write_unwind_elf(core, module, path):
    """Give GDB a section map for ARM unwind bytes saved at runtime."""
    unwind = module.get('unwind', {})
    tables = []
    for kind, name, entry_size in ((0x70000001, 'exidx', 8), (1, 'extab', 0)):
        start, end = (unwind.get(f'{name}_{field}', 0) for field in ('start', 'end'))
        if name == 'extab' and start == end:
            continue
        if not 0 < start < end <= 1 << 32 or start % 4 or (end - start) % (entry_size or 4):
            return False
        data = core.read(start, end - start)
        if data is None:
            return False
        tables.append((f'.ARM.{name}', kind, 0x82 if entry_size else 2, start, end, data, entry_size))

    sections = []
    for segment in module['segments']:
        if not segment['attributes'] & 1:
            continue
        start = segment['start']
        end = start + segment['size']
        if not 0 < start < end <= 1 << 32:
            continue
        spans = []
        for _, _, _, table_start, table_end, _, _ in sorted(tables, key=lambda row: row[3]):
            if start < table_end and table_start < end:
                if start < table_start:
                    spans.append((start, table_start))
                start = min(end, table_end)
        if start < end:
            spans.append((start, end))
        for start, end in spans:
            name = '.text' if not sections else f'.text.{len(sections)}'
            code = core.read(start, end - start)
            # Keep unreadable ranges addressable for lookup as NOBITS.
            sections.append((name, 1 if code is not None else 8, 6, start, end, code, 0))
    if not sections:
        return False
    sections.extend(tables)

    phnum = len(sections) + 1
    image = bytearray(52 + phnum * 32)
    names = bytearray(b'\0')
    headers = [bytes(40)]
    segments = []
    for name, kind, flags, start, end, data, entry_size in sections:
        image.extend(bytes(-len(image) % 4))
        offset = len(image)
        image.extend(data or b'')
        size = end - start
        headers.append(struct.pack('<10I', len(names), kind, flags, start, offset, size,
                                   1 if entry_size else 0, 0, 4, entry_size))
        names.extend(name.encode('ascii') + b'\0')
        segments.append(struct.pack('<8I', 1, offset, start, start, len(data or b''), size,
                                    5 if flags & 4 else 4, 4))
        if entry_size:
            segments.append(struct.pack('<8I', 0x70000001, offset, start, start, size, size, 4, 4))
    names_index = len(names)
    names.extend(b'.shstrtab\0')
    headers.append(struct.pack('<10I', names_index, 3, 0, 0, len(image), len(names), 0, 0, 1, 0))
    image.extend(names)
    image.extend(bytes(-len(image) % 4))
    ident = b'\x7fELF\x01\x01\x01' + bytes(9)
    image[:52] = struct.pack('<16sHHIIIIIHHHHHH', ident, 2, 40, 1, 0, 52, len(image),
                             0x05000000, 52, 32, phnum, 40, len(headers), len(headers) - 1)
    image[52:52 + phnum * 32] = b''.join(segments)
    image.extend(b''.join(headers))
    path.write_bytes(image)
    return True


class GdbPipe:
    def recv(self, size):
        return sys.stdin.buffer.read(size)

    def sendall(self, data):
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()


def serve_fiber(core, fiber, remote):
    registers = saved_registers(fiber)
    # A saved LR resumes the fiber. Only its Thumb bit and the user mode
    # are needed to seed GDB's instruction decoder.
    resume = registers['lr']
    registers.update(pc=resume & ~1, cpsr=0x10 | ((resume & 1) << 5))
    packed = [
        registers[name].to_bytes(size, 'little').hex().encode() if name in registers else b'xx' * size
        for name, _, _, size in REGISTERS
    ]
    description = target_description()
    while True:
        try:
            packet = remote.receive()
        except EOFError:
            return
        reply = b''
        try:
            if packet.startswith(b'qSupported'):
                reply = b'PacketSize=2000;qXfer:features:read+'
            elif packet.startswith(b'qXfer:features:read:target.xml:'):
                offset, size = (int(field, 16) for field in packet.rsplit(b':', 1)[1].split(b','))
                if 0 <= offset <= len(description) and 0 < size < MAX_PACKET:
                    end = offset + size
                    reply = (b'l' if end >= len(description) else b'm') + description[offset:end]
                else:
                    reply = b'E01'
            elif packet == b'?':
                reply = b'T05thread:1;'
            elif packet == b'qAttached':
                reply = b'1'
            elif packet == b'qC':
                reply = b'QC1'
            elif packet == b'qfThreadInfo':
                reply = b'm1'
            elif packet == b'qsThreadInfo':
                reply = b'l'
            elif packet.startswith((b'Hg', b'Hc')):
                reply = b'OK' if packet[2:] in (b'0', b'1', b'-1') else b'E01'
            elif packet == b'T1':
                reply = b'OK'
            elif packet == b'g':
                reply = b''.join(packed)
            elif packet.startswith(b'p'):
                index = int(packet[1:], 16)
                reply = packed[index] if 0 <= index < len(packed) else b'E01'
            elif packet.startswith(b'm'):
                address, size = (int(field, 16) for field in packet[1:].split(b','))
                data = (core.read(address, size)
                        if 0 <= address < address + size <= 1 << 32 and size <= MAX_PACKET // 2 else None)
                reply = data.hex().encode() if data is not None else b'E01'
            elif packet == b'D':
                remote.send(b'OK')
                return
            elif packet == b'k':
                return
        except ValueError:
            reply = b'E01'
        remote.send(reply)


def main(argv=None):
    import argparse
    from core_bridge import Core, fiber_info

    parser = argparse.ArgumentParser(description='Serve one saved Vita fiber to GDB over stdio.')
    parser.add_argument('core', type=Path, help='saved .psp2dmp core dump')
    parser.add_argument('sha256', help='expected SHA-256 hex digest of the core dump')
    parser.add_argument('address', help='saved fiber address (hex or decimal)')
    args = parser.parse_args(argv)
    captured = args.core.read_bytes()
    if sha256(captured).hexdigest() != args.sha256:
        raise ValueError('The saved dump changed after it was loaded')
    core = Core(captured)
    address = int(args.address, 0)
    rows = fiber_info(core.note('FIBER_INFO') or b'')
    fiber = next((row for row in rows if row['address'] == address), None)
    if fiber is None:
        raise ValueError(f'No saved fiber at {address:#x}')
    serve_fiber(core, fiber, Remote(GdbPipe()))


if __name__ == '__main__':
    main()
