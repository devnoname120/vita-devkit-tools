"""Read-only GDB pipe for a suspended fiber in a saved Vita core."""

from hashlib import sha256
from pathlib import Path
import struct
import sys

from gdb_bridge import MAX_PACKET, REGISTERS, Remote, target_description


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


def main():
    from parse_core import Core, fiber_info

    path, digest, selector = sys.argv[1:]
    captured = Path(path).read_bytes()
    if sha256(captured).hexdigest() != digest:
        raise ValueError('The saved dump changed after it was loaded')
    core = Core(captured)
    address = int(selector, 0)
    rows = fiber_info(core.note('FIBER_INFO') or b'')
    fiber = next((row for row in rows if row['address'] == address), None)
    if fiber is None:
        raise ValueError(f'No saved fiber at {address:#x}')
    serve_fiber(core, fiber, Remote(GdbPipe()))


if __name__ == '__main__':
    main()
