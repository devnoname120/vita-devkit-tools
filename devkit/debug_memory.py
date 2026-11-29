"""Stock-style typed memory search for a stopped process or saved core."""
import os
from pathlib import Path
import re
import stat
import struct
import tempfile
import time

from arm_step import instruction_bytes
from dbgp import DbgpError


UNITS = {'b': 1, 'w': 2, 'd': 4, 'q': 8}
ADDRESS_SPACE = 1 << 32
READ_SIZE = 0x10000
PAGE_SIZE = 0x1000
ILLEGAL_ADDRESS = 0x20030
SEARCH_USAGE = 'Expected monitor search-memory [-s N] [-t] [-u b|w|d|q] BEGIN END|lSIZE PATTERN...'
SAVED_SEARCH_USAGE = 'Expected process search-memory [-s N] [-t] [-u b|w|d|q] BEGIN END|lSIZE PATTERN...'
LENGTH = re.compile(r'l(?:0x[0-9a-f]+|[0-9a-f]+h|\+?[0-9]+)', re.I)


def number(text):
    if text[-1:].lower() == 'h':
        return int(text[:-1], 16)
    return int(text, 16) if text.lower().startswith('0x') else int(text, 10)


def address_range(start, stop=None, *, resolve=number):
    begin = resolve(start)
    if stop is None:
        end = begin + 0x4000
    elif LENGTH.fullmatch(stop):
        end = begin + number(stop[1:])
    else:
        end = resolve(stop)
    if not 0 <= begin < end <= ADDRESS_SPACE:
        raise ValueError('Expected a nonempty 32-bit memory range')
    return begin, end


def readable_chunks(port, begin, end):
    for start in range(begin, end, READ_SIZE):
        limit = min(end, start + READ_SIZE)
        try:
            data = port.read(start, limit - start)
        except DbgpError as error:
            if error.result != ILLEGAL_ADDRESS:
                raise
        else:
            yield start, data
            continue
        page = start
        while page < limit:
            stop = min(limit, (page & -PAGE_SIZE) + PAGE_SIZE)
            try:
                data = port.read(page, stop - page)
            except DbgpError as error:
                if error.result != ILLEGAL_ADDRESS:
                    raise
            else:
                yield page, data
            page = stop


def captured_pages(core, begin, end):
    # The SDK memory cache accepts a page only when its complete 4 KiB
    # read succeeded. Neighboring PT_LOAD records can complete one page.
    first = begin & -PAGE_SIZE
    last = min(ADDRESS_SPACE, (end + PAGE_SIZE - 1) & -PAGE_SIZE)
    pending = b''
    previous_end = first
    for address, captured in core.memory_chunks(first, last):
        for offset in range(0, len(captured), READ_SIZE):
            base = address + offset
            part = captured[offset:offset + READ_SIZE]
            if base != previous_end:
                pending = b''
            previous_end = base + len(part)
            if pending:
                base -= len(pending)
                data = pending + part
            else:
                prefix = -base % PAGE_SIZE
                base += prefix
                data = part[prefix:]
            length = len(data) // PAGE_SIZE * PAGE_SIZE
            low, high = max(begin, base), min(end, base + length)
            if low < high:
                yield low, data[low - base:high - base]
            pending = bytes(data[length:])


def match_memory(chunks, begin, end, pattern, stride):
    # The range bounds candidate addresses. The SDK requests up to 16 bytes
    # of context even when the candidate is at the final byte.
    cursor = previous_end = begin
    tail = b''

    def scan(data, base, start, stop):
        for address in range(start, min(end, stop), stride):
            index = address - base
            if pattern.match(data, index):
                yield dict(address=address, data_hex=data[index:index + 16].hex())

    for base, data in chunks:
        if base != previous_end:
            yield from scan(tail, previous_end - len(tail), cursor, previous_end)
            tail = b''
            cursor = base
        data = tail + data
        start = base - len(tail)
        previous_end = start + len(data)
        stop = previous_end - 15
        yield from scan(data, start, cursor, stop)
        if stop > cursor:
            cursor += (stop - cursor + stride - 1) // stride * stride
        tail = data[-15:]
    yield from scan(tail, previous_end - len(tail), cursor, previous_end)


def search(chunks, pid, arguments, resolve, usage):
    unit, stride, timed = 'b', None, False
    rest = iter(arguments)
    for option in rest:
        if option in ('-t', '/t'):
            timed = True
        elif len(option) >= 2 and option[0] in '-/' and option[1] in 'su':
            value = option[2:] or next(rest, '')
            if option[1] == 's':
                stride = number(value)
            else:
                unit = value
        else:
            break
    else:
        raise ValueError(usage)
    stop, values = next(rest, None), list(rest)
    if unit not in UNITS or stop is None or not values:
        raise ValueError(usage)
    begin, end = address_range(option, stop, resolve=resolve)
    width = UNITS[unit]
    stride = width if stride is None else stride
    if not 0 < stride <= 0x7fffffff:
        raise ValueError('Expected a positive 32-bit search stride')
    pattern = []
    for value in values[:16 // width]:
        if value == '_':
            pattern.append(b'.' * width)
        else:
            word = int(value, 16)
            if not 0 <= word < 1 << (width * 8):
                raise ValueError(f'Pattern value {value!r} exceeds the search unit')
            pattern.append(re.escape(word.to_bytes(width, 'little')))
    expression = re.compile(b''.join(pattern), re.DOTALL)
    started = time.monotonic_ns()
    data = chunks(begin, min(ADDRESS_SPACE, end + 15))
    matches = list(match_memory(data, begin, end, expression, stride))
    report = dict(pid=pid, begin=begin, end=end, stride=stride, unit=unit, matches=matches)
    if timed:
        report['elapsed_us'] = (time.monotonic_ns() - started) / 1000
    return report


def search_memory(port, arguments):
    return search(lambda begin, end: readable_chunks(port, begin, end), port.pid, arguments, number, SEARCH_USAGE)


def search_saved_memory(core, pid, arguments, *, resolve=number):
    return search(lambda begin, end: captured_pages(core, begin, end), pid, arguments, resolve, SAVED_SEARCH_USAGE)


def save_memory(port, arguments):
    replace = arguments[:1] == ['--replace']
    if replace:
        arguments = arguments[1:]
    if len(arguments) not in (2, 3):
        raise ValueError('Expected monitor save-mem [--replace] FILE BEGIN [END|lSIZE]')
    output = Path(arguments[0]).expanduser().absolute()
    begin, end = address_range(*arguments[1:])
    try:
        with tempfile.TemporaryDirectory(dir=output.parent, prefix='.psp2mem-') as directory:
            staged = Path(directory) / 'range.bin'
            with os.fdopen(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
                for address in range(begin, end, READ_SIZE):
                    stream.write(port.read(address, min(end - address, READ_SIZE)))
            if replace:
                os.replace(staged, output)
            else:
                os.link(staged, output)
    except OSError as error:
        raise ValueError(f'Cannot save memory to {output}: {error.strerror}') from error
    return dict(pid=port.pid, begin=begin, end=end, bytes=end - begin, path=str(output))


def load_memory(port, arguments):
    if len(arguments) not in (2, 3):
        raise ValueError('Expected monitor load-mem FILE BEGIN [END|lSIZE]')
    path = Path(arguments[0]).expanduser().absolute()
    begin = number(arguments[1])
    if not 0 <= begin < ADDRESS_SPACE:
        raise ValueError('Expected a 32-bit load address')
    limit = 0
    if len(arguments) == 3:
        bound = arguments[2]
        limit = begin + number(bound[1:]) if LENGTH.fullmatch(bound) else number(bound)
        if not begin <= limit <= ADDRESS_SPACE:
            raise ValueError('Invalid load memory range')
    written = 0
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), 'rb') as source:
            metadata = os.fstat(source.fileno())
            if not stat.S_ISREG(metadata.st_mode) or not metadata.st_size:
                raise ValueError('Expected a nonempty regular memory input file')
            size = min(metadata.st_size, limit - begin) if limit else metadata.st_size
            if begin + size > ADDRESS_SPACE:
                raise ValueError('Memory input exceeds the 32-bit address space')
            while written < size:
                count = min(READ_SIZE, size - written)
                data = source.read(count)
                if len(data) != count:
                    raise ValueError(f'Memory input changed after {written} bytes were written')
                try:
                    port.write(begin + written, data)
                except (DbgpError, EOFError, OSError, ValueError) as error:
                    raise ValueError(f'Cannot write memory at {begin + written:#010x} '
                                     f'after {written} bytes were confirmed: {error}') from error
                written += count
    except OSError as error:
        raise ValueError(f'Cannot load memory from {path} after {written} bytes were written: {error.strerror}') from error
    return dict(pid=port.pid, begin=begin, end=begin + written, bytes=written, path=str(path))


def nop_instructions(port, arguments, registers):
    mode = arguments[-1] if arguments and arguments[-1] in ('arm', 'thumb') else None
    if mode:
        arguments = arguments[:-1]
    if len(arguments) > 2:
        raise ValueError('Expected monitor nop-instructions [ADDRESS [COUNT]] [arm|thumb]')
    count = number(arguments[1]) if len(arguments) == 2 else 1
    if not 0 <= count <= 0xffffffff:
        raise ValueError('Expected an unsigned instruction count')
    address = number(arguments[0]) if arguments else None
    if address is not None and not 0 <= address < ADDRESS_SPACE:
        raise ValueError('Expected a 32-bit instruction address')
    if not count:
        return dict(pid=port.pid, address=address, instructions=0, bytes=0)
    if mode is None and address is not None and address & 1:
        mode = 'thumb'
    if address is None or mode is None:
        pc, cpsr = struct.unpack_from('<2I', registers(), 15 * 4)
        if address is None:
            address = pc
        if mode is None:
            if (address & ~1) != (pc & ~1):
                raise ValueError('Specify arm or thumb for an address away from the stopped PC')
            mode = 'thumb' if cpsr & 0x20 else 'arm'
    thumb = mode == 'thumb'
    begin = address & ~1 if thumb else address
    if begin % (2 if thumb else 4) or begin + count * (2 if thumb else 4) > ADDRESS_SPACE:
        raise ValueError('Invalid aligned instruction range')

    replacements = {(False, 4): b'\x00\xf0\x20\xe3', (True, 2): b'\x00\xbf', (True, 4): b'\xaf\xf3\x00\x80'}
    finished = written = 0
    while finished < count:
        start = begin + written
        patch = bytearray()
        instructions = 0
        try:
            if not thumb:
                instructions = min(count - finished, PAGE_SIZE // 4)
                port.read(start, 4 * instructions)
                patch.extend(replacements[False, 4] * instructions)
            else:
                while finished + instructions < count and len(patch) <= PAGE_SIZE - 2:
                    raw = instruction_bytes(port.read, start + len(patch), thumb)
                    if len(patch) + len(raw) > PAGE_SIZE:
                        break
                    patch.extend(replacements[True, len(raw)])
                    instructions += 1
            port.write(start, bytes(patch))
        except (DbgpError, EOFError, OSError, ValueError) as error:
            raise ValueError(f'Cannot replace instructions at {start:#010x} after '
                             f'{finished} instructions were confirmed: {error}') from error
        finished += instructions
        written += len(patch)
    return dict(pid=port.pid, address=begin, end=begin + written, mode=mode, instructions=finished, bytes=written)
