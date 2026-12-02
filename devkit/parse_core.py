#!/usr/bin/env python3
"""Parse a PS Vita core dump (psp2core-*.psp2dmp) and convert it for gdb.

A dump is a gzip-compressed ELF32 core. Its PT_LOAD segments hold the memory
the kernel saved (thread stacks and small blocks, not large heaps), and its
PT_NOTE segments hold one note per kind of kernel state, named after it
(THREAD_INFO, MODULE_INFO, ...).

Most notes are tables: a u32 version, a u32 entry count, then the entries.
Each entry starts with a u32 that is the entry's size where entries vary
(threads, registers) and 0 otherwise, followed by the object's UID. Kernel
objects with waiting threads (semaphores, ...) append a (process ID, thread
UID) pair per waiter. Space after the last entry is zero.

The layouts were read from firmware 3.60 dumps; fields not understood are
printed as raw words rather than left out. SYSTEM_INFO2 is encrypted.

A dump cut short (the .psp2dmp.tmp of a dump stopped partway) is read as far
as it goes: the gzip stream's written part, the notes, and the segments up to
the end (a warning names the segments left short).
Use --salvage-incomplete if an incomplete native dump has stale ELF note offsets.

  devkit/parse_core.py CORE --elf eboot.elf
  devkit/parse_core.py CORE --elf eboot.elf --backtrace
  devkit/parse_core.py CORE --gdb-core core.arm --json core.json
  devkit/parse_core.py CORE --extract-userdata payload.bin
  devkit/parse_core.py CORE --screenshot image.png
  devkit/parse_core.py CORE --object-summary
  devkit/parse_core.py CORE --heap [MSPACE_ADDRESS]
  devkit/parse_core.py CORE --native-identity [--salvage-incomplete]

--gdb-core writes a standard ARM Linux core file (one NT_PRSTATUS and
NT_ARM_VFP per thread, the faulting thread first, and the saved memory), so
`gdb-multiarch ELF CORE` unwinds every thread with the ELF's DWARF;
--backtrace runs that in batch mode.
"""
import argparse
from dataclasses import dataclass, field
from io import BytesIO
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Optional
import zlib

from core_exceptions import select_exception_thread
from core_gpu import gpu_activity, gpu_snapshot
from core_libraries import decode_libraries
from dbgp_objects import (MEMORY_BLOCK, OBJECT_SUMMARY_TYPES, SDK_WAIT_TYPES, deadlock_cycles,
                          extended_wait_detail, format_object_summary, memory_block)
from dbgp import STOP_SIGNALS

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'profile'))
from elf32 import Elf

NOTE_TYPES = {
    0x1000: 'COREFILE_INFO', 0x1001: 'SYSTEM_INFO', 0x1002: 'PROCESS_INFO', 0x1003: 'THREAD_INFO',
    0x1004: 'THREAD_REG_INFO', 0x1005: 'MODULE_INFO', 0x1006: 'LIBRARY_INFO', 0x1007: 'MEM_BLK_INFO',
    0x1009: 'FILE_INFO', 0x100a: 'SEMAPHORE_INFO', 0x100b: 'EVENTFLAG_INFO', 0x100c: 'MUTEX_INFO',
    0x100d: 'LWMUTEX_INFO', 0x100e: 'VPL_INFO', 0x100f: 'FPL_INFO',
    0x1010: 'MESG_PIPE_INFO', 0x1011: 'CALLBACK_INFO', 0x1012: 'THREAD_EVENT_HANDLER_INFO', 0x1013: 'TIMER_INFO',
    0x1014: 'RWLOCK_INFO', 0x1015: 'CONDVAR_INFO', 0x1016: 'LWCONDVAR_INFO', 0x1017: 'FIBER_INFO', 0x1018: 'ULT_INFO',
    0x1019: 'META_DATA_INFO', 0x101a: 'HW_INFO',
    0x101b: 'STACK_INFO', 0x101c: 'APP_INFO', 0x101d: 'BUILD_VER_INFO', 0x101e: 'EXTNL_PROC_INFO',
    0x101f: 'BUDGET_INFO', 0x1020: 'APP_LIST_INFO', 0x1021: 'DEVICE_INFO', 0x1022: 'USER_INFO',
    0x1023: 'ULT_SEMA_INFO', 0x1024: 'ULT_MUTEX_INFO', 0x1025: 'ULT_Q_POOL_INFO', 0x1026: 'ULT_WQPOOL_INFO',
    0x1027: 'ULT_QUEUE_INFO', 0x1028: 'ULT_RWLOCK_INFO', 0x1029: 'ULT_COND_INFO',
    0x102a: 'TTY_INFO', 0x102b: 'SCREENSHOT_INFO',
    0x102c: 'EVENT_LOG_INFO', 0x102d: 'SYSTEM_INFO2', 0x102e: 'SUMMARY_INFO', 0x102f: 'SYS_DEVICE_INFO',
    0x1030: 'SMPL_EVENT_INFO', 0x1031: 'TTY_INFO2', 0x2000: 'GPU_INFO', 0x2001: 'GPU_ACT_INFO',
}

# SceThreadStatus (psp2/kernel/threadmgr.h).
THREAD_STATUS = {1: 'running', 2: 'ready', 4: 'standby', 8: 'waiting', 16: 'dormant', 32: 'deleted',
                 64: 'dead', 128: 'stagnant', 256: 'suspended'}

STOP_REASONS = {0: '', 0x30002: 'undefined instruction', 0x30003: 'prefetch abort', 0x30004: 'data abort',
                0x60080: 'division by zero'}

MEMBLOCK_TYPES = {0x0c20d050: 'USER_RX', 0x0c20d060: 'USER_RW', 0x0c208060: 'USER_RW_UNCACHE',
                  0x0c80d060: 'USER_MAIN_PHYCONT_RW', 0x0d808060: 'USER_MAIN_PHYCONT_NC_RW',
                  0x09408060: 'USER_CDRAM_RW'}

SEGMENT_ATTRIBUTES = {5: 'RX', 6: 'RW', 4: 'R', 7: 'RWX'}


def u32(data, offset):
    return struct.unpack_from('<I', data, offset)[0]


def u16(data, offset):
    return struct.unpack_from('<H', data, offset)[0]


def c_string(data, offset, size, *, encoding='latin-1'):
    return data[offset:offset + size].split(b'\0', 1)[0].decode(encoding, errors='replace')


def strings(data, minimum=4):
    return [s.decode('latin-1') for s in re.findall(rb'[\x20-\x7e]{%d,}' % minimum, data)]


def words(data):
    return list(struct.unpack_from('<%dI' % (len(data) // 4), data))


def is_uid(value):
    return value >> 24 == 0x40 and value & 1


# Container


@dataclass
class Note:
    name: str
    type: int
    data: bytes


@dataclass
class Segment:
    address: int
    data: bytes
    flags: int
    memory_size: Optional[int] = None
    file_size: Optional[int] = None


def stock_core_header(raw):
    (kind, machine, version, entry, program_offset, section_offset, flags, header_size,
     program_size, _, section_size, section_count, section_names) = struct.unpack_from('<HHIIIIIHHHHHH', raw, 16)
    return (kind == 4 and machine == 40 and version == 1 and entry == 0 and program_offset == 52
            and section_offset == 0 and flags == 0x05000000 and header_size == 52 and program_size == 32
            and not (section_size or section_count or section_names))


def stock_core_segment(header):
    kind, _, address, physical_address, file_size, memory_size, flags, alignment = header
    if kind == 1:  # PT_LOAD
        return address == physical_address and file_size == memory_size and flags == 7 and alignment == 4
    if kind == 4:  # PT_NOTE
        return address == physical_address == memory_size == flags == 0 and alignment == 4
    return kind == 0  # PT_NULL


def stock_core_stream(raw):
    """Read a core and sample the stock reader's buffered source positions."""
    source_size = len(raw)
    input_buffer = 0x20000
    output_buffer = 2 * input_buffer
    block = 0x10000
    if raw[:2] != b'\x1f\x8b':
        # The initial format probe fills the input buffer. Later plain
        # reads fill the larger output buffer.
        cursors = [min(cursor, source_size)
                   for cursor in range(input_buffer, source_size + output_buffer, output_buffer)]
        return raw, True, cursors

    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    cursor = 0
    pending = b''
    next_block = block
    cursors = []
    with BytesIO() as output:
        while not decoder.eof:
            before = output.tell()
            remaining = output_buffer
            while remaining and not decoder.eof:
                if not pending:
                    if cursor == source_size:
                        break
                    end = min(cursor + input_buffer, source_size)
                    pending = raw[cursor:end]
                    cursor = end
                decoded = decoder.decompress(pending, remaining)
                output.write(decoded)
                remaining -= len(decoded)
                pending = decoder.unconsumed_tail
            if output.tell() >= next_block:
                cursors.append(cursor)
                next_block = (output.tell() // block + 1) * block
            if output.tell() == before:
                break
        if decoder.eof:
            if output.tell() % block:
                cursors.append(cursor)
            if decoder.unused_data or cursor != source_size:
                cursors = []
            return output.getvalue(), True, cursors
    # Keep the ordinary parser's partial-stream handling.
    return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw), False, ()


def report_stock_core_cursors(cursors, source_size, sdk_progress):
    published = 0
    for cursor in cursors:
        # The stock host multiplies the physical file position in a
        # 32-bit word, divides by the stored file size, then weights by 1/2.
        percent = ((100 * cursor) & 0xffffffff) // source_size // 2
        if published < percent < 50:
            sdk_progress('stream_read', percent, source_cursor=cursor, source_size=source_size)
            published = percent


class Core:
    def __init__(self, raw, *, include_segments=True, sdk_progress=None, salvage_incomplete=False):
        complete = True
        source_size = len(raw)
        cursors = ()
        compressed = raw[:2] == b'\x1f\x8b'
        # Stock _lseek and _fstat64i32 use signed 32-bit file positions.
        if sdk_progress is not None and source_size < 0x80000000:
            raw, complete, cursors = stock_core_stream(raw)
        elif compressed:
            # A stream cut short decompresses as far as it was written.
            gzip = zlib.decompressobj(16 + zlib.MAX_WBITS)
            raw = gzip.decompress(raw)
            complete = gzip.eof
        if (len(raw) < 52 or raw[:6] != b'\x7fELF\x01\x01'
                or struct.unpack_from('<HH', raw, 16) != (4, 40)):  # ET_CORE, EM_ARM
            raise ValueError('not a little-endian ARM ELF32 core dump')
        phoff, = struct.unpack_from('<I', raw, 28)
        phentsize, phnum = struct.unpack_from('<HH', raw, 42)
        if phnum and (phentsize < 32 or phoff + phentsize * phnum > len(raw)):
            raise ValueError('ELF program headers exceed the dump')
        headers = (struct.unpack_from('<8I', raw, phoff + index * phentsize) for index in range(phnum))
        self.salvage = None
        salvage_end = 0
        if salvage_incomplete and stock_core_header(raw):
            headers = tuple(headers)
            if all(stock_core_segment(header) for header in headers):
                salvage_end = max((offset + size for kind, offset, _, _, size, _, _, _ in headers
                                   if kind in (1, 4) and size), default=0)
        if sdk_progress is not None:
            headers = tuple(headers)
            if complete and all(offset + size <= len(raw) for _, offset, _, _, size, _, _, _ in headers):
                report_stock_core_cursors(cursors, source_size, sdk_progress)
                sdk_progress('stream_complete', 50)
                if not stock_core_header(raw):
                    sdk_progress = None
            else:
                sdk_progress = None
        published = 50
        self.notes = []
        self.segments = []
        for index, header in enumerate(headers):
            kind, offset, address, _, filesz, memsz, flags, _ = header
            declared_size = filesz
            if offset + filesz > len(raw):
                print('warning: segment %d (%#x, %#x bytes) cut short at %#x bytes' %
                      (index, address, filesz, max(len(raw) - offset, 0)), file=sys.stderr)
                filesz = max(len(raw) - offset, 0)
            if kind == 1 and include_segments:
                self.segments.append(Segment(address, raw[offset:offset + filesz], flags, memsz, declared_size))
            elif kind == 4:
                with memoryview(raw)[offset:offset + filesz] as notes:
                    try:
                        self.notes.extend(read_notes(notes))
                    except ValueError:
                        if (salvage_end <= len(raw) or not self.notes
                                or (self.notes[0].name, self.notes[0].type) != ('COREFILE_INFO', 0x1000)):
                            raise
                        # Cancellation can finish gzip while omitting note payloads.
                        # Offsets after the first invalid note can then point into other data.
                        self.salvage = dict(incomplete=True, available_elf_bytes=len(raw), declared_elf_end=salvage_end,
                                            first_unread_header=index, first_unread_offset=offset,
                                            remaining_headers=phnum - index, recovered_notes=len(self.notes),
                                            recovered_segments=len(self.segments),
                                            gzip_complete=complete if compressed else None)
                        print(f'warning: incomplete native core. Kept {len(self.notes)} notes before '
                              f'program header {index} at {offset:#x}. Ignored {phnum - index} remaining headers.',
                              file=sys.stderr)
                        break
            if sdk_progress is not None:
                if not stock_core_segment(header):
                    sdk_progress = None
                    continue
                # Stock updates after each header using its zero-based index.
                # The completed stream child and ELF parser have equal weight.
                current = 50 + index * 50 // phnum
                if current > published:
                    sdk_progress('program_headers', current)
                    published = current
        self.by_name = {}
        for note in self.notes:
            self.by_name.setdefault(note.name, note)

    def note(self, name):
        note = self.by_name.get(name)
        return note.data if note else None

    def read(self, address, size):
        for segment in self.segments:
            if segment.address <= address and address + size <= segment.address + len(segment.data):
                start = address - segment.address
                return segment.data[start:start + size]
        return None

    def memory_chunks(self, begin, end):
        """Iterate captured intervals in address order without duplicate bytes."""
        for segment in sorted(self.segments, key=lambda row: row.address):
            start = max(begin, segment.address)
            stop = min(end, segment.address + len(segment.data))
            if start < stop:
                yield start, memoryview(segment.data)[start - segment.address:stop - segment.address]
                begin = stop
            if begin == end:
                break

    def unique_segments(self):
        seen = set()
        for segment in self.segments:
            key = (segment.address, len(segment.data))
            if key not in seen:
                seen.add(key)
                yield segment


def read_notes(data):
    notes = []
    at = 0
    while at + 12 <= len(data):
        name_size, desc_size, kind = struct.unpack_from('<3I', data, at)
        at += 12
        name = bytes(data[at:at + name_size]).split(b'\0', 1)[0].decode('latin-1')
        at += (name_size + 3) & ~3
        if at + desc_size > len(data):
            raise ValueError('note %s extends past its segment' % name)
        notes.append(Note(name or NOTE_TYPES.get(kind, hex(kind)), kind, bytes(data[at:at + desc_size])))
        at += (desc_size + 3) & ~3
    return notes


# Tables


def table(data, fixed=None, header=8):
    """Yields each entry of a note table.

    Sized entries (fixed None) start with their size. Fixed-size entries start
    with 0 and the object UID; (process, thread UID) waiter pairs between one
    entry and the next, or before the zero padding, are returned with it.
    """
    count = u32(data, 4)
    at = header
    for index in range(count):
        if fixed is None:
            size = u32(data, at)
            if size < 8 or at + size > len(data):
                raise ValueError('entry %d has an invalid size %d' % (index, size))
            yield data[at:at + size], []
            at += size
            continue
        if at + fixed > len(data):
            raise ValueError('entry %d runs past the note' % index)
        entry = data[at:at + fixed]
        at += fixed
        waiters = []
        last = index == count - 1
        while at + 8 <= len(data):
            pair = struct.unpack_from('<2I', data, at)
            next_entry = not last and at + 8 <= len(data) and pair[0] == 0 and is_uid(pair[1])
            if next_entry or (last and pair == (0, 0)):
                break
            waiters.append(pair)
            at += 8
            if len(waiters) > 4096:
                raise ValueError('entry %d: no next entry found' % index)
        yield entry, waiters


def decode_threads(core):
    data = core.note('THREAD_INFO')
    threads = []
    for entry, _ in table(data):
        thread = {
            'uid': u32(entry, 4), 'name': c_string(entry, 8, 32),
            'initial_attributes': u32(entry, 0x28), 'attributes': u32(entry, 0x2c),
            'status': u32(entry, 0x30), 'entry': u32(entry, 0x34), 'stack_base': u32(entry, 0x38),
            'stack_size': u32(entry, 0x3c), 'argument_size': u32(entry, 0x44), 'arguments': u32(entry, 0x48),
            'initial_priority': u32(entry, 0x4c), 'priority': u32(entry, 0x50),
            'initial_affinity': u32(entry, 0x54), 'affinity': u32(entry, 0x58),
            'last_cpu': struct.unpack_from('<i', entry, 0x5c)[0], 'wait_type': u32(entry, 0x60),
            'wait_id': u32(entry, 0x64), 'run_clocks': struct.unpack_from('<Q', entry, 0x68)[0],
            'stop_reason': u32(entry, 0x74), 'stop_reason_detail': u32(entry, 0x78),
        }
        thread['pc'] = u32(entry, 0x9c) if len(entry) >= 0xa0 else None
        if len(entry) >= 0xc8:
            tags = ('exit_status', 'interrupt_preemptions', 'thread_preemptions', 'thread_releases', 'cpu_changes')
            thread.update(zip(tags, struct.unpack_from('<i4I', entry, 0x84)))
            thread['wait_timeout'] = u32(entry, 0xa0)
            thread['wait_detail'] = words(entry[0xa4:0xc8])
        thread['words'] = words(entry)
        threads.append(thread)
    registers = {}
    if core.note('THREAD_REG_INFO'):
        for entry, _ in table(core.note('THREAD_REG_INFO')):
            w = words(entry)
            registers[w[1]] = {
                'r': w[2:18], 'cpsr': w[18], 'fpscr': w[19], 'tpidruro': w[20],
                'd': [w[21 + 2 * i] | w[22 + 2 * i] << 32 for i in range(32)] if len(w) >= 85 else [],
                'extra': w[85:], 'dfsr': w[92] if len(w) >= 94 else None, 'dfar': w[93] if len(w) >= 94 else None,
            }
            if len(w) >= 94:
                names = ('fpexc', 'tpidrurw', 'cpacr', 'user_dacr', 'saved_control', 'ifsr', 'ifar')
                registers[w[1]].update(zip(names, w[85:92]))
    stacks = {}
    data = core.note('STACK_INFO')
    if data:
        count = u32(data, 4)
        if count > (len(data) - 8) // 16:
            raise ValueError('Saved stack records exceed STACK_INFO')
        for _, uid, peak, used in struct.iter_unpack('<4I', data[8:8 + count * 16]):
            stacks[uid] = {'peak_used': peak, 'used': used}
    for thread in threads:
        thread['registers'] = registers.get(thread['uid'])
        thread['stack'] = stacks.get(thread['uid'])
    return threads


def module_version_string(version, sdk_version):
    # The reference debugger formats module bytes as decimal and the
    # SDK version word as hexadecimal (major byte and next three nibbles).
    sdk = f'{sdk_version >> 24:x}.{(sdk_version >> 12) & 0xfff:03x}' if sdk_version else 'Unavailable'
    return f'{version >> 8}.{version & 0xff} (SDK {sdk})'


def decode_modules(core):
    data = next((note.data for note in core.notes if note.type == 0x1005), None)
    if data is None:
        data = core.note('MODULE_INFO')
    if data is None:
        return []
    if len(data) < 8 or u32(data, 0) != 1:
        raise ValueError('Unsupported MODULE_INFO layout')
    count = u32(data, 4)
    if count > (len(data) - 8) // 96:
        raise ValueError('Module records exceed MODULE_INFO')
    modules = []
    at = 8
    for _ in range(count):
        if at + 96 > len(data):
            raise ValueError('Truncated saved module record')
        segment_count = u32(data, at + 0x4c)
        if segment_count > (len(data) - at - 96) // 20:
            raise ValueError('Module segments exceed MODULE_INFO')
        module = {'uid': u32(data, at + 4), 'name': c_string(data, at + 0x24, 26, encoding='utf-8'),
                  'fingerprint': u32(data, at + 0x48), 'sdk_version': u32(data, at + 8),
                  'version': u16(data, at + 0xc),
                  'module_version': list(data[at + 0xc:at + 0xe]),
                  'version_major': data[at + 0xd], 'version_minor': data[at + 0xc],
                  'type': data[at + 0x10], 'flags': u16(data, at + 0x12), 'status': u32(data, at + 0x44),
                  'start_entry': u32(data, at + 0x14), 'reference_count': u32(data, at + 0x18),
                  'stop_entry': u32(data, at + 0x1c),
                  'exit_entry': u32(data, at + 0x20), 'segments': [],
                  'header': words(data[at:at + 0x50])}
        at += 0x50
        for index in range(segment_count):
            module['segments'].append({'index': index + 1, 'attributes': u32(data, at + 4), 'start': u32(data, at + 8),
                                       'size': u32(data, at + 12), 'align': u32(data, at + 16)})
            at += 0x14
        module['unwind'] = unwind_ranges(data, at)
        module['footer'] = words(data[at:at + 0x10])
        segments = module['segments']
        # The debugger reports the full address span, including gaps. With
        # no nonzero segment base it returns an all-ones load address.
        base = min((segment['start'] for segment in segments if segment['start']),
                   default=0xffffffffffffffff)
        end = max((segment['start'] + segment['size'] for segment in segments), default=0)
        module['load_address'] = base
        module['span_size'] = (end - base) & 0xffffffff
        module['mapped_size'] = sum(segment['size'] for segment in segments)
        module['version_string'] = module_version_string(module['version'], module['sdk_version'])
        at += 0x10
        modules.append(module)
    return modules


def assign_saved_module_paths(modules, process):
    path = process.get('path')
    if not path:
        return
    entry = process.get('entry', 0) & ~1
    if entry:
        # DebugServer associates the process path with the first executable segment
        # containing the entry point. MODULE_INFO carries no other module paths.
        for module in modules:
            if any(segment['attributes'] & 1 and segment['start'] <= entry < segment['start'] + segment['size']
                   for segment in module['segments']):
                module['path'] = path
                module['sdk_path'] = path[6:].replace('/', '\\') if path.startswith('host0:') else path
                return
    # Keep the raw path association available when only a unique fingerprint survives.
    if process.get('fingerprint'):
        main = [module for module in modules if module['fingerprint'] == process['fingerprint']]
        if len(main) == 1:
            main[0]['path'] = path


def module_metadata(data):
    if len(data) < 8 or u32(data, 0) != 2:
        raise ValueError('Unsupported META_DATA_INFO version')
    count = u32(data, 4)
    if count > (len(data) - 8) // 8:
        raise ValueError('Metadata records exceed META_DATA_INFO')
    rows = []
    seen = set()
    at = 8
    for _ in range(count):
        if at + 8 > len(data):
            raise ValueError('Truncated module metadata record')
        uid, size = struct.unpack_from('<2I', data, at)
        at += 8
        end = at + ((size + 3) & ~3)
        if end > len(data):
            raise ValueError(f'Module {uid:#x} metadata exceeds its note')
        if uid not in seen:
            # Target Manager inserts these bytes in a map keyed by module UID.
            rows.append(dict(module=uid, size=size, data=data[at:at + size]))
            seen.add(uid)
        at = end
    if any(data[at:]):
        raise ValueError('META_DATA_INFO has bytes after its last module')
    return rows


def decode_objects(data, fixed, named=True, with_process=True):
    """Kernel objects: UID, owner process, name, then raw fields."""
    rows = []
    for entry, waiters in table(data, fixed=fixed):
        row = {'uid': u32(entry, 4)}
        at = 8
        if with_process:
            row['process'] = u32(entry, at)
            at += 4
        if named:
            row['name'] = c_string(entry, at, 32)
            at += 32
        row['fields'] = words(entry[at:])
        row['waiters'] = [{'process': p, 'thread': t} for p, t in waiters]
        rows.append(row)
    return rows


# Version, fixed prefix size, waiter-count indices, trailing fields.
SYNC_LAYOUTS = {
    'SEMAPHORE_INFO': (1, 68, (16,), 0), 'EVENTFLAG_INFO': (1, 64, (15,), 0),
    'MUTEX_INFO': (9, 68, (16,), 4), 'LWMUTEX_INFO': (1, 64, (15,), 0),
    'VPL_INFO': (1, 56, (13,), 0), 'FPL_INFO': (1, 60, (14,), 0),
    'THREAD_EVENT_HANDLER_INFO': (1, 60, (), 0),
    'MESG_PIPE_INFO': (17, 68, (15, 16), 0),
    'CALLBACK_INFO': (1, 72, (), 0), 'CONDVAR_INFO': (1, 60, (14,), 0),
    'LWCONDVAR_INFO': (6, 56, (13,), 8), 'RWLOCK_INFO': (18, 60, (13, 14), 8),
    'SMPL_EVENT_INFO': (17, 64, (15,), 0), 'TIMER_INFO': (17, 100, (24,), 12),
}
SYNC_LEGACY_VERSIONS = {
    'MUTEX_INFO': 1, 'MESG_PIPE_INFO': 1, 'LWCONDVAR_INFO': 2,
    'RWLOCK_INFO': 1, 'TIMER_INFO': 3,
}


def common_event_fields(pattern, low, high):
    return dict(pattern=pattern, user_data=[low, high], event_user_data=low | high << 32)


def saved_sync_objects(data, kind):
    version, size, counts, trailer_size = SYNC_LAYOUTS[kind]
    recorded_version = u32(data, 0)
    if recorded_version != version and recorded_version != SYNC_LEGACY_VERSIONS.get(kind):
        raise ValueError(f'Unsupported {kind} version')
    if recorded_version != version:
        trailer_size = 0
    # Lightweight mutex records carry only one thread ID for each waiter.
    waiter_size = 4 if kind == 'LWMUTEX_INFO' else 8
    rows = []
    at = 8
    for _ in range(u32(data, 4)):
        fields = struct.unpack_from(f'<{size // 4}I', data, at)
        waiters = sum(fields[index] for index in counts)
        if kind == 'MESG_PIPE_INFO' and recorded_version == version:
            trailer_size = fields[0] - size - waiters * 8
            if trailer_size not in (0, 12):
                raise ValueError('Invalid message pipe record extent')
        end_waiters = at + size + waiter_size * waiters
        end = end_waiters + trailer_size
        if end > len(data):
            raise ValueError(f'{kind} entry exceeds its saved note')
        processless = kind in ('LWMUTEX_INFO', 'LWCONDVAR_INFO', 'VPL_INFO', 'FPL_INFO')
        name_offset = 16 if kind == 'CALLBACK_INFO' else 8 if processless else 12
        waiter_data = data[at + size:end_waiters]
        if kind == 'LWMUTEX_INFO':
            waiting_threads = [dict(thread=uid) for uid, in struct.iter_unpack('<I', waiter_data)]
        else:
            waiting_threads = [dict(process=pid, thread=uid) for pid, uid in struct.iter_unpack('<2I', waiter_data)]
        row = dict(uid=fields[1], name=c_string(data, at + name_offset, 32, encoding='utf-8'), fields=list(fields),
                   waiters=waiting_threads)
        if not processless:
            row['process'] = fields[2]
        if kind in ('SEMAPHORE_INFO', 'EVENTFLAG_INFO', 'MUTEX_INFO', 'LWMUTEX_INFO', 'MESG_PIPE_INFO'):
            row['fields'] = words(data[at + name_offset + 32:at + size]) + words(data[end_waiters:end])
        if kind == 'SEMAPHORE_INFO':
            initial, current, maximum = struct.unpack_from('<3i', data, at + 52)
            row.update(attributes=fields[11], reference_count=fields[12],
                       initial_count=initial, current_count=current, maximum_count=maximum)
        elif kind == 'EVENTFLAG_INFO':
            row.update(attributes=fields[11], reference_count=fields[12],
                       initial_pattern=fields[13], current_pattern=fields[14])
        elif kind in ('MUTEX_INFO', 'LWMUTEX_INFO'):
            lightweight = kind == 'LWMUTEX_INFO'
            counts_at = 48 if lightweight else 52
            initial, current, owner = struct.unpack_from('<2iI', data, at + counts_at)
            row.update(attributes=fields[10 if lightweight else 11], owner=owner,
                       initial_count=initial, current_count=current)
            if lightweight:
                row['work'] = fields[11]
            else:
                row['reference_count'] = fields[12]
                if trailer_size:
                    row['ceiling_priority'] = struct.unpack_from('<i', data, end_waiters)[0]
        elif kind == 'MESG_PIPE_INFO':
            send_waiters, receive_waiters = fields[15:17]
            row.update(attributes=fields[11], reference_count=fields[12], buffer_size=fields[13], free_size=fields[14],
                       send_waiters=send_waiters, receive_waiters=receive_waiters,
                       send_threads=row['waiters'][:send_waiters], receive_threads=row['waiters'][send_waiters:])
            if trailer_size:
                row.update(common_event_fields(*struct.unpack_from('<3I', data, end_waiters)))
        elif kind == 'CALLBACK_INFO':
            tags = ('attributes', 'reference_count', 'entry', 'common', 'notify_count', 'notify_arg')
            row.update(zip(tags, fields[12:18]))
            row['thread'] = fields[3]
        elif kind == 'CONDVAR_INFO':
            row.update(attributes=fields[11], reference_count=fields[12], mutex=fields[13])
        elif kind == 'LWCONDVAR_INFO':
            row.update(attributes=fields[10], reference_count=fields[11], mutex=fields[12])
            if trailer_size:
                work, mutex_work = struct.unpack_from('<2I', data, end_waiters)
                row.update(work=work, mutex_work=mutex_work)
        elif kind == 'RWLOCK_INFO':
            read_waiters, write_waiters = fields[13:15]
            row.update(attributes=fields[11], reference_count=fields[12], read_waiters=read_waiters,
                       write_waiters=write_waiters, read_threads=row['waiters'][:read_waiters],
                       write_threads=row['waiters'][read_waiters:])
            if trailer_size:
                owner, depth = struct.unpack_from('<Ii', data, end_waiters)
                row.update(owner=owner, lock_count=depth)
        elif kind == 'SMPL_EVENT_INFO':
            row.update(attributes=fields[11], **common_event_fields(*fields[12:15]))
        elif kind == 'TIMER_INFO':
            tags = ('base_time', 'current_time', 'schedule', 'interval')
            row.update(zip(tags, struct.unpack_from('<4Q', data, at + 56)))
            row.update(attributes=fields[11], reference_count=fields[12], active=bool(fields[13]),
                       type=fields[22], repeat=bool(fields[23]))
            if trailer_size:
                row.update(common_event_fields(*struct.unpack_from('<3I', data, end_waiters)))
        elif kind == 'VPL_INFO':
            row.update(attributes=fields[10], max_bytes_size=fields[11], unused_bytes_size=fields[12])
        elif kind == 'FPL_INFO':
            row.update(attributes=fields[10], block_byte_size=fields[11],
                       allocated_block_count=fields[12], unused_block_count=fields[13])
        elif kind == 'THREAD_EVENT_HANDLER_INFO':
            row.update(target_thread=fields[11], event_mask=fields[12], handler=fields[13],
                       common_argument=fields[14])
        if counts:
            row['reported_waiters'] = waiters
        rows.append(row)
        at = end
    return rows


def decode_files(data):
    if u32(data, 0) != 5:
        raise ValueError('Unsupported FILE_INFO layout')
    rows = []
    at = 8
    for _ in range(u32(data, 4)):
        uid, directory, flags, pid, mode, position, size, scheduler = struct.unpack_from('<5IqqI', data, at + 4)
        row = dict(uid=uid, process=pid, is_directory=bool(directory), flags=flags, mode=mode,
                   position=position, size=size, io_scheduler_data=scheduler,
                   fields=words(data[at + 8:at + 72]), waiters=[])
        at += 72
        for label in ('resolved_path', 'open_path'):
            length = u32(data, at)
            row[label], at = note_path(data, at + 4, length)
        rows.append(row)
    return rows


def decode_memory_blocks(data):
    count = u32(data, 4)
    if u32(data, 0) != 1 or count > (len(data) - 8) // MEMORY_BLOCK.size:
        raise ValueError('Unsupported or truncated MEM_BLK_INFO')
    start = 8
    end = start + count * MEMORY_BLOCK.size
    blocks = []
    for row in MEMORY_BLOCK.iter_unpack(data[start:end]):
        block = memory_block(row)
        # The saved-note reader initializes the SDK attributes field to zero.
        # Keep the original words in fields for inspection.
        block['attributes'] = 0
        blocks.append(block)
    return blocks


def decode_tty(data):
    size = u32(data, 8)
    # The native debug-tail buffer can be right-aligned with zero padding.
    return data[12:12 + size].strip(b'\0').decode('utf-8', 'replace')


def decode_summary(data):
    rows = []
    for index in range(u32(data, 8)):
        kind, size, total = struct.unpack_from('<3I', data, 12 + index * 12)
        rows.append({'type': kind, 'name': NOTE_TYPES.get(kind, hex(kind)), 'size': size, 'saved': total})
    return rows


def decode_process(data):
    process, at = process_record(data, 4)
    if len(data) - at >= 8:
        time, = struct.unpack_from('<Q', data, at)
        process['process_time_us'] = time if time != 0xffffffffffffffff else None
    return {**process, 'words': words(data[8:])}


NATIVE_CORE_FILENAME = re.compile(
    r'psp2core-(?P<epoch>[0-9]{10})-(?:0x(?P<pid>[0-9a-f]{10})-'
    r'(?P<program>[^/\\:]*)|(?P<gpu>GPUCRASH))\.psp2dmp(?P<temporary>\.tmp)?'
)


def native_dump_identity(core, basename):
    """Report original plain dump filename fields separately from saved notes."""
    filename = None
    match = NATIVE_CORE_FILENAME.fullmatch(basename)
    if match:
        epoch = int(match['epoch'])
        pid = int(match['pid'], 16) if match['pid'] is not None else None
        if epoch <= 0xffffffff and (pid is None or pid <= 0xffffffff):
            filename = dict(kind='gpu-crash' if match['gpu'] else 'process', epoch=epoch,
                            pid=pid, program=match['program'], temporary=bool(match['temporary']))
    note = core.note('PROCESS_INFO')
    process = None
    match_process = None
    if note is not None:
        saved = decode_process(note)
        program = re.split(r'[/\\:]', saved['path'])[-1]
        process = dict(pid=saved['pid'], path=saved['path'], program=program)
        if filename is not None and filename['kind'] == 'process':
            match_process = filename['pid'] == process['pid'] and filename['program'] == program
    return dict(basename=basename, native_filename=filename, process=process,
                filename_matches_process=match_process, salvage=core.salvage)


def note_path(data, start, size):
    end = start + ((size + 3) & ~3)
    if end > len(data):
        raise ValueError('Path exceeds its saved record')
    return c_string(data, start, size, encoding='utf-8'), end


def unwind_ranges(data, offset):
    return dict(zip(('exidx_start', 'exidx_end', 'extab_start', 'extab_end'),
                    struct.unpack_from('<4I', data, offset)))


def process_record(data, start, external=False):
    extra = 4 if external else 0
    flags_at = start + 8 + extra
    size_at = flags_at + 76
    path, end = note_path(data, size_at + 4, u32(data, size_at))
    process = {
        'pid': u32(data, start + 4), 'flags': u32(data, flags_at),
        'name': c_string(data, flags_at + 4, 32, encoding='utf-8'),
        'cpu_affinity': u32(data, flags_at + 40), 'entry': u32(data, flags_at + 44),
        'fingerprint': u32(data, flags_at + 48), 'parent_pid': u32(data, flags_at + 52),
        'stop_reason': u32(data, flags_at + 60), 'stop_reason_detail': u32(data, flags_at + 64),
        'path': path,
    }
    if external:
        process['budget_id'] = u32(data, start + 8)
        process['priority'] = u32(data, flags_at + 36)
        # The stock external-process reader normalizes this stop reason.
        if process['stop_reason'] == 0x50001:
            process['raw_stop_reason'] = process['stop_reason']
            process['stop_reason'] = 0x70000
    if end + 16 <= len(data):
        process['unwind'] = unwind_ranges(data, end)
        end += 16
    elif external:
        raise ValueError('Truncated external process unwind record')
    return process, end


def version6_note_count(data, minimum_size, name):
    if len(data) < 8 or u32(data, 0) != 6:
        raise ValueError(f'Unsupported {name} layout')
    count = u32(data, 4)
    if count > (len(data) - 8) // minimum_size:
        raise ValueError(f'{name} records exceed the note')
    return count


def external_processes(data):
    rows = []
    at = 8
    for _ in range(version6_note_count(data, 92 + 16, 'EXTNL_PROC_INFO')):
        row, at = process_record(data, at, external=True)
        rows.append(row)
    return rows


def app_info(data):
    if len(data) < 260 or u32(data, 0) != 6:
        raise ValueError('Unsupported APP_INFO layout')
    return dict(title_id=c_string(data, 8, 10), name=c_string(data, 18, 128, encoding='utf-8'),
                app_version=c_string(data, 146, 6), sdk_version=u32(data, 152),
                strings=strings(data[8:], 2))


def app_list(data):
    rows = []
    at = 8
    for _ in range(version6_note_count(data, 76, 'APP_LIST_INFO')):
        path, end = note_path(data, at + 76, u32(data, at + 72))
        tags = ('app_id', 'parent_app_id', 'pid', 'parent_pid')
        row = dict(zip(tags, struct.unpack_from('<4I', data, at + 4)))
        row['launch_source_app_id'] = struct.unpack_from('<i', data, at + 8)[0]
        row['launch_source_pid'] = struct.unpack_from('<i', data, at + 16)[0]
        row['name'] = c_string(data, at + 20, 32, encoding='utf-8')
        tags = ('budget_id', 'launch_mode', 'process_attributes', 'fd_limit', 'directory_limit')
        row.update(zip(tags, struct.unpack_from('<5I', data, at + 52)))
        row['path'] = path
        rows.append(row)
        at = end
    return rows


DEVICE_OWNER_FIELDS = (
    ('exclusive_sound_pid', 'pid'), ('main_audio_pid', 'pid'), ('background_audio_pid', 'pid'),
    ('voice_audio_pid', 'pid'), ('audio_input_pid', 'pid'), ('back_port_owner_pid', 'pid'),
    ('input_owner_pid', 'pid'), ('bluetooth_remote_controller_app_id', 'app_id'),
    ('shell_pid', 'pid'), ('active_app_id', 'app_id'), ('display_owner_0', 'pid'),
    ('display_owner_1', 'pid'), ('system_chat_app_id', 'app_id'), ('background_render_app_id', 'app_id'),
)
DEVICE_OWNER_PID_LISTS = ('rendering_pids', 'touch_pids')


def device_info(data):
    if len(data) < 72 or u32(data, 0) != 6:
        raise ValueError('Unsupported DEVICE_INFO layout')
    tags = (name for name, _ in DEVICE_OWNER_FIELDS)
    result = dict(zip(tags, struct.unpack_from('<14I', data, 8)))
    at = 64
    for name in DEVICE_OWNER_PID_LISTS:
        if at + 4 > len(data):
            raise ValueError('Device process list header exceeds its saved note')
        count = u32(data, at)
        at += 4
        if count > (len(data) - at) // 4:
            raise ValueError('Device process list exceeds its saved note')
        result[name] = list(struct.unpack_from(f'<{count}I', data, at))
        at += count * 4
    return result


def saved_device_owners(decoded):
    """Resolve recorded device owner IDs through the captured metadata tables."""
    note_types = {'DEVICE_INFO': dict, 'PROCESS_INFO': dict, 'EXTNL_PROC_INFO': list,
                  'APP_LIST_INFO': list, 'BUDGET_INFO': list}
    sources, notes = {}, {}
    for name, shape in note_types.items():
        value = decoded.get(name)
        if name not in decoded:
            notes[name] = 'missing'
        elif isinstance(value, shape) and not (shape is dict and 'error' in value):
            notes[name] = 'recorded'
            sources[name] = value
        else:
            notes[name] = 'unreadable'
    if 'DEVICE_INFO' not in sources:
        raise ValueError('The dump did not save readable DEVICE_INFO')

    budget_matches = {}
    for row in sources.get('BUDGET_INFO', ()):
        budget_matches.setdefault(row['uid'], []).append(dict(uid=row['uid'], name=row['name']))

    def identity(row, note):
        result = dict(note=note, pid=row['pid'], name=row['name'], path=row['path'])
        if 'budget_id' in row:
            result['budget_id'] = row['budget_id']
            result['budgets'] = budget_matches.get(row['budget_id'], [])
        return result

    by_pid = {}
    process = sources.get('PROCESS_INFO')
    if process is not None:
        by_pid[process['pid']] = [identity(process, 'PROCESS_INFO')]
    for row in sources.get('EXTNL_PROC_INFO', ()):
        by_pid.setdefault(row['pid'], []).append(identity(row, 'EXTNL_PROC_INFO'))

    app_by_id, app_by_pid = {}, {}
    for row in sources.get('APP_LIST_INFO', ()):
        info = dict(identity(row, 'APP_LIST_INFO'), app_id=row['app_id'])
        app_by_id.setdefault(row['app_id'], []).append(info)
        app_by_pid.setdefault(row['pid'], []).append(info)

    def owner(kind, identifier):
        if kind == 'pid':
            apps = app_by_pid.get(identifier, [])
            processes = by_pid.get(identifier, [])
        else:
            apps = app_by_id.get(identifier, [])
            processes = [item for pid in dict.fromkeys(app['pid'] for app in apps)
                         for item in by_pid.get(pid, ())]
        return {kind: identifier, 'applications': apps, 'processes': processes}

    device = sources['DEVICE_INFO']
    owners = {name: owner(kind, device[name]) for name, kind in DEVICE_OWNER_FIELDS}
    for name in DEVICE_OWNER_PID_LISTS:
        owners[name] = [owner('pid', pid) for pid in device[name]]
    return dict(note_status=notes, owners=owners)


def budget_info(data):
    rows = []
    at = 8
    for _ in range(version6_note_count(data, 44, 'BUDGET_INFO')):
        count = u32(data, at + 40)
        row = dict(uid=u32(data, at + 4), name=c_string(data, at + 8, 32, encoding='utf-8'), partitions=[])
        at += 44
        if count > (len(data) - at) // 528:
            raise ValueError('Budget partitions exceed their saved note')
        for _ in range(count):
            segment_count = u32(data, at + 44)
            if segment_count > 8:
                raise ValueError('Budget partition has more than eight segments')
            partition = dict(uid=u32(data, at + 4), name=c_string(data, at + 8, 32, encoding='utf-8'),
                             type=u32(data, at + 40), segments=[])
            tags = ('physical_base', 'size', 'free_size', 'minimum_free_size', 'number_of_units')
            for index in range(segment_count):
                values = struct.unpack_from('<14I', data, at + 52 + index * 60)
                segment = dict(zip(tags, values[:5]))
                segment['free_count'] = list(values[5:])
                partition['segments'].append(segment)
            row['partitions'].append(partition)
            at += 528
        rows.append(row)
    return rows


def system_device_info(data):
    if len(data) < 180 or u32(data, 0) != 17:
        raise ValueError('Unsupported SYS_DEVICE_INFO layout')
    game, memory = 4, 68
    return dict(
        game_card=dict(name=c_string(data, game + 8, 32), present=bool(u32(data, game + 44))),
        memory_card=dict(name=c_string(data, memory + 8, 32), present=bool(u32(data, memory + 44)),
                         media_type=u32(data, memory + 48), write_protected=bool(u32(data, memory + 52)),
                         capacity=struct.unpack_from('<Q', data, memory + 56)[0],
                         secondary_capacity=struct.unpack_from('<Q', data, memory + 64)[0],
                         sector_size=struct.unpack_from('<Q', data, memory + 72)[0],
                         block_size=u32(data, memory + 80)),
    )


def fiber_info(data):
    if len(data) < 8 or u32(data, 0) != 2:
        raise ValueError('Unsupported FIBER_INFO version')
    count = u32(data, 4)
    if count > (len(data) - 8) // 168:
        raise ValueError('Fiber records exceed FIBER_INFO')
    rows = []
    for index in range(count):
        at = 8 + index * 168
        tags = ('state', 'context', 'context_size', 'entry', 'thread', 'fpscr')
        row = dict(address=u32(data, at + 4), name=c_string(data, at + 8, 32, encoding='utf-8'))
        row.update(zip(tags, struct.unpack_from('<6I', data, at + 40)))
        row['r4_r11'] = list(struct.unpack_from('<8I', data, at + 64))
        row['sp'], row['lr'] = struct.unpack_from('<2I', data, at + 96)
        row['d8_d15'] = list(struct.unpack_from('<8Q', data, at + 104))
        rows.append(row)
    return rows


def ult_runtimes(data):
    if len(data) < 8 or u32(data, 0) != 2:
        raise ValueError('Unsupported ULT_INFO version')
    at = 8
    rows = []
    runtimes = u32(data, 4)
    if runtimes > (len(data) - at) // 52:
        raise ValueError('ULT runtimes exceed their saved note')
    for index in range(runtimes):
        if at + 52 > len(data):
            raise ValueError('Truncated saved ULT runtime')
        workers, capacity, count = struct.unpack_from('<3I', data, at + 40)
        runtime = dict(address=u32(data, at + 4), name=c_string(data, at + 8, 32),
                       worker_threads=workers, capacity=capacity, threads=[])
        at += 52
        remaining_headers = (runtimes - index - 1) * 52
        if count > (len(data) - at - remaining_headers) // 68:
            raise ValueError('ULT threads exceed their saved runtime note')
        for _ in range(count):
            state, entry, entry_arg, thread, exit_code, fiber = struct.unpack_from('<6I', data, at + 40)
            runtime['threads'].append(dict(address=u32(data, at + 4), name=c_string(data, at + 8, 32),
                                           state=state, entry=entry, entry_arg=entry_arg, thread=thread,
                                           exit_code=exit_code, fiber=fiber))
            at += 68
        rows.append(runtime)
    return rows


ULT_FIELDS = {
    'ULT_SEMA_INFO': ('attributes', 'waiting_pool', 'count', 'reported_waiters'),
    'ULT_MUTEX_INFO': ('attributes', 'waiting_pool', 'locked', 'recursive_lock_count', 'owner_thread', 'reported_waiters'),
    'ULT_Q_POOL_INFO': ('attributes', 'data_capacity', 'available_data', 'data_size', 'queue_capacity', 'used_queues'),
    'ULT_WQPOOL_INFO': ('thread_capacity', 'free_threads', 'object_capacity', 'used_objects'),
    'ULT_QUEUE_INFO': ('attributes', 'waiting_pool', 'data_pool', 'data_size', 'send_waiters', 'receive_waiters', 'data_count'),
    'ULT_RWLOCK_INFO': ('attributes', 'waiting_pool', 'state', 'num_readers', 'read_waiters', 'write_waiters'),
    'ULT_COND_INFO': ('attributes', 'mutex', 'reported_waiters'),
}

# Target Manager ISyncPrimitiveInfo and ISyncPrimitiveInfo2 collections with saved notes.
SAVED_OBJECT_COLLECTIONS = {
    'Semaphores': 'SEMAPHORE_INFO',
    'Events': 'EVENTFLAG_INFO',
    'Mutexes': 'MUTEX_INFO',
    'LightWeightMutexes': 'LWMUTEX_INFO',
    'VariableLengthPools': 'VPL_INFO',
    'FixedLengthPools': 'FPL_INFO',
    'MessagePipes': 'MESG_PIPE_INFO',
    'Callbacks': 'CALLBACK_INFO',
    'ThreadEventHandlers': 'THREAD_EVENT_HANDLER_INFO',
    'RWLocks': 'RWLOCK_INFO',
    'ConditionalVariables': 'CONDVAR_INFO',
    'LightWeightConditionalVariables': 'LWCONDVAR_INFO',
    'Timers': 'TIMER_INFO',
    'SimpleEvents': 'SMPL_EVENT_INFO',
    'UltSemaphores': 'ULT_SEMA_INFO',
    'UltMutexes': 'ULT_MUTEX_INFO',
    'UltQueueDataResourcePools': 'ULT_Q_POOL_INFO',
    'UltWaitingQueueResourcePools': 'ULT_WQPOOL_INFO',
    'UltQueues': 'ULT_QUEUE_INFO',
    'UltRWLocks': 'ULT_RWLOCK_INFO',
    'UltConditionalVariables': 'ULT_COND_INFO',
}

def saved_objects(decoded, collection):
    if 'pid' not in decoded.get('PROCESS_INFO', {}):
        raise ValueError('The dump does not contain a saved process')
    note = SAVED_OBJECT_COLLECTIONS[collection]
    rows = decoded.get(note, [])
    if not isinstance(rows, list):
        raise ValueError(f"Cannot enumerate {collection}: {rows.get('error', 'invalid saved note')}")
    return rows


def object_summary(decoded):
    """Format the saved process's synchronization counts like psp2ctrl."""
    collections = {name: saved_objects(decoded, name) for name, _ in OBJECT_SUMMARY_TYPES.values()}
    return format_object_summary(collections)


def saved_deadlocks(decoded):
    pid = decoded.get('PROCESS_INFO', {}).get('pid')
    if pid is None:
        raise ValueError('The dump does not contain a saved process')
    threads = [dict(thread_id=row['uid'], name=row['name'], wait_type=row['wait_type'],
                    wait_target=row['wait_id'], wait_timeout=row.get('wait_timeout')) for row in decoded['threads']]
    objects = []
    missing = []
    invalid = {}
    owner_unavailable = []
    for note, kind in (('MUTEX_INFO', 'mutex'), ('LWMUTEX_INFO', 'lightweight_mutex'), ('RWLOCK_INFO', 'rwlock')):
        rows = decoded.get(note)
        if rows is None:
            missing.append(note)
            continue
        if not isinstance(rows, list):
            invalid[note] = rows.get('error', 'invalid saved note')
            continue
        for row in rows:
            if 'owner' not in row:
                owner_unavailable.append(dict(kind=kind, id=row['uid'], name=row['name']))
                continue
            objects.append(dict(kind=kind, id=row['uid'], name=row['name'], owner_tid=row['owner']))
    return dict(pid=pid, missing_notes=missing, invalid_notes=invalid,
                owner_unavailable=owner_unavailable, **deadlock_cycles(pid, threads, objects))


def saved_thread_waits(decoded):
    """Present saved kernel-thread waits and recorded object memberships."""
    pid = decoded.get('PROCESS_INFO', {}).get('pid')
    links = {}
    captured, unreadable = [], []
    for collection, note in SAVED_OBJECT_COLLECTIONS.items():
        if collection.startswith('Ult') or note not in decoded:
            continue
        objects = decoded[note]
        if not isinstance(objects, list):
            unreadable.append(note)
            continue
        captured.append(note)
        if pid is None:
            continue
        for obj in objects:
            for waiter in obj.get('waiters', ()):
                if waiter.get('process', pid) == pid:
                    links.setdefault(waiter['thread'], []).append(
                        dict(collection=collection, note=note, uid=obj['uid'], name=obj['name'],
                             waiter=waiter))

    rows = []
    for thread in decoded['threads']:
        tid = thread['uid']
        kind, target = thread['wait_type'], thread['wait_id']
        words = thread.get('wait_detail')
        memberships = [dict(link, matches_wait_target=link['uid'] == target)
                       for link in links.get(tid, ())]
        rows.append(dict(thread_id=tid, name=thread['name'], wait_type=kind, wait_target=target,
                         sdk_wait_state=SDK_WAIT_TYPES.get(kind), wait_timeout=thread.get('wait_timeout'),
                         wait_details=words, extended_wait=extended_wait_detail(kind, words) if words else None,
                         object_links=memberships))
    return dict(pid=pid, captured_object_notes=captured, unreadable_object_notes=unreadable, threads=rows)


def ult_objects(data, kind):
    version = u32(data, 0)
    if version != 7 and (kind != 'ULT_RWLOCK_INFO' or version != 17):
        raise ValueError(f'Unsupported {kind} version')
    tags = ULT_FIELDS[kind]
    at = 8
    rows = []
    for _ in range(u32(data, 4)):
        start = at
        row = dict(address=u32(data, at + 4), name=c_string(data, at + 8, 32, encoding='utf-8'))
        row.update(zip(tags, struct.unpack_from(f'<{len(tags)}I', data, at + 40)))
        at += 40 + 4 * len(tags)
        waiters = row.get('reported_waiters', 0)
        if kind == 'ULT_QUEUE_INFO':
            waiters = row['send_waiters'] + row['receive_waiters']
        elif kind == 'ULT_RWLOCK_INFO':
            waiters = row['read_waiters'] + row['write_waiters']
            if version == 17:
                # The counts locate the writer word. The extent locates the next record.
                end = start + u32(data, start)
                if not at + 4 * waiters + 4 <= end <= len(data):
                    raise ValueError('Invalid saved ULT reader/writer lock extent')
        if waiters > (len(data) - at) // 4:
            raise ValueError('ULT waiters exceed their saved note')
        row['waiters'] = list(struct.unpack_from(f'<{waiters}I', data, at))
        at += waiters * 4
        if kind == 'ULT_RWLOCK_INFO':
            row['read_threads'] = row['waiters'][:row['read_waiters']]
            row['write_threads'] = row['waiters'][row['read_waiters']:]
            if version == 17:
                row['writer_thread'] = u32(data, at)
                at = end
        if kind == 'ULT_QUEUE_INFO':
            row['send_threads'] = row['waiters'][:row['send_waiters']]
            row['receive_threads'] = row['waiters'][row['send_waiters']:]
            payload_size = row['data_count'] * row['data_size']
            end = at + ((payload_size + 3) & ~3)
            if end > len(data):
                raise ValueError('ULT queue payload exceeds its saved note')
            row['queue_data'] = data[at:at + payload_size]
            at = end
        rows.append(row)
    return rows


def decode_corefile(data):
    if len(data) < 40 or u32(data, 0) != 1:
        raise ValueError('Unsupported COREFILE_INFO layout')
    program_class = u32(data, 12)
    if program_class >= 4:
        raise ValueError('Invalid COREFILE_INFO program class')
    return dict(version=1, format_version=list(data[8:12]), program_class=program_class)


def decode_system(data):
    if len(data) < 72 or u32(data, 0) not in (1, 4):
        raise ValueError('Unsupported SYSTEM_INFO layout')
    version = u32(data, 8)
    info = dict(version=u32(data, 0), firmware='%x.%02x' % (version >> 24, version >> 16 & 0xff),
                firmware_word=version, kernel_firmware_word=u32(data, 16), hardware_type=u32(data, 40),
                dipsw=u32(data, 44), flags=u32(data, 48), is_dolce=bool(u16(data, 52)), words=words(data[8:]))
    if len(data) >= 80:
        info['timestamp'], = struct.unpack_from('<Q', data, 72)
    if len(data) >= 84:
        info['qa_enabled'] = bool(u32(data, 80))
    for index, field in enumerate(('vsh_build_number', 'gpi', 'grown_physical_memory')):
        offset = 84 + 4 * index
        if len(data) >= offset + 4:
            info[field] = u32(data, offset)
    return info


def build_version(data):
    if len(data) < 220 or u32(data, 0) != 6:
        raise ValueError('Unsupported BUILD_VER_INFO layout')
    revisions = words(data[8:20])
    builds = dict(zip(('system', 'shell', 'security'), revisions))
    sources = {key: c_string(data, 20 + index * 64, 64)
               for index, key in enumerate(builds)}
    return dict(revisions=builds, repositories=sources, sdk_build_number=u32(data, 212),
                shell_build_number=u32(data, 216), numbers=revisions, branch=sources['system'])


def hardware_info(data):
    if len(data) != 128 or u32(data, 0) != 4:
        raise ValueError('Unsupported HW_INFO layout')
    return dict(product_code=u32(data, 8), product_subcode=u32(data, 12), qa_flags=words(data[16:32]),
                qa_profile=c_string(data, 32, 16))


def event_log_info(data):
    from event_schema import cp_event_records

    if len(data) != 2060 or u32(data, 0) != 9:
        raise ValueError('Unsupported EVENT_LOG_INFO layout')
    count = u16(data, 8)
    records = data[12:]
    result = dict(recorded_blocks=count, data=records)
    try:
        result['events'] = list(cp_event_records(records, count))
    except (ValueError, struct.error) as error:
        result['error'] = str(error)
    return result


def decode_raw(data):
    return {'version': u32(data, 0) if len(data) >= 4 else None, 'size': len(data),
            'strings': strings(data)[:64], 'words': words(data[:256])}


def user_data(data):
    if len(data) < 12 or u32(data, 0) != 6:
        raise ValueError('Invalid USER_INFO version or header')
    size = u32(data, 8)
    if size > 0x4000 or size > len(data) - 12:
        raise ValueError('USER_INFO payload exceeds its note')
    return data[12:12 + size]


def screenshot_info(data):
    header = struct.Struct('<6I')
    if len(data) < header.size:
        raise ValueError('Truncated SCREENSHOT_INFO header')
    version, _, vblank_count, width, height, pixel_format = header.unpack_from(data)
    if version != 8 or width > 960 or height > 544 or (width == 0) != (height == 0):
        raise ValueError('Invalid SCREENSHOT_INFO version or dimensions')
    if len(data) != header.size + 4 * width * height:
        raise ValueError('SCREENSHOT_INFO pixel extent disagrees with dimensions')
    return dict(version=version, pixel_format=pixel_format, width=width, height=height, vblank_count=vblank_count)


def screenshot_image(data, suffix, *, sdk_output=False):
    from vcp_capture import screenshot_bytes

    info = screenshot_info(data)
    width, height = info['width'], info['height']
    if not width:
        raise ValueError('The dump contains an empty screenshot')
    if info['pixel_format'] != 0:
        raise ValueError(f"Unsupported screenshot pixel format {info['pixel_format']:#x}")
    return screenshot_bytes(width, height, data[24:], suffix, sdk_output=sdk_output)


def screenshot_png(data):
    return screenshot_image(data, '.png')


def decode(core):
    result = {'notes': [{'name': n.name, 'type': n.type, 'size': len(n.data)} for n in core.notes],
              'segments': [{'address': s.address, 'size': len(s.data), 'flags': s.flags} for s in core.segments]}
    decoders = {
        'PROCESS_INFO': decode_process,
        'SYSTEM_INFO': decode_system,
        'COREFILE_INFO': decode_corefile,
        'APP_INFO': app_info,
        'APP_LIST_INFO': app_list,
        'EXTNL_PROC_INFO': external_processes,
        'DEVICE_INFO': device_info,
        'SYS_DEVICE_INFO': system_device_info,
        'BUDGET_INFO': budget_info,
        'FIBER_INFO': fiber_info,
        'ULT_INFO': ult_runtimes,
        'BUILD_VER_INFO': build_version,
        'HW_INFO': hardware_info,
        'EVENT_LOG_INFO': event_log_info,
        'META_DATA_INFO': module_metadata,
        'LIBRARY_INFO': decode_libraries,
        'MEM_BLK_INFO': decode_memory_blocks,
        'FILE_INFO': decode_files,
        'TTY_INFO': decode_tty,
        'TTY_INFO2': decode_tty,
        'USER_INFO': lambda d: {'version': u32(d, 0), 'size': len(user_data(d))},
        'SCREENSHOT_INFO': screenshot_info,
        'SUMMARY_INFO': decode_summary,
        'SYSTEM_INFO2': lambda d: {'size': len(d), 'magic': d[6:12].decode('latin-1'), 'encrypted': True},
        'GPU_INFO': gpu_snapshot,
        'GPU_ACT_INFO': gpu_activity,
    }
    skipped = {'THREAD_INFO', 'THREAD_REG_INFO', 'STACK_INFO', 'MODULE_INFO'}
    result['threads'] = decode_threads(core) if core.note('THREAD_INFO') else []
    result['modules'] = decode_modules(core)
    for note in core.notes:
        if note.name in skipped or note.type == 0x1005:
            continue
        kind = NOTE_TYPES.get(note.type)
        if (kind not in SYNC_LAYOUTS and kind not in ULT_FIELDS
                and kind not in ('APP_INFO', 'APP_LIST_INFO', 'EXTNL_PROC_INFO', 'BUDGET_INFO', 'DEVICE_INFO',
                                 'META_DATA_INFO', 'GPU_INFO', 'GPU_ACT_INFO')):
            kind = note.name
        try:
            if kind in SYNC_LAYOUTS:
                result[kind] = saved_sync_objects(note.data, kind)
            elif kind in ULT_FIELDS:
                result[kind] = ult_objects(note.data, kind)
            else:
                result[kind] = decoders.get(kind, decode_raw)(note.data)
        except (ValueError, struct.error, IndexError) as error:
            result[kind] = {'error': str(error), **decode_raw(note.data)}
    process = result.get('PROCESS_INFO', {})
    metadata = result.get('META_DATA_INFO')
    if isinstance(metadata, list):
        sizes = {row['module']: row['size'] for row in metadata}
        for module in result['modules']:
            if module['uid'] in sizes:
                module['metadata_size'] = sizes[module['uid']]
    assign_saved_module_paths(result['modules'], process)
    return result


# Symbols


def sdk_elf_fingerprint(path, kind):
    # The ARM SDK ELF reader recognizes two module-info layouts.
    offsets = {2: 44, 0xffa5: 44, 0xfe00: 52, 0xfe04: 52}
    if kind not in offsets:
        return None
    try:
        elf = Elf(path, kind)
    except ValueError:
        return None
    module = elf.sections.get('.sceModuleInfo.rodata')
    if module is None or module.kind != 1 or module.size < offsets[kind] + 4:
        return None
    return u32(elf.data, module.offset + offsets[kind]) or None


class Symbols:
    """addr2line over the ELF, for addresses inside the module it was loaded as."""

    def __init__(self, elf, modules):
        self.elf = elf
        self.tool = next((t for t in ('llvm-addr2line', 'arm-vita-eabi-addr2line', 'addr2line') if shutil.which(t)), None)
        self.cache = {}
        self.ranges = []
        self.fingerprint = None
        if not elf:
            return
        raw = Path(elf).read_bytes()
        self.fingerprint = sdk_elf_fingerprint(elf, u16(raw, 16))
        phoff, = struct.unpack_from('<I', raw, 28)
        phentsize, phnum = struct.unpack_from('<HH', raw, 42)
        loads = []
        for index in range(phnum):
            kind, _, address, _, _, memsz, _, _ = struct.unpack_from('<8I', raw, phoff + index * phentsize)
            if kind == 1:
                loads.append((address, memsz))
        # The module loaded at the ELF's address (a DevKit executable), else the one named
        # after the ELF, else the one whose first segment is closest to the ELF's size
        # (relocated: a PRX, or a retail executable, which loads at 0x81000000 plus a slide).
        def size_gap(module):
            return abs(module['segments'][0]['size'] - loads[0][1])
        candidates = [m for m in modules if m['segments']] if loads else []
        if self.fingerprint is not None:
            exact = [m for m in candidates if m.get('fingerprint') == self.fingerprint]
            candidates = exact or [m for m in candidates if not m.get('fingerprint')]
        stem = Path(elf).stem.replace('-', '_')
        found = ([m for m in candidates if m['segments'][0]['start'] == loads[0][0]] or
                 [m for m in candidates if m['name'] == stem] or
                 sorted((m for m in candidates if size_gap(m) < 0x10000), key=size_gap))
        if found:
            for (address, memsz), segment in zip(loads, found[0]['segments']):
                self.ranges.append((segment['start'], segment['start'] + memsz, address - segment['start']))

    def contains(self, address):
        return any(start <= address < end for start, end, _ in self.ranges)

    def lookup(self, addresses):
        wanted = [a for a in addresses if a not in self.cache and self.contains(a & ~1)]
        if wanted and self.tool:
            biased = []
            for a in wanted:
                bias = next(b for start, end, b in self.ranges if start <= (a & ~1) < end)
                biased.append('%#x' % ((a & ~1) + bias))
            output = subprocess.run([self.tool, '-f', '-C', '-e', self.elf, *biased], capture_output=True, text=True).stdout
            lines = output.splitlines()
            for index, address in enumerate(wanted):
                name = lines[2 * index] if 2 * index < len(lines) else '??'
                where = lines[2 * index + 1].rsplit('/', 1)[-1] if 2 * index + 1 < len(lines) else ''
                self.cache[address] = name if where.startswith('??') else '%s (%s)' % (name, where)
        return {a: self.cache.get(a, '') for a in addresses}


def describe_address(address, modules, symbols):
    for module in modules:
        for segment in module['segments']:
            if segment['start'] <= address < segment['start'] + segment['size']:
                name = symbols.lookup([address])[address] if symbols else ''
                where = '%s@%d+%#x' % (module['name'], segment['index'], address - segment['start'])
                return '%#010x %s%s' % (address, where, ' ' + name if name else '')
    return '%#010x' % address


def scan_stack(core, thread, symbols, limit):
    """Return addresses into the ELF found on the stack: a heuristic, not an unwind."""
    registers = thread['registers']
    if not registers or not symbols:
        return []
    sp = registers['r'][13]
    top = thread['stack_base'] + thread['stack_size']
    found = []
    for address in range(sp, top, 4):
        word = core.read(address, 4)
        if word is None:
            break
        value = u32(word, 0)
        # Thumb return addresses are odd.
        if value & 1 and symbols.contains(value & ~1):
            found.append((address, value))
            if len(found) >= limit:
                break
    names = symbols.lookup([v for _, v in found])
    return [(a, v, names[v]) for a, v in found]


# gdb


def note_bytes(name, kind, desc):
    name = name.encode() + b'\0'
    return struct.pack('<3I', len(name), len(desc), kind) + name.ljust((len(name) + 3) & ~3, b'\0') + desc.ljust((len(desc) + 3) & ~3, b'\0')


def prstatus(thread, signal):
    r = thread['registers']
    regs = list(r['r']) + [r['cpsr'], 0]
    return struct.pack('<3ih2xII4I8I18Ii', signal, 0, 0, signal, 0, 0, thread['uid'], 0, 0, 0, *([0] * 8), *regs, 1)


def vfp(thread):
    r = thread['registers']
    return struct.pack('<32QI', *(r['d'] or [0] * 32), r['fpscr'])


def prpsinfo(name):
    return struct.pack('<4cIHH4I16s80s', b'R', b'R', b'\0', b'\0', 0, 0, 0, 0, 0, 0, 0, name.encode()[:15], name.encode()[:79])


def write_gdb_core(core, decoded, path, *, unwind_code=()):
    """An ARM Linux core: faulting thread first (gdb's selected thread)."""
    fault = select_exception_thread(decoded['threads'])
    threads = [t for t in decoded['threads'] if t['registers']]
    threads.sort(key=lambda t: (t is not fault, t['stop_reason'] == 0, t['status'] != 1))
    process = decoded.get('PROCESS_INFO', {})
    notes = note_bytes('CORE', 3, prpsinfo(process.get('name', 'vita') if isinstance(process, dict) else 'vita'))
    for thread in threads:
        notes += note_bytes('CORE', 1, prstatus(thread, STOP_SIGNALS.get(thread['stop_reason'], 0)))
        notes += note_bytes('LINUX', 0x400, vfp(thread))
    segments = list(core.unique_segments())
    if len(segments) + len(unwind_code) < 0xfffe:
        segments.extend(unwind_code)
    count = 1 + len(segments)
    offset = 52 + 32 * count
    headers = [struct.pack('<8I', 4, offset, 0, 0, len(notes), 0, 4, 4)]
    payload = [notes]
    offset += len(notes)
    for segment in segments:
        offset = (offset + 3) & ~3
        payload.append(segment.data)
        headers.append(struct.pack('<8I', 1, offset, segment.address, 0, len(segment.data), len(segment.data),
                                   segment.flags & 7 or 6, 4))
        offset += len(segment.data)
    ident = b'\x7fELF\x01\x01\x01' + bytes(9)
    header = struct.pack('<16sHHIIIIIHHHHHH', ident, 4, 40, 1, 0, 52, 0, 0x05000000, 52, 32, count, 40, 0, 0)
    with open(path, 'wb') as out:
        out.write(header + b''.join(headers))
        for chunk in payload:
            out.write(b'\0' * ((-out.tell()) % 4))
            out.write(chunk)
    return threads


def load_command(elf, symbols, *, additional=False):
    """gdb's command to load the ELF where the dumped module sits: each section by its segment's slide."""
    quoted = '"' + str(elf).replace('\\', '\\\\').replace('"', '\\"') + '"'
    slides = {bias for _, _, bias in symbols.ranges} if symbols else set()
    if not slides or slides == {0}:
        command = 'add-symbol-file' if additional else 'file'
        return f'{command} {quoted}'
    raw = Path(elf).read_bytes()
    shoff, = struct.unpack_from('<I', raw, 32)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', raw, 46)
    headers = [struct.unpack_from('<10I', raw, shoff + i * shentsize) for i in range(shnum)]
    strings = headers[shstrndx][4]
    sections = []
    for name, _, flags, address, _, size, _, _, _, _ in headers:
        bias = next((b for start, end, b in symbols.ranges if start <= address - b < end), None)
        if flags & 2 and size and bias is not None:  # SHF_ALLOC
            label = raw[strings + name:raw.index(b'\0', strings + name)].decode()
            sections.append('-s %s %#x' % (label, address - bias))
    return 'add-symbol-file %s %s' % (quoted, ' '.join(sections))


def gdb_backtraces(core, decoded, elf, symbols, depth):
    gdb = next((t for t in ('gdb-multiarch', 'arm-vita-eabi-gdb') if shutil.which(t)), None)
    if not gdb:
        return 'gdb-multiarch not found'
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'core'
        write_gdb_core(core, decoded, path)
        command = [gdb, '-nx', '-batch', '-ex', 'set pagination off', '-ex', 'set osabi GNU/Linux',
                   '-ex', 'set auto-load safe-path /', '-ex', load_command(elf, symbols),
                   '-ex', 'core-file %s' % path, '-ex', 'thread apply all bt %d' % depth]
        result = subprocess.run(command, capture_output=True, text=True)
        # add-symbol-file echoes every section address it was given.
        return ''.join(line for line in (result.stdout + result.stderr).splitlines(keepends=True)
                       if not line.startswith(('add symbol table from file', '\t.')))


# Report


def report(core, decoded, symbols, args):
    out = []
    p = out.append
    process = decoded.get('PROCESS_INFO', {})
    if 'name' in process:
        p('Process %s (pid %#x) %s' % (process['name'], process['pid'], process['path']))
    app = decoded.get('APP_INFO', {})
    if app.get('strings'):
        p('Application: %s' % ' / '.join(app['strings']))
    if 'firmware' in decoded.get('SYSTEM_INFO', {}):
        p('Firmware %s (%s)' % (decoded['SYSTEM_INFO']['firmware'], decoded.get('BUILD_VER_INFO', {}).get('branch', '')))
    p('')
    modules = decoded['modules']
    names = {t['uid']: t['name'] for t in decoded['threads']}

    def thread_name(uid):
        return '%s <%#x>' % (names.get(uid, '?'), uid)

    p('=== THREADS ===')
    for t in decoded['threads']:
        # The high bit is a flag; the low half is SceThreadStatus.
        status = THREAD_STATUS.get(t['status'] & 0xffff, hex(t['status']))
        stop = STOP_REASONS.get(t['stop_reason'], hex(t['stop_reason']))
        stack = t['stack'] or {}
        p('%-32s %-9s prio %3d affinity %#07x stack %#x+%#x (peak %s)%s' % (
            thread_name(t['uid']), status, t['priority'], t['affinity'], t['stack_base'], t['stack_size'],
            hex(stack['peak_used']) if stack else '?', '  STOPPED: ' + stop if t['stop_reason'] else ''))
        r = t['registers']
        if r:
            p('    PC %s' % describe_address(r['r'][15], modules, symbols))
            p('    LR %s' % describe_address(r['r'][14], modules, symbols))
    for t in decoded['threads']:
        if not t['stop_reason'] and not args.all_threads:
            continue
        r = t['registers']
        p('')
        p('=== THREAD %s %s ===' % (thread_name(t['uid']), STOP_REASONS.get(t['stop_reason'], hex(t['stop_reason']))))
        if not r:
            p('    no registers')
            continue
        for row in range(0, 16, 4):
            p('    ' + '  '.join('%-3s %08x' % (('r%d' % i) if i < 13 else ('sp', 'lr', 'pc')[i - 13], r['r'][i]) for i in range(row, row + 4)))
        p('    cpsr %08x (%s)  fpscr %08x  tpidruro %08x' % (r['cpsr'], 'Thumb' if r['cpsr'] & 0x20 else 'ARM', r['fpscr'], r['tpidruro']))
        if t['stop_reason'] in (0x30003, 0x30004) and r['dfar'] is not None:
            p('    fault status %08x (%s), address %08x' % (r['dfsr'], 'write' if r['dfsr'] & 0x800 else 'read', r['dfar']))
        p('    stack return addresses (scan, not an unwind):')
        for address, value, name in scan_stack(core, t, symbols, args.stack_depth):
            p('      sp+%#06x %#010x %s' % (address - r['r'][13], value, name))
    if args.backtrace:
        p('')
        p('=== GDB BACKTRACES ===')
        p(gdb_backtraces(core, decoded, args.elf, symbols, args.stack_depth).rstrip())
    p('')
    p('=== MODULES ===')
    for m in modules:
        p('%-24s uid %#x  %s' % (m['name'], m['uid'], '  '.join('%d:%s %#x+%#x' % (s['index'], SEGMENT_ATTRIBUTES.get(s['attributes'] & 0xf, hex(s['attributes'])), s['start'], s['size']) for s in m['segments'])))
    blocks = decoded.get('MEM_BLK_INFO')
    if isinstance(blocks, list):
        p('')
        p('=== MEMORY BLOCKS === (%d, %.1f MiB)' % (len(blocks), sum(b['size'] for b in blocks) / 1048576))
        for b in blocks:
            p('%-32s uid %#x  %-22s %#010x %8.2f MiB' % (b['name'], b['uid'], MEMBLOCK_TYPES.get(b['type'], hex(b['type'])), b['base'], b['size'] / 1048576))
    for name, title in (('SEMAPHORE_INFO', 'SEMAPHORES'), ('EVENTFLAG_INFO', 'EVENT FLAGS'), ('MUTEX_INFO', 'MUTEXES'),
                        ('LWMUTEX_INFO', 'LIGHTWEIGHT MUTEXES'), ('VPL_INFO', 'VARIABLE-LENGTH POOLS'),
                        ('FPL_INFO', 'FIXED-LENGTH POOLS'), ('MESG_PIPE_INFO', 'MESSAGE PIPES'),
                        ('CALLBACK_INFO', 'CALLBACKS'), ('THREAD_EVENT_HANDLER_INFO', 'THREAD EVENT HANDLERS'),
                        ('CONDVAR_INFO', 'CONDITION VARIABLES'),
                        ('LWCONDVAR_INFO', 'LIGHTWEIGHT CONDITION VARIABLES'), ('RWLOCK_INFO', 'READER/WRITER LOCKS'),
                        ('SMPL_EVENT_INFO', 'SIMPLE EVENTS'), ('TIMER_INFO', 'TIMERS')):
        rows = decoded.get(name)
        if not isinstance(rows, list):
            continue
        waiting = [r for r in rows if r['waiters']]
        p('')
        p('=== %s === (%d, %d with waiters)' % (title, len(rows), len(waiting)))
        for r in rows if args.all_objects else waiting:
            p('%-32s uid %#x  fields %s' % (r.get('name', ''), r['uid'], ' '.join('%x' % w for w in r['fields'])))
            for w in r['waiters']:
                p('    waiter %s' % thread_name(w['thread']))
    files = decoded.get('FILE_INFO')
    if isinstance(files, list):
        p('')
        p('=== FILES === (%d open)' % len(files))
        for f in files:
            p('fd uid %#x  process %#x  position %#x of %#x (%.1f MiB) %s' %
              (f['uid'], f['process'], f['position'], f['size'], f['size'] / 1048576, f['resolved_path'] or f['open_path']))
    for name in ('TTY_INFO2', 'TTY_INFO'):
        text = decoded.get(name)
        if isinstance(text, str) and text.strip():
            lines = text.rstrip('\n').split('\n')
            p('')
            p('=== %s === (last %d of %d lines)' % (name, min(args.tty_lines, len(lines)), len(lines)))
            out.extend(lines[-args.tty_lines:])
    libraries = decoded.get('LIBRARY_INFO')
    if isinstance(libraries, list):
        modules_by_uid = {m['uid']: m['name'] for m in modules}
        p('')
        p('=== EXPORTED LIBRARIES === (%d)' % len(libraries))
        for library in libraries:
            p('%-32s from %-16s %4d functions %3d variables, imported by %s' % (
                library['name'], modules_by_uid.get(library['module'], hex(library['module'])), len(library['functions']),
                len(library['variables']), ', '.join(modules_by_uid.get(u, hex(u)) for u in library['importers']) or '-'))
    errors = [(k, v['error']) for k, v in decoded.items() if isinstance(v, dict) and 'error' in v]
    if errors:
        p('')
        for k, e in errors:
            p('note %s not decoded: %s' % (k, e))
    return '\n'.join(out)


def to_json(value):
    if isinstance(value, dict):
        return {k: to_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_json(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    return value


def main(argv=None):
    from core_heap_text import SDK_HEAP_MODES, heap_sdk_text

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('core', help='PSP2 core dump (gzip or ELF) or DevKit GPU sidecar with --details')
    parser.add_argument('--elf', help='the unstripped ELF of the dumped application, for symbols')
    parser.add_argument('--json', help='write every decoded note here')
    parser.add_argument('--extract-userdata', type=Path, help='export the core dump callback payload')
    parser.add_argument('--screenshot', type=Path, help='export the saved framebuffer as PNG, BMP or JPEG')
    parser.add_argument('--salvage-incomplete', action='store_true',
                        help='recover saved notes preceding stale offsets in an incomplete native dump')
    parser.add_argument('--native-identity', action='store_true',
                        help='report the native filename fields and saved process identity as JSON')
    parser.add_argument('--details', action='store_true', help='run the format-specific CPU or GPU crash analysis')
    parser.add_argument('--kind', choices=('auto', 'cpu', 'gpu'), default='auto',
                        help='override dump format detection for --details')
    parser.add_argument('--image', action='append', default=[],
                        help='image for --details, MODULE=ELF for CPU analysis or ELF/SELF for GPU analysis')
    sidecar = parser.add_mutually_exclusive_group()
    sidecar.add_argument('--gpu-dump', type=Path, help='optional DevKit GPU sidecar for --details')
    sidecar.add_argument('--gpu-dump-dir', type=Path, help='search the capture directory for a consistent GPU sidecar')
    parser.add_argument('--gdb-core', help='write an ARM Linux core file for gdb-multiarch here')
    parser.add_argument('--backtrace', action='store_true', help='unwind every thread with gdb-multiarch (needs --elf)')
    parser.add_argument('--all-threads', action='store_true', help='registers and stack scans of every thread')
    parser.add_argument('--all-objects', action='store_true', help='list every kernel object, not only those with waiters')
    parser.add_argument('--object-summary', action='store_true', help='show the stock synchronization object totals')
    parser.add_argument('--heap', nargs='?', const='', metavar='MSPACE_ADDRESS',
                        help='report a saved SceLibc heap, using the exported state when no address is supplied')
    parser.add_argument('--heap-check', action='store_true',
                        help='check adjacent saved chunks in the --heap report')
    parser.add_argument('--heap-bins', action='store_true',
                        help='check saved free-list membership and links in the --heap report')
    parser.add_argument('--heap-sdk-text', nargs='?', const='both', choices=SDK_HEAP_MODES,
                        help='render stock heap text instead of the --heap JSON report')
    parser.add_argument('--stack-depth', type=int, default=32)
    parser.add_argument('--tty-lines', type=int, default=40)
    args = parser.parse_args(argv)
    if args.backtrace and not args.elf:
        parser.error('--backtrace needs --elf')
    if args.object_summary and (args.details or args.all_objects or args.backtrace or args.all_threads):
        parser.error('--object-summary selects the synchronization summary instead of a detailed report')
    if args.heap is not None and (args.details or args.object_summary or args.extract_userdata or args.screenshot
                                  or args.gdb_core or args.backtrace or args.all_objects or args.all_threads):
        parser.error('--heap selects the saved SceLibc heap report')
    if args.heap_check and args.heap is None:
        parser.error('--heap-check requires --heap')
    if args.heap_bins and args.heap is None:
        parser.error('--heap-bins requires --heap')
    if args.heap_sdk_text and args.heap is None:
        parser.error('--heap-sdk-text requires --heap')
    if args.heap_sdk_text and (args.json or args.heap_check or args.heap_bins):
        parser.error('--heap-sdk-text selects text output and its own check mode')
    if args.details and (args.extract_userdata or args.screenshot):
        parser.error('saved note extraction and --details select different operations')
    if args.details and args.salvage_incomplete:
        parser.error('--salvage-incomplete is only available in the native dump reader')
    if args.native_identity and (args.details or args.heap is not None or args.object_summary
                                 or args.extract_userdata or args.screenshot or args.gdb_core
                                 or args.elf or args.backtrace or args.all_objects or args.all_threads):
        parser.error('--native-identity selects the saved dump identity report')
    if not args.details and (args.kind != 'auto' or args.image or args.gpu_dump or args.gpu_dump_dir):
        parser.error('--kind, --image, --gpu-dump and --gpu-dump-dir require --details')
    if args.details:
        from dump_analysis import analysis

        try:
            details = analysis(args.core, args.kind, args.image, args.gpu_dump, gpu_dump_dir=args.gpu_dump_dir)
            result = json.dumps(details, indent=2) + '\n'
        except (OSError, ValueError) as error:
            parser.exit(2, f'{error}\n')
        if args.json:
            with Path(args.json).open('x') as output:
                output.write(result)
        else:
            print(result, end='')
        if not args.gdb_core and not args.backtrace:
            return 0
    try:
        path = Path(args.core)
        core = Core(path.read_bytes(), salvage_incomplete=args.salvage_incomplete)
    except (OSError, ValueError) as error:
        parser.exit(2, f'{error}\n')
    if args.native_identity:
        try:
            result = json.dumps(native_dump_identity(core, path.name), indent=2) + '\n'
            if args.json:
                with Path(args.json).open('x') as output:
                    output.write(result)
            else:
                print(result, end='')
        except (OSError, ValueError, struct.error) as error:
            parser.exit(2, f'{error}\n')
        return 0
    if args.heap is not None:
        from core_heap import heap_report, mspace_address, stock_mspace_address

        try:
            parse_address = stock_mspace_address if args.heap_sdk_text else mspace_address
            address = parse_address(args.heap) if args.heap else None
            library_note = core.note('LIBRARY_INFO') if address is None else None
            libraries = decode_libraries(library_note) if library_note is not None else None
            if args.heap_sdk_text:
                result = heap_sdk_text(core, libraries, address, mode=args.heap_sdk_text)
            else:
                result = json.dumps(heap_report(core, libraries, address, check=args.heap_check, bins=args.heap_bins),
                                    indent=2) + '\n'
            if args.json:
                with Path(args.json).open('x') as output:
                    output.write(result)
            else:
                print(result, end='')
        except (ValueError, IndexError, struct.error, OSError) as error:
            parser.exit(2, f'{error}\n')
        return 0
    exports = []
    try:
        for path, name in ((args.extract_userdata, 'USER_INFO'), (args.screenshot, 'SCREENSHOT_INFO')):
            if path is None:
                continue
            data = core.note(name)
            if data is None:
                raise ValueError(f'The dump contains no {name} note')
            exports.append((path, user_data(data) if name == 'USER_INFO' else screenshot_image(data, path.suffix)))
        for path, data in exports:
            with path.open('xb') as output:
                output.write(data)
    except (OSError, ValueError) as error:
        parser.exit(2, f'{error}\n')
    if exports and not (args.elf or args.json or args.gdb_core or args.backtrace or args.object_summary):
        return 0
    decoded = decode(core)
    if core.salvage is not None:
        decoded['salvage'] = core.salvage
    symbols = Symbols(args.elf, decoded['modules']) if args.elf else None
    if args.gdb_core:
        write_gdb_core(core, decoded, args.gdb_core)
    if args.json and not args.details:
        Path(args.json).write_text(json.dumps(to_json(decoded), indent=1))
    if args.object_summary:
        try:
            print(object_summary(decoded))
        except ValueError as error:
            parser.exit(2, f'{error}\n')
    else:
        print(report(core, decoded, symbols, args))
    return 0


if __name__ == '__main__':
    sys.exit(main())
