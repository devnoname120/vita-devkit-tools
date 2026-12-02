#!/usr/bin/env python3
"""Inspect native rzrA documents and extract GPU, CPU PFT and screenshot payloads.

the reference GPU analyzer 3.60.0.5 routines 10046EF0, 1028A5E0, and 10289FB0 describe
the file length, indexed chunks and compressed data store respectively.
"""
import argparse
from dataclasses import dataclass
from functools import lru_cache
import getpass
import json
from pathlib import Path
import re
import socket
import struct
import sys
import zlib

from cpu_archive import (FILETIME_EPOCH, SCREENSHOT_BGRA, SCREENSHOT_RGBA, module_range_overlaps, read_capture_info,
                         read_screenshots, saved_executable, saved_loaded_modules, saved_module_mappings,
                         sampling_time_metadata)


FILE = struct.Struct('<4sI')
CHUNK = struct.Struct('<II')
REFERENCE = 0x40000000
VALUE = 0x80000000
HEAP = 0x81600000
CPU = 0x01200000
GPU = 0x01300000
SGX = 0x81302001
GPU_FRAME = 0x01302000
GPU_TRACE = 0x01400000
GPU_TRACE_DATA = 0x01401000
GPU_TRACE_RAW = 0x01401003
GPU_PMON = 0x81401004
GPU_SHADER_SELECTION = 0x01401008
GPU_FRAGMENT_SELECTION = 0x81401009
GPU_VERTEX_SELECTION = 0x8140100a
GPU_REPLAY_LIST = 0x01305000
GPU_REPLAY_FIRST = 0x81305001
GPU_REPLAY_LIMIT = 16
GPU_REPLAY_INFO = 0x81305011
GPU_REPLAY_METADATA = 0x81305012
GPU_REPLAY_HEADER = 0x81305013
GPU_REPLAY_DATA = 0x81305015
CG_ASSOCIATIONS_V1, CG_ASSOCIATIONS_V2 = 0x01303000, 0x02303000
CG_DESCRIPTOR_V1, CG_DESCRIPTOR_V2 = 0x81303001, 0x82303001
CG_FILENAME, CG_DEBUG_DATA = 0x81303002, 0x81303003
GPU_VALUE_CONTAINERS = {*range(GPU_REPLAY_FIRST, GPU_REPLAY_FIRST + GPU_REPLAY_LIMIT),
                        GPU_REPLAY_INFO, GPU_REPLAY_HEADER, GPU_REPLAY_DATA}
HEADER = 0x01100000
PLATFORM = 0x81101002
CPU_SCREENSHOTS = 0x0120a000
CPU_CAPTURE_INFO = 0x0120b000
CPU_MODULES = 0x01207000
CPU_MODULE_COUNT, CPU_MODULE_IMAGE = 0x83207001, 0x81207019
CPU_MODULE_MAPPING, CPU_LOADED_MODULE = 0x8120701a, 0x8120701b
CPU_FRAME_LIST, CPU_FRAME_COUNT = 0x01203003, 0x81203004
CPU_FRAME_STREAM, CPU_FRAME_HEADER, CPU_FRAME_TICKS = 0x0120301f, 0x81203020, 0x81203021
CPU_FRAME_TYPES = ('Custom Sync', 'GPU Flip', 'Controller Sync', 'Dummy Sync', 'Video Sync', 'GPU Flip Request')
# Binary serialization archives carried by the tagged index.
ARCHIVES = {0x02202000, CPU_SCREENSHOTS, CPU_CAPTURE_INFO}
PFT_HEADER = struct.Struct('<7I')
PFT_SEGMENT = struct.Struct('<QQIII')
PC_SAMPLE_HEADER = 0x81203023
PC_SAMPLE_HITS = 0x81203024
PC_SAMPLE_PAIR = struct.Struct('<II')
CPU_RECORD = struct.Struct('<HH')
SYSCALL_BAR = struct.Struct('<QQHHI5Q32x')
USER_MARKER = struct.Struct('<QQIIH')
MAX_BLOCK_SIZE = 1 << 20
BLOCK_SIZE = 256 * 1024


def chunk(tag, *parts):
    body = b''.join(parts)
    return CHUNK.pack(tag, len(body)) + body


class DataStore:
    """Accumulate native references while compressing complete heap blocks."""

    def __init__(self):
        self.pending = bytearray()
        self.blocks = []

    def value_parts(self, tag, parts):
        start = len(self.blocks) * BLOCK_SIZE + len(self.pending)
        length = 0
        for part in parts:
            view = memoryview(part)
            length += len(view)
            cursor = 0
            while cursor < len(view):
                count = min(len(view) - cursor, BLOCK_SIZE - len(self.pending))
                self.pending.extend(view[cursor:cursor + count])
                cursor += count
                if len(self.pending) == BLOCK_SIZE:
                    self.blocks.append(zlib.compress(self.pending))
                    self.pending.clear()
        return chunk(tag | REFERENCE, CHUNK.pack(start, length))

    def value(self, tag, data):
        return self.value_parts(tag, (data,))

    def wide(self, tag, string):
        return self.value(tag, (string + '\0').encode('utf-16-le'))

    def encode(self):
        blocks = self.blocks + ([zlib.compress(self.pending)] if self.pending else [])
        if not blocks:
            return b''
        ends, offset = [], 0
        for block in blocks:
            offset += len(block)
            ends.append(offset)
        return chunk(HEAP, struct.pack('<II', BLOCK_SIZE, len(ends)),
                     struct.pack(f'<{len(ends)}I', *ends), *blocks)


def document_metadata(store, filetime):
    # PSP2Razor's common 48-byte header and UTC creation stamp.
    version = struct.pack('<8I2Q', 16, 1, 0x033c0005, *([0] * 5), filetime, 0)
    return chunk(0x02101000, store.value(0x81101001, version), store.wide(PLATFORM, 'PSP2'),
                 store.value(0x81101004, bytes(16)),
                 store.value(0x81101005, struct.pack('<Q24x', filetime)),
                 store.wide(0x81101006, socket.gethostname()),
                 store.wide(0x81101007, getpass.getuser()),
                 store.value(0x81101008, bytes(4))) + chunk(
                     0x02102000, chunk(0x81101003, struct.pack('<Q', filetime)),
                     chunk(0x81101009, bytes(4)))


def document_header(store, filetime):
    return chunk(HEADER, document_metadata(store, filetime))


@dataclass(frozen=True)
class Record:
    tag: int
    offset: int
    size: int
    in_heap: bool
    reference: bool = False

    @property
    def container(self):
        return self.tag in GPU_VALUE_CONTAINERS or (not self.tag & VALUE and self.tag not in ARCHIVES)

    def describe(self):
        return dict(tag=f'0x{self.tag:08x}', offset=self.offset, bytes=self.size,
                    storage='deflate' if self.in_heap else 'file')


class Document:
    def __init__(self, data):
        if len(data) < FILE.size:
            raise ValueError('Truncated RZR document')
        magic, size = FILE.unpack_from(data)
        if magic != b'rzrA' or size != len(data) - FILE.size:
            raise ValueError('Expected a complete rzrA document')
        self.data = data
        self.index = tuple(self.children(Record(0, FILE.size, size, False)))
        self.block_size, self.ends, self.heap_start = 0, (), 0
        stores = [record for record in self.index if record.tag == HEAP]
        if len(stores) > 1:
            raise ValueError('Multiple RZR data stores')
        if stores:
            store = stores[0]
            if store.size < 8:
                raise ValueError('Truncated RZR data-store header')
            self.block_size, blocks = struct.unpack_from('<II', data, store.offset)
            if not 0 < self.block_size <= MAX_BLOCK_SIZE or blocks > (store.size - 8) // 4:
                raise ValueError('Invalid RZR block size or count')
            self.ends = struct.unpack_from(f'<{blocks}I', data, store.offset + 8)
            self.heap_start = store.offset + 8 + 4 * blocks
            if not self.ends or self.ends[-1] != store.size - 8 - 4 * blocks:
                raise ValueError('RZR compressed blocks do not cover their data store')
            if self.ends[0] == 0 or any(a >= b for a, b in zip(self.ends, self.ends[1:])):
                raise ValueError('Invalid RZR compressed block offsets')
        self._block = lru_cache(maxsize=4)(self._inflate)

    def _inflate(self, index):
        start = self.ends[index - 1] if index else 0
        payload = self.data[self.heap_start + start:self.heap_start + self.ends[index]]
        decoder = zlib.decompressobj()
        try:
            data = decoder.decompress(payload, self.block_size + 1)
        except zlib.error as error:
            raise ValueError(f'Invalid compressed RZR block {index}') from error
        last = index == len(self.ends) - 1
        if (not decoder.eof or decoder.unused_data or len(data) > self.block_size
                or (not last and len(data) != self.block_size)):
            raise ValueError(f'Invalid extent of RZR block {index}')
        return data

    def parts(self, record):
        if not record.in_heap:
            yield memoryview(self.data)[record.offset:record.offset + record.size]
            return
        if record.offset + record.size > len(self.ends) * self.block_size:
            raise ValueError('RZR reference falls outside the data store')
        if not record.size:
            return
        where, left = record.offset, record.size
        while left:
            index, skip = divmod(where, self.block_size)
            length = min(left, self.block_size - skip)
            data = self._block(index)
            if skip + length > len(data):
                raise ValueError('RZR reference reaches unused bytes in the last block')
            yield memoryview(data)[skip:skip + length]
            where += length
            left -= length

    def read(self, record):
        return b''.join(self.parts(record))

    def member(self, record, offset, size):
        if offset < 0 or size < 0 or offset + size > record.size:
            raise ValueError(f'RZR member exceeds chunk {record.tag:#x}')
        return Record(record.tag, record.offset + offset, size, record.in_heap)

    def children(self, parent):
        if not parent.container:
            raise ValueError('RZR leaf has no child records')
        # Traverse the index in place where possible. Child offsets are in
        # heap space when the container itself is stored in the deflate heap.
        if parent.in_heap:
            data, offset = self.read(parent), 0
        else:
            data, offset = self.data, parent.offset
        origin = offset
        end = origin + parent.size
        while offset < end:
            if end - offset < CHUNK.size:
                raise ValueError('Truncated RZR chunk header')
            tag, size = CHUNK.unpack_from(data, offset)
            offset += CHUNK.size
            if size > end - offset:
                raise ValueError(f'RZR chunk {tag:#x} exceeds its container')
            if tag & REFERENCE:
                if size != 8:
                    raise ValueError('Invalid RZR reference descriptor')
                where, extent = CHUNK.unpack_from(data, offset)
                yield Record(tag & ~REFERENCE, where, extent, True, reference=True)
            else:
                yield Record(tag, parent.offset + offset - origin, size, parent.in_heap)
            offset += size

    def find(self, tag, parent=None):
        records = self.index if parent is None else self.children(parent)
        return next((record for record in records if record.tag == tag), None)

    def walk(self, records=None, depth=0):
        if depth > 16:
            raise ValueError('RZR document exceeds the supported index depth')
        for record in self.index if records is None else records:
            yield record
            if record.container:
                yield from self.walk(self.children(record), depth + 1)

    def platform(self):
        header = self.find(HEADER)
        if header is not None:
            for record in self.walk([header]):
                if record.tag == PLATFORM:
                    return self.read(record).decode('utf-16-le').rstrip('\0')
        return None

    def capture_metadata(self):
        """Read common archive metadata and the CPU executable fields when present."""
        metadata = {}
        header = self.find(HEADER)
        common = self.find(0x02101000, header) if header else None
        if common is not None:
            filetime = None
            version = self.find(0x81101001, common)
            if version is not None:
                # PSP2Razor 10045DA0 loads this common 48-byte header.
                fields = self.fields(common, version.tag, '<8I2Q')
                metadata['CaptureAppVersion'] = fields[2]
                filetime = fields[8]
                if filetime >= FILETIME_EPOCH:
                    metadata['CaptureFileCreationTime'] = (filetime - FILETIME_EPOCH) // 10_000_000
            for tag, key in ((0x81101006, 'ComputerName'), (0x81101007, 'UserName')):
                if self.find(tag, common) is not None:
                    metadata[key] = self.wide_string(common, tag)
            origin = metadata.get('ComputerName'), metadata.get('UserName')
            if (filetime is not None and filetime >= FILETIME_EPOCH
                    and all(label is not None and label.isascii() for label in origin)):
                # PSP2Razor 10299E50 folds a CRC of the saved creation time
                # and origin strings into both halves of the FILETIME.
                crc = zlib.crc32(struct.pack('<Q', filetime) + ''.join(origin).encode('ascii'))
                metadata['CaptureId'] = filetime ^ (crc << 32 | crc)
        cpu = self.find(CPU)
        executable = self.find(0x01206000, cpu) if cpu else None
        if executable is not None:
            if self.find(0x81206001, executable) is not None:
                _, metadata['SessionKey'] = self.fields(executable, 0x81206001, '<QQ')
            if self.find(0x81206002, executable) is not None:
                metadata['ExecutablePath'] = self.wide_string(executable, 0x81206002)
        return metadata

    def cpu_capture_info(self):
        """Read the optional native PSCI analysis flags and clock values."""
        cpu = self.find(CPU)
        record = self.find(CPU_CAPTURE_INFO, cpu) if cpu else None
        return read_capture_info(self.read(record)) if record is not None else {}

    def cpu_executables(self, *, header_only=False):
        """Yield each serialized CPU image and its decoded EXEM catalog."""
        cpu = self.find(CPU)
        if cpu is not None:
            for record in self.walk([cpu]):
                if record.tag == CPU_MODULE_IMAGE:
                    blob = self.read(record)
                    executable = saved_executable(blob, header_only=header_only)
                    if executable is not None:
                        yield blob, executable

    def cpu_module_catalog(self):
        """Return native module snapshots without assigning lifetimes."""
        cpu = self.find(CPU)
        catalog = self.find(CPU_MODULES, cpu) if cpu is not None else None
        declared = None
        mappings, references, images = [], [], []
        if catalog is not None:
            if self.find(CPU_MODULE_COUNT, catalog) is not None:
                declared, = self.fields(catalog, CPU_MODULE_COUNT, '<I')
            if (record := self.find(CPU_MODULE_MAPPING, catalog)) is not None:
                mappings = saved_module_mappings(self.read(record))
            if (record := self.find(CPU_LOADED_MODULE, catalog)) is not None:
                references = saved_loaded_modules(self.read(record))
            for _, image in self.cpu_executables():
                images.append({key: image[key] for key in
                               ('id', 'name', 'path', 'process', 'module_time', 'prx_version', 'regions')})
        return dict(declared_executable_count=declared, mappings=mappings, loaded_references=references,
                    embedded_images=images, lifetime_timing='unavailable',
                    mapping_overlaps=module_range_overlaps((row['id'], row['segments']) for row in mappings),
                    embedded_code_overlaps=module_range_overlaps((row['id'], row['regions']) for row in images))

    def sgx(self):
        gpu = self.find(GPU)
        if gpu is not None:
            for record in self.walk([gpu]):
                if record.tag == SGX:
                    return self.read(record)
        raise ValueError('RZR document contains no native SGX snapshot')

    def cg_sources(self):
        """Yield native shader associations and embedded Cg debug data."""
        gpu = self.find(GPU)
        if gpu is None:
            return
        for section in self.children(gpu):
            if section.tag not in (CG_ASSOCIATIONS_V1, CG_ASSOCIATIONS_V2):
                continue
            legacy = section.tag == CG_ASSOCIATIONS_V1
            descriptor = CG_DESCRIPTOR_V1 if legacy else CG_DESCRIPTOR_V2
            records = iter(self.children(section))
            for header in records:
                filename, sdb = next(records, None), next(records, None)
                if (header.tag != descriptor or filename is None or filename.tag != CG_FILENAME
                        or sdb is None or sdb.tag != CG_DEBUG_DATA or header.size != (8 if legacy else 12)):
                    raise ValueError('Invalid RZR Cg source association')
                header_bytes = self.read(header)
                flags, index = struct.unpack_from('<II', header_bytes)
                fragment = bool(flags & (0xff if legacy else 1))
                path = self.read(filename).partition(b'\0')[0].decode('utf-8', errors='replace')
                info = dict(version=1 if legacy else 2, stage='fragment' if fragment else 'vertex',
                            flags=flags, path=path)
                if legacy:
                    info['legacy_index'] = index
                else:
                    info['program_index'] = index
                    info['association_index'], = struct.unpack_from('<H', header_bytes, 8)
                data = self.read(sdb).partition(b'\0')[0] if legacy or not flags & 2 else b''
                info['embedded_bytes'] = len(data)
                guid = data.find(b'<guid')
                end = data.find(b'>', guid) if guid >= 0 else -1
                if end >= 0:
                    for key, value in re.findall(rb'\b(bin|src)="(0x[0-9a-fA-F]{1,8})"', data[guid:end]):
                        name = 'binary_guid' if key == b'bin' else 'source_guid'
                        info[name] = f'{int(value, 16):#010x}'
                yield info, data

    def replay_selection(self, slot):
        info = self.find(GPU_REPLAY_INFO, slot)
        return self.fields(info, GPU_REPLAY_METADATA, '<2i8x') if info is not None else (-1, -1)

    def gpu_shader_selection(self, trace_data):
        model = self.find(GPU_SHADER_SELECTION, trace_data)
        if model is None:
            return None
        result = {}
        for stage, tag in (('fragment', GPU_FRAGMENT_SELECTION), ('vertex', GPU_VERTEX_SELECTION)):
            record = self.find(tag, model)
            if record is None:
                result[stage] = None
            else:
                if record.size % 16:
                    raise ValueError(f'Invalid native {stage} shader selection size')
                result[stage] = [dict(original_id=f'{original:#018x}', selected_id=f'{selected:#018x}')
                                 for original, selected in struct.iter_unpack('<QQ', self.read(record))]
        complete = all(rows is not None for rows in result.values())
        result['original_shaders'] = not any(result.values()) if complete else None
        return result

    def gpu_traces(self):
        """Yield standalone and embedded native PMON records in SDK slot order."""
        standalone = self.find(GPU_TRACE)
        gpu = self.find(GPU)
        if standalone is None and gpu is None:
            return
        provenance = self.capture_metadata()
        if standalone is not None:
            data = self.find(GPU_TRACE_DATA, standalone)
            if data is not None:
                raw = self.find(GPU_TRACE_RAW, data)
                if raw is not None:
                    payload = self.find(GPU_PMON, raw)
                    if payload is not None:
                        yield dict(kind='standalone', bytes=payload.size, archive=provenance,
                                   shader_selection=self.gpu_shader_selection(data)), payload
        slots = self.find(GPU_REPLAY_LIST, gpu) if gpu is not None else None
        if slots is None:
            return
        for index in range(GPU_REPLAY_LIMIT):
            slot = self.find(GPU_REPLAY_FIRST + index, slots)
            if slot is None:
                return
            chapter = self.find(GPU_REPLAY_DATA, slot)
            data = self.find(GPU_TRACE_DATA, chapter) if chapter is not None else None
            raw = self.find(GPU_TRACE_RAW, data) if data is not None else None
            payload = self.find(GPU_PMON, raw) if raw is not None else None
            replay_id, trace_group = self.replay_selection(slot)
            yield dict(kind='replay', slot=index, bytes=payload.size if payload else 0,
                       replay_id=replay_id, trace_group=trace_group, archive=provenance,
                       shader_selection=self.gpu_shader_selection(data) if data is not None else None), payload

    def select_gpu_trace(self, slot=None):
        traces = list(self.gpu_traces())
        if slot is not None:
            traces = [(info, payload) for info, payload in traces if info.get('slot') == slot]
        if len(traces) > 1:
            raise ValueError('Choose an embedded GPU trace with --gpu-trace SLOT')
        if not traces or traces[0][1] is None:
            raise ValueError('RZR document contains no native PMON for this selection')
        return traces[0]

    def cpu_participants(self):
        cpu = self.find(CPU)
        if cpu is None:
            return
        process_list = self.find(0x01203000, cpu)
        if process_list is None:
            return
        for target in self.children(process_list):
            if target.tag != 0x01203001:
                continue
            participants = self.find(0x01203009, target)
            if participants is None:
                continue
            for process in self.children(participants):
                if process.tag != 0x0120300d:
                    continue
                pid, _, _, _ = self.fields(process, 0x8120300e, '<4I')
                yield pid, self.wide_string(process, 0x8120301c), process

    def cpu_threads(self, process):
        for thread in self.children(process):
            if thread.tag == 0x01203011:
                tid, _, _, _ = self.fields(thread, 0x81203043, '<4I')
                yield tid, self.wide_string(thread, 0x8120301d), thread

    def cpu_fibers(self, process):
        catalog = self.find(0x0120300f, process)
        if catalog is None:
            return
        for record in self.children(catalog):
            if record.tag == 0x01203015:
                fiber_id, _, _, _ = self.fields(record, 0x81203016, '<4I')
                yield fiber_id, self.wide_string(record, 0x8120301e), record

    def cpu_named_objects(self, process):
        """Yield the process's native name map for UIDs and logical-context addresses."""
        catalog = self.find(0x0120300f, process)
        if catalog is None:
            return
        for record in self.children(catalog):
            if record.tag == 0x0120302a:
                object_id, = self.fields(record, 0x8120302b, '<I')
                yield object_id, self.wide_string(record, 0x8120302c), record

    def cpu_processes(self):
        return [dict(pid=pid, name=name, threads=[dict(tid=tid, name=thread_name)
                    for tid, thread_name, _ in self.cpu_threads(record)])
                for pid, name, record in self.cpu_participants()]

    def cpu_frame_boundaries(self, target):
        """Read each saved type's capture-relative sequence of sync timestamps."""
        frames = self.find(CPU_FRAME_LIST, target)
        if frames is None:
            return
        stored, = self.fields(frames, CPU_FRAME_COUNT, '<I')
        nonempty = 0
        for stream in self.children(frames):
            if stream.tag != CPU_FRAME_STREAM:
                continue
            descriptor, count = self.fields(stream, CPU_FRAME_HEADER, '<II')
            kind, version = descriptor >> 16, descriptor & 0xffff
            if version != 1:
                raise ValueError(f'Unsupported RZR CPU frame stream version {version}')
            payload = self.find(CPU_FRAME_TICKS, stream)
            if payload is None and count == 0:
                continue
            if payload is None or payload.size != count * 8:
                raise ValueError('Invalid RZR CPU frame stream extent')
            ticks = struct.unpack(f'<{count}Q', self.read(payload))
            if any(before > after for before, after in zip(ticks, ticks[1:])):
                raise ValueError('RZR CPU frame timestamps run backwards')
            nonempty += bool(count)
            yield kind, ticks
        if stored != nonempty:
            raise ValueError('RZR CPU frame stream count does not match its index')

    def pc_sampling_timing(self):
        """Read the recorded timebase and a saved Dummy Sync interval, when present."""
        cpu = self.find(CPU)
        processes = self.find(0x01203000, cpu) if cpu is not None else None
        targets = [row for row in self.children(processes) if row.tag == 0x01203001] if processes else []
        if len(targets) != 1:
            return sampling_time_metadata(None, None, 'saved_dummy_sync')
        target, = targets
        timebase = None
        if self.find(0x81203002, target) is not None:
            timebase, _, _, _ = self.fields(target, 0x81203002, '<QQII')
        dummy = [ticks for kind, ticks in self.cpu_frame_boundaries(target) if kind == 3]
        span = dummy[0] if len(dummy) == 1 and len(dummy[0]) == 2 else None
        return sampling_time_metadata(timebase or None, span, 'saved_dummy_sync')

    def cpu_events(self):
        """Read native saved thread event records, including their opaque fields."""
        for pid, name, process in self.cpu_participants():
            for tid, thread_name, thread in self.cpu_threads(process):
                bars = self.find(0x01203013, thread)
                if bars is not None:
                    yield from self._cpu_bars(bars, dict(pid=pid, tid=tid, process_name=name,
                                                        thread_name=thread_name))
            for fiber_id, fiber_name, fiber in self.cpu_fibers(process):
                yield from self._cpu_bars(fiber, dict(pid=pid, tid=None, process_name=name,
                                                      fiber_id=fiber_id, fiber_name=fiber_name))

    def _cpu_bars(self, parent, scope):
        for group in self.children(parent):
            if group.tag != 0x01203017:
                continue
            stream, count = self.fields(group, 0x81203018, '<II')
            record = self.find(0x81203019, group)
            if record is None or count > record.size // CPU_RECORD.size:
                raise ValueError('Invalid RZR CPU event stream count or extent')
            data = self.read(record)
            offset = 0
            for _ in range(count):
                if len(data) - offset < CPU_RECORD.size:
                    raise ValueError('Truncated RZR CPU event header')
                size, flags = CPU_RECORD.unpack_from(data, offset)
                offset += CPU_RECORD.size
                if size > len(data) - offset:
                    raise ValueError('Truncated RZR CPU event')
                payload = data[offset:offset + size]
                offset += size
                yield dict(scope, stream=stream, flags=flags, raw=payload.hex(),
                           **decode_cpu_bar(stream, flags, payload))
            if offset != len(data):
                raise ValueError('Trailing bytes in RZR CPU event stream')

    def fields(self, container, tag, spec):
        record = self.find(tag, container)
        size = struct.calcsize(spec)
        if record is None or record.size != size:
            raise ValueError(f'Missing or invalid RZR field {tag:#x}')
        return struct.unpack(spec, self.read(record))

    def wide_string(self, container, tag):
        record = self.find(tag, container)
        if record is None:
            raise ValueError(f'Missing RZR string {tag:#x}')
        return self.read(record).decode('utf-16-le').rstrip('\0')

    def pc_samples(self):
        """Yield the native process-level sampling configuration and address hit map."""
        for pid, name, process in self.cpu_participants():
            for record in self.walk([process]):
                if record.tag != 0x01203022:
                    continue
                # PSP2Razor 102258E0 serializes the sampling setup and the
                # sorted address/count pairs from the process's hit map.
                etmcr, mode, timestamp_period, counter_period, count = self.fields(
                    record, PC_SAMPLE_HEADER, '<5I')
                payload = self.find(PC_SAMPLE_HITS, record)
                if payload is None or payload.size != count * PC_SAMPLE_PAIR.size:
                    raise ValueError('Native RZR PC sample count does not match its hit map')
                hits = dict(PC_SAMPLE_PAIR.iter_unpack(self.read(payload)))
                if len(hits) != count:
                    raise ValueError('Duplicate address in a native RZR PC sample hit map')
                yield dict(pid=pid, process_name=name, etmcr=etmcr, mode=mode,
                           timestamp_period=timestamp_period, counter_period=counter_period), hits

    def pft(self):
        """Yield (stream metadata, payload reference) from the saved PTM streams.

        the reference GPU analyzer 10225DD0 writes a 28-byte stream descriptor and packs
        two u64s plus three u32s before each segment in the referenced array.
        Descriptor word 5 is the index of the native PFT data set.
        """
        cpu = self.find(CPU)
        top = self.find(0x01203000, cpu) if cpu else None
        if top is None:
            return
        scopes = {record: (pid, tid) for pid, _, process in self.cpu_participants()
                  for tid, _, thread in self.cpu_threads(process) for record in self.walk([thread])
                  if record.tag == 0x01203028}
        for record in self.walk([top]):
            if record.tag != 0x01203028:
                continue
            info = self.find(0x81203029, record)
            payload = self.find(0x81203030, record)
            if info is None or info.size != PFT_HEADER.size or payload is None:
                raise ValueError('Incomplete RZR PFT descriptor')
            config = PFT_HEADER.unpack(self.read(info))
            pid, tid = scopes.get(record, (None, None))
            count, offset = config[4], 0
            if count > payload.size // PFT_SEGMENT.size:
                raise ValueError('RZR PFT segment count exceeds its payload')
            for _ in range(count):
                head = self.member(payload, offset, PFT_SEGMENT.size)
                begin, end, source, flags, size = PFT_SEGMENT.unpack(self.read(head))
                offset += PFT_SEGMENT.size
                data = self.member(payload, offset, size)
                offset += size
                if flags > 1:
                    raise ValueError('Invalid RZR PFT segment flag')
                yield dict(timebase_words=[begin, end], source=source, pid=pid, tid=tid,
                           segment_flag=flags, bytes=size, configuration_words=config), data
            if offset != payload.size:
                raise ValueError('Trailing bytes in RZR PFT payload')

    def screenshots(self):
        cpu = self.find(CPU)
        record = self.find(CPU_SCREENSHOTS, cpu) if cpu is not None else None
        if record is None or not record.size:
            return
        data = self.read(record)
        for image in read_screenshots(data):
            offset = image.pop('file_offset')
            yield image, memoryview(data)[offset:offset + image['bytes']]

    def summary(self):
        return dict(format='RZR', platform=self.platform(),
                    kind='CPU' if self.find(CPU) else 'GPU' if self.find(GPU) or self.find(GPU_TRACE) else 'unknown',
                    compressed_blocks=len(self.ends), block_bytes=self.block_size,
                    sections=[record.describe() for record in self.index])


def decode_cpu_bar(stream, flags, payload):
    kind = stream, len(payload), flags
    if kind == (2, 28, 17):
        # RZR_EVENT_THREAD_SCHEDULER property getters at 102C0BD0 and 102C1560.
        start, end, core, enter, leave, priority = struct.unpack_from('<QQHBBh', payload)
        return dict(kind='scheduled', start_ticks=start, stop_ticks=end, core=core,
                    start_incident=enter, stop_incident=leave, priority=priority)
    if kind == (3, SYSCALL_BAR.size, 2):
        # CPSP2SyscallInfo getters at 101A9180 and 101A8FE0 take the complete record.
        start, end, entry_core, exit_core, nid, result, *arguments = SYSCALL_BAR.unpack(payload)
        return dict(kind='syscall', start_ticks=start, stop_ticks=end, nid=nid,
                    entry_core=entry_core, exit_core=exit_core, return_value=result, arguments=arguments)
    if kind == (8, 16, 5):
        ticks, new, old = struct.unpack('<QII', payload)
        return dict(kind='thread_priority', ticks=ticks, new_priority=new, old_priority=old)
    if len(payload) == 30 and flags in (6, 22):
        # RZR_EVENT_FIBER_TRACE from PSP2Razor 10216D90 includes its thread.
        start, end, obj, pid, tid, enter, leave = struct.unpack('<QQIIIBB', payload)
        return dict(kind='fiber' if flags == 6 else 'ult', object_id=obj, start_ticks=start,
                    stop_ticks=end, pid=pid, tid=tid, start_incident=enter, stop_incident=leave)
    if stream == 4 and flags in (4, 20):
        return decode_user_marker(flags, payload)
    return dict(kind='unknown')


def decode_user_marker(flags, payload):
    # PSP2Razor 10218CB0, 10218E20 and 10218B80 build the native marker.
    has_color = flags == 20
    end = len(payload) - 4 if has_color else len(payload)
    if end <= USER_MARKER.size:
        raise ValueError('Truncated RZR user marker')
    start, stop, cycles, level, count = USER_MARKER.unpack_from(payload)
    ids_at = USER_MARKER.size
    values_at = ids_at + count
    label_at = values_at + count * 4
    if count > 6 or label_at >= end:
        raise ValueError('Invalid RZR user marker counter block')
    terminator = payload.find(b'\0', label_at, end)
    if terminator < 0:
        raise ValueError('Unterminated RZR user marker label')
    values = struct.unpack_from(f'<{count}I', payload, values_at)
    event = dict(kind='user_marker', start_ticks=start, stop_ticks=stop, cycle_count=cycles,
                 stack_level=level, name=payload[label_at:terminator].decode('utf-8', errors='replace'),
                 counter_event_ids=list(payload[ids_at:values_at]), counter_deltas=list(values))
    if has_color:
        event['color'], = struct.unpack_from('<I', payload, end)
    return event


def extract_screenshots(directory, frames):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'devkit'))
    from devkit_console import png_bytes

    directory.mkdir()
    index = []
    formats = {SCREENSHOT_BGRA: 'AR24', SCREENSHOT_RGBA: 'AB24'}
    for number, (image, pixels) in enumerate(frames):
        name = ('start', 'end')[number] if number < 2 else f'{number:03d}'
        file = None
        if pixels:
            fourcc = formats.get(image['pixel_format'])
            if fourcc is not None:
                width, height = image['width'], image['height']
                file = name + '.png'
                pixels = png_bytes(width, height, width * 4, fourcc, pixels)
            else:
                file = name + '.raw'
            (directory / file).write_bytes(pixels)
        index.append(dict(slot=name, file=file, **image))
    (directory / 'manifest.json').write_text(json.dumps(index, indent=2) + '\n', encoding='utf-8')


def cg_association_slot(stage, program, ordinal):
    program, ordinal = int(program, 0), int(ordinal, 0)
    if stage not in ('vertex', 'fragment') or not 0 <= program < 1 << 31 or not 0 <= ordinal < 1 << 16:
        raise ValueError('Cg association needs a stage and native program and association indices')
    return stage, program, ordinal


def extract_cg_sources(directory, associations):
    directory.mkdir()
    index = []
    for number, (info, data) in enumerate(associations):
        name = None
        if data:
            name = f"{number:03d}-{info['stage']}.sdb"
            (directory / name).write_bytes(data)
        index.append(dict(info, file=name))
    (directory / 'manifest.json').write_text(json.dumps(index, indent=2) + '\n', encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--index', action='store_true', help='include the full chunk index')
    parser.add_argument('--cpu-modules', action='store_true', help='include saved CPU module mappings and address overlaps')
    extract = parser.add_mutually_exclusive_group()
    extract.add_argument('--sgx', type=Path, help='extract the native SGX snapshot')
    extract.add_argument('--pmon', type=Path, help='extract a standalone or embedded native PMON trace')
    extract.add_argument('--chunk', type=lambda value: int(value, 0), help='extract a single chunk by tag')
    extract.add_argument('--pft', type=Path, help='extract saved PTM segments and their manifest to a new directory')
    extract.add_argument('--samples', type=Path, help='write native PC sample configuration and address hits as JSON')
    extract.add_argument('--screenshots', type=Path, help='extract CPU screenshots to a new directory')
    extract.add_argument('--cg-sources', type=Path, metavar='DIR',
                         help='extract embedded GPU shader debug data and its association manifest')
    parser.add_argument('--output', type=Path, help='destination for --chunk')
    parser.add_argument('--gpu-trace', type=int, metavar='SLOT', help='select a zero-based replay slot for --pmon')
    parser.add_argument('--events', type=Path, help='extract saved CPU event records as JSONL')
    args = parser.parse_args()
    if (args.chunk is None) != (args.output is None):
        parser.error('--chunk and --output must be used together')
    if args.gpu_trace is not None and args.pmon is None:
        parser.error('--gpu-trace requires --pmon')
    capture = Document(args.capture.read_bytes())
    if args.sgx:
        data = capture.sgx()
        with args.sgx.open('xb') as out:
            out.write(data)
    if args.pmon:
        _, trace = capture.select_gpu_trace(args.gpu_trace)
        with args.pmon.open('xb') as out:
            for part in capture.parts(trace):
                out.write(part)
    if args.chunk is not None:
        matches = [record for record in capture.walk() if record.tag == args.chunk]
        if len(matches) != 1:
            raise ValueError(f'Tag {args.chunk:#x} matched {len(matches)} chunks')
        with args.output.open('xb') as out:
            for part in capture.parts(matches[0]):
                out.write(part)
    summary = capture.summary()
    gpu_traces = [info for info, _ in capture.gpu_traces()]
    if gpu_traces:
        summary['gpu_traces'] = gpu_traces
    cg_sources = list(capture.cg_sources())
    if cg_sources:
        summary['cg_sources'] = [info for info, _ in cg_sources]
    if args.cg_sources:
        if not cg_sources:
            raise ValueError('RZR document contains no Cg source associations')
        extract_cg_sources(args.cg_sources, cg_sources)
    if summary['kind'] == 'CPU':
        processes = capture.cpu_processes()
        summary['processes'] = [{**p, 'threads': len(p['threads'])} for p in processes]
        segments = list(capture.pft())
        summary['pft_segments'] = [info for info, _ in segments]
        samples = list(capture.pc_samples())
        summary['pc_sample_maps'] = [dict(info, addresses=len(hits), hits=sum(hits.values()))
                                     for info, hits in samples]
        if samples:
            summary['pc_sampling_timing'] = capture.pc_sampling_timing()
        screenshots = list(capture.screenshots())
        if screenshots:
            summary['screenshots'] = [image for image, _ in screenshots]
    if args.cpu_modules:
        if summary['kind'] != 'CPU':
            raise ValueError('RZR document contains no CPU section')
        summary['cpu_modules'] = capture.cpu_module_catalog()
    if args.screenshots:
        if summary['kind'] != 'CPU' or not screenshots:
            raise ValueError('RZR document contains no saved CPU screenshots')
        extract_screenshots(args.screenshots, screenshots)
    if args.events:
        if summary['kind'] != 'CPU':
            raise ValueError('RZR document contains no CPU section')
        with args.events.open('x') as out:
            for event in capture.cpu_events():
                out.write(json.dumps(event, separators=(',', ':')) + '\n')
    if args.pft:
        if not (summary['kind'] == 'CPU' and segments):
            raise ValueError('RZR document contains no saved PFT segments')
        args.pft.mkdir()
        manifest = []
        for i, (info, payload) in enumerate(segments):
            name = f'{i:03d}.ptm'
            with (args.pft / name).open('xb') as stream:
                for part in capture.parts(payload):
                    stream.write(part)
            manifest.append(dict(file=name, **info))
        (args.pft / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    if args.samples:
        if summary['kind'] != 'CPU' or not samples:
            raise ValueError('RZR document contains no saved PC sample hit map')
        maps = [dict(info, hits=[dict(address=hex(address), hits=count) for address, count in hits.items()])
                for info, hits in samples]
        with args.samples.open('x') as out:
            json.dump(maps, out, indent=2)
            out.write('\n')
    if args.index:
        summary['index'] = [record.describe() for record in capture.walk()]
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'rzr: {error}')
