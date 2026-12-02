#!/usr/bin/env python3
"""Prepare and inspect native Razor GPU replay images."""
import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Optional

from usse import is_phase


HEADER = struct.Struct('<II')
ALLOCATION = struct.Struct('<3I2HI')
NAMESPACE = 0x1b2b00
KINDS = ('header', 'allocation', 'patches', 'job', 'scene', 'render_target',
         'draw_table', 'result_buffer')
FIXED_SIZES = {0: 0, 3: 176, 4: 64, 5: 80, 7: 8}
ARRAY_LAYOUTS = {2: struct.Struct('<5I'), 6: struct.Struct('<2I')}
PATCHES = ('vdm_vertex_to_pds', 'pds_doutd', 'pds_doutu', 'pds_doutt_bitmap',
           'mte_secondary_pds_offset', 'mte_secondary_pds_offset_msb',
           'mte_primary_pds_offset', 'mte_primary_pds_offset_msb',
           'vdm_index_to_pds', 'vdm_index_to_buffer', 'usse_phas', 'pds_buffer',
           'pds_doutt_palette', 'usse_mov32')
NO_HANDLE = 0xffffffff
NULL_ADDRESS = 0xfffffffe
MAX_ALLOCATIONS = 0x14000
JOB_HANDLE_WORDS = (5, 19, 21, 23, 25)


@dataclass(frozen=True)
class Allocation:
    data: Optional[bytes]
    size: int
    alignment: int
    memory_type: int
    original: int


class ReplayImage:
    """Assemble relocatable native replay sections from captured bytes."""

    def __init__(self):
        self.allocations = []
        self.patches = {}
        self.jobs = []
        self.scenes = []
        self.targets = []
        self.draws = []
        self.results = []
        self.source_scenes = []
        self.source_warning = None
        self.vertex_output = None

    def allocation(self, data, alignment, memory_type, *, original=0):
        return self._allocate(Allocation(data, len(data), alignment, memory_type, original))

    def reserve(self, size, alignment, memory_type):
        return self._allocate(Allocation(None, size, alignment, memory_type, 0))

    def _allocate(self, allocation):
        alignment = allocation.alignment
        if (not 0 < allocation.size <= 0xffffffff - HEADER.size - ALLOCATION.size or
                not 0 <= allocation.memory_type <= 3 or
                not 0 < alignment <= 0xffffffff or alignment & (alignment - 1)):
            raise ValueError('Invalid native replay allocation')
        handle = len(self.allocations)
        if handle >= MAX_ALLOCATIONS:
            raise ValueError('Replay allocation count exceeds the SDK capacity')
        self.allocations.append(allocation)
        return handle

    def fixup(self, dest, dest_offset, patch, source, source_offset=0):
        if patch not in PATCHES or not 0 <= dest < len(self.allocations):
            raise ValueError('Invalid native replay relocation destination or operation')
        width = 8 if patch in ('usse_mov32', 'vdm_index_to_buffer') else 4
        destination = self.allocations[dest]
        if destination.data is None or dest_offset < 0 or dest_offset + width > destination.size:
            raise ValueError(f'Replay relocation {patch} exceeds its destination')
        if source != NULL_ADDRESS:
            if not 0 <= source < len(self.allocations):
                raise ValueError(f'Replay relocation {patch} exceeds its source')
            # Vertex streams and indirect buffers can use a base before the
            # captured bytes. The target adds the signed offset modulo 2^32.
            bias = patch in ('pds_doutd', 'pds_buffer', 'usse_mov32') and -0x80000000 <= source_offset < 0
            if not bias and not 0 <= source_offset < self.allocations[source].size:
                raise ValueError(f'Replay relocation {patch} exceeds its source')
        key = dest, dest_offset, PATCHES.index(patch)
        value = source, source_offset
        if self.patches.setdefault(key, value) != value:
            raise ValueError(f'Conflicting native replay relocation {patch}')

    def remove_unused_allocations(self, removed):
        """Compact handles after callers have moved all references to the removed blocks."""
        if not removed:
            return
        blocks = []
        handles = {NO_HANDLE: NO_HANDLE, NULL_ADDRESS: NULL_ADDRESS}
        for handle, allocation in enumerate(self.allocations):
            if handle not in removed:
                handles[handle] = len(blocks)
                blocks.append(allocation)
        self.patches = {(handles[dest], off, patch): (handles[source], source_off)
                        for (dest, off, patch), (source, source_off) in self.patches.items()}
        for job in self.jobs:
            for index in JOB_HANDLE_WORDS:
                job[index] = handles[job[index]]
        self.draws = [(handles[handle], flags) for handle, flags in self.draws]
        self.results = [(handles[handle], kind) for handle, kind in self.results]
        if self.vertex_output is not None:
            self.vertex_output['handle'] = handles[self.vertex_output['handle']]
        self.allocations = blocks

    def base_allocation_count(self, base):
        """Find slot 1's first handle and check the SDK's shared render-control layout."""
        handles, jobs, scenes = [], [], []
        for record, _ in read_rep(base):
            kind = record['kind']
            if kind == 'allocation':
                handles.append(record['handle'])
            elif kind == 'job':
                jobs.append(tuple(record['words'][2:4]))
            elif kind == 'scene':
                scenes.append(tuple(record['words'][1:3]))
        if not handles or any(handle != index for index, handle in enumerate(handles)):
            raise ValueError('Base replay needs consecutive allocation handles starting at zero')
        if jobs != [tuple(job[2:4]) for job in self.jobs] or scenes != [tuple(scene[1:3]) for scene in self.scenes]:
            raise ValueError('Base and alternate replays must have the same scene jobs and draw ranges')
        return len(handles)

    def encode(self, *, first_handle=0):
        if not self.jobs or not self.scenes or not self.targets:
            raise ValueError('Replay requires jobs, scenes and render targets')
        if not self.draws and any(job[2] != job[3] for job in self.jobs):
            raise ValueError('Replay jobs with draws require a command table')
        if (len(self.targets) > 64 or len(self.scenes) > 128 or len(self.jobs) > 512 or
                len(self.draws) >= 0x32000 // 8 or len(self.patches) >= 0x1f4000 // 20):
            raise ValueError('Replay exceeds the SDK section capacities')
        if not 0 <= first_handle <= MAX_ALLOCATIONS - len(self.allocations):
            raise ValueError('Replay allocation count exceeds the SDK capacity')

        # The SDK looks up handles as indexes in a table shared by both replay slots.
        def reference(handle):
            if handle in (NO_HANDLE, NULL_ADDRESS):
                return handle
            return first_handle + handle

        def section(kind, payload=b'', extra=b''):
            return HEADER.pack(0x80000000 | NAMESPACE | kind, HEADER.size + len(payload) + len(extra)) + payload + extra

        blocks = [section(0)]
        for handle, allocation in enumerate(self.allocations, start=first_handle):
            flags = 2 if allocation.data is None else 0
            descriptor = ALLOCATION.pack(handle, allocation.size, allocation.alignment,
                                         allocation.memory_type, flags, allocation.original)
            size = HEADER.size + len(descriptor) + allocation.size
            blocks.append(HEADER.pack(0x80000000 | NAMESPACE | 1, size) + descriptor +
                          (allocation.data or b''))
        patches = (ARRAY_LAYOUTS[2].pack(reference(dest), reference(source), patch, off, source_off & 0xffffffff)
                   for (dest, off, patch), (source, source_off) in self.patches.items())
        blocks.append(section(2, b''.join(patches)))
        for handle, kind in self.results:
            blocks.append(section(7, struct.pack('<2I', reference(handle), kind)))
        for kind, rows in ((5, self.targets), (3, self.jobs), (4, self.scenes)):
            fields = FIXED_SIZES[kind] // 4
            for row in rows:
                if kind == 3 and first_handle:
                    row = list(row)
                    for index in JOB_HANDLE_WORDS:
                        row[index] = reference(row[index])
                blocks.append(section(kind, struct.pack(f'<{fields}I', *row)))
        blocks.append(section(6, b''.join(ARRAY_LAYOUTS[6].pack(reference(handle), draw)
                                          for handle, draw in self.draws)))
        return b''.join(blocks)


def read_rep(data):
    """Read records according to the native replay loader’s ReadReplayFile (81005810)."""
    offset = 0
    data = memoryview(data)
    if not data:
        raise ValueError('Empty native replay image')
    while offset < len(data):
        if len(data) - offset < HEADER.size:
            raise ValueError(f'Truncated replay section at {offset:#x}')
        tag, size = HEADER.unpack_from(data, offset)
        kind = tag & 255
        if tag & 0xffff00 != NAMESPACE or kind >= len(KINDS) or size < HEADER.size:
            raise ValueError(f'Invalid native replay section {tag:#x} at {offset:#x}')
        start = offset + HEADER.size
        end = offset + size
        info = dict(tag=f'{tag:#010x}', offset=offset, kind=KINDS[kind], declared_bytes=size)
        if kind == 1:
            if size < HEADER.size + ALLOCATION.size or len(data) - start < ALLOCATION.size:
                raise ValueError(f'Truncated replay allocation at {offset:#x}')
            handle, extent, alignment, memory_type, flags, original_word = ALLOCATION.unpack_from(data, start)
            if size != HEADER.size + ALLOCATION.size + extent:
                raise ValueError(f'Replay allocation extent disagrees with the header at {offset:#x}')
            inline = not bool(flags & 2)
            if not inline:
                # The official file writer declares the logical extent even for
                # an allocation whose bytes are omitted from the file.
                end = start + ALLOCATION.size
            info.update(handle=handle, bytes=extent, alignment=alignment, memory_type=memory_type,
                        flags=flags, original_word=f'{original_word:#010x}', has_data=inline)
        elif kind in FIXED_SIZES and size - HEADER.size != FIXED_SIZES[kind]:
            raise ValueError(f'Invalid {KINDS[kind]} length at {offset:#x}')
        elif kind in ARRAY_LAYOUTS and (size - HEADER.size) % ARRAY_LAYOUTS[kind].size:
            raise ValueError(f'Partial {KINDS[kind]} entry at {offset:#x}')
        if end > len(data):
            raise ValueError(f'Truncated {KINDS[kind]} payload at {offset:#x}')
        payload = data[start:end]
        if kind == 1:
            yield info, payload[ALLOCATION.size:]
        elif kind == 2:
            info['patches'] = [
                dict(destination_handle=dest, source_handle=src, type=patch,
                     operation=PATCHES[patch] if patch < len(PATCHES) else 'unknown',
                     destination_offset=dest_offset, source_offset=src_offset)
                for dest, src, patch, dest_offset, src_offset in ARRAY_LAYOUTS[2].iter_unpack(payload)]
            yield info, None
        else:
            words = list(value for value, in struct.iter_unpack('<I', payload))
            info['words'] = words
            if kind == 3:
                info.update(first_draw=words[2], end_draw=words[3], render_target=words[4],
                            color_handle=words[5], color_offset=words[6])
            elif kind == 4:
                info.update(first_job=words[1], jobs=words[2])
            elif kind == 5:
                info.update(width=words[1], height=words[2], msaa_x=words[3] & 0xffff,
                            msaa_y=words[3] >> 16, flags=words[0])
            elif kind == 7:
                info.update(handle=words[0], buffer_type=words[1])
            yield info, None
        offset = end


def replace_usse(data, handle, offset, replacement):
    """Patch instructions at a USSE entry without changing its replay ABI."""
    if not replacement or len(replacement) % 8 or offset < 0 or offset % 8:
        raise ValueError('USSE replacement must be aligned to complete eight-byte instructions')
    records = list(read_rep(data))
    allocation = next((info for info, _ in records if info.get('handle') == handle and
                       info['kind'] == 'allocation'), None)
    if allocation is None or allocation['memory_type'] not in (2, 3) or not allocation['has_data']:
        raise ValueError('Replacement requires an initialized native USSE allocation')
    patch_rows = [patch for info, _ in records for patch in info.get('patches', ())]
    entries = {p['source_offset'] for p in patch_rows
               if p['source_handle'] == handle and p['operation'] == 'pds_doutu'}
    if offset not in entries:
        raise ValueError('Replacement must start at a USSE entry referenced by the replay')
    end = offset + len(replacement)
    if end > allocation['bytes'] or any(offset < entry < end for entry in entries):
        raise ValueError('Replacement overlaps another shader or exceeds its allocation')
    start = allocation['offset'] + HEADER.size + ALLOCATION.size + offset
    original = data[start:start + len(replacement)]
    for i, ((_, old_high), (_, new_high)) in enumerate(zip(
            struct.iter_unpack('<2I', original), struct.iter_unpack('<2I', replacement))):
        if is_phase(old_high) or is_phase(new_high):
            if original[8 * i:8 * i + 8] != replacement[8 * i:8 * i + 8]:
                raise ValueError('Replacement changes a USSE phase instruction')
    for patch in patch_rows:
        target = patch['destination_offset']
        if patch['destination_handle'] == handle and offset <= target < end:
            width = 8 if patch['operation'] == 'usse_mov32' else 4
            where = target - offset
            if original[where:where + width] != replacement[where:where + width]:
                raise ValueError('Replacement changes a native relocation field')
    return data[:start] + replacement + data[start + len(replacement):]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', type=Path)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--extract', type=Path, help='new directory for captured allocation bytes')
    action.add_argument('--compile', type=Path, metavar='IMAGE.rep',
                        help='create a replay image from supported native .sgx or GPU .rzr input')
    parser.add_argument('--vertex-output', type=int, metavar='DRAW',
                        help='instrument a zero-based replay draw when compiling')
    parser.add_argument('--base-replay', type=Path, metavar='SLOT0.rep',
                        help='compile a slot-1 image for this base replay in the SDK player')
    frames = parser.add_mutually_exclusive_group()
    frames.add_argument('--frame', type=int, metavar='ID',
                        help='compile the given native SGX stream frame instead of the first')
    frames.add_argument('--all-frames', action='store_true',
                        help='compile all captured frames into one aggregate replay')
    action.add_argument('--replace-usse', nargs=2, metavar=('HANDLE:OFFSET', 'INSTRUCTIONS'),
                        help='copy a REP with changed USSE instructions, preserving phase and relocation fields')
    parser.add_argument('--output', type=Path, help='new image path for --replace-usse')
    args = parser.parse_args()
    if bool(args.replace_usse) != bool(args.output):
        parser.error('--replace-usse and --output must be used together')
    if args.vertex_output is not None and (not args.compile or args.vertex_output < 0):
        parser.error('--vertex-output requires --compile and a nonnegative draw index')
    if args.base_replay is not None and not args.compile:
        parser.error('--base-replay requires --compile')
    if (args.frame is not None or args.all_frames) and not args.compile:
        parser.error('--frame and --all-frames require --compile')
    data = args.file.read_bytes()
    vertex_output = None
    if args.compile:
        from rep_compile import build_replay

        compiled = build_replay(data, args.vertex_output, frame=args.frame, all_frames=args.all_frames)
        first_handle = compiled.base_allocation_count(args.base_replay.read_bytes()) if args.base_replay else 0
        data = compiled.encode(first_handle=first_handle)
        vertex_output = compiled.vertex_output
        if vertex_output is not None:
            vertex_output = dict(vertex_output, handle=first_handle + vertex_output['handle'])
    if args.replace_usse:
        location, code = args.replace_usse
        try:
            handle, offset = (int(part, 0) for part in location.split(':'))
        except ValueError:
            parser.error('Expected HANDLE:OFFSET for the USSE entry')
        data = replace_usse(data, handle, offset, Path(code).read_bytes())
    records = list(read_rep(data))
    destination = args.compile or args.output
    if destination:
        with destination.open('xb') as output:
            output.write(data)
    if args.extract:
        args.extract.mkdir()
    for info, payload in records:
        if payload is not None and info['has_data']:
            info['sha256'] = hashlib.sha256(payload).hexdigest()
            if args.extract:
                name = f"{info['offset']:08x}-{info['handle']:08x}.bin"
                (args.extract / name).write_bytes(payload)
                info['file'] = name
    sections = [info for info, _ in records]
    report = dict(format='native Razor replay', counts=Counter(s['kind'] for s in sections),
                  sections=sections)
    if args.compile:
        report['source_scenes'] = compiled.source_scenes
        if compiled.source_warning is not None:
            report['source_warning'] = compiled.source_warning
    if vertex_output is not None:
        report['vertex_output'] = vertex_output
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'rep: {error}')
