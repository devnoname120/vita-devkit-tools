"""Prepare a native REP image from the recorded commands and addresses in SGX."""
from bisect import bisect_right
from itertools import groupby
import math
import struct

from rep import NO_HANDLE, NULL_ADDRESS, ReplayImage
from sgx_capture import Capture, Memory, MissingMemory
from sgx_memory_feed import capture_scenes
from sgx_pds import (HALT, MTE_COPY, MTE_FIELDS, dependent_texture_words, depth_storage, describe_texture,
                     fragment_pds_bindings, movs_slot, read_program, usse_launch_slot)
from usse import INSTRUCTION, captured_shader, is_phase, phase_target
from vertex_replay import PROGRAM_TRAILER, VERTEX_TRAILER, instrument_vertex_draw


SCENE_SECTIONS = {'usse_bases_raw', 'render_target', 'render_target_tiles_raw', 'aux_surface_raw',
                  'scene_clip', 'surface_state_raw', 'scene_surface_raw', 'color_surface_binding', 'color_surface'}
BLEND_TRAILER = 0xa50c0002
USSE_HEAP_BLOCK_BYTES = 0x4000

def words(record):
    return [int(word, 16) for word in record['raw_words']]


def sections_for(document, scene):
    sections = {}
    for index in scene['sections']:
        record = document['sections'][index]
        kind = record['kind']
        if kind in SCENE_SECTIONS:
            if kind in sections and words(sections[kind]) != words(record):
                raise ValueError(f'Conflicting {kind} within one replay scene')
            sections[kind] = record
    return sections


def depth_layout(depth, background, store):
    """Decode the ZLS format and native scene-clear fields (10441390, 1042F830)."""
    control = depth[0]
    kind, depth_bytes, stencil_bytes, multiplier = depth_storage(depth, store)
    enabled_depth = bool(control & (0x40000 if store else 0x4000))
    enabled_stencil = bool(control & (0x20000 if store else 0x2000))
    depth_clear = stencil_clear = depth_clear_bytes = stencil_clear_bytes = 0
    bg, bg_stencil = background
    if kind in (1, 2):
        depth_clear_bytes = depth_bytes
        value, = struct.unpack('<f', struct.pack('<I', bg))
        if not math.isfinite(value):
            raise ValueError('Nonfinite replay background depth')
        maximum = 16777215 if kind == 1 else 65535
        depth_clear = int(min(1.0, max(0.0, value)) * maximum)
        if kind == 1:
            depth_clear |= (bg_stencil & 255) << 24
    elif kind == 0:
        if enabled_depth:
            depth_clear_bytes = depth_bytes
            depth_clear = bg
            if control & (0x80000 if store else 0x8000):
                depth_clear = (bg & 0x7fffffff) | ((bg_stencil << 23) & 0x80000000)
        if enabled_stencil:
            stencil_clear_bytes = stencil_bytes
            stencil_clear = bg_stencil & 255
    return (depth_bytes * multiplier, stencil_bytes * multiplier,
            depth_clear_bytes, stencil_clear_bytes, depth_clear, stencil_clear, kind == 1)


class ReplayScene:
    def __init__(self, image, capture, scene, vertex_draw=None):
        self.image = image
        self.memory = Memory(capture.data, scene)
        self.sections = sections_for(capture.document, scene)
        self.streams = scene['vdm']
        self.index = scene['index']
        self.vertex_draw = vertex_draw
        self.programs = {int(program['program_cpu_address'], 16): program for program in scene['programs']}
        self.sampler_registers = {address: program['gxp']['dependent_samplers']
                                  for address, program in self.programs.items()
                                  if program.get('gxp', {}).get('dependent_samplers')}
        self.arenas = {}
        self.shared = None
        self.pds_programs = {}
        self.fragment_bindings_seen = set()
        self.usse_programs = {}
        self.program_allocations = {}
        self.page_bases = words(self.sections['usse_bases_raw'])
        self.buffer_bindings = {}
        for resource in scene['resources']:
            if resource['kind'] == 'buffer_binding' and resource['bytes']:
                self.buffer_bindings.setdefault(int(resource['pds_address'], 16), []).append(resource)

    def locate(self, address, length, memory_type=0):
        cpu = self.memory.cpu_address(address, length)
        if memory_type == 0:
            shared = self.shared.locate(cpu, length)
            if shared is not None:
                return shared
        index = bisect_right(self.memory.starts, cpu) - 1
        if index < 0:
            raise MissingMemory(f'No data for replay address {address:#010x}')
        start, end, _ = self.memory.ranges[index]
        if cpu + length > end:
            raise MissingMemory(f'Incomplete bytes for replay address {address:#010x}')
        if memory_type in (2, 3):
            # replay2500's UsseProgramHeap::AllocateAndMap uses 16 KiB blocks.
            if length > USSE_HEAP_BLOCK_BYTES:
                raise ValueError(f'USSE program exceeds a native allocation at {address:#010x}')
            start += (cpu - start) // USSE_HEAP_BLOCK_BYTES * USSE_HEAP_BLOCK_BYTES
            end = min(end, start + USSE_HEAP_BLOCK_BYTES)
            if cpu + length > end:
                # Source code can cross this artificial split. The target
                # heaps do not guarantee contiguous addresses for two handles.
                start, end = cpu, cpu + length
        # Allocate a whole captured interval in its original internal order.
        # Keep its alignment so indirect indexing and texture reads still wrap
        # at the same layout boundaries after relocation.
        gpu_base = address - (cpu - start)
        alignment = 256 if gpu_base % 256 == 0 else 16
        if memory_type in (2, 3) and gpu_base % 16:
            alignment = INSTRUCTION.size
        if gpu_base % alignment:
            raise ValueError(f'Unaligned captured replay range near {address:#010x}')
        key = start, end, memory_type
        if key not in self.arenas:
            blob = self.memory.read_cpu(start, end - start)
            handle = self.image.allocation(blob, alignment, memory_type)
            self.arenas[key] = handle
            if memory_type in (2, 3):
                self.relocate_usse_trailers(handle, blob)
        return self.arenas[key], cpu - start

    def fixup(self, destination, offset, kind, address, size, memory_type=0):
        handle, start = destination
        source, source_offset = self.locate(address, size, memory_type)
        self.image.fixup(handle, start + offset, kind, source, source_offset)

    def texture(self, tex, bitmap, palette):
        levels = tex.get('levels')
        if not levels:
            raise ValueError('Unsupported replay texture extent')
        end = max(level['offset'] + level['bytes'] for level in levels)
        self.fixup(bitmap, 0, 'pds_doutt_bitmap', int(tex['gpu_address'], 16), end)
        if 'palette_bytes' in tex:
            self.fixup(palette, 0, 'pds_doutt_palette', int(tex['palette_gpu_address'], 16), tex['palette_bytes'])

    def relocate_usse_trailers(self, handle, blob):
        # Capture searches retained USSE code for program trailers. Their
        # GXP addresses are CPU pointers from the captured process.
        for offset in range(0, len(blob) - 15, 8):
            magic, first, program, kind = struct.unpack_from('<4I', blob, offset)
            if magic != PROGRAM_TRAILER or not (
                    kind == BLEND_TRAILER or (kind == VERTEX_TRAILER and first == program)):
                continue
            source = NULL_ADDRESS
            metadata = self.programs.get(program, {}).get('gxp')
            if metadata:
                if program not in self.program_allocations:
                    gxp = self.memory.read_cpu(program, metadata['size'])
                    self.program_allocations[program] = self.image.allocation(gxp + bytes(-len(gxp) % 4), 4, 0)
                source = self.program_allocations[program]
            self.image.fixup(handle, offset + 8, 'pds_buffer', source)
            if kind == VERTEX_TRAILER:
                self.image.fixup(handle, offset + 4, 'pds_buffer', source)

    def usse(self, launch, memory_type):
        key = launch & 0xffffff, memory_type
        if key in self.usse_programs:
            return self.usse_programs[key]
        address, start, program, trailer = captured_shader(self.memory, self.page_bases, launch)
        # Preserve native trailer metadata so the replay can itself be
        # captured or inspected, even when the trailer crosses a block edge.
        handle, base = self.locate(start, len(program) + (16 if trailer is not None else 0), memory_type)
        page = self.page_bases[launch & 15]
        for index, (low, high) in enumerate(INSTRUCTION.iter_unpack(program)):
            if not is_phase(high):
                continue
            offset = index * INSTRUCTION.size
            cursor = start + offset
            if not high & 0x40000:
                raise ValueError(f'Indirect USSE phase at {cursor:#010x}')
            phase = phase_target(low, high)
            if phase is None:
                continue
            target = page + phase * INSTRUCTION.size
            if not cursor < target < start + len(program):
                raise ValueError(f'Unresolved USSE phase at {cursor:#010x}')
            self.image.fixup(handle, base + offset, 'usse_phas', handle, base + target - start)
        origin = handle, base + address - start
        self.usse_programs[key] = origin
        return origin

    def vertex_dma_source(self, attribute):
        base = int(attribute['gpu_address'], 16)
        first = int(attribute['data_gpu_address'], 16)
        source, offset = self.locate(first, attribute['bytes'])
        # The capture may begin above the logical stream base. The PDS still
        # computes offsets from original vertex or instance indices.
        return source, offset + base - first

    def relocate_buffer_pointers(self, address, transfers):
        for pds in dict.fromkeys((address, self.memory.cpu_address(address))):
            for binding in self.buffer_bindings.get(pds, ()):
                register = binding['destination_word']
                buffer = int(binding['buffer_gpu_address'], 16)
                bias = binding['address_bias']
                for dma, control, dest, offset in transfers:
                    # The capture reader locates the indirect pointer in the first
                    # DMA transfer that covers its secondary-attribute register.
                    word = register - ((control >> 8) & 0xfff)
                    if not 0 <= word <= (control & 255):
                        continue
                    pointer, = struct.unpack('<I', self.memory.read_gpu(dma + 4 * word, 4))
                    if pointer != (buffer + bias) & 0xffffffff:
                        raise ValueError(f'Captured PDS buffer pointer differs at secondary register {register}')
                    source, start = self.locate(buffer, binding['bytes'])
                    self.image.fixup(dest, offset + 4 * word, 'pds_buffer', source, start + bias)
                    break
                else:
                    raise ValueError(f'No captured PDS DMA for indirect buffer at secondary register {register}')

    def pds(self, address, size, stage, *, mte=False, draw=None):
        key = address, size, stage, mte
        attributes = draw.get('vertex_attributes', ()) if draw is not None else ()
        vertex_sources = tuple(self.vertex_dma_source(attribute) for attribute in attributes)
        variants = self.pds_programs.setdefault(key, {})
        if vertex_sources in variants:
            return variants[vertex_sources]
        constants, instructions = read_program(self.memory, address, size)
        extent = size + 4 * (len(instructions) + 1)
        if variants:
            # Two draws can use the same program with different captured vertex pages.
            dest = self.image.allocation(self.memory.read_gpu(address, extent), 16, 0), 0
        else:
            dest = self.locate(address, extent)
        variants[vertex_sources] = dest
        sources = iter(vertex_sources)
        transfers = []
        for word in instructions:
            operation = word & 0xff00000f
            if word & ~0x7c0000 == 0x2f0181a3:
                slot = ((word >> 18) & 31) * 4
                if slot + 2 > len(constants):
                    raise ValueError('Replay vertex DMA slot falls outside its PDS constants')
                if draw is None:
                    self.fixup(dest, slot * 4, 'pds_doutd', constants[slot], 1)
                else:
                    self.image.fixup(dest[0], dest[1] + slot * 4, 'pds_doutd', *next(sources))
            elif operation == 0x07000003:
                slot = movs_slot(word, 2)
                if slot + 2 > len(constants):
                    raise ValueError('Replay DMA slot falls outside its PDS constants')
                dma, ctrl = constants[slot:slot + 2]
                source, offset = self.locate(dma, 4 * ((ctrl & 255) + 1))
                self.image.fixup(dest[0], dest[1] + slot * 4, 'pds_doutd', source, offset)
                transfers.append((dma, ctrl, source, offset))
            elif operation in (0x07000005, 0x03000005):
                slot = usse_launch_slot(word)
                if slot >= len(constants):
                    raise ValueError('Replay shader code slot falls outside its PDS constants')
                source, source_offset = self.usse(constants[slot], stage)
                self.image.fixup(dest[0], dest[1] + slot * 4, 'pds_doutu', source, source_offset)
            elif operation == 0x07000004:
                bank, other = (word >> 12) & 63, (word >> 18) & 63
                slot = bank * 4
                if bank != other or slot + 4 > len(constants):
                    raise ValueError('Unsupported PDS texture operands for replay')
                tex = describe_texture(constants[slot:slot + 4])
                self.texture(tex, (dest[0], dest[1] + (slot + 2) * 4),
                             (dest[0], dest[1] + (slot + 3) * 4))
            # Index/stride multiplies and their 32-bit combine operations have no address operands.
            elif (operation not in (0x07000002, 0x07000006) and
                  word & ~0x21e00 not in (0x67800070, 0x67810030) and
                  word not in (0xf7301030, 0x47606070)):
                raise ValueError(f'Unsupported PDS replay instruction {word:#010x}')
        if self.buffer_bindings:
            self.relocate_buffer_pointers(address, transfers)
        if mte:
            if (*instructions, HALT) != MTE_COPY or size != 32:
                raise ValueError('Unsupported MTE update PDS program')
            self.mte(constants[0], constants[1] + 1)
        return dest

    def mte(self, address, count):
        dest = self.locate(address, count * 4)
        record = struct.unpack(f'<{count}I', self.memory.read_gpu(address, count * 4))
        mask, cursor = record[0], 1
        for bit, (name, size) in enumerate(MTE_FIELDS):
            if not mask & (1 << bit):
                continue
            if name == 'fragment_pds':
                bindings = fragment_pds_bindings(record[cursor:cursor + 3])
                if bindings not in self.fragment_bindings_seen:
                    for _, locations, descriptor in dependent_texture_words(
                            self.memory, bindings, self.page_bases, self.sampler_registers):
                        self.texture(describe_texture(descriptor), self.locate(locations[2], 4),
                                     self.locate(locations[3], 4))
                    self.fragment_bindings_seen.add(bindings)
                for (pds_address, data_bytes), field, kind in zip(bindings, (0, 2), ('secondary', 'primary')):
                    if pds_address == 0:
                        continue
                    handle, offset = self.pds(pds_address, data_bytes, 3)
                    prefix = f'mte_{kind}_pds_offset'
                    self.image.fixup(dest[0], dest[1] + 4 * (cursor + field), prefix, handle, offset)
                    self.image.fixup(dest[0], dest[1] + 4 * (cursor + 1), prefix + '_msb', handle, offset)
            cursor += size
        if cursor != count or mask >> len(MTE_FIELDS):
            raise ValueError('Replay MTE update mask does not match its extent')

    def color(self):
        binding = self.sections.get('color_surface_binding')
        if binding is None:
            surface = self.sections.get('color_surface')
            if surface is None:
                return [0] * 12, 0, 0, 0
            descriptor = [0, *words(surface), NO_HANDLE, 0, 0, 0, 0]
        else:
            surface = binding
            descriptor = words(binding)
        address, extent = int(surface['gpu_address'], 16), surface['bytes']
        if not extent:
            raise ValueError('Unresolved color surface extent')
        return descriptor, address, extent, surface['bytes_per_pixel']

    def depth(self):
        depth = words(self.sections['aux_surface_raw'])
        state = words(self.sections['surface_state_raw'])
        store = depth_layout(depth, (state[0], state[3]), True)
        load = depth_layout(depth, (state[0], state[3]), False)
        surfaces = []
        for index, (address, length) in enumerate(zip(depth[4:], (*store[:2], *load[:2]))):
            # S8D24 stores both components in the depth allocation.
            if (index == 1 and store[-1]) or (index == 3 and load[-1]):
                address = 0
            surfaces.append((address, length))
        return store, load, surfaces

    def surface_requests(self):
        _, address, length, _ = self.color()
        _, _, depth = self.depth()
        if length:
            yield self.memory.cpu_address(address, length), length, self.memory
        for start, size in depth:
            if start:
                if not size:
                    raise ValueError(f'Unresolved replay surface size at {start:#010x}')
                yield self.memory.cpu_address(start, size), size, self.memory

    def surface(self, address, size):
        return self.shared.locate(self.memory.cpu_address(address, size), size)

    def commands(self, stream, job_index):
        first = self.image.jobs[-1][3] if self.image.jobs else 0
        if not stream['draws']:
            if any(command['kind'] not in ('link', 'terminate', 'pds_state', 'vertex_fence')
                   for command in stream['commands']):
                raise ValueError('Unsupported VDM command in empty replay job')
            # Stock retains the job and its surfaces with equal draw bounds.
            # Its terminal model entries are outside the submitted VDM range.
            return first, first
        ordinal = first
        for command in stream['commands']:
            kind = command['kind']
            if kind in ('link', 'terminate'):
                continue
            if command.get('last_task'):
                # sceGxmEndScene generates the target's own termination task.
                continue
            if kind == 'indexed_draw' and (not command['indices_captured'] or
                                           any(not attr.get('captured') for attr in command.get('vertex_attributes', ()))):
                raise ValueError('Replay draw is missing captured index or vertex data')
            if kind == 'indexed_draw' and ('pds_gpu_address' not in command or 'vertex_fetch_error' in command):
                raise ValueError('Unsupported VDM draw program')
            raw = [int(word, 16) for word in command['words']]
            emit = command.get('mte_emit', False)
            is_fence = kind == 'vertex_fence'
            is_state = is_fence or kind == 'pds_state'
            if is_state and not is_fence and not emit and not command.get('secondary'):
                raise ValueError('Unsupported VDM state update')
            if 'vertex_texture_error' in command:
                raise ValueError(f"Replay cannot resolve a vertex texture: {command['vertex_texture_error']}")
            for binding in command.get('vertex_textures', ()):
                bitmap, palette = (int(value, 16) for value in binding['descriptor_addresses'][2:])
                self.texture(binding['texture'], self.locate(bitmap, 4), self.locate(palette, 4))
            program, offset = self.pds(int(command['pds_gpu_address'], 16), command['data_bytes'], 2,
                                       mte=emit, draw=None if is_state else command)
            if not is_state and ordinal == self.vertex_draw:
                program, result = instrument_vertex_draw(self.image, self.memory, self.programs,
                                                          command, raw, program, offset)
                offset = 0
                self.image.vertex_output = dict(result, draw=ordinal, scene=len(self.image.scenes), job=job_index,
                                                source_draw=command['draw_index'])
            block = self.image.allocation(struct.pack(f'<{len(raw)}I', *raw), 4, 1)
            self.image.fixup(block, 0, 'vdm_vertex_to_pds' if is_state else 'vdm_index_to_pds', program, offset)
            if not is_state:
                index_address = int(command['index_gpu_address'], 16)
                index_length = command['index_buffer_count'] * command['index_bits'] // 8
                self.fixup((block, 0), 0, 'vdm_index_to_buffer', index_address, max(index_length, 1))
            if ordinal == first + len(stream['draws']):
                # State emitted after the final draw is visible on the last draw step.
                draw = ordinal - 1
            else:
                draw = ordinal
            self.image.draws.append((block, draw << 3 | is_state))
            if not is_state:
                ordinal += 1
        if ordinal == first:
            raise ValueError('Replay job contains no executable draws')
        return first, ordinal

    def compile(self):
        if not self.streams or any(not stream['terminated'] for stream in self.streams):
            raise ValueError('Replay requires complete native VDM streams')
        target = words(self.sections['render_target'])
        tiles = words(self.sections['render_target_tiles_raw'])
        depth = words(self.sections['aux_surface_raw'])
        if (depth[1:4] != target[:3] or not all(0 < dimension <= 4096 for dimension in target[:2]) or
                (target[2] >> 16) not in (1, 2) or (target[2] & 0xffff) not in (1, 2)):
            raise ValueError('Invalid replay render target dimensions or sampling')
        clip = words(self.sections['scene_clip'])
        state = words(self.sections['surface_state_raw'])
        descriptor, address, extent, pixel_bytes = self.color()
        color, color_offset = self.surface(address, extent) if extent else (NO_HANDLE, 0)
        store, load, allocations = self.depth()
        depth_surfaces = [value for start, length in allocations
                          for value in (self.surface(start, length) if start else (NO_HANDLE, 0))]
        rt = [0, *target[:9], *tiles[1:7], 0, 0, 0, 0]
        if rt not in self.image.targets:
            self.image.targets.append(rt)
        target_id = self.image.targets.index(rt)
        job = [0] * 44
        job[:7] = [*clip[4:6], 0, 0, target_id, color, color_offset]
        job[7:19] = descriptor
        job[19:27] = depth_surfaces
        job[27:32] = [depth[0], state[0], state[3], clip[2], clip[3]]
        if 'scene_surface_raw' in self.sections:
            job[32:44] = words(self.sections['scene_surface_raw'])[:12]
        scene = [len(self.image.scenes), len(self.image.jobs), len(self.streams), extent, *store[:2], *load[:2], pixel_bytes,
                 store[2] | load[2] << 16, store[3] | load[3] << 16, 0, 0,
                 store[4], load[4], store[5] | load[5] << 8]
        for job_index, stream in enumerate(self.streams):
            first, end = self.commands(stream, job_index)
            record = job[:]
            record[2:4] = first, end
            self.image.jobs.append(record)
        self.image.scenes.append(scene)


class SurfaceAllocations:
    """Keep overlapping GPU surface views in the same replay allocation."""
    def __init__(self, image, requests):
        self.image = image
        self.ranges = {}
        self.handles = {}
        merged = []
        for start, size in sorted({(start, size) for start, size, _ in requests}):
            if merged and start < merged[-1][1]:
                merged[-1] = merged[-1][0], max(merged[-1][1], start + size)
            else:
                merged.append((start, start + size))
        self.starts = [start for start, _ in merged]
        self.stops = [stop for _, stop in merged]
        for start, size, memory in requests:
            index = bisect_right(self.starts, start) - 1
            self.ranges.setdefault(index, []).append((start, start + size, memory))

    def locate(self, address, length):
        index = bisect_right(self.starts, address) - 1
        stop = address + length
        if index < 0 or address >= self.stops[index]:
            if index + 1 < len(self.starts) and stop > self.starts[index + 1]:
                raise ValueError(f'Replay reference crosses a shared surface at {address:#010x}')
            return None
        if stop > self.stops[index]:
            raise ValueError(f'Replay reference crosses a shared surface at {address:#010x}')
        start = self.starts[index]
        if index not in self.handles:
            data = bytearray(self.stops[index] - start)
            uncovered = [(start, self.stops[index])]
            # Preserve the earliest captured bytes for each part of the union.
            for begin, end, memory in self.ranges[index]:
                remain = []
                for left, right in uncovered:
                    lo, hi = max(left, begin), min(right, end)
                    if lo >= hi:
                        remain.append((left, right))
                        continue
                    data[lo - start:hi - start] = memory.read_cpu(lo, hi - lo)
                    if left < lo:
                        remain.append((left, lo))
                    if hi < right:
                        remain.append((hi, right))
                uncovered = remain
            self.handles[index] = self.image.allocation(data, 256, 0)
        return self.handles[index], address - start


def native_frame(scene):
    streams = scene['streams']
    return streams[0]['frame'] if streams else scene['frame']


def replay_scenes(capture, frame, all_frames):
    if frame is None:
        return capture_scenes(capture, first_frame_only=all_frames is False)
    if all_frames:
        raise ValueError('Select a native frame or all frames')
    if not isinstance(frame, int) or not 0 <= frame <= 0xffffffff:
        raise ValueError('Native frame must fit an unsigned 32-bit field')
    available = []
    selected = None
    for identifier, scenes in groupby(capture.document['scenes'], native_frame):
        available.append(identifier)
        if identifier == frame:
            if selected is not None:
                raise ValueError(f'Native frame {frame} occurs in multiple frame groups')
            selected = list(scenes)
    if selected is None:
        values = ', '.join(str(identifier) for identifier in dict.fromkeys(available))
        raise ValueError(f'Native frame {frame} is not captured (available: {values or "none"})')
    return selected


def build_replay(data, vertex_draw=None, *, frame=None, all_frames=None):
    """Assemble a native replay from SGX or RZR bytes.

    An explicit frame selects one group by its native SGX stream frame ID.
    all_frames=False uses the stock first-frame selection. An omitted mode
    retains all frames for callers of the original library interface.
    """
    if data[:4] == b'rzrA':
        from rzr import Document
        data = Document(data).sgx()
    capture = Capture(data)
    selected = replay_scenes(capture, frame, all_frames)
    image = ReplayImage()
    image.source_scenes = [dict(scene=index, capture_scene=scene['index'], frame=native_frame(scene))
                           for index, scene in enumerate(selected)]
    scenes = []
    requests = []
    for scene in selected:
        try:
            replay = ReplayScene(image, capture, scene, vertex_draw)
            requests.extend(replay.surface_requests())
            scenes.append(replay)
        except (KeyError, ValueError) as error:
            raise ValueError(f"Replay scene {scene['index']} cannot be relocated: {error}") from error
    shared = SurfaceAllocations(image, requests)
    for replay in scenes:
        replay.shared = shared
        try:
            replay.compile()
        except (KeyError, ValueError) as error:
            raise ValueError(f'Replay scene {replay.index} cannot be relocated: {error}') from error
    if vertex_draw is not None and image.vertex_output is None:
        raise ValueError(f'Vertex output draw {vertex_draw} is outside the replay')
    return image


def compile_replay(data, *, frame=None, all_frames=None):
    """Convert supported GXM snapshots, stopping at unknown address-bearing records."""
    return build_replay(data, frame=frame, all_frames=all_frames).encode()
