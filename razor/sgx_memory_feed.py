"""Project native Razor memory-view registrations from a complete SGX frame."""
from bisect import bisect_right

from sgx_capture import Memory
from sgx_depth import DEPTH_RESOURCES
from sgx_memory_versions import MemoryRequest
from sgx_pds import (align, doutt_words, fragment_pds_bindings, native_dependent_texture_words,
                     native_secondary_texture_sources, pds_binding, read_program)
from sgx_texture_storage import sdk_texture_storage
from sgx_vertices import vertex_stream_resources
from usse import captured_shader


# GXM's end-of-scene PDS emits register writes and a USSE launch. It
# carries no MTE dirty-mask copy or fragment program bindings.
END_SCENE_PDS = (0x070181a6, 0x070581a6, 0x070581a6, 0x070581a6, 0x070801a5)


class SceneMemoryFeed:
    def __init__(self, capture, scene, *, vertex_stream_sink=None, fragment_program_sink=None,
                 vertex_state_sink=None, index_list_sink=None, texture_binding_sink=None,
                 program_usage_sink=None):
        self.scene = scene
        self.vertex_stream_sink = vertex_stream_sink
        self.fragment_program_sink = fragment_program_sink
        self.vertex_state_sink = vertex_state_sink
        self.index_list_sink = index_list_sink
        self.texture_binding_sink = texture_binding_sink
        self.program_usage_sink = program_usage_sink
        self.memory = Memory(capture.data, scene)
        bases = [capture.document['sections'][index]['raw_words'] for index in scene['sections']
                 if capture.document['sections'][index]['kind'] == 'usse_bases_raw']
        if not bases or any(row != bases[0] for row in bases):
            raise ValueError('Missing or conflicting SGX USSE page bases')
        self.pages = [int(entry, 16) for entry in bases[0]]
        self.requests, self.selectors = [], {}
        self.textures, self.bindings = [], {}
        self.programs = {}

    def register(self, kind, address, size, *, cpu=False):
        if not size:
            return None
        address = address if cpu else self.memory.cpu_address(address, size)
        key = kind, address, size
        if key not in self.selectors:
            range_index = bisect_right(self.memory.starts, address) - 1
            if range_index < 0 or self.memory.ranges[range_index][1] < address + size:
                raise ValueError(f'SGX memory view at {address:#010x} has no complete captured backing')
            blob = self.memory.read_cpu(address, size)
            self.selectors[key] = self.scene['index'], len(self.requests)
            self.requests.append(MemoryRequest(kind, address, size, memoryview(blob)))
        return self.selectors[key]

    def surface_writes(self):
        colors = {(row['gpu_address'], row['bytes']) for row in self.scene['resources']
                  if row['kind'] == 'color_surface'}
        for row in self.scene['resources']:
            if row['kind'] == 'color_surface':
                self.register(1, int(row['gpu_address'], 16), row['bytes'])
            if row['kind'] == 'color_surface_binding' and (row['gpu_address'], row['bytes']) not in colors:
                raise ValueError('Unresolved SGX color attachment memory writer')
        for role in ('store', 'load'):
            for row in self.scene['resources']:
                if row['kind'] in DEPTH_RESOURCES and role in row['roles']:
                    rows = align(row['height'] // row['samples_y'], 32) * row['samples_y']
                    size = rows * row['stride_samples'] * row['bytes_per_sample']
                    self.register(1, int(row['gpu_address'], 16), size)

    def texture(self, words):
        texels, palette = sdk_texture_storage(words)
        texel_view = self.register(2, *texels) if texels else None
        palette_view = self.register(2, *palette) if palette else None
        self.textures.append((self.scene['index'], tuple(words), texel_view, palette_view))

    def compiled_program(self, kind, launch, texture_inputs):
        key = kind, launch, texture_inputs
        if key not in self.programs:
            entry, start, code, trailer = captured_shader(self.memory, self.pages, launch)
            view = self.register(kind, start, len(code))
            cpu = self.memory.cpu_address(entry)
            region = bisect_right(self.memory.starts, cpu) - 1
            available = self.memory.ranges[region][1] - cpu
            program_extent = len(code) + (16 if trailer is not None else 0)
            self.programs[key] = (entry, program_extent, texture_inputs, available, view), code
        return self.programs[key]

    def buffer_views(self, address):
        rows = sorted((row for row in self.scene['resources'] if row['kind'] == 'buffer_binding'
                       and int(row['pds_address'], 16) == address), key=lambda row: row['binding_kind'])
        for row in rows:
            self.register(256, int(row['buffer_cpu_address'], 16), row['bytes'], cpu=True)

    def dependent_textures(self, primary, secondary, binding):
        if not binding[0]:
            return
        transfers, writes = native_secondary_texture_sources(*read_program(self.memory, *binding))
        for program, source in ((primary, True), (secondary, False)):
            if program:
                for words in native_dependent_texture_words(self.memory, program[1], transfers, writes,
                                                           primary=source):
                    self.texture(words)

    def pds(self, binding, kind, draw=None, *, owner=None, role=None):
        address, data_bytes = binding
        if not address:
            return None
        constants, instructions = read_program(self.memory, address, data_bytes)
        view = self.register(16, address, data_bytes + (len(instructions) + 1) * 4)
        transfers, _ = native_secondary_texture_sources(constants, instructions)
        attributes = draw.get('vertex_attributes', ()) if draw else ()
        if len(transfers) + len(attributes) > 50:
            raise ValueError('SGX memory-feed PDS DMA count exceeds the native output table')
        if draw and ('index_bounds' not in draw or 'vertex_attributes' not in draw or 6 in draw['slots']):
            raise ValueError('Incomplete indexed PDS memory inputs in SGX')
        if any(not attribute['native_dma_contiguous'] for attribute in attributes):
            raise ValueError('Unresolved order of native indexed PDS DMA')
        bounds = tuple(zip(draw['index_bounds'], (0, draw['instances'] - 1))) if draw else ((0, 0),)
        program = None
        for run, (vertex, instance) in enumerate(bounds):
            attribute_iter, transfer_iter = iter(attributes), iter(transfers)
            texture_words, launches = [], []
            for word in instructions:
                operation = word & 0xff00000f
                if word & ~0x7c0000 == 0x2f0181a3:
                    attribute = next(attribute_iter, None)
                    if attribute is None:
                        raise ValueError('Unresolved indexed PDS DMA')
                    index = instance if attribute['index_source'] == 'instance' else vertex
                    gpu = int(attribute['gpu_address'], 16) + index * attribute['stride']
                    self.register(64, gpu, attribute['dma_bytes'])
                elif operation == 0x07000003:
                    gpu, control = next(transfer_iter)
                    self.register(64, gpu, 4 * ((control & 255) + 1))
                elif operation == 0x07000004:
                    texture_words.append(doutt_words(constants, word))
                elif operation in (0x07000005, 0x03000005):
                    launches.append(self.launch_operand(constants, word))
                elif (operation not in (0x07000001, 0x07000002, 0x07000006)
                      and word & ~0x31e00 not in (0x67800070, 0x67800030)
                      and word not in (0xf7301030, 0x47606070)):
                    raise ValueError(f'Unsupported SGX memory-feed PDS instruction {word:#010x}')
            if len(texture_words) > 32:
                raise ValueError('SGX memory-feed DOUTT count exceeds the native output table')
            if len(launches) > 1:
                raise ValueError('Multiple USSE launches in one SGX memory-feed program')
            for words in texture_words:
                self.texture(words)
            if launches and run == len(bounds) - 1:
                # The stock summary scans the first N words of the DOUTT
                # output buffer, where N is the retained descriptor count.
                retained = texture_words[:32]
                words = [word for descriptor in retained for word in descriptor]
                inputs = sum(word & 15 != 15 for word in words[:len(retained)])
                program = self.compiled_program(kind, launches[0], inputs)
        if draw:
            self.vertex_streams(draw, program)
        if self.program_usage_sink is not None:
            self.program_usage_sink(owner, role, (address, data_bytes, view), program[0] if program else None)
        return program

    def vertex_streams(self, draw, program):
        if program is None:
            raise ValueError('No captured indexed USSE launch')
        streams = vertex_stream_resources(draw, program[1])
        for stream in streams:
            stride, low = stream['stride'], stream['first_element']
            if low is None or stride != stream['observed_fetches'][0]['stride']:
                raise ValueError('Unresolved native vertex stream extent')
            spans = [(int(attr['fetched_gpu_address'], 16), attr['fetched_bytes'])
                     for attr in stream['attributes'] if attr['fetched_gpu_address'] is not None]
            if len(spans) != len(stream['attributes']):
                raise ValueError('Incomplete native vertex fetch bounds')
            start = min(address for address, _ in spans)
            end = max(address + length for address, length in spans)
            self.register(32, start, end - start)
        if self.vertex_stream_sink is not None:
            self.vertex_stream_sink(self.memory, self.scene['index'], draw['draw_index'], streams)

    @staticmethod
    def launch_operand(constants, word):
        first = ((word >> 18) & 31) * 4
        if word & 0xff00000f == 0x03000005:
            slot = first
        else:
            second = ((word >> 12) & 31) * 4 + 2
            if word & 0x820000:
                raise ValueError('USSE launch uses a live input')
            slot = (first, first + 1, second, second + 1)[(word >> 10) & 3]
        if slot >= len(constants):
            raise ValueError('USSE launch operand exceeds the captured constant block')
        return constants[slot]

    def walk(self, commands):
        secondary_binding, vertex_secondary = (0, 0), None
        vertex_secondary_textures = []
        record_textures = self.texture_binding_sink
        fragment_pair = (None, None)
        for command in commands:
            kind = command['kind']
            texture_start = len(self.textures)
            if kind in ('pds_state', 'vertex_fence'):
                binding = pds_binding(command)
                if command.get('mte_emit'):
                    role = 0
                elif command['secondary']:
                    role = 2
                else:
                    role = 5 if kind == 'vertex_fence' else 6
                program = self.pds(binding, 4, owner=command, role=role)
                if command.get('mte_emit'):
                    if record_textures is not None and len(self.textures) != texture_start:
                        raise ValueError('Native texture references in a standalone MTE PDS are unresolved')
                    if 'mte_update' not in command:
                        _, instructions = read_program(self.memory, *binding)
                        if int(command['words'][1], 16) != 0x1a022201 or tuple(instructions) != END_SCENE_PDS:
                            raise ValueError('Unresolved native GXM state update')
                        continue
                    if words := command['mte_update'].get('fragment_pds'):
                        secondary, primary = fragment_pds_bindings(int(word, 16) for word in words)
                        fragment_pair = (self.pds(primary, 8, owner=command, role=3),
                                         self.pds(secondary, 8, owner=command, role=4))
                        if self.fragment_program_sink is not None:
                            self.fragment_program_sink(command, tuple(program[0] if program else None
                                                                       for program in fragment_pair))
                        self.buffer_views(secondary[0])
                        self.dependent_textures(*fragment_pair, secondary)
                        if record_textures is not None:
                            record_textures(command, 'fragment', self.textures[texture_start:])
                else:
                    self.buffer_views(binding[0])
                    if self.vertex_state_sink is not None and kind == 'pds_state':
                        self.vertex_state_sink(command, program[0] if program else None)
                    if command['secondary']:
                        secondary_binding, vertex_secondary = binding, program
                        # The state command registers secondary-program samples before any indexed draw.
                        self.dependent_textures(None, vertex_secondary, secondary_binding)
                        if record_textures is not None:
                            # The SDK visits this PDS object after parsing the scene.
                            # Primary-program descriptors found on later draws extend it.
                            vertex_secondary_textures = self.textures[texture_start:]
                            record_textures(command, 'vertex_secondary', vertex_secondary_textures)
                    elif record_textures is not None and len(self.textures) != texture_start:
                        raise ValueError('Native texture references in an ungrouped PDS are unresolved')
            elif kind == 'indexed_draw':
                vertex_primary = self.indexed_draw(command)
                dependent_start = len(self.textures)
                self.dependent_textures(vertex_primary, None, secondary_binding)
                if record_textures is not None:
                    vertex_secondary_textures.extend(self.textures[dependent_start:])
                    record_textures(command, 'vertex_primary', self.textures[texture_start:dependent_start])
                number = command['draw_index']
                for stage, pair in (('vertex', (vertex_primary, vertex_secondary)), ('fragment', fragment_pair)):
                    if not all(pair):
                        raise ValueError(f'Incomplete SGX {stage} program binding at draw {number}')
                    self.bindings[self.scene['index'], number, stage] = tuple(program[0] for program in pair)
            elif kind not in ('link', 'marker', 'terminate'):
                raise ValueError(f'Unresolved SGX memory producer for VDM {kind}')

    def indexed_draw(self, draw):
        words = {slot: int(word, 16) for slot, word in zip(draw['slots'], draw['words'])}
        flags = words[0]
        override = words.get(3 if flags & 0x400000 else 2, 0) if flags & 0x800000 else 0
        count = override & 0x3fffff or flags & 0x3fffff
        if 'index_gpu_address' not in draw or 'pds_gpu_address' not in draw:
            raise ValueError('Incomplete native SGX indexed draw')
        address = words[1] & 0xfffffffe
        if address != int(draw['index_gpu_address'], 16):
            raise ValueError('Unaligned native SGX index buffer')
        view = self.register(128, address, count * (draw['index_bits'] // 8))
        if self.index_list_sink is not None:
            self.index_list_sink(draw, address, count, draw['index_bits'], view)
        return self.pds(pds_binding(draw), 4, draw, owner=draw, role=1)


def capture_scenes(capture, *, first_frame_only=False):
    """Select the scene prefix loaded by the stock browser when requested."""
    scenes = capture.document['scenes']
    if first_frame_only and scenes and scenes[0]['streams']:
        first_frame = scenes[0]['streams'][0]['frame']
        for index, scene in enumerate(scenes):
            streams = scene['streams']
            if streams and streams[0]['frame'] != first_frame:
                return scenes[:index]
    return scenes


def memory_feed(capture, *, vertex_stream_sink=None, fragment_program_sink=None,
                vertex_state_sink=None, index_list_sink=None, texture_binding_sink=None,
                program_usage_sink=None, first_frame_only=False):
    """Return requests, texture occurrences and draw-stage shader bindings.

    Selectors are (stage_index, request_index). A shader binding contains
    the GPU entry, program extent including metadata, texture-input count,
    available backing bytes and selector for each program.
    Equal registrations within one native stage retain the first view.
    The optional vertex sink receives (memory, scene, draw, streams).
    The optional fragment sink receives (command, compiled_program_pair).
    The vertex state and index list sinks receive command identities and
    their associated program or index memory views, respectively.
    The program usage sink receives (command, PDS role, PDS view, USSE view).
    The optional texture sink receives (command, binding_group, occurrences).
    The first_frame_only view follows the stock browser's first stream frame.
    """
    scenes = capture_scenes(capture, first_frame_only=first_frame_only)
    if not scenes or len({scene['frame'] for scene in scenes}) != 1:
        raise ValueError('Native memory versions require a single captured SGX frame')
    stages, textures, bindings = [], [], {}
    for scene in scenes:
        streams = scene.get('vdm', ())
        if (scene['index'] != len(stages) or not scene['memory_complete'] or scene['memory_failures']
                or len(streams) != 1 or not streams[0]['terminated'] or 'error' in streams[0]):
            raise ValueError(f'Native memory versions require a complete SGX scene {scene["index"]}')
        feed = SceneMemoryFeed(capture, scene, vertex_stream_sink=vertex_stream_sink,
                               fragment_program_sink=fragment_program_sink, vertex_state_sink=vertex_state_sink,
                               index_list_sink=index_list_sink, texture_binding_sink=texture_binding_sink,
                               program_usage_sink=program_usage_sink)
        feed.surface_writes()
        feed.walk(streams[0]['commands'])
        stages.append(feed.requests)
        textures.extend(feed.textures)
        bindings.update(feed.bindings)
    return stages, textures, bindings
