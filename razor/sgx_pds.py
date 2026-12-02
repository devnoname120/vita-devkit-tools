"""Decode GXM's PDS state updates, texture references and vertex DMA."""
import math
import struct
import subprocess
import zlib

from sgx_yuv import yuv_rows
from shader_diagnostics import ShaderDiagnostic
from usse import captured_shader


HALT = 0xaf000000
MTE_COPY = (0x07000103, 0x07040b25, HALT)
MOVS_SLOTS = {
    2: {0x100: 0, 0x650: 1, 0xba0: 2, 0xcf0: 3, 0xb00: 2},
    3: {0x180: 0, 0x1a0: 0, 0x6d0: 1, 0xb20: 2, 0xc70: 3},
}
MTE_FIELDS = (
    ('front_isp', 1), ('front_bias', 1), ('front_stencil', 1),
    ('back_isp', 1), ('back_bias', 1), ('back_stencil', 1),
    ('fragment_pds', 3), ('region_clip', 2), ('viewport', 6),
    ('reserved0', 1), ('vertex_outputs', 1), ('w_clamp', 1),
    ('cull', 1), ('reserved1', 1), ('texcoord_outputs', 1), ('vertex_outputs2', 1),
)
DEPTH_FUNCS = ('never', 'less', 'equal', 'less_equal', 'greater', 'not_equal', 'greater_equal', 'always')
STENCIL_OPS = ('keep', 'zero', 'replace', 'increment', 'decrement', 'invert', 'increment_wrap', 'decrement_wrap')
POLYGON_MODES = ('triangle_fill', 'line', 'point_10uv', 'point', 'point_01uv',
                 'triangle_line', 'triangle_point', 'reserved')
PASS_TYPES = {0: 'opaque', 1: 'translucent', 2: 'discard', 3: 'mask_update', 5: 'depth_replace'}
CULL_MODES = ('none', 'clockwise', 'counter_clockwise', 'reserved')
TEXCOORD_OUTPUTS = {1: 'uv', 3: 'uvs', 5: 'uvt', 7: 'uvst'}
TEXTURE_TYPES = {
    0: 'swizzled', 2: 'cube', 3: 'linear', 4: 'tiled', 5: 'swizzled_arbitrary',
    6: 'linear_strided', 7: 'cube_arbitrary',
}
# GXM base code, bits per texel, minimum storage block.
PIXEL_FORMATS = {
    0x00: ('U8', 8), 0x01: ('S8', 8), 0x02: ('U4U4U4U4', 16),
    0x03: ('U8U3U3U2', 16), 0x04: ('U1U5U5U5', 16), 0x05: ('U5U6U5', 16),
    0x06: ('S5S5U6', 16), 0x07: ('U8U8', 16), 0x08: ('S8S8', 16),
    0x09: ('U16', 16), 0x0a: ('S16', 16), 0x0b: ('F16', 16),
    0x0c: ('U8U8U8U8', 32), 0x0d: ('S8S8S8S8', 32), 0x0e: ('U2U10U10U10', 32),
    0x0f: ('U16U16', 32), 0x10: ('S16S16', 32), 0x11: ('F16F16', 32),
    0x12: ('F32', 32), 0x13: ('F32M', 32), 0x14: ('X8S8S8U8', 32), 0x15: ('X8U24', 32),
    0x17: ('U32', 32), 0x18: ('S32', 32), 0x19: ('SE5M9M9M9', 32), 0x1a: ('F11F11F10', 32),
    0x1b: ('F16F16F16F16', 64), 0x1c: ('U16U16U16U16', 64), 0x1d: ('S16S16S16S16', 64),
    0x1e: ('F32F32', 64), 0x1f: ('U32U32', 64),
    0x80: ('PVRT2BPP', 2, 8, 4), 0x81: ('PVRT4BPP', 4, 4, 4),
    0x82: ('PVRTII2BPP', 2, 8, 4), 0x83: ('PVRTII4BPP', 4, 4, 4),
    0x84: ('ETC1', 4, 4, 4), 0x85: ('UBC1', 4, 4, 4),
    0x86: ('UBC2', 8, 4, 4), 0x87: ('UBC3', 8, 4, 4),
    0x88: ('UBC4', 4, 4, 4), 0x89: ('SBC4', 4, 4, 4),
    0x8a: ('UBC5', 8, 4, 4), 0x8b: ('SBC5', 8, 4, 4),
    0x90: ('YUV420P2', 12, 2, 2), 0x91: ('YUV420P3', 12, 2, 2), 0x92: ('YUV422', 16, 2, 1),
    0x94: ('P4', 4, 4, 4), 0x95: ('P8', 8), 0x98: ('U8U8U8', 24), 0x99: ('S8S8S8', 24),
    0x9a: ('U2F10F10F10', 32),
}
UNORM_COMPONENTS = {
    0x00: (8,), 0x02: (4, 4, 4, 4), 0x03: (2, 3, 3, 8), 0x04: (5, 5, 5, 1),
    0x05: (5, 6, 5), 0x07: (8, 8), 0x09: (16,), 0x0c: (8, 8, 8, 8),
    0x0e: (10, 10, 10, 2), 0x0f: (16, 16), 0x17: (32,), 0x1c: (16, 16, 16, 16),
    0x1f: (32, 32), 0x98: (8, 8, 8),
}
SNORM_COMPONENTS = {
    0x01: (8,), 0x08: (8, 8), 0x0a: (16,), 0x0d: (8, 8, 8, 8),
    0x10: (16, 16), 0x18: (32,), 0x1d: (16, 16, 16, 16), 0x99: (8, 8, 8),
}
FLOAT_COMPONENTS = {
    0x0b: 'e', 0x11: 'ee', 0x12: 'f', 0x13: 'f', 0x1b: 'eeee', 0x1e: 'ff',
}
PACKED_FLOAT_COMPONENTS = {0x19: (9, 9, 9), 0x1a: (11, 11, 10), 0x9a: (10, 10, 10, 2)}
MIXED_COMPONENTS = {0x06: (6, 5, 5), 0x14: (8, 8, 8)}
# Select from low-to-high storage components followed by constant zero and one.
CHANNELS = {
    1: ('r001', 'r000', 'r111', 'rrrr', 'rrr0', 'rrr1', '000r', '111r'),
    2: ('rg01', 'rg00', 'rrrg', 'gggr', 'rgrg', 'gr00'),
    3: ('rgb1', 'bgr1'),
    4: ('rgba', 'bgra', 'abgr', 'gbar', 'rgb1', 'bgr1', 'abg1', 'gba1'),
}


def hex32(value):
    return f'0x{value:08x}'


def read_words(memory, address, count):
    return struct.unpack(f'<{count}I', memory.read_gpu(address, count * 4))


def read_program(memory, address, data_bytes):
    if not 0 < data_bytes <= 31 * 16 or data_bytes % 16:
        raise ValueError('Invalid GXM PDS data size')
    data = read_words(memory, address, data_bytes // 4)
    instructions = []
    for index in range(256):
        word, = read_words(memory, address + data_bytes + index * 4, 1)
        if word == HALT:
            return data, instructions
        instructions.append(word)
    raise ValueError('No halt in the captured GXM PDS program')


def movs_slot(word, count):
    """Resolve a GXM constant-bank MOVS output's initial operand."""
    bank, other = (word >> 12) & 63, (word >> 18) & 63
    selector = word & 0xff0
    slot = MOVS_SLOTS[count].get(selector)
    if slot is None or other != bank + (0 if selector == 0xb00 else slot // 2):
        raise ValueError(f'Unsupported PDS operands in {word:#010x}')
    return bank * 4 + slot


def doutt_slots(instruction, constant_words):
    """Return captured constant offsets in descriptor order for a direct DOUTT."""
    if instruction & 0x820000:
        raise ValueError(f'PDS texture output uses a live input in {instruction:#010x}')
    first = ((instruction >> 18) & 31) * 4
    second = ((instruction >> 12) & 31) * 4 + 2
    if max(first, second) + 2 > constant_words:
        raise ValueError('PDS texture operands exceed the captured constant block')
    if instruction & 0x800:
        first, second = second, first
    return first, first + 1, second, second + 1


def doutt_words(constants, instruction):
    """Read the two constant pairs consumed by a direct PDS texture output."""
    return tuple(constants[index] for index in doutt_slots(instruction, len(constants)))


def native_secondary_texture_sources(constants, instructions):
    """Collect the paired secondary PDS's native DOUTD and DOUTA outputs."""
    transfers, writes = [], []
    for instruction in instructions:
        operation = instruction & 0xff00000f
        if operation not in (0x07000003, 0x07000006):
            continue
        bank_a, bank_b = (instruction >> 18) & 31, (instruction >> 12) & 31
        slots = [bank_a * 4, bank_a * 4 + 1, bank_b * 4 + 2, bank_b * 4 + 3]
        if instruction & 0x820000:
            # Native secondary programs execute with zero for both input
            # registers. Either input selector redirects the first pair.
            if (instruction & 0x800000 and bank_a > 1) or (instruction & 0x20000 and bank_b > 1):
                raise ValueError('Unsupported live input in secondary texture PDS')
            slots[:2] = [None, None]
            if instruction & 0x20000:
                slots[2:] = [None, None]
        selected = [slots[(instruction >> shift) & 3] for shift in (10, 8)]
        if any(slot is not None and slot >= len(constants) for slot in selected):
            raise ValueError('Secondary PDS output exceeds its captured constant block')
        output = tuple(constants[slot] if slot is not None else 0 for slot in selected)
        (transfers if operation == 0x07000003 else writes).append(output)
    return transfers, writes


def usse_launch_slot(word):
    operation = word & 0xff00000f
    if operation == 0x07000005:
        return movs_slot(word, 3)
    if operation == 0x03000005:
        return ((word >> 18) & 63) * 4
    return None


def pds_launch(memory, binding):
    address, size = binding
    if not address:
        return None
    constants, instructions = read_program(memory, address, size)
    slots = [slot for word in instructions if (slot := usse_launch_slot(word)) is not None]
    if not slots:
        return None
    if len(slots) != 1 or slots[0] >= len(constants):
        raise ValueError(f'Unresolved USSE launch in PDS program at {address:#010x}')
    return constants[slots[0]]


def fragment_pds_bindings(words):
    secondary, state, primary = words
    return ((((secondary & 0x07ffffff) << 4) | ((state & 0x4000) << 17), (secondary >> 27) * 16),
            (((primary & 0x07ffffff) << 4) | ((state & 0x2000) << 18), (primary >> 27) * 16))


def depth_storage(depth, store):
    """Return the ZLS format, element sizes and storage extent in elements."""
    control, _, height, samples = depth[:4]
    kind = (control >> (24 if store else 21)) & 7
    depth_bytes, stencil_bytes = {0: (4, 1), 1: (4, 4), 2: (2, 0)}.get(kind, (0, 0))
    multiplier = 32 * (((control >> 3) & 255) + 1) * ((height + 31) & ~31) * (samples >> 16)
    return kind, depth_bytes, stencil_bytes, multiplier


def vertex_id_outputs(constants, instructions, instance_pa, vertex_pa):
    """Add two DOUTA writes in the GXM indexed vertex PDS layout."""
    terminal = instructions[-1] if instructions else 0
    tail = terminal & 0xf0
    if (terminal & 0xff000f0f) != 0x03000105 or tail not in (0xa0, 0xf0):
        raise ValueError('Vertex output requires the GXM indexed vertex launch')

    def constant_slot(index):
        return (index // 2) * 4 + 2 + index % 2

    # DOUTU takes the shader reference from one constant bank and its zero
    # completion word from the interleaved bank used for DOUTA controls.
    launch_slot = ((terminal >> 18) & 63) * 4
    free = 2 * ((terminal >> 12) & 63) + int(tail == 0xf0)
    end_slot = constant_slot(free)
    if launch_slot + 1 >= len(constants) or end_slot >= len(constants) or constants[end_slot]:
        raise ValueError('Invalid indexed PDS launch operands')
    for word in instructions[:-1]:
        if (word & ~0x31e00) in (0x67800070, 0x67800030):
            if ((word >> 9) & 15) >= free:
                raise ValueError('PDS stream stride overlaps the completion word')
        elif word & ~0x7f110 == 0x07800226:
            odd = (word >> 8) & 1
            if odd != ((word >> 4) & 1) or 2 * ((word >> 12) & 63) + odd >= free:
                raise ValueError('Invalid existing PDS vertex ID operands')
        elif word & ~0x7c0000 != 0x2f0181a3 and word not in (0xf7301030, 0x47606070):
            raise ValueError(f'Unsupported PDS instruction in vertex output: {word:#010x}')

    def douta(index, vertex):
        bank, odd = divmod(index, 2)
        return 0x07800226 | bank << 12 | odd << 8 | odd << 4 | int(vertex) << 18

    data = list(constants)
    required = (constant_slot(free + 2) + 4) & ~3
    data.extend([0] * max(0, required - len(data)))
    if len(data) > 31 * 4:
        raise ValueError('Vertex output PDS constants exceed the VDM data-size field')
    data[constant_slot(free)] = instance_pa << 8
    data[constant_slot(free + 1)] = vertex_pa << 8
    data[constant_slot(free + 2)] = 0
    launch = (terminal & ~0x3f000) | ((free + 2) // 2) << 12

    code = list(instructions[:-1])
    if (len(code) >= 3 and code[-1] == code[-2] == code[-3] and
            code[-1] & ~0x7f110 == 0x07800226):
        # GXM repeats the final DOUTA twice before launching the shader.
        del code[-2:]
    code.append(douta(free, False))
    code.extend([douta(free + 1, True)] * 3)
    code.extend((launch, HALT))
    return struct.pack(f'<{len(data) + len(code)}I', *data, *code), len(data) * 4, launch_slot * 4


def vertex_attributes(constants, instructions):
    """Resolve GXM's per-stream index and per-attribute DMA constants."""
    attributes = []
    stream = None
    native_stream = -1
    begin_stream = False
    for position, word in enumerate(instructions):
        if word & ~0x21e00 == 0x67800070:
            stream = (word >> 9) & 15
            begin_stream = True
            stride_slot = (stream & 1) | 2 | ((stream & ~1) << 1)
            if stride_slot >= len(constants):
                raise ValueError('PDS stream stride is outside the constant block')
            index_source = 'instance' if word & 0x20000 else 'vertex'
            high_half = (word & ~0x40) | 0x10000
            index_bits = 32 if instructions[position + 1:position + 4] == [
                high_half, 0xf7301030, 0x47606070] else 16
            next_native_dma = position + (4 if index_bits == 32 else 1)
        elif word & ~0x7c0000 == 0x2f0181a3:
            slot = ((word >> 18) & 31) * 4
            if stream is None or slot + 1 >= len(constants):
                raise ValueError('PDS attribute has no captured stream or constant pair')
            if begin_stream:
                native_stream += 1
                begin_stream = False
            # Razor numbers its resource streams by group encounter order.
            native_slot = (native_stream & 1) | 2 | ((native_stream & ~1) << 1)
            address, dma = constants[slot:slot + 2]
            attributes.append(dict(stream=stream, index_source=index_source, index_bits=index_bits,
                                   native_stream=native_stream,
                                   native_stride=constants[native_slot] if native_slot < len(constants) else None,
                                   native_dma_contiguous=position == next_native_dma,
                                   stride=constants[stride_slot],
                                   gpu_address=hex32(address), dma_bytes=((dma & 255) + 1) * 4,
                                   primary_register=dma >> 8, control=hex32(dma)))
            next_native_dma += 1
    return attributes


def mte_update(memory, command):
    address, data_bytes = int(command['pds_gpu_address'], 16), command['data_bytes']
    if data_bytes != 32 or read_words(memory, address + data_bytes, len(MTE_COPY)) != MTE_COPY:
        raise ValueError('Unresolved MTE PDS program')
    address, count_minus_one = read_words(memory, address, 2)
    if count_minus_one >= 25:
        raise ValueError('Invalid MTE state update size')
    mask, *words = read_words(memory, address, count_minus_one + 1)
    fields = [(name, count) for bit, (name, count) in enumerate(MTE_FIELDS) if mask & (1 << bit)]
    if mask >> len(MTE_FIELDS) or sum(count for _, count in fields) != len(words):
        raise ValueError('MTE dirty mask disagrees with the state word count')
    result = {}
    cursor = 0
    for name, count in fields:
        values = words[cursor:cursor + count]
        result[name] = [hex32(value) for value in values]
        decoded = decode_mte_field(name, values)
        if decoded is not None:
            result[name + '_decoded'] = decoded
        elif name in ('viewport', 'w_clamp'):
            floats = struct.unpack(f'<{count}f', struct.pack(f'<{count}I', *values))
            result[name + '_floats'] = [value if math.isfinite(value) else None for value in floats]
        cursor += count
    return result


def decode_mte_field(name, words):
    word = words[0]
    if name.endswith('_isp'):
        polygon, pass_type = (word >> 15) & 7, (word >> 25) & 7
        return dict(depth_func=DEPTH_FUNCS[(word >> 22) & 7], depth_write=not bool(word & 0x100000),
                    stencil_test=bool(word & 0x100), stencil_reference=word & 255,
                    two_sided=bool(word & 0x800), visibility_test=bool(word & 0x4000),
                    visibility_index_high=word & 0x3000, visibility_op='set' if word & 0x40000 else 'increment',
                    polygon_mode_code=polygon, polygon_mode=POLYGON_MODES[polygon],
                    pass_type_code=pass_type, pass_type=PASS_TYPES.get(pass_type),
                    include_line_end=bool(word & 0x80000), fragment_enabled=not bool(word & 0x200000),
                    point_line_width=(word >> 28) + 1)
    if name.endswith('_stencil'):
        return dict(func=DEPTH_FUNCS[(word >> 25) & 7], stencil_fail=STENCIL_OPS[(word >> 22) & 7],
                    depth_fail=STENCIL_OPS[(word >> 19) & 7], depth_pass=STENCIL_OPS[(word >> 16) & 7],
                    write_mask=word & 255, compare_mask=(word >> 8) & 255)
    if name.endswith('_bias'):
        units = ((word >> 16) & 31) ^ 16
        slope = ((word >> 21) & 31) ^ 16
        return dict(units=units - 16, slope=slope - 16, visibility_index_low=word & 0xfff)
    if name == 'cull':
        return dict(mode=CULL_MODES[word & 3], w_buffer=bool(word & 0x4000),
                    w_clamp=bool(word & 0x8000), viewport_enable=not bool(word & 0x10000))
    if name == 'region_clip':
        return dict(mode_code=word >> 30, x_min_tile=(word >> 16) & 255, x_max_tile=word & 255,
                    y_min_tile=(words[1] >> 16) & 255, y_max_tile=words[1] & 255)
    if name == 'vertex_outputs':
        return dict(position_components='xyzw' if word & 0x1000 else 'xyz',
                    color_outputs=[i for i, bit in enumerate((0x800, 0x400)) if word & bit],
                    fog=bool(word & 0x200), point_size=bool(word & 0x100),
                    clip_results=[i for i in range(8) if word & (1 << i)], unknown_bits=word & ~0x1fff)
    if name == 'vertex_outputs2':
        return dict(texcoord_half_mask=word & 0x3ff, unknown_bits=word & ~0x3ff)
    if name == 'texcoord_outputs':
        selectors = [(word >> (3 * i)) & 7 for i in range(10)]
        return dict(coordinates=[dict(index=i, selector=code, components=TEXCOORD_OUTPUTS.get(code))
                                 for i, code in enumerate(selectors) if code], unknown_bits=word & 0xc0000000)
    return None


def texture_words(memory, fragment_pds):
    """Follow the fragment PDS's direct DOUTT moves from constant banks."""
    _, (address, size) = fragment_pds_bindings(int(word, 16) for word in fragment_pds)
    if address == 0:
        return []
    constants, instructions = read_program(memory, address, size)
    textures = []
    for word in instructions:
        if word & 0xff00000f != 0x07000004:
            continue
        bank_a, bank_b = (word >> 12) & 63, (word >> 18) & 63
        start = bank_a * 4
        if bank_a != bank_b or start + 4 > len(constants):
            raise ValueError('Unresolved PDS texture operands')
        textures.append(constants[start:start + 4])
    return textures


def dependent_sampler_registers(gxp):
    """Map a GXP's sampler descriptor words to secondary attribute registers."""
    count, sampler_offset = struct.unpack_from('<II', gxp, 0x80)
    if not count:
        return {}
    if len(gxp) < 0x98:
        raise ShaderDiagnostic('truncated_gxp_table_header', table='GXP parameter container',
                               table_jp='パラメーターコンテナー')
    container_count, container_offset = struct.unpack_from('<II', gxp, 0x90)
    sampler_offset += 0x84
    container_offset += 0x94
    if (sampler_offset < 0x98 or sampler_offset + 4 * count > len(gxp) or
            container_offset < 0x98 or container_offset + 8 * container_count > len(gxp)):
        raise ShaderDiagnostic('invalid_gxp_table', table='dependent sampler', table_jp='依存サンプラー')
    sampler_container = next((base for index, _, base, _ in struct.iter_unpack(
        '<4H', gxp[container_offset:container_offset + 8 * container_count]) if index == 19), None)
    if sampler_container is None:
        raise ShaderDiagnostic('missing_gxp_sampler_container')
    registers = {}
    for layout, reg in struct.iter_unpack('<HH', gxp[sampler_offset:sampler_offset + 4 * count]):
        unit, word = divmod(layout, 4)
        registers.setdefault(unit, [None] * 4)[word] = sampler_container + reg
    return registers


def pds_binding(command):
    return int(command['pds_gpu_address'], 16), command['data_bytes']


def dependent_texture_words(memory, bindings, pages, program_registers):
    if not program_registers:
        return
    secondary, primary = bindings
    launch = pds_launch(memory, primary)
    if launch is None:
        return
    _, _, _, trailer = captured_shader(memory, pages, launch)
    registers = program_registers.get(trailer[0]) if trailer else None
    if not registers:
        return
    constants, instructions = read_program(memory, *secondary)
    sources = {}
    for word in instructions:
        if word & 0xff00000f != 0x07000003:
            continue
        slot = movs_slot(word, 2)
        if slot + 2 > len(constants):
            raise ValueError('Dependent texture DMA exceeds its PDS constants')
        address, control = constants[slot:slot + 2]
        start, count = control >> 8, (control & 255) + 1
        for reg in range(start, start + count):
            sources[reg] = address + 4 * (reg - start)
    for sampler, slots in registers.items():
        if any(reg not in sources for reg in slots):
            raise ValueError(f'Sampler {sampler} has missing secondary attribute data')
        addresses = tuple(sources[reg] for reg in slots)
        yield sampler, addresses, tuple(read_words(memory, address, 1)[0] for address in addresses)


def native_dependent_texture_words(memory, code, transfers, writes, *, primary):
    """Read dependent texture descriptors in the native USSE instruction order.

    The PDS walker supplies DOUTD (GPU address, control) transfers and DOUTA
    (value, control) writes from the paired secondary program.
    """
    source_bank = 3 if primary else 2
    samplers = [((low >> 7) & 127) * 2 for low, high in struct.iter_unpack('<II', code)
                if high & 0xf8020000 == 0xe0000000 and low >> 30 == source_bank][:64]
    if not samplers:
        return

    registers = {}
    for address, control in transfers[:50]:
        count = (control & 255) + 1
        start = (control >> 8) & 0xfff
        if count == 256 or start >= 512:
            continue
        for index, value in enumerate(read_words(memory, address, min(count, 512 - start)), start):
            registers[index] = value
    for value, control in writes[:6]:
        register = (control >> 8) & 0xfff
        if register < 512:
            registers[register] = value
    for start in samplers:
        slots = range(start, start + 4)
        if all(index in registers for index in slots):
            yield tuple(registers[index] for index in slots)


def describe_texture(words):
    w0, w1, w2, w3 = words
    kind = w1 >> 29
    layout = TEXTURE_TYPES.get(kind)
    if layout is None:
        raise ValueError('Unknown GXM texture layout')
    if kind in (0, 2):
        width, height = 1 << ((w1 >> 16) & 15), 1 << (w1 & 15)
        if max(width, height) > 4096:
            raise ValueError('Invalid GXM texture dimensions')
    else:
        width, height = ((w1 >> 12) & 0xfff) + 1, (w1 & 0xfff) + 1
    code = ((w0 & 0x80000000) | (w1 & 0x1f000000)) >> 24
    mip_field = (w0 >> 17) & 15
    info = dict(kind='texture', layout=layout, width=width, height=height, faces=6 if kind in (2, 7) else 1,
                gpu_address=hex32(w2 & 0xfffffffc), format=code, swizzle=(w3 >> 28) & 7,
                mip_levels=1 if kind == 6 or mip_field == 15 else mip_field + 1,
                normalized_coordinates=bool(w3 & 0x80000000), words=list(map(hex32, words)))
    if code in (0x94, 0x95):
        info['palette_gpu_address'] = hex32((w3 & 0x03ffffff) << 6)
        info['palette_bytes'] = 64 if code == 0x94 else 1024
    if code not in PIXEL_FORMATS:
        return info
    name, bits, *block = PIXEL_FORMATS[code]
    block_width, block_height = block or (1, 1)
    info.update(format_name=name, bits_per_texel=bits)
    if kind == 6:
        strides = (((w0 & 6) >> 1) << 13) | (((w0 >> 17) & 0x3ff) << 3) | ((w0 >> 9) & 7)
        stride = (strides + 1) * 4
        if stride * 8 < width * bits:
            raise ValueError('GXM texture stride is shorter than a pixel row')
        level = dict(face=0, level=0, offset=0, width=width, height=height, storage_width=width,
                     storage_height=height, stride_bytes=stride, bytes=stride * height)
        info.update(stride_bytes=stride, bytes=level['bytes'], levels=[level])
        return info
    if kind == 3:
        block_width = max(block_width, 8)
    elif kind == 4:
        block_width, block_height = max(block_width, 32), max(block_height, 32)
    if code in (0x90, 0x91):
        if kind != 3:
            return info
        storage_width, storage_height = align(width, 8), align(height, 2)
        if mip_field != 15:
            storage_width, storage_height = pow2(storage_width), pow2(storage_height)
        level = dict(face=0, level=0, offset=0, width=width, height=height,
                     storage_width=storage_width, storage_height=storage_height,
                     stride_bytes=align(width, 8),
                     bytes=storage_width * storage_height * 3 // 2)
        info.update(bytes=level['bytes'], levels=[level])
        return info

    # Cube faces reserve a complete mip chain when a mip clamp is enabled.
    layout_width, layout_height = width, height
    if kind in (5, 7) or mip_field != 15:
        layout_width, layout_height = pow2(width), pow2(height)
    level_count = min(info['mip_levels'], min(width, height).bit_length())
    reserved_levels = level_count
    face_alignment = 4
    if info['faces'] == 6 and mip_field != 15:
        reserved_levels = min(layout_width, layout_height).bit_length()
        edge = min(width, height)
        if ((0x80 <= code <= 0x8b or bits <= 8) and edge >= 32 or
                bits in (16, 32) and edge >= 16 or bits == 64 and edge >= 8):
            face_alignment = 2048
    levels = []
    offset = 0
    for face in range(info['faces']):
        for level_index in range(reserved_levels):
            shift_width, shift_height = layout_width >> level_index, layout_height >> level_index
            slot_size = align(shift_width, block_width) * align(shift_height, block_height) * bits // 8
            if level_index < level_count:
                level_width, level_height = width >> level_index, height >> level_index
                storage_width, storage_height = level_width, level_height
                if kind in (5, 7):
                    storage_width, storage_height = pow2(level_width), pow2(level_height)
                storage_width = align(storage_width, block_width)
                storage_height = align(storage_height, block_height)
                stride = storage_width * bits // 8
                levels.append(dict(face=face, level=level_index, offset=offset, width=level_width,
                                   height=level_height, storage_width=storage_width,
                                   storage_height=storage_height, stride_bytes=stride,
                                   bytes=storage_height * stride))
            offset += slot_size
        offset = align(offset, face_alignment)
    base = levels[0]
    info.update(levels=levels, storage_width=base['storage_width'], storage_height=base['storage_height'],
                stride_bytes=base['stride_bytes'], bytes=base['bytes'])
    return info


def align(value, multiple):
    return (value + multiple - 1) // multiple * multiple


def pow2(value):
    return 1 << (value - 1).bit_length()


def interleave(value):
    value = (value | value << 8) & 0x00ff00ff
    value = (value | value << 4) & 0x0f0f0f0f
    value = (value | value << 2) & 0x33333333
    return (value | value << 1) & 0x55555555


def texel_slot(layout, level, bits):
    pitch, rows = level['storage_width'], level['storage_height']
    if layout == 'tiled':
        def tiled(x, y):
            tile = (y // 32) * (pitch // 32) + x // 32
            return tile * 1024 + (y % 32) * 32 + x % 32
        return tiled
    if layout in ('linear', 'linear_strided'):
        pitch = level['stride_bytes'] * 8 // bits
        return lambda x, y: y * pitch + x
    common = min(pitch, rows)
    shift = common.bit_length() - 1
    mask = common - 1

    def morton(x, y):
        major = ((x >> shift) | (y >> shift)) << (2 * shift)
        return major | (interleave(x & mask) << 1) | interleave(y & mask)

    return morton


def bc_colors(block, has_transparency):
    first, second, selectors = struct.unpack('<HHI', block)

    def color(value):
        return ((value >> 11) * 255 // 31, ((value >> 5) & 63) * 255 // 63, (value & 31) * 255 // 31)

    a, b = color(first), color(second)
    if has_transparency and first <= second:
        mix = (tuple((x + y) // 2 for x, y in zip(a, b)) + (255,), (0, 0, 0, 0))
    else:
        mix = (tuple((2 * x + y) // 3 for x, y in zip(a, b)) + (255,),
               tuple((x + 2 * y) // 3 for x, y in zip(a, b)) + (255,))
    palette = (a + (255,), b + (255,), *mix)
    return [palette[(selectors >> (2 * index)) & 3] for index in range(16)]


def bc_values(block, signed):
    minimum, maximum = (-127, 127) if signed else (0, 255)
    first, second = struct.unpack_from('<bb' if signed else '<BB', block)
    first, second = max(minimum, first), max(minimum, second)
    if first > second:
        palette = (first, second, *((first * (7 - i) + second * i) // 7 for i in range(1, 7)))
    else:
        palette = (first, second, *((first * (5 - i) + second * i) // 5 for i in range(1, 5)),
                   minimum, maximum)
    selectors = int.from_bytes(block[2:], 'little')
    return [((palette[(selectors >> (3 * i)) & 7] - minimum) * 255) // (maximum - minimum) for i in range(16)]


def bc_block(code, block):
    if code == 0x85:
        return bc_colors(block, True)
    if code in (0x86, 0x87):
        if code == 0x86:
            bits = int.from_bytes(block[:8], 'little')
            alpha = [((bits >> (4 * i)) & 15) * 17 for i in range(16)]
        else:
            alpha = bc_values(block[:8], False)
        return [(*color[:3], a) for color, a in zip(bc_colors(block[8:], False), alpha)]
    red = bc_values(block[:8], code in (0x89, 0x8b))
    green = bc_values(block[8:], code == 0x8b) if code >= 0x8a else [0] * 16
    return [(r, g, 0, 255) for r, g in zip(red, green)]


def bc_rows(info, level, data, channels):
    width, height = level['width'], level['height']
    pitch, rows = level['storage_width'] // 4, level['storage_height'] // 4
    block_bytes = 2 * info['bits_per_texel']
    grid = dict(storage_width=pitch, storage_height=rows, stride_bytes=pitch * block_bytes)
    slot = texel_slot(info['layout'], grid, block_bytes * 8)
    output = bytearray((4 * width + 1) * height)
    for y in range((height + 3) // 4):
        for x in range((width + 3) // 4):
            offset = slot(x, y) * block_bytes
            rgba = bc_block(info['format'], data[offset:offset + block_bytes])
            for row in range(min(4, height - y * 4)):
                out = (y * 4 + row) * (width * 4 + 1) + 1 + x * 16
                for col in range(min(4, width - x * 4)):
                    sample = (*rgba[row * 4 + col], 0, 255)
                    output[out:out + 4] = bytes(sample[channel] for channel in channels)
                    out += 4
    return output


def packed_sample(raw, components, signed_mask):
    value = int.from_bytes(raw, 'little')
    pixels = []
    for index, bits in enumerate(components):
        mask = (1 << bits) - 1
        component = value & mask
        if signed_mask & (1 << index):
            sign = 1 << (bits - 1)
            component = max(1 - sign, (component ^ sign) - sign) + sign - 1
            mask -= 1
        pixels.append((component * 255 + mask // 2) // mask)
        value >>= bits
    return pixels


def float_sample(code, raw):
    if code == 0x13:  # F32M stores magnitude.
        raw = raw[:3] + bytes([raw[3] & 127])
    return [unit_byte(value) for value in struct.unpack('<' + FLOAT_COMPONENTS[code], raw)]


def unit_byte(value):
    return round(255 * min(1.0, max(0.0, value))) if not math.isnan(value) else 0


def float32(value):
    return struct.unpack('<f', struct.pack('<f', value))[0]


def display_range_lut(bounds):
    """Map stored color bytes through the stock GDI preview matrix."""
    low, high = map(float32, bounds)
    width = float32(high - low)
    try:
        scale = float32(1 / width) if width else 0
    except OverflowError as error:
        raise ValueError('Display range is too narrow for float32') from error
    bias = float32(-low * scale)
    return [max(0, min(255, int(value * scale + bias * 255 + .5))) for value in range(256)]


def packed_float_sample(code, raw, components):
    word = int.from_bytes(raw, 'little')
    if code == 0x19:
        scale = math.ldexp(1.0, (word >> 27) - 24)
        return [unit_byte(((word >> (9 * channel)) & 511) * scale) for channel in range(3)]
    pixels = []
    for width in components:
        field = word & ((1 << width) - 1)
        if width == 2:
            pixels.append(field * 85)
        else:
            mantissa_bits = width - 5
            exponent = field >> mantissa_bits
            fraction = (field & ((1 << mantissa_bits) - 1)) / (1 << mantissa_bits)
            if exponent == 31:
                value = float('nan') if fraction else float('inf')
            elif exponent == 0:
                value = math.ldexp(fraction, -14)
            else:
                value = math.ldexp(1.0 + fraction, exponent - 15)
            pixels.append(unit_byte(value))
        word >>= width
    return pixels


def rgba_scanlines(data, width, height, stride, channels):
    pixels = bytearray()
    for row in range(height):
        value = memoryview(data)[row * stride:row * stride + width * 4]
        rgba = bytearray(width * 4)
        for channel, selector in enumerate(channels):
            rgba[channel::4] = bytes([255]) * width if selector == 5 else value[selector::4]
        pixels.append(0)
        pixels.extend(rgba)
    return pixels


def powervr_rows(info, level, data, channels, decoder):
    width, height = level['storage_width'], level['storage_height']
    code, layout = info['format'], info['layout']
    if decoder is None or layout in ('tiled', 'linear_strided'):
        return None
    if code == 0x84:
        # ETC decodes a linear grid of 4x4 blocks.
        pitch, rows = width // 4, height // 4
        grid = dict(storage_width=pitch, storage_height=rows, stride_bytes=pitch * 8)
        slot = texel_slot(layout, grid, 64)
        offsets = (slot(x, y) * 8 for y in range(rows) for x in range(pitch))
        data = b''.join(data[offset:offset + 8] for offset in offsets)
    else:
        if layout == 'linear' or width & (width - 1) or height & (height - 1):
            return None
    result = subprocess.run([str(decoder), str(code), str(width), str(height)], input=data,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode or len(result.stdout) != width * height * 4:
        detail = result.stderr.decode(errors='replace').strip()
        raise ValueError(f'PowerVR decoder failed for {info["format_name"]}: {detail or result.returncode}')
    return rgba_scanlines(result.stdout, level['width'], level['height'], width * 4, channels)


def texture_png(info, level, data, palette=None, yuv_csc=None, decoder=None):
    """Render supported normalized, paletted and block-compressed GXM texels."""
    code, layout = info['format'], info['layout']
    bits = info['bits_per_texel']
    width, height = level['width'], level['height']
    if len(data) != level['bytes']:
        raise ValueError('Texture data extent disagrees with level')
    if code in (0x90, 0x91, 0x92):
        pixels = yuv_rows(info, level, data, yuv_csc)
        return None if pixels is None else rgba_png(width, height, pixels)
    if 0x80 <= code <= 0x84:
        channels = tuple('rgba01'.index(channel) for channel in CHANNELS[4][info['swizzle']])
        pixels = powervr_rows(info, level, data, channels, decoder)
        return None if pixels is None else rgba_png(width, height, pixels)
    paletted = code in (0x94, 0x95)
    compressed = 0x85 <= code <= 0x8b
    floating = code in FLOAT_COMPONENTS
    packed_float = code in PACKED_FLOAT_COMPONENTS
    depth = code == 0x15
    components = (UNORM_COMPONENTS.get(code) or SNORM_COMPONENTS.get(code) or
                  FLOAT_COMPONENTS.get(code) or PACKED_FLOAT_COMPONENTS.get(code) or MIXED_COMPONENTS.get(code))
    signed_mask = 0b110 if code in MIXED_COMPONENTS else 0
    if code in SNORM_COMPONENTS:
        signed_mask = (1 << len(components)) - 1
    if compressed:
        component_count = 4 if code <= 0x87 else 1 if code <= 0x89 else 2
    elif paletted:
        if palette is None:
            return None
        component_count = 4
    elif components is not None:
        component_count = len(components)
    elif depth:
        component_count = 1
    else:
        return None
    orders = CHANNELS[component_count]
    swizzle = info['swizzle']
    if swizzle >= len(orders) or (code == 0x03 and swizzle) or (depth and swizzle > 1):
        return None
    if depth:
        order = 'rrr1'
    else:
        order = 'bgra' if code == 0x03 else orders[swizzle]
    if code in (0x04, 0x0e, 0x9a) and swizzle & 2:
        components = components[::-1]
    channels = tuple('rgba01'.index(channel) for channel in order)
    pixels = bytearray()
    if compressed:
        if layout in ('linear_strided', 'tiled'):
            return None
        pixels = bc_rows(info, level, data, channels)
    elif code == 0x0c and layout in ('linear', 'linear_strided'):
        pixels = rgba_scanlines(data, width, height, level['stride_bytes'], channels)
    else:
        slot = texel_slot(layout, level, bits)
        sample_size = bits // 8
        linear = layout in ('linear', 'linear_strided')
        for y in range(height):
            pixels.append(0)
            for x in range(width):
                index = slot(x, y)
                if paletted:
                    entry = (data[index // 2] >> ((index & 1) * 4)) & 15 if bits == 4 else data[index]
                    rgba = list(palette[entry * 4:entry * 4 + 4])
                else:
                    start = y * level['stride_bytes'] + x * sample_size if linear else index * sample_size
                    raw = data[start:start + sample_size]
                    if floating:
                        rgba = float_sample(code, raw)
                    elif packed_float:
                        rgba = packed_float_sample(code, raw, components)
                    elif depth:
                        # X8U24 carries a padding/stencil byte at one end.
                        depth_value = (int.from_bytes(raw, 'little') >> (8 * swizzle)) & 0xffffff
                        rgba = [unit_byte(depth_value / 0xffffff)]
                    else:
                        rgba = packed_sample(raw, components, signed_mask)
                rgba += (0, 0, 0, 255, 0, 255)[len(rgba):]
                pixels.extend(rgba[channel] for channel in channels)

    return rgba_png(width, height, pixels)


def rgba_png(width, height, pixels):
    """Encode RGBA8 scanlines with a filter byte before each row."""
    def chunk(tag, payload):
        return (struct.pack('>I', len(payload)) + tag + payload +
                struct.pack('>I', zlib.crc32(tag + payload)))

    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 6, 0, 0, 0)) +
            chunk(b'IDAT', zlib.compress(pixels)) + chunk(b'IEND', b''))
