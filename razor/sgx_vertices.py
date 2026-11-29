"""Interpret captured GXM vertex streams using their compiled USSE unpack phase."""
from bisect import bisect_right
import math
import struct

from sgx_pds import hex32
from usse import INSTRUCTION, instruction_ends, is_immediate_phase


# Table indices match SceGxmAttributeFormat. VPCK source 2 is C10,
# which the SDK's vertex stream reader does not classify.
PACK_FORMATS = {0: 0, 1: 1, 3: 2, 4: 3, 5: 8}
TYPES = (
    ('u8', 'B', None), ('s8', 'b', None), ('u16', 'H', None), ('s16', 'h', None),
    ('u8n', 'B', 255), ('s8n', 'b', 127), ('u16n', 'H', 65535), ('s16n', 'h', 32767),
    ('f16', 'e', None), ('f32', 'f', None),
)


def attribute_format(code, register, dma_bytes):
    """Resolve the pack type and component count as in PSP2Razor 10426370."""
    if len(code) < INSTRUCTION.size:
        raise ValueError('No captured vertex unpack program')
    words = dma_bytes // 4
    unpacked = filled = 0
    formats = set()
    for index, (low, high) in enumerate(INSTRUCTION.iter_unpack(code)):
        family = high >> 27
        if index == 0 and is_immediate_phase(high) and (high >> 8) & 7:
            break  # The entry starts directly in the shader's main phase.
        if index and family == 8:
            pack = (high >> 9) & 7
            source = (low >> 7) & (0x7e if pack == 5 else 0x7f)
            if source == register or words > 1 and source == register + 1:
                shift = ((low >> 21) & 0x7f) - register
                mask = (high >> 2) & 15
                unpacked |= mask << max(0, shift)
                fmt = PACK_FORMATS.get(pack)
                if low & 0x40000:
                    fmt = fmt + 4 if fmt is not None and fmt < 4 else None
                formats.add(fmt)
        elif index and family == 7 and ((low >> 6) & 63) <= 1:
            shift = ((low >> 17) & 0x7e) - register
            if 0 <= shift < 4:
                filled |= (((low >> 24) & 15) << shift) & 15
        if instruction_ends(high):
            break
    components = (unpacked & ~filled & 15).bit_length()
    if components:
        if len(formats) != 1 or None in formats:
            raise ValueError('Unsupported or conflicting vertex unpack formats')
        return formats.pop(), components
    if 1 <= words <= 4:
        return 9, words  # The SDK displays direct, word-sized attributes as F32.
    raise ValueError('Merged or oversized vertex DMA has no typed unpack description')


def vertex_unpack_code(program, code):
    entry = int(program['gpu_address'], 16) - int(program['range_gpu_address'], 16)
    if entry < 0 or entry % INSTRUCTION.size:
        return b''
    return code[entry:]


def vertex_stream_resources(draw, unpack_code):
    """Construct the ordered stream descriptors used by the stock API view."""
    groups = {}
    for attribute in draw.get('vertex_attributes', ()):
        groups.setdefault(attribute.get('native_stream', attribute['stream']), []).append(attribute)
    result = []
    for ordinal, attributes in enumerate(groups.values()):
        first = attributes[0]
        base = min(int(attribute['gpu_address'], 16) for attribute in attributes)
        if first['index_source'] == 'instance':
            first_element, last_element = 0, draw['instances'] - 1
        else:
            first_element, last_element = draw.get('index_bounds', (None, None))
        stream_attributes, fetches = [], []
        for attribute in attributes:
            fetches.append({field: attribute[field] for field in ('gpu_address', 'stride', 'dma_bytes')})
            register = attribute['primary_register'] & 0xfff
            record = dict(offset_bytes=int(attribute['gpu_address'], 16) - base,
                          primary_register=register, dma_bytes=attribute['dma_bytes'],
                          captured=attribute.get('captured', False),
                          fetched_gpu_address=attribute.get('data_gpu_address'),
                          fetched_bytes=attribute.get('bytes'))
            try:
                fmt, components = attribute_format(unpack_code, register, attribute['dma_bytes'])
                record.update(format_code=fmt, components=components)
            except ValueError as error:
                record.update(format_code=None, components=None, format_error=str(error))
            stream_attributes.append(record)
        stride = first.get('native_stride', first['stride'])
        complete = (stride == first['stride'] and first_element is not None and
                    all(attribute.get('native_dma_contiguous', True) for attribute in attributes) and
                    all(record['captured'] and record['format_code'] is not None
                        for record in stream_attributes))
        result.append(dict(stream=ordinal, pds_stream=first['stream'], gpu_address=hex32(base),
                           stride=stride, index_bits=first['index_bits'], index_source=first['index_source'],
                           first_element=first_element, last_element=last_element,
                           observed_fetches=fetches, attributes=stream_attributes,
                           identity_complete=complete))
    return result


def vertex_stream_identity(streams):
    """Match the resolved resource fields tested by Razor's stream comparator."""
    if not all(row['identity_complete'] for row in streams):
        return None
    fields = ('gpu_address', 'stride', 'index_bits', 'index_source', 'first_element', 'last_element')
    attributes = ('offset_bytes', 'primary_register', 'dma_bytes', 'format_code', 'components',
                  'fetched_gpu_address', 'fetched_bytes')
    return tuple((tuple(row[field] for field in fields),
                  tuple(tuple(attr[field] for field in attributes) for attr in row['attributes']))
                 for row in streams)


def sdk_vertex_stream_key(memory, stream):
    """Reproduce stock equality, including the retained attribute storage location."""
    if not stream['identity_complete']:
        raise ValueError('Incomplete native vertex stream identity')
    fields = ('gpu_address', 'stride', 'index_bits', 'index_source', 'first_element', 'last_element')
    attributes = []
    for attribute in stream['attributes']:
        start = int(attribute['fetched_gpu_address'], 16)
        extent = attribute['fetched_bytes']
        cpu = memory.cpu_address(start, extent)
        index = bisect_right(memory.starts, cpu) - 1
        if index < 0 or cpu + extent > memory.ranges[index][1]:
            raise ValueError('Native vertex attribute has no complete captured memory block')
        lower, _, offset = memory.ranges[index]
        bank = 3 - bisect_right((0x60000000, 0x68000000, 0x80000000), cpu)
        # The SDK compares its pointer into the saved region, which
        # corresponds to this byte offset in the source SGX.
        attributes.append((stream['stream'], attribute['offset_bytes'], attribute['format_code'],
                           attribute['components'], attribute['primary_register'], start, start + extent,
                           attribute['dma_bytes'], bank, offset + cpu - lower, extent))
    return tuple(stream[field] for field in fields), tuple(attributes)


def vertex_elements(memory, draw, program, code, mode='normalized'):
    code = vertex_unpack_code(program, code)
    params = {p['resource_index']: p['name'] for p in program.get('parameters', ())
              if p['category'] == 'attribute'}
    for attribute in draw.get('vertex_attributes', ()):
        result = {field: attribute[field] for field in ('stream', 'index_source', 'primary_register',
                                                       'gpu_address', 'stride', 'dma_bytes')}
        if 'native_stream' in attribute:
            result['native_stream'] = attribute['native_stream']
        register, stride = result['primary_register'], result['stride']
        if register in params:
            result['name'] = params[register]
        try:
            try:
                fmt, components = attribute_format(code, register, result['dma_bytes'])
                name, scalar, scale = TYPES[fmt]
                element = struct.Struct(f'<{components}{scalar}')
                if element.size > result['dma_bytes']:
                    raise ValueError('Vertex components extend past the DMA fetch')
            except ValueError:
                if mode != 'hex':
                    raise
                name, components, element = 'raw', 1, None
            result.update(format=name, components=components)
            if not attribute.get('captured'):
                raise ValueError(attribute.get('memory_error', 'No verified vertex fetch range for this draw'))
            low, high = (0, draw['instances'] - 1) if result['index_source'] == 'instance' else draw['index_bounds']
            # A zero-stride stream reuses the same source element for every index.
            count = high - low + 1 if stride else 1
            blob = memory.read_gpu(int(attribute['data_gpu_address'], 16), attribute['bytes'])
            values = []
            for index in range(count):
                offset = stride * index
                if mode == 'hex':
                    size = element.size if element is not None else result['dma_bytes']
                    raw = blob[offset:offset + size]
                    if len(raw) != size:
                        raise ValueError('Incomplete vertex fetch')
                    if element is None:
                        values.append(['0x' + raw.hex()])
                    else:
                        step = size // components
                        values.append([f'0x{int.from_bytes(raw[at:at + step], "little"):0{2 * step}x}'
                                       for at in range(0, size, step)])
                    continue
                unpacked = element.unpack_from(blob, offset)
                if mode == 'normalized' and scale:
                    unpacked = [max(-1.0, value / scale) for value in unpacked]
                values.append([str(value) if isinstance(value, float) and not math.isfinite(value) else value
                               for value in unpacked])
            result.update(available=True, first_element=low, last_element=high, values=values)
        except ValueError as error:
            result.update(available=False, reason=str(error))
        yield result
