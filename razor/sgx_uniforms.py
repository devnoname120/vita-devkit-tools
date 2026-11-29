"""Read named GXM uniforms from a draw's captured secondary PDS bindings."""
from collections import defaultdict
import math
import struct

from sgx_pds import align, hex32


SCALAR_FORMATS = {
    'f32': 'f', 'f16': 'e', 'u32': 'I', 's32': 'i', 'u16': 'H', 's16': 'h', 'u8': 'B', 's8': 'b',
}
DEFAULT_CONTAINER = 14
USER_BUFFER = 0x100


def uniform_layout(parameter_type, components):
    scalar = SCALAR_FORMATS.get(parameter_type)
    if scalar is None or not 1 <= components <= 4:
        raise ValueError('Uniform type or component count has no verified layout')
    element = struct.Struct(f'<{components}{scalar}')
    # The SDK's 10454F80 aligns F32 vectors and multi-component half
    # values to eight bytes. The scalar and integer arrays use word alignment.
    multiple = 8 if parameter_type in ('f32', 'f16') and components > 1 else 4
    return element, align(element.size, multiple)


class UniformBuffer:
    def __init__(self, memory, records):
        self.memory = memory
        self.section_offsets = sorted(row['offset'] for row in records)
        bases = set()
        ranges = []
        for row in records:
            start = 4 * row.get('offset_u16', 0)
            bases.add(int(row['buffer_cpu_address'], 16) - start)
            ranges.append((start, start + row['bytes']))
        if len(bases) != 1:
            raise ValueError('Conflicting backing addresses in the captured uniform binding')
        self.base, = bases
        self.ranges = []
        for start, end in sorted(ranges):
            if self.ranges and start <= self.ranges[-1][1]:
                previous = self.ranges.pop()
                self.ranges.append((previous[0], max(end, previous[1])))
            else:
                self.ranges.append((start, end))

    def values(self, param):
        element, stride = uniform_layout(param['parameter_type'], param['components'])
        start = 4 * param['resource_index']
        count = param['array_size']
        if count < 1 or start + (count - 1) * stride + element.size > self.ranges[-1][1]:
            raise ValueError('Uniform array exceeds the captured binding extent')
        values = []
        for offset in range(start, start + count * stride, stride):
            end = offset + element.size
            if not any(low <= offset and end <= high for low, high in self.ranges):
                raise ValueError('Part of the uniform array is outside the captured binding ranges')
            data = self.memory.read_cpu(self.base + offset, element.size)
            values.append([str(x) if isinstance(x, float) and not math.isfinite(x) else x
                           for x in element.unpack(data)])
        return values


class CapturedUniforms:
    def __init__(self, memory, resources):
        self.memory = memory
        self.bindings = defaultdict(list)
        for row in resources:
            if row['kind'] in ('uniform_binding', 'buffer_binding') and row['bytes']:
                self.bindings[int(row['pds_address'], 16)].append(row)

    def records(self, secondary_pds):
        addresses = {secondary_pds}
        if secondary_pds:
            try:
                addresses.add(self.memory.cpu_address(secondary_pds))
            except ValueError:
                pass  # SGX can already identify this PDS binding by its GPU address.
        records = defaultdict(list)
        for address in addresses - {0}:
            for row in self.bindings.get(address, ()):
                records[row['binding_kind']].append(row)
        return records

    def api_bindings(self, secondary_pds):
        for kind, records in sorted(self.records(secondary_pds).items()):
            if kind == 0:
                slot = 'default'
            elif USER_BUFFER <= kind < USER_BUFFER + DEFAULT_CONTAINER:
                slot = kind - USER_BUFFER
            else:
                continue
            try:
                buffer = UniformBuffer(self.memory, records)
            except ValueError:
                continue  # There is no single captured address for this binding.
            if buffer.base > 0:
                yield slot, dict(buffer_cpu_address=hex32(buffer.base), captured_byte_ranges=buffer.ranges,
                                 binding_section_offsets=buffer.section_offsets,
                                 secondary_pds_gpu_address=hex32(secondary_pds))

    def values(self, program, secondary_pds):
        records = self.records(secondary_pds)
        buffers = {}
        for param in program['parameters']:
            if param['category'] != 'uniform':
                continue
            slot = param['container_index']
            kind = 0 if slot == DEFAULT_CONTAINER else USER_BUFFER + slot
            result = {field: param[field] for field in ('name', 'parameter_type', 'components', 'array_size',
                                                       'container_index', 'resource_index')}
            result['buffer'] = 'default' if slot == DEFAULT_CONTAINER else slot
            bindings = records.get(kind, ())
            try:
                if slot > DEFAULT_CONTAINER:
                    raise ValueError('Uniform uses an internal GXM container')
                if not bindings:
                    raise ValueError('No uniform binding recorded for this draw and container')
                if kind not in buffers:
                    buffers[kind] = UniformBuffer(self.memory, bindings)
                buffer = buffers[kind]
                result.update(values=buffer.values(param), buffer_cpu_address=hex32(buffer.base),
                              binding_section_offsets=buffer.section_offsets, available=True)
            except ValueError as error:
                result.update(available=False, reason=str(error))
            yield result
