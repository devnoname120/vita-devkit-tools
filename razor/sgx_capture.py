#!/usr/bin/env python3
"""Inspect Sony Razor v2 .sgx GPU snapshots (razor/recorder's capture=); no GPU timings.

Decodes the native section container, scene-local CPU/GPU mappings, memory,
program metadata, shader parameters, color and depth/stencil surfaces, uniform buffer ranges
and bounded VDM draw streams.

    razor/sgx_capture.py frame.sgx --json frame.json
"""
import argparse
import bisect
from collections import Counter
import csv
import hashlib
from io import BytesIO
from itertools import groupby
import json
from pathlib import Path
import struct
import sys

from sgx_color import color_surface, color_surface_png
from sgx_depth import DEPTH_RESOURCES, depth_surface_pngs, describe_depth_surfaces, stock_depth_surface_png
from sgx_pds import (dependent_sampler_registers, dependent_texture_words, describe_texture,
                     display_range_lut, fragment_pds_bindings, hex32, mte_update, pds_binding, read_program, texture_png,
                     texture_words, vertex_attributes)
from sgx_resources import SceneResources
from sgx_tables import (SDK_COLOR_SURFACE_FIELDS, SDK_DEPTH_SURFACE_FIELDS, SDK_RENDER_TARGET_FIELDS,
                        SDK_TEXTURE_RESOURCE_FIELDS, SDK_TEXTURE_VIEW_FIELDS, api_rows, sdk_color_surface_rows,
                        sdk_depth_surface_rows, sdk_texture_resource_rows, surface_rows, texture_rows, vdm_rows,
                        write_sdk_texture_browser_csv, write_table)
from sgx_yuv import csc_matrix
from shader_diagnostics import ShaderDiagnostic
from usse import analyze as analyze_usse


class FormatError(ValueError):
    """Invalid container or declared extent."""


class GxpFormatError(ShaderDiagnostic, FormatError):
    """Invalid GXP data or declared extent."""


class MissingMemory(ValueError):
    """Valid container does not capture a requested GPU/CPU address."""


KINDS = {
    0x00: 'file_header', 0x01: 'scene_begin', 0x02: 'scene_stream',
    0x03: 'address_mapping', 0x04: 'memory', 0x05: 'color_surface',
    0x07: 'file_end', 0x08: 'system_info', 0x09: 'scene_context_raw',
    0x0b: 'surface_state_raw', 0x0c: 'usse_bases_raw', 0x0d: 'referenced_range',
    0x0e: 'scene_end', 0x0f: 'program', 0x11: 'buffer_binding',
    0x12: 'uniform_binding', 0x13: 'configuration', 0x14: 'color_surface_binding',
    0x15: 'render_target', 0x17: 'program_parameter', 0x18: 'memory_read_failure',
    0x19: 'memory_end', 0x1a: 'scene_clip', 0x1b: 'render_target_tiles_raw',
    0x1c: 'render_target_flags', 0x1d: 'aux_surface_raw',
    0x1e: 'driver_configuration_raw', 0x1f: 'scene_surface_raw',
}
# Payload bytes; total section length additionally includes the 8-byte header.
SIZES = {0: 4, 1: 8, 2: 24, 3: 12, 5: 24, 7: 0, 8: 40, 9: 264,
         0x0b: 48, 0x0c: 64, 0x0d: 8, 0x0e: 4, 0x0f: 128, 0x11: 28,
         0x12: 24, 0x13: 8, 0x14: 48, 0x15: 40, 0x18: 8, 0x19: 0,
         0x1a: 32, 0x1b: 32, 0x1c: 16, 0x1d: 32, 0x1e: 16, 0x1f: 88}
CATEGORIES = {0: 'attribute', 1: 'uniform', 2: 'sampler',
              3: 'auxiliary_surface', 4: 'uniform_buffer'}
TYPES = dict(enumerate(('f32', 'f16', 'c10', 'u32', 's32', 'u16', 's16',
                        'u8', 's8', 'aggregate')))
PRIMITIVES = {0: 'triangles', 1: 'lines', 2: 'points', 3: 'triangle_strip',
              4: 'triangle_fan', 5: 'triangle_edges'}
EXTRACTABLE_RESOURCES = ('uniform_binding', 'buffer_binding', 'color_surface', *DEPTH_RESOURCES)
SALVAGE_JOB_STARTS = (3, 5, 0x15)
SALVAGE_SURFACE_SECTIONS = (5, 0x0b, 0x14, 0x15, 0x1b, 0x1c, 0x1d, 0x1f)
USER_MARKERS = {
    0xc0debf00: ('push', 'immediate'), 0xc0debf01: ('pop', 'immediate'),
    0xc0debf02: ('set', 'immediate'), 0xc0debf05: ('push', 'deferred'),
    0xc0debf06: ('pop', 'deferred'), 0xc0debf07: ('set', 'deferred'),
}
COMMAND_LIST_RETURN = 0xc0debf08
COMMAND_LIST_ENTER = 0xc0debf09


def words(data):
    return [hex32(value[0]) for value in struct.iter_unpack('<I', data[:len(data) & ~3])]


def sections(data):
    offset = 0
    while offset < len(data):
        if len(data) - offset < 8:
            raise FormatError(f'Truncated section header at {offset:#x}')
        tag, size = struct.unpack_from('<II', data, offset)
        if size < 8 or size % 4:
            raise FormatError(f'Invalid section length {size} at {offset:#x}')
        if size > len(data) - offset:
            raise FormatError(f'Truncated section {tag:#010x} at {offset:#x}: needs {size} bytes')
        if tag & 0xffff00 != 0x1a2b00:
            raise FormatError(f'Invalid Sony section namespace {tag:#010x} at {offset:#x}')
        yield offset, tag, memoryview(data)[offset + 8:offset + size]
        offset += size


def decode_section(offset, tag, payload):
    kind = tag & 255
    if kind in SIZES and len(payload) != SIZES[kind]:
        raise FormatError(f'Invalid {KINDS[kind]} payload size {len(payload)} at {offset:#x}')
    result = dict(offset=offset, tag=hex32(tag), tag_flags=tag >> 24,
                  total_size=len(payload) + 8, payload_size=len(payload),
                  kind=KINDS.get(kind, 'unknown'), decoding='verified_layout')
    if kind != 4:
        result['raw_words'] = words(payload)
    if kind == 0:
        result['version'] = struct.unpack('<I', payload)[0]
    elif kind == 1:
        frame, fixed, scene_byte, padding = struct.unpack('<IBBH', payload)
        result.update(frame=frame, format_byte=fixed, scene_index_byte=scene_byte,
                      padding_u16=padding)
    elif kind == 2:
        frame, scene_word, stream, *rest = struct.unpack('<6I', payload)
        result.update(frame=frame, scene_index_word=scene_word,
                      vdm_cpu_address=hex32(stream), unknown_words=[hex32(x) for x in rest])
    elif kind == 3:
        cpu, gpu, size = struct.unpack('<3I', payload)
        if size == 0 or cpu + size > 1 << 32 or gpu + size > 1 << 32:
            raise FormatError(f'Invalid mapping extent at {offset:#x}')
        result.update(cpu_start=hex32(cpu), gpu_start=hex32(gpu), bytes=size)
    elif kind == 4:
        if len(payload) < 8:
            raise FormatError(f'Truncated memory bounds at {offset:#x}')
        start, encoded_end = struct.unpack_from('<II', payload)
        end = encoded_end or (1 << 32)
        if end <= start or end - start != len(payload) - 8:
            raise FormatError(f'Memory bounds do not match payload at {offset:#x}')
        result.update(cpu_start=hex32(start), cpu_end_exclusive=f'0x{end:08x}',
                      bytes=end - start, data_offset=offset + 16,
                      sha256=hashlib.sha256(payload[8:]).hexdigest())
    elif kind == 5:
        result.update(color_surface(payload))
    elif kind == 8:
        gpu, wireless = struct.unpack_from('<HH', payload, 4)
        result.update(gpu_clock_mhz=gpu, wireless=wireless,
                      firmware_word=hex32(struct.unpack_from('<I', payload, 20)[0]))
    elif kind == 0x0d:
        start, end = struct.unpack('<II', payload)
        if end < start:
            raise FormatError(f'Invalid referenced range at {offset:#x}')
        result.update(cpu_start=hex32(start), cpu_end_exclusive=hex32(end))
    elif kind == 0x0f:
        values = struct.unpack('<32I', payload)
        result.update(program_cpu_address=hex32(values[0]),
                      binary_guid=hex32(values[2]), source_guid=hex32(values[3]),
                      spill_bytes=(values[14] * 4) & 0xffffffff,
                      parameter_count=values[18], primary_registers=values[22],
                      secondary_registers=values[23], temporary_registers=values[24],
                      gxp_u16_36=values[25], parallel_mode=not bool(values[28]),
                      native_color=bool(values[28] & 2))
    elif kind == 0x11:
        values = struct.unpack('<5I2Hi', payload)
        result.update(pds_address=hex32(values[0]), buffer_gpu_address=hex32(values[1]),
                      buffer_cpu_address=hex32(values[2]), bytes=values[3],
                      binding_kind=values[4],
                      unknown_binding_words=[hex32(values[0]), hex32(values[1]), hex32(values[4])],
                      index_u16=values[5], reserved_u16=values[6], unknown_u32=hex32(values[7] & 0xffffffff),
                      destination_word=values[5], address_bias=values[7])
        if values[2] + values[3] > 1 << 32:
            raise FormatError(f'Invalid buffer binding extent at {offset:#x}')
    elif kind == 0x12:
        values = struct.unpack('<4I4H', payload)
        base, size = values[2] + values[4] * 4, values[6] * 4
        result.update(binding_words=[hex32(x) for x in values[:4]],
                      pds_address=hex32(values[0]), buffer_cpu_address=hex32(base), bytes=size,
                      binding_kind=values[3],
                      offset_u16=values[4], index_u16=values[5],
                      word_count=values[6], reserved_u16=values[7])
        if base + size > 1 << 32:
            raise FormatError(f'Invalid uniform binding extent at {offset:#x}')
    elif kind == 0x13:
        key, value = struct.unpack('<II', payload)
        result.update(key=key, value=value)
    elif kind == 0x14:
        result.update(color_surface(payload[4:28]), attachment_word=hex32(struct.unpack_from('<I', payload)[0]))
    elif kind == 0x15:
        width, height = struct.unpack_from('<II', payload)
        result.update(width=width, height=height)
    elif kind == 0x1f:
        # Native replay passes the first 12 words through as two CSC banks.
        banks = struct.unpack_from('<12I', payload)
        result['yuv_csc'] = [csc_matrix(banks[start:start + 6]) for start in (0, 6)]
    elif kind == 0x17:
        if len(payload) < 28:
            raise FormatError(f'Truncated shader parameter at {offset:#x}')
        program, ordinal, descriptor, array_size, resource_index, reserved = struct.unpack_from('<6I', payload)
        name_data = bytes(payload[24:])
        terminator = name_data.find(b'\0')
        if (terminator < 0 or terminator > 256 or any(name_data[terminator:])
                or len(name_data) - terminator != 4 - terminator % 4):
            raise FormatError(f'Invalid shader parameter name/padding at {offset:#x}')
        category = descriptor & 15
        result.update(program_cpu_address=hex32(program), ordinal=ordinal,
                      descriptor=hex32(descriptor), category=CATEGORIES.get(category, f'unknown_{category}'),
                      parameter_type=TYPES.get((descriptor >> 4) & 15, 'unknown'),
                      components=(descriptor >> 8) & 15, container_index=(descriptor >> 12) & 15,
                      semantic_raw=(descriptor >> 16) & 255, semantic_index=(descriptor >> 24) & 15,
                      array_size=array_size, resource_index=resource_index, reserved=reserved,
                      name=name_data[:terminator].decode('utf-8', errors='replace'))
    elif kind == 0x18:
        result['cpu_address'] = hex32(struct.unpack_from('<I', payload)[0])
        result['decoding'] = 'memory_read_failed; bytes may be filler'
    elif kind == 0x1a:
        values = struct.unpack('<8I', payload)
        clip = dict(x_min=values[0], y_min=values[1], x_max=values[2], y_max=values[3])
        usable = values[0] <= values[2] <= 4095 and values[1] <= values[3] <= 4095
        result.update(clip=clip if usable else None, reported_clip=clip,
                      flags=hex32(values[4]))
    elif kind == 0x1c:
        result['flags'] = hex32(struct.unpack_from('<I', payload)[0])
    elif kind not in (7, 0x0e, 0x19):
        result['decoding'] = 'opaque_payload'
        if kind not in KINDS:
            result['raw_hex'] = bytes(payload).hex()
    return result


class Memory:
    def __init__(self, data, scene):
        self.data = data
        self.mappings = [(int(r['gpu_start'], 16), int(r['cpu_start'], 16), r['bytes'])
                         for r in scene['mappings']]
        self.ranges = sorted((int(r['cpu_start'], 16), int(r['cpu_end_exclusive'], 16), r['data_offset'])
                             for r in scene['memory'])
        self.starts = [r[0] for r in self.ranges]
        for previous, current in zip(self.ranges, self.ranges[1:]):
            if previous[1] > current[0]:
                raise FormatError(f'Overlapping captured memory at {current[0]:#x} within one scene')
        self.failed = {int(r['cpu_address'], 16) for r in scene['memory_failures']}

    def read_cpu(self, address, size):
        if size < 0 or address < 0 or address + size > 1 << 32:
            raise MissingMemory('Invalid CPU address extent')
        pieces = []
        while size:
            index = bisect.bisect_right(self.starts, address) - 1
            if index < 0 or address >= self.ranges[index][1]:
                raise MissingMemory(f'CPU memory {address:#010x} is not captured in this scene')
            start, end, offset = self.ranges[index]
            count = min(size, end - address)
            # The failure record has no reliable length. Conservatively reject
            # its whole associated memory section, including native filler.
            if any(start <= failed < end for failed in self.failed):
                raise MissingMemory(f'CPU memory {address:#010x} was marked unreadable by Sony')
            pieces.append(self.data[offset + address - start:offset + address - start + count])
            address += count
            size -= count
        return b''.join(pieces)

    def gpu_mapping(self, gpu_address):
        """Return the translated CPU address and bytes remaining in its mapping."""
        matches = [(cpu + gpu_address - gpu, gpu + count - gpu_address)
                   for gpu, cpu, count in self.mappings if gpu <= gpu_address < gpu + count]
        if not matches:
            raise MissingMemory(f'GPU address {gpu_address:#010x} has no captured mapping')
        if len({cpu for cpu, _ in matches}) != 1:
            raise MissingMemory(f'GPU address {gpu_address:#010x} has ambiguous mappings')
        return matches[0][0], max(count for _, count in matches)

    def cpu_address(self, gpu_address, size=1):
        cpu, available = self.gpu_mapping(gpu_address)
        if size > available:
            raise MissingMemory(f'GPU extent crosses mapping boundary at {gpu_address:#010x}')
        return cpu

    def read_gpu(self, address, size):
        return self.read_cpu(self.cpu_address(address, size), size)


def marker_label(data):
    # Razor's API formatter sign-extends each captured byte to 16 bits.
    return ''.join(chr(byte if byte < 0x80 else 0xff00 + byte) for byte in data)


def marker_strings(data):
    # The native range can include unused zeros and valid empty strings.
    start = 0
    while (end := data.find(b'\0', start)) >= 0:
        yield marker_label(data[start:end])
        start = end + 1


def annotate_vdm_link(memory, command, pc, target_cpu, strings, next_draw):
    """Decode the optional annotation after a native VDM stream link."""
    try:
        tag = struct.unpack('<I', memory.read_cpu(pc + 4, 4))[0]
        if tag in (COMMAND_LIST_ENTER, COMMAND_LIST_RETURN):
            serial = None
            if tag == COMMAND_LIST_ENTER:
                serial = struct.unpack('<I', memory.read_cpu(pc + 8, 4))[0]
                command['words'].append(hex32(tag))
                command['words'].append(hex32(serial))
            else:
                command['words'].append(hex32(tag))
            command['context_link'] = dict(
                next_deferred_context_id=None if serial == 0xffffffff else serial, before_draw=next_draw)
            return
    except MissingMemory:
        return
    # The stock decoder keeps 0xc0debf03 and 0xc0debf04 as ordinary links.
    if tag not in USER_MARKERS:
        return
    operation, source = USER_MARKERS[tag]
    marker = dict(operation=operation, source=source, before_draw=next_draw)
    if operation != 'pop':
        if source == 'immediate':
            marker['tag'] = next(strings, None)
            if marker['tag'] is None:
                marker['error'] = 'No captured immediate marker label'
        else:
            # The inline string lies between the two-word header and its
            # link target. Razor reads at most 64 bytes including the NUL.
            size = target_cpu - pc - 8
            if not 0 <= size <= 64:
                return
            try:
                label = memory.read_cpu(pc + 8, size)
            except MissingMemory as error:
                label = b''
                marker['error'] = str(error)
            end = label.find(b'\0')
            marker['tag'] = marker_label(label[:end]) if end >= 0 else '?'
            if end < 0:
                marker.setdefault('error', 'No terminating NUL in deferred marker label')
    command['words'].append(hex32(tag))
    command['user_marker'] = marker


def decode_vdm(memory, start, limit=65536, marker_data=b''):
    """Native capture FUN_81002830: links 1 word, PDS 2, indices 2..8.

    Preserve state flags without interpreting or executing PDS/USSE programs.
    Missing snapshots, cycles and exhausted limits end traversal explicitly.
    """
    result = dict(start_cpu_address=hex32(start), terminated=False, commands=[], draws=[])
    pc, seen = start, set()
    context_id, scopes = None, []
    strings = marker_strings(marker_data)
    try:
        for _ in range(limit):
            if pc in seen:
                raise MissingMemory(f'VDM stream cycle at {pc:#010x}')
            if pc & 3:
                raise MissingMemory(f'Unaligned VDM address {pc:#010x}')
            seen.add(pc)
            head = struct.unpack('<I', memory.read_cpu(pc, 4))[0]
            kind = head >> 30
            command = dict(cpu_address=hex32(pc), words=[hex32(head)])
            if context_id is not None:
                command['deferred_context_id'] = context_id
            if kind == 0:
                target = (head & 0x3fffffff) << 2
                command.update(kind='link', target_gpu_address=hex32(target))
                result['commands'].append(command)
                next_pc = memory.cpu_address(target, 4)
                annotate_vdm_link(memory, command, pc, next_pc, strings, len(result['draws']))
                if 'context_link' in command:
                    context_id = command['context_link']['next_deferred_context_id']
                if marker := command.get('user_marker'):
                    if marker['operation'] == 'push':
                        scopes.append(marker['tag'])
                    elif marker['operation'] == 'pop':
                        if scopes:
                            marker['closed_scope'] = scopes.pop()
                        else:
                            marker['error'] = 'User marker pop has no preceding push in this stream'
                pc = next_pc
                continue
            if kind == 1:
                value = struct.unpack('<I', memory.read_cpu(pc + 4, 4))[0]
                # MTE emission takes precedence over a fence in the SDK VDM viewer.
                fence = value & 0x60000 == 0x40000
                command.update(kind='vertex_fence' if fence else 'pds_state', words=[hex32(head), hex32(value)],
                               pds_gpu_address=hex32((head & 0x0fffffff) << 4),
                               data_bytes=(value >> 27) * 16, secondary=bool(value & 256),
                               mte_emit=bool(value & (1 << 17)), last_task=bool(head & (1 << 29)))
                if fence:
                    command['before_draw'] = len(result['draws'])
                elif value & 0x04000000:
                    stage = 'fragment' if command['mte_emit'] else 'vertex' if command['secondary'] else 'unknown'
                    command.update(precomputed_state=stage, before_draw=len(result['draws']))
                try:
                    command['pds_cpu_address'] = hex32(memory.cpu_address((head & 0x0fffffff) << 4))
                except MissingMemory as error:
                    command['pds_mapping_error'] = str(error)
                pc += 8
            elif kind == 2:
                slots = [0, 1]
                for bit, extra in ((22, [2]), (23, [3]), (24, [4, 5]), (25, [6, 7])):
                    if head & (1 << bit):
                        slots.extend(extra)
                values = struct.unpack(f'<{len(slots)}I', memory.read_cpu(pc, len(slots) * 4))
                values_by_slot = dict(zip(slots, values))
                primitive = (head >> 26) & 15
                index_bits = 32 if values_by_slot.get(2, 0) & (1 << 24) else 16
                index_gpu = values[1] & (0xfffffffc if index_bits == 32 else 0xfffffffe)
                count = head & 0x3fffff
                command.update(kind='indexed_draw', draw_index=len(result['draws']),
                               count=count, primitive_code=primitive,
                               primitive=PRIMITIVES.get(primitive, 'unknown'),
                               index_bits=index_bits, index_gpu_address=hex32(index_gpu),
                               slots=slots, words=[hex32(value) for value in values])
                if scopes:
                    command['marker_stack'] = list(scopes)
                # Slot 3 is the index wrap, as in the native VDM viewer.
                # Each complete traversal of the wrapped list advances the instance ID.
                wrap = values_by_slot.get(3, 0) & 0x3fffff
                buffer_count = wrap or count
                instances = (count + buffer_count - 1) // buffer_count if buffer_count else 0
                command.update(index_wrap=wrap, index_buffer_count=buffer_count, instances=instances)
                if 3 in values_by_slot:
                    command['instance_count_raw'] = wrap
                try:
                    index_data = memory.read_gpu(index_gpu, buffer_count * (index_bits // 8))
                    index_element = struct.Struct('<I' if index_bits == 32 else '<H')
                    preview = min(buffer_count, 32)
                    command.update(indices_captured=True, indices_sha256=hashlib.sha256(index_data).hexdigest(),
                                   index_preview=[index for index, in index_element.iter_unpack(
                                       index_data[:preview * index_element.size])])
                    if count:
                        used = memoryview(index_data)[:min(count, buffer_count) * index_element.size]
                        entries = index_element.iter_unpack(used)
                        low = high = next(entries)[0]
                        for position, (index,) in enumerate(entries, 1):
                            # Triangle-edge lists reserve every fourth position
                            # for edge flags. With odd wrap alignment a later
                            # instance may use the position as a vertex index.
                            if primitive == 5 and position % 4 == 3 and not (
                                    wrap % 4 and position + wrap < count):
                                continue
                            if index < low:
                                low = index
                            if index > high:
                                high = index
                        command['index_bounds'] = [low, high]
                except MissingMemory as error:
                    command.update(indices_captured=False, index_error=str(error))
                if 4 in values_by_slot:
                    command.update(pds_gpu_address=hex32((values_by_slot[4] & 0x0fffffff) << 4),
                                   data_bytes=(values_by_slot[5] & 31) * 16,
                                   output_register_words=(values_by_slot[5] >> 23) & 0x1fc)
                    try:
                        command['pds_cpu_address'] = hex32(memory.cpu_address((values_by_slot[4] & 0x0fffffff) << 4))
                    except MissingMemory as error:
                        command['pds_mapping_error'] = str(error)
                result['draws'].append(command)
                pc += len(slots) * 4
            else:
                command['kind'] = 'terminate'
                result['commands'].append(command)
                result['terminated'] = True
                return result
            result['commands'].append(command)
        raise MissingMemory(f'VDM command limit {limit} reached without termination')
    except MissingMemory as error:
        result['error'] = str(error)
    return result


def capture_texture(memory, cache, words):
    if words in cache:
        return cache[words]
    texture = describe_texture(words)
    address = int(texture['gpu_address'], 16)
    for level in texture.get('levels', ()):
        try:
            blob = memory.read_gpu(address + level['offset'], level['bytes'])
            level.update(captured=True, sha256=hashlib.sha256(blob).hexdigest())
        except MissingMemory as error:
            level.update(captured=False, memory_error=str(error))
    if texture.get('levels'):
        base = texture['levels'][0]
        texture.update({key: base[key] for key in ('captured', 'sha256', 'memory_error') if key in base})
    cache[words] = texture
    return texture


def texture_image_encoder(image_format, flip_x, flip_y, display_range=None):
    try:
        from PIL import Image, ImageOps
    except ImportError as error:
        raise ValueError('BMP, GIF, JPEG and transformed texture previews require Pillow') from error

    color_lut = display_range_lut(display_range) * 3 + list(range(256)) if display_range is not None else None

    def encode(png):
        output = BytesIO()
        with Image.open(BytesIO(png)) as source:
            image = ImageOps.mirror(source) if flip_x else source
            if flip_y:
                image = ImageOps.flip(image)
            if color_lut is not None:
                # The SDK applies its color matrix to the RGBA8 preview and
                # renders through premultiplied storage with alpha unchanged.
                image = image.point(color_lut).convert('RGBa').convert('RGBA')
            if image_format == 'jpeg':
                image = image.convert('RGB')
            image.save(output, format=image_format.upper())
        return output.getvalue()

    return encode


def inspect_draw_state(memory, vdm, pages=(), fragment_registers=None, vertex_registers=None):
    state, textures, fragment_textures, texture_cache = {}, [], [], {}
    primary = secondary = (0, 0)
    vertex_cache = {}
    for command in vdm['commands']:
        if command.get('mte_emit'):
            try:
                update = mte_update(memory, command)
            except ValueError as error:
                state.clear()
                textures = []
                fragment_textures = []
                command['mte_error'] = str(error)
                continue
            state.update(update)
            command['mte_update'] = update
            if 'fragment_pds' not in update:
                continue
            textures = []
            fragment_textures = []
            descriptors = []
            try:
                descriptors = [(None, (), words) for words in texture_words(memory, update['fragment_pds'])]
                bindings = fragment_pds_bindings(int(word, 16) for word in update['fragment_pds'])
                descriptors.extend(dependent_texture_words(memory, bindings, pages, fragment_registers))
            except ValueError as error:
                command['texture_error'] = str(error)
            try:
                for slot, locations, words in descriptors:
                    texture = capture_texture(memory, texture_cache, words)
                    if slot is not None:
                        fragment_textures.append(dict(texture_state_index=len(textures), slot=slot,
                                                      descriptor_addresses=list(map(hex32, locations))))
                    textures.append(texture)
            except ValueError as error:
                command['texture_error'] = str(error)
        elif command['kind'] == 'pds_state':
            if command['secondary']:
                secondary = pds_binding(command)
            else:
                primary = pds_binding(command)
        elif command['kind'] == 'indexed_draw':
            command['pipeline_state'] = dict(state)
            command['textures'] = list(textures)
            if fragment_textures:
                command['fragment_textures'] = list(fragment_textures)
            if 'pds_gpu_address' in command:
                primary = pds_binding(command)
            if vertex_registers:
                bindings = secondary, primary
                try:
                    if bindings not in vertex_cache:
                        vertex_cache[bindings] = [
                            dict(slot=slot, descriptor_addresses=[hex32(addr) for addr in locations],
                                 texture=capture_texture(memory, texture_cache, words))
                            for slot, locations, words in dependent_texture_words(
                                memory, bindings, pages, vertex_registers)]
                    if vertex_cache[bindings]:
                        command['vertex_textures'] = vertex_cache[bindings]
                except ValueError as error:
                    command['vertex_texture_error'] = str(error)
            if 'pds_gpu_address' not in command:
                continue
            try:
                data, instructions = read_program(memory, int(command['pds_gpu_address'], 16), command['data_bytes'])
                command['vertex_attributes'] = vertex_attributes(data, instructions)
            except ValueError as error:
                command['vertex_fetch_error'] = str(error)
                continue
            for attribute in command['vertex_attributes']:
                if 'index_bounds' not in command or 6 in command['slots']:
                    continue
                if attribute['index_source'] == 'instance':
                    low, high = 0, command['instances'] - 1
                    if high >= 1 << attribute['index_bits']:
                        continue
                else:
                    if attribute['index_bits'] != command['index_bits']:
                        continue
                    low, high = command['index_bounds']
                stride = attribute['stride']
                start = int(attribute['gpu_address'], 16) + low * stride
                size = (high - low) * stride + attribute['dma_bytes']
                attribute.update(data_gpu_address=hex32(start), bytes=size)
                try:
                    blob = memory.read_gpu(start, size)
                    attribute.update(captured=True, sha256=hashlib.sha256(blob).hexdigest())
                except MissingMemory as error:
                    attribute.update(captured=False, memory_error=str(error))
    vdm['textures'] = list(texture_cache.values())


def gxp_size(header, limit, location=''):
    if len(header) >= 4 and header[:4] != b'GXP\0':
        raise GxpFormatError('invalid_gxp_buffer', location=location)
    if len(header) < 0x94:
        raise GxpFormatError('truncated_gxp_header', location=location)
    size = struct.unpack_from('<I', header, 8)[0]
    if not 0x94 <= size <= limit:
        raise GxpFormatError('invalid_gxp_length', location=location, size=size)
    return size


def inspect_gxp(blob, location=''):
    header = memoryview(blob)[:0x94]
    size = gxp_size(header, len(blob), location)
    blob = blob[:size]
    flags = struct.unpack_from('<I', header, 0x14)[0]
    pa, sa, temps, unknown_36 = struct.unpack_from('<4H', header, 0x30)
    parameter_count = struct.unpack_from('<I', header, 0x24)[0]
    parameter_offset = 0x28 + struct.unpack_from('<I', header, 0x28)[0]
    if parameter_count and (parameter_offset < 0x94 or parameter_offset + parameter_count * 16 > size):
        raise GxpFormatError('invalid_gxp_parameters', location=location)
    code = {}
    for label, count_offset, relative_offset in (('primary', 0x3c, 0x40), ('secondary', 0x44, 0x48)):
        count = struct.unpack_from('<I', header, count_offset)[0]
        offset = relative_offset + struct.unpack_from('<I', header, relative_offset)[0]
        if count and (offset < 0x94 or offset + count * 8 > size):
            raise GxpFormatError(f'invalid_gxp_{label}_range', location=location)
        analysis = analyze_usse(blob[offset:offset + count * 8])
        code[label] = dict(instructions=count, offset=offset, bytes=count * 8, **analysis)
    try:
        samplers = dependent_sampler_registers(blob)
    except ShaderDiagnostic as error:
        raise GxpFormatError(error.kind, location=location, **error.fields) from error
    result = dict(size=size, sha256=hashlib.sha256(blob).hexdigest(),
                  stage='fragment' if flags & 1 else 'vertex', flags=hex32(flags),
                  parallel_mode=not bool(flags & 2),
                  primary_registers=pa, secondary_registers=sa, temporary_registers=temps,
                  gxp_u16_36=unknown_36, parameter_count=parameter_count,
                  parameter_offset=parameter_offset, code=code, dependent_samplers=samplers)
    if not flags & 1:
        varyings = 0x2c + struct.unpack_from('<i', header, 0x2c)[0]
        if 0x94 <= varyings <= size - 28:
            fields = ('vertex_outputs', 'texcoord_outputs', 'vertex_outputs2')
            controls = struct.unpack_from('<3I', blob, varyings + 16)
            result['vertex_output_words'] = dict(zip(fields, map(hex32, controls)))
    return result


def decode_gxp(memory, program, file_bytes):
    address = int(program['program_cpu_address'], 16)
    location = f' at {address:#x}'
    size = gxp_size(memory.read_cpu(address, 0x94), file_bytes, location)
    blob = memory.read_cpu(address, size)
    result = inspect_gxp(blob, location)
    fields = ('primary_registers', 'secondary_registers', 'temporary_registers', 'parameter_count')
    if any(result[field] != program[field] for field in fields):
        raise GxpFormatError('gxp_metadata_mismatch', location=location)
    return result, blob


def replay_draw_counts(capture):
    counts = {}
    for scene in capture.document['scenes']:
        streams = scene['vdm']
        if len(streams) != 1 or not streams[0]['terminated'] or not streams[0]['draws']:
            raise ValueError('Replay draw mapping requires one complete VDM draw stream per captured scene')
        counts[scene['index']] = len(streams[0]['draws'])
    return counts


def matches_replay_draws(draws, counts, native_counts=None):
    if native_counts:
        if any(counts.get(scene) != count for scene, count in native_counts.items()):
            return False
        if native_counts.keys() == counts.keys():
            return all(row['scene'] in counts and 0 <= row['draw'] < counts[row['scene']] for row in draws)
    terminal = {}
    for row in draws:
        scene, draw = row['scene'], row['draw']
        terminal[scene] = max(draw, terminal.get(scene, -1))
    return terminal == {scene: count - 1 for scene, count in counts.items()}


def native_frame(scene):
    streams = scene['streams']
    return streams[0]['frame'] if streams else scene['frame']


def select_native_frame(scenes, frame):
    if not isinstance(frame, int) or not 0 <= frame <= 0xffffffff:
        raise ValueError('Native frame must fit an unsigned 32-bit field')
    available = []
    selected = None
    for identifier, group in groupby(scenes, native_frame):
        available.append(identifier)
        if identifier == frame:
            if selected is not None:
                raise ValueError(f'Native frame {frame} occurs in multiple frame groups')
            selected = list(group)
    if selected is None:
        values = ', '.join(str(identifier) for identifier in dict.fromkeys(available))
        raise ValueError(f'Native frame {frame} is not captured (available: {values or "none"})')
    return selected


class Capture:
    def __init__(self, data, vdm_limit=65536, *, allow_missing_file_footer=False, frame=None):
        self.data, self.program_blobs = data, []
        self.program_errors = []
        self.document = dict(format='Sony Razor SGX', version=2, size=len(data),
                             sha256=hashlib.sha256(data).hexdigest(),
                             timings_available=False, sections=[], scenes=[], warnings=[])
        scene, footer = None, False
        unattributed = None
        unattributed_mapped = False
        for offset, tag, payload in sections(data):
            record = decode_section(offset, tag, payload)
            kind = tag & 255
            if footer:
                raise FormatError(f'Section follows file footer at {offset:#x}')
            if not self.document['sections']:
                if kind != 0 or record['version'] != 2:
                    raise FormatError('Expected Sony Razor v2 file header')
            elif kind == 0:
                raise FormatError(f'Duplicate file header at {offset:#x}')
            last_kind = self.document['sections'][-1]['kind'] if self.document['sections'] else None
            if tag >> 24 != 0x80:
                self.document['warnings'].append(f'Unverified tag flags {tag >> 24:#x} at {offset:#x}')
            scene_boundary = kind in (1, 7)
            group_boundary = kind in SALVAGE_JOB_STARTS and last_kind in ('memory_end', 'scene_end')
            if unattributed is not None and unattributed['memory_complete'] and (scene_boundary or group_boundary):
                unattributed = None
            if scene is not None and (scene_boundary or group_boundary):
                # Salvage saves every retained job's memory, but only emits
                # a scene footer for jobs carrying the native close flag.
                if last_kind != 'memory_end':
                    if kind == 1:
                        raise FormatError(f'New scene before previous scene end at {offset:#x}')
                    raise FormatError('File footer before scene end')
                scene['missing_footer'] = True
                self.document['warnings'].append(f"SGX scene {scene['index']} has no scene footer at {offset:#x}")
                scene = None
            if unattributed is None and scene is None and group_boundary and self.document['scenes']:
                # Firmware can still serialize a retained job's memory when
                # its command stream cannot be mapped to create a scene header.
                unattributed = dict(begin_offset=offset, sections=[], memory_complete=False)
                self.document.setdefault('unattributed_jobs', []).append(unattributed)
                self.document['warnings'].append(f'SGX memory group at {offset:#x} has no scene header')
                unattributed_mapped = False
            if unattributed is not None:
                if unattributed['memory_complete']:
                    allowed = (0x0e,)
                elif unattributed_mapped:
                    allowed = (3, 4, 0x18, 0x19)
                else:
                    allowed = (3, *SALVAGE_SURFACE_SECTIONS)
                if kind not in allowed:
                    raise FormatError(f'Unexpected section in SGX memory group without a scene at {offset:#x}')
                unattributed['sections'].append(len(self.document['sections']))
                self.document['sections'].append(record)
                if kind == 0x19:
                    unattributed['memory_complete'] = True
                elif kind == 0x0e:
                    unattributed = None
                elif kind == 3:
                    unattributed_mapped = True
                continue
            if kind == 1:
                scene = dict(index=len(self.document['scenes']), frame=record['frame'],
                             begin_offset=offset, scene_index_byte=record['scene_index_byte'],
                             sections=[], mappings=[], memory=[], memory_failures=[],
                             memory_complete=False,
                             programs=[], parameters=[], resources=[], render_targets=[], streams=[])
                self.document['scenes'].append(scene)
            if scene is not None:
                record['scene'] = scene['index']
                scene['sections'].append(len(self.document['sections']))
                category = {2: 'streams', 3: 'mappings', 4: 'memory', 0x0f: 'programs',
                            0x17: 'parameters', 0x18: 'memory_failures', 0x15: 'render_targets'}.get(kind)
                if category:
                    scene[category].append(record)
                elif kind in (5, 0x0b, 0x0d, 0x11, 0x12, 0x14, 0x1b, 0x1c, 0x1d, 0x1f):
                    scene['resources'].append(record)
                elif kind == 0x1a:
                    scene['clip'] = record['clip']
            elif kind in (2, 3, 4, 0x0e, 0x0f, 0x17, 0x18, 0x19):
                raise FormatError(f'Scene section outside scene at {offset:#x}')
            self.document['sections'].append(record)
            if kind == 0x0e:
                if not scene['memory_complete']:
                    raise FormatError(f'Scene ends without memory-end marker at {offset:#x}')
                scene['end_offset'] = offset + 8 + len(payload)
                scene = None
            elif kind == 0x19:
                if scene['memory_complete']:
                    raise FormatError(f'Duplicate memory-end marker at {offset:#x}')
                scene['memory_complete'] = True
            elif kind == 7:
                footer = True
        if unattributed is not None and not unattributed['memory_complete']:
            raise FormatError('Snapshot is incomplete: missing memory-end marker for a group without a scene')
        self.missing_file_footer = not footer
        self.missing_scene_footer = scene is not None or any(s.get('missing_footer') for s in self.document['scenes'])
        end_kind = self.document['sections'][-1]['kind'] if self.document['sections'] else None
        # Razor's warning path accepts EOF after either native boundary.
        # In particular, a memory-end record can stand in for the final
        # scene footer, but no amount of usable memory substitutes for it.
        closed_scene = scene is None and end_kind == 'scene_end'
        closed_memory = scene is not None and end_kind == 'memory_end' and scene['memory_complete']
        if self.missing_file_footer and not (allow_missing_file_footer and (closed_scene or closed_memory)):
            raise FormatError('Snapshot is incomplete: missing file or scene footer')
        if frame is not None:
            self._select_frame(frame)
        for scene in self.document['scenes']:
            memory = Memory(data, scene)
            depth_surfaces = [dict(surface, offset=row['offset'], scene=scene['index'])
                              for row in scene['resources'] if row['kind'] == 'aux_surface_raw'
                              for surface in describe_depth_surfaces([int(word, 16) for word in row['raw_words']])]
            scene['resources'].extend(depth_surfaces)
            bindings = {}
            for resource in scene['resources']:
                kind = resource['kind']
                if kind in ('uniform_binding', 'buffer_binding'):
                    bindings.setdefault(resource['pds_address'], []).append(resource['offset'])
                if kind not in EXTRACTABLE_RESOURCES:
                    continue
                try:
                    blob = self.resource_bytes(memory, resource)
                    resource.update(captured=True, sha256=hashlib.sha256(blob).hexdigest())
                except MissingMemory as error:
                    resource.update(captured=False, memory_error=str(error))
            for program in scene['programs']:
                program['parameters'] = [parameter for parameter in scene['parameters']
                                         if parameter['program_cpu_address'] == program['program_cpu_address']]
                try:
                    program['gxp'], blob = decode_gxp(memory, program, len(data))
                    self.program_blobs.append((scene['index'], program, blob))
                except (MissingMemory, FormatError) as error:
                    program['gxp_error'] = str(error)
                    self.program_errors.append((scene['index'], program, error.with_traceback(None)))
            if vdm_limit:
                marker_data = b''
                marker_range = next((r for r in reversed(scene['resources']) if r['kind'] == 'referenced_range'), None)
                if marker_range:
                    start = int(marker_range['cpu_start'], 16)
                    end = int(marker_range['cpu_end_exclusive'], 16)
                    if start:
                        try:
                            marker_data = memory.read_cpu(start, end - start)
                        except MissingMemory as error:
                            marker_range['marker_string_error'] = str(error)
                base_records = [self.document['sections'][index]['raw_words'] for index in scene['sections']
                                if self.document['sections'][index]['kind'] == 'usse_bases_raw']
                pages = [int(word, 16) for word in base_records[0]] if base_records and all(
                    record == base_records[0] for record in base_records) else []
                samplers = {'vertex': {}, 'fragment': {}}
                for program in scene['programs']:
                    gxp = program.get('gxp', {})
                    if gxp.get('dependent_samplers'):
                        samplers[gxp['stage']][int(program['program_cpu_address'], 16)] = gxp['dependent_samplers']
                scene['vdm'] = [decode_vdm(memory, int(stream['vdm_cpu_address'], 16), vdm_limit, marker_data)
                                for stream in scene['streams']]
                for vdm in scene['vdm']:
                    inspect_draw_state(memory, vdm, pages, samplers['fragment'], samplers['vertex'])
                    for command in vdm['commands']:
                        address = command.get('pds_gpu_address')
                        cpu_address = command.get('pds_cpu_address')
                        offsets = set(bindings.get(address, ())) | set(bindings.get(cpu_address, ()))
                        if offsets:
                            command['binding_section_offsets'] = sorted(offsets)
        self.document['summary'] = self.summarize()
        if 'unattributed_jobs' in self.document:
            self.document['summary']['unattributed_job_count'] = len(self.document['unattributed_jobs'])
        if frame is not None:
            self.document['summary']['frame_selection'] = self.document['frame_selection']

    def _select_frame(self, frame):
        """Use frame-local scene indices while keeping original byte offsets."""
        scenes = select_native_frame(self.document['scenes'], frame)
        scene_indices = {scene['index']: index for index, scene in enumerate(scenes)}
        section_indices = {}
        sections = []
        for original, record in enumerate(self.document['sections']):
            if 'scene' in record:
                if record['scene'] not in scene_indices:
                    continue
                record['scene'] = scene_indices[record['scene']]
            section_indices[original] = len(sections)
            sections.append(record)
        for scene in scenes:
            scene['index'] = scene_indices[scene['index']]
            scene['sections'] = [section_indices[index] for index in scene['sections']]
        for group in self.document.get('unattributed_jobs', ()):
            group['sections'] = [section_indices[index] for index in group['sections']]
        self.document.update(scenes=scenes, sections=sections,
                             frame_selection=dict(frame=frame, capture_scenes=list(scene_indices)))

    def resource_query(self, target, space='gpu_address', scene_index=None):
        scenes = self.document['scenes']
        if scene_index is not None:
            if not 0 <= scene_index < len(scenes):
                raise ValueError('Requested resource scene is outside the capture')
            scenes = [scenes[scene_index]]
        matches = []
        for scene in scenes:
            resources = SceneResources(Memory(self.data, scene), scene)
            rows = resources.query(target, space)
            if rows:
                matches.append(dict(scene=scene['index'], frame=scene['frame'], resources=rows))
        return {space: hex32(target), 'scenes': matches}

    @staticmethod
    def select_draw_stream(document, scene_index, stream, draw):
        if not 0 <= scene_index < len(document['scenes']):
            raise ValueError('Requested resource scene is outside the capture')
        scene = document['scenes'][scene_index]
        if not 0 <= stream < len(scene['vdm']) or not 0 <= draw < len(scene['vdm'][stream]['draws']):
            raise ValueError('Requested stream or draw is outside the capture')
        return scene, scene['vdm'][stream]

    def draw_resource_query(self, scene_index, stream, draw):
        from sgx_api import draw_program_references

        scene, vdm = Capture.select_draw_stream(self.document, scene_index, stream, draw)
        resources = SceneResources(Memory(self.data, scene), scene)
        programs, issues = draw_program_references(self, scene, vdm, vdm['draws'][draw])
        return dict(scene=scene_index, frame=scene['frame'], stream=stream, draw=draw,
                    resources=list(resources.draw_resources(stream, draw)), programs=programs,
                    program_issues=issues)

    @staticmethod
    def resource_bytes(memory, record):
        size = record['bytes']
        if not size:
            raise MissingMemory('No byte extent for this resource')
        if 'buffer_cpu_address' in record:
            return memory.read_cpu(int(record['buffer_cpu_address'], 16), size)
        return memory.read_gpu(int(record['gpu_address'], 16), size)

    def extract_resources(self, directory, with_texture_png=False, texture_decoder=None, *,
                          texture_format=None, flip_x=False, flip_y=False, display_range=None,
                          depth_range=None, stencil_range=None):
        texture_format = 'png' if with_texture_png else texture_format
        encode = (texture_image_encoder(texture_format, flip_x, flip_y, display_range)
                  if texture_format and (texture_format != 'png' or flip_x or flip_y or display_range) else None)
        surface_ranges = {aspect: bounds for aspect, bounds in (('depth', depth_range), ('stencil', stencil_range))
                          if bounds is not None}
        directory.mkdir()
        manifest = []
        for scene in self.document['scenes']:
            memory = Memory(self.data, scene)
            profiles = [resource['yuv_csc'] for resource in scene['resources']
                        if 'yuv_csc' in resource]
            yuv_csc = profiles[0] if profiles and all(bank == profiles[0] for bank in profiles) else None
            for resource in scene['resources']:
                kind = resource['kind']
                if kind not in EXTRACTABLE_RESOURCES:
                    continue
                entry = {**resource, 'scene': scene['index']}
                if resource['captured']:
                    stem = f"scene-{scene['index']:03d}-{resource['offset']:08x}-{kind}"
                    if kind in DEPTH_RESOURCES:
                        stem += '-' + '-'.join(resource['roles'])
                    blob = self.resource_bytes(memory, resource)
                    entry['file'] = stem + '.bin'
                    (directory / entry['file']).write_bytes(blob)
                    if texture_format and kind == 'color_surface':
                        image = color_surface_png(resource, blob)
                        if image is not None:
                            entry['png'] = stem + '.png'
                            (directory / entry['png']).write_bytes(image)
                    elif texture_format and kind in DEPTH_RESOURCES:
                        entry['pngs'] = {}
                        images = depth_surface_pngs(resource, blob, skip=surface_ranges)
                        for aspect in resource['aspects']:
                            if aspect in surface_ranges:
                                preview = stock_depth_surface_png(resource, blob, aspect, surface_ranges[aspect])
                                if preview is not None:
                                    images[aspect], metadata = preview
                                    entry.setdefault('display_ranges', {})[aspect] = metadata
                        for aspect, image in images.items():
                            name = f'{stem}-{aspect}.png'
                            (directory / name).write_bytes(image)
                            entry['pngs'][aspect] = name
                manifest.append(entry)
            for stream, vdm in enumerate(scene.get('vdm', ())):
                prefix = f"scene-{scene['index']:03d}-stream-{stream:02d}"
                for index, texture in enumerate(vdm['textures']):
                    entry = dict(texture, scene=scene['index'], stream=stream, texture=index,
                                 levels=[dict(level) for level in texture.get('levels', ())])
                    palette = None
                    if 'palette_gpu_address' in texture:
                        try:
                            palette = memory.read_gpu(int(texture['palette_gpu_address'], 16), texture['palette_bytes'])
                            entry['palette_file'] = f'{prefix}-texture-{index:04d}-palette.bin'
                            entry['palette_sha256'] = hashlib.sha256(palette).hexdigest()
                            (directory / entry['palette_file']).write_bytes(palette)
                        except MissingMemory as error:
                            entry['palette_error'] = str(error)
                    address = int(texture['gpu_address'], 16)
                    for level in entry['levels']:
                        if not level['captured']:
                            continue
                        base = not level['offset']
                        suffix = 'base' if base else f"face-{level['face']:02d}-mip-{level['level']:02d}"
                        stem = f'{prefix}-texture-{index:04d}-{suffix}'
                        blob = memory.read_gpu(address + level['offset'], level['bytes'])
                        level['file'] = stem + '.bin'
                        (directory / level['file']).write_bytes(blob)
                        if texture_format:
                            image = texture_png(texture, level, blob, palette, yuv_csc, texture_decoder)
                            if image is not None:
                                extension = 'jpg' if texture_format == 'jpeg' else texture_format
                                field = 'png' if texture_format == 'png' else 'image'
                                level[field] = f'{stem}.{extension}'
                                if encode:
                                    image = encode(image)
                                (directory / level[field]).write_bytes(image)
                        if base:
                            entry.update({key: level[key] for key in ('file', 'png', 'image') if key in level})
                    manifest.append(entry)
                for draw in vdm['draws']:
                    entry = dict(kind='indices', scene=scene['index'], stream=stream, draw=draw['draw_index'],
                                 gpu_address=draw['index_gpu_address'], index_bits=draw['index_bits'],
                                 count=draw['count'], buffer_count=draw['index_buffer_count'],
                                 instances=draw['instances'], captured=draw['indices_captured'])
                    if entry['captured']:
                        size = draw['index_buffer_count'] * (draw['index_bits'] // 8)
                        blob = memory.read_gpu(int(draw['index_gpu_address'], 16), size)
                        name = f"{prefix}-draw-{entry['draw']:05d}-indices.bin"
                        (directory / name).write_bytes(blob)
                        entry.update(file=name, bytes=size, sha256=draw['indices_sha256'])
                    else:
                        entry['memory_error'] = draw['index_error']
                    manifest.append(entry)
                    for index, attribute in enumerate(draw.get('vertex_attributes', ())):
                        entry = dict(attribute, kind='vertex_attribute', scene=scene['index'], stream=stream,
                                     draw=draw['draw_index'])
                        if attribute.get('captured'):
                            name = f"{prefix}-draw-{draw['draw_index']:05d}-attribute-{index:02d}.bin"
                            blob = memory.read_gpu(int(attribute['data_gpu_address'], 16), attribute['bytes'])
                            (directory / name).write_bytes(blob)
                            entry['file'] = name
                        manifest.append(entry)
        (directory / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')

    def summarize(self):
        scenes = self.document['scenes']
        return dict(bytes=len(self.data), sha256=self.document['sha256'], scenes=len(scenes),
                    sections=len(self.document['sections']), timings_available=False,
                    section_counts=dict(sorted(Counter(r['tag'] for r in self.document['sections']).items())),
                    mappings=sum(len(s['mappings']) for s in scenes),
                    memory_ranges=sum(len(s['memory']) for s in scenes),
                    captured_bytes=sum(r['bytes'] for s in scenes for r in s['memory']),
                    memory_read_failures=sum(len(s['memory_failures']) for s in scenes),
                    programs=sum(len(s['programs']) for s in scenes),
                    recovered_gxp_programs=len(self.program_blobs),
                    program_parameters=sum(len(s['parameters']) for s in scenes),
                    uniform_bindings=sum(r['kind'] == 'uniform_binding' for s in scenes for r in s['resources']),
                    captured_uniform_bindings=sum(r['kind'] == 'uniform_binding' and r['captured']
                                                  for s in scenes for r in s['resources']),
                    color_surfaces=sum(r['kind'] == 'color_surface' for s in scenes for r in s['resources']),
                    depth_stencil_surfaces=sum(r['kind'] in DEPTH_RESOURCES
                                               for s in scenes for r in s['resources']),
                    textures=sum(len(v['textures']) for s in scenes for v in s.get('vdm', ())),
                    vertex_attributes=sum(len(d.get('vertex_attributes', ()))
                                          for s in scenes for v in s.get('vdm', ()) for d in v['draws']),
                    scene_details=[dict(index=s['index'], frame=s['frame'], clip=s.get('clip'),
                                        targets=[dict(width=r['width'], height=r['height']) for r in s['render_targets']],
                                        programs=len(s['programs']), memory_ranges=len(s['memory']),
                                        indexed_draws=sum(len(v['draws']) for v in s.get('vdm', [])),
                                        vdm_terminated=bool(s.get('vdm')) and all(v['terminated'] for v in s['vdm']),
                                        vdm_errors=[v['error'] for v in s.get('vdm', []) if 'error' in v]) for s in scenes])

    def extract(self, directory, programs=False):
        directory.mkdir(parents=True, exist_ok=True)
        manifest = []
        if programs:
            for scene, program, blob in self.program_blobs:
                name = f'scene-{scene:03d}-{int(program["program_cpu_address"], 16):08x}-{program["gxp"]["stage"]}.gxp'
                (directory / name).write_bytes(blob)
                manifest.append(dict(file=name, scene=scene, cpu_address=program['program_cpu_address'],
                                     **program['gxp']))
        else:
            for scene in self.document['scenes']:
                for record in scene['memory']:
                    name = f'scene-{scene["index"]:03d}-{int(record["cpu_start"], 16):08x}.bin'
                    offset, size = record['data_offset'], record['bytes']
                    (directory / name).write_bytes(self.data[offset:offset + size])
                    manifest.append(dict(file=name, scene=scene['index'], cpu_start=record['cpu_start'],
                                         cpu_end_exclusive=record['cpu_end_exclusive'], bytes=size,
                                         sha256=record['sha256']))
        (directory / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')


def resource_address(value):
    prefix, _, value = value.rpartition(':') if ':' in value else ('', '', value)
    result = int(value, 0)
    if prefix not in ('', 'cpu') or not 0 <= result <= 0xffffffff:
        raise argparse.ArgumentTypeError('expected a 32-bit GPU address or cpu:ADDRESS')
    return result, 'cpu_address' if prefix == 'cpu' else 'gpu_address'


def texture_display_range(value):
    try:
        low, high = map(float, value.split(':'))
        if 0 <= low <= high <= 1:
            return low, high
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('Expected LOW:HIGH with 0 <= LOW <= HIGH <= 1')


def surface_display_range(value):
    return 'auto' if value == 'auto' else texture_display_range(value)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--frame', type=lambda text: int(text, 0), metavar='ID',
                        help='analyze one native frame, numbering its scenes from zero')
    parser.add_argument('--json', type=Path, help='write decoded container, memory map and draws')
    parser.add_argument('--extract-memory', type=Path, metavar='DIR')
    parser.add_argument('--extract-programs', type=Path, metavar='DIR')
    cg_mode = parser.add_mutually_exclusive_group()
    cg_mode.add_argument('--cg-cache', type=Path, action='append', metavar='DIR',
                         help='search for compiler-named SDBs by GUID suffix')
    cg_mode.add_argument('--cg-local', type=Path, action='append', metavar='DIR',
                         help='search explicitly named SDBs by their embedded GUIDs')
    parser.add_argument('--cg-associations', type=Path, metavar='FILE',
                        help='write per-program Cg source association results')
    parser.add_argument('--cg-cache-limit', type=int, metavar='BYTES',
                        help='warn when scanned SDBs exceed 80 percent of this capacity')
    parser.add_argument('--extract-resources', type=Path, metavar='DIR',
                        help='extract captured surfaces, texture levels, vertex, uniform and index bytes')
    preview = parser.add_mutually_exclusive_group()
    preview.add_argument('--texture-png', action='store_true',
                         help='also decode supported textures and surfaces into PNGs')
    preview.add_argument('--texture-format', choices=('png', 'bmp', 'gif', 'jpeg'),
                         help='export texture previews in the selected format and surfaces as PNG')
    parser.add_argument('--texture-flip-x', action='store_true', help='mirror exported texture pixels left to right')
    parser.add_argument('--texture-flip-y', action='store_true', help='mirror exported texture pixels top to bottom')
    parser.add_argument('--texture-range', type=texture_display_range, metavar='LOW:HIGH',
                        help='normalize decoded texture RGB to the selected display range')
    parser.add_argument('--depth-range', type=surface_display_range, metavar='LOW:HIGH|auto',
                        help='use the Razor depth preview and an explicit or captured display range')
    parser.add_argument('--stencil-range', type=surface_display_range, metavar='LOW:HIGH|auto',
                        help='use the Razor stencil preview and an explicit or captured display range')
    parser.add_argument('--texture-decoder', type=Path, metavar='FILE',
                        help='use the compiled PowerVR decoder for PVRTC and ETC previews')
    resources = parser.add_mutually_exclusive_group()
    resources.add_argument('--resource', type=resource_address, metavar='[cpu:]ADDRESS',
                           help='show resources covering the address, overlapping ranges and draws using them')
    resources.add_argument('--draw-resources', nargs=2, type=int, metavar=('STREAM', 'DRAW'),
                           help='show captured resource bindings for a draw in one scene')
    resources.add_argument('--draw-state', nargs=2, type=int, metavar=('STREAM', 'DRAW'),
                           help='show effective pipeline state and differences for a captured draw')
    parser.add_argument('--scene', type=int, metavar='INDEX', help='select a scene for resources, draws or vertex CSV')
    parser.add_argument('--api-json', type=Path, metavar='FILE',
                        help='write the GXM API view reconstructed from captured commands')
    parser.add_argument('--api-csv', type=Path, metavar='FILE', help='export the reconstructed GXM API call table')
    parser.add_argument('--api-sdk-vertex-streams', action='store_true',
                        help='add first-frame stock vertex-stream IDs to the API report and usage to API JSON')
    parser.add_argument('--api-sdk-program-resources', action='store_true',
                        help='add first-frame stock GXM program IDs to API rows and usage to API JSON')
    parser.add_argument('--api-sdk-index-buffers', action='store_true',
                        help='add first-frame stock index-buffer IDs to API rows and usage to API JSON')
    parser.add_argument('--api-sdk-texture-usage', action='store_true',
                        help='add first-frame stock texture set/use IDs to API draw rows and usage to API JSON')
    parser.add_argument('--api-sdk-pds-resources', action='store_true',
                        help='add first-frame stock PDS and compiled USSE resources with draw references to API JSON')
    parser.add_argument('--vdm-csv', type=Path, metavar='FILE', help='export VDM commands and their original words')
    parser.add_argument('--vdm-csv-sdk-text', action='store_true',
                        help='add stock VDM command captions and scalar fields to the CSV')
    parser.add_argument('--vdm-csv-sdk-fields', action='store_true',
                        help='add ordered stock VDM fields, state block children and resource references')
    parser.add_argument('--texture-csv', type=Path, metavar='FILE', help='export captured texture table properties')
    texture_layout = parser.add_mutually_exclusive_group()
    texture_layout.add_argument('--texture-csv-sdk-views', action='store_true',
                                help='include native texel and palette storage view extents in the texture CSV')
    texture_layout.add_argument('--texture-csv-sdk-resources', action='store_true',
                                help='export first-frame SDK texture IDs when its complete feed can be decoded')
    texture_layout.add_argument('--texture-csv-sdk-browser', choices=('en', 'ja'),
                                help='write first-frame stock Texture Browser CSV in resource order')
    parser.add_argument('--surface-csv', type=Path, metavar='FILE', help='export scene, render target and surface properties')
    surface_layout = parser.add_mutually_exclusive_group()
    surface_layout.add_argument('--surface-csv-sdk-targets', action='store_true',
                                help='add the SDK render-target detail columns to the surface CSV')
    surface_layout.add_argument('--surface-csv-sdk-colors', action='store_true',
                                help='export color surface instances in SDK resource and instance order')
    surface_layout.add_argument('--surface-csv-sdk-aspects', action='store_true',
                                help='export depth, stencil and mask views in SDK resource and instance order')
    parser.add_argument('--vertex-elements', action='store_true',
                        help='include typed vertex stream elements in the API JSON')
    parser.add_argument('--vertex-stream-csv', type=Path, metavar='FILE',
                        help='export captured vertex stream elements by scene and draw')
    parser.add_argument('--vertex-csv-stream', nargs=3, type=int, metavar=('VDM', 'DRAW', 'STREAM'),
                        help='use SDK table columns for one vertex stream in the selected scene')
    parser.add_argument('--vertex-mode', choices=('normalized', 'standard', 'hex'),
                        help='show normalized, standard or raw hexadecimal vertex elements')
    parser.add_argument('--vdm-limit', type=int, default=65536, help='maximum commands per stream; 0 disables VDM')
    args = parser.parse_args()
    preview_requested = args.texture_png or args.texture_format is not None
    if preview_requested and not args.extract_resources:
        parser.error('Texture previews require --extract-resources')
    if (args.texture_decoder or args.texture_flip_x or args.texture_flip_y or args.texture_range or
            args.depth_range or args.stencil_range) and not preview_requested:
        parser.error('Preview options require --texture-png or --texture-format')
    if args.vdm_limit < 0:
        parser.error('--vdm-limit must be nonnegative')
    if args.scene is not None and all(option is None for option in (args.resource, args.draw_resources, args.draw_state,
                                                                   args.vertex_csv_stream)):
        parser.error('--scene requires a resource, draw or vertex CSV selection')
    if args.vertex_csv_stream is not None and (not args.vertex_stream_csv or
                                               min(args.scene or 0, *args.vertex_csv_stream) < 0):
        parser.error('--vertex-csv-stream requires --vertex-stream-csv and nonnegative selection indices')
    if args.vertex_elements and not (args.api_json or args.api_csv):
        parser.error('--vertex-elements requires --api-json or --api-csv')
    if args.api_sdk_vertex_streams and not (args.api_json or args.api_csv):
        parser.error('--api-sdk-vertex-streams requires --api-json or --api-csv')
    if args.api_sdk_program_resources and not (args.api_json or args.api_csv):
        parser.error('--api-sdk-program-resources requires --api-json or --api-csv')
    if args.api_sdk_index_buffers and not (args.api_json or args.api_csv):
        parser.error('--api-sdk-index-buffers requires --api-json or --api-csv')
    if args.api_sdk_texture_usage and not (args.api_json or args.api_csv):
        parser.error('--api-sdk-texture-usage requires --api-json or --api-csv')
    if args.api_sdk_pds_resources and not args.api_json:
        parser.error('--api-sdk-pds-resources requires --api-json')
    if args.vertex_mode is not None and not (args.vertex_elements or args.vertex_stream_csv):
        parser.error('--vertex-mode requires --vertex-elements or --vertex-stream-csv')
    if (args.vdm_csv_sdk_text or args.vdm_csv_sdk_fields) and args.vdm_csv is None:
        parser.error('VDM CSV format options require --vdm-csv')
    if args.texture_csv_sdk_views and args.texture_csv is None:
        parser.error('--texture-csv-sdk-views requires --texture-csv')
    if args.texture_csv_sdk_resources and args.texture_csv is None:
        parser.error('--texture-csv-sdk-resources requires --texture-csv')
    if args.texture_csv_sdk_browser and args.texture_csv is None:
        parser.error('--texture-csv-sdk-browser requires --texture-csv')
    sdk_texture_csv = args.texture_csv_sdk_resources or args.texture_csv_sdk_browser
    if args.surface_csv_sdk_targets and args.surface_csv is None:
        parser.error('--surface-csv-sdk-targets requires --surface-csv')
    if args.surface_csv_sdk_colors and args.surface_csv is None:
        parser.error('--surface-csv-sdk-colors requires --surface-csv')
    if args.surface_csv_sdk_aspects and args.surface_csv is None:
        parser.error('--surface-csv-sdk-aspects requires --surface-csv')
    if bool(args.cg_associations) != bool(args.cg_cache or args.cg_local):
        parser.error('--cg-associations requires --cg-cache or --cg-local and vice versa')
    if args.cg_cache_limit is not None and (args.cg_cache_limit <= 0 or not args.cg_associations):
        parser.error('--cg-cache-limit requires --cg-associations and a positive byte limit')
    if args.vdm_limit == 0 and (args.resource or args.draw_resources or args.draw_state or args.api_json or args.api_csv or
                                args.vdm_csv or args.texture_csv or args.vertex_stream_csv):
        parser.error('Resource queries and API, VDM, texture and vertex tables require VDM decoding')
    try:
        data = args.capture.read_bytes()
        embedded = data.startswith(b'rzrA')
        if embedded:
            from rzr import Document
            data = Document(data).sgx()
        # Allow the stock warning boundaries only on the SDK browser exports.
        sdk_resource_rows = any((args.api_sdk_vertex_streams, args.api_sdk_program_resources,
                                 args.api_sdk_index_buffers, args.api_sdk_texture_usage))
        sdk_resource_api = sdk_resource_rows or args.api_sdk_pds_resources
        sdk_browser_only = (
            (sdk_resource_api or sdk_texture_csv)
            and (sdk_resource_api or not args.api_json)
            and (sdk_resource_rows or not args.api_csv)
            and (sdk_texture_csv or not args.texture_csv)
            and not any((args.json, args.resource is not None, args.draw_resources, args.draw_state,
                         args.vdm_csv, args.surface_csv, args.vertex_stream_csv, args.vertex_elements,
                         args.extract_memory, args.extract_programs, args.extract_resources, args.cg_associations))
        )
        capture = Capture(data, args.vdm_limit, allow_missing_file_footer=sdk_browser_only and not embedded,
                          frame=args.frame)
        report = capture.document['summary']
        if capture.missing_file_footer:
            report['missing_file_footer'] = True
            noun = 'scene' if len(capture.document['scenes']) == 1 else 'scenes'
            print(f'Warning: SGX file footer missing; reporting the captured {noun} only', file=sys.stderr)
        if capture.missing_scene_footer:
            report['missing_scene_footer'] = True
        if args.resource is not None:
            report = capture.resource_query(*args.resource, scene_index=args.scene)
            capture.document['resource_query'] = report
        elif args.draw_resources is not None:
            report = capture.draw_resource_query(args.scene if args.scene is not None else 0, *args.draw_resources)
            capture.document['draw_resource_query'] = report
        elif args.draw_state is not None:
            from sgx_api import draw_pipeline_state, draw_program_references

            scene_index = args.scene if args.scene is not None else 0
            stream, draw = args.draw_state
            scene, vdm = capture.select_draw_stream(capture.document, scene_index, stream, draw)
            programs, _ = draw_program_references(capture, scene, vdm, vdm['draws'][draw])
            vertex = next((program for program in programs if program['stage'] == 'vertex'), None)
            report = dict(scene=scene_index, frame=scene['frame'], stream=stream, draw=draw,
                          **draw_pipeline_state(vdm, draw, vertex_program=vertex))
            capture.document['draw_state_query'] = report
        print(json.dumps(report, indent=2))
        if args.json:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(json.dumps(capture.document, indent=2, allow_nan=False) + '\n')
        if args.api_json or args.api_csv or args.vertex_stream_csv:
            from sgx_api import VERTEX_STREAM_FIELDS, api_view, sdk_vertex_stream_rows, vertex_stream_rows

            mode = args.vertex_mode or 'normalized'
            sdk_hex = args.vertex_csv_stream and mode == 'hex'
            api_mode = 'normalized' if sdk_hex and not args.vertex_elements else mode
            api = api_view(capture, include_vertices=bool(args.vertex_elements or args.vertex_stream_csv),
                           vertex_mode=api_mode, sdk_vertex_streams=args.api_sdk_vertex_streams,
                           sdk_program_resources=args.api_sdk_program_resources,
                           sdk_index_buffers=args.api_sdk_index_buffers, sdk_texture_usage=args.api_sdk_texture_usage)
            if capture.missing_file_footer:
                api['missing_file_footer'] = True
            if capture.missing_scene_footer:
                api['missing_scene_footer'] = True
            if 'unattributed_jobs' in capture.document:
                api['unattributed_job_count'] = len(capture.document['unattributed_jobs'])
            if args.api_sdk_pds_resources:
                from sgx_pds_usage import native_pds_report

                api['sdk_pds_resources'] = native_pds_report(capture, first_frame_only=True)
            if args.api_json:
                with args.api_json.open('x') as stream:
                    stream.write(json.dumps(api, indent=2, allow_nan=False) + '\n')
            if args.api_csv:
                write_table(args.api_csv, ('frame', 'scene', 'stream', 'draw', 'call', 'vdm_cpu_address',
                                           'arguments', 'details'), api_rows(api))
            if args.vertex_stream_csv:
                if args.vertex_csv_stream:
                    source = api_view(capture, include_vertices=True) if sdk_hex and api_mode == 'hex' else api
                    rows = sdk_vertex_stream_rows(source, args.scene or 0, *args.vertex_csv_stream, mode)
                    header = next(rows)
                    with args.vertex_stream_csv.open('x', encoding='utf-8', newline='') as stream:
                        writer = csv.writer(stream)
                        writer.writerow(header)
                        writer.writerows(rows)
                else:
                    write_table(args.vertex_stream_csv, VERTEX_STREAM_FIELDS, vertex_stream_rows(api))
        scenes = capture.document['scenes']
        if args.vdm_csv:
            fields = ('frame', 'scene', 'stream', 'draw', 'command', 'cpu_address', 'words', 'details')
            if args.vdm_csv_sdk_text:
                fields += ('vdm_text',)
            sdk_fields = None
            if args.vdm_csv_sdk_fields:
                from sgx_vdm_view import sdk_vdm_field_report

                fields += ('sdk_fields',)
                sdk_fields = sdk_vdm_field_report(capture)
            write_table(args.vdm_csv, fields, vdm_rows(scenes, sdk_text=args.vdm_csv_sdk_text, sdk_fields=sdk_fields))
        if sdk_texture_csv:
            from sgx_memory_feed import memory_feed

            stages, textures, _ = memory_feed(capture, first_frame_only=True)
            frame = scenes[0]['frame']
            if args.texture_csv_sdk_browser:
                write_sdk_texture_browser_csv(args.texture_csv, frame, stages, textures, args.texture_csv_sdk_browser)
            else:
                rows = sdk_texture_resource_rows(frame, stages, textures)
                write_table(args.texture_csv, SDK_TEXTURE_RESOURCE_FIELDS, rows)
        elif args.texture_csv:
            fields = ('frame', 'scene', 'stream', 'texture', 'gpu_address', 'width', 'height',
                      'layout', 'format', 'format_name', 'faces', 'mip_levels', 'bytes', 'details')
            if args.texture_csv_sdk_views:
                fields += SDK_TEXTURE_VIEW_FIELDS
            write_table(args.texture_csv, fields, texture_rows(scenes, sdk_views=args.texture_csv_sdk_views))
        if args.surface_csv_sdk_colors:
            write_table(args.surface_csv, SDK_COLOR_SURFACE_FIELDS, sdk_color_surface_rows(scenes))
        elif args.surface_csv_sdk_aspects:
            write_table(args.surface_csv, SDK_DEPTH_SURFACE_FIELDS, sdk_depth_surface_rows(scenes))
        elif args.surface_csv:
            fields = ('frame', 'scene', 'kind', 'offset', 'width', 'height', 'gpu_address',
                      'layout', 'format', 'bytes', 'details')
            sections = None
            if args.surface_csv_sdk_targets:
                fields += SDK_RENDER_TARGET_FIELDS
                sections = capture.document['sections']
            write_table(args.surface_csv, fields,
                        surface_rows(scenes, ('color_surface', 'color_surface_binding', *DEPTH_RESOURCES),
                                     sdk_target_sections=sections))
        if args.extract_memory:
            capture.extract(args.extract_memory)
        if args.extract_programs:
            capture.extract(args.extract_programs, programs=True)
        if args.cg_associations:
            from shader_debug import snapshot_associations

            paths = [args.capture.parent / directory for directory in (args.cg_cache or args.cg_local)]
            associations = snapshot_associations(capture, paths, local=bool(args.cg_local),
                                                 cache_limit=args.cg_cache_limit)
            with args.cg_associations.open('x', encoding='utf-8') as stream:
                json.dump(associations, stream, indent=2)
                stream.write('\n')
            if associations['cache'].get('exceeds_80_percent'):
                cache = associations['cache']
                print(f'Cg source cache uses {cache["bytes"]} of {cache["limit_bytes"]} bytes, '
                      'above 80% capacity', file=sys.stderr)
        if args.extract_resources:
            decoder = args.texture_decoder.resolve() if args.texture_decoder else None
            capture.extract_resources(args.extract_resources, with_texture_png=args.texture_png,
                                      texture_decoder=decoder, texture_format=args.texture_format,
                                      flip_x=args.texture_flip_x, flip_y=args.texture_flip_y,
                                      display_range=args.texture_range, depth_range=args.depth_range,
                                      stencil_range=args.stencil_range)
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
