"""Generate a native Razor vertex-output experiment for a captured draw."""
import struct

from geometry import vertex_output_layout
from rep import PATCHES
from sgx_pds import read_program, vertex_id_outputs
from usse import INSTRUCTION, captured_program, is_absolute_branch, is_phase, phase_target, vertex_output_stores


PROGRAM_TRAILER = 0xdeadc0de
VERTEX_TRAILER = 0xa50c0001


def patches_in(image, handle, start, size):
    return [(offset - start, PATCHES[operation], source, source_offset)
            for (dest, offset, operation), (source, source_offset) in image.patches.items()
            if dest == handle and start <= offset < start + size]


def shader_program(data, entry, programs):
    start, end, trailer = captured_program(data, entry)
    if trailer is not None:
        magic, source, program, kind = struct.unpack_from('<4I', data, end)
        if magic == PROGRAM_TRAILER and kind == VERTEX_TRAILER and source == program:
            metadata = programs.get(program)
            if metadata is not None and metadata.get('gxp', {}).get('stage') == 'vertex':
                return data[start:end], start, metadata
    raise ValueError('No compiled vertex shader trailer with matching GXP metadata')


def verify_control_flow(shader, patches):
    """The appended code occupies the address of the original final instruction."""
    _, high = INSTRUCTION.unpack_from(shader, len(shader) - INSTRUCTION.size)
    if is_phase(high) or not high & 0x40000:
        raise ValueError('Vertex shader has no terminal instruction to follow the output stores')
    target_patches = {offset for offset, kind, _, _ in patches if kind == 'usse_phas'}
    for index, (low, high) in enumerate(INSTRUCTION.iter_unpack(shader)):
        if is_absolute_branch(high) or (is_phase(high) and phase_target(low, high) is not None):
            if index * INSTRUCTION.size not in target_patches:
                raise ValueError('Vertex shader contains an absolute target without a verified relocation')
        elif high & 0xf8700000 == 0xf8000000:
            op = (high >> 6) & 7
            if op == 1:  # PC-relative USSE branch.
                offset = low & 0xfffff
                if offset & 0x80000:
                    offset -= 0x100000
                if not 0 <= index + offset < len(shader) // INSTRUCTION.size:
                    raise ValueError('Vertex shader branches outside its captured code')
            elif op in (2, 3, 4):
                raise ValueError('Vertex shader contains an unresolved indirect branch')


def instrument_vertex_draw(image, memory, programs, draw, vdm, pds_handle, pds_offset):
    """Clone a draw's PDS and USSE so other draws retain their original shaders."""
    if 2 not in draw['slots']:
        raise ValueError('Vertex output requires a VDM index control word')
    first, last, instances, stride, result_bytes = vertex_output_layout(draw)

    data_size = draw['data_bytes']
    pds_patches = patches_in(image, pds_handle, pds_offset, data_size)
    launches = [patch for patch in pds_patches if patch[1] == 'pds_doutu']
    if len(launches) != 1:
        raise ValueError('Vertex output requires one resolved USSE launch')
    launch_offset, _, shader_handle, shader_offset = launches[0]
    shader, shader_start, metadata = shader_program(image.allocations[shader_handle].data, shader_offset, programs)
    shader_patches = patches_in(image, shader_handle, shader_start, len(shader))
    verify_control_flow(shader, shader_patches)

    # SDK 10422310 reserves PA slots above the GXP inputs and updates DMS.
    instance_pa = max(4, metadata['primary_registers'])
    vertex_pa = instance_pa + 1
    temps = (metadata['temporary_registers'] + 1) & ~1
    required_words = (vertex_pa + 1 + 3 + temps) & ~3
    if not 0 < required_words <= 0x3fc:
        raise ValueError('Vertex output register budget exceeds the VDM field')

    output_words = draw['output_register_words']
    stores, limm_offset = vertex_output_stores(instance_pa, vertex_pa, last + 1, output_words)
    if len(shader) + len(stores) > 0x4000:
        raise ValueError('Instrumented shader exceeds one native USSE allocation')
    terminal = len(shader) - INSTRUCTION.size

    constants, instructions = read_program(memory, int(draw['pds_gpu_address'], 16), data_size)
    pds, new_data_size, launch = vertex_id_outputs(constants, instructions, instance_pa, vertex_pa)
    if launch != launch_offset:
        raise ValueError('PDS launch slot disagrees with the recorded USSE relocation')

    result = image.reserve(result_bytes, 4, 0)
    code = image.allocation(shader[:terminal] + stores + shader[terminal:], 16, 2)
    for offset, kind, source, source_offset in shader_patches:
        if kind == 'usse_phas':
            source_offset -= shader_start
            if source != shader_handle or not 0 <= source_offset <= terminal:
                raise ValueError('Instrumented USSE target lies outside the copied shader')
            source = code
        if offset >= terminal:
            offset += len(stores)
        image.fixup(code, offset, kind, source, source_offset)
    # USSE address arithmetic and the native relocation both wrap at 32 bits.
    address_bias = (first * stride) & 0xffffffff
    image.fixup(code, terminal + limm_offset, 'usse_mov32', result, -address_bias)
    new_pds = image.allocation(pds, 16, 0)
    for offset, kind, source, source_offset in pds_patches:
        if kind == 'pds_doutu':
            source, source_offset = code, shader_offset - shader_start
        image.fixup(new_pds, offset, kind, source, source_offset)

    # The Windows replay writer gives the experiment two instances per task
    # and two per output partition (both counts are encoded minus one).
    for slot in (2, 4):
        index = draw['slots'].index(slot)
        vdm[index] = (vdm[index] & 0x0fffffff) | 0x10000000
    control = draw['slots'].index(5)
    vdm[control] = (vdm[control] & ~0x1fe1f) | (required_words << 7) | (new_data_size // 16)
    return new_pds, dict(handle=result, bytes=result_bytes, stride_bytes=stride,
                         first_vertex=first, last_vertex=last, instances=instances,
                         gxp_cpu_address=metadata['program_cpu_address'])
