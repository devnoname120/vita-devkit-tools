"""Stock VDM command view cells and model-backed resource references."""

from sgx_api import native_vertex_stream_report
from sgx_capture import Memory
from sgx_memory_feed import END_SCENE_PDS, memory_feed
from sgx_memory_versions import memory_version_keys
from sgx_pds import fragment_pds_bindings, pds_binding, read_program
from sgx_program_usage import native_program_report
from sgx_resources import resolve_native_index_lists
from sgx_tables import sdk_vdm_text


def native_vdm_references(capture):
    """Resolve the native index-buffer, stream and program cells for VDM."""
    index_lists, vertex_states, fragment_states = {}, {}, {}

    def receive_index(command, address, count, width, selector):
        index_lists[id(command)] = address, count, width, selector

    def receive_vertex(command, program):
        vertex_states[id(command)] = program

    def receive_fragment(command, programs):
        fragment_states[id(command)] = programs[0]

    stages, _, _ = memory_feed(capture, vertex_state_sink=receive_vertex, index_list_sink=receive_index,
                               fragment_program_sink=receive_fragment)
    versions = memory_version_keys(stages)
    vertex_streams, _ = native_vertex_stream_report(capture)

    indices, _ = resolve_native_index_lists(versions, index_lists)

    by_program = {}
    for resource in native_program_report(capture)['resources']:
        for role in ('primary', 'secondary'):
            row = resource[role]
            memory = row['memory_version']
            key = (resource['stage'], int(row['gpu_address'], 16), row['program_extent'], row['texture_inputs'],
                   (int(memory['cpu_address'], 16), memory['bytes'], tuple(memory['versions'])))
            by_program.setdefault(key, resource['resource_id'])

    def program_ids(states, shader_stage):
        result = {}
        for command, program in states.items():
            if program is None:
                continue
            gpu, extent, inputs, _, (stage, request) = program
            key = shader_stage, gpu, extent, inputs, versions[stage][request]
            if key in by_program:
                result[command] = by_program[key]
        return result

    return indices, vertex_streams, program_ids(vertex_states, 'vertex'), program_ids(fragment_states, 'fragment')


def state_block(command, memory):
    if 'mte_update' in command:
        return True
    if int(command['words'][1], 16) != 0x1a022201:
        return False
    try:
        _, instructions = read_program(memory, *pds_binding(command))
    except ValueError:
        return False
    return tuple(instructions) == END_SCENE_PDS


def resource_cell(kind, index, fallback=None):
    if index is not None:
        return dict(resource_type=kind, resource_index=index)
    if fallback:
        return dict(text=fallback)
    return dict(resource_type=kind, unresolved=True)


def command_fields(command, memory, index_buffer, streams, vertex, fragment, *, resources_known):
    """Build ordered stock cells, retaining unknown values explicitly."""
    kind = command['kind']
    scalar = list(sdk_vdm_text(command))
    if kind == 'indexed_draw':
        rows = [dict(text=value) for value in scalar[:3]]
        rows.append(resource_cell(17, index_buffer))
        if streams is None and not resources_known:
            rows.append(resource_cell(16, None))
        else:
            rows.extend(resource_cell(16, stream['resource_id']) for stream in streams or ())
        for value in scalar[3:]:
            row = dict(text=value)
            if value.startswith('Input Vertex Size'):
                row['comment'] = '// PA Register Count, 16-Byte Aligned'
            elif value.startswith('Output Vertex Size'):
                row['comment'] = '// 16-Byte Aligned'
            rows.append(row)
        return rows
    if kind == 'pds_state':
        rows = [dict(text=scalar[0], comment=scalar[1]), dict(text=scalar[2])]
        if not command['mte_emit']:
            fallback = 'Vertex State Program' if resources_known else None
            rows.append(resource_cell(19, vertex, fallback))
        elif state_block(command, memory):
            children = [dict(text='State Block')]
            if words := command.get('mte_update', {}).get('fragment_pds'):
                bindings = fragment_pds_bindings(int(word, 16) for word in words)
                if all(address for address, _ in bindings):
                    fallback = 'Unknown Fragment Program' if resources_known else None
                    children.append(resource_cell(18, fragment, fallback))
            rows.append(dict(text='State Block', children=children))
        else:
            rows.append(dict(field='state_block', unresolved=True))
        return rows
    return [dict(text=value) for value in scalar] or [dict(field='command', unresolved=True)]


def sdk_vdm_field_report(capture):
    """Return cells for every command, including a reason for unresolved resources."""
    error = None
    try:
        indices, streams, vertex, fragment = native_vdm_references(capture)
    except ValueError as unavailable:
        indices, streams, vertex, fragment = {}, {}, {}, {}
        error = str(unavailable)
    report = {}
    for scene in capture.document['scenes']:
        memory = Memory(capture.data, scene)
        scene_index = scene['index']
        for stream in scene.get('vdm', ()):
            for command in stream['commands']:
                identity = id(command)
                rows = command_fields(command, memory, indices.get(identity),
                                      streams.get(scene_index, {}).get(command.get('draw_index')),
                                      vertex.get(identity), fragment.get(identity), resources_known=error is None)
                report[identity] = dict(rows=rows)
                if error and command['kind'] in ('indexed_draw', 'pds_state'):
                    report[identity]['resource_error'] = error
    return report
