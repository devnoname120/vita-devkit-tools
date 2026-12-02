"""Build an API view from captured SGX commands, as the SDK does in 10435140."""
from collections import defaultdict
import struct

from sgx_depth import DEPTH_RESOURCES
from sgx_pds import MTE_FIELDS, decode_mte_field, fragment_pds_bindings, hex32, pds_binding
from sgx_uniforms import CapturedUniforms
from sgx_vertices import (sdk_vertex_stream_key, vertex_elements, vertex_stream_identity,
                          vertex_stream_resources, vertex_unpack_code)
from shader_perf import CapturedShaders


ISP_PROPERTIES = {
    'depth_func': 'DepthFunc',
    'depth_write': 'DepthWriteEnable',
    'fragment_enabled': 'FragmentProgramEnable',
    'polygon_mode': 'PolygonMode',
    'include_line_end': 'LineFillLastPixelEnable',
    'point_line_width': 'PointLineWidth',
    'stencil_reference': 'StencilRef',
    'visibility_test': 'VisibilityTestEnable',
    'visibility_op': 'VisibilityTestOp',
}


def state_calls(update, state=None):
    """Map verified MTE state fields to the libgxm setters they represent."""
    if state is None:
        state = update
    for face in ('front', 'back'):
        prefix = 'sceGxmSet' + face.title()
        isp = update.get(face + '_isp_decoded', {})
        for field, setter in ISP_PROPERTIES.items():
            if field in isp:
                yield prefix + setter, {field: isp[field]}
        if face == 'front' and 'two_sided' in isp:
            yield 'sceGxmSetTwoSidedEnable', {'enable': isp['two_sided']}
        stencil = update.get(face + '_stencil_decoded')
        if stencil is not None:
            yield prefix + 'StencilFunc', stencil
        bias = update.get(face + '_bias_decoded')
        if bias is not None:
            yield prefix + 'DepthBias', {'units': bias['units'], 'slope': bias['slope']}
        if isp or bias is not None:
            high = state.get(face + '_isp_decoded', {}).get('visibility_index_high')
            low = state.get(face + '_bias_decoded', {}).get('visibility_index_low')
            if high is not None and low is not None:
                yield prefix + 'VisibilityTestIndex', {'index': high | low}
    cull = update.get('cull_decoded', {})
    for field, setter in (('mode', 'CullMode'), ('viewport_enable', 'ViewportEnable'),
                          ('w_clamp', 'WClampEnable'), ('w_buffer', 'WBufferEnable')):
        if field in cull:
            yield 'sceGxmSet' + setter, {field: cull[field]}
    if region := update.get('region_clip_decoded'):
        # Razor's text view reconstructs pixel bounds from whole 32-pixel
        # tiles and prints OUTSIDE for each nonzero mode in this field.
        mode = 'SCE_GXM_REGION_CLIP_OUTSIDE' if region['mode_code'] else 'SCE_GXM_REGION_CLIP_NONE'
        yield 'sceGxmSetRegionClip', dict(captured_tile_bounds=region, mode=mode,
                                          x_min=32 * region['x_min_tile'], y_min=32 * region['y_min_tile'],
                                          x_max=32 * region['x_max_tile'] + 31, y_max=32 * region['y_max_tile'] + 31)
    if 'viewport_floats' in update:
        values = update['viewport_floats']
        names = ('x_offset', 'x_scale', 'y_offset', 'y_scale', 'z_offset', 'z_scale')
        yield 'sceGxmSetViewport', dict(zip(names, values), values_in_hardware_order=values)
    if 'w_clamp_floats' in update:
        yield 'sceGxmSetWClampValue', {'clamp_value': update['w_clamp_floats'][0]}


def indexed_call(draw):
    # SDK 10458870 selects instancing from the nonzero index wrap
    # and the precomputed variant from bit zero of the second VDM word.
    precomputed = bool(int(draw['words'][1], 16) & 1)
    wrap = draw['index_wrap']
    if precomputed:
        api = 'sceGxmDrawPrecomputedInstanced' if wrap else 'sceGxmDrawPrecomputed'
    else:
        api = 'sceGxmDrawInstanced' if wrap else 'sceGxmDraw'
    args = dict(primitive=draw['primitive'], index_bits=draw['index_bits'],
                index_gpu_address=draw['index_gpu_address'], index_count=draw['count'], index_wrap=wrap)
    if wrap:
        args.update(indices_per_instance=wrap, instances=(draw['count'] + wrap - 1) // wrap)
    return api, args


def draw_programs(shaders, draw, vertex_primary, vertex_secondary, issues):
    stages = [('Vertex', vertex_primary, vertex_secondary)]
    fragment = draw.get('pipeline_state', {}).get('fragment_pds')
    if fragment is not None:
        secondary, primary = fragment_pds_bindings(int(word, 16) for word in fragment)
        stages.append(('Fragment', primary, secondary))
    for stage, primary, secondary in stages:
        try:
            launch = shaders.launch(primary)
            if launch is not None:
                info, code, identity = shaders.program(launch)
                program = shaders.metadata.get(identity[0]) if identity else None
                if program and program.get('gxp', {}).get('stage', stage.lower()) != stage.lower():
                    raise ValueError('Compiled shader stage disagrees with its captured GXP')
                yield stage, info, code, program, secondary[0]
        except ValueError as error:
            issue = dict(vdm_cpu_address=draw['cpu_address'], stage=stage.lower(), reason=str(error))
            issues.append(issue)


def vertex_bindings(command, primary, secondary):
    if command['kind'] == 'pds_state' and not command.get('mte_emit'):
        binding = pds_binding(command)
        return (primary, binding) if command.get('secondary') else (binding, secondary)
    if command['kind'] == 'indexed_draw' and 'pds_gpu_address' in command:
        return pds_binding(command), secondary
    return primary, secondary


def draw_program_references(capture, scene, stream, draw):
    primary = secondary = (0, 0)
    for command in stream['commands']:
        primary, secondary = vertex_bindings(command, primary, secondary)
        if command is draw:
            break
    shaders = CapturedShaders(capture, scene, None)
    issues, programs = [], []
    for stage, info, code, program, _ in draw_programs(shaders, draw, primary, secondary, issues):
        row = dict(stage=stage.lower(), bytes=len(code), **info)
        if program is not None and 'gxp' in program:
            row['gxp_sha256'] = program['gxp']['sha256']
            if stage == 'Vertex' and 'vertex_output_words' in program['gxp']:
                row['vertex_output_words'] = program['gxp']['vertex_output_words']
        programs.append(row)
    return programs, issues


def draw_pipeline_state(stream, draw_index, *, vertex_program=None):
    draw = stream['draws'][draw_index]
    previous = stream['draws'][draw_index - 1]['pipeline_state'] if draw_index else {}
    current = draw['pipeline_state']
    writes = defaultdict(list)
    errors = []
    for command in stream['commands']:
        if command is draw:
            break
        if command['kind'] == 'indexed_draw':
            writes.clear()
            errors.clear()
        else:
            address = command['cpu_address']
            update = command.get('mte_update', {})
            for field, _ in MTE_FIELDS:
                if field in update:
                    writes[field].append(address)
            if 'mte_error' in command:
                errors.append(dict(vdm_cpu_address=address, reason=command['mte_error']))
    fields = []
    for field, _ in MTE_FIELDS:
        words = current.get(field)
        details = current.get(field + '_decoded', current.get(field + '_floats'))
        if field == 'texcoord_outputs' and words is not None:
            details = decode_mte_field(field, [int(words[0], 16)])
            control = int(current.get('vertex_outputs2', ['0'])[0], 16)
            for coordinate in details['coordinates']:
                if coordinate['components'] is not None:
                    scalar = 'half' if control & (1 << coordinate['index']) else 'float'
                    coordinate['stock_format'] = f"{scalar}{len(coordinate['components'])}"
        if field == 'vertex_outputs2' and words is not None:
            details = decode_mte_field(field, [int(words[0], 16)])
            if vertex_program and (source := vertex_program.get('vertex_output_words')):
                details.update(bound_gxp_cpu_address=vertex_program['gxp_cpu_address'],
                               bound_gxp_word=source[field], matches_bound_gxp=source[field] == words[0])
        fields.append(dict(field=field, defined=words is not None, words=words, decoded=details,
                           changed=words != previous.get(field), updates=writes.get(field, [])))
    primitive = {name: draw[name] for name in ('primitive', 'index_bits', 'index_gpu_address', 'count',
                                             'index_wrap', 'instances')}
    if 'output_register_words' in draw:
        primitive['output_register_words'] = draw['output_register_words']
    return dict(vdm_cpu_address=draw['cpu_address'], primitive=primitive, state=fields, decode_errors=errors)


def api_stream(shaders, uniforms, stream, include_vertices=False, vertex_mode='normalized', *,
               sdk_vertex_streams=None):
    calls, issues, previous, textures = [], [], {}, ()
    pass_groups = []
    mte_state = {}
    last_uniforms = {}
    last_vertex_streams = None
    vertex_primary = vertex_secondary = (0, 0)

    def emit(api, args, command, draw=None, key=None):
        if key is not None:
            if previous.get(key) == args:
                return
            previous[key] = args
        row = dict(call=api, arguments=args, vdm_cpu_address=command['cpu_address'])
        if draw is not None:
            row['draw'] = draw
        if 'deferred_context_id' in command:
            row['deferred_context_id'] = command['deferred_context_id']
        calls.append(row)
        return row

    for command in stream['commands']:
        if command['kind'] == 'vertex_fence':
            emit('sceGxmVertexFence', {}, command)['before_draw'] = command['before_draw']
            continue
        stage = command.get('precomputed_state')
        if stage in ('vertex', 'fragment'):
            args = dict(pds_gpu_address=command['pds_gpu_address'], data_bytes=command['data_bytes'])
            row = emit(f'sceGxmSetPrecomputed{stage.title()}State', args, command)
            row.update(before_draw=command['before_draw'], provenance='captured_vdm_state')
        if link := command.get('context_link'):
            list_id = link['next_deferred_context_id']
            if list_id is None:
                row = emit('sceGxmEndCommandList', {}, command)
            else:
                row = emit('sceGxmExecuteCommandList', dict(command_list_id=list_id), command)
            row['before_draw'] = link['before_draw']
        elif marker := command.get('user_marker'):
            operation = marker['operation']
            args = {} if operation == 'pop' else dict(tag=marker['tag'])
            row = emit('sceGxm' + operation.title() + 'UserMarker', args, command)
            row['before_draw'] = marker['before_draw']
            row['marker_source'] = marker['source']
            if 'closed_scope' in marker:
                row['closed_scope'] = marker['closed_scope']
            if 'error' in marker:
                issues.append(dict(vdm_cpu_address=command['cpu_address'], reason=marker['error']))
        if 'mte_error' in command or 'texture_error' in command:
            issue = {key: command[key] for key in ('cpu_address', 'mte_error', 'texture_error') if key in command}
            issues.append(issue)
            previous.clear()
            textures = ()
            if sdk_vertex_streams is None:
                last_vertex_streams = None
        if 'mte_error' in command:
            mte_state.clear()
            last_uniforms.clear()
        update = command.get('mte_update', {})
        mte_state.update(update)
        for api, args in state_calls(update, mte_state):
            emit(api, args, command, key=api)
        vertex_primary, vertex_secondary = vertex_bindings(command, vertex_primary, vertex_secondary)
        if command['kind'] != 'indexed_draw':
            continue
        draw = command['draw_index']
        if command.get('vertex_fetch_error'):
            issues.append(dict(vdm_cpu_address=command['cpu_address'], reason=command['vertex_fetch_error']))
        if command.get('vertex_texture_error'):
            issues.append(dict(vdm_cpu_address=command['cpu_address'], reason=command['vertex_texture_error']))
        for binding in command.get('vertex_textures', ()):
            slot, texture = binding['slot'], binding['texture']
            args = dict(texture_index=slot, gpu_address=texture['gpu_address'], descriptor_words=texture['words'])
            emit('sceGxmSetVertexTexture', args, command, draw,
                 key=('vertex_texture', command.get('deferred_context_id'), slot))
        variables = {}
        vertices = None
        unpack_code = b''
        for stage, info, code, program, secondary in draw_programs(shaders, command, vertex_primary,
                                                                   vertex_secondary, issues):
            api = 'sceGxmSet' + stage + 'Program'
            args = {key: info[key] for key in ('gpu_address', 'gxp_cpu_address', 'link_id') if key in info}
            emit(api, args, command, draw, key=api)
            if stage == 'Vertex' and command.get('vertex_attributes'):
                unpack_code = vertex_unpack_code(info, code)
            if include_vertices and stage == 'Vertex' and command.get('vertex_attributes'):
                program_info = dict(info, parameters=program['parameters'] if program else ())
                vertices = list(vertex_elements(shaders.memory, command, program_info, code, vertex_mode))
            if program is not None:
                values = list(uniforms.values(program, secondary))
                if values:
                    variables[stage.lower()] = dict(gxp_cpu_address=program['program_cpu_address'],
                                                    secondary_pds_gpu_address=hex32(secondary),
                                                    uniforms=values)
        stages = [('Vertex', vertex_secondary[0])]
        if fragment := mte_state.get('fragment_pds'):
            secondary, _ = fragment_pds_bindings(int(word, 16) for word in fragment)
            stages.append(('Fragment', secondary[0]))
        current_uniforms = {}
        for stage, secondary in stages:
            for slot, args in uniforms.api_bindings(secondary):
                key = (stage, slot, command.get('deferred_context_id'))
                current_uniforms[key] = args
                if last_uniforms.get(key) == args:
                    continue
                if slot == 'default':
                    api = f'sceGxmReserve{stage}DefaultUniformBuffer'
                else:
                    api = f'sceGxmSet{stage}UniformBuffer'
                    args = dict(args, index=slot)
                row = emit(api, args, command, draw)
                row['provenance'] = 'captured_secondary_pds_binding'
                row['uniforms'] = [dict(value, call='sceGxmSetUniformDataF') if value['available'] else value
                                   for value in variables.get(stage.lower(), {}).get('uniforms', ())
                                   if value['buffer'] == slot]
        last_uniforms = current_uniforms
        known_slots = {binding['texture_state_index']: binding for binding in command.get('fragment_textures', ())}
        current = tuple((known_slots.get(index, {}).get('slot'), tuple(texture['words']))
                        for index, texture in enumerate(command['textures']))
        if current != textures:
            textures = current
            for index, texture in enumerate(command['textures']):
                args = dict(texture_state_index=index, gpu_address=texture['gpu_address'],
                            descriptor_words=texture['words'])
                if binding := known_slots.get(index):
                    args.update(texture_index=binding['slot'], descriptor_addresses=binding['descriptor_addresses'])
                emit('sceGxmSetFragmentTexture', args, command, draw)
        if sdk_vertex_streams is None:
            streams = vertex_stream_resources(command, unpack_code)
            identity = vertex_stream_identity(streams)
        else:
            streams = sdk_vertex_streams[draw]
            identity = tuple(resource['resource_id'] for resource in streams)
        if identity is None or identity != last_vertex_streams:
            for args in streams:
                emit('sceGxmSetVertexStream', args, command, draw)
        last_vertex_streams = identity
        api, args = indexed_call(command)
        row = emit(api, args, command, draw)
        if sdk_vertex_streams is not None:
            row['vertex_stream_resource_ids'] = list(identity)
        isp = mte_state.get('front_isp_decoded', {})
        pass_code = isp.get('pass_type_code')
        if not pass_groups or pass_groups[-1]['pass_type_code'] != pass_code:
            pass_groups.append(dict(pass_type_code=pass_code, pass_type=isp.get('pass_type'), first_draw=draw))
        pass_groups[-1]['last_draw'] = draw
        row['isp_pass_group'] = len(pass_groups) - 1
        if 'marker_stack' in command:
            row['marker_stack'] = command['marker_stack']
        if variables:
            row['shader_variables'] = variables
        if include_vertices and command.get('vertex_attributes'):
            if vertices is None:
                row['vertex_stream_error'] = 'No compiled vertex program resolved for this draw'
            else:
                row['vertex_elements'] = vertices
    if 'error' in stream:
        issues.append(dict(reason=stream['error']))
    return dict(vdm_start=stream['start_cpu_address'], complete_vdm=stream['terminated'],
                calls=calls, issues=issues, isp_pass_groups=pass_groups)


def native_vertex_stream_report(capture, *, first_frame_only=False):
    from sgx_memory_feed import memory_feed

    resources = {}
    draws = defaultdict(dict)
    references = {}

    def index_draw(memory, scene, draw, streams):
        rows = []
        for stream in streams:
            key = sdk_vertex_stream_key(memory, stream)
            ident = resources.setdefault(key, len(resources))
            rows.append(dict(stream, resource_id=ident))
            ref = references.setdefault((scene, ident), dict(scene=scene, stream=0, resource_id=ident,
                                                             set_at_draws=[], used_at_draws=[]))
            # The native index-list visitor explicitly registers each
            # bound stream and also includes it in this draw's use map.
            ref['set_at_draws'].append(draw)
            ref['used_at_draws'].append(draw)
        draws[scene][draw] = rows

    memory_feed(capture, vertex_stream_sink=index_draw, first_frame_only=first_frame_only)
    return draws, list(references.values())


def api_view(capture, include_vertices=False, *, vertex_mode='normalized', sdk_vertex_streams=False,
             sdk_program_resources=False, sdk_index_buffers=False, sdk_texture_usage=False):
    native_resource_scenes = ()
    if sdk_program_resources or sdk_index_buffers or sdk_texture_usage:
        from sgx_memory_feed import capture_scenes

        native_resource_scenes = {scene['index'] for scene in capture_scenes(capture, first_frame_only=True)}
    if sdk_vertex_streams:
        native_draws, references = native_vertex_stream_report(capture, first_frame_only=True)
    if sdk_program_resources:
        from sgx_program_usage import native_program_report

        programs = native_program_report(capture, first_frame_only=True)
    if sdk_index_buffers:
        from sgx_resources import native_index_buffer_report

        indices = native_index_buffer_report(capture, first_frame_only=True)
    if sdk_texture_usage:
        from sgx_texture_usage import native_texture_reference_report

        textures = native_texture_reference_report(capture, first_frame_only=True)
    scenes = []
    for scene in capture.document['scenes']:
        shaders = CapturedShaders(capture, scene, None)
        uniforms = CapturedUniforms(shaders.memory, scene['resources'])
        native = native_draws.get(scene['index']) if sdk_vertex_streams else None
        streams = [dict(stream=index, **api_stream(
            shaders, uniforms, stream, include_vertices, vertex_mode, sdk_vertex_streams=native))
                   for index, stream in enumerate(scene['vdm'])]
        if scene['index'] in native_resource_scenes:
            for stream in streams:
                for row in stream['calls']:
                    if 'isp_pass_group' not in row:
                        continue
                    key = scene['index'], row['draw']
                    if sdk_program_resources:
                        row['program_resource_ids'] = programs['draws'][key]
                    if sdk_index_buffers:
                        row['index_buffer_resource_id'] = indices['draws'][key]
                    if sdk_texture_usage:
                        row['texture_resource_references'] = textures['draws'][key]
        begin, end = scene_boundary_calls(scene)
        scenes.append(dict(scene=scene['index'], frame=scene['frame'], streams=streams,
                           begin=begin, end=end))
    result = dict(source='SDK-style reconstruction from SGX scene, VDM, PDS and MTE records', scenes=scenes)
    if sdk_vertex_streams:
        result['vertex_stream_resource_usage'] = references
    if sdk_program_resources:
        result['program_resources'] = programs['resources']
        result['program_resource_usage'] = programs['references']
    if sdk_index_buffers:
        result['index_buffer_resources'] = indices['resources']
        result['index_buffer_resource_usage'] = indices['references']
    if sdk_texture_usage:
        result['texture_resource_usage'] = textures['references']
    return result


def scene_boundary_calls(scene):
    resources = scene['resources']
    colors = ([row for row in resources if row['kind'] == 'color_surface_binding'] or
              [row for row in resources if row['kind'] == 'color_surface'])
    depth_stencil = dict(load=[], store=[])
    role_addresses = defaultdict(lambda: defaultdict(set))
    for row in resources:
        if row['kind'] not in DEPTH_RESOURCES:
            continue
        for role in row['roles']:
            depth_stencil[role].append(row)
            for aspect in row['aspects']:
                role_addresses[(row['offset'], aspect)][role].add(row['gpu_address'])
    # The standard GXM entry copies the same depth/stencil addresses to both
    # roles. Ex can supply two addresses for the same hardware attachment.
    separate = any(roles.get('load') and roles.get('store') and roles['load'] != roles['store']
                   for roles in role_addresses.values())
    begin = dict(call='sceGxmBeginSceneEx' if separate else 'sceGxmBeginScene',
                 sgx_section_offset=scene['begin_offset'],
                 provenance='captured_scene_state',
                 arguments=dict(render_targets=scene['render_targets'], valid_region=scene.get('clip'),
                                color_surfaces=colors, depth_stencil_load=depth_stencil['load'],
                                depth_stencil_store=depth_stencil['store']))
    terminators = [dict(stream=index, vdm_cpu_address=vdm['commands'][-1]['cpu_address'],
                        words=vdm['commands'][-1]['words'])
                   for index, vdm in enumerate(scene['vdm']) if vdm['terminated']]
    end = dict(call='sceGxmEndScene', sgx_end_offset=scene.get('end_offset'), vdm_terminators=terminators)
    return begin, end


VERTEX_STREAM_FIELDS = (
    'scene', 'vdm_stream', 'draw', 'vertex_stream', 'index_source', 'first_element', 'last_element',
    'primary_register', 'name', 'format', 'stride', 'x', 'y', 'z', 'w', 'unavailable',
)


def vertex_stream_rows(report):
    for scene in report['scenes']:
        for stream in scene['streams']:
            common = dict(scene=scene['scene'], vdm_stream=stream['stream'])
            for call in stream['calls']:
                if 'vertex_stream_error' in call:
                    yield dict(common, draw=call['draw'], unavailable=call['vertex_stream_error'])
                for attribute in call.get('vertex_elements', ()):
                    fields = {name: attribute[name] for name in
                              ('index_source', 'primary_register', 'name', 'format', 'stride')
                              if name in attribute}
                    base = dict(common, draw=call['draw'], vertex_stream=attribute['stream'], **fields)
                    if not attribute['available']:
                        yield dict(base, unavailable=attribute['reason'])
                        continue
                    for index, values in enumerate(attribute['values'], attribute['first_element']):
                        last = index if attribute['stride'] else attribute['last_element']
                        yield dict(base, first_element=index, last_element=last, **dict(zip('xyzw', values)))


def sdk_vertex_stream_rows(report, scene, stream, draw, vertex_stream, mode):
    try:
        calls = report['scenes'][scene]['streams'][stream]['calls']
    except IndexError as error:
        raise ValueError('Selected scene or VDM stream is outside the capture') from error
    command = next((row for row in calls if row.get('draw') == draw and
                    ('vertex_elements' in row or 'vertex_stream_error' in row)), None)
    if command is None:
        raise ValueError('Selected draw has no vertex stream data')
    if 'vertex_stream_error' in command:
        raise ValueError(command['vertex_stream_error'])
    attributes = [attr for attr in command['vertex_elements']
                  if attr.get('native_stream', attr['stream']) == vertex_stream]
    if not attributes:
        raise ValueError('Selected vertex stream is outside the draw')
    if unavailable := next((attr for attr in attributes if not attr['available']), None):
        raise ValueError(unavailable['reason'])
    ranges = {(attr['first_element'], attr['last_element'], attr['index_source']) for attr in attributes}
    if len(ranges) != 1:
        raise ValueError('The selected attributes do not share a native stream range')
    first, last, _ = ranges.pop()
    header = ['Row']
    for index, attr in enumerate(attributes):
        name = attr.get('name') or f'Attribute{index}'
        header.extend(f'{name}.{axis}' for axis in 'xyzw'[:attr['components']])
    yield header
    for number in range(first, last + 1):
        row = [number]
        for attr in attributes:
            index = number - first if attr['stride'] else 0
            for value in attr['values'][index]:
                if mode in ('normalized', 'hex') and attr['format'] in ('s8', 's16'):
                    # The stock float display shares the signed normalized
                    # decoder and uses a divisor of one for these types.
                    value = max(-1, value)
                if mode == 'hex':
                    bits, = struct.unpack('<I', struct.pack('<f', float(value)))
                    row.append(f'0x{bits:x}')
                elif mode == 'normalized' or attr['format'] in ('f16', 'f32'):
                    rounded, = struct.unpack('<f', struct.pack('<f', float(value)))
                    row.append(format(rounded, '.6f'))
                else:
                    row.append(str(value))
        yield row
