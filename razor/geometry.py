#!/usr/bin/env python3
"""Inspect and export a captured draw's input and replayed vertex geometry."""
import argparse
import csv
import json
import math
from pathlib import Path
import struct
import sys

from rzr import Document
from sgx_capture import Capture, Memory, hex32
from sgx_pds import decode_mte_field, pds_binding
from sgx_vertices import vertex_elements
from shader_perf import CapturedShaders


POSITION_SEMANTIC = 11  # SCE_GXM_PARAMETER_SEMANTIC_POSITION
POSITION_NAMES = 'pos; Pos'  # PSP2Razor GeometryView default
LIST_PRIMITIVES = {0: ('triangle', 3), 1: ('line', 2), 2: ('point', 1), 5: ('triangle', 4)}
CAMERA_FOV = 55.0
CAMERA_ASPECT = 16 / 9
CAMERA_NEAR, CAMERA_FAR = 0.1, 100_000_000.0


def vertex_varyings(draw):
    """Read the captured MTE output selectors as stock register columns."""
    state = draw.get('pipeline_state', {})
    if 'vertex_outputs' not in state:
        raise ValueError('The draw has no captured MTE vertex output selector')
    outputs = decode_mte_field('vertex_outputs', [int(state['vertex_outputs'][0], 16)])
    texcoords = decode_mte_field('texcoord_outputs', [int(state.get('texcoord_outputs', ['0'])[0], 16)])
    columns = [(0, 'POSITION', 0, outputs['position_components'])]
    offset = 4
    for index in outputs['color_outputs']:
        columns.append((index + 1, f'COLOR{index}', offset, 'xyzw'))
        offset += 4
    if outputs['fog']:
        columns.append((13, 'FOG', offset, ''))
        offset += 2
    for coordinate in texcoords['coordinates']:
        index, components = coordinate['index'], coordinate['components']
        if components:
            columns.append((index + 3, f'TEXCOORD{index}', offset, components))
            offset += len(components)
    if outputs['point_size']:
        columns.append((14, 'PSIZE', offset, ''))
        offset += 1
    for index in outputs['clip_results']:
        columns.append((index + 15, f'CLIPRESULT{index}', offset, ''))
        offset += 1
    if ((offset + 3) & ~3) != draw['output_register_words']:
        raise ValueError('Captured vertex varying extent disagrees with the VDM output stride')
    return [(f'{semantic}.{component}' if component else semantic, start + index)
            for _, semantic, start, components in sorted(columns)
            for index, component in enumerate(components or ('',))]


def vertex_output_layout(draw):
    """Use PSP2Razor's VDM stride and flattened-index origin (10422540, 10422560)."""
    if 6 in draw['slots']:
        raise ValueError('Vertex output requires a draw with resolved vertex offsets')
    if not draw.get('output_register_words') or 'index_bounds' not in draw:
        raise ValueError('The original draw does not include index bounds and an output stride')
    first, last = draw['index_bounds']
    instances = draw.get('instances', 1)
    if first < 0 or first > last or instances <= 0:
        raise ValueError('Invalid vertex or instance bounds')
    stride = draw['output_register_words'] * 4
    size = (instances * (last + 1) - first) * stride
    return first, last, instances, stride, size


def decode_vertex_output(draw, data, indices=None):
    first, last, instances, stride, size = vertex_output_layout(draw)
    if len(data) != size:
        raise ValueError('Vertex-output buffer extent disagrees with the original draw')
    fields = struct.Struct(f"<{draw['output_register_words']}I")
    floats = struct.Struct(f"<{draw['output_register_words']}f")
    vertices_per_instance = last + 1
    if indices is None:
        flat_indices = range(first, instances * vertices_per_instance)
    else:
        width = draw['index_buffer_count']
        if len(indices) != width:
            raise ValueError('Indicated index buffer size disagrees with the draw')
        triangle_edges = draw['primitive_code'] == 5

        def selected_vertices():
            for instance in range(instances):
                instance_start = instance * width
                count = min(width, draw['count'] - instance_start)
                selected = {index for i, index in enumerate(indices[:count])
                            if not triangle_edges or (instance_start + i) % 4 != 3}
                for index in sorted(selected):
                    if not first <= index <= last:
                        raise ValueError('Referenced vertex lies outside the result allocation')
                    yield instance * vertices_per_instance + index

        flat_indices = selected_vertices()
    for flat in flat_indices:
        offset = (flat - first) * stride
        instance, index = divmod(flat, vertices_per_instance)
        values = floats.unpack_from(data, offset)
        yield dict(vertex_index=index, instance_index=instance,
                   register_words=list(map(hex32, fields.unpack_from(data, offset))),
                   as_float32=[value if math.isfinite(value) else None for value in values])


def primitive_records(draw, indices):
    width = draw['index_buffer_count']
    if not width or len(indices) != width:
        raise ValueError('Captured indices do not match the draw extent')
    code, total = draw['primitive_code'], draw['count']
    if code in LIST_PRIMITIVES:
        kind, size = LIST_PRIMITIVES[code]
        if total > width and width % size:
            raise ValueError('An instance boundary splits a native primitive')
        step = size
    elif code in (3, 4):
        kind, size, step = 'triangle', 3, 1
    else:
        raise ValueError(f'Unsupported primitive code {code}')
    for instance, start in enumerate(range(0, total, width)):
        count = min(width, total - start)
        for offset in range(0, count - size + 1, step):
            if code == 4:
                vertices = [indices[0], indices[offset + 1], indices[offset + 2]]
            else:
                vertices = indices[offset:offset + min(size, 3)]
                if code == 3 and offset & 1:
                    vertices = [vertices[1], vertices[0], vertices[2]]
            row = dict(kind=kind, instance_index=instance, index_offset=start + offset,
                       vertex_indices=vertices, degenerate=len(set(vertices)) < len(vertices))
            if code == 5:
                row['edge_flags'] = indices[offset + 3]
            yield row


def input_attributes(capture, scene, draw):
    shaders = CapturedShaders(capture, scene, None)
    launch = shaders.launch(pds_binding(draw))
    if launch is None:
        raise ValueError('The draw has no captured vertex shader launch')
    info, code, trailer = shaders.program(launch)
    metadata = shaders.metadata.get(trailer[0], {}) if trailer else {}
    params = [row for row in metadata.get('parameters', ()) if row['category'] == 'attribute']
    attributes = sorted(vertex_elements(shaders.memory, draw, dict(info, parameters=params), code),
                        key=lambda row: (row['stream'], row['primary_register']))
    if not attributes:
        raise ValueError('The draw has no captured vertex attributes')
    return attributes, params


def input_positions(capture, scene, draw, name, patterns):
    attributes, params = input_attributes(capture, scene, draw)
    if name is not None:
        matches = [row for row in attributes if row.get('name') == name]
        if len(matches) != 1:
            raise ValueError(f'Expected one captured position attribute named {name!r}, found {len(matches)}')
        selected, = matches
    else:
        semantics = {row['resource_index'] for row in params if row['semantic_raw'] == POSITION_SEMANTIC}
        selected = next((row for row in attributes if row['primary_register'] in semantics), None)
        if selected is None:
            patterns = tuple(word.strip() for word in patterns.split(';') if word.strip())
            selected = next((row for row in attributes if any(word in row.get('name', '') for word in patterns)),
                            attributes[0])
    if not selected['available']:
        raise ValueError(f"Position attribute is unavailable: {selected['reason']}")
    return selected


def pair_vertex_inputs(records, attributes):
    for record in records:
        inputs = []
        for attribute in attributes:
            index = record['instance_index'] if attribute['index_source'] == 'instance' else record['vertex_index']
            row = {key: attribute[key] for key in ('stream', 'primary_register', 'name', 'format', 'index_source')
                   if key in attribute}
            row['element_index'] = index
            if not attribute['available']:
                row['unavailable'] = attribute['reason']
            elif not attribute['first_element'] <= index <= attribute['last_element']:
                row['unavailable'] = 'The captured stream does not contain this element'
            else:
                offset = index - attribute['first_element'] if attribute['stride'] else 0
                row['values'] = attribute['values'][offset]
            inputs.append(row)
        yield dict(record, inputs=inputs)


def position_xyz(values, project, *, allow_zero_w=False):
    if not values or any(not isinstance(value, (int, float)) or not math.isfinite(value) for value in values):
        raise ValueError('A referenced position is unavailable or nonfinite')
    xyz = tuple((list(values) + [0, 0])[:3])
    if project and len(values) == 4:
        if values[3]:
            return tuple(value / values[3] for value in xyz)
        if not allow_zero_w:
            raise ValueError('Cannot project a position with W equal to zero')
    return xyz


def world_position(values, field_of_view):
    """Undo the stock free camera projection before applying any camera pose."""
    x, y, z = position_xyz(values, False)
    w = values[3] if len(values) == 4 else 1.0
    # PSP2Razor's clip-space camera inverts its single-precision projection.
    # At its far plane distance the stored Z scale rounds to -1 exactly.
    eye_w = (w - z) / (2.0 * CAMERA_NEAR)
    if eye_w == 0:
        raise ValueError('The projected world position is at infinity')
    plane_scale = math.tan(math.radians(field_of_view) / 2.0) / eye_w
    return x * CAMERA_ASPECT * plane_scale, y * plane_scale, -w / eye_w


def mesh_geometry(primitives, position, *, include_degenerate=False, vertex_offset=0):
    coordinates, vertices, faces = {}, {}, []
    for row in primitives:
        if row['degenerate'] and not include_degenerate:
            continue
        keys = [(row['instance_index'], index) for index in row['vertex_indices']]
        for key in keys:
            if key not in coordinates:
                coordinates[key] = position(*key)
        if row['kind'] == 'triangle' and not include_degenerate:
            a, b, c = (coordinates[key] for key in keys)
            u, v = tuple(b[i] - a[i] for i in range(3)), tuple(c[i] - a[i] for i in range(3))
            if all(u[i] * v[j] == u[j] * v[i] for i, j in ((0, 1), (1, 2), (2, 0))):
                continue
        face = [vertices.setdefault(key, vertex_offset + len(vertices) + 1) for key in keys]
        if 'edge_flags' in row:
            for index, bit in enumerate((0x100, 0x200, 0x400)):
                if row['edge_flags'] & bit:
                    faces.append(f'l {face[index]} {face[(index + 1) % 3]}')
        else:
            opcode = {'triangle': 'f', 'line': 'l', 'point': 'p'}[row['kind']]
            faces.append(f'{opcode} ' + ' '.join(map(str, face)))
    coords = ['v ' + ' '.join(format(component, '.9g') for component in coordinates[key]) for key in vertices]
    return coords, faces


def mesh_obj(primitives, position, *, include_degenerate=False):
    coords, faces = mesh_geometry(primitives, position, include_degenerate=include_degenerate)
    return '\n'.join([*coords, *faces, ''])


def captured_draw(capture, scene, job_index, draw_index):
    try:
        draw = scene['vdm'][job_index]['draws'][draw_index]
    except IndexError as error:
        raise ValueError('Selected draw is outside the capture') from error
    memory = Memory(capture.data, scene)
    index_element = struct.Struct('<I' if draw['index_bits'] == 32 else '<H')
    index_data = memory.read_gpu(int(draw['index_gpu_address'], 16),
                                 draw['index_buffer_count'] * index_element.size)
    return draw, [index for index, in index_element.iter_unpack(index_data)]


def replay_positions(draw, records, space, field_of_view):
    width = sum(column.startswith('POSITION.') for column, _ in vertex_varyings(draw))
    vertices = {(row['instance_index'], row['vertex_index']): row['as_float32'][:width] for row in records}
    metadata = dict(space=space)
    viewport = None
    if space == 'world':
        metadata.update(field_of_view=field_of_view, aspect=CAMERA_ASPECT, near=CAMERA_NEAR, far=CAMERA_FAR)
    if space == 'screen':
        state = draw['pipeline_state']
        viewport = state.get('viewport_floats')
        if (not state.get('cull_decoded', {}).get('viewport_enable') or not viewport
                or len(viewport) != 6 or any(value is None for value in viewport)):
            raise ValueError('The draw does not include an enabled native viewport')
        metadata['viewport'] = viewport

    def position(instance, index):
        values = vertices.get((instance, index))
        if values is None:
            raise ValueError('The replay buffer does not contain a referenced position')
        if space == 'world':
            return world_position(values, field_of_view)
        xyz = position_xyz(values, space != 'clip')
        if viewport is not None:
            return tuple(viewport[axis * 2] + value * viewport[axis * 2 + 1] for axis, value in enumerate(xyz))
        return xyz

    return position, metadata


def scene_mesh(capture, scene, buffers, space, field_of_view, include_degenerate):
    groups, inputs, vertex_count = [], [], 0
    for job, draw_index, buffer in buffers:
        draw, indices = captured_draw(capture, scene, job, draw_index)
        records = decode_vertex_output(draw, buffer.read_bytes(), indices)
        position, metadata = replay_positions(draw, records, space, field_of_view)
        coords, faces = mesh_geometry(primitive_records(draw, indices), position,
                                      include_degenerate=include_degenerate, vertex_offset=vertex_count)
        groups.extend([f'o job_{job}_draw_{draw_index}', *coords, *faces])
        inputs.append(dict(job=job, draw=draw_index, vertices=len(coords), obj_elements=len(faces), **metadata))
        vertex_count += len(coords)
    return '\n'.join([*groups, '']), inputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path, help='native SGX or GPU RZR containing the original draw')
    parser.add_argument('buffer', type=Path, nargs='?', help='raw SDK vertex-output allocation for that draw')
    parser.add_argument('--scene', type=int, default=0)
    parser.add_argument('--job', type=int, default=0)
    parser.add_argument('--draw', type=int, help='draw index within the selected job')
    parser.add_argument('--draw-buffer', action='append', nargs=3, metavar=('JOB', 'DRAW', 'FILE'),
                        help='add a replayed draw to a combined scene mesh; repeat for each draw')
    parser.add_argument('--csv', type=Path, help='export vertex output columns named by their captured semantics')
    parser.add_argument('--primitives', action='store_true', help='include primitive and instance index references')
    parser.add_argument('--pair-inputs', action='store_true', help='pair replayed vertices with their captured inputs and primitives')
    parser.add_argument('--mesh', type=Path, help='export selected draw geometry as a Wavefront OBJ')
    parser.add_argument('--mesh-space', choices=('input', 'clip', 'ndc', 'screen', 'world'),
                        help='input, clip, normalized, viewport, or native free-camera coordinates')
    parser.add_argument('--field-of-view', type=float, metavar='DEGREES',
                        help=f'free-camera field of view for --mesh-space world (default: {CAMERA_FOV:g})')
    parser.add_argument('--position', help='explicit input position attribute name')
    parser.add_argument('--position-names', default=POSITION_NAMES, help='ordered input-name matching patterns')
    parser.add_argument('--project-w', action='store_true', help='divide input XYZ by nonzero W')
    parser.add_argument('--include-degenerate', action='store_true', help='keep degenerate mesh primitives')
    args = parser.parse_args()
    if min(args.scene, args.job, args.draw or 0) < 0:
        parser.error('Scene, job and draw indices must be nonnegative')
    space = args.mesh_space or ('ndc' if args.buffer is not None or args.draw_buffer else 'input')
    if args.draw_buffer:
        if (args.draw is not None or args.buffer is not None or not args.mesh or space == 'input'
                or args.csv or args.primitives or args.pair_inputs):
            parser.error('--draw-buffer requires a post-transform mesh with no single-draw outputs')
        try:
            buffers = [(int(job), int(draw), Path(buffer)) for job, draw, buffer in args.draw_buffer]
        except ValueError:
            parser.error('--draw-buffer requires nonnegative integer job and draw indices')
        if any(min(job, draw) < 0 for job, draw, _ in buffers):
            parser.error('--draw-buffer requires nonnegative integer job and draw indices')
        if len({(job, draw) for job, draw, _ in buffers}) != len(buffers):
            parser.error('A draw can only appear once in a scene mesh')
    elif args.draw is None:
        parser.error('Select a draw with --draw or a scene mesh with --draw-buffer')
    if not args.draw_buffer and args.buffer is None and (args.csv or args.pair_inputs or args.mesh and space != 'input'):
        parser.error('CSV, paired inputs and post-transform meshes require a vertex-output buffer')
    if not (args.buffer or args.mesh or args.primitives):
        parser.error('Provide a vertex-output buffer, --mesh, or --primitives')
    if (args.position or args.project_w) and (not args.mesh or space != 'input'):
        parser.error('Input position controls require --mesh with --mesh-space input')
    if args.field_of_view is not None and (not args.mesh or space != 'world'
                                          or not 0 < args.field_of_view < 180):
        parser.error('--field-of-view requires a world mesh and a number between 0 and 180 degrees')
    field_of_view = CAMERA_FOV if args.field_of_view is None else args.field_of_view
    data = args.capture.read_bytes()
    sgx = Document(data).sgx() if data.startswith(b'rzrA') else data
    capture = Capture(sgx)
    try:
        scene = capture.document['scenes'][args.scene]
    except IndexError as error:
        raise ValueError('Selected scene is outside the capture') from error
    if args.draw_buffer:
        mesh, draws = scene_mesh(capture, scene, buffers, space, field_of_view, args.include_degenerate)
        with args.mesh.open('x', encoding='utf-8') as file:
            file.write(mesh)
        print(json.dumps(dict(scene=args.scene, mesh=dict(space=space, draws=draws)), indent=2))
        return
    draw, indices = captured_draw(capture, scene, args.job, args.draw)
    records = list(decode_vertex_output(draw, args.buffer.read_bytes(), indices)) if args.buffer is not None else []
    result = dict(scene=args.scene, job=args.job, draw=args.draw,
                  primitives=draw['primitive'], stride_bytes=draw.get('output_register_words', 0) * 4,
                  instances=draw['instances'], records=records)
    if args.pair_inputs:
        attributes, _ = input_attributes(capture, scene, draw)
        result['records'] = list(pair_vertex_inputs(records, attributes))
        result['output_columns'] = dict(vertex_varyings(draw))
    if args.mesh or args.primitives or args.pair_inputs:
        primitives = list(primitive_records(draw, indices))
        if args.primitives or args.pair_inputs:
            result['primitive_records'] = primitives
    if args.mesh:
        result['mesh'] = {'space': space}
        if space == 'input':
            attribute = input_positions(capture, scene, draw, args.position, args.position_names)
            result['mesh']['position'] = attribute.get('name')
            result['mesh']['primary_register'] = attribute['primary_register']

            def position(instance, index):
                element = instance if attribute['index_source'] == 'instance' else index
                offset = element - attribute['first_element'] if attribute['stride'] else 0
                if not 0 <= offset < len(attribute['values']):
                    raise ValueError('The input position stream does not contain a referenced element')
                return position_xyz(attribute['values'][offset], args.project_w, allow_zero_w=True)
        else:
            position, result['mesh'] = replay_positions(draw, records, space, field_of_view)

        mesh = mesh_obj(primitives, position, include_degenerate=args.include_degenerate)
        with args.mesh.open('x', encoding='utf-8') as file:
            file.write(mesh)
    if args.csv:
        columns = vertex_varyings(draw)
        with args.csv.open('w', newline='') as file:
            writer = csv.writer(file)
            writer.writerow(['instance_index', 'vertex_index', *(column for column, _ in columns)])
            for row in result['records']:
                writer.writerow([row['instance_index'], row['vertex_index'],
                                 *(row['as_float32'][register] for _, register in columns)])
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'geometry: {error}')
