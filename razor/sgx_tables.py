"""Export the captured scene, API and VDM tables to CSV."""
import csv
import json

from sgx_depth import describe_depth_surfaces
from sgx_memory_versions import memory_version_keys
from sgx_pds import describe_texture, hex32
from sgx_texture_storage import sdk_texture_browser_layout, sdk_texture_storage

SDK_RENDER_TARGET_FIELDS = ('MSAA', 'Scenes In Frame', 'Macrotile Sync')
SDK_COLOR_SURFACE_FIELDS = ('frame', 'resource_id', 'instance_id', 'scene', 'offset', 'gpu_address',
                            'width', 'height', 'stride_bytes', 'bytes', 'format_key', 'descriptor_words')
SDK_DEPTH_SURFACE_FIELDS = ('frame', 'aspect', 'resource_id', 'instance_id', 'scene', 'offset', 'role',
                            'gpu_address', 'width', 'height', 'stride_bytes', 'bytes', 'view_bytes', 'paired')
SDK_TEXTURE_VIEW_FIELDS = ('sdk_texel_bytes', 'sdk_palette_gpu_address', 'sdk_palette_bytes',
                           'sdk_storage_error')
SDK_TEXTURE_RESOURCE_FIELDS = (
    'frame', 'resource_id', 'first_scene', 'occurrences', 'gpu_address', 'width', 'height',
    'layout', 'format', 'format_name', 'faces', 'mip_levels', 'sdk_texel_bytes',
    'texel_cpu_address', 'texel_versions', 'sdk_palette_gpu_address', 'sdk_palette_bytes',
    'palette_cpu_address', 'palette_versions', 'descriptor_words',
)
# PSP2Razor's color surface format selector and bytes per pixel at 105BA110.
SDK_COLOR_BYTES = {
    0x00000000: 4, 0x10000000: 3, 0x20000000: 0, 0x30000000: 2, 0x40000000: 2,
    0x50000000: 2, 0x60000000: 2, 0x70000000: 2, 0x80000000: 1, 0xf0000000: 2,
    0x00800000: 4, 0x10800000: 4, 0x20800000: 2, 0x30800000: 4, 0x40800000: 2,
    0x50800000: 4, 0x60800000: 4, 0x70800000: 4, 0x80800000: 1, 0x90800000: 1,
    0xa0800000: 2, 0xb0800000: 2, 0xc0800000: 2, 0xd0800000: 4, 0xe0800000: 4,
    0x01000000: 8, 0x11000000: 8, 0x21000000: 4, 0x31000000: 4, 0x41000000: 4,
}


def write_table(path, fields, rows):
    with path.open('x', encoding='utf-8', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def json_cell(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def api_rows(report):
    for scene in report['scenes']:
        common = dict(frame=scene['frame'], scene=scene['scene'])
        row = scene['begin']
        details = {key: value for key, value in row.items() if key not in ('call', 'arguments')}
        yield dict(common, call=row['call'], arguments=json_cell(row['arguments']), details=json_cell(details))
        for stream in scene['streams']:
            for row in stream['calls']:
                details = {key: value for key, value in row.items()
                           if key not in ('call', 'arguments', 'draw', 'vdm_cpu_address')}
                yield dict(common, stream=stream['stream'], call=row['call'], draw=row.get('draw'),
                           vdm_cpu_address=row.get('vdm_cpu_address'), arguments=json_cell(row['arguments']),
                           details=json_cell(details))
            for issue in stream['issues']:
                yield dict(common, stream=stream['stream'], details=json_cell(issue))
        row = scene['end']
        yield dict(common, call=row['call'], details=json_cell({key: value for key, value in row.items() if key != 'call'}))


def sdk_vdm_text(command):
    """Stock VDM labels and scalar fields that can be rendered from SGX."""
    kind = command['kind']
    if kind == 'indexed_draw':
        words = [int(word, 16) for word in command['words']]
        caption = 'VDM Draw Index List' + (' (Precomputed)' if words[1] & 1 else '')
        primitive = command['primitive'].upper()
        yield caption
        yield f'Primitive Type = SCE_GXM_PRIMITIVE_{primitive}'
        yield f'Index Count = {command["count"]}'
        if 2 in command['slots']:
            yield f'Index Format = SCE_GXM_INDEX_FORMAT_U{command["index_bits"]}'
        if 3 in command['slots']:
            yield f'Index Wrap Count = {command["index_wrap"]}'
        if 5 in command['slots']:
            stream = words[command['slots'].index(5)]
            yield f'Input Vertex Size = {(stream >> 5) & 0xff0} Bytes'
            yield f'Output Vertex Size = {command["output_register_words"] * 4} Bytes'
    elif kind == 'pds_state':
        flags = int(command['words'][1], 16)
        yield 'VDM Set Vertex Processing State' + (' (Precomputed)' if flags & 0x04000000 else '')
        words = (flags & 255) * 4
        if command['mte_emit']:
            yield '// Update Tiling Unit State'
            yield f'State Block Size = {words} Words'
            yield 'State Block'
        else:
            yield '// Set Secondary Vertex Attributes'
            yield f'SA Register Count = {words}'
    elif kind == 'link':
        if marker := command.get('user_marker'):
            if marker['operation'] == 'pop':
                yield f'VDM Pop User Marker() /* {marker.get("closed_scope") or ""} */'
            else:
                text = marker.get('tag')
                yield f'VDM {marker["operation"].capitalize()} User Marker( "{text if text is not None else "?"}" )'
        else:
            caption = f'VDM Stream Link = {command["target_gpu_address"]}'
            if context := command.get('context_link'):
                next_context = context['next_deferred_context_id']
                if next_context is None:
                    caption += ' // To immediate context'
                else:
                    signed_id = (next_context ^ 0x80000000) - 0x80000000
                    caption += f' // To deferred context: {signed_id}'
            yield caption
    elif kind == 'vertex_fence':
        yield 'VDM Vertex Fence Command'
    elif kind == 'terminate':
        yield 'VDM Terminate'


def vdm_rows(scenes, *, sdk_text=False, sdk_fields=None):
    for scene in scenes:
        for stream, vdm in enumerate(scene['vdm']):
            common = dict(frame=scene['frame'], scene=scene['index'], stream=stream)
            for row in vdm['commands']:
                details = {key: value for key, value in row.items()
                           if key not in ('kind', 'cpu_address', 'draw_index', 'words')}
                result = dict(common, command=row['kind'], cpu_address=row['cpu_address'], draw=row.get('draw_index'),
                              words=' '.join(row['words']), details=json_cell(details))
                if sdk_text:
                    result['vdm_text'] = '\n'.join(sdk_vdm_text(row))
                if sdk_fields is not None:
                    result['sdk_fields'] = json_cell(sdk_fields[id(row)])
                yield result
            if 'error' in vdm:
                yield dict(common, command='decode_error', details=json_cell(vdm['error']))


def texture_rows(scenes, *, sdk_views=False):
    for scene in scenes:
        for stream, vdm in enumerate(scene['vdm']):
            for index, row in enumerate(vdm['textures']):
                result = dict(frame=scene['frame'], scene=scene['index'], stream=stream, texture=index,
                              gpu_address=row['gpu_address'], width=row['width'], height=row['height'],
                              layout=row.get('layout'), format=row.get('format'), format_name=row.get('format_name'),
                              faces=row['faces'], mip_levels=row['mip_levels'], bytes=row.get('bytes'),
                              details=json_cell(row))
                if sdk_views:
                    try:
                        texels, palette = sdk_texture_storage(tuple(int(word, 16) for word in row['words']))
                    except ValueError as error:
                        result['sdk_storage_error'] = str(error)
                    else:
                        result['sdk_texel_bytes'] = texels[1]
                        if palette:
                            result['sdk_palette_gpu_address'] = f'{palette[0]:#010x}'
                            result['sdk_palette_bytes'] = palette[1]
                yield result


def native_texture_catalog(frame, stages, occurrences):
    """Index the complete texture feed by native descriptor and version keys."""
    keys = memory_version_keys(stages)
    resources = {}
    indexed = {}
    for scene, descriptor, texel_selector, palette_selector in occurrences:
        texture_keys = []
        for selector in (texel_selector, palette_selector):
            key = None
            if selector is not None:
                stage, request = selector
                key = keys[stage][request]
            texture_keys.append(key)
        identity = tuple(descriptor), *texture_keys
        if identity not in resources:
            texture = describe_texture(descriptor)
            texels, palette = sdk_texture_storage(descriptor)
            row = dict(frame=frame, resource_id=len(resources), first_scene=scene, occurrences=0,
                       sdk_texel_bytes=texels[1], descriptor_words=' '.join(map(hex32, descriptor)))
            for field in ('gpu_address', 'width', 'height', 'layout', 'format', 'format_name', 'faces', 'mip_levels'):
                if field in texture:
                    row[field] = texture[field]
            if palette:
                row.update(sdk_palette_gpu_address=hex32(palette[0]), sdk_palette_bytes=palette[1])
            for kind, key in zip(('texel', 'palette'), texture_keys):
                if key is not None:
                    row[f'{kind}_cpu_address'] = hex32(key[0])
                    row[f'{kind}_versions'] = json_cell(key[2])
            resources[identity] = row
        resources[identity]['occurrences'] += 1
        indexed[scene, tuple(descriptor), texel_selector, palette_selector] = resources[identity]['resource_id']
    return resources.values(), indexed


def sdk_texture_resource_rows(frame, stages, occurrences):
    rows, _ = native_texture_catalog(frame, stages, occurrences)
    return rows


def write_sdk_texture_browser_csv(path, frame, stages, occurrences, language):
    """Write Razor's default resource-order texture-browser CSV."""
    rows, ids = native_texture_catalog(frame, stages, occurrences)
    if not rows:
        raise ValueError('Stock texture browser CSV requires at least one texture resource')
    descriptors = {ident: key[1] for key, ident in ids.items()}
    headers, name, encoding = {
        'en': (('Name', 'Width', 'Height', 'Stride', 'Mips', 'Byte Size'), 'Texture', 'utf-8'),
        'ja': (('名前', '幅', '高さ', 'ストライド', 'ミップ', 'バイト サイズ'), 'テクスチャ', 'cp932'),
    }[language]

    def line(cells):
        # The stock formatter quotes cells containing a comma and always emits a trailing comma.
        return ''.join(f'"{text}",' if ',' in text else f'{text},' for text in map(str, cells)) + '\r\n'

    with path.open('x', encoding=encoding, newline='') as stream:
        stream.write(line(headers))
        for row in rows:
            ident = row['resource_id']
            stride, mips = sdk_texture_browser_layout(descriptors[ident])
            stream.write(line((f'{name} {ident}', row['width'], row['height'], stride, mips, row['sdk_texel_bytes'])))


def sdk_color_surface_rows(scenes):
    """Enumerate captured color instances by stock frame resource ID and instance order."""
    frames = {}
    for scene in scenes:
        explicit = next((row for row in scene['resources'] if row['kind'] == 'color_surface_binding'), None)
        record = explicit or next((row for row in scene['resources'] if row['kind'] == 'color_surface'), None)
        if record is None:
            continue
        # Razor prefers the first 0x14 binding. A 0x05 description has an
        # implicit zero first word. The seven words are the resource identity.
        words = tuple(int(word, 16) for word in record['raw_words'][:7])
        if explicit is None:
            words = (0, *words)
        resources = frames.setdefault(scene['frame'], {})
        if words not in resources:
            resources[words] = len(resources), []
        resource_id, instances = resources[words]
        width = (words[6] & 0xfff) + 1
        height = ((words[6] >> 12) & 0xfff) + 1
        storage_height = (height + 31) & ~31 if words[1] & 0x0c000000 == 0x04000000 else height
        format_key = words[1] & 0xf1800000
        stride_bytes = (2 * (words[3] & 0x3fff) + 2) * SDK_COLOR_BYTES.get(format_key, 0)
        instances.append(dict(frame=scene['frame'], resource_id=resource_id, instance_id=len(instances),
                              scene=scene['index'], offset=record['offset'],
                              gpu_address=f'{words[2] & 0xfffffffc:#010x}', width=width, height=height,
                              stride_bytes=stride_bytes, bytes=storage_height * stride_bytes,
                              format_key=f'{format_key:#010x}',
                              descriptor_words=' '.join(f'{word:#010x}' for word in words)))
    for resources in frames.values():
        for _, instances in resources.values():
            yield from instances


def sdk_depth_surface_rows(scenes):
    """Enumerate native depth, stencil and mask resource views and load/store instances."""
    frames = {}
    for scene in scenes:
        state = {row['kind']: row for row in scene['resources']
                 if row['kind'] in ('aux_surface_raw', 'surface_state_raw')}
        if len(state) != 2:
            continue
        description = state['aux_surface_raw']
        surfaces = describe_depth_surfaces([int(word, 16) for word in description['raw_words']])
        aspects = frames.setdefault(scene['frame'], {kind: {} for kind in ('depth', 'stencil', 'mask')})
        for role in ('store', 'load'):
            for surface in surfaces:
                if role not in surface['roles']:
                    continue
                physical_stride = surface['stride_samples'] * surface['bytes_per_sample']
                pixel_height = surface['height'] // surface['samples_y']
                backing_bytes = ((pixel_height + 31) & ~31) * surface['samples_y'] * physical_stride
                for aspect in surface['aspects']:
                    # The mask view has its own one-byte output pitch while
                    # its source allocation remains the underlying depth plane.
                    stride = surface['stride_samples'] if aspect == 'mask' else physical_stride
                    address, width, rows = surface['gpu_address'], surface['width'], surface['storage_rows']
                    key = address, backing_bytes, width, rows, stride
                    resources = aspects[aspect]
                    if key not in resources:
                        resources[key] = len(resources), []
                    resource_id, instances = resources[key]
                    paired = bool(instances and instances[-1]['scene'] == scene['index'])
                    if paired:
                        instances[-1]['paired'] = True
                    instances.append(dict(frame=scene['frame'], aspect=aspect, resource_id=resource_id,
                                          instance_id=len(instances), scene=scene['index'], offset=description['offset'],
                                          role=role, gpu_address=address, width=width, height=rows, stride_bytes=stride,
                                          bytes=backing_bytes, view_bytes=surface['bytes'], paired=paired))
    for aspects in frames.values():
        for resources in aspects.values():
            for _, instances in resources.values():
                yield from instances


def sdk_render_target_columns(scene, sections):
    """Project the SDK render-target fields with the captured block order."""
    targets = {}
    current = None
    has_tiles = False
    for index in scene['sections']:
        row = sections[index]
        if row['kind'] == 'render_target':
            words = row['raw_words']
            sampling = int(words[2], 16)
            current = {'MSAA': f'{sampling & 0xffff} x {sampling >> 16}',
                       'Scenes In Frame': int(words[7], 16) >> 1}
            targets[row['offset']] = current
            has_tiles = False
        elif current is not None:
            if row['kind'] == 'render_target_tiles_raw':
                has_tiles = True
            elif row['kind'] == 'render_target_flags' and has_tiles:
                enabled = bool(int(row['flags'], 16) & 0x10)
                current['Macrotile Sync'] = 'Enabled' if enabled else 'Disabled'
    return targets


def surface_rows(scenes, kinds, *, sdk_target_sections=None):
    for scene in scenes:
        common = dict(frame=scene['frame'], scene=scene['index'])
        yield dict(common, kind='scene', offset=scene['begin_offset'], details=json_cell({'clip': scene.get('clip')}))
        sdk_columns = sdk_render_target_columns(scene, sdk_target_sections) if sdk_target_sections is not None else {}
        for row in (*scene['render_targets'], *(resource for resource in scene['resources'] if resource['kind'] in kinds)):
            yield dict(common, kind=row['kind'], offset=row['offset'], width=row.get('width'), height=row.get('height'),
                       gpu_address=row.get('gpu_address'), format=row.get('format'), layout=row.get('layout'),
                       bytes=row.get('bytes'), details=json_cell(row),
                       **(sdk_columns.get(row['offset'], {}) if row['kind'] == 'render_target' else {}))
