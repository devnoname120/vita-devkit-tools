"""Relate captured GPU resource ranges and draw bindings within one scene."""
from collections import defaultdict

from sgx_depth import DEPTH_RESOURCES
from sgx_pds import fragment_pds_bindings, hex32


def address(value):
    return int(value, 16) if value is not None else None


class SceneResources:
    def __init__(self, memory, scene):
        self.memory = memory
        self.resources = {}
        self.attachments = {}
        self.bindings = defaultdict(list)
        self.index_scene(scene)

    def memory_range(self, size, gpu=None, cpu=None, **location):
        if not size or size < 0 or any(
                value is not None and (value < 0 or value + size > 1 << 32) for value in (gpu, cpu)):
            return None
        if cpu is None and gpu is not None:
            try:
                cpu = self.memory.cpu_address(gpu, size)
            except ValueError:
                pass
        return dict(gpu_address=gpu, cpu_address=cpu, bytes=size, **location)

    def record(self, kind, identity, ranges, **details):
        ranges = [span for span in ranges if span is not None]
        if not ranges:
            return None
        return self.resources.setdefault((kind, identity), dict(
            kind=kind, ranges=ranges, draws=[], state_updates=[], inherited_state=[], **details))

    @staticmethod
    def note_binding(resource, use, state=None):
        if resource is None:
            return
        if not resource['draws'] or resource['draws'][-1] != use:
            resource['draws'].append(use)
        if state and (not resource[state] or resource[state][-1] != use):
            resource[state].append(use)

    def index_scene(self, scene):
        # Color surface and its binding are two descriptions of one resource.
        color_bound = any(row['kind'] == 'color_surface_binding' for row in scene['resources'])
        for row in scene['resources']:
            kind = row['kind']
            if kind in ('color_surface', 'color_surface_binding'):
                gpu, size = address(row['gpu_address']), row['bytes']
                swizzle = row.get('swizzle')
                dimensions = (row['width'], row['height'], row['stride_pixels'],
                              row['format'], row['layout'], swizzle)
                span = self.memory_range(size, gpu)
                resource = self.record('color_surface', (gpu, size, dimensions), [span],
                                       width=row['width'], height=row['height'], format=row['format'],
                                       swizzle=swizzle, storage_channels=row.get('storage_channels'))
                if resource is not None and (kind == 'color_surface_binding' or not color_bound):
                    self.attachments[(id(resource), 'color_attachment')] = resource
            elif kind in DEPTH_RESOURCES:
                gpu, size, fmt, layout = address(row['gpu_address']), row['bytes'], row['format'], row['layout']
                identity = gpu, size, fmt, layout, row['width'], row['height'], row['stride_samples']
                resource = self.record(kind, identity, [self.memory_range(size, gpu)],
                                       width=row['width'], height=row['height'], layout=layout, format=fmt)
                if resource is not None:
                    for role in row['roles']:
                        self.attachments[(id(resource), f'scene_{role}_attachment')] = resource
            elif kind in ('uniform_binding', 'buffer_binding'):
                gpu, cpu, size = address(row.get('buffer_gpu_address')), address(row['buffer_cpu_address']), row['bytes']
                resource = self.record(kind, (gpu, cpu, size), [self.memory_range(size, gpu, cpu)])
                if resource is not None:
                    self.bindings[address(row['pds_address'])].append((resource, row['index_u16']))
        for stream, vdm in enumerate(scene.get('vdm', ())):
            self.index_stream(stream, vdm['commands'])

    def pds_bindings(self, gpu):
        if not gpu:
            return ()
        try:
            cpu = self.memory.cpu_address(gpu)
        except ValueError:
            cpu = None
        return [binding for pointer in {gpu, cpu} for binding in self.bindings.get(pointer, ())]

    def index_stream(self, stream, commands):
        secondary, primary = (), ()
        witnessed, updated = set(), set()

        def binding_state(*stages):
            if any(stage in updated for stage in stages):
                return 'state_updates'
            if stages and all(stage in witnessed for stage in stages):
                return 'inherited_state'
            return None

        for command in commands:
            if 'mte_error' in command:
                witnessed.difference_update(('fragment_secondary', 'fragment_primary'))
                updated.difference_update(('fragment_secondary', 'fragment_primary'))
            if 'fragment_pds' in command.get('mte_update', {}):
                updated.update(('fragment_secondary', 'fragment_primary'))
                witnessed.update(('fragment_secondary', 'fragment_primary'))
            if command['kind'] == 'pds_state' and not command.get('mte_emit'):
                bindings = self.pds_bindings(address(command.get('pds_gpu_address')))
                if command.get('secondary'):
                    secondary = bindings
                    stage = 'vertex_secondary'
                else:
                    primary = bindings
                    stage = 'vertex_primary'
                updated.add(stage)
                witnessed.add(stage)
            if command['kind'] != 'indexed_draw':
                continue
            draw = dict(stream=stream, draw=command['draw_index'])
            for (_, role), resource in self.attachments.items():
                resource['draws'].append(dict(draw, role=role))
            if 'pds_gpu_address' in command:
                primary = self.pds_bindings(address(command['pds_gpu_address']))
                updated.add('vertex_primary')
                witnessed.add('vertex_primary')
            stages = [('vertex_secondary', secondary), ('vertex_primary', primary)]
            fragment = command.get('pipeline_state', {}).get('fragment_pds')
            if fragment:
                bindings = fragment_pds_bindings(int(word, 16) for word in fragment)
                for stage, (gpu, _) in zip(('fragment_secondary', 'fragment_primary'), bindings):
                    stages.append((stage, self.pds_bindings(gpu)))
            for stage, bindings in stages:
                seen = set()
                for resource, slot in bindings:
                    if (id(resource), slot) not in seen:
                        self.note_binding(resource, dict(draw, role=stage, slot=slot), binding_state(stage))
                        seen.add((id(resource), slot))
            self.index_draw(draw, command, binding_state)
            updated.clear()

    def index_texture(self, texture, use, state):
        base = address(texture['gpu_address'])
        ranges = [self.memory_range(level['bytes'], base + level['offset'],
                                    face=level['face'], level=level['level']) for level in texture.get('levels', ())]
        if 'palette_gpu_address' in texture:
            ranges.append(self.memory_range(texture['palette_bytes'], address(texture['palette_gpu_address']),
                                            part='palette'))
        resource = self.record('texture', tuple(texture['words']), ranges,
                               width=texture['width'], height=texture['height'], format=texture['format'])
        self.note_binding(resource, use, state)

    def index_draw(self, draw, command, binding_state):
        known_slots = {binding['texture_state_index']: binding['slot'] for binding in command.get('fragment_textures', ())}
        for index, texture in enumerate(command.get('textures', ())):
            use = dict(draw, role='fragment_texture')
            if index in known_slots:
                use['slot'] = known_slots[index]
            self.index_texture(texture, use,
                               binding_state('fragment_primary', 'fragment_secondary'))
        for binding in command.get('vertex_textures', ()):
            self.index_texture(binding['texture'], dict(draw, role='vertex_texture', slot=binding['slot']),
                               binding_state('vertex_secondary'))
        gpu = address(command['index_gpu_address'])
        index_bits = command['index_bits']
        size = command['index_buffer_count'] * (index_bits // 8)
        resource = self.record('indices', (gpu, size, index_bits), [self.memory_range(size, gpu)],
                               index_bits=index_bits)
        if resource is not None:
            resource['draws'].append(dict(draw, role='index_buffer'))
        for slot, attribute in enumerate(command.get('vertex_attributes', ())):
            gpu, size = address(attribute.get('data_gpu_address')), attribute.get('bytes')
            if gpu is None:
                continue
            stride, fetch = attribute['stride'], attribute['dma_bytes']
            resource = self.record('vertex_attribute', (gpu, size, stride, fetch), [self.memory_range(size, gpu)],
                                   stride_bytes=stride, fetch_bytes=fetch)
            self.note_binding(resource, dict(draw, role='vertex_fetch', slot=slot), binding_state('vertex_primary'))

    def query(self, target, space):
        matches = []
        for resource in self.resources.values():
            if any(span[space] is not None and span[space] <= target < span[space] + span['bytes']
                   for span in resource['ranges']):
                aliases = []
                for other in self.resources.values():
                    if other is resource:
                        continue
                    overlap = []
                    for first in resource['ranges']:
                        for second in other['ranges']:
                            result = intersect(first, second)
                            if result and result not in overlap:
                                overlap.append(result)
                    if overlap:
                        aliases.append(dict(describe(other), overlaps=overlap))
                matches.append(dict(describe(resource), aliases=aliases))
        return matches

    def draw_resources(self, stream, draw):
        for resource in self.resources.values():
            references = [row for row in resource['draws'] if (row['stream'], row['draw']) == (stream, draw)]
            if references:
                result = dict(describe(resource), draws=references)
                for name in ('state_updates', 'inherited_state'):
                    result[name] = [row for row in resource[name] if (row['stream'], row['draw']) == (stream, draw)]
                yield result


def intersect(first, second):
    # Two GPU views can map distinct GPU addresses onto the same CPU storage.
    for coordinate in ('cpu_address', 'gpu_address'):
        left, right = first[coordinate], second[coordinate]
        if left is not None and right is not None:
            start, end = max(left, right), min(left + first['bytes'], right + second['bytes'])
            return {coordinate: hex32(start), 'bytes': end - start} if start < end else None
    return None


def describe(resource):
    ranges = []
    for item in resource['ranges']:
        span = {key: value for key, value in item.items() if value is not None}
        for coordinate in ('gpu_address', 'cpu_address'):
            if coordinate in span:
                span[coordinate] = hex32(span[coordinate])
        ranges.append(span)
    return dict(resource, ranges=ranges)


def resolve_native_index_lists(versions, index_lists):
    """Assign kind-17 IDs to ordered VDM index lists and their captured views."""
    resources = {}
    commands = {}
    for command, (gpu, count, width, selector) in index_lists.items():
        if selector is None:
            continue
        stage, request = selector
        version = versions[stage][request]
        key = gpu, count, width, version
        if key not in resources:
            cpu, size, partition_versions = version
            resources[key] = dict(kind=17, resource_id=len(resources), gpu_address=hex32(gpu),
                                  count=count, index_bits=width, memory_version=dict(
                                      cpu_address=hex32(cpu), bytes=size, versions=partition_versions))
        commands[command] = resources[key]['resource_id']
    return commands, list(resources.values())


def native_index_buffer_report(capture, *, first_frame_only=False):
    """Return the stock index-buffer catalog and both native draw maps."""
    from sgx_memory_feed import capture_scenes, memory_feed
    from sgx_memory_versions import memory_version_keys

    index_lists = {}

    def index_list(command, address, count, width, selector):
        index_lists[id(command)] = address, count, width, selector

    stages, _, _ = memory_feed(capture, index_list_sink=index_list, first_frame_only=first_frame_only)
    indices, resources = resolve_native_index_lists(memory_version_keys(stages), index_lists)
    references = {}
    draws = {}
    for scene in capture_scenes(capture, first_frame_only=first_frame_only):
        si = scene['index']
        for command in scene['vdm'][0]['draws']:
            if id(command) not in indices:
                raise ValueError('Indexed draw has no complete native index-buffer view')
            ident = indices[id(command)]
            draw = command['draw_index']
            draws[si, draw] = ident
            row = references.setdefault((si, ident), dict(
                scene=si, stream=0, kind=17, resource_id=ident, set_at_draws=[], used_at_draws=[]))
            row['set_at_draws'].append(draw)
            row['used_at_draws'].append(draw)
    return dict(resources=resources, references=list(references.values()), draws=draws)
