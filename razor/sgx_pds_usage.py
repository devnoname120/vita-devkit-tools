"""Native PDS and USSE resource IDs and draw references from captured SGX."""
from collections import defaultdict

from sgx_memory_feed import capture_scenes, memory_feed
from sgx_memory_versions import memory_version_keys
from sgx_pds import hex32
from sgx_program_usage import FRAGMENT_DISABLED, MASK_UPDATE, fragment_mode


ROLES = {
    0: 'mte',
    1: 'vertex_primary',
    2: 'vertex_secondary',
    3: 'fragment_primary',
    4: 'fragment_secondary',
    5: 'vertex_fence',
    6: 'standalone_vertex_processing',
}
INHERITED_ROLES = (1, 2, 3, 4)


def native_pds_report(capture, *, first_frame_only=False):
    """Return the stock PDS/USSE catalog and scene-local Set At/Used At Draw lists."""
    visits = []

    def record(command, role, pds, compiled):
        if role not in ROLES:
            raise ValueError('Unverified native vertex-processing resource role')
        visits.append((command, role, pds, compiled))

    stages, _, _ = memory_feed(capture, program_usage_sink=record, first_frame_only=first_frame_only)
    versions = memory_version_keys(stages)
    resources = []
    indices = defaultdict(dict)
    commands = defaultdict(list)

    def lookup(kind, values, selector):
        stage, request = selector
        memory = versions[stage][request]
        key = values, memory
        category = indices[kind]
        if key not in category:
            cpu, size, partition_versions = memory
            row = dict(kind=kind, resource_id=len(category),
                       role=ROLES[kind - 7 if kind >= 7 else kind], gpu_address=hex32(values[0]),
                       memory_version=dict(cpu_address=hex32(cpu), bytes=size, versions=partition_versions))
            if kind < 7:
                row['data_bytes'] = values[1]
            else:
                row.update(program_extent=values[1], texture_inputs=values[2])
            category[key] = row['resource_id']
            resources.append(row)
        return kind, category[key]

    for command, role, pds, compiled in visits:
        pds_gpu, data_bytes, pds_selector = pds
        refs = [lookup(role, (pds_gpu, data_bytes), pds_selector)]
        if compiled is not None:
            gpu, extent, texture_inputs, _, selector = compiled
            refs.append(lookup(role + 7, (gpu, extent, texture_inputs), selector))
        commands[id(command)].append((role, refs))

    references = {}
    terminal_positions = []
    for scene in capture_scenes(capture, first_frame_only=first_frame_only):
        scene_id = scene['index']
        active = {}
        pending, other = [], []

        def update(refs, position, field):
            for kind, resource_id in dict.fromkeys(refs):
                row = references.setdefault(
                    (scene_id, kind, resource_id),
                    dict(scene=scene_id, stream=0, kind=kind, resource_id=resource_id,
                         set_at_draws=[], used_at_draws=[]))
                row[field].append(position)

        stream = scene['vdm'][0]
        for command in stream['commands']:
            for role, refs in commands[id(command)]:
                pending.extend(refs)
                if role in INHERITED_ROLES:
                    active[role] = refs
                else:
                    other.extend(refs)
            if command['kind'] != 'indexed_draw':
                continue
            state = command['pipeline_state']
            front, back = (int(state[field][0], 16) if field in state else None
                           for field in ('front_isp', 'back_isp'))
            if front is None:
                raise ValueError('Native PDS references require defined front ISP state')
            mode = fragment_mode(front, back)
            position = command['draw_index']
            update(pending, position, 'set_at_draws')
            # Both modes suppress fragment uses while retaining the explicit sets and bindings.
            roles = (1, 2) if mode in (MASK_UPDATE, FRAGMENT_DISABLED) else INHERITED_ROLES
            inherited = [ref for role in roles for ref in active.get(role, ())]
            update(inherited + other, position, 'used_at_draws')
            pending.clear()
            other.clear()
        if pending:
            position = len(stream['draws'])
            update(pending, position, 'set_at_draws')
            update(other, position, 'used_at_draws')
            terminal_positions.append(dict(scene=scene_id, stream=0, draw=position))
    return dict(resources=resources, references=list(references.values()),
                terminal_positions=terminal_positions)
