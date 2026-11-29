"""Project the native GXM program resource catalog and draw reference maps."""

from sgx_memory_feed import capture_scenes, memory_feed
from sgx_pds import hex32
from shader_perf import native_shader_indices


PROGRAM_KINDS = {'fragment': 18, 'vertex': 19}
MASK_UPDATE = 3
FRAGMENT_DISABLED = 6


def fragment_mode(front, back):
    """Return the native mode for masking, disabled and rendering fragment state."""
    if front is None:
        return FRAGMENT_DISABLED
    if (front & 0x0e000000) == 0x06000000:
        return MASK_UPDATE
    two_sided = bool(front & 0x800) and back is not None
    if front & 0x200000 and (not two_sided or back & 0x200000):
        return FRAGMENT_DISABLED
    return 0


def native_program_report(capture, *, first_frame_only=False):
    """Return exact native program IDs and reference lists for a complete frame."""
    fragment_updates = {}

    def record_fragment(command, pair):
        fragment_updates[id(command)] = pair

    stages, _, draw_pairs = memory_feed(capture, fragment_program_sink=record_fragment,
                                       first_frame_only=first_frame_only)
    candidates, by_scene = {}, {}
    for scene in capture_scenes(capture, first_frame_only=first_frame_only):
        scene_index = scene['index']
        front = back = None
        events = []
        for command_index, command in enumerate(scene['vdm'][0]['commands']):
            if 'mte_update' in command:
                update = command['mte_update']
                if 'front_isp' in update:
                    front = int(update['front_isp'][0], 16)
                if 'back_isp' in update:
                    back = int(update['back_isp'][0], 16)
                mode = fragment_mode(front, back)
                pair = fragment_updates.get(id(command))
                key = scene_index, command_index, 'fragment'
                if pair is not None and all(pair) and mode != MASK_UPDATE:
                    candidates[key] = pair
                reset = pair is not None or mode in (MASK_UPDATE, FRAGMENT_DISABLED)
                events.append((key, (mode, reset)))
            if command['kind'] == 'indexed_draw':
                draw = command['draw_index']
                key = scene_index, command_index, 'vertex'
                candidates[key] = draw_pairs[scene_index, draw, 'vertex']
                events.append((key, draw))
        by_scene[scene_index] = events

    native = native_shader_indices(stages, candidates)
    resources = {}
    references = {}
    draws = {}
    fragment_commands = {}
    for key, (index, programs) in native.items():
        stage = key[2]
        if (stage, index) in resources:
            continue
        row = dict(kind=PROGRAM_KINDS[stage], stage=stage, resource_id=index)
        for role, (gpu, extent, inputs, version, _) in zip(('primary', 'secondary'), programs):
            cpu, size, partition_versions = version
            row[role] = dict(gpu_address=hex32(gpu), program_extent=extent,
                             texture_inputs=inputs, memory_version=dict(
                                 cpu_address=hex32(cpu), bytes=size, versions=partition_versions))
        resources[stage, index] = row
    for scene, events in by_scene.items():
        fragment = vertex = None
        fragment_set = False
        for key, data in events:
            if key[2] == 'fragment':
                mode, reset = data
                if reset:
                    fragment = None
                    fragment_set = False
                if key in native:
                    resource = native[key][0]
                    fragment_commands[key[:2]] = resource
                    if mode != FRAGMENT_DISABLED:
                        fragment = resource
                        fragment_set = True
                continue
            draw = data
            previous = vertex
            vertex = native[key][0]
            draws[scene, draw] = dict(vertex=vertex, fragment=fragment)
            for stage, ident, updated in (('vertex', vertex, vertex != previous),
                                          ('fragment', fragment, fragment_set)):
                if ident is None:
                    continue
                row = references.setdefault((scene, stage, ident), dict(
                    scene=scene, stream=0, kind=PROGRAM_KINDS[stage], stage=stage,
                    resource_id=ident, set_at_draws=[], used_at_draws=[]))
                row['used_at_draws'].append(draw)
                if updated:
                    row['set_at_draws'].append(draw)
            fragment_set = False
    return dict(resources=list(resources.values()), references=list(references.values()),
                draws=draws, fragment_commands=fragment_commands)
