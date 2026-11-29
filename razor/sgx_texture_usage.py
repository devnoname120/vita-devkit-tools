"""Build the stock texture reference maps from native PDS visitor groups."""

from sgx_memory_feed import capture_scenes, memory_feed
from sgx_program_usage import FRAGMENT_DISABLED, MASK_UPDATE, fragment_mode
from sgx_tables import native_texture_catalog


def native_texture_reference_report(capture, *, first_frame_only=False):
    """Return separate typed Set At Draw and Used At Draw references."""
    visited = {}

    def record_binding(command, group, textures):
        visited[id(command)] = group, textures

    stages, occurrences, _ = memory_feed(capture, texture_binding_sink=record_binding,
                                         first_frame_only=first_frame_only)
    scenes = capture_scenes(capture, first_frame_only=first_frame_only)
    _, indexed = native_texture_catalog(scenes[0]['frame'], stages, occurrences)
    references, draws = {}, {}
    for scene in scenes:
        scene_index = scene['index']
        state = {group: set() for group in ('fragment', 'vertex_secondary', 'vertex_primary')}
        pending = set()
        front = back = None
        for command in scene['vdm'][0]['commands']:
            update = command.get('mte_update', {})
            if 'front_isp' in update:
                front = int(update['front_isp'][0], 16)
            if 'back_isp' in update:
                back = int(update['back_isp'][0], 16)
            binding = visited.get(id(command))
            if binding is not None:
                group, rows = binding
                state[group] = {indexed[row] for row in rows}
                pending.update(state[group])
            if command['kind'] != 'indexed_draw':
                continue
            # Mask and disabled draws retain the fragment binding but the
            # native use map omits that group for those draws.
            used = state['vertex_secondary'] | state['vertex_primary']
            if fragment_mode(front, back) not in (MASK_UPDATE, FRAGMENT_DISABLED):
                used.update(state['fragment'])
            draw = command['draw_index']
            draws[scene_index, draw] = dict(set_at_draw=sorted(pending), used_at_draw=sorted(used))
            for resource in sorted(pending | used):
                row = references.setdefault((scene_index, resource), dict(
                    scene=scene_index, stream=0, kind=14, resource_id=resource,
                    set_at_draws=[], used_at_draws=[]))
                if resource in pending:
                    row['set_at_draws'].append(draw)
                if resource in used:
                    row['used_at_draws'].append(draw)
            pending.clear()
        if pending:
            raise ValueError('Native texture references after the last indexed draw are unresolved')
    return dict(references=list(references.values()), draws=draws)
