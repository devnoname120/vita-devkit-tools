"""CPU and display intervals from native Razor A8 and B3 bookmarks."""
from collections import defaultdict


GXM_RANGES = {
    0x10: (0x11, 'sceGxmBeginScene to sceGxmEndScene', 'scene'),
    0x13: (0x14, 'sceGxmFinish', 'gxm'),
    0x15: (0x16, 'sceGxmDisplayQueueAddEntry', 'queue'),
    0x17: (0x18, 'sceGxmDisplayQueueFinish', 'queue'),
    0x19: (0x1a, 'sceGxmTransferFinish', 'gxm'),
    0x1b: (0x1c, 'sceGxmNotificationWait', 'gxm'),
    0x1d: (0x1e, 'sceGxmKick', 'gxm'),
}
GXM_TAGS = {tag: begin for begin, (end, _, _) in GXM_RANGES.items() for tag in (begin, end)}


def cpu_events(capture, pid=None):
    """Pair only unambiguous endpoints within a native PA loss epoch."""
    clock = (capture.get('pa_config') or {}).get('pa_mhz')
    owner = capture.get('pmon', {}).get('target_info', {}).get('pid') or None
    events, open_ranges = [], {}
    unmatched_ends = 0
    last_vcount = {}
    pending_flip = {}
    for bookmark in sorted(capture.get('pa_bookmarks', ()), key=lambda b: (b['epoch'], b['ticks'])):
        channel = bookmark['fifo'], bookmark['channel']
        if channel not in ((0, 8), (1, 3)):
            continue
        epoch, tick, value = (bookmark[name] for name in ('epoch', 'ticks', 'value'))
        tag, payload = value >> 24, value & 0xffffff
        point = dict(epoch=epoch, start_ticks=tick, start_value=value, pid=owner)
        if channel == (1, 3) and tag == 0x11:
            duplicate = last_vcount.get(epoch) == payload
            events.append(dict(point, kind='vsync', name='VSYNC start', pid=None,
                               vcount=payload, repeated_vcount=duplicate))
            if not duplicate and epoch in pending_flip:
                pending_flip.pop(epoch).update(next_vsync_ticks=tick, next_vsync_vcount=payload)
            last_vcount[epoch] = payload
            continue
        if pid is not None and pid != owner:
            continue
        if channel == (1, 3):
            if tag == 0x10:
                scheduled = bool(payload & 0x800000)
                earlier = pending_flip.pop(epoch, None)
                if earlier is not None:
                    earlier['superseded_ticks'] = tick
                event = dict(point, kind='flip', name='sceDisplaySetFrameBuf', scheduled=scheduled)
                events.append(event)
                if scheduled:
                    pending_flip[epoch] = event
                continue
            if tag not in (0x12, 0x13):
                continue
            begin_tag, end_tag, key_payload = 0x12, 0x13, payload
            name, kind = 'sceDisplayWaitVblankStartMulti', 'vsync_wait'
            point.update(wait_flags=(payload >> 16) & 3, wait_vblanks=payload & 0xffff)
        else:
            if value == 0xb0bafe77:
                events.append(dict(point, kind='heartbeat', name='sceGxmPadHeartbeat'))
                continue
            if tag == 0x12:
                events.append(dict(point, kind='scene', name='sceGxmMidSceneFlush', frame=payload))
                continue
            begin_tag = GXM_TAGS.get(tag)
            if begin_tag is None:
                continue
            end_tag, name, kind = GXM_RANGES[begin_tag]
            # Scene end and kick markers split the payload into a 16-bit
            # frame and an extra byte. Only BeginScene carries all 24 bits.
            key_payload = payload & 0xffff if begin_tag in (0x10, 0x1d) else payload
            if begin_tag == 0x1d:
                point['frame_low16'] = key_payload
                if tag == begin_tag:
                    point['scene'] = payload >> 16
            else:
                point['frame'] = payload
        key = epoch, channel, begin_tag, key_payload
        if tag == begin_tag:
            depth, _ = open_ranges.get(key, (0, None))
            open_ranges[key] = (depth + 1, point if depth == 0 else None)
            continue
        depth, first = open_ranges.pop(key, (0, None))
        if depth > 1:
            open_ranges[key] = (depth - 1, None)
        if first is None or tick < first['start_ticks'] or tag != end_tag:
            unmatched_ends += 1
            continue
        event = dict(first, kind=kind, name=name, end_ticks=tick, end_value=value)
        if begin_tag == 0x10 and channel == (0, 8):
            event['scene'] = payload >> 16
        if begin_tag == 0x1d and channel == (0, 8):
            event['end_payload_high8'] = payload >> 16
        events.append(event)
    unmatched_starts = sum(depth for depth, _ in open_ranges.values())

    cpu_scenes = defaultdict(list)
    for event in events:
        if event['kind'] == 'scene' and 'end_ticks' in event:
            key = event['epoch'], event['frame'], event['scene']
            cpu_scenes[key].append(event)
            event['gpu_scene_groups'] = []
    if owner is not None:
        jobs = {job['index']: job for job in capture.get('pa_jobs', ())}
        for scene in capture.get('gpu_instrumentation', {}).get('scenes', ()):
            if scene['pid'] != owner or scene['ordinal'] is None:
                continue
            candidates = cpu_scenes.get((scene['epoch'], scene['frame'], scene['ordinal']), [])
            if len(candidates) == 1:
                event = candidates[0]
                if all(jobs[index]['start_ticks'] >= event['start_ticks'] for index in scene['job_indices']):
                    event['gpu_scene_groups'].append(scene['id'])
    return dict(pa_mhz=clock, target_pid=owner,
                skipped=dict(unmatched_starts=unmatched_starts, unmatched_ends=unmatched_ends),
                events=sorted(events, key=lambda event: (event['epoch'], event['start_ticks'])))
