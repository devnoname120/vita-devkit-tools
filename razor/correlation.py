"""Native Razor GPU bookmark correlation, verified in the reference GPU analyzer.

10204DA0/10202000 associate job intervals with B2 metadata through job end.
102044A0 groups jobs into scenes per PID and numbers scenes per GPU frame.
Incomplete captures retain unknown identities instead of using recorder PID,
application heartbeats or SCNE ordinals as replacements.
"""
import bisect
from collections import defaultdict

from metrics import CATALOG


def label_bookmark(bookmark):
    channel = f'{"B" if bookmark["fifo"] else "A"}{bookmark["channel"]}'
    names = [item['name'] for item in CATALOG['bookmarks']
             if item['channel'] == channel and bookmark['value'] & item['mask'] == item['value']]
    return dict(bookmark, channel_name=channel, names=names)


def scene_job_details(job):
    """Interpret the native PMON job flags as Razor's job details do."""
    flags = job.get('scene_flags')
    if flags is None:
        return {}
    # the reference GPU analyzer 0x101dce00, string resources 1807–1813.
    if job['stage'] == 'TA':
        causes = ((0x04000000, 'mid_scene_flush'), (0x00400000, 'vdm_ring_overflow'),
                  (0x00800000, 'vertex_ring_overflow'), (0x01000000, 'fragment_ring_overflow'),
                  (0x02000000, 'fragment_usse_ring_overflow'))
        return dict(early_flush_causes=[name for mask, name in causes if flags & mask])
    if job['stage'] != '3D':
        return {}
    partial = job.get('partial_render')
    if partial is not False:
        return dict(partial_render=partial)
    causes = ((0x4000, 'fragment_ring_overflow'), (0x8000, 'fragment_usse_ring_overflow'))
    result = dict(partial_render=False,
                  early_flush_causes=[name for mask, name in causes if flags & mask],
                  macrotile_sync=not bool(flags & 0x2000), depth_only=bool(flags & 0x10),
                  sets_vertex_dependency=bool(flags & 0x200))
    if result['macrotile_sync']:
        index, count = job.get('mt_ordinal'), job.get('mt_count')
        known = index is not None and count is not None and 0 <= index < count
        result['macrotile'] = dict(index=index if known else None, count=count)
    return result


def native_metadata(bookmarks, *, annotate=False):
    """Index native GPU metadata and optionally attach it to its source bookmarks."""
    metadata, low = defaultdict(list), {}
    for index, event in enumerate(sorted(bookmarks, key=lambda b: (b['epoch'], b['ticks']))):
        if (event['fifo'], event['channel']) != (1, 2):
            continue
        value, epoch = event['value'], event['epoch']
        high = value >> 24
        stage, field, decoded = None, None, None
        if high in (0x10, 0x11, 0x12, 0x13):
            stage, field, decoded = ('TA', '3D', '3D', '2D')[high - 0x10], 'frame', value & 0xffffff
            if stage == '3D':
                metadata[epoch, stage, 'partial_render'].append((event['ticks'], high == 0x12, index))
        elif value & 0xfc000000 in (0x30000000, 0x34000000, 0x38000000):
            stage = {0x30000000: 'TA', 0x34000000: '3D', 0x38000000: '2D'}[value & 0xfc000000]
            key = epoch, stage
            field = 'pid'
            if not value & 0x02000000:
                low[key] = value & 0xffff
            elif key in low:
                decoded = low.pop(key) | ((value & 0xffff) << 16)
        elif value & 0xf0000000 == 0x20000000:
            stage, field, decoded = 'TA', 'scene_flags', value & 0xfffffff
        elif value & 0xf0000000 == 0x50000000:
            stage, field, decoded = '3D', 'scene_flags', value & 0xfffffff
        elif high == 0x40:
            stage, field, decoded = 'TA', 'master_batch_count', value & 0x1fff
        elif high == 0x14:
            stage, field, decoded = '3D', 'mt_count', value & 0xff
        if field:
            metadata[epoch, stage, field].append((event['ticks'], decoded, index))
            if annotate:
                details = {'stage': stage, field: decoded}
                if field == 'frame' and stage == '3D':
                    details['partial_render'] = high == 0x12
                event['gpu_metadata'] = details
    return metadata


def correlate(jobs, bookmarks, events, *, annotate_bookmarks=False):
    metadata = native_metadata(bookmarks, annotate=annotate_bookmarks)
    metadata_times = {key: [item[0] for item in stream] for key, stream in metadata.items()}
    contexts = defaultdict(list)
    for job in jobs:
        stage, epoch = job['stage'], job['epoch']
        context = []
        for field in ('frame', 'pid', 'scene_flags', 'mt_count', 'partial_render'):
            stream = metadata.get((epoch, stage, field), [])
            at = bisect.bisect_right(metadata_times.get((epoch, stage, field), []), job['end_ticks']) - 1
            if at >= 0:
                _, value, index = stream[at]
                job[field] = value
                if field in ('frame', 'pid', 'scene_flags'):
                    context.append(index)
                if field == 'mt_count':
                    job['mt_bookmark'] = index
        job.setdefault('frame', None)
        job.setdefault('pid', None)
        job['scene'] = None
        job['frame_source'] = 'native GPU bookmark' if job['frame'] is not None else 'unavailable'
        job['attribution'] = 'native GPU bookmark' if job['pid'] is not None else 'unavailable'
        if len(context) == 3 and job['frame'] is not None and job['pid'] is not None:
            contexts[epoch, stage, job['pid'], job['frame'], tuple(context)].append(job)

    # Jobs on different cores with the same native metadata describe one kick.
    kicks = []
    for context, lane_jobs in contexts.items():
        current, end = [], None
        for job in sorted(lane_jobs, key=lambda item: item['start_ticks']):
            if current and job['start_ticks'] > end:
                kicks.append((context, current))
                current = []
            current.append(job)
            end = max(end or 0, job['end_ticks'])
        if current:
            kicks.append((context, current))
    kicks.sort(key=lambda item: min(j['start_ticks'] for j in item[1]))
    vertex_activity = defaultdict(list)
    for job in jobs:
        if job['stage'] == 'TA':
            vertex_activity[job['epoch']].append((job['start_ticks'], job['end_ticks']))
    vertex_bounds = {}
    for epoch, intervals in vertex_activity.items():
        merged = []
        for start, end in sorted(intervals):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        for offset, interval in enumerate(merged):
            vertex_bounds[epoch, interval] = merged[offset + 1][0] if offset + 1 < len(merged) else None
    active, counters, frames, known, scenes = {}, {}, {}, set(), []
    mts = {}
    for kick_index, ((epoch, stage, pid, frame, context), kick_jobs) in enumerate(kicks):
        if stage not in ('TA', '3D'):
            continue
        key = epoch, stage, pid
        if key not in frames or frames[key] != frame:
            if key in frames:
                known.add(key)
            frames[key] = frame
            counters[key] = 0
            active.pop(key, None)
        if key not in active:
            scene = dict(id=len(scenes), epoch=epoch, stage=stage, pid=pid, frame=frame,
                         ordinal=counters[key] if key in known else None,
                         ordinal_complete=key in known, complete=False, end_observed=False, job_indices=[])
            active[key] = scene
            scenes.append(scene)
        scene = active[key]
        for job in kick_jobs:
            job['scene'] = scene['ordinal']
            job['native_scene_group'] = scene['id']
            job['native_kick_index'] = kick_index
            job['scene_source'] = 'native GPU flags'
            scene['job_indices'].append(job['index'])
        flags = kick_jobs[0]['scene_flags']
        if stage == 'TA':
            start = min(job['start_ticks'] for job in kick_jobs)
            end = max(job['end_ticks'] for job in kick_jobs)
            if (epoch, (start, end)) in vertex_bounds:
                # The master draw count is written after the kick's activity
                # can end. PSP2Razor 0x10204da0 reads up to the next TA start.
                # Use a new record in this kick window, never an earlier count.
                limit = vertex_bounds[epoch, (start, end)]
                count_key = epoch, stage, 'master_batch_count'
                times = metadata_times.get(count_key, [])
                offset = bisect.bisect_left(times, start)
                if offset < len(times) and (limit is None or times[offset] < limit):
                    ticks, count, _ = metadata[count_key][offset]
                    for job in kick_jobs:
                        job.update(master_batch_count=count, master_batch_tick=ticks)
            final = bool(flags & 2) and not flags & 0x07c00000
        else:
            # 10202000: an MT-count bookmark starts index zero. Consecutive
            # disjoint fragment jobs without new frame/PID/flags increment it.
            first = kick_jobs[0]
            mt_key = first.get('mt_bookmark')
            count = first.get('mt_count', 0)
            previous = mts.get(key)
            ordinal = None
            if mt_key is not None and count:
                if previous is None or previous[0] != mt_key:
                    ordinal = 0
                elif previous[1] == context and previous[2] is not None and previous[2] + 1 < count:
                    ordinal = previous[2] + 1
                mts[key] = mt_key, context, ordinal
            for job in kick_jobs:
                job['mt_ordinal'] = ordinal
            final = (bool(flags & 0x2000) or ordinal is not None and ordinal == count - 1)
            final = final and not flags & 0xc000 and not first.get('partial_render', False)
        if final:
            scene['end_observed'] = True
            scene['complete'] = scene['ordinal_complete'] and not any(j.get('truncated') for j in kick_jobs)
            if stage == 'TA' and scene['complete']:
                scene['master_draw_count'] = kick_jobs[0].get('master_batch_count')
            counters[key] += 1
            del active[key]

    # Use native (PID, frame, ordinal) to join TA and fragment scene groups once
    # ordinals are established. Initial partial-frame groups stay distinct.
    identities = {}
    for scene in scenes:
        identity = (scene['epoch'], scene['pid'], scene['frame'], scene['ordinal'])
        if scene['ordinal'] is not None:
            scene['identity'] = identities.setdefault(identity, len(identities))

    lanes = defaultdict(list)
    for job in jobs:
        lanes[job['epoch'], job['stage'], job['core']].append(job)
    lane_times = {}
    for key, lane in lanes.items():
        lane.sort(key=lambda item: item['start_ticks'])
        monotonic = all(a['end_ticks'] <= b['start_ticks'] for a, b in zip(lane, lane[1:]))
        if monotonic:
            lane_times[key] = ([j['start_ticks'] for j in lane], [j['end_ticks'] for j in lane])
    correlated_events = []
    for event in events:
        key = event['epoch'], event['stage'], event['core']
        lane = lanes.get(key, [])
        if key in lane_times:
            starts, ends = lane_times[key]
            overlaps = lane[bisect.bisect_right(ends, event['start_ticks']):
                            bisect.bisect_left(starts, event['end_ticks'])]
        else:
            overlaps = [j for j in lane if j['start_ticks'] < event['end_ticks'] and j['end_ticks'] > event['start_ticks']]
        cursor = event['start_ticks']
        for job in sorted(overlaps, key=lambda item: item['start_ticks']):
            start, end = max(cursor, job['start_ticks']), min(event['end_ticks'], job['end_ticks'])
            if cursor < start:
                correlated_events.append(dict(event, start_ticks=cursor, end_ticks=start,
                    pid=None, frame=None, scene=None, job_index=None))
            if start < end:
                part = dict(event, start_ticks=start, end_ticks=end, job_index=job['index'])
                for field in ('pid', 'frame', 'scene', 'native_scene_group'):
                    part[field] = job.get(field)
                correlated_events.append(part)
                cursor = end
        if cursor < event['end_ticks']:
            correlated_events.append(dict(event, start_ticks=cursor, end_ticks=event['end_ticks'],
                pid=None, frame=None, scene=None, job_index=None))
    return scenes, correlated_events
