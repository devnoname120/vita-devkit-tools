"""Stock Razor Job Active brackets and native PMON scene kicks."""
from collections import defaultdict

from metrics import CATALOG


SDK_JOB_METRICS = {
    'MTRC_EVENT_VERTEX_PROCESSING': 'TA',
    'MTRC_EVENT_FRAGMENT_PROCESSING': '3D',
}
BOOKMARK_STAGES = {
    0x10: ('TA', 'frame'),
    0x11: ('3D', 'frame'),
    0x12: ('3D', 'partial_render'),
    0x14: ('3D', 'macrotile_count'),
    0x40: ('TA', 'master_draw_count'),
}


def counted_job_windows(ticks, active):
    """The stock event loop reads the next value at the current timestamp."""
    start = None
    for index, running in enumerate(active[1:]):
        if running:
            if start is None:
                start = index
        elif start is not None:
            yield ticks[start], ticks[index], start, index
            start = None
    if start is not None:
        yield ticks[start], ticks[-1], start, len(ticks) - 1


def combined_job_windows(lanes):
    """Merge the first strictly overlapping interval in the native lane order."""
    combined = []
    for lane in lanes:
        for start, end, first, last in lane:
            for index, (low, high, begin, finish) in enumerate(combined):
                if start < high and end > low:
                    combined[index] = (min(low, start), max(high, end),
                                       first if start < low else begin, last if end > high else finish)
                    break
                if end < low:
                    combined.insert(index, (start, end, first, last))
                    break
            else:
                combined.append((start, end, first, last))
    return combined


def kickoff_bookmarks(bookmarks):
    """Index raw B2 inputs so the stock kick scan can consume each once."""
    tracks = defaultdict(list)
    for row in sorted(bookmarks, key=lambda row: row['ticks']):
        if (row['fifo'], row['channel']) != (1, 2):
            continue
        value = row['value']
        prefix = value & 0xfc000000
        key = BOOKMARK_STAGES.get(value >> 24)
        if prefix in (0x30000000, 0x34000000):
            key = ('TA' if prefix == 0x30000000 else '3D', 'pid')
        elif value >> 28 in (2, 5):
            key = ('TA' if value >> 28 == 2 else '3D', 'scene_flags')
        if key:
            tracks[key].append((row['ticks'], value))
    return tracks


def pmon_kicks(lanes, tracks, stage):
    parents = combined_job_windows(lanes)
    if not parents:
        return []
    frames, pids, flags, counts = (tracks[stage, key] for key in
                                    ('frame', 'pid', 'scene_flags', 'master_draw_count'))
    if stage == '3D':
        frames = sorted([*frames, *tracks[stage, 'partial_render']],
                        key=lambda marker: (marker[0], marker[1] >> 24 != 0x12))
        counts = tracks[stage, 'macrotile_count']
    frame_at = flags_at = 0
    pid_at = int(bool(pids and pids[0][1] & 0x02000000))
    count_at = int(bool(stage == 'TA' and counts and counts[0][0] < parents[0][0]))
    macrotile_context = None
    macrotile_index = 0
    kicks = []
    for index, (start, end, _, _) in enumerate(parents):
        bounds = [next(([low, high] for low, high, _, _ in lane if start <= low and high <= end), None)
                  for lane in lanes]
        kick = dict(bounds=[*bounds, [start, end]], frame=None, pid=None, scene_flags=None)
        partial_render = False
        if frame_at < len(frames) and frames[frame_at][0] <= end:
            kick['frame'] = frames[frame_at][1] & 0xffffff
            partial_render = frames[frame_at][1] >> 24 == 0x12
            frame_at += 1
        if pid_at + 1 < len(pids) and pids[pid_at + 1][0] <= end:
            low, high = pids[pid_at][1], pids[pid_at + 1][1]
            kick['pid'] = (low & 0xffff) | ((high & 0xffff) << 16)
            pid_at += 2
        if flags_at < len(flags) and flags[flags_at][0] <= end:
            kick['scene_flags'] = flags[flags_at][1] & 0xfffffff
            flags_at += 1
        if stage == 'TA':
            kick['master_draw_count'] = None
            if count_at < len(counts):
                tick, value = counts[count_at]
                if (tick <= parents[index + 1][0] if index + 1 < len(parents) else tick >= end):
                    kick['master_draw_count'] = value & 0x1fff
                    count_at += 1
        else:
            kick.update(partial_render=partial_render, macrotile_count=None, macrotile_ordinal=None)
            if count_at < len(counts) and counts[count_at][0] <= end:
                kick.update(macrotile_count=counts[count_at][1] & 0xff, macrotile_ordinal=0)
                macrotile_context = kick
                macrotile_index = 0
                count_at += 1
            elif macrotile_context and all(kick[name] is None for name in ('pid', 'frame', 'scene_flags')):
                macrotile_index += 1
                for name in ('pid', 'frame', 'scene_flags', 'macrotile_count'):
                    kick[name] = macrotile_context[name]
                kick['macrotile_ordinal'] = macrotile_index
            if macrotile_context and macrotile_index == macrotile_context['macrotile_count'] - 1:
                macrotile_context = None
        kicks.append(kick)
    return kicks


def pair_pmon_scenes(kicks, trace_end):
    """Pair complete vertex and fragment scenes after the opening frame."""
    phases = {}
    for stage, jobs in kicks.items():
        processes, pending, phases[stage] = {}, {}, {}
        for index, kick in enumerate(jobs):
            pid, frame, flags = (kick[name] for name in ('pid', 'frame', 'scene_flags'))
            if pid is None or frame is None or flags is None or None in kick['bounds'][:4]:
                continue
            if stage == 'TA':
                complete = bool(flags & 2) and not flags & 0x07c00000
            else:
                count, tile = kick['macrotile_count'], kick['macrotile_ordinal']
                if not flags & 0x2000 and count is None:
                    continue
                complete = ((bool(flags & 0x2000) or (count is not None and tile == count - 1))
                            and not flags & 0xc000 and not kick['partial_render'])
            group = pending.setdefault(pid, [])
            if group and jobs[group[0]]['frame'] != frame:
                raise ValueError(f'A split {stage} scene crosses a recorded frame boundary')
            group.append(index)
            if not complete:
                continue
            del pending[pid]
            previous, ordinal = processes.get(pid, (frame, None))
            if previous != frame:
                ordinal = 0
            if ordinal is not None:
                phases[stage][pid, frame, ordinal] = group
                ordinal += 1
            processes[pid] = frame, ordinal

    scenes = []
    for (pid, frame, ordinal), vertex in phases['TA'].items():
        fragment = phases['3D'].get((pid, frame, ordinal))
        count = kicks['TA'][vertex[-1]]['master_draw_count']
        if fragment is None or count is None or kicks['3D'][fragment[-1]]['bounds'][4][1] >= trace_end:
            continue
        scenes.append(dict(pid=pid, frame=frame, ordinal=ordinal, master_draw_count=count,
                           TA=vertex, **{'3D': fragment}))
    return scenes


def sdk_kick_report(samples, bookmarks):
    """Rebuild stock kicks when all required native source lanes were retained."""
    sample_epochs, bookmark_epochs = defaultdict(list), defaultdict(list)
    for row in samples:
        if not row['sampled']:
            sample_epochs[row['epoch']].append(row)
    for row in bookmarks:
        bookmark_epochs[row['epoch']].append(row)
    metric_stages = {i: SDK_JOB_METRICS[item['id']] for i, item in enumerate(CATALOG['metrics'])
                     if item['id'] in SDK_JOB_METRICS}
    reports = []
    for epoch, rows in sorted(sample_epochs.items()):
        lanes = {(stage, core): [] for stage in SDK_JOB_METRICS.values() for core in range(4)}
        ticks = [row['ticks'] for row in rows]
        for row in rows:
            for core in row['cores']:
                activity = {}
                for ordinal, value in core['metrics'].items():
                    if ordinal in metric_stages and value >= 0:
                        activity.setdefault(metric_stages[ordinal], bool(value))
                for stage, running in activity.items():
                    lanes[stage, core['core']].append(running)
        missing_lanes = [f'{stage} core {core}' for (stage, core), values in lanes.items()
                         if len(values) != len(ticks)]
        tracks = kickoff_bookmarks(bookmark_epochs[epoch])
        mandatory = [(stage, field) for stage in SDK_JOB_METRICS.values() for field in
                     ('frame', 'scene_flags', 'pid')]
        mandatory.append(('TA', 'master_draw_count'))
        missing_tracks = [f'{stage} {field}' for stage, field in mandatory if not tracks[stage, field]]
        report = dict(epoch=epoch, missing_lanes=missing_lanes, missing_bookmark_tracks=missing_tracks)
        reports.append(report)
        if missing_lanes or missing_tracks:
            continue
        if len(ticks) < 2 or any(stop < start for start, stop in zip(ticks, ticks[1:])):
            report['unavailable'] = 'Job Active requires at least two ordered counted timestamps'
            continue
        phases = {stage: [list(counted_job_windows(ticks, lanes[stage, core])) for core in range(4)]
                  for stage in SDK_JOB_METRICS.values()}
        kicks = {stage: pmon_kicks(lanes, tracks, stage) for stage, lanes in phases.items()}
        report['kicks'] = kicks
        try:
            report['scenes'] = pair_pmon_scenes(kicks, ticks[-1])
        except ValueError as error:
            report['unavailable'] = str(error)
    result = dict(epochs=reports)
    if not reports:
        result['unavailable'] = 'No counted GPU Job Active sources were retained'
    return result


def sdk_scene_intervals(report):
    """Expose successfully joined stock kicks to the draw attachment reader."""
    jobs, scenes = [], []
    for epoch in report['epochs']:
        if 'scenes' not in epoch:
            continue
        indices = {}
        for stage, kicks in epoch['kicks'].items():
            for kick_index, kick in enumerate(kicks):
                indices[stage, kick_index] = []
                for core, bounds in enumerate(kick['bounds'][:4]):
                    if bounds is None:
                        continue
                    index = len(jobs)
                    start, end = bounds
                    jobs.append(dict(index=index, epoch=epoch['epoch'], core=core, stage=stage,
                                     start_ticks=start, end_ticks=end, native_kick_index=kick_index))
                    indices[stage, kick_index].append(index)
        for scene in epoch['scenes']:
            for stage in ('TA', '3D'):
                sources = [index for kick in scene[stage] for index in indices[stage, kick]]
                scenes.append(dict(id=len(scenes), epoch=epoch['epoch'], stage=stage, pid=scene['pid'],
                                   frame=scene['frame'], ordinal=scene['ordinal'], job_indices=sources,
                                   master_draw_count=scene['master_draw_count'] if stage == 'TA' else None))
    return jobs, scenes
