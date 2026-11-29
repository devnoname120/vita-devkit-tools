"""SDK GPU draw-event windows in the paired native PA sample arrays."""
from bisect import bisect_left, bisect_right
from collections import defaultdict

from gpu_timeline import union
from metrics import CATALOG
from sdk_pmon_sort import sort_pmon_rows, sort_pmon_scene_draws


DRAW_USSE_METRICS = {
    f'MTRC_EVENT_PDS_USSE{pipe}_VERTEX_BATCH_NUM': (
        f'MTRC_USSE_{pipe}_VERTEX_PROCESSING', f'MTRC_USSE_{pipe}_PIXEL_PROCESSING')
    for pipe in range(4)
}
DRAW_USSE_METRICS['MTRC_EVENT_PDS_FRAGMENT_BATCH_NUM'] = (
    'MTRC_USSE_ALL_PIPES_PIXEL_PROCESSING', 'MTRC_USSE_ALL_PIPES_VERTEX_PROCESSING')
DRAW_USSE_IDS = {name for pair in DRAW_USSE_METRICS.values() for name in pair}
DRAW_DEFINITIONS = [metric for metric in CATALOG['metrics'] if metric['id'] in DRAW_USSE_METRICS]
DRAW_SAMPLE_IDS = {metric['expression'] for metric in DRAW_DEFINITIONS}
DRAW_VALIDITY_SIGNALS = {metric['validity'] for metric in DRAW_DEFINITIONS}


def draw_sample_windows(ticks, values, activity):
    """Yield inclusive counted indices and the draw identity for each window."""
    start = None
    for index in range(len(ticks) - 1):
        next_active = bool(activity[index + 1])
        next_value = values[index + 1]
        if bool(activity[index]) == next_active and values[index] == next_value:
            continue
        if start is not None:
            yield start, index, value
        start, value = (index if next_active else None), next_value
    if start is not None:
        yield start, len(ticks) - 1, value


def sdk_draw_window_report(samples):
    """Reconstruct stock draw windows and their inclusive counted-sample statistics."""
    epochs = defaultdict(lambda: ([], []))
    for row in samples:
        epochs[row['epoch']][int(row['sampled'])].append(row)
    ordinals = {metric['id']: ordinal for ordinal, metric in enumerate(CATALOG['metrics'])
                if metric['id'] in DRAW_SAMPLE_IDS | DRAW_USSE_IDS}
    reports = []
    for epoch, (counter, sampled) in sorted(epochs.items()):
        length = min(len(counter), len(sampled))
        if length < 2:
            continue
        ticks = [row['ticks'] for row in counter[:length]]
        windows = []
        for core in range(4):
            counted_core = [row['cores'][core] for row in counter[:length]]
            sampled_core = [row['cores'][core]['metrics'] for row in sampled[:length]]
            for definition in DRAW_DEFINITIONS:
                ordinal = ordinals[definition['expression']]
                values = [row.get(ordinal) for row in sampled_core]
                validity = definition['validity']
                activity = [row['signals'].get(validity) for row in counted_core]
                if None in values or None in activity:
                    continue
                stage = 'TA' if definition.get('vertex') else '3D'
                metric = definition['id']
                for first, last, value in draw_sample_windows(ticks, values, activity):
                    count = last - first + 1
                    averages = []
                    for name in DRAW_USSE_METRICS[metric]:
                        processing = [row['metrics'].get(ordinals[name]) for row in counted_core[first:last + 1]]
                        if None not in processing:
                            averages.append(dict(metric=name, average_pct=sum(processing) / count))
                    windows.append(dict(stage=stage, metric=metric, core=core, draw=value,
                                        start_ticks=ticks[first], end_ticks=ticks[last],
                                        first_counted_index=first, last_counted_index=last,
                                        counted_samples=count, usse_processing=averages))
        if windows:
            reports.append(dict(epoch=epoch, paired_samples=length, windows=windows))
    if not reports:
        raise ValueError('No SDK draw windows with captured sampled IDs and counted validity signals')
    return dict(index_basis='counted samples in PA epoch', epochs=reports)


def first_draw_child(windows, cursor, start, end):
    """Match the stock first-child search over one ordered sampled event lane."""
    def relation(event):
        if event['end_ticks'] <= start:
            return -1
        return int(event['start_ticks'] >= end)

    low, high = cursor, len(windows) - 1
    while low <= high:
        middle = (low + high) // 2
        result = relation(windows[middle])
        if result == 0:
            break
        if result < 0:
            low = middle + 1
        else:
            high = middle - 1
    else:
        return None

    if middle and relation(windows[middle - 1]) == 0:
        # The stock backward scan ends at the earliest contiguous match,
        # then advances once when that index is neither zero nor the last.
        while middle and relation(windows[middle - 1]) == 0:
            middle -= 1
        if middle == 0:
            return int(relation(windows[0]) != 0)
        return min(middle + 1, len(windows) - 1)
    return middle


def attach_draw_windows(windows, kicks, draw_count):
    """Return window indices per scene-local draw for one core."""
    attached = defaultdict(list)
    cursor = 0
    for start, end in kicks:
        first = first_draw_child(windows, cursor, start, end)
        if first is None:
            continue
        cursor = first
        if not end:
            continue
        while cursor < len(windows):
            window = windows[cursor]
            index = cursor
            cursor += 1
            draw = window['draw'] & 0x1fff
            if draw < draw_count:
                attached[draw].append(index)
                if window['end_ticks'] >= end:
                    break
    return attached


def add_sdk_draw_associations(report, jobs, scenes, pid=None):
    """Attach stock draw windows to retained, numbered native kick groups."""
    counts = {(scene['epoch'], scene['pid'], scene['frame'], scene['ordinal']): scene['master_draw_count']
              for scene in scenes if scene.get('master_draw_count') is not None}
    jobs_by_lane = defaultdict(list)
    for job in jobs:
        if job['stage'] in ('TA', '3D') and not job.get('truncated'):
            jobs_by_lane[job['epoch'], job['stage'], job['core']].append((job['start_ticks'], job['end_ticks']))
    phase_lanes = {lane: union(intervals) for lane, intervals in jobs_by_lane.items()}
    phase_indexes = {lane: ([start for start, _ in intervals], [end for _, end in intervals])
                     for lane, intervals in phase_lanes.items()}
    scene_groups = defaultdict(list)
    for scene in scenes:
        key = scene['epoch'], scene['pid'], scene['frame'], scene['ordinal']
        if key not in counts or scene['ordinal'] is None or (pid is not None and pid != scene['pid']):
            continue
        cores = [[], [], [], []]
        for index in scene['job_indices']:
            job = jobs[index]
            if not job.get('truncated'):
                cores[job['core']].append((job['start_ticks'], job['end_ticks']))
        if any(cores):
            scene_groups[scene['epoch'], scene['stage']].append((scene, counts[key], cores))

    report['association_source'] = 'native master draw counts and retained correlated kick groups'
    for epoch in report['epochs']:
        lanes = defaultdict(lambda: ([], [], [], []))
        for index, window in enumerate(epoch['windows']):
            key = window['stage'], window['metric']
            lanes[key][window['core']].append((index, window))
        associations = []
        for (stage, metric), cores in lanes.items():
            other_phase = 'TA' if stage == '3D' else '3D'
            core_windows = [tuple(zip(*lane)) if lane else ((), ()) for lane in cores]
            for scene, count, kicks in scene_groups[epoch['epoch'], stage]:
                draws = [dict(draw=draw, window_indices=[], core_ticks=[0, 0, 0, 0],
                              overlap_core_ticks=[0, 0, 0, 0])
                         for draw in range(count)]
                for core, ((indices, windows), intervals) in enumerate(zip(core_windows, kicks)):
                    if not intervals:
                        continue
                    parent_start, parent_end = intervals[0][0], intervals[-1][1]
                    key = epoch['epoch'], other_phase, core
                    active = phase_lanes.get(key, ())
                    starts, ends = phase_indexes.get(key, ((), ()))
                    phase_index = bisect_right(ends, parent_start)
                    fully_active = (phase_index < len(active) and starts[phase_index] <= parent_start
                                    and ends[phase_index] >= parent_end)
                    attached = attach_draw_windows(windows, intervals, count)
                    for draw, children in attached.items():
                        row = draws[draw]
                        row['window_indices'].extend(indices[index] for index in children)
                        for index in children:
                            start, end = windows[index]['start_ticks'], windows[index]['end_ticks']
                            row['core_ticks'][core] += end - start
                            # Stock treats a single active range spanning the
                            # whole parent clip as full overlap for its children.
                            if fully_active:
                                row['overlap_core_ticks'][core] += end - start
                                continue
                            start, end = max(start, parent_start), min(end, parent_end)
                            if start < end:
                                first, last = bisect_right(ends, start), bisect_left(starts, end)
                                row['overlap_core_ticks'][core] += sum(
                                    min(end, high) - max(start, low) for low, high in active[first:last])
                for draw in draws:
                    draw['duration_ticks'] = sum(draw['core_ticks']) // 4
                    draw['overlap_ticks'] = sum(draw['overlap_core_ticks']) // 4
                associations.append(dict(pid=scene['pid'], frame=scene['frame'], scene=scene['ordinal'],
                                         native_scene_group=scene['id'], stage=stage, metric=metric,
                                         scene_duration_ticks=sum(end - start for lane in kicks for start, end in lane) // 4,
                                         draws=draws))
        epoch['scene_associations'] = associations
    return report


def sdk_draw_timing_overview(report, pa_mhz, order='submission', with_metrics=False):
    """Rank the stock sampled-event rows from each complete scene in a frame."""
    if not pa_mhz or pa_mhz <= 0:
        raise ValueError('GPU draw overview requires the recorded PA clock')
    captions = {item['id']: item['caption'] for item in DRAW_DEFINITIONS}
    frames = defaultdict(list)
    for epoch in report['epochs']:
        for scene in epoch['scene_associations']:
            key = (epoch['epoch'], scene['pid'], scene['frame'], scene['stage'], scene['metric'])
            for draw in scene['draws']:
                duration, overlap = draw['duration_ticks'], draw['overlap_ticks']
                row = dict(draw, scene=scene['scene'], native_scene_group=scene['native_scene_group'],
                           scene_duration_ticks=scene['scene_duration_ticks'],
                           duration_us=duration / pa_mhz, overlap_us=overlap / pa_mhz,
                           overlap_fraction=overlap / duration if duration else 0.0)
                if with_metrics:
                    row['usse_processing'] = draw_window_metrics(epoch['windows'], draw['window_indices'])
                frames[key].append(row)
    if not frames:
        raise ValueError('No SDK draw windows can be associated with the retained native scene counts')
    rows = []
    for (epoch, pid, frame, stage, metric), draws in sorted(frames.items()):
        draws.sort(key=lambda row: (row['scene'], row['draw']))
        if order == 'sdk-frame':
            sort_pmon_rows(draws, lambda row: -row['duration_ticks'])
        elif order == 'sdk-scene':
            sort_pmon_scene_draws(draws)
        elif order == 'frame':
            draws.sort(key=lambda row: -row['duration_ticks'])
        elif order == 'scene':
            draws.sort(key=lambda row: (-row['scene_duration_ticks'], row['scene'], -row['duration_ticks']))
        rows.append(dict(epoch=epoch, pid=pid, frame=frame, stage=stage, metric=metric,
                         metric_caption=captions[metric], draws=draws))
    timing_scope = report.get('timing_scope', 'SDK draw windows on retained native kick groups')
    return dict(pa_mhz=pa_mhz, sort=order, timing_scope=timing_scope, frames=rows, skipped={})


def draw_window_metrics(windows, indices):
    """Aggregate stock unweighted counted-sample averages from whole draw windows."""
    total = 0
    sample_counts, metric_sums = defaultdict(int), defaultdict(float)
    for index in indices:
        window = windows[index]
        count = window['counted_samples']
        total += count
        for metric in window['usse_processing']:
            name = metric['metric']
            sample_counts[name] += count
            metric_sums[name] += metric['average_pct'] * count
    return [dict(metric=name, average_pct=value / total, counted_samples=total)
            for name, value in metric_sums.items() if sample_counts[name] == total]


def sdk_linked_events(report, scene, draw, pa_mhz):
    """Project the requested draw's complete attached events into the link report."""
    names = {row['id']: index for index, row in enumerate(CATALOG['metrics'])
             if row['id'] in DRAW_USSE_METRICS}
    for epoch in report['epochs']:
        for group in epoch['scene_associations']:
            if group['scene'] != scene or draw >= len(group['draws']):
                continue
            for index in group['draws'][draw]['window_indices']:
                window = epoch['windows'][index]
                start, end = window['start_ticks'] / pa_mhz, window['end_ticks'] / pa_mhz
                yield dict(window, kind='draw', draw=draw, value=window['draw'], scene=scene,
                           core=window['core'], epoch=epoch['epoch'], pid=group['pid'], frame=group['frame'],
                           native_scene_group=group['native_scene_group'],
                           metric=names[group['metric']], start_us=start, end_us=end, duration_us=end - start)
