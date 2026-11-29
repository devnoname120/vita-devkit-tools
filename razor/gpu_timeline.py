"""Export retained GPU samples as timeline rows with native event cells."""
from collections import Counter, defaultdict

from metric_analysis import metric_window, sdk_metric_view
from metrics import CATALOG


EVENT_RANGE_FIELDS = ('Utilization', 'Total Event Time', 'Total Event Idle Time')


def union(intervals):
    merged = []
    for start, end in sorted(intervals):
        if end <= start:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def sdk_event_time(seconds):
    for scale, unit in ((1, 's'), (1_000, 'ms'), (1_000_000, 'us')):
        if seconds > 1 / scale:
            return f'{seconds * scale:.3f}{unit}'
    return f'{seconds * 1_000_000_000:.3f}ns'


def event_range_statistics(intervals, window, frequency, *, combined=False):
    start, stop = window
    if combined:
        intervals = union(intervals)
    elapsed_ticks = stop - start
    active_ticks = min(elapsed_ticks, sum(max(0, min(end, stop) - max(begin, start)) for begin, end in intervals))
    active = active_ticks / frequency
    idle = elapsed_ticks / frequency - active
    return f'{float(active_ticks) * 100 / elapsed_ticks:.3f}%', sdk_event_time(active), sdk_event_time(idle)


def metric_streams(samples, window=None):
    streams = defaultdict(list)
    for index, sample in enumerate(samples):
        streams[sample['epoch'], sample['sampled']].append((sample['ticks'], index))
    for key, stream in sorted(streams.items()):
        stream.sort()
        if window is not None:
            if window[1] < stream[0][0] or window[0] > stream[-1][0]:
                continue
            stream = stream[metric_window([tick for tick, _ in stream], *window)]
        if stream:
            yield key, [index for _, index in stream]


def interval_cells(ticks, intervals, formatter):
    """Emit the SDK's open-start, closed-end activity cells."""
    lane = iter(sorted(intervals, key=lambda row: (row['start_ticks'], row['end_ticks'])))
    active = next(lane, None)
    for tick in ticks:
        while active is not None and tick > active['end_ticks']:
            active = next(lane, None)
        yield formatter(active) if active is not None and active['start_ticks'] < tick else '-'


def job_scene_cell(job):
    if job['stage'] not in ('TA', '3D'):
        return 1
    scene = job.get('scene')
    if job.get('partial_render'):
        return f'{{{scene if scene is not None else 0xffffffff}}}p'
    return 'u' if scene is None else scene


def combined_job_cells(ticks, jobs):
    changes = []
    for job in jobs:
        if job['end_ticks'] > job['start_ticks']:
            label = job_scene_cell(job)
            changes.extend(((job['start_ticks'], 1, label), (job['end_ticks'], -1, label)))
    changes.sort(key=lambda row: row[0])
    active = Counter()
    cursor = 0
    for tick in ticks:
        while cursor < len(changes) and changes[cursor][0] < tick:
            _, delta, label = changes[cursor]
            active[label] += delta
            if active[label] == 0:
                del active[label]
            cursor += 1
        yield next(iter(active), '-') if len(active) < 2 else 'u'


def tile_cell(tile):
    packed = tile['tile_packed']
    high, low = (packed >> 8) & 255, packed & 255
    x, y = (low, high) if tile['tile_yx'] else (high, low)
    return f'{x * 16}, {y * 16}'


def timeline_rows(capture, window=None, *, pid=None, seconds=False, combine_jobs=False, event_cores=None,
                  sdk_metric_layout=False, event_stats=False):
    instrumentation = capture.get('gpu_instrumentation', {})
    samples = instrumentation.get('metric_samples', [])
    if not samples:
        return
    if event_stats and (window is None or window[1] <= window[0]):
        raise ValueError('Event range statistics require a positive selected tick range')
    ranks = sdk_metric_view(capture.get('pa_config')) if sdk_metric_layout else None
    jobs, events = defaultdict(list), defaultdict(list)
    for job in capture['pa_jobs']:
        if pid is None or job.get('pid') == pid:
            if not combine_jobs and event_cores and job['core'] not in event_cores:
                continue
            core = 'all' if combine_jobs else job['core']
            jobs[job['epoch'], job['stage'], core].append(job)
    for event in instrumentation.get('events', ()):
        if (event['kind'] in ('tile', 'draw') and (pid is None or event.get('pid') == pid)
                and (not event_cores or event['core'] in event_cores)):
            events[event['epoch'], event['metric'], event['core']].append(event)
    if seconds or event_stats:
        clock = capture['pa_config']
        frequency = clock.get('pa_hz') or clock['pa_mhz'] * 1_000_000
    if seconds:
        # Razor 101D5630 takes the earliest retained sample, event or bookmark
        # as the capture origin. The CLI selects a range on that full timeline.
        origin = min(sample['ticks'] for sample in samples)
        for group, field in ((capture['pa_jobs'], 'start_ticks'),
                             (instrumentation.get('events', ()), 'start_ticks'),
                             (capture.get('pa_bookmarks', ()), 'ticks')):
            origin = min(origin, min((row[field] for row in group), default=origin))
    def with_event_stats(row, lane, combined=False):
        if event_stats:
            spans = ((item['start_ticks'], item['end_ticks']) for item in lane)
            row.extend(event_range_statistics(spans, window, frequency, combined=combined))
        return row

    stage_rank = {'TA': 0, '3D': 1, 'firmware': 2}
    for (epoch, sampled), indices in metric_streams(samples, window):
        ticks = [samples[index]['ticks'] for index in indices]
        axis = (['Seconds from capture start', *(format((tick - origin) / frequency, '.6g') for tick in ticks)]
                if seconds else ['PA tick', *ticks])
        columns = [{row['core']: row['metrics'] for row in samples[index]['cores']} for index in indices]
        series = {(core, metric) for column in columns for core, metrics in column.items() for metric in metrics}
        if not sampled and (jobs or events):
            yield ['Events', f'PA epoch {epoch}', *axis, *(EVENT_RANGE_FIELDS if event_stats else ())]
            for (event_epoch, stage, core), lane in sorted(
                    jobs.items(), key=lambda row: (row[0][0], stage_rank[row[0][1]], row[0][2])):
                if event_epoch == epoch:
                    cells = combined_job_cells(ticks, lane) if combine_jobs else interval_cells(ticks, lane, job_scene_cell)
                    yield with_event_stats(['Job Active', stage, core, *cells], lane, combine_jobs)
            for (event_epoch, metric, core), lane in sorted(events.items()):
                if event_epoch == epoch:
                    name = CATALOG['metrics'][metric]['caption']
                    if lane[0]['kind'] == 'tile':
                        row = ['Tile XY', name, core, *interval_cells(ticks, lane, tile_cell)]
                    else:
                        row = ['Draw', name, core, *interval_cells(ticks, lane, lambda row: row['value'])]
                    yield with_event_stats(row, lane)
        yield ['Sampled metrics' if sampled else 'Counted metrics', f'PA epoch {epoch}', *axis]
        if ranks is not None:
            ordered_series = sorted(((core, metric) for core, metric in series if metric in ranks),
                                    key=lambda row: (ranks[row[1]], row[1], row[0]))
        else:
            ordered_series = sorted(series)
        for core, metric in ordered_series:
            definition = CATALOG['metrics'][metric]
            yield [definition['caption'], definition['id'], core,
                   *(column[core].get(metric, '') if core in column else '' for column in columns)]
