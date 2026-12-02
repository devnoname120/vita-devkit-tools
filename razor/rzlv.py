#!/usr/bin/env python3
"""Decode Sony PMON and recorder RZLV GPU instrumentation and export a timeline.

RZLV keeps the Performance Analyzer's raw GPU trace (PACF, PATR); it is decoded
here into counters, sampled signals, metrics and native process/frame/scene/draw/tile
correlation. All 54 trace configurations and four live groups are supported. Older
captures hold the HUD's own job records (BATS, DATA) instead.
GPU busy durations are interval unions; sums of core durations are named core_us. The timeline export
(--trace: Chrome trace-event JSON for ui.perfetto.dev or chrome://tracing) maps
the GPU's PA clock into kernel microseconds through the recorded clock anchors,
never through EndScene/Finish CPU wait times. Optional CPUX spans measure CPU
processing wall time, including waits and preemption; they are not scheduled CPU
execution or utilization.

    razor/rzlv.py live.rzlv --csv jobs.csv --trace gpu.json
"""
import argparse
import bisect
from collections import Counter, defaultdict
import csv
import json
import struct
from pathlib import Path
from correlation import scene_job_details
from draw_windows import (DRAW_SAMPLE_IDS, DRAW_USSE_IDS, DRAW_USSE_METRICS, DRAW_VALIDITY_SIGNALS,
                          add_sdk_draw_associations, sdk_draw_timing_overview, sdk_draw_window_report,
                          sdk_linked_events)
from gpu_cpu import cpu_events
from gpu_trace import decode as decode_gpu_trace
from gpu_timeline import metric_streams, timeline_rows, union
from heatmap import export_heatmaps, load_razor_surface
from metric_analysis import analyze_metrics
from metrics import CATALOG, GROUPS, group_config
from pmon import capture_overview, read_pmon
from sdk_kicks import SDK_JOB_METRICS, sdk_kick_report, sdk_scene_intervals
from sdk_pmon_sort import sort_pmon_rows, sort_pmon_scene_draws

JOB_SIZE = 0x48
VERTEX_TYPES = {1, 3, 5, 7}
FRAGMENT_TYPES = {2, 4, 6, 8}
NATIVE_GPU_FRAME_SDK = 0x01500000

# The PA trace: 128-byte blocks of a u16 sequence, seven u16 tags (high byte: entry type,
# bit 7 overflow; low byte: the entry's index in its sample) and seven 16-byte entries.
# A GPU sample (0x61) starts with a 48-bit timestamp in PA ticks and five u16 counters;
# its further entries hold eight counters each. The counters run core by core, each core
# in its selects' bit order (selectsA, then selectsB). In every metrics group selectsB
# bits 24, 25 and 26 are the core's vertex, fragment and firmware busy GPU cycles in the
# sample period; SceRazorHud (FUN_81008680) reports them as these job types.
PA_BLOCK = 128


def records(data, magic):
    if len(data) < 8 or data[:4] != magic:
        raise ValueError(f'Expected {magic.decode()} file')
    version = struct.unpack_from('<I', data, 4)[0]
    if version != (1 if magic == b'RZLV' else 3):
        raise ValueError(f'Unsupported {magic.decode()} version {version}')
    offset = 8
    while offset < len(data):
        if len(data) - offset < 8:
            raise ValueError('Truncated record header')
        tag, size = struct.unpack_from('<4sI', data, offset)
        offset += 8
        end = offset + size
        padded = end + (-size % 4)
        if padded > len(data):
            raise ValueError(f'Truncated {tag.decode(errors="replace")} record')
        yield tag, data[offset:end]
        offset = padded


def entries(data, count, *, padded_buffer=False):
    offset = 0
    result = []
    for _ in range(count):
        if len(data) - offset < 8:
            raise ValueError('Truncated live entry header')
        size, kind, reserved = struct.unpack_from('<HHI', data, offset)
        if size < 8 or size > len(data) - offset:
            raise ValueError('Invalid live entry size')
        blob = data[offset:offset + size]
        entry = {'entry_type': kind, 'entry_size': size}
        if kind == 0:
            if size < JOB_SIZE:
                raise ValueError('Truncated GPU job')
            start, end, job_type, core, scene, frame = struct.unpack_from('<QQBbHI', blob, 8)
            if end < start:
                raise ValueError('GPU job ends before it starts')
            entry.update(start_us=start, end_us=end, duration_us=end - start,
                         job_type=job_type, core=core)
            # Sony explicitly leaves process/frame/scene/values undefined for
            # firmware jobs. Preserve their interval without reading fields.
            if job_type != 0:
                pid, draw_count, flags = struct.unpack_from('<IHH', blob, 64)
                entry.update(scene=scene, frame=frame, pid=pid, flags=flags)
                if job_type in VERTEX_TYPES:
                    entry['stage'] = 'TA'
                elif job_type in FRAGMENT_TYPES:
                    entry['stage'] = '3D'
                else:
                    entry['stage'] = 'unknown'
                metrics = {}
                if job_type == 1:
                    metrics['usse_vertex_percent'] = struct.unpack_from('<f', blob, 32)[0]
                elif job_type == 2:
                    values = struct.unpack_from('<3f', blob, 32)
                    metrics = dict(zip(('usse_fragment_percent', 'dependent_texture_percent',
                                        'nondependent_texture_percent'), values))
                elif job_type == 3:
                    metrics = dict(zip(('input_primitives', 'output_primitives', 'input_vertices',
                                        'output_vertices'), struct.unpack_from('<4I', blob, 32)))
                elif job_type == 4:
                    metrics = dict(zip(('pixels_before_hsr', 'output_pixels', 'output_samples'),
                                       struct.unpack_from('<3I', blob, 32)))
                elif job_type == 5:
                    metrics['ta_write_bytes'] = struct.unpack_from('<I', blob, 32)[0]
                elif job_type == 6:
                    metrics['isp_parameter_read_bytes'] = struct.unpack_from('<I', blob, 32)[0]
                entry['metrics'] = metrics
        elif kind == 1:
            if size < 24:
                raise ValueError('Truncated parameter buffer entry')
            time, peak, partial, paused, _ = struct.unpack_from('<QIBBH', blob, 8)
            entry.update(time_us=time, peak_bytes=peak, partial_render=bool(partial),
                         vertex_paused=bool(paused), scope='PA trace')
        elif kind == 2:
            if size < 32:
                raise ValueError('Truncated frame entry')
            start, duration, frame, activity = struct.unpack_from('<QIII', blob, 8)
            entry.update(start_us=start, duration_us=duration, frame=frame,
                         gpu_activity_us=activity, scope='PA trace')
        else:
            entry['raw_hex'] = blob.hex()
        result.append(entry)
        offset += size
    if offset != len(data) and not padded_buffer:
        raise ValueError('Live data bytes do not match entry count')
    return result


SCENE_FIELDS = ['heartbeat', 'ordinal', 'native_frame', 'notification_serial',
                'width', 'height', 'color_target', 'depth_target', 'display',
                'draws', 'vertices', 'indices', 'instances', 'opaque_draws',
                'translucent_draws', 'discard_draws', 'depth_replace_draws',
                'pass_switches', 'flush_transitions', 'reserved']


def gpu_hz(mhz):
    # The HUD's correction: the 166 MHz setting runs at 166.5 MHz.
    return 166_500_000 if mhz == 166 else mhz * 1_000_000


def decode_pa(capture, *, keep_samples=True, retain_metrics=(), retain_signals=()):
    """Decode every selected counter and native GPU correlation record."""
    config = capture['pa_config']
    if isinstance(config['selects_a'], int):
        # PACF predates explicit SGX selector metadata. These captures use the
        # fixed four live group configurations, never the 54 trace groups.
        config.update({k: v for k, v in group_config(config['group']).items()
                       if k in ('hw_groups', 'hw_bits')})
        config['selects_a'] = [config['selects_a']] * 4
        config['selects_b'] = [config['selects_b']] * 4
        config['domain'] = 'live'
    decoded = decode_gpu_trace(config, capture['pa_chunks'], capture['clocks'],
                               keep_samples=keep_samples, retain_metrics=retain_metrics, retain_signals=retain_signals)
    capture.update(pa_jobs=decoded.pop('jobs'), pa_bookmarks=decoded.pop('bookmarks'),
                   gpu_instrumentation=decoded)


def new_capture():
    return {'metadata': {}, 'clocks': [], 'batches': [], 'status': [],
            'cpu_intervals': [], 'cpu_work_dropped': 0,
            'native_scenes': [], 'native_scene_dropped': 0,
            'pa_config': None, 'pa_chunks': [], 'pa_jobs': [], 'pa_bookmarks': []}


def read_live(path, *, keep_samples=True, retain_metrics=(), retain_signals=(), gpu_trace=None):
    capture = new_capture()
    raw = path.read_bytes()
    if raw.startswith(b'rzrA'):
        from rzr import Document
        document = Document(raw)
        info, payload = document.select_gpu_trace(gpu_trace)
        raw = document.read(payload)
        if not raw.startswith(b'PMON'):
            raise ValueError('GPU RZR trace does not contain native PMON data')
        capture['rzr_gpu_trace'] = info
    elif gpu_trace is not None:
        raise ValueError('--gpu-trace requires an RZR archive')
    if raw.startswith(b'PMON'):
        config, metadata, packets = read_pmon(raw)
        capture['format'] = 'PMON'
        capture['pa_config'] = config
        capture['pmon'] = metadata
        batch = dict(sequence=0, heartbeat=None, status='0x00000000',
                     pa_status=f'0x{metadata["flags"]:08x}', segment=0, offset=0,
                     bytes=len(packets), gpu_mhz=config['gpu_mhz'], group=config['group'],
                     entry_count=0, overflow_count=0, start_us=0, end_us=0, entries=[])
        capture['batches'].append(batch)
        capture['pa_chunks'].append((batch, packets))
        decode_pa(capture, keep_samples=keep_samples, retain_metrics=retain_metrics, retain_signals=retain_signals)
        del capture['pa_chunks']
        return capture
    pending = None
    for tag, data in records(raw, b'RZLV'):
        if pending is not None and tag != b'DATA':
            raise ValueError('Batch data record missing')
        if tag == b'META':
            capture['metadata'].update(line.split('=', 1) for line in data.decode().splitlines() if '=' in line)
        elif tag == b'CLCK':
            if len(data) != 32:
                raise ValueError('Invalid clock anchor')
            before, ticks, after, frequency, heartbeat = struct.unpack('<QQQII', data)
            capture['clocks'].append({'kernel_before_us': before, 'pa_ticks': ticks,
                                     'kernel_after_us': after, 'frequency_mhz': frequency,
                                     'heartbeat': heartbeat})
        elif tag == b'CPUX':
            if len(data) != 24:
                raise ValueError('Invalid CPUX processing interval size')
            start, end, thread, core = struct.unpack('<QQII', data)
            if end < start:
                raise ValueError('CPUX processing interval ends before it starts')
            if core >= 4:
                raise ValueError('Invalid CPUX native CPU core')
            capture['cpu_intervals'].append(dict(start_us=start, end_us=end,
                duration_us=end - start, thread_id=thread, core=core,
                clock='kernel microseconds'))
        elif tag == b'CPUD':
            if len(data) != 4:
                raise ValueError('Invalid CPUX dropped interval count')
            capture['cpu_work_dropped'] += struct.unpack('<I', data)[0]
        elif tag == b'SCNE':
            if len(data) != 208:
                raise ValueError('Invalid SCNE scene record size')
            submitted, *values, label, kind = struct.unpack('<Q20I96s24s', data)
            scene = dict(zip(SCENE_FIELDS, values))
            if scene['display'] > 1 or scene.pop('reserved'):
                raise ValueError('Invalid SCNE scene flags')
            if sum(scene[name] for name in ('opaque_draws', 'translucent_draws',
                    'discard_draws', 'depth_replace_draws')) != scene['draws']:
                raise ValueError('Invalid SCNE draw totals')
            if scene['pass_switches'] > max(scene['draws'] - 1, 0) or scene['flush_transitions'] > scene['pass_switches']:
                raise ValueError('Invalid SCNE pass transitions')
            scene.update(submitted_us=submitted, first_shader=label.split(b'\0', 1)[0].decode(),
                         first_kind=kind.split(b'\0', 1)[0].decode())
            capture['native_scenes'].append(scene)
        elif tag == b'SCND':
            if len(data) != 4:
                raise ValueError('Invalid SCNE dropped scene count')
            capture['native_scene_dropped'] += struct.unpack('<I', data)[0]
        elif tag == b'BATS':
            if len(data) != 48:
                raise ValueError('Invalid batch header')
            sequence, heartbeat, status, count, overflow, size, group, capacity, start, end = struct.unpack('<8I2Q', data)
            batch = dict(sequence=sequence, heartbeat=heartbeat, status=f'0x{status:08x}',
                         entry_count=count, overflow_count=overflow, bytes=size, group=group,
                         start_us=start, end_us=end, entries=[])
            if bool(count) != bool(size):
                raise ValueError('Invalid empty batch')
            if capacity:
                if size > capacity:
                    raise ValueError('Live result exceeds supplied buffer capacity')
                batch['buffer_capacity'] = capacity
            capture['batches'].append(batch)
            if size:
                pending = batch
        elif tag == b'DATA':
            if pending is None or len(data) != pending['bytes']:
                raise ValueError('Unexpected live data record')
            pending['entries'] = entries(data, pending['entry_count'])
            pending = None
        elif tag == b'PACF':
            if len(data) != 32:
                raise ValueError('Invalid PA trace configuration')
            fields = ('group', 'mode', 'selects_a', 'selects_b', 'period', 'trace_bytes', 'pa_mhz', 'gpu_mhz')
            capture['pa_config'] = dict(zip(fields, struct.unpack('<8I', data)))
        elif tag == b'GPCF':
            if len(data) != 128:
                raise ValueError('Invalid GPCF configuration size')
            version, trace_group, group, mode, period, size, pa_mhz, gpu_mhz, *values = struct.unpack('<32I', data)
            if version != 1 or trace_group not in (0, 1) or mode not in (1, 2, 3):
                raise ValueError('Unsupported GPCF version, group domain or record mode')
            group_config(group, bool(trace_group))
            capture['pa_config'] = dict(version=version, domain='trace' if trace_group else 'live',
                group=group, mode=mode, period=period, trace_bytes=size, pa_mhz=pa_mhz, gpu_mhz=gpu_mhz,
                selects_a=values[:4], selects_b=values[4:8], hw_groups=values[8:16], hw_bits=values[16:24])
        elif tag == b'PATR':
            if len(data) < 32 or (len(data) - 32) % PA_BLOCK:
                raise ValueError('Invalid PA trace record')
            sequence, heartbeat, segment, status, offset, size, gpu_mhz, _ = struct.unpack_from('<8I', data)
            if size != len(data) - 32:
                raise ValueError('PA trace record size mismatch')
            batch = dict(sequence=sequence, heartbeat=heartbeat, status='0x00000000', pa_status=f'0x{status:08x}',
                         segment=segment, offset=offset, bytes=size, gpu_mhz=gpu_mhz, group=None,
                         entry_count=0, overflow_count=0, start_us=0, end_us=0, entries=[])
            capture['batches'].append(batch)
            capture['pa_chunks'].append((batch, data[32:]))
        elif tag in (b'STAT', b'STOP', b'MODE'):
            if len(data) != 4:
                raise ValueError('Invalid status record')
            capture['status'].append({'operation': tag.decode(), 'value': f'0x{struct.unpack("<I", data)[0]:08x}'})
    if pending is not None:
        raise ValueError('Capture ends before batch data')
    if capture['pa_chunks']:
        if not capture['pa_config']:
            raise ValueError('PA trace without its configuration')
        for batch, _ in capture['pa_chunks']:
            batch['group'] = capture['pa_config']['group']
        decode_pa(capture, keep_samples=keep_samples, retain_metrics=retain_metrics, retain_signals=retain_signals)
    del capture['pa_chunks']
    for span in capture['cpu_intervals']:
        span['scope'] = cpu_processing_scope(capture)
    return capture


def cpu_processing_scope(capture):
    if capture['metadata'].get('cpu_scope') == 'native-owner-prepresent':
        return 'native game/render owner pre-presentation wall interval'
    # Historical captures predate explicit scope metadata and bracketed the
    # FIFO render worker. Keep their scope rather than relabeling old evidence.
    return 'render FIFO processing wall interval'


def intersection(first, second):
    """Intersect interval unions without counting coincident cores twice."""
    first, second = union(first), union(second)
    result = []
    i = j = 0
    while i < len(first) and j < len(second):
        start, end = max(first[i][0], second[j][0]), min(first[i][1], second[j][1])
        if start < end:
            result.append((start, end))
        if first[i][1] <= second[j][1]:
            i += 1
        else:
            j += 1
    return result


def interval_us(intervals):
    return sum(end - start for start, end in intervals)


def own_cpu_intervals(capture, pid=None):
    owner = capture['metadata'].get('pid')
    return capture.get('cpu_intervals', []) if pid is None or (owner and pid == int(owner, 0)) else []


def own_jobs(capture, pid=None):
    jobs = [entry for batch in capture['batches'] for entry in batch['entries']
            if entry['entry_type'] == 0
            and entry.get('stage') in ('TA', '3D')]
    jobs += [job for job in capture.get('pa_jobs', []) if job['stage'] in ('TA', '3D')]
    return jobs if pid is None else [job for job in jobs if job.get('pid') == pid]


def frame_phase_activity(jobs, start, stop, pid, frame, *, cpu_frame=False):
    lanes = defaultdict(list)
    for job in jobs:
        owner = job.get('pid')
        if (owner is None and not cpu_frame) or job.get('truncated'):
            continue
        phase = 'vertex' if job['stage'] == 'TA' else 'fragment'
        if not cpu_frame and owner == pid and phase == 'fragment' and job.get('frame') != frame:
            continue
        scope = 'own' if owner == pid or (cpu_frame and pid is None) else 'other'
        lanes[scope, phase, job['core']].append((max(start, job['start_ticks']), min(stop, job['end_ticks'])))
    merged = {key: union(ranges) for key, ranges in lanes.items()}
    vertices = union(interval for (scope, phase, _), ranges in merged.items()
                     if scope == 'own' and phase == 'vertex' for interval in ranges)
    fragments = union(interval for (scope, phase, _), ranges in merged.items()
                      if scope == 'own' and phase == 'fragment' for interval in ranges)
    duration = stop - start
    active = interval_us(union(vertices + fragments))
    output = dict(duration_ticks=duration, active_ticks=active, idle_ticks=duration - active,
                  overlap_ticks=interval_us(intersection(vertices, fragments)))
    for scope in ('own', 'other'):
        for phase in ('vertex', 'fragment'):
            ticks = sum(interval_us(merged.get((scope, phase, core), ())) for core in range(4)) // 4
            key = phase if scope == 'own' else 'other_' + phase
            output[f'{key}_ticks'] = ticks
    output['utilization_pct'] = (output['vertex_ticks'] / duration * 100
                                 + output['fragment_ticks'] / duration * 100) * .5
    return output


def cpu_frame_overview(capture, pid=None):
    """Use the PA heartbeats from traces collected before GPU frame IDs."""
    clock = capture['pa_config']['pa_mhz']
    boundaries = defaultdict(list)
    for row in capture['pa_bookmarks']:
        if (row['fifo'], row['channel'], row['value']) == (0, 8, 0xb0bafe77):
            boundaries[row['epoch']].append(row['ticks'])
    by_epoch = defaultdict(list)
    for row in capture['pa_jobs']:
        if row['stage'] in ('TA', '3D') and (pid is None or row.get('pid') == pid):
            by_epoch[row['epoch']].append(row)
    if pid is not None and not by_epoch:
        raise ValueError('The older PMON trace has no GPU jobs attributed to the selected PID')
    rows = []
    skipped = 0
    for epoch, ticks in sorted(boundaries.items()):
        jobs = iter(sorted(by_epoch[epoch], key=lambda row: row['start_ticks']))
        pending = next(jobs, None)
        active = []
        ticks = sorted(set(ticks))
        for start, stop in zip(ticks, ticks[1:]):
            while pending is not None and pending['start_ticks'] < stop:
                active.append(pending)
                pending = next(jobs, None)
            active = [job for job in active if job['end_ticks'] > start]
            if any(row.get('truncated') for row in active):
                skipped += 1
                continue
            stats = frame_phase_activity(active, start, stop, pid, None, cpu_frame=True)
            rows.append(dict(stats, epoch=epoch, frame=None, start_ticks=start, end_ticks=stop))
    if not rows:
        raise ValueError('No complete CPU frame between consecutive sceGxmPadHeartbeat records')
    return dict(pa_mhz=clock, frame_basis='sceGxmPadHeartbeat', pid=pid,
                frame_count=len(rows), frames=rows, skipped=dict(truncated_job=skipped))


def gpu_frame_overview(jobs, pa_mhz, pid=None):
    if not pa_mhz or pa_mhz <= 0:
        raise ValueError('GPU frame overview requires the recorded PA clock')
    jobs_by_epoch, bounds = defaultdict(list), defaultdict(dict)
    for job in jobs:
        if job['stage'] not in ('TA', '3D'):
            continue
        epoch = job['epoch']
        jobs_by_epoch[epoch].append(job)
        owner, frame = job.get('pid'), job.get('frame')
        if (job['stage'] == '3D' and job.get('scene') == 0 and owner is not None and frame is not None
                and (pid is None or owner == pid) and not job.get('truncated')):
            starts = bounds[owner, epoch]
            start = job['start_ticks']
            starts[frame] = min(start, starts.get(frame, start))
    for epoch_jobs in jobs_by_epoch.values():
        epoch_jobs.sort(key=lambda job: job['start_ticks'])

    frames, skipped = defaultdict(list), defaultdict(int)
    for (owner, epoch), boundaries in sorted(bounds.items()):
        ordered = sorted(boundaries.items(), key=lambda item: item[1])
        last_frame, last_start = ordered[-1]
        epoch_jobs = jobs_by_epoch[epoch]
        # the reference GPU analyzer 0x10202fcb closes the last bracket at the first
        # native fragment kick for this PID with frame ID last + 1.
        final_stop = next((job['start_ticks'] for job in epoch_jobs
                           if job['start_ticks'] > last_start and job['stage'] == '3D'
                           and job.get('pid') == owner and job.get('frame') == last_frame + 1
                           and not job.get('truncated')
                           and job.get('frame_source') == job.get('attribution') == 'native GPU bookmark'), None)
        if final_stop is not None:
            ordered.append((last_frame + 1, final_stop))
        active, next_job = [], 0
        for (frame, start), (following, stop) in zip(ordered, ordered[1:]):
            if following != ((frame + 1) & 0xffffff) or stop <= start:
                skipped['missing_boundary'] += 1
                continue
            while next_job < len(epoch_jobs) and epoch_jobs[next_job]['start_ticks'] < stop:
                active.append(epoch_jobs[next_job])
                next_job += 1
            active = [job for job in active if job['end_ticks'] > start]
            if any(job.get('truncated') and job.get('pid') == owner for job in active):
                skipped['truncated_job'] += 1
                continue
            row = frame_phase_activity(active, start, stop, owner, frame)
            row.update(epoch=epoch, frame=frame, start_ticks=start, end_ticks=stop)
            if stop == final_stop:
                row['end_source'] = 'next_frame_fragment_kick'
            frames[owner].append(row)

    if not frames:
        raise ValueError('No complete GPU frame between native fragment boundaries')
    processes = []
    for owner, rows in sorted(frames.items()):
        columns = ('duration_ticks', 'active_ticks', 'idle_ticks', 'vertex_ticks', 'fragment_ticks',
                   'other_vertex_ticks', 'other_fragment_ticks', 'overlap_ticks')
        mean = {key: sum(row[key] for row in rows) // len(rows) for key in columns}
        mean['utilization_pct'] = sum(row['utilization_pct'] for row in rows) / len(rows)
        processes.append(dict(pid=owner, frame_count=len(rows), mean=mean,
                              longest=max(rows, key=lambda row: row['utilization_pct']),
                              shortest=min(rows, key=lambda row: row['utilization_pct']), frames=rows))
    return dict(pa_mhz=pa_mhz, processes=processes, skipped=dict(skipped))


def draw_metric_windows(samples):
    indices = {index: metric['id'] for index, metric in enumerate(CATALOG['metrics'])
               if metric['id'] in DRAW_USSE_IDS}
    windows = defaultdict(list)
    for sample in samples:
        if sample['sampled']:
            continue
        cycles, period = sample['range_cycles'], sample['period_ticks']
        if cycles <= 0 or period <= 0:
            continue
        tick = sample['ticks']
        for core in sample['cores']:
            values = {indices[index]: value for index, value in core['metrics'].items()
                      if index in indices and value >= 0}
            if values:
                windows[sample['epoch'], core['core']].append((tick, tick + period, cycles, values))
    result = {}
    for lane, entries in windows.items():
        retained, previous = [], -1
        for entry in sorted(entries, key=lambda row: row[0]):
            if entry[0] >= previous:
                retained.append(entry)
                previous = entry[1]
        result[lane] = ([row[0] for row in retained], retained)
    return result


def collect_draw_metric_windows(spans, windows, names, sums, coverage):
    starts, entries = windows
    for start, stop in spans:
        offset = bisect.bisect_left(starts, start)
        while offset < len(entries) and entries[offset][1] <= stop:
            _, _, cycles, values = entries[offset]
            for name in names:
                if name in values:
                    sums[name] += values[name] * cycles
                    coverage[name] += cycles
            offset += 1


def gpu_draw_overview(jobs, events, pa_mhz, pid=None, order='frame', samples=None):
    """Rank correlated draw intervals separately for each sampled hardware metric."""
    if not pa_mhz or pa_mhz <= 0:
        raise ValueError('GPU draw overview requires the recorded PA clock')
    lanes = defaultdict(list)
    scene_lanes = defaultdict(lambda: defaultdict(list))
    truncated_jobs = set()
    for job in jobs:
        if job.get('truncated'):
            truncated_jobs.add(job['index'])
        elif job['stage'] in ('TA', '3D'):
            span = job['start_ticks'], job['end_ticks']
            lanes[job['epoch'], job['stage'], job['core']].append(span)
            if order in ('scene', 'sdk-scene') and job.get('native_scene_group') is not None:
                key = job['epoch'], job['stage'], job['native_scene_group']
                scene_lanes[key][job['core']].append(span)
    activity = {key: union(intervals) for key, intervals in lanes.items()}
    ends = {key: [stop for _, stop in intervals] for key, intervals in activity.items()}
    phase_ticks = {key: sum(interval_us(spans if order == 'sdk-scene' else union(spans))
                            for spans in cores.values()) // 4
                   for key, cores in scene_lanes.items()}
    metric_windows = draw_metric_windows(samples) if samples is not None else {}
    groups, skipped = defaultdict(lambda: defaultdict(lambda: defaultdict(list))), Counter()
    for event in events:
        if event['kind'] != 'draw' or (pid is not None and event.get('pid') != pid):
            continue
        if event.get('truncated') or event.get('job_index') in truncated_jobs:
            skipped['truncated'] += 1
            continue
        scene, group = event.get('scene'), event.get('native_scene_group')
        if (any(event.get(field) is None for field in ('pid', 'frame', 'job_index'))
                or (scene is None and group is None)):
            skipped['unassigned'] += 1
            continue
        tick, stop = event['start_ticks'], event['end_ticks']
        if stop <= tick:
            continue
        frame = tuple(event[field] for field in ('epoch', 'pid', 'frame', 'stage', 'metric'))
        draw = scene, event['draw'], group
        groups[frame][draw][event['core']].append((tick, stop))

    reports = []
    for (epoch, owner, frame, stage, metric), draws in sorted(groups.items()):
        rows = []
        other = '3D' if stage == 'TA' else 'TA'
        definition = CATALOG['metrics'][metric]
        names = DRAW_USSE_METRICS.get(definition['id'], ())
        for (scene, draw, group), cores in draws.items():
            durations, overlaps = [0] * 4, [0] * 4
            sums, coverage = Counter(), Counter()
            for core, spans in cores.items():
                spans = union(spans)
                durations[core] = interval_us(spans)
                lane = epoch, other, core
                intervals = activity.get(lane, ())
                for start, stop in spans:
                    at = bisect.bisect_right(ends.get(lane, ()), start)
                    while at < len(intervals) and intervals[at][0] < stop:
                        low, high = intervals[at]
                        overlaps[core] += min(high, stop) - max(low, start)
                        at += 1
                if names and (windows := metric_windows.get((epoch, core))):
                    collect_draw_metric_windows(spans, windows, names, sums, coverage)
            ticks, overlap = sum(durations), sum(overlaps)
            duration_ticks, overlap_ticks = ticks // 4, overlap // 4
            rows.append(dict(scene=scene, draw=draw, native_scene_group=group,
                             core_ticks=durations, overlap_core_ticks=overlaps,
                             duration_ticks=duration_ticks, overlap_ticks=overlap_ticks,
                             duration_us=duration_ticks / pa_mhz, overlap_us=overlap_ticks / pa_mhz,
                             overlap_fraction=overlap_ticks / duration_ticks if duration_ticks else 0.0))
            if samples is not None and names:
                rows[-1]['usse_processing'] = [
                    dict(metric=name, average_pct=sums[name] / coverage[name], counted_cycles=coverage[name])
                    for name in names if coverage[name]]
        def scene_rank(row):
            scene, group = row['scene'], row['native_scene_group']
            return scene is None, scene if scene is not None else group

        if order in ('submission', 'sdk-frame', 'sdk-scene'):
            rows.sort(key=lambda row: (*scene_rank(row), row['draw']))
            if order == 'sdk-frame':
                sort_pmon_rows(rows, lambda row: -row['duration_ticks'])
            if order == 'sdk-scene':
                for row in rows:
                    row['scene_duration_ticks'] = phase_ticks.get((epoch, stage, row['native_scene_group']))
                sort_pmon_scene_draws(rows)
        elif order == 'scene':
            for row in rows:
                row['scene_duration_ticks'] = phase_ticks.get((epoch, stage, row['native_scene_group']))
            rows.sort(key=lambda row: (row['scene_duration_ticks'] is None, -(row['scene_duration_ticks'] or 0),
                                       *scene_rank(row), -row['duration_ticks'], row['draw']))
        else:
            rows.sort(key=lambda row: (-row['duration_ticks'], *scene_rank(row), row['draw']))
        reports.append(dict(epoch=epoch, pid=owner, frame=frame, stage=stage, metric=definition['id'],
                            metric_caption=definition['caption'], draws=rows))
    if not reports:
        raise ValueError('No correlated draw intervals are available for the selected process')
    result = dict(pa_mhz=pa_mhz, sort=order, overlap_scope='opposite GPU phase on the same core',
                  frames=reports, skipped=dict(skipped))
    if order in ('sdk-frame', 'sdk-scene'):
        result['sort_input'] = 'correlated draws in submission order'
    return result


def replay_native_draw_counts(scenes):
    counts = defaultdict(dict)
    for row in scenes:
        if row.get('master_draw_count') is not None:
            counts[row['epoch'], row['pid'], row['frame']][row['ordinal']] = row['master_draw_count']
    return counts


def associate_snapshot_frame(report, snapshot, scenes, key):
    """Validate an explicitly selected PMON frame against the SGX draw layout."""
    from sgx_capture import matches_replay_draws, replay_draw_counts

    def frame_key(row):
        return row['epoch'], row['pid'], row['frame']

    frames = [row for row in report['frames'] if frame_key(row) == key]
    if not frames:
        raise ValueError('The selected PMON frame has no correlated draws')
    observed = {}
    for row in scenes:
        if frame_key(row) != key or (count := row.get('master_draw_count')) is None:
            continue
        scene = row['ordinal']
        if observed.setdefault(scene, count) != count:
            raise ValueError('The selected PMON frame has conflicting native master draw counts')
    expected = replay_draw_counts(snapshot)
    if observed != expected or any(not matches_replay_draws(row['draws'], expected, observed) for row in frames):
        raise ValueError('The selected PMON frame lacks complete native master draw counts matching the SGX')
    epoch, pid, frame = key
    association = dict(sgx_sha256=snapshot.document['sha256'], trace_epoch=epoch, trace_pid=pid,
                       trace_frame=frame, master_draw_counts=observed)
    return dict(report, frames=frames, snapshot_association=association)


def number_replay_draws(report, snapshot, native_counts=None):
    from sgx_capture import matches_replay_draws, replay_draw_counts

    counts = replay_draw_counts(snapshot)
    offsets, start = {}, 0
    for scene, count in sorted(counts.items()):
        offsets[scene] = start
        start += count
    unmatched = 0
    for frame in report['frames']:
        observed = native_counts.get((frame['epoch'], frame['pid'], frame['frame'])) if native_counts else None
        matched = matches_replay_draws(frame['draws'], counts, observed)
        unmatched += not matched
        for row in frame['draws']:
            row['frame_draw'] = offsets[row['scene']] + row['draw'] if matched else None
    if unmatched:
        report['skipped']['frame_numbering_mismatch'] = unmatched
    else:
        report['skipped'].pop('frame_numbering_mismatch', None)


def linked_draw(report, snapshot, native_counts, events, scene, draw):
    """Join one captured draw, its source commands and verified replay intervals."""
    from sgx_api import api_view
    from sgx_capture import matches_replay_draws, replay_draw_counts

    expected = replay_draw_counts(snapshot)
    if not 0 <= draw < expected.get(scene, 0):
        raise ValueError('Selected scene or draw is outside the captured SGX')
    frames = []
    identity = set()
    for row in report['frames']:
        key = row['epoch'], row['pid'], row['frame']
        if not matches_replay_draws(row['draws'], expected, native_counts.get(key)):
            continue
        for item in row['draws']:
            if (item['scene'], item['draw']) == (scene, draw):
                frames.append(dict({k: v for k, v in row.items() if k != 'draws'}, timing=item))
                identity.add((*key, row['stage'], row['metric']))
    commands = snapshot.document['scenes'][scene]['vdm'][0]['commands']
    start = 0
    for end, command in enumerate(commands):
        if command['kind'] == 'indexed_draw':
            if command['draw_index'] == draw:
                break
            start = end + 1
    commands = commands[start:end + 1]
    addresses = {row['cpu_address'] for row in commands}
    stream = api_view(snapshot)['scenes'][scene]['streams'][0]
    calls = [row for row in stream['calls'] if row['vdm_cpu_address'] in addresses]
    intervals = [row for row in events if row['kind'] == 'draw' and not row.get('truncated')
                 and (row.get('scene'), row['draw']) == (scene, draw)
                 and (row['epoch'], row.get('pid'), row.get('frame'), row['stage'],
                      CATALOG['metrics'][row['metric']]['id']) in identity]
    return dict(sgx_sha256=snapshot.document['sha256'], scene=scene, draw=draw,
                api_calls=calls, vdm_commands=commands, trace=frames, timeline_events=intervals)


def gpu_scene_overview(jobs, scenes, events, pa_mhz, pid=None):
    if not pa_mhz or pa_mhz <= 0:
        raise ValueError('GPU scene overview requires the recorded PA clock')
    by_index = {row['index']: row for row in jobs}
    draws = defaultdict(lambda: defaultdict(set))
    for event in events:
        group = event.get('native_scene_group')
        if event['kind'] == 'draw' and group is not None and not event.get('truncated'):
            draws[group][event['metric']].add(event['draw'])

    grouped = {}
    for scene in scenes:
        epoch, owner, frame, ordinal = (scene[field] for field in ('epoch', 'pid', 'frame', 'ordinal'))
        if pid is not None and owner != pid:
            continue
        identifier = scene['id']
        key = epoch, owner, frame, ordinal, identifier if ordinal is None else None
        row = grouped.setdefault(key, dict(epoch=epoch, pid=owner, frame=frame, scene=ordinal, phases=[]))
        phase = [by_index[index] for index in scene['job_indices']]
        intervals = [(job['start_ticks'], job['end_ticks']) for job in phase]
        core_intervals = defaultdict(list)
        kick_jobs = defaultdict(list)
        for job, interval in zip(phase, intervals):
            core_intervals[job['core']].append(interval)
            if 'native_kick_index' in job:
                kick_jobs[job['native_kick_index']].append(job)
        core_ticks = [interval_us(union(core_intervals[core])) for core in range(4)]
        kicks = []
        for index, members in kick_jobs.items():
            start = min(job['start_ticks'] for job in members)
            end = max(job['end_ticks'] for job in members)
            kick = dict(index=index, start_ticks=start, end_ticks=end,
                        scene_flags=members[0].get('scene_flags'),
                        truncated=any(job.get('truncated', False) for job in members),
                        **scene_job_details(members[0]))
            if scene['stage'] == 'TA':
                kick['master_batch_count'] = members[0].get('master_batch_count')
                kick['master_batch_tick'] = members[0].get('master_batch_tick')
            kicks.append(kick)
        if scene['stage'] == 'TA':
            row['draw_count'] = (kicks[-1]['master_batch_count'] if scene['end_observed']
                                 and kicks and not kicks[-1]['truncated'] else None)
        row['phases'].append(dict(
            stage=scene['stage'], native_scene_group=identifier, complete=scene['complete'],
            end_observed=scene['end_observed'], core_job_count=len(phase),
            kick_count=len(kicks), kicks=kicks,
            kick_ticks=sum(kick['end_ticks'] - kick['start_ticks'] for kick in kicks),
            core_ticks=core_ticks, wall_us=interval_us(union(intervals)) / pa_mhz,
            duration_us=sum(core_ticks) / (4 * pa_mhz),
            observed_draws=[
                dict(metric=CATALOG['metrics'][metric]['id'], count=len(values), largest_draw=max(values))
                for metric, values in sorted(draws[identifier].items())]))
    if not grouped:
        raise ValueError('No native GPU scene groups are available for the selected process')
    return dict(pa_mhz=pa_mhz, scenes=list(grouped.values()))


def summarize(capture, pid=None, *, source=None):
    jobs = own_jobs(capture, pid)
    stopped = any(status == {'operation': 'STOP', 'value': '0x00000000'}
                  for status in capture['status'])
    pmon = capture.get('pmon')
    if pmon is not None:
        stopped = not (pmon['flags'] & 1) and (pmon['version'] == 0x10002 or pmon['footer_ended'])
    failed_start = any(status['operation'] == 'STAT' and int(status['value'], 16) & 0x80000000
                       for status in capture['status'])
    collection_state = 'start_failed' if failed_start else ('stopped' if stopped else 'incomplete')
    errors = [batch['status'] for batch in capture['batches'] if int(batch['status'], 16) & 0x80000000]
    summary = {'batches': len(capture['batches']), 'jobs': len(jobs),
               'overflow_entries': sum(batch['overflow_count'] for batch in capture['batches']),
               'frames': len({job['frame'] for job in jobs if job.get('frame') is not None}), 'stages': {},
               'collection_state': collection_state, 'batch_errors': sorted(set(errors)),
               'duration_scope': 'observed native jobs, union across GPU cores'}
    if capture.get('pa_config'):
        instrumentation = capture.get('gpu_instrumentation', {})
        summary.update(source='native PA GPU counters', attribution='native GPU bookmarks; missing identities remain unknown',
                       frame_basis='native GPU frame bookmarks',
                       trace_segments=len({batch['segment'] for batch in capture['batches']}),
                       truncated_jobs=sum(1 for job in jobs if job.get('truncated')),
                       bookmarks=len(capture['pa_bookmarks']),
                       uncorrelated_jobs=sum(j.get('pid') is None for j in jobs),
                       native_scene_groups=len(instrumentation.get('scenes', [])),
                       draw_tile_events=len(instrumentation.get('events', [])),
                       counted_samples=instrumentation.get('counted_sample_count', 0),
                       sampled_value_records=instrumentation.get('sampled_value_count', 0),
                       pa_loss_records=len(instrumentation.get('loss', [])))
    summary['trace_complete'] = (stopped and not failed_start and not errors and not summary['overflow_entries']
                                 and not capture.get('gpu_instrumentation', {}).get('loss'))
    if pmon is not None:
        summary['native_format'] = 'PMON'
        summary['buffer_wrapped'] = pmon['wrapped']
        archive = capture.get('rzr_gpu_trace', {}).get('archive')
        pids = {job['pid'] for job in capture['pa_jobs'] if job.get('pid') is not None}
        summary['capture_overview'] = capture_overview(capture['pa_config'], pmon, source=source,
                                                       archive=archive, pids=pids)
        if pmon['sdk_version'] < NATIVE_GPU_FRAME_SDK:
            summary['frame_basis'] = 'sceGxmPadHeartbeat (SDK earlier than 1.500)'
        summary['trace_complete'] &= not (pmon['wrapped'] or pmon['partial_block_bytes'])
    for stage in ('TA', '3D'):
        selected = [job for job in jobs if job['stage'] == stage]
        intervals = union((job['start_us'], job['end_us']) for job in selected)
        summary['stages'][stage] = {'jobs': len(selected),
            'core_us': sum(job['duration_us'] for job in selected),
            'busy_us': sum(end - start for start, end in intervals)}
    all_intervals = union((job['start_us'], job['end_us']) for job in jobs)
    summary['gpu_busy_us'] = sum(end - start for start, end in all_intervals)
    # The first empty batch can report start=0 before collection has advanced.
    # Its end is a timestamp, not a measurement beginning at device boot.
    windows = union((batch['start_us'], batch['end_us']) for batch in capture['batches']
                    if 0 < batch['start_us'] < batch['end_us']
                    and not int(batch['status'], 16) & 0x80000000)
    window_us = interval_us(windows)
    busy_us = interval_us(intersection(all_intervals, windows))
    uncovered_us = summary['gpu_busy_us'] - busy_us
    summary['busyness'] = dict(
        available=bool(window_us) and summary['trace_complete'] and not uncovered_us,
        scope='selected-PID TA/3D interval union' if pid is not None else 'system TA/3D interval union',
        window_us=window_us, busy_us=busy_us, idle_us=window_us - busy_us,
        own_job_us_outside_window=uncovered_us,
        busy_pct=100 * busy_us / window_us if window_us else None,
        idle_pct=100 * (window_us - busy_us) / window_us if window_us else None)
    summary['clock_anchors'] = len(capture['clocks'])
    summary['cpu_interval_records'] = len(own_cpu_intervals(capture, pid))
    summary['cpu_work_dropped'] = capture.get('cpu_work_dropped', 0)
    if capture.get('native_scenes') or capture.get('native_scene_dropped'):
        summary['native_scene_records'] = len(capture['native_scenes'])
        summary['native_scene_dropped'] = capture['native_scene_dropped']
        summary['native_scene_heartbeats'] = len({scene['heartbeat'] for scene in capture['native_scenes']})
        summary['native_scene_frame_basis'] = 'completed heartbeats at scene begin; ordinal is not assumed to equal PA sceneId'
    if capture.get('cpu_intervals') or summary['cpu_work_dropped']:
        summary['processing_overlap'] = processing_overlap(capture, jobs, pid, summary['trace_complete'])
    return summary


def clock_mapper(capture):
    anchors = []
    for clock in capture['clocks']:
        before, after = clock['kernel_before_us'], clock['kernel_after_us']
        ticks, frequency = clock['pa_ticks'], clock['frequency_mhz']
        if ticks == 0 or not 0 < frequency < 1000 or after < before:
            raise ValueError('No valid native PA clock; cannot map GPU data into kernel time')
        anchors.append((ticks / frequency, (before + after) / 2))
    anchors.sort()
    anchors = list(dict(anchors).items())
    if len(anchors) < 2:
        raise ValueError('At least two advancing PA/kernel clock anchors are required')
    if any(second[1] < first[1] for first, second in zip(anchors, anchors[1:])):
        raise ValueError('PA/kernel clock anchors are not monotonic')
    scale = (anchors[-1][1] - anchors[0][1]) / (anchors[-1][0] - anchors[0][0])
    if not 0.98 < scale < 1.02:
        raise ValueError(f'PA and kernel clock rates disagree (scale={scale:.6f})')
    times = [point[0] for point in anchors]

    def kernel_time(pa_us):
        index = max(0, min(len(anchors) - 2, bisect.bisect_right(times, pa_us) - 1))
        x0, y0 = anchors[index]
        x1, y1 = anchors[index + 1]
        return y0 + (pa_us - x0) * (y1 - y0) / (x1 - x0)
    return kernel_time


def processing_overlap(capture, jobs, pid=None, gpu_complete=False):
    """Compare wall spans in kernel time, with no DTrace clock assumption.

    CPUX covers processing (including waits/preemption), not scheduled CPU
    execution. Restrict the comparison to observed CPUX coverage, native batch
    coverage and bracketed clock coverage. Never extrapolate this window.
    """
    cpu = own_cpu_intervals(capture, pid)
    result = dict(available=False, scope=cpu_processing_scope(capture) + '; includes waits and preemption',
                  clock='kernel microseconds; native GPU PA mapped using CLCK anchors',
                  gpu_trace_complete=gpu_complete, cpu_work_dropped=capture.get('cpu_work_dropped', 0),
                  cpu_coverage_complete=not capture.get('cpu_work_dropped', 0) and any(
                      status == {'operation': 'STOP', 'value': '0x00000000'} for status in capture['status']))
    result['coverage_complete'] = result['gpu_trace_complete'] and result['cpu_coverage_complete']
    if not cpu:
        result['reason'] = 'No CPUX intervals for the selected process'
        return result
    try:
        convert = clock_mapper(capture)
    except ValueError as error:
        result['reason'] = str(error)
        return result
    batches = [(convert(batch['start_us']), convert(batch['end_us'])) for batch in capture['batches']
               if batch['start_us'] > 0 and batch['end_us'] > batch['start_us']]
    coverage = [(min(span['start_us'] for span in cpu), max(span['end_us'] for span in cpu))]
    clock_midpoints = [(clock['kernel_before_us'] + clock['kernel_after_us']) / 2 for clock in capture['clocks']]
    window = intersection(intersection(coverage, batches), [(round(min(clock_midpoints)), round(max(clock_midpoints)))])
    if not window:
        result['reason'] = 'No common CPUX, native batch and clock-anchor coverage'
        return result
    cpu_union = intersection(((span['start_us'], span['end_us']) for span in cpu), window)
    gpu_union = intersection(((convert(job['start_us']), convert(job['end_us'])) for job in jobs), window)
    overlap = intersection(cpu_union, gpu_union)
    cpu_us, gpu_us, overlap_us, window_us = map(interval_us, (cpu_union, gpu_union, overlap, window))
    result.update(available=True, window_start_us=window[0][0], window_end_us=window[-1][1],
                  window_us=window_us, window_segments=[dict(start_us=start, end_us=end) for start, end in window],
                  window_rule='intersection of CPUX envelope, valid native batch periods and CLCK midpoint coverage',
                  cpu_interval_union_us=cpu_us, gpu_busy_union_us=gpu_us, overlap_us=overlap_us,
                  cpu_without_gpu_us=cpu_us - overlap_us, gpu_without_cpu_us=gpu_us - overlap_us,
                  neither_us=window_us - cpu_us - gpu_us + overlap_us,
                  cpu_threads=sorted({span['thread_id'] for span in cpu}), cpu_cores=sorted({span['core'] for span in cpu}),
                  max_clock_bracket_us=max(clock['kernel_after_us'] - clock['kernel_before_us'] for clock in capture['clocks']))
    return result


def encoded_record(tag, payload):
    """One record as the recorder writes it: tag, size, payload padded to 4 bytes."""
    return tag + struct.pack('<I', len(payload)) + payload + bytes(-len(payload) % 4)


def export_trace(capture, output, pid=None):
    """Export Chrome trace events on the kernel or native PA clock."""
    jobs = own_jobs(capture, pid)
    instrumentation = capture.get('gpu_instrumentation', {})
    native_cpu = cpu_events(capture, pid)
    if pid is None:
        jobs += [job for job in capture.get('pa_jobs', []) if job['stage'] == 'firmware']
    if not jobs and not any(instrumentation.get(key) for key in ('metric_samples', 'events')) and not native_cpu['events']:
        raise ValueError('No native GPU jobs for the selected process')
    if capture.get('format') == 'PMON':
        pa_mhz = capture['pa_config']['pa_mhz']
        times = [j['start_us'] for j in jobs] + [e['start_us'] for e in instrumentation['events']]
        times.extend(s['start_us'] for s in instrumentation['metric_samples'])
        times.extend(b['ticks'] / pa_mhz for b in capture['pa_bookmarks'])
        origin = min(times)

        def convert(time):
            return time - origin
        clock = 'relative to first PA event'
    else:
        convert = clock_mapper(capture)
        clock = 'kernel clock'
    events = [dict(ph='M', name='process_name', pid=1, args=dict(name=f'GPU (Razor, {clock})'))]
    for stage, lane in (('TA', 0), ('3D', 0x10), ('firmware', 0x20)):
        for core in range(4):
            events.append(dict(ph='M', name='thread_name', pid=1, tid=lane | core,
                               args=dict(name=f'{stage} core {core}')))
    for job in jobs:
        start, end = convert(job['start_us']), convert(job['end_us'])
        events.append(dict(ph='X', name=f'{job["stage"]} scene {job.get("scene")}', pid=1,
                           tid={'TA': 0, '3D': 0x10, 'firmware': 0x20}[job['stage']] | job['core'], ts=start,
                           dur=max(end - start, 0),
                           args={k: v for k, v in job.items() if k not in ('start_us', 'end_us')}))
    for sample in instrumentation.get('metric_samples', []):
        for row in sample['cores']:
            values = {}
            for ordinal, value in row['metrics'].items():
                definition = CATALOG['metrics'][ordinal]
                if not definition.get('graph') or definition.get('hidden'):
                    continue
                name = definition['caption']
                if name in values:
                    name += f' [{ordinal}]'
                values[name] = value
            if values:
                # Counter streams measure the GPU core's system activity. PID
                # filtering applies to correlated execution events, not counters.
                domain = 'sampled' if sample['sampled'] else 'counted'
                events.append(dict(ph='C', name=f'GPU core {row["core"]} {domain} metrics (system)',
                                   pid=1, tid=0x100 | row['core'], ts=convert(sample['start_us']), args=values))
    for event in instrumentation.get('events', []):
        if pid is not None and event.get('pid') != pid:
            continue
        tid = (0x300 if event['kind'] == 'draw' else 0x400) | (0x10 if event['stage'] == '3D' else 0) | event['core']
        start, end = convert(event['start_us']), convert(event['end_us'])
        events.append(dict(ph='X', name=f'{CATALOG["metrics"][event["metric"]]["caption"]}: {event["value"]}',
                           pid=1, tid=tid, ts=start, dur=max(end - start, 0), args=event))
    pa_mhz = (capture.get('pa_config') or {}).get('pa_mhz', 0)
    for bookmark in capture.get('pa_bookmarks', []):
        if pa_mhz and 'ticks' in bookmark:
            events.append(dict(ph='i', s='t', name=', '.join(bookmark['names']) or bookmark['channel_name'],
                pid=1, tid=0x200 | (bookmark['fifo'] << 4) | bookmark['channel'],
                ts=convert(bookmark['ticks'] / pa_mhz), args=bookmark))
    for tid in sorted({event['tid'] for event in events if event.get('tid', 0) >= 0x100}):
        if tid < 0x200:
            name = f'GPU core {tid & 3} counters (system activity)'
        elif tid < 0x300:
            name = f'Bookmarks {"B" if tid & 0x10 else "A"}{tid & 15}'
        else:
            name = f'{"Draw" if tid < 0x400 else "Tile"} {"3D" if tid & 0x10 else "TA"} core {tid & 3}'
        events.append(dict(ph='M', name='thread_name', pid=1, tid=tid, args=dict(name=name)))
    cpu = own_cpu_intervals(capture, pid)
    if cpu:
        events.append(dict(ph='M', name='process_name', pid=2,
                           args=dict(name='CPU processing (CPUX: wall time, waits included)')))
        for span in cpu:
            events.append(dict(ph='X', name='processing', pid=2, tid=span['thread_id'],
                               ts=span['start_us'], dur=span['duration_us'], args=dict(core=span['core'])))
    if native_cpu['events'] and pa_mhz:
        events.append(dict(ph='M', name='process_name', pid=3,
                           args=dict(name='CPU and display (native PA bookmarks)')))
        names = sorted({event['name'] for event in native_cpu['events']})
        lanes = {name: index for index, name in enumerate(names, 1)}
        for name, lane in lanes.items():
            events.append(dict(ph='M', name='thread_name', pid=3, tid=lane, args=dict(name=name)))
        for span in native_cpu['events']:
            start = convert(span['start_ticks'] / pa_mhz)
            event = dict(name=span['name'], pid=3, tid=lanes[span['name']], ts=start, args=span)
            if 'end_ticks' in span:
                end = convert(span['end_ticks'] / pa_mhz)
                event.update(ph='X', dur=max(end - start, 0))
            else:
                event.update(ph='i', s='t')
            events.append(event)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(dict(traceEvents=events, displayTimeUnit='ns')) + '\n')


def counter_rows(capture, window=None):
    """Named raw signals and all available derived metrics, without PID guesses."""
    samples = capture.get('gpu_instrumentation', {}).get('metric_samples', [])
    if window is not None:
        selected = [index for _, indices in metric_streams(samples, window) for index in indices]
        samples = [samples[index] for index in sorted(selected)]
    for sample in samples:
        for row in sample['cores']:
            common = dict(ticks=sample['ticks'], time_us=sample['start_us'], core=row['core'],
                          epoch=sample['epoch'], sampled=sample['sampled'], scope='system GPU core activity')
            for name, value in row['signals'].items():
                yield dict(common, kind='signal', name=name, value=value)
            for ordinal, value in row['metrics'].items():
                definition = CATALOG['metrics'][ordinal]
                yield dict(common, kind='metric', ordinal=ordinal, name=definition['id'], caption=definition['caption'], value=value)


def integer_pair(value):
    try:
        first, second = value.split(':')
        return int(first, 0), int(second, 0)
    except ValueError as error:
        raise argparse.ArgumentTypeError('Expected two integers separated by a colon') from error


def snapshot_frame_key(value):
    try:
        epoch, pid, frame = (int(item, 0) for item in value.split(':'))
        if min(epoch, pid, frame) >= 0 and max(pid, frame) <= 0xffffffff:
            return epoch, pid, frame
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('Expected native TRACE_EPOCH:PID:FRAME')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('capture', type=Path, nargs='?', help='a native .pmon, GPU .rzr or recorder .rzlv file')
    parser.add_argument('--gpu-trace', type=int, metavar='SLOT', help='select a zero-based replay slot in GPU RZR')
    parser.add_argument('--list-groups', action='store_true', help='list the 54 trace-group= configurations')
    parser.add_argument('--pid', type=lambda value: int(value, 0),
                        help='filter native jobs/draws/tiles by PID; counters retain system GPU scope')
    parser.add_argument('--json', type=Path, help='write decoded entries and counters')
    parser.add_argument('--csv', type=Path, help='write job intervals for the selected process')
    parser.add_argument('--scene-csv', type=Path, help='write optional SCNE application scene records; ordinals are not assumed to be PA scene IDs')
    parser.add_argument('--counter-csv', type=Path, help='write every decoded signal and available metric (system GPU scope)')
    parser.add_argument('--timeline-csv', type=Path, help='write counted and sampled metric rows with GPU event cells')
    parser.add_argument('--timeline-seconds', action='store_true',
                        help='use elapsed seconds from the capture origin in timeline column headers')
    parser.add_argument('--timeline-event-mode', choices=('overview', 'detail'),
                        help='combine GPU job event lanes into all-core overview rows or keep per-core detail')
    parser.add_argument('--timeline-event-core', type=int, choices=range(4), action='append',
                        help='show individual event lanes on this core, repeat for more than one')
    parser.add_argument('--timeline-event-stats', action='store_true',
                        help='append the SDK utilization, active and idle times for the selected event range')
    parser.add_argument('--timeline-metric-layout', choices=('all', 'sdk-default'),
                        help='show all metric rows or the stock default visible metrics in display order')
    parser.add_argument('--metric-analysis', type=Path, metavar='JSON', help='rank retained metrics by similarity score')
    parser.add_argument('--frame-overview', type=Path, metavar='JSON',
                        help='report complete GPU frame utilization and phase timings')
    parser.add_argument('--scene-overview', type=Path, metavar='JSON',
                        help='report native GPU scene jobs, kicks, phase durations and observed draws')
    parser.add_argument('--cpu-events', type=Path, metavar='JSON',
                        help='report native libgxm and display timing on the PA clock')
    parser.add_argument('--draw-overview', type=Path, metavar='JSON',
                        help='rank native sampled draw timings by frame and hardware metric')
    parser.add_argument('--draw-sort', choices=('frame', 'scene', 'submission', 'sdk-frame', 'sdk-scene'),
                        help='order by duration, scene duration, submission, or stock frame or scene sorting')
    parser.add_argument('--draw-numbering', choices=('scene', 'frame'),
                        help='include frame-wide numbering from a matching SGX')
    parser.add_argument('--link-draw', type=integer_pair, metavar='SCENE:DRAW',
                        help='include one matching SGX draw and its native trace intervals')
    parser.add_argument('--draw-metrics', action='store_true',
                        help='measure approximate per-draw USSE processing from retained counted intervals')
    parser.add_argument('--sdk-draw-windows', type=Path, metavar='JSON',
                        help='export SDK draw windows and their inclusive counted-sample USSE statistics')
    parser.add_argument('--sdk-kick-overview', type=Path, metavar='JSON',
                        help='report stock Job Active kicks reconstructed from counted samples and bookmarks')
    parser.add_argument('--sdk-kicks', action='store_true',
                        help='attach SDK draw windows to reconstructed stock kicks')
    parser.add_argument('--shader-overview', type=Path, metavar='JSON',
                        help='aggregate draw timings by captured SGX shader')
    parser.add_argument('--shader-sort', choices=('duration', 'index', 'sdk-duration'),
                        help='order by duration, captured program index, or the stock duration sort on available rows')
    parser.add_argument('--shader-identity', choices=('gxp', 'compiled', 'native'),
                        help='group by GXP metadata, compiled code pairs, or native memory versions')
    parser.add_argument('--shader-timing', choices=('correlated', 'sdk-windows'),
                        help='use correlated intervals or attached stock draw windows for shader timings')
    parser.add_argument('--snapshot', type=Path, metavar='SGX',
                        help='associate an external SGX with one explicitly selected native trace frame')
    parser.add_argument('--snapshot-frame', type=snapshot_frame_key, metavar='EPOCH:PID:FRAME',
                        help='select the native frame for --snapshot with complete matching master draw counts')
    parser.add_argument('--metric-range', type=integer_pair, metavar='START:STOP',
                        help='select a window in native PA ticks for metric analysis or GPU CSV export')
    parser.add_argument('--metric-reference', type=integer_pair, metavar='ORDINAL:CORE',
                        help='correlate metrics against a retained series from the counter CSV')
    parser.add_argument('--metric-envelope', type=integer_pair, metavar='ORDINAL:CORE',
                        help='include the selected metric histogram average and maximum in the analysis JSON')
    parser.add_argument('--metric-bins', type=int, metavar='COLUMNS',
                        help='width of the metric histogram in columns (default 512)')
    parser.add_argument('--metric-name', metavar='TEXT', help='filter metric captions and identifiers by substring')
    parser.add_argument('--metric-core', type=int, choices=range(4), action='append',
                        help='include a GPU core in the metric report, repeat for more cores')
    parser.add_argument('--metric-hide-phase', choices=('vertex', 'fragment'), action='append', default=[],
                        help='hide metrics associated with a GPU phase, including metrics associated with both')
    parser.add_argument('--metric-verified-only', action='store_true',
                        help='include only metrics marked Verified in the stock metric catalog')
    parser.add_argument('--metric-sort', choices=('similarity', 'sdk-similarity', 'name', 'ordinal', 'sdk-default'),
                        help='sort by selected-range score, SDK full-trace score, caption, catalog or SDK view')
    parser.add_argument('--event-csv', type=Path, help='write native correlated draw/tile intervals')
    parser.add_argument('--tile-heatmap', type=Path, metavar='DIR',
                        help='write PDS tile occupancy and USSE efficiency heatmaps')
    parser.add_argument('--heatmap-original-shaders', action='store_true',
                        help='require complete RZR metadata confirming the trace used the original shaders')
    parser.add_argument('--heatmap-ceiling', type=int, metavar='US',
                        help='also render an absolute PDS time map with this fixed ceiling')
    parser.add_argument('--heatmap-draw', type=int, metavar='INDEX',
                        help='select one native fragment draw for the heatmap coverage report')
    label_fields = {'pds-time': 'pds_time_us', 'draw-count': 'draw_count'}
    parser.add_argument('--heatmap-labels', choices=label_fields, help='annotate the PDS map with tile values')
    parser.add_argument('--heatmap-overlay', type=Path, metavar='SGX_OR_RZR',
                        help='use the captured color surface as the background of a selected tile map')
    parser.add_argument('--heatmap-map', type=int, metavar='INDEX', help='native heatmap index for the overlay')
    parser.add_argument('--heatmap-scene', type=int, metavar='INDEX', help='SGX scene index for the overlay')
    parser.add_argument('--heatmap-visibility', type=int, metavar='0..255', help='overlay background visibility')
    parser.add_argument('--trace', type=Path, help='write jobs, counters, native bookmarks, draws/tiles and CPUX spans as Chrome trace-event JSON')
    args = parser.parse_args()
    if (args.draw_sort is not None or args.draw_numbering is not None or args.link_draw is not None
            or args.draw_metrics) and args.draw_overview is None:
        parser.error('Draw sorting, numbering, linking and metrics require --draw-overview')
    if any((args.shader_sort, args.shader_identity, args.shader_timing)) and args.shader_overview is None:
        parser.error('Shader reporting options require --shader-overview')
    if bool(args.snapshot) != bool(args.snapshot_frame):
        parser.error('--snapshot and --snapshot-frame must be used together')
    if args.snapshot is not None and not (args.draw_overview or args.shader_overview):
        parser.error('--snapshot requires --draw-overview or --shader-overview')
    if args.snapshot_frame is not None and args.pid is not None and args.pid != args.snapshot_frame[1]:
        parser.error('--pid differs from the native PID in --snapshot-frame')
    if args.list_groups:
        for group in GROUPS:
            print(f'{group["id"]:2}: {group["name"]}')
        return
    if args.capture is None:
        parser.error('capture is required unless --list-groups is used')
    metric_options = (args.metric_reference, args.metric_envelope, args.metric_name,
                      args.metric_core, args.metric_hide_phase, args.metric_verified_only, args.metric_sort)
    if any(metric_options) and args.metric_analysis is None:
        parser.error('Metric report options require --metric-analysis')
    if args.metric_range is not None and not (args.metric_analysis or args.counter_csv or args.timeline_csv):
        parser.error('--metric-range requires --metric-analysis, --counter-csv or --timeline-csv')
    if args.timeline_seconds and args.timeline_csv is None:
        parser.error('--timeline-seconds requires --timeline-csv')
    if args.timeline_event_mode and args.timeline_csv is None:
        parser.error('--timeline-event-mode requires --timeline-csv')
    if args.timeline_event_core and args.timeline_csv is None:
        parser.error('--timeline-event-core requires --timeline-csv')
    if args.timeline_metric_layout and args.timeline_csv is None:
        parser.error('--timeline-metric-layout requires --timeline-csv')
    if args.metric_range and not 0 <= args.metric_range[0] <= args.metric_range[1]:
        parser.error('--metric-range requires nonnegative, ordered PA ticks')
    if args.timeline_event_stats and (args.timeline_csv is None or not args.metric_range
                                      or args.metric_range[1] == args.metric_range[0]):
        parser.error('--timeline-event-stats requires --timeline-csv and a positive --metric-range')
    for option, pair in (('--metric-reference', args.metric_reference), ('--metric-envelope', args.metric_envelope)):
        if pair and not (pair[0] >= 0 and 0 <= pair[1] < 4):
            parser.error(f'{option} requires a nonnegative ordinal and core 0 through 3')
    if args.metric_bins is not None and (args.metric_envelope is None or not 1 <= args.metric_bins <= 65536):
        parser.error('--metric-bins requires --metric-envelope and 1 to 65,536 columns')
    overlay_options = (args.heatmap_map, args.heatmap_scene, args.heatmap_visibility)
    heatmap_options = (*overlay_options, args.heatmap_overlay, args.heatmap_ceiling,
                       args.heatmap_draw, args.heatmap_labels)
    if args.tile_heatmap is None and any(value is not None for value in heatmap_options):
        parser.error('Heatmap options require --tile-heatmap')
    if args.heatmap_original_shaders and args.tile_heatmap is None:
        parser.error('--heatmap-original-shaders requires --tile-heatmap')
    if args.heatmap_ceiling is not None and args.heatmap_ceiling <= 0:
        parser.error('--heatmap-ceiling must be positive')
    if args.heatmap_draw is not None and args.heatmap_draw < 0:
        parser.error('--heatmap-draw requires a nonnegative native draw index')
    if args.heatmap_visibility is not None and not 0 <= args.heatmap_visibility <= 255:
        parser.error('--heatmap-visibility must be in 0..255')
    if args.heatmap_overlay is None and any(value is not None for value in overlay_options):
        parser.error('Overlay selection and visibility require --heatmap-overlay')
    if args.heatmap_overlay and (args.heatmap_map is None or args.heatmap_scene is None):
        parser.error('--heatmap-overlay requires both --heatmap-map and --heatmap-scene')
    full_samples = bool(args.json or args.trace or args.counter_csv or args.timeline_csv
                        or args.tile_heatmap or args.metric_analysis)
    sdk_shader_timing = args.shader_timing == 'sdk-windows'
    sdk_draw_timing = args.sdk_kicks and args.draw_overview is not None
    sdk_windows_requested = args.sdk_draw_windows is not None or sdk_shader_timing or sdk_draw_timing
    if args.sdk_kicks and not sdk_windows_requested:
        parser.error('--sdk-kicks requires --draw-overview, --sdk-draw-windows or --shader-timing sdk-windows')
    sdk_kicks_requested = args.sdk_kicks or args.sdk_kick_overview is not None
    retained = set(DRAW_USSE_IDS) if args.draw_metrics or sdk_windows_requested else set()
    if sdk_windows_requested:
        retained.update(DRAW_SAMPLE_IDS)
    if sdk_kicks_requested:
        retained.update(SDK_JOB_METRICS)
    capture = read_live(args.capture, gpu_trace=args.gpu_trace, keep_samples=full_samples,
                        retain_metrics=retained, retain_signals=DRAW_VALIDITY_SIGNALS if sdk_windows_requested else ())
    if args.heatmap_original_shaders:
        selection = capture.get('rzr_gpu_trace', {}).get('shader_selection')
        if selection is None or selection['original_shaders'] is None:
            parser.error('The selected trace has no complete native shader-selection metadata')
        if not selection['original_shaders']:
            parser.error('The selected trace used replacement shaders')
        if (capture['pa_config'] or {}).get('group') != 53:
            parser.error('The stock heatmap selector requires GPU trace group 53')
    snapshot = None
    if args.shader_overview or args.draw_numbering == 'frame' or args.link_draw is not None or args.snapshot is not None:
        if args.snapshot is None and capture.get('rzr_gpu_trace', {}).get('slot') is None:
            parser.error('Shader overview and SGX draw queries require a GPU RZR replay trace or --snapshot')
        from rzr import Document
        from sgx_capture import Capture

        try:
            data = args.snapshot.read_bytes() if args.snapshot is not None else Document(args.capture.read_bytes()).sgx()
            snapshot = Capture(data)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    capture['summary'] = summarize(capture, args.pid, source=args.capture.resolve())
    print(json.dumps(capture['summary'], indent=2))
    if args.json:
        args.json.write_text(json.dumps(capture, indent=2, allow_nan=False) + '\n')
    if args.csv:
        fields = ['frame', 'scene', 'stage', 'core', 'start_us', 'end_us', 'duration_us', 'pid', 'metrics']
        with args.csv.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
            writer.writeheader()
            writer.writerows(own_jobs(capture, args.pid))
    if args.scene_csv:
        fields = ['submitted_us', *SCENE_FIELDS[:-1], 'first_shader', 'first_kind']
        with args.scene_csv.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            owner = capture['metadata'].get('pid')
            if args.pid is None or (owner and args.pid == int(owner, 0)):
                writer.writerows(capture['native_scenes'])
    if args.cpu_events:
        report = cpu_events(capture, args.pid)
        if not report['events']:
            parser.error('No native libgxm or display bookmarks are available for the selected process')
        args.cpu_events.write_text(json.dumps(report, indent=2) + '\n')
    if args.counter_csv:
        fields = ['ticks', 'time_us', 'core', 'epoch', 'sampled', 'scope', 'kind', 'ordinal', 'name', 'caption', 'value']
        with args.counter_csv.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            writer.writerows(counter_rows(capture, args.metric_range))
    if args.timeline_csv:
        with args.timeline_csv.open('w', newline='') as stream:
            csv.writer(stream).writerows(timeline_rows(capture, args.metric_range, pid=args.pid,
                                                        seconds=args.timeline_seconds,
                                                        combine_jobs=args.timeline_event_mode == 'overview',
                                                        event_cores=args.timeline_event_core,
                                                        sdk_metric_layout=args.timeline_metric_layout == 'sdk-default',
                                                        event_stats=args.timeline_event_stats))
    if args.metric_analysis:
        samples = capture.get('gpu_instrumentation', {}).get('metric_samples', [])
        try:
            report = analyze_metrics(samples, window=args.metric_range, reference=args.metric_reference,
                                     envelope=args.metric_envelope, bins=args.metric_bins or 512,
                                     name=args.metric_name, cores=args.metric_core,
                                     hidden_phases=args.metric_hide_phase, verified_only=args.metric_verified_only,
                                     order=args.metric_sort or 'similarity', config=capture.get('pa_config'))
        except ValueError as error:
            parser.error(str(error))
        args.metric_analysis.write_text(json.dumps(report, indent=2, allow_nan=False) + '\n')
    if args.frame_overview:
        try:
            if capture.get('pmon', {}).get('sdk_version', 0xffffffff) < NATIVE_GPU_FRAME_SDK:
                overview = cpu_frame_overview(capture, args.pid)
            else:
                overview = gpu_frame_overview(capture['pa_jobs'], (capture['pa_config'] or {}).get('pa_mhz'), args.pid)
        except ValueError as error:
            parser.error(str(error))
        args.frame_overview.write_text(json.dumps(overview, indent=2, allow_nan=False) + '\n')
    if sdk_kicks_requested:
        if 'pmon' not in capture:
            parser.error('Stock GPU kicks require a native PMON or a GPU RZR with a PMON trace')
        sdk_kick_model = sdk_kick_report(capture['gpu_instrumentation']['metric_samples'], capture['pa_bookmarks'])
        if args.sdk_kick_overview:
            args.sdk_kick_overview.write_text(json.dumps(sdk_kick_model, indent=2, allow_nan=False) + '\n')
    if sdk_windows_requested:
        if 'pmon' not in capture:
            parser.error('SDK draw windows require a native PMON or a GPU RZR with a PMON trace')
        instrumentation = capture['gpu_instrumentation']
        try:
            sdk_windows = sdk_draw_window_report(instrumentation['metric_samples'])
            sdk_jobs, sdk_scenes = capture['pa_jobs'], instrumentation['scenes']
            if args.sdk_kicks:
                sdk_jobs, sdk_scenes = sdk_scene_intervals(sdk_kick_model)
            add_sdk_draw_associations(sdk_windows, sdk_jobs, sdk_scenes, args.pid)
            if args.sdk_kicks:
                sdk_windows['association_source'] = 'stock counted Job Active brackets and native bookmark tracks'
                sdk_windows['timing_scope'] = 'SDK draw windows on reconstructed stock kicks'
                sdk_windows['kick_epochs'] = [
                    {key: value for key, value in epoch.items() if key not in ('kicks', 'scenes')}
                    for epoch in sdk_kick_model['epochs']]
        except ValueError as error:
            parser.error(str(error))
        if args.sdk_draw_windows:
            with args.sdk_draw_windows.open('x', encoding='utf-8') as stream:
                stream.write(json.dumps(sdk_windows, indent=2, allow_nan=False) + '\n')
    if args.scene_overview:
        instrumentation = capture.get('gpu_instrumentation', {})
        try:
            overview = gpu_scene_overview(capture['pa_jobs'], instrumentation.get('scenes', ()),
                                          instrumentation.get('events', ()),
                                          (capture['pa_config'] or {}).get('pa_mhz'), args.pid)
        except ValueError as error:
            parser.error(str(error))
        args.scene_overview.write_text(json.dumps(overview, indent=2, allow_nan=False) + '\n')
    if args.draw_overview or args.shader_overview:
        instrumentation = capture.get('gpu_instrumentation', {})
        samples = instrumentation.get('metric_samples', ()) if args.draw_metrics else None
        native_scenes = instrumentation.get('scenes', ())
        native_counts = replay_native_draw_counts(native_scenes) if snapshot is not None else None
        pa_mhz = (capture['pa_config'] or {}).get('pa_mhz')
        order = args.draw_sort or 'frame'
        try:
            if (args.draw_overview and not sdk_draw_timing) or (args.shader_overview and not sdk_shader_timing):
                correlated_draws = gpu_draw_overview(capture['pa_jobs'], instrumentation.get('events', ()),
                                                     pa_mhz, args.pid, order, samples)
                if args.snapshot_frame is not None:
                    correlated_draws = associate_snapshot_frame(correlated_draws, snapshot, native_scenes,
                                                                args.snapshot_frame)
            if args.draw_overview:
                if sdk_draw_timing:
                    overview = sdk_draw_timing_overview(sdk_windows, pa_mhz, order, args.draw_metrics)
                    counts = replay_native_draw_counts(sdk_scenes)
                    if args.snapshot_frame is not None:
                        overview = associate_snapshot_frame(overview, snapshot, sdk_scenes, args.snapshot_frame)
                else:
                    overview, counts = correlated_draws, native_counts
                if args.draw_numbering == 'frame':
                    number_replay_draws(overview, snapshot, counts)
                if args.link_draw is not None:
                    events = (sdk_linked_events(sdk_windows, *args.link_draw, pa_mhz) if sdk_draw_timing
                              else instrumentation.get('events', ()))
                    overview['linked_draw'] = linked_draw(overview, snapshot, counts, events, *args.link_draw)
        except ValueError as error:
            parser.error(str(error))
        if args.draw_overview:
            args.draw_overview.write_text(json.dumps(overview, indent=2, allow_nan=False) + '\n')
        if args.shader_overview:
            from shader_perf import gpu_shader_overview

            try:
                if sdk_shader_timing:
                    timing = sdk_draw_timing_overview(sdk_windows, pa_mhz)
                    if args.snapshot_frame is not None:
                        timing = associate_snapshot_frame(timing, snapshot, sdk_scenes, args.snapshot_frame)
                else:
                    timing = correlated_draws
                shader_counts = replay_native_draw_counts(sdk_scenes) if sdk_shader_timing else native_counts
                shader_report = gpu_shader_overview(timing, snapshot, args.shader_sort or 'duration', shader_counts,
                                                    args.shader_identity or 'gxp')
                if 'snapshot_association' in timing:
                    shader_report['snapshot_association'] = timing['snapshot_association']
            except ValueError as error:
                parser.error(str(error))
            args.shader_overview.write_text(json.dumps(shader_report, indent=2, allow_nan=False) + '\n')
    if args.event_csv:
        fields = ['kind', 'stage', 'core', 'start_us', 'end_us', 'duration_us', 'pid', 'frame', 'scene',
                  'native_scene_group', 'job_index', 'draw', 'tile_packed', 'tile_yx', 'metric', 'epoch', 'truncated']
        with args.event_csv.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
            writer.writeheader()
            writer.writerows(event for event in capture.get('gpu_instrumentation', {}).get('events', [])
                             if args.pid is None or event.get('pid') == args.pid)
    if args.tile_heatmap:
        instrumentation = capture.get('gpu_instrumentation', {})
        try:
            overlay = ((args.heatmap_map, load_razor_surface(args.heatmap_overlay, args.heatmap_scene))
                       if args.heatmap_overlay else None)
            export_heatmaps(args.tile_heatmap, instrumentation.get('events', []),
                            (capture['pa_config'] or {}).get('pa_mhz'), args.pid,
                            samples=instrumentation.get('metric_samples', ()), jobs=capture['pa_jobs'],
                            overlay=overlay, ceiling=args.heatmap_ceiling, draw=args.heatmap_draw,
                            labels=label_fields.get(args.heatmap_labels),
                            visibility=255 if args.heatmap_visibility is None else args.heatmap_visibility)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    if args.trace:
        export_trace(capture, args.trace, args.pid)
        print(f'Wrote the GPU timeline to {args.trace}')


if __name__ == '__main__':
    main()
