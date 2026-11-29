"""Decode complete native PA counter streams and correlate GPU execution."""
from correlation import correlate, label_bookmark
from metrics import CATALOG, INVALID_EXPRESSIONS, MetricDecoder
from pa import PacketDecoder


ACTIVE = {'MTRC_EVENT_VERTEX_PROCESSING': ('TA', 1),
          'MTRC_EVENT_FRAGMENT_PROCESSING': ('3D', 2),
          'MTRC_EVENT_UKERNEL_RUNNING': ('firmware', 0)}
CORRELATION_METRICS = set(ACTIVE) | {
    metric['id'] for metric in CATALOG['metrics'] if metric.get('event_type') in ('draw', 'tile')
}


def decode(config, chunks, clocks, *, keep_samples=True, retain_metrics=(), retain_signals=()):
    """Decode one recorded configuration, including explicit loss epochs."""
    decoder = PacketDecoder(config['selects_a'], config['selects_b'])
    projection = None if keep_samples else CORRELATION_METRICS.union(retain_metrics)
    metrics = MetricDecoder(config, decoder.layout, metric_ids=projection, signal_ids=retain_signals)
    pa_mhz = config['pa_mhz']
    timebase_hz = config.get('pa_hz', pa_mhz * 1_000_000)
    counted_period = config['period']
    sampled_period = config.get('sampled_period', counted_period)
    if not 0 < pa_mhz < 1000 or any(not 32 <= p <= 65535 for p in (counted_period, sampled_period)):
        raise ValueError('Invalid PA trace clock or sample period')
    result = dict(jobs=[], bookmarks=[], counter_samples=[], sampled_values=[], metric_samples=[],
                  counted_sample_count=0, sampled_value_count=0,
                  events=[], loss=[], unknown_packets=[], metric_catalog=CATALOG['metrics'],
                  invalid_metric_definitions=INVALID_EXPRESSIONS,
                  counter_layout=[dict(core=c, bank=b, bit=n) for c, b, n in decoder.layout])
    open_jobs, open_events = {}, {}
    epoch, last_end = 0, None
    anchor = next((c['pa_ticks'] for c in clocks if c['pa_ticks']), None)
    last_clock = anchor

    def timestamp(value):
        nonlocal last_clock
        # Native packet timestamps have 48 bits; CLCK anchors preserve the full
        # PA clock. Reassemble the nearest epoch without treating interleaved
        # packet completion order as clock rollback.
        if last_clock is None:
            last_clock = value
            return value
        base = (last_clock >> 48) << 48
        full = base | value
        if full - last_clock > (1 << 47):
            full -= 1 << 48
        elif last_clock - full > (1 << 47):
            full += 1 << 48
        last_clock = max(last_clock, full)
        return full

    def finish_job(job, end, truncated=False):
        job.update(end_ticks=end, start_us=job['start_ticks'] / pa_mhz,
                   end_us=end / pa_mhz, index=len(result['jobs']))
        job['duration_us'] = job['end_us'] - job['start_us']
        if truncated:
            job['truncated'] = True
        result['jobs'].append(job)

    def close_open(truncated):
        if last_end is not None:
            for job in open_jobs.values():
                finish_job(job, max(job['start_ticks'], last_end), truncated)
            for event in open_events.values():
                event.update(end_ticks=max(event['start_ticks'], last_end), truncated=truncated)
                result['events'].append(event)
        open_jobs.clear()
        open_events.clear()

    for batch, data in chunks:
        for packet in decoder.feed(data, batch['segment']):
            kind = packet['kind']
            if kind == 'gap':
                close_open(True)
                result['loss'].append(dict(packet, epoch=epoch))
                batch['overflow_count'] += packet.get('missing_blocks', 1)
                epoch += 1
                last_end = None
                continue
            packet['epoch'] = epoch
            if 'ticks' in packet:
                packet['ticks'] = timestamp(packet['ticks'])
            if kind == 'bookmark':
                result['bookmarks'].append(label_bookmark(packet))
                continue
            if kind == 'unknown':
                result['unknown_packets'].append(packet)
                continue
            time = packet['ticks']
            mhz = batch['gpu_mhz'] or config['gpu_mhz']
            frequency = config.get('gpu_hz', 166_500_000 if mhz == 166 else mhz * 1_000_000)
            if frequency <= 0:
                raise ValueError('Invalid GPU clock in PA trace')
            period = sampled_period if kind == 'gpu_sampled' else counted_period
            # At fractional clock ratios a continuously busy sample contains
            # either floor or ceil of this budget. Both represent a full window.
            cycles = frequency * period // timebase_hz
            def cycle_ticks(value):
                return (value * timebase_hz + frequency // 2) // frequency
            batch['entry_count'] += 1
            batch['start_us'] = min(batch['start_us'] or time / pa_mhz, time / pa_mhz)
            batch['end_us'] = max(batch['end_us'], (time + period) / pa_mhz)
            last_end = max(last_end or 0, time + period)
            rows = metrics.decode(packet, frequency)
            if keep_samples or retain_signals or (retain_metrics and kind == 'counter_sample'):
                sample_rows = rows
                if not keep_samples:
                    sample_rows = [dict(core=row['core'], metrics={
                        ordinal: value for ordinal, value in row['metrics'].items()
                        if CATALOG['metrics'][ordinal]['id'] in retain_metrics
                    }) for row in rows]
                    if retain_signals:
                        for projected, row in zip(sample_rows, rows):
                            projected['signals'] = row['signals']
                    elif not any(row['metrics'] for row in sample_rows):
                        sample_rows = None
            else:
                sample_rows = None
            if sample_rows is not None:
                sample = dict(ticks=time, epoch=epoch, segment=packet['segment'],
                              start_us=time / pa_mhz, period_ticks=period,
                              range_cycles=(frequency * period + timebase_hz // 2) // timebase_hz,
                              sampled=kind == 'gpu_sampled', cores=sample_rows)
                result['metric_samples'].append(sample)
            if kind == 'counter_sample':
                result['counted_sample_count'] += 1
                if keep_samples:
                    result['counter_samples'].append(packet)
                for row in rows:
                    core = row['core']
                    active = {}
                    for ordinal, value in row['metrics'].items():
                        active.setdefault(CATALOG['metrics'][ordinal]['id'], value)
                    for identifier, (stage, job_type) in ACTIVE.items():
                        if identifier not in active:
                            continue
                        busy = active[identifier]
                        if not 0 <= busy <= cycles + 1:
                            # A counter outside the sample's cycle budget cannot
                            # establish a valid execution interval.
                            result['loss'].append(dict(kind='gap', reason='busy_counter_range',
                                                       ticks=time, core=core, stage=stage, epoch=epoch))
                            old = open_jobs.pop((core, stage), None)
                            if old:
                                finish_job(old, time, True)
                            continue
                        old = open_jobs.get((core, stage))
                        if old and busy:
                            old['last_counted_ticks'] = time
                        if old and busy < cycles:
                            finish_job(open_jobs.pop((core, stage)), time + cycle_ticks(busy))
                        elif old is None and busy:
                            open_jobs[core, stage] = dict(entry_type=0, core=core, stage=stage,
                                job_type=job_type, start_ticks=time + cycle_ticks(max(cycles - busy, 0)),
                                first_counted_ticks=time, last_counted_ticks=time,
                                epoch=epoch, segment=packet['segment'], source='native PA counters')
            else:
                result['sampled_value_count'] += 1
                if keep_samples:
                    result['sampled_values'].append(packet)
                for row in rows:
                    present = set()
                    for ordinal, value in row['metrics'].items():
                        definition = CATALOG['metrics'][ordinal]
                        event_type = definition.get('event_type')
                        if event_type not in ('draw', 'tile') or value < 0:
                            continue
                        key = row['core'], definition['id']
                        if key in present:
                            continue
                        present.add(key)
                        old = open_events.get(key)
                        if old and old['value'] == value:
                            continue
                        if old:
                            old['end_ticks'] = time
                            result['events'].append(old)
                        event = dict(core=row['core'], metric=ordinal, kind=event_type, value=int(value),
                                     stage='TA' if definition.get('vertex') else '3D',
                                     start_ticks=time, epoch=epoch, segment=packet['segment'])
                        if event_type == 'draw':
                            event['draw'] = int(value)
                        else:
                            event['tile_packed'] = int(value)
                            event['tile_yx'] = bool(definition.get('tile_yx'))
                        open_events[key] = event
                    for key in list(open_events):
                        if key[0] == row['core'] and key not in present:
                            old = open_events.pop(key)
                            old['end_ticks'] = time
                            result['events'].append(old)
    for lost in decoder.finish():
        result['loss'].append(dict(lost, epoch=epoch))
    close_open(True)
    result['jobs'].sort(key=lambda j: (j['start_ticks'], j['core']))
    for index, job in enumerate(result['jobs']):
        job['index'] = index
    result['scenes'], result['events'] = correlate(result['jobs'], result['bookmarks'], result['events'],
                                                   annotate_bookmarks=True)
    for event in result['events']:
        event.update(start_us=event['start_ticks'] / pa_mhz, end_us=event['end_ticks'] / pa_mhz)
        event['duration_us'] = event['end_us'] - event['start_us']
    return result
