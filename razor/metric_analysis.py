"""Razor similarity scores and correlation for retained GPU metric series."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
import math
import struct

from metrics import CATALOG


UINT64_MASK = (1 << 64) - 1


def similarity_score(values):
    # PSP2Razor 101D77F0 accumulates position * value as a double, starting
    # at position 1, and converts the final sum to an unsigned integer.
    score = 0.0
    for position, value in enumerate(values, 1):
        score += position * float(value)
    return int(score) if score < 1 << 64 else None


def correlation(left, right):
    """Match the SDK's uint64 series path at 104080E0 and 10407D20."""
    count = len(left)
    if count != len(right):
        return 0.0
    sx = sy = xx = yy = xy = 0.0
    for a, b in zip(left, right):
        x, y = float(a), float(b)
        sx += x
        sy += y
        xx += x * x
        yy += y * y
        xy += x * y
    variance_x = count * xx - sx * sx
    variance_y = count * yy - sy * sy
    if variance_x == variance_y == 0.0 and sx == sy:
        return 1.0
    product = variance_x * variance_y
    if product <= 0.0:
        return 0.0
    result = (count * xy - sx * sy) / math.sqrt(product)
    return struct.unpack('<f', struct.pack('<f', result))[0]


def metric_window(ticks, start, stop):
    """Return the SDK's inclusive PA timestamp-to-sample range as a slice."""
    if not ticks:
        return slice(0, 0)
    last = min(bisect_left(ticks, stop), len(ticks) - 1)
    if ticks[last] == stop:
        last = bisect_right(ticks, stop) - 1
    if start == stop:
        return slice(last, last + 1)
    first = bisect_left(ticks, start)
    if first < len(ticks) and ticks[first] == start:
        first += 1
    return slice(min(first, last), last + 1)


def metric_envelope(points, bins, window=None):
    """Report the SDK histogram's paired integer averages and maxima."""
    if len(points) < 2:
        return []
    ticks = [point[0] for point in points]
    origin, stop = window or (ticks[0], ticks[-1])
    if stop <= origin:
        return []
    scale = bins / (stop - origin)
    first = max(bisect_left(ticks, origin), 1)
    last = min(bisect_left(ticks, stop), len(points) - 1)
    if ticks[last] == stop:
        last = bisect_right(ticks, stop) - 1
    left = 0
    intervals = []
    index = first
    while index <= last and left <= bins:
        column = int((ticks[index] - origin) * scale)
        start = index
        if column == left:
            while index < last and int((ticks[index + 1] - origin) * scale) == column:
                index += 1
        values = [point[2] & UINT64_MASK for point in points[start:index + 1]]
        maximum = max(values)
        right = min(column + 1, bins)
        if left == right:
            right += 1
        if maximum > 0:
            intervals.append(dict(first_column=left, end_column=right, first_tick=ticks[start],
                                  last_tick=ticks[index], samples=len(values), maximum=maximum,
                                  average=(sum(values) & UINT64_MASK) // len(values)))
        left = column + 1
        index += 1
    return intervals


def sdk_metric_view(config):
    """Return visible catalog ordinals and native default display ranks."""
    config = config or {}
    selectors = config.get('hw_selectors')
    if selectors:
        first = selectors[0]
        groups, bits = (first['groups'], first['bits']) if all(row == first for row in selectors) else ((), ())
    else:
        groups, bits = config.get('hw_groups', ()), config.get('hw_bits', ())
    presentation = CATALOG['presentation']
    definitions = CATALOG['metrics']
    signature = bytes(groups).hex() + bytes(bits).hex()
    layout = presentation['layouts'].get(signature, {})
    if 'captions' in layout:
        keys = [definitions[index]['caption'] for index in layout['captions']]
        field, include_unknown = 'caption', False
    else:
        sorter = presentation['sorters'][layout.get('sorter', 'default')]
        keys = sorter['blocks']
        field, include_unknown = 'block', sorter['include_unknown']
    ranks = {value.casefold(): index for index, value in reversed(list(enumerate(keys)))}
    result = {}
    for ordinal, metric in enumerate(definitions):
        if metric.get('hidden') or not metric.get('graph'):
            continue
        lookup = metric[field].casefold()
        if lookup in ranks or include_unknown:
            result[ordinal] = ranks.get(lookup, len(keys))
    return result


def analyze_metrics(samples, *, window=None, reference=None, envelope=None, bins=512,
                    name=None, cores=None, hidden_phases=(), verified_only=False, order='similarity', config=None):
    series = defaultdict(list)
    for index, sample in enumerate(samples):
        for core in sample['cores']:
            for ordinal, value in core['metrics'].items():
                series[ordinal, core['core']].append((sample['ticks'], index, value, sample.get('epoch', 0)))
    if not series:
        raise ValueError('The capture contains no retained GPU metric samples')
    if reference is not None and reference not in series:
        raise ValueError(f'No retained metric series for ordinal {reference[0]} on core {reference[1]}')
    if envelope is not None and envelope not in series:
        raise ValueError(f'No retained metric series for ordinal {envelope[0]} on core {envelope[1]}')

    for points in series.values():
        points.sort()
    reference_indices, reference_values = None, None
    if reference is not None:
        chosen = series[reference]
        bounds = metric_window([p[0] for p in chosen], *window) if window else slice(None)
        reference_indices = [p[1] for p in chosen[bounds]]
        reference_values = [p[2] for p in chosen[bounds]]

    query = name.casefold() if name else None
    sdk_ranks = sdk_metric_view(config) if order == 'sdk-default' else None
    rows = []
    for (ordinal, core), points in sorted(series.items()):
        definition = CATALOG['metrics'][ordinal]
        if sdk_ranks is not None and ordinal not in sdk_ranks:
            continue
        if cores and core not in cores:
            continue
        if query and query not in definition['caption'].casefold() and query not in definition['id'].casefold():
            continue
        if any(definition.get(phase) for phase in hidden_phases) or (verified_only and not definition.get('verified')):
            continue
        bounds = metric_window([p[0] for p in points], *window) if window else slice(None)
        selected = points[bounds]
        values = [p[2] for p in selected]
        score_values = (p[2] for p in points) if order == 'sdk-similarity' else values
        native_values = [value & UINT64_MASK for value in values]
        # CPSP2PATraceTimeLineMetrics scales percentage series to 100 and
        # other series to their full-trace unsigned maximum. The selection
        # affects the numerator and sample count, but not that scale.
        percentage = definition.get('percentage', False)
        scale = 100 if percentage else max(point[2] & UINT64_MASK for point in points)
        total = sum(native_values) & UINT64_MASK
        denominator = (len(native_values) * scale) & UINT64_MASK
        row = dict(ordinal=ordinal, name=definition['id'], caption=definition['caption'], core=core,
                   samples=len(values), first_tick=selected[0][0], last_tick=selected[-1][0],
                   similarity_score=similarity_score(score_values), range_min=min(native_values),
                   range_max=max(native_values), range_sum=total, range_avg=float(total) / len(native_values),
                   range_utilization_pct=float(total) / float(denominator) * 100 if denominator else 0.0)
        if reference_indices is not None:
            # Use complete, identical observed samples for both metrics.
            row['correlation'] = None
            if [p[1] for p in selected] == reference_indices:
                row['correlation'] = correlation(reference_values, values)
        rows.append(row)
    if order in ('similarity', 'sdk-similarity'):
        rows.sort(key=lambda row: (row['similarity_score'] is None, -(row['similarity_score'] or 0)))
    elif order == 'name':
        rows.sort(key=lambda row: (row['caption'].casefold(), row['core']))
    elif sdk_ranks is not None:
        rows.sort(key=lambda row: (sdk_ranks[row['ordinal']], row['ordinal'], row['core']))
    score_basis = 'full_trace' if window is None or order == 'sdk-similarity' else 'selected_range'
    report = dict(window_ticks=window, reference=reference, similarity_score_basis=score_basis, metrics=rows)
    if envelope is not None:
        epochs = defaultdict(list)
        for point in series[envelope]:
            epochs[point[3]].append(point)
        report['envelope'] = dict(ordinal=envelope[0], core=envelope[1], columns=bins,
                                  epochs={epoch: metric_envelope(points, bins, window)
                                          for epoch, points in epochs.items()})
    return report
