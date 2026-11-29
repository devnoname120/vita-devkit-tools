"""Build per-scene PDS occupancy and USSE efficiency heatmaps."""
from base64 import b64encode
from bisect import bisect_right
from collections import Counter, defaultdict
import json
import struct
from typing import NamedTuple, Optional

from metrics import CATALOG
from sgx_pds import rgba_png


PDS_TILE = 'MTRC_EVENT_PDS_TILEXY'
LANES = ('PIPE0_BIT0', 'PIPE0_BIT1', 'PIPE1_BIT0', 'PIPE1_BIT1')
# Raw inputs for the two SDK MTRC_0995_USEC_EFF equations.
USSE_INPUTS = (
    tuple('SCE_PERF_OVERVIEW_0_PERF_USSE_PROCESSING_' + lane for lane in LANES),
    tuple(f'SCE_PERF_OVERVIEW_1_PERF_USE_{stage}_PROCESSING_{lane}'
          for stage in ('VERTEX', 'PIXEL') for lane in LANES),
)
MAP_FIELDS = ('epoch', 'pid', 'frame', 'scene', 'native_scene_group', 'job_index')
RAZOR_TILE_METRICS = ('MTRC_PDS_TILEXY', 'MTRC_ISP_TILEXY_BACK')
RAZOR_DRAW_METRIC = 'MTRC_PDS_FRAGMENT_BATCH_NUM'
RAZOR_USSE_METRICS = ('MTRC_USSE_ALL_PIPES_PROCESSING',
                      *(f'MTRC_USSE_{pipe}_PROCESSING' for pipe in range(4)))
RAZOR_ISP_METRICS = ('MTRC_0995_ISP_TRICOUNT_LIMIT_FLUSHES', 'MTRC_0995_ISP_OVERLAP_FLUSHES',
                     'MTRC_0995_ISP_PASSTYPECHANGE_FLUSHES')
METRIC_ORDINALS = {item['id']: index for index, item in enumerate(CATALOG['metrics'])}


class RazorTileSample(NamedTuple):
    pds_tile: int
    isp_tile: int
    usse: tuple
    flushes: tuple
    draw: Optional[int] = None


class RazorSurface(NamedTuple):
    width: int
    height: int
    samples_x: int
    samples_y: int
    microtiles: bool
    scanlines: bytes


def load_razor_surface(path, scene_index):
    from sgx_capture import Capture, Memory
    from sgx_color import color_surface_scanlines
    data = path.read_bytes()
    if data.startswith(b'rzrA'):
        from rzr import Document
        data = Document(data).sgx()
    capture = Capture(data, vdm_limit=0)
    scenes = capture.document['scenes']
    if not 0 <= scene_index < len(scenes):
        raise ValueError(f'SGX scene {scene_index} is out of range')
    scene = scenes[scene_index]
    surfaces = [row for row in scene['resources'] if row['kind'] == 'color_surface' and row['captured']]
    if len(surfaces) != 1 or len(scene['render_targets']) != 1:
        raise ValueError('The selected SGX scene must contain one captured color surface and render target')
    record, = surfaces
    bindings = [row for row in scene['resources'] if row['kind'] == 'color_surface_binding'
                and row['raw_words'][1:7] == record['raw_words']]
    if len(bindings) != 1:
        raise ValueError('The selected color surface lacks a unique captured attachment')
    sampling = int(scene['render_targets'][0]['raw_words'][2], 16)
    samples_x, samples_y = sampling & 0xffff, sampling >> 16
    microtiles = int(bindings[0]['attachment_word'], 16) & 3
    if (samples_x, samples_y) not in ((1, 1), (1, 2), (2, 2)) or microtiles > 1:
        raise ValueError('Unsupported SGX tile geometry')
    pixels = color_surface_scanlines(record, capture.resource_bytes(Memory(data, scene), record))
    if pixels is None:
        raise ValueError('Unsupported SGX color surface pixel format')
    return RazorSurface(record['width'], record['height'], samples_x, samples_y, bool(microtiles), pixels)


def map_key(record, job_index):
    scene_group = record.get('native_scene_group')
    return (record['epoch'], record.get('pid'), record.get('frame'), record.get('scene'),
            scene_group, job_index if scene_group is None else None)


def tile_intervals(events, pid, skipped):
    for event in events:
        if event['kind'] != 'tile' or CATALOG['metrics'][event['metric']]['id'] != PDS_TILE:
            continue
        if pid is not None and event.get('pid') != pid:
            continue
        if event.get('truncated') or event.get('job_index') is None:
            skipped['truncated' if event.get('truncated') else 'unassigned'] += 1
            continue
        ticks = event['end_ticks'] - event['start_ticks']
        raw = event['tile_packed']
        if ticks <= 0 or not 0 <= raw <= 0xffff:
            skipped['invalid_tile'] += 1
            continue
        low, high = raw & 255, raw >> 8
        x, y = (low, high) if event['tile_yx'] else (high, low)
        yield map_key(event, event['job_index']), (x, y), event


def tile_heatmaps(events, pid=None):
    groups = defaultdict(Counter)
    skipped = Counter()
    for key, tile, event in tile_intervals(events, pid, skipped):
        groups[key][tile] += event['end_ticks'] - event['start_ticks']
    return groups, skipped


def measure_efficiency(intervals, samples):
    """Assign raw lane cycles from complete counter windows within one tile."""
    lanes = defaultdict(list)
    for key, tile, event in intervals:
        lanes[event['epoch'], event['core']].append((event['start_ticks'], event['end_ticks'], key, tile))
    starts = {}
    for lane, windows in lanes.items():
        windows.sort(key=lambda window: window[0])
        starts[lane] = [window[0] for window in windows]
    totals = defaultdict(Counter)
    previous = {}
    counted = sorted((sample for sample in samples if not sample['sampled'] and sample['range_cycles'] > 0),
                     key=lambda sample: (sample['epoch'], sample['ticks']))
    for sample in counted:
        start = sample['ticks']
        end = start + sample['period_ticks']
        budget = 4 * sample['range_cycles']
        for core in sample['cores']:
            lane = sample['epoch'], core['core']
            if lane not in lanes or start < previous.get(lane, start):
                continue
            index = bisect_right(starts[lane], start) - 1
            if index < 0:
                continue
            _, stop, key, tile = lanes[lane][index]
            if end > stop:
                continue
            signals = core['signals']
            names = next((names for names in USSE_INPUTS if all(name in signals for name in names)), ())
            if not names:
                continue
            active = sum(signals[name] for name in names)
            if not 0 <= active <= budget:
                continue
            totals[key, tile].update(active=active, budget=budget, ticks=end - start)
            previous[lane] = end
    return totals


def razor_heatmap_inputs(samples, jobs, pid=None):
    """Select the paired sample columns and inclusive ranges for each fragment scene."""
    scenes = defaultdict(list)
    for job in jobs:
        if job['stage'] == '3D' and (pid is None or job.get('pid') == pid):
            scenes[map_key(job, job['index'])].append(job)
    epochs = {key[0]: ([], []) for key in scenes}
    for sample in samples:
        streams = epochs.get(sample['epoch'])
        if streams is not None:
            streams[sample['sampled']].append(sample)

    periods = {}
    for epoch, (counted, sampled) in epochs.items():
        if not counted or not sampled:
            continue
        period = counted[0]['period_ticks']
        # The SDK uses ordinal columns. Counted timestamps can be one period
        # ahead of sampled timestamps. Pair the streams only within a loss
        # epoch, with consecutive records at the same cadence.
        if period > 0 and all(sample['period_ticks'] == period and
                              sample['ticks'] == stream[0]['ticks'] + index * period
                              for stream in (counted, sampled) for index, sample in enumerate(stream)):
            periods[epoch] = period

    for key, scene_jobs in scenes.items():
        period = periods.get(key[0])
        if period is None or any(job.get('truncated') or 'first_counted_ticks' not in job for job in scene_jobs):
            continue
        counted, sampled = epochs[key[0]]
        origin = counted[0]['ticks']
        ranges = []
        for start, end in sorted((job['first_counted_ticks'], job['last_counted_ticks']) for job in scene_jobs):
            first, last = (start - origin) // period, (end - origin) // period
            if ranges and first <= ranges[-1][1] + 1:
                ranges[-1] = ranges[-1][0], max(last, ranges[-1][1])
            else:
                ranges.append((first, last))
        start, stop = ranges[0][0], ranges[-1][1] + 1
        if 0 <= start < stop <= min(len(counted), len(sampled)):
            yield key, period, counted[start:stop], sampled[start:stop], [
                (first - start, last - start) for first, last in ranges]


def razor_tile_samples(counted, sampled):
    tiles, usse, flushes = (tuple(METRIC_ORDINALS[name] for name in ids)
                            for ids in (RAZOR_TILE_METRICS, RAZOR_USSE_METRICS, RAZOR_ISP_METRICS))
    lanes = [[] for _ in range(4)]
    for count, instant in zip(counted, sampled):
        for lane, counters, instant_values in zip(lanes, count['cores'], instant['cores']):
            values = counters['metrics']
            coordinates = instant_values['metrics']
            lane.append(RazorTileSample(coordinates[tiles[0]], coordinates[tiles[1]],
                                       tuple(values[index] for index in usse),
                                       tuple(values[index] for index in flushes),
                                       coordinates.get(METRIC_ORDINALS[RAZOR_DRAW_METRIC])))
    return lanes


def razor_sample_bounds(lane):
    """Inclusive bounds produced by the SDK trim pass at 0x10418260."""
    tail_tile = None
    last_tile = len(lane) - 1
    for index in range(last_tile, -1, -1):
        tile = lane[index].pds_tile
        if tail_tile is None:
            if tile != -1:
                tail_tile = tile
        elif tile != tail_tile:
            last_tile = index
            break
    # Slot 12 in the SDK heatmap series is USSE pipe 1 processing.
    activity = [index for index, sample in enumerate(lane) if sample.usse[2]]
    if not activity:
        return 0, last_tile
    return activity[0], min(activity[-1], last_tile)


def float32(value):
    return struct.unpack('<f', struct.pack('<f', value))[0]


def razor_tile_values(lanes, ranges, period, pa_hz):
    """Compute SDK tile values before surface clipping or display normalization."""
    counts, percentages, flushes = Counter(), defaultdict(Counter), defaultdict(Counter)
    draw_counts = defaultdict(Counter)
    has_draw_series = all(sample.draw is not None for lane in lanes for sample in lane)
    for lane in lanes:
        lower, upper = razor_sample_bounds(lane)
        for first, last in ranges:
            for index in range(max(first, lower), min(last, upper) + 1):
                sample = lane[index]
                tile = sample.pds_tile & 255, sample.pds_tile >> 8 & 255
                counts[tile] += 1
                percentages[tile].update(dict(enumerate(sample.usse)))
                if any(sample.flushes):
                    isp_tile = sample.isp_tile >> 8 & 255, sample.isp_tile & 255
                    flushes[isp_tile].update(dict(enumerate(sample.flushes)))
        if has_draw_series:
            # The SDK's draw pass scans the trimmed series after selecting
            # the scene, including any gaps between its fragment ranges.
            for index in range(lower, upper + 1):
                sample = lane[index]
                if sample.draw != -1 or index == upper:
                    tile = sample.pds_tile & 255, sample.pds_tile >> 8 & 255
                    draw_counts[tile][sample.draw] += 1
    if not counts:
        return None
    width = (max(x for x, _ in counts) & ~1) + 2
    height = (max(y for _, y in counts) & ~1) + 2
    tiles = []
    for x, y in sorted(counts.keys() | flushes.keys()):
        if x >= width or y >= height:
            continue
        key = x, y
        hits = counts[key]
        pds_ticks = hits * period
        means = [float32(float32(value) / float32(hits)) if hits else 0.0
                 for value in (percentages[key][index] for index in range(5))]
        tiles.append(dict(x=x, y=y, pds_samples=hits, pds_ticks=pds_ticks,
                          pds_time_us=pds_ticks * 1_000_000 // pa_hz,
                          usse_processing_percent=means[0], usse_pipe_percent=means[1:],
                          isp_flushes=[flushes[key][index] for index in range(3)]))
    usable = any((row['x'] or row['y']) and (row['x'] < width - 2 or row['y'] < height - 2)
                 and row['usse_processing_percent'] > 0 for row in tiles)
    result = dict(width_tiles=width, height_tiles=height, period_ticks=period, tiles=tiles,
                  razor_displayable=usable)
    if has_draw_series and usable:
        # A draw can be sampled outside the fragment intervals used by
        # the occupancy pass. Keep those positions in the same scene grid.
        by_tile = {(row['x'], row['y']): row for row in tiles}
        per_draw = defaultdict(list)
        for (x, y), draws in sorted(draw_counts.items()):
            if x >= width or y >= height:
                continue
            entries = []
            for draw, hits in sorted(draws.items(), key=lambda item: (-item[1], item[0])):
                ticks = hits * period
                entry = dict(draw=draw, pds_samples=hits, pds_ticks=ticks,
                             pds_time_us=ticks * 1_000_000 // pa_hz)
                entries.append(entry)
                per_draw[draw].append(dict(x=x, y=y, **entry))
            tile = by_tile.get((x, y))
            if tile is None:
                tile = dict(x=x, y=y, pds_samples=0, pds_ticks=0, pds_time_us=0,
                            usse_processing_percent=0.0, usse_pipe_percent=[0.0] * 4,
                            isp_flushes=[0] * 3)
                by_tile[x, y] = tile
            tile.update(draw_count=len(entries), draws=entries)
        for tile in by_tile.values():
            tile.setdefault('draw_count', 0)
            tile.setdefault('draws', [])
        result['tiles'] = [row for _, row in sorted(by_tile.items())]
        result['draw_coverage'] = [dict(draw=draw, tiles=rows,
                                       average_core_pds_us=sum(row['pds_ticks'] for row in rows)
                                       * 250_000 / pa_hz)
                                   for draw, rows in sorted(per_draw.items())]
    return result


def render_heatmap(tiles, width, height, peak=None):
    if peak is None:
        peak = max(tiles.values())
    scale = 4
    raw = bytearray()
    for y in range(height):
        row = bytearray(1)  # PNG filter byte
        for x in range(width):
            value = tiles.get((x, y))
            if value is None:
                color = bytes(4)
            else:
                shade = min(255, int(255 * value / peak)) if peak else 0
                color = bytes((shade, shade // 2, 255 - shade, 255))
            row.extend(color * scale)
        raw.extend(row * scale)
    return rgba_png(width * scale, height * scale, raw)


def razor_grayscale(red, green, blue):
    return int(float32(float32(float32(red * float32(.299)) + float32(green * float32(.587)))
                       + float32(blue * float32(.114))))


def razor_absolute_color(value):
    # The stock absolute-time scale uses four equal linear segments.
    segments = (((0, 80, 180), (0, 180, 180)), ((0, 180, 180), (0, 180, 80)),
                ((0, 180, 60), (255, 255, 0)), ((255, 255, 0), (255, 0, 0)))
    segment = min(3, int(value * 4))
    start, end = segments[segment]
    ratio = float32(float32(value - segment * .25) * 4)
    return tuple(a + int(float32((b - a) * ratio)) for a, b in zip(start, end))


def razor_tile_geometry(surface):
    size = 16 if surface.microtiles else 32
    if surface.samples_x == 2:
        return size, size, -1, -1
    if surface.samples_y == 2:
        return 16, size, ~1, -1
    return size // 2, size // 2, ~1, ~1


def razor_image_size(grid, surface):
    width, height = grid['width_tiles'], grid['height_tiles']
    if surface:
        # The SDK clips the normalized region in even 16-pixel subtiles.
        max_width, max_height = surface.width // 16, surface.height // 16
        width = (max_width + 1) & ~1 if max_width < width else width
        height = (max_height + 1) & ~1 if max_height < height else height
    return width, height


def render_razor_image(grid, mode, surface=None, visibility=0, ceiling=None):
    """Render the stock PDS/USSE color modes on a tile grid or SGX surface."""
    width, height = razor_image_size(grid, surface)
    if surface:
        pixel_width, pixel_height = surface.width, surface.height
        step_x, step_y, mask_x, mask_y = razor_tile_geometry(surface)
    else:
        pixel_width, pixel_height = width * 4, height * 4
        step_x = step_y = 4
        mask_x = mask_y = -1
    tiles = {(row['x'], row['y']): row for row in grid['tiles'] if row['x'] < width and row['y'] < height}
    visible_peak = max((tile['pds_samples'] for (x, y), tile in tiles.items()
                        if (x or y) and (x < width - 2 or y < height - 2)
                        and tile['usse_processing_percent'] > 0), default=0)
    peak = visible_peak or max((tile['pds_samples'] for tile in tiles.values()), default=0) or 1
    stride = 1 + 4 * pixel_width
    output = bytearray(stride * pixel_height)
    absolute_alpha = float32(float32(visibility / 255) / 3)
    for y in range(pixel_height):
        for x in range(pixel_width):
            offset = y * stride + 1 + 4 * x
            rgb = surface.scanlines[offset:offset + 3] if surface else bytes(3)
            if mode == 'surface':
                color = rgb
            else:
                gray = razor_grayscale(*rgb) if visibility else 0
                base = visibility * gray // 255
                tile = tiles.get((x // step_x & mask_x, y // step_y & mask_y), {})
                if mode == 'grayscale':
                    color = (base,) * 3
                elif mode == 'absolute':
                    time_ratio = min(1.0, float32(tile.get('pds_time_us', 0) / ceiling))
                    background = float32(gray * absolute_alpha)
                    color = tuple(int(float32(float32(channel * float32(1 - absolute_alpha)) + background))
                                  for channel in razor_absolute_color(time_ratio))
                else:
                    pds = tile.get('pds_samples', 0) * 255 // peak
                    percent = tile.get('usse_processing_percent', 0)
                    usse = int(float32(percent * float32(2.55))) if mode != 'pds' else 0
                    shade = float32(max(pds, usse) * .75)
                    for _ in range(3):
                        shade = float32(shade * base)
                    for _ in range(3):
                        shade = float32(shade / 255)
                    dark = max(0, int(float32(base - shade)))
                    color = (max(base, pds) if mode != 'usse' else dark,
                             max(base, usse) if mode != 'pds' else dark, dark)
            output[offset:offset + 4] = bytes((color[0] & 255, color[1] & 255, color[2] & 255, 255))
    return rgba_png(pixel_width, pixel_height, output)


def render_tile_labels(grid, field, surface, background):
    width, height = razor_image_size(grid, surface)
    if surface:
        canvas_width, canvas_height = surface.width, surface.height
        step_x, step_y, mask_x, mask_y = razor_tile_geometry(surface)
    else:
        step_x = step_y = 32
        mask_x = mask_y = -1
        canvas_width, canvas_height = width * step_x, height * step_y
    tile_width = step_x if mask_x == -1 else 2 * step_x
    tile_height = step_y if mask_y == -1 else 2 * step_y
    image = b64encode(background).decode('ascii')
    lines = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{canvas_width}" height="{canvas_height}">',
             f'<image width="100%" height="100%" image-rendering="pixelated" href="data:image/png;base64,{image}"/>',
             '<g fill="#fff" stroke="#000" stroke-width="1.5" paint-order="stroke" text-anchor="middle" '
             'dominant-baseline="central" font-family="monospace" font-size="9">']
    for row in grid['tiles']:
        x, y = row['x'], row['y']
        if field not in row or x >= width or y >= height or x & mask_x != x or y & mask_y != y:
            continue
        left, top = x * step_x, y * step_y
        if left < canvas_width and top < canvas_height:
            cx = (left + min(left + tile_width, canvas_width)) / 2
            cy = (top + min(top + tile_height, canvas_height)) / 2
            lines.append(f'<text x="{cx:g}" y="{cy:g}">{row[field]}</text>')
    return '\n'.join([*lines, '</g>', '</svg>', ''])


def export_heatmaps(directory, events, pa_mhz, pid=None, samples=(), jobs=(), *,
                    overlay=None, visibility=255, ceiling=None, draw=None, labels=None):
    if pa_mhz is None or pa_mhz <= 0:
        raise ValueError('Tile heatmaps require a recorded PA clock')
    skipped = Counter()
    intervals = list(tile_intervals(events, pid, skipped))
    groups = defaultdict(Counter)
    for key, tile, event in intervals:
        groups[key][tile] += event['end_ticks'] - event['start_ticks']
    razor_maps = []
    if jobs:
        samples = list(samples)
        pa_hz = round(pa_mhz * 1_000_000)
        for key, period, counted, sampled, ranges in razor_heatmap_inputs(samples, jobs, pid):
            try:
                lanes = razor_tile_samples(counted, sampled)
            except KeyError:
                continue  # This capture does not supply every heatmap series.
            grid = razor_tile_values(lanes, ranges, period, pa_hz)
            if grid is not None:
                origin = counted[0]['ticks']
                grid.update(zip(MAP_FIELDS, key))
                grid['counted_tick_ranges'] = [[origin + first * period, origin + last * period]
                                               for first, last in ranges]
                razor_maps.append(grid)
    measurements = measure_efficiency(intervals, samples)
    if not groups and not razor_maps:
        raise ValueError('No complete PDS tile intervals associated with a native job')
    if overlay is not None and not 0 <= overlay[0] < len(razor_maps):
        raise ValueError(f'Native heatmap index {overlay[0]} is out of range')
    directory.mkdir()
    maps = []
    for index, (key, tiles) in enumerate(groups.items()):
        width = 1 + max(x for x, _ in tiles)
        height = 1 + max(y for _, y in tiles)
        image = f'pds-tiles-{index:04d}.png'
        (directory / image).write_bytes(render_heatmap(tiles, width, height))
        timing, efficiency = [], {}
        for (x, y), ticks in sorted(tiles.items()):
            row = dict(x=x, y=y, core_ticks=ticks, core_us=ticks / pa_mhz)
            measure = measurements.get((key, (x, y)))
            if measure:
                percent = 100 * measure['active'] / measure['budget']
                efficiency[x, y] = percent
                row.update(usse_efficiency_percent=percent, usse_coverage_fraction=measure['ticks'] / ticks,
                           usse_active_lane_cycles=measure['active'], usse_available_lane_cycles=measure['budget'])
            timing.append(row)
        entry = dict(zip(MAP_FIELDS, key), image=image, width_tiles=width, height_tiles=height, tiles=timing)
        if efficiency:
            name = f'usse-efficiency-{index:04d}.png'
            (directory / name).write_bytes(render_heatmap(efficiency, width, height, peak=100))
            entry['usse_efficiency_image'] = name
        maps.append(entry)
    for index, grid in enumerate(razor_maps):
        if draw is not None and 'draw_coverage' in grid:
            grid['draw_coverage'] = [entry for entry in grid['draw_coverage'] if entry['draw'] == draw]
        pds = {(row['x'], row['y']): row['pds_samples'] for row in grid['tiles'] if row['pds_samples']}
        usse = {(row['x'], row['y']): row['usse_processing_percent']
                for row in grid['tiles'] if row['pds_samples']}
        dimensions = grid['width_tiles'], grid['height_tiles']
        grid['pds_image'] = f'razor-pds-tiles-{index:04d}.png'
        grid['usse_image'] = f'razor-usse-processing-{index:04d}.png'
        (directory / grid['pds_image']).write_bytes(render_heatmap(pds, *dimensions))
        (directory / grid['usse_image']).write_bytes(render_heatmap(usse, *dimensions, peak=100))
        extra = ['combined']
        if ceiling is not None:
            extra.append('absolute')
        surface = None
        if overlay is not None and overlay[0] == index:
            _, surface = overlay
            extra.extend(('surface', 'grayscale', 'pds', 'usse'))
        background = None
        for mode in extra:
            label = f'{mode}_overlay' if surface is not None else mode
            name = f'razor-{label.replace("_", "-")}-{index:04d}.png'
            png = render_razor_image(grid, mode, surface, visibility, ceiling)
            (directory / name).write_bytes(png)
            grid[f'{label}_image'] = name
            if mode == 'pds':
                background = png
        if labels and (labels == 'pds_time_us' or 'draw_coverage' in grid):
            if background is None:
                background = render_razor_image(grid, 'pds')
            name = f'razor-{labels.replace("_", "-")}-{index:04d}.svg'
            (directory / name).write_text(render_tile_labels(grid, labels, surface, background))
            grid['labeled_image'] = name
    document = dict(metric='sampled PDS tile occupancy summed across GPU cores', pa_mhz=pa_mhz,
                    skipped_intervals=dict(skipped), maps=maps)
    if draw is not None:
        document['selected_draw'] = draw
    if razor_maps:
        document['razor_maps'] = razor_maps
    (directory / 'heatmaps.json').write_text(json.dumps(document, indent=2) + '\n')
