"""Bind PFT executable snapshots to witnessed PA marker or module intervals."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
from itertools import accumulate
import json
import os
from pathlib import Path
import sys

from cpu_archive import module_range_overlaps
from module_lifetimes import PA_BRACKET, module_lifetimes, pa_notice_bounds, read_events
from rzr import CPU, Document


PA_LIMIT = 1 << 48


@dataclass(frozen=True)
class MapWindow:
    start: int
    stop: int
    images: tuple


def window_provenance(windows):
    return [dict(start_pa_tick=window.start, stop_pa_tick=window.stop, images=[
                dict(id=image['id'], sha256=sha256(blob).hexdigest()) for _, blob, image in window.images])
            for window in windows]


def mapped_image_symbols(image):
    for address, name, size in image['symbols']:
        if any(region['address'] <= address < region['address'] + region['bytes'] for region in image['regions']):
            yield address, name, size


def read_map_windows(path, document):
    manifest = json.loads(path.read_text(encoding='utf-8'))
    if (not isinstance(manifest, dict) or type(manifest.get('version')) is not int
            or manifest['version'] != 1):
        raise ValueError('Expected a version 1 PFT module map manifest')
    if manifest.get('capture_sha256') != sha256(document.data).hexdigest():
        raise ValueError('PFT module map belongs to a different RZR capture')
    pid = manifest.get('pid')
    if type(pid) is not int or not 0 < pid < 1 << 32:
        raise ValueError('Invalid PFT module map PID')
    supplied = manifest.get('windows')
    if not isinstance(supplied, list) or not supplied:
        raise ValueError('PFT module map needs independently observed stable PA windows')

    archives = {None: (manifest['capture_sha256'], list(document.cpu_executables()))}
    windows = []
    for row in supplied:
        if not isinstance(row, dict):
            raise ValueError('Invalid PFT module map window')
        start, stop = row.get('start_pa_tick'), row.get('stop_pa_tick')
        if type(start) is not int or type(stop) is not int or not 0 <= start < stop < PA_LIMIT:
            raise ValueError('Expected an increasing stable window in native 48-bit PA ticks')
        references = row.get('images')
        if not isinstance(references, list) or not references:
            raise ValueError('Each stable PA window needs an executable image list')
        images = []
        seen = set()
        for ref in references:
            if not isinstance(ref, dict) or type(ref.get('id')) is not int or not 0 <= ref['id'] < 1 << 64:
                raise ValueError('Expected a native EXEM image ID')
            source = ref.get('archive')
            if source is not None:
                if not isinstance(source, str) or not source:
                    raise ValueError('Invalid companion RZR archive path')
                source = (path.parent / source).resolve()
                if source not in archives:
                    data = source.read_bytes()
                    digest = sha256(data).hexdigest()
                    if digest != ref.get('archive_sha256'):
                        raise ValueError(f'Companion RZR archive hash mismatch at {source}')
                    archives[source] = digest, list(Document(data).cpu_executables())
                if archives[source][0] != ref.get('archive_sha256'):
                    raise ValueError(f'Companion RZR archive hash mismatch at {source}')
            key = source, ref['id']
            if key in seen:
                raise ValueError('Duplicate executable image in a stable PA window')
            seen.add(key)
            matches = [(blob, image) for blob, image in archives[source][1] if image['id'] == ref['id']]
            if len(matches) != 1 or not matches[0][1]['regions']:
                raise ValueError(f'Expected one EXEM image with executable bytes for ID {ref["id"]:#x}')
            images.append((source, *matches[0]))
        windows.append(MapWindow(start, stop, tuple(images)))
    windows.sort(key=lambda row: row.start)
    if any(left.stop > right.start for left, right in zip(windows, windows[1:])):
        raise ValueError('Stable PA windows cannot overlap')
    return pid, windows


def native_target_clock(document):
    cpu = document.find(CPU)
    targets = document.find(0x01203000, cpu) if cpu is not None else None
    targets = [row for row in document.children(targets) if row.tag == 0x01203001] if targets else []
    if len(targets) != 1 or document.find(0x81203002, targets[0]) is None:
        return None
    return document.fields(targets[0], 0x81203002, '<QQII')


def slice_schedule(document):
    clock = native_target_clock(document)
    if clock is None:
        return {}
    base, _, _, _ = clock
    schedules = defaultdict(list)
    for row in document.cpu_events():
        if row['kind'] != 'scheduled' or row['start_ticks'] >= row['stop_ticks']:
            continue
        key = row['pid'], row['tid'], row['core']
        schedules[key].append((base + row['start_ticks'], base + row['stop_ticks'], row['stop_incident']))
    result = {}
    for scope, spans in schedules.items():
        spans.sort()
        result[scope] = spans, [row[0] for row in spans], list(accumulate((row[1] for row in spans), max))
    return result


def window_for_slice(info, schedules, pid, windows):
    if info['pid'] != pid:
        return None, 'unmatched_process'
    begin, arm = info['timebase_words']
    if not 0 <= begin <= arm < PA_LIMIT:
        return None, 'invalid_pa_slice_clock'
    spans, starts, stops = schedules.get((pid, info['tid'], info['source']), ((), (), ()))
    preceding = bisect_right(starts, begin) - 1
    owners = []
    while preceding >= 0 and stops[preceding] >= arm:
        span = spans[preceding]
        if span[0] <= begin <= arm <= span[1]:
            owners.append(preceding)
        preceding -= 1
    if len(owners) != 1:
        return None, 'ambiguous_scheduler_slice' if owners else 'missing_scheduler_slice'
    owner = owners[0]
    start, stop, incident = spans[owner]
    overlapping = bisect_left(starts, stop) - 1
    while overlapping >= 0 and stops[overlapping] > start:
        if overlapping != owner and spans[overlapping][1] > start:
            return None, 'ambiguous_scheduler_slice'
        overlapping -= 1
    # rzr_write.py uses 255 when the scheduler capture ends before a switch-out.
    if incident == 255:
        return None, 'unobserved_schedule_out'
    for index, window in enumerate(windows):
        if window.start < start <= stop < window.stop:
            return index, None
    return None, 'outside_stable_map_window'


def ptm_recording(document):
    identity = []
    for info, payload in document.pft():
        checksum = sha256()
        for part in document.parts(payload):
            checksum.update(part)
        identity.append((info, checksum.hexdigest()))
    return identity


def marker_module_map(capture, output, snapshots, pa_events):
    """Build the existing manifest format from marker/snapshot pairs."""
    capture = capture.resolve()
    document = Document(capture.read_bytes())
    clock = native_target_clock(document)
    if clock is None or document.platform() != 'PSP2':
        raise ValueError('Expected a PSP2 CPU RZR with a single profiled process timebase')
    base, _, pid, _ = clock
    if not pid or not 0 <= base < PA_LIMIT:
        raise ValueError('Expected a PID and a native 48-bit PA timebase')
    recording = ptm_recording(document)
    schedules = slice_schedule(document)
    if not recording or not schedules:
        raise ValueError('The capture needs saved PTM and scheduler intervals')

    names = {label for label, _ in snapshots}
    if not names:
        raise ValueError('Specify at least one stable marker and its executable snapshot')
    archived_markers, raw_markers = defaultdict(list), defaultdict(list)
    for event in document.cpu_events():
        if (event['kind'] == 'user_marker' and event['pid'] == pid and event['tid'] is not None
                and event['name'] in names):
            archived_markers[event['name']].append(
                (event['tid'], base + event['start_ticks'], base + event['stop_ticks'], event['stack_level']))
    # Stock Razor may close a marker bar at a fallback time. Require the
    # raw PA decoder's matched marker begin and end as well as the saved bar.
    for event in pa_events:
        if not isinstance(event, dict):
            raise ValueError('Expected raw PA events as JSON objects')
        label = event.get('name')
        if (event.get('kind') == 'marker' and event.get('pid') == pid and event.get('scope') == 'thread'
                and isinstance(label, str) and label in names
                and type(event.get('epoch')) is int and event['epoch'] >= 0):
            raw_markers[label].append(tuple(event.get(field) for field in ('tid', 'start_ticks', 'stop_ticks', 'depth')))
    references = {}
    windows = []
    for label, source in snapshots:
        marks = archived_markers[label]
        if len(marks) != 1 or marks != raw_markers[label]:
            raise ValueError(f'Expected one saved thread marker named {label!r} with matching raw PA endpoints')
        _, start, stop, _ = marks[0]
        if not base <= start < stop < PA_LIMIT:
            raise ValueError(f'Marker {label!r} does not bound a complete PA interval')
        window = MapWindow(start, stop, ())
        if not any(window_for_slice(info, schedules, pid, (window,))[0] == 0 for info, _ in recording):
            raise ValueError(f'Marker {label!r} contains no complete scheduler-backed PTM slices')
        source = source.resolve()
        if source not in references:
            companion = document if source == capture else Document(source.read_bytes())
            if (source != capture and (companion.platform() != 'PSP2' or native_target_clock(companion) != clock
                    or ptm_recording(companion) != recording or slice_schedule(companion) != schedules)):
                raise ValueError(f'{source} does not contain the same PFT recording and scheduler intervals')
            images = [image for _, image in companion.cpu_executables() if image['regions']]
            image_ids = [image['id'] for image in images]
            if not image_ids or len(image_ids) != len(set(image_ids)):
                raise ValueError(f'Expected unique executable EXEM images in {source}')
            if module_range_overlaps((image['id'], image['regions']) for image in images):
                raise ValueError(f'Executable regions overlap in {source}')
            origin = {} if source == capture else dict(
                archive=os.path.relpath(source, output.resolve().parent),
                archive_sha256=sha256(companion.data).hexdigest())
            references[source] = [dict(id=image_id, **origin) for image_id in image_ids]
        windows.append(dict(start_pa_tick=start, stop_pa_tick=stop, images=references[source]))
    windows.sort(key=lambda row: row['start_pa_tick'])
    if any(left['stop_pa_tick'] > right['start_pa_tick'] for left, right in zip(windows, windows[1:])):
        raise ValueError('Stable marker intervals cannot overlap')
    return dict(version=1, capture_sha256=sha256(document.data).hexdigest(), pid=pid, windows=windows)


def loader_module_map(capture, output, snapshots, pa_events, loader_events):
    """Bound paired executable snapshots without interpolating LOADP notice clocks."""
    capture = capture.resolve()
    document = Document(capture.read_bytes())
    clock = native_target_clock(document)
    if clock is None or document.platform() != 'PSP2':
        raise ValueError('Expected a PSP2 CPU RZR with a single profiled process timebase')
    base, _, pid, _ = clock
    if not pid or not 0 <= base < PA_LIMIT:
        raise ValueError('Expected a PID and a native 48-bit PA timebase')
    recording, schedules = ptm_recording(document), slice_schedule(document)
    if not recording or not schedules:
        raise ValueError('The capture needs saved PTM and scheduler intervals')

    def clock_label(name):
        return isinstance(name, str) and (name == PA_BRACKET or name.startswith(('pac:', 'pa-clock-v1:')))

    loader_events = list(loader_events)
    notices = module_lifetimes(loader_events, pid)['lifetimes']
    witness = [row for row in pa_events if isinstance(row, dict) and row.get('kind') == 'marker'
               and row.get('scope') == 'thread' and row.get('pid') == pid and clock_label(row.get('name'))]
    bounds, evidence = pa_notice_bounds(witness, loader_events, pid)
    raw_marks = Counter((row['name'], row['tid'], row['start_ticks'], row['stop_ticks'], row['depth'])
                        for row in witness)
    archived = Counter((row['name'], row['tid'], base + row['start_ticks'], base + row['stop_ticks'], row['stack_level'])
                       for row in document.cpu_events() if row['kind'] == 'user_marker' and row['pid'] == pid
                       and clock_label(row['name']))
    if raw_marks != archived:
        raise ValueError('PA clock witnesses do not match the archived capture markers')

    windows, skipped = [], []
    for identifier, source in snapshots:
        matches = [row for row in notices if row['module'] == identifier]
        if len(matches) != 1 or matches[0]['end_observation'] != 'module_unload':
            skipped.append(dict(module_id=identifier, reason='unobserved_or_ambiguous_lifetime'))
            continue
        lifetime, = matches
        load = bounds(lifetime['load_ticks_us'])
        unload = bounds(lifetime['unload_ticks_us'])
        # On the DevKit the load notice follows successful mapping. The unload
        # notice precedes library release and the final module close.
        if load is None or unload is None or not base <= load['latest_pa_tick'] < unload['earliest_pa_tick'] < PA_LIMIT:
            skipped.append(dict(module_id=identifier, reason='unstable_notice_interval',
                                load_notice_pa_ticks=load, unload_notice_pa_ticks=unload))
            continue
        first, last = load['latest_pa_tick'], unload['earliest_pa_tick']
        window = MapWindow(first, last, ())
        if not any(window_for_slice(info, schedules, pid, (window,))[0] == 0 for info, _ in recording):
            skipped.append(dict(module_id=identifier, reason='no_complete_ptm_slices'))
            continue

        source = source.resolve()
        companion = document if source == capture else Document(source.read_bytes())
        if (source != capture and (companion.platform() != 'PSP2' or native_target_clock(companion) != clock
                or ptm_recording(companion) != recording or slice_schedule(companion) != schedules)):
            raise ValueError(f'{source} does not contain the same PFT recording and scheduler intervals')
        segments = sorted((row['start'], row['size']) for row in lifetime['segments']
                          if row['attributes'] & 1 and row['size'])
        paths = {Path(value.replace('\\', '/')).stem for value in (lifetime['name'], lifetime['path'])
                 if isinstance(value, str) and value}
        matches = [image for _, image in companion.cpu_executables() if segments
                   and sorted((row['address'], row['bytes']) for row in image['regions']) == segments
                   and Path(image['path'].replace('\\', '/')).stem in paths]
        if len(matches) != 1:
            raise ValueError(f'{source} needs one EXEM image with the LOADP name and executable extents for {identifier:#x}')
        image, = matches
        ref = dict(id=image['id'])
        if source != capture:
            ref.update(archive=os.path.relpath(source, output.resolve().parent), archive_sha256=sha256(companion.data).hexdigest())
        windows.append(dict(start_pa_tick=first, stop_pa_tick=last, images=[ref],
                            load_notice_pa_ticks=load, unload_notice_pa_ticks=unload, module_id=identifier,
                            load_fingerprint=lifetime['fingerprint']))
    windows.sort(key=lambda row: row['start_pa_tick'])
    if not windows:
        reasons = ', '.join(f'{row["module_id"]:#x} {row["reason"]}' for row in skipped)
        raise ValueError(f'No exact LOADP map windows ({reasons})')
    if any(left['stop_pa_tick'] > right['start_pa_tick'] for left, right in zip(windows, windows[1:])):
        raise ValueError('Stable LOADP module intervals cannot overlap in one map')
    return dict(version=1, capture_sha256=sha256(document.data).hexdigest(), pid=pid, windows=windows,
                pa_clock_witnesses=evidence, skipped_module_windows=skipped)


class WindowCallHistory:
    """Validate native slice ownership and project one map into a call export."""

    def __init__(self, document, manifest, index, pid):
        traced_pid, self.windows = read_map_windows(manifest, document)
        if traced_pid != pid:
            raise ValueError('PFT module map PID disagrees with the native capture')
        if not 0 <= index < len(self.windows):
            raise ValueError('PFT map window index is outside the module map')
        self.index = index
        self.digest = sha256(document.data).hexdigest()
        self.provenance = window_provenance(self.windows)
        self.segments = [info for info, _ in document.pft()]
        schedules = slice_schedule(document)
        self.assignments = [window_for_slice(info, schedules, traced_pid, self.windows) for info in self.segments]
        self.selected_segments = {i for i, (window, _) in enumerate(self.assignments) if window == index}
        self.pid = traced_pid
        self.images = [(blob, dict(image, symbols=list(mapped_image_symbols(image))))
                       for _, blob, image in self.windows[index].images]
        if len({image['id'] for _, image in self.images}) != len(self.images):
            raise ValueError('Selected PFT map has duplicate EXEM IDs')
        if module_range_overlaps((image['id'], image['regions']) for _, image in self.images):
            raise ValueError('Selected PFT map has overlapping executable regions')
        self.symbols = {}
        for _, image in self.images:
            for address, name, _ in image['symbols']:
                self.symbols.setdefault(address, (name, image['name']))

    def select(self, header, events):
        if not isinstance(header, dict) or (
                header.get('kind'), header.get('version'), header.get('format'), header.get('capture_sha256')
        ) != ('pft_metadata', 2, 'rzr', self.digest):
            raise ValueError('Expected a version 2 PFT --calls report for this native RZR capture')
        if header.get('map_windows') != self.provenance:
            raise ValueError('PFT report windows or EXEM hashes disagree with the module map')
        segments = header.get('segments')
        if (not isinstance(segments, list) or any(type(i) is not int or not 0 <= i < len(self.segments)
                                                 for i in segments) or len(segments) != len(set(segments))):
            raise ValueError('PFT report has invalid native segment indices')
        if segments != sorted(segments, key=lambda index: (*self.segments[index]['timebase_words'], index)):
            raise ValueError('PFT report native segments are out of capture order')
        if header.get('cores') != sorted({self.segments[i]['source'] for i in segments}):
            raise ValueError('PFT report cores disagree with the native segments')
        assignments = {i: self.assignments[i] for i in segments}
        selected = [i for i in segments if i in self.selected_segments]
        if not selected:
            raise ValueError('PFT report has no native scheduler slices in the selected window')
        runs, run, current_window = {}, -1, None
        for i, (window, issue) in assignments.items():
            if issue == 'unmatched_process':
                continue
            if window is not None and window != current_window:
                run += 1
            if window == self.index:
                runs[i] = run
            current_window = window
        return dict(header, version=1, segments=selected), self.events(events, assignments, runs)

    def events(self, events, assignments, runs):
        gaps = {i for i, (_, issue) in assignments.items() if issue is not None}
        active_runs = {}
        started = set()
        for event in events:
            if not isinstance(event, dict):
                raise ValueError('Invalid event in the PFT call report')
            segment, kind = event.get('segment'), event.get('kind')
            if type(segment) is not int or segment not in assignments:
                raise ValueError('PFT event belongs to an undeclared native segment')
            window, issue = assignments[segment]
            info = self.segments[segment]
            if (event.get('pid'), event.get('tid'), event.get('core')) != (info['pid'], info['tid'], info['source']):
                raise ValueError('PFT event scope disagrees with the native segment')
            if kind == 'mapping_gap':
                if (segment not in gaps or event.get('reason') != issue or event.get('map_window') is not None
                        or event.get('timebase_words') != info['timebase_words']):
                    raise ValueError('PFT mapping gap disagrees with the native segment')
                gaps.remove(segment)
                continue
            if type(event.get('map_window')) is not int or event['map_window'] != window:
                raise ValueError('PFT event window disagrees with the native segment')
            if kind not in ('boundary', 'fiber_switch', 'call', 'return', 'incomplete_call'):
                raise ValueError('Expected version 2 PFT --calls event records')
            if window != self.index:
                continue
            if kind in ('call', 'return', 'incomplete_call'):
                call_id = event.get('call_id')
                if type(call_id) is not int or call_id <= 0:
                    raise ValueError('PFT event has an invalid invocation ID')
                run = runs[segment]
                if kind == 'call':
                    parent = event.get('parent_call_id')
                    if call_id in started or (parent is not None and (
                            type(parent) is not int or active_runs.get(parent) != run)):
                        raise ValueError('PFT invocation has a duplicate ID or parent in another map run')
                    active_runs[call_id] = run
                    started.add(call_id)
                elif active_runs.pop(call_id, None) != run:
                    raise ValueError('PFT invocation closes outside its map run')
            if kind in ('call', 'return'):
                address = event.get('target' if kind == 'call' else 'function')
                if type(address) is not int or not 0 <= address < 1 << 32:
                    raise ValueError('PFT function address is outside the native 32-bit address space')
                expected = self.symbols.get(address, (None, None))
                if (event.get('symbol'), event.get('module')) != expected:
                    raise ValueError(f'PFT symbol at {address:#x} disagrees with the selected EXEM image')
            yield event
        if gaps:
            raise ValueError('PFT report omitted recorded mapping gaps')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path, help='native PFT RZR with recorded scheduler and user markers')
    parser.add_argument('output', type=Path, help='new version 1 module map manifest')
    parser.add_argument('--pa-events', type=Path, required=True, help='matching raw cpu_trace.py --events report')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--window', action='append', nargs=2, metavar=('MARKER', 'RZR'),
                      help='complete marker and the executable snapshot captured for its stable map')
    mode.add_argument('--module-window', action='append', nargs=2, metavar=('MODULE_ID', 'RZR'),
                      help='paired LOADP module ID and exact executable snapshot for its bounded lifetime')
    parser.add_argument('--loader-events', type=Path, help='same-capture LOADP events for --module-window')
    args = parser.parse_args()
    if bool(args.module_window) != bool(args.loader_events):
        parser.error('--module-window and --loader-events must be used together')
    if args.module_window:
        modules = [(int(module, 0), Path(source)) for module, source in args.module_window]
        manifest = loader_module_map(args.capture, args.output, modules, read_events(args.pa_events),
                                     read_events(args.loader_events))
    else:
        windows = [(label, Path(source)) for label, source in args.window]
        manifest = marker_module_map(args.capture, args.output, windows, read_events(args.pa_events))
    with args.output.open('x', encoding='utf-8') as stream:
        json.dump(manifest, stream, indent=2)
        stream.write('\n')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'pft_maps: {error}')
