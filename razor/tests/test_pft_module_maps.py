from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from occam import read_rzr, read_sqlite, read_xml, write_sqlite, write_xml
from pft import decode
from pft_maps import loader_module_map, marker_module_map, read_map_windows, slice_schedule, window_for_slice, MapWindow
from rzr import Document
from rzr_write import Executable, PftSlice, cpu_document


PID, TID, BASE = 0x10009, 0x40010001, 0x81000000
CONFIG = dict(etmcr=0x10001000, mode=5, timestamp_period=0xffff, counter_period=0)


def schedule(start, stop, core, stopped=1):
    return dict(kind='scheduled', start_ticks=start, stop_ticks=stop, core=core,
                priority=0x20, stop_incident=stopped)


def runtime_image(identity, label, contents):
    return Executable(label, label, identity, 1, ((BASE, contents),), ((BASE + 0x10, label, 4),))


class PftModuleMapsTests(unittest.TestCase):
    def test_loader_notice_map_keeps_trace_at_same_address_out_of_uncertain_intervals(self):
        token = 'ab' * 16
        token_path = 'pa-clock-' + token
        markers = []
        for tick in (120, 140, 200, 220, 260, 280, 340, 360):
            common = dict(kind='marker', scope='thread', pid=PID, tid=TID, epoch=0)
            markers.append(dict(common, name='pa-clock-bracket', depth=0, start_ticks=tick - 1, stop_ticks=tick + 4))
            label = f'pa-clock-v1:{token}:{tick - 1:016x}:{tick:016x}:{tick + 1:016x}'
            markers.append(dict(common, name=label, depth=1, start_ticks=tick + 1, stop_ticks=tick + 2))

        def notices(identifier, path, begin, end):
            return [dict(kind='module_loaded', pid=PID, module=identifier, ticks_us=begin, name=path,
                         path=f'host0:/{path}.suprx', fingerprint=identifier,
                         segments=[dict(start=BASE, size=64, attributes=5)]),
                    dict(kind='module_unloaded', pid=PID, module=identifier, ticks_us=end)]

        spans = [schedule(139, 149, 0), schedule(155, 180, 0), schedule(185, 200, 0), schedule(290, 315, 0)]
        segments = [PftSlice(row['start_ticks'], row['start_ticks'] + 4, 0, bytes([i]))
                    for i, row in enumerate(spans)]
        events = notices(7, token_path, 130, 210) + notices(8, 'after', 270, 350)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            old, new, manifest = (root / name for name in ('old.rzr', 'new.rzr', 'map.json'))
            for path, label, identity, byte in ((old, token_path, 1, 0x11), (new, 'after', 2, 0x22)):
                image = runtime_image(identity, label, bytes([byte]) * 64)
                path.write_bytes(cpu_document(PID, 'app', 100, 280, {TID: {2: spans, 4: markers}}, CONFIG,
                                              image, 1, pft={TID: segments}))
            result = loader_module_map(old, manifest, [(7, old), (8, new)], markers, events)
            self.assertEqual([(row['start_pa_tick'], row['stop_pa_tick']) for row in result['windows']],
                             [(140, 200), (280, 340)])
            manifest.write_text(json.dumps(result), encoding='utf-8')
            recording = Document(old.read_bytes())
            _, windows = read_map_windows(manifest, recording)
            schedules = slice_schedule(recording)
            self.assertEqual([window_for_slice(info, schedules, PID, windows)[0] for info, _ in recording.pft()],
                             [None, 0, None, 1])
            uncertain_events = events + notices(9, 'brief', 285, 288)
            partial = loader_module_map(old, manifest, [(7, old), (9, new)], markers, uncertain_events)
            self.assertEqual([row['module_id'] for row in partial['windows']], [7])
            self.assertEqual(partial['skipped_module_windows'][0]['reason'], 'unstable_notice_interval')
            with self.assertRaisesRegex(ValueError, 'unstable_notice_interval'):
                loader_module_map(old, manifest, [(7, old)], markers, notices(7, token_path, 130, 136))
            with self.assertRaisesRegex(ValueError, 'archived capture markers'):
                loader_module_map(old, manifest, [(7, old)], markers[:-2], events)
            with self.assertRaisesRegex(ValueError, 'LOADP name and executable extents'):
                loader_module_map(old, manifest, [(7, new)], markers, events)

    def test_generate_stable_windows_with_raw_pa_endpoints_and_exact_recording(self):
        spans = [schedule(110, 150, 0), schedule(250, 280, 1)]
        markers = [dict(kind='marker', scope='thread', name=label, pid=PID, tid=TID, depth=0, epoch=0,
                        start_ticks=start, stop_ticks=stop)
                   for label, start, stop in (('older', 105, 155), ('newer', 225, 290))]
        segments = [PftSlice(row['start_ticks'], row['start_ticks'] + 8, row['core'], bytes([i]))
                    for i, row in enumerate(spans)]
        old = runtime_image(1, 'old_function', b'\x11' * 64)
        new = runtime_image(2, 'new_function', b'\x22' * 64)

        def recording(image, slices):
            return cpu_document(PID, 'app', 100, 300, {TID: {2: spans, 4: markers}},
                                CONFIG, image, 1, pft={TID: slices})

        with TemporaryDirectory() as directory:
            root = Path(directory)
            trace, companion, manifest = (root / path for path in ('a.rzr', 'b.rzr', 'map.json'))
            trace.write_bytes(recording(old, segments))
            companion.write_bytes(recording(new, segments))
            pairs = [('newer', companion), ('older', trace)]
            result = marker_module_map(trace, manifest, pairs, markers)
            self.assertEqual(result['windows'], [
                dict(start_pa_tick=105, stop_pa_tick=155, images=[dict(id=1)]),
                dict(start_pa_tick=225, stop_pa_tick=290, images=[
                    dict(id=2, archive='b.rzr', archive_sha256=sha256(companion.read_bytes()).hexdigest())]),
            ])
            manifest.write_text(json.dumps(result), encoding='utf-8')
            pid, windows = read_map_windows(manifest, Document(trace.read_bytes()))
            self.assertEqual(pid, PID)
            self.assertEqual([window.images[0][2]['name'] for window in windows], ['old_function', 'new_function'])
            with self.assertRaisesRegex(ValueError, 'matching raw PA endpoints'):
                marker_module_map(trace, manifest, pairs, markers[:1])
            with self.assertRaisesRegex(ValueError, 'matching raw PA endpoints'):
                marker_module_map(trace, manifest, pairs, [dict(markers[1], stop_ticks=289), *markers[:1]])
            with self.assertRaisesRegex(ValueError, 'cannot overlap'):
                marker_module_map(trace, manifest, pairs + pairs[:1], markers)
            companion.write_bytes(recording(new, [segments[0], PftSlice(250, 258, 1, b'\x02')]))
            with self.assertRaisesRegex(ValueError, 'same PFT recording'):
                marker_module_map(trace, manifest, pairs, markers)

    def test_a_whole_scheduler_slice_is_required_inside_the_open_stable_window(self):
        windows = [MapWindow(100, 160, ()), MapWindow(160, 230, ())]
        info = dict(pid=PID, tid=TID, source=0, timebase_words=(110, 120))
        for span, issue in (((110, 155, 1), None), ((110, 160, 1), 'outside_stable_map_window'),
                            ((100, 150, 1), 'outside_stable_map_window'), ((110, 150, 255), 'unobserved_schedule_out')):
            start, stop, _ = span
            schedules = {(PID, TID, 0): ([span], [start], [stop])}
            self.assertEqual(window_for_slice(info, schedules, PID, windows), (0 if issue is None else None, issue))
        spans = [(105, 150, 1), (110, 155, 1)]
        self.assertEqual(window_for_slice(info, {(PID, TID, 0): (spans, [105, 110], [150, 155])}, PID, windows),
                         (None, 'ambiguous_scheduler_slice'))
        spans = [(110, 155, 1), (125, 145, 1)]
        self.assertEqual(window_for_slice(info, {(PID, TID, 0): (spans, [110, 125], [155, 155])}, PID, windows),
                         (None, 'ambiguous_scheduler_slice'))
        self.assertEqual(window_for_slice(info, {}, PID, windows), (None, 'missing_scheduler_slice'))
        self.assertEqual(window_for_slice(dict(info, timebase_words=(120, 110)), {}, PID, windows),
                         (None, 'invalid_pa_slice_clock'))

    def test_address_reuse_decodes_and_labels_code_separately_and_preserves_gaps(self):
        older, newer = b'\x11' * 64, b'\x22' * 64
        with TemporaryDirectory() as temp:
            root = Path(temp)
            trace, companion, manifest = (root / file for file in ('trace.rzr', 'new.rzr', 'map.json'))
            spans = [schedule(110, 150, 0), schedule(170, 210, 0), schedule(240, 280, 1),
                     schedule(300, 335, 2, 255), schedule(345, 385, 3)]
            segments = [PftSlice(row['start_ticks'], row['start_ticks'] + 8, row['core'], bytes([i]))
                        for i, row in enumerate(spans)]
            trace.write_bytes(cpu_document(PID, 'app', 100, 300, {TID: {2: spans}}, CONFIG,
                                           runtime_image(1, 'old_function', older), 1, pft={TID: segments}))
            companion.write_bytes(cpu_document(PID, 'app', 220, 180, {}, CONFIG,
                                               runtime_image(2, 'new_function', newer), 1))
            maps = dict(version=1, capture_sha256=sha256(trace.read_bytes()).hexdigest(), pid=PID, windows=[
                dict(start_pa_tick=100, stop_pa_tick=175, images=[dict(id=1)]),
                dict(start_pa_tick=220, stop_pa_tick=400, images=[dict(id=2, archive=companion.name,
                                                                      archive_sha256=sha256(companion.read_bytes()).hexdigest())]),
            ])
            manifest.write_text(json.dumps(maps), encoding='utf-8')

            def packet_elements(command, chunks, _prefix):
                data = b''.join(chunks)
                segment = data[-1]
                image, address, offset, size = command[6:]
                code = Path(image).read_bytes()[int(offset):int(offset) + int(size)]
                self.assertEqual(int(address), BASE)
                self.assertEqual(code, {0: older, 2: newer, 4: newer}[segment])
                self.assertEqual(command[2], {0: '1', 2: '2', 4: '4'}[segment])
                yield 'range', (1, BASE, BASE + 4, 1, 1, 1, 4, 1, BASE + 0x10)
                yield 'range', (2, BASE + 0x10, BASE + 0x14, 1, 4, 1, 4, 1)
                if segment:
                    yield 'range', (3, BASE + 4, BASE + 8, 1, 0, 1, 4, 1)

            args = SimpleNamespace(trace=trace, decoder=root/'bridge', core=None, segment=None, max_bytes=None,
                                   module_map=manifest, elf=None, macho=None, recorded_code=None, runtime_code=[],
                                   elapsed_cycles=False, fiber_contexts=False, ult_contexts=False, clock_markers=False,
                                   infer_clock=False, elapsed_pa=False, calls=True, etmcr=None, etmidr=0,
                                   etmccer=0, timestamp_encoding='gray')
            output = StringIO()
            with patch('pft.packet_elements', side_effect=packet_elements):
                result = decode(args, output)
            rows = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual(rows[0]['version'], 2)
            originals = [next(Document(path.read_bytes()).cpu_executables())[0] for path in (trace, companion)]
            self.assertEqual([row['images'] for row in rows[0]['map_windows']],
                             [[dict(id=i, sha256=sha256(blob).hexdigest())] for i, blob in enumerate(originals, 1)])
            self.assertEqual([(r['segment'], r['reason']) for r in rows if r['kind'] == 'mapping_gap'],
                             [(1, 'outside_stable_map_window'), (3, 'unobserved_schedule_out')])
            calls = [row for row in rows if row['kind'] == 'call']
            self.assertEqual([(r['segment'], r['map_window'], r['symbol']) for r in calls],
                             [(0, 0, 'old_function'), (2, 1, 'new_function'), (4, 1, 'new_function')])
            self.assertEqual(len({r['call_id'] for r in calls}), 3)
            returns = [row for row in rows if row['kind'] == 'return']
            self.assertEqual([r['call_id'] for r in returns], [r['call_id'] for r in calls[1:]])
            incomplete, = [r for r in rows if r['kind'] == 'incomplete_call']
            self.assertEqual((incomplete['call_id'], incomplete['reason']), (calls[0]['call_id'], 'map_window_end'))
            self.assertEqual([len(window['runs']) for window in result['map_windows']], [1, 2])
            self.assertEqual([row['decoded_bytes'] for row in result['archived_segments']], [1, 0, 1, 0, 1])

            history = root / 'calls.jsonl'
            history.write_text(output.getvalue(), encoding='utf-8')
            for index, name, count in ((0, 'old_function', 0), (1, 'new_function', 2)):
                report = {}
                tables, _ = read_rzr(trace, pft_paths=[history], pft_module_window=(manifest, index),
                                     pft_module_report=report)
                self.assertEqual(report['index'], index)
                self.assertEqual([row['FunctionAddress'] for row in tables['Function']], [BASE + 0x10])
                for suffix, writer, reader in (('sqlite', write_sqlite, read_sqlite), ('xml', write_xml, read_xml)):
                    with self.subTest(window=index, format=suffix):
                        out = root / f'{index}.{suffix}'
                        if suffix == 'xml':
                            with out.open('wb') as stream:
                                writer(tables, stream)
                        else:
                            writer(tables, out)
                        saved = reader(out)
                        self.assertEqual(saved['Function'], [dict(FunctionAddress=BASE + 0x10, ModuleId=index+1,
                                                                  FunctionName=name, FunctionSize=4)])
                        record, = [row for row in saved['FunctionRecord'] if row['ObjectTypeId'] == 6]
                        self.assertEqual((record['ObjectId'], record['ObjectName'], record['ExclusiveCallCount']),
                                         (BASE + 0x10, name, count))

            selected = {}
            read_rzr(trace, pft_paths=[history], pft_module_window=(manifest, 1),
                     pft_window_query=((135, 195), selected))
            record, = [row for row in selected['records'] if row['ObjectTypeId'] == 6]
            self.assertEqual((record['ObjectName'], record['ExclusiveCallCount']), ('new_function', 1))
            self.assertEqual(selected['gaps']['pft_calls_outside_window'], 1)
            with self.assertRaisesRegex(ValueError, 'outside the selected stable map window'):
                read_rzr(trace, pft_paths=[history], pft_module_window=(manifest, 1),
                         pft_window_query=((100, 195), {}))

            changes = (
                ('symbol', 'old_function', 'symbol at'),
                ('map_window', 0, 'event window'),
                ('tid', TID + 1, 'event scope'),
                ('parent_call_id', calls[0]['call_id'], 'parent in another map run'),
            )
            for field, value, error in changes:
                with self.subTest(tampered=field):
                    second_call = calls[1]
                    edited = [dict(row, **{field: value}) if row is second_call else row for row in rows]
                    history.write_text('\n'.join(map(json.dumps, edited)), encoding='utf-8')
                    with self.assertRaisesRegex(ValueError, error):
                        read_rzr(trace, pft_paths=[history], pft_module_window=(manifest, 1))

            rows[0]['map_windows'][1]['images'][0]['sha256'] = '0' * 64
            history.write_text('\n'.join(map(json.dumps, rows)), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'EXEM hashes disagree'):
                read_rzr(trace, pft_paths=[history], pft_module_window=(manifest, 1))

            maps['windows'][1]['images'][0]['archive_sha256'] = '0' * 64
            manifest.write_text(json.dumps(maps), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Companion RZR archive hash mismatch'):
                read_map_windows(manifest, Document(trace.read_bytes()))
