from pathlib import Path
from hashlib import sha256
from io import StringIO
import json
import struct
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'profile'))
from cpu_control import CONTROL, CaptureControl
from cpu_archive import Archive, CODE_ARM, CODE_DATA, CODE_THUMB, read_footer, saved_executable
from cpu_trace import Events
from dtrace_script import (AGG_SNAPSHOT, Aggregations, DTRACEACT_STACK, DTRACEACT_USTACK, Formatter, StackSymbols,
                           event_fields, options_dof, record_field, records, target_symbols, trace, trace_option,
                           verify_program)
from occam import read_rzr
from pc_samples import ASYNC, capture_samples, sample_stream
from pft import ArchivedCalls, Calls, ELF_SYMBOL, WaypointCycles, image_functions, image_instruction_ranges
from rzr import (CPU, CPU_LOADED_MODULE, CPU_MODULES, CPU_MODULE_COUNT, CPU_MODULE_IMAGE, CPU_MODULE_MAPPING,
                 Document, FILETIME_EPOCH, HEADER, PLATFORM)
from rzr_write import (BLOCK_SIZE, Executable, PftEpoch, PftSlice, archived_segments, chunk, cpu_document,
                       main as write_rzr, thread_event)
from runtime_maps import bind_capture
from vita_prof import (AGGDESC, BUFDESC, CMD_UPLOAD, DOF_HEADER, DTRACEP_INLINE_DOF, DTRACEP_UPLOAD_CHUNK,
                       DTRACE_ENOENT, DTRACE_ESRCH, DTRACE_STATUS, EPROBEDESC, FORMATDESC, IOC_AGGDESC,
                       IOC_CONF, IOC_ENABLE, IOC_EPROBE, IOC_FORMAT, IOC_GO, IOC_PROBEMATCH, IOC_STATUS,
                       IOC_STOP, PROBEDESC, RECDESC, Dof, DtraceError, DtraceStatus, Dtracep, RecordDescriptor,
                       ioctl_cmd)


class CpuCaptureOutputTests(unittest.TestCase):
    def test_native_writer_preserves_start_affinity_and_stock_stop_incidents(self):
        pid, tid = 0x52f1b, 0x40010103
        for raw_reason, incident in ((2, 1), (0x104, 4), (3, 255)):
            events = Events(scheduler_affinity=True)
            for ticks, header in ((110, 0x020ca007), (130, 0x030c0000 | raw_reason)):
                for value in (header, pid, tid):
                    results = list(events.feed(dict(ticks=ticks, value=value, master=3, fifo=1, register=6)))
            scheduled = results[-1]
            self.assertEqual(scheduled['kind'], 'scheduled')
            self.assertEqual(scheduled['stop_reason'], raw_reason)
            flags, payload = thread_event(2, scheduled, 100)
            self.assertEqual(flags, 17)
            self.assertEqual(struct.unpack('<QQHBBiI', payload), (10, 30, 2, 0, incident, 160, 7))
        explicit = dict(scheduled, stop_reason=4, stop_incident=255)
        self.assertEqual(thread_event(2, explicit, 100)[1][19], 255)

    def test_native_process_core_count_requires_observed_running_time(self):
        pid, tid = 0x10009, 0x40010003
        config = dict(etmcr=0, mode=5, timestamp_period=0, counter_period=0)
        image = Executable('app', 'app', 1, 1, ((0x81000000, bytes(8)),), ())
        runs = [dict(kind='scheduled', start_ticks=first, stop_ticks=last, core=core, priority=160)
                for core, first, last in ((0, 100, 110), (3, 130, 150), (1, 160, 160), (3, 170, 183))]
        with TemporaryDirectory() as directory:
            capture = Path(directory) / 'capture.rzr'
            for intervals, count in ((runs, 2), ([], 0)):
                capture.write_bytes(cpu_document(pid, 'app', 90, 100, {tid: {2: intervals}},
                                                 config, image, FILETIME_EPOCH))
                tables, _ = read_rzr(capture)
                self.assertEqual(tables['Process'], [dict(ProcessId=pid, ProcessName='app', CpuCoreCount=count)])

    def test_native_schema_dictionaries_do_not_require_interval_records(self):
        pid, base = 0x10009, 0x81000000
        image = Executable('app', 'app', 1, 1, ((base, bytes(8)),), ())
        config = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1000)
        with TemporaryDirectory() as directory:
            capture = Path(directory) / 'sampling.rzr'
            capture.write_bytes(cpu_document(pid, 'app', 90, None, {}, config, image, FILETIME_EPOCH,
                                             hits={base: 2}))
            tables, _ = read_rzr(capture)
        self.assertNotIn('ThreadBar', tables)
        self.assertNotIn('Frame', tables)
        self.assertEqual(len(tables['ThreadIncident']), 19)
        self.assertEqual(tables['ThreadIncident'][-1], dict(ThreadIncidentId=255, ThreadIncidentName='Unknown'))
        self.assertEqual(len(tables['FrameType']), 6)
        self.assertEqual(tables['FrameType'][3], dict(FrameTypeId=3, FrameTypeName='Dummy Sync'))
        self.assertEqual(len(tables['ObjectType']), 10)
        self.assertEqual(tables['ObjectType'][2], dict(ObjectTypeId=2, ObjectTypeName='Process'))

    def test_native_capture_identity_uses_saved_filetime_and_origin(self):
        filetime = FILETIME_EPOCH + 12_345_678
        common = chunk(0x81101001, struct.pack('<8I2Q', *([0] * 8), filetime, 0))
        common += chunk(PLATFORM, 'PSP2'.encode('utf-16-le'))
        with TemporaryDirectory() as directory:
            for computer, user, expected in (('PSP2', 'dev', 0x6918ef90bd7fbf00),
                                             ('PSP2', None, None), ('Víta', 'dev', None)):
                with self.subTest(computer=computer, user=user):
                    labels = chunk(0x81101006, computer.encode('utf-16-le'))
                    if user is not None:
                        labels += chunk(0x81101007, user.encode('utf-16-le'))
                    capture = chunk(0x41727a72, chunk(HEADER, chunk(0x02101000, common, labels)), chunk(CPU))
                    fallback = int.from_bytes(sha256(capture).digest()[:8], 'little')
                    identity = expected if expected is not None else fallback
                    for filename in ('origin.rzr', 'renamed.rzr'):
                        path = Path(directory) / filename
                        path.write_bytes(capture)
                        tables, _ = read_rzr(path)
                        self.assertEqual(tables['CpuCapture'][0]['CaptureId'], identity)

    def test_pc_sample_export_reuses_archived_functions_without_a_local_elf(self):
        base, pid = 0x81000000, 0x10009
        exact = Executable('app', 'unavailable.velf', 1, 1, ((base, bytes(16)),),
                           ((base, 'sampled_function', 8),))
        config = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1000)
        with TemporaryDirectory() as directory:
            capture = Path(directory) / 'sample.rzr'
            capture.write_bytes(cpu_document(pid, 'app', 90, 100, {}, config, exact, 1, hits={base: 2}))
            tables, _ = read_rzr(capture)
        self.assertEqual(tables['HitCount'], [dict(Address=base, HitCount=2)])
        self.assertEqual(tables['Function'], [
            dict(FunctionAddress=base, FunctionName='sampled_function', ModuleId=1, FunctionSize=8),
        ])

    def test_native_module_catalog_preserves_mapping_and_image_overlaps_separately(self):
        base, pid = 0x81000000, 0x10009
        first = Executable('first', 'first', 10, 1, ((base, bytes(8)),), ())
        second = Executable('second', 'second', 11, 1, ((base + 4, bytes(16)),), ())
        mapping_only = Executable('system', 'system', 12, 1, ((base + 0x1000, bytes(8)),), ())

        def overlapping_catalog(store, *_):
            first_record, second_record, system = (image.encode(image.name, identifier) for identifier, image in
                                                  enumerate((first, second, mapping_only), 1))
            count = struct.pack('<I', 2)
            return chunk(CPU_MODULES, store.value(CPU_MODULE_COUNT, count),
                         store.value(CPU_MODULE_MAPPING, struct.pack('<I', 3)
                                     + first_record[0] + second_record[0] + system[0]),
                         store.value(CPU_LOADED_MODULE, count + first_record[1] + second_record[1]),
                         store.value(CPU_MODULE_IMAGE, first_record[2]), store.value(CPU_MODULE_IMAGE, second_record[2]))

        config = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1000)
        with patch('rzr_write.executable_records', side_effect=overlapping_catalog):
            doc = Document(cpu_document(pid, 'app', 90, 100, {}, config, first, 1))
        report = doc.cpu_module_catalog()
        self.assertEqual([row['id'] for row in report['mappings']], [1, 2, 3])
        self.assertEqual([row['id'] for row in report['loaded_references']], [10, 11])
        self.assertEqual([row['id'] for row in report['embedded_images']], [10, 11])
        self.assertEqual(report['mapping_overlaps'], [dict(start=base + 4, stop=base + 8, ids=[1, 2])])
        self.assertEqual(report['embedded_code_overlaps'], [dict(start=base + 4, stop=base + 8, ids=[10, 11])])
        self.assertEqual(report['lifetime_timing'], 'unavailable')

    def test_native_exem_module_export_does_not_require_symbols(self):
        base, pid = 0x81000000, 0x10009
        image = Executable('app.elf', '/saved/app.elf', 10, FILETIME_EPOCH + 39_999_999,
                           ((base, bytes(8)),), ())
        _, _, blob = image.encode('Example', 1)
        prefix = Archive(blob, 57)
        prefix.skip(prefix.u32())
        prefix.skip(12)
        self.assertEqual([prefix.string() for _ in range(3)], ['app.elf', '/saved/app.elf', 'Example'])
        cursor = prefix.position
        blob = blob[:cursor] + b'\x01\x09' + blob[cursor + 2:]
        header = saved_executable(blob, header_only=True)
        self.assertEqual((header['module_time'], header['prx_version']), (3, 0x109))
        config = dict(etmcr=0, mode=5, timestamp_period=0, counter_period=0)
        with TemporaryDirectory() as directory, patch('rzr_write.executable_records') as records:
            records.side_effect = lambda store, *_: chunk(CPU_MODULES, store.value(CPU_MODULE_IMAGE, blob))
            capture = Path(directory) / 'capture.rzr'
            capture.write_bytes(cpu_document(pid, 'app', 90, 100, {}, config, image, FILETIME_EPOCH))
            table, _ = read_rzr(capture, include_native_modules=True)
        self.assertEqual(table['Module'], [dict(ModuleId=10, ModuleName='app.elf', ModulePath='/saved/app.elf',
                                                ModuleTime=3, PrxName='Example', PrxVersion=0x109)])
        self.assertNotIn('Function', table)

    def test_native_exem_export_preserves_headers_when_the_symbol_body_is_unavailable(self):
        base, pid = 0x81000000, 0x10009
        image = Executable('app.elf', '/saved/app.elf', 10, FILETIME_EPOCH,
                           ((base, bytes(8)),), ((base, 'work', 4),))
        _, _, blob = image.encode('Example', 1)
        header = Archive(blob, 57)
        header.skip(header.u32())
        header.skip(12)
        for _ in range(3):
            header.string()
        config = dict(etmcr=0, mode=5, timestamp_period=0, counter_period=0)
        with TemporaryDirectory() as directory, patch('rzr_write.executable_records') as records:
            capture = Path(directory) / 'capture.rzr'
            for body in (blob, blob[:header.position + 2]):
                with self.subTest(symbol_body_available=body is blob):
                    records.side_effect = lambda store, *_: chunk(CPU_MODULES, store.value(CPU_MODULE_IMAGE, body))
                    capture.write_bytes(cpu_document(pid, 'Example', 90, 100, {}, config, image, FILETIME_EPOCH))
                    tables, skipped = read_rzr(capture, include_native_modules=True, include_native_functions=True)
                    module, = tables['Module']
                    self.assertEqual(module['ModuleName'], 'app.elf')
                    if body is blob:
                        function, = tables['Function']
                        self.assertEqual((function['FunctionAddress'], function['FunctionName']), (base, 'work'))
                        self.assertEqual(skipped, {})
                    else:
                        self.assertNotIn('Function', tables)
                        self.assertEqual(skipped, {'unavailable_executable_symbol_catalog': 1})

    def test_native_exem_sources_are_independent_of_the_function_attributes(self):
        base, label = 0x81000000, b'function'
        image = Executable('app', 'app', 1, 1, ((base, bytes(16)),), ((base, label.decode(), 4),))
        _, _, blob = image.encode('app', 1)
        name = struct.pack('<I', len(label)) + label
        empty = struct.pack('<II', 0, 1) + name + struct.pack('<QIqIIIBI', base, 4, -1, 0, 0, 1, 0, 0)
        self.assertTrue(blob.endswith(empty))
        paths = (b'declaration.c', b'line.c')
        source_table = struct.pack('<I', len(paths)) + b''.join(
            struct.pack('<I', len(path)) + path + bytes(5) for path in paths)
        for file_id, expected in ((1, 'declaration.c'), (0, 'line.c')):
            function = name + struct.pack('<QIQIIBI', base, 4, (1 << 64) - 1, file_id, 276, 1, 1)
            encoded = (blob[:-len(empty)] + source_table + struct.pack('<I', 1) + function
                       + struct.pack('<iQI', 23, base, 2))
            saved = saved_executable(encoded)
            self.assertEqual(saved['function_files'], {base: expected})
            self.assertEqual(saved['lines'], [(base, base, 23, 'line.c')])

    def test_pc_sample_rzr_preserves_observed_pa_bounds_or_explicitly_unknown_timing(self):
        pid, base = 0x10009, 0x81000000
        ptm = ASYNC + struct.pack('<BIB', 8, base | 1, 0x20)
        frame = bytearray(16)
        frame[0] = 3  # CoreSight source 1.
        for offset, value in enumerate(ptm, 1):
            frame[offset] = value & 0xfe if offset % 2 == 0 else value
            if offset % 2 == 0:
                frame[15] |= (value & 1) << (offset // 2)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for anchors in ((), (100,), (100, 910)):
                with self.subTest(anchors=anchors):
                    inputs = root / str(len(anchors))
                    inputs.mkdir()
                    tags = [0x1000] + [0x7f00] * len(anchors)
                    body = bytes(frame) + b''.join(struct.pack('<4I', tick, 0, 0, 0) for tick in anchors)
                    raw = inputs / 'pa.raw'
                    raw.write_bytes(struct.pack('<8H', 0, *tags, *([0] * (7 - len(tags)))) + body.ljust(112, b'\0'))
                    text_image = inputs / 'text.bin'
                    code = bytes(16)
                    text_image.write_bytes(code)
                    manifest = dict(pid=pid, executable=[dict(module='app', address=base, bytes=len(code),
                                                              file=text_image.name, sha256=sha256(code).hexdigest())])
                    with raw.open('rb') as stream:
                        bind_capture(inputs, manifest, stream)
                    saved = inputs / 'sample.rzr'
                    with patch('sys.stdout', new_callable=StringIO):
                        write_rzr([str(raw), str(saved), '--pid', str(pid), '--name', 'app', '--runtime-maps',
                                   str(inputs / 'run.json')])
                    observed = {}
                    _, hits, _ = capture_samples(raw.read_bytes(), timing=observed)
                    self.assertEqual(hits, {base: 1})
                    report = {}
                    tables, _ = read_rzr(saved, sample_timing=report)
                    self.assertEqual(tables['CpuCapture'][0]['CaptureLength'], 0)
                    self.assertEqual(report['pa_timebase_ticks'], anchors[0] if anchors else None)
                    interval = report['recorded_pa_interval']
                    if len(anchors) == 2:
                        self.assertEqual(interval, dict(observed['recorded_pa_interval'], source='saved_dummy_sync'))
                        self.assertEqual(interval['duration_ticks'], 810)
                    else:
                        self.assertIsNone(interval)
                        self.assertIsNone(observed['recorded_pa_interval'])

    def test_pc_sample_rzr_preserves_nondefault_periods_from_each_capture_source(self):
        pid, base = 0x10009, 0x81000000
        frame = bytearray(16)
        frame[0] = 3
        for offset, value in enumerate(ASYNC + struct.pack('<BIB', 8, base | 1, 0x20), 1):
            frame[offset] = value & 0xfe if offset % 2 == 0 else value
            if offset % 2 == 0:
                frame[15] |= (value & 1) << (offset // 2)
        raw = struct.pack('<8H', 0, 0x1000, *([0] * 6)) + bytes(frame).ljust(112, b'\0')
        wrapped = struct.pack('<4sII', b'2WAR', len(raw), 0x50002) + raw + struct.pack('<5I', 3, 0, 6, 1200 << 16, pid)
        code = bytes(16)
        recorded = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1200)
        with TemporaryDirectory() as directory, patch('sys.stdout', new_callable=StringIO):
            root = Path(directory)
            elf = root / 'text.bin'
            elf.write_bytes(code)
            for source, data in (('explicit', raw), ('manifest', raw), ('2WAR', wrapped)):
                with self.subTest(source=source):
                    capture = root / f'{source}.raw'
                    capture.write_bytes(data)
                    manifest = dict(pid=pid, executable=[dict(module='app', address=base, bytes=len(code),
                                                              file=elf.name, sha256=sha256(code).hexdigest())])
                    if source == 'manifest':
                        manifest['ptm_config'] = recorded
                    with capture.open('rb') as stream:
                        bind_capture(root, manifest, stream)
                    args = ['--pid', str(pid), '--name', 'app', '--runtime-maps', str(root / 'run.json')]
                    output = root / f'{source}.rzr'
                    explicit = ['--arm-config', '0:0:1200'] if source == 'explicit' else []
                    write_rzr([str(capture), str(output), *args, *explicit])
                    (config, hits), = Document(output.read_bytes()).pc_samples()
                    self.assertEqual({key: config[key] for key in recorded}, recorded)
                    self.assertEqual(hits, {base: 1})
                    if not explicit:
                        conflicting = root / 'conflicting.rzr'
                        with self.assertRaisesRegex(ValueError, 'disagrees with the recorded settings'):
                            write_rzr([str(capture), str(conflicting), *args, '--arm-config', '0:0:1000'])
                        self.assertFalse(conflicting.exists())

    def test_dtrace_enable_matches_sdk_inline_and_multipart_requests(self):
        dt = Dtracep.__new__(Dtracep)
        dt.request = Mock(return_value=bytes(20))

        def program(size):
            header = list(DOF_HEADER.unpack(Dof().image()))
            header[6:8] = [size, size]
            return DOF_HEADER.pack(*header) + bytes(size - DOF_HEADER.size)

        small = program(DTRACEP_INLINE_DOF)
        dt.enable(small)
        dt.request.assert_called_once_with(ioctl_cmd(IOC_ENABLE), bytes(4) + small + bytes(DOF_HEADER.size))
        dt.request.reset_mock()
        big = program(DTRACEP_UPLOAD_CHUNK + 28)
        dt.enable(big)
        self.assertEqual([c.args for c in dt.request.call_args_list], [
            (CMD_UPLOAD, struct.pack('<II', len(big), DTRACEP_UPLOAD_CHUNK) + big[:DTRACEP_UPLOAD_CHUNK]),
            (CMD_UPLOAD, struct.pack('<II', len(big), 28) + big[DTRACEP_UPLOAD_CHUNK:]),
            (ioctl_cmd(IOC_ENABLE), bytes(4 + DOF_HEADER.size)),
        ])
        dt.request.reset_mock()
        dt.request.side_effect = [bytes(20), bytes(16) + struct.pack('<I', 0x40005)]
        with self.assertRaisesRegex(DtraceError, '0x00040005'):
            dt.enable(big)
        self.assertEqual([c.args[0] for c in dt.request.call_args_list], [CMD_UPLOAD, CMD_UPLOAD])

    def test_dtrace_status_reads_the_native_field_offsets(self):
        dt = Dtracep.__new__(Dtracep)
        dt.request = Mock(return_value=bytes(20) + DTRACE_STATUS.pack(*range(10), False, True))
        state = dt.status()
        self.assertEqual(state.errors, 6)
        self.assertEqual(state.filled_buffers, 7)
        self.assertFalse(state.killed)
        self.assertTrue(state.exiting)
        dt.request.assert_called_once_with(ioctl_cmd(IOC_STATUS), bytes(4))

    def test_dtrace_ring_snapshot_begins_with_the_oldest_record(self):
        dt = Dtracep.__new__(Dtracep)
        raw = struct.pack('<III', 9, 7, 8)
        dt.ioctl_data = Mock(return_value=(0, BUFDESC.pack(len(raw), 0, 0, 0, 0, 0, 4), raw))
        self.assertEqual(dt.snapshot(0), (0, struct.pack('<III', 7, 8, 9), 0, 0))

    def test_dtrace_program_options_round_trip(self):
        options = dict(map(trace_option, ('bufpolicy=fill', 'bufsize=2k', 'aggsize=32k')))
        requirements, saved = verify_program(options_dof(options), options_only=True)
        self.assertEqual(requirements, bytes((2, 8, 8)))
        self.assertEqual(saved, options)

    def test_dtrace_probe_cursor_keeps_the_native_selector(self):
        dt = Dtracep.__new__(Dtracep)
        entry = PROBEDESC.pack(40, b'syscall', b'', b'sceKernelDelayThread', b'entry')
        leave = PROBEDESC.pack(41, b'syscall', b'', b'sceKernelDelayThread', b'return')
        dt.ioctl = Mock(side_effect=[(0, entry), (0, leave), (DTRACE_ESRCH - (1 << 32), b'')])
        self.assertEqual([probe['name'] for probe in dt.probes('syscall::sceKernelDelayThread:*')],
                         ['entry', 'return'])
        self.assertEqual([call.args for call in dt.ioctl.call_args_list], [
            (IOC_PROBEMATCH, PROBEDESC.pack(identifier, b'syscall', b'', b'sceKernelDelayThread', b'*'))
            for identifier in (0, 41, 42)])

    def test_dtrace_native_format_query_and_render_keep_action_boundaries(self):
        dt = Dtracep.__new__(Dtracep)
        pattern = b'%d %s\n\0'
        returned = FORMATDESC.pack(0, len(pattern), 9)
        dt.ioctl_data = Mock(side_effect=[(0, returned, b''), (0, returned, pattern)])
        self.assertEqual(dt.format_string(9), pattern[:-1])
        self.assertEqual([call.args for call in dt.ioctl_data.call_args_list], [
            (IOC_FORMAT, FORMATDESC.pack(0, 0, 9)),
            (IOC_FORMAT, returned)])
        layouts = [RecordDescriptor(3, 4, 4, 4, 9, 0, 11),
                   RecordDescriptor(3, 12, 8, 4, 9, 0, 11),
                   RecordDescriptor(3, 4, 20, 4, 9, 0, 12),
                   RecordDescriptor(3, 12, 24, 4, 9, 0, 12)]
        payload = struct.pack('<Ii12si12s', 3, -7, b'one', -8, b'two')
        epid, fields = next(records(payload, lambda _epid: (len(payload), layouts)))
        render = Mock(side_effect=[(2, '-7 one\n'), (2, '-8 two\n')])
        rows = event_fields(epid, len(payload), layouts, fields, lambda _fmt: pattern[:-1],
                            SimpleNamespace(render=render))
        self.assertEqual([row.get('text') for row in rows], ['-7 one\n', None, '-8 two\n', None])
        self.assertEqual([call.args for call in render.call_args_list], [
            (pattern[:-1], layouts, payload), (pattern[:-1], layouts[2:], payload)])

    def test_dtrace_groups_printa_and_translates_both_compilers_aggregate_actions(self):
        payload = struct.pack('<I4x4Q', 3, 11, 12, 11, 12) + struct.pack('<Q', 10)
        layouts = [
            RecordDescriptor(4, 8, 8, 8, 7, 300, 21),
            RecordDescriptor(4, 8, 16, 8, 8, 480, 21),
            RecordDescriptor(5, 8, 24, 8, 0, 62, 22),  # SDK clear()
            RecordDescriptor(5, 8, 32, 8, 0, 62, 23),  # Oracle normalize()
            RecordDescriptor(5, 8, 40, 8, 0, 62, 23),
        ]
        epid, fields = next(records(payload, lambda _epid: (len(payload), layouts)))
        render = Mock(side_effect=[(2, 'joined\n'), (1, ''), (2, '')])
        rows = event_fields(epid, len(payload), layouts, fields, lambda _: b'n=%@d sum=%@d\n',
                            SimpleNamespace(render=render))
        self.assertEqual([row.get('text') for row in rows], ['joined\n', None, None, None, None])
        self.assertEqual([[desc.arg for desc in call.args[1]] for call in render.call_args_list],
                         [[300, 480], [15], [16, 16]])
        self.assertEqual([call.kwargs['event'] for call in render.call_args_list], [(3, 0), (3, 2), (3, 3)])

    def test_dtrace_snapshots_all_aggregations_before_consuming_events(self):
        dt = Mock()
        dt.enable.return_value = 1
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.check.side_effect = lambda _, result: result
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.snapshot.return_value = (0, b'', 0, 0)
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            trace(dt, Dof().image(), 0.1, StringIO())
        self.assertEqual([(call.args[0], call.kwargs.get('aggregation', False))
                          for call in dt.snapshot.call_args_list],
                         [(core, aggregation) for aggregation in (True, False) for core in range(4)])

    def test_dtrace_exit_stops_and_drains_end_after_begin(self):
        dt = Mock()
        dt.enable.return_value = 1
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.check.side_effect = lambda _, result: result
        dt.status.return_value = DtraceStatus(*([0] * 10), False, True)
        dt.eprobe.side_effect = lambda epid, metadata: (
            epid, 8, [RecordDescriptor(2 if epid == 1 else 1, 4, 4, 4, 0, 0, 0)])
        dt.probe.side_effect = lambda probe: dict(provider='dtrace', name={1: 'BEGIN', 2: 'END'}[probe])

        def snapshot(cpu, aggregation=False):
            if aggregation:
                return DTRACE_ENOENT - (1 << 32), b'', 0, 0
            raw = {0: struct.pack('<II', 2, 17), 2: struct.pack('<Ii', 1, 7)}.get(cpu, b'')
            return 0, raw, 0, 0

        dt.snapshot.side_effect = snapshot
        output = StringIO()
        with patch('dtrace_script.time.monotonic_ns', return_value=0):
            self.assertEqual(trace(dt, Dof().image(), 60, output), 7)
        begin, end, summary = map(json.loads, output.getvalue().splitlines())
        self.assertEqual((begin['probe']['name'], end['probe']['name']), ('BEGIN', 'END'))
        self.assertEqual((summary['stop_reason'], summary['exit_status']), ('exit', 7))
        self.assertEqual([c.args[0] for c in dt.ioctl.call_args_list], [IOC_CONF, IOC_GO, IOC_STOP])

    def test_dtrace_fill_waits_for_native_stop_before_snapshot(self):
        dt = Mock()
        dt.enable.return_value = 1
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.check.side_effect = lambda _, result: result
        running = DtraceStatus(*([0] * 10), False, False)
        filled = running._replace(filled_buffers=1)
        final = filled._replace(dynamic_drops=3)
        dt.status.side_effect = (running, filled, final)
        dt.snapshot.return_value = (0, b'', 0, 0)
        output = StringIO()
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 0, 0, 0, 100_000_000)), patch('dtrace_script.time.sleep'):
            self.assertEqual(trace(dt, Dof().image(), 60, output, overrides=dict([trace_option('bufpolicy=fill')])),
                             0)
        summary = json.loads(output.getvalue())
        self.assertEqual(summary['stop_reason'], 'filled')
        self.assertEqual(summary['native_status'], final._asdict())
        self.assertEqual(dt.snapshot.call_count, 8)
        calls = dt.mock_calls
        stop = next(i for i, c in enumerate(calls) if c[0] == 'ioctl' and c.args[0] == IOC_STOP)
        first_snapshot = next(i for i, c in enumerate(calls) if c[0] == 'snapshot')
        _, filled_status, final_status = [i for i, c in enumerate(calls) if c[0] == 'status']
        self.assertLess(filled_status, stop)
        self.assertLess(stop, final_status)
        self.assertLess(final_status, first_snapshot)

    def test_dtrace_user_address_aggregation_round_trips_the_vita_tuple(self):
        fields = [RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                  RecordDescriptor(0x105, 16, 16, 8, 0, 0, 0),
                  RecordDescriptor(1, 4, 32, 4, 0, 0, 0),
                  RecordDescriptor(0x701, 8, 40, 8, 0, 0, 0)]
        raw = struct.pack('<I4xQQQI4xq', 1, 6, 0x12345, 0x81001004, 19, 21)

        def layout(_):
            return 48, fields

        formatter = Formatter(Path('dtrace-format'))
        formatter.layouts, formatter.address_layouts = set(), {}
        formatter.send = Mock()
        formatter.read = Mock(return_value=bytes(8))
        formatter.snapshot(raw, {1}, layout)
        kind, count, extent, _, native = formatter.send.call_args.args
        self.assertEqual((kind, count, extent), (AGG_SNAPSHOT, 1, 56))
        self.assertEqual(native, struct.pack('<I4xQQQQI4xq', 1, 6, 0, 0x12345, 0x81001004, 19, 21))
        formatter.read.side_effect = (struct.pack('<I', 56), struct.pack('<Q', 1), native, bytes(4))
        ident, output, normal = next(formatter.aggregation_rows(layout))
        self.assertEqual((ident, output, normal), (1, next(records(raw, layout))[1], 1))
        self.assertEqual(record_field(*output[1]), dict(action=0x105, value=raw[16:32].hex(),
                                                        pid=0x12345, address=0x81001004))

    def test_dtrace_stack_uses_the_recorded_pid_and_keeps_thumb_pcs(self):
        maps = StackSymbols([(0x81001000, 0x81001010, 'kernel', 'service')], [
            (18, 0x81001000, 0x81001010, 'target.elf', 'first'),
            (19, 0x81001000, 0x81001010, 'other.elf', 'different'),
        ])
        rec = RecordDescriptor(DTRACEACT_USTACK, 40, 8, 8, 0, 4, 0)
        raw = struct.pack('<5Q', 18, 0x81001005, 0x812040ac, 0, 0)
        field = record_field(rec.action, raw, rec, maps)
        self.assertEqual(field['value'], raw.hex())
        self.assertEqual(field['stack'], dict(scope='user', depth=4, pid=18, frames=[
            dict(pc=0x81001005, symbol='target.elf`first+0x4'), dict(pc=0x812040ac)]))
        stack = struct.pack('<2I', 0x81001004, 0)
        kernel = RecordDescriptor(DTRACEACT_STACK, 8, 4, 4, 0, 2, 0)
        self.assertEqual(record_field(kernel.action, stack, kernel, maps)['stack'], dict(
            scope='kernel', depth=2, frames=[dict(pc=0x81001004, symbol='kernel`service+0x4')]))

    def test_dtrace_user_stack_aggregation_expansion_round_trips_the_raw_key(self):
        fields = [RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                  RecordDescriptor(DTRACEACT_USTACK, 32, 16, 8, 0, 3, 0),
                  RecordDescriptor(0x701, 8, 48, 8, 0, 0, 0)]
        raw = struct.pack('<I4x6Q', 1, 7, 18, 0x81001005, 0x81002017, 0, 6)

        def layout(_):
            return 56, fields

        formatter = Formatter(Path('dtrace-format'))
        formatter.layouts, formatter.address_layouts = set(), {}
        formatter.stack_symbols = StackSymbols(processes=[
            (18, 0x81001000, 0x81001010, 'target.elf', 'frame'),
        ])
        formatter.send = Mock()
        formatter.read = Mock(return_value=bytes(8))
        formatter.snapshot(raw, {1}, layout)
        _, _, extent, _, native = formatter.send.call_args.args
        self.assertEqual(native[16:56], bytes(8) + raw[16:48])
        self.assertTrue(native[56:].startswith(b'@target.elf`frame+0x4\x00\x00'))
        expanded_size, expanded = formatter.formatter_layout(1, layout)
        self.assertEqual(extent, expanded_size)
        self.assertEqual(expanded[1].arg & 0xffffffff, 3)
        self.assertEqual(native[expanded[2].offset:expanded[2].offset + 8], struct.pack('<Q', 6))
        formatter.read.side_effect = (struct.pack('<I', extent), struct.pack('<Q', 1), native, bytes(4))
        self.assertEqual(next(formatter.aggregation_rows(layout)), (1, next(records(raw, layout))[1], 1))

    def test_dtrace_user_symbols_require_the_elfs_runtime_text_base(self):
        elf = SimpleNamespace(path=Path('game.elf'))
        image = [SimpleNamespace(address=0x81000000, filesz=0x1000)]
        functions = [(0x81000100, 'entry', 16)]
        with patch('pft.load_image', return_value=(elf, 0, image, False)), \
                patch('pft.image_functions', return_value=functions):
            self.assertEqual(target_symbols(['game.elf'], modules=[(b'game', [(5, 0x81000000, 0x2000)])]),
                             [(0x81000100, 0x81000110, 'game.elf', 'entry')])
            with self.assertRaisesRegex(ValueError, 'does not match a loaded executable region'):
                target_symbols(['game.elf'], modules=[(b'game', [(5, 0x80ff0000, 0x20000)])])

    def test_dtrace_fetches_an_enabled_probe_with_more_than_64_actions(self):
        dt = Dtracep.__new__(Dtracep)
        header = EPROBEDESC.pack(3, 40, 0, 264, 65)
        entries = [RECDESC.pack(1, 0, 4, 4 + i * 4, 4, 0, 0, i) for i in range(65)]
        dt.ioctl_data = Mock(side_effect=[
            (0, b'', header + b''.join(entries[:64])),
            (0, b'', header + b''.join(entries))])
        probe, extent, fields = dt.eprobe(3, metadata=True)
        self.assertEqual((probe, extent, len(fields)), (40, 264, 65))
        self.assertEqual(fields[-1].uarg, 64)
        self.assertEqual([call.args for call in dt.ioctl_data.call_args_list], [
            (IOC_EPROBE, EPROBEDESC.pack(3, 0, 0, 0, count) + bytes(RECDESC.size))
            for count in (64, 65)])

    def test_only_reason_one_isync_packets_count_and_thumb_is_canonical(self):
        trace = ASYNC + b'\x08' + struct.pack('<IB', 0x81002001, 0x20)
        trace += b'\x83\x40\x01'  # compressed branch with its exception byte
        trace += b'\x08' + struct.pack('<IB', 0x81002001, 0x40)
        trace += b'\x08' + struct.pack('<IB', 0x81002000, 0x20)
        trace += b'\x08\x01'
        hits, issues = sample_stream(trace)
        self.assertEqual(hits, {0x81002000: 2})
        self.assertEqual(issues, {'truncated_packets': 1})

    def test_pc_samples_resume_after_an_invalid_packet_and_fresh_sync(self):
        discarded = b'\x28\x08' + struct.pack('<IB', 0x4900, 0x20)
        good = b'\x08' + struct.pack('<IB', 0x8af9, 0x20)
        hits, issues = sample_stream(ASYNC + discarded + ASYNC + good)
        self.assertEqual(hits, {0x8af8: 1})
        self.assertEqual(issues, {'invalid_packets': 1, 'unsynchronized_bytes': len(discarded)})

    def test_title_arms_an_arm_hook_using_the_descriptor_state_bit(self):
        controller = CaptureControl(None, 0x10009)
        controller.hooks = {'title-start': 0x81001000, 'title-stop': 0x81002001}
        controller.breakpoint = Mock(side_effect=(21, 22))
        controller.arm('title-start')
        controller.arm('title-stop')
        self.assertEqual([(call.args, call.kwargs) for call in controller.breakpoint.call_args_list],
                         [((0x81001000,), {'thumb': 0}), ((0x81002000,), {'thumb': 1})])

    def test_startup_title_control_initializes_from_a_suspended_process(self):
        control = CaptureControl(None, 0x10009, startup=True)
        code, data = 0x81001000, 0x81002000
        control.attach = Mock()
        control.suspend = Mock(return_value=False)
        control.modules = Mock(return_value=[(b'ScePerf', [(1, code, 64), (2, data, 64)])])
        control.control_pointer = Mock(return_value=data)
        control.read = Mock(return_value=CONTROL.pack(5, 0, 0, 0, code + 4, code + 8, CONTROL.size, 7, 0, code + 12))
        control.detach = Mock()
        with control:
            self.assertEqual(control.hooks, {'title-start': code + 8, 'title-stop': code + 4, 'frames': code + 12})
            self.assertFalse(control.running)
        control.detach.assert_called_once_with(resume=False)

    def test_missing_startup_sceperf_does_not_arm_after_resuming(self):
        controller = CaptureControl(None, 0x10009, startup=True)
        controller.attach = Mock()
        controller.suspend = Mock(side_effect=[False, True])
        controller.modules = Mock(side_effect=[[], [(b'ScePerf', [])]])
        controller.arm = Mock()
        controller.resume = Mock()
        controller.detach = Mock()
        controller.triggered = Mock(side_effect=[None, TimeoutError('deadline')])
        with self.assertRaisesRegex(TimeoutError, 'No ScePerf start trigger within 1 s'):
            with controller:
                controller.wait_start(1)
        controller.resume.assert_called_once_with()
        controller.arm.assert_not_called()
        controller.modules.assert_called_once_with()
        controller.detach.assert_called_once_with(resume=True)

    def test_title_trigger_ignores_appmgr_notifications(self):
        controller = CaptureControl(None, 0x10009)
        controller.running = True
        controller.read_event = Mock(side_effect=[
            (0xd0, struct.pack('<IQ', 0x10007, 70)),
            (0xd1, struct.pack('<IQ', controller.pid, 80)),
            (0xc8, struct.pack('<II', controller.pid, 0)),
        ])
        self.assertIsNone(controller.triggered(1))
        self.assertIsNone(controller.triggered(1))
        self.assertTrue(controller.running)
        with self.assertRaisesRegex(ValueError, 'Title exited'):
            controller.triggered(1)
        self.assertFalse(controller.running)

    def test_native_sample_output_round_trips_hits_and_compressed_modules(self):
        pid, base = 0x10009, 0x81000000
        code = bytes(BLOCK_SIZE)
        executable = Executable('app.elf', '/opt/game/app.elf', 99, 1, ((base, code),),
                                ((base, 'game', 0x80),))
        config = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1000)
        hits = {base: 44, base + 8: 15}
        blob = cpu_document(pid, 'app', 1, 100, {}, config, executable, 1, hits=hits)
        document = Document(blob)
        self.assertEqual(list(document.pc_samples()),
                         [(dict(config, pid=pid, process_name='app'), hits)])
        self.assertGreater(len(document.ends), 1)
        self.assertTrue(any(r.tag == 0x81207019 and code in document.read(r) for r in document.walk()))

    def test_psci_footer_and_rzr_export_preserve_warning_order_and_clocks(self):
        pid, tid, base = 0x10009, 0x40010003, 0x81000000
        image = Executable('app.elf', 'app.elf', 1, 1, ((base, bytes(32)),), ())
        config = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1000)
        start = struct.pack('<4sIBB3I', b'PSCI', 5, 0, 0, 0x03600001, 0, 0)
        stack = struct.pack('<4sI4I', b'SNTL', 1, 0, 0, 0, 0) * 3
        name = 'title'.encode('utf-16-le')
        property_row = struct.pack('<4sII', b'STPR', 1, len(name)) + name + bytes(4)
        info = start + stack + struct.pack('<I', 1) + property_row
        info += struct.pack('<2QBB', 320_000_000, 444_000_000, 1, 1)
        footer = struct.pack('<I', 10) + info + struct.pack('<II4sII', 0x40, 12, b'MDPT', 1, pid)
        metadata = read_footer(footer, 0)
        self.assertEqual(metadata['pid'], pid)
        span = metadata['capture_info']
        self.assertEqual(footer[span['file_offset']:span['file_offset'] + span['bytes']], info)
        scheduled = [dict(start_ticks=10, stop_ticks=100, core=core, priority=160) for core in range(3)]
        filetime = FILETIME_EPOCH + 1_700_000_000 * 10_000_000
        blob = cpu_document(pid, 'app', 10, 180, {tid: {2: scheduled}}, config, image, filetime,
                            capture_info=info)
        with TemporaryDirectory() as directory:
            capture = Path(directory, 'saved.rzr')
            capture.write_bytes(blob)
            report = {}
            tables, _ = read_rzr(capture, warning_report=report)
        self.assertEqual([row['WarningTypeId'] for row in tables['Warning']], [4, 6, 7, 1])
        self.assertEqual(tables['Warning'][0]['Description'],
                         'LibScePerf v56623105 is not supported. '
                         'libScePerf functionality (markers, custom frame sync) will be unavailable.')
        capture_info, = tables['CpuCapture']
        self.assertEqual([capture_info[k] for k in ('CaptureLength', 'KernelProcessId', 'ClockRate', 'CpuClockRate',
                                                     'SessionKey', 'CaptureFileCreationTime', 'CaptureAppVersion')],
                         [90, 0x10005, 444_000_000, 320_000_000, filetime, 1_700_000_000, 0x033c0005])
        self.assertEqual(report['capture_info_version'], 5)

    def test_native_ult_run_is_stored_in_the_context_catalog(self):
        pid, tid, base, address = 0x10009, 0x40010003, 0x81000000, 0x81001000
        image = Executable('app.elf', 'app.elf', 1, 1, ((base, bytes(32)),), ())
        config = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1000)
        run = dict(kind='ult', pid=pid, tid=tid, object_id=address, start_ticks=100,
                   stop_ticks=130, start_incident=6, stop_incident=8)
        doc = Document(cpu_document(pid, 'app', 90, 100, {tid: {}}, config, image, 1,
                                    contexts={address: ('test-ult', {10: [run]})}))
        row, = doc.cpu_events()
        self.assertEqual((row['kind'], row['fiber_name'], row['stream'], row['tid']),
                         ('ult', 'test-ult', 10, tid))
        process, = (group for _, _, group in doc.cpu_participants())
        self.assertEqual([(uid, name) for uid, name, _ in doc.cpu_named_objects(process)], [(address, 'test-ult')])

    def test_native_name_only_object_keeps_its_name_without_inventing_an_ult(self):
        pid, address = 0x10009, 0x81001000
        image = Executable('app.elf', 'app.elf', 1, 1, ((0x81000000, bytes(32)),), ())
        config = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1000)
        blob = cpu_document(pid, 'app', 90, 100, {}, config, image, 1, ult_names={address: 'waiting-ult'})
        with TemporaryDirectory() as directory:
            capture = Path(directory, 'named.rzr')
            capture.write_bytes(blob)
            tables, _ = read_rzr(capture)
        self.assertEqual(tables['KernelObject'], [dict(ProcessId=pid, ProcessKernelObjectId=pid << 32 | address,
                                                      KernelObjectId=address, KernelObjectName='waiting-ult')])
        self.assertNotIn('Fiber', tables)
        self.assertNotIn('Ult', tables)
        self.assertNotIn('UltBar', tables)

    def test_native_syscall_preserves_both_cpu_ids_and_the_sdk_return_register(self):
        pid, tid, base = 0x10009, 0x40010003, 0x81000000
        image = Executable('app.elf', 'app.elf', 1, 1, ((base, bytes(32)),), ())
        config = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1000)
        event = dict(kind='syscall', start_ticks=100, stop_ticks=130, entry_core=0, exit_core=2, nid=0x6b40f4ac,
                     args=[0x40010003, 0, 0x810cd020, 0xffffffff], return_registers=[0x80010002, 0x12345678])
        blob = cpu_document(pid, 'app', 90, 100, {tid: {3: [event]}}, config, image, 1,
                            ult_names={tid: 'test-thread'})
        doc = Document(blob)
        row, = doc.cpu_events()
        self.assertEqual((row['kind'], row['tid'], row['start_ticks'], row['stop_ticks']), ('syscall', tid, 10, 40))
        self.assertEqual((row['entry_core'], row['exit_core'], row['nid']), (0, 2, event['nid']))
        self.assertEqual((row['return_value'], row['arguments']), (0x80010002, event['args']))
        with TemporaryDirectory() as directory:
            from cpu_summary import syscall_search

            capture = Path(directory, 'named-syscall.rzr')
            capture.write_bytes(blob)
            identifier = ((event['nid'] + 0x75) & 0xffffffff) ^ 0x913bd57f
            tables, _ = read_rzr(capture, {identifier: dict(SyscallId=identifier, SyscallName='test', ArgCount=4)})
            record, = syscall_search(tables, 'test', None, pid, tid)['matches']
            self.assertEqual(record['ArgValueKernelObject0'], 'test-thread')
            self.assertNotIn('Ult', tables)

    def test_native_executable_preserves_elf_mapping_symbols_and_arm_function_bits(self):
        base = 0x81000000
        names = b'\0$a\0$d.0\0$t.0\0arm_func\0'
        raw = b''.join(
            ELF_SYMBOL.pack(names.index(name), addr, size, kind, 0, section)
            for name, addr, size, kind, section in (
                (b'$a', base, 0, 0, 1), (b'$d.0', base + 8, 0, 0, 1),
                (b'$t.0', base + 12, 0, 0, 1), (b'arm_func', base + 32, 8, 2, 2)))
        sections = {
            '.text': SimpleNamespace(address=base, size=32),
            '.extra': SimpleNamespace(address=base + 32, size=8),
            '.symtab': SimpleNamespace(entry_size=ELF_SYMBOL.size, link=4, offset=0, size=len(raw)),
            '.strtab': SimpleNamespace(kind=3, offset=len(raw), size=len(names)),
        }
        payload = raw + names
        elf = SimpleNamespace(path=Path('app.elf'), sections=sections,
                              extent=lambda offset, size, _: payload[offset:offset + size])
        load = SimpleNamespace(address=base, filesz=40)
        address = base + 0x10000
        ranges = tuple(image_instruction_ranges(elf, address - base, [load]))
        image = Executable('app.elf', 'app.elf', 1, 1, ((address, bytes(40)),), (), ranges)
        saved = saved_executable(image.encode('app', 1)[2])
        self.assertEqual(saved['instruction_ranges'], [(address, 8, CODE_ARM), (address + 8, 4, CODE_DATA),
                                                       (address + 12, 20, CODE_THUMB), (address + 32, 8, CODE_ARM)])

    def test_native_runtime_code_reclassifies_only_known_loader_written_imports(self):
        base = 0x81000000
        names = b'\0$a\0$d\0get_clock\0import_jump\0untouched\0same_bytes_in_data\0'
        raw_symbols = bytearray()
        for i, name in enumerate((b'get_clock', b'import_jump', b'untouched', b'same_bytes_in_data')):
            address = base + 16 * i
            section = 1 if i < 3 else 2
            raw_symbols += ELF_SYMBOL.pack(names.index(name), address, 0 if section == 1 else 16, 2, 0, section)
            raw_symbols += ELF_SYMBOL.pack(names.index(b'$d'), address, 0, 0, 0, section)
            raw_symbols += ELF_SYMBOL.pack(names.index(b'$a'), address + 12, 0, 0, 0, section)
        sections = {
            '.vitalink.fstubs.SceExample': SimpleNamespace(name='.vitalink.fstubs.SceExample', address=base, size=48),
            '.other': SimpleNamespace(name='.other', address=base + 48, size=16),
            '.symtab': SimpleNamespace(entry_size=ELF_SYMBOL.size, link=4, offset=0, size=len(raw_symbols)),
            '.strtab': SimpleNamespace(kind=3, offset=len(raw_symbols), size=len(names)),
        }
        elf_bytes = bytes(raw_symbols) + names + bytes(64)
        load = SimpleNamespace(address=base, filesz=64, offset=len(raw_symbols) + len(names))
        svc = struct.pack('<4I', 0xe300ca44, 0xef000000, 0xe12fff1e, 0)
        jump = struct.pack('<4I', 0xe300cfc5, 0xe34fc000, 0xe12fff1c, 0)
        with TemporaryDirectory() as directory:
            path = Path(directory, 'app.elf')
            path.write_bytes(elf_bytes)
            runtime = Path(directory, 'runtime.bin')
            runtime.write_bytes(svc + jump + bytes(16) + svc)
            elf = SimpleNamespace(path=path, data=elf_bytes, sections=sections,
                                  extent=lambda offset, size, _: elf_bytes[offset:offset + size])
            with patch('rzr_write.load_image', return_value=(elf, 0, [load], False)):
                original = Executable.load(str(path))
                loaded = Executable.load(str(path), runtime_code=runtime)
            for image in (original, loaded.with_runtime_code(0, bytes(64))):
                plain = saved_executable(image.encode('app', 1)[2])
                self.assertIn((base, 12, CODE_DATA), plain['instruction_ranges'])
            encoded = loaded.encode('app', 1)[2]
            saved = saved_executable(encoded)
            self.assertEqual(saved['instruction_ranges'], [(base, 32, CODE_ARM), (base + 32, 12, CODE_DATA),
                                                           (base + 44, 4, CODE_ARM), (base + 48, 12, CODE_DATA),
                                                           (base + 60, 4, CODE_ARM)])
            region, = saved['regions']
            self.assertEqual(encoded[region['file_offset']:region['file_offset'] + region['bytes']],
                             runtime.read_bytes())
            self.assertEqual(saved['symbols'], list(original.symbols))

    def test_native_macho_map_keeps_thumb_definitions_and_data_in_code(self):
        base, runtime = 0x4000, 0x2000
        code = bytes(range(32))
        names = b'\0arm_fn\0thumb_fn\0'
        symbols = struct.pack('<IBBHIIBBHI', 1, 0x0f, 1, 0, base, 8, 0x0f, 1, 8, base + 16)
        header_size, commands_size = 28, 124 + 24 + 16
        code_offset = header_size + commands_size
        symbol_offset = code_offset + len(code)
        name_offset = symbol_offset + len(symbols)
        commands = (
            struct.pack('<II16s8I', 1, 124, b'__TEXT', base, len(code), code_offset, len(code), 5, 5, 1, 0)
            + struct.pack('<16s16s9I', b'__text', b'__TEXT', base, len(code), code_offset, 2, 0, 0, 0x80000000, 0, 0)
            + struct.pack('<6I', 2, 24, symbol_offset, 2, name_offset, len(names))
            + struct.pack('<4I', 0x29, 16, name_offset + len(names), 8))
        header = struct.pack('<7I', 0xfeedface, 12, 9, 2, 3, len(commands), 0)
        with TemporaryDirectory() as directory:
            image_path = Path(directory, 'game.macho')
            image_path.write_bytes(header + commands + code + symbols + names + struct.pack('<IHH', code_offset + 8, 4, 1))
            image = Executable.load(f'{image_path}={runtime:#x}', macho=True)
        encoded = image.encode('app', 1)[2]
        saved = saved_executable(encoded)
        self.assertEqual(saved['instruction_ranges'], [(runtime, 8, CODE_ARM), (runtime + 8, 4, CODE_DATA),
                                                       (runtime + 12, 4, CODE_ARM), (runtime + 16, 16, CODE_THUMB)])
        region, = saved['regions']
        self.assertEqual(encoded[region['file_offset']:region['file_offset'] + region['bytes']], code)

    def test_pft_writer_uses_scheduling_core_and_real_packet_boundaries(self):
        stream = bytearray(range(44))
        stream[16:22] = stream[23:29] = ASYNC
        schedule = [dict(core=2, start_ticks=100, stop_ticks=120)]

        def packet_index(command, feed, chunks):
            self.assertEqual(command[1:4], ['--packet-index', '-', '3'])
            self.assertEqual(chunks, [stream])
            feed('stamp', (2, 1, 90 ^ (90 >> 1), 48))
            feed('isync', (6, 1))
            feed('isync', (9, 0))
            feed('stamp', (12, 3, 103 ^ (103 >> 1), 7))
            feed('align', (23, len(ASYNC)))
            feed('stamp', (31, 3, 119 ^ (119 >> 1), 7))
            feed('isync', (35, 1))
            feed('stamp', (37, 2, 125 ^ (125 >> 1), 7))
            feed('gap', (39,))

        with patch('rzr_write.decode_packets', side_effect=packet_index) as decode:
            segments = archived_segments([PftEpoch(80, {1: b'unassociated', 2: stream})],
                                         80, Path('ptm_decode'), 0x10001000, schedule)
        decode.assert_called_once()
        # The later periodic sync must preserve the earlier resume path.
        self.assertEqual(segments, [PftSlice(100, 103, 2, bytes(stream[6:23] + stream[29:35]))])

    def test_pft_writer_does_not_attach_an_unwitnessed_tail_to_a_clipped_run(self):
        stream = bytes(range(40))
        schedule = [dict(core=2, start_ticks=100, stop_ticks=120, stop_incident=255)]

        def packet_index(command, feed, chunks):
            feed('isync', (6, 1))
            for offset, tick in ((12, 105), (20, 119), (36, 128)):
                feed('stamp', (offset, 2, tick ^ (tick >> 1), 48))

        with patch('rzr_write.decode_packets', side_effect=packet_index):
            segments = archived_segments([PftEpoch(80, {2: stream})], 80, Path('ptm_decode'), 0x10001000, schedule)
        self.assertEqual(segments, [PftSlice(100, 105, 2, stream[6:22])])

    def test_pft_writer_retains_fifo_restarts_bracketed_inside_one_run(self):
        stream = bytes(range(96))
        schedule = [dict(core=2, start_ticks=100, stop_ticks=200),
                    dict(core=2, start_ticks=220, stop_ticks=300)]

        def packet_index(command, feed, chunks):
            feed('isync', (6, 1))
            feed('stamp', (12, 2, 110 ^ (110 >> 1), 48))
            feed('isync', (22, 2))
            feed('stamp', (30, 2, 126 ^ (126 >> 1), 7))
            feed('isync', (40, 2))
            feed('stamp', (48, 2, 170 ^ (170 >> 1), 48))
            feed('isync', (54, 1))
            feed('isync', (60, 2))
            feed('isync', (70, 1))
            feed('stamp', (80, 2, 250 ^ (250 >> 1), 48))
            feed('isync', (84, 0))
            feed('stamp', (90, 2, 270 ^ (270 >> 1), 48))

        with patch('rzr_write.decode_packets', side_effect=packet_index):
            segments = archived_segments([PftEpoch(80, {2: stream})], 80, Path('ptm_decode'), 0x10001000, schedule)
        self.assertEqual(segments, [PftSlice(100, 110, 2, stream[6:54], True),
                                    PftSlice(270, 270, 2, stream[84:92])])

    def test_pft_module_keeps_vitasdk_import_stub_sizes(self):
        base = 0x81000000
        names = b'\0sceImport\0ordinary\0'
        symtab = (ELF_SYMBOL.pack(1, base + 0x20, 0, 0x12, 0, 1)
                  + ELF_SYMBOL.pack(11, base + 0x10, 0, 0x12, 0, 2))
        sections = {
            '.vitalink.fstubs.ScePerf': SimpleNamespace(name='.vitalink.fstubs.ScePerf', address=base + 0x20, size=16),
            '.text': SimpleNamespace(name='.text', address=base, size=0x20),
            '.symtab': SimpleNamespace(offset=200, size=len(symtab), link=4, entry_size=ELF_SYMBOL.size),
            '.strtab': SimpleNamespace(offset=300, size=len(names), kind=3),
        }
        elf = SimpleNamespace(path=Path('app.elf'), sections=sections,
                              extent=lambda offset, size, name: {200: symtab, 300: names}[offset])
        load = SimpleNamespace(address=base, filesz=0x30)
        self.assertEqual(list(image_functions(elf, 0x1000, [load])),
                         [(base + 0x1020, 'sceImport', 16), (base + 0x1010, 'ordinary', 0)])

    def test_archive_keeps_an_open_call_across_adjacent_core_spans(self):
        pid, tid, base = 0x10009, 0x40010003, 0x81000000
        image = Executable('app.elf', 'app.elf', 1, 1, ((base, bytes(32)),), ())
        config = dict(etmcr=0x10001000, mode=5, timestamp_period=65535, counter_period=0)
        first = dict(start_ticks=100, stop_ticks=200, priority=160, core=1)
        second = dict(start_ticks=400, stop_ticks=500, priority=160, core=2)
        segments = [PftSlice(100, 105, 1, b'x'), PftSlice(400, 405, 2, b'x')]
        doc = Document(cpu_document(pid, 'app', 90, 500, {tid: {2: [first, second]}},
                                    config, image, 1, pft={tid: segments}))
        reports = StringIO()
        calls = Calls(reports, calls_only=True)
        archive = ArchivedCalls(doc, calls, bounded=False)
        before, after = [info for info, _ in doc.pft()]
        archive.start(0, before)
        archive.feed('range', (0, base, base + 4, 1, 1, 1, 4, 1))
        archive.feed('range', (4, base + 8, base + 12, 1, 0, 1, 4, 2))
        archive.feed('boundary', (5, 3, 0))
        archive.end()
        archive.start(1, after)
        archive.feed('boundary', (0, 1, 1))
        archive.feed('boundary', (0, 2, 0))
        archive.feed('range', (1, base + 12, base + 16, 1, 4, 1, 4, 2))
        archive.feed('range', (2, base + 4, base + 8, 1, 0, 1, 4, 2))
        archive.end()
        archive.finish()
        call, returned = [row for row in map(json.loads, reports.getvalue().splitlines())
                          if row['kind'] != 'boundary']
        self.assertEqual((call['core'], returned['core']), (1, 2))
        self.assertEqual(call['call_id'], returned['call_id'])
        self.assertIsNone(returned['cycles'])
        self.assertEqual(calls.calls[base + 8]['paired_returns'], 1)

    def test_archive_flush_flag_ends_stack_continuity_after_a_scheduled_slice(self):
        pid, tid, base = 0x10009, 0x40010003, 0x81000000
        image = Executable('app.elf', 'app.elf', 1, 1, ((base, bytes(32)),), ())
        config = dict(etmcr=0x10001000, mode=5, timestamp_period=65535, counter_period=0)
        first = dict(start_ticks=100, stop_ticks=200, priority=160, core=1)
        second = dict(start_ticks=400, stop_ticks=500, priority=160, core=2)
        doc = Document(cpu_document(pid, 'app', 90, 500, {tid: {2: [first, second]}}, config, image, 1))
        reports = StringIO()
        calls = Calls(reports, calls_only=True)
        archive = ArchivedCalls(doc, calls, bounded=False)
        before = dict(pid=pid, tid=tid, source=1, timebase_words=(100, 105), segment_flag=1)
        after = dict(pid=pid, tid=tid, source=2, timebase_words=(400, 405), segment_flag=0)

        archive.start(0, before)
        self.assertEqual(archive.schedule_span((pid, tid), before), (0, 100, 200))
        archive.feed('range', (0, base, base + 4, 1, 1, 1, 4, 1))
        archive.feed('range', (4, base + 8, base + 12, 1, 0, 1, 4, 2))
        archive.end(before)
        archive.start(1, after)
        archive.feed('range', (1, base + 12, base + 16, 1, 4, 1, 4, 2))
        archive.feed('range', (2, base + 4, base + 8, 1, 0, 1, 4, 2))
        archive.end(after)
        archive.finish()

        call, incomplete = [row for row in map(json.loads, reports.getvalue().splitlines())
                            if row['kind'] != 'boundary']
        self.assertEqual(incomplete['reason'], 'archived_trace_discontinuity')
        self.assertEqual(incomplete['call_id'], call['call_id'])
        self.assertEqual(calls.calls[base + 8]['paired_returns'], 0)

    def test_native_aggregation_definitions_use_a_64_bit_variable_id(self):
        client = object.__new__(Dtracep)
        descriptor = AGGDESC.pack(0, -1, 0, 4, 6, 24, 2, 0)
        for action, offset in ((1, 8), (0x701, 16)):
            descriptor += RECDESC.pack(action, 0, 8, offset, 8, 0, 0, 0)
        client.ioctl_data = Mock(return_value=(0, b'', descriptor))
        data = struct.pack('<IIQQ', 4, 0, 0x100000002, 19)
        agg = Aggregations()
        for key, fields in records(data + data, client.aggdesc):
            agg.update(key, fields)
        self.assertEqual(list(agg.results()),
                         [dict(kind='aggregation', variable=0x100000002, operation='count', keys=[], value=38)])
        ioctl, sent = client.ioctl_data.call_args.args
        self.assertEqual(ioctl, IOC_AGGDESC)
        self.assertEqual(struct.unpack_from('<I', sent, 20), (4,))

    def test_pft_flanking_exception_recovers_active_clock_and_fragment_rate(self):
        # 444 MHz: 4 PA ticks per 3 cycles -> 600 cycles = 450 PA ticks.
        # Put an exception handler BEFORE the clean call [30..40] inside the
        # [10..60] stamp interval so across_handlers=False rejects it while
        # across_handlers=True recovers 444 MHz once call_cycle_evidence == cycles.
        clock = WaypointCycles('binary')
        # Leading clean 444 MHz flank [0..10] (400 cyc -> 300 PA ticks)
        clock.feed('cycle', (0, 0, 1, -1))
        clock.feed('cycle_stamp', (0, 700, 48, 0))
        clock.feed('cycle', (10, 400, 1, -1))
        clock.feed('cycle_stamp', (10, 1000, 48, 0))
        clock.feed('cycle_exception', (15, 100))
        clock.feed('cycle', (20, 200, 1, -1))
        clock.feed('cycle', (30, 100, 1, -1))
        clock.feed('cycle', (40, 120, 1, -1))
        clock.feed('cycle', (60, 80, 1, -1))
        clock.feed('cycle_stamp', (60, 1450, 48, 0))
        # Trailing clean 444 MHz flank [60..90] (400 cyc -> 300 PA ticks)
        clock.feed('cycle', (90, 400, 1, -1))
        clock.feed('cycle_stamp', (90, 1750, 48, 0))
        clock.handlers[15] = 20

        calls = Calls(StringIO(), infer_clock=True)
        calls.thread = (1, 2)
        calls.segment = 0
        calls.cycle_index = clock
        calls.cycle_scope = lambda a, b, thread: True
        calls.schedule_bounds = (900, 2000)

        clean_entry = SimpleNamespace(segment=0, trace_offset=30, next_range_offset=30,
                                      thread=(1, 2), before_interrupt=False, matched_resume_address=None)
        self.assertIsNone(clock.estimate_clock(30, 40, across_handlers=False))
        self.assertEqual(calls.estimated_clock(clean_entry, 40, 120, measured=False)[0], 444_000_000)
        self.assertEqual(calls.fragment_clock_rate(30, 40, (1000, 1450)), 444_000_000)

        # Negative control 1: a call that ITSELF crosses the exception must stay None.
        crossing_entry = SimpleNamespace(segment=0, trace_offset=10, next_range_offset=10,
                                         thread=(1, 2), before_interrupt=False, matched_resume_address=None)
        self.assertIsNone(calls.estimated_clock(crossing_entry, 40, 520, measured=False))

        # Negative control 2: a fragment spanning a rate change or gap must stay None.
        clock_gap = WaypointCycles('binary')
        clock_gap.feed('cycle', (10, 0, 1, -1))
        clock_gap.feed('cycle_stamp', (10, 1000, 48, 0))
        clock_gap.feed('cycle', (20, 100, 1, -1))
        clock_gap.feed('cycle_gap', (25,))
        clock_gap.feed('cycle', (30, 100, 1, -1))
        clock_gap.feed('cycle_stamp', (30, 1200, 48, 0))
        calls.cycle_index = clock_gap
        self.assertIsNone(calls.fragment_clock_rate(10, 30, (1000, 1200)))

    def test_pft_estimate_around_restarts_supports_physical_222_mhz(self):
        # 222 MHz: 6 quarter PA ticks per cycle -> 200 cycles = 300 PA ticks.
        def build_clock(*, coherent_right=True, uncounted_gap=False):
            clock = WaypointCycles('binary')
            # Two clean 222 MHz intervals before the restart: [10..20] and [20..30]
            clock.feed('cycle', (10, 0, 1, -1))
            clock.feed('cycle_stamp', (10, 1000, 48, 0))
            clock.feed('cycle', (20, 200, 1, -1))
            clock.feed('cycle_stamp', (20, 1300, 48, 0))
            clock.feed('cycle', (30, 200, 1, -1))
            clock.feed('cycle_stamp', (30, 1600, 48, 0))
            # Restart inside a closed exception handler [35..45]
            clock.feed('cycle_exception', (35, 40))
            if uncounted_gap:
                clock.feed('cycle_gap', (40,))
            else:
                clock.feed('cycle_restart', (40, 0x81000000, 20))
            clock.feed('cycle', (45, 40, 1, -1))
            clock.feed('cycle', (50, 100, 1, -1))
            clock.feed('cycle_stamp', (50, 1900, 48, 0))
            clock.handlers[35] = 45
            # Two intervals after the restart: [50..60] and [60..70]
            clock.feed('cycle', (60, 200, 1, -1))
            clock.feed('cycle_stamp', (60, 2200, 48, 0))
            clock.feed('cycle', (70, 200, 1, -1))
            # Break 222 MHz coherence on right if coherent_right=False (use 333 MHz: 200 ticks)
            clock.feed('cycle_stamp', (70, 2500 if coherent_right else 2400, 48, 0))
            return clock

        good = build_clock()
        self.assertEqual(good.estimate_clock(32, 48, across_handlers=True), (222_000_000, (1000, 2500)))
        self.assertIsNone(build_clock(coherent_right=False).estimate_clock(32, 48, across_handlers=True))
        self.assertIsNone(build_clock(uncounted_gap=True).estimate_clock(32, 48, across_handlers=True))

    def test_pft_counted_restart_accepts_direct_bl_and_cross_schedule_waypoints(self):
        # 333 MHz: 1 PA tick per cycle.
        # Stamp 0 at off=10 (t=900, before owned[0]=1000)
        # Counted restart at off=20 (restart_cycles=150)
        # Direct Thumb BL waypoint at off=30 (branch_target is None, +50 cyc -> t=1100)
        # Stamp 1 at off=40 (+100 cyc -> t=1200, inside owned=[1000, 1600])
        # Stamp 2 at off=50 (+200 cyc -> t=1400, inside owned=[1000, 1600], proves 333 MHz)
        def build_clock(*, post_exact=True, with_post_stamp=True, restart_cyc=150):
            clock = WaypointCycles('binary')
            clock.feed('cycle', (10, 0, 1, -1))
            clock.feed('cycle_stamp', (10, 900, 48, 0))
            clock.feed('cycle_restart', (20, 0x81000000, restart_cyc))
            clock.feed('cycle', (30, 50, 1, -1))
            clock.feed('cycle', (40, 100, 1, -1))
            clock.feed('cycle_stamp', (40, 1200, 48, 0))
            if with_post_stamp:
                clock.feed('cycle', (50, 200, 1, -1))
                clock.feed('cycle_stamp', (50, 1400 if post_exact else 1402, 48, 0))
            return clock

        clock = build_clock()
        self.assertIsNone(clock.branch_target(30))
        self.assertEqual(clock.counted_restart_pa_tick(30, 333_000_000), 1100)
        self.assertIsNone(clock.counted_restart_pa_tick(30, 333_000_000, require_branch_target=True))
        self.assertIsNone(clock.counted_restart_pa_tick(25, 333_000_000))

        resolved = clock.cross_schedule_counted_restart_pa(30, (1000, 1600), restart_offset=20)
        self.assertEqual(resolved, (1100, 333_000_000, (1000, 1200), (1000, 1400), (900, 1400)))
        # Negative controls: missing owned post-stamp interval, slack != 0, wrong restart offset, or non-zero slack.
        self.assertIsNone(build_clock(with_post_stamp=False).cross_schedule_counted_restart_pa(30, (1000, 1600)))
        self.assertIsNone(build_clock(post_exact=False).cross_schedule_counted_restart_pa(30, (1000, 1600)))
        self.assertIsNone(build_clock(restart_cyc=149).cross_schedule_counted_restart_pa(30, (1000, 1600)))
        self.assertIsNone(clock.cross_schedule_counted_restart_pa(30, (1000, 1600), restart_offset=21))

    def test_pft_333mhz_quantized_adjacent_bracket_recovers_one_cycle_slip(self):
        # 333 MHz: stamps at off=10 (t=1000), off=20 (t=1101, +101 ticks for 100 cyc),
        # waypoint at off=30 (+40 cyc), off=40 (t=1200, +99 ticks for 100 cyc -> 1-cycle slip!),
        # combined [10..40] has 200 cyc == 200 PA ticks -> exact conservation gives t=1140.
        clock = WaypointCycles('binary')
        clock.feed('cycle', (10, 0, 1, -1))
        clock.feed('cycle_stamp', (10, 1000, 48, 0))
        clock.feed('cycle', (20, 100, 1, -1))
        clock.feed('cycle_stamp', (20, 1101, 48, 0))
        clock.feed('cycle', (30, 40, 1, -1))
        clock.feed('cycle', (40, 60, 1, -1))
        clock.feed('cycle_stamp', (40, 1200, 48, 0))
        clock.feed('cycle', (50, 100, 1, -1))
        clock.feed('cycle_stamp', (50, 1300, 48, 0))

        self.assertEqual(clock.anchored_pa_limits(30, 333_000_000), (4564, 4564))
        self.assertEqual(clock.quantized_adjacent_pa_bracket(30, 333_000_000), ((1140, 1140), (1000, 1200)))
        self.assertEqual(clock.anchored_pa_ticks(30, 333_000_000), (1140, 1140))
        self.assertIsNone(clock.anchored_pa_ticks(30, 333_000_000, allow_slip=False))
        # Outside allowed_bounds refuses the left adjacent stamp.
        self.assertIsNone(clock.quantized_adjacent_pa_bracket(30, 333_000_000, allowed_bounds=(1050, 1300)))
        # Non-333 MHz refuses slip fallback.
        self.assertIsNone(clock.quantized_adjacent_pa_bracket(30, 444_000_000))
        # Ambiguous double slip (both left [10..40] and right [20..50] match exact dt==cyc) must refuse!
        ambiguous = WaypointCycles('binary')
        ambiguous.feed('cycle', (10, 0, 1, -1))
        ambiguous.feed('cycle_stamp', (10, 1000, 48, 0))
        ambiguous.feed('cycle', (20, 100, 1, -1))
        ambiguous.feed('cycle_stamp', (20, 1101, 48, 0))
        ambiguous.feed('cycle', (30, 40, 1, -1))
        ambiguous.feed('cycle', (40, 60, 1, -1))
        ambiguous.feed('cycle_stamp', (40, 1200, 48, 0))
        ambiguous.feed('cycle', (50, 100, 1, -1))
        ambiguous.feed('cycle_stamp', (50, 1301, 48, 0))
        self.assertIsNone(ambiguous.quantized_adjacent_pa_bracket(30, 333_000_000))


if __name__ == '__main__':
    unittest.main()
