"""Tests for open-source GUI converters: Perfetto .pftrace, Speedscope, Firefox Profiler, PlotJuggler CSV, and glTF 2.0 .glb."""

from contextlib import redirect_stdout
import csv
import gzip
from io import StringIO
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
for sub in (str(Path(__file__).resolve().parent), str(REPO_ROOT / 'devkit'), str(REPO_ROOT / 'profile'), str(REPO_ROOT / 'razor')):
    if sub not in sys.path:
        sys.path.insert(0, sub)

import battery_monitor
import event_capture
import flamegraph_export
import geometry
import occam
import perf_data
import pftrace_export


def _make_sample_battery_xml(path: Path) -> None:
    path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<BatteryMonitor Version="1">\n'
        '  <PowerChannelProperties>\n'
        '    <Channel ID="0" Name="VDD" ScaleFactor="0.5" Units="mA" />\n'
        '    <Channel ID="1" Name="BoardTemp" ScaleFactor="0.25" Units="°C" />\n'
        '  </PowerChannelProperties>\n'
        '  <BatteryProperties>\n'
        '    <Property ID="0" Name="BATTERY_TEMP" />\n'
        '    <Property ID="8" Name="BATTERY_SOC" />\n'
        '  </BatteryProperties>\n'
        '  <PowerData Timestamp="23:59:59:0500">\n'
        '    <Data Type="0" Value="200" />\n'
        '    <Data Type="1" Value="120" />\n'
        '  </PowerData>\n'
        '  <BatteryData Timestamp="23:59:59:0500">\n'
        '    <Data ID="0" Value="3000" />\n'
        '    <Data ID="8" Value="95" />\n'
        '  </BatteryData>\n'
        '  <VoltageData Timestamp="23:59:59:0500">\n'
        '    <Data Type="0" Value="1.1" Flags="1" />\n'
        '    <Data Type="1" Value="0.0" Flags="0" />\n'
        '  </VoltageData>\n'
        '  <PowerData Timestamp="00:00:00:0500">\n'
        '    <Data Type="0" Value="240" />\n'
        '    <Data Type="1" Value="124" />\n'
        '  </PowerData>\n'
        '  <BatteryData Timestamp="00:00:00:0500">\n'
        '    <Data ID="0" Value="3010" />\n'
        '    <Data ID="8" Value="94" />\n'
        '  </BatteryData>\n'
        '  <VoltageData Timestamp="00:00:00:0500">\n'
        '    <Data Type="0" Value="1.15" Flags="1" />\n'
        '    <Data Type="1" Value="0.0" Flags="0" />\n'
        '  </VoltageData>\n'
        '</BatteryMonitor>\n',
        encoding='utf-8',
    )


def _make_sample_p2pf(path: Path) -> None:
    buf = bytearray(struct.pack('<4sIIII12x', b'P2PF', 1, 1000, 0x7, 0))

    def chunk(tag: bytes, payload: bytes):
        buf.extend(tag + struct.pack('<I', len(payload)) + payload + bytes((-len(payload)) % 4))

    # Thread 0x101 in PID 0x10 ("GameMain")
    chunk(b'THRD', struct.pack('<II', 0x101, 0x10) + b'GameMain'.ljust(32, b'\0'))
    # App module + kernel module
    chunk(b'MODL', struct.pack('<4I', 0x10, 0x81000000, 0x10000, 5) + b'game'.ljust(28, b'\0'))
    chunk(b'MODL', struct.pack('<4I', perf_data.KERNEL_PID, 0x00100000, 0x20000, 5) + b'SceKernel'.ljust(28, b'\0'))
    # PMU config: 1 event (0x08 instructions)
    chunk(b'PMUC', struct.pack('<8I', 1, 0x08, 0, 0, 0, 0, 0, 0x7))
    # Wait object
    chunk(b'WOBJ', struct.pack('<IIi', 0x555, 1, 0) + b'VSyncSema'.ljust(32, b'\0'))
    # 3 samples: 2 contiguous user samples on core 0, then 1 syscall sample on core 0
    s1 = perf_data.P2PF_SAMPLE.pack(1000, 0x81000100, 0x101, 0x10, 0 | (1 << 2), 0, 0, 0)
    s2 = perf_data.P2PF_SAMPLE.pack(2000, 0x81000100, 0x101, 0x10, 0 | (2 << 2), 0, 0, 0)
    s3 = perf_data.P2PF_SAMPLE.pack(3000, 0x00100200, 0x101, 0x10, 0 | (3 << 2), 0x80000001, 0x81000302, 0x81000404)
    chunk(b'SMPL', s1 + s2 + s3)
    # 1 PMU reading tied to sample sequence 1 on core 0
    chunk(b'PMUS', perf_data.P2PF_PMU.pack(0 | (1 << 2), 4200, 0, 0, 0, 0, 0, 9900))
    # 1 wait record
    wait_size = perf_data.P2PF_WAIT.size
    wait_fields = [0] * (wait_size // 4)
    wait_fields[0], wait_fields[1], wait_fields[2], wait_fields[3], wait_fields[4] = 4000, 0x101, 8, 1, 0x555
    chunk(b'WAIT', struct.pack(f'<{len(wait_fields)}I', *wait_fields))
    chunk(b'END ', b'')
    path.write_bytes(bytes(buf))


def _make_sample_occam_xml(path: Path) -> None:
    tables = {
        'CpuCapture': [{
            'ExportSchemaVersion': 8, 'CaptureId': 1, 'CaptureTitle': 'demo.rzr',
            'PlatformName': 'PSP2', 'ClockRate': 1_000_000, 'CpuClockRate': 333_000_000,
            'GameProcessId': 0x100, 'KernelProcessId': 0,
        }],
        'FrameType': [{'FrameTypeId': 0, 'FrameTypeName': 'Flip'}],
        'Frame': [{'FrameId': 1, 'Start': 1000, 'Stop': 17667, 'FrameTypeId': 0}],
        'Process': [{'ProcessId': 0x100, 'ProcessName': 'DEMO00001', 'CpuCoreCount': 4}],
        'Thread': [{'ProcessThreadId': 1, 'ProcessId': 0x100, 'ThreadId': 0x40010003,
                    'ThreadName': 'MainThread', 'IsKernelIdle': False}],
        'ThreadIncident': [{'ThreadIncidentId': 0, 'ThreadIncidentName': 'Start'}],
        'ThreadBar': [
            {'ThreadBarId': 1, 'Start': 1000, 'Stop': 5000, 'ProcessThreadId': 1,
             'CpuCoreId': 0, 'StartThreadIncidentPriority': 160,
             'StartThreadIncidentId': 0, 'StopThreadIncidentId': 0},
            {'ThreadBarId': 2, 'Start': 5000, 'Stop': 9000, 'ProcessThreadId': 1,
             'CpuCoreId': 1, 'StartThreadIncidentPriority': 160,
             'StartThreadIncidentId': 0, 'StopThreadIncidentId': 0},
        ],
        'Syscall': [{'SyscallId': 7, 'SyscallName': 'sceDisplayWaitVblankStart'}],
        'SyscallBar': [{'SyscallBarId': 1, 'Start': 2000, 'Stop': 3000, 'ProcessThreadId': 1,
                        'SyscallId': 7, 'ReturnValue': 0}],
        'UserMarkerBar': [{'UserMarkerBarId': 1, 'Start': 1500, 'Stop': 4500,
                           'UserMarkerName': 'RenderFrame', 'ScheduledObjectTypeId': 3,
                           'ScheduledObjectId': 1, 'StackLevel': 0, 'CycleCount': 10000}],
        'ThreadPriorityChange': [{'ThreadPriorityChangeId': 1, 'ProcessThreadId': 1,
                                  'TimeStamp': 4000, 'OldPriority': 160, 'NewPriority': 128}],
        'Module': [{'ModuleId': 1, 'ModuleName': 'demo.elf', 'ModulePath': '/demo.elf',
                    'ModuleTime': 0, 'PrxName': 'demo', 'PrxVersion': 1}],
        'Function': [{'FunctionAddress': 0x81001000, 'ModuleId': 1, 'FunctionName': 'render_pass',
                      'FunctionSize': 0x200, 'SourceFileName': 'src/render.c'}],
        'FunctionSource': [{'FunctionSourceId': 1, 'FunctionAddress': 0x81001000,
                            'SourceFileName': 'src/render.c', 'LineNumber': 42, 'LineAddress': 0x81001010}],
        'HitCount': [{'Address': 0x81001014, 'HitCount': 500}],
        'WarningType': [{'WarningTypeId': 1, 'Name': 'High Load', 'Description': 'High CPU',
                         'Severity': 1, 'Threshold': 90, 'IsEnabled': True, 'HasThreshold': True}],
        'Warning': [{'WarningId': 1, 'WarningTypeId': 1, 'Description': 'Core 0 > 90%', 'Suggestion': 'Optimize'}],
    }
    with path.open('wb') as handle:
        occam.write_xml(tables, handle)


def _make_sample_events(path: Path) -> None:
    schema_xml = (
        '<events>'
        '<header id="0" eng="Header"><field id="1" name="time" eng="Time" /></header>'
        '<categories><field id="1" name="fs" eng="File Serving" /></categories>'
        '<types><field id="2" name="open" eng="OPEN" /></types>'
        '</events>'
    )
    doc = {
        'version': 1,
        'events': [
            {'title_id': '_TMSERVER_', 'target_id': 1, 'category': 1, 'type': 2,
             'timestamp_us': 10_000, 'duration_ms': 0, 'payload_hex': '0102'},
            {'title_id': '_TMSERVER_', 'target_id': 1, 'category': 1, 'type': 2,
             'timestamp_us': 25_000, 'duration_ms': 5, 'payload_hex': '0304'},
        ],
        'schemas': [{'title_id': '_TMSERVER_', 'key': 0, 'xml': schema_xml}],
    }
    path.write_bytes(event_capture.encode_capture(doc))


class OpenExporterTests(unittest.TestCase):
    def test_battery_monitor_plotjuggler_csv_handles_midnight_wrap_and_derived_units(self):
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / 'batt.psp2battery'
            csv_path = Path(tmp) / 'batt.csv'
            _make_sample_battery_xml(xml_path)
            cap = battery_monitor.inspect_capture(xml_path)
            count = battery_monitor.export_csv(cap, csv_path)
            self.assertEqual(count, 2)
            with csv_path.open(encoding='utf-8', newline='') as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 2)
            self.assertEqual(float(rows[0]['time_s']), 0.0)
            self.assertEqual(float(rows[1]['time_s']), 1.0)  # wrapped cleanly across midnight
            self.assertAlmostEqual(float(rows[0]['VDD_mA']), 100.0)
            self.assertAlmostEqual(float(rows[0]['VDD_V']), 1.1)
            self.assertAlmostEqual(float(rows[0]['VDD_mW']), 110.0)
            self.assertAlmostEqual(float(rows[0]['BoardTemp_°C']), 30.0)
            self.assertAlmostEqual(float(rows[0]['BATTERY_TEMP_K']), 300.0)
            self.assertAlmostEqual(float(rows[0]['BATTERY_TEMP_C']), 26.85)
            self.assertEqual(int(rows[1]['BATTERY_SOC_%']), 94)

    def test_geometry_encode_glb_builds_valid_gltf2_binary(self):
        primitives = [
            {'kind': 'triangle', 'instance_index': 0, 'index_offset': 0,
             'vertex_indices': [0, 1, 2], 'degenerate': False},
        ]
        verts = {0: (0.0, 0.0, 0.0), 1: (1.0, 0.0, 0.0), 2: (0.0, 2.0, -1.0)}
        colors = {0: (1.0, 0.0, 0.0, 1.0), 1: (0.0, 1.0, 0.0, 1.0), 2: (0.0, 0.0, 1.0, 1.0)}
        uvs = {0: (0.0, 0.0), 1: (1.0, 0.0), 2: (0.0, 1.0)}
        normals = {0: (0.0, 0.0, 1.0), 1: (0.0, 0.0, 1.0), 2: (0.0, 0.0, 1.0)}

        positions, indices_by_mode, extras = geometry.mesh_buffers(
            primitives, lambda _i, v: verts[v],
            color=lambda _i, v: colors[v], texcoord=lambda _i, v: uvs[v], normal=lambda _i, v: normals[v],
        )
        glb = geometry.encode_glb([
            {'name': 'job_0_draw_0', 'positions': positions, 'indices_by_mode': indices_by_mode, 'extras': extras},
            {'name': 'job_0_draw_1', 'positions': positions, 'indices_by_mode': {1: [0, 1, 1, 2]}, 'extras': {}},
        ])
        magic, version, total_len = struct.unpack_from('<4sII', glb, 0)
        self.assertEqual((magic, version, total_len), (b'glTF', 2, len(glb)))
        json_len, json_type = struct.unpack_from('<II', glb, 12)
        self.assertEqual(json_type, 0x4E4F534A)
        self.assertEqual(json_len % 4, 0)
        doc = json.loads(glb[20:20 + json_len].decode('utf-8'))
        bin_len, bin_type = struct.unpack_from('<II', glb, 20 + json_len)
        self.assertEqual(bin_type, 0x004E4942)
        self.assertEqual(bin_len % 4, 0)
        self.assertEqual(doc['asset']['version'], '2.0')
        self.assertEqual(len(doc['meshes']), 2)
        self.assertEqual(len(doc['nodes']), 2)
        self.assertEqual(doc['materials'][0]['doubleSided'], True)
        prim0 = doc['meshes'][0]['primitives'][0]
        self.assertEqual(prim0['mode'], 4)
        self.assertEqual(set(prim0['attributes'].keys()), {'POSITION', 'NORMAL', 'TEXCOORD_0', 'COLOR_0'})
        pos_acc = doc['accessors'][prim0['attributes']['POSITION']]
        self.assertEqual(pos_acc['min'], [0.0, 0.0, -1.0])
        self.assertEqual(pos_acc['max'], [1.0, 2.0, 0.0])
        self.assertEqual(doc['meshes'][1]['primitives'][0]['mode'], 1)

    def test_unified_pftrace_merges_cpu_gpu_p2pf_battery_and_events(self):
        from test_gpu_trace import activity, fixture as rzlv_fixture, native_context
        from test_metrics import setup_group
        from test_pa import counted

        with tempfile.TemporaryDirectory() as tmp:
            cpu_xml = Path(tmp) / 'cpu.xml'
            gpu_rzlv = Path(tmp) / 'gpu.rzlv'
            p2pf_path = Path(tmp) / 'sys.p2pf'
            batt_path = Path(tmp) / 'batt.psp2battery'
            ev_path = Path(tmp) / 'ev.psp2event'
            out_path = Path(tmp) / 'unified.pftrace'
            _make_sample_occam_xml(cpu_xml)
            cfg, _packets, decoder = setup_group(0)
            entries = [
                *native_context(998, 7),
                *counted(1000 * 333, activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 3330)),
                *counted(1010 * 333, activity(decoder, 'PERF_OVERVIEW_0_PERF_TA_PROCESSING', 1665)),
            ]
            gpu_rzlv.write_bytes(rzlv_fixture(cfg, entries))
            _make_sample_p2pf(p2pf_path)
            _make_sample_battery_xml(batt_path)
            _make_sample_events(ev_path)

            buf = StringIO()
            with redirect_stdout(buf):
                rc = pftrace_export.main([
                    str(cpu_xml), str(gpu_rzlv), str(p2pf_path), str(batt_path), str(ev_path), '-o', str(out_path),
                ])
            self.assertEqual(rc, 0)
            summary = json.loads(buf.getvalue())
            self.assertEqual({s['kind'] for s in summary['sources']},
                             {'cpu_rzr', 'gpu_rzlv', 'p2pf', 'battery', 'events'})
            self.assertGreater(summary['tracks'], 20)
            self.assertGreater(summary['events'], 35)

            # Decode raw Trace -> TracePacket wire format and verify ordering & invariants.
            raw = out_path.read_bytes()
            packets = pftrace_export.decode_proto_fields(raw)
            self.assertTrue(all(fnum == 1 and wtype == 2 for fnum, wtype, _ in packets))

            seen_event = False
            descriptor_uuids = set()
            timestamps = []
            event_types = set()
            has_callstack = False
            for _, _, pkt_bytes in packets:
                fields = dict((fnum, val) for fnum, _, val in pftrace_export.decode_proto_fields(pkt_bytes))
                if 60 in fields:  # track_descriptor
                    self.assertFalse(seen_event, 'TrackDescriptor must precede TrackEvent')
                    td_fields = dict((fnum, val) for fnum, _, val in pftrace_export.decode_proto_fields(fields[60]))
                    descriptor_uuids.add(td_fields[1])
                if 11 in fields:  # track_event
                    seen_event = True
                    timestamps.append(fields[8])
                    te_fields = pftrace_export.decode_proto_fields(fields[11])
                    te_map = {fnum: val for fnum, _, val in te_fields}
                    self.assertIn(te_map[11], descriptor_uuids)
                    event_types.add(te_map[9])
                    if 55 in te_map:
                        has_callstack = True
            self.assertEqual(timestamps, sorted(timestamps))
            self.assertTrue({1, 2, 3, 4} <= event_types)  # BEGIN, END, INSTANT, COUNTER all present
            self.assertTrue(has_callstack)

    def test_flamegraph_exporter_writes_valid_speedscope_and_firefox_for_rzr_p2pf_and_dtrace(self):
        with tempfile.TemporaryDirectory() as tmp:
            cpu_xml = Path(tmp) / 'cpu.xml'
            p2pf_path = Path(tmp) / 'sys.p2pf'
            dtrace_path = Path(tmp) / 'cfi.samples'
            stacks_path = Path(tmp) / 'cfi.stacks.jsonl'
            threads_path = Path(tmp) / 'threads.txt'
            _make_sample_occam_xml(cpu_xml)
            _make_sample_p2pf(p2pf_path)
            dtrace_path.write_text(
                'cpu timestamp upc kpc tid pid\n'
                '0 1000000 0x81001010 0 0x40010003 0x100\n'
                '0 2000000 0x81001020 0x00100040 0x40010003 0x100\n',
                encoding='utf-8',
            )
            stacks_path.write_text(
                json.dumps({'sample_index': 0, 'frames': [0x81001010, 0x81000504]}) + '\n'
                + json.dumps({'sample_index': 1, 'frames': [0x81001020, 0x81000504]}) + '\n',
                encoding='utf-8',
            )
            threads_path.write_text('40010003 RenderThread\n', encoding='utf-8')

            for label, extra_args in (
                ('rzr', [str(cpu_xml)]),
                ('p2pf', [str(p2pf_path)]),
                ('dtrace', [str(dtrace_path), '--threads', str(threads_path)]),
            ):
                with self.subTest(source=label):
                    ss_out = Path(tmp) / f'{label}.speedscope.json'
                    ff_out = Path(tmp) / f'{label}.firefox.json.gz'
                    buf = StringIO()
                    with redirect_stdout(buf):
                        rc = flamegraph_export.main([
                            *extra_args, '--speedscope', str(ss_out), '--firefox', str(ff_out),
                        ])
                    self.assertEqual(rc, 0)
                    ss = json.loads(ss_out.read_text(encoding='utf-8'))
                    self.assertEqual(ss['version'], '0.0.1')
                    self.assertGreater(len(ss['shared']['frames']), 0)
                    self.assertGreater(len(ss['profiles']), 0)
                    for prof in ss['profiles']:
                        if prof['type'] == 'sampled':
                            self.assertEqual(len(prof['samples']), len(prof['weights']))
                        else:
                            times = [ev['at'] for ev in prof['events']]
                            self.assertEqual(times, sorted(times))

                    with gzip.open(ff_out, 'rb') as gz:
                        ff = json.loads(gz.read().decode('utf-8'))
                    self.assertEqual(ff['meta']['preprocessedProfileVersion'], 79)
                    self.assertGreater(len(ff['threads']), 0)
                    st = ff['shared']['stackTable']
                    self.assertEqual(len(st['frame']), st['length'])
                    self.assertEqual(len(st['prefixOffset']), st['length'])
                    self.assertTrue(all(off >= 0 for off in st['prefixOffset']))
                    if label == 'rzr':
                        # Mode-6 HitCount profile comes first with symbol + source line!
                        self.assertEqual(ss['profiles'][0]['name'], 'Function Sampling (PC Hits)')
                        names = [f['name'] for f in ss['shared']['frames']]
                        self.assertIn('render_pass', names)
                    if label == 'dtrace':
                        self.assertIn('RenderThread', ss['profiles'][0]['name'])


if __name__ == '__main__':
    unittest.main()
