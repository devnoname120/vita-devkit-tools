"""Run the offline examples from the performance guides on synthetic captures."""

import json
from hashlib import sha256
import os
from pathlib import Path
import re
import shlex
import struct
from string import Template
import subprocess
import sys
import tempfile
import unittest

from test_open_exporters import REPO_ROOT, _make_sample_occam_xml, occam, perf_data
from test_gpu_trace import activity, counted, fixture, native_context, setup_group
from test_pa import block
from pc_samples import ASYNC
from runtime_maps import bind_capture
from rzlv import encoded_record


def snippets(document, language):
    text = (REPO_ROOT / 'docs' / document).read_text(encoding='utf-8')
    return re.findall(r'^```' + language + r'\n(.*?)^```$', text, re.MULTILINE | re.DOTALL)


def cpu_inputs(root):
    _make_sample_occam_xml(root / 'samples.xml')
    tables = occam.read_xml(root / 'samples.xml')
    tables['FrameType'] = [dict(FrameTypeId=1, FrameTypeName='GPU Flip')]
    # The selected syscall spans 2500..3000, but only 2500..2700 was scheduled.
    tables['ThreadBar'][0]['Stop'] = 2700
    for name, clock, stops in [('cpu', 1000000, [1500, 6500, 9000]),
                               ('baseline', 1000000, [1500, 6500, 9000]),
                               ('candidate', 2000000, [3000, 10000, 15000])]:
        tables['CpuCapture'][0]['ClockRate'] = clock
        tables['Frame'] = [dict(FrameId=i, FrameTypeId=1, Start=a, Stop=b)
                           for i, (a, b) in enumerate(zip([0] + stops, stops), 1)]
        with (root / (name + '.xml')).open('wb') as stream:
            occam.write_xml(tables, stream)

    # PAMP scheduling records on core 2 with a 10-tick run.
    master = (1 << 28) | (6 << 24) | (3 << 16)
    entries = []
    for start, opcode in ((100, 2), (110, 3)):
        for i, word in enumerate((opcode << 24 | 12 << 16 | 0x2000, 0x100, 0x40010003)):
            entries.append((0x7f00, struct.pack('<4I', start + i, 0, master, word)))
    (root / 'data.raw').write_bytes(block(0, entries))


def sampler_inputs(root):
    data = struct.pack('<4sIIII12x', b'P2PF', 1, 1000, 3, 0)
    data += encoded_record(b'THRD', struct.pack('<II32s', 9, 7, b'GameMain'))
    # Two cores per round, requested 1 kHz, achieved 500 Hz. Cross a low-word wrap.
    times = [0xffffffff - 999, 1000, 3000]
    data += encoded_record(b'SMPL', b''.join(
        perf_data.P2PF_SAMPLE.pack(t, 0x81000100, 9 + core, 7, seq << 2 | core, 0, 0, 0)
        for seq, t in enumerate(times) for core in (0, 1)))
    end = encoded_record(b'END ', bytes(4))
    (root / 'sys.p2pf').write_bytes(data + end)
    pmu = encoded_record(b'PMUC', struct.pack('<8I', 1, 3, 0, 0, 0, 0, 0, 1))
    pmu += encoded_record(b'PMUS', b''.join(
        perf_data.P2PF_PMU.pack(i << 2, 20 + i, 0, 0, 0, 0, 0, 300 + i * 100) for i in range(3)))
    (root / 'pmu.p2pf').write_bytes(data + pmu + end)
    wait = encoded_record(b'WAIT', perf_data.P2PF_WAIT.pack(3000, 9, 8, 0x20, 55, *([0] * 11)))
    wait += encoded_record(b'WOBJ', struct.pack('<IIi32s', 55, 0x20, 0, b'FrameReady'))
    wait += encoded_record(b'WDRP', struct.pack('<II', 0, 1))
    (root / 'waits.p2pf').write_bytes(data + wait + end)


def gpu_input(path, *, full=True):
    config, _, decoder = setup_group(0)
    entries = []
    for i in range(3 if full else 1):
        start = 1000 + i * 14
        entries += native_context(start - 1, 7 + i, fragment=True)
        for dt, cycles in ((0, 3330), (10, 666)):
            signal = activity(decoder, 'PERF_OVERVIEW_0_PERF_3D_PROCESSING', cycles)
            entries += counted((start + dt) * 333, signal)
    if full:
        entries.append((0x7f00, struct.pack('<IH4xBBI', 1040 * 333, 0, 0, 0x13, 0x11000005)))
    path.write_bytes(fixture(config, entries))


def arm_elf(kind, base, name):
    """One executable PT_LOAD and one sized ARM function, without a cross compiler."""
    labels = b'\0.text\0.symtab\0.strtab\0.shstrtab\0'
    strings = b'\0' + name + b'\0'
    symbols = bytes(16) + struct.pack('<IIIBBH', 1, base, 32, 0x12, 0, 1)
    header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\1\1\1', kind, 40, 1, base,
                         52, 256, 0, 52, 32, 1, 40, 5, 4)
    segment = struct.pack('<8I', 1, 96, base, base, 32, 32, 5, 4)
    sections = [
        (labels.index(b'.text'), 1, 6, base, 96, 32, 0, 0, 4, 0),
        (labels.index(b'.symtab'), 2, 0, 0, 128, len(symbols), 3, 1, 4, 16),
        (labels.index(b'.strtab'), 3, 0, 0, 160, len(strings), 0, 0, 1, 0),
        (labels.index(b'.shstrtab'), 3, 0, 0, 160 + len(strings), len(labels), 0, 0, 1, 0),
    ]
    data = (header + segment).ljust(128, b'\0') + symbols + strings + labels
    return data.ljust(256, b'\0') + bytes(40) + b''.join(struct.pack('<10I', *row) for row in sections)


def arm_macho():
    """Linked at 0x4000, executed at 0x2000 in the example."""
    text = 0x4000
    names = b'\0ios_guest\0'
    symbol = struct.pack('<IBBHI', 1, 0x0f, 1, 0, text)
    offset = 28 + 124 + 24
    commands = (struct.pack('<II16s8I', 1, 124, b'__TEXT', text, 32, offset, 32, 5, 5, 1, 0)
                + struct.pack('<16s16s9I', b'__text', b'__TEXT', text, 32, offset, 2, 0, 0, 0x80000000, 0, 0)
                + struct.pack('<6I', 2, 24, offset + 32, 1, offset + 32 + len(symbol), len(names)))
    header = struct.pack('<7I', 0xfeedface, 12, 9, 2, 2, len(commands), 0)
    return header + commands + bytes(32) + symbol + names


def guest_inputs(root, kind):
    """The manifest deliberately contains just the loader, while both images have hits."""
    pid, loader, guest = 0x10009, 0x81000000, 0x2000 if kind == 'macho' else 0x98002000
    (root / 'loader.elf').write_bytes(arm_elf(2, loader, b'loader'))
    filename = 'Game executable' if kind == 'macho' else 'libgame.so'
    (root / filename).write_bytes(arm_macho() if kind == 'macho' else arm_elf(3, 0x2000, b'so_guest'))

    def sample(pc):
        frame = bytearray(16)
        frame[0] = 3  # CoreSight source 1
        for i, value in enumerate(ASYNC + struct.pack('<BIB', 8, pc | 1, 0x20), 1):
            frame[i] = value
            if i % 2 == 0:
                frame[i] &= 0xfe
                frame[15] |= (value & 1) << (i // 2)
        return 0x1000, bytes(frame)

    (root / 'pc.raw').write_bytes(block(0, [sample(loader), sample(guest + 16)]))
    maps = root / 'pc-maps'
    maps.mkdir()
    text = bytes(32)
    (maps / 'text.bin').write_bytes(text)
    region = dict(module='loader', address=loader, bytes=len(text), file='text.bin',
                  sha256=sha256(text).hexdigest())
    with (root / 'pc.raw').open('rb') as stream:
        bind_capture(maps, dict(pid=pid, executable=[region]), stream)
    # Include a Thumb PC, the exclusive upper bound, another PID and an unavailable PC.
    rows = [(loader, pid), (guest + 17, pid), (guest + 32, pid), (guest, pid + 1), (0xffffffff, pid)]
    samples = b''.join(perf_data.P2PF_SAMPLE.pack(i * 1000, pc, 9, owner, i << 2, 0, 0, 0)
                       for i, (pc, owner) in enumerate(rows))
    (root / 'sys.p2pf').write_bytes(struct.pack('<4sIIII12x', b'P2PF', 1, 1000, 1, 0)
                                    + encoded_record(b'SMPL', samples) + encoded_record(b'END ', bytes(4)))
    return dict(PID=hex(pid), LOADER='loader.elf', LOADER_TEXT=hex(loader),
                GUEST=filename, GUEST_TEXT=hex(guest), GUEST_FORMAT=kind)


class PerformanceDocsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def python(self, code, *args, success=True, env=None):
        proc = subprocess.run([sys.executable, '-B', '-c', code, *args], cwd=self.root,
                              env=dict(os.environ, TOOLS=str(REPO_ROOT), PYTHONPATH=str(REPO_ROOT), **(env or {})),
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode == 0, success, (args, proc.stderr))
        return proc

    def command(self, line, *, success=True):
        # Exercise the installed command's dispatcher without a shell or PATH dependency.
        command, *args = shlex.split(line)
        self.assertEqual(command, 'vita-analyze')
        self.assertIn(args[0], ('occam', 'cpu-trace', 'pmu', 'waits', 'flamegraph', 'rzlv',
                                'rzr-write', 'rzr', 'pc-samples'))
        output = None
        if '>' in args:
            self.assertEqual(args[-2], '>')
            self.assertEqual(Path(args[-1]).name, args[-1])
            output = self.root / args[-1]
            args = args[:-2]
        proc = self.python('from vita_devkit_tools.cli import main_analyze; main_analyze()',
                           *args, success=success)
        if output is not None:
            output.write_text(proc.stdout, encoding='utf-8')
        return proc

    def read(self, name):
        return json.loads((self.root / name).read_text(encoding='utf-8'))

    def test_devkit_pipeline_options_without_opening_usb(self):
        # Only ask for help. Never run the live capture pipeline in CI.
        pipeline, = snippets('performance-cookbook.md', 'bash')
        sampling, pft = snippets('guest-profiling.md', 'bash')
        for line in (pipeline + sampling + pft).replace('\\\n', ' ').splitlines():
            binary, verb, *args = shlex.split(line)
            entry = {'vita-devkit': 'main', 'vita-analyze': 'main_analyze'}[binary]
            help_text = self.python(f'from vita_devkit_tools.cli import {entry}; {entry}()',
                                    verb, '--help').stdout
            for option in args:
                if option.startswith('--'):
                    self.assertIn(option, help_text, line)

    def check_guest(self, kind, *, omit=False, wrong_base=False):
        variables = guest_inputs(self.root, kind)
        macho, elf, verify = snippets('guest-profiling.md', 'sh')
        writer = macho if kind == 'macho' else elf
        if omit:
            writer = writer.rsplit(' --macho ' if kind == 'macho' else ' --elf ', 1)[0]
        if wrong_base:
            variables['GUEST_TEXT'] = '0x98000000'  # load bias, missing the executable's 0x2000
        self.command(Template(writer.replace('\\\n', ' ')).substitute(variables))
        for line in verify.splitlines():
            self.command(line)
        audit, p2pf = snippets('guest-profiling.md', 'python')
        result = json.loads(self.python(audit).stdout)
        self.assertEqual(result['ambiguous'], 0)
        mapped = not (omit or wrong_base)
        self.assertEqual(result['unmapped'], int(not mapped))
        self.assertEqual({row['name']: row['hits'] for row in result['images']},
                         {'loader.elf': 1} if omit else {'loader.elf': 1, variables['GUEST']: int(mapped)})
        ranking = self.read('ranked.json')['function_ranking']
        self.assertEqual(ranking['total_sample_hits'], 2)
        expected = {'loader': (0x81000000, 1)}
        if mapped:
            expected['ios_guest' if kind == 'macho' else 'so_guest'] = (int(variables['GUEST_TEXT'], 0), 1)
        self.assertEqual({f['FunctionName']: (f['FunctionAddress'], f['HitCount'])
                          for f in ranking['functions']}, expected)
        counts = json.loads(self.python(p2pf, env=variables).stdout)
        self.assertEqual((counts['valid_pid_samples'], counts['guest_range_samples']), (3, int(not wrong_base)))
        if not wrong_base:
            self.assertEqual(counts['top'][0]['pc'], hex(int(variables['GUEST_TEXT'], 0) + 16))

    def test_macho_guest_runbook(self):
        self.check_guest('macho')

    def test_shared_elf_guest_runbook(self):
        self.check_guest('elf')

    def test_loader_only_archive_can_silently_omit_guest_symbols(self):
        self.check_guest('macho', omit=True)

    def test_shared_library_load_bias_is_not_its_text_base(self):
        self.check_guest('elf', wrong_base=True)

    def test_cookbook_and_reader_examples(self):
        cpu_inputs(self.root)
        sampler_inputs(self.root)
        gpu_input(self.root / 'gpu.rzlv')
        for section in snippets('performance-cookbook.md', 'sh'):
            for line in section.strip().splitlines():
                with self.subTest(command=line):
                    self.command(line)

        frames, = self.read('summary.json')['cpu']['frames']
        self.assertEqual(frames['longest'][0]['id'], 2)
        self.assertEqual(frames['nearest_to_mean']['id'], 3)
        self.assertEqual(self.read('slow.json')['cpu']['threads'][0]['scheduled_ticks'], 2700)
        self.assertEqual(self.read('control.json')['cpu']['threads'][0]['scheduled_ticks'], 2500)
        self.assertEqual(self.read('slow.json')['cpu']['syscalls']['by_runtime'][0]['duration_ticks'], 1000)
        self.assertEqual([p['cpu_core_id'] for p in self.read('runs.json')['thread_plot']['points']], [0, 1])
        self.assertEqual(self.read('markers.json')['marker_search']['matches'][0]['UserMarkerName'], 'RenderFrame')
        call, = self.read('calls.json')['syscall_search']['matches']
        self.assertEqual((call['selected_start_ticks'], call['selected_stop_ticks']), (2500, 3000))
        self.assertEqual(self.read('event-summary.json')['event_counts']['scheduled'], 1)
        rows = [json.loads(line) for line in (self.root / 'events.jsonl').read_text().splitlines()]
        self.assertTrue(any(r['kind'] == 'scheduled' and r['epoch'] == 0 for r in rows))
        self.assertEqual(self.read('hot.json')['function_ranking']['functions'][0]['HitCount'], 500)
        self.assertEqual(self.read('samples.json')['total_samples'], 6)
        self.assertIn('2 periods credited', (self.root / 'pmu.txt').read_text())
        for name in ('waits.txt', 'main-waits.txt'):
            self.assertIn('FrameReady', (self.root / name).read_text())
        self.assertTrue(self.read('gpu-summary.json')['busyness']['available'])
        self.assertEqual(self.read('frames.json')['processes'][0]['longest']['frame'], 8)
        self.assertEqual(self.read('scenes.json')['scenes'][0]['phases'][0]['stage'], '3D')
        self.assertEqual(self.read('display.json')['events'][0]['vcount'], 5)

        comparison, = snippets('performance-cookbook.md', 'python')
        result = json.loads(self.python(comparison).stdout)
        self.assertAlmostEqual(result['mean_delta_ms'], -0.5)
        prelude, rate, window, gpu, _ = snippets('analysis-api.md', 'python')
        stats = json.loads(self.python(prelude + rate).stdout)
        self.assertEqual((stats['requested_hz'], stats['observed_hz'], stats['rounds']), (1000, 500, 3))
        overlap, = json.loads(self.python(prelude + window).stdout)['calls']
        self.assertEqual((overlap['elapsed_ticks'], overlap['observed_scheduled_ticks']), (500, 200))
        self.assertAlmostEqual(json.loads(self.python(prelude + gpu).stdout)['busy_pct'], 75)

    def test_title_pacing_example_keeps_gaps_and_input_age_separate(self):
        prelude, *_, pacing = snippets('analysis-api.md', 'python')
        path = self.root / 'flips.jsonl'
        rows = [
            dict(segment=1, shown=1, flip_us=50000, game_us=0, input_us=0),
            dict(segment=1, shown=2, flip_us=66667, game_us=10000),
            dict(segment=1, shown=4, flip_us=100000, game_us=50000, input_us=40000),
            dict(segment=2, shown=5, flip_us=200000, game_us=0, input_us=None),
            dict(segment=2, shown=6, flip_us=216667, game_us=16667),
        ]
        path.write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
        report = json.loads(self.python(prelude + pacing).stdout)
        self.assertEqual(report['pacing_error'], dict(count=2, mean_us=3333.5, max_us=6667))
        self.assertEqual(report['input_to_flip'], dict(count=2, mean_us=55000, max_us=60000))
        path.write_text(json.dumps(dict(rows[0], input_us=50001)), encoding='utf-8')
        self.assertIn('Input follows flip', self.python(prelude + pacing, success=False).stderr)

    def test_dummy_sync_does_not_prevent_time_range_analysis(self):
        cpu_inputs(self.root)
        path = self.root / 'cpu.xml'
        tables = occam.read_xml(path)
        tables['FrameType'] = [dict(FrameTypeId=3, FrameTypeName='Dummy Sync')]
        tables['Frame'] = [dict(FrameId=1, FrameTypeId=3, Start=0, Stop=9000)]
        with path.open('wb') as stream:
            occam.write_xml(tables, stream)
        result = self.command('vita-analyze occam cpu.xml --summary --range 1500:6500')
        report = json.loads(result.stdout)
        self.assertEqual(report['rows']['Frame'], 1)
        self.assertEqual(report['cpu']['frames'], [])
        self.assertEqual(report['cpu']['syscalls']['calls'], 1)

    def test_complete_gpu_capture_can_lack_frames_and_display_events(self):
        gpu_input(self.root / 'gpu.rzlv', full=False)
        summary = self.command('vita-analyze rzlv gpu.rzlv')
        self.assertTrue(json.loads(summary.stdout)['trace_complete'])
        for flag, reason in [('--cpu-events', 'No native libgxm or display bookmarks'),
                             ('--frame-overview', 'No complete GPU frame')]:
            proc = self.command(f'vita-analyze rzlv gpu.rzlv {flag} missing.json', success=False)
            self.assertIn(reason, proc.stderr)
            self.assertFalse((self.root / 'missing.json').exists())
