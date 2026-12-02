from collections import Counter, defaultdict
from contextlib import closing
import io
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from xml.etree import ElementTree
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cpu_archive import CODE_ARM, CODE_DATA, CODE_THUMB, read_footer, saved_executable
from cpu_markers import ult_wait_intervals
from cpu_trace import Deframer, Events, decode
from geometry import decode_vertex_output
from heatmap import export_heatmaps, PDS_TILE
from metrics import CATALOG
import occam
import pamp
from pamp import HEADER, Pamp, STREAM
from pft import (ASYNC, ActiveFragment, ArchivedCalls, CallProfile, Calls, ClockRequest, Invocation, PaEndpoint,
                 ScheduledCalls, ScheduledInterruption, WaypointCycles, archived_irq_reentry_offsets, captured_thumb_tail_target,
                 decode as decode_pft, decode_packets, image_symbols, packed_packet_elements, timestamp_ticks,
                 verify_irq_reentry_ranges, verify_kernel_sync_aliases, verify_ptm_source, verify_raw_syscall_veneer)
from pft_fiber import FiberRun, Fibers, SuspendedFiber, UltEntries
from pft_raw_clock import RawPaCompanion
from pft_stock_callgraph import Frame, StockCallgraph
from pft_stock_clock import StockPaSlice
from rep import NULL_ADDRESS, ReplayImage, read_rep, replace_usse
from rep_compile import ReplayScene, compile_replay
from replay import Replay, disconnect_replay, draw_selection, launch_replay, main as replay_main, tracked_draw_mask
from rzr import Document
from rzr_write import (Executable, PftEpoch, PftSlice, archived_threads, cpu_document,
                       include_runtime_maps, index_runtime_instructions, rebase_slice_clock, thread_event, timeline)
from runtime_maps import MEMORY_CHUNK, bind_capture, capture_modules, load_maps, publish_maps
from sgx_api import api_view, indexed_call, state_calls
from sgx_capture import Capture, color_surface, decode_section
from sgx_color import color_surface_png
from sgx_pds import (bc_block, decode_mte_field, describe_texture, packed_float_sample, texture_png,
                     vertex_attributes)
from sgx_uniforms import CapturedUniforms
from sgx_vertices import attribute_format, vertex_elements
from sgx_yuv import csc_matrix
from target import (ABI, CPU_CAPTURE_ACTIVE_GETTER, CPU_HUD_ALL_EXPORT, CPU_HUD_ALL_SETTER,
                    CPU_HUD_BUFFER_EXPORT, CPU_HUD_BUFFER_SETTER, CPU_HUD_GRAPH_ACCESSORS, CPU_HUD_GRAPH_LINKS,
                    CPU_HUD_DEFAULT_OFFSET, CPU_HUD_FILTER_BODY, CPU_HUD_FILTER_SIZE,
                    CPU_HUD_THREAD_EXPORT, CPU_HUD_THREAD_SETTER, Debugger,
                    HUD_BUFFER_HISTORY_APPEND, HUD_BUFFER_WIDGET_LINK, HUD_GPU_JOBS_LINK, HUD_GPU_JOBS_SWAP,
                    HUD_DISPLAY_STORE, HUD_FRAMES_STORE, HUD_MODE_LOAD,
                    HUD_TRACE_BUFFER_VIEW, HUD_TRACE_SIZE_CHECK, HUD_TRACE_SIZE_THUNK, capture_output,
                    configure_hud, main as razor_target_main)


class QueuePipe:
    timeout = 1

    def __init__(self, replies):
        self.replies = iter(replies)
        self.sent = []

    def send(self, payload):
        self.sent.append(payload)

    def receive(self, deadline):
        return next(self.replies)


def dbgp_reply(group, opcode, payload=b'', result=0):
    return struct.pack('<BBBBHHI', 1, group, opcode, 0, 0, 0, result) + payload


def pa_block(sequence, tags, payload):
    tags = tags + [0] * (7 - len(tags))
    return struct.pack('<8H', sequence, *tags) + payload.ljust(112, b'\0')


def scheduler_block(sequence, core, tick, opcode, pid, tid):
    master = (1 << 28) | (6 << 24) | ((core + 1) << 16)
    words = (opcode << 24 | 12 << 16 | 0x2000, pid, tid)
    payload = b''.join(struct.pack('<4I', tick + index, 0, master, value)
                       for index, value in enumerate(words))
    return pa_block(sequence, [0x7f00] * len(words), payload)


class NativeWorkflows(unittest.TestCase):
    def test_gpu_hud_job_widget_decodes_its_completed_buffer(self):
        text, state, widget = 0x81000000, 0x82000000, 0x82100000
        first, second = 0x82300000, 0x82400000
        job = bytearray(72)
        struct.pack_into('<HHIQQBbHI', job, 0, 72, 0, 0, 100, 120, 3, 2, 5, 1)
        struct.pack_into('<I', job, 64, 0x10006)
        parameter = struct.pack('<HHIQIBBH', 24, 1, 0, 110, 2048, 1, 1, 0)
        regions = {text + 0x2430: HUD_MODE_LOAD, text + 0x2346: HUD_GPU_JOBS_LINK,
                   text + 0x66ec: HUD_GPU_JOBS_SWAP, state + 0xbc: struct.pack('<I', 4),
                   state + 0x90: struct.pack('<I', 0x10), state + 0x120: struct.pack('<I', widget),
                   widget + 0xc0c70: struct.pack('<II', 4, 0), first: bytes(job + parameter).ljust(144, b'\0')}
        result_at = widget + 0xc0c9c
        regions[result_at] = struct.pack('<7IQQII', first, second, 0, first, 2, 0, 1 << 20, 99, 135, 0, 0)
        debugger = object.__new__(Debugger)
        debugger._hud_state = Mock(return_value=(text, state))

        def read(address, size):
            self.assertEqual(size, len(regions[address]))
            return regions[address]

        debugger.read = read
        data = debugger.hud_gpu_jobs()
        self.assertEqual((data['vertex_lanes'], data['fragment_lanes'], data['firmware_lanes']), (4, 4, 0))
        job, parameter = data['entries']
        self.assertEqual((job['core'], job['scene'], job['frame'], job['pid']), (2, 5, 1, 0x10006))
        self.assertEqual((parameter['time_us'], parameter['peak_bytes']), (110, 2048))
        self.assertTrue(parameter['partial_render'] and parameter['vertex_paused'])
        regions[result_at] = struct.pack('<7IQQII', first, second, 0, 0x82500000, 2, 0, 1 << 20, 99, 135, 0, 0)
        with self.assertRaisesRegex(ValueError, 'Invalid native Razor HUD GPU Jobs buffer'):
            debugger.hud_gpu_jobs()

    def test_razor_capture_device_path_keeps_host_output_distinct(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.assertEqual(capture_output(root, 'host0:frame.sgx', '.sgx'),
                             (root / 'frame.sgx', 'host0:/frame.sgx'))
            self.assertEqual(capture_output(None, 'ux0:data/frame.sgx', '.sgx'),
                             (None, 'ux0:/data/frame.sgx'))
            for name in ('ux0:/../frame.sgx', 'ux0://data/frame.sgx', 'ux0:/data/frame.sgx\n',
                         'ux0:/data/frame.pmon', 'ux0:/app0:frame.sgx', 'host0:/../frame.sgx', ':/frame.sgx'):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    capture_output(root, name, '.sgx')

    def test_razor_device_snapshot_sends_the_path_without_a_host_wait(self):
        debugger = Mock()
        debugger.stopped.return_value.__enter__ = Mock(return_value=True)
        debugger.stopped.return_value.__exit__ = Mock(return_value=False)
        argv = ['target.py', '--socket', '/tmp/razor.sock', '--pid', '0x10006', 'capture', 'ux0:/data/frame.sgx']
        with (patch.object(sys, 'argv', argv), patch('target.Pipe'), patch('target.Debugger', return_value=debugger),
              patch('target.wait_for_capture') as wait, patch('sys.stdout', new_callable=io.StringIO) as printed):
            razor_target_main()
        debugger.trigger.assert_called_once_with('capture', 1, 'ux0:/data/frame.sgx')
        wait.assert_not_called()
        self.assertIn('ux0:/data/frame.sgx', printed.getvalue())

    def test_razor_device_pmon_configuration_uses_the_native_path(self):
        with tempfile.TemporaryDirectory() as directory:
            argv = ['target.py', '--host0', directory, 'configure', 'ux0:data/gpu.pmon',
                    '--frame', '12', '--filename-count', '3']
            with patch.object(sys, 'argv', argv), patch('sys.stdout', new_callable=io.StringIO):
                razor_target_main()
            self.assertEqual(set(Path(directory).iterdir()), {Path(directory) / 'hud_settings.ini'})
            settings = (Path(directory) / 'hud_settings.ini').read_text()
            self.assertIn('TRACE_FILENAME=ux0:/data/gpu.pmon\n', settings)
            self.assertIn('TRACE_FILENAME_COUNT_LEN=3\n', settings)

    def test_irq_continuation_pairs_the_preceding_executed_return(self):
        for branch_target in (0x2004, 0x2200):
            with self.subTest(branch_target=branch_target):
                output = io.StringIO()
                calls = Calls(output)
                clock = WaypointCycles('gray')
                clock.feed('cycle', (4, 25, 1, branch_target))
                clock.feed('cycle_exception', (7, 6))
                calls.cycle_index = clock
                calls.segment = 0
                calls.feed('range', (0, 0x1000, 0x1004, 1, 1, 1, 4, 1, 0x2000))
                calls.feed('range', (2, 0x2000, 0x2004, 1, 1, 1, 4, 1, 0x3000))
                calls.feed('range', (4, 0x3000, 0x3036, 26, 4, 1, 2, 25, -1))
                calls.feed('boundary', (7, 9, 0x2004, 14))
                returns = [row for row in map(json.loads, output.getvalue().splitlines())
                           if row['kind'] == 'return']
                if branch_target == 0x2004:
                    (returned,) = returns
                    self.assertEqual((returned['function'], returned['cycles'], returned['exception_offset']),
                                     (0x3000, 25, 7))
                    self.assertEqual((calls.stack[-1].address, calls.stack[-1].interrupts), (0x2000, 1))
                else:
                    self.assertFalse(returns)
                    self.assertEqual(calls.stack[-1].address, 0x3000)

    def test_macho_archive_preserves_data_and_names_indirect_arm_stubs(self):
        def section(name, offset, size, flags, first_stub=0, stub_size=0):
            return struct.pack('<16s16s9I', name, b'__TEXT', 0x1000 + offset, size,
                               offset, 2, 0, 0, flags, first_stub, stub_size)

        sections = (section(b'__text', 0x200, 4, 0x80000400)
                    + section(b'__cstring', 0x204, 4, 2)
                    + section(b'__symbolstub1', 0x208, 8, 0x80000408, 1, 4))
        segment = struct.pack('<II16s8I', 1, 56 + len(sections), b'__TEXT',
                              0x1000, 0x280, 0, 0x280, 5, 5, 3, 0) + sections
        names = b'\0_thumb\0_imported\0'
        symtab = struct.pack('<6I', 2, 24, 0x300, 2, 0x320, len(names))
        dysymtab = struct.pack('<20I', 0xb, 80, *([0] * 12), 0x340, 3, *([0] * 4))
        commands = segment + symtab + dysymtab
        image = bytearray(0x34c)
        struct.pack_into('<7I', image, 0, 0xfeedface, 12, 9, 2, 3, len(commands), 0)
        image[28:28 + len(commands)] = commands
        struct.pack_into('<I4sII', image, 0x200, 0xbf004770, b'ABC\0', 0xe59ff004, 0xe51ff004)
        struct.pack_into('<IBBHIIBBHI', image, 0x300, 1, 0x0f, 1, 8, 0x1200, 8, 1, 0, 0, 0)
        image[0x320:0x320 + len(names)] = names
        struct.pack_into('<3I', image, 0x340, 0, 1, 0x80000000)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'game.macho')
            path.write_bytes(image)
            executable = Executable.load(f'{path}=0x4000', macho=True)
            _, _, saved = executable.encode('game', 1)
        module = saved_executable(saved)
        self.assertEqual(module['symbols'], [(0x4200, '_thumb', 4), (0x4208, '_imported', 0)])
        ranges = module['instruction_ranges']
        self.assertIn((0x4000, 28 + len(commands), CODE_DATA), ranges)
        self.assertTrue(any(start <= 0x4200 < 0x4204 <= start + size and mode == CODE_THUMB
                            for start, size, mode in ranges))
        self.assertIn((0x4204, 4, CODE_DATA), ranges)
        self.assertIn((0x4208, 8, CODE_ARM), ranges)

    def test_pamp_reassembles_compressed_stream_with_notification(self):
        raw = b'01234567' * 500
        compressed = zlib.compress(raw)
        parts = (compressed[:8], compressed[8:])

        def frame(command, sequence, payload):
            return HEADER.pack(command, sequence, len(payload), 0) + payload

        notices = []
        pipe = QueuePipe([frame(0x80000000, 811, struct.pack('<I', 2)),
                          frame(0x80000002, 812, struct.pack('<I', 7) + b'\0\xff'),
                          frame(0x80000001, 813, struct.pack('<I', 3)),
                          frame(STREAM, 1, struct.pack('<I', 1) + parts[0]),
                          frame(STREAM, 1, struct.pack('<I', 0) + parts[1])])
        pamp, output = Pamp(pipe, notices.append), io.BytesIO()
        pamp.download(output, len(raw))
        self.assertEqual(output.getvalue(), raw)
        self.assertEqual(pamp.stopped, 3)
        self.assertEqual([(row['kind'], row['sequence']) for row in notices],
                         [('trace_started', 811), ('trace_data', 812), ('trace_stopped', 813)])
        self.assertEqual([row.get('reason') for row in notices], [2, None, 3])
        self.assertEqual((notices[1]['stream_word'], notices[1]['data_bytes'], notices[1]['data_hex']),
                         (7, 2, '00ff'))
        self.assertEqual(struct.unpack('<7I', pipe.sent[0]), (9, 1, 12, 0x100, 0, len(raw), 0))

    def test_pamp_management_keeps_native_control_words_and_raw_ranges(self):
        raw = bytes(range(256)) * 257
        config = pamp.BookmarkConfig(0x8120, 0x8000, 0x40, 0x40, 3, 16, 0x80)

        def reply(opcode, sequence, payload=b''):
            return HEADER.pack(opcode, sequence, len(payload), 0) + payload

        pipe = QueuePipe([reply(pamp.GET_PMU, 1, struct.pack('<4H3I', 0x8120, 0x8000, 0x40, 0x40, 3, 16, 0x80)),
                          reply(pamp.SET_PMU, 2), reply(pamp.INSERT_BOOKMARK, 3),
                          reply(pamp.GPU_SAMPLED_DATA, 4, struct.pack('<4I', 1, 2, 3, 4)),
                          reply(pamp.REMOVE, 5), reply(pamp.CONFIGURE, 6), reply(pamp.CONFIGURE, 7),
                          reply(STREAM, 8, struct.pack('<I', 1) + raw[:65536]),
                          reply(STREAM, 8, struct.pack('<I', 0) + raw[65536:])])
        client = Pamp(pipe)
        self.assertEqual(client.get_bookmarks(), config)
        client.set_bookmarks(config)
        client.insert_bookmark(0, 15, 0xabcd1234)
        self.assertEqual(client.gpu_sampled_data(), (1, 2, 3, 4))
        client.destroy_trace('gpu')
        client.create_counter_trace(4, 500, (1, 2, 3), 0x104)
        client.create_gpu_trace(8, 400, 500, tuple(range(8)), tuple(range(8, 16)))
        output = io.BytesIO()
        client.download(output, len(raw), unit=1, offset=257, compressed=False)
        self.assertEqual(output.getvalue(), raw)
        words = [tuple(record[0] for record in struct.iter_unpack('<I', request)) for request in pipe.sent]
        self.assertEqual(words[1], (12, 2, 20, 0x80008120, 0x00400040, 3, 16, 0x80, 0))
        self.assertEqual(words[2], (17, 3, 12, 0, 15, 0xabcd1234, 0))
        self.assertEqual(words[4], (5, 5, 4, 2, 0))
        self.assertEqual(words[5], (4, 6, 28, 1, 4 | 500 << 16, 1, 2, 3, 0, 0x104, 0))
        self.assertEqual(words[6], (4, 7, 76, 2, 8, 400 | 500 << 16, *range(16), 0))
        self.assertEqual(words[7], (9, 8, 12, 1, 257, len(raw), 0))

    def test_pamp_manual_stop_saves_the_native_prefix_without_a_time_limit(self):
        raw = scheduler_block(0, 0, 100, 0x92, 0x10009, 0x40010003)
        commands = []

        class CapturePipe:
            timeout = 1

            def __init__(self, *_args, **_kwargs):
                pass

            def __enter__(self):
                # Only the manual stop socket should become readable while waiting.
                self.sock, self.write_sock = socket.socketpair()
                return self

            def __exit__(self, *_args):
                self.sock.close()
                self.write_sock.close()

            def send(self, payload):
                self.command, self.sequence, _, _ = HEADER.unpack_from(payload)
                commands.append(self.command)

            def receive(self, _deadline):
                if self.command == pamp.START:
                    signal.raise_signal(signal.SIGINT)
                payload = {
                    pamp.PA_CLOCK: struct.pack('<I', 19),
                    pamp.FREE: struct.pack('<I', 2 * 1024 * 1024),
                    pamp.STATUS: struct.pack('<3I', 0, len(raw), 0),
                    STREAM: struct.pack('<I', 0) + zlib.compress(raw),
                }.get(self.command, b'')
                return HEADER.pack(self.command, self.sequence, len(payload), 0) + payload

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'trace.raw')
            argv = ['pamp.py', '--socket', 'unused', '--seconds', '0', '--mib', '1', str(path)]
            output = io.StringIO()
            previous = signal.getsignal(signal.SIGINT)
            with patch.object(pamp, 'Pipe', CapturePipe), patch.object(sys, 'argv', argv), \
                    patch.object(sys, 'stdout', output):
                pamp.main()
            self.assertEqual(path.read_bytes(), raw)
            self.assertIn('stop manual', output.getvalue())
            self.assertEqual(signal.getsignal(signal.SIGINT), previous)
        self.assertEqual(commands, [pamp.OPEN, pamp.PA_CLOCK, pamp.FREE, pamp.ALLOCATE,
                                    pamp.SET_PMU, pamp.START, pamp.STOP, pamp.STATUS, STREAM, pamp.CLOSE])

    def test_runtime_map_manifest_verifies_capture_and_loaded_bytes(self):
        reads = []

        def read(address, size):
            reads.append((address, size))
            if address == 0x30000:
                raise OSError('target denied the executable read')
            return b'X' * size

        debug = SimpleNamespace(pid=0x40042, read=read,
                                modules=lambda: [(b'UserModule', [(5, 0x1000, MEMORY_CHUNK + 4),
                                                                  (6, 0x20000, 8),
                                                                  (5, 0x30000, 12)])])
        raw = b'native PA stream'
        with tempfile.TemporaryDirectory() as directory:
            staging, output = Path(directory, 'staging'), Path(directory, 'maps')
            staging.mkdir()
            manifest = capture_modules(debug, staging)
            self.assertEqual(reads, [(0x1000, MEMORY_CHUNK), (0x5000, 4), (0x30000, 12)])
            self.assertEqual([item['address'] for item in manifest['inaccessible']], [0x30000])
            bind_capture(staging, manifest, io.BytesIO(raw))
            with self.assertRaises(FileExistsError), publish_maps(staging, output):
                raise FileExistsError('The raw capture destination was claimed')
            self.assertFalse(output.exists())
            with publish_maps(staging, output):
                maps = output / 'run.json'
            self.assertEqual(load_maps(maps, raw, debug.pid),
                             [('UserModule', 0x1000, b'X' * (MEMORY_CHUNK + 4))])
            with self.assertRaisesRegex(ValueError, 'different PA capture'):
                load_maps(maps, raw[:-1], debug.pid)
            with self.assertRaisesRegex(ValueError, 'PID does not match'):
                load_maps(maps, raw, debug.pid + 1)
            (output / 'text-00001000.bin').write_bytes(b'Y' + b'X' * (MEMORY_CHUNK + 3))
            with self.assertRaisesRegex(ValueError, 'does not match its saved bytes'):
                load_maps(maps, raw, debug.pid)

    def test_replay_draw_message(self):
        pipe = QueuePipe([struct.pack('<6I', 2, 1, 0, 0, 0, 0)])
        replay = Replay(pipe)
        self.assertEqual(replay.draw(74, 1, True)['opcode'], 2)
        self.assertEqual(struct.unpack('<5IIBBxx', pipe.sent[0]), (2, 1, 8, 0, 0, 74, 1, 1))

    def test_replay_load_reports_native_percentages_for_its_transaction(self):
        def packet(operation, transaction, payload=b''):
            return struct.pack('<6I', operation, transaction, len(payload), 0, 0, 0) + payload

        pipe = QueuePipe([packet(1, 1),
                          packet(0x80000001, 8, struct.pack('<I', 99)),
                          packet(0x80000001, 1, struct.pack('<I', 46)),
                          packet(0x80000001, 1, struct.pack('<I', 100)),
                          packet(0x80000000, 1, struct.pack('<IB3x', 0, 1))])
        progress = []
        self.assertEqual(Replay(pipe).load('host0:/frame.rep', 1, progress.append)['active_slot'], 1)
        self.assertEqual(progress, [46, 100])
        invalid = QueuePipe([packet(1, 1), packet(0x80000001, 1, struct.pack('<I', 101))])
        with self.assertRaisesRegex(ValueError, 'load progress percentage'):
            Replay(invalid).load('host0:/frame.rep', 0)

    def test_replay_exposes_the_nested_stock_loader_status(self):
        pipe = QueuePipe([struct.pack('<6I', 1, 1, 0, 0, 0, 0),
                          struct.pack('<6IIB3x', 0x80000000, 1, 8, 0x40005, 0, 0, 0x1007, 0xff)])
        with self.assertRaisesRegex(ValueError, '0x40005.*loader result 0x1007, active slot none'):
            Replay(pipe).load('host0:/alternate.rep', 1)
        for header, inner, expected in (
                (0x40005, 7, 'loader result 0x7, active slot 0.*too many replay scenes'),
                (0, 2, r'failed \(0x2\).*could not read a complete replay record')):
            with self.subTest(header=header, inner=inner):
                pipe = QueuePipe([struct.pack('<6I', 1, 1, 0, 0, 0, 0),
                                  struct.pack('<6IIB3x', 0x80000000, 1, 8, header, 0, 0, inner, 0)])
                with self.assertRaisesRegex(ValueError, expected):
                    Replay(pipe).load('host0:/invalid.rep', 0)

    def test_replay_cli_preserves_utf8_filenames_in_native_requests(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            image = 'Replay Résumé 日本.rep'
            capture = 'captures/Replay Résumé 日本.sgx'
            (root / image).write_bytes(b'staged')
            pipe = QueuePipe([struct.pack('<6I', 1, 1, 0, 0, 0, 0),
                              struct.pack('<6IIB3x', 0x80000000, 1, 8, 0, 0, 0, 0, 0),
                              struct.pack('<6I', 11, 1, 0, 0, 0, 0)])
            with patch('replay.Pipe') as link, patch('builtins.print'):
                link.return_value.__enter__.return_value = pipe
                for operation, name in (('load', image), ('trigger-capture', capture)):
                    argv = ['replay.py', '--socket', 'unused.sock', operation, name, '--host0', str(root)]
                    with patch.object(sys, 'argv', argv):
                        self.assertEqual(replay_main(), 0)
                count = link.call_count
                with patch.object(sys, 'argv', ['replay.py', '--socket', 'unused.sock', 'load',
                                               '../Replay Résumé 日本.rep', '--host0', str(root)]):
                    with self.assertRaisesRegex(ValueError, 'relative .rep path'):
                        replay_main()
                self.assertEqual(link.call_count, count)
            self.assertEqual(pipe.sent[0][20:], b'\0' + f'host0:/{image}'.encode('utf-8') + b'\0')
            self.assertEqual(pipe.sent[1][20:], f'host0:/{capture}'.encode('utf-8') + b'\0')
            self.assertTrue((root / 'captures').is_dir())

    def test_replay_checks_the_encoded_path_length_before_sending(self):
        pipe = QueuePipe([struct.pack('<6I', 1, 1, 0, 0, 0, 0),
                          struct.pack('<6IIB3x', 0x80000000, 1, 8, 0, 0, 0, 0, 0)])
        replay = Replay(pipe)
        with self.assertRaisesRegex(ValueError, 'too long'):
            replay.load('host0:/' + 'é' * 124 + '.rep', 0)
        with self.assertRaisesRegex(ValueError, 'Invalid Razor replay path'):
            replay.trigger_capture('host0:/capture\0extra.sgx')
        self.assertEqual(pipe.sent, [])
        replay.load('host0:/' + 'é' * 123 + 'x.rep', 0)
        self.assertEqual(len(pipe.sent[0][20:]), 260)  # Slot and 259 pathname bytes.

    def test_replay_start_cleans_up_its_process_when_loading_fails(self):
        with (patch('replay.Pipe') as pipe, patch('replay.Replay') as replay,
              patch('replay.command', side_effect=['launch-token', 'kill-token']) as control,
              patch('replay.wait_operation', side_effect=[
                  dict(success=True, pid=0x10010), dict(success=True),
              ])):
            client = replay.return_value
            client.info.side_effect = [TimeoutError(), dict(state=0, replay_loaded=False)]
            client.load.side_effect = ValueError('native load failed')
            with self.assertRaisesRegex(ValueError, 'native load failed'):
                launch_replay('socket', 'host0:/player.self', 'RPLYSTART', 'host0:/test.rep', 2)
            requests = [json.loads(call.args[1].split(' ', 1)[1]) for call in control.call_args_list]
            self.assertEqual(requests, [
                [None, 'launch', 'host0:/player.self', '-titleid', 'RPLYSTART'],
                [None, 'kill', '0x10010'],
            ])
            self.assertEqual(pipe.call_count, 2)

    def test_replay_start_refuses_an_existing_service_without_target_mutation(self):
        with patch('replay.Pipe'), patch('replay.Replay'), patch('replay.command') as control:
            with self.assertRaisesRegex(ValueError, 'already responds'):
                launch_replay('socket', 'host0:/player.self', 'RPLYSTART', 'host0:/test.rep', 2)
            control.assert_not_called()

    def test_replay_disconnect_confirms_the_player_before_terminating_it(self):
        result = dict(success=True)
        with (patch('replay.Pipe') as pipe, patch('replay.Replay') as replay,
              patch('replay.select_process') as select,
              patch('replay.submit_target_operation', return_value=result) as submit):
            select.return_value = dict(path='host0:other.self')
            with self.assertRaisesRegex(ValueError, 'runs .*other.self'):
                disconnect_replay('socket', 0x10010, 'host0:/player.self', 2)
            submit.assert_not_called()
            select.return_value = dict(path='host0:player.self')
            self.assertEqual(disconnect_replay('socket', 0x10010, 'host0:/player.self', 2), result)
            self.assertEqual(replay.return_value.info.call_count, 2)
            select.assert_called_with(pipe.return_value.__enter__.return_value, '0x10010')
            submit.assert_called_once_with('socket', 2, 'kill', '0x10010')

    def test_replay_track_keeps_draws_outside_the_selected_scene(self):
        records = [(dict(kind='job', first_draw=first, end_draw=end), None)
                   for first, end in [(0, 2), (4, 6), (6, 9)]]
        records += [(dict(kind='scene', first_job=first, jobs=count), None)
                    for first, count in [(0, 2), (2, 1)]]
        self.assertEqual(tracked_draw_mask(records, 4, 1, False), (9, {0, 1, 4, 6, 7, 8}, 2, ()))
        self.assertEqual(tracked_draw_mask(records, 4, 0, True), (9, {4, 6, 7, 8}, 2, (0,)))
        with self.assertRaisesRegex(ValueError, 'exactly one replay scene'):
            tracked_draw_mask(records, 2, 1, False)
        records[2][0]['first_draw'] = 5
        with self.assertRaisesRegex(ValueError, 'shared with another replay scene'):
            tracked_draw_mask(records, 4, 1, False)

    def test_replay_scene_mask_preserves_a_supplied_base(self):
        ranges = [[(0, 2)], [(2, 5)], [(5, 9)]]
        base = b'\x21\x01'
        self.assertEqual(draw_selection(9, ranges, 1, (), True, base), {0, 2, 3, 4, 5, 8})
        self.assertEqual(draw_selection(9, ranges, 0, (), False, base), {5, 8})
        with self.assertRaisesRegex(ValueError, 'does not match'):
            draw_selection(9, ranges, 0, (), False, b'\x00\x80')

    def test_replay_sparse_draw_mask_and_trace_preparation(self):
        pipe = QueuePipe([struct.pack('<6I', op, seq, 0, 0, 0, 0)
                          for seq, op in enumerate((7, 5, 6), 1)])
        replay = Replay(pipe)
        self.assertEqual(replay.set_draws(10, [0, 6, 8], 1)['opcode'], 7)
        self.assertEqual(replay.trace_mode(True, finish_each_scene=True, clear_each_frame=True)['opcode'], 5)
        self.assertEqual(replay.trace_mode(False)['opcode'], 6)
        self.assertEqual(pipe.sent[0], struct.pack('<5IBBBB', 7, 1, 4, 0, 0, 1, 1, 0x41, 1))
        self.assertEqual(pipe.sent[1], struct.pack('<5IBB', 5, 2, 2, 0, 0, 1, 1))
        self.assertEqual(pipe.sent[2], struct.pack('<5I', 6, 3, 0, 0, 0))

    def test_replay_final_draw_mask_can_be_empty(self):
        pipe = QueuePipe([struct.pack('<6I', 7, 1, 0, 0, 0, 0)])
        replay = Replay(pipe)
        with self.assertRaisesRegex(ValueError, 'Draw index 0 is outside the image'):
            replay.set_draws(0, [0], 1)
        self.assertEqual(replay.set_draws(0, (), 1)['opcode'], 7)
        self.assertEqual(pipe.sent, [struct.pack('<5IBB', 7, 1, 2, 0, 0, 1, 1)])

    def test_sampled_tile_heatmap_joins_cores_within_one_native_scene(self):
        metric = next(i for i, row in enumerate(CATALOG['metrics']) if row['id'] == PDS_TILE)
        first = dict(kind='tile', metric=metric, tile_yx=True, tile_packed=0x0302, core=0,
                     pid=0x10006, frame=9, scene=0, native_scene_group=5, job_index=1, epoch=2,
                     start_ticks=100, end_ticks=140)
        second = dict(first, core=1, job_index=2, start_ticks=125, end_ticks=145)
        interrupted = dict(first, truncated=True)
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / 'heatmaps'
            export_heatmaps(out, (first, second, interrupted), 333)
            manifest = json.loads((out / 'heatmaps.json').read_text())
            row, = manifest['maps']
            tile, = row['tiles']
            self.assertEqual((row['frame'], row['native_scene_group']), (9, 5))
            self.assertEqual((tile['x'], tile['y'], tile['core_ticks']), (2, 3, 60))
            self.assertEqual(manifest['skipped_intervals'], {'truncated': 1})
            image = (out / row['image']).read_bytes()
            self.assertEqual(struct.unpack_from('>II', image, 16), (12, 16))

    def test_replay_surface_download_uses_native_response_header_and_final_flag(self):
        replies = [struct.pack('<7I', 0x80000002, 1, 7, 0, 0, 0, 0) + b'abc',
                   struct.pack('<7I', 0x80000002, 1, 6, 0, 0, 0, 1) + b'de']
        pipe = QueuePipe(replies)
        output = io.BytesIO()
        Replay(pipe).read_bytes(10, 12, 5, output, draw=7, scene=2,
                                force_store=True, enable_through_draw=True)
        self.assertEqual(output.getvalue(), b'abcde')
        self.assertEqual(struct.unpack('<5IIIIBB2xII', pipe.sent[0]), (13, 1, 24, 0, 0, 10, 12, 5, 0, 1, 7, 2))

    def test_replay_memory_batch_uses_one_request_and_a_final_flag_per_range(self):
        packets = [(0, b'abc'), (1, b'de'), (1, b'fgh')]
        pipe = QueuePipe([struct.pack('<7I', 0x80000002, 1, 4 + len(data), 0, 0, 0, last) + data
                          for last, data in packets])
        output = io.BytesIO()
        Replay(pipe).read_memory_ranges([(10, 12, 5), (2, 4, 3)], output)
        self.assertEqual(pipe.sent, [struct.pack('<11I', 9, 1, 24, 0, 0, 10, 12, 5, 2, 4, 3)])
        self.assertEqual(output.getvalue(), b'abcdefgh')

        pipe = QueuePipe([])
        with self.assertRaisesRegex(ValueError, 'Invalid replay memory extent'):
            Replay(pipe).read_memory_ranges([(10, 12, 5), (2, 0xffffffff, 1)], output)
        self.assertEqual(pipe.sent, [])

        pipe = QueuePipe([struct.pack('<7I', 0x80000002, 1, 9, 0, 0, 0, 0) + b'abcde'])
        with self.assertRaisesRegex(ValueError, 'final-chunk flag'):
            Replay(pipe).read_memory_ranges([(10, 12, 5), (2, 4, 3)], io.BytesIO())

    def test_replay_memory_batch_drains_range_errors_and_can_publish_valid_ranges(self):
        def packet(result=0, payload=b'', *, last=1):
            return struct.pack('<7I', 0x80000002, 1, 4 + len(payload), result, 0, 0, last) + payload

        ranges = [(10, 1, 3), (99, 0, 8), (10, 100, 2), (11, 0, 4)]
        replies = [packet(payload=b'abc'), packet(0x40007), packet(0x40006), packet(payload=b'wxyz')]
        pipe = QueuePipe(replies)
        output = io.BytesIO()
        with self.assertRaisesRegex(ValueError, r'failed \(0x40007\)'):
            Replay(pipe).read_memory_ranges(ranges, output)
        self.assertEqual(output.getvalue(), b'abc')
        self.assertEqual(list(pipe.replies), [])

        output = io.BytesIO()
        replay = Replay(QueuePipe(replies))
        self.assertEqual(replay.read_memory_ranges(ranges, output, keep_valid=True), [
            dict(handle=10, offset=1, size=3, result=0, output_offset=0),
            dict(handle=99, offset=0, size=8, result=0x40007, output_offset=None),
            dict(handle=10, offset=100, size=2, result=0x40006, output_offset=None),
            dict(handle=11, offset=0, size=4, result=0, output_offset=3),
        ])
        self.assertEqual(output.getvalue(), b'abcwxyz')

        with self.assertRaisesRegex(ValueError, r'failed \(0x40009\)'):
            Replay(QueuePipe([packet(0x40009)])).read_memory_ranges(ranges, output, keep_valid=True)
        with self.assertRaisesRegex(ValueError, 'Invalid replay range error trailer'):
            Replay(QueuePipe([packet(0x40007, last=0)])).read_memory_ranges(ranges, output, keep_valid=True)

    def test_replay_power_clear_overlap_and_capture_wire_payloads(self):
        payloads = [
            (4, struct.pack('<I', 2), bytes(4)),
            (8, bytes([1, 1, 0x81, 0x01]), b''),
            (12, struct.pack('<I', 1), bytes(4)),
            (11, b'host0:/replayed.sgx\0', b''),
        ]
        pipe = QueuePipe([struct.pack('<6I', opcode, txn, len(reply), 0, 0, 0) + reply
                          for txn, (opcode, _, reply) in enumerate(payloads, 1)])
        replay = Replay(pipe)
        self.assertEqual(replay.set_power_mode(2)['power_result'], 0)
        replay.set_clear(9, (0, 7, 8), 1)
        replay.set_job_overlap(False)
        replay.trigger_capture('host0:/replayed.sgx')
        self.assertEqual(pipe.sent, [struct.pack('<5I', opcode, txn, len(payload), 0, 0) + payload
                                     for txn, (opcode, payload, _) in enumerate(payloads, 1)])

    def test_replay_reports_power_and_capture_failures(self):
        replay = Replay(QueuePipe([
            struct.pack('<7I', 4, 1, 4, 0x40008, 0, 0, 0x802b0010),
            struct.pack('<6I', 6, 2, 0, 0x40001, 0, 0),
        ]))
        with self.assertRaisesRegex(ValueError, '0x40008.*ScePower 0x802b0010'):
            replay.set_power_mode(1)
        with self.assertRaisesRegex(ValueError, 'Replay response 0x6 failed \\(0x40001\\)'):
            replay.trigger_capture('host0:/not-while-tracing.sgx')

    def test_replay_relocates_usse_capture_metadata_without_touching_blend_state(self):
        program = 0x81080000
        trailers = struct.pack('<8I', 0xdeadc0de, program, program, 0xa50c0001,
                               0xdeadc0de, 0x5454110f, program + 4, 0xa50c0002)
        gxp = b'GXP\0x'
        image = ReplayImage()
        handle = image.allocation(trailers, 16, 2)
        memory = SimpleNamespace(read_cpu=lambda start, size: gxp[:size])
        scene = SimpleNamespace(
            image=image, memory=memory, programs={program: {'gxp': {'size': len(gxp)}}},
            program_allocations={})
        ReplayScene.relocate_usse_trailers(scene, handle, trailers)
        self.assertEqual(image.allocations[1].data, gxp.ljust(8, b'\0'))
        self.assertEqual(image.patches, {(handle, 4, 11): (1, 0), (handle, 8, 11): (1, 0),
                                         (handle, 24, 11): (NULL_ADDRESS, 0)})

    def test_rep_no_data_allocations_store_logical_sizes(self):
        encoded = struct.pack('<5I2HI', 0x801b2b01, 0x101c, 1, 0x1000, 0x1000, 0, 2, 0)
        encoded += struct.pack('<5I2HI', 0x801b2b01, 32, 2, 4, 16, 1, 0, 0) + b'abcd'
        encoded += struct.pack('<7I', 0x801b2b02, 28, 1, 2, 9, 0, 0)
        allocations = list(read_rep(encoded))
        self.assertEqual(allocations[0][0]['bytes'], 0x1000)
        self.assertFalse(allocations[0][0]['has_data'])
        self.assertEqual(allocations[1][1].tobytes(), b'abcd')
        self.assertEqual(allocations[2][0]['patches'][0]['operation'], 'vdm_index_to_buffer')
        with self.assertRaisesRegex(ValueError, 'Truncated patches payload'):
            list(read_rep(encoded[:-1]))

    def test_pamp_exact_buffer_extents_map_to_native_normal_request(self):
        client = Pamp(None)
        client.words = Mock(return_value=(4 << 20,))
        client.request = Mock()
        primary, secondary = 0x20880, 0x30080
        self.assertEqual(client.configure(16, 'events', None, False, record_mask=0x17,
                                          primary_bytes=primary, event_bytes=secondary), primary)
        self.assertEqual([item.args for item in client.request.call_args_list[:2]],
                         [(pamp.ALLOCATE, 0, 0, primary, 0x17, 0, 0),
                          (pamp.ALLOCATE, 1, 1, secondary, 0x17, 0, 0)])
        client.request.reset_mock()
        with self.assertRaisesRegex(ValueError, 'whole 128-byte blocks'):
            client.allocate_trace(0, 129, False)
        with self.assertRaisesRegex(ValueError, 'requires ring mode'):
            client.allocate_trace(1, 256, False)
        with self.assertRaisesRegex(ValueError, 'whole 128-byte blocks'):
            client.configure(16, 'events', None, False, primary_bytes=128, event_bytes=257)
        client.request.assert_not_called()

    def test_pamp_custom_arm_configuration_uses_exact_native_fields(self):
        client = Pamp(None)
        client.words = Mock(return_value=(16 << 20,))
        client.request = Mock()
        setup = pamp.arm_configuration('0x10001000:0xbe:0x81')
        client.configure(8, 'pft', 0x10007, False, arm_config=setup)
        client.request.assert_any_call(pamp.CONFIGURE, 0, 0x10001000, 5, 0x008100be, 0x10007, 0)
        client.request.reset_mock()
        with self.assertRaisesRegex(ValueError, 'requires PFT|require PFT'):
            client.configure(8, 'events', None, False, arm_config=setup)
        client.request.assert_not_called()

    def test_razor_hud_startup_settings_preserve_native_option_order(self):
        options = SimpleNamespace(enable=1, hud=0, gpu_hud=1, cpu_hud=None, cores=4,
                                  firmware=0, frames=5, scene_colors=1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            ini = configure_hud(root, options)
            self.assertEqual(ini.read_text(), 'ENABLE=1\nTRACE=0\nLIVE=0\nHUD=0\nGPU_HUD=1\n'
                             'HUD_CORES=4\nHUD_FIRMWARE=0\nHUD_DISPLAY_FRAMES=5\nHUD_SCENE_COLOR_MODE=1\n')
            with self.assertRaises(FileExistsError):
                configure_hud(root, options)

    def test_razor_hud_settings_use_relocated_pointer_and_verified_setter(self):
        text, pointer, heap = 0x82000000, 0x81031140, 0x83120000
        regions = {
            text + 0x1224: bytes.fromhex('08b541f24013c8f20313186808b101f0fdf808bd'),
            text + 0x2430: HUD_MODE_LOAD,
            text + 0x3244: HUD_DISPLAY_STORE,
            text + 0x324c: HUD_FRAMES_STORE,
            pointer: struct.pack('<I', heap),
            heap + 0xbc: struct.pack('<I', 3),
            heap + 0x7d0: b'\0',
            heap + 0x818: struct.pack('<I', 17),
        }
        debugger = Debugger(None, 0x10007)
        debugger.segments = Mock(return_value=[(5, text, 0xa000), (6, 0x81031000, 0x2000)])
        debugger.read = Mock(side_effect=lambda address, size: regions[address][:size])
        debugger.write = Mock(side_effect=lambda address, data: regions.__setitem__(address, data))
        first = debugger.hud_settings()
        self.assertEqual(first, dict(mode=3, name='live', display=False, display_frames=17))
        self.assertEqual(debugger.hud_settings(display=True), dict(first, display=True))
        debugger.write.assert_called_once_with(heap + 0x7d0, b'\x01')
        debugger.write.reset_mock()
        regions[text + 0x324c] = bytes(len(HUD_FRAMES_STORE))
        with self.assertRaisesRegex(ValueError, 'frame-count setter'):
            debugger.hud_settings(frames=31)
        debugger.write.assert_not_called()

    def test_sceperf_capture_status_reads_only_the_native_pa_bit(self):
        text, flags = 0x81200000, 0x8100c020
        code = bytes.fromhex('4cf20003c8f20013') + CPU_CAPTURE_ACTIVE_GETTER
        regions = {text + 0x147c: code, flags: struct.pack('<I', 2)}
        debugger = Debugger(None, 0x10007)
        debugger.segments = Mock(return_value=[(5, text, 0x2000), (6, 0x8100c000, 0x100)])
        debugger.read = Mock(side_effect=lambda address, size: regions[address][:size])
        self.assertFalse(debugger.cpu_capture_in_progress())
        regions[flags] = struct.pack('<I', 3)
        self.assertTrue(debugger.cpu_capture_in_progress())
        regions[text + 0x147c] = code[:-1] + b'\0'
        with self.assertRaisesRegex(ValueError, 'Unsupported native ScePerf'):
            debugger.cpu_capture_in_progress()

    def test_cpu_hud_matches_native_registered_buffer_and_thread_filter(self):
        text, pointer, heap = 0x82000000, 0x81531e00, 0x83120000
        regions = {
            text + 0x1554: CPU_HUD_THREAD_EXPORT,
            text + 0x156c: CPU_HUD_ALL_EXPORT,
            text + 0x1584: CPU_HUD_BUFFER_EXPORT,
            text + 0x1950: CPU_HUD_BUFFER_SETTER,
            text + 0xbc60: CPU_HUD_ALL_SETTER,
            text + 0xbca4: CPU_HUD_THREAD_SETTER,
            text + 0xbcf4: b'\x70\xb5',
            text + 0xbcf6: bytes.fromhex('41f60064c8f25314'),
            text + 0xbcfe: CPU_HUD_FILTER_BODY,
            0x81031148: struct.pack('<B3xII', 1, 0x82230000, 6144),
            pointer: struct.pack('<I', heap),
            heap: bytes(CPU_HUD_DEFAULT_OFFSET) + b'\1' + bytes(CPU_HUD_FILTER_SIZE - CPU_HUD_DEFAULT_OFFSET - 1),
        }
        debugger = Debugger(None, 0x10007)
        debugger.segments = Mock(return_value=[(5, text, 0xc000), (6, 0x81031000, 0x503000)])
        debugger.read = Mock(side_effect=lambda address, size: regions[address][:size])
        debugger.write = Mock(side_effect=lambda address, data: regions.__setitem__(address, data))
        debugger.threads = Mock(return_value={0x40010005: 'main'})
        self.assertEqual(debugger.cpu_hud_marker_buffer(), dict(registered=True, address=0x82230000, bytes=6144))
        with self.assertRaisesRegex(ValueError, 'already registered'):
            debugger.cpu_hud_marker_buffer(configure=(0x82230000, 6144))
        regions[0x81031148] = b'\0abc' + bytes(8)
        debugger.modules = Mock(return_value=[(b'Main', [(6, 0x82230000, 8192)])])
        debugger.memory_blocks = Mock(return_value=[])
        with self.assertRaisesRegex(ValueError, 'writable'):
            debugger.cpu_hud_marker_buffer(configure=(0x82230000, 8704))
        debugger.write.assert_not_called()
        self.assertEqual(debugger.cpu_hud_marker_buffer(configure=(0x82230000, 6144)),
                         dict(registered=True, address=0x82230000, bytes=6144))
        self.assertEqual(regions[0x81031148], b'\1abc' + struct.pack('<II', 0x82230000, 6144))
        self.assertEqual(debugger.cpu_hud_threads(thread=0x40010005, enabled=False),
                         dict(initialized=True, default_enabled=True, limit=100,
                              overrides=[dict(tid=0x40010005, enabled=False)]))
        self.assertEqual(debugger.cpu_hud_threads(all_enabled=False),
                         dict(initialized=True, default_enabled=False, limit=100, overrides=[]))
        debugger.write.reset_mock()
        with self.assertRaisesRegex(ValueError, 'does not belong'):
            debugger.cpu_hud_threads(thread=0x40010006, enabled=True)
        regions[text + 0xbca4] = b'\0' * len(CPU_HUD_THREAD_SETTER)
        with self.assertRaisesRegex(ValueError, 'Unsupported'):
            debugger.cpu_hud_threads(all_enabled=True)
        debugger.write.assert_not_called()

    def test_cpu_hud_history_decodes_four_inline_cores_total_and_framerate(self):
        text, pointer, heap, widget = 0x82000000, 0x81031140, 0x83120000, 0x83124000
        regions = {
            text + 0x1224: bytes.fromhex('08b541f24013c8f20313186808b101f0fdf808bd'),
            text + 0x2430: HUD_MODE_LOAD,
            text + 0x3ebc: HUD_BUFFER_HISTORY_APPEND,
            text + 0x4e08: CPU_HUD_GRAPH_ACCESSORS,
            pointer: struct.pack('<I', heap),
            heap + 0xbc: struct.pack('<I', 4),
            heap + 0x128: struct.pack('<I', widget),
            **{text + offset: code for offset, code in CPU_HUD_GRAPH_LINKS},
        }
        # Six inline CPU graph objects and two samples spanning a ring wrap.
        for series, count in enumerate((4, 4, 4, 4, 4, 2)):
            descriptors = 0x83130000 + series * 256
            buffers = [descriptors + 64 + i * 16 for i in range(count)]
            regions[widget + (8 + series * 52 if series < 5 else 268) + 0x20] = (
                struct.pack('<4I', descriptors, 0, count, 3))
            regions[descriptors] = b''.join(struct.pack('<3I', buffer, 2, 2) for buffer in buffers)
            for i, buffer in enumerate(buffers):
                regions[buffer] = struct.pack('<3f', float(i+1), 0, float(series))
        debugger = Debugger(None, 0x10007)
        debugger.segments = Mock(return_value=[(5, text, 0x8000), (6, 0x81031000, 0x1000)])
        debugger.read = Mock(side_effect=lambda address, size: regions[address][:size])
        report = debugger.cpu_hud_history()
        self.assertEqual([row['core'] for row in report['cores']], [0, 1, 2, 3])
        self.assertEqual(report['cores'][3]['idle'], [3, 3])
        self.assertEqual(report['total']['capacity'], [4, 4])
        self.assertEqual(report['framerate'], dict(fps=[5, 1], reference_fps=[5, 2]))
        self.assertEqual(report['history_limit'], 3)

    def test_razor_trace_ring_size_matches_native_layout(self):
        text, pointer, heap = 0x82000000, 0x81031140, 0x83120000
        trace, descriptor = 0x83130000, 0x83140000
        regions = {
            text + 0x1514: bytes.fromhex('08b541f24013c8f20313') + HUD_TRACE_SIZE_THUNK,
            text + 0x26fe: b'\xd0\xf8\xbc\x30',
            text + 0x2708: HUD_TRACE_SIZE_CHECK,
            text + 0x80a4: HUD_TRACE_BUFFER_VIEW,
            pointer: struct.pack('<I', heap),
            heap + 0xbc: struct.pack('<I', 2),
            heap + 0x568: struct.pack('<I', trace),
            trace + 4: struct.pack('<I', descriptor),
            descriptor + 0x24: struct.pack('<I', 8 << 20),
        }
        debugger = Debugger(None, 0x10007)
        debugger.segments = Mock(return_value=[(5, text, 0xa000), (6, 0x81031000, 0x2000)])
        debugger.read = Mock(side_effect=lambda address, size: regions[address][:size])
        self.assertEqual(debugger.trace_ring_size(), 8 << 20)
        regions[trace + 4] = bytes(4)
        self.assertEqual(debugger.trace_ring_size(), 0)
        regions[heap + 0xbc] = struct.pack('<I', 4)
        del regions[heap + 0x568]
        with self.assertRaisesRegex(ValueError, 'outside trace mode'):
            debugger.trace_ring_size()

    def test_gpu_buffer_widget_history_restores_oldest_sample_on_wrap(self):
        text, pointer, heap = 0x82000000, 0x81031140, 0x83120000
        widget, table, buffer = 0x83130000, 0x83140000, 0x83150000
        header = bytearray(0x78)
        struct.pack_into('<4I', header, 0, table, 0, 5, 3)
        struct.pack_into('<4I', header, 0x14, 4096, 2048, 2, 5)
        entries = struct.pack('<3I', buffer, 1, 3) + struct.pack('<3I', buffer, 0, 0) * 4
        regions = {
            text + 0x1224: bytes.fromhex('08b541f24013c8f20313186808b101f0fdf808bd'),
            text + 0x2430: HUD_MODE_LOAD,
            text + 0x1f74: HUD_BUFFER_WIDGET_LINK,
            text + 0x3ebc: HUD_BUFFER_HISTORY_APPEND,
            pointer: struct.pack('<I', heap),
            heap + 0xbc: struct.pack('<I', 4),
            heap + 0x12c: struct.pack('<I', widget),
            widget + 0x20: header[:16],
            widget + 0x34: header[0x14:],
            table: entries,
            buffer: struct.pack('<3f', 50, 25, 40),
        }
        debugger = Debugger(None, 0x10007)
        debugger.segments = Mock(return_value=[(5, text, 0xa000), (6, 0x81031000, 0x2000)])
        debugger.read = Mock(side_effect=lambda address, size: regions[address][:size])
        report = debugger.hud_buffer_history()
        self.assertEqual(report['history_limit'], 3)
        self.assertEqual(report['buffers']['vdm'], dict(capacity=4096, used=2048, units='bytes',
                                                       scene_splits=2, updates=5, percent=[25, 40, 50]))
        self.assertEqual(report['buffers']['vertex']['percent'], [])
        regions[table] = struct.pack('<3I', buffer, 3, 3) + entries[12:]
        with self.assertRaisesRegex(ValueError, 'Invalid native Razor vdm graph history'):
            debugger.hud_buffer_history()

    def test_gpu_capture_control_uses_only_advertised_data_block(self):
        pid, module_base, descriptor, command = 0x10007, 0x81000000, 0x81a00100, 0x81a00200
        _, signature, version, length, field, payload_size = ABI['capture']
        text = signature + struct.pack('<I', descriptor)
        mod = bytearray(80)
        struct.pack_into('<I', mod, 0, 120)
        mod[36:51] = b'SceRazorCapture'
        struct.pack_into('<I', mod, 76, 2)
        segments = struct.pack('<10I', 20, 5, module_base, len(text), 0, 20, 6, 0x81a00000, 4096, 0)
        info = bytearray(length)
        struct.pack_into('<II', info, 0, version, length)
        struct.pack_into('<II', info, field, command, payload_size)

        def mem(data):
            return dbgp_reply(0x10, 0x11, struct.pack('<II', pid, len(data)) + data)

        pipe = QueuePipe([dbgp_reply(0x20, 0x11), dbgp_reply(0x20, 0x21),
                          dbgp_reply(0x40, 1, struct.pack('<II', pid, 1) + mod + segments),
                          mem(text), mem(info), mem(bytes(4)),
                          dbgp_reply(0x10, 0x13, struct.pack('<II', pid, payload_size)),
                          dbgp_reply(0x20, 0x13)])
        debugger = Debugger(pipe, pid)
        with debugger.stopped():
            debugger.trigger('capture', 1, 'host0:/frame.sgx')
        written = pipe.sent[-2]
        self.assertEqual(pipe.sent[-1], struct.pack('<BBBBII', 1, 0x20, 0x12, 0, pid, 1))
        self.assertEqual(struct.unpack_from('<II', written, 8), (command, payload_size))
        self.assertEqual(written[16:24], b'\x01' + bytes(7))
        self.assertEqual(written[24:41].rstrip(b'\0'), b'host0:/frame.sgx')
        self.assertEqual([packet[2] for packet in pipe.sent[-2:]], [0x12, 0x12])

    def test_detach_preserves_existing_suspension(self):
        pid = 0x10006
        pipe = QueuePipe([dbgp_reply(0x20, 0x11), dbgp_reply(0x20, 0x21, result=0x20056),
                          dbgp_reply(0x20, 0x13)])
        with Debugger(pipe, pid).stopped() as paused_by_host:
            self.assertFalse(paused_by_host)
        self.assertEqual(pipe.sent[-1], struct.pack('<BBBBII', 1, 0x20, 0x12, 0, pid, 0))

    def test_ptm_deferred_source_change(self):
        frame = bytes((3, 40, 5, 41, 42, 43, 0, 0, 0, 0, 0, 0, 0, 0, 0xe1, 0x06))
        streams = Deframer().feed(frame)
        self.assertEqual(streams[1], bytes((40, 41)))
        self.assertEqual(streams[2][:2], bytes((43, 43)))

    def test_ptm_tracks_frames_across_in_band_sync(self):
        frame = b'\x03' + bytes(range(1, 16))
        inserted = b'\xff\xff\xff\x7f' + frame + b'\xff\xff\xff\x7f' + bytes(8)
        decoder = Deframer()
        self.assertEqual(list(decoder.slots(inserted[:16])), [])
        self.assertEqual(list(decoder.slots(inserted[16:])), [Deframer().feed(frame)])

    def test_ptm_matches_source_core_and_loss_epoch(self):
        first = bytes((3, 40, 5, 41, 42, 43, 0, 0, 0, 0, 0, 0, 0, 0, 0xe1, 0x06))
        second = b'\x03' + bytes(range(1, 16))
        capture = pa_block(0, [0x1000], first) + pa_block(2, [0x1000], second)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'selected.ptm'
            path.write_bytes(Deframer().feed(first)[1])
            verify_ptm_source(capture, 0, len(capture), 0, path)
            with self.assertRaisesRegex(ValueError, 'does not match'):
                verify_ptm_source(capture, 0, len(capture), 1, path)
            path.write_bytes(path.read_bytes() + Deframer().feed(second)[1])
            with self.assertRaisesRegex(ValueError, 'does not match'):
                verify_ptm_source(capture, 0, len(capture), 0, path)

    def test_rzr_clips_the_run_crossing_a_ptm_packet_gap_on_one_source(self):
        interrupted, peer = bytes(range(40)), bytes(range(40, 80))
        runs = {
            1: [{'core': 0, 'start_ticks': 10, 'stop_ticks': 38},
                {'core': 0, 'start_ticks': 45, 'stop_ticks': 65}],
            2: [{'core': 1, 'start_ticks': 10, 'stop_ticks': 60}],
        }

        def index(command, feed, streams):
            def stamp(offset, tick, bits=48):
                feed('stamp', (offset, 2, tick ^ (tick >> 1), bits))

            if command[3] == '1':
                self.assertEqual(streams, [interrupted])
                feed('isync', (6, 1))
                stamp(12, 13, pre_loss_bits)
                feed('gap', (14,))
                feed('isync', (22, 1))
                stamp(28, 30)
                feed('isync', (32, 1))
                stamp(38, 55)
            else:
                self.assertEqual(streams, [peer])
                feed('isync', (6, 1))
                stamp(12, 20)
                stamp(30, 50)

        for pre_loss_bits in (7, 48):
            with self.subTest(pre_loss_bits=pre_loss_bits), patch('rzr_write.decode_packets', side_effect=index):
                saved = archived_threads([PftEpoch(0, {0: interrupted, 1: peer})], 0,
                                         Path('ptm_decode'), 0x10001000, runs)
                before_gap = [PftSlice(10, 13, 0, interrupted[6:14], True)] if pre_loss_bits == 48 else []
                self.assertEqual(saved[1], [*before_gap, PftSlice(30, 30, 0, interrupted[22:32]),
                                            PftSlice(45, 55, 0, interrupted[32:])])
                self.assertEqual(saved[2], [PftSlice(10, 20, 1, peer[6:32])])

    def test_raw_bookmark_timebase_and_scheduling(self):
        # The compact words share the high 27 bits of the 48-bit anchor.
        cpu2_fifo6 = (1 << 31) | (6 << 27) | (3 << 21)
        base = 0x123456780000

        def word(tick):
            return cpu2_fifo6 | ((base + tick) & 0x1fffff)

        payload = struct.pack('<16I',
                              base & 0xffffffff, base >> 32, word(0), 0x020c2004,
                              word(1), 0x10105, word(2), 0x40010001,
                              word(10), 0x030c0002, word(11), 0x10105,
                              word(12), 0x40010001, 0, 0)
        raw = pa_block(65535, [0x7e00, 0x7d00, 0x7d00, 0x7c00], payload)
        result = io.StringIO()
        meta = decode(struct.pack('<4sII', b'2WAR', len(raw), 0x50002) + raw + b'foot', result)
        interval = [row for row in map(json.loads, result.getvalue().splitlines()) if row['kind'] == 'scheduled'][0]
        self.assertEqual((interval['core'], interval['start_ticks'], interval['stop_ticks']),
                         (2, base, base + 10))
        self.assertEqual(meta['footer_bytes'], 4)

    def test_rzr_exports_custom_frame_intervals_from_observed_syncs(self):
        pid, tid = 0x10006, 0x40010001
        user = (9 << 24) | (1 << 16)

        def sync(sequence, tick):
            words = struct.pack('<8I', tick, 0, user, 0x10004, tick + 1, 0, user, tid)
            return pa_block(sequence, [0x7f00, 0x7f00], words)

        raw = (scheduler_block(0, 0, 100, 2, pid, tid) + sync(1, 110) + sync(2, 130) + sync(3, 160)
               + scheduler_block(4, 0, 170, 3, pid, tid))
        sync_ticks = defaultdict(list)
        first, last, threads, _, _ = timeline(raw, pid, sync_ticks=sync_ticks)
        self.assertEqual(dict(sync_ticks), {0: [110, 130, 160]})
        image = Executable('test.elf', 'test.elf', 1, 1, ((0x81000000, bytes(16)),), ())
        config = dict(etmcr=0x10001000, mode=5, timestamp_period=65535, counter_period=0)
        blob = cpu_document(pid, 'test', first, last - first, threads, config, image, 1,
                            custom_sync=[tick - first for tick in sync_ticks[0]])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, 'test.rzr')
            path.write_bytes(blob)
            tables, _ = occam.read_rzr(path)
        self.assertEqual(tables['Frame'], [dict(FrameId=i, Start=start, Stop=stop, FrameTypeId=kind)
                                         for i, (start, stop, kind) in enumerate(
                                             [(10, 30, 0), (30, 60, 0), (0, 72, 3)], 1)])
        self.assertEqual(tables['FrameType'][0], dict(FrameTypeId=0, FrameTypeName='Custom Sync'))

    def test_pft_timeline_retains_final_runs_with_an_unknown_stop(self):
        pid, main, worker = 0x10006, 0x40010001, 0x40010002

        start = (scheduler_block(0, 0, 100, 2, pid, main)
                 + scheduler_block(1, 1, 102, 2, pid, worker)
                 + scheduler_block(2, 2, 106, 2, pid, worker))
        witness = (scheduler_block(4, 3, 110, 2, pid + 1, main)
                   + scheduler_block(5, 3, 120, 3, pid + 1, main))

        continuous = start + pa_block(3, [], b'') + witness
        first, last, threads, _, _ = timeline(continuous, pid, full_trace=True)
        self.assertEqual((first, last), (100, 122))
        self.assertEqual(set(threads), {main, worker})
        for tid, core, begin in ((main, 0, 100), (worker, 2, 106)):
            window, = threads[tid][2]
            kind, data = thread_event(2, window, first)
            self.assertEqual(kind, 17)
            self.assertEqual(struct.unpack('<QQHBBh6x', data),
                             (begin - first, 20, core, 0, 255, 32))
        _, _, after_loss, _, _ = timeline(start + witness, pid, full_trace=True)
        self.assertFalse(after_loss)
        core0_scheduler = (1 << 28) | (6 << 24) | (1 << 16)
        partial = pa_block(6, [0x7f00], struct.pack('<4I', 116, 0, core0_scheduler, 0x030c0001))
        _, _, clipped, _, _ = timeline(continuous + partial, pid, full_trace=True)
        self.assertEqual(clipped[main][2][0]['stop_ticks'], 116)
        self.assertEqual(clipped[worker][2][0]['stop_ticks'], 120)

    def test_rzr_marks_the_transport_gap_between_two_closed_scheduler_runs(self):
        pid, tid = 0x10006, 0x40010001
        before = bytes((3, *([2] * 15)))
        after = bytes((7, *([4] * 15)))
        raw = (scheduler_block(0, 0, 100, 2, pid, tid)
               + pa_block(1, [0x1000], before)
               + scheduler_block(2, 0, 120, 3, pid, tid)
               + scheduler_block(4, 2, 400, 2, pid, tid)
               + pa_block(5, [0x1000], after)
               + scheduler_block(6, 2, 500, 3, pid, tid))
        first, last, threads, epochs, _ = timeline(raw, pid, full_trace=True)
        schedules = {tid: threads[tid][2]}

        def packet_index(command, feed, chunks):
            tick = {'1': 110, '3': 410}[command[3]]
            feed('isync', (0, 1))
            feed('stamp', (8, 2, tick ^ (tick >> 1), 48))

        with patch('rzr_write.decode_packets', side_effect=packet_index):
            saved = archived_threads(epochs, first, Path('ptm_decode'), 0x10001000, schedules)
        image = Executable('test.elf', 'test.elf', 1, 1, ((0x81000000, bytes(16)),), ())
        config = dict(etmcr=0x10001000, mode=5, timestamp_period=65535, counter_period=0)
        doc = Document(cpu_document(pid, 'app', first, last - first, threads, config, image, 1, pft=saved))
        before_info, after_info = (info for info, _ in doc.pft())
        self.assertEqual((before_info['source'], before_info['timebase_words'], before_info['segment_flag']),
                         (0, [100, 110], 1))
        self.assertEqual((after_info['source'], after_info['timebase_words'], after_info['segment_flag']),
                         (2, [400, 410], 0))
        self.assertEqual([before_info['configuration_words'][5], after_info['configuration_words'][5]], [0, 1])

    def test_separate_pamp_buffers_associate_ptm_by_time_and_keep_event_gaps(self):
        pid, tid = 0x10006, 0x40010001
        frame = bytes((3, *([2] * 15)))
        primary = pa_block(91, [0x1000, 0x1000, 0x1000], frame * 3)
        events = (scheduler_block(0, 0, 100, 2, pid, tid)
                  + scheduler_block(1, 0, 120, 3, pid, tid)
                  + scheduler_block(3, 0, 400, 2, pid, tid)
                  + scheduler_block(4, 0, 500, 3, pid, tid))
        first, last, threads, epochs, _ = timeline(primary, pid, full_trace=True, event_data=events)
        self.assertEqual((first, last), (100, 502))
        epoch, = epochs
        self.assertIsNone(epoch.scheduler_epoch)
        self.assertTrue(epoch.clipped_start)
        schedule = threads[tid][2]
        self.assertEqual([row['scheduler_epoch'] for row in schedule], [0, 1])

        def index(command, feed, chunks):
            self.assertEqual(chunks, [epoch.streams[0]])
            self.assertEqual(command[1], '--packet-index')
            for sync, stamp, ticks in ((0, 8, 110), (15, 22, 410)):
                feed('isync', (sync, 1))
                feed('stamp', (stamp, 2, ticks ^ (ticks >> 1), 48))

        with patch('rzr_write.decode_packets', side_effect=index) as decoder:
            saved = archived_threads(epochs, first, Path('ptm_decode'), 0x10001000, {tid: schedule})
        decoder.assert_called_once()
        self.assertEqual([(item.bookmark, item.arm_ticks, item.scheduler_epoch, len(item.data)) for item in saved[tid]],
                         [(110, 110, 0, 10), (400, 410, 1, 9)])

    def test_pft_seed_precedes_counted_prefix_and_preserves_first_hardware_clock(self):
        restart = bytes.fromhex('08001000802000')
        prefix = restart + bytes.fromhex('8008')
        first_gray = (1000 ^ (1000 >> 1)) & 0x7f
        second_gray = 1075 ^ (1075 >> 1)
        first = len(prefix)
        second = first + 3
        for changed in (False, True):
            with self.subTest(changed=changed):
                payload = prefix + bytes((0x42, first_gray, 0, 0x46 if changed else 0x42, 0, 0))
                item = PftSlice(990, 1000, 0, payload)

                def cycle_index(command, feed, chunks, prefix_bytes):
                    self.assertEqual(command[1], '--cycle-index')
                    self.assertEqual(chunks[1], payload)
                    self.assertEqual(prefix_bytes, len(chunks[0]))
                    feed('cycle_restart', (0, 0x80001000))
                    feed('cycle', (len(restart), 8, 1, -1))
                    feed('cycle_stamp', (first, first_gray, 7))
                    feed('cycle', (second, 100, 0, -1))
                    feed('cycle_stamp', (second, second_gray, 14, 1) if changed else (second, second_gray, 14))

                with patch('rzr_write.decode_packets', side_effect=cycle_index):
                    result = rebase_slice_clock(item, Path('ptm_decode'), 0x10001000)
                self.assertEqual((result.bookmark, result.arm_ticks), (990, 992 if changed else 994))
                self.assertEqual(result.data[:first + 1], payload[:first + 1])
                self.assertEqual(result.data[first + 8:], payload[first + 2:])
                value = sum((byte & 0x7f) << (i * 7) for i, byte in enumerate(result.data[first + 1:first + 8]))
                self.assertEqual(timestamp_ticks(value, 'gray'), 1000)

    def test_native_user_marker_tracks_nested_scopes_and_pmu_wrap(self):
        events = Events()
        pid, tid = 0x10006, 0x40010001

        def feed(fifo, port, time, values):
            rows = []
            for value in values:
                rows.extend(events.feed(dict(kind='bookmark', master=2, fifo=fifo, register=port,
                                             ticks=time, value=value)))
            return rows

        feed(1, 6, 5, [0x020c2002, pid, tid])
        outer = feed(0, 9, 10, [0x00020020, tid, 0xfffffff0, 0, 0x17, 0x10000, 0xfffffff8,
                                 0x6574756f, 0x00000072])
        inner = feed(0, 9, 20, [0x00120020, tid, 5, 1, 0x17, 0x10000, 0x01020304, 2, 0x006e6e69])
        self.assertEqual([outer[0]['name'], inner[0]['name']], ['outer', 'inn'])
        first = feed(0, 9, 30, [0x00030014, tid, 20, 1, 1, 12])[-1]
        second = feed(0, 9, 35, [0x00030014, tid, 25, 0, 1, 20])[-1]
        self.assertEqual((first['depth'], second['depth']), (1, 0))
        self.assertEqual((second['kind'], second['cycle_delta_u32']), ('marker', 41))
        self.assertEqual(second['counter_event_ids'], [0x17])
        self.assertEqual(second['counter_deltas_u32'], [28])

    def test_native_fiber_marker_uses_fiber_identity(self):
        events = Events()
        pid, tid, fiber = 0x10006, 0x40010001, 0x20000004
        for value in (0x020c2001, pid, tid):
            list(events.feed(dict(kind='bookmark', master=1, fifo=1, register=6, ticks=3, value=value)))
        rows = []
        for time, words in ((10, (0x04048107, fiber, 0, 7, 0x0062616c)),
                            (18, (0x04024202, fiber, 0))):
            for value in words:
                rows.extend(events.feed(dict(kind='bookmark', master=1, fifo=0, register=15,
                                             ticks=time, value=value)))
        self.assertEqual((rows[-1]['scope'], rows[-1]['fiber_id'], rows[-1]['name']),
                         ('fiber', fiber, 'lab'))
        self.assertEqual((rows[-1]['start_ticks'], rows[-1]['stop_ticks']), (10, 18))
        for time, words in ((20, (0x01018200, fiber)), (24, (0x01014300, fiber))):
            for value in words:
                rows.extend(events.feed(dict(kind='bookmark', master=1, fifo=0, register=15,
                                             ticks=time, value=value)))
        self.assertEqual((rows[-1]['kind'], rows[-1]['start_incident'], rows[-1]['stop_incident']),
                         ('fiber', 2, 3))

    def test_kernel_syscall_pair_across_cores(self):
        events = Events()
        pid, tid = 0x10105, 0x40010001

        def send(core, tick, *values):
            rows = []
            for value in values:
                rows.extend(events.feed(dict(kind='bookmark', master=core + 1, fifo=1,
                                             register=6, value=value, ticks=tick)))
            return rows

        send(0, 5, 0x020c2001, pid, tid)
        nid = 0x1fed3211
        encoded = ~(nid + 0x162b09c8) & 0xffffffff
        send(0, 10, 0x041c0000, encoded, 33, 1, 2, 3, 4)
        send(0, 13, 0x030c0002, pid, tid)
        send(3, 20, 0x020c2008, pid, tid)
        rows = send(3, 23, 0x05100000, 33, 123, 456)
        pair = rows[-1]
        self.assertEqual((pair['nid'], pair['start_ticks'], pair['entry_core'], pair['exit_core']),
                         (nid, 10, 0, 3))
        self.assertEqual(pair['return_registers'], [123, 456])

    def test_call_pairs_drop_timing_on_missing_cycle_counts(self):
        calls = Calls()
        for values in ((0, 0x1000, 0x1004, 1, 1, 1, 4, 5), (1, 0x1010, 0x1014, 1, 4, 1, 4, 7),
                       (2, 0x1004, 0x1008, 1, 1, 1, 4, 2), (3, 0x1010, 0x1014, 1, 4, 1, 4, -1),
                       (4, 0x1008, 0x100c, 1, 0, 1, 4, 3)):
            calls.feed('range', values)
        self.assertEqual(dict(calls.calls[0x1010]),
                         dict(observed_calls=2, paired_returns=2, timed_returns=1, inclusive_cycles=7))

    def test_ptm_timestamp_cycles_follow_the_executed_call_or_return(self):
        output = io.StringIO()
        trace = Calls(output, calls_only=True)
        trace.feed('range', (1, 0x1000, 0x1004, 1, 1, 1, 4, 2))
        trace.feed('timestamp', (2, 10, 3))
        trace.feed('range', (3, 0x1010, 0x1014, 1, 4, 1, 4, 5))
        trace.feed('timestamp', (4, 20, 7))
        trace.feed('range', (5, 0x1004, 0x1008, 1, 0, 1, 4, 1))
        returned, = [row for row in map(json.loads, output.getvalue().splitlines()) if row['kind'] == 'return']
        self.assertEqual((returned['cycles'], returned['exclusive_cycles']), (8, 8))
        self.assertEqual(trace.cycle, 18)

    def test_ptm_elapsed_cycles_require_a_return_target_and_continuous_thread_run(self):
        for failure in (None, 'same_pc_resync', 'gap_before_entry', 'gap_after_return', 'exception',
                        'wrong_target', 'packet_gap', 'resync', 'clock_regression',
                        'clock_regression_before_entry', 'thread_resume'):
            with self.subTest(failure=failure):
                output = io.StringIO()
                calls = Calls(output, calls_only=True)
                calls.thread = (1, 2)
                schedule = [(100, 130, 1, 2)]
                if failure == 'thread_resume':
                    schedule = [(100, 118, 1, 2), (118, 130, 1, 2)]
                scheduled = ScheduledCalls(calls, schedule)
                calls.cycle_scope = lambda begin, end, thread: scheduled.identify(begin, end) == thread
                index = calls.cycle_index = WaypointCycles('binary')
                if failure == 'clock_regression_before_entry':
                    index.feed('cycle_stamp', (3, 101, 48))
                index.feed('cycle_stamp', (4, 100, 48))
                if failure == 'gap_before_entry':
                    index.feed('cycle_gap', (5,))
                index.feed('cycle', (7, 5, 1, -1))
                index.feed('cycle', (11, 4, 1, -1))
                if failure == 'exception':
                    index.feed('cycle_sync', (12,))
                    index.feed('cycle_exception', (13, 6))
                    self.assertIsNone(index.contiguous_cycles(7, 13))
                if failure == 'packet_gap':
                    index.feed('cycle_gap', (12,))
                index.feed('cycle', (13, 3, 0, -1))
                if failure == 'clock_regression':
                    index.feed('cycle_stamp', (13, 99, 48))
                index.feed('cycle', (18, 7, 1, 0x1008 if failure == 'wrong_target' else 0x1004))
                if failure == 'resync':
                    index.feed('cycle_sync', (19,))
                elif failure == 'same_pc_resync':
                    index.feed('cycle_sync', (19, 0x1004))
                if failure == 'gap_after_return':
                    index.feed('cycle_gap', (22,))
                index.feed('cycle_stamp', (24, 119, 48))

                calls.feed('range', (7, 0x1000, 0x1004, 1, 1, 1, 4, 5))
                calls.feed('range', (8, 0x1010, 0x1014, 1, 0, 1, 4, 0))
                calls.feed('boundary', (11, 7, 0x1014))
                calls.feed('range', (20, 0x1004, 0x1008, 1, 0, 1, 4, 2))

                returned, = [row for row in map(json.loads, output.getvalue().splitlines()) if row['kind'] == 'return']
                self.assertTrue(returned['matched_resume_address'])
                self.assertIsNone(returned['cycles'])
                self.assertIsNone(returned['exclusive_cycles'])
                if failure in (None, 'same_pc_resync', 'gap_before_entry', 'gap_after_return'):
                    self.assertEqual(returned['elapsed_cycles'], 14)
                    self.assertEqual(returned['elapsed_end_offset'], 18)
                    self.assertEqual(calls.calls[0x1010]['elapsed_cycle_returns'], 1)
                elif failure == 'exception':
                    self.assertEqual(returned['elapsed_cycles'], 20)
                    self.assertIsNone(index.contiguous_cycles(7, 18))
                else:
                    self.assertNotIn('elapsed_cycles', returned)

    def test_ptm_clock_markers_require_a_continuous_call_in_one_declared_phase(self):
        for result in ('333', '444', 'crosses_rate', 'conflicting_rate', 'other_run',
                       'missing_stamp', 'lost_cycle', 'different_segment', 'hardware_change'):
            with self.subTest(result=result):
                out = io.StringIO()
                calls = Calls(out, calls_only=True, clock_markers=True)
                calls.thread, calls.segment = (1, 2), 1
                calls.cycle_scope = lambda begin, end, thread: (
                    100 <= begin <= end <= 200 and thread == calls.thread and result != 'other_run')
                index = calls.cycle_index = WaypointCycles('binary')
                if result != 'missing_stamp':
                    index.feed('cycle_stamp', (4, 110, 48))
                index.feed('cycle', (7, 2, 1, -1))
                if result == 'lost_cycle':
                    index.feed('cycle_gap', (8,))
                index.feed('cycle', (19, 12, 1, 0x1004))
                index.feed('cycle_stamp', (20, 140, 48, result == 'hardware_change'))
                rate = 444_000_000 if result == '444' else 333_000_000
                calls.clock_markers[calls.thread].append((100, 120 if result == 'crosses_rate' else 150, rate))
                if result in ('crosses_rate', 'conflicting_rate'):
                    calls.clock_markers[calls.thread].append((120, 150, 444_000_000))
                entry_segment = 0 if result == 'different_segment' else calls.segment
                calls.stack = [Invocation(0x1010, 0x1004, 2, 0, 1, 7, entry_segment, thread=calls.thread)]
                calls.returned(21, 0x1004, 19, 14, 0)
                event, = map(json.loads, out.getvalue().splitlines())
                self.assertEqual(event['cycles'], 12)
                if result in ('333', '444'):
                    self.assertEqual(event['cpu_clock_hz'], rate)
                    self.assertEqual(event['clock_bracket_pa_ticks'], [110, 140])
                else:
                    self.assertNotIn('cpu_clock_hz', event)

    def test_ptm_active_cycles_require_a_counted_exception_and_proven_resume(self):
        for case in ('complete', 'nested_interrupt', 'restart_in_handler', 'clipped_stamp', 'loss',
                     'wrong_branch', 'other_thread', 'unmapped', 'disabled'):
            with self.subTest(case=case):
                output = io.StringIO()
                calls = Calls(output, calls_only=True, recover_active_cycles=case != 'disabled')
                calls.thread, calls.segment = (1, 2), 3
                calls.cycle_scope = lambda begin, end, owner: (
                    case != 'other_thread' and owner == calls.thread and 90 <= begin <= end <= 125)
                if case == 'clipped_stamp':
                    calls.schedule_bounds = 90, 125
                index = calls.cycle_index = WaypointCycles('binary')
                index.feed('cycle_stamp', (4, 100, 48))
                index.feed('cycle', (7, 5, 1, 0x1010))
                index.feed('cycle_waypoint', (11,))
                index.feed('cycle_exception', (13, 4))
                if case == 'loss':
                    index.feed('cycle_gap', (15,))
                if case == 'restart_in_handler':
                    index.feed('cycle_restart', (15, 0x2004))
                if case == 'nested_interrupt':
                    index.feed('cycle_exception', (15, 6))
                if case == 'unmapped':
                    index.unmapped.append(8)
                index.feed('cycle', (17, 8, 1, 0x1020 if case == 'wrong_branch' else 0x1014))
                index.feed('cycle', (18, 3, 1, 0x1004))
                if case != 'clipped_stamp':
                    index.feed('cycle_stamp', (22, 121, 48))

                calls.feed('range', (7, 0x1000, 0x1004, 1, 1, 1, 4, 5))
                calls.feed('range', (11, 0x1010, 0x1014, 1, 0, 1, 4, -1))
                calls.feed('boundary', (13, 9, 0x1014, 10))
                calls.feed('boundary', (14, 7, 0x2000))
                if case == 'nested_interrupt':
                    calls.feed('boundary', (15, 9, 0, 14))
                if case == 'restart_in_handler':
                    calls.feed('boundary', (15, 2, 0))
                calls.feed('range', (18, 0x1014, 0x1018, 1, 4, 1, 4, 3))
                calls.feed('range', (20, 0x1004, 0x1008, 1, 0, 1, 4, 1))

                returned, = [row for row in map(json.loads, output.getvalue().splitlines()) if row['kind'] == 'return']
                self.assertEqual(returned['exclusive_syscalls'], 1)
                self.assertNotIn('exclusive_interrupts', returned)
                if case in ('complete', 'nested_interrupt', 'unmapped', 'restart_in_handler', 'clipped_stamp'):
                    handler = 14 if case == 'nested_interrupt' else 8
                    self.assertEqual(returned['cycles'], 7)
                    self.assertEqual(returned['exclusive_cycles'], None if case == 'unmapped' else 7)
                    if case == 'restart_in_handler':
                        self.assertNotIn('exception_handler_cycles', returned)
                        self.assertNotIn('elapsed_cycles', returned)
                    else:
                        self.assertEqual((returned['exception_handler_cycles'], returned['elapsed_cycles']), (handler, 7 + handler))
                else:
                    self.assertIsNone(returned['cycles'])
                    self.assertNotIn('exception_handler_cycles', returned)

    def test_ptm_scheduler_slices_keep_only_proven_active_syscall_fragments(self):
        for case in ('complete', 'no_syscall', 'other_core', 'ambiguous', 'loss_in_handler',
                     'loss_in_active', 'premature_resume', 'wrong_branch', 'mixed_rates', 'kernel_only_slice',
                     'process_rates', 'foreign_marker', 'conflicting_marker', 'missing_rate'):
            with self.subTest(case=case):
                output = io.StringIO()
                calls = Calls(output, calls_only=True, recover_active_cycles=True, clock_markers=True)
                owner = dict(pid=1, tid=2)
                resume_at = 220 if case == 'kernel_only_slice' else 200
                events = [dict(owner, kind='scheduled', start_ticks=90, stop_ticks=150, core=0),
                          dict(owner, kind='scheduled', start_ticks=resume_at, stop_ticks=260, core=1)]
                if case == 'kernel_only_slice':
                    events.append(dict(owner, kind='scheduled', start_ticks=200, stop_ticks=210, core=2))
                syscall = dict(owner, kind='syscall', start_ticks=125, stop_ticks=resume_at + 14, entry_core=0,
                               exit_core=2 if case == 'other_core' else 1)
                if case != 'no_syscall':
                    events.append(syscall)
                if case == 'ambiguous':
                    events.append(syscall.copy())
                if case == 'mixed_rates':
                    events.extend((dict(owner, kind='user_marker', start_ticks=90, stop_ticks=155, name='pft-clock:333000000'),
                                   dict(owner, kind='user_marker', start_ticks=195, stop_ticks=260, name='pft-clock:444000000')))
                elif case in ('process_rates', 'foreign_marker', 'conflicting_marker', 'missing_rate'):
                    marker_pid = 3 if case == 'foreign_marker' else 1
                    events.append(dict(pid=marker_pid, tid=9, kind='user_marker', start_ticks=90, stop_ticks=155,
                                       name='pft-clock-process:333000000'))
                    if case != 'missing_rate':
                        events.append(dict(pid=marker_pid, tid=9, kind='user_marker', start_ticks=195, stop_ticks=260,
                                           name='pft-clock-process:444000000'))
                    if case == 'conflicting_marker':
                        events.append(dict(owner, kind='user_marker', start_ticks=90, stop_ticks=146,
                                           name='pft-clock:444000000'))
                else:
                    events.append(dict(owner, kind='user_marker', start_ticks=90, stop_ticks=260, name='pft-clock:333000000'))
                archive = ArchivedCalls(SimpleNamespace(find=lambda tag, *_: tag, fields=lambda *_: (0, 0, 0, 0),
                                                        cpu_events=lambda: events), calls, bounded=False)
                archive.start(0, dict(owner, source=0, timebase_words=(90, 100), segment_flag=0))
                clock = calls.cycle_index = WaypointCycles('binary')
                calls.schedule_bounds = 90, 150
                calls.cycle_scope = lambda first, last, _: 90 <= first <= last <= 150
                clock.feed('cycle_stamp', (4, 100, 48))
                clock.feed('cycle', (7, 5, 1, 0x1010))
                if case == 'loss_in_active':
                    clock.feed('cycle_gap', (9,))
                clock.feed('cycle_waypoint', (11,))
                clock.feed('cycle_exception', (13, 8))
                if case == 'loss_in_handler':
                    clock.feed('cycle_gap', (15,))
                clock.feed('cycle_restart', (17, 0x2000))
                if case == 'premature_resume':
                    clock.feed('cycle', (18, 2, 1, 0x1014))
                archive.feed('range', (7, 0x1000, 0x1004, 1, 1, 1, 4, 5))
                archive.feed('range', (11, 0x1010, 0x1014, 1, 0, 1, 4, -1))
                archive.feed('boundary', (13, 9, 0x1014, 10))
                archive.feed('boundary', (14, 7, 0x2000))
                archive.end()

                if case == 'kernel_only_slice':
                    archive.start(1, dict(owner, source=2, timebase_words=(200, 205), segment_flag=0))
                    clock = calls.cycle_index = WaypointCycles('binary', 205)
                    calls.schedule_bounds = 200, 210
                    calls.cycle_scope = lambda first, last, _: 200 <= first <= last <= 210
                    clock.feed('cycle_restart', (0, 0x2000))
                    clock.feed('cycle_stamp', (9, 13, 4))
                    archive.feed('boundary', (0, 2, 0))
                    archive.feed('boundary', (3, 7, 0x2000))
                    archive.end()

                resumed_segment = 2 if case == 'kernel_only_slice' else 1
                archive.start(resumed_segment, dict(owner, source=1, timebase_words=(resume_at, 240), segment_flag=0))
                clock = calls.cycle_index = WaypointCycles('binary')
                calls.schedule_bounds = resume_at, 260
                calls.cycle_scope = lambda first, last, _: resume_at <= first <= last <= 260
                clock.feed('cycle_restart', (0, 0x2000))
                clock.feed('cycle', (8, 22, 1, 0x1020 if case == 'wrong_branch' else 0x1014))
                clock.feed('cycle', (12, 17, 1, 0x1004))
                clock.feed('cycle_stamp', (20, 240, 48))
                archive.feed('boundary', (0, 2, 0))
                archive.feed('range', (12, 0x1014, 0x1018, 1, 4, 1, 4, 17))
                archive.feed('range', (16, 0x1004, 0x1008, 1, 0, 1, 4, 1))
                archive.end()
                archive.finish()

                returned, = [row for row in map(json.loads, output.getvalue().splitlines()) if row['kind'] == 'return']
                self.assertEqual(returned['exclusive_syscalls'], 1)
                if case in ('complete', 'mixed_rates', 'kernel_only_slice',
                            'process_rates', 'foreign_marker', 'conflicting_marker', 'missing_rate'):
                    self.assertEqual((returned['cycles'], returned['exclusive_cycles']), (25, 25))
                    self.assertEqual(returned['cycle_source'], 'ptm_scheduled_syscall')
                    self.assertEqual(returned.get('cpu_clock_hz'), 333_000_000 if case in ('complete', 'kernel_only_slice') else None)
                    quarters = 8 * 4 + 17 * 3 if case in ('mixed_rates', 'process_rates') else None
                    self.assertEqual(returned.get('inclusive_pa_quarter_ticks'), quarters)
                    self.assertEqual(returned.get('exclusive_pa_quarter_ticks'), quarters)
                else:
                    self.assertIsNone(returned['cycles'])

    def test_ptm_preemption_requires_a_counted_irq_and_a_proven_resume(self):
        for case in ('irq', 'fiq', 'clipped_start', 'after_branch', 'unmatched_waypoint', 'unlinked_syscall',
                     'wrong_resume', 'lost_prefix', 'overlapping_runs', 'fiber_irq', 'fiber_ended'):
            with self.subTest(case=case):
                output = io.StringIO()
                calls = Calls(output, calls_only=True, recover_active_cycles=True)
                owner = dict(pid=1, tid=2)
                next_start = 145 if case == 'overlapping_runs' else 200
                events = [dict(owner, kind='scheduled', start_ticks=90, stop_ticks=150, core=0),
                          dict(owner, kind='scheduled', start_ticks=next_start, stop_ticks=260, core=1)]
                logical = case in ('fiber_irq', 'fiber_ended')
                if logical:
                    events.append(dict(owner, kind='fiber', object_id=80, start_ticks=95,
                                       stop_ticks=195 if case == 'fiber_ended' else 260,
                                       start_incident=0, stop_incident=0))
                archive = ArchivedCalls(SimpleNamespace(find=lambda tag, *_: tag, fields=lambda *_: (0, 0, 0, 0),
                                                        cpu_events=lambda: events), calls, bounded=False,
                                        fiber_code=0x4000 if logical else None)
                first_slice = dict(owner, source=0, timebase_words=(94 if case == 'clipped_start' else 90, 100),
                                   segment_flag=0)
                archive.start(0, first_slice)
                if logical:
                    # The transfer into this run has already been decoded.
                    calls.fibers.active_run, = calls.fibers.spans
                    calls.fibers.known = True
                calls.schedule_bounds = 90, 150
                calls.cycle_scope = lambda first, last, _: 90 <= first <= last <= 150
                clock = calls.cycle_index = WaypointCycles('binary')
                clock.feed('cycle_stamp', (4, 100, 48))
                clock.feed('cycle', (7, 5, 1, 0x1010))
                if case in ('after_branch', 'unmatched_waypoint'):
                    clock.feed('cycle', (11, 2, 1, -1))
                else:
                    clock.feed('cycle_waypoint', (11,))
                clock.feed('cycle_exception', (13, 8))
                clock.feed('cycle', (17, 19, 1, 0x2014))
                exception = {'fiq': 15, 'unlinked_syscall': 10}.get(case, 14)
                archive.feed('range', (7, 0x1000, 0x1004, 1, 1, 1, 4, 5))
                archive.feed('range', (10 if case == 'unmatched_waypoint' else 11,
                                       0x1010, 0x1014, 1, 0, 1, 4, -1))
                archive.feed('boundary', (13, 9, 0x1014, exception))
                archive.feed('boundary', (17, 7, 0x2014))
                archive.end(first_slice)

                archive.start(1, dict(owner, source=1, timebase_words=(next_start, 240), segment_flag=0))
                calls.schedule_bounds = next_start, 260
                calls.cycle_scope = lambda first, last, _: next_start <= first <= last <= 260
                clock = calls.cycle_index = WaypointCycles('binary')
                clock.feed('cycle_restart', (0, 0x2000))
                if case == 'lost_prefix':
                    clock.feed('cycle_gap', (4,))
                clock.feed('cycle', (8, 22, 1, 0x1020 if case == 'wrong_resume' else 0x1014))
                clock.feed('cycle', (12, 17, 1, 0x1004))
                clock.feed('cycle_stamp', (20, 240, 48))
                archive.feed('boundary', (0, 2, 0))
                archive.feed('range', (12, 0x1014, 0x1018, 1, 4, 1, 4, 17))
                archive.feed('range', (16, 0x1004, 0x1008, 1, 0, 1, 4, 1))
                archive.end()
                archive.finish()

                returned, = [row for row in map(json.loads, output.getvalue().splitlines()) if row['kind'] == 'return']
                if case in ('irq', 'fiq', 'clipped_start', 'after_branch', 'fiber_irq'):
                    cycles = 27 if case == 'after_branch' else 25
                    self.assertEqual((returned['cycles'], returned['exclusive_cycles']), (cycles, cycles))
                    self.assertEqual(returned['cycle_source'], 'ptm_scheduled_interrupt')
                    self.assertEqual(returned['exclusive_interrupts'], 1)
                    if logical:
                        self.assertEqual(returned['fiber_id'], 80)
                else:
                    self.assertIsNone(returned['cycles'])

    def test_ptm_estimates_a_slice_edge_only_with_a_corroborated_clock_request(self):
        for case in ('verified', 'request_missing', 'failed_write', 'requested_other_rate', 'one_interval',
                     'active_write', 'foreign_request', 'trace_gap', 'clock_regression'):
            with self.subTest(case=case):
                calls = Calls(infer_clock=True)
                owner = (1, 2)
                scheduled = dict(kind='scheduled', pid=1, tid=2, start_ticks=95, stop_ticks=250, core=0)
                request = dict(kind='syscall', pid=2 if case == 'foreign_request' else 1, tid=7,
                               start_ticks=70, stop_ticks=80, nid=0x74DB5AE5,
                               arguments=(444 if case == 'requested_other_rate' else 333,),
                               return_value=0x802B0000 if case == 'failed_write' else 0)
                events = [scheduled]
                if case != 'request_missing':
                    events.append(request)
                if case == 'active_write':
                    events.append(dict(request, start_ticks=190, stop_ticks=210))
                archive = ArchivedCalls(SimpleNamespace(find=lambda tag, *_: tag, fields=lambda *_: (0, 0, 0, 0),
                                                        cpu_events=lambda: events), calls, bounded=False)
                archive.start(0, dict(pid=owner[0], tid=owner[1], source=0, timebase_words=(95, 100), segment_flag=0))
                calls.schedule_bounds = 95, 250
                calls.cycle_scope = lambda begin, end, _: 95 <= begin <= end <= 250
                clock = calls.cycle_index = WaypointCycles('binary')
                clock.feed('cycle', (4, 0, 0, -1))
                clock.feed('cycle_stamp', (4, 100, 48))
                clock.feed('cycle', (10, 40, 0, -1))
                clock.feed('cycle_stamp', (10, 140, 48))
                clock.feed('cycle', (20, 40, 0, -1))
                if case != 'one_interval':
                    clock.feed('cycle_stamp', (20, 135 if case == 'clock_regression' else 180, 48))
                if case == 'trace_gap':
                    clock.feed('cycle_gap', (30,))
                clock.feed('cycle', (40, 8, 1, -1))
                clock.feed('cycle', (50, 9, 1, 0x1004))
                expected = 333_000_000 if case == 'verified' else None
                self.assertIsNone(clock.estimate_clock(40, 50))
                self.assertEqual(calls.fragment_clock_rate(40, 50, (180, 230)), expected)
                entry = Invocation(0x1010, 0x1004, 0, 0, 1, 40, calls.segment, thread=calls.thread)
                self.assertIsNone(calls.requested_active_clock(entry, 50, 10))
                calls.output = output = io.StringIO()
                calls.stack = [entry]
                calls.returned(51, 0x1004, 50, 9, 0)
                result, = map(json.loads, output.getvalue().splitlines())
                self.assertEqual(result['cycles'], 9)
                self.assertEqual(result.get('estimated_cpu_clock_hz'), expected)
                if expected is not None:
                    self.assertEqual(result['clock_estimate_source'], 'ptm_and_clock_request')
                    self.assertEqual(result['clock_estimate_pa_ticks'], [180, 250])
                else:
                    self.assertNotIn('clock_estimate_source', result)

    def test_incomplete_call_retains_only_its_witnessed_interrupt_prefix(self):
        for case in ('owned', 'disabled', 'unmapped_bytes', 'packet_loss', 'prior_exception', 'other_handler',
                     'foreign_stamp', 'other_segment', 'unobserved_entry'):
            with self.subTest(case=case):
                output = io.StringIO()
                calls = Calls(output, calls_only=True, recover_active_cycles=case != 'disabled')
                calls.thread, calls.segment, calls.core = (1, 2), 0, 1
                calls.cycle_scope = lambda a, b, owner: owner == calls.thread and 100 <= a <= b <= 160
                clock = calls.cycle_index = WaypointCycles('binary')
                clock.feed('cycle', (4, 0, 0, -1))
                clock.feed('cycle_stamp', (4, 100, 48))
                clock.feed('cycle', (7, 1, 1, -1))
                if case == 'packet_loss':
                    clock.feed('cycle_gap', (8,))
                if case == 'prior_exception':
                    clock.feed('cycle_exception', (9, 1))
                if case == 'unmapped_bytes':
                    clock.unmapped.append(9)
                clock.feed('cycle', (10, 4, 1, -1))
                clock.feed('cycle_exception', (12, 3))
                clock.feed('cycle', (16, 30, 0, -1))
                clock.feed('cycle_stamp', (16, 161 if case == 'foreign_stamp' else 160, 48))
                clock.handler_entry = 12, 10 if case == 'other_handler' else 14
                entered = Invocation(0x1010, 0x1004, 0, 0, 1, 7, 1 if case == 'other_segment' else 0,
                                     thread=calls.thread, interrupts=1,
                                     active_start=None if case == 'unobserved_entry' else (0, 7, None))
                calls.discard_entries([entered], 22, 'unmapped_control_flow', None)
                event, = map(json.loads, output.getvalue().splitlines())
                self.assertEqual(event['kind'], 'incomplete_call')
                self.assertEqual(event['trace_offset'], 22)
                self.assertNotIn('cycles', event)
                self.assertEqual(event.get('observed_active_prefix_cycles'), 7 if case == 'owned' else None)
                self.assertEqual(event.get('observed_active_prefix_stop_offset'), 12 if case == 'owned' else None)

    def test_stock_syscall_timer_excludes_an_irq_inside_the_observed_handler_once(self):
        for case in ('nested_irq', 'unknown_exception', 'irq_after_resume', 'multiple_syscalls'):
            with self.subTest(case=case):
                calls = Calls()
                calls.segment, calls.schedule_bounds = 0, (100, 200)
                clock = calls.cycle_index = WaypointCycles('binary')
                clock.feed('cycle_exception', (10, 2))
                nested = 25 if case == 'irq_after_resume' else 15
                clock.feed('cycle_exception', (nested, 3))
                if case != 'unknown_exception':
                    clock.nested_handler_irqs.add(nested)
                clock.handlers[10] = 20
                clock.syscall_handlers.add(10)
                anchors = {4: 110, 10: 121, 20: 170, 30: 179}
                calls.stock_pa_clock = Mock(endpoints=lambda start, stop, _: (anchors[start], anchors[stop]))
                entered = Invocation(0x1010, 0x1004, 0, 0, 1, 4, 0,
                                     syscalls=2 if case == 'multiple_syscalls' else 1)
                expected = 20 if case == 'nested_irq' else None
                self.assertEqual(calls.stock_exception_ticks(entered, 30), expected)

    def test_stock_irq_endpoints_require_a_counted_restart_inside_the_handler(self):
        for case in ('counted', 'no_count', 'wrong_count', 'packet_loss', 'outside_handler', 'rate_change'):
            with self.subTest(case=case):
                index = WaypointCycles('binary')
                index.feed('cycle', (4, 0, 0, -1))
                index.feed('cycle_stamp', (4, 100, 48))
                index.feed('cycle', (8, 10, 1, 0x1010))
                index.feed('cycle_exception', (12, 20))
                if case == 'no_count':
                    index.feed('cycle_restart', (14, 0x9000))
                else:
                    index.feed('cycle_restart', (14, 0x9000, 19 if case == 'wrong_count' else 20))
                if case == 'packet_loss':
                    index.feed('cycle_gap', (15,))
                index.feed('cycle', (18, 20, 1, 0x1014))
                index.feed('cycle', (22, 10, 1, 0x1002))
                index.feed('cycle', (26, 20, 0, -1))
                index.feed('cycle_stamp', (26, 200, 48, case == 'rate_change'))
                resume = 13 if case == 'outside_handler' else 18
                result = index.counted_handler_pa_endpoints(8, 12, resume, 22, 333_000_000)
                self.assertEqual(result, (110, 180) if case == 'counted' else None)

    def test_ptm_infers_active_syscall_fragment_rate_at_a_counted_slice_edge(self):
        for case in ('counted', 'interrupt', 'packet_loss', 'foreign_clock', 'rate_change', 'other_rate'):
            with self.subTest(case=case):
                calls = Calls(infer_clock=True, recover_active_cycles=True)
                calls.thread, calls.segment, calls.core = (1, 2), 0, 0
                calls.schedule_bounds = (90, 230)
                calls.cycle_scope = lambda first, last, _: (101 if case == 'foreign_clock' else 90) <= first <= last <= 230
                clock = calls.cycle_index = WaypointCycles('binary')
                for offset, cycles, tick in ((4, 0, 100), (10, 40, 140), (20, 40, 180)):
                    clock.feed('cycle', (offset, cycles, 0, -1))
                    clock.feed('cycle_stamp', (offset, tick, 48))
                clock.feed('cycle', (23, 10, 1, -1))
                if case == 'packet_loss':
                    clock.feed('cycle_gap', (25,))
                clock.feed('cycle_exception', (27, 9))
                clock.feed('cycle', (30, 21, 0, -1))
                clock.feed('cycle_stamp', (30, 210 if case == 'other_rate' else 220, 48, case == 'rate_change'))
                entry = Invocation(0x1010, 0x1004, 0, 0, 1, 23, 0, thread=calls.thread,
                                   active_start=(0, 23, None))
                trap = ScheduledInterruption(210, 300, 0, 0, interrupt=case == 'interrupt')
                fragment = calls.active_fragment(entry, 27, trap=trap)
                self.assertIsNone(clock.estimate_clock(23, 27))
                if case == 'packet_loss':
                    self.assertIsNone(fragment)
                else:
                    self.assertEqual(fragment.cycles, 9)
                    if case == 'counted':
                        self.assertEqual((fragment.cpu_hz, fragment.pa_quarter_ticks), (333_000_000, 36))
                    else:
                        self.assertIsNone(fragment.pa_quarter_ticks)

    def test_ptm_estimates_same_run_handlers_only_with_matching_clock_evidence(self):
        for case in ('counted_handler', 'restart_before_call', 'restart_in_handler', 'unmatched_restart',
                     'hard_gap', 'conflicting_rate', 'short_right_flank'):
            with self.subTest(case=case):
                clock = WaypointCycles('binary')
                for offset, stamp, cycles in ((10, 100, 0), (20, 140, 40), (30, 180, 40)):
                    clock.feed('cycle', (offset, cycles, 0, -1))
                    clock.feed('cycle_stamp', (offset, stamp, 48))
                if case == 'counted_handler':
                    clock.feed('cycle_exception', (43, 40))
                    clock.feed('cycle', (48, 40, 1, 0x1020))
                elif case == 'hard_gap':
                    clock.feed('cycle_gap', (35,))
                else:
                    restart = 45 if case in ('restart_in_handler', 'unmatched_restart') else 35
                    clock.feed('cycle_restart', (restart, 0x2000))
                    if case == 'restart_in_handler':
                        clock.handlers[43] = 48
                for offset, stamp, cycles in ((60, 300, 40), (70, 340, 40), (80, 380, 40)):
                    if case == 'short_right_flank' and offset == 80:
                        break
                    if case == 'conflicting_rate':
                        stamp = 300 + 3 * (stamp - 300) // 4
                    clock.feed('cycle', (offset, cycles, 0, -1))
                    clock.feed('cycle_stamp', (offset, stamp, 48))
                self.assertIsNone(clock.estimate_clock(40, 50))
                estimated = clock.estimate_clock(40, 50, across_handlers=True)
                if case in ('counted_handler', 'restart_before_call', 'restart_in_handler'):
                    self.assertEqual(estimated[0], 333_000_000)
                else:
                    self.assertIsNone(estimated)

    def test_ptm_archived_stamp_seeds_only_matching_partial_clock_bits(self):
        first = 10_553_846_705
        second = first + 16
        gray = lambda tick: tick ^ (tick >> 1)
        for case in ('matching', 'other_prefix', 'lost_prefix'):
            with self.subTest(case=case):
                clock = WaypointCycles('gray', first)
                clock.feed('cycle_restart', (0, 0x2000))
                if case == 'lost_prefix':
                    clock.feed('cycle_gap', (2,))
                low = gray(first) & ((1 << 28) - 1)
                clock.feed('cycle_stamp', (4, low ^ (case == 'other_prefix'), 28))
                clock.feed('cycle_stamp', (8, gray(second) & ((1 << 7) - 1), 7))
                self.assertEqual(list(clock.stamp_times), [first, second] if case == 'matching' else [])
        clock = WaypointCycles('gray', first)
        wide = (1 << 57) + second
        clock.feed('cycle_stamp', (4, gray(wide), 64))
        self.assertEqual(clock.stamp_at(4), wide)

    def test_ptm_elapsed_pa_requires_two_clean_anchors_for_each_endpoint(self):
        for case in ('333', 'steady_333', '444', 'unmapped_resume', 'fractional_444', 'clock_boundary', 'other_run',
                     'different_segment', 'wrong_return_pc', 'gap_at_entry', 'gap_at_return',
                     'clock_regression', 'missing_stamp', 'unexplained_delay', 'disabled'):
            with self.subTest(case=case):
                output = io.StringIO()
                calls = Calls(output, calls_only=True, clock_markers=True, elapsed_pa=case != 'disabled')
                calls.thread, calls.segment = (1, 2), 1
                calls.cycle_scope = lambda begin, end, owner: (
                    owner == calls.thread and 98 <= begin <= end <= 180 and case != 'other_run')
                rate = 444_000_000 if case in ('444', 'fractional_444') else 333_000_000
                stop = 140 if case == 'clock_boundary' else 180
                calls.clock_markers[calls.thread].append((98, stop, rate))
                if case == 'clock_boundary':
                    calls.clock_markers[calls.thread].append((stop, 180, 444_000_000))
                clock = calls.cycle_index = WaypointCycles('binary')
                clock.feed('cycle', (4, 0, 0, -1))
                clock.feed('cycle_stamp', (4, 100, 48))
                if case == 'gap_at_entry':
                    clock.feed('cycle_gap', (6,))
                lead = 6 if case == 'fractional_444' else 8
                clock.feed('cycle', (7, lead, 1, 0x1010))
                clock.feed('cycle', (10, 12 - lead, 0, -1))
                clock.feed('cycle_stamp', (10, 109 if rate == 444_000_000 else 112, 48))
                # The interruption cuts the cycle ledger inside the call.
                steady = case == 'steady_333'
                if not steady:
                    clock.feed('cycle_gap', (14,))
                clock.feed('cycle', (20, 44 if steady else 0, 0, -1))
                after_gap = 105 if case == 'clock_regression' else 156
                clock.feed('cycle_stamp', (20, after_gap, 48))
                clock.feed('cycle', (22, 4, 1, 0x1008 if case == 'wrong_return_pc' else 0x1004))
                if case == 'gap_at_return':
                    clock.feed('cycle_gap', (24,))
                clock.feed('cycle', (28, 8, 0, -1))
                if case != 'missing_stamp':
                    clock.feed('cycle_stamp', (28, after_gap + (9 if rate == 444_000_000 else 12)
                                              + (case == 'unexplained_delay'), 48))
                entry_segment = 0 if case == 'different_segment' else calls.segment
                calls.stack = [Invocation(0x1010, 0x1004, 8 if steady else 0, 0, 1, 7, entry_segment,
                                          thread=calls.thread)]
                unmapped = case == 'unmapped_resume'
                calls.returned(25, 0x1004, 25 if unmapped else 22, 60 if steady else 0, 0 if steady else 1,
                               observed_resume=unmapped)
                event, = map(json.loads, output.getvalue().splitlines())
                self.assertEqual(event['cycles'], 52 if steady else None)
                self.assertEqual(event['exclusive_cycles'], 52 if steady else None)
                if case in ('333', 'steady_333', '444', 'unmapped_resume'):
                    begin, end = (106, 159) if case == '444' else (108, 160)
                    self.assertEqual((event['elapsed_start_pa_ticks'], event['elapsed_stop_pa_ticks']), (begin, end))
                    self.assertEqual(event['elapsed_pa_ticks'], end - begin)
                    self.assertEqual(event['elapsed_pa_stop_offset'], 22)
                else:
                    self.assertNotIn('elapsed_pa_ticks', event)
                if case in ('fractional_444', 'unexplained_delay'):
                    expected = [54, 55] if case == 'fractional_444' else [52, 53]
                    self.assertEqual(event['elapsed_pa_tick_range'], expected)
                    self.assertEqual(event['elapsed_pa_source'], 'ptm_endpoint_bounds')

    def test_ptm_elapsed_pa_carries_a_call_anchor_through_a_scheduled_resume(self):
        output = io.StringIO()
        calls = Calls(output, calls_only=True, clock_markers=True, elapsed_pa=True)
        archive = ArchivedCalls(SimpleNamespace(find=lambda *_: None), calls, bounded=True)
        thread = (1, 2)
        archive.spans[thread] = [(96, 140, 0), (197, 240, 1)]
        archive.starts[thread] = [96, 197]
        calls.clock_markers[thread] = [(96, 140, 333_000_000), (197, 240, 444_000_000)]
        archive.start(0, dict(pid=1, tid=2, source=0, timebase_words=(96, 100), segment_flag=0))
        first = calls.cycle_index = WaypointCycles('binary')
        calls.cycle_scope = lambda a, b, key: key == thread and 96 <= a <= b <= 140
        first.feed('cycle', (4, 0, 0, -1))
        first.feed('cycle_stamp', (4, 100, 48))
        first.feed('cycle', (7, 8, 1, 0x1010))
        first.feed('cycle', (10, 4, 0, -1))
        first.feed('cycle_stamp', (10, 112, 48))
        archive.feed('range', [7, 0x1000, 0x1004, 1, 1, 1, 4, 8, 0x1010])
        archive.end()

        archive.start(1, dict(pid=1, tid=2, source=1, timebase_words=(197, 200), segment_flag=0))
        last = calls.cycle_index = WaypointCycles('binary')
        calls.cycle_scope = lambda a, b, key: key == thread and 197 <= a <= b <= 240
        last.feed('cycle', (20, 0, 0, -1))
        last.feed('cycle_stamp', (20, 200, 48))
        last.feed('cycle', (22, 4, 1, 0x1004))
        last.feed('cycle', (28, 8, 0, -1))
        last.feed('cycle_stamp', (28, 209, 48))
        archive.feed('range', [22, 0x1010, 0x1014, 1, 4, 1, 4, 4, -1])
        archive.feed('range', [25, 0x1004, 0x1008, 1, 0, 1, 4, 0, -1])
        call, result = map(json.loads, output.getvalue().splitlines())
        self.assertEqual((call['source_segment'], result['segment']), (0, 1))
        self.assertEqual(result['elapsed_pa_ticks'], 95)
        self.assertEqual(result['elapsed_pa_entry_bracket'], [100, 112])
        self.assertEqual(result['elapsed_pa_return_bracket'], [200, 209])
        self.assertEqual((result['elapsed_pa_start_cpu_hz'], result['elapsed_pa_stop_cpu_hz']),
                         (333_000_000, 444_000_000))
        self.assertIsNone(result['cycles'])
        self.assertIsNone(result['exclusive_cycles'])

    def test_ptm_anchor_resolves_a_fractional_window_only_inside_one_counter_tick(self):
        for trailing, expected in ((205, None), (206, 204), (207, None)):
            with self.subTest(trailing=trailing):
                clock = WaypointCycles('binary')
                clock.feed('cycle', (4, 0, 0, -1))
                clock.feed('cycle_stamp', (4, 200, 48))
                clock.feed('cycle', (7, 6, 1, 0x1010))
                clock.feed('cycle', (10, 3, 0, -1))
                clock.feed('cycle_stamp', (10, trailing, 48))
                self.assertEqual(clock.anchored_pa_tick(7, 444_000_000), expected)

    def test_inferred_cross_core_syscall_return_uses_native_resume_and_following_stamp(self):
        for case in ('observed', 'interrupt', 'different_thread', 'wrong_segment', 'gap', 'outside_owner',
                     'resume_outside_run', 'resume_after_return'):
            with self.subTest(case=case):
                calls = Calls(infer_clock=True, elapsed_pa=True)
                calls.thread, calls.segment, calls.core = (1, 2), 2, 1
                calls.schedule_bounds = (140, 180)
                calls.cycle_scope = lambda a, b, key: key == calls.thread and 140 <= a <= b <= (
                    164 if case == 'outside_owner' else 180)
                clock = calls.cycle_index = WaypointCycles('binary')
                clock.feed('cycle', (7, 1, 1, 0x2200))
                clock.feed('cycle', (12, 4, 1, 0x1004))
                if case == 'gap':
                    clock.feed('cycle_gap', (17,))
                clock.feed('cycle', (20, 9, 0, -1))
                clock.feed('cycle_stamp', (20, 166, 48))
                entry = Invocation(0x2200, 0x1004, 0, 0, 1, 5, 1,
                                   thread=(1, 3) if case == 'different_thread' else calls.thread,
                                   entry_pa=PaEndpoint((110, 110), 333_000_000, (90, 120)))
                entry.handler_recovery = 'ptm_scheduled_interrupt' if case == 'interrupt' else 'ptm_scheduled_syscall'
                entry.active_start = (1 if case == 'wrong_segment' else 2,
                                      13 if case == 'resume_after_return' else 7,
                                      139 if case == 'resume_outside_run' else 150)
                result = calls.anchored_pa_elapsed(entry, 15, 0x1004, 12, False)
                if case == 'observed':
                    first, last, rate, offset = result
                    self.assertEqual(first.ticks, (110, 110))
                    self.assertEqual((last.ticks, last.cpu_hz, last.scheduler_bound), ((150, 166), None, True))
                    self.assertIsNone(rate)
                    self.assertEqual(offset, 12)
                else:
                    self.assertIsNone(result)

    def test_inferred_syscall_entry_uses_prior_stamp_inside_the_trapping_run(self):
        for case in ('observed', 'interrupt', 'gap_before_entry', 'unknown_entry', 'other_segment', 'outside_run'):
            with self.subTest(case=case):
                calls = Calls(infer_clock=True, elapsed_pa=True, recover_active_cycles=True)
                calls.thread, calls.segment, calls.core = (1, 2), 1, 0
                calls.interrupted_pc = 0x2204
                calls.schedule_bounds = (100, 140)
                calls.cycle_scope = lambda a, b, key: key == calls.thread and 100 <= a <= b <= 140
                clock = calls.cycle_index = WaypointCycles('binary')
                clock.feed('cycle', (4, 0, 0, -1))
                clock.feed('cycle_stamp', (4, 106 if case != 'outside_run' else 99, 48))
                if case == 'gap_before_entry':
                    clock.feed('cycle_gap', (6,))
                clock.feed('cycle', (8, 7, 1, 0x2200))
                clock.feed('cycle_exception', (12, 4))
                clock.handler_entry = (12, 14 if case == 'interrupt' else 2)
                entry = Invocation(0x2200, 0x1004, 0, 0, 1, 9 if case == 'unknown_entry' else 8,
                                   2 if case == 'other_segment' else 1, thread=calls.thread,
                                   active_start=(1, 8, None))
                calls.stack.append(entry)
                calls.suspend_in_handler(ScheduledInterruption(126, 155, 0, 1, interrupt=case == 'interrupt'))
                if case == 'observed':
                    self.assertEqual(entry.entry_pa, PaEndpoint((106, 126), None, (106, 126), scheduler_bound=True))
                else:
                    self.assertIsNone(entry.entry_pa)

    def test_inferred_ult_elapsed_bounds_follow_the_saved_stack_between_runs(self):
        for case in ('observed', 'counted_sync', 'packet_loss', 'outside_run', 'different_ult',
                     'ambiguous_context', 'same_activation', 'unproved_return'):
            with self.subTest(case=case):
                calls = Calls(infer_clock=True, elapsed_pa=True)
                calls.thread, calls.segment, calls.core = (1, 2), 1, 0
                calls.cycle_scope = lambda a, b, key: key == calls.thread and 100 <= a <= b <= 160
                scope = calls.fibers = Fibers(0, (), calls.thread, {})
                scope.active_run = FiberRun(105, 140, 9, 0, 'ult')
                first = calls.cycle_index = WaypointCycles('binary')
                first.feed('cycle_stamp', (4, 108, 48))
                if case == 'counted_sync':
                    first.feed('cycle_restart', (5, 0x1010, 14))
                elif case == 'packet_loss':
                    first.feed('cycle_gap', (5,))
                first.feed('cycle', (7, 9, 1, -1))
                first.feed('cycle_stamp', (15, 132, 48))
                entry = Invocation(0x1010, 0x1004, 0, 0, 1, 7, 1, thread=calls.thread,
                                   ult_entry_bracket=calls.ult_pa_bracket(7))

                calls.thread, calls.segment, calls.core = (1, 3), 2, 1
                calls.cycle_scope = lambda a, b, key: key == calls.thread and 200 <= a <= b <= 250
                scope = calls.fibers = Fibers(0, (), calls.thread, {})
                scope.active_run = FiberRun(202, 249, 10 if case == 'different_ult' else 9,
                                            0 if case == 'same_activation' else 1, 'ult')
                scope.known = case != 'ambiguous_context'
                last = calls.cycle_index = WaypointCycles('binary')
                last.feed('cycle_stamp', (8, 199 if case == 'outside_run' else 210, 48))
                last.feed('cycle', (12, 5, 1, 0x1000 if case == 'unproved_return' else 0x1004))
                last.feed('cycle_stamp', (21, 232, 48))
                resolved = calls.anchored_pa_elapsed(entry, 17, 0x1004, 12, False)
                if case in ('observed', 'counted_sync'):
                    self.assertEqual(resolved, (PaEndpoint((108, 132), None, (108, 132), ult_bracket=True),
                                                PaEndpoint((210, 232), None, (210, 232), ult_bracket=True),
                                                None, 12))
                else:
                    self.assertIsNone(resolved)

    def test_ult_elapsed_prefix_requires_native_schedule_in_and_continuous_branch_evidence(self):
        cases = ('observed', 'missing_schedule_in', 'missing_sync', 'restart_before_branch',
                 'loss_after_branch', 'non_flow_packet', 'foreign_stamp', 'fiber_owner')
        for case in cases:
            with self.subTest(case=case):
                calls = Calls(infer_clock=True, elapsed_pa=True)
                calls.thread = (1, 2)
                calls.schedule_bounds = (100, 150)
                calls.cycle_scope = lambda a, b, owner: owner == calls.thread and 100 <= a <= b <= 150
                calls.fibers = Fibers(0, (), calls.thread, {})
                calls.fibers.active_run = FiberRun(106, 146, 9, 0, 'fiber' if case == 'fiber_owner' else 'ult')
                clock = calls.cycle_index = WaypointCycles('binary')
                if case != 'missing_schedule_in':
                    clock.native_run_start = 100
                if case != 'missing_sync':
                    clock.feed('cycle_restart', (0, 0x1010))
                if case == 'restart_before_branch':
                    clock.feed('cycle_restart', (5, 0x1020, 1))
                clock.feed('cycle', (8, 2, int(case != 'non_flow_packet'), -1))
                if case == 'loss_after_branch':
                    clock.feed('cycle_gap', (10,))
                clock.feed('cycle', (20, 3, 0, -1))
                clock.feed('cycle_stamp', (20, 151 if case == 'foreign_stamp' else 120, 48))
                result = calls.ult_pa_bracket(8)
                if case == 'observed':
                    self.assertEqual(result, (calls.fibers.active_run,
                                             PaEndpoint((100, 120), None, (100, 120), scheduler_bound=True,
                                                        ult_bracket=True)))
                else:
                    self.assertIsNone(result)

    def test_ptm_elapsed_uses_one_adjacent_stamp_in_the_declared_owner_run(self):
        for case in ('later', 'earlier', 'gap', 'rate_notice', 'outside_marker',
                     'outside_owner', 'contradiction'):
            with self.subTest(case=case):
                clock = WaypointCycles('binary')
                calls = Calls(clock_markers=True, elapsed_pa=True)
                calls.thread, calls.cycle_index = (1, 2), clock
                owner_stop = 211 if case == 'outside_owner' else 220
                marker_stop = 211 if case == 'outside_marker' else 220
                calls.cycle_scope = lambda a, b, key: key == calls.thread and 95 <= a <= b <= owner_stop
                rate = 333_000_000 if case == 'earlier' else 444_000_000
                calls.clock_markers[calls.thread] = [(95, marker_stop, rate)]
                if case == 'earlier':
                    clock.feed('cycle', (2, 0, 0, -1))
                    clock.feed('cycle_stamp', (2, 96, 48))
                clock.feed('cycle', (4, 5 if case == 'earlier' else 0, 0, -1))
                clock.feed('cycle_stamp', (4, 100 if case == 'earlier' else 200, 48))
                clock.feed('cycle', (7, 6 if case == 'earlier' else 8, 1, 0x1010))
                clock.feed('cycle', (10, 5, 0, -1))
                clock.feed('cycle_stamp', (10, 112 if case == 'earlier' else 210, 48))
                if case != 'earlier':
                    if case == 'gap':
                        clock.feed('cycle_gap', (12,))
                    clock.feed('cycle', (14, 5 if case == 'contradiction' else 3, 0, -1))
                    clock.feed('cycle_stamp', (14, 212, 48, case == 'rate_notice'))
                endpoint = calls.pa_endpoint(7)
                prior = (106, 107) if case == 'earlier' else (206, 207)
                self.assertEqual(clock.anchored_pa_ticks(7, rate), prior)
                if case == 'later':
                    self.assertEqual((endpoint.ticks, endpoint.bounds), ((206, 206), (200, 212)))
                elif case == 'earlier':
                    self.assertEqual((endpoint.ticks, endpoint.bounds), ((107, 107), (96, 112)))
                else:
                    self.assertEqual((endpoint.ticks, endpoint.bounds), (prior, (200, 210)))

    def test_ptm_elapsed_uses_a_farther_stamp_only_with_continuous_owned_cycles(self):
        for case in ('complete', 'outside_owner', 'outside_marker', 'gap', 'rate_notice'):
            with self.subTest(case=case):
                clock = WaypointCycles('binary')
                calls = Calls(clock_markers=True, elapsed_pa=True)
                calls.thread, calls.cycle_index = (1, 2), clock
                owner_start = 101 if case == 'outside_owner' else 100
                marker_start = 101 if case == 'outside_marker' else 100
                calls.cycle_scope = lambda a, b, owner: owner == calls.thread and owner_start <= a <= b <= 33000
                calls.clock_markers[calls.thread] = [(marker_start, 33000, 444_000_000)]
                clock.feed('cycle', (2, 0, 0, -1))
                clock.feed('cycle_stamp', (2, 100, 48))
                if case == 'gap':
                    clock.feed('cycle_gap', (3,))
                for off, delta, ticks in ((4, 14507, 10980), (6, 812, 11589), (8, 13623, 21806),
                                          (10, 2761, 23877), (14, 10367, 32577)):
                    if off == 14:
                        clock.feed('cycle', (12, 1233, 1, 0x1010))
                    clock.feed('cycle', (off, delta, 0, -1))
                    clock.feed('cycle_stamp', (off, ticks, 48, off == 4 and case == 'rate_notice'))
                self.assertEqual(clock.anchored_pa_ticks(12, 444_000_000), (24801, 24802))
                endpoint = calls.pa_endpoint(12)
                expected = ((24802, 24802), (100, 32577)) if case == 'complete' else (
                    (24801, 24802), (23877, 32577))
                self.assertEqual((endpoint.ticks, endpoint.bounds), expected)

    def test_ptm_elapsed_anchor_counts_exception_packets_within_a_continuous_bracket(self):
        for split in ('counted_exception', 'packet_gap', 'rate_notice'):
            with self.subTest(split=split):
                clock = WaypointCycles('binary')
                clock.feed('cycle', (4, 0, 0, -1))
                clock.feed('cycle_stamp', (4, 100, 48))
                clock.feed('cycle', (7, 8, 1, 0x1010))
                clock.feed('cycle_exception', (8, 3))
                if split == 'packet_gap':
                    clock.feed('cycle_gap', (9,))
                clock.feed('cycle', (10, 1, 0, -1))
                clock.feed('cycle_stamp', (10, 112, 48, split == 'rate_notice'))
                self.assertIsNone(clock.contiguous_cycles(7, 10))
                expected = (108, 108) if split == 'counted_exception' else None
                self.assertEqual(clock.anchored_pa_ticks(7, 333_000_000), expected)

    def test_ptm_elapsed_recovers_unique_partial_stamp_after_trace_restart(self):
        for case in ('unique', 'ambiguous', 'wide_span', 'lost_prefix', 'lost_suffix', 'no_full_stamp',
                     'intervening_stamp', 'rate_notice', 'possible_wrap'):
            with self.subTest(case=case):
                clock = WaypointCycles('gray')
                clock.feed('cycle_stamp', (4, 200 ^ (200 >> 1), 48))
                if case == 'lost_prefix':
                    clock.feed('cycle_gap', (10,))
                else:
                    clock.feed('cycle_restart', (10, 0x1000))
                clock.feed('cycle', (12, 0, 0, -1))
                clock.feed('cycle_stamp', (12, (212 ^ (212 >> 1)) & 31, 5))
                clock.feed('cycle', (15, 4, 1, 0x1004))
                if case == 'lost_suffix':
                    clock.feed('cycle_gap', (16,))
                if case == 'intervening_stamp':
                    clock.feed('cycle_stamp', (17, (219 ^ (219 >> 1)) & 31, 5))
                clock.feed('cycle', (18, 6, 0, -1))
                width = 5 if case == 'no_full_stamp' else 48
                clock.feed('cycle_stamp', (18, 222 ^ (222 >> 1), width, case == 'rate_notice'))
                bounds = ({'ambiguous': 160, 'wide_span': 0}.get(case, 208),
                          1 << 48 if case == 'possible_wrap' else 239)
                self.assertIsNone(clock.anchored_pa_ticks(15, 333_000_000))
                bracket = clock.partial_pa_bracket(15, bounds)
                if case in ('unique', 'rate_notice'):
                    self.assertEqual(bracket, ((12, 212), (18, 222)))
                    expected = (216, 216) if case == 'unique' else None
                    self.assertEqual(clock.anchored_pa_ticks(15, 333_000_000, bracket=bracket), expected)
                    self.assertIsNone(clock.stamp_at(12))
                else:
                    self.assertIsNone(bracket)

    def test_ptm_elapsed_places_a_branch_after_one_counted_restart(self):
        for case in ('complete', 'unknown_count', 'unaccounted_tick', 'second_gap',
                     'rate_notice', 'wrong_owner', 'no_explicit_target'):
            with self.subTest(case=case):
                clock = WaypointCycles('binary')
                clock.feed('cycle', (4, 0, 0, -1))
                clock.feed('cycle_stamp', (4, 100, 48))
                clock.feed('cycle', (7, 3, 1, -1))
                restart = (8, 0x1000) if case == 'unknown_count' else (8, 0x1000, 12)
                clock.feed('cycle_restart', restart)
                if case == 'second_gap':
                    clock.feed('cycle_gap', (10,))
                clock.feed('cycle', (12, 5, 1, -1 if case == 'no_explicit_target' else 0x1004))
                clock.feed('cycle', (18, 4, 0, -1))
                clock.feed('cycle_stamp', (18, 124 + (case == 'unaccounted_tick'), 48, case == 'rate_notice'))
                calls = Calls(clock_markers=True, elapsed_pa=True)
                calls.thread, calls.cycle_index = (1, 2), clock
                calls.schedule_bounds = (95, 130)
                calls.cycle_scope = lambda *_: case != 'wrong_owner'
                calls.clock_markers[calls.thread].append((100, 125, 333_000_000))
                self.assertIsNone(clock.contiguous_cycles(4, 18))
                endpoint = calls.pa_endpoint(12)
                self.assertEqual(endpoint.ticks if endpoint else None, (120, 120) if case == 'complete' else None)

    def test_clipped_pa_endpoint_uses_only_continuous_counts_in_the_owned_run(self):
        for leading in (False, True):
            with self.subTest(leading=leading):
                clock = WaypointCycles('gray')
                at, stamp = (9, 4) if leading else (4, 9)
                for offset in (4, 9):
                    clock.feed('cycle', (offset, 10, int(offset == at), 0x1000 if offset == at else -1))
                    if offset == stamp:
                        tick = 130
                        clock.feed('cycle_stamp', (stamp, tick ^ (tick >> 1), 48))
                calls = Calls(recover_active_cycles=True, clock_markers=True)
                calls.thread, calls.segment, calls.schedule_bounds = (1, 2), 0, (100, 200)
                calls.cycle_index = clock
                calls.cycle_scope = lambda begin, end, owner: owner == calls.thread and 100 <= begin <= end <= 200
                calls.clock_markers[calls.thread].append((100, 200, 333000000))
                result = calls.pa_endpoint(at)
                self.assertTrue(result.scheduler_bound)
                self.assertEqual(result.ticks, (140, 200) if leading else (100, 120))
                clock.feed('cycle_gap', (6,))
                self.assertIsNone(calls.pa_endpoint(at))

    def test_opaque_arm_syscall_return_requires_an_adjacent_full_waypoint(self):
        for waypoint, extra in (((0x2004,), None), ((), None), ((0x2004,), 'gap'), ((0x2004,), 'branch')):
            with self.subTest(waypoint=waypoint, extra=extra):
                clock = WaypointCycles('gray')
                clock.feed('cycle', (4, 2, 1, -1))
                clock.feed('cycle_waypoint', (7, *waypoint))
                if extra == 'gap':
                    clock.feed('cycle_gap', (8,))
                if extra == 'branch':
                    clock.feed('cycle', (8, 1, 1, 0x2100))
                clock.feed('cycle_exception', (9, 4))
                self.assertEqual(clock.opaque_arm_syscall_return(4, 9, 0x2000),
                                 0x2008 if waypoint and extra is None else 0)

    def test_opaque_syscall_return_requires_the_next_flow_without_packet_loss(self):
        clock = WaypointCycles('gray')
        for offset, target in ((4, 0x2008), (7, 0x1000), (10, 0x3000)):
            clock.feed('cycle', (offset, 1, 1, target))
        self.assertTrue(clock.next_flow_is(4, 7))
        self.assertFalse(clock.next_flow_is(4, 10))
        clock.feed('cycle_gap', (6,))
        self.assertFalse(clock.next_flow_is(4, 7))

    def test_opaque_child_counts_require_complete_straight_line_trace(self):
        for case in ('complete', 'entry_sync', 'wrong_sync', 'extra_sync', 'extra_flow', 'exception', 'gap',
                     'unknown_return', 'missing_body_unobserved'):
            with self.subTest(case=case):
                clock = WaypointCycles('binary')
                clock.feed('cycle', (4, 5, 1, -1))
                if case != 'missing_body_unobserved':
                    clock.unmapped.append(6)
                if case in ('entry_sync', 'wrong_sync', 'extra_sync'):
                    clock.feed('cycle_sync', (5, 0x2004 if case == 'wrong_sync' else 0x2000))
                    if case == 'extra_sync':
                        clock.feed('cycle_sync', (7, 0x2000))
                elif case == 'extra_flow':
                    clock.feed('cycle', (7, 2, 1, -1))
                elif case == 'exception':
                    clock.feed('cycle_exception', (7, 1))
                elif case == 'gap':
                    clock.feed('cycle_gap', (7,))
                clock.feed('cycle', (9, 13, 1, -1 if case == 'unknown_return' else 0x1004))
                complete = case in ('complete', 'entry_sync')
                self.assertEqual(clock.account_opaque_child(4, 9, 0x2000), 13 if complete else None)
                if complete:
                    self.assertFalse(clock.active_bytes_observed(4, 9))
                    self.assertTrue(clock.active_bytes_observed(4, 9, accounted_children=True))
                    clock.unmapped.append(12)
                    self.assertFalse(clock.active_bytes_observed(4, 12, accounted_children=True))

    def test_pft_reports_only_inclusive_cycles_for_a_counted_opaque_child(self):
        output = io.StringIO()
        calls = Calls(output, calls_only=True, recover_active_cycles=True, clock_markers=True)
        calls.thread, calls.core, calls.segment = (1, 2), 0, 5
        calls.schedule_bounds = (90, 130)
        calls.cycle_scope = lambda first, last, owner: owner == (1, 2) and 90 <= first <= last <= 130
        calls.clock_markers[calls.thread].append((90, 130, 333_000_000))
        clock = calls.cycle_index = WaypointCycles('binary')
        clock.feed('cycle_stamp', (2, 100, 48))
        clock.feed('cycle', (4, 5, 1, -1))
        clock.unmapped.append(6)
        clock.feed('cycle', (9, 13, 1, 0x1004))
        clock.feed('cycle_stamp', (12, 120, 48))
        parent = Invocation(0x1000, 0x8004, 0, 0, 1, 3, 5, thread=calls.thread, core=0)
        child = Invocation(0x2000, 0x1004, 5, 0, 2, 4, 5, thread=calls.thread, core=0,
                           unmapped_entry=True, active_start=(5, 4, None))
        calls.stack = [parent, child]
        calls.returned(10, 0x1004, 10, 18, 1, observed_resume=True)
        result = json.loads(output.getvalue())
        self.assertEqual(result['cycles'], 13)
        self.assertEqual(result['cycle_source'], 'ptm_opaque_child_span')
        self.assertEqual(result['cpu_clock_hz'], 333_000_000)
        self.assertEqual(result['elapsed_cycles'], 13)
        self.assertIsNone(result['exclusive_cycles'])
        self.assertNotIn('stock_clock_inclusive_pa_ticks', result)
        self.assertEqual(parent.child_cycles, 13)

    def test_initial_pft_endpoint_requires_three_agreeing_whole_intervals(self):
        for case in ('complete', 'drift', 'gap', 'clock_request', 'inactive_flank', 'only_two_intervals'):
            with self.subTest(case=case):
                clock = WaypointCycles('binary')
                clock.feed('cycle', (4, 0, 0, -1))
                clock.feed('cycle_stamp', (4, 100, 48))
                clock.feed('cycle', (7, 32, 1, 0x1004))
                if case == 'gap':
                    clock.feed('cycle_gap', (8,))
                clock.feed('cycle', (10, 68, 0, -1))
                clock.feed('cycle_stamp', (10, 200, 48))
                clock.feed('cycle', (14, 100, 0, -1))
                clock.feed('cycle_stamp', (14, 300, 48))
                if case != 'only_two_intervals':
                    clock.feed('cycle', (18, 100, 0, -1))
                    clock.feed('cycle_stamp', (18, 403 if case == 'drift' else 400, 48))
                calls = Calls(infer_clock=True, elapsed_pa=True)
                calls.thread, calls.cycle_index = (1, 2), clock
                calls.cycle_scope = lambda *_: case != 'inactive_flank'
                if case == 'clock_request':
                    calls.clock_requests.append(ClockRequest(1, 250, 251, 444_000_000))
                endpoint = calls.pa_endpoint(7)
                self.assertEqual(endpoint.ticks if endpoint else None, (132, 132) if case == 'complete' else None)
                self.assertIsNone(calls.pa_endpoint(3))

    def test_ptm_infers_elapsed_pa_with_independent_clock_rates_for_entry_and_return(self):
        for case in ('mixed_rate', 'disagreeing_flank', 'request_in_flank', 'ambiguous_tick', 'unowned_flank'):
            with self.subTest(case=case):
                output = io.StringIO()
                calls = Calls(output, calls_only=True, infer_clock=True, elapsed_pa=True)
                calls.thread, calls.segment = (1, 2), 0
                schedule_stop = 1700 if case == 'unowned_flank' else 1740
                calls.cycle_scope = lambda begin, end, owner: owner == calls.thread and 1000 <= begin <= end <= schedule_stop
                calls.clock_requests.append(ClockRequest(1, 1370, 1450, 444_000_000))
                if case == 'request_in_flank':
                    # A request from another process also invalidates this clock interval.
                    calls.clock_requests.append(ClockRequest(3, 1100, 1101, 333_000_000))

                clock = calls.cycle_index = WaypointCycles('binary')
                tick = 1000
                clock.feed('cycle', (10, 0, 0, -1))
                clock.feed('cycle_stamp', (10, tick, 48))
                steps = (120, 120, 120, 105, 90, 90 + (case == 'ambiguous_tick'),
                         90 + 2 * (case == 'disagreeing_flank'))
                for offset, step in zip(range(20, 81, 10), steps):
                    lead = {30: 30, 70: 40}.get(offset, 0)
                    if lead:
                        target = 0x1010 if offset == 30 else 0x1004
                        clock.feed('cycle', (offset - 5, lead, 1, target))
                    tick += step
                    clock.feed('cycle', (offset, 120 - lead, 0, -1))
                    clock.feed('cycle_stamp', (offset, tick, 48))

                calls.stack = [Invocation(0x1010, 0x1004, 150, 0, 1, 25, 0, thread=calls.thread)]
                calls.returned(66, 0x1004, 65, 640, 0)
                event = json.loads(output.getvalue())
                self.assertEqual(event['cycles'], 490)
                self.assertNotIn('estimated_cpu_clock_hz', event)
                self.assertNotIn('estimated_inclusive_pa_quarter_ticks', event)
                if case == 'mixed_rate':
                    self.assertEqual(event['elapsed_pa_ticks'], 435)
                    self.assertEqual((event['elapsed_start_pa_ticks'], event['elapsed_stop_pa_ticks']), (1150, 1585))
                    self.assertEqual((event['elapsed_pa_start_cpu_hz'], event['elapsed_pa_stop_cpu_hz']),
                                     (333_000_000, 444_000_000))
                    self.assertEqual(event['elapsed_pa_clock_source'], 'ptm_timestamp_estimate')
                else:
                    self.assertNotIn('elapsed_pa_ticks', event)

    def test_ptm_inferred_endpoint_refinement_stays_within_the_observed_rate_window(self):
        for case in ('inside', 'outside', 'unowned', 'clock_request'):
            with self.subTest(case=case):
                calls = Calls(infer_clock=True, elapsed_pa=True)
                calls.thread = (1, 2)
                owner_stop = 289 if case == 'unowned' else 330
                calls.cycle_scope = lambda a, b, key: key == calls.thread and 150 <= a <= b <= owner_stop
                if case == 'clock_request':
                    calls.clock_requests.append(ClockRequest(3, 280, 281, 333_000_000))

                clock = calls.cycle_index = WaypointCycles('binary')
                fourth_tick = 291 if case == 'outside' else 290
                for offset, cycles, tick in ((2, 0, 170), (4, 40, 200), (7, 40, None),
                                              (10, 37, 258), (14, 43, fourth_tick), (18, 40, 320)):
                    clock.feed('cycle', (offset, cycles, int(tick is None), 0x1010 if tick is None else -1))
                    if tick is not None:
                        clock.feed('cycle_stamp', (offset, tick, 48))
                self.assertEqual(clock.anchored_pa_ticks(7, 444_000_000), (230, 231))
                if case == 'outside':
                    self.assertEqual(clock.anchored_pa_ticks(7, 444_000_000, bracket=((4, 200), (18, 320))),
                                     (230, 230))

                endpoint = calls.pa_endpoint(7)
                if case == 'inside':
                    self.assertEqual((endpoint.ticks, endpoint.bounds), ((230, 230), (200, 290)))
                elif case == 'outside':
                    self.assertEqual((endpoint.ticks, endpoint.bounds), ((230, 231), (200, 258)))
                else:
                    self.assertIsNone(endpoint)

    def test_ptm_inferred_endpoint_uses_only_continuously_counted_exception_flanks(self):
        for case in ('continuous', 'gap', 'rate_notice', 'outside_owner'):
            with self.subTest(case=case):
                calls = Calls(infer_clock=True, elapsed_pa=True)
                calls.thread = (1, 2)
                owner_stop = 155 if case == 'outside_owner' else 170
                calls.cycle_scope = lambda a, b, key: key == calls.thread and 90 <= a <= b <= owner_stop
                clock = calls.cycle_index = WaypointCycles('binary')
                for offset, cycles, tick in ((2, 0, 100), (4, 20, 120), (7, 6, None),
                                              (10, 10, 140), (14, 20, 160)):
                    if offset == 10:
                        clock.feed('cycle_exception', (8, 4))
                        if case == 'gap':
                            clock.feed('cycle_gap', (9,))
                    clock.feed('cycle', (offset, cycles, int(tick is None), 0x1010 if tick is None else -1))
                    if tick is not None:
                        clock.feed('cycle_stamp', (offset, tick, 48, offset == 10 and case == 'rate_notice'))
                self.assertIsNone(clock.estimate_clock(7, 7))
                endpoint = calls.pa_endpoint(7)
                self.assertEqual(endpoint.ticks if endpoint else None, (126, 126) if case == 'continuous' else None)

    def test_ptm_inferred_endpoint_recovers_a_unique_leading_partial_stamp(self):
        for case in ('unique', 'ambiguous', 'gap', 'rate_notice', 'short_window', 'clock_request'):
            with self.subTest(case=case):
                calls = Calls(infer_clock=True, elapsed_pa=True)
                calls.thread = (1, 2)
                start = 480 if case == 'ambiguous' else 1000
                stop = 1070 if case == 'short_window' else 1300
                calls.schedule_bounds = start, stop
                calls.cycle_scope = lambda a, b, key: key == calls.thread and start <= a <= b <= stop
                if case == 'clock_request':
                    calls.clock_requests.append(ClockRequest(3, 1028, 1030, 333_000_000))
                clock = calls.cycle_index = WaypointCycles('binary')
                clock.feed('cycle', (2, 0, 1, 0x1000))
                clock.feed('cycle', (4, 10, 0, -1))
                clock.feed('cycle_stamp', (4, 1010 & 0x1ff, 9))
                clock.feed('cycle', (7, 14, 1, 0x1010))
                if case == 'gap':
                    clock.feed('cycle_gap', (8,))
                for offset, cycles, tick in ((11, 16, 1040), (15, 20, 1060), (19, 20, 1080)):
                    clock.feed('cycle', (offset, cycles, 0, -1))
                    clock.feed('cycle_stamp', (offset, tick, 48, offset == 11 and case == 'rate_notice'))
                self.assertIsNone(calls.pa_endpoint(2))
                endpoint = calls.pa_endpoint(7)
                if case == 'unique':
                    self.assertEqual((endpoint.ticks, endpoint.bounds), ((1024, 1024), (1010, 1040)))
                    self.assertTrue(endpoint.scheduler_bound)
                else:
                    self.assertIsNone(endpoint)

    def test_owned_phase_refinement_shares_stamp_limits_and_preserves_missing_scope(self):
        clock = WaypointCycles('binary')
        stops = [(10, 0, 100), (20, 121, 190), (30, 81, 281), (40, 121, 372), (50, 121, 463)]
        for offset, cycles, tick in stops:
            if offset == 30:
                clock.feed('cycle', (25, 39, 1, 0x1010))
                clock.feed('cycle', (26, 1, 1, 0x1014))
            clock.feed('cycle', (offset, cycles, 0, -1))
            clock.feed('cycle_stamp', (offset, tick, 48))

        rate = 444_000_000
        owned = lambda begin, end: 100 <= begin <= end <= 463
        self.assertEqual(clock.anchored_pa_ticks(25, rate), (219, 220))
        with patch.object(clock, 'index_owned_phase_brackets', wraps=clock.index_owned_phase_brackets) as build:
            bracket = clock.owned_phase_bracket(25, rate, (100, 463), owned)
            self.assertEqual(bracket, ((10, 100), (30, 281)))
            self.assertEqual(clock.owned_phase_bracket(26, rate, (100, 463), owned), bracket)
            build.assert_called_once()
        self.assertEqual(clock.anchored_pa_ticks(25, rate, bracket=bracket), (220, 220))
        earlier_not_owned = clock.owned_phase_bracket(25, rate, (190, 463), lambda begin, _: begin >= 190)
        self.assertEqual(clock.anchored_pa_ticks(25, rate, bracket=earlier_not_owned), (219, 220))
        clock.feed('cycle_gap', (26,))
        self.assertIsNone(clock.owned_phase_bracket(25, rate, (100, 463), owned))

    def test_inferred_endpoint_recovers_a_post_restart_stamp_from_its_own_clock_phase(self):
        for case in ('continuous', 'gap', 'different_rate', 'rate_notice', 'clock_request', 'ambiguous'):
            with self.subTest(case=case):
                calls = Calls(infer_clock=True, elapsed_pa=True)
                calls.thread = (1, 2)
                start = 0 if case == 'ambiguous' else 1000
                calls.schedule_bounds = start, 1200
                calls.cycle_scope = lambda a, b, key: key == calls.thread and start <= a <= b <= 1200
                if case == 'clock_request':
                    calls.clock_requests.append(ClockRequest(1, 1082, 1084, 333_000_000))
                clock = calls.cycle_index = WaypointCycles('binary')
                clock.feed('cycle', (2, 0, 0, -1))
                clock.feed('cycle_stamp', (2, 1000, 48))
                clock.feed('cycle', (4, 20, 0, -1))
                clock.feed('cycle_stamp', (4, 1020, 48))
                if case == 'gap':
                    clock.feed('cycle_gap', (6,))
                else:
                    clock.feed('cycle_restart', (6, 0x1000))
                clock.feed('cycle', (8, 10, 0, -1))
                clock.feed('cycle_stamp', (8, 1030 & 0x1ff, 9))
                clock.feed('cycle', (10, 14, 1, 0x1010))
                for offset, cycles, stamp in ((14, 16, 1060), (18, 20, 1080),
                                               (22, 20, 1095 if case == 'different_rate' else 1100)):
                    clock.feed('cycle', (offset, cycles, 0, -1))
                    clock.feed('cycle_stamp', (offset, stamp, 48, offset == 18 and case == 'rate_notice'))
                endpoint = calls.pa_endpoint(10)
                if case == 'continuous':
                    self.assertEqual((endpoint.ticks, endpoint.bounds), ((1044, 1044), (1030, 1060)))
                    self.assertTrue(endpoint.scheduler_bound)
                else:
                    self.assertIsNone(endpoint)

    def test_inferred_counted_restart_requires_agreeing_flanks_and_exact_pa_reconciliation(self):
        for case in ('matched', 'different_rate', 'missing_count', 'count_mismatch', 'clock_request',
                     'extra_gap', 'outside_owner'):
            with self.subTest(case=case):
                calls = Calls(infer_clock=True, elapsed_pa=True)
                calls.thread = (1, 2)
                calls.schedule_bounds = (900, 1100)
                calls.cycle_scope = lambda a, b, key: key == calls.thread and 900 <= a <= b <= (
                    1060 if case == 'outside_owner' else 1100)
                if case == 'clock_request':
                    calls.clock_requests.append(ClockRequest(3, 1001, 1002, 444_000_000))
                clock = calls.cycle_index = WaypointCycles('binary')
                for offset, cycles, tick in ((1, 0, 960), (4, 20, 980), (8, 20, 1000)):
                    clock.feed('cycle', (offset, cycles, 0, -1))
                    clock.feed('cycle_stamp', (offset, tick, 48))
                clock.feed('cycle_restart', (10, 0x1000) if case == 'missing_count' else (10, 0x1000, 16))
                if case == 'extra_gap':
                    clock.feed('cycle_gap', (11,))
                clock.feed('cycle', (12, 4, 1, 0x1010))
                first = 1029 if case == 'count_mismatch' else 1028
                last = first + (35 if case == 'different_rate' else 40)
                for offset, cycles, tick in ((16, 8, first), (20, 20, first + 20), (24, 20, last)):
                    clock.feed('cycle', (offset, cycles, 0, -1))
                    clock.feed('cycle_stamp', (offset, tick, 48))
                endpoint = calls.pa_endpoint(12)
                if case == 'matched':
                    self.assertEqual((endpoint.ticks, endpoint.cpu_hz, endpoint.bounds),
                                     ((1020, 1020), 333_000_000, (1000, 1028)))
                else:
                    self.assertIsNone(endpoint)

    def test_inferred_pa_endpoint_uses_three_agreeing_intervals_at_slice_end(self):
        for case in ('complete', 'counted_exception', 'short', 'gap', 'rate_notice', 'outside_owner', 'clock_request'):
            with self.subTest(case=case):
                calls = Calls(infer_clock=True, elapsed_pa=True)
                calls.thread = (1, 2)
                owner_stop = 159 if case == 'outside_owner' else 170
                calls.cycle_scope = lambda a, b, key: key == calls.thread and 90 <= a <= b <= owner_stop
                if case == 'clock_request':
                    calls.clock_requests.append(ClockRequest(3, 150, 151, 333_000_000))
                clock = calls.cycle_index = WaypointCycles('binary')
                for offset, cycles, tick in ((2, 0, 100), (4, 20, 120), (8, 20, 140), (14, 14, 160)):
                    if offset == 2 and case == 'short':
                        continue
                    if offset == 14:
                        if case == 'gap':
                            clock.feed('cycle_gap', (9,))
                        clock.feed('cycle', (10, 6, 1, 0x1000))
                        if case != 'complete':
                            clock.feed('cycle_exception', (11, 4))
                            cycles -= 4
                    clock.feed('cycle', (offset, cycles, 0, -1))
                    clock.feed('cycle_stamp', (offset, tick, 48, offset == 14 and case == 'rate_notice'))
                clock.feed('cycle', (16, 6, 1, 0x1000))
                self.assertIsNone(clock.estimate_clock(10, 10))
                if case == 'counted_exception':
                    self.assertIsNone(clock.edge_clock_estimate(10, 10))
                    self.assertEqual(clock.edge_clock_estimate(10, 10, across_handlers=True),
                                     (333_000_000, (100, 160)))
                self.assertIsNone(calls.pa_endpoint(16))
                endpoint = calls.pa_endpoint(10)
                expected = (146, 146) if case in ('complete', 'counted_exception') else None
                self.assertEqual(endpoint.ticks if endpoint else None, expected)

    def test_raw_pamp_companion_matches_the_full_slice_and_native_schedule(self):
        owner = 1, 2, 3
        info = dict(pid=1, tid=2, source=3, segment_flag=0, timebase_words=(100, 120))
        suffix = bytes(range(32, 80))
        body = bytes((8,)) + b'sync!' + suffix
        document = SimpleNamespace(read=lambda _: body)

        def schedule(end):
            for tick, opcode in ((100, 2), (end, 3)):
                for value in ((opcode << 24) | (12 << 16), 1, 2):
                    yield dict(kind='bookmark', ticks=tick, fifo=1, register=6, master=4, value=value)

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'pamp.raw'
            source.write_bytes(bytes(128))
            for case in ('match', 'clipped_prefix', 'before_owner', 'wrong_core', 'changed_suffix', 'wrong_run',
                         'ambiguous'):
                with self.subTest(case=case):
                    payload = suffix[:-1] + b'!' if case == 'changed_suffix' else suffix
                    lane = dict(kind='ptm', core=2 if case == 'wrong_core' else 3, payload=b'branch' + payload)
                    packets = [lane, *schedule(199 if case == 'wrong_run' else 200)]
                    if case == 'ambiguous':
                        packets += [dict(kind='ptm_gap'), lane]
                    with patch('pft_raw_clock.pa_records', return_value=iter(packets)), patch(
                            'pft_raw_clock.slice_schedule', return_value={owner: ([(100, 200, 0)], [], [])}):
                        begin = {'clipped_prefix': 110, 'before_owner': 99}.get(case, 100)
                        candidate = dict(info, timebase_words=(begin, 120))
                        if case in ('match', 'clipped_prefix'):
                            raw = RawPaCompanion(source, document, [(4, candidate, None)], ASYNC)
                            self.assertEqual(raw.slices[4], ((0, 3), 0, 120, (begin, 200)))
                        else:
                            with self.assertRaisesRegex(ValueError, 'PAMP|RZR segment'):
                                RawPaCompanion(source, document, [(4, candidate, None)], ASYNC)

    def test_raw_pamp_prefix_requires_independent_branch_stamp_and_owner(self):
        for case in ('match', 'wrong_branch', 'wrong_sync', 'changed_cycles', 'wrong_seed', 'gap', 'short_run'):
            with self.subTest(case=case):
                archived = WaypointCycles('binary')
                archived.feed('cycle_sync', (0, 0x2000))
                archived.feed('cycle', (10, 14, 1, 0x3000))
                archived.feed('cycle', (20, 20 + (case == 'changed_cycles'), 0, -1))
                archived.feed('cycle_stamp', (20, 160, 48))
                original = WaypointCycles('binary')
                for offset, cycles, stamp in ((80, 0, 100), (90, 20, 120), (126, 20, 160), (136, 20, 180)):
                    if offset == 126:
                        original.feed('cycle', (100, 6, 1, 0x2004 if case == 'wrong_sync' else 0x2000))
                        original.feed('cycle', (116, 14, 1, 0x3004 if case == 'wrong_branch' else 0x3000))
                        if case == 'gap':
                            original.feed('cycle_gap', (122,))
                    original.feed('cycle', (offset, cycles, 0, -1))
                    original.feed('cycle_stamp', (offset, stamp, 48))

                raw = RawPaCompanion.__new__(RawPaCompanion)
                raw.async_packet = ASYNC
                raw.lanes = {(0, 3): (b'', [105])}
                raw.indexes = {}
                raw.slices = {4: ((0, 3), 100, 121 if case == 'wrong_seed' else 120,
                                  (90, 179 if case == 'short_run' else 200))}
                result = raw.endpoint(4, archived, 10, 0x10001000, lambda _: original)
                self.assertEqual(result, (140, 333_000_000, (120, 160), (100, 180)) if case == 'match' else None)

    def test_raw_pamp_companion_verifies_unfinished_scheduler_runs(self):
        owner = 1, 2, 3
        info = dict(pid=1, tid=2, source=3, segment_flag=0, timebase_words=(100, 120))
        suffix = bytes(range(32, 80))
        document = SimpleNamespace(read=lambda _: b'\x08sync!' + suffix)

        def switch(core, tick, opcode, pid, tid, complete=True):
            values = ((opcode << 24) | (12 << 16), pid, tid)
            return [dict(kind='bookmark', ticks=tick, fifo=1, register=6, master=core + 1, value=value)
                    for value in (values if complete else values[:1])]

        packets = [dict(kind='ptm', core=3, payload=b'branch' + suffix),
                   *switch(3, 100, 2, 1, 2), *switch(1, 110, 2, 7, 8), *switch(1, 200, 3, 7, 8)]
        clipped = [*packets, *switch(3, 170, 3, 1, 2, complete=False)]
        migrated = [*packets, *switch(2, 185, 2, 1, 2)]
        cases = [('open', packets, 200, 255, True), ('partial switch', clipped, 170, 255, True),
                 ('before PA loss', [*packets, dict(kind='gap')], 200, 255, True),
                 ('claimed closed', packets, 200, 1, False), ('unrecorded end', packets, 201, 255, False),
                 ('crosses partial switch', clipped, 200, 255, False), ('migrated', migrated, 200, 255, False)]
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'pamp.raw'
            source.write_bytes(bytes(128))
            for name, capture, end, incident, accepted in cases:
                with self.subTest(case=name), patch('pft_raw_clock.pa_records', return_value=iter(capture)), patch(
                        'pft_raw_clock.slice_schedule', return_value={owner: ([(100, end, incident)], [], [])}):
                    if accepted:
                        raw = RawPaCompanion(source, document, [(4, info, None)], ASYNC)
                        self.assertEqual(raw.slices[4], ((0, 3), 0, 120, (100, end)))
                    else:
                        with self.assertRaisesRegex(ValueError, 'scheduler ownership disagrees'):
                            RawPaCompanion(source, document, [(4, info, None)], ASYNC)

    def test_raw_syscall_veneer_requires_the_exact_decoded_instructions_and_trap(self):
        thumb, arm, pop = 0xe0014430, 0xe000fde4, 0xe0014436
        ranges = [('range', [12, thumb, pop, 2, 1, 1, 4, 23, arm - 8]),
                  ('range', [14, arm - 8, arm, 2, 0, 1, 4, -1, -1])]
        good = ranges + [('boundary', [20, 9, arm, 10])]
        self.assertEqual(verify_raw_syscall_veneer(iter(good), thumb, arm, pop, 10, 20), 12)
        invalid = [ranges + [('boundary', [20, 9, arm, 14])],
                   ranges + [('boundary', [20, 9, arm + 4, 10])],
                   [*ranges, *good],
                   [('range', [12, thumb, pop, 2, 1, 1, 4, 23, arm - 4]), *good[1:]]]
        for flow in invalid:
            with self.subTest(flow=flow):
                self.assertFalse(verify_raw_syscall_veneer(iter(flow), thumb, arm, pop, 10, 20))

    def test_irq_reentry_requires_the_syscall_alias_exit_and_explicit_matching_return(self):
        trap = 'boundary', [10, 9, 0, 10]
        alias = 'range', [20, 0x1800, 0x1814, 5, 0, 1, 4, 52, -1]
        landing = 'range', [31, 0x10c0, 0x10c8, 2, 0, 1, 4, 2, -1]
        returned = 'range', [40, 0x10cc, 0x10d0, 2, 4, 1, 2, 10, -1]
        caller = 'range', [44, 0x1300, 0x1304, 2, 0, 1, 2, 1, -1]
        cases = (
            ('observed', (trap, alias, landing, returned, caller), 0xe0009000, 31),
            ('unclassified alias', (alias, landing, returned, caller), 0xe0009000, None),
            ('mapped alias successor', (trap, alias, landing, returned, caller), 0x1804, None),
            ('unknown alias successor', (trap, alias, landing, returned, caller), None, None),
            ('missing arrival', (trap, alias, returned, caller), 0xe0009000, None),
            ('missing return', (trap, alias, landing, caller), 0xe0009000, None),
            ('missing caller', (trap, alias, landing, returned), 0xe0009000, None),
        )
        for case, rows, successor, expected in cases:
            with self.subTest(case=case):
                target = lambda offset: successor if offset == 20 else None
                result = verify_irq_reentry_ranges(iter(rows), (0x1000, 0x2000), (0x1080, 0x10e0),
                                                   30, 0x10c0, 40, 0x1300, target)
                self.assertEqual(result, expected)

    def test_irq_reentry_can_pair_a_witnessed_thumb_tail_return(self):
        with tempfile.TemporaryDirectory() as directory:
            code = Path(directory) / 'thumb.bin'
            region = (str(code), str(0xa45e4), '0', '10')
            code.write_bytes(bytes.fromhex('0146bde88040fff727bf'))
            def target(start, end):
                return captured_thumb_tail_target(region, start, end)
            self.assertEqual(target(0xa45e4, 0xa45ee), 0xa443c)
            rows = (
                ('range', [31, 0xa45e4, 0xa45ee, 3, 0, 1, 4, 100, -1]),
                ('range', [40, 0xa443c, 0xa4440, 2, 4, 1, 2, 5, -1]),
                ('range', [44, 0xa46c6, 0xa46ce, 3, 1, 1, 4, 27, -1]),
            )
            args = (0xa0000, 0xb0000), (0xa45dc, 0xa45f0), 30, 0xa45e4, 40, 0xa46c6
            self.assertEqual(verify_irq_reentry_ranges(iter(rows), *args, lambda _: None, target), 31)
            # Without the saved LR restore, this branch is insufficient.
            code.write_bytes(bytes.fromhex('0146bde88000fff727bf'))
            self.assertIsNone(verify_irq_reentry_ranges(iter(rows), *args, lambda _: None, target))

    def test_archived_irq_reentry_requires_owned_slices_and_the_normal_restart(self):
        for case in ('complete', 'overflow', 'wrong_owner_clock', 'extra_gap', 'lost_first_slice',
                     'earlier_user_branch', 'wrong_resume', 'wrong_return', 'missing_syscall_exit'):
            with self.subTest(case=case):
                previous = WaypointCycles('binary')
                previous.feed('cycle_stamp', (10, 110, 48))
                previous.feed('cycle_exception', (20, 5))
                previous.feed('cycle', (30, 7, 1, 0xe0001000))
                if case == 'lost_first_slice':
                    previous.feed('cycle_gap', (34,))
                previous.feed('cycle_stamp', (40, 160, 48))
                following = WaypointCycles('binary')
                following.feed('cycle_restart', (0, 0xe0002000))
                following.feed('cycle_stamp', (10, 280 if case == 'wrong_owner_clock' else 310, 48))
                if case == 'earlier_user_branch':
                    following.feed('cycle', (15, 1, 1, 0x1130))
                following.feed('cycle', (20, 4, 1, 0x1114 if case == 'wrong_resume' else 0x1110))
                if case == 'extra_gap':
                    following.feed('cycle_gap', (24,))
                following.feed('cycle', (30, 8, 1, 0x1224 if case == 'wrong_return' else 0x1220))
                following.feed('cycle_stamp', (40, 360, 48))
                prefix = bytes((8, 0, 0, 0, 0, 0x40 if case == 'overflow' else 0x20))
                syscall = ScheduledInterruption(150, 500 if case == 'missing_syscall_exit' else 300, 2, 2)
                result = archived_irq_reentry_offsets(previous, following, prefix, (100, 180), (220, 400),
                                                       syscall, 20, 30, (0x1000, 0x2000), 0x1110, 0x1220)
                self.assertEqual(result, (20, 30) if case == 'complete' else None)

    def test_archived_kernel_sync_alias_requires_a_typed_svc_and_a_branch_outside_user_code(self):
        for case in ('observed', 'untyped-trap', 'different-trap', 'game-target', 'absent-range'):
            with self.subTest(case=case):
                clock = WaypointCycles('binary')
                clock.feed('cycle_exception', (10, 5))
                clock.feed('cycle_sync', (20, 0x1800))
                target = 0x1900 if case == 'game-target' else 0xe0001000
                clock.feed('cycle', (25, 3, 1, target))
                rows = []
                if case != 'untyped-trap':
                    rows.append(('boundary', [10, 9, 0xe0008000, 14 if case == 'different-trap' else 10]))
                if case != 'absent-range':
                    rows.append(('range', [25, 0x1800, 0x1804, 1, 0, 1, 4, 3, -1]))
                self.assertEqual(verify_kernel_sync_aliases(iter(rows), clock, {20: 0x1800}, (0x1000, 0x2000)),
                                 case == 'observed')

    def test_irq_elapsed_refinement_requires_continuous_owned_same_rate_stamps(self):
        uncertain = PaEndpoint((109, 110), 444_000_000, (100, 116))
        for case in ('same_clock', 'loss', 'rate_notice', 'outside_owner', 'pending_clock_request'):
            with self.subTest(case=case):
                trace = WaypointCycles('binary')
                trace.feed('cycle', (10, 0, 0, -1))
                trace.feed('cycle_stamp', (10, 100, 48))
                trace.feed('cycle', (20, 13, 1, 0x1800))
                trace.feed('cycle', (30, 9, 0, -1))
                trace.feed('cycle_stamp', (30, 116, 48))
                if case == 'loss':
                    trace.feed('cycle_gap', (35,))
                trace.feed('cycle', (40, 11, 0, -1))
                trace.feed('cycle_stamp', (40, 124, 48, case == 'rate_notice'))
                calls = Calls(infer_clock=True, elapsed_pa=True)
                calls.cycle_index = trace
                calls.thread = (1, 2)
                stop = 120 if case == 'outside_owner' else 130
                calls.cycle_scope = lambda first, last, _: 90 <= first <= last <= stop
                if case == 'pending_clock_request':
                    calls.clock_requests = [ClockRequest(1, 119, 120, 333_000_000)]
                refined = calls.refine_irq_pa_endpoint(20, uncertain)
                expected = PaEndpoint((109, 109), 444_000_000, (100, 124)) if case == 'same_clock' else uncertain
                self.assertEqual(refined, expected)

    def test_raw_syscall_tail_requires_unique_counted_restart_and_native_owner(self):
        for case in ('complete', 'unmeasured_link', 'wrong_number', 'duplicate_syscall', 'unmatched_restart', 'extra_gap',
                     'rate_notice', 'outside_run', 'other_core', 'wrong_lane', 'unverified_instructions',
                     'one_restarted_222_bracket'):
            with self.subTest(case=case):
                clock = WaypointCycles('binary')
                clock.feed('cycle_exception', (30, 4))
                clock.feed('cycle', (50, 0, 0, -1))
                clock.feed('cycle_stamp', (50, 100, 48))
                low_clock = case == 'one_restarted_222_bracket'
                restart = (60, 0x8070) if case == 'unmatched_restart' else (60, 0x8070, 31 if low_clock else 30)
                clock.feed('cycle_restart', restart)
                clock.feed('cycle', (70, 5, 1, 0x2000))
                clock.feed('cycle', (72, 7 if low_clock else 6, 1, -1))
                if case == 'extra_gap':
                    clock.feed('cycle_gap', (75,))
                clock.feed('cycle_exception', (76, 3))
                clock.feed('cycle', (80, 16, 0, -1))
                clock.feed('cycle_stamp', (80, 193 if low_clock else 160, 48, case == 'rate_notice'))
                if low_clock:
                    self.assertEqual(clock.counted_restart_pa_tick(70, 222_000_000), 154)
                raw = RawPaCompanion.__new__(RawPaCompanion)
                raw.async_packet = ASYNC
                raw.slices = {4: ((0, 0), 0, 100, (90, 180 if low_clock else 150))}
                raw.lanes = {(0, 0): (bytes(128), [])}
                raw.indexes = {}
                start = 170 if low_clock else 143 if case == 'outside_run' else 146
                entry_core = 1 if case == 'wrong_lane' else 0
                exit_core = 1 if case in ('other_core', 'wrong_lane') else 0
                record = ScheduledInterruption(start, 200, entry_core, exit_core)
                numbers = [2] if case == 'wrong_number' else [1, 1] if case == 'duplicate_syscall' else [1]
                raw.syscalls = {(1, 2, start, 200, entry_core, exit_core): numbers}
                link = 13 if case == 'unmeasured_link' else 12
                proof = raw.irq_syscall_tail(4, 60, 30, 0x2000, 1, (1, 2), record, 0x10001000,
                                             lambda _: clock,
                                             lambda _, a, b: link if (a, b) == (10, 16) and case != 'unverified_instructions'
                                             else None)
                expected = {'complete': (9, 333_000_000, 3), 'unmeasured_link': (9, 333_000_000, None)}
                self.assertEqual(proof, expected.get(case))

    def test_raw_syscall_wrapper_self_time_requires_the_completed_arm_child(self):
        child = ActiveFragment(50, True, None, 169)
        for completed, expected in ((child, 57), (None, None)):
            with self.subTest(completed=completed is not None):
                output = io.StringIO()
                calls = Calls(output, calls_only=True, infer_clock=True)
                calls.cycle_index = SimpleNamespace(return_branch=lambda *_: 12)
                wrapper = Invocation(0x1010, 0x1004, 0, 0, 1, 4, 0,
                                     active_prefix=ActiveFragment(51, True, 333_000_000, 204),
                                     raw_veneer_child_prefix=ActiveFragment(19, True, 333_000_000, 76),
                                     handler_recovery='raw_irq_to_syscall')
                calls.stack.append(wrapper)
                inclusive = ActiveFragment(107, True, None, 372)
                with patch.object(calls, 'active_fragment', return_value=inclusive):
                    calls.returned(13, 0x1004, 12, 0, 1, observed_resume=True,
                                   verified_veneer=True, raw_veneer_child=completed)
                record = json.loads(output.getvalue())
                self.assertEqual(record['cycles'], 107)
                self.assertEqual(record['exclusive_cycles'], expected)
                self.assertEqual(record.get('estimated_exclusive_pa_quarter_ticks'), 203 if completed else None)

    def test_raw_syscall_return_before_first_stamp_uses_owned_counted_prefix(self):
        for case in ('complete', 'different_return', 'different_count', 'gap', 'outside_run', 'unproved_rate'):
            with self.subTest(case=case):
                archive = WaypointCycles('binary')
                archive.native_run_start = 100
                archive.feed('cycle_restart', (0, 0x1000))
                archive.feed('cycle', (10, 1, 1, 0x2000))
                archive.feed('cycle', (20, 8, 1, 0x3000))
                archive.feed('cycle', (30, 12, 0, -1))
                archive.feed('cycle_stamp', (30, 150, 48))
                original = WaypointCycles('binary')
                original.feed('cycle', (110, 1, 1, 0x2000))
                if case == 'gap':
                    original.feed('cycle_gap', (115,))
                original.feed('cycle', (120, 8 + (case == 'different_count'), 1,
                                        0x3004 if case == 'different_return' else 0x3000))
                original.feed('cycle', (130, 12, 0, -1))
                original.feed('cycle_stamp', (130, 150, 48))
                raw = RawPaCompanion.__new__(RawPaCompanion)
                raw.async_packet = ASYNC
                raw.lanes = {(0, 0): (b'', [])}
                raw.indexes = {}
                raw.slices = {4: ((0, 0), 100, 150, (111 if case == 'outside_run' else 100, 200))}
                archive.raw_resumed_prefix = lambda trace, first, last, exit_tick: raw.resumed_prefix(
                    4, trace, first, last, exit_tick, 0x10001000, lambda _: original)
                calls = Calls(infer_clock=True)
                calls.segment = 4
                calls.cycle_index = archive
                rate = None if case == 'unproved_rate' else 444_000_000
                with patch.object(calls, 'requested_clock_rate', return_value=rate):
                    endpoint = calls.raw_veneer_pa_bound(20, (4, 10, 110))
                expected = PaEndpoint((116, 141), rate, (110, 150), scheduler_bound=True, raw_companion=True)
                self.assertEqual(endpoint, expected if case == 'complete' else None)

    def test_ult_resume_clock_requires_two_exact_intervals_owned_by_the_carrier(self):
        for mode in ('complete', 'short_owner', 'gap', 'clock_change', 'inexact_ratio', '222_exact', '222_quantized'):
            with self.subTest(mode=mode):
                raw = WaypointCycles('binary')
                raw.feed('cycle', (10, 0, 0, -1))
                raw.feed('cycle_stamp', (10, 100, 48))
                raw.feed('cycle', (15, 50, 1, 0x2000))
                first_stamp = {'222_exact': 250, '222_quantized': 251}.get(mode, 200)
                raw.feed('cycle', (20, 51 if mode == '222_quantized' else 50, 0, -1))
                raw.feed('cycle_stamp', (20, first_stamp, 48, mode == 'clock_change'))
                if mode == 'gap':
                    raw.feed('cycle_gap', (24,))
                raw.feed('cycle', (30, 101 if mode == '222_quantized' else 100, 0, -1))
                stop = {'222_exact': 400, '222_quantized': 403, 'inexact_ratio': 301}.get(mode, 300)
                raw.feed('cycle_stamp', (30, stop, 48))
                owner = (90, 299 if mode == 'short_owner' else stop + 10)
                if mode == '222_quantized':
                    self.assertEqual(raw.index_clock_intervals(), [(222_000_000, 0)] * 2)
                expected = {'complete': (333_000_000, (100, 300)), '222_exact': (222_000_000, (100, 400))}.get(mode)
                self.assertEqual(RawPaCompanion.ult_edge_clock(raw, 15, owner), expected)

    def test_archive_uses_the_slice_sync_time_for_its_initial_fiber_state(self):
        for sync, known in ((105, True), (125, False)):
            with self.subTest(sync=sync):
                calls = Calls()
                archive = ArchivedCalls(SimpleNamespace(find=lambda *_: None), calls,
                                        bounded=True, fiber_code=0x8000)
                archive.spans[1, 2] = [(100, 150, 0)]
                archive.starts[1, 2] = [100]
                archive.fiber_spans[1, 2] = [FiberRun(120, 140, 0x1234, 0)]
                archive.start(0, dict(pid=1, tid=2, source=0, timebase_words=(100, sync), segment_flag=0))
                self.assertEqual(calls.fibers.known, known)

    def test_active_rate_at_slice_edge_uses_only_complete_same_rate_cycles(self):
        for case in ('complete', 'wrong_cycles', 'rate_notice', 'gap', 'outside_run', 'clock_request', 'past_edge'):
            with self.subTest(case=case):
                calls = Calls(infer_clock=True)
                calls.segment, calls.thread = 1, (2, 3)
                owner_start = 141 if case == 'outside_run' else 100
                calls.cycle_scope = lambda a, b, key: key == calls.thread and owner_start <= a <= b <= 250
                if case == 'clock_request':
                    calls.clock_requests.append(ClockRequest(4, 173, 178, 333_000_000))
                clock = calls.cycle_index = WaypointCycles('binary')
                for offset, count, ticks in ((0, 0, 100), (10, 40, 140), (20, 40, 170), (30, 40, 200), (40, 27, 230)):
                    if offset == 40:
                        clock.feed('cycle', (32, 6, 1, 0x1010))
                        if case == 'gap':
                            clock.feed('cycle_gap', (34,))
                        clock.feed('cycle', (36, 7, 1, 0x1004))
                    clock.feed('cycle', (offset, count, 0, -1))
                    clock.feed('cycle_stamp', (offset, ticks, 48, offset == 40 and case == 'rate_notice'))
                clock.feed('cycle', (44, 2, 1, 0x1004))
                entry = Invocation(0x1010, 0x1004, 0, 0, 1, 32, calls.segment, thread=calls.thread)
                end, cycles = (44, 36) if case == 'past_edge' else (36, 8 if case == 'wrong_cycles' else 7)
                self.assertIsNone(clock.estimate_clock(32, end))
                expect = (444_000_000, (140, 230)) if case == 'complete' else None
                self.assertEqual(calls.estimated_clock(entry, end, cycles), expect)

    def test_ptm_estimates_clock_only_inside_agreeing_complete_stamp_intervals(self):
        for result in ('333', '444', 'rate_change', 'mixed_interval', 'change_in_flank', 'short_flank',
                       'gap_in_flank', 'gap_inside_call', 'regressed_clock', 'missing_outer_stamp',
                       'missing_stamp', 'other_run',
                       'different_cycle_total', 'hardware_change'):
            with self.subTest(result=result):
                out = io.StringIO()
                calls = Calls(out, calls_only=True, infer_clock=True)
                calls.thread, calls.segment = (1, 2), 1
                calls.cycle_scope = lambda begin, end, thread: (
                    1000 <= begin <= end <= 1500 and thread == calls.thread and result != 'other_run')
                index = calls.cycle_index = WaypointCycles('binary')
                ticks = {'444': [90, 90, 90, 90], 'rate_change': [120, 120, 90, 90],
                         'mixed_interval': [120, 120, 105, 120], 'change_in_flank': [120, 120, 120, 90],
                         'regressed_clock': [120, -20, 120, 120], 'short_flank': [6, 120, 120, 120]}
                intervals = ticks.get(result, [120, 120, 120, 120])
                clock = 1000
                cutoff = {'missing_stamp': 40, 'missing_outer_stamp': 50}.get(result, 51)
                index.feed('cycle', (10, 0, 0, -1))
                index.feed('cycle_stamp', (10, clock, 48))
                for offset, step in zip((20, 30, 40, 50), intervals):
                    delta = 120
                    if offset in (30, 40):
                        index.feed('cycle', (offset - 5, 30, 1, -1))
                        delta -= 30
                        if offset == 30 and result == 'gap_inside_call':
                            index.feed('cycle_gap', (27,))
                    elif offset == 20 and result == 'short_flank':
                        delta = 6
                    elif offset == 50 and result == 'gap_in_flank':
                        index.feed('cycle_gap', (45,))
                    index.feed('cycle', (offset, delta, 0, -1))
                    clock += step
                    if offset < cutoff:
                        index.feed('cycle_stamp', (offset, clock, 48, offset == 30 and result == 'hardware_change'))
                calls.stack = [Invocation(0x1010, 0x1004, 150, 0, 1, 25, 1, thread=calls.thread)]
                calls.returned(36, 0x1004, 35, 269 if result == 'different_cycle_total' else 270, 0)
                event, = map(json.loads, out.getvalue().splitlines())
                self.assertNotIn('cpu_clock_hz', event)
                if result in ('333', '444'):
                    self.assertEqual(event['estimated_cpu_clock_hz'], int(result) * 1_000_000)
                    self.assertEqual(event['clock_estimate_pa_ticks'], [1000, 1000 + sum(intervals)])
                elif result == 'missing_outer_stamp':
                    self.assertEqual(event['estimated_cpu_clock_hz'], 333_000_000)
                    self.assertEqual(event['clock_estimate_pa_ticks'], [1000, 1360])
                else:
                    self.assertNotIn('estimated_cpu_clock_hz', event)
                if result == 'hardware_change':
                    self.assertEqual(event['cycles'], 120)
                    self.assertTrue(index.rate_changed(25, 35))
                    self.assertFalse(index.rate_changed(30, 40))
                    self.assertIsNone(index.anchored_pa_tick(25, 333_000_000))
                    self.assertIsNone(index.estimate_requested_clock(25, 35, 333_000_000, (1000, 1480)))
                    index.feed('cycle', (60, 120, 0, -1))
                    index.feed('cycle_stamp', (60, 1600, 48))
                    self.assertEqual(index.estimate_clock(45, 47), (333_000_000, (1240, 1600)))

    def test_ptm_222_requires_coherent_complete_intervals_in_one_owned_run(self):
        cases = (
            ('exact', 12, (18, 18, 18, 18)),
            ('quantized', 13, (19, 20, 19, 20)),
            ('repeated_rounding', 13, (20, 20, 20, 20)),
            ('incompatible_groups', 13, (20, 19, 19, 20)),
            ('one_full_tick_error', 12, (19, 19, 19, 19)),
            ('one_interval', 12, (12, 18, 12, 12)),
            ('packet_loss', 12, (18, 18, 18, 18)),
            ('rate_change', 12, (18, 18, 18, 18)),
            ('other_owner', 12, (18, 18, 18, 18)),
        )
        for case, cycles, intervals in cases:
            with self.subTest(case=case):
                output = io.StringIO()
                calls = Calls(output, calls_only=True, infer_clock=True)
                calls.thread, calls.segment = (1, 2), 1
                calls.cycle_scope = lambda begin, end, thread: (
                    case != 'other_owner' and thread == calls.thread and 100 <= begin <= end <= 200)
                index = calls.cycle_index = WaypointCycles('binary')
                index.feed('cycle', (10, 0, 0, -1))
                tick = 100
                index.feed('cycle_stamp', (10, tick, 48))
                for offset, elapsed in zip((20, 30, 40, 50), intervals):
                    delta = cycles
                    if offset in (30, 40):
                        index.feed('cycle', (offset - 5, 4, 1, -1))
                        delta -= 4
                    if offset == 30 and case == 'packet_loss':
                        index.feed('cycle_gap', (27,))
                    index.feed('cycle', (offset, delta, 0, -1))
                    tick += elapsed
                    index.feed('cycle_stamp', (offset, tick, 48, case == 'rate_change' and offset == 30))
                entry = Invocation(0x1010, 0x1004, 0, 0, 1, 25, 1, thread=calls.thread)
                calls.stack = [entry]
                calls.returned(36, 0x1004, 35, cycles, 0)
                returned, = map(json.loads, output.getvalue().splitlines())
                expected = 222_000_000 if case in ('exact', 'quantized') else None
                self.assertEqual(returned.get('estimated_cpu_clock_hz'), expected)
                self.assertNotIn('clock_estimate_source', returned)
                if expected is not None:
                    self.assertEqual(returned['clock_estimate_pa_ticks'], [100, 100 + sum(intervals)])
                    self.assertEqual(index.anchored_pa_ticks(25, expected),
                                     (124, 124) if case == 'exact' else (125, 126))
                if case == 'incompatible_groups':
                    self.assertEqual(index.index_clock_intervals(), [(222_000_000, 0)] * 2 +
                                     [(222_000_000, 2)] * 2)

    def test_ptm_222_partial_stamp_must_share_the_complete_intervals_phase(self):
        for steps, expected in (((19, 20, 19), (222_000_000, (100, 158))), ((20, 20, 19), None)):
            with self.subTest(steps=steps):
                index = WaypointCycles('binary')
                index.feed('cycle', (4, 0, 0, -1))
                tick = 100
                for offset, elapsed in zip((10, 20, 30), steps):
                    index.feed('cycle', (offset, 13, 0, -1))
                    tick += elapsed
                    index.feed('cycle_stamp', (offset, tick, 48))
                self.assertEqual(index.index_clock_intervals(), [(222_000_000, 0)] * 2)
                self.assertEqual(index.partial_clock(((4, 100), (10, 100 + steps[0]))), expected)

    def test_222_request_and_declaration_cannot_replace_physical_333_evidence(self):
        owner = (1, 7)
        for marker in ('pft-clock:222000000', 'pft-clock-process:222000000'):
            with self.subTest(marker=marker):
                events = [dict(kind='scheduled', pid=1, tid=7, start_ticks=95, stop_ticks=250, core=0),
                          dict(kind='syscall', pid=1, tid=7, start_ticks=70, stop_ticks=80,
                               nid=0x74DB5AE5, arguments=(222,), return_value=0),
                          dict(kind='user_marker', pid=1, tid=7, start_ticks=95, stop_ticks=250, name=marker)]
                document = SimpleNamespace(find=lambda tag, *_: tag, fields=lambda *_: (0, 0, 0, 0),
                                           cpu_events=lambda: events)
                calls = Calls(clock_markers=True, infer_clock=True)
                ArchivedCalls(document, calls, bounded=False)
                calls.thread, calls.schedule_bounds = owner, (95, 250)
                calls.cycle_scope = lambda begin, end, thread: thread == owner and 95 <= begin <= end <= 250
                self.assertEqual(len(calls.clock_requests), 1)
                self.assertIsNone(calls.clock_requests[0].hz)
                self.assertFalse(calls.clock_request_intervals)
                self.assertIsNone(calls.marker_clock_rate((130, 190)))
                clock = calls.cycle_index = WaypointCycles('binary')
                for i in range(5):
                    clock.feed('cycle', (10 * (i + 1), 0 if not i else 30, 0, -1))
                    clock.feed('cycle_stamp', (10 * (i + 1), 100 + 30 * i, 48))
                self.assertEqual(calls.scoped_clock_estimate(25, 35), (333_000_000, (100, 220)))
                self.assertIsNone(clock.estimate_requested_clock(25, 35, 222_000_000, (95, 250)))

    def test_ptm_syscall_veneer_suffix_requires_both_owned_return_packets(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / 'code.bin'
            stub = bytes.fromhex('dbcc00e3000000ef1eff2fe1')
            veneer = bytes.fromhex('08b5fbf7d4ec08bd')
            image.write_bytes(stub + veneer)
            mappings = [str(image), str(0xe000fddc), '0', str(len(stub)),
                        str(image), str(0xe0014430), str(len(stub)), str(len(veneer))]
            for case in ('observed', 'missing_syscall', 'packet_gap', 'wrong_target', 'duplicate_return',
                         'intervening_timestamp'):
                with self.subTest(case=case):
                    output = io.StringIO()
                    calls = Calls(output, calls_only=True, recover_active_cycles=True)
                    calls.thread, calls.segment, calls.core = (1, 2), 6, 0
                    calls.cycle_scope = lambda a, b, owner: owner == calls.thread and 990 <= a <= b <= 1050
                    calls.schedule_bounds = (990, 1050)
                    calls.unmapped, calls.interrupted_pc = True, 0xe0014430
                    calls.timing_generation, calls.next_call_id = 1, 2
                    parent_return = 0x6110 if case == 'duplicate_return' else 0x5000
                    calls.stack = [Invocation(0x1000, parent_return, 0, 0, 1, 8, 5, thread=calls.thread),
                                   Invocation(0x2000, 0x6110, 10, 0, 2, 10, 5, thread=calls.thread)]
                    clock = calls.cycle_index = WaypointCycles('binary')
                    clock.feed('cycle_restart', (0, 0x8000))
                    clock.feed('cycle_stamp', (8, 1000, 48))
                    clock.feed('cycle', (20, 6, 1, 0xe0014436))
                    if case == 'packet_gap':
                        clock.feed('cycle_gap', (22,))
                    clock.feed('cycle', (24, 8, 1, 0x6114 if case == 'wrong_target' else 0x6110))
                    clock.feed('cycle_stamp', (40, 1030, 48))
                    archived = ArchivedCalls(Mock(), calls, bounded=True)
                    if case != 'missing_syscall':
                        archived.resuming_syscall = ScheduledInterruption(900, 1010, 0, 0)
                    arm = [20, 0xe000fde4, 0xe000fde8, 1, 4, 1, 4, 6, -1]
                    thumb = [24, 0xe0014436, 0xe0014438, 1, 4, 1, 2, 8, -1]
                    caller = [28, 0x6110, 0x6114, 1, 1, 1, 4, 2, 0x7000]
                    following = [('range', thumb), ('range', caller)]
                    if case == 'intervening_timestamp':
                        following[0] = ('timestamp', [22, 1010, 0])
                    candidate = archived.veneer_candidate(arm, mappings)
                    resumed = candidate is not None and archived.resume_veneer(arm, following, candidate)
                    self.assertEqual(resumed, case == 'observed')
                    if resumed:
                        archived.feed('range', [30, 0x7000, 0x7004, 1, 0, 1, 4, 1, -1])
                        returned, child = map(json.loads, output.getvalue().splitlines())
                        self.assertEqual((returned['call_id'], returned['target']), (2, 0x6110))
                        self.assertIsNone(returned['cycles'])
                        self.assertNotIn('exclusive_syscalls', returned)
                        self.assertEqual(child['parent_call_id'], 1)
                    else:
                        self.assertEqual(output.getvalue(), '')
                        self.assertEqual([entry.call_id for entry in calls.stack], [1, 2])

    def test_ptm_counts_only_observed_parent_self_spans_across_veneer_return(self):
        for case in ('complete', 'missing_clock', 'infer_complete', 'infer_missing', 'unmatched_veneer',
                     'lost_packet', 'unmapped_self'):
            with self.subTest(case=case):
                output = io.StringIO()
                inferred = case.startswith('infer_')
                calls = Calls(output, calls_only=True, symbols={0x1010: ('parent', 'fixture')},
                              recover_active_cycles=True, clock_markers=not inferred, infer_clock=inferred)
                calls.thread, calls.segment, calls.core = (1, 2), 5, 0
                if not inferred:
                    calls.clock_markers[calls.thread] = [(900, 1100, 333_000_000)]
                    if case != 'missing_clock':
                        calls.clock_markers[calls.thread].append((1900, 2100, 444_000_000))
                calls.schedule_bounds = (900, 1100)
                calls.cycle_scope = lambda a, b, key: key == calls.thread and (
                    calls.schedule_bounds[0] <= a <= b <= calls.schedule_bounds[1])
                before = calls.cycle_index = WaypointCycles('binary')
                before.feed('cycle', (1, 0, 0, -1))
                before.feed('cycle_stamp', (1, 980, 48))
                before.feed('cycle', (4, 20, 0, -1))
                before.feed('cycle_stamp', (4, 1000, 48))
                before.feed('cycle', (8, 2, 1, 0x1010))
                before.feed('cycle', (12, 5, 1, 0x2000))
                before.feed('cycle', (16, 13, 0, -1))
                before.feed('cycle_stamp', (16, 1020, 48))
                before.feed('cycle', (20, 20, 0, -1))
                before.feed('cycle_stamp', (20, 1040, 48))
                calls.pending = (1, 0x1004, 8, 0x1000, 5, 2, 0, 0x1010)
                calls.transition(9, 0x1010)
                calls.pending = (1, 0x1014, 12, 0x1010, 5, 7, 0, 0x2000)
                calls.transition(13, 0x2000)

                calls.segment, calls.schedule_bounds = 6, (1900, 2100)
                after = calls.cycle_index = WaypointCycles('binary')
                if case != 'infer_missing':
                    after.feed('cycle', (1, 0, 0, -1))
                    after.feed('cycle_stamp', (1, 1980, 48))
                after.feed('cycle', (4, 40, 0, -1))
                after.feed('cycle_stamp', (4, 2010, 48))
                after.feed('cycle', (24, 20, 1, 0x1014))
                if case == 'lost_packet':
                    after.feed('cycle_gap', (28,))
                if case == 'unmapped_self':
                    after.unmapped.append(28)
                after.feed('cycle', (30, 3, 1, 0x1004))
                after.feed('cycle', (40, 17, 0, -1))
                after.feed('cycle_stamp', (40, 2040, 48))
                if case != 'infer_missing':
                    after.feed('cycle', (44, 40, 0, -1))
                    after.feed('cycle_stamp', (44, 2070, 48))
                calls.returned(26, 0x1014, 24, 91, 1, observed_resume=True, verified_veneer=case != 'unmatched_veneer')
                calls.returned(32, 0x1004, 30, 94, 1)
                child, parent = list(map(json.loads, output.getvalue().splitlines()))[-2:]
                self.assertIsNone(child['cycles'])
                self.assertIsNone(child['exclusive_cycles'])
                self.assertIsNone(parent['cycles'])
                if case in ('complete', 'missing_clock', 'infer_complete', 'infer_missing'):
                    self.assertEqual(parent['exclusive_cycles'], 8)
                    self.assertEqual(parent['exclusive_cycle_source'], 'ptm_veneer_parent_spans')
                    self.assertEqual(parent.get('exclusive_pa_quarter_ticks'), 29 if case == 'complete' else None)
                    self.assertEqual(parent.get('estimated_exclusive_pa_quarter_ticks'),
                                     29 if case == 'infer_complete' else None)
                    self.assertNotIn('estimated_inclusive_pa_quarter_ticks', parent)
                else:
                    self.assertIsNone(parent['exclusive_cycles'])
                    self.assertNotIn('exclusive_cycle_source', parent)

    def test_ptm_return_can_resume_one_ancestor_when_the_branch_confirms_it(self):
        for confirmed in (True, False):
            with self.subTest(confirmed=confirmed):
                output = io.StringIO()
                calls = Calls(output, calls_only=True)
                calls.thread = (1, 2)
                calls.cycle_scope = lambda begin, end, thread: (begin, end, thread) == (100, 120, (1, 2))
                index = calls.cycle_index = WaypointCycles('binary')
                index.feed('cycle_stamp', (4, 100, 48))
                index.feed('cycle', (7, 5, 1, -1))
                index.feed('cycle', (8, 2, 1, -1))
                index.feed('cycle', (11, 6, 1, 0x1004 if confirmed else 0x1014))
                index.feed('cycle_stamp', (24, 120, 48))
                for values in ((7, 0x1000, 0x1004, 1, 1, 1, 4, 5), (8, 0x1010, 0x1014, 1, 1, 1, 4, 2),
                               (11, 0x1020, 0x1024, 1, 4, 1, 4, 6), (20, 0x1004, 0x1008, 1, 0, 1, 4, 1)):
                    calls.feed('range', values)
                rows = list(map(json.loads, output.getvalue().splitlines()))
                returns = [row for row in rows if row['kind'] == 'return']
                incomplete = [(row['call_id'], row['reason']) for row in rows if row['kind'] == 'incomplete_call']
                if confirmed:
                    returned, = returns
                    self.assertEqual(incomplete, [(2, 'ancestor_return')])
                    self.assertEqual(returned['call_id'], 1)
                    self.assertTrue(returned['matched_ancestor_return'])
                    self.assertEqual(returned['elapsed_cycles'], 8)
                    self.assertIsNone(returned['cycles'])
                else:
                    self.assertEqual(returns, [])
                    self.assertEqual(incomplete, [(2, 'unmatched_return'), (1, 'unmatched_return')])

    def test_ptm_restores_the_fiber_with_the_matching_native_run(self):
        for end in (1100, 1063):
            with self.subTest(run_end=end):
                output = io.StringIO()
                calls = Calls(output, calls_only=True)
                calls.thread, calls.segment = (1, 2), 0
                calls.cycle_scope = lambda begin, stop, thread: 1000 <= begin <= stop <= 1100
                active = FiberRun(1000, 1030, 30, 0)
                old = FiberRun(900, 930, 40, 0)
                incoming = FiberRun(1031, end, 40, 1)
                spans = [active, incoming]
                if end == 1063:
                    spans.append(FiberRun(1063, 1100, 50, 1))
                calls.fibers = fibers = Fibers(0x4000, spans, calls.thread, {})
                fibers.active_run = active
                calls.stack = [Invocation(0x2000, 0x1004, 5, 0, 1, 6, 0),
                               Invocation(0x4098, 0x1110, 14, 0, 2, 8, 0)]
                suspended = [Invocation(0x2000, 0x1004, 10, 0, 3, 7, 0)]
                fibers.suspend(SuspendedFiber(0x1110, suspended, 44, 0, calls.thread, 0, 0, 3, old, (927, 929)))
                if end == 1063:
                    other = FiberRun(940, 970, 50, 0)
                    fibers.suspend(SuspendedFiber(0x1110, [], 55, 0, calls.thread, 0, 0, 4, other, (971, 973)))
                index = calls.cycle_index = WaypointCycles('binary')
                index.feed('cycle', (4, 0, 0, -1))
                index.feed('cycle_stamp', (4, 1000, 48))
                index.feed('cycle', (10, 18, 1, 0x1110))
                index.feed('cycle', (20, 42, 1, 0x1110))
                index.feed('cycle', (30, 40, 0, -1))
                index.feed('cycle_stamp', (30, 1100, 48))
                calls.pending = (1, 0x40b0, 10, 0x40ae, 0, 18, 0)
                calls.transition(11, 0x1110)
                self.assertEqual(fibers.checkpoint, (0x1110, (1,)))
                self.assertEqual([entry.call_id for entry in calls.stack], [1])
                fibers.instruction_range(0x40e4)
                calls.pending = (1, 0x405c, 20, 0x405a, 0, 60, 0)
                calls.transition(21, 0x1110)
                if end == 1100:
                    self.assertEqual(fibers.active_run.object_id, 40)
                    self.assertEqual([entry.call_id for entry in fibers.parked[1, 'fiber', 30].stack], [1])
                    self.assertEqual([entry.call_id for entry in calls.stack], [3])
                    calls.returned(25, 0x1004, 24, 72, 0)
                    returned = json.loads(output.getvalue().splitlines()[-1])
                    self.assertEqual((returned['fiber_id'], returned['call_id'], returned['cycles']), (40, 3, 46))
                else:
                    self.assertFalse(fibers.known)
                    self.assertEqual(calls.stack, [])
                    self.assertNotIn((1, 'fiber', 30), fibers.parked)

    def test_ptm_migration_requires_the_preceding_run_and_ordered_clock_bounds(self):
        first = FiberRun(100, 200, 30, 0)
        second = FiberRun(210, 450, 30, 1)
        third = FiberRun(600, 700, 30, 2)
        saved = SuspendedFiber(0x1120, [], 200, 0, (1, 2), 0, 0, 20, first, (224, 240))
        receiver = Fibers(0x4000, [second, third], (1, 3), {(1, 'fiber', 30): saved})
        self.assertEqual(receiver.restore_with_idle(0x1120, (280, 540)), (second, saved))
        self.assertEqual(receiver.restore_with_idle(0x1124, (280, 540)), (None, None))
        self.assertEqual(receiver.restore_with_idle(0x1120, (211, 223)), (None, None))
        self.assertEqual(receiver.restore_with_idle(0x1120, (580, 720)), (None, None))

    def test_archived_logical_stack_can_only_resume_in_the_same_pft_stream(self):
        for kind in ('fiber', 'ult'):
            for stream_index in (0, 1):
                with self.subTest(kind=kind, stream_index=stream_index):
                    events = [
                        dict(pid=1, tid=2, kind='scheduled', start_ticks=100, stop_ticks=200, core=0),
                        dict(pid=1, tid=3, kind='scheduled', start_ticks=210, stop_ticks=450, core=1),
                        dict(pid=1, tid=2, kind=kind, start_ticks=110, stop_ticks=180, object_id=30,
                             start_incident=6, stop_incident=8),
                        dict(pid=1, tid=3, kind=kind, start_ticks=220, stop_ticks=400, object_id=30,
                             start_incident=7, stop_incident=11),
                    ]
                    doc = SimpleNamespace(find=lambda tag, *_: tag, fields=lambda *_: (0, 0, 0, 0),
                                          cpu_events=lambda: events)
                    calls = Calls()
                    archive = ArchivedCalls(doc, calls, bounded=False, fiber_code=0x4000,
                                            ult_entries=UltEntries(0x3000, 0x3400))
                    before = dict(pid=1, tid=2, source=0, segment_flag=int(stream_index != 0),
                                  timebase_words=(100, 105),
                                  configuration_words=(0x10001000, 5, 0xffff, 0, 1, 0, 9))
                    after = dict(pid=1, tid=3, source=1, segment_flag=0, timebase_words=(210, 215),
                                 configuration_words=(0x10001000, 5, 0xffff, 0, 1, stream_index, 9))
                    archive.start(0, before)
                    first, = calls.fibers.spans
                    saved = SuspendedFiber(0x1120, [], 160, 0, calls.thread, 0, 0, 19, first, (180, 190))
                    calls.fibers.suspend(saved)
                    archive.end(before)
                    archive.start(1, after)
                    destination, = calls.fibers.spans
                    resumed = calls.fibers.saved_for(destination, 0x1120, (219, 225))
                    self.assertIs(resumed, saved if stream_index == 0 else None)

    def test_ptm_ult_suspends_on_the_scheduler_transfer_before_the_stop_marker(self):
        output = io.StringIO()
        calls = Calls(output, calls_only=True)
        calls.thread, calls.segment, calls.core = (1, 2), 0, 0
        calls.cycle_scope = lambda begin, stop, thread: 990 <= begin <= stop <= 1170
        first = FiberRun(990, 1090, 80, 0, 'ult', 6, 8)
        resumed = FiberRun(1100, 1165, 80, 1, 'ult', 7, 11)
        calls.fibers = fibers = Fibers(0x4000, [first, resumed], calls.thread, {},
                                     UltEntries(0x3000, 0x3400))
        fibers.active_run = first
        fibers.suspended_thread = root = SuspendedFiber(0x1200, [], 0, 0, calls.thread, 0, 0, 0,
                                                      None, (980, 989))
        fibers.checkpoint = (0x1110, (1,))
        calls.next_call_id = 1
        calls.stack = [Invocation(0x2000, 0x1004, 10, 0, 1, 8, 0)]
        trace = calls.cycle_index = WaypointCycles('binary')
        for kind, fields in (('cycle', (4, 0, 0, -1)), ('cycle_stamp', (4, 1000, 48)),
                             ('cycle', (20, 60, 1, 0x3400)), ('cycle', (26, 20, 0, -1)),
                             ('cycle_stamp', (26, 1080, 48)), ('cycle', (35, 50, 1, 0x1110)),
                             ('cycle', (40, 40, 0, -1)), ('cycle_stamp', (40, 1170, 48))):
            trace.feed(kind, fields)
        fibers.instruction_range(0x4064)
        calls.pending = (1, 0x405c, 20, 0x405a, 0, 60, 0)
        calls.transition(21, 0x3400)
        self.assertTrue(fibers.scheduler)
        self.assertIs(fibers.suspended_thread, root)
        self.assertEqual(fibers.parked[1, 'ult', 80].cycle, 60)
        scheduler, = [r for r in map(json.loads, output.getvalue().splitlines()) if r['kind'] == 'call']
        self.assertNotIn('ult_id', scheduler)
        self.assertIsNone(scheduler['parent_call_id'])

        fibers.instruction_range(0x40e4)
        calls.pending = (1, 0x405c, 35, 0x405a, 0, 130, 0)
        calls.transition(36, 0x1110)
        self.assertEqual(fibers.active_run, resumed)
        calls.returned(38, 0x1004, 37, 150, 0)
        returned = json.loads(output.getvalue().splitlines()[-1])
        self.assertEqual((returned['call_id'], returned['ult_id'], returned['cycles']), (1, 80, 70))

    def test_ptm_recovers_active_packet_cycles_only_for_a_complete_phase(self):
        for missing in (False, True):
            with self.subTest(missing=missing):
                output = io.StringIO()
                calls = Calls(output, calls_only=True, recover_active_cycles=True)
                calls.thread, calls.segment = (1, 2), 1
                calls.schedule_bounds = 100, 200
                calls.cycle_scope = lambda begin, end, _: 100 <= begin <= end <= 200
                calls.stack = [Invocation(0x2000, 0x1004, 10, 0, 1, 8, 0,
                                          active_start=(1, 20, None), active_prefix=ActiveFragment(40, False, None, None))]
                trace = calls.cycle_index = WaypointCycles('binary')
                trace.feed('cycle_stamp', (18, 102, 48))
                trace.feed('cycle', (20, 4, 1, 0x2000))
                if missing:
                    trace.feed('cycle_gap', (23,))
                trace.feed('cycle', (25, 7, 1, 0x1004))
                calls.returned(26, 0x1004, 25, 30, 1)
                result = json.loads(output.getvalue())
                self.assertEqual(result['cycles'], None if missing else 47)
                self.assertIsNone(result['exclusive_cycles'])
                self.assertEqual(result.get('cycle_source'), None if missing else 'ptm_waypoints')

    def test_native_ult_wait_joins_cross_core_notifications_on_the_pa_clock(self):
        def event(incident, ticks, tid=3, core=2):
            return dict(pid=1, object_id=2, incident=incident, ticks=ticks, tid=tid, core=core)

        rows = list(ult_wait_intervals([
            event(7, 27), event(10, 20, 4, 0), event(9, 10),
            event(7, 36), event(5, 34), event(9, 33),
            event(7, 55), event(9, 40),
        ]))
        first, second = rows
        self.assertEqual((first['start_ticks'], first['wake_ticks'], first['stop_ticks']), (10, 20, 27))
        self.assertEqual((first['blocked_ticks'], first['wake_to_resume_ticks']), (10, 7))
        self.assertEqual((first['tid'], first['wake_tid'], first['end_tid']), (3, 4, 3))
        self.assertEqual((second['start_ticks'], second['stop_ticks']), (40, 55))
        self.assertNotIn('wake_ticks', second)
        repeated = [event(9, 10), event(10, 20), event(10, 24), event(7, 27)]
        observed, = ult_wait_intervals(repeated)
        unambiguous, = ult_wait_intervals(repeated, require_unique_wake=True)
        self.assertEqual(observed['wake_ticks'], 20)
        self.assertEqual((unambiguous['start_ticks'], unambiguous['stop_ticks']), (10, 27))
        self.assertNotIn('wake_ticks', unambiguous)

    def test_ptm_stack_transfer_accepts_only_a_periodic_sync_to_the_same_pc(self):
        for target in (0x1120, 0x1124):
            index = WaypointCycles('binary')
            index.feed('cycle', (20, 8, 1, 0x1120))
            index.feed('cycle_sync', (23, target))
            self.assertEqual(index.confirm_branch(20, 29, 0x1120), target == 0x1120)
            self.assertFalse(index.confirm_branch(23, 29, target))

    def test_stock_pft_clock_uses_slice_seed_and_bounded_flow_edges(self):
        clock = StockPaSlice(anchor=100, quarter_rate=4, shared_start=102)
        for kind, values in (
            ('stock_step', (0, 200, 0)),  # stock skips the initial I-sync count
            ('stock_step', (8, 4, 1)),
            ('stock_stamp', (9, 114 ^ (114 >> 1), 7)),  # 10 ticks is tolerated
            ('stock_step', (10, 2, 1)),
            ('stock_stamp', (11, 125 ^ (125 >> 1), 7)),  # greater drift resets at 3/4
            ('stock_step', (12, 5, 1)),
            ('stock_step', (13, 6, 1)),
        ):
            clock.feed(kind, values)
        self.assertEqual(clock.quarter_rate, 3)
        self.assertEqual(clock.duration(8, 10, (100, 150)), 2)
        self.assertEqual(clock.duration(12, 13, (100, 150)), 5)
        self.assertIsNone(clock.duration(12, 13, (100, 132)))
        self.assertIsNone(clock.duration(7, 13, (100, 150)))
        clock.feed('stock_stamp', (14, 111 ^ (111 >> 1), 7))
        clock.feed('stock_step', (15, 1, 1))
        self.assertEqual(clock.duration(8, 15, (100, 150)), 8)
        self.assertIsNone(clock.duration(8, 15, (100, 150), monotonic=True))
        with self.assertRaisesRegex(ValueError, 'Unsupported packet'):
            clock.feed('stock_gap', (18,))

    def test_stock_pft_modes_explain_an_older_bridge_before_opening_output(self):
        old_bridge = subprocess.CompletedProcess([], 2, b'', b'usage: ptm_decode [--cycle-index] ...')
        with tempfile.TemporaryDirectory() as directory:
            decoder, destination = (Path(directory, name) for name in ('old-ptm-decode', 'calls.jsonl'))
            for flag in ({'stock_pa_estimate': True}, {'stock_callgraph': 'wrapper'}):
                with self.subTest(flag=flag), patch('pft.subprocess.run', return_value=old_bridge) as probe:
                    with self.assertRaisesRegex(ValueError, r'lacks --stock-clock-index.*razor/build_ptm_decode\.sh'):
                        decode_pft(SimpleNamespace(decoder=decoder, **flag), destination)
                    self.assertFalse(destination.exists())
                    self.assertEqual(probe.call_args.args[0][:2], [str(decoder.resolve()), '--stock-clock-index'])

            with patch('pft.subprocess.run', return_value=old_bridge) as probe, \
                    patch('pft.decode_trace', return_value={'elements': {'range': 1}}) as ordinary:
                self.assertEqual(decode_pft(SimpleNamespace(decoder=decoder), destination),
                                 {'elements': {'range': 1}})
                probe.assert_not_called()
                self.assertEqual(ordinary.call_args.args[1].name, str(destination))

    def test_stock_callgraph_matches_direct_arm_call_mode_and_encoding(self):
        entry = dict(call_site=0x1000, target=0x1010, return_address=0x1004)
        for opcode, target_mode, expected in ((0xfa000002, CODE_THUMB, True),
                                              (0xeb000002, CODE_ARM, True),
                                              (0xea000002, CODE_ARM, False),
                                              (0xeb000002, CODE_THUMB, False),
                                              (0xfa000002, CODE_ARM, False)):
            with self.subTest(opcode=hex(opcode), target_mode=target_mode):
                blob = struct.pack('<I', opcode) + bytes(28)
                executable = dict(regions=[dict(address=0x1000, bytes=32, file_offset=0)],
                                  instruction_ranges=[(0x1000, 16, CODE_ARM), (0x1010, 16, target_mode)],
                                  symbols=[(0x1000, 'caller', 16), (0x1010, 'callee', 16)])
                graph = StockCallgraph(Mock(cpu_executables=lambda: [(blob, executable)]), 'callee')
                self.assertEqual(graph.edge(entry, 0x1010) is not None, expected)
                self.assertIsNone(graph.edge(entry, 0x1012))

    def test_call_profile_preserves_nested_timing_and_unreturned_calls_without_events(self):
        symbols = {0x2000: ('child', 'fixture')}
        profile = CallProfile(symbols, tid=2, site_range=(0x1000, 0x1010))
        calls = Calls(symbols=symbols, profile=profile)
        calls.thread = (1, 2)
        calls.pending = (1, 0x804, 0, 0x800, None, 0, 0)
        calls.transition(1, 0x1000)
        calls.pending = (1, 0x1008, 3, 0x1004, None, 10, 0)
        calls.transition(4, 0x2000)
        calls.returned(5, 0x1008, 4, 25, 0)
        calls.pending = (1, 0x1010, 6, 0x100c, None, 26, 0)
        calls.transition(7, 0x2000)
        calls.discard_calls(8, 'gap', keep=1)
        calls.returned(9, 0x804, 8, 40, 0)
        calls.thread = (1, 3)
        calls.pending = (1, 0x1008, 10, 0x1004, None, 50, 0)
        calls.transition(11, 0x2000)
        row, = profile.report()['threads']
        function, = row['functions']
        self.assertEqual((row['pid'], row['tid']), (1, 2))
        self.assertEqual(function, dict(address=0x2000, symbol='child', module='fixture', observed_calls=2,
                                        paired_returns=1, inclusive_timed_returns=1, inclusive_cycles=15,
                                        exclusive_timed_returns=1, exclusive_cycles=15))
        self.assertEqual([(edge['caller'], edge['call_site'], edge['callee'], edge['paired_returns'])
                          for edge in row['edges']], [(0x1000, 0x1004, 0x2000, 1), (0x1000, 0x100c, 0x2000, 0)])

    def test_stock_callgraph_indexes_overlapping_ranges_without_losing_ambiguity(self):
        main = dict(regions=[dict(address=0x1000, bytes=0x40, file_offset=12)],
                    instruction_ranges=[(0x1000, 0x40, CODE_ARM), (0x1010, 0x04, CODE_ARM)],
                    symbols=[(0x1000, 'outer', 0x40), (0x1010, 'inner', 4),
                             (0x1010, 'alias', 4), (0x1014, 'next', 8)])
        overlap = dict(regions=[dict(address=0x1020, bytes=8, file_offset=0)],
                       instruction_ranges=[(0x1020, 8, CODE_THUMB)], symbols=[])
        graph = StockCallgraph(Mock(cpu_executables=lambda: [(bytes(76), main), (bytes(8), overlap)]), 'outer')
        self.assertEqual(graph.names(0x1010, 0x1014), {
            (0, 0x1000, 'outer', 0x40), (0, 0x1010, 'inner', 4), (0, 0x1010, 'alias', 4)})
        self.assertEqual(graph.names(0x103c, 0x1040), {(0, 0x1000, 'outer', 0x40)})
        self.assertEqual(graph.names(0x1040, 0x1044), set())
        self.assertEqual(graph.mapping(0x1012, 4), (0, 30))
        self.assertIsNone(graph.mapping(0x1024, 4))
        self.assertEqual(graph.mapping(0x1024, 8), (0, 48))
        self.assertIsNone(graph.mapping(0x103e, 4))
        self.assertTrue(graph.instruction_mode(0, 0x1012, 4, CODE_ARM))
        self.assertFalse(graph.instruction_mode(0, 0x103e, 4, CODE_ARM))
        self.assertFalse(graph.instruction_mode(0, 0x1024, 2, CODE_THUMB))

    def test_stock_veneer_return_subtracts_only_the_observed_scheduler_gap(self):
        owner = (1, 2)
        departed, arrived = (80, 180, 0), (260, 400, 0)
        graph = StockCallgraph.__new__(StockCallgraph)
        graph.scheduler_runs = {owner: (departed, arrived)}
        graph.saved_runs = Counter((owner, run) for run in (departed, arrived))

        def frame(number, name, entry, returned, **fields):
            target = 0x1000 + 16 * number
            leaf = dict(call_id=number, pid=1, tid=2, target=target, return_address=target+4)
            return Frame(leaf, (0, target, name, 16), True, entry_point=entry, return_point=returned,
                         returned=dict(leaf, target=target+4, function=target, **fields))

        parent = frame(1, 'parent', (100, departed), (300, arrived))
        before = frame(2, 'before', (103, departed), (120, departed), cycles=12, exclusive_cycles=12,
                       cycle_source='ptm_exception_boundaries', exclusive_interrupts=2)
        wait = frame(3, 'wait', (150, departed), (270, arrived), matched_resume_address=True, exclusive_interrupts=1)
        after = frame(4, 'after', (275, arrived), (299, arrived), cycles=20, exclusive_cycles=20,
                      cycle_source='ptm_exception_boundaries', exclusive_interrupts=1)
        parent.children = [before, wait, after]
        graph.frames = {3: wait}
        self.assertIsNone(graph.recovered_veneer_subtree(parent))
        graph.mark_veneer_resume(3, (160, 250, 0, 0))
        self.assertIsNone(graph.recovered_veneer_subtree(parent))
        graph.mark_veneer_resume(3, (160, 265, 0, 0))
        row = graph.recovered_veneer_subtree(parent)
        self.assertEqual((row['inclusive_pa_ticks'], row['exclusive_pa_ticks']), (120, 39))
        self.assertEqual([(child['name'], child['inclusive_pa_ticks']) for child in row['children']],
                         [('before', 17), ('wait', 40), ('after', 24)])
        self.assertEqual((row['inclusive_interrupts'], row['exclusive_interrupts'], row['inclusive_syscalls']), (4, 4, 0))
        wait.returned['exclusive_syscalls'] = 1
        self.assertIsNone(graph.recovered_veneer_subtree(parent))

    def test_stock_nested_irq_uses_all_recorded_runs_and_keeps_raw_counts(self):
        base = 0xff0
        symbols = [(base + index * 16, name, 16)
                   for index, name in enumerate(('caller', 'grandparent', 'parent', 'before', 'irq_leaf', 'after'))]
        sites = (0xff0, 0x1000, 0x1010, 0x1014, 0x1018)
        code = bytearray(96)
        for site, (target, _, _) in zip(sites, symbols[1:]):
            struct.pack_into('<I', code, site - base, 0xeb000000 | ((target - site - 8) // 4) & 0xffffff)
        document = Mock(cpu_executables=lambda: [(code, dict(
            regions=[dict(address=base, bytes=len(code), file_offset=0)],
            instruction_ranges=[(base, len(code), CODE_ARM)], symbols=symbols))])
        owner = 1, 2
        clock = Mock(endpoints=lambda first, last, run: (first, last))

        def arrive(graph, ident, site, target, tick, segment, parent=1):
            graph.observe(dict(kind='call', pid=1, tid=2, core=0, call_id=ident, call_site=site,
                               parent_call_id=parent, return_address=site + 4,
                               target=target, trace_offset=tick, segment=segment), target,
                          clock=clock, schedule=runs[segment][:2])

        def leave(graph, ident, site, address, tick, segment, cycles, exclusive, interrupts=0, split=False):
            record = dict(kind='return', pid=1, tid=2, core=0, call_id=ident, target=site + 4, function=address,
                          cycles=cycles, exclusive_cycles=exclusive, exclusive_interrupts=interrupts,
                          trace_offset=tick, segment=segment)
            if split:
                record['cycle_source'] = 'ptm_scheduled_interrupt'
            else:
                record['stock_clock_inclusive_pa_ticks'] = cycles
            original = record.copy()
            graph.observe(record, clock=clock, schedule=runs[segment][:2])
            self.assertEqual(record, original)

        cases = ((3, 10, True, True, 'complete'), (2, 1, True, False, 'complete'),
                 (4, 3, False, True, 'complete'), (3, 10, True, True, 'missing'),
                 (3, 10, True, True, 'duplicate'), (3, 10, True, True, 'outside_irq'),
                 (4, 2, True, True, 'two_irq_children'), (4, 2, True, True, 'between_irq_children'),
                 (4, 2, True, True, 'grandparent'), (4, 2, True, True, 'grandparent_direct_irq'))
        for run_count, count, before, after, evidence in cases:
            with self.subTest(runs=run_count, count=count, before=before, after=after, evidence=evidence):
                runs = [(100, 200, 0)] + [(220 + index * 100, 300 + index * 100, 0)
                                         for index in range(run_count - 1)]
                grandparent = evidence.startswith('grandparent')
                query = 'grandparent' if grandparent else 'parent'
                graph = StockCallgraph(document, query, scheduler_runs={owner: runs})
                for run in (runs if evidence != 'missing' else [runs[0], *runs[2:]]):
                    graph.observe_run(owner, run)
                if evidence == 'duplicate':
                    graph.observe_run(owner, runs[1])
                final = run_count - 1
                finish = runs[final][0]
                if grandparent:
                    arrive(graph, 5, 0xff0, 0x1000, 109, 0, parent=None)
                arrive(graph, 1, 0x1000, 0x1010, 110, 0, parent=5 if grandparent else None)
                if before:
                    arrive(graph, 2, 0x1010, 0x1020, 112, 0)
                    leave(graph, 2, 0x1010, 0x1020, 118, 0, 6, 6)
                arrive(graph, 3, 0x1014, 0x1030, 119, 0)
                second_irq = grandparent or evidence in ('two_irq_children', 'between_irq_children')
                irq_end = final - int(second_irq or evidence == 'outside_irq')
                irq_end -= int(evidence == 'between_irq_children')
                leave(graph, 3, 0x1014, 0x1030, runs[irq_end][0] + 30, irq_end, 160, 160,
                      interrupts=count, split=True)
                if after:
                    start_run = final - int(second_irq)
                    arrive(graph, 4, 0x1018, 0x1040, runs[start_run][0] + 31, start_run)
                    leave(graph, 4, 0x1018, 0x1040, finish + 45, final, 14, 14,
                          interrupts=3 if second_irq else 0, split=second_irq)
                parent_cycles = 165 + 6 * before + 14 * after
                leave(graph, 1, 0x1000, 0x1010, finish + 50, final, parent_cycles, 5, split=True)
                if grandparent:
                    leave(graph, 5, 0xff0, 0x1000, finish + 52, final, parent_cycles + 3, 3,
                          interrupts=int(evidence == 'grandparent_direct_irq'), split=True)
                result = graph.report()
                if evidence == 'complete':
                    row, = result['invocations']
                    irq_ticks = 111 + (run_count - 2) * 80
                    self.assertEqual(row['inclusive_pa_ticks'], irq_ticks + 29)
                    self.assertEqual(row['exclusive_pa_ticks'], 29 - 6 * before - 14 * after)
                    expected = [6] * before + [irq_ticks] + [14] * after
                    self.assertEqual([child['inclusive_pa_ticks'] for child in row['children']], expected)
                    self.assertEqual((row['inclusive_interrupts'], row['exclusive_interrupts']), (count, count))
                    self.assertEqual(result['unresolved'], [])
                elif evidence in ('two_irq_children', 'grandparent'):
                    row, = result['invocations']
                    if grandparent:
                        self.assertEqual((row['inclusive_pa_ticks'], row['exclusive_pa_ticks']), (303, 3))
                        self.assertEqual((row['inclusive_interrupts'], row['exclusive_interrupts']), (5, 5))
                        row, = row['children']
                    self.assertEqual((row['inclusive_pa_ticks'], row['exclusive_pa_ticks']), (300, 9))
                    self.assertEqual([child['inclusive_pa_ticks'] for child in row['children']], [6, 191, 94])
                    self.assertEqual([child.get('inclusive_interrupts', 0) for child in row['children']], [0, 2, 3])
                    self.assertEqual((row['inclusive_interrupts'], row['exclusive_interrupts']), (5, 5))
                else:
                    self.assertEqual(result['invocations'], [])
                    self.assertEqual(result['unresolved'][0]['reason'], 'unsupported_subtree')

    def test_stock_mixed_rate_parent_excludes_overlapping_handler_once(self):
        owner = (1, 2)
        runs = [(100, 210, 0), (230, 360, 0), (380, 490, 0)]
        document = Mock(cpu_executables=lambda: [(b'', dict(symbols=[(0x1000, 'parent', 16)]))])

        def frame(call_id, name, first, last, cycles, own_cycles, source=None, **counts):
            address = 0xff0 + call_id * 16
            begin_run = next(i for i, (a, b, _) in enumerate(runs) if a <= first <= b)
            end_run = next(i for i, (a, b, _) in enumerate(runs) if a <= last <= b)
            entry = dict(call_id=call_id, pid=1, tid=2, core=0, target=address, return_address=0x2000,
                         segment=begin_run, trace_offset=first)
            returned = dict(call_id=call_id, pid=1, tid=2, core=0, function=address, target=0x2000,
                            cycles=cycles, exclusive_cycles=own_cycles, cycle_source=source,
                            segment=end_run, trace_offset=last, **counts)
            return Frame(entry, (0, address, name, 16), name is not None, returned=returned,
                         entry_point=(first, runs[begin_run]), return_point=(last, runs[end_run]))

        cases = [(rate, False, None, True) for rate in (None, 60, 70, 80)]
        cases += [(70, True, 70, True), (70, True, None, True), (70, False, None, False)]
        for quarters, second_wait, second_quarters, marked_parent in cases:
            with self.subTest(quarters=quarters, second_wait=second_wait, second_quarters=second_quarters,
                              marked_parent=marked_parent):
                graph = StockCallgraph(document, 'parent', scheduler_runs={owner: runs})
                for run in runs:
                    graph.observe_run(owner, run)
                parent = frame(1, 'parent', 105, 425 if second_wait else 315, 82 if second_wait else 62, 11,
                               'ptm_scheduled_syscall')
                if marked_parent:
                    parent.returned['inclusive_pa_quarter_ticks'] = 300 if second_wait else 225
                before = frame(2, 'before', 106, 129, 23, 23, 'ptm_exception_boundaries', exclusive_interrupts=1)
                wait = frame(3, 'wait', 132, 300, 20, 11, 'ptm_scheduled_syscall',
                             stock_clock_inclusive_pa_ticks=18, inclusive_pa_quarter_ticks=quarters)
                unknown = frame(4, None, 134, 297, 9, 9, 'ptm_scheduled_syscall',
                                stock_clock_inclusive_pa_ticks=8, exclusive_syscalls=1)
                after = frame(5, 'after', 303, 311, 8, 8)
                wait.children.append(unknown)
                parent.children.extend((before, wait, after))
                if second_wait:
                    later = frame(6, 'wait_again', 313, 420, 20, 11, 'ptm_scheduled_syscall',
                                  stock_clock_inclusive_pa_ticks=18, inclusive_pa_quarter_ticks=second_quarters)
                    later.children.append(frame(7, None, 314, 417, 9, 9, 'ptm_scheduled_syscall',
                                                stock_clock_inclusive_pa_ticks=8, exclusive_syscalls=1))
                    parent.children.append(later)
                graph.roots.append(parent)
                original = parent.returned.copy()
                report = graph.report()
                self.assertEqual(parent.returned, original)
                if marked_parent and quarters == 70 and (not second_wait or second_quarters == 70):
                    row, = report['invocations']
                    expected = (81, 14) if second_wait else (60, 11)
                    self.assertEqual((row['inclusive_pa_ticks'], row['exclusive_pa_ticks']), expected)
                    self.assertEqual([child['inclusive_pa_ticks'] for child in row['children']],
                                     [23, 18, 8, 18] if second_wait else [23, 18, 8])
                    self.assertEqual((row['inclusive_syscalls'], row['exclusive_syscalls']), (1 + second_wait, 0))
                    self.assertEqual((row['inclusive_interrupts'], row['exclusive_interrupts']), (1, 1))
                    self.assertEqual(row['children'][1]['elided_call_ids'], [4])
                    self.assertEqual(report['unresolved'], [])
                else:
                    self.assertEqual(report['invocations'], [])
                    self.assertEqual(report['unresolved'][0]['reason'], 'unsupported_subtree')

    def test_stock_callgraph_uses_native_function_coverage_without_changing_returns(self):
        packet_offsets = iter(range(100))

        def image(start, symbols):
            blob = (bytes.fromhex('00f006f8') + bytes(12)) * 4
            return blob, dict(regions=[dict(address=start, bytes=len(blob), file_offset=0)],
                              instruction_ranges=[(start, len(blob), CODE_THUMB)], symbols=symbols)

        def call(graph, call_id, parent, site, target):
            graph.observe(dict(kind='call', pid=1, tid=2, call_id=call_id, parent_call_id=parent,
                               call_site=site, target=target, return_address=site + 4,
                               segment=0, trace_offset=next(packet_offsets)), target)

        def returned(graph, call_id, site, function, ticks, syscalls, source='ptm_exception_boundaries', interrupts=0):
            event = dict(kind='return', pid=1, tid=2, call_id=call_id, target=site + 4, function=function,
                         cycle_source=source, exclusive_cycles=ticks,
                         exclusive_syscalls=syscalls, stock_clock_inclusive_pa_ticks=ticks,
                         segment=0, trace_offset=next(packet_offsets))
            if interrupts:
                event['exclusive_interrupts'] = interrupts
            graph.observe(event)
            self.assertEqual((event['exclusive_cycles'], event['exclusive_syscalls']), (ticks, syscalls))

        named = [(0x1000, 'caller', 16), (0x1010, 'wrapper', 16), (0x1020, 'callee', 16), (0x1030, 'leaf', 16)]
        document = Mock(cpu_executables=lambda: [image(0x1000, named), image(0x2000, [])])
        for site, expected in ((0x1010, (13, 2, 0, [])), (0x2000, (20, 1, 1, [2]))):
            with self.subTest(site=site):
                graph = StockCallgraph(document, 'wrapper')
                call(graph, 1, None, 0x1000, 0x1010)
                call(graph, 2, 1, site, site + 16)
                returned(graph, 2, site, site + 16, 7, 1)
                returned(graph, 1, 0x1000, 0x1010, 20, 0)
                row, = graph.report()['invocations']
                self.assertEqual((row['exclusive_pa_ticks'], row['inclusive_calls'],
                                  row['exclusive_syscalls'], row['elided_call_ids']), expected)
                self.assertEqual((row['inclusive_pa_ticks'], row['inclusive_syscalls']), (20, 1))

        graph = StockCallgraph(document, 'wrapper')
        call(graph, 1, None, 0x1000, 0x1010)
        for call_id, ticks in ((2, 3), (3, 7)):
            call(graph, call_id, 1, 0x1010, 0x1020)
            returned(graph, call_id, 0x1010, 0x1020, ticks, 0, source=None)
        returned(graph, 1, 0x1000, 0x1010, 20, 0, source=None)
        row, = graph.report()['invocations']
        self.assertEqual((row['inclusive_pa_ticks'], row['exclusive_pa_ticks'], row['inclusive_calls']), (20, 10, 3))
        self.assertEqual([child['call_id'] for child in row['children']], [2, 3])

        for complete_leaf in (True, False):
            with self.subTest(complete_leaf=complete_leaf):
                graph = StockCallgraph(document, 'wrapper')
                call(graph, 1, None, 0x1000, 0x1010)
                call(graph, 2, 1, 0x1010, 0x1020)
                call(graph, 3, 2, 0x1020, 0x1030)
                if complete_leaf:
                    returned(graph, 3, 0x1020, 0x1030, 4, 0, source=None)
                else:
                    graph.observe(dict(kind='incomplete_call', pid=1, tid=2, call_id=3))
                returned(graph, 2, 0x1010, 0x1020, 9, 0, source=None)
                returned(graph, 1, 0x1000, 0x1010, 20, 0, source=None)
                report = graph.report()
                if complete_leaf:
                    row, = report['invocations']
                    middle, = row['children']
                    leaf, = middle['children']
                    self.assertEqual([frame['exclusive_pa_ticks'] for frame in (row, middle, leaf)], [11, 5, 4])
                    self.assertEqual([frame['inclusive_calls'] for frame in (row, middle, leaf)], [3, 2, 1])
                else:
                    self.assertEqual(report['invocations'], [])
                    self.assertEqual(report['unresolved'][0]['call_id'], 1)

        for interrupts, with_child, expected in ((1, False, True), (2, False, False), (1, True, False)):
            with self.subTest(interrupts=interrupts, with_child=with_child):
                graph = StockCallgraph(document, 'wrapper')
                call(graph, 1, None, 0x1000, 0x1010)
                if with_child:
                    call(graph, 2, 1, 0x1010, 0x1020)
                    returned(graph, 2, 0x1010, 0x1020, 7, 0, source=None)
                returned(graph, 1, 0x1000, 0x1010, 20, 0, interrupts=interrupts)
                report = graph.report()
                if expected:
                    row, = report['invocations']
                    self.assertEqual([row['inclusive_interrupts'], row['exclusive_interrupts']], [1, 1])
                else:
                    self.assertEqual(report['invocations'], [])
                    self.assertEqual(report['unresolved'][0]['call_id'], 1)

        graph = StockCallgraph(document, 'wrapper')
        call(graph, 1, None, 0x1000, 0x1010)
        graph.observe(dict(kind='range', pid=1, tid=2, start=0x1020, stop=0x1022))
        returned(graph, 1, 0x1000, 0x1010, 20, 1)
        self.assertEqual(graph.report()['unresolved'][0]['reason'], 'unaccounted_named_code')

    def test_stock_callgraph_requires_a_native_target_for_a_thumb_register_link(self):
        for case in ('observed', 'no_packet', 'foreign_target', 'wrong_successor', 'tail_branch', 'link_register',
                     'overlapping_modes', 'split_source'):
            with self.subTest(case=case):
                instruction = {'tail_branch': 0x4728, 'link_register': 0x47f0}.get(case, 0x47a8)
                blob = struct.pack('<H', instruction) + bytes(14) + b'\x70\x47' + bytes(14)
                ranges = [(0x1000, 32, CODE_THUMB)]
                if case == 'overlapping_modes':
                    ranges.append((0x1010, 16, CODE_ARM))
                document = Mock(cpu_executables=lambda: [(blob, dict(
                    regions=[dict(address=0x1000, bytes=len(blob), file_offset=0)],
                    instruction_ranges=ranges, symbols=[(0x1000, 'caller', 16), (0x1010, 'callee', 16)]))])
                graph = StockCallgraph(document, 'callee')
                entered = dict(call_site=0x1000, target=0x1010,
                               return_address=0x1004 if case == 'wrong_successor' else 0x1002)
                if case == 'split_source':
                    entered['source_segment'] = 1
                packet = {'no_packet': None, 'foreign_target': 0x1014}.get(case, 0x1010)
                expected = (graph.selected, True) if case == 'observed' else None
                self.assertEqual(graph.edge(entered, -1, packet_target=packet), expected)

    def test_stock_callgraph_coalesces_complete_symbol_free_descendants(self):
        def image(address, symbols):
            blob = (bytes.fromhex('00f006f8') + bytes(12)) * 3
            return blob, dict(regions=[dict(address=address, bytes=len(blob), file_offset=0)],
                              instruction_ranges=[(address, len(blob), CODE_THUMB)], symbols=symbols)

        owner = dict(pid=1, tid=2, core=3, context_id=None, segment=0)
        schedule = (100, 150)
        clock = Mock(endpoints=lambda first, last, _: (100 + first, 100 + last))
        named = [(0x1000, 'caller', 16), (0x1010, 'wrapper', 16)]
        document = Mock(cpu_executables=lambda: [image(0x1000, named), image(0x2000, [])])

        def entered(call_id, parent, site, offset):
            return dict(owner, kind='call', call_id=call_id, parent_call_id=parent, call_site=site,
                        target=site + 16, return_address=site + 4, trace_offset=offset)

        def returned(call_id, site, offset, cycles, own, pa):
            return dict(owner, kind='return', call_id=call_id, trace_offset=offset, target=site + 4,
                        function=site + 16, cycles=cycles, exclusive_cycles=own, stock_clock_inclusive_pa_ticks=pa)

        for problem, index, change in (
                (None, 0, {}),
                ('incomplete nested call', 4, dict(kind='incomplete_call')),
                ('different nested core', 4, dict(core=2)),
                ('interrupted nested call', 4, dict(exclusive_interrupts=1)),
                ('unmapped execution', 2, dict(start=0x3000, stop=0x3004)),
                ('inconsistent measured cycles', 5, dict(exclusive_cycles=13)),
                ('inconsistent projected ticks', 6, dict(stock_clock_inclusive_pa_ticks=31)),
                ('missing named endpoint', 6, {})):
            with self.subTest(problem=problem):
                graph = StockCallgraph(document, 'wrapper')
                events = [entered(1, None, 0x1000, 10), entered(2, 1, 0x2000, 15),
                          dict(owner, kind='range', start=0x2010, stop=0x2014),
                          entered(3, 2, 0x2010, 20), returned(3, 0x2010, 29, 12, 12, 9),
                          returned(2, 0x2000, 33, 24, 12, 18), returned(1, 0x1000, 40, 40, 16, 30)]
                events[index].update(change)
                before = [event.copy() for event in events]
                for i, event in enumerate(events):
                    endpoint_clock = None if problem == 'missing named endpoint' and i == index else clock
                    graph.observe(event, event.get('target'), clock=endpoint_clock, schedule=schedule)
                result = graph.report()
                self.assertEqual(events, before)
                if problem is None:
                    row, = result['invocations']
                    self.assertEqual(result['unresolved'], [])
                    self.assertEqual([row['inclusive_pa_ticks'], row['exclusive_pa_ticks']], [30, 30])
                    self.assertEqual([row['inclusive_calls'], row['exclusive_calls']], [1, 1])
                    self.assertEqual(row['children'], [])
                    self.assertEqual(row['elided_call_ids'], [2, 3])
                else:
                    self.assertEqual(result['invocations'], [])
                    self.assertEqual(result['unresolved'][0]['reason'], 'unsupported_subtree')

    def test_stock_named_subtree_charges_each_native_syscall_and_scheduler_gap_once(self):
        first_run, last_run = (100, 150, 0), (300, 400, 0)
        owner = (1, 2)

        def frame(call, name, begin, end, cycles, exclusive, *, first_segment=1, source='ptm_exception_boundaries',
                  own_syscalls=0, projected=None):
            address = 0x1000 + call * 16
            start_run = first_run if first_segment == 0 else last_run
            common = dict(call_id=call, pid=owner[0], tid=owner[1], core=0, context_id=None)
            entered = dict(common, target=address, segment=first_segment, return_address=address + 6, trace_offset=begin)
            returned = dict(common, function=address, target=address + 6, segment=1, trace_offset=end,
                            cycles=cycles, exclusive_cycles=exclusive, cycle_source=source,
                            exclusive_syscalls=own_syscalls)
            if projected is not None:
                returned['stock_clock_inclusive_pa_ticks'] = projected
            return Frame(entered, (0, address, name, 16), name is not None, returned=returned,
                         entry_point=(begin, start_run), return_point=(end, last_run))

        document = Mock(cpu_executables=lambda: [(bytes(32), dict(symbols=[(0x1010, 'parent', 16)]))])
        for case in ('witnessed', 'missing_hidden_timer', 'overlapping_timers', 'open_scheduler_gap', 'missing_active_cycles'):
            with self.subTest(case=case):
                graph = StockCallgraph(document, 'parent', scheduler_runs={owner: [first_run, last_run]})
                graph.observe_run(owner, first_run)
                graph.observe_run(owner, last_run)
                root = frame(1, 'parent', 110, 340, 51 if case == 'missing_active_cycles' else 50, 20,
                             first_segment=0, source='ptm_scheduled_syscall')
                wait = frame(2, 'wait', 120, 310, 10, 10, first_segment=0, source='ptm_scheduled_syscall',
                             own_syscalls=1, projected=10)
                enclosed = frame(3, 'enclosed', 312, 330, 20, 11)
                enclosed.children.extend((frame(4, None, 314, 317, 4, 4, own_syscalls=1),
                                          frame(5, None, 320, 325, 5, 5, own_syscalls=1)))
                root.children.extend((wait, enclosed))
                graph.syscall_edges = {
                    2: [(True, 125, 0), (False, 298 if case == 'open_scheduler_gap' else 305, 0)],
                    4: [(True, 315, 1), (False, 321 if case == 'overlapping_timers' else 316, 1)],
                    5: [(True, 320 if case == 'overlapping_timers' else 321, 2), (False, 323, 2)],
                }
                if case == 'missing_hidden_timer':
                    del graph.syscall_edges[5]
                result = graph.witnessed_syscall_subtree(root)
                if case == 'witnessed':
                    row, intervals = result
                    self.assertEqual(intervals, [(125, 305), (315, 316), (321, 323)])
                    self.assertEqual((row['inclusive_pa_ticks'], row['exclusive_pa_ticks']), (47, 22))
                    self.assertEqual((row['inclusive_calls'], row['inclusive_syscalls']), (3, 3))
                    self.assertEqual(row['children'][1]['elided_call_ids'], [4, 5])
                else:
                    self.assertIsNone(result)

    def test_packed_ptm_records_preserve_signed_fields_and_split_streams(self):
        class PartialReads(io.BytesIO):
            def read(self, size):
                return super().read(min(size, 7))

        data = (struct.pack('<BQQQQqQQqq', 0x19, 4, 0x81000000, 0x81000004, 1, 4, 1, 4, -1, -1)
                + struct.pack('<BQQq', 0x23, 9, (1 << 64) - 1, -1)
                + struct.pack('<BQQQQ', 0xa4, 12, 4, 7, 1)
                + struct.pack('<BQQQq', 0x84, 20, 123, 1, -1))
        rows = list(packed_packet_elements(PartialReads(data), 6, None))
        self.assertEqual(rows, [
            ('range', [0, 0x81000000, 0x81000004, 1, 4, 1, 4, -1, -1]),
            ('timestamp', [3, (1 << 64) - 1, -1]),
            ('cycle_stamp', [6, 4, 7, 1]),
            ('cycle', [14, 123, 1, -1]),
        ])
        self.assertEqual(list(packed_packet_elements(PartialReads(data), 6, {'cycle_stamp'})), rows[2:3])
        with self.assertRaisesRegex(ValueError, 'Truncated packed'):
            list(packed_packet_elements(PartialReads(data[:-1]), 0, None))
        with self.assertRaisesRegex(ValueError, 'Malformed packed'):
            list(packed_packet_elements(PartialReads(data + b'\xff'), 0, None))

    @unittest.skipUnless(os.environ.get('RAZOR_PTM_DECODER'), 'requires the optional OpenCSD bridge')
    def test_opencsd_indexes_a_waypoint_update_and_counted_exception(self):
        anchor = bytes.fromhex('00000000008008a6e007812984')
        waypoint = bytes.fromhex('728b9690840c')
        exception = bytes.fromhex('85a1898048155804')
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory, 'test.ptm')
            trace.write_bytes(anchor + waypoint + exception)
            records = []
            decode_packets([os.environ['RAZOR_PTM_DECODER'], '--cycle-index', str(trace),
                            '1', '0x10001000', '0x411cf301', '0x8ea'],
                           lambda kind, values: records.append((kind, values)))
            self.assertEqual(records[0::2], [('cycle_restart', [6, 0x8107e0a6]), ('cycle_exception', [19, 70])])
            self.assertIn(records[1], (('cycle_waypoint', [13]), ('cycle_waypoint', [13, 0x81081614])))
            records = []
            decode_packets([os.environ['RAZOR_PTM_DECODER'], '--stock-clock-index', str(trace),
                            '1', '0x10001000', '0x411cf301', '0x8ea'],
                           lambda kind, values: records.append((kind, values)))
            self.assertEqual(records, [('stock_step', [6, 1, 0]), ('stock_step', [19, 70, 1])])
            overflow = bytes.fromhex('08d3a72c8149c001')
            offset = len(anchor + waypoint + exception)
            trace.write_bytes(anchor + waypoint + exception + overflow)
            for mode, expected in (('--cycle-index', ('cycle_gap', [offset])),
                                   ('--stock-clock-index', ('stock_step', [offset, 16, 0]))):
                records = []
                decode_packets([os.environ['RAZOR_PTM_DECODER'], mode, str(trace),
                                '1', '0x10001000', '0x411cf301', '0x8ea'],
                               lambda kind, values: records.append((kind, values)))
                self.assertEqual(records[-1], expected)

    @unittest.skipUnless(os.environ.get('RAZOR_PTM_DECODER'), 'requires the optional OpenCSD bridge')
    def test_opencsd_thumb_waypoint_confirms_the_containing_instruction(self):
        decoder = os.environ['RAZOR_PTM_DECODER']
        start = bytes(5) + b'\x80\x08' + struct.pack('<IBB', 0x1001, 0x20, 1)
        with tempfile.TemporaryDirectory() as directory:
            trace, memory = Path(directory, 'test.ptm'), Path(directory, 'image.bin')
            # NOP.W, NOP, BX LR. The helper reads up to four bytes per opcode.
            memory.write_bytes(struct.pack('<4H', 0xf3af, 0x8000, 0xbf00, 0x4770))
            arguments = [str(trace), '1', '0x10001000', '0x411cf301', '0x8ea',
                         str(memory), '0x1000', '0', '8']
            for final_halfword in (b'\x01', b'\x03'):
                with self.subTest(final_halfword=final_halfword.hex()):
                    trace.write_bytes(start + b'\x72' + final_halfword + b'\x72\x05')
                    records = []
                    decode_packets([decoder, *arguments], lambda kind, values: records.append((kind, values)))
                    self.assertEqual([values[:4] for kind, values in records if kind == 'range'],
                                     [[13, 0x1000, 0x1004, 1], [15, 0x1004, 0x1006, 1]])
                    self.assertFalse(any(kind == 'boundary' and values[1] in (6, 7) for kind, values in records))
                    observed = []
                    decode_packets([decoder, '--instruction-ranges', *arguments],
                                   lambda kind, values: observed.append((kind, values)))
                    self.assertEqual(observed, [('instruction-range', [13, 0x1000, 0x1004, CODE_THUMB]),
                                                ('instruction-range', [15, 0x1004, 0x1006, CODE_THUMB])])
            # An address beyond available code cannot confirm the decoder's walk.
            trace.write_bytes(start + b'\x72\x0d')
            records = []
            decode_packets([decoder, *arguments], lambda kind, values: records.append((kind, values)))
            self.assertNotIn('range', [kind for kind, _ in records])
            self.assertIn(('boundary', [13, 6, 0]), records)
            decode_packets([decoder, '--instruction-ranges', *arguments],
                           lambda kind, values: self.fail(f'unconfirmed {kind}: {values}'))

    @unittest.skipUnless(os.environ.get('RAZOR_PTM_DECODER'), 'requires the optional OpenCSD bridge')
    def test_opencsd_decodes_two_waypoints_and_a_return_target(self):
        with tempfile.TemporaryDirectory() as directory:
            trace, memory = Path(directory, 'test.ptm'), Path(directory, 'image.bin')
            memory.write_bytes(struct.pack('<5I', 0xeb000002, 0xeafffffe, 0xe1a00000, 0xe1a00000, 0xe12fff1e))
            trace.write_bytes(bytes(5) + b'\x80\x08' + struct.pack('<I', 0x1000) + b'\x20\0\x94\x03\x07\x90')
            request = [os.environ['RAZOR_PTM_DECODER'], str(trace), '1', '0x10001000', '0x411cf301', '0x8ea']
            # Supply the full first opcode across two adjacent regions.
            mapping = [str(memory), '0x1000', '0', '2', str(memory), '0x1002', '2', '14',
                       str(memory), '0x1010', '16', '4']
            calls = Calls()
            decode_packets([*request, *mapping], calls.feed)
            self.assertEqual(dict(calls.calls[0x1010]),
                             dict(observed_calls=1, paired_returns=1, timed_returns=1, inclusive_cycles=1))

    @unittest.skipUnless(os.environ.get('RAZOR_PTM_DECODER'), 'requires the optional OpenCSD bridge')
    def test_ptm_event_export_requires_a_timestamp_anchor_after_loss(self):
        decoder = os.environ['RAZOR_PTM_DECODER']
        first, last = 0x123405000, 0x123420014
        code = struct.pack('<I', 0xeafffffe)

        def stamp(tick, width, changed=False):
            gray = tick ^ (tick >> 1)
            payload = bytes(((gray >> (7 * index)) & 0x7f) | (0x80 if index + 1 < width else 0)
                            for index in range(width))
            return bytes((0x46 if changed else 0x42,)) + payload + b'\0'

        def sync(reason):
            return b'\x08' + struct.pack('<IBB', 0x1000, reason << 5, 2)

        tail = b'\x90' + sync(2) + stamp(first + 0x1008, 1) + b'\x90' + stamp(last, 7, changed=True) + b'\x90'
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            memory = temp / 'loop.bin'
            memory.write_bytes(code)
            no_cycles = temp / 'no-cycles.ptm'
            no_cycles.write_bytes(bytes(5) + b'\x80' + sync(1)[:-1] + stamp(first, 7)[:-1])
            indexed = []
            decode_packets([decoder, '--cycle-index', str(no_cycles), '1', '0x10000000', '0x411cf301', '0x8ea'],
                           lambda kind, fields: indexed.append((kind, fields)))
            self.assertIn(('cycle_stamp', [12, first ^ (first >> 1), 48]), indexed)
            trace = temp / 'loop.ptm'
            trace.write_bytes(bytes(5) + b'\x80' + sync(1) + stamp(first, 7) + tail)
            image = Executable('loop.elf', 'loop.elf', 1, 1, ((0x1000, code),), ())
            config = dict(etmcr=0x10001000, mode=5, timestamp_period=65535, counter_period=0)
            archive = temp / 'loop.rzr'
            archive.write_bytes(cpu_document(0x10009, 'loop', first, last - first, {3: {}}, config, image, 1,
                                             pft={3: [PftSlice(first, first, 0, sync(1) + stamp(first, 1) + tail)]}))
            for source, options in ((trace, ['--core', '0', '--runtime-code', f'{memory}=0x1000']),
                                    (archive, [])):
                with self.subTest(source=source.suffix):
                    output = source.with_suffix(source.suffix + '.events.jsonl')
                    subprocess.run([sys.executable, '-B', str(Path(__file__).resolve().parents[1] / 'pft.py'),
                                    str(source), '--decoder', decoder, '--events', str(output), *options],
                                   check=True, capture_output=True)
                    stamps = [row for row in map(json.loads, output.read_text().splitlines())
                              if row['kind'] == 'timestamp']
                    self.assertEqual([row['ticks'] for row in stamps], [first, None, last])
                    self.assertEqual([row.get('clock_changed') for row in stamps], [None, None, True])

    @unittest.skipUnless(os.environ.get('RAZOR_PTM_DECODER'), 'requires the optional OpenCSD bridge')
    def test_runtime_only_exem_indexes_only_witnessed_instruction_modes(self):
        code = struct.pack('<5I', 0xeb000002, 0xeafffffe, 0xe1a00000, 0xe1a00000, 0xe12fff1e)
        trace = b'\x08' + struct.pack('<I', 0x1000) + b'\x20\0\x94\x03\x07\x90'
        images = []
        include_runtime_maps(images, [('UserModule', 0x1000, code)], 0)
        index_runtime_instructions(images, {1: [PftSlice(0, 1, 0, trace)]},
                                   os.environ['RAZOR_PTM_DECODER'], 0x10001000)
        exe = saved_executable(images[0].encode('test-process', 1)[-1])
        self.assertEqual(exe['name'], 'UserModule')
        self.assertIn((0x1010, 4, CODE_ARM), exe['instruction_ranges'])
        self.assertTrue(any(begin <= 0x1008 < begin + size and mode == CODE_DATA
                            for begin, size, mode in exe['instruction_ranges']))

    def test_unmapped_return_before_irq_requires_original_branch_and_unique_owner(self):
        for case in ('proved', 'wrong_target', 'packet_gap', 'duplicate_return', 'wrong_thread'):
            with self.subTest(case=case):
                output = io.StringIO()
                calls = Calls(output, calls_only=True)
                calls.thread, calls.segment, calls.core = (5, 6), 3, 1
                calls.unmapped, calls.timing_generation = True, 1
                entry_thread = (5, 7) if case == 'wrong_thread' else calls.thread
                parent_return = 0x6110 if case == 'duplicate_return' else 0x5000
                calls.stack = [
                    Invocation(0x1000, parent_return, 0, 0, 1, 5, 3, thread=calls.thread),
                    Invocation(0x2000, 0x6110, 10, 0, 2, 10, 3, thread=entry_thread, unmapped_entry=True),
                ]
                clock = calls.cycle_index = WaypointCycles('binary')
                clock.feed('cycle', (18, 7, 1, 0x6114 if case == 'wrong_target' else 0x6110))
                if case == 'packet_gap':
                    clock.feed('cycle_gap', (19,))
                clock.feed('cycle_exception', (20, 0))
                if case == 'proved':
                    self.assertEqual(calls.unmapped_return_offset(20, 0x6110), 18)
                calls.feed('boundary', (20, 9, 0x6110, 14))
                rows = [row for row in map(json.loads, output.getvalue().splitlines()) if row['kind'] == 'return']
                if case == 'proved':
                    returned, = rows
                    self.assertEqual((returned['call_id'], returned['trace_offset'], returned['exception_offset']),
                                     (2, 18, 20))
                    self.assertTrue(returned['matched_resume_address'])
                    self.assertIsNone(returned['exclusive_cycles'])
                    self.assertEqual([frame.call_id for frame in calls.stack], [1])
                    self.assertEqual(calls.stack[-1].interrupts, 1)
                else:
                    self.assertFalse(rows)
                    self.assertEqual([frame.call_id for frame in calls.stack], [1, 2])

    @unittest.skipUnless(os.environ.get('RAZOR_PTM_DECODER'), 'requires the optional OpenCSD bridge')
    def test_opencsd_preserves_proven_calls_with_unmapped_callee_code(self):
        with tempfile.TemporaryDirectory() as directory:
            trace, memory = Path(directory, 'test.ptm'), Path(directory, 'image.bin')
            memory.write_bytes(struct.pack('<6I', 0xeb000002, 0xeafffffe, 0xe1a00000,
                                           0xe1a00000, 0xe1a00000, 0xe12fff1e))
            trace.write_bytes(bytes(5) + b'\x80\x08' + struct.pack('<I', 0x1000) + b'\x20\0\x94\x03\x07\x90')
            decoder = os.environ['RAZOR_PTM_DECODER']
            request = [str(trace), '1', '0x10001000', '0x411cf301', '0x8ea']
            for size, sparse, lost_return in ((16, False, False), (20, False, False),
                                               (16, True, False), (16, False, True)):
                with self.subTest(mapped_bytes=size, sparse=sparse, lost_return=lost_return):
                    mapping = [str(memory), '4096', '0', str(size)]
                    if sparse:
                        mapping += [str(memory), '4116', '20', '4']
                    calls = Calls()
                    calls.cycle_index = WaypointCycles('gray')
                    decode_packets([decoder, '--cycle-index', *request], calls.cycle_index.feed)
                    if lost_return:
                        calls.cycle_index.feed('cycle_gap', (14,))
                    decode_packets([decoder, *request, *mapping], calls.feed)
                    paired = 'incomplete' if lost_return else 'paired_returns'
                    self.assertEqual(calls.calls, {0x1010: {'observed_calls': 1, paired: 1}})
                    # A mapped prefix already proved the call destination.
                    self.assertEqual(calls.elements['unmapped_call_entries'], int(size == 16))

    def test_color_surface_uses_pitch_and_tiled_row_padding(self):
        values = color_surface(struct.pack('<6I', 1 << 26, 0x90c00003, 31, 0, 0, (32 << 12) | 61))
        self.assertEqual((values['gpu_address'], values['width'], values['height']), ('0x90c00000', 62, 33))
        self.assertEqual(values['bytes'], 64 * 64 * 4)

    def test_color_preview_uses_surface_channel_placement_and_field_widths(self):
        examples = (
            (0xf0100000, struct.pack('<e', 0.5), (0, 128, 0, 255)),
            (0x80900000, bytes([0x70]), (0, 0, 0, 112)),
            (0xb0a00000, bytes([0x70, 0x30]), (48, 0, 0, 112)),
            (0xc0b00000, bytes([0x81, 0x7f]), (0, 0, 0, 255)),
            (0xd0b00000, bytes([112, 48, 0x81, 0x7f]), (48, 0, 255, 112)),
            (0xa0800000, struct.pack('<H', 0x11 | (0x0f << 5) | (42 << 10)), (0, 255, 170, 255)),
            (0x11100000, struct.pack('<2f', 0.25, 0.75), (191, 64, 0, 255)),
            (0x21100000, struct.pack('<I', 0x1a0 | (0x380 << 10) | (0x3a0 << 21)), (191, 128, 64, 255)),
        )
        for fmt, raw, expected in examples:
            with self.subTest(fmt=hex(fmt)):
                surface = color_surface(struct.pack('<6I', fmt, 0x90000000, 0, 0, 0, 0))
                png = color_surface_png(surface, raw + bytes(len(raw)))
                tag = png.index(b'IDAT')
                length, = struct.unpack_from('>I', png, tag - 4)
                self.assertEqual(zlib.decompress(png[tag + 4:tag + 4 + length]), bytes((0, *expected)))
        unknown = color_surface(struct.pack('<6I', 0x70800000, 0x90000000, 0, 0, 0, 0))
        self.assertEqual(unknown['bytes'], 8)
        self.assertIsNone(color_surface_png(unknown, bytes(8)))

    def test_depth_attachment_extraction_keeps_load_and_store_format_and_extent(self):
        def section(tag, payload=b''):
            return struct.pack('<II', 0x801a2b00 | tag, 8 + len(payload)) + payload

        def allocation(gpu, cpu, data):
            return (section(3, struct.pack('<III', cpu, gpu, len(data))) +
                    section(4, struct.pack('<II', cpu, cpu + len(data)) + data))

        # Tiled S8D24 store and linear DF32M load. Each uses a 32-sample pitch.
        control = (1 << 24) | 0x70000 | 0xc000
        descriptor = struct.pack('<8I', control, 2, 2, 0x10001, 0x2000, 0x9000, 0x5000, 0)
        store, load = bytearray(4096), bytearray(256)
        struct.pack_into('<I', store, 128, 0x67800000)
        struct.pack_into('<I', load, 128, 0xbe800000)
        capture = Capture(section(0, struct.pack('<I', 2)) + section(1, struct.pack('<II', 0, 0)) +
                          section(0x1d, descriptor) + allocation(0x2000, 0xa000, store) +
                          allocation(0x5000, 0xc000, load) + section(0x19) + section(0xe, bytes(4)) + section(7))
        self.assertEqual(capture.document['summary']['depth_stencil_surfaces'], 2)
        self.assertEqual(capture.resource_query(0x5100)['scenes'], [])
        self.assertEqual(capture.resource_query(0x9000)['scenes'], [])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'resources'
            capture.extract_resources(output, with_texture_png=True)
            packed, masked = json.loads((output / 'manifest.json').read_text())
            self.assertEqual((packed['format'], packed['roles']), ('S8D24', ['store']))
            self.assertEqual((masked['format'], masked['roles']), ('DF32M', ['load']))
            self.assertEqual((output / packed['file']).read_bytes(), store)
            self.assertEqual((output / masked['file']).read_bytes(), load)
            for row, aspect, expected in ((packed, 'depth', 128), (packed, 'stencil', 103),
                                          (masked, 'depth', 64), (masked, 'mask', 255)):
                png = (output / row['pngs'][aspect]).read_bytes()
                tag = png.index(b'IDAT')
                length, = struct.unpack_from('>I', png, tag - 4)
                pixels = zlib.decompress(png[tag + 4:tag + 4 + length])
                self.assertEqual(pixels[10:14], bytes((expected, expected, expected, 255)))
            stock = Path(directory) / 'stock-range'
            capture.extract_resources(stock, with_texture_png=True, depth_range='auto', stencil_range=(0.0, 0.5))
            packed, masked = json.loads((stock / 'manifest.json').read_text())
            self.assertEqual(packed['display_ranges']['depth']['height'], 32)
            self.assertEqual(masked['display_ranges']['depth']['range'], [0.0, 0.25])
            self.assertNotIn('mask', masked['display_ranges'])
            for row, aspect, expected in ((packed, 'depth', (0, 0, 254, 255)),
                                          (packed, 'stencil', (206, 0, 0, 255)),
                                          (masked, 'depth', (0, 0, 252, 255))):
                png = (stock / row['pngs'][aspect]).read_bytes()
                tag = png.index(b'IDAT')
                length, = struct.unpack_from('>I', png, tag - 4)
                pixels = zlib.decompress(png[tag + 4:tag + 4 + length])
                self.assertEqual(pixels[10:14], bytes(expected))

    def test_pds_vertex_attributes_pair_stream_stride_and_dma_constants(self):
        attributes = vertex_attributes((0x81000000, 2, 12, 4, 0x81001000, 0x400, 0, 0),
                                       [0x67800070, 0x2f0181a3, 0x67800270, 0x2f0581a3, 0x030811a5])
        self.assertEqual([(v['stride'], v['primary_register'], v['dma_bytes']) for v in attributes],
                         [(12, 0, 12), (4, 4, 4)])

    def test_shader_uniform_array_uses_secondary_pds_and_recorded_ranges(self):
        data = struct.pack('<2e4x2e', -1.25, 2.5, 3.75, -4.5)
        memory = SimpleNamespace(cpu_address=lambda _: 0x9000,
                                 read_cpu=lambda address, size: data[address - 0xc000:address - 0xc000 + size])
        param = dict(name='weights', category='uniform', parameter_type='f16', components=2,
                     array_size=2, container_index=14, resource_index=0)
        first = dict(kind='uniform_binding', pds_address='0x2000', binding_kind=0, offset=0x100,
                     buffer_cpu_address='0xc000', offset_u16=0, bytes=4)
        second = dict(first, pds_address='0x9000', offset=0x120, buffer_cpu_address='0xc008', offset_u16=2)
        unrelated = dict(second, pds_address='0x3000', offset=0x140, buffer_cpu_address='0x6008')
        user = dict(first, binding_kind=0x103, offset=0x160)
        internal = dict(first, binding_kind=7, offset=0x180)
        uniform = CapturedUniforms(memory, [second, unrelated, user, internal, first])
        value, = uniform.values(dict(parameters=[param]), 0x2000)
        self.assertEqual(value['values'], [[-1.25, 2.5], [3.75, -4.5]])
        self.assertEqual(value['binding_section_offsets'], [0x100, 0x120])
        self.assertEqual(dict(uniform.api_bindings(0x2000)), {
            'default': dict(buffer_cpu_address='0x0000c000', captured_byte_ranges=[(0, 4), (8, 12)],
                            binding_section_offsets=[0x100, 0x120], secondary_pds_gpu_address='0x00002000'),
            3: dict(buffer_cpu_address='0x0000c000', captured_byte_ranges=[(0, 4)],
                    binding_section_offsets=[0x160], secondary_pds_gpu_address='0x00002000'),
        })
        incomplete, = CapturedUniforms(memory, [first]).values(dict(parameters=[param]), 0x2000)
        self.assertFalse(incomplete['available'])
        self.assertIn('captured binding extent', incomplete['reason'])

    def test_vertex_unpack_distinguishes_normalized_byte_data_from_float_dma(self):
        # Two VPCKs read one packed PA word and fill four converted lanes.
        code = struct.pack('<6I', 0, 0xfa440000, 0xa0c70202, 0x40a0018e, 0xa0850200, 0x40a4018e)
        self.assertEqual(attribute_format(code, register=4, dma_bytes=4), (4, 4))
        self.assertEqual(attribute_format(code, register=0, dma_bytes=8), (9, 2))
        with self.assertRaisesRegex(ValueError, 'Merged or oversized'):
            attribute_format(code, register=0, dma_bytes=20)
        buffer = bytes((0, 64, 128, 255))
        memory = SimpleNamespace(read_gpu=lambda address, size: buffer[:size])
        attribute = dict(stream=0, index_source='vertex', primary_register=4, gpu_address='0x8000',
                         stride=4, captured=True, data_gpu_address='0x8000', dma_bytes=4, bytes=4)
        draw = dict(index_bounds=(0, 0), vertex_attributes=[attribute])
        program = dict(gpu_address='0x3000', range_gpu_address='0x3000')
        cases = [('normalized', code, [0, 64 / 255, 128 / 255, 1]), ('standard', code, list(buffer)),
                 ('hex', code, ['0x00', '0x40', '0x80', '0xff']), ('hex', b'', ['0x004080ff'])]
        for mode, unpack, expected in cases:
            stream, = vertex_elements(memory, draw, program, unpack, mode)
            self.assertEqual(stream['values'], [expected])

    def test_linear_texture_png_removes_pitch_and_applies_swizzle(self):
        texture = describe_texture((0x03e00080, 0x6c000001, 0x70100000, 0x90000000))
        self.assertEqual((texture['width'], texture['height'], texture['bytes']), (1, 2, 64))
        blob = b'\x01\x02\x03\xff' + bytes(28) + b'\x04\x05\x06\x80' + bytes(28)
        png = texture_png(texture, texture['levels'][0], blob)
        tag = png.index(b'IDAT')
        length, = struct.unpack_from('>I', png, tag - 4)
        self.assertEqual(zlib.decompress(png[tag + 4:tag + 4 + length]), b'\0\3\2\1\xff\0\6\5\4\x80')

    def test_texture_cube_face_offsets_include_reserved_mips(self):
        cube = describe_texture((1 << 17, 0x4c040004, 0x87000000, 0))
        self.assertEqual((cube['width'], cube['height'], cube['faces']), (16, 16, 6))
        self.assertEqual([(level['face'], level['level'], level['offset'], level['bytes'])
                          for level in cube['levels'][:4]],
                         [(0, 0, 0, 1024), (0, 1, 1024, 256), (1, 0, 2048, 1024), (1, 1, 3072, 256)])
        self.assertEqual(cube['levels'][-1]['offset'], 5 * 2048 + 1024)

    def test_bc1_texture_keeps_transparency_and_channel_order(self):
        # Endpoint zero precedes red, so selector 3 is transparent.
        block = struct.pack('<HHI', 0, 0xf800, 0xe4)
        self.assertEqual(bc_block(0x85, block)[:4],
                         [(0, 0, 0, 255), (255, 0, 0, 255), (127, 0, 0, 255), (0, 0, 0, 0)])
        texture = describe_texture((0x80000000 | (15 << 17), 0x65003003, 0x87000000, 1 << 28))
        level = texture['levels'][0]
        data = block + bytes(8)
        png = texture_png(texture, level, data)
        tag = png.index(b'IDAT')
        length, = struct.unpack_from('>I', png, tag - 4)
        first = zlib.decompress(png[tag + 4:tag + 4 + length])[:17]
        self.assertEqual(first, b'\0\0\0\0\xff\0\0\xff\xff\0\0\x7f\xff\0\0\0\0')

    def test_packed_unsigned_float_texture_components(self):
        word = (15 << 6) | ((14 << 6) << 11) | ((13 << 5) << 22)
        self.assertEqual(packed_float_sample(0x1a, struct.pack('<I', word), (11, 11, 10)), [255, 128, 64])

    def test_yuv_previews_use_captured_csc_and_texture_plane_order(self):
        limited = (0x02540254, 0x254, 0x04090f37, 0x0e600331, 0x1e420000, 0x1dd6010f)
        full = (0x02000200, 0x200, 0x038b0f50, 0x0e9202ce, 0x1e990000, 0x1e3a010f)
        self.assertEqual(csc_matrix(limited), [[596, 0, 817, -114176], [596, -201, -416, 69376],
                                                 [596, 1033, 0, -141824]])
        scene = decode_section(0, 0x801a2b1f, struct.pack('<12I', *limited, *full) + bytes(40))

        def scanlines(png):
            tag = png.index(b'IDAT')
            length, = struct.unpack_from('>I', png, tag - 4)
            return zlib.decompress(png[tag + 4:tag + 4 + length])

        for code, chroma in ((0x10, b'\xf0\x5a' * 8), (0x11, b'\xf0' * 8 + b'\x5a' * 8)):
            # YVU in CSC0. Test both interleaved and separate chroma.
            words = (0x80000000 | (15 << 17), 0x6000f001 | (code << 24), 0, 1 << 28)
            info = describe_texture(words)
            preview = texture_png(info, info['levels'][0], bytes([81]) * 32 + chroma,
                                  yuv_csc=scene['yuv_csc'])
            self.assertEqual(scanlines(preview)[:9], b'\0\xfe\0\0\xff\xfe\0\0\xff')

        # UYVY in CSC1, with two different luma values at the same chroma.
        info = describe_texture((0x80000000 | (15 << 17), 0x72001000, 0, 6 << 28))
        preview = texture_png(info, info['levels'][0], bytes([128, 16, 128, 235]) + bytes(12),
                              yuv_csc=scene['yuv_csc'])
        self.assertEqual(scanlines(preview), b'\0\x10\x10\x10\xff\xeb\xeb\xeb\xff')

    def test_packed_depth_discards_stencil_byte_in_both_orders(self):
        for swizzle, word in ((0, 0x7fffffff), (1, 0xffffff7f)):
            info = describe_texture((15 << 17, 0x75000000, 0, swizzle << 28))
            data = struct.pack('<I', word) + bytes(28)
            png = texture_png(info, info['levels'][0], data)
            tag = png.index(b'IDAT')
            length, = struct.unpack_from('>I', png, tag - 4)
            self.assertEqual(zlib.decompress(png[tag + 4:tag + 4 + length]), b'\0\xff\xff\xff\xff')

    @unittest.skipUnless(os.environ.get('RAZOR_TEXTURE_DECODER'), 'PowerVR texture decoder is optional')
    def test_powervr_preview_decoder_exports_pvrtc_i_ii_and_etc(self):
        decoder = Path(os.environ['RAZOR_TEXTURE_DECODER']).resolve()
        for code in range(0x80, 0x85):
            width = 16 if code in (0x80, 0x82) else 8
            dimensions = ((width.bit_length() - 1) << 16) | 3
            descriptor = (0x80000000 | (15 << 17), ((code & 31) << 24) | dimensions, 0, 0)
            info = describe_texture(descriptor)
            level, = info['levels']
            block = struct.pack('<II', 0, 0xfc00fc00) if code != 0x84 else bytes(8)
            data = block * (level['bytes'] // 8)
            png = texture_png(info, level, data, decoder=decoder)
            tag = png.index(b'IDAT')
            length, = struct.unpack_from('>I', png, tag - 4)
            pixels = zlib.decompress(png[tag + 4:tag + 4 + length])
            expected = b'\xff\0\0\xff' if code != 0x84 else b'\x02\x02\x02\xff'
            self.assertEqual(pixels, (b'\0' + expected * width) * 8)

    @unittest.skipUnless(os.environ.get('RAZOR_TEXTURE_DECODER'), 'PowerVR texture decoder is optional')
    def test_small_pvrtc_mips_use_one_captured_block(self):
        decoder = Path(os.environ['RAZOR_TEXTURE_DECODER']).resolve()
        for code in range(0x80, 0x84):
            with self.subTest(format=code):
                width_log = 4 if not code & 1 else 3
                descriptor = (0x80000000 | (3 << 17), ((code & 31) << 24) | (width_log << 16) | 3, 0, 0)
                info = describe_texture(descriptor)
                self.assertEqual([(level['offset'], level['bytes']) for level in info['levels']],
                                 [(0, 32), (32, 8), (40, 8), (48, 8)])
                for level in info['levels'][1:]:
                    png = texture_png(info, level, struct.pack('<II', 0, 0xfc00fc00), decoder=decoder)
                    tag = png.index(b'IDAT')
                    length, = struct.unpack_from('>I', png, tag - 4)
                    pixels = zlib.decompress(png[tag + 4:tag + 4 + length])
                    self.assertEqual(pixels, (b'\0' + b'\xff\0\0\xff' * level['width']) * level['height'])

    def test_mte_pipeline_decodes_depth_stencil_and_region_state(self):
        stencil = decode_mte_field('front_stencil', [(3 << 25) | (2 << 22) | (4 << 19) |
                                                      (6 << 16) | 0xf077])
        self.assertEqual(stencil, dict(func='less_equal', stencil_fail='replace', depth_fail='decrement',
                                       depth_pass='increment_wrap', compare_mask=0xf0, write_mask=0x77))
        bias = decode_mte_field('back_bias', [(31 << 16) | (16 << 21)])
        self.assertEqual((bias['units'], bias['slope']), (-1, -16))
        clip = decode_mte_field('region_clip', [0x80020018, 0x00010009])
        self.assertEqual((clip['x_min_tile'], clip['y_max_tile']), (2, 9))

    def test_resource_query_resolves_aliased_mappings_within_each_scene(self):
        surface = dict(kind='color_surface', gpu_address='0x2000', bytes=16, width=2, height=2,
                       stride_pixels=2, format='0x0', layout='linear')
        uniform = dict(kind='uniform_binding', buffer_cpu_address='0x900c', bytes=4,
                       pds_address='0x4000', index_u16=2)
        texture = dict(gpu_address='0x3000', words=['0x0'], width=2, height=2, format=0,
                       levels=[dict(face=0, level=0, offset=0, bytes=16)])
        draw = dict(kind='indexed_draw', draw_index=0, cpu_address='0x81001000',
                    index_gpu_address='0x5000', index_bits=16,
                    index_buffer_count=3, textures=[texture])
        state = dict(kind='pds_state', secondary=True, pds_gpu_address='0x4000', data_bytes=16)

        def mapping(gpu, cpu):
            return dict(gpu_start=hex(gpu), cpu_start=hex(cpu), bytes=32)

        second_draw = dict(draw, draw_index=1)
        fragment_update = dict(kind='pds_state', mte_emit=True, mte_update=dict(fragment_pds=[]))
        commands = [state, fragment_update, draw, dict(state, secondary=False), second_draw]
        first = dict(index=0, frame=2, resources=[surface, dict(surface, kind='color_surface_binding'), uniform],
                     mappings=[mapping(0x2000, 0x9000), mapping(0x3000, 0x9008)], memory=[],
                     memory_failures=[], programs=[], sections=[],
                     vdm=[dict(commands=commands, draws=[draw, second_draw])])
        second = dict(first, index=1, resources=[surface], mappings=[mapping(0x2000, 0xa000)], vdm=[])
        capture = SimpleNamespace(document=dict(scenes=[first, second], sections=[]), data=b'')
        first_result, second_result = Capture.resource_query(capture, 0x2000)['scenes']
        color, = first_result['resources']
        self.assertEqual(color['draws'], [dict(stream=0, draw=i, role='color_attachment') for i in range(2)])
        aliases = {row['kind']: row for row in color['aliases']}
        self.assertEqual(aliases['texture']['overlaps'], [dict(cpu_address='0x00009008', bytes=8)])
        self.assertEqual(aliases['texture']['state_updates'],
                         [dict(stream=0, draw=0, role='fragment_texture')])
        self.assertEqual(aliases['texture']['inherited_state'],
                         [dict(stream=0, draw=1, role='fragment_texture')])
        self.assertEqual(aliases['uniform_binding']['draws'],
                         [dict(stream=0, draw=0, role='vertex_secondary', slot=2),
                          dict(stream=0, draw=1, role='vertex_secondary', slot=2),
                          dict(stream=0, draw=1, role='vertex_primary', slot=2)])
        self.assertEqual(aliases['uniform_binding']['state_updates'],
                         [dict(stream=0, draw=0, role='vertex_secondary', slot=2),
                          dict(stream=0, draw=1, role='vertex_primary', slot=2)])
        self.assertEqual(aliases['uniform_binding']['inherited_state'],
                         [dict(stream=0, draw=1, role='vertex_secondary', slot=2)])
        self.assertEqual(second_result['resources'][0]['aliases'], [])
        cpu_query = Capture.resource_query(capture, 0x9008, 'cpu_address', scene_index=0)
        self.assertEqual({row['kind'] for row in cpu_query['scenes'][0]['resources']},
                         {'color_surface', 'texture'})
        selected = Capture.draw_resource_query(capture, 0, 0, 1)
        self.assertEqual({row['kind'] for row in selected['resources']},
                         {'color_surface', 'texture', 'uniform_binding', 'indices'})
        self.assertTrue(all(use['draw'] == 1 for row in selected['resources'] for use in row['draws']))
        self.assertTrue(all(use['draw'] == 1 for row in selected['resources']
                            for use in row['state_updates'] + row['inherited_state']))
        self.assertEqual(selected['program_issues'][0]['stage'], 'vertex')
        with self.assertRaisesRegex(ValueError, 'outside the capture'):
            Capture.draw_resource_query(capture, 1, 0, 1)

    def test_api_view_projects_gxm_state_and_draw_variants(self):
        draw = dict(words=['0x80000003', '0x2001'], primitive='triangles', index_bits=16,
                    index_gpu_address='0x2000', count=3, index_wrap=0)
        self.assertEqual(indexed_call(draw)[0], 'sceGxmDrawPrecomputed')
        self.assertEqual(indexed_call(dict(draw, index_wrap=3))[0], 'sceGxmDrawPrecomputedInstanced')
        draw['words'][1] = '0x2000'
        self.assertEqual(indexed_call(dict(draw, index_wrap=3))[0], 'sceGxmDrawInstanced')
        self.assertEqual(indexed_call(draw)[0], 'sceGxmDraw')
        viewport = [512, 480, 272, -272, 0.5, 0.5]
        state = dict(front_isp_decoded=dict(depth_write=True, depth_func='less_equal', two_sided=False),
                     back_isp_decoded=dict(two_sided=True),
                     cull_decoded=dict(mode='clockwise'), viewport_floats=viewport)
        self.assertEqual(dict(state_calls(state)), {
            'sceGxmSetTwoSidedEnable': {'enable': False},
            'sceGxmSetFrontDepthFunc': {'depth_func': 'less_equal'},
            'sceGxmSetFrontDepthWriteEnable': {'depth_write': True},
            'sceGxmSetCullMode': {'mode': 'clockwise'},
            'sceGxmSetViewport': dict(x_offset=512, x_scale=480, y_offset=272, y_scale=-272,
                                      z_offset=0.5, z_scale=0.5, values_in_hardware_order=viewport),
        })
        bias = dict(front_bias_decoded=dict(units=0, slope=0, visibility_index_low=0x078))
        effective = dict(bias, front_isp_decoded=dict(visibility_index_high=0x1000))
        self.assertEqual(dict(state_calls(bias, effective))['sceGxmSetFrontVisibilityTestIndex'],
                         {'index': 0x1078})

    def test_capture_frame_selection_reindexes_scenes_but_preserves_source_offsets(self):
        def section(kind, payload=b''):
            return struct.pack('<II', 0x801a2b00 | kind, 8 + len(payload)) + payload

        def scene(frame, index):
            return (section(1, struct.pack('<IBBH', 99, 0, index, 0)) +
                    section(2, struct.pack('<6I', frame, index, 0x1000, 0, 0, 0)) +
                    section(0x19) + section(0x0e, bytes(4)))

        header, footer = section(0, struct.pack('<I', 2)), section(7)
        first, second, third = scene(10, 0), scene(11, 1), scene(11, 2)
        data = header + first + second + third + footer
        original = Capture(data, vdm_limit=0)
        selected = Capture(data, vdm_limit=0, frame=11)
        self.assertEqual(selected.document['summary']['frame_selection'], {'frame': 11, 'capture_scenes': [1, 2]})
        self.assertEqual(selected.document['sha256'], original.document['sha256'])
        self.assertEqual([s['index'] for s in selected.document['scenes']], [0, 1])
        self.assertEqual([s['streams'][0]['frame'] for s in selected.document['scenes']], [11, 11])
        for scene_out, source in zip(selected.document['scenes'], original.document['scenes'][1:]):
            rows = [selected.document['sections'][index] for index in scene_out['sections']]
            self.assertTrue(all(row['scene'] == scene_out['index'] for row in rows))
            self.assertEqual([row['offset'] for row in rows],
                             [original.document['sections'][index]['offset'] for index in source['sections']])
        with self.assertRaisesRegex(ValueError, 'available: 10, 11'):
            Capture(data, vdm_limit=0, frame=12)
        with self.assertRaisesRegex(ValueError, 'multiple frame groups'):
            Capture(header + first + second + scene(10, 2) + footer, vdm_limit=0, frame=10)

    def test_gxm_marker_labels_resolve_in_each_scene_and_follow_deferred_draws(self):
        def section(kind, payload=b''):
            return struct.pack('<II', 0x801a2b00 | kind, 8 + len(payload)) + payload

        base, indices, strings = 0x1000, 0x1170, 0x1180
        memory = bytearray(0x200)

        def put(address, *words):
            struct.pack_into(f'<{len(words)}I', memory, address - base, *words)

        put(0x1000, 0x1008 >> 2, 0xc0debf03)
        put(0x1008, 0x1010 >> 2, 0xc0debf00)
        put(0x1010, 0x80000003, indices)
        put(0x1018, 0x1080 >> 2, 0xc0debf09, 0)
        put(0x1024, 0x102c >> 2, 0xc0debf01)
        put(0x102c, 0x1034 >> 2, 0xc0debf02)
        put(0x1034, 0x80000003, indices, 0x4000011c, 0x0a04e001, 0xc0000000)
        put(0x1080, 0x1090 >> 2, 0xc0debf05)
        memory[0x88:0x90] = b'inside\0\0'
        put(0x1090, 0x80000003, indices)
        put(0x1098, 0x10a4 >> 2, 0xc0debf07)
        memory[0xa0:0xa4] = b'hit\0'
        put(0x10a4, 0x10ac >> 2, 0xc0debf06)
        put(0x10ac, 0x1024 >> 2, 0xc0debf08)
        struct.pack_into('<3H', memory, indices - base, 0, 1, 2)

        def scene(index, labels):
            memory[strings - base:strings - base + len(labels)] = labels
            return (section(1, struct.pack('<IBBH', 0, 0, index, 0)) +
                    section(2, struct.pack('<6I', 0, index, base, 0, 0, 0)) +
                    section(3, struct.pack('<III', base, base, len(memory))) +
                    section(0x0d, struct.pack('<II', strings, strings + len(labels))) +
                    section(4, struct.pack('<II', base, base + len(memory)) + memory) +
                    section(0x19) + section(0x0e, bytes(4)))

        capture = Capture(section(0, struct.pack('<I', 2)) +
                          scene(0, b'first\0\0') + scene(1, b'second\xe9\0') + section(7))
        first, second = (entry['streams'][0] for entry in api_view(capture)['scenes'])
        for stream, label, final_label in ((first, 'first', ''), (second, 'second\uffe9', None)):
            markers = [row for row in stream['calls'] if row['call'].endswith('UserMarker')]
            self.assertEqual([(row['call'], row['arguments'].get('tag'), row['before_draw'])
                              for row in markers], [
                ('sceGxmPushUserMarker', label, 0),
                ('sceGxmPushUserMarker', 'inside', 1),
                ('sceGxmSetUserMarker', 'hit', 2),
                ('sceGxmPopUserMarker', None, 2),
                ('sceGxmPopUserMarker', None, 2),
                ('sceGxmSetUserMarker', final_label, 2),
            ])
            self.assertEqual([row.get('deferred_context_id') for row in markers],
                             [None, 0, 0, 0, None, None])
            self.assertEqual([row['closed_scope'] for row in markers if 'closed_scope' in row],
                             ['inside', label])
            links = [row for row in stream['calls'] if row['call'].endswith('CommandList')]
            self.assertEqual([(row['call'], row.get('deferred_context_id'), row['arguments'], row['before_draw'])
                              for row in links], [
                ('sceGxmExecuteCommandList', None, {'command_list_id': 0}, 1),
                ('sceGxmEndCommandList', 0, {}, 2),
            ])
            draws = [row for row in stream['calls'] if row['call'] == 'sceGxmDraw']
            self.assertEqual([row.get('marker_stack', []) for row in draws],
                             [[label], [label, 'inside'], []])
            self.assertEqual([row.get('deferred_context_id') for row in draws], [None, 0, None])
            fence, = [row for row in stream['calls'] if row['call'] == 'sceGxmVertexFence']
            self.assertEqual((fence['before_draw'], fence['arguments'], fence['vdm_cpu_address']),
                             (3, {}, '0x0000103c'))
        self.assertFalse(first['issues'])
        self.assertEqual([issue['reason'] for issue in second['issues']],
                         ['No captured immediate marker label'])

    def test_replay_relocates_fragment_pds_inside_an_mte_update(self):
        data = struct.pack('<6I', (1 << 6) | (1 << 7), (1 << 27) | 1, 0x6000, (2 << 27) | 2, 0, 0)
        reads, fixups = [], []

        def pds(address, size, stage):
            reads.append((address, size, stage))
            return len(reads), 0

        memory = SimpleNamespace(read_gpu=lambda address, size: data)
        image = SimpleNamespace(fixup=lambda *patch: fixups.append(patch))
        scene = SimpleNamespace(memory=memory, image=image, locate=lambda address, size: (0, 0), pds=pds,
                                fragment_bindings_seen=set(), sampler_registers={}, page_bases=[])
        ReplayScene.mte(scene, 0x60000000, 6)
        self.assertEqual(reads, [(0x80000010, 16, 3), (0x80000020, 32, 3)])
        self.assertEqual([patch[1] for patch in fixups], [4, 8, 12, 8])

    def test_native_vertex_output_uses_original_index_origin_and_stride(self):
        draw = dict(slots=[0, 1, 2, 3, 4, 5], index_bounds=[14, 15], output_register_words=4)
        raw = struct.pack('<8f', 1, 2, 3, 1, -1, 0, 0.25, 1)
        rows = list(decode_vertex_output(draw, raw))
        self.assertEqual([row['vertex_index'] for row in rows], [14, 15])
        self.assertEqual(rows[1]['as_float32'], [-1, 0, 0.25, 1])
        with self.assertRaisesRegex(ValueError, 'extent'):
            list(decode_vertex_output(draw, raw[:-4]))

    def test_pft_symbolizes_vita_section_relative_function_values(self):
        raw = struct.pack('<IIIBBH', 1, 5, 8, 2, 0, 1) + b'\0helper\0'
        text = SimpleNamespace(address=0x81000000, size=128)
        symbols = SimpleNamespace(entry_size=16, link=3, offset=0, size=16)
        strings = SimpleNamespace(kind=3, offset=16, size=8)
        sdk = SimpleNamespace(path=Path('game.elf'), extent=lambda offset, size, _: raw[offset:offset + size],
                              sections={'.text': text, '.symtab': symbols, '.strtab': strings})
        load = SimpleNamespace(address=text.address, filesz=text.size)
        self.assertEqual(image_symbols(sdk, 0x20810, [load], section_relative=True),
                         {0x81020814: ('helper', 'game.elf')})

    def test_compile_native_replay_relocates_a_saved_draw(self):
        def section(tag, *words):
            return struct.pack(f'<{len(words) + 2}I', 0x801a2b00 | tag, 4 * (len(words) + 2), *words)

        base = 0x60200000
        capture = bytearray(0x3000)
        struct.pack_into('<7I', capture, 0, 0x81c00001, base + 0x40, 0, 0,
                         (base + 0x80) >> 4, 1, 0xc0000000)
        struct.pack_into('<6I', capture, 0x80, 0, 2, 0, 0, 0x07000185, 0xaf000000)
        struct.pack_into('<4I', capture, 0x100, 0, 0xfa440700, 0xa0010000, 0x40a40000)
        allocated = struct.pack('<II', 0x801a2b04, 16 + len(capture))
        allocated += struct.pack('<2I', base, base + len(capture)) + capture
        saved = b''.join((
            section(0, 2),
            section(1, 1, 0x101),
            section(2, 1, 1, base, 0, 0, 0),
            section(2, 1, 1, base, 0, 0, 0),
            section(3, base, base, len(capture)),
            section(5, 0, base + 0x200, 0, 0, 0, 0x1001),
            section(0x0b, 0x3f800000, *([0] * 11)),
            section(0x0c, base + 0x100, *([0] * 15)),
            section(0x15, 2, 2, 0x10001, 0, 0, 0, 0, 4, 0, 0),
            section(0x1a, 0, 0, 1, 1, 0, 0, 0, 0),
            section(0x1b, 1, *([0] * 7)),
            section(0x1d, 0x44000, 2, 2, 0x10001, base + 0x1000, 0, base + 0x1000, 0),
            bytes(allocated), section(0x19), section(0x0e, 1), section(7)))
        replay = compile_replay(saved)
        records = {info['kind']: info for info, _ in read_rep(replay)}
        jobs = [info for info, _ in read_rep(replay) if info['kind'] == 'job']
        self.assertEqual([(job['first_draw'], job['end_draw']) for job in jobs], [(0, 1), (1, 2)])
        ops = records['patches']['patches']
        self.assertEqual([p['operation'] for p in ops[:3]],
                         ['pds_doutu', 'vdm_index_to_pds', 'vdm_index_to_buffer'])
        self.assertEqual([p['source_offset'] for p in ops[:3]], [0x100, 0x80, 0x40])
        self.assertEqual(records['scene']['jobs'], 2)
        self.assertEqual(records['scene']['words'][4], 4096)
        self.assertEqual(jobs[0]['words'][19], jobs[1]['words'][23])
        source = ops[0]
        new_code = struct.pack('<4I', 0, 0xfa440700, 0xa0010040, 0x40a40000)
        output = replace_usse(replay, source['source_handle'], source['source_offset'], new_code)
        self.assertEqual(len(output), len(replay))
        self.assertIn(new_code, output)
        with self.assertRaisesRegex(ValueError, 'phase'):
            replace_usse(replay, source['source_handle'], source['source_offset'], bytes(8))

    def test_swizzled_palette_texture_and_strided_rgb_png(self):
        def pixels(png):
            tag = png.index(b'IDAT')
            length, = struct.unpack_from('>I', png, tag - 4)
            return zlib.decompress(png[tag + 4:tag + 4 + length])

        texture = describe_texture((0x80000000 | (15 << 17), 0x14010001, 0x87000000, 0))
        level = texture['levels'][0]
        palette = b''.join(bytes((value, 0, 0, 255)) for value in range(16))
        # Morton slot order is (0,0), (0,1), (1,0), (1,1).
        raw = b'\x31\x42' + bytes(level['bytes'] - 2)
        png = texture_png(texture, level, raw, palette)
        self.assertEqual(pixels(png), b'\0\1\0\0\xff\2\0\0\xff\0\3\0\0\xff\4\0\0\xff')

        texture = describe_texture((0x80000000 | (1 << 9), 0xd8001001, 0x87000000, 0))
        level = texture['levels'][0]
        raw = b'\1\2\3\4\5\6\xfe\xfe\7\x08\x09\x0a\x0b\x0c\xfe\xfe'
        self.assertEqual(level['stride_bytes'], 8)
        png = texture_png(texture, level, raw)
        self.assertEqual(pixels(png), b'\0\1\2\3\xff\4\5\6\xff\0\7\x08\x09\xff\x0a\x0b\x0c\xff')

    def test_cpu_footer_restores_code_region_file_offsets(self):
        code = b'Thumb instructions'
        rows = struct.pack('<IB4sIIIQI', 1, 1, b'CODE', 1, 1, 0, 0x81000000, len(code)) + code
        data = b'snapshot' + struct.pack('<II', 9, len(rows)) + rows
        info = read_footer(data, 8)['code'][0]
        self.assertEqual(data[info['file_offset']:info['file_offset'] + info['bytes']], code)
        self.assertEqual(info['address'], 0x81000000)

    def test_scheduled_ptm_brackets_do_not_pair_across_threads(self):
        output = io.StringIO()
        calls = Calls(output, require_thread=True)
        trace = ScheduledCalls(calls, [(10, 30, 1, 2), (30, 50, 1, 3)])
        self.assertEqual(timestamp_ticks(0x277604b9181, 'gray'), 4010418183934)
        trace.feed('timestamp', (1, 11, 0))
        trace.feed('range', (2, 0x1000, 0x1004, 1, 1, 1, 4, 2))
        trace.feed('timestamp', (3, None, 0))
        trace.feed('range', (4, 0x1020, 0x1024, 1, 0, 1, 4, 5))
        trace.feed('timestamp', (5, 28, 0))
        trace.feed('range', (6, 0x1024, 0x1028, 1, 4, 1, 4, 2))
        trace.feed('range', (7, 0x1004, 0x1008, 1, 0, 1, 4, 2))
        trace.feed('timestamp', (8, 40, 0))
        rows = [json.loads(row) for row in output.getvalue().splitlines()]
        unanchored, = [r for r in rows if r['kind'] == 'timestamp' and r['ticks'] is None]
        self.assertEqual(unanchored['tid'], 2)
        self.assertEqual([r['tid'] for r in rows if r['kind'] == 'call'], [2])
        self.assertTrue(any(r['kind'] == 'incomplete_call' for r in rows))
        self.assertFalse(any(r['kind'] == 'return' for r in rows))

    def test_rzr_referenced_sgx_and_bounded_decompression(self):
        def chunk(tag, data):
            return struct.pack('<II', tag, len(data)) + data

        data = b'this is a synthetic SGX payload'
        block_bytes = 16
        compressed = [zlib.compress(data[i:i + block_bytes]) for i in range(0, len(data), block_bytes)]
        ends = 0, len(compressed[0]), sum(map(len, compressed))
        heap = chunk(0x81600000, struct.pack('<4I', block_bytes, 2, *ends[1:]) + b''.join(compressed))
        gpu = chunk(0x01300000, chunk(0xc1302001, struct.pack('<II', 0, len(data))))
        document = Document(chunk(0x41727a72, gpu + heap))
        self.assertEqual(document.sgx(), data)
        self.assertEqual(document.summary()['compressed_blocks'], 2)

    def test_occam_round_trip_unsigned_and_nested_records(self):
        tables = dict(CpuCapture=[dict(CaptureId=1, SessionKey=(1 << 64) - 1, ExportSchemaVersion=5)],
                      UserMarkerRecord=[
                          dict(UserMarkerRecordId=2, ParentUserMarkerRecordId=0, ObjectName='root'),
                          dict(UserMarkerRecordId=3, ParentUserMarkerRecordId=2, ObjectName='child')])
        with tempfile.TemporaryDirectory() as directory:
            db, xml = Path(directory, 'capture.db'), Path(directory, 'capture.xml')
            occam.write_sqlite(tables, db)
            self.assertEqual(occam.read_sqlite(db), tables)
            with xml.open('wb') as stream:
                occam.write_xml(tables, stream)
            self.assertEqual(occam.read_xml(xml), tables)
            self.assertIn(b'<UserMarkerRecords><UserMarkerRecord UserMarkerRecordId="0x3"', xml.read_bytes())

    def test_occam_round_trip_sdk_schema_eight_clock_and_warnings(self):
        with tempfile.TemporaryDirectory() as directory:
            source, database, output = (Path(directory, f'capture.{suffix}')
                                        for suffix in ('xml', 'db', 'roundtrip.xml'))
            source.write_text(
                '<RazorExport><CpuCapture ExportSchemaVersion="8" CaptureId="0x1" '
                'ClockRate="333000000" CpuClockRate="444000000">'
                '<WarningTypes><WarningType WarningTypeId="0x6" Name="CPU frequency changed" '
                'Description="Different cycle rate" Severity="2" Threshold="0" '
                'IsEnabled="True" HasThreshold="False"/></WarningTypes>'
                '<Warnings><Warning WarningId="0x1" WarningTypeId="0x6" Description="CPU frequency changed" '
                'Suggestion="Check the timing windows"/></Warnings></CpuCapture></RazorExport>')
            tables = occam.read_xml(source)
            self.assertEqual(occam.export_capture(tables)['CpuClockRate'], 444_000_000)
            self.assertEqual(tables['Warning'][0]['WarningTypeId'], 6)
            occam.write_sqlite(tables, database)
            restored = occam.read_sqlite(database)
            self.assertEqual(restored, tables)
            with output.open('wb') as stream:
                occam.write_xml(restored, stream)
            self.assertEqual(occam.read_xml(output), tables)

    def test_occam_selectable_sql_companion_round_trips_and_preserves_existing_output(self):
        tables = dict(CpuCapture=[dict(CaptureId=1, ExportSchemaVersion=8, CaptureTitle="Vita's capture")])
        with tempfile.TemporaryDirectory() as directory:
            database, sql = Path(directory, 'capture.db'), Path(directory, 'capture.db.sql')
            sql.write_text('existing file')
            with self.assertRaises(FileExistsError):
                occam.write_sqlite(tables, database, sql)
            self.assertFalse(database.exists())
            self.assertEqual(sql.read_text(), 'existing file')
            sql.unlink()
            occam.write_sqlite(tables, database, sql)
            result = Path(directory, 'reloaded.db')
            with closing(sqlite3.connect(result)) as restored, restored:
                restored.executescript(sql.read_text())
            self.assertEqual(occam.read_sqlite(result), occam.read_sqlite(database))

    def test_occam_marker_tree_requires_a_saved_marker_for_logical_scope(self):
        pid = 4
        thread, fiber, ult = ((pid << 32) | value for value in (5, 8, 9))
        physical = dict(UserMarkerBarId=1, Start=10, Stop=20, UserMarkerName='thread marker',
                        ScheduledObjectTypeId=3, ScheduledObjectId=thread, StackLevel=0)
        logical = dict(physical, UserMarkerBarId=2, UserMarkerName='fiber marker',
                       ScheduledObjectTypeId=4, ScheduledObjectId=fiber)
        running = dict(Start=0, Stop=40, ProcessThreadId=thread)
        tables = dict(Process=[dict(ProcessId=pid, ProcessName='title')],
                      Thread=[dict(ProcessId=pid, ProcessThreadId=thread, ThreadId=5)],
                      ScheduledObject=[dict(ProcessId=pid, ObjectTypeId=kind, ObjectId=owner, ObjectName=name)
                                       for kind, owner, name in ((3, thread, 'thread'), (4, fiber, 'fiber'),
                                                                  (5, ult, 'ult'))],
                      ThreadBar=[running], FiberBar=[dict(running, ProcessFiberId=fiber)],
                      UltBar=[dict(running, ProcessUltId=ult)], UserMarkerBar=[physical])
        occam.add_marker_records(tables, defaultdict(int))
        self.assertEqual({row['ObjectTypeId'] for row in tables['UserMarkerRecord']}, {1, 2, 3, 7})
        tables['UserMarkerBar'].append(logical)
        occam.add_marker_records(tables, defaultdict(int))
        fiber_summary, = (row for row in tables['UserMarkerRecord'] if row['ObjectTypeId'] == 4)
        self.assertEqual((fiber_summary['InclusiveTime'], fiber_summary['ExclusiveTime']), (40, 30))
        self.assertEqual(tables['FiberBar'], [dict(running, ProcessFiberId=fiber)])
        self.assertEqual(tables['UltBar'], [dict(running, ProcessUltId=ult)])

    def test_occam_stock_thread_rows_preserve_unscheduled_threads_with_records(self):
        tables = {
            'Thread': [dict(ProcessThreadId=thread) for thread in range(1, 7)],
            'ScheduledObject': [dict(ObjectId=thread, ObjectTypeId=3) for thread in range(1, 7)]
                               + [dict(ObjectId=2, ObjectTypeId=5)],
            'ThreadBar': [dict(ProcessThreadId=1)],
            'SyscallBar': [dict(ProcessThreadId=3)],
            'FiberBar': [dict(ProcessThreadId=4)],
            'UserMarkerBar': [dict(ScheduledObjectTypeId=3, ScheduledObjectId=5)],
            'FunctionRecord': [dict(ObjectTypeId=3, ObjectId=6)],
        }
        projected, report = occam.stock_thread_projection(tables)
        self.assertEqual([row['ProcessThreadId'] for row in projected['Thread']], [1, 3, 4, 5, 6])
        self.assertEqual(projected['ScheduledObject'],
                         [row for row in tables['ScheduledObject'] if row != dict(ObjectId=2, ObjectTypeId=3)])
        self.assertEqual(report, dict(omitted_thread_rows=1, unscheduled_threads_with_records=4))
        self.assertEqual([row['ProcessThreadId'] for row in tables['Thread']], list(range(1, 7)))
        for key in ('ThreadBar', 'SyscallBar', 'FiberBar', 'UserMarkerBar', 'FunctionRecord'):
            self.assertEqual(projected[key], tables[key])

    def test_occam_stock_syscall_ids_preserve_bars_and_report_fallbacks(self):
        unknown = occam.syscall_schema_id(0)
        known, missing = (occam.syscall_schema_id(nid) for nid in (0x10, 0x456))
        definitions = {unknown: dict(SyscallId=unknown, SyscallName='Unknown'),
                       known: dict(SyscallId=known, SyscallName='Known')}
        bars = [dict(SyscallBarId=i, SyscallId=identifier, Start=i, Stop=i + 20,
                     ProcessThreadId=17, ReturnValue=0x20, ArgValue0=0xABC)
                for i, identifier in enumerate((known, missing, missing, unknown), 1)]
        tables = {'SyscallBar': bars}
        output, report = occam.stock_syscall_projection(tables, definitions)
        self.assertEqual(output['Syscall'], list(definitions.values()))
        self.assertEqual(output['SyscallBar'], [bars[0], dict(bars[1], SyscallId=unknown),
                                                dict(bars[2], SyscallId=unknown), bars[3]])
        self.assertEqual(tables['SyscallBar'][1]['SyscallId'], missing)
        self.assertEqual(report, dict(unknown_syscall_id=unknown, fallback_nids=[dict(nid=0x456, intervals=2)]))
        with self.assertRaisesRegex(ValueError, 'NID-zero'):
            occam.stock_syscall_projection(tables, {known: definitions[known]})

    def test_occam_stock_xml_context_layout_keeps_fiber_rows_and_uids(self):
        pid, tid = 4, 5
        thread, fiber, ult, other = ((pid << 32) | value for value in (tid, 8, 9, 10))
        timing = dict(Start=10, Stop=30, ProcessThreadId=thread, StartFiberUltIncidentId=2,
                      StopFiberUltIncidentId=3)
        tables = dict(CpuCapture=[dict(ExportSchemaVersion=8, CaptureId=1)], Process=[dict(ProcessId=pid)],
                      Thread=[dict(ProcessThreadId=thread, ProcessId=pid, ThreadId=tid)],
                      Fiber=[dict(ProcessFiberId=fiber, ProcessId=pid, FiberId=8, FiberName='Fiber 0x8',
                                  SavedFiberName=''),
                             dict(ProcessFiberId=other, ProcessId=pid, FiberId=10, FiberName='Fiber 0xa')],
                      ScheduledObject=[dict(ObjectId=fiber, ObjectTypeId=4, ProcessId=pid, ObjectName='Fiber 0x8'),
                                       dict(ObjectId=other, ObjectTypeId=4, ProcessId=pid, ObjectName='Fiber 0xa')],
                      Ult=[dict(ProcessUltId=ult, ProcessId=pid, UltId=9, UltName='ult')],
                      FiberBar=[dict(timing, FiberBarId=1, ProcessFiberId=fiber)],
                      UltBar=[dict(timing, UltBarId=1, ProcessUltId=ult)])
        stock, complete = io.BytesIO(), io.BytesIO()
        occam.write_xml(tables, stock, stock_context_bars=True)
        occam.write_xml(tables, complete)
        stock, complete = (ElementTree.fromstring(stream.getvalue()) for stream in (stock, complete))
        fiber_row = stock.find('.//Fiber/FiberBars/FiberBar')
        self.assertEqual(fiber_row.get('ProcessThreadId'), hex(thread))
        self.assertIsNone(stock.find('.//UltBar'))
        self.assertIsNotNone(stock.find('.//Ult'))
        self.assertIsNotNone(complete.find('.//Thread/UltBars/UltBar'))
        self.assertEqual([row.get('FiberName') for row in stock.iter('Fiber')], ['', 'Fiber 0xa'])
        self.assertEqual([row.get('ObjectName') for row in stock.iter('ScheduledObject')], ['', 'Fiber 0xa'])
        self.assertEqual([row.get('FiberName') for row in complete.iter('Fiber')], ['Fiber 0x8', 'Fiber 0xa'])
        self.assertEqual(tables['UltBar'], [dict(timing, UltBarId=1, ProcessUltId=ult)])

    def test_occam_exports_nested_completed_pft_calls(self):
        tables = dict(CpuCapture=[dict(ClockRate=1000)], Process=[dict(ProcessId=1, ProcessName='Game')],
                      Thread=[dict(ProcessThreadId=(1 << 32) | 2, ThreadName='Main')])
        events = [dict(kind='pft_metadata', version=1, format='rzr', capture_sha256='fixture', segments=[4]),
                  dict(kind='call', call_id=1, pid=1, tid=2, parent_call_id=None, target=0x1000, segment=4),
                  dict(kind='call', call_id=2, pid=1, tid=2, parent_call_id=1, target=0x1010, segment=4),
                  dict(kind='return', call_id=2, function=0x1010, cycles=12, exclusive_cycles=12, segment=4,
                       exclusive_syscalls=2),
                  dict(kind='return', call_id=1, function=0x1000, cycles=40, exclusive_cycles=28, segment=4,
                       exclusive_interrupts=1)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'calls.jsonl')
            path.write_text('\n'.join(map(json.dumps, events)))
            occam.add_pft_records(tables, [path], 'fixture', 2000, {})
        root, _, _, caller, callee = tables['FunctionRecord']
        self.assertEqual(root['InclusiveCallCount'], 2)
        self.assertEqual((caller['InclusiveTime'], caller['ExclusiveTime']), (20, 14))
        self.assertEqual((callee['InclusiveTime'], callee['ParentFunctionRecordId']),
                         (6, caller['FunctionRecordId']))
        self.assertEqual((root['InclusiveSyscallCount'], root['InclusiveInterruptCount']), (2, 1))
        self.assertEqual((caller['ExclusiveSyscallCount'], caller['InclusiveSyscallCount']), (0, 2))
        self.assertEqual((callee['ExclusiveSyscallCount'], callee['ExclusiveInterruptCount']), (2, 0))

    def test_occam_retains_measured_thread_inclusive_time_with_an_untimed_child(self):
        tables = dict(CpuCapture=[dict(ClockRate=1000)], Process=[dict(ProcessId=1, ProcessName='Game')],
                      Thread=[dict(ProcessThreadId=(1 << 32) | 2, ThreadName='Main')])
        events = [dict(kind='pft_metadata', version=1, format='rzr', capture_sha256='fixture', segments=[4]),
                  dict(kind='call', call_id=1, pid=1, tid=2, parent_call_id=None, target=0x1000, segment=4),
                  dict(kind='call', call_id=2, pid=1, tid=2, parent_call_id=1, target=0x1010, segment=4),
                  dict(kind='return', call_id=2, function=0x1010, cycles=None, exclusive_cycles=None, segment=4,
                       elapsed_pa_ticks=24, elapsed_pa_source='ptm_endpoint_anchors'),
                  dict(kind='return', call_id=1, function=0x1000, cycles=40, exclusive_cycles=None, segment=4)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'calls.jsonl')
            path.write_text('\n'.join(map(json.dumps, events)))
            occam.add_pft_records(tables, [path], 'fixture', 2000, {})
        root, _, _, caller, callee = tables['FunctionRecord']
        self.assertEqual(root['InclusiveTime'], 20)
        self.assertEqual((caller['InclusiveTime'], caller['InclusiveCallCount']), (20, 2))
        self.assertNotIn('ExclusiveTime', caller)
        self.assertNotIn('InclusiveTime', callee)

    def test_occam_sums_mixed_clock_durations_before_rounding(self):
        capture = dict(CpuCapture=[dict(ClockRate=333_000_000)], Process=[dict(ProcessId=1, ProcessName='Game')],
                       Thread=[dict(ProcessThreadId=(1 << 32) | 2, ThreadName='Main')])
        header = dict(kind='pft_metadata', version=1, format='rzr', capture_sha256='fixture', segments=[3, 4],
                      cpu_clock_source='pa_markers')
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch, 'calls.jsonl')
            for case in ('complete', 'unknown_exclusive', 'out_of_range', 'conflicting_rate',
                         'estimated_enabled', 'estimated_disabled'):
                with self.subTest(case=case):
                    estimated = case.startswith('estimated_')
                    prefix = 'estimated_' if estimated else ''
                    rows = [dict(header, cpu_clock_source='ptm_timestamp_estimate') if estimated else header]
                    for call_id in (1, 2):
                        rows.append(dict(kind='call', call_id=call_id, pid=1, tid=2, parent_call_id=None,
                                         target=0x1100, segment=3))
                        returned = dict(kind='return', call_id=call_id, function=0x1100,
                                        cycles=25, exclusive_cycles=25, segment=4)
                        returned[f'{prefix}inclusive_pa_quarter_ticks'] = 74 if case == 'out_of_range' else 83
                        if case == 'conflicting_rate':
                            returned['cpu_clock_hz'] = 333_000_000
                        if case != 'unknown_exclusive':
                            returned[f'{prefix}exclusive_pa_quarter_ticks'] = 83
                        rows.append(returned)
                    path.write_text('\n'.join(map(json.dumps, rows)))
                    tables = dict(capture)
                    if case in ('out_of_range', 'conflicting_rate'):
                        with self.assertRaises(ValueError):
                            occam.add_pft_records(tables, [path], 'fixture', None, {})
                        continue
                    tables['CpuCapture'] = [dict(capture['CpuCapture'][0])]
                    occam.add_pft_records(tables, [path], 'fixture', None, {}, estimate_time=case == 'estimated_enabled')
                    leaf = tables['FunctionRecord'][-1]
                    self.assertEqual(leaf.get('InclusiveTime'), None if case == 'estimated_disabled' else 41)
                    self.assertEqual(leaf.get('ExclusiveTime'), None if case in ('unknown_exclusive', 'estimated_disabled') else 41)
                    if case == 'estimated_enabled':
                        self.assertEqual(tables['CpuCapture'][0]['ExportSchemaVersion'], 8)
                        self.assertEqual(tables['WarningType'][0]['Name'], 'Estimated PFT clock')

    def test_occam_converts_inferred_222_and_rejects_impossible_or_declared_quarters(self):
        cases = (
            ('single_rate', True, False, dict(cycles=1, exclusive_cycles=1, estimated_cpu_clock_hz=222_000_000), 3),
            ('opt_out', False, False, dict(cycles=1, exclusive_cycles=1, estimated_cpu_clock_hz=222_000_000), None),
            ('mixed_rates', True, False, dict(cycles=2, exclusive_cycles=2, estimated_inclusive_pa_quarter_ticks=10,
                                             estimated_exclusive_pa_quarter_ticks=10), 5),
            ('unattainable_mix', True, False, dict(cycles=2, exclusive_cycles=2,
                                                 estimated_inclusive_pa_quarter_ticks=11), 'invalid inclusive'),
            ('unattainable_self', True, False, dict(cycles=2, exclusive_cycles=1, estimated_inclusive_pa_quarter_ticks=10,
                                                  estimated_exclusive_pa_quarter_ticks=5), 'invalid exclusive'),
            ('declared_rate', False, True, dict(cycles=1, exclusive_cycles=1, cpu_clock_hz=222_000_000),
             'unsupported CPU clock rate'),
            ('declared_mix', False, True, dict(cycles=2, exclusive_cycles=2, inclusive_pa_quarter_ticks=10),
             'invalid inclusive'),
        )
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch, 'calls.jsonl')
            for case, estimate_time, declared, timing, expected in cases:
                with self.subTest(case=case):
                    tables = dict(CpuCapture=[dict(ClockRate=333_000_000)], Process=[dict(ProcessId=1, ProcessName='Game')],
                                  Thread=[dict(ProcessThreadId=(1 << 32) | 2, ThreadName='Main')])
                    source = 'pa_markers' if declared else 'ptm_timestamp_estimate'
                    rows = [dict(kind='pft_metadata', version=1, format='rzr', capture_sha256='fixture',
                                 segments=[4], cpu_clock_source=source)]
                    for call in (1, 2):
                        rows.append(dict(kind='call', call_id=call, pid=1, tid=2, parent_call_id=None,
                                         target=0x1100, segment=4))
                        rows.append(dict(kind='return', call_id=call, function=0x1100, segment=4, **timing))
                    path.write_text('\n'.join(map(json.dumps, rows)))
                    if isinstance(expected, str):
                        with self.assertRaisesRegex(ValueError, expected):
                            occam.add_pft_records(tables, [path], 'fixture', None, {}, estimate_time=estimate_time)
                    else:
                        occam.add_pft_records(tables, [path], 'fixture', None, {}, estimate_time=estimate_time)
                        leaf = tables['FunctionRecord'][-1]
                        self.assertEqual((leaf.get('InclusiveTime'), leaf.get('ExclusiveTime')), (expected, expected))

    def test_occam_exports_independent_self_time_without_inclusive_time(self):
        header = dict(kind='pft_metadata', version=1, format='rzr', capture_sha256='fixture',
                      segments=[1, 2], cpu_clock_source='pa_markers')
        call = dict(kind='call', call_id=1, pid=1, tid=2, parent_call_id=None, target=0x1000, segment=1)
        returned = dict(kind='return', call_id=1, function=0x1000, cycles=None,
                        exclusive_cycles=74, exclusive_pa_quarter_ticks=281, segment=2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'calls.jsonl')
            for evidence, quarters, valid in ((None, 281, False), ('ptm_veneer_parent_spans', 281, True),
                                              ('ptm_veneer_parent_spans', 300, False)):
                tables = dict(CpuCapture=[dict(ClockRate=333_000_000)], Process=[dict(ProcessId=1, ProcessName='Game')],
                              Thread=[dict(ProcessThreadId=(1 << 32) | 2, ThreadName='Main')])
                event = dict(returned, exclusive_cycle_source=evidence, exclusive_pa_quarter_ticks=quarters)
                path.write_text('\n'.join(map(json.dumps, (header, call, event))))
                if not valid:
                    with self.assertRaises(ValueError):
                        occam.add_pft_records(tables, [path], 'fixture', None, {})
                    continue
                occam.add_pft_records(tables, [path], 'fixture', None, {})
                record = tables['FunctionRecord'][-1]
                self.assertNotIn('InclusiveTime', record)
                self.assertEqual(record['ExclusiveTime'], 70)

    def test_occam_converts_marked_rates_per_invocation_and_keeps_ambiguous_times_unknown(self):
        capture = dict(CpuCapture=[dict(ClockRate=333_000_000)], Process=[dict(ProcessId=1, ProcessName='Game')],
                       Thread=[dict(ProcessThreadId=(1 << 32) | 2, ThreadName='Main')])
        rows = [dict(kind='pft_metadata', version=1, format='rzr', capture_sha256='fixture',
                     segments=[1], cpu_clock_source='pa_markers')]
        base = dict(pid=1, tid=2, segment=1)
        rows.append(dict(base, kind='call', call_id=1, parent_call_id=None, target=0x1000))
        for call, rate in enumerate((333_000_000, 444_000_000, 444_000_000), 2):
            rows.append(dict(base, kind='call', call_id=call, parent_call_id=1, target=0x1010))
            rows.append(dict(base, kind='return', call_id=call, function=0x1010, cpu_clock_hz=rate,
                             cycles=1, exclusive_cycles=1))
        rows.append(dict(base, kind='return', call_id=1, function=0x1000, cycles=15, exclusive_cycles=12))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'calls.jsonl')
            path.write_text('\n'.join(map(json.dumps, rows)))
            occam.add_pft_records(capture, [path], 'fixture', None, {})
        root, _, _, parent, child = capture['FunctionRecord']
        self.assertEqual(child['ExclusiveCallCount'], 3)
        self.assertEqual((child['InclusiveTime'], child['ExclusiveTime']), (2, 2))
        self.assertNotIn('InclusiveTime', root)
        self.assertNotIn('InclusiveTime', parent)

    def test_occam_export_of_estimated_clock_time_is_opt_in_and_preserves_provenance(self):
        rows = [dict(kind='pft_metadata', version=1, format='rzr', capture_sha256='fixture', segments=[1],
                     cpu_clock_source='ptm_timestamp_estimate')]
        for call, target, supplied_rate in ((1, 0x1010, {'estimated_cpu_clock_hz': 444_000_000}),
                                            (2, 0x1020, {'cpu_clock_hz': 333_000_000})):
            rows.append(dict(kind='call', call_id=call, pid=1, tid=2, parent_call_id=None, target=target, segment=1))
            rows.append(dict(kind='return', call_id=call, function=target, cycles=12, exclusive_cycles=12,
                             segment=1, **supplied_rate))
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            path = folder / 'calls.jsonl'
            path.write_text('\n'.join(map(json.dumps, rows)))
            for opt_in in (False, True):
                with self.subTest(estimate_time=opt_in):
                    tables = dict(CpuCapture=[dict(CaptureId=1, ClockRate=333_000_000, ExportSchemaVersion=5)],
                                  Process=[dict(ProcessId=1, ProcessName='Game')],
                                  Thread=[dict(ProcessThreadId=(1 << 32) | 2, ProcessId=1, ThreadName='Main')])
                    occam.add_pft_records(tables, [path], 'fixture', None, {}, estimate_time=opt_in)
                    _, _, _, estimated, unmarked = tables['FunctionRecord']
                    self.assertNotIn('InclusiveTime', unmarked)
                    if opt_in:
                        self.assertEqual((estimated['InclusiveTime'], estimated['ExclusiveTime']), (9, 9))
                        self.assertEqual(tables['CpuCapture'][0]['ExportSchemaVersion'], 8)
                        self.assertEqual(tables['WarningType'][0]['Name'], 'Estimated PFT clock')
                        for file, writer, reader in (('clock.xml', occam.write_xml, occam.read_xml),
                                                     ('clock.sqlite', occam.write_sqlite, occam.read_sqlite)):
                            destination = folder / file
                            if file.endswith('.xml'):
                                with destination.open('wb') as output:
                                    writer(tables, output)
                            else:
                                writer(tables, destination)
                            restored = reader(destination)
                            for table in ('FunctionRecord', 'Warning', 'WarningType'):
                                self.assertEqual(restored[table], tables[table])
                    else:
                        self.assertNotIn('InclusiveTime', estimated)
                        self.assertNotIn('Warning', tables)
                        self.assertEqual(tables['CpuCapture'][0]['ExportSchemaVersion'], 5)

    def test_occam_exports_suspended_pft_calls_under_their_logical_contexts(self):
        scope = 1 << 32
        tables = dict(CpuCapture=[dict(ClockRate=1000)], Process=[dict(ProcessId=1, ProcessName='Game')],
                      Thread=[dict(ProcessThreadId=scope | 2, ThreadName='Main')],
                      Fiber=[dict(ProcessFiberId=scope | 3, FiberName='First')],
                      Ult=[dict(ProcessUltId=scope | 3, UltName='Second')])
        events = [dict(kind='pft_metadata', version=1, format='rzr', capture_sha256='fixture', segments=[4])]

        def event(kind, call_id, **fields):
            events.append(dict(kind=kind, call_id=call_id, pid=1, tid=2, segment=4, **fields))

        event('call', 1, fiber_id=3, parent_call_id=None, target=0x1000)
        event('call', 2, fiber_id=3, parent_call_id=1, target=0x1010)
        event('incomplete_call', 2, fiber_id=3, reason='fiber_switch')
        events.append(dict(kind='fiber_switch', segment=4, ult_id=3, previous_fiber_id=3))
        event('call', 3, ult_id=3, parent_call_id=None, target=0x1000)
        event('return', 3, ult_id=3, function=0x1000, cycles=8, exclusive_cycles=None)
        event('return', 1, fiber_id=3, function=0x1000, cycles=40, exclusive_cycles=28)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'calls.jsonl')
            path.write_text('\n'.join(map(json.dumps, events)))
            occam.add_pft_records(tables, [path], 'fixture', 1000, dict(incomplete_pft_call=0))
        calls = [row for row in tables['FunctionRecord'] if row['ObjectId'] == 0x1000]
        self.assertEqual([(row['ScheduledObjectTypeId'], row['ScheduledObjectId'],
                           row['InclusiveTime'], row.get('ExclusiveTime')) for row in calls],
                         [(4, scope | 3, 40, 28), (5, scope | 3, 8, None)])

    def test_saved_rzr_syscall_exports_native_id_and_full_width_values(self):
        def chunk(tag, data):
            return struct.pack('<II', tag, len(data)) + data

        pid, tid, nid = 0x10006, 0x40010001, 0xff082df0
        result = 0xfedcba9876543210
        arguments = (1, 0x8765432100000002, 3, 4)
        body = struct.pack('<QQII5Q', 100, 200, 0x00010001, nid, result, *arguments)
        syscall = struct.pack('<HH', 96, 2) + body.ljust(96, b'\0')
        fiber_id = 0x20000001
        fiber = struct.pack('<HHQQIIIBB', 30, 6, 100, 150, fiber_id, pid, tid, 2, 3)

        def bars(stream, *events):
            return chunk(0x01203017, chunk(0x81203018, struct.pack('<II', stream, len(events))) +
                         chunk(0x81203019, b''.join(events)))

        def scheduled(start, stop):
            return struct.pack('<HHQQHBBh6x', 28, 17, start, stop, 2, 0, 1, 64)

        trace_parent = (struct.pack('<QQIIHBBII', 110, 144, 62, 0, 2, 0x68, 0x10, 123, 0xfffffffe) +
                        b'parent\0\0')
        trace_child = struct.pack('<QQIIH', 115, 140, 26, 1, 0) + b'child\0' + struct.pack('<I', 0xff115533)
        fiber_marker = struct.pack('<QQIIH', 101, 125, 0, 0, 0) + b'fiber\0' + struct.pack('<I', 0x002733aa)
        parent_marker = struct.pack('<HH', len(trace_parent), 4) + trace_parent
        child_marker = struct.pack('<HH', len(trace_child), 20) + trace_child
        fiber_marker = struct.pack('<HH', len(fiber_marker), 20) + fiber_marker
        series = (bars(2, scheduled(95, 120), scheduled(132, 147)) + bars(3, syscall) +
                  bars(4, parent_marker, child_marker) + bars(5, fiber))
        thread = chunk(0x01203011, chunk(0x81203043, struct.pack('<4I', tid, 0, 0, 1)) +
                       chunk(0x8120301d, 'Main'.encode('utf-16-le')) + chunk(0x01203013, series))
        fiber_info = chunk(0x01203015, chunk(0x81203016, struct.pack('<4I', fiber_id, 0, 2, 0)) +
                           chunk(0x8120301e, 'Task'.encode('utf-16-le')) +
                           bars(4, fiber_marker) + bars(10, fiber))
        hit_map = chunk(0x01203022, chunk(0x81203023, struct.pack('<5I', 0, 6, 0, 1000, 2)) +
                        chunk(0x81203024, struct.pack('<4I', 0x81002000, 8, 0x81002008, 7)))
        process = chunk(0x0120300d, chunk(0x8120300e, struct.pack('<4I', pid, 0, 0, 0)) +
                        chunk(0x8120301c, 'Game'.encode('utf-16-le')) +
                        chunk(0x0120300f, fiber_info + chunk(0x01203013, hit_map)) + thread)
        target = chunk(0x01203001, chunk(0x81203002, struct.pack('<QQII', 0, 0, pid, 0)) +
                       chunk(0x01203009, process))
        cpu = chunk(0x01200000, chunk(0x01203000, target))
        header = chunk(0x01100000, chunk(0x81101002, 'PSP2'.encode('utf-16-le')))
        with tempfile.TemporaryDirectory() as directory:
            path, database = Path(directory, 'trace.rzr'), Path(directory, 'trace.db')
            path.write_bytes(chunk(0x41727a72, header + cpu))
            identifier = 0x6e33fb1a
            catalog = {identifier: dict(SyscallId=identifier, SyscallName='sceTouchPeek', ArgCount=3)}
            tables, skipped = occam.read_rzr(path, catalog)
            self.assertEqual(skipped, {})
            self.assertEqual(tables['HitCount'],
                             [dict(Address=0x81002000, HitCount=8), dict(Address=0x81002008, HitCount=7)])
            (sample_config, hits), = Document(path.read_bytes()).pc_samples()
            self.assertEqual((sample_config['pid'], sample_config['counter_period'], sum(hits.values())),
                             (pid, 1000, 15))
            self.assertEqual(tables['Syscall'], list(catalog.values()))
            row, = tables['SyscallBar']
            self.assertEqual(row['SyscallId'], identifier)
            self.assertEqual(row['ProcessThreadId'], (pid << 32) | tid)
            self.assertEqual(row['ReturnValue'], result)
            self.assertEqual(tuple(row[f'ArgValue{i}'] for i in range(4)), arguments)
            saved_fiber, = tables['FiberBar']
            self.assertEqual(saved_fiber['ProcessFiberId'], (pid << 32) | fiber_id)
            self.assertEqual(saved_fiber['StopFiberUltIncidentId'], 3)
            self.assertEqual(len(tables['FiberUltIncident']), 15)
            self.assertEqual(tables['FiberUltIncident'][3],
                             dict(FiberUltIncidentId=3, FiberUltIncidentName='Stop'))
            self.assertEqual(tables['Fiber'][0]['FiberName'], 'Task')
            parent, child, fiber_event = tables['UserMarkerBar']
            self.assertEqual((parent['CycleCount'], child['StackLevel']), (62, 1))
            self.assertEqual(child['ScheduledObjectId'], (pid << 32) | tid)
            self.assertEqual(fiber_event['ScheduledObjectId'], (pid << 32) | fiber_id)
            self.assertEqual([(d['PerformanceCounterId'], d['Delta'])
                              for d in tables['UserMarkerBarPerformanceCounterDelta']],
                             [(0x68, 123), (0x10, 0xfffffffe)])
            marker_events = [ev for ev in Document(path.read_bytes()).cpu_events() if ev['kind'] == 'user_marker']
            self.assertEqual(marker_events[1]['color'], 0xff115533)
            records = {r['ObjectName']: r for r in tables['UserMarkerRecord']}
            parent_record, child_record = records['parent'], records['child']
            self.assertEqual((parent_record['InclusiveTime'], parent_record['ExclusiveTime'],
                              parent_record['InclusiveCallCount'], parent_record['InclusiveContextSwitchCount']),
                             (22, 9, 2, 1))
            self.assertEqual((child_record['InclusiveTime'], child_record['ParentUserMarkerRecordId']),
                             (13, parent_record['UserMarkerRecordId']))
            xml = Path(directory, 'trace.xml')
            with xml.open('wb') as stream:
                occam.write_xml(tables, stream)
            self.assertEqual(occam.read_xml(xml)['UserMarkerBar'], tables['UserMarkerBar'])
            occam.write_sqlite(tables, database)
            self.assertEqual(occam.read_sqlite(database)['SyscallBar'], [row])

    def test_occam_defaults_native_exports_to_sony_stock_schema_projections(self):
        # Sony Occam's SQLite and XML schemas require Sony's stock projections
        # out of the box: omitting metadata-only physical threads (PSP2Razor
        # 101A2420), mapping absent syscall NIDs to the catalog's NID-zero
        # Unknown row (10124F20/102A3D00), preserving explicitly empty native
        # fiber labels, and writing CPU XML with FiberBar nested under Fiber
        # and UltBar omitted (102C8030) while keeping UltBar in SQLite.
        from contextlib import redirect_stdout

        pid, scheduled_tid, meta_only_tid = 0x10006, 0x40010001, 0x40010002
        known_nid, missing_nid = 0xff082df0, 0x12345678
        unknown_id = occam.syscall_schema_id(0)
        known_id = occam.syscall_schema_id(known_nid)
        fiber_id, ult_id = 0x20000001, 0x20000002
        image = Executable('app', 'app', 1, 1, ((0x81000000, bytes(16)),), ())
        config = dict(etmcr=0, mode=5, timestamp_period=0, counter_period=0)
        scheduled = dict(kind='scheduled', start_ticks=100, stop_ticks=200, core=0, priority=64)
        known_call = dict(kind='syscall', start_ticks=110, stop_ticks=120, entry_core=0, exit_core=0,
                          nid=known_nid, args=[1, 2, 3, 4], return_registers=[0, 0])
        missing_call = dict(kind='syscall', start_ticks=130, stop_ticks=140, entry_core=0, exit_core=0,
                            nid=missing_nid, args=[5, 6, 7, 8], return_registers=[0, 0])
        fiber_run = dict(kind='fiber', pid=pid, tid=scheduled_tid, object_id=fiber_id,
                         start_ticks=150, stop_ticks=160, start_incident=2, stop_incident=3)
        ult_run = dict(kind='ult', pid=pid, tid=scheduled_tid, object_id=ult_id,
                       start_ticks=170, stop_ticks=180, start_incident=6, stop_incident=8)
        raw_rzr = cpu_document(
            pid, 'Game', 90, 200,
            {scheduled_tid: {2: [scheduled], 3: [known_call, missing_call]}, meta_only_tid: {}},
            config, image, 1,
            contexts={fiber_id: ('', {10: [fiber_run]}), ult_id: ('WorkerUlt', {10: [ult_run]})},
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rzr = root / 'capture.rzr'
            rzr.write_bytes(raw_rzr)
            stock_catalog = root / 'stock-syscalls.db'
            occam.write_sqlite(dict(
                CpuCapture=[dict(CaptureId=1, ExportSchemaVersion=8)],
                Syscall=[
                    dict(SyscallId=unknown_id, SyscallName='Unknown', ArgCount=0),
                    dict(SyscallId=known_id, SyscallName='sceTouchPeek', ArgCount=3),
                    dict(SyscallId=occam.syscall_schema_id(0x99), SyscallName='UnusedStockCall', ArgCount=1),
                ],
            ), stock_catalog)

            db_out, xml_out = root / 'default.db', root / 'default.xml'
            db_stdout, xml_stdout = io.StringIO(), io.StringIO()
            with redirect_stdout(db_stdout):
                occam.main([str(rzr), '--syscall-catalog', str(stock_catalog), '--sqlite', str(db_out)])
            with redirect_stdout(xml_stdout):
                occam.main([str(rzr), '--syscall-catalog', str(stock_catalog), '--xml', str(xml_out)])

            db_summary = json.loads(db_stdout.getvalue())
            xml_summary = json.loads(xml_stdout.getvalue())
            db_tables = occam.read_sqlite(db_out)
            self.assertEqual([row['ThreadId'] for row in db_tables['Thread']], [scheduled_tid])
            self.assertEqual(db_summary['stock_thread_rows'],
                             dict(omitted_thread_rows=1, unscheduled_threads_with_records=0))
            self.assertEqual({row['SyscallId'] for row in db_tables['Syscall']},
                             {unknown_id, known_id, occam.syscall_schema_id(0x99)})
            self.assertEqual([row['SyscallId'] for row in db_tables['SyscallBar']], [known_id, unknown_id])
            self.assertEqual(db_summary['stock_syscall_ids'],
                             dict(unknown_syscall_id=unknown_id, fallback_nids=[dict(nid=missing_nid, intervals=1)]))
            self.assertEqual([row['FiberName'] for row in db_tables['Fiber']], [''])
            fiber_obj, = [row for row in db_tables['ScheduledObject'] if row['ObjectTypeId'] == 4]
            self.assertEqual(fiber_obj['ObjectName'], '')
            self.assertEqual(len(db_tables['UltBar']), 1)

            xml_root = ElementTree.parse(xml_out).getroot()
            self.assertIsNotNone(xml_root.find('.//Fiber/FiberBars/FiberBar'))
            self.assertIsNone(xml_root.find('.//Thread/FiberBars/FiberBar'))
            self.assertIsNone(xml_root.find('.//UltBar'))
            self.assertIsNotNone(xml_root.find('.//Ult'))
            self.assertEqual([node.get('FiberName') for node in xml_root.iter('Fiber')], [''])
            self.assertEqual(xml_summary['xml_stock_context_bars'], {'omitted_ult_bars': 1})
            self.assertEqual(xml_summary['stock_thread_rows'], db_summary['stock_thread_rows'])
            self.assertEqual(xml_summary['stock_syscall_ids'], db_summary['stock_syscall_ids'])

            # Explicit legacy --stock-* / --xml-stock-* flags stay accepted as aliases.
            alias_xml = root / 'alias.xml'
            with redirect_stdout(io.StringIO()):
                occam.main([str(rzr), '--syscall-catalog', str(stock_catalog), '--stock-syscall-ids',
                            '--stock-thread-rows', '--xml-stock-context-bars', '--xml', str(alias_xml)])
            self.assertEqual(alias_xml.read_bytes(), xml_out.read_bytes())

            # Partial catalogs without NID-zero Unknown still work by default,
            # while explicit --stock-syscall-ids continues to reject them.
            partial_catalog = root / 'partial-syscalls.db'
            occam.write_sqlite(dict(
                CpuCapture=[dict(CaptureId=1, ExportSchemaVersion=5)],
                Syscall=[dict(SyscallId=known_id, SyscallName='sceTouchPeek', ArgCount=3)],
            ), partial_catalog)
            partial_db = root / 'partial.db'
            with redirect_stdout(io.StringIO()):
                occam.main([str(rzr), '--syscall-catalog', str(partial_catalog), '--sqlite', str(partial_db)])
            self.assertEqual([row['SyscallId'] for row in occam.read_sqlite(partial_db)['SyscallBar']],
                             [known_id, occam.syscall_schema_id(missing_nid)])
            with self.assertRaisesRegex(ValueError, 'NID-zero Unknown'), redirect_stdout(io.StringIO()):
                occam.main([str(rzr), '--syscall-catalog', str(partial_catalog), '--stock-syscall-ids',
                            '--sqlite', str(root / 'bad.db')])

    def test_occam_defaults_pft_timing_to_sony_compliant_scalars_and_keeps_pft_measured(self):
        # Occam's SQLite/XML/CSV schemas store scalar integer clock ticks in
        # FunctionRecord (InclusiveTime, ExclusiveTime) rather than uncertainty
        # intervals. occam.py therefore defaults to estimated PFT clock
        # conversion unless --pft-cpu-hz or --pft-clock-markers is supplied,
        # never writes non-compliant interval ranges into Occam exports, and
        # intentionally does not expose a --measured interval export option.
        # Strict measured bounds remain the default in pft.py's JSON/JSONL.
        from contextlib import redirect_stderr, redirect_stdout
        import csv
        import hashlib
        import pft

        pid, tid, base = 0x10009, 0x40010003, 0x81000000
        image = Executable('app', 'app', 1, 1, ((base, bytes(16)),), ((base, 'work', 8),))
        config = dict(etmcr=0x10001000, mode=5, timestamp_period=0xffff, counter_period=0)
        scheduled = [dict(kind='scheduled', start_ticks=100, stop_ticks=200, core=0, priority=160)]
        raw_rzr = cpu_document(pid, 'Game', 90, 200, {tid: {2: scheduled}}, config, image, 1)
        digest = hashlib.sha256(raw_rzr).hexdigest()
        call_rows = [
            dict(kind='pft_metadata', version=1, format='rzr', capture_sha256=digest, segments=[0],
                 cpu_clock_source='ptm_timestamp_estimate'),
            dict(kind='call', call_id=1, pid=pid, tid=tid, parent_call_id=None, target=base, symbol='work', segment=0),
            # Include a pft.py-style bounded interval alongside the estimated
            # clock so we verify Occam emits scalar integer ticks and never
            # leaks list/interval objects into SQLite, XML, or CSV exports.
            dict(kind='return', call_id=1, function=base, cycles=12, exclusive_cycles=12, segment=0,
                 estimated_cpu_clock_hz=444_000_000, elapsed_pa_source='ptm_endpoint_bounds',
                 elapsed_pa_tick_range=[100, 120], elapsed_pa_entry_tick_range=[10, 20],
                 elapsed_pa_return_tick_range=[110, 130]),
        ]

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rzr = root / 'pft.rzr'
            rzr.write_bytes(raw_rzr)
            calls = root / 'calls.jsonl'
            calls.write_text('\n'.join(map(json.dumps, call_rows)) + '\n', encoding='utf-8')

            # Default occam.py SQLite, XML, and CSV exports all use estimated
            # scalar PA ticks without needing --pft-estimated-time.
            db_out, xml_out, csv_out = root / 'pft.db', root / 'pft.xml', root / 'rank.csv'
            with redirect_stdout(io.StringIO()):
                occam.main([str(rzr), '--pft-calls', str(calls), '--sqlite', str(db_out)])
            with redirect_stdout(io.StringIO()):
                occam.main([str(rzr), '--pft-calls', str(calls), '--xml', str(xml_out)])
            with redirect_stdout(io.StringIO()):
                occam.main([str(rzr), '--pft-calls', str(calls), '--rank-functions', 'inclusive-time',
                            '--report', str(csv_out)])

            for restored in (occam.read_sqlite(db_out), occam.read_xml(xml_out)):
                self.assertEqual(restored['CpuCapture'][0]['ExportSchemaVersion'], 8)
                self.assertIn('Estimated PFT clock', [row['Name'] for row in restored['WarningType']])
                self.assertEqual([row['WarningTypeId'] for row in restored['WarningType'][:4]], [1, 4, 6, 7])
                leaf, = [row for row in restored['FunctionRecord'] if row['ObjectTypeId'] == 6]
                self.assertEqual((leaf['InclusiveTime'], leaf['ExclusiveTime']), (9, 9))
                self.assertIs(type(leaf['InclusiveTime']), int)
                self.assertIs(type(leaf['ExclusiveTime']), int)
            with csv_out.open(newline='', encoding='utf-8') as stream:
                ranked = list(csv.DictReader(stream))
            self.assertEqual([(row['FunctionName'], row['InclusiveTime'], row['ExclusiveTime']) for row in ranked],
                             [('work', '9', '9')])

            # occam.py --pft-decoder passes --infer-clock by default, and omits
            # it when the caller selects --pft-cpu-hz or --pft-clock-markers.
            commands = []

            def fake_run(command, **_):
                commands.append(command)
                Path(command[command.index('--calls') + 1]).write_text(calls.read_text(encoding='utf-8'), encoding='utf-8')
                return SimpleNamespace(returncode=0, stdout='{}')

            with patch('occam.subprocess.run', side_effect=fake_run):
                for suffix, extra in (('default', []), ('hz', ['--pft-cpu-hz', '333000000']),
                                      ('markers', ['--pft-clock-markers'])):
                    with redirect_stdout(io.StringIO()):
                        occam.main([str(rzr), '--pft-decoder', str(root / 'ptm_decode'), *extra,
                                    '--sqlite', str(root / f'{suffix}.db')])
            self.assertIn('--infer-clock', commands[0])
            self.assertNotIn('--infer-clock', commands[1])
            self.assertNotIn('--infer-clock', commands[2])
            self.assertIn('--clock-markers', commands[2])

            # Non-schema-compliant --measured option must NOT exist in occam.py.
            stderr = io.StringIO()
            with redirect_stderr(stderr), self.assertRaises(SystemExit) as exited:
                occam.main([str(rzr), '--measured'])
            self.assertNotEqual(exited.exception.code, 0)
            self.assertIn('--measured', stderr.getvalue())

            # pft.py stays strictly measured by default (no implicit clock
            # inference or stock PA heuristic unless opted in on pft.py).
            measured_collector = Calls(io.StringIO())
            self.assertFalse(measured_collector.infer_clock)
            self.assertIsNone(measured_collector.stock_pa_clock)
            self.assertFalse(measured_collector.write_stock_pa)
            with patch.object(sys, 'argv', ['pft.py', str(rzr), '--decoder', str(root / 'ptm_decode')]), \
                    patch.object(pft, 'decode', return_value=dict(elements={'range': 1})) as mock_decode, \
                    redirect_stdout(io.StringIO()):
                pft.main()
            parsed_args = mock_decode.call_args.args[0]
            self.assertFalse(parsed_args.infer_clock)
            self.assertFalse(parsed_args.stock_pa_estimate)
            self.assertIsNone(parsed_args.stock_callgraph)

    def test_occam_defaults_static_exports_to_sony_stock_obj_addresses_and_dwarf_bounds(self):
        # Sony Occam's static SQLite/XML exports write section-relative symbol
        # addresses for relocatable ARM objects and min/max bounding sizes for
        # split DWARF-only functions in linked ELF/SELF images, while keeping
        # drilldown on exact file-declared addresses.
        from contextlib import redirect_stdout
        import importlib.util
        from pft import ELF_SYMBOL

        strings = b'\0first_arm\0later_thumb\0'
        labels = b'\0.text.first\0.text.later\0.strtab\0.symtab\0.shstrtab\0'
        elf_ident = b'\x7fELF\x01\x01\x01'.ljust(16, b'\0')
        code = bytes.fromhex('1eff2fe100207047')
        symbols = (bytes(ELF_SYMBOL.size)
                   + ELF_SYMBOL.pack(strings.index(b'first_arm'), 0, 4, 0x12, 0, 1)
                   + ELF_SYMBOL.pack(strings.index(b'later_thumb'), 1, 4, 0x12, 0, 2))
        name_offset = 52 + len(code)
        symbol_offset = name_offset + len(strings)
        label_offset = symbol_offset + len(symbols)
        section_offset = (label_offset + len(labels) + 3) & ~3
        header = struct.pack('<16sHHIIIIIHHHHHH', elf_ident, 1, 40, 1, 0, 0, section_offset,
                             0, 52, 0, 0, 40, 6, 5)
        sections = b'\0' * 40 + b''.join(struct.pack('<10I', *row) for row in (
            (labels.index(b'.text.first'), 1, 6, 0, 52, 4, 0, 0, 4, 0),
            (labels.index(b'.text.later'), 1, 6, 0x40, 56, 4, 0, 0, 2, 0),
            (labels.index(b'.strtab'), 3, 0, 0, name_offset, len(strings), 0, 0, 1, 0),
            (labels.index(b'.symtab'), 2, 0, 0, symbol_offset, len(symbols), 3, 1, 4, ELF_SYMBOL.size),
            (labels.index(b'.shstrtab'), 3, 0, 0, label_offset, len(labels), 0, 0, 1, 0),
        ))
        placed_obj = (header + code + strings + symbols + labels).ljust(section_offset, b'\0') + sections

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            obj_path, obj_db = root / 'placed.o', root / 'placed.db'
            obj_path.write_bytes(placed_obj)
            out = io.StringIO()
            with redirect_stdout(out):
                occam.main([str(obj_path), '--sqlite', str(obj_db), '--drilldown', 'later_thumb'])
            report = json.loads(out.getvalue())
            self.assertTrue(report['static_stock_obj_addresses'])
            self.assertEqual(report['function_drilldown']['function']['FunctionAddress'], 0x40)
            exported_fn, = occam.read_sqlite(obj_db)['Function']
            self.assertEqual((exported_fn['FunctionAddress'], exported_fn['FunctionName'], exported_fn['FunctionSize']),
                             (0, 'later_thumb', 4))

            if importlib.util.find_spec('elftools') is not None:
                base = 0x81000000
                elf_path, elf_db = root / 'split.elf', root / 'split.db'
                elf_header = struct.pack('<16sHHIIIIIHHHHHH', elf_ident, 2, 40, 1, base, 0, 0, 0, 52, 32, 0, 40, 0, 0)
                elf_path.write_bytes(elf_header)

                def split_dwarf_source(_path, source):
                    source.unbound[base] = {('split', ((base, base + 4), (base + 16, base + 20)))}
                    source.statements.extend([(base, 1, 'split.c'), (base + 16, 2, 'split.c')])
                    return []

                elf_out = io.StringIO()
                with patch('cpu_static.static_functions', side_effect=split_dwarf_source), redirect_stdout(elf_out):
                    occam.main([str(elf_path), '--sqlite', str(elf_db)])
                elf_report = json.loads(elf_out.getvalue())
                self.assertTrue(elf_report['static_stock_bounds'])
                bound_fn, = occam.read_sqlite(elf_db)['Function']
                self.assertEqual((bound_fn['FunctionAddress'], bound_fn['FunctionName'], bound_fn['FunctionSize']),
                                 (base, 'split', 20))

    def test_occam_defaults_to_schema_eight_with_counters_warnings_docs_and_stock_columns(self):
        from contextlib import redirect_stdout

        pid, tid, fiber_id, ult_id, base = 0x10006, 0x40010001, 0x20000001, 0x20000002, 0x81000000
        image = Executable('app.elf', 'app.elf', 1, 1, ((base, bytes(32)),), ((base, 'work', 8),))
        config = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1000)
        scheduled = [dict(kind='scheduled', start_ticks=100, stop_ticks=200, core=core, priority=64)
                     for core in range(3)]
        syscall = dict(kind='syscall', start_ticks=110, stop_ticks=120, entry_core=0, exit_core=0,
                       nid=0xff082df0, args=[1, 2, 3, 4], return_registers=[0, 0])
        fiber_run = dict(kind='fiber', pid=pid, tid=tid, object_id=fiber_id,
                         start_ticks=150, stop_ticks=160, start_incident=2, stop_incident=3)
        ult_run = dict(kind='ult', pid=pid, tid=tid, object_id=ult_id,
                       start_ticks=170, stop_ticks=180, start_incident=6, stop_incident=8)
        marker = dict(kind='user_marker', start_ticks=125, stop_ticks=145, cycle_delta_u32=62, depth=0,
                      name='frame_marker', counter_event_ids=[0x68, 0x10], counter_deltas_u32=[123, 45])
        raw_rzr = cpu_document(
            pid, 'NPXS10999', 90, 200,
            {tid: {2: scheduled, 3: [syscall], 4: [marker]}},
            config, image, 1,
            hits={base: 10},
            contexts={fiber_id: ('WorkerFiber', {10: [fiber_run]}), ult_id: ('WorkerUlt', {10: [ult_run]})},
            ult_names={ult_id: 'WorkerUlt'},
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rzr = root / 'schema8.rzr'
            rzr.write_bytes(raw_rzr)
            db_out, xml_out = root / 'schema8.db', root / 'schema8.xml'
            with redirect_stdout(io.StringIO()):
                occam.main([str(rzr), '--sqlite', str(db_out)])
            with redirect_stdout(io.StringIO()):
                occam.main([str(rzr), '--xml', str(xml_out)])

            db_tables = occam.read_sqlite(db_out)
            xml_tables = occam.read_xml(xml_out)
            self.assertEqual(db_tables['CpuCapture'][0]['ExportSchemaVersion'], 8)
            self.assertEqual(xml_tables['CpuCapture'][0]['ExportSchemaVersion'], 8)
            # Built-in 58-row ARM Cortex-A9 PerformanceCounter catalog.
            self.assertEqual(len(db_tables['PerformanceCounter']), 58)
            counters = {row['PerformanceCounterId']: row for row in db_tables['PerformanceCounter']}
            self.assertEqual(counters[0x68]['PerformanceCounterName'], 'Instructions executed')
            self.assertEqual(counters[0x68]['Precision'], 'Approximate')
            self.assertEqual(bool(counters[0x68]['IsCycleCount']), False)
            self.assertEqual(bool(counters[0x60]['IsCycleCount']), True)
            # Default warnings evaluated without --evaluate-warnings.
            self.assertEqual([row['WarningTypeId'] for row in db_tables['WarningType']], [1, 4, 6, 7])
            self.assertEqual([row['WarningTypeId'] for row in db_tables['Warning']], [1])
            # Documentation tables present; SQLite covers tables + all 13 views, XML covers emitted XML elements only.
            db_doc_tables = {row['TableName'] for row in db_tables['TableDocumentation']}
            xml_doc_tables = {row['TableName'] for row in xml_tables['TableDocumentation']}
            self.assertTrue(set(occam.VIEWS).issubset(db_doc_tables))
            self.assertTrue(set(occam.VIEWS).isdisjoint(xml_doc_tables))
            self.assertIn('UltBar', db_doc_tables)
            self.assertNotIn('UltBar', xml_doc_tables)
            self.assertGreater(len(db_tables['FieldDocumentation']), len(xml_tables['FieldDocumentation']))
            # Exact Sony Schema-8 SQLite column ordering and primary keys.
            expected_columns = {
                'CpuCapture': (['ExportSchemaVersion', 'CaptureTitle', 'ExecutablePath', 'SessionKey', 'CaptureId',
                                'CaptureFilePath', 'CaptureFileSize', 'CaptureFileCreationTime', 'CaptureAppVersion',
                                'ComputerName', 'UserName', 'PlatformName', 'CaptureLength', 'KernelProcessId',
                                'GameProcessId', 'ClockRate', 'CpuClockRate'], 'CaptureId'),
                'Frame': (['Start', 'Stop', 'FrameId', 'FrameTypeId'], 'FrameId'),
                'ThreadBar': (['Start', 'Stop', 'ThreadBarId', 'ProcessThreadId', 'CpuCoreId',
                               'StartThreadIncidentPriority', 'StartThreadIncidentId', 'StopThreadIncidentId'],
                              'ThreadBarId'),
                'FiberBar': (['Start', 'Stop', 'ProcessThreadId', 'StartFiberUltIncidentId',
                              'StopFiberUltIncidentId', 'FiberBarId', 'ProcessFiberId'], 'FiberBarId'),
                'UltBar': (['Start', 'Stop', 'ProcessThreadId', 'StartFiberUltIncidentId',
                            'StopFiberUltIncidentId', 'UltBarId', 'ProcessUltId'], 'UltBarId'),
                'SyscallBar': (['Start', 'Stop', 'SyscallBarId', 'ProcessThreadId', 'SyscallId', 'ReturnValue',
                                'ArgValue0', 'ArgValue1', 'ArgValue2', 'ArgValue3'], 'SyscallBarId'),
                'UserMarkerBar': (['Start', 'Stop', 'UserMarkerBarId', 'UserMarkerName', 'ScheduledObjectTypeId',
                                   'ScheduledObjectId', 'StackLevel', 'CycleCount'], 'UserMarkerBarId'),
            }
            with closing(sqlite3.connect(db_out)) as db:
                for table, (cols, pk) in expected_columns.items():
                    info = list(db.execute(f'PRAGMA table_info("{table}")'))
                    self.assertEqual([row[1] for row in info], cols, table)
                    self.assertEqual([row[1] for row in info if row[5]], [pk], table)
                views = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='view'")}
                self.assertEqual(views, set(occam.VIEWS))
            # Sony Schema-8 XML prolog and XSI root attributes.
            xml_text = xml_out.read_text(encoding='utf-8')
            self.assertTrue(xml_text.startswith('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'))
            self.assertIn(
                '<RazorExport xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
                'xsi:noNamespaceSchemaLocation="RazorExport.xsd">',
                xml_text,
            )


if __name__ == '__main__':
    unittest.main()
