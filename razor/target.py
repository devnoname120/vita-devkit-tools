#!/usr/bin/env python3
"""Control Sony's Razor modules in a debuggable GXM app on a DevKit."""
import argparse
from contextlib import contextmanager
import json
import math
from pathlib import Path, PurePosixPath
import struct
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'devkit'))
from dbgp import DBGP, DebugPort
from deci4p_client import Pipe
from pmon import read_pmon
from rzlv import JOB_SIZE, entries as gpu_live_entries
from sgx_capture import sections


# Discovered by the official PC client in each loaded module's text segment.
# the reference GPU analyzer 3.60.0.5: 101B1200 (HUD), 101B0D70 (Capture).
ABI = {
    'hud': ('SceRazorHud', bytes.fromhex('b0 be ba be fe be 77 be'), 1, 32, 16, 516),
    'capture': ('SceRazorCapture', bytes.fromhex('7e 0d 20 e1 7d 0a 20 e1 7e 0b 20 e1 7f 0e 20 e1'),
                2, 36, 20, 520),
}
HUD_MODES = ('uninitialized', 'none', 'trace', 'live', 'hud', 'invalid')
HUD_MODE_THUNK = bytes.fromhex('186808b101f0fdf808bd')
HUD_MODE_LOAD = bytes.fromhex('d0f8bc007047')
HUD_DISPLAY_STORE = bytes.fromhex('80f8d01700207047')
HUD_FRAMES_STORE = bytes.fromhex('0029c7bfc0f8181800204cf20100c8f208007047')
HUD_TRACE_SIZE_THUNK = bytes.fromhex('186810b101f0e9f808bd4ff44040c8f2080008bd')
HUD_TRACE_SIZE_CHECK = bytes.fromhex('2268022b039211d1d0f8680548b101a905f0c4fc0298')
HUD_TRACE_BUFFER_VIEW = bytes.fromhex('43682bb11b6a0b6043685b6a4b607047c1e900337047')
HUD_BUFFER_WIDGET_LINK = bytes.fromhex('d4f82c1108f08af9')
HUD_FRAMETIME_WIDGET_LINK = bytes.fromhex('d4f8241108f0a7f9')
HUD_BUFFER_HISTORY_APPEND = bytes.fromhex('01eb41012de9f04f2ded028b04468d0083b0')
HUD_BUFFER_NAMES = ('vdm', 'vertex', 'fragment', 'fragment_usse', 'parameter')
HUD_GPU_JOBS_LINK = bytes.fromhex('07f059ff04f5fb61054603f002fc2846c4f82051')
HUD_GPU_JOBS_SWAP = bytes.fromhex('d9f8a41c09f6a8434ff4801201f540310aeb8101d1f89c1cfaf7fcfdddf804c0'
                                  '08b1c9f8a8ccd9f8b03c13b10023c9f8ac3c')
HUD_GPU_JOBS_CAPACITY = 1 << 20
CPU_HUD_THREAD_EXPORT = bytes.fromhex('38b50c4605460af0cbfb221c294618bf01220af09dfb38bd')
CPU_HUD_ALL_EXPORT = bytes.fromhex('10b504460af0c0fb211c18bf01210af071fb002010bd')
CPU_HUD_FILTER_BODY = bytes.fromhex(
    '25680db1284670bd4ff44b700126fef776fa294603466422056080f82863013a9960197303f10803f9d1206070bd')
CPU_HUD_ALL_SETTER = bytes.fromhex('002380f8281303607047')
CPU_HUD_THREAD_SETTER = bytes.fromhex(
    'f0b4074606687eb1836899421cbf0446002303d111e0a568a9420fd001330834b342f8d1632b0fd807ebc'
    '6030020013699601a733e60f0bc7047002307ebc30300201a73f0bc70470c20c8f20100f2e7')
CPU_HUD_MAX_THREADS = 100
CPU_HUD_THREAD_RECORD = struct.Struct('<IB3x')
CPU_HUD_DEFAULT_OFFSET = 8 + CPU_HUD_MAX_THREADS * CPU_HUD_THREAD_RECORD.size
CPU_HUD_FILTER_SIZE = CPU_HUD_DEFAULT_OFFSET + 4
CPU_HUD_BUFFER_EXPORT = bytes.fromhex('08b500f0e3f908bd')
CPU_HUD_BUFFER_SETTER = bytes.fromhex(
    '41f2481370b4c8f2031302461878a0b99ab112f0070010d1b1f5406f11d341f24c1541f25014c8f20315'
    'c8f2031401262a6021601e7070bc70471620c8f20100f9e70c20c8f20100f5e7')
CPU_HUD_BUFFER_RELOCATIONS = ((0, 6, 3), (30, 38, 5), (34, 42, 4))
CPU_HUD_GRAPH_ACCESSORS = bytes.fromhex('03299dbf342303fb0100083000207047d830704700f58670')
CPU_HUD_GRAPH_LINKS = ((0x2110, bytes.fromhex('d4f8280102f080fe')),
                       (0x2152, bytes.fromhex('d4f8280102f061fe')),
                       (0x21a2, bytes.fromhex('d4f8280102f02ffe')))
USER_WRITABLE_BLOCKS = {0x09404060, 0x09408060, 0x0C200860, 0x0C20D060, 0x0C208060,
                        0x0C50D060, 0x0C80D060, 0x0D808060, 0x0CA0D060, 0x0CA08060,
                        0x0CF0D060, 0x0CF08060, 0x0E20D060, 0x0E208060}
CAPTURE_ACTIVE_THUNK = bytes.fromhex('08402de9920700eb000090e20100a0130880bde8')
CPU_CAPTURE_ACTIVE_GETTER = bytes.fromhex('186a00f001007047')


def thumb_state_pointer(code, register=3):
    first, second, high_first, high_second = struct.unpack('<4H', code)
    if (first & 0xfbf0, high_first & 0xfbf0, second & 0x8f00, high_second & 0x8f00) != (
            0xf240, 0xf2c0, register << 8, register << 8):
        raise ValueError('Unrecognized Razor HUD state-pointer instructions')
    def immediate(high, low):
        return (high & 15) << 12 | (high & 0x400) << 1 | (low & 0x7000) >> 4 | low & 255

    return immediate(first, second) | immediate(high_first, high_second) << 16


class Debugger(DebugPort):
    """The native Razor control blocks in a debuggable process."""

    @contextmanager
    def stopped(self):
        self.attach()
        resume = False
        try:
            resume = self.suspend()
            yield resume
        finally:
            original = sys.exc_info()[1]
            try:
                self.detach(resume)
            except (OSError, ValueError) as error:
                message = f'DBGP cleanup failed ({error})'
                if original is None:
                    raise ValueError(message) from error
                print(f'razor: {message}', file=sys.stderr)

    def segments(self, name):
        for module, segments in self.modules():
            if module == name.encode('ascii'):
                return segments
        raise ValueError(f'{name} is not loaded in PID {self.pid:#x}')

    def control_pointer(self, module, segments, signature):
        for flags, base, size in segments:
            if not flags & 1:
                continue
            suffix = b''
            for offset in range(0, size, 0x4000):
                chunk = suffix + self.read(base + offset, min(0x4000, size - offset))
                pos = chunk.find(signature)
                if pos >= 0 and pos + len(signature) + 4 <= len(chunk):
                    return struct.unpack_from('<I', chunk, pos + len(signature))[0]
                suffix = chunk[-(len(signature) + 3):]
        raise ValueError(f'{module} control signature was not found')

    def control(self, kind):
        module, signature, version, length, field, command_size = ABI[kind]
        segments = self.segments(module)
        pointer = self.control_pointer(module, segments, signature)
        if pointer & 3 or not in_segment(segments, pointer, length, 2):
            raise ValueError(f'{module} descriptor points outside its data segments')
        descriptor = self.read(pointer, length)
        if struct.unpack_from('<II', descriptor) != (version, length):
            raise ValueError(f'{module} control block is uninitialized or incompatible')
        command, size = struct.unpack_from('<II', descriptor, field)
        if size != command_size or command & 3 or not in_segment(segments, command, size, 2):
            raise ValueError(f'{module} command buffer falls outside its data segments')
        return command, size

    def trigger(self, kind, flags, path=None):
        address, size = self.control(kind)
        if struct.unpack('<I', self.read(address, 4))[0]:
            raise ValueError(f'Sony Razor {kind} still has a pending command')
        header = struct.pack('<I', flags) + (bytes(4) if kind == 'capture' else b'')
        path_bytes = path.encode('ascii') if path else b''
        if len(header) + len(path_bytes) + 1 > size:
            raise ValueError('Sony Razor path is too long')
        self.write(address, (header + path_bytes).ljust(size, b'\0'))

    def capture_in_progress(self):
        segments = self.segments('SceRazorCapture')
        text, extent = min((base, extent) for flags, base, extent in segments if flags & 1)
        if (extent < 0x213c
                or self.read(text + 0x2d8, len(CAPTURE_ACTIVE_THUNK)) != CAPTURE_ACTIVE_THUNK):
            raise ValueError('Unsupported native Razor capture status export')
        first, second, load, ret = struct.unpack('<4I', self.read(text + 0x212c, 16))
        if (first & 0xfff0f000, second & 0xfff0f000, load, ret) != (0xe3003000, 0xe3403000,
                                                                  0xe5d30000, 0xe12fff1e):
            raise ValueError('Unsupported native Razor capture state reader')
        low = (first >> 4 & 0xf000) | (first & 0xfff)
        high = (second >> 4 & 0xf000) | (second & 0xfff)
        address = low | high << 16
        if not in_segment(segments, address, 1, 2):
            raise ValueError('Native Razor capture-active flag is outside its data segments')
        return bool(self.read(address, 1)[0])

    def cpu_capture_in_progress(self):
        segments = self.segments('ScePerf')
        text, extent = min((base, size) for flags, base, size in segments if flags & 1)
        if extent < 0x147c + 8 + len(CPU_CAPTURE_ACTIVE_GETTER):
            raise ValueError('Native ScePerf text segment is too short')
        code = self.read(text + 0x147c, 8 + len(CPU_CAPTURE_ACTIVE_GETTER))
        if code[8:] != CPU_CAPTURE_ACTIVE_GETTER:
            raise ValueError('Unsupported native ScePerf CPU capture getter')
        address = thumb_state_pointer(code[:8]) + 32
        if address & 3 or not in_segment(segments, address, 4, 2):
            raise ValueError('Native CPU capture-active flag is outside ScePerf data segments')
        flags, = struct.unpack('<I', self.read(address, 4))
        return bool(flags & 1)

    def _hud_state(self, export, thunk, minimum_text_size):
        # The native 3.65 export's MOVW/MOVT pair carries the relocated
        # address of g_hud_state. Match the code before following it.
        segments = self.segments('SceRazorHud')
        text, extent = min((base, extent) for flags, base, extent in segments if flags & 1)
        if extent < minimum_text_size:
            raise ValueError('Native Razor HUD text segment is too short')
        code = self.read(text + export, 10 + len(thunk))
        if code[:2] != b'\x08\xb5' or code[10:] != thunk:
            raise ValueError(f'Unsupported native Razor HUD export at text+{export:#x}')
        pointer = thumb_state_pointer(code[2:10])
        if pointer & 3 or not in_segment(segments, pointer, 4, 2):
            raise ValueError('Native Razor HUD state pointer is outside its data segments')
        state, = struct.unpack('<I', self.read(pointer, 4))
        if state & 3 or state + 0x81c > 1 << 32:
            raise ValueError('Invalid native Razor HUD state address')
        return text, state

    def hud_settings(self, *, display=None, frames=None):
        text, state = self._hud_state(0x1224, HUD_MODE_THUNK, 0x324c + len(HUD_FRAMES_STORE))
        if self.read(text + 0x2430, len(HUD_MODE_LOAD)) != HUD_MODE_LOAD:
            raise ValueError('Unsupported native Razor HUD mode getter')
        if not state:
            if display is not None or frames is not None:
                raise ValueError('The native Razor HUD has not initialized')
            return dict(mode=0, name=HUD_MODES[0], display=None, display_frames=None)
        mode, = struct.unpack('<I', self.read(state + 0xbc, 4))
        if mode >= len(HUD_MODES):
            raise ValueError(f'Unknown native Razor GPU performance mode {mode}')
        if self.read(text + 0x3244, len(HUD_DISPLAY_STORE)) != HUD_DISPLAY_STORE:
            raise ValueError('Unsupported native Razor HUD display setter')
        if self.read(text + 0x324c, len(HUD_FRAMES_STORE)) != HUD_FRAMES_STORE:
            raise ValueError('Unsupported native Razor HUD frame-count setter')
        if display is not None:
            self.write(state + 0x7d0, bytes([display]))
        if frames is not None:
            self.write(state + 0x818, struct.pack('<I', frames))
        enabled, = self.read(state + 0x7d0, 1)
        count, = struct.unpack('<I', self.read(state + 0x818, 4))
        return dict(mode=mode, name=HUD_MODES[mode], display=bool(enabled), display_frames=count)

    def cpu_hud_threads(self, *, all_enabled=None, thread=None, enabled=None):
        segments = self.segments('SceRazorHud')
        text, extent = min((base, extent) for flags, base, extent in segments if flags & 1)
        signatures = ((0x1554, CPU_HUD_THREAD_EXPORT), (0x156c, CPU_HUD_ALL_EXPORT),
                      (0xbc60, CPU_HUD_ALL_SETTER), (0xbca4, CPU_HUD_THREAD_SETTER),
                      (0xbcfe, CPU_HUD_FILTER_BODY))
        if any(offset + len(body) > extent or self.read(text + offset, len(body)) != body
               for offset, body in signatures) or self.read(text + 0xbcf4, 2) != b'\x70\xb5':
            raise ValueError('Unsupported native Razor CPU HUD thread filter')
        pointer = thumb_state_pointer(self.read(text + 0xbcf6, 8), register=4)
        if pointer & 3 or not in_segment(segments, pointer, 4, 2):
            raise ValueError('Native Razor CPU HUD filter pointer is outside its data segments')
        table, = struct.unpack('<I', self.read(pointer, 4))
        if not table:
            if all_enabled is not None or thread is not None:
                raise ValueError('Initialize the CPU HUD filter in the title before changing it')
            return dict(initialized=False, default_enabled=None, overrides=[], limit=CPU_HUD_MAX_THREADS)
        if table & 3 or table + CPU_HUD_FILTER_SIZE > 1 << 32:
            raise ValueError('Invalid native Razor CPU HUD filter address')
        state = bytearray(self.read(table, CPU_HUD_FILTER_SIZE))
        count, = struct.unpack_from('<I', state)
        default = state[CPU_HUD_DEFAULT_OFFSET]
        entry_end = 8 + count * CPU_HUD_THREAD_RECORD.size
        if count > CPU_HUD_MAX_THREADS or default not in (0, 1):
            raise ValueError('Invalid native Razor CPU HUD filter metadata')
        overrides = dict(CPU_HUD_THREAD_RECORD.iter_unpack(state[8:entry_end]))
        if len(overrides) != count or any(value not in (0, 1) for value in overrides.values()):
            raise ValueError('Invalid native Razor CPU HUD thread override')
        if all_enabled is not None or thread is not None:
            before = bytes(state)
            if all_enabled is not None:
                struct.pack_into('<I', state, 0, 0)
                state[CPU_HUD_DEFAULT_OFFSET] = default = int(all_enabled)
                overrides.clear()
            else:
                if thread not in self.threads():
                    raise ValueError(f'Thread {thread:#x} does not belong to the attached process')
                if thread in overrides:
                    offset = 8 + tuple(overrides).index(thread) * CPU_HUD_THREAD_RECORD.size
                elif count < CPU_HUD_MAX_THREADS:
                    offset = entry_end
                    struct.pack_into('<I', state, 0, count + 1)
                    struct.pack_into('<I', state, offset, thread)
                else:
                    raise ValueError('The native Razor CPU HUD thread filter is full (0x8001000c)')
                state[offset + 4] = overrides[thread] = int(enabled)
            if state != before:
                self.write(table, bytes(state))
                if bytes(state) != self.read(table, CPU_HUD_FILTER_SIZE):
                    raise ValueError('Native Razor CPU HUD filter readback differs from the update')
        return dict(initialized=True, default_enabled=bool(default), limit=CPU_HUD_MAX_THREADS,
                    overrides=[dict(tid=tid, enabled=bool(value)) for tid, value in overrides.items()])

    def cpu_hud_marker_buffer(self, *, configure=None):
        segments = self.segments('SceRazorHud')
        text, extent = min((base, extent) for flags, base, extent in segments if flags & 1)
        if (extent < 0x1950 + len(CPU_HUD_BUFFER_SETTER)
                or self.read(text + 0x1584, len(CPU_HUD_BUFFER_EXPORT)) != CPU_HUD_BUFFER_EXPORT):
            raise ValueError('Unsupported native Razor CPU HUD marker-buffer export')
        code = bytearray(self.read(text + 0x1950, len(CPU_HUD_BUFFER_SETTER)))
        addresses = []
        for low, high, register in CPU_HUD_BUFFER_RELOCATIONS:
            addresses.append(thumb_state_pointer(code[low:low + 4] + code[high:high + 4], register=register))
            code[low:low + 4] = CPU_HUD_BUFFER_SETTER[low:low + 4]
            code[high:high + 4] = CPU_HUD_BUFFER_SETTER[high:high + 4]
        address, buffer_word, size_word = addresses
        if (code != CPU_HUD_BUFFER_SETTER or address & 3 or buffer_word != address + 4
                or size_word != address + 8 or not in_segment(segments, address, 12, 2)):
            raise ValueError('Unsupported native Razor CPU HUD marker-buffer state')
        state = bytearray(self.read(address, 12))
        registered, buffer, size = struct.unpack('<B3xII', state)
        if configure is not None:
            if registered:
                raise ValueError('The native CPU HUD marker buffer is already registered (0x80010016)')
            buffer, size = configure
            if not 0 < buffer < 1 << 32 or buffer & 7 or buffer + size > 1 << 32:
                raise ValueError('The title buffer must have an aligned 32-bit address (0x80010016)')
            if size < 0xc00:
                raise ValueError('The native CPU HUD marker buffer needs at least 3072 bytes (0x8001000c)')
            if buffer < address + 12 and address < buffer + size:
                raise ValueError('The title buffer overlaps the native CPU HUD registration')
            writable = any(in_segment(spans, buffer, size, 2) for _, spans in self.modules())
            if not writable:
                writable = any(block['type'] in USER_WRITABLE_BLOCKS and block['base'] <= buffer
                               and buffer + size <= block['base'] + block['mapped_size']
                               for block in self.memory_blocks())
            if not writable:
                raise ValueError('The title buffer must fit within a writable process mapping')
            struct.pack_into('<II', state, 4, buffer, size)
            state[0] = registered = 1
            self.write(address, bytes(state))
            if self.read(address, len(state)) != state:
                raise ValueError('CPU HUD marker-buffer registration readback differs from the update')
        if not registered:
            return dict(registered=False, address=None, bytes=None)
        if (registered != 1 or not buffer or buffer & 7 or size < 0xc00 or buffer + size > 1 << 32):
            raise ValueError('Invalid native Razor CPU HUD marker-buffer configuration')
        return dict(registered=True, address=buffer, bytes=size)

    def trace_ring_size(self):
        text, state = self._hud_state(0x1514, HUD_TRACE_SIZE_THUNK, 0x80a4 + len(HUD_TRACE_BUFFER_VIEW))
        if (self.read(text + 0x26fe, 4) != b'\xd0\xf8\xbc\x30'
                or self.read(text + 0x2708, len(HUD_TRACE_SIZE_CHECK)) != HUD_TRACE_SIZE_CHECK
                or self.read(text + 0x80a4, len(HUD_TRACE_BUFFER_VIEW)) != HUD_TRACE_BUFFER_VIEW):
            raise ValueError('Unsupported native Razor trace capacity getter')
        if not state:
            raise ValueError('The native Razor HUD has not initialized (0x8008c000)')
        mode, = struct.unpack('<I', self.read(state + 0xbc, 4))
        if mode != 2:
            raise ValueError('The native Razor HUD is outside trace mode (0x8008c002)')
        trace, = struct.unpack('<I', self.read(state + 0x568, 4))
        if not trace:
            raise ValueError('The native Razor trace ring is unavailable (0x8008c005)')
        if trace & 3 or trace + 8 > 1 << 32:
            raise ValueError('Invalid native Razor trace state address')
        descriptor, = struct.unpack('<I', self.read(trace + 4, 4))
        if not descriptor:
            return 0
        if descriptor & 3 or descriptor + 0x28 > 1 << 32:
            raise ValueError('Invalid native Razor trace ring descriptor')
        size, = struct.unpack('<i', self.read(descriptor + 0x24, 4))
        if size < 0:
            raise ValueError(f'Invalid native Razor trace ring capacity {size}')
        return size

    def _hud_graph(self, state_offset, link_offset, link_code, names):
        text, state = self._hud_state(0x1224, HUD_MODE_THUNK,
                                      0x3ebc + len(HUD_BUFFER_HISTORY_APPEND))
        if (self.read(text + 0x2430, len(HUD_MODE_LOAD)) != HUD_MODE_LOAD
                or self.read(text + link_offset, len(link_code)) != link_code
                or self.read(text + 0x3ebc, len(HUD_BUFFER_HISTORY_APPEND)) != HUD_BUFFER_HISTORY_APPEND):
            raise ValueError('Unsupported native Razor HUD graph')
        if not state or self.read(state + 0xbc, 4) != struct.pack('<I', 4):
            raise ValueError('The native Razor HUD is outside HUD mode')
        widget, = struct.unpack('<I', self.read(state + state_offset, 4))
        if not widget:
            raise ValueError('The native Razor HUD graph has not initialized')
        retained, series = self._read_hud_graph(widget, names)
        return widget, retained, series

    def _read_hud_graph(self, widget, names):
        if widget & 3 or widget + 0x30 > 1 << 32:
            raise ValueError('Invalid native Razor HUD graph address')
        table, _, channels, retained = struct.unpack('<4I', self.read(widget + 0x20, 16))
        if channels != len(names) or not 0 < retained <= 120:
            raise ValueError('Invalid native Razor HUD graph dimensions')
        if not table or table & 3 or table + channels * 12 > 1 << 32:
            raise ValueError('Invalid native Razor HUD graph table')
        series = {}
        entries = struct.iter_unpack('<3I', self.read(table, channels * 12))
        for name, (buffer, start, count) in zip(names, entries):
            if (start >= retained or count > retained or not buffer or buffer & 3
                    or buffer + retained * 4 > 1 << 32):
                raise ValueError(f'Invalid native Razor {name} graph history')
            values = ()
            if count:
                values = struct.unpack(f'<{retained}f', self.read(buffer, retained * 4))
            samples = (values[(start + i) % retained] for i in range(count))
            series[name] = [value if math.isfinite(value) else None for value in samples]
        return retained, series

    def hud_buffer_history(self):
        widget, retained, graph = self._hud_graph(0x12c, 0x1f74, HUD_BUFFER_WIDGET_LINK, HUD_BUFFER_NAMES)
        totals = self.read(widget + 0x34, 20 * len(HUD_BUFFER_NAMES))
        series = {}
        for name, (capacity, used, splits, updates, _) in zip(HUD_BUFFER_NAMES, struct.iter_unpack('<4If', totals)):
            metadata = dict(capacity=capacity or None, used=used, updates=updates, percent=graph[name])
            if name != 'parameter':
                metadata.update(units='bytes', scene_splits=splits)
            series[name] = metadata
        return dict(scope='native_hud_widget', history_limit=retained, buffers=series)

    def hud_frametime_history(self):
        _, retained, series = self._hud_graph(0x124, 0x1f3a, HUD_FRAMETIME_WIDGET_LINK,
                                             ('vertex_ms', 'fragment_ms', 'frame_ms'))
        return dict(scope='native_hud_widget', history_limit=retained, **series)

    def hud_gpu_jobs(self):
        text, state = self._hud_state(0x1224, HUD_MODE_THUNK, 0x66ec + len(HUD_GPU_JOBS_SWAP))
        signatures = ((0x2430, HUD_MODE_LOAD), (0x2346, HUD_GPU_JOBS_LINK), (0x66ec, HUD_GPU_JOBS_SWAP))
        if any(self.read(text + offset, len(code)) != code for offset, code in signatures):
            raise ValueError('Unsupported native Razor HUD GPU Jobs widget')
        if not state or self.read(state + 0xbc, 4) != struct.pack('<I', 4):
            raise ValueError('The native Razor HUD is outside HUD mode')
        display_flags, = struct.unpack('<I', self.read(state + 0x90, 4))
        if not display_flags & 0x10:
            raise ValueError('The native GPU HUD is disabled')
        widget, = struct.unpack('<I', self.read(state + 0x120, 4))
        if not widget or widget & 3 or widget + 0xc0cd0 > 1 << 32:
            raise ValueError('The native GPU Jobs widget has not initialized')
        cores, firmware = struct.unpack('<II', self.read(widget + 0xc0c70, 8))
        result = self.read(widget + 0xc0c9c, 52)
        first, second, index = struct.unpack_from('<III', result)
        data, count, overflow, capacity, start, end, group, _ = struct.unpack_from('<IIIIQQII', result, 12)
        if (cores not in (1, 4) or firmware not in (0, 1, 4) or index not in (0, 1) or first == second
                or not all(base and not base & 7 and base + HUD_GPU_JOBS_CAPACITY <= 1 << 32
                           for base in (first, second))
                or data not in (0, first, second) or capacity > HUD_GPU_JOBS_CAPACITY or count * 8 > capacity
                or count and not data or start > end or group > 3):
            raise ValueError('Invalid native Razor HUD GPU Jobs buffer')
        # The widget swaps between two bounded native buffers. In this layout
        # each completed entry is at most the 72-byte SceRazorGpuLiveEntryJob.
        length = min(capacity, count * JOB_SIZE)
        raw = b''.join(self.read(data + pos, min(0x4000, length - pos)) for pos in range(0, length, 0x4000))
        rows = gpu_live_entries(raw, count, padded_buffer=True)
        return dict(scope='native_hud_job_source', vertex_lanes=cores, fragment_lanes=cores,
                    firmware_lanes=firmware, buffer_bytes=capacity, entries_count=count, overflow_count=overflow,
                    start_us=start, end_us=end, group=group, entries=rows)

    def cpu_hud_history(self):
        text, state = self._hud_state(0x1224, HUD_MODE_THUNK, 0x4e08 + len(CPU_HUD_GRAPH_ACCESSORS))
        signatures = (*CPU_HUD_GRAPH_LINKS, (0x2430, HUD_MODE_LOAD),
                      (0x4e08, CPU_HUD_GRAPH_ACCESSORS), (0x3ebc, HUD_BUFFER_HISTORY_APPEND))
        if any(self.read(text + offset, len(code)) != code for offset, code in signatures):
            raise ValueError('Unsupported native Razor CPU HUD graphs')
        if not state or self.read(state + 0xbc, 4) != struct.pack('<I', 4):
            raise ValueError('The native Razor HUD is outside HUD mode')
        widget, = struct.unpack('<I', self.read(state + 0x128, 4))
        if not widget or widget & 3 or widget + 336 > 1 << 32:
            raise ValueError('The native Razor CPU HUD metrics have not initialized')
        fields = ('user', 'system', 'idle', 'capacity')
        cores = []
        limits = set()
        for core in range(4):
            retained, series = self._read_hud_graph(widget + 8 + 52 * core, fields)
            limits.add(retained)
            cores.append(dict(core=core, **series))
        retained, total = self._read_hud_graph(widget + 216, fields)
        limits.add(retained)
        retained, framerate = self._read_hud_graph(widget + 268, ('fps', 'reference_fps'))
        limits.add(retained)
        if len(limits) != 1:
            raise ValueError('Native Razor CPU HUD graph capacities disagree')
        return dict(scope='native_cpu_hud_widgets', history_limit=retained, utilization_units='fraction',
                    cores=cores, total=total, framerate=framerate)


def in_segment(segments, address, size, flag):
    return any(flags & flag and base <= address and address + size <= base + extent
               for flags, base, extent in segments)


def relative_output_path(name, suffix, *, allow_utf8=False):
    relative = PurePosixPath(name)
    if allow_utf8:
        allowed = name.isprintable() and '\\' not in name and ':' not in name
        description = 'containing printable filename characters and forward slashes'
    else:
        allowed = all(c.isascii() and (c.isalnum() or c in '-_./') for c in name)
        description = 'containing only letters, numbers, -_. and /'
    if relative.is_absolute() or '..' in relative.parts or relative.suffix != suffix or not allowed:
        raise ValueError(f'Expected a relative {suffix} path {description}')
    return relative


def output_path(root, name, suffix, *, allow_utf8=False):
    relative = relative_output_path(name, suffix, allow_utf8=allow_utf8)
    output = (root / relative).resolve()
    if root not in output.parents:
        raise ValueError('Output path escapes host0')
    return output, f'host0:/{relative}'


def capture_output(root, name, suffix):
    device, colon, path = name.partition(':')
    if colon:
        if not (device.isascii() and device.isalnum() and device[0].isalpha() and device[-1].isdigit()):
            raise ValueError('Expected a Vita device such as ux0: before the capture path')
        name = path.removeprefix('/')
        if device.casefold() != 'host0':
            relative = relative_output_path(name, suffix)
            return None, f'{device}:/{relative}'
    if root is None:
        raise ValueError('--host0 must identify the directory served by the debug host')
    return output_path(root, name, suffix)


def settings(group, rate, size, output, frame=None, filename_count=0):
    lines = ['TRACE=1', f'TRACE_METRICS_GROUP={group}', f'TRACE_RATE={rate}', f'TRACE_SIZE={size}',
             f'TRACE_FILENAME_COUNT_LEN={filename_count}', f'TRACE_FILENAME={output}']
    if frame is not None:
        lines.append(f'TRACE_STOP={frame}')
    return '\n'.join(lines) + '\n'


def write_settings(root, name, contents):
    config = root / name
    config.parent.mkdir(parents=True, exist_ok=True)
    if root != config.parent.resolve() and root not in config.parent.resolve().parents:
        raise ValueError('Settings directory escapes host0')
    with config.open('x', encoding='ascii', newline='\n') as stream:
        stream.write(contents)
    return config


def configure_report(root, formats, prefix):
    keys = {'txt': 'TTY', 'csv': 'CSVTTY', 'xml': 'XMLTTY'}
    lines = ['ENABLE=1', 'HUD=0', 'TRACE=0', 'LIVE=0']
    lines.extend(f'{key}={int(kind in formats)}' for kind, key in keys.items())
    lines.append(f'FILE={int(prefix is not None)}')
    if prefix is not None:
        outputs = [output_path(root, f'{prefix}.{kind}', f'.{kind}') for kind in formats]
        for output, target in outputs:
            if len(target) >= 1024:
                raise ValueError('The performance report filename is too long')
            if output.exists():
                raise ValueError(f'Performance report already exists at {output}')
        for output, _ in outputs:
            output.parent.mkdir(parents=True, exist_ok=True)
        # SceRazorHud supplies the host0 prefix when it opens a report.
        lines.append(f'FILENAME={outputs[0][1].removeprefix("host0:/")[:-4]}')
    return write_settings(root, 'hud_settings.ini', '\n'.join(lines) + '\n')


def configure_hud(root, options):
    fields = [('ENABLE', options.enable), ('TRACE', 0), ('LIVE', 0), ('HUD', options.hud),
              ('GPU_HUD', options.gpu_hud), ('CPU_HUD', options.cpu_hud), ('HUD_CORES', options.cores),
              ('HUD_FIRMWARE', options.firmware), ('HUD_DISPLAY_FRAMES', options.frames),
              ('HUD_SCENE_COLOR_MODE', options.scene_colors)]
    return write_settings(root, 'hud_settings.ini', ''.join(f'{key}={value}\n' for key, value in fields
                                                             if value is not None))


def wait_for_capture(path, timeout):
    deadline = time.monotonic() + timeout
    previous = None
    while time.monotonic() < deadline:
        try:
            info = path.stat()
            current = info.st_size, info.st_mtime_ns
            if current == previous:
                data = path.read_bytes()
                if path.suffix.lower() == '.pmon':
                    _, info, _ = read_pmon(data)
                    if info['version'] == 0x10002 or info['footer_ended']:
                        return
                else:
                    # Sony's SGX stream ends on record 0x001a2b07.
                    last = None
                    for _, last, _ in sections(data):
                        pass
                    if last is not None and last & 0xffffff == 0x1a2b07:
                        return
            previous = current
        except (FileNotFoundError, ValueError):
            pass
        time.sleep(0.25)
    raise TimeoutError(f'No complete capture appeared at {path} within {timeout:g} seconds')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', '--control', dest='socket', type=Path, help='deci4p_host control socket')
    parser.add_argument('--pid', type=lambda value: int(value, 0), help='explicit debuggable game process')
    parser.add_argument('--host0', type=Path, help='directory served by the same host')
    sub = parser.add_subparsers(dest='action', required=True)
    for action in ('configure', 'start'):
        cmd = sub.add_parser(action)
        cmd.add_argument('output', help='fresh .pmon path relative to host0 or an explicit Vita device path')
        cmd.add_argument('--group', type=int, choices=range(54), default=0, metavar='0..53')
        cmd.add_argument('--rate', choices=('low', 'medium', 'high'), default='low')
        cmd.add_argument('--size', choices=('low', 'medium', 'high'), default='low')
        if action == 'configure':
            cmd.add_argument('--frame', type=int, required=True, help='HUD frame at which to save')
            cmd.add_argument('--filename-count', type=int, choices=range(17), default=0, metavar='0..16',
                             help='pad the native capture counter to this many digits')
    for action in ('stop', 'capture'):
        cmd = sub.add_parser(action)
        cmd.add_argument('output', nargs='?' if action == 'stop' else None,
                         help='capture path relative to host0 or an explicit Vita device path')
        cmd.add_argument('--wait', type=float, help='seconds to wait for a complete host0 file (default: 30)')
    sub.add_parser('cancel')
    sub.add_parser('inspect')
    report = sub.add_parser('configure-report', help='stage native HUD performance reports before launch')
    report.add_argument('prefix', nargs='?', help='file prefix under host0, or omit to send the report to TTY')
    report.add_argument('--format', choices=('txt', 'csv', 'xml'), action='append',
                        help='enable a report format, repeat for more than one (default: txt)')
    hud = sub.add_parser('configure-hud', help='stage the native HUD overlay settings before launch')
    hud.add_argument('--enable', type=int, choices=(0, 1), default=1, help='enable all Razor HUD features')
    hud.add_argument('--hud', type=int, choices=(0, 1), default=1, help='enable CPU and GPU overlays together')
    hud.add_argument('--gpu-hud', type=int, choices=(0, 1), help='select the GPU overlay independently')
    hud.add_argument('--cpu-hud', type=int, choices=(0, 1), help='select the CPU overlay independently')
    hud.add_argument('--cores', type=int, choices=(1, 4), help='vertex and fragment core lanes')
    hud.add_argument('--firmware', type=int, choices=(0, 1, 4), help='firmware activity lanes')
    hud.add_argument('--frames', type=int, help='frames to display in the overlay')
    hud.add_argument('--scene-colors', type=int, choices=(0, 1), help='color jobs by phase or scene index')
    live = sub.add_parser('configure-live', help='stage the native background live-metrics mode before launch')
    live.add_argument('--group', type=int, choices=range(4), default=1, help='select a native live-metrics group')
    sub.add_parser('capture-status', help='read the native active GPU frame capture flag')
    sub.add_parser('cpu-capture-status', help='read the title-visible sceRazorCpuIsCapturing flag')
    sub.add_parser('hud-info', help='read the native performance mode and HUD display state')
    sub.add_parser('trace-ring-size', help='read the native active GPU trace ring capacity in bytes')
    sub.add_parser('hud-buffer-history', help='read the GPU Buffers widget history in HUD mode')
    sub.add_parser('hud-frametime-history', help='read the GPU Frametime widget history in HUD mode')
    sub.add_parser('hud-gpu-jobs', help='read the current native GPU Jobs widget source in HUD mode')
    display = sub.add_parser('hud-display', help='set the native HUD display enabled flag')
    display.add_argument('enable', choices=('on', 'off'))
    frames = sub.add_parser('hud-frames', help='set the native HUD display frame count')
    frames.add_argument('count', type=int)
    cpu_threads = sub.add_parser('hud-cpu-threads', help='inspect or change native CPU HUD thread visibility')
    visibility = cpu_threads.add_mutually_exclusive_group()
    visibility.add_argument('--all', dest='all_threads', choices=('on', 'off'),
                            help='set the default and clear the thread overrides')
    visibility.add_argument('--thread', nargs=2, metavar=('TID', 'on/off'),
                            help='override visibility for one thread')
    cpu_buffer = sub.add_parser('hud-cpu-marker-buffer', help='inspect or register a caller-owned CPU HUD marker buffer')
    cpu_buffer.add_argument('--set', dest='marker_buffer', nargs=2, type=lambda value: int(value, 0),
                            metavar=('ADDRESS', 'BYTES'), help='register a writable title buffer once')
    sub.add_parser('hud-cpu-history', help='read the CPU HUD core, total utilization and framerate rings')
    args = parser.parse_args()
    startup = ('configure', 'configure-report', 'configure-hud', 'configure-live')
    if args.action not in startup and (args.pid is None or args.socket is None):
        parser.error('--pid and --socket are required for live control')
    if args.pid is not None and not 0x10006 <= args.pid <= 0xffffffff:
        parser.error('--pid must name a user process')
    if args.action == 'hud-frames' and not 1 <= args.count < 1 << 31:
        parser.error('HUD display frames must fit a positive signed 32-bit count')
    if args.action == 'configure-hud' and args.frames is not None and not 1 <= args.frames < 1 << 31:
        parser.error('HUD display frames must fit a positive signed 32-bit count')
    if args.action == 'hud-cpu-threads' and args.thread:
        try:
            tid = int(args.thread[0], 0)
        except ValueError:
            parser.error('--thread requires a native thread ID')
        thread_state = args.thread[1]
        if not 0 < tid <= 0xffffffff or thread_state not in ('on', 'off'):
            parser.error('--thread requires a native thread ID followed by on or off')
    wait = getattr(args, 'wait', None)
    if wait is not None and (not math.isfinite(wait) or wait < 0):
        parser.error('--wait must be nonnegative and finite')
    if args.action == 'configure-report':
        if args.host0 is None or not args.host0.is_dir():
            parser.error('--host0 must identify the directory served by the debug host')
        config = configure_report(args.host0.resolve(), args.format or ['txt'], args.prefix)
        print(f'Wrote startup settings to {config}')
        return
    if args.action in ('configure-hud', 'configure-live'):
        if args.host0 is None or not args.host0.is_dir():
            parser.error('--host0 must identify the directory served by the debug host')
        root = args.host0.resolve()
        if args.action == 'configure-hud':
            config = configure_hud(root, args)
        else:
            config = write_settings(root, 'hud_settings.ini',
                                    f'ENABLE=1\nHUD=0\nTRACE=0\nLIVE=1\nLIVE_METRICS_GROUP={args.group}\n')
        print(f'Wrote startup settings to {config}')
        return
    output = None
    target_path = None
    root = args.host0.resolve() if args.host0 is not None and args.host0.is_dir() else None
    name = getattr(args, 'output', None)
    if name is not None:
        output, target_path = capture_output(root, name, '.sgx' if args.action == 'capture' else '.pmon')
        if output is None and wait:
            parser.error('--wait can only check files under host0')
    if output is not None:
        if output.exists():
            parser.error(f'Capture already exists at {output}')
        output.parent.mkdir(parents=True, exist_ok=True)
        if wait is None and args.action in ('stop', 'capture'):
            wait = 30
    if args.action in ('configure', 'start'):
        if root is None:
            parser.error('--host0 must identify the directory served by the debug host')
        frame = getattr(args, 'frame', None)
        filename_count = getattr(args, 'filename_count', 0)
        if frame is not None and frame <= 0:
            parser.error('--frame must be positive')
        if len(target_path) + filename_count >= 256 or target_path.find('.pmon') != len(target_path) - 5:
            parser.error('The capture name does not fit the native PMON writer')
        if filename_count and output is not None:
            prefix = output.stem.casefold()
            for existing in output.parent.iterdir():
                digits = existing.stem[len(prefix):]
                if (existing.suffix.casefold() == '.pmon' and existing.stem.casefold().startswith(prefix)
                        and len(digits) >= filename_count and digits.isascii() and digits.isdecimal()):
                    parser.error(f'Numbered capture already exists at {existing}')
        config_name = 'hud_settings.ini' if frame is not None else f'.razor/trace-{uuid.uuid4().hex}.ini'
        config = write_settings(root, config_name,
                                settings(args.group, args.rate, args.size, target_path, frame, filename_count))
        if frame is not None:
            print(f'Wrote startup settings to {config}')
            return
        target_path = f'host0:/{config_name}'
    with Pipe(args.socket, DBGP) as pipe:
        debugger = Debugger(pipe, args.pid)
        with debugger.stopped() as paused_by_host:
            if args.action == 'inspect':
                for kind in ABI:
                    try:
                        debugger.control(kind)
                        print(f'{kind} ready')
                    except ValueError as error:
                        print(f'{kind} unavailable ({error})')
                return
            if args.action == 'hud-info':
                print(json.dumps(debugger.hud_settings(), indent=2))
                return
            if args.action == 'capture-status':
                print(json.dumps(dict(in_progress=debugger.capture_in_progress())))
                return
            if args.action == 'cpu-capture-status':
                print(json.dumps(dict(in_progress=debugger.cpu_capture_in_progress())))
                return
            if args.action == 'trace-ring-size':
                print(json.dumps(dict(bytes=debugger.trace_ring_size())))
                return
            if args.action == 'hud-buffer-history':
                print(json.dumps(debugger.hud_buffer_history(), indent=2))
                return
            if args.action == 'hud-frametime-history':
                print(json.dumps(debugger.hud_frametime_history(), indent=2))
                return
            if args.action == 'hud-gpu-jobs':
                print(json.dumps(debugger.hud_gpu_jobs(), indent=2))
                return
            if args.action == 'hud-cpu-threads':
                options = {}
                if args.all_threads is not None:
                    options['all_enabled'] = args.all_threads == 'on'
                if args.thread is not None:
                    options.update(thread=tid, enabled=thread_state == 'on')
                print(json.dumps(debugger.cpu_hud_threads(**options), indent=2))
                return
            if args.action == 'hud-cpu-marker-buffer':
                print(json.dumps(debugger.cpu_hud_marker_buffer(configure=args.marker_buffer), indent=2))
                return
            if args.action == 'hud-cpu-history':
                print(json.dumps(debugger.cpu_hud_history(), indent=2))
                return
            if not paused_by_host:
                raise ValueError(f'PID {args.pid:#x} is already suspended and cannot process a Razor request')
            if args.action in ('hud-display', 'hud-frames'):
                options = (dict(display=args.enable == 'on') if args.action == 'hud-display'
                           else dict(frames=args.count))
                print(json.dumps(debugger.hud_settings(**options), indent=2))
                return
            kind = 'capture' if args.action == 'capture' else 'hud'
            flags = dict(start=1, stop=2, cancel=4, capture=1)[args.action]
            debugger.trigger(kind, flags, target_path if args.action in ('start', 'capture') else None)
    if output is not None and wait:
        wait_for_capture(output, wait)
        print(output)
    else:
        destination = f' to {target_path}' if name is not None and output is None and args.action == 'capture' else ''
        print(f'Razor {args.action} requested for PID {args.pid:#x}{destination}')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'razor: {error}')
