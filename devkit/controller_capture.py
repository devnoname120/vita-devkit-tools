#!/usr/bin/env python3
"""Query and control DevKit input and record or replay native CTRL captures."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, suppress
from io import BytesIO
from itertools import count
import json
import math
import os
from pathlib import Path
from random import Random
from select import select
from shutil import copyfileobj
import signal
import struct
import sys
from tempfile import NamedTemporaryFile
from threading import Event
import time

from console_output import channel as console_channel, console_rows
from deci4p_client import Pipe
from deci4p_host import ctrlp_pad_record, ctrlp_touch_record, parse_buttons
from deci4p_wire import encode_string
from devkit_console import png_bytes
from vcp_capture import SocketVcp, frame


PROTOCOL = 0x2c000
HEADER = struct.Struct('<HHI')
FILE_HEADER = struct.Struct('<4sI')
RECORD = struct.Struct('<IIQBB6s')
PORT_INFO = struct.Struct('<HBB')
PORT_INFO_OFFSET = RECORD.size - PORT_INFO.size
PANEL_INFO = struct.Struct('<8hBB30x')
PAD_STATE = struct.Struct('<II8B')
TOUCH_STATE = struct.Struct('<III')
TOUCH_REPORT = struct.Struct('<IBB2xHH')
TOUCH_REPORTS = 6
SECTION = struct.Struct('<IQ')
TABLE = struct.Struct('<QI')
EVENT = struct.Struct('<IQI')
TIMED_EVENT = struct.Struct('<IQId')
RECORD_DATA, PLAY_SPACE, RECORD_DATA_EX = 0x07, 0x0f, 0x27
PLAY_DATA, PLAY_DATA_EX = 0x0c, 0x28
SET_RAPID_FIRE, CLEAR_RAPID_FIRE, GET_PANEL_INFO = 0x12, 0x14, 0x16
BT_REGISTER, BT_DELETE = 0x20, 0x22
DS3_VENDOR, DS3_PRODUCT = 0x054c, 0x0268
DS3_BT_CLASS = 0x0508
GET_PORT_INFO, SET_PAD_EX = 0x24, 0x2a
DEVICE_TYPES = {0: 'any', 1: 'built-in', 2: 'DualShock 3', 3: 'DualShock 4', 255: 'unavailable'}
KIND_NAMES = {0: 'controller', 1: 'screenshot', 2: 'console'}


def encode_pad_state(buttons, axes, wide_axes=None):
    axes = tuple(axes)
    wide = axes if wide_axes is None else tuple(wide_axes)
    if len(axes) != 4 or len(wide) != 4 or any(not 0 <= value <= 255 for value in (*axes, *wide)):
        raise ValueError('Specify both four-axis sets in 0..255')
    return PAD_STATE.pack(PAD_STATE.size, buttons, *axes, *wide)


def decode_pad_state(data):
    if len(data) != PAD_STATE.size:
        raise ValueError('Invalid controller state length')
    size, buttons, *axes = PAD_STATE.unpack(data)
    if size != PAD_STATE.size:
        raise ValueError('Invalid controller state size')
    return dict(buttons=buttons, axes=axes[:4], wide_axes=axes[4:])


def encode_touch_state(status, report_count, reports):
    if not 0 <= report_count <= len(reports) <= TOUCH_REPORTS:
        raise ValueError('Specify up to six touch reports and their active count')
    size = TOUCH_STATE.size + TOUCH_REPORTS * TOUCH_REPORT.size
    empty = [(0, 0, 0, 0)] * (TOUCH_REPORTS - len(reports))
    return TOUCH_STATE.pack(size, status, report_count) + b''.join(
        TOUCH_REPORT.pack(TOUCH_REPORT.size, *report) for report in [*reports, *empty])


def decode_touch_state(data):
    expected = TOUCH_STATE.size + TOUCH_REPORTS * TOUCH_REPORT.size
    if len(data) != expected:
        raise ValueError('Invalid touch panel state length')
    size, status, count = TOUCH_STATE.unpack_from(data)
    if size != expected or count > TOUCH_REPORTS:
        raise ValueError('Invalid touch panel state size or report count')
    reports = []
    for report_size, identifier, force, x, y in TOUCH_REPORT.iter_unpack(data[TOUCH_STATE.size:]):
        if report_size != TOUCH_REPORT.size:
            raise ValueError('Invalid touch report size')
        reports.append(dict(id=identifier, force=force, x=x, y=y))
    return dict(status=status, report_count=count, reports=reports)


def record_fields(record):
    _, sequence, timestamp, kind, port, _ = RECORD.unpack_from(record)
    if kind not in (0, 1):
        return dict(sequence=sequence, timestamp_us=timestamp, kind=kind)
    fields = dict(sequence=sequence, timestamp_us=timestamp, kind='pad' if kind == 0 else 'touch', port=port)
    if kind == 0:
        size, extended, device_type = PORT_INFO.unpack_from(record, PORT_INFO_OFFSET)
        if size == PORT_INFO.size:
            fields.update(port=extended, device_type=device_type)
        fields.update(decode_pad_state(record[RECORD.size:]))
    else:
        fields.update(decode_touch_state(record[RECORD.size:]))
    return fields


def records(data, count=None):
    cursor = found = 0
    while cursor < len(data):
        if len(data) - cursor < RECORD.size:
            raise ValueError('Truncated controller record header')
        size, _, _, kind, channel, _ = RECORD.unpack_from(data, cursor)
        if not RECORD.size <= size <= len(data) - cursor:
            raise ValueError('Invalid controller record extent')
        if kind in (0, 1):
            expected, last_channel = (40, 4) if kind == 0 else (108, 1)
            info_size, port, _ = PORT_INFO.unpack_from(data, cursor + PORT_INFO_OFFSET)
            if kind == 0 and info_size == PORT_INFO.size:
                channel = port
            if (size != expected or channel > last_channel
                    or struct.unpack_from('<I', data, cursor + RECORD.size)[0] != size - RECORD.size):
                raise ValueError('Invalid pad or touch record')
        yield data[cursor:cursor + size]
        cursor += size
        found += 1
    if count is not None and found != count:
        raise ValueError('Controller record count disagrees with the stream')


def capture_events(data):
    if len(data) < FILE_HEADER.size:
        raise ValueError('Truncated controller capture')
    magic, version = FILE_HEADER.unpack_from(data)
    if magic != b'CTRL' or version not in (1, 2, 3):
        raise ValueError('Expected SDK CTRL version 1, 2, or 3')
    if version == 1:
        return version, [(0, data[FILE_HEADER.size:], b'')]
    start = FILE_HEADER.size + 4 + (16 if version == 3 else 0)
    if start > len(data):
        raise ValueError('Truncated controller capture sections')
    count, = struct.unpack_from('<I', data, FILE_HEADER.size)
    if not 2 <= count <= (len(data) - start) // SECTION.size:
        raise ValueError('Invalid controller capture section count')
    stop = start + count * SECTION.size
    sections = dict(SECTION.iter_unpack(data[start:stop]))
    table, payload = sections.get(1, 0), sections.get(2, 0)
    if not stop <= table or table + TABLE.size > payload or payload > len(data):
        raise ValueError('Invalid controller capture section offsets')
    entries, width = TABLE.unpack_from(data, table)
    first = table + TABLE.size
    if width < EVENT.size or entries > (payload - first) // width:
        raise ValueError('Invalid controller capture event table')
    events = []
    for index in range(entries):
        at = first + index * width
        kind, offset, length = EVENT.unpack_from(data, at)
        if offset < payload or offset + length > len(data):
            raise ValueError('Controller event lies outside the data section')
        events.append((kind, data[offset:offset + length], data[at + EVENT.size:at + width]))
    return version, events


def controller_entries(events):
    return [record for kind, data, _ in events if kind == 0 for record in records(data)]


def read_bytes(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ValueError('Truncated controller capture stream')
    return data


def skip_bytes(stream, size):
    if size < 0:
        raise ValueError('Controller stream offsets must advance')
    while size:
        step = min(size, 65536)
        read_bytes(stream, step)
        size -= step


def stream_records(stream, extent=None):
    while extent is None or extent:
        size_bytes = stream.read(4)
        if not size_bytes and extent is None:
            return
        if len(size_bytes) != 4:
            raise ValueError('Truncated controller record length')
        size, = struct.unpack('<I', size_bytes)
        if size < RECORD.size or (extent is not None and size > extent):
            raise ValueError('Invalid controller stream record extent')
        header = size_bytes + read_bytes(stream, RECORD.size - 4)
        kind = RECORD.unpack(header)[3]
        if kind in (0, 1):
            if size != (40 if kind == 0 else 108):
                raise ValueError('Invalid controller stream device record size')
            yield from records(header + read_bytes(stream, size - RECORD.size))
        else:
            skip_bytes(stream, size - RECORD.size)
        if extent is not None:
            extent -= size


def capture_stream(stream):
    """Read native controller data from a forward-only CTRL stream."""
    magic, version = FILE_HEADER.unpack(read_bytes(stream, FILE_HEADER.size))
    if magic != b'CTRL' or version not in (1, 2, 3):
        raise ValueError('Expected SDK CTRL version 1, 2, or 3')
    if version == 1:
        return stream_records(stream)
    count, = struct.unpack('<I', read_bytes(stream, 4))
    if count < 2:
        raise ValueError('Invalid controller stream section count')
    position = FILE_HEADER.size + 4
    if version == 3:
        skip_bytes(stream, 16)
        position += 16
    sections = {}
    for _ in range(count):
        section, offset = SECTION.unpack(read_bytes(stream, SECTION.size))
        sections[section] = offset
    position += count * SECTION.size
    table, payload = sections.get(1, 0), sections.get(2, 0)
    if not position <= table or not table + TABLE.size <= payload:
        raise ValueError('Invalid controller stream section offsets')
    skip_bytes(stream, table - position)
    entries, width = TABLE.unpack(read_bytes(stream, TABLE.size))
    position = table + TABLE.size
    if width < EVENT.size or entries > (payload - position) // width:
        raise ValueError('Invalid controller stream event table')
    selected = []
    for _ in range(entries):
        kind, offset, length = EVENT.unpack(read_bytes(stream, EVENT.size))
        skip_bytes(stream, width - EVENT.size)
        if offset < payload:
            raise ValueError('Controller event lies before the data section')
        if kind == 0:
            selected.append((offset, length))
    position += entries * width

    def data():
        cursor = position
        for offset, length in selected:
            skip_bytes(stream, offset - cursor)
            yield from stream_records(stream, length)
            cursor = offset + length

    return data()


class RecordFilter:
    """Apply the SDK recorder's analog and touch reduction policy."""

    def __init__(self, deadzone, noise, extended):
        self.low = 128 - deadzone
        self.high = 128 + deadzone
        self.noise = noise
        self.extended = extended
        self.previous = {}
        self.tail = None

    def apply(self, record):
        kind, panel = RECORD.unpack_from(record)[3:5]
        info_size, port, _ = PORT_INFO.unpack_from(record, PORT_INFO_OFFSET)
        port = port if self.extended and info_size == PORT_INFO.size else 0
        self.tail = None
        if kind == 0:
            key = (port, 0, 0)
            axes = bytearray(record[32:40])
            for start in range(0, len(axes), 2):
                if all(self.low <= value <= self.high for value in axes[start:start + 2]):
                    axes[start:start + 2] = b'\x80\x80'
            record = record[:32] + axes
            previous = self.previous.get(key)
            same = previous is not None and record[28:32] == previous[28:32] and all(
                abs(value - old) <= self.noise for value, old in zip(axes, previous[32:40]))
        elif kind == 1:
            key = (port, 1, panel)
            previous = self.previous.get(key)
            same = previous is not None and record[32:36] == previous[32:36] == bytes(4)
        else:
            return None
        if same:
            self.tail = record
            return None
        self.previous[key] = record
        return record

    def last(self):
        if self.extended or all(key in self.previous for key in ((0, 0, 0), (0, 1, 0), (0, 1, 1))):
            return self.tail
        return None


def playlist_order(captures, repeat, order, rng):
    for _ in count() if repeat == 0 else range(repeat):
        if order == 'random':
            yield from rng.choices(captures, k=len(captures))
        elif order == 'shuffle':
            shuffled = list(captures)
            rng.shuffle(shuffled)
            yield from shuffled
        else:
            yield from captures


def probability(value):
    result = float(value)
    if not 0 <= result <= 1:
        raise ValueError('Expected a probability from 0 to 1')
    return result


def button_probability(spec):
    try:
        name, chance = spec.split('=', 1)
        mask = parse_buttons(name)
        if not 0 < mask <= 0xffffffff:
            raise ValueError
        return mask, probability(chance)
    except ValueError as error:
        raise argparse.ArgumentTypeError('Expected BUTTON=PROBABILITY') from error


def axis_probability(spec):
    try:
        name, limits = spec.split('=', 1)
        chance, minimum, maximum = limits.split(':')
        index = ('lx', 'ly', 'rx', 'ry').index(name.lower())
        lower, upper = int(minimum), int(maximum)
        if not 0 <= lower <= upper <= 255:
            raise ValueError
        return index, (probability(chance), lower, upper)
    except ValueError as error:
        raise argparse.ArgumentTypeError('Expected AXIS=PROBABILITY:MIN:MAX (LX, LY, RX or RY)') from error


def touch_probability(spec):
    try:
        name, chance = spec.split('=', 1)
        return ('front', 'rear').index(name.lower()), probability(chance)
    except ValueError as error:
        raise argparse.ArgumentTypeError('Expected front=PROBABILITY or rear=PROBABILITY') from error


def random_entries(seconds, rate, buttons, axes, panels, rng):
    samples = math.ceil(seconds * rate)
    for index in range(samples + 1):
        stopping = index == samples
        timestamp = round((seconds if stopping else index / rate) * 1_000_000)
        if buttons or axes:
            mask, positions = 0, [128] * 4
            if not stopping:
                for button, chance in buttons:
                    if rng.random() < chance:
                        mask |= button
                for axis, (chance, lower, upper) in axes.items():
                    if rng.random() < chance:
                        positions[axis] = rng.randint(lower, upper)
            yield ctrlp_pad_record(index + 1, timestamp, mask, positions)
        for panel, (chance, descriptor) in panels.items():
            contacts = []
            if not stopping and rng.random() < chance:
                x0, y0, x1, y1 = descriptor['active_area']
                contacts.append((1, max(1, descriptor['min_force']), rng.randint(x0, x1), rng.randint(y0, y1)))
            yield ctrlp_touch_record(index + 1, timestamp, contacts, panel)


def write_bundle(output, events):
    """Write the SDK's CTRL v3 index and timestamped payloads."""
    events = sorted(events, key=lambda item: item[0])
    header = struct.pack('<4s6I', b'CTRL', 3, 2, 0, 0, 0, 0)
    table = len(header) + 2 * SECTION.size
    payload = table + TABLE.size + TIMED_EVENT.size * len(events)
    output.write(header + SECTION.pack(1, table) + SECTION.pack(2, payload))
    output.write(TABLE.pack(len(events), TIMED_EVENT.size))
    for timestamp, kind, data in events:
        output.write(TIMED_EVENT.pack(kind, payload, len(data), timestamp))
        payload += len(data)
    for _, _, data in events:
        output.write(data)


@contextmanager
def capture_interrupt():
    stopped = False

    def interrupt(*_):
        nonlocal stopped
        stopped = True

    previous = signal.signal(signal.SIGINT, interrupt)
    try:
        yield lambda: stopped
    finally:
        signal.signal(signal.SIGINT, previous)


def screenshots(socket_path, start, end, interval, stop):
    images = []
    with closing(SocketVcp(socket_path, timeout=5)) as vcp:
        when = start
        while end is None or when < end:
            if stop.wait(max(0, when - time.monotonic())):
                break
            tick = time.monotonic()
            if end is not None and tick >= end:
                break
            _, width, height, pixels = frame(vcp, (0, 1))
            images.append((tick - start, 1, png_bytes(width, height, width * 4, 'AB24', pixels)))
            when = max(when + interval, time.monotonic())
    return images


def console_events(path, start, end, wall_start):
    clock_at_start = time.localtime(wall_start)
    midnight = (wall_start - clock_at_start.tm_hour * 3600 - clock_at_start.tm_min * 60
                - clock_at_start.tm_sec - wall_start % 1)
    with path.open(encoding='utf-8', errors='replace') as console:
        for line in console:
            clock, _, message = line.partition(' ')
            try:
                if ':' in clock:
                    hours, minutes, seconds = map(float, clock.split(':'))
                    elapsed = midnight + hours * 3600 + minutes * 60 + seconds - wall_start
                    elapsed = (elapsed + 43200) % 86400 - 43200
                else:
                    elapsed = float(clock) - start
            except ValueError:
                continue
            if 0 <= elapsed <= end - start:
                yield elapsed, 2, message.encode('utf-16-le')


def typed_console_events(path, start, end, channel, *, pid=None, name=None):
    with path.open(encoding='utf-8') as console:
        try:
            for row in console_rows(console, channel, pid=pid, name=name):
                elapsed = row['time_monotonic_ns'] / 1_000_000_000 - start
                if 0 <= elapsed <= end - start:
                    yield elapsed, 2, row['text'].encode('utf-16-le')
        except json.JSONDecodeError as error:
            # A running debug host can still be finishing its final JSON line.
            if error.doc.endswith('\n'):
                raise


class Controller:
    def __init__(self, pipe):
        self.pipe = pipe
        self.sequence = 0
        self.notifications = []

    def receive(self, deadline):
        packet = self.pipe.receive(deadline)
        if len(packet) < HEADER.size:
            raise ValueError('Truncated CTRLP packet')
        size, code, sequence = HEADER.unpack_from(packet)
        if size != len(packet):
            raise ValueError('Invalid CTRLP packet length')
        return code, sequence, packet[HEADER.size:]

    def exchange(self, code, data=b'', *, allow_full=False):
        self.sequence = (self.sequence + 1) & 0xffffffff
        self.pipe.send(HEADER.pack(HEADER.size + len(data), code, self.sequence) + data)
        deadline = time.monotonic() + self.pipe.timeout
        while True:
            reply, sequence, body = self.receive(deadline)
            if reply in (RECORD_DATA, RECORD_DATA_EX, PLAY_SPACE):
                self.notifications.append((reply, body))
                continue
            if reply != code + 1 or sequence != self.sequence or len(body) < 4:
                raise ValueError('Unexpected CTRLP response')
            result, = struct.unpack_from('<I', body)
            if result and (result != 1 or not allow_full):
                raise ValueError(f'CTRLP command {code:#x} refused: {result:#x}')
            return result, body[4:]

    def request(self, code, data=b'', *, allow_full=False):
        result, _ = self.exchange(code, data, allow_full=allow_full)
        return result

    def pair_ds3(self, device):
        address = ds3_feature(device, 0xf2, 18)[4:10]
        if address in (bytes(6), b'\xff' * 6):
            raise ValueError('The controller reported an invalid Bluetooth address')
        previous = ds3_feature(device, 0xf5, 8)[2:]
        registration = struct.pack('<6s2xI6s2xHH4x', address[::-1], DS3_BT_CLASS,
                                   previous[::-1], DS3_VENDOR, DS3_PRODUCT)
        _, reply = self.exchange(BT_REGISTER, registration + encode_string('PLAYSTATION(R)3 Controller'))
        write_started = False
        try:
            if len(reply) != 24:
                raise ValueError('Invalid CTRLP Bluetooth registration reply length')
            host = reply[:6][::-1]
            if host in (bytes(6), b'\xff' * 6):
                raise ValueError('The DevKit reported an invalid Bluetooth address')
            if previous != host:
                write_started = True
                set_ds3_host(device, host)
                if ds3_feature(device, 0xf5, 8)[2:] != host:
                    raise ValueError('DualShock 3 Bluetooth host address did not match after the write')
        except (OSError, ValueError, KeyboardInterrupt) as error:
            failures = []
            if write_started:
                try:
                    if ds3_feature(device, 0xf5, 8)[2:] != previous:
                        set_ds3_host(device, previous)
                        if ds3_feature(device, 0xf5, 8)[2:] != previous:
                            raise ValueError('the old address could not be read back')
                except (OSError, ValueError) as rollback:
                    failures.append(f'USB host address restoration failed ({rollback})')
            # The stock command deletes a registration when the controller write fails.
            try:
                self.request(BT_DELETE, address[::-1] + bytes(2))
            except (OSError, ValueError) as rollback:
                failures.append(f'DevKit registration deletion failed ({rollback})')
            if failures:
                raise ValueError(f'{error}. {". ".join(failures)}') from error
            raise
        return dict(controller=address.hex(':'), previous_host=previous.hex(':'), host=host.hex(':'))

    def ports(self):
        _, data = self.exchange(GET_PORT_INFO)
        if len(data) < 4:
            raise ValueError('Truncated CTRLP port count')
        count, = struct.unpack_from('<I', data)
        if len(data) != 4 + count * PORT_INFO.size:
            raise ValueError('CTRLP port count disagrees with the reply length')
        ports, seen = [], set()
        for size, port, kind in PORT_INFO.iter_unpack(data[4:]):
            if size != PORT_INFO.size or port in seen:
                raise ValueError('Invalid CTRLP port record')
            seen.add(port)
            ports.append(dict(port=port, device_type=kind, device=DEVICE_TYPES.get(kind, 'unknown')))
        return ports

    def panel_info(self, panel):
        if panel not in (0, 1):
            raise ValueError('Panel must be 0 (front) or 1 (rear)')
        _, data = self.exchange(GET_PANEL_INFO, struct.pack('<I', panel))
        if len(data) != PANEL_INFO.size:
            raise ValueError('Invalid CTRLP touch-panel descriptor length')
        fields = PANEL_INFO.unpack(data)
        return dict(panel=panel, active_area=fields[:4], display_area=fields[4:8],
                    min_force=fields[8], max_force=fields[9])

    def set_pad(self, buttons, axes=(128, 128, 128, 128), *, wide_axes=None, port=0, device_type=0):
        if not 0 <= port <= 4:
            raise ValueError('Specify controller port 0 through 4')
        data = bytes(4) + encode_pad_state(buttons, axes, wide_axes)
        self.request(SET_PAD_EX, data + PORT_INFO.pack(PORT_INFO.size, port, device_type))

    def touch(self, panel, contacts, *, duration_us, status=0):
        if panel not in (0, 1) or not 1 <= duration_us < 1 << 64:
            raise ValueError('Specify a valid touch panel and duration')
        entries = []
        for sequence, ticks, reports in ((1, 0, contacts), (2, duration_us, [])):
            data = encode_touch_state(status, len(reports), reports)
            entries.append(RECORD.pack(RECORD.size + len(data), sequence, ticks, 1, panel, bytes(6)) + data)
        self.play(entries)

    def set_rapid_fire(self, index, mask, trigger, target, delay, make, break_count):
        if not 0 <= index <= 15:
            raise ValueError('Rapid-fire index must be 0 through 15')
        if not 1 <= (delay | make | break_count) <= 63:
            raise ValueError('Rapid-fire counts must fit six bits with at least one nonzero count')
        self.request(SET_RAPID_FIRE, struct.pack('<8I', 0, index, mask, trigger, target, delay, make, break_count))

    def clear_rapid_fire(self, index):
        if not 0 <= index <= 15:
            raise ValueError('Rapid-fire index must be 0 through 15')
        self.request(CLEAR_RAPID_FIRE, struct.pack('<II', 0, index))

    @contextmanager
    def opened(self, code, channels, flags=0):
        self.request(code, struct.pack('<II', channels, flags))
        try:
            yield
        finally:
            self.request(code + 2)

    def record(self, channels, seconds, out, on_start=None, *, extended=False, stream_output=False,
               record_filter=None, stop=None):
        notification = RECORD_DATA_EX if extended else RECORD_DATA

        def write(code, data):
            if code != notification or len(data) < 4:
                raise ValueError('Unexpected CTRLP recording notification')
            count, = struct.unpack_from('<I', data)
            for record in records(data[4:], count):
                filtered = record if record_filter is None else record_filter.apply(record)
                if filtered is not None:
                    out.write(filtered)
            if stream_output:
                out.flush()

        out.write(FILE_HEADER.pack(b'CTRL', 1))
        if stream_output:
            out.flush()
        with self.opened(2, channels, int(extended)):
            start = time.monotonic()
            end = start + seconds if seconds is not None else None
            if on_start is not None:
                on_start(start, end)
            for code, data in self.notifications:
                write(code, data)
            self.notifications.clear()
            while stop is None or not stop():
                remaining = end - time.monotonic() if end is not None else None
                if remaining is not None and remaining <= 0:
                    break
                if stop is not None:
                    remaining = min(remaining, .25) if remaining is not None else .25
                if not select([self.pipe.sock], [], [], remaining)[0]:
                    continue
                code, _, data = self.receive(time.monotonic() + self.pipe.timeout)
                write(code, data)
            if end is None or (stop is not None and stop()):
                end = time.monotonic()
        for code, data in self.notifications:
            write(code, data)
        if record_filter is not None and (tail := record_filter.last()) is not None:
            out.write(tail)
            if stream_output:
                out.flush()
        return start, end

    def send_playback(self, command, entries):
        request = struct.pack('<II', len(entries), 8) + b''.join(entries)
        self.notifications.clear()
        while self.request(command, request, allow_full=True):
            if not any(code == PLAY_SPACE for code, _ in self.notifications):
                reply, _, _ = self.receive(time.monotonic() + self.pipe.timeout)
                if reply != PLAY_SPACE:
                    raise ValueError('Expected CTRLP playback space notification')
            self.notifications.clear()

    @staticmethod
    def wait_playback(start, last):
        # Allow the application a frame to read the final input state.
        end = start + last / 1_000_000 + 0.034
        while (remaining := end - time.monotonic()) > 0:
            time.sleep(min(remaining, 1))

    def play_stream(self, entries):
        last = 0
        print('CTRLP.startPlayback send', flush=True)
        with self.opened(8, 3):
            start = time.monotonic()
            print('CTRLP.startPlayback recv', flush=True)
            for record in entries:
                last = max(last, RECORD.unpack_from(record)[2])
                command = PLAY_DATA
                if PORT_INFO.unpack_from(record, PORT_INFO_OFFSET)[0] == PORT_INFO.size:
                    record = record[:RECORD.size - 1] + b'\0' + record[RECORD.size:]
                    command = PLAY_DATA_EX
                self.send_playback(command, (record,))
            self.wait_playback(start, last)
        print('Playback successfully executed', flush=True)

    def play(self, entries):
        channels = 0
        last = 0
        extended = False
        pad_touch = []
        for record in entries:
            _, _, timestamp, kind, _, _ = RECORD.unpack_from(record)
            if kind in (0, 1):
                channels |= 1 << kind
                last = max(last, timestamp)
                pad_touch.append(record)
                extended |= PORT_INFO.unpack_from(record, PORT_INFO_OFFSET)[0] == PORT_INFO.size
        if not channels:
            raise ValueError('Capture contains no pad or touch records')
        if extended:
            # Keep extended port selection active throughout playback. As in
            # the SDK player, accept whichever controller is on the saved port.
            for index, record in enumerate(pad_touch):
                info_size, port, _ = PORT_INFO.unpack_from(record, PORT_INFO_OFFSET)
                if info_size != PORT_INFO.size:
                    _, _, _, kind, channel, _ = RECORD.unpack_from(record)
                    port = channel if kind == 0 else 0
                pad_touch[index] = (record[:PORT_INFO_OFFSET] + PORT_INFO.pack(PORT_INFO.size, port, 0)
                                    + record[RECORD.size:])
        command = PLAY_DATA_EX if extended else PLAY_DATA
        with self.opened(8, channels):
            start = time.monotonic()
            for at in range(0, len(pad_touch), 8):
                self.send_playback(command, pad_touch[at:at + 8])
            self.wait_playback(start, last)


def integer(value):
    return int(value, 0)


def ds3_feature(device, report, length):
    data = bytes(device.ctrl_transfer(0xa1, 1, 0x0300 | report, 0, length, timeout=2000))
    if len(data) != length:
        raise ValueError(f'Truncated DualShock 3 report {report:#x}')
    return data


def set_ds3_host(device, address):
    report = b'\x01\x00' + address
    if device.ctrl_transfer(0x21, 9, 0x03f5, 0, report, timeout=2000) != len(report):
        raise ValueError('Incomplete DualShock 3 Bluetooth host address write')


@contextmanager
def ds3_usb():
    try:
        import usb.core
        import usb.util
        from host_compat import usb_find
    except ImportError as error:
        raise ValueError('USB DualShock 3 pairing requires PyUSB') from error

    devices = list(usb_find(find_all=True, idVendor=DS3_VENDOR, idProduct=DS3_PRODUCT))
    if len(devices) != 1:
        raise ValueError(f'Connect exactly one DualShock 3 over USB, found {len(devices)}')
    device, = devices
    detached = False
    with suppress(NotImplementedError):
        if device.is_kernel_driver_active(0):
            device.detach_kernel_driver(0)
            detached = True
    try:
        usb.util.claim_interface(device, 0)
        yield device
    finally:
        try:
            usb.util.dispose_resources(device)
        finally:
            if detached:
                device.attach_kernel_driver(0)


def pair_ds3(socket):
    with ds3_usb() as device, Pipe(socket, PROTOCOL, timeout=5) as pipe:
        return Controller(pipe).pair_ds3(device)


def live_command(args):
    with Pipe(args.socket, PROTOCOL) as pipe:
        controller = Controller(pipe)
        if args.command == 'ports':
            return controller.ports()
        if args.command == 'panel-info':
            panels = (0, 1) if args.panel is None else (args.panel,)
            return [controller.panel_info(panel) for panel in panels]
        if args.command == 'set-pad':
            wide = args.axes if args.wide_axes is None else args.wide_axes
            controller.set_pad(args.buttons, args.axes, wide_axes=wide, port=args.port, device_type=args.device_type)
            return dict(port=args.port, buttons=args.buttons, axes=args.axes, wide_axes=wide,
                        device_type=args.device_type)
        if args.command == 'set-rapid-fire':
            controller.set_rapid_fire(args.index, args.mask, args.trigger, args.target,
                                      args.delay, args.make, args.break_count)
        else:
            controller.clear_rapid_fire(args.index)
        return dict(index=args.index, enabled=args.command == 'set-rapid-fire')


def record_capture(args, options, stdout):
    interval = args.screenshot_interval
    sidecars = interval is not None or args.console_log or args.console_events
    # Default to CTRL v1 for plain input captures: v1 streams records directly
    # without buffering the full capture to build v3's up-front event table, and
    # avoids a crash in Sony 3.60's psp2ctrl when replaying v3 bundles. Use
    # --v3 (or sidecars) only when an explicit timestamped v3 bundle is wanted.
    use_v3 = sidecars or args.v3
    with capture_interrupt() as stop, Pipe(args.socket, PROTOCOL) as pipe:
        controller = Controller(pipe)
        options = dict(options, stop=stop)
        if stdout and not use_v3:
            controller.record(args.channels, args.seconds, sys.stdout.buffer, stream_output=True, **options)
            return
        with NamedTemporaryFile(dir=None if stdout else args.capture.parent, prefix='.ctrl-') as output:
            if not use_v3:
                controller.record(args.channels, args.seconds, output, **options)
            else:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    screen_job = None
                    finished = Event()

                    def on_start(start, end):
                        nonlocal screen_job
                        if interval is not None:
                            screen_job = pool.submit(screenshots, args.socket, start, end, interval, finished)

                    pad = BytesIO()
                    wall_offset = time.time() - time.monotonic()
                    try:
                        start, end = controller.record(args.channels, args.seconds, pad, on_start, **options)
                    finally:
                        finished.set()
                    events = [(RECORD.unpack_from(row)[2] / 1_000_000, 0, row)
                              for row in records(pad.getvalue()[FILE_HEADER.size:])]
                    if not events:
                        raise ValueError('The DevKit produced no controller records')
                    if screen_job is not None:
                        events.extend(screen_job.result())
                    for log in args.console_log:
                        events.extend(console_events(log, start, end, start + wall_offset))
                    for log in args.console_events:
                        events.extend(typed_console_events(log, start, end, args.console_channel,
                                                          pid=args.console_pid, name=args.console_process))
                    write_bundle(output, events)
            output.flush()
            if output.tell() == FILE_HEADER.size:
                raise ValueError('The DevKit produced no controller records')
            if stdout:
                output.seek(0)
                copyfileobj(output, sys.stdout.buffer)
                sys.stdout.buffer.flush()
            else:
                os.link(output.name, args.capture)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    inspect = commands.add_parser('inspect', help='read SDK CTRL versions 1 through 3')
    inspect.add_argument('capture', type=Path)
    inspect.add_argument('--extract', type=Path, help='write event payloads and metadata into a new directory')
    inspect.add_argument('--record-fields', action='store_true', help='include typed pad and touch record data')
    record = commands.add_parser('record', help='record pad and touch to a native CTRL file')
    record.add_argument('--socket', '--control', dest='socket', type=Path, required=True)
    record.add_argument('--channels', type=int, choices=(1, 2, 3), default=3)
    record.add_argument('--seconds', type=float, help='capture duration. Omit to stop with Ctrl+C')
    record.add_argument('--extended', action='store_true', help='record native controller port and type information')
    record.add_argument('--sdk-filters', action='store_true', help='use SDK analog and touch reduction defaults')
    record.add_argument('--deadzone', type=int, metavar='WIDTH', help='stock neutral-axis width, 0..127')
    record.add_argument('--filter', type=int, metavar='THRESHOLD', help='stock analog change threshold, 0..255')
    record.add_argument('--screenshot-interval', type=float, metavar='SECONDS',
                        help='embed VCP screenshots in a timestamped CTRL v3 file')
    record.add_argument('--console-log', type=Path, action='append', default=[],
                        help='embed text from a session console.log or tty.log')
    record.add_argument('--console-events', type=Path, action='append', default=[],
                        help='embed typed console events from this host\'s debug-host --events JSONL')
    record.add_argument('--console-channel', type=console_channel, default='all',
                        help='select a stream from --console-events by name, number, user or stdonly')
    record.add_argument('--console-pid', type=integer, help='select a process ID from --console-events')
    record.add_argument('--console-process', help='select a process name from annotated --console-events')
    record.add_argument('--v3', action='store_true',
                        help='emit a timestamped CTRL v3 bundle even without screenshots or console logs '
                             '(v1 is default: v1 streams live and avoids Sony 3.60 psp2ctrl v3 playback crashes)')
    record.add_argument('capture', type=Path, help='new capture file, or - for stdout')
    play = commands.add_parser('play', help='replay captured buttons, sticks, and touch using device timestamps')
    play.add_argument('--socket', '--control', dest='socket', type=Path, required=True)
    play.add_argument('captures', nargs='+', type=Path, metavar='CAPTURE', help='capture filenames, or - for stdin')
    play.add_argument('--order', choices=('listed', 'shuffle', 'random'), default='listed',
                      help='play in order, shuffle each round, or draw files with replacement')
    play.add_argument('--repeat', type=int, default=1, help='number of playlist rounds, 0 repeats until interrupted')
    play.add_argument('--seed', type=integer, help='make shuffle or random order reproducible')
    generator = commands.add_parser('random', help='generate and play timestamped random controller input')
    generator.add_argument('--socket', '--control', dest='socket', type=Path, required=True)
    generator.add_argument('--seconds', type=float, required=True)
    generator.add_argument('--rate', type=float, default=60, help='controller samples per second')
    generator.add_argument('--button', action='append', type=button_probability, default=[], metavar='BUTTON=PROB')
    generator.add_argument('--axis', action='append', type=axis_probability, default=[], metavar='AXIS=PROB:MIN:MAX')
    generator.add_argument('--touch', action='append', type=touch_probability, default=[], metavar='PANEL=PROB')
    generator.add_argument('--seed', type=integer, help='make generated input reproducible')
    generator.add_argument('--capture', type=Path, help='save the generated controller records as a native CTRL file')
    generator.add_argument('--v3', action='store_true',
                           help='save --capture as a timestamped CTRL v3 bundle instead of streamable CTRL v1')
    ports = commands.add_parser('ports', help='list native controller port and device types')
    panel = commands.add_parser('panel-info', help='read native active area, display area and force range')
    panel.add_argument('--panel', type=int, choices=(0, 1), help='select the front (0) or rear (1) panel')
    pad = commands.add_parser('set-pad', help='apply native extended pad emulation to one port')
    pad.add_argument('buttons', type=integer, help='controller button bitmask')
    pad.add_argument('--port', type=int, choices=range(5), default=0)
    pad.add_argument('--device-type', type=integer, default=0, help='native input filter, 0 accepts any type')
    pad.add_argument('--axes', nargs=4, type=integer, metavar=('LX', 'LY', 'RX', 'RY'), default=(128,) * 4)
    pad.add_argument('--wide-axes', nargs=4, type=integer, metavar=('LX', 'LY', 'RX', 'RY'),
                     help='separate offsets for titles in wide analog mode (default: --axes)')
    touch = commands.add_parser('touch', help='play a timed multi-contact touch state and release it')
    touch.add_argument('--socket', '--control', dest='socket', type=Path, required=True)
    touch.add_argument('--panel', type=int, choices=(0, 1), required=True)
    touch.add_argument('--contact', nargs=4, type=integer, action='append', required=True,
                       metavar=('ID', 'FORCE', 'X', 'Y'), help='one contact in native panel coordinates')
    touch.add_argument('--seconds', type=float, default=.5)
    rapid = commands.add_parser('set-rapid-fire', help='set a firmware rapid-fire rule on the built-in port')
    rapid.add_argument('index', type=int, choices=range(16))
    for field in ('mask', 'trigger', 'target'):
        rapid.add_argument(f'--{field}', type=integer, required=True)
    rapid.add_argument('--delay', type=integer, required=True, help='trigger delay in controller samples')
    rapid.add_argument('--make', type=integer, required=True, help='press duration in controller samples')
    rapid.add_argument('--break', dest='break_count', type=integer, required=True,
                       help='release duration in controller samples')
    clear = commands.add_parser('clear-rapid-fire', help='clear a firmware rapid-fire rule')
    clear.add_argument('index', type=int, choices=range(16))
    pair = commands.add_parser('pair-ds3', help='pair one controller connected to this host over USB with the DevKit')
    pair.add_argument('--socket', '--control', dest='socket', type=Path, required=True)
    for command in (ports, panel, pad, rapid, clear):
        command.add_argument('--socket', '--control', dest='socket', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == 'pair-ds3':
        print(json.dumps(pair_ds3(args.socket)))
        return
    if args.command == 'touch':
        if not 1 <= args.seconds * 1_000_000 < (1 << 64):
            parser.error('Specify a positive duration of at least one microsecond')
        if len({contact[0] for contact in args.contact}) != len(args.contact):
            parser.error('Specify each touch contact ID at most once')
        with Pipe(args.socket, PROTOCOL) as pipe:
            Controller(pipe).touch(args.panel, args.contact, duration_us=int(args.seconds * 1_000_000))
        return
    if args.command in ('ports', 'panel-info', 'set-pad', 'set-rapid-fire', 'clear-rapid-fire'):
        print(json.dumps(live_command(args)))
        return
    if args.command == 'random':
        if not (0 < args.seconds * 1_000_000 < (1 << 64)
                and 0 < args.rate and 0 < args.seconds * args.rate <= 0xfffffffe):
            parser.error('Specify a positive duration and rate within the CTRL timestamp and sample bounds')
        if not (args.button or args.axis or args.touch):
            parser.error('Specify at least one --button, --axis or --touch rule')
        if args.v3 and args.capture is None:
            parser.error('--v3 requires --capture')
        if args.capture is not None and args.capture.exists():
            parser.error(f'Capture already exists at {args.capture}')
        with Pipe(args.socket, PROTOCOL) as pipe:
            controller = Controller(pipe)
            panels = {panel: (chance, controller.panel_info(panel)) for panel, chance in dict(args.touch).items()}
            entries = list(random_entries(args.seconds, args.rate, args.button, dict(args.axis), panels,
                                          Random(args.seed)))
            controller.play(entries)
        if args.capture is not None:
            with NamedTemporaryFile(dir=args.capture.parent, prefix='.ctrl-') as output:
                if args.v3:
                    # CTRL v3 buffers all events to build its up-front table and is not supported
                    # by Sony 3.60 psp2ctrl playback; keep v1 as the default unless requested.
                    events = [(RECORD.unpack_from(row)[2] / 1_000_000, 0, row) for row in entries]
                    write_bundle(output, events)
                else:
                    output.write(FILE_HEADER.pack(b'CTRL', 1))
                    output.writelines(entries)
                output.flush()
                os.link(output.name, args.capture)
        return
    if args.command == 'record':
        if args.seconds is not None and (not math.isfinite(args.seconds) or args.seconds <= 0):
            parser.error('--seconds must be positive')
        deadzone = 32 if args.deadzone is None else args.deadzone
        noise = 0 if args.filter is None else args.filter
        if not 0 <= deadzone <= 127 or not 0 <= noise <= 255:
            parser.error('Expected --deadzone in 0..127 and --filter in 0..255')
        filters = args.sdk_filters or args.deadzone is not None or args.filter is not None
        record_options = dict(extended=args.extended,
                              record_filter=RecordFilter(deadzone, noise, args.extended) if filters else None)
        interval = args.screenshot_interval
        if interval is not None and (not math.isfinite(interval) or interval <= 0):
            parser.error('--screenshot-interval must be positive')
        if not args.console_events and (args.console_channel != 'all' or args.console_pid is not None
                                        or args.console_process is not None):
            parser.error('Console selection requires --console-events')
        if args.console_pid is not None and not 0 <= args.console_pid <= 0xffffffff:
            parser.error('--console-pid must be unsigned 32-bit')
        stdout = args.capture == Path('-')
        if not stdout and args.capture.exists():
            parser.error(f'Capture already exists at {args.capture}')
        record_capture(args, record_options, stdout)
        return
    if args.command == 'play':
        if args.repeat < 0:
            parser.error('--repeat must be zero or a positive count')
        if Path('-') in args.captures:
            if args.captures != [Path('-')] or args.repeat != 1 or args.order != 'listed':
                parser.error('Use a single stdin stream with listed order and one repetition')
            entries = capture_stream(sys.stdin.buffer)
            with Pipe(args.socket, PROTOCOL) as pipe:
                Controller(pipe).play_stream(entries)
            return
        playlist = {}
        for capture in dict.fromkeys(args.captures):
            _, events = capture_events(capture.read_bytes())
            entries = controller_entries(events)
            if not any(RECORD.unpack_from(entry)[3] in (0, 1) for entry in entries):
                raise ValueError(f'{capture} contains no pad or touch records')
            playlist[capture] = entries
        with Pipe(args.socket, PROTOCOL) as pipe:
            controller = Controller(pipe)
            for capture in playlist_order(args.captures, args.repeat, args.order, Random(args.seed)):
                controller.play(playlist[capture])
        return
    version, events = capture_events(args.capture.read_bytes())
    entries = controller_entries(events)
    indexed = [dict(kind=KIND_NAMES.get(kind, kind), bytes=len(data), metadata=metadata.hex())
               for kind, data, metadata in events]
    for event, (_, _, metadata) in zip(indexed, events):
        if len(metadata) >= 8:
            timestamp, = struct.unpack_from('<d', metadata)
            if math.isfinite(timestamp):
                event['timestamp_seconds'] = timestamp
    result = dict(version=version, records=len(entries), events=indexed)
    if args.record_fields:
        result['record_fields'] = [record_fields(record) for record in entries]
    if args.extract is not None:
        args.extract.mkdir()
        for index, (_, data, _) in enumerate(events):
            filename = f'event-{index:06d}.bin'
            (args.extract / filename).write_bytes(data)
            indexed[index]['file'] = filename
        (args.extract / 'manifest.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, struct.error) as error:
        sys.exit(f'controller_capture: {error}')
