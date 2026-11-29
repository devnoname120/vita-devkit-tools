#!/usr/bin/env python3
"""Capture CPU PA/PTM packets with Sony's DevKit PAMP service."""
import argparse
from collections import deque
from contextlib import ExitStack, closing, contextmanager, nullcontext, suppress
from dataclasses import asdict, dataclass
import json
import math
import os
from pathlib import Path
from select import select
import signal
from socket import socketpair
import struct
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
import time
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'devkit'))
from dbgp import DBGP
from error_names import describe
from deci4p_client import Pipe
from pamp_wire import HEADER, NOTICE_NAMES, PROTOCOL, STARTED, STOPPED, TRACE_DATA, trace_notice, unpack_packet
from vcp_capture import SocketVcp, frame
from cpu_archive import EMPTY_SCREENSHOT, SCREENSHOT_RGBA, pack_screenshots
from cpu_control import CaptureControl
from cpu_markers import FIBER_CHANNEL, USER_CHANNEL
from cpu_trace import KERNEL_PID, UINT32
from runtime_maps import bind_capture, capture_modules, publish_maps
from target import Debugger


OPEN, CLOSE, FREE, ALLOCATE, CONFIGURE, START, STOP, STATUS, STREAM = 0, 1, 2, 3, 4, 6, 7, 8, 9
REMOVE, SET_PMU, GET_PMU, GPU_SAMPLED_DATA, INSERT_BOOKMARK, PA_CLOCK = 5, 12, 13, 16, 17, 18
NOT_TRACING = 0x28003
WRONG_STATE = 0x28004
BLOCK_BYTES = 128
KERNEL_EVENT_CHANNEL = 6
BUFFER_PRESETS = ('min', 'normal', 'max')
MIB = 1024 * 1024
MAX_DURATION_MS = UINT32
MAX_DURATION_SECONDS = MAX_DURATION_MS / 1000


def buffer_bytes(size, available):
    # PSP2Razor 101AC0B0 selects the preset from the current free PA bytes.
    minimum = min(64 * MIB, available)
    if size == 'min':
        return minimum
    if size == 'normal':
        return max(minimum, available // 2)
    if size == 'max':
        return available
    return size * MIB


def require_width(values, maximum, description):
    if any(type(value) is not int or not 0 <= value <= maximum for value in values):
        raise ValueError(f'{description} must contain integers in 0..{maximum}')


@dataclass(frozen=True)
class BookmarkConfig:
    a_enabled: int
    a_destination: int
    b_enabled: int
    b_destination: int
    controls: int = 0
    threshold_a: int = 0
    threshold_b: int = 0

    def __post_init__(self):
        require_width((self.a_enabled, self.a_destination, self.b_enabled, self.b_destination), 0xffff,
                      'Bookmark masks')
        require_width((self.controls,), 15, 'Bookmark controls')
        require_width((self.threshold_a, self.threshold_b), 0x80, 'Bookmark thresholds')

    def masks(self):
        return (self.a_enabled | self.a_destination << 16, self.b_enabled | self.b_destination << 16)


@contextmanager
def manual_stop():
    """Wake the capture wait without interrupting a partially read DECI reply."""
    reader, writer = socketpair()
    with reader, writer:
        writer.setblocking(False)

        def request_stop(_signum, _frame):
            with suppress(BlockingIOError):
                writer.send(b'\x01')

        previous = signal.signal(signal.SIGINT, request_stop)
        try:
            yield reader
        finally:
            signal.signal(signal.SIGINT, previous)


class PampError(ValueError):
    def __init__(self, command, code):
        self.code = code
        super().__init__(f'PAMP command {command} returned {describe(code)}')


class Pamp:
    """The PAMP wire header follows the DECI header stripped by Pipe."""

    def __init__(self, pipe, on_notice=None):
        self.pipe = pipe
        self.on_notice = on_notice
        self.sequence = 0
        self.stopped = None
        self.inserted_bookmarks = 0

    def send(self, command, arg, words):
        self.sequence += 1
        self.pipe.send(HEADER.pack(command, self.sequence, len(words) * 4, arg) +
                       struct.pack(f'<{len(words)}I', *words))

    def packet(self, deadline):
        opcode, sequence, result, payload = unpack_packet(self.pipe.receive(deadline))
        notice = trace_notice(opcode, sequence, result, payload)
        if notice is not None:
            if opcode == STARTED:
                self.stopped = None
            elif opcode == STOPPED:
                self.stopped = notice['reason']
            if self.on_notice is not None:
                notice['received_monotonic_ns'] = time.monotonic_ns()
                self.on_notice(notice)
            return None
        return opcode, sequence, result, payload

    def response(self, command):
        deadline = time.monotonic() + self.pipe.timeout
        while (reply := self.packet(deadline)) is None:
            pass
        opcode, sequence, result, payload = reply
        if (opcode, sequence) != (command, self.sequence):
            raise ValueError(f'Unexpected PAMP response {opcode:#x}/{sequence}')
        if result:
            raise PampError(opcode, result)
        return payload

    def request(self, command, arg=0, *words):
        self.send(command, arg, words)
        return self.response(command)

    def __enter__(self):
        self.request(OPEN)
        return self

    def __exit__(self, _kind, failure, _trace):
        try:
            self.request(CLOSE)
        except (OSError, ValueError) as error:
            if failure is None:
                raise
            print(f'pamp: closing the session also failed ({error})', file=sys.stderr)

    def allocate_trace(self, unit, size, wrap, record_mask=0x1f):
        require_width((unit,), 1, 'PA buffer unit')
        require_width((size, record_mask), UINT32, 'PAMP buffer extent and record mask')
        if not size or size % BLOCK_BYTES:
            raise ValueError(f'PAMP buffer must contain whole {BLOCK_BYTES}-byte blocks')
        if type(wrap) is not bool or unit == 1 and not wrap:
            raise ValueError('The secondary PAMP buffer requires ring mode')
        self.request(ALLOCATE, unit, int(wrap), size, record_mask, 0, 0)

    def configure(self, mib, mode, pid, wrap, event_mib=0, *, record_mask=0x1f, bookmark_config=None,
                  primary_bytes=None, event_bytes=None, arm_config=None):
        if arm_config is not None:
            if mode not in ('pft', 'pc-sample'):
                raise ValueError('ARM trace settings require PFT or Function Sampling')
            control, timestamp_period, counter_period = arm_config
            require_width((pid, control), UINT32, 'ARM PID and control')
            require_width((timestamp_period, counter_period), 0xffff, 'ARM trace periods')
        available, = self.words(FREE, '<I')
        event_size = event_mib * MIB if event_bytes is None else event_bytes
        size = buffer_bytes(mib, max(0, available - event_size)) if primary_bytes is None else primary_bytes
        require_width((size, event_size, record_mask), UINT32, 'PAMP buffer extents and record mask')
        if not size:
            raise ValueError('The DevKit has no free primary trace memory after the secondary reservation')
        if (size | event_size) % BLOCK_BYTES:
            raise ValueError(f'PAMP buffers must contain whole {BLOCK_BYTES}-byte blocks')
        if size + event_size > available:
            raise ValueError(f'Requested {size + event_size} trace bytes but the DevKit offers {available}')
        self.allocate_trace(0, size, wrap, record_mask)
        user_mask = (1 << FIBER_CHANNEL) | (1 << USER_CHANNEL)
        kernel_mask = 1 << KERNEL_EVENT_CHANNEL
        if event_size:
            self.allocate_trace(1, event_size, True, record_mask)
        if bookmark_config is None:
            # Bank B's FIFO 6 carries scheduler and syscall events. The
            # destination masks steer the selected channels to buffer 1.
            bookmark_config = BookmarkConfig(user_mask, user_mask if event_size else 0,
                                             kernel_mask, kernel_mask if event_size else 0)
        self.set_bookmarks(bookmark_config)
        if mode in ('pft', 'pc-sample'):
            # Stock timestamped cycle-accurate PFT and 2WAR Function Sampling.
            native = (0x10001000, 0xffff, 0) if mode == 'pft' else (0, 0, 1000)
            self.create_arm_trace(pid, 5 if mode == 'pft' else 6, *(native if arm_config is None else arm_config))
        return size

    def create_arm_trace(self, pid, mode, control, timestamp_period, counter_period):
        if mode not in (5, 6):
            raise ValueError('The DevKit supports ARM trace modes 5 and 6')
        require_width((pid, control), UINT32, 'ARM PID and control')
        require_width((timestamp_period, counter_period), 0xffff, 'ARM trace periods')
        self.request(CONFIGURE, 0, control, mode, timestamp_period | counter_period << 16, pid, 0)

    def create_counter_trace(self, selection, interval, values, flags):
        require_width((selection, interval), 0xffff, 'Counter trace selection and interval')
        if len(values) != 3:
            raise ValueError('Counter trace requires three value words')
        require_width((*values, flags), UINT32, 'Counter trace values and flags')
        self.request(CONFIGURE, 1, selection | interval << 16, *values, 0, flags, 0)

    def create_gpu_trace(self, control, interval_a, interval_b, counters, samples):
        if len(counters) != 8 or len(samples) != 8:
            raise ValueError('GPU trace requires eight counter words and eight sample words')
        require_width((interval_a, interval_b), 0xffff, 'GPU trace intervals')
        require_width((control, *counters, *samples), UINT32, 'GPU trace configuration')
        self.request(CONFIGURE, 2, control, interval_a | interval_b << 16, *counters, *samples, 0)

    def destroy_trace(self, kind):
        try:
            trace = ('arm', 'counter', 'gpu').index(kind)
        except ValueError:
            raise ValueError('Trace type must be arm, counter or gpu') from None
        self.request(REMOVE, trace, 0)

    def set_bookmarks(self, config):
        bank_a, bank_b = config.masks()
        self.request(SET_PMU, bank_a, bank_b, config.controls, config.threshold_a, config.threshold_b, 0)

    def get_bookmarks(self):
        return BookmarkConfig(*self.words(GET_PMU, '<4H3I'))

    def insert_bookmark(self, bank, channel, value):
        require_width((bank,), 1, 'Bookmark bank')
        require_width((channel,), 15, 'Bookmark channel')
        require_width((value,), UINT32, 'Bookmark value')
        self.request(INSERT_BOOKMARK, bank, channel, value, 0)

    def gpu_sampled_data(self):
        return self.words(GPU_SAMPLED_DATA, '<4I')

    def words(self, command, fmt):
        payload = self.request(command)
        if len(payload) != struct.calcsize(fmt):
            raise ValueError(f'PAMP response {command} has an invalid body')
        return struct.unpack(fmt, payload)

    def stop(self):
        try:
            self.request(STOP)
        except PampError as error:
            # A buffer-full stop can win the race with our own STOP request.
            if error.code != NOT_TRACING:
                raise
            return False
        return True

    def wait(self, seconds, control, stop, bookmarks=()):
        started = time.monotonic()
        deadline = started + seconds if seconds else None
        pending_bookmarks = deque(sorted(bookmarks, key=lambda item: item[0]))
        sockets = [self.pipe.sock, stop]
        if control is not None:
            sockets.append(control.pipe.sock)
        while self.stopped is None:
            now = time.monotonic()
            remaining = deadline - now if deadline is not None else None
            if remaining is not None and remaining <= 0:
                return 'elapsed'
            if pending_bookmarks:
                until_bookmark = max(0.0, started + pending_bookmarks[0][0] - now)
                remaining = until_bookmark if remaining is None else min(remaining, until_bookmark)
            pending = control is not None and control.events
            ready, _, _ = select(sockets, [], [], 0 if pending else remaining)
            if self.pipe.sock in ready and self.packet(time.monotonic() + self.pipe.timeout) is not None:
                raise ValueError('Unexpected PAMP response during capture')
            if self.stopped is not None:
                break
            if stop in ready:
                return 'manual'
            if control is not None and (pending or control.pipe.sock in ready):
                if cause := control.triggered(time.monotonic() + control.pipe.timeout):
                    return cause
            now = time.monotonic()
            if deadline is not None and now >= deadline:
                return 'elapsed'
            while pending_bookmarks and now >= started + pending_bookmarks[0][0] and self.stopped is None:
                _, bank, channel, value = pending_bookmarks.popleft()
                try:
                    self.insert_bookmark(bank, channel, value)
                except PampError as error:
                    if error.code != WRONG_STATE:
                        raise
                    return 'target'
                self.inserted_bookmarks += 1
                now = time.monotonic()
                if deadline is not None and now >= deadline:
                    break
        return 'target'

    def download(self, output, size, *, unit=0, offset=0, compressed=True):
        if unit not in (0, 1) or not 0 <= offset <= offset + size <= UINT32:
            raise ValueError('Invalid PAMP download unit or extent')
        if not size:
            return
        self.send(STREAM, (0x100 if compressed else 0) | unit, (offset, size, 0))
        count = 0
        inflater = zlib.decompressobj() if compressed else None
        while True:
            frame = self.response(STREAM)
            if not 4 <= len(frame) <= 4 + 0x10000:
                raise ValueError('Invalid PAMP stream frame')
            more, = struct.unpack_from('<I', frame)
            if more not in (0, 1):
                raise ValueError('Invalid PAMP continuation flag')
            data = frame[4:]
            if inflater is None:
                if len(data) != min(size - count, 0x10000) or bool(more) != (count + len(data) < size):
                    raise ValueError('Invalid uncompressed PAMP stream length')
            else:
                data = inflater.decompress(data, size - count + 1)
                if count + len(data) > size or inflater.unconsumed_tail or inflater.unused_data:
                    raise ValueError('PAMP stream exceeds its reported size')
            count += len(data)
            output.write(data)
            if not more:
                if count != size or (inflater is not None and not inflater.eof):
                    raise ValueError('PAMP stream ended before its reported size')
                return
            if inflater is not None and inflater.eof:
                raise ValueError('PAMP continuation after the compressed stream ended')


def screenshot(socket_path, boundary):
    try:
        with closing(SocketVcp(socket_path, timeout=5)) as vcp:
            _, width, height, pixels = frame(vcp, (0, 1))
        return SCREENSHOT_RGBA, width, height, bytes(pixels)
    except (OSError, RuntimeError, ValueError) as error:
        print(f'pamp: {boundary} screenshot unavailable ({error})', file=sys.stderr)
        return EMPTY_SCREENSHOT


def validate_capture(args, *, before_launch=False):
    title_control = args.listen != 'none' or args.frames != 0
    if (args.mode != 'events' or title_control) and not before_launch:
        minimum_pid = KERNEL_PID if args.mode == 'pft' and not title_control else KERNEL_PID + 1
        if args.pid is None or not minimum_pid <= args.pid <= UINT32:
            if minimum_pid == KERNEL_PID:
                raise ValueError('PFT requires --pid for a user process or 0x10005 for the kernel')
            raise ValueError('PC sampling and title controls require --pid for a user process')
    if args.seconds is None:
        args.seconds = 30 if title_control else 1
    if not math.isfinite(args.seconds) or not 0 <= args.seconds <= MAX_DURATION_SECONDS:
        raise ValueError(f'--seconds must be in [0, {MAX_DURATION_SECONDS:.3f}]')
    if not math.isfinite(args.listen_timeout) or not 0 <= args.listen_timeout <= MAX_DURATION_SECONDS:
        raise ValueError(f'--listen-timeout must be in [0, {MAX_DURATION_SECONDS:.3f}]')
    if not 0 <= args.frames < 0xffffffff:
        raise ValueError('--frames must be in 0..4294967294')
    if ((args.mib not in BUFFER_PRESETS and (type(args.mib) is not int or not 0 < args.mib < 4096))
            or not 0 < args.event_mib < 4096):
        raise ValueError('Use a PAMP buffer preset or --mib and --event-mib in 1..4095')
    if getattr(args, 'event_bytes', None) is not None and args.event_buffer is None:
        raise ValueError('--event-bytes requires --event-buffer')
    if getattr(args, 'arm_config', None) is not None and args.mode == 'events':
        raise ValueError('--arm-config requires --mode pft or pc-sample')
    if args.output.exists():
        raise ValueError(f'Output already exists at {args.output}')
    if args.event_buffer is not None:
        if args.event_buffer.resolve() == args.output.resolve() or args.event_buffer.exists():
            raise ValueError(f'Choose a separate, new event file at {args.event_buffer}')
    if args.runtime_maps is not None:
        if args.mode not in ('pft', 'pc-sample') or args.pid == KERNEL_PID:
            raise ValueError('--runtime-maps requires PFT or Function Sampling of a user process')
        if args.runtime_maps in (args.output, args.event_buffer) or args.runtime_maps.exists():
            raise ValueError(f'Choose a new runtime map directory at {args.runtime_maps}')
    if args.screenshots is not None:
        destinations = (args.output, args.event_buffer, args.runtime_maps)
        if args.screenshots.exists() or any(args.screenshots.resolve() == path.resolve()
                                            for path in destinations if path is not None):
            raise ValueError(f'Choose a separate, new screenshot file at {args.screenshots}')
    notices = getattr(args, 'notices', None)
    if notices is not None:
        destinations = (args.output, args.event_buffer, args.runtime_maps, args.screenshots)
        if notices.exists() or any(notices.resolve() == path.resolve() for path in destinations if path is not None):
            raise ValueError(f'Choose a separate, new notification file at {notices}')


def capture(args, *, startup=None, stopped_title=None, record_mask=0x1f, bookmark_config=None, bookmarks=(),
            report_bookmarks=False, download_range=None, compressed=True):
    """Capture to the requested paths, optionally resuming a newly loaded SELF after START."""
    title_control = args.listen != 'none' or args.frames != 0
    if (startup is not None and title_control) or (stopped_title is not None and not title_control):
        raise ValueError('Choose the startup path for the requested title hooks')
    with ExitStack() as output, NamedTemporaryFile(dir=args.output.parent, prefix='.pamp-') as work:
        events = (output.enter_context(NamedTemporaryFile(dir=args.event_buffer.parent, prefix='.pamp-'))
                  if args.event_buffer is not None else None)
        frames = (output.enter_context(NamedTemporaryFile(dir=args.screenshots.parent, prefix='.pamp-'))
                  if args.screenshots is not None else None)
        maps = None
        if args.runtime_maps is not None:
            maps = Path(output.enter_context(TemporaryDirectory(dir=args.runtime_maps.parent,
                                                               prefix='.pamp-maps-')))
        include_identity = getattr(args, 'capture_module_identity', False)
        notice_path = getattr(args, 'notices', None)
        notices = output.enter_context(notice_path.open('x', encoding='utf-8', buffering=1)) if notice_path else None

        def report_notice(notice):
            notices.write(json.dumps(notice, separators=(',', ':')) + '\n')

        with Pipe(args.socket, PROTOCOL, timeout=15) as pipe, Pamp(pipe, report_notice if notices else None) as pamp:
            clock_mhz, = pamp.words(PA_CLOCK, '<I')
            allocation = pamp.configure(args.mib, args.mode, args.pid, args.wrap,
                                        args.event_mib if events is not None else 0,
                                        record_mask=record_mask, bookmark_config=bookmark_config,
                                        primary_bytes=getattr(args, 'primary_bytes', None),
                                        event_bytes=getattr(args, 'event_bytes', None),
                                        arm_config=getattr(args, 'arm_config', None))
            if report_bookmarks:
                print(json.dumps(dict(bookmark_config=asdict(pamp.get_bookmarks()))), flush=True)
            with ExitStack() as stack:
                control = None
                if startup is not None:
                    debugger, resume = startup
                    if maps is not None:
                        manifest = capture_modules(debugger, maps, include_identity=include_identity)
                elif title_control:
                    debug = stack.enter_context(Pipe(args.socket, DBGP))
                    control = stack.enter_context(CaptureControl(debug, args.pid, startup=stopped_title is not None))
                    if stopped_title is not None:
                        stopped_title(control)
                        if not control.hooks:
                            print('occam: ScePerf is absent at startup. Title capture hooks are unavailable.',
                                  file=sys.stderr)
                    if args.listen in ('start', 'all'):
                        control.wait_start(args.listen_timeout)
                    if maps is not None:
                        manifest = capture_modules(control, maps, include_identity=include_identity)
                    if control.hooks:
                        control.begin(args.frames, args.listen in ('stop', 'all'))
                elif maps is not None:
                    with Pipe(args.socket, DBGP) as pipe_db:
                        debugger = Debugger(pipe_db, args.pid)
                        with debugger.stopped():
                            manifest = capture_modules(debugger, maps, include_identity=include_identity)
                if frames is not None:
                    start_image = screenshot(args.socket, 'start')
                with manual_stop() as stop:
                    pamp.request(START)
                    try:
                        if startup is not None:
                            resume()
                        elif control is not None:
                            control.run()
                        cause = pamp.wait(args.seconds, control, stop, bookmarks)
                    finally:
                        requested_stop = pamp.stop()
                    if not requested_stop:
                        cause = 'target'
                if frames is not None:
                    end_image = screenshot(args.socket, 'end')
            if frames is not None:
                frames.write(pack_screenshots((start_image, end_image)))
            full, size, event_size = pamp.words(STATUS, '<3I')
            if size > allocation or size % BLOCK_BYTES:
                raise ValueError(f'PAMP returned an invalid primary trace extent ({size} bytes)')
            if not size:
                raise ValueError('PAMP returned an empty primary trace')
            offset = 0
            if download_range is not None:
                offset, count = download_range
                if offset + count > size:
                    raise ValueError(f'Primary download range exceeds the {size}-byte trace')
                size = count
            pamp.download(work, size, offset=offset, compressed=compressed)
            if events is not None:
                if event_size > args.event_mib * MIB or event_size % BLOCK_BYTES:
                    raise ValueError(f'PAMP returned an invalid event trace extent ({event_size} bytes)')
                pamp.download(events, event_size, unit=1, compressed=compressed)
        work.flush()
        if maps is not None:
            bind_capture(maps, manifest, work)
        publish = publish_maps(maps, args.runtime_maps) if maps is not None else nullcontext()
        with publish:
            linked = []
            try:
                for staged, destination in ((events, args.event_buffer), (frames, args.screenshots),
                                            (work, args.output)):
                    if staged is not None:
                        staged.flush()
                        os.link(staged.name, destination)
                        linked.append((staged.name, destination))
            except BaseException:
                for source, destination in reversed(linked):
                    with suppress(FileNotFoundError):
                        if os.path.samefile(source, destination):
                            destination.unlink()
                raise
    print(f'{args.output}  {size} bytes, PA timebase {clock_mhz} MHz, '
          f'buffer full flag {full}, stop {cause}, PAMP code {pamp.stopped}')
    if events is not None:
        print(f'{args.event_buffer}  {event_size} bytes of native PA events')
    if frames is not None:
        print(f'{args.screenshots}  {sum(bool(image[3]) for image in (start_image, end_image))}/2 screenshots')
    if maps is not None:
        print(f'{args.runtime_maps / "run.json"}  {len(manifest["executable"])} executable regions, '
              f'{len(manifest["inaccessible"])} inaccessible')
    if bookmarks:
        print(f'{pamp.inserted_bookmarks}/{len(bookmarks)} host bookmarks inserted')


def bookmark_argument(value):
    delay, bank, channel, word = value.split(':')
    delay = float(delay)
    if not math.isfinite(delay) or delay < 0:
        raise ValueError('Bookmark delay must be finite and nonnegative')
    bank, channel, word = map(lambda item: int(item, 0), (bank, channel, word))
    require_width((bank,), 1, 'Bookmark bank')
    require_width((channel,), 15, 'Bookmark channel')
    require_width((word,), UINT32, 'Bookmark value')
    return delay, bank, channel, word


def range_argument(value):
    offset, length = (int(number, 0) for number in value.split(':'))
    if offset < 0 or length <= 0 or offset + length > UINT32 or (offset | length) % BLOCK_BYTES:
        raise ValueError('The download range must use nonempty, aligned PA blocks')
    return offset, length


def byte_extent(value):
    size = int(value, 0)
    if not 0 < size <= UINT32 or size % BLOCK_BYTES:
        raise argparse.ArgumentTypeError(f'expected a positive byte count aligned to {BLOCK_BYTES}')
    return size


def arm_configuration(value):
    control, timestamp_period, counter_period = (int(part, 0) for part in value.split(':'))
    require_width((control,), UINT32, 'ARM control')
    require_width((timestamp_period, counter_period), 0xffff, 'ARM trace periods')
    return control, timestamp_period, counter_period


def inspect(argv):
    parser = argparse.ArgumentParser(prog='pamp.py inspect', description='Query a fresh native PAMP session.')
    parser.add_argument('--socket', type=Path, required=True)
    args = parser.parse_args(argv)
    with Pipe(args.socket, PROTOCOL) as pipe, Pamp(pipe) as pamp:
        free, = pamp.words(FREE, '<I')
        clock, = pamp.words(PA_CLOCK, '<I')
        print(json.dumps(dict(free_bytes=free, clock_mhz=clock, bookmarks=asdict(pamp.get_bookmarks()),
                              gpu_sampled_data=pamp.gpu_sampled_data()), indent=2))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'inspect':
        return inspect(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__, epilog='Use pamp.py inspect to query PA configuration.')
    parser.add_argument('--socket', type=Path, required=True)
    parser.add_argument('output', type=Path, help='new file for the native 128-byte PA blocks')
    parser.add_argument('--mode', choices=('events', 'pft', 'pc-sample'), default='events')
    parser.add_argument('--arm-config', type=arm_configuration, metavar='CONTROL:TIMESTAMP_PERIOD:COUNTER_PERIOD',
                        help='override the three stock ARM trace parameters for raw native capture')
    parser.add_argument('--pid', type=lambda value: int(value, 0),
                        help='debuggable process for PFT or PC sampling, or 0x10005 for kernel PFT')
    parser.add_argument('--seconds', type=float,
                        help='elapsed stop limit (1 s, or 30 s with title controls); 0 disables it. '
                             'Press Ctrl-C during capture to stop and save.')
    parser.add_argument('--listen', choices=('none', 'start', 'stop', 'all'), default='none',
                        help='listen for sceRazorCpuStartCapture / sceRazorCpuStopCapture')
    parser.add_argument('--listen-timeout', type=float, default=30,
                        help='seconds to wait for the title start (0 waits indefinitely)')
    parser.add_argument('--frames', type=int, default=0, help='stop after this many sceRazorCpuSync frames')
    buffer = parser.add_mutually_exclusive_group()
    buffer.add_argument('--mib', type=int, default=16, help='primary PAMP buffer in MiB')
    buffer.add_argument('--buffer-size', choices=BUFFER_PRESETS, dest='mib', help='SDK primary buffer preset')
    buffer.add_argument('--bytes', type=byte_extent, dest='primary_bytes', help='exact primary buffer bytes')
    parser.add_argument('--wrap', action='store_true', help='keep the last buffer window when full')
    parser.add_argument('--event-buffer', type=Path,
                        help='route kernel and libperf bookmarks to a separate native PA file')
    parser.add_argument('--notices', type=Path, metavar='JSONL',
                        help='stream native PAMP start, stop and data notifications as they arrive')
    event_size = parser.add_mutually_exclusive_group()
    event_size.add_argument('--event-mib', type=int, default=4, help='secondary event buffer in MiB')
    event_size.add_argument('--event-bytes', type=byte_extent, help='exact byte capacity for --event-buffer')
    parser.add_argument('--screenshots', type=Path, metavar='FRAMES.SSHT',
                        help='save native start and end screenshots for rzr_write.py')
    parser.add_argument('--runtime-maps', type=Path, metavar='DIRECTORY',
                        help='save loaded executable bytes and a capture-bound manifest for user-process CPU tracing')
    parser.add_argument('--record-mask', type=lambda value: int(value, 0), default=0x1f,
                        help='native primary record mask (default 0x1f)')
    parser.add_argument('--bookmark-config', type=Path, metavar='JSON',
                        help='set a_enabled, a_destination, b_enabled, b_destination and optional controls/thresholds')
    parser.add_argument('--bookmark', action='append', type=bookmark_argument, default=[],
                        metavar='SECONDS:BANK:CHANNEL:VALUE', help='inject a host bookmark during capture')
    parser.add_argument('--read-bookmarks', action='store_true', help='report native bookmark controls before START')
    parser.add_argument('--uncompressed', action='store_true', help='download native raw PAMP chunks')
    parser.add_argument('--download-range', type=range_argument, metavar='OFFSET:BYTES',
                        help='download an aligned range of the primary trace instead of its whole extent')
    args = parser.parse_args()
    try:
        validate_capture(args)
        require_width((args.record_mask,), UINT32, 'PAMP record mask')
        config = BookmarkConfig(**json.loads(args.bookmark_config.read_text())) if args.bookmark_config else None
        if config is not None and args.event_buffer is None and (config.a_destination or config.b_destination):
            raise ValueError('Bookmark routing to the secondary buffer requires --event-buffer')
    except (ValueError, TypeError) as error:
        parser.error(str(error))
    capture(args, record_mask=args.record_mask, bookmark_config=config, bookmarks=args.bookmark,
            report_bookmarks=args.read_bookmarks, download_range=args.download_range, compressed=not args.uncompressed)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, zlib.error) as error:
        sys.exit(f'pamp: {error}')
