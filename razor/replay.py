#!/usr/bin/env python3
"""Drive a native Razor replay service through an existing DevKit host."""
import argparse
import json
import math
import os
from pathlib import Path
import struct
import sys
from tempfile import NamedTemporaryFile
import time

from target import output_path
from dbgp import DBGP
from deci4p_client import Pipe, ProtocolUnavailable
from process_snapshot import select_process, uid
from rep import read_rep
from title_lifecycle import TITLE_ID, command, wait_operation


PROTOCOL = 0x2d000
REQUEST = struct.Struct('<5I')
RESPONSE = struct.Struct('<6I')
MEMORY_RANGE = struct.Struct('<3I')
MAX_MEMORY_RANGES = (0x10800 - REQUEST.size) // MEMORY_RANGE.size
GET_STATUS, LOAD, DRAW, GET_SURFACE, GET_MEMORY, SWITCH_SLOT = 0, 1, 2, 3, 9, 10
SET_POWER_MODE, PREPARE_TRACE, STOP_TRACE, SET_DRAWS, SET_CLEAR = 4, 5, 6, 7, 8
TRIGGER_CAPTURE, SET_JOB_OVERLAP = 11, 12
GET_SURFACE_ENABLE_DRAWS = 13
MAX_SCENES = 128
MAX_DRAWS = 0x32000 // 8 - 1
MAX_LOAD_PATH_BYTES = 259
MAX_CAPTURE_PATH_BYTES = 512
REPLAY_LOADED = 0x80000000
LOAD_PROGRESS = 0x80000001
GET_DATA = 0x80000002
BAD_RANGE, INVALID_HANDLE = 0x40006, 0x40007

LOAD_ERROR_LABELS = {
    1: 'could not open the replay file',
    2: 'could not read a complete replay record',
    4: 'could not allocate replay memory',
    6: 'invalid replay image',
    7: 'too many replay scenes (maximum 128)',
    8: 'too many replay jobs (maximum 512)',
    9: 'too many replay render targets (maximum 64)',
    10: 'too many replay VDM commands (maximum 25,599)',
    15: 'too many replay result buffers (maximum 128)',
    0x1005: 'replay relocation table exceeds the native size limit',
    0x1007: 'replay slot or required base image unavailable',
}


def load_error_reason(result):
    label = LOAD_ERROR_LABELS.get(result)
    return f' ({label})' if label else ''


def replay_path(path, limit):
    encoded = path.encode('utf-8')
    if not encoded or b'\0' in encoded:
        raise ValueError('Invalid Razor replay path')
    if len(encoded) + 1 > limit:
        raise ValueError(f'Razor replay path is too long (at most {limit} bytes including the terminator)')
    return encoded + b'\0'


def replay_draws(records):
    jobs, scenes = [], []
    for row, _ in records:
        if row['kind'] == 'job':
            jobs.append((row['first_draw'], row['end_draw']))
        elif row['kind'] == 'scene':
            scenes.append((row['first_job'], row['jobs']))
    if not jobs or any(not 0 <= first <= end <= MAX_DRAWS for first, end in jobs):
        raise ValueError('Invalid replay job draw ranges')
    if len(scenes) > MAX_SCENES:
        raise ValueError('Replay contains too many scenes')
    by_scene = []
    for first_job, count in scenes:
        if not count or not 0 <= first_job < first_job + count <= len(jobs):
            raise ValueError('Replay scene refers to missing jobs')
        by_scene.append(jobs[first_job:first_job + count])
    return max(end for _, end in jobs), by_scene


def tracked_draw_mask(records, draw, surface_scene, only):
    """Select draws within one scene and leave all other scenes enabled."""
    draw_count, by_scene = replay_draws(records)
    if not 0 <= surface_scene < len(by_scene):
        raise ValueError('Readback scene is outside the replay image')
    selected = [scene for scene, ranges in enumerate(by_scene)
                if any(first <= draw < end for first, end in ranges)]
    if len(selected) != 1:
        raise ValueError('Selected draw must belong to exactly one replay scene')
    scene, = selected
    enabled = {i for index, ranges in enumerate(by_scene) if index != scene
               for first, end in ranges for i in range(first, end)}
    scene_draws = {i for first, end in by_scene[scene] for i in range(first, end)}
    keep = {draw} if only else {i for i in scene_draws if i <= draw}
    if (scene_draws - keep) & enabled:
        raise ValueError('Disabled draw indices are shared with another replay scene')
    enabled.update(keep)
    return draw_count, enabled, len(by_scene), (scene,) if only else ()


def draw_selection(draw_count, scenes, scene, enabled, all_draws, base_mask):
    if scene is None:
        if base_mask is not None:
            raise ValueError('--base-mask requires --scene')
        if any(not 0 <= draw < draw_count for draw in enabled):
            raise ValueError('Selected draw lies outside the native replay image')
        return range(draw_count) if all_draws else enabled
    if not 0 <= scene < len(scenes):
        raise ValueError('Selected scene lies outside the native replay image')
    selected = {i for first, end in scenes[scene] for i in range(first, end)}
    keep = selected if all_draws else set(enabled)
    if not keep <= selected:
        raise ValueError('Selected draw lies outside the requested scene')
    if base_mask is None:
        base = set(range(draw_count))
    else:
        if len(base_mask) != (draw_count + 7) // 8 or int.from_bytes(base_mask, 'little') >> draw_count:
            raise ValueError('Base mask does not match the replay draw count')
        base = {i for i in range(draw_count) if base_mask[i // 8] & (1 << (i % 8))}
    changes = (base & selected) ^ keep
    if any(i in changes for index, ranges in enumerate(scenes) if index != scene
           for first, end in ranges for i in range(first, end)):
        raise ValueError('Changed draw indices are shared with another replay scene')
    return (base - selected) | keep


class ReplayResponseError(ValueError):
    def __init__(self, opcode, result, payload, detail=''):
        super().__init__(f'Replay response {opcode:#x} failed ({result:#x}){detail}')
        self.result = result
        self.payload = payload


class Replay:
    """Sony replay messages inside the DECI4p user channel."""

    def __init__(self, pipe):
        self.pipe = pipe
        self.transaction = 0

    def send(self, operation, data=b''):
        self.transaction += 1
        self.pipe.send(REQUEST.pack(operation, self.transaction, len(data), 0, 0) + data)

    def receive(self, deadline, expected):
        while True:
            frame = self.pipe.receive(deadline)
            if len(frame) < RESPONSE.size:
                raise ValueError('Truncated replay response')
            opcode, transaction, size, result, _, _ = RESPONSE.unpack_from(frame)
            if size != len(frame) - RESPONSE.size:
                raise ValueError('Invalid replay response length')
            if transaction != self.transaction:
                continue
            if opcode not in expected:
                raise ValueError(f'Unexpected replay response operation {opcode:#x}')
            if result:
                detail = ''
                if opcode == SET_POWER_MODE and size == 4:
                    detail = f' (ScePower {struct.unpack_from("<I", frame, RESPONSE.size)[0]:#010x})'
                if opcode == REPLAY_LOADED and size == 8:
                    load_result, active = struct.unpack_from('<IB3x', frame, RESPONSE.size)
                    active_slot = 'none' if active == 0xff else str(active)
                    detail = (f' (loader result {load_result:#x}, active slot {active_slot})'
                              + load_error_reason(load_result))
                raise ReplayResponseError(opcode, result, frame[RESPONSE.size:], detail)
            return dict(opcode=opcode, transaction=transaction), frame[RESPONSE.size:]

    def request(self, operation, data=b''):
        self.send(operation, data)
        return self.receive(time.monotonic() + self.pipe.timeout, (operation,))

    def info(self):
        header, data = self.request(GET_STATUS)
        if len(data) != 12:
            raise ValueError('Invalid Razor replay status length')
        state, value, available = struct.unpack('<3I', data)
        return dict(header, state=state, state_value=value, replay_loaded=bool(available))

    def load(self, path, slot, progress=None):
        encoded = replay_path(path, MAX_LOAD_PATH_BYTES)
        if not 0 <= slot < 2:
            raise ValueError('Razor replay slot must be 0 or 1')
        self.request(LOAD, bytes([slot]) + encoded)
        while True:
            deadline = time.monotonic() + self.pipe.timeout
            packet, data = self.receive(deadline, (REPLAY_LOADED, LOAD_PROGRESS))
            if packet['opcode'] == REPLAY_LOADED:
                if len(data) != 8:
                    raise ValueError('Invalid replay load completion length')
                load_result, active = struct.unpack('<IB3x', data)
                if load_result:
                    raise ValueError(f'Replay load failed ({load_result:#x})' + load_error_reason(load_result))
                return dict(packet, active_slot=active)
            if len(data) != 4:
                raise ValueError('Invalid replay load progress length')
            percent, = struct.unpack('<I', data)
            if percent > 100:
                raise ValueError('Invalid replay load progress percentage')
            if progress is not None:
                progress(percent)

    def draw(self, index, slot, clear_surfaces):
        if not 0 <= slot < 2:
            raise ValueError('Razor replay slot must be 0 or 1')
        # RazorReplayApp::ProcessSetDrawIndex enables draws 0..index.
        response, data = self.request(DRAW, struct.pack('<IBBxx', index, clear_surfaces, slot))
        return dict(response, payload_hex=data.hex())

    def select_slot(self, slot):
        if not 0 <= slot < 2:
            raise ValueError('Razor replay slot must be 0 or 1')
        response, data = self.request(SWITCH_SLOT, bytes([slot]))
        return dict(response, payload_hex=data.hex())

    def set_draws(self, count, enabled, slot):
        if not 0 <= slot < 2 or not 0 <= count <= MAX_DRAWS:
            raise ValueError('Invalid draw count or replay slot')
        return self._set_mask(SET_DRAWS, count, enabled, slot, 'draw')

    def set_clear(self, count, enabled, slot):
        if not 0 <= slot < 2 or not 0 < count <= MAX_SCENES:
            raise ValueError('Invalid scene count or replay slot')
        return self._set_mask(SET_CLEAR, count, enabled, slot, 'scene')

    def _set_mask(self, operation, count, enabled, slot, kind):
        mask = bytearray((count + 7) // 8)
        for index in enabled:
            if not 0 <= index < count:
                raise ValueError(f'{kind.capitalize()} index {index} is outside the image')
            mask[index // 8] |= 1 << (index % 8)
        # The SDK accepts a complete LSB-first bitmap with the final chunk flag.
        response, body = self.request(operation, bytes([1, slot]) + mask)
        if body:
            raise ValueError(f'Unexpected replay {kind} mask reply data')
        return response

    def set_power_mode(self, mode):
        if mode not in (0, 1, 2):
            raise ValueError('Razor replay power mode must be 0, 1 or 2')
        response, body = self.request(SET_POWER_MODE, struct.pack('<I', mode))
        if len(body) != 4:
            raise ValueError('Invalid replay power mode reply length')
        return dict(response, power_result=struct.unpack('<i', body)[0])

    def set_job_overlap(self, enabled):
        # The native word selects a finish after each scene when nonzero.
        response, body = self.request(SET_JOB_OVERLAP, struct.pack('<I', not enabled))
        if body != bytes(4):
            raise ValueError('Invalid replay job overlap reply')
        return response

    def trigger_capture(self, path):
        encoded = replay_path(path, MAX_CAPTURE_PATH_BYTES)
        self.send(TRIGGER_CAPTURE, encoded)
        # The SDK uses StopTraceRender's response opcode for wrong-state errors.
        reply, body = self.receive(time.monotonic() + self.pipe.timeout, (TRIGGER_CAPTURE, STOP_TRACE))
        if reply['opcode'] != TRIGGER_CAPTURE or body:
            raise ValueError('Invalid replay trigger capture reply')
        return reply

    def trace_mode(self, start, finish_each_scene=False, clear_each_frame=False):
        if start:
            response, body = self.request(PREPARE_TRACE, bytes([finish_each_scene, clear_each_frame]))
        else:
            response, body = self.request(STOP_TRACE)
        if body:
            raise ValueError('Unexpected replay trace mode reply data')
        return response

    def read_bytes(self, handle, offset, size, output, *, draw=None, scene=None,
                   clear_surfaces=False, force_store=False, enable_through_draw=False):
        if draw is None:
            self.read_memory_ranges(((handle, offset, size),), output)
            return
        memory_range = self._memory_range(handle, offset, size)
        operation = GET_SURFACE_ENABLE_DRAWS if enable_through_draw else GET_SURFACE
        self.send(operation, memory_range + struct.pack('<BB2xII', clear_surfaces, force_store, draw, scene))
        self._receive_readback(size, output)

    @staticmethod
    def _memory_range(handle, offset, size):
        if not 0 <= handle <= 0xffffffff or not 0 <= offset < 0xffffffff or not 0 < size <= 0xffffffff - offset:
            raise ValueError('Invalid replay memory extent')
        return MEMORY_RANGE.pack(handle, offset, size)

    def read_memory_ranges(self, ranges, output, *, keep_valid=False):
        """Drain one native batch and optionally report every range result."""
        if not 0 < len(ranges) <= MAX_MEMORY_RANGES:
            raise ValueError('Invalid number of replay memory ranges')
        self.send(GET_MEMORY, b''.join(self._memory_range(*extent) for extent in ranges))
        failure = None
        reports = []
        output_offset = 0
        for handle, offset, size in ranges:
            destination = output if failure is None else None
            error = self._receive_readback(size, destination, range_errors=True)
            if keep_valid:
                reports.append(dict(handle=handle, offset=offset, size=size,
                                    result=error.result if error else 0,
                                    output_offset=None if error else output_offset))
                if error is None:
                    output_offset += size
            elif error is not None and failure is None:
                failure = error
        if keep_valid:
            return reports
        if failure is not None:
            raise failure

    def _receive_readback(self, size, output, *, range_errors=False):
        remain = size
        while remain:
            try:
                _, data = self.receive(time.monotonic() + self.pipe.timeout, (GET_DATA,))
            except ReplayResponseError as error:
                if not range_errors or error.result not in (BAD_RANGE, INVALID_HANDLE):
                    raise
                if remain != size or error.payload != struct.pack('<I', 1):
                    raise ValueError('Invalid replay range error trailer') from error
                return error
            if len(data) <= 4:
                raise ValueError('Empty replay data reply')
            last, = struct.unpack_from('<I', data)
            remain -= len(data) - 4
            if remain < 0 or last != int(remain == 0):
                raise ValueError('Replay data length or final-chunk flag disagrees with the request')
            if output is not None:
                output.write(data[4:])
        return None


def load_progress(percent):
    print(f'Replay load: {percent}%', file=sys.stderr, flush=True)


def submit_target_operation(socket_path, timeout, operation, *arguments):
    token = command(socket_path, 'target-submit ' + json.dumps([None, operation, *arguments]))
    try:
        result = wait_operation(socket_path, token, timeout)
    except (TimeoutError, KeyboardInterrupt):
        command(socket_path, 'target-cancel-client ' + token)
        raise
    if not result['success']:
        raise ValueError(f'Target {operation} failed: {result}')
    return result


def host0_player_path(path):
    # LOADP accepts host0:/path and DBGP may report it as host0:path.
    return 'host0:' + path.removeprefix('host0:').removeprefix('/') if path.startswith('host0:') else path


def disconnect_replay(socket_path, pid, player, timeout):
    # The stock disconnect closes its custom protocol and terminates the
    # replay process through the target manager. Match the launched player
    # before sending the PID-scoped termination on this target.
    with Pipe(socket_path, PROTOCOL, timeout=timeout) as pipe:
        Replay(pipe).info()
        with Pipe(socket_path, DBGP, timeout=timeout) as debug:
            process = select_process(debug, hex(pid))
            if host0_player_path(process['path']) != host0_player_path(player):
                raise ValueError(f'PID {pid:#x} runs {process["path"]!r}, expected {player!r}')
    return submit_target_operation(socket_path, timeout, 'kill', hex(pid))


def launch_replay(socket_path, player, title_id, image, timeout, progress=None):
    # The replay channel is shared across titles. An existing responder
    # might belong to an independent session.
    try:
        with Pipe(socket_path, PROTOCOL, timeout=min(timeout, 1)) as pipe:
            Replay(pipe).info()
    except (TimeoutError, ConnectionError, ProtocolUnavailable):
        pass
    else:
        raise ValueError('A replay player already responds on this DevKit')

    pid = submit_target_operation(socket_path, timeout, 'launch', player, '-titleid', title_id)['pid']
    try:
        deadline = time.monotonic() + timeout
        while (remaining := deadline - time.monotonic()) > 0:
            try:
                pipe = Pipe(socket_path, PROTOCOL, timeout=min(remaining, 1))
            except (TimeoutError, ConnectionError, ProtocolUnavailable):
                time.sleep(.1)
                continue
            with pipe:
                link = Replay(pipe)
                try:
                    ready = link.info()
                except (TimeoutError, ConnectionError):
                    time.sleep(.1)
                    continue
                if ready['state'] != 0 or ready['replay_loaded']:
                    raise ValueError('The launched replay player is not idle with an empty image slot')
                pipe.timeout = timeout
                loaded = link.load(image, 0, progress)
                return dict(pid=pid, title_id=title_id, player=player, image=image, load=loaded)
        raise TimeoutError(f'Replay player in PID {pid:#x} did not announce readiness')
    except BaseException:
        try:
            submit_target_operation(socket_path, timeout, 'kill', hex(pid))
        except (OSError, ValueError) as error:
            print(f'replay: could not end PID {pid:#x} after failed setup ({error})', file=sys.stderr)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', '--control', dest='socket', type=Path, required=True)
    parser.add_argument('--timeout', type=float, default=30, help='seconds per reply')
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('info', help='query the replay SELF')
    load = commands.add_parser('load', help='load an already generated native .rep image')
    load.add_argument('path', help='.rep path relative to host0')
    load.add_argument('--host0', type=Path, required=True)
    load.add_argument('--progress', action='store_true', help='print device load percentages to stderr')
    start = commands.add_parser('start', help='launch a staged replay player and load slot 0')
    start.add_argument('path', help='input or output REP path relative to host0')
    start.add_argument('--host0', type=Path, required=True)
    start.add_argument('--player', required=True, help='staged player SELF path relative to host0')
    start.add_argument('--title-id', required=True, help='AppMgr title ID for the replay process')
    start.add_argument('--capture', type=Path, help='compile this SGX or GPU RZR to the requested REP first')
    frames = start.add_mutually_exclusive_group()
    frames.add_argument('--frame', type=int, metavar='ID',
                        help='compile the given native SGX stream frame instead of the first')
    frames.add_argument('--all-frames', action='store_true', help='compile all captured frames into one aggregate replay')
    start.add_argument('--progress', action='store_true', help='print device load percentages to stderr')
    disconnect = commands.add_parser('disconnect', help='close the replay connection and terminate its player')
    disconnect.add_argument('pid', type=uid, help='player PID reported by start')
    disconnect.add_argument('--player', required=True, help='host0: player path reported by start')
    draw = commands.add_parser('draw', help='select a draw index in the replay image')
    draw.add_argument('index', type=int)
    draw.add_argument('--clear-surfaces', action='store_true')
    select = commands.add_parser('select-slot', help='switch replay slot')
    draws = commands.add_parser('set-draws', help='enable a selection of draws in the slot')
    clear = commands.add_parser('set-clear', help='select scenes whose output allocations are cleared')
    for command, kind in ((draws, 'draw'), (clear, 'scene')):
        command.add_argument('image', type=Path, help='local copy of the REP loaded in the slot')
        selection = command.add_mutually_exclusive_group(required=True)
        selection.add_argument('--enable', type=int, action='append', help=f'{kind} index to enable, repeatable')
        selection.add_argument('--none', action='store_true', help=f'disable the mask for every {kind}')
        if command is draws:
            selection.add_argument('--all', action='store_true', help='enable all selected draws')
    draws.add_argument('--scene', type=int, help='change draw flags for one scene')
    draws.add_argument('--base-mask', type=bytes.fromhex, help='existing LSB-first mask in hex (default: all enabled)')
    power = commands.add_parser('set-power-mode', help='select the SDK power configuration')
    power.add_argument('mode', type=int, choices=(0, 1, 2), help='0 for mode A, 1 for B, 2 for C')
    overlap = commands.add_parser('set-job-overlap', help='change whether repeated replay waits after each scene')
    overlap.add_argument('mode', choices=('on', 'off'))
    capture = commands.add_parser('trigger-capture', help='arm an SGX snapshot for the next replay frame')
    capture.add_argument('path', help='.sgx path relative to host0')
    capture.add_argument('--host0', type=Path, required=True)
    prepare = commands.add_parser('prepare-trace', help='render the selected replay repeatedly for profiling')
    prepare.add_argument('--finish-each-scene', action='store_true', help='wait for each scene before submitting the next')
    prepare.add_argument('--clear-each-frame', action='store_true', help='clear all output surfaces every iteration')
    commands.add_parser('stop-trace', help='stop repeated replay and restore draw and clear settings')
    for command in (load, draw, select, draws, clear):
        command.add_argument('--slot', type=int, choices=(0, 1), default=0)
    memory = commands.add_parser('read-memory', help='download bytes from a replay allocation')
    memory.add_argument('--range', action='append', nargs=3, type=lambda value: int(value, 0),
                        metavar=('HANDLE', 'OFFSET', 'SIZE'), default=[],
                        help='append a range from the same request to the output (repeatable)')
    memory.add_argument('--keep-valid', action='store_true',
                        help='save successful ranges, report each result and return 1 if any range failed')
    surface = commands.add_parser('read-surface', help='render through a scene and download surface bytes')
    track = commands.add_parser('track-surface', help='step through one scene while rendering the other scenes')
    for command in (memory, surface, track):
        command.add_argument('handle', type=lambda value: int(value, 0), help='replay allocation handle')
        command.add_argument('offset', type=lambda value: int(value, 0))
        command.add_argument('size', type=lambda value: int(value, 0))
        command.add_argument('output', type=Path)
    for command in (surface, track):
        command.add_argument('--draw', type=int, required=True)
        command.add_argument('--scene', type=int, required=True, help='scene to render and read')
        command.add_argument('--force-store', action='store_true')
    surface.add_argument('--clear-surfaces', action='store_true')
    surface.add_argument('--enable-through-draw', action='store_true',
                         help='enable every draw at or before the selected index')
    track.add_argument('--image', type=Path, required=True, help='local copy of the loaded REP')
    track.add_argument('--slot', type=int, choices=(0, 1), default=0)
    track.add_argument('--only-selected', action='store_true', help='clear the selected draw\'s scene and isolate it')
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('--timeout must be positive and finite')
    if args.action == 'disconnect':
        if not args.player.startswith('host0:/') or '\0' in args.player:
            parser.error('--player must be the host0: path reported by start')
        print(json.dumps(disconnect_replay(args.socket, args.pid, args.player, args.timeout), indent=2))
        return
    for name in ('index', 'handle', 'offset', 'size', 'draw', 'scene'):
        value = getattr(args, name, None)
        if value is not None and not 0 <= value <= 0xffffffff:
            parser.error(f'{name} must fit an unsigned 32-bit field')
    if args.action in ('load', 'start'):
        source, target_path = output_path(args.host0.resolve(), args.path, '.rep', allow_utf8=True)
        replay_path(target_path, MAX_LOAD_PATH_BYTES)
        if (args.action == 'load' or args.capture is None) and not source.is_file():
            parser.error(f'No native replay image at {source}')
    if args.action == 'start':
        if (args.frame is not None or args.all_frames) and args.capture is None:
            parser.error('--frame and --all-frames require --capture')
        if not TITLE_ID.fullmatch(args.title_id):
            parser.error('--title-id must contain nine uppercase letters or digits')
        player_file, player_path = output_path(
            args.host0.resolve(), args.player, Path(args.player).suffix, allow_utf8=True)
        if not player_file.is_file():
            parser.error(f'No staged replay player at {player_file}')
        source_warning = None
        if args.capture is not None:
            from rep_compile import build_replay

            compiled = build_replay(args.capture.read_bytes(), frame=args.frame, all_frames=args.all_frames)
            source_warning = compiled.source_warning
            image = compiled.encode()
            replay_draws(read_rep(image))
            source.parent.mkdir(parents=True, exist_ok=True)
            with NamedTemporaryFile(dir=source.parent, prefix='.replay-') as work:
                work.write(image)
                work.flush()
                os.link(work.name, source)
        else:
            replay_draws(read_rep(source.read_bytes()))
        result = launch_replay(args.socket, player_path, args.title_id, target_path, args.timeout,
                               load_progress if args.progress else None)
        if source_warning is not None:
            result['source_warning'] = source_warning
        print(json.dumps(result, indent=2))
        return
    if args.action == 'trigger-capture':
        if not args.host0.is_dir():
            parser.error('--host0 must identify the directory served by the debug host')
        capture_file, target_path = output_path(args.host0.resolve(), args.path, '.sgx', allow_utf8=True)
        replay_path(target_path, MAX_CAPTURE_PATH_BYTES)
        if capture_file.exists():
            parser.error(f'Capture already exists at {capture_file}')
        capture_file.parent.mkdir(parents=True, exist_ok=True)
    if args.action == 'set-draws':
        draw_count, scenes = replay_draws(read_rep(args.image.read_bytes()))
        enabled = draw_selection(draw_count, scenes, args.scene, args.enable or (), args.all, args.base_mask)
    if args.action == 'set-clear':
        scene_count = sum(info['kind'] == 'scene' for info, _ in read_rep(args.image.read_bytes()))
        if not scene_count or any(not 0 <= index < scene_count for index in args.enable or ()):
            parser.error('Selected scene lies outside the native replay image')
    if args.action == 'track-surface':
        track_mask = tracked_draw_mask(read_rep(args.image.read_bytes()), args.draw, args.scene,
                                       args.only_selected)
    exit_code = 0
    with Pipe(args.socket, PROTOCOL, timeout=args.timeout) as pipe:
        replay = Replay(pipe)
        if args.action == 'info':
            result = replay.info()
        elif args.action == 'load':
            result = replay.load(target_path, args.slot, load_progress if args.progress else None)
        elif args.action == 'draw':
            result = replay.draw(args.index, args.slot, args.clear_surfaces)
        elif args.action == 'select-slot':
            result = replay.select_slot(args.slot)
        elif args.action == 'set-draws':
            result = replay.set_draws(draw_count, enabled, args.slot)
        elif args.action == 'set-clear':
            result = replay.set_clear(scene_count, args.enable or (), args.slot)
        elif args.action == 'set-power-mode':
            result = replay.set_power_mode(args.mode)
        elif args.action == 'set-job-overlap':
            result = replay.set_job_overlap(args.mode == 'on')
        elif args.action == 'trigger-capture':
            result = replay.trigger_capture(target_path)
        elif args.action == 'prepare-trace':
            result = replay.trace_mode(True, args.finish_each_scene, args.clear_each_frame)
        elif args.action == 'stop-trace':
            result = replay.trace_mode(False)
        else:
            options = {key: getattr(args, key) for key in ('draw', 'scene', 'clear_surfaces',
                       'force_store', 'enable_through_draw') if hasattr(args, key)}
            reports = None
            with NamedTemporaryFile(dir=args.output.parent, prefix='.replay-') as work:
                if args.action == 'track-surface':
                    draw_count, enabled, scene_count, clear_scenes = track_mask
                    replay.select_slot(args.slot)
                    replay.set_draws(draw_count, enabled, args.slot)
                    replay.set_clear(scene_count, clear_scenes, args.slot)
                    options['draw'] = draw_count - 1
                if args.action == 'read-memory':
                    ranges = [(args.handle, args.offset, args.size), *args.range]
                    reports = replay.read_memory_ranges(ranges, work, keep_valid=args.keep_valid)
                else:
                    replay.read_bytes(args.handle, args.offset, args.size, work, **options)
                size = work.tell()
                work.flush()
                os.link(work.name, args.output)
            result = dict(output=str(args.output), bytes=size)
            if reports is not None:
                result['ranges'] = reports
                exit_code = int(any(row['result'] for row in reports))
    print(json.dumps(result, indent=2))
    return exit_code


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        sys.exit(f'replay: {error}')
