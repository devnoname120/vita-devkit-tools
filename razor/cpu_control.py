"""Use ScePerf's DevKit hooks for title-controlled CPU captures."""
import sys
import struct
import time
from select import select

from target import Debugger, in_segment


MODULE = 'ScePerf'
SIGNATURE = bytes.fromhex('de be ad be be be ef be')
CONTROL = struct.Struct('<10I')


class CaptureControl(Debugger):
    """Install temporary DBGP breakpoints at the native libperf trigger hooks."""

    def __init__(self, pipe, pid, *, startup=False):
        super().__init__(pipe, pid)
        self.startup = startup
        self.hooks = {}
        self.points = {}
        self.dirty = False
        self.running = False
        self.exited = False
        self.resume_on_exit = True

    def __enter__(self):
        self.attach()
        resume = False
        try:
            resume = self.suspend()
            if self.startup:
                if resume:
                    raise ValueError(f'LOADP did not leave PID {self.pid:#x} stopped at startup')
                self.resume_on_exit = False
                # Occam scans the initial stopped process. Its PRX-load
                # callback does not revisit ScePerf when a title loads it later.
                segments = next((regions for module, regions in self.modules() if module == b'ScePerf'), None)
                if segments is None:
                    return self
            elif not resume:
                raise ValueError('Title-controlled capture needs a running process')
            else:
                segments = self.segments(MODULE)
            self.address = self.control_pointer(MODULE, segments, SIGNATURE)
            if self.address & 3 or not in_segment(segments, self.address, CONTROL.size, 2):
                raise ValueError('ScePerf control block is outside writable module memory')
            fields = CONTROL.unpack(self.read(self.address, CONTROL.size))
            if fields[0] != 5 or fields[6] != CONTROL.size:
                raise ValueError('Unsupported ScePerf CPU control block')
            self.saved = fields[7:9]
            if self.saved[1] & 1:
                raise ValueError('ScePerf already has an active capture')
            # PSP2Razor 101B28C0 arms +20. 101B6D50 arms +16 and
            # +36 for title stop and frame countdown expiry respectively.
            self.hooks = {'title-start': fields[5], 'title-stop': fields[4],
                          'frames': fields[9]}
            for name, addr in self.hooks.items():
                if not in_segment(segments, addr & ~1, 2, 1):
                    raise ValueError(f'ScePerf {name} hook is outside executable module memory')
            return self
        except BaseException:
            try:
                self.detach(resume)
            except (OSError, ValueError) as error:
                print(f'pamp: DBGP detach also failed ({error})', file=sys.stderr)
            raise

    def __exit__(self, _kind, failure, _trace):
        if self.exited:
            return
        cleanup = []
        actions = [self.hold]
        if self.dirty:
            actions.append(self.restore)
        actions.extend(lambda number=number: self.clear_point(number, watch=False)
                       for number, _ in self.points.values())
        for action in actions:
            try:
                action()
            except (OSError, ValueError) as error:
                cleanup.append(str(error))
        try:
            self.detach(resume=self.resume_on_exit)
        except (OSError, ValueError) as error:
            cleanup.append(str(error))
        if cleanup:
            message = 'DBGP cleanup failed (' + ', '.join(cleanup) + ')'
            if failure is None:
                raise ValueError(message)
            print(f'pamp: {message}', file=sys.stderr)

    def restore(self):
        flags, = struct.unpack('<I', self.read(self.address + 32, 4))
        self.write(self.address + 28, struct.pack('<II', self.saved[0],
                                                  (flags & ~1) | (self.saved[1] & 1)))

    def hold(self):
        if self.running:
            self.resume_on_exit = self.suspend()
            self.running = False

    def run(self):
        self.resume()
        self.running = True

    def arm(self, name):
        address = self.hooks[name]
        # libperf's v5 table gives ARM or tagged Thumb function addresses.
        # On 3.65 the hooks are ARM NOP / BX LR stubs.
        number = self.breakpoint(address & ~1, thumb=address & 1)
        self.points[name] = number, address & ~1

    def begin(self, frames, listen_stop):
        if frames:
            self.arm('frames')
        if listen_stop:
            self.arm('title-stop')
        # The first sync marks the start of the first full frame.
        self.dirty = True
        self.write(self.address + 28, struct.pack('<II', frames + 1 if frames else 0,
                                                  self.saved[1] | 1))

    def triggered(self, deadline):
        event = self.read_event(deadline)
        if event is None:
            return None
        opcode, payload = event
        if opcode in (0xc8, 0xca):
            if len(payload) >= 4 and struct.unpack_from('<I', payload)[0] == self.pid:
                self.exited = True
                self.running = False
                raise ValueError('Title exited during CPU capture')
            return None
        if opcode != 0xc0:
            return None
        if len(payload) < 88:
            raise ValueError('Truncated DBGP stop notification')
        process_size, pid = struct.unpack_from('<II', payload)
        if pid != self.pid:
            return None
        self.running = False
        self.resume_on_exit = False
        if not 88 <= process_size <= len(payload) - 12:
            raise ValueError('Invalid DBGP stop record extent')
        tid, = struct.unpack_from('<I', payload, process_size + 4)
        reason, = struct.unpack_from('<I', payload, 0x44)
        if reason == 0x20004 and tid:
            pc, = struct.unpack_from('<I', self.registers(tid), 15 * 4)
            for name, (number, address) in self.points.items():
                if pc == address:
                    self.resume_on_exit = True
                    self.clear_point(number, watch=False)
                    del self.points[name]
                    return name
        raise ValueError(f'Unexpected DBGP stop in PID {pid:#x} (reason {reason:#x})')

    def wait_start(self, seconds):
        if self.hooks:
            self.arm('title-start')
        self.run()
        deadline = time.monotonic() + seconds if seconds else None
        try:
            while True:
                if deadline is None and not self.events:
                    select([self.pipe.sock], [], [])
                if self.triggered(deadline or time.monotonic() + self.pipe.timeout) == 'title-start':
                    return
        except TimeoutError as error:
            if deadline is None:
                raise
            raise TimeoutError(f'No ScePerf start trigger within {seconds:g} s') from error
