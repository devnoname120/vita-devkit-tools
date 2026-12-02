"""Read Sony DTrace hardware-buffer records from native PAMP trace blocks."""

from contextlib import contextmanager
import mmap
from pathlib import Path
from select import select
import sys
from tempfile import TemporaryFile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'razor'))
from pamp import ALLOCATE, BLOCK_BYTES, FREE, PROTOCOL, SET_PMU, START, STATUS, Pamp
from cpu_trace import TAGS, WORDS
from deci4p_client import Pipe
from vita_prof import DtraceError


def decode_hardware(data, max_run):
    """Return per-CPU bytes and preserve only complete length-tagged runs."""
    if len(data) % BLOCK_BYTES:
        raise DtraceError('DTrace PA data ends within a 128-byte block')

    buffers = [bytearray() for _ in range(4)]
    pending = [bytearray() for _ in range(4)]
    remaining = [0] * 4
    abandoned = set()
    gaps = 0
    sequence = None

    def append(cpu, payload):
        take = min(len(payload), remaining[cpu])
        if not take:
            return
        pending[cpu].extend(payload[:take])
        remaining[cpu] -= take
        if not remaining[cpu]:
            buffers[cpu].extend(pending[cpu])
            pending[cpu].clear()

    def bookmark(source, value):
        # Bank B, register zero, CPU master 1..4. The other PA signals
        # share these blocks but never enter a DTrace buffer.
        cpu = ((source >> 21) & 0x3f) - 1
        if source >> 27 != 0x10 or not 0 <= cpu < 4 or cpu in abandoned:
            return
        if remaining[cpu]:
            append(cpu, value.to_bytes(4, 'little'))
        elif value >> 24 == 0xa0 and 0 < (length := value & 0xffffff) <= max_run:
            remaining[cpu] = length
        else:
            abandoned.add(cpu)

    for offset in range(0, len(data), BLOCK_BYTES):
        current, *tags = TAGS.unpack_from(data, offset)
        if sequence is not None and current != (sequence + 1) & 0xffff:
            gaps += 1
            abandoned.update(range(4))
            break
        sequence = current
        for slot, tag in enumerate(tags):
            if tag & 0x8000:
                gaps += 1
                abandoned.update(range(4))
                break
            packet_type = (tag >> 8) & 0x7f
            start = offset + 16 + slot * 16
            if packet_type in (0x7c, 0x7d, 0x7e):
                first, second, third, fourth = WORDS.unpack_from(data, start)
                if packet_type != 0x7e:
                    bookmark(first, second)
                if packet_type != 0x7c:
                    bookmark(third, fourth)
            elif packet_type == 0x7f:
                # The reference DTrace reader’s fourth case reads compact payload
                # from this capture-relative word, not the counted pair.
                at = 16 * (offset // BLOCK_BYTES) + 2 * slot + 28
                packed = data[at:at + 4]
                cpu = (packed[3] >> 2) & 3
                length = packed[3] & 3
                if length and cpu not in abandoned:
                    if remaining[cpu]:
                        abandoned.add(cpu)
                    else:
                        buffers[cpu].extend(packed[:length])
        if gaps:
            break
    incomplete = sorted(abandoned | {cpu for cpu, left in enumerate(remaining) if left})
    return tuple(buffers), dict(gaps=gaps, incomplete_cpus=incomplete,
                                cpu_bytes=[len(buffer) for buffer in buffers])


class HardwareCapture:
    def __init__(self, pamp, output=None):
        self.pamp = pamp
        self.output = output
        self.started = False
        self.allocation = 0

    def start(self):
        size, = self.pamp.words(FREE, '<I')
        self.allocation = size - size % BLOCK_BYTES
        if not self.allocation:
            raise DtraceError('The DevKit has no PAMP capture memory')
        # Match the normal unit-zero allocation and all bookmark-channel
        # masks from dtrace.exe's fill_hw configuration.
        self.pamp.request(ALLOCATE, 0, 0, self.allocation, 0, 0, 0)
        self.pamp.request(SET_PMU, 0xffff, 0xffff, 0, 0, 0, 0)
        self.pamp.request(START)
        self.started = True

    def stopped(self):
        pipe = self.pamp.pipe
        while self.pamp.stopped is None and select([pipe.sock], [], [], 0)[0]:
            if self.pamp.packet(time.monotonic() + pipe.timeout) is not None:
                raise DtraceError('Unexpected PAMP reply during DTrace capture')
        return self.pamp.stopped is not None

    def stop(self):
        if self.started:
            self.pamp.stop()
            self.started = False

    def read(self, max_run):
        self.stop()
        full, size, _ = self.pamp.words(STATUS, '<3I')
        if size > self.allocation or size % BLOCK_BYTES:
            raise DtraceError(f'Invalid DTrace PA capture extent ({size} bytes)')
        with TemporaryFile() as file:
            destination = self.output if self.output is not None else file
            self.pamp.download(destination, size)
            if size:
                destination.flush()
                with mmap.mmap(destination.fileno(), size, access=mmap.ACCESS_READ) as raw:
                    buffers, details = decode_hardware(raw, max_run)
            else:
                buffers, details = decode_hardware(b'', max_run)
        return buffers, dict(details, extent=size, full=bool(full), stop_code=self.pamp.stopped)


@contextmanager
def hardware_capture(socket, output):
    with Pipe(socket, PROTOCOL) as pipe, Pamp(pipe) as pamp:
        capture = HardwareCapture(pamp, output)
        try:
            yield capture
        finally:
            capture.stop()
