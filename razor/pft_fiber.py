"""Identify SceFiber stack transfers and their recorded logical contexts."""
from dataclasses import dataclass
from hashlib import sha256
import mmap
from typing import Optional


# Exact Thumb context routines from SceFiber on the 3.65 DevKit. The
# digest covers the entry points, save/restore sequences and shared BLX.
STUB_PREFIX = bytes.fromhex('8446dcf81020dcf81430dcf80cd0')
STUB_BYTES = 0x11e
STUB_SHA256 = '3f21d476361a847ea6eb1c9afa011bce157e13fed239f25c2e6ac9171f5cffb2'
START = (0, 0x64)
RESTORE = (0xb0, 0xe4)
SAVE_RETURN, TRANSFER = 0xae, 0x5a

# Both SceUlt entry functions share the loaded module. Hash only instructions
# before the first relocated address, including the calls that distinguish
# the ULT entry and the worker scheduler entry.
ULT_PREFIX = bytes.fromhex('10b5d0f8a820d0f8ac10081c')
ULT_WORKER_OFFSET = 0x12ae
ULT_SIGNATURES = (
    (0, 26, 'c475af1d95956676fcdb1c111c866d0c83a05d0d8744b30a2e4daf3c09739aed'),
    (ULT_WORKER_OFFSET, 22, 'b7b10cc96a8e7839c616ee44a8ca0261d77c8caa7608053c66f0254bfa8a52c2'),
)
ULT_FIRST_RUN, ULT_RESUME, ULT_EXIT = 6, 7, 11


def find_loaded_code(image_args, prefix, signatures, module):
    images = iter(image_args)
    addresses = set()
    for path, address, offset, size in zip(images, images, images, images):
        address, offset, size = int(address), int(offset), int(size)
        with open(path, 'rb') as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
            cursor, end = offset, offset + size
            while (cursor := data.find(prefix, cursor, end)) != -1:
                if all(cursor + at + length <= end
                       and sha256(data[cursor + at:cursor + at + length]).hexdigest() == digest
                       for at, length, digest in signatures):
                    addresses.add(address + cursor - offset)
                cursor += len(prefix)
    if len(addresses) != 1:
        raise ValueError(f'Expected one verified {module} context routine map. Supply the loaded executable bytes.')
    return addresses.pop()


def find_fiber_code(image_args):
    return find_loaded_code(image_args, STUB_PREFIX, ((0, STUB_BYTES, STUB_SHA256),), 'SceFiber')


@dataclass(frozen=True)
class UltEntries:
    entry: int
    scheduler: int


def find_ult_entries(image_args):
    entry = find_loaded_code(image_args, ULT_PREFIX, ULT_SIGNATURES, 'SceUlt')
    return UltEntries(entry, entry + ULT_WORKER_OFFSET)


@dataclass
class SuspendedFiber:
    pc: int
    stack: list
    cycle: int
    generation: int
    thread: tuple
    segment: int
    core: int
    offset: int
    run: Optional['FiberRun']
    window: tuple


@dataclass(frozen=True)
class FiberRun:
    start: int
    stop: int
    object_id: int
    ordinal: int
    kind: str = 'fiber'
    start_incident: int = 0
    stop_incident: int = 0

    @property
    def terminal(self):
        return self.kind == 'ult' and self.stop_incident == ULT_EXIT

    def matches_entry(self, route):
        if self.kind == 'ult':
            return ((route == 'ult' and self.start_incident == ULT_FIRST_RUN)
                    or (route == 'restore' and self.start_incident == ULT_RESUME))
        return route in ('fiber', 'restore')


class Fibers:
    """Track logical stacks switched through SceFiber, including ULT stacks."""

    def __init__(self, code, spans, thread, parked, ult_entries=None):
        self.code = code
        self.spans = spans
        self.thread = thread
        self.parked = parked
        self.ult_entries = ult_entries
        self.scheduler = False
        self.active_run = None
        self.known = True
        self.checkpoint = None
        self.route = None
        self.suspended_thread = None
        self.last_run_stop = 0

    def route_to(self, target):
        if self.route == 'restore':
            return 'restore'
        if self.route == 'start':
            if self.ult_entries is not None:
                if target == self.ult_entries.scheduler:
                    return 'scheduler'
                if target == self.ult_entries.entry:
                    return 'ult'
            return 'fiber'
        return None

    def key(self, run):
        return self.thread[0], run.kind, run.object_id

    def suspend(self, saved):
        if saved.run is None:
            self.suspended_thread = saved
        else:
            self.parked[self.key(saved.run)] = saved

    def take(self, run):
        if run is None:
            saved, self.suspended_thread = self.suspended_thread, None
            return saved
        return self.parked.pop(self.key(run), None)

    def saved_for(self, run, target, window):
        if run is None:
            saved = self.suspended_thread
        else:
            saved = self.parked.get(self.key(run))
            if saved is not None and (saved.run.ordinal + 1 != run.ordinal or saved.run.stop > run.start):
                return None
        if saved is not None and saved.pc == target and saved.window[0] <= window[1]:
            return saved
        return None

    def instruction_range(self, start):
        offset = start - self.code
        if offset in START:
            self.route = 'start'
        elif offset in RESTORE:
            self.route = 'restore'
        elif not 0 <= offset < STUB_BYTES:
            self.route = None

    def after_switch_out(self, begin, end):
        run = self.active_run
        if run is not None:
            if run.kind == 'fiber':
                # SceFiber emits the switch-out record before the transfer.
                begin = max(begin, run.stop)
            else:
                # The ULT worker records the switch-out after taking the stack.
                end = min(end, run.stop)
        return (begin, end) if begin <= end else None

    def in_window(self, begin, end, *, route):
        floor = self.active_run.stop if self.active_run is not None else self.last_run_stop
        return [run for run in self.spans if floor <= run.start <= end and begin < run.stop
                and run.matches_entry(route)]

    def destination(self, begin, end, *, route):
        scopes = self.in_window(begin, end, route=route)
        if not scopes:
            return True, None
        if len(scopes) == 1:
            run = scopes[0]
            if run.start <= begin <= end < run.stop:
                return True, run
        return False, None

    def restore_with_idle(self, target, window):
        """Disambiguate a wide clock window using recorded runs and exact saved PCs."""
        runs = self.in_window(*window, route='restore')
        candidates = []
        for run in runs:
            saved = self.saved_for(run, target, window)
            if saved is not None:
                candidates.append((run, saved))
        root = self.saved_for(None, target, window)
        if root is not None and (self.scheduler or (
                self.active_run is not None and window[1] >= self.active_run.stop)):
            candidates.append((None, root))
        if len(candidates) == 1:
            return candidates[0]
        return None, None

    def transfer_time(self, target, window):
        """Order transfers by the native switch-out and switch-in markers."""
        begin, end = window
        root = self.suspended_thread
        route = self.route_to(target)
        if route in (None, 'scheduler') or (route == 'restore' and root is not None and root.pc == target):
            return begin
        runs = self.in_window(begin, end, route=route)
        return max(begin, min(run.start for run in runs)) if runs else begin
