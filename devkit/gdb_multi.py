"""All-stop GDB sessions for an explicit set of DevKit processes."""
from collections import deque
from contextlib import ExitStack
import re
from select import select
import struct
import time

from dbgp import PROCESS_NOT_FOUND, DbgpError


def split_thread_id(raw, current_pid):
    if raw.startswith(b'p'):
        process, _, thread = raw[1:].partition(b'.')
        return int(process, 16) or current_pid, int(thread or b'-1', 16)
    return current_pid, int(raw, 16)


def thread_id(pid, tid):
    return f'p{pid:x}.{tid:x}'.encode()


class MultiTarget:
    def __init__(self, targets, remote, packet_size, *, attach=None):
        self.targets = targets
        self.remote = remote
        self.packet_size = packet_size
        self.pid = next(iter(targets))
        self.continue_selection = None
        self.last_reply = None
        self.thread_ids = []
        self.thread_offset = 0
        self.attach = attach
        self.pending = deque()
        self.supported = targets[self.pid].command(b'qSupported')
        self.extended = False
        self.detached = False

    @property
    def finished(self):
        return not self.targets and (self.detached or not self.extended)

    def drop(self, pid):
        del self.targets[pid]
        self.pending = deque((process, reply) for process, reply in self.pending if process != pid)
        if self.last_reply is not None and self.last_reply[0] == pid:
            self.last_reply = None
        if self.continue_selection is not None and split_thread_id(self.continue_selection, self.pid)[0] == pid:
            self.continue_selection = None
        if self.pid == pid:
            self.pid = None

    def stop_reply(self, pid, reply):
        target = self.targets[pid]
        if reply.startswith(b'W'):
            reply += f';process:{pid:x}'.encode()
            self.drop(pid)
        else:
            self.pid = pid
            if reply.startswith(b'S'):
                reply = b'T' + reply[1:] + b'thread:' + thread_id(pid, target.pick_thread()) + b';'
            else:
                reply = re.sub(rb'thread:([0-9a-f]+);',
                               lambda match: b'thread:' + thread_id(pid, int(match[1], 16)) + b';', reply)
        self.last_reply = pid, reply
        return reply

    def record_notice(self, event):
        if event is None:
            return
        opcode, payload = event
        offset = 4 if opcode == 0xc0 else 0
        if opcode not in (0xc0, 0xc8, 0xca) or len(payload) < offset + 4:
            return
        pid, = struct.unpack_from('<I', payload, offset)
        target = self.targets.get(pid)
        if target is None or target.finished:
            return
        try:
            reply = target.stopped_event(opcode, payload, multiprocess=True)
        except DbgpError as error:
            if error.result == PROCESS_NOT_FOUND:
                return
            raise
        if reply is None:
            return
        target.last_stop = reply
        if target.finished:
            # A vanished process can no longer supply registers for an older stop.
            self.pending = deque((process, stop) for process, stop in self.pending if process != pid)
        self.pending.append((pid, reply))

    def collect_notices(self):
        if not self.targets:
            return
        port = next(iter(self.targets.values())).port
        deadline = time.monotonic() + port.pipe.timeout
        while port.events or select([port.pipe.sock], [], [], 0)[0]:
            self.record_notice(port.read_event(deadline))

    def stop_peers(self, running):
        failures = []
        stopped = []
        for pid in running:
            if self.targets[pid].finished or any(process == pid for process, _ in self.pending):
                continue
            try:
                self.targets[pid].port.suspend()
            except DbgpError as error:
                # A terminal notification can be queued before the suspend reply.
                if error.result != PROCESS_NOT_FOUND:
                    failures.append(error)
            else:
                stopped.append(pid)
            self.collect_notices()
        if failures:
            raise ConnectionError(f'Could not restore all-stop state: {failures[0]}') from failures[0]
        return stopped

    def wait(self, running):
        port = self.targets[running[0]].port
        while True:
            if self.pending:
                self.stop_peers(running)
                return self.pending.popleft()
            if not port.events:
                readable, _, _ = select([port.pipe.sock, self.remote.connection], [], [])
                if port.pipe.sock not in readable:
                    command = self.remote.byte()
                    if command in (ord('+'), ord('-')):
                        continue
                    if command != 3:
                        raise ValueError('Expected a GDB interrupt while the target was running')
                    stopped = self.stop_peers(running)
                    if self.pending:
                        return self.pending.popleft()
                    if stopped:
                        return self.pid if self.pid in stopped else stopped[0], b'S02'
                    deadline = time.monotonic() + port.pipe.timeout
                    while not self.pending:
                        self.record_notice(port.read_event(deadline))
                    return self.pending.popleft()
            self.record_notice(port.read_event(time.monotonic() + port.pipe.timeout))

    def threads(self, target, *, native=False):
        try:
            return target.port.threads() if native else target.threads()
        except DbgpError as error:
            if error.result == PROCESS_NOT_FOUND:
                self.collect_notices()
                if target.finished:
                    return {}
            raise

    def run(self, actions):
        if self.pending:
            return self.stop_reply(*self.pending.popleft())
        native = {pid: set(self.threads(target, native=True)) for pid, target in self.targets.items()
                  if not target.finished}
        self.collect_notices()
        if self.pending:
            return self.stop_reply(*self.pending.popleft())
        selected = {pid: {} for pid in native}
        for action in actions:
            verb, _, selector = action.partition(b':')
            if verb not in (b'c', b's'):
                return b''
            pid, tid = split_thread_id(selector, self.pid) if selector not in (b'', b'-1') else (-1, -1)
            pids = native if pid == -1 else (pid,)
            if pid == -1 and tid != -1:
                raise ValueError('A specific thread requires a process ID')
            for process in pids:
                if process not in native:
                    raise ValueError('Process is outside the debugging session')
                if tid == -1:
                    matches = native[process]
                else:
                    thread = tid or self.targets[process].execution_thread()
                    if thread not in native[process]:
                        raise ValueError('Expected a native thread in the requested process')
                    matches = (thread,)
                for thread in matches:
                    selected[process].setdefault(thread, verb)
        selected = {pid: actions for pid, actions in selected.items() if actions}
        if not selected:
            raise ValueError('No threads selected for continue')
        steps = [(pid, tid) for pid, threads in selected.items() for tid, verb in threads.items() if verb == b's']
        if steps:
            if len(steps) != 1 or len(selected) != 1:
                raise ValueError('An all-stop software step runs one process')
            pid, tid = steps[0]
            target = self.targets[pid]
            target.thread = tid
            stopped = pid
            notice = None
            previous_stop = target.last_stop

            def wait_for_step():
                nonlocal stopped, notice
                stopped, notice = self.wait([pid])
                return notice

            keep = () if selected[pid].keys() == native[pid] else tuple(selected[pid])
            reply = target.step(wait=wait_for_step, only=keep)
            if stopped != pid:
                # The temporary breakpoint belongs only to the stepping process.
                target.last_stop = previous_stop
                reply = notice
            return self.stop_reply(stopped, reply)

        running = []
        start_failure = None
        with ExitStack() as stack:
            for pid, threads in selected.items():
                try:
                    keep = () if threads.keys() == native[pid] else tuple(threads)
                    stack.enter_context(self.targets[pid].continuing(keep))
                except (OSError, ValueError) as error:
                    self.stop_peers(running)
                    if isinstance(error, DbgpError) and error.result == PROCESS_NOT_FOUND and self.pending:
                        stopped, reply = self.pending.popleft()
                    else:
                        start_failure = error
                    break
                running.append(pid)
            else:
                stopped, reply = self.wait(running)
        if start_failure is not None:
            raise start_failure
        return self.stop_reply(stopped, reply)

    def next_thread_page(self):
        page = []
        thread_bytes = 1
        while self.thread_offset < len(self.thread_ids):
            pid, tid = self.thread_ids[self.thread_offset]
            target = self.targets.get(pid)
            if target is None or target.finished:
                self.thread_offset += 1
                continue
            identifier = thread_id(pid, tid)
            length = len(identifier) + bool(page)
            if thread_bytes + length > self.packet_size:
                break
            thread_bytes += length
            self.thread_offset += 1
            page.append(identifier)
        return b'm' + b','.join(page) if page else b'l'

    def command(self, packet):
        self.collect_notices()
        if self.pid is None or self.targets[self.pid].finished:
            self.pid = next((pid for pid, target in self.targets.items() if not target.finished), None)
        target = self.targets.get(self.pid)
        if packet.startswith(b'qSupported'):
            if b'multiprocess+' not in packet.partition(b':')[2].split(b';'):
                raise ValueError('This session requires GDB multiprocess protocol support')
            return self.supported + b';multiprocess+'
        if packet == b'!':
            self.extended = True
            return b'OK'
        if packet.startswith(b'vAttach;'):
            pid = int(packet[8:], 16)
            if self.attach is None or pid in self.targets:
                return b'E01'
            self.attach(pid)
            self.collect_notices()
            if self.targets[pid].finished:
                self.drop(pid)
                return b'E01'
            return self.stop_reply(pid, b'S05')
        if packet in (b'?', b'\x03'):
            if self.pending:
                return self.stop_reply(*self.pending.popleft())
            if self.last_reply is not None:
                return self.last_reply[1]
            return self.stop_reply(self.pid, b'S05') if target is not None else b'E01'
        if packet.startswith(b'qAttached'):
            _, marker, selected = packet.partition(b':')
            process = self.targets.get(int(selected, 16)) if marker else target
            return b'1' if process is not None and not process.finished else b'E01'
        if packet == b'qC':
            return b'QC' + thread_id(self.pid, target.pick_thread()) if target is not None else b'E01'
        if packet == b'qfThreadInfo':
            entries = [(pid, tid) for pid, attached in self.targets.items() if not attached.finished
                       for tid in self.threads(attached)]
            self.collect_notices()
            self.thread_ids = entries
            self.thread_offset = 0
            return self.next_thread_page()
        if packet == b'qsThreadInfo':
            return self.next_thread_page()
        if packet[:2] in (b'Hg', b'Hc') or packet.startswith((b'T', b'qThreadExtraInfo,')):
            raw = packet.partition(b',')[2] if packet.startswith(b'qThreadExtraInfo,') else packet[
                1 if packet.startswith(b'T') else 2:]
            pid, tid = split_thread_id(raw, self.pid)
            if packet.startswith(b'Hc') and (raw == b'-1' or (pid, tid) == (-1, -1)):
                self.continue_selection = raw
                return b'OK'
            if pid not in self.targets:
                return b'E01'
            selected = self.targets[pid]
            if selected.finished:
                return b'E01'
            if packet.startswith(b'qThreadExtraInfo,'):
                return self.threads(selected).get(tid, '').encode().hex().encode()
            if packet.startswith(b'T'):
                return b'OK' if tid in self.threads(selected) else b'E01'
            if tid > 0 and tid not in self.threads(selected):
                return b'E01'
            if packet.startswith(b'Hg'):
                self.pid = pid
                selected.thread = tid if tid > 0 else None
            else:
                self.continue_selection = raw
            return b'OK'
        if packet == b'vCont?':
            return b'vCont;c;s'
        if packet.startswith(b'vCont;'):
            return self.run(packet[6:].split(b';'))
        if packet.startswith((b'C', b'S')):
            return b'E01'  # Native DBGP has no signal-delivery operation.
        if packet in (b'c', b's'):
            if self.pending:
                return self.stop_reply(*self.pending.popleft())
            if target is None:
                return b'E01'
            selected = self.continue_selection or thread_id(self.pid, -1)
            if packet == b's':
                pid, tid = split_thread_id(selected, self.pid)
                if pid == -1:
                    pid = self.pid
                if pid not in self.targets:
                    return b'E01'
                selected = thread_id(pid, tid if tid > 0 else self.targets[pid].execution_thread())
            return self.run((packet + b':' + selected,))
        if packet == b'D' or packet.startswith(b'D;'):
            pids = list(self.targets) if packet == b'D' else [int(packet[2:], 16)]
            for pid in pids:
                if pid not in self.targets:
                    return b'E01'
                if not self.targets[pid].finished:
                    self.targets[pid].detach(True)
                self.drop(pid)
            if not self.targets:
                self.detached = True
            return b'OK'
        return target.command(packet) if target is not None else b'E01'
