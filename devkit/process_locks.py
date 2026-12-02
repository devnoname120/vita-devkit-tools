"""Target Manager's host-side process ownership and notifications."""
from dataclasses import dataclass, field
import json
import os
from queue import Full, Queue
import select
import socket
import sys
import threading

from host_compat import local_socket


# reference Target Manager 3.60.0.2 request, release, transfer and reclaim handlers.
REQUEST_PENDING = 0x8004037f
NO_REQUEST = 0x80040380
REQUEST_CANCELLED = 0x80040381
NOT_OWNER = 0x80040382
ALREADY_OWNER = 0x80040383


class LockError(ValueError):
    def __init__(self, result, message):
        super().__init__(message)
        self.result = result


@dataclass
class Owner:
    client: object
    name: str


@dataclass
class Pending:
    owner: Owner
    # An offer to a previous owner has no waiting RequestProcessLock call.
    reply_id: object
    previous_owner: str = ''


@dataclass
class ProcessLock:
    owners: list = field(default_factory=list)
    pending: Pending = None

    @property
    def owner(self):
        return self.owners[-1] if self.owners else None

    def status(self, pid):
        owner = self.owner
        return dict(pid=pid, locked=owner is not None, owner=owner.name if owner else '')


class ProcessLocks:
    """Serialize the ownership stack and pending transfer for each PID."""

    def __init__(self):
        self.mutex = threading.Lock()
        self.processes = {}
        self.clients = set()
        self.listeners = set()
        self.closed = False

    def connect(self, client):
        with self.mutex:
            if self.closed:
                raise ValueError('The relay is shutting down')
            self.clients.add(client)

    def status_changed(self, pid, state):
        status = state.status(pid)
        event = dict(event='lock_status_changed', available=not status['locked'], **status)
        for listener in self.listeners:
            listener.send(event)
        if not state.owners and state.pending is None:
            self.processes.pop(pid, None)

    def grant(self, pid, state, owner):
        state.owners.append(owner)
        self.status_changed(pid, state)

    def resolve(self, pid, state, granted, message=''):
        pending, state.pending = state.pending, None
        if granted:
            state.owners.append(pending.owner)
        if pending.reply_id is not None:
            pending.owner.client.send(dict(id=pending.reply_id, ok=dict(
                pid=pid, granted=granted, owner=pending.previous_owner, message=message)))
        if granted:
            self.status_changed(pid, state)

    def offer_previous(self, pid, state):
        while state.owners:
            owner = state.owners.pop()
            if owner.client in self.listeners:
                state.pending = Pending(owner, None)
                owner.client.send(dict(event='lock_release', pid=pid))
                return
        self.status_changed(pid, state)

    def request(self, pid, state, client, reply_id, name):
        if state.pending is not None:
            raise LockError(REQUEST_PENDING, 'A lock request is already pending for this PID')
        owner = state.owner
        if owner is not None and owner.client is client:
            raise LockError(ALREADY_OWNER, 'This session already owns the process lock')
        requested = Owner(client, name)
        if owner is not None:
            if owner.client in self.listeners:
                state.pending = Pending(requested, reply_id, owner.name)
                owner.client.send(dict(event='ownership_request', pid=pid, requester=name))
                return None
            # An owner without a callback cannot answer a transfer request.
            state.owners.pop()
            self.status_changed(pid, state)
            self.processes[pid] = state
        self.grant(pid, state, requested)
        return dict(pid=pid, granted=True, owner='', message='')

    def dispatch(self, client, request):
        if not isinstance(request, dict):
            raise ValueError('Expected a process-lock request object')
        reply_id = request.get('id')
        if type(reply_id) is not int or not 0 <= reply_id <= 0xffffffff:
            raise ValueError('Expected a 32-bit process-lock request ID')
        action = request.get('action')
        with self.mutex:
            if self.closed:
                raise ValueError('The relay is shutting down')
            if any(state.pending and state.pending.owner.client is client and state.pending.reply_id == reply_id
                   for state in self.processes.values()):
                raise ValueError('This process-lock request ID is still pending')
            result = self.perform(client, reply_id, action, request)
            if result is not None:
                client.send(dict(id=reply_id, ok=result))

    def perform(self, client, reply_id, action, request):
        if action in ('advise', 'unadvise'):
            if action == 'advise':
                self.listeners.add(client)
            else:
                self.listeners.discard(client)
            return dict(subscribed=action == 'advise')
        pid = request.get('pid')
        if type(pid) is not int or not 0 < pid <= 0xffffffff:
            raise ValueError('Expected a nonzero 32-bit PID')
        state = self.processes.get(pid, ProcessLock())
        if action == 'query':
            return state.status(pid)
        if action == 'request':
            name = request.get('name', client.name)
            if not isinstance(name, str):
                raise ValueError('Expected a requester name')
            self.processes[pid] = state
            return self.request(pid, state, client, reply_id, name)
        if action in ('transfer', 'reclaim') and type(request.get('allow')) is not bool:
            raise ValueError('Expected a boolean allow field')
        if action == 'reclaim':
            pending = state.pending
            if pending is None or pending.owner.client is not client:
                raise LockError(NO_REQUEST, 'This session has no reclaim offer for this PID')
            if request['allow']:
                self.resolve(pid, state, True)
            else:
                state.pending = None
                if pending.reply_id is not None:
                    pending.owner.client.send(dict(id=pending.reply_id, error='Process lock request cancelled',
                                                   sdk_result=REQUEST_CANCELLED))
                if state.owners:
                    state.owners.pop()
                self.offer_previous(pid, state)
            return state.status(pid)
        if action not in ('release', 'transfer'):
            raise ValueError('Unknown process-lock action')
        if state.owner is None or state.owner.client is not client:
            raise LockError(NOT_OWNER, 'This session does not own the process lock')
        if action == 'transfer':
            if state.pending is None:
                raise LockError(NO_REQUEST, 'No transfer request is pending for this PID')
            message = request.get('message', '')
            if not isinstance(message, str):
                raise ValueError('Expected a transfer message')
            self.resolve(pid, state, request['allow'], message)
        elif state.pending is not None:
            self.resolve(pid, state, True)
        else:
            state.owners.pop()
            self.offer_previous(pid, state)
        return state.status(pid)

    def process_finished(self, pid):
        with self.mutex:
            state = self.processes.get(pid)
            if state is None:
                return
            pending, state.pending = state.pending, None
            if pending is not None and pending.reply_id is not None:
                pending.owner.client.send(dict(id=pending.reply_id, error='The process has exited',
                                               sdk_result=REQUEST_CANCELLED))
            state.owners.clear()
            self.status_changed(pid, state)

    def disconnect(self, client):
        with self.mutex:
            self.clients.discard(client)
            self.listeners.discard(client)
            for pid, state in list(self.processes.items()):
                was_owner = state.owner is not None and state.owner.client is client
                state.owners = [owner for owner in state.owners if owner.client is not client]
                abandoned = state.pending is not None and state.pending.owner.client is client
                abandoned_offer = abandoned and state.pending.reply_id is None
                if abandoned:
                    state.pending = None
                if was_owner and state.pending is not None:
                    self.resolve(pid, state, True)
                elif was_owner or abandoned_offer:
                    self.offer_previous(pid, state)

    def close(self):
        with self.mutex:
            self.closed = True
            for client in self.clients:
                client.close()


class LockSession:
    def __init__(self, connection, name):
        self.connection = connection
        self.name = name
        self.messages = Queue(maxsize=256)

    def close(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def send(self, message):
        try:
            self.messages.put_nowait(message)
        except Full:
            self.close()

    def write(self):
        try:
            while (message := self.messages.get()) is not None:
                self.connection.sendall(json.dumps(message, separators=(',', ':')).encode() + b'\n')
        except OSError:
            self.close()

    def serve(self, reader, locks, limit, timeout, *, session_type='process-lock'):
        locks.connect(self)
        self.connection.settimeout(None)
        self.send(dict(ok=dict(name=self.name)))
        writer = threading.Thread(target=self.write, daemon=True)
        writer.start()
        try:
            while line := reader.readline(limit + 1):
                if len(line) > limit or not line.endswith(b'\n'):
                    self.send(dict(error=f'Expected one bounded {session_type} request'))
                    break
                request = None
                try:
                    request = json.loads(line)
                    locks.dispatch(self, request)
                except ValueError as error:
                    reply_id = request.get('id') if isinstance(request, dict) else None
                    response = dict(id=reply_id, error=str(error))
                    if isinstance(error, LockError):
                        response['sdk_result'] = error.result
                    self.send(response)
        finally:
            locks.disconnect(self)
            self.send(None)
            writer.join(timeout)
            if writer.is_alive():
                self.close()
                writer.join()


def lock_console(path, name, timeout, *, session_type='process-lock'):
    """Copy JSONL requests and asynchronously delivered replies/events."""
    with local_socket() as connection:
        connection.settimeout(timeout)
        connection.connect(str(path))
        request = dict(action=f'{session_type}-session', name=name)
        connection.sendall(json.dumps(request).encode() + b'\n')
        with connection.makefile('rb', buffering=0) as reader:
            handshake = reader.readline()
        if not handshake:
            raise ConnectionError(f'The relay closed its {session_type} session')
        reply = json.loads(handshake)
        if 'error' in reply:
            raise ValueError(reply['error'])
        if 'ok' not in reply:
            raise ValueError(f'Invalid {session_type} session response')
        connection.settimeout(None)
        if os.name == 'nt':
            stdin_fd = sys.stdin.fileno()

            def forward_stdin():
                try:
                    while True:
                        data = os.read(stdin_fd, 65536)
                        if not data:
                            break
                        connection.sendall(data)
                except OSError:
                    return
                try:
                    connection.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            threading.Thread(target=forward_stdin, daemon=True).start()
            while True:
                data = connection.recv(65536)
                if not data:
                    return
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
        sources = [connection, sys.stdin]
        while True:
            connected, _, _ = select.select(sources, [], [])
            if connection in connected:
                data = connection.recv(65536)
                if not data:
                    return
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            if sys.stdin in connected:
                data = os.read(sys.stdin.fileno(), 65536)
                if data:
                    connection.sendall(data)
                else:
                    connection.shutdown(socket.SHUT_WR)
                    sources.remove(sys.stdin)
