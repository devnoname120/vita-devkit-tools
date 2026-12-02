from contextlib import ExitStack
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from host_compat import local_socket, runtime_temp_dir
from process_locks import ALREADY_OWNER, NO_REQUEST, NOT_OWNER, REQUEST_CANCELLED, REQUEST_PENDING
from tm_relay import NODE_VITA_USB, PROTOCOL_LOADP, RelayServer, serve_cp_control


class Client:
    def __init__(self, path, name, *, session_type='process-lock'):
        self.connection = local_socket()
        self.connection.settimeout(2)
        self.connection.connect(str(path))
        self.stream = self.connection.makefile('rb')
        self.identifier = 0
        self.send(dict(action=f'{session_type}-session', name=name))
        assert self.receive() == {'ok': {'name': name}}

    def send(self, request):
        self.connection.sendall(json.dumps(request).encode() + b'\n')

    def receive(self):
        return json.loads(self.stream.readline())

    def request(self, action, **fields):
        self.identifier += 1
        self.send(dict(id=self.identifier, action=action, **fields))
        return self.identifier

    def response(self, identifier):
        events = []
        while (row := self.receive()).get('id') != identifier:
            assert 'event' in row, row
            events.append(row)
        return row, events

    def call(self, action, **fields):
        return self.response(self.request(action, **fields))[0]

    def close(self):
        self.stream.close()
        self.connection.close()


class ProcessLockTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        directory = stack.enter_context(tempfile.TemporaryDirectory(dir=runtime_temp_dir()))
        self.path = Path(directory) / 'control.sock'
        self.relay = stack.enter_context(RelayServer(('127.0.0.1', 0), shared=True))
        stack.enter_context(serve_cp_control(self.relay, self.path))
        self.alice = self.client('Alice')
        self.bob = self.client('Bob')

    def client(self, name, *, session_type='process-lock'):
        peer = Client(self.path, name, session_type=session_type)
        self.addCleanup(peer.close)
        return peer

    def test_protocol_use_is_per_session_and_cleans_up_on_disconnect(self):
        protocol = 0x20000
        a = self.client('First', session_type='protocol-use')
        b = self.client('Second', session_type='protocol-use')
        self.assertEqual(a.call('set', protocol=protocol, application='Debugger A')['ok']['applications'], [])
        self.assertEqual(b.call('set', protocol=protocol, application='Debugger B')['ok']['applications'],
                         ['Debugger A'])
        self.assertEqual(a.call('set', protocol=protocol, application='Debugger A renamed')['ok']['applications'],
                         ['Debugger B'])
        self.assertEqual(a.call('query', protocol=protocol)['ok']['applications'],
                         ['Debugger B', 'Debugger A renamed'])
        self.assertEqual(a.call('clear', protocol=protocol)['ok'], {})
        self.assertEqual(a.call('query', protocol=protocol)['ok']['applications'], ['Debugger B'])
        b.connection.shutdown(socket.SHUT_WR)
        self.assertEqual(b.stream.readline(), b'')
        self.assertEqual(a.call('query', protocol=protocol)['ok']['applications'], [])

    def test_transfer_denial_allow_and_reclaim(self):
        a, b = self.alice, self.bob
        for peer in (a, b):
            self.assertTrue(peer.call('advise')['ok']['subscribed'])
        for pid in (0x10010, 0x10011):
            self.assertTrue(a.call('request', pid=pid)['ok']['granted'])
            self.assertEqual(b.receive()['pid'], pid)
        pid = 0x10010
        self.assertEqual(a.call('request', pid=pid)['sdk_result'], ALREADY_OWNER)
        self.assertEqual(a.call('transfer', pid=pid, allow=True)['sdk_result'], NO_REQUEST)
        pending = b.request('request', pid=pid, name='Bob via debugger')
        self.assertEqual(a.receive(), dict(event='ownership_request', pid=pid, requester='Bob via debugger'))
        self.assertEqual(self.client('Carol').call('request', pid=pid)['sdk_result'], REQUEST_PENDING)
        self.assertEqual(b.call('transfer', pid=pid, allow=True)['sdk_result'], NOT_OWNER)
        self.assertEqual(a.call('transfer', pid=pid, allow=False, message='Still using it')['ok']['owner'], 'Alice')
        self.assertEqual(b.response(pending)[0]['ok'],
                         dict(pid=pid, granted=False, owner='Alice', message='Still using it'))

        pending = b.request('request', pid=pid)
        self.assertEqual(a.receive()['event'], 'ownership_request')
        self.assertEqual(a.call('transfer', pid=pid, allow=True)['ok']['owner'], 'Bob')
        self.assertTrue(b.response(pending)[0]['ok']['granted'])
        self.assertEqual(b.receive()['owner'], 'Bob')
        self.assertEqual(b.call('release', pid=pid)['ok']['locked'], False)
        self.assertEqual(a.receive(), dict(event='lock_release', pid=pid))
        self.assertEqual(a.call('reclaim', pid=pid, allow=True)['ok']['owner'], 'Alice')
        self.assertEqual(b.receive()['owner'], 'Alice')
        self.assertEqual(b.call('query', pid=0x10011)['ok']['owner'], 'Alice')

    def test_reclaim_decline_unadvise_and_process_exit(self):
        a, b = self.alice, self.bob
        a.call('advise')
        pid = 0x10012
        a.call('request', pid=pid)
        pending = b.request('request', pid=pid)
        self.assertEqual(a.receive()['event'], 'ownership_request')
        a.call('release', pid=pid)
        self.assertTrue(b.response(pending)[0]['ok']['granted'])
        b.call('release', pid=pid)
        self.assertEqual(a.receive()['event'], 'lock_release')
        self.assertFalse(a.call('reclaim', pid=pid, allow=False)['ok']['locked'])
        self.assertEqual(a.call('transfer', pid=pid, allow=True)['sdk_result'], NOT_OWNER)
        self.assertEqual(a.call('reclaim', pid=pid, allow=True)['sdk_result'], NO_REQUEST)

        a.call('request', pid=pid)
        a.call('unadvise')
        self.assertTrue(b.call('request', pid=pid)['ok']['granted'])
        self.assertEqual(a.response(a.request('query', pid=pid))[1], [])
        b.call('advise')
        pending = a.request('request', pid=pid)
        self.assertEqual(b.receive()['event'], 'ownership_request')
        payload = bytes((0, 0x81, 0, 0)) + struct.pack('<IIQ', pid, 0, 1)
        self.relay.observe_process_packet(NODE_VITA_USB, PROTOCOL_LOADP, payload)
        self.assertEqual(a.response(pending)[0]['sdk_result'], REQUEST_CANCELLED)
        self.assertTrue(b.receive()['available'])
        self.assertFalse(b.call('query', pid=pid)['ok']['locked'])

    def test_owner_disconnect_completes_waiting_request(self):
        a, b = self.alice, self.bob
        a.call('advise')
        pid = 0x10013
        a.call('request', pid=pid)
        pending = b.request('request', pid=pid)
        self.assertEqual(a.receive()['event'], 'ownership_request')
        a.close()
        self.assertTrue(b.response(pending)[0]['ok']['granted'])
        self.assertEqual(b.call('query', pid=pid)['ok']['owner'], 'Bob')

    def test_cli_drains_replies_and_releases_lock_at_end_of_input(self):
        observer = self.alice
        observer.call('advise')
        pid = 0x10014
        tool = Path(__file__).resolve().parents[2] / 'devkit' / 'tm_network.py'
        operations = [dict(id=1, action='request', pid=pid), dict(id=2, action='query', pid=pid)]
        run = subprocess.run([sys.executable, '-B', str(tool), 'process-lock', str(self.path), 'CLI'],
                             input=''.join(json.dumps(item) + '\n' for item in operations),
                             text=True, capture_output=True, timeout=5, check=True)
        granted, query = map(json.loads, run.stdout.splitlines())
        self.assertEqual((granted['id'], granted['ok']['granted']), (1, True))
        self.assertEqual((query['id'], query['ok']['owner']), (2, 'CLI'))
        self.assertFalse(observer.receive()['available'])
        self.assertTrue(observer.receive()['available'])
