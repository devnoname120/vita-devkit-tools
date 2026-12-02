import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext, redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
from queue import Empty, Queue
import select
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from battery_monitor import Monitor, battery_setting
from deci4p_host import (CP_USB_PRODUCT, NODE_PC, NODE_VITA_USB, PROTOCOL_DBGP, PROTOCOL_DCMP,
                         PROTOCOL_DRFP, PROTOCOL_LOADP, PROTOCOL_TTYP, TTYP_ACK, TTYP_PACKET,
                         USB_PRODUCT, Deci4pStream, TargetManager, main as debug_host_main, serve_link)
from deci4p_client import Pipe, connect as local_control, control_reply, subscribe, subscribe_event_viewer
from deci4p_wire import encode_packet, read_string
from devkit_console import NODE_VITA_SDIO, POWER_CODES
from event_filters import FilterState
from host_compat import local_socket, runtime_temp_dir
from loading_progress import ColdLoadingReport, project_cold_loading
from packet_log import PCAP_HEADER, PCAP_RECORD, PacketLog
from title_lifecycle import Operation, TitleOperations
from tm_diagnostics import SDK_EMULATION_FIELDS, emulation_report, encode_sdk_emulation, sdk_emulation_yaml
from tm_errors import error_description, error_symbols
from tm_network import (HELLO, HELLO_MAGIC, MANAGEMENT_NODE, ROUTE, ROUTE_LIST, TARGET_DOLCE_MODE,
                        TARGET_IP_ADDRESS, TARGET_NAME, TSMP, TSMP_HEADER, USB_FULL_SPEED, USB_LINK_INFO,
                        USB_NO_DEVICE, USB_NO_DRIVER_INFO, NetworkLink, WORD, cp_setting_notifications,
                        CpControlLink, DiscoveryCancelled, cancel_discovery, connection_info, cp_control_request,
                        discover, discover_inventory, discovery_control, discovery_range, discovery_rule, inventory_table,
                        PowerOffFailed, encode_string, execute_power, netlog, setting_notifications, system_error_notification,
                        setting_payload, validate_setting_payload,
                        read_exact, read_packet, read_properties,
                        protocol_dcmp_events, read_settings_layout, read_usb_info, settings_layout_packets,
                        monitor_connection_state, monitor_target_session, monitor_target_sessions, relay_presence_events,
                        activate_file, target_connection_callbacks, target_info, unit_packet, watch_protocol)
from tm_relay import BATTERY, NODE_CP, PMEP, PMEP_HEADER, RelayServer, serve_cp_control, usb_units
from tm_targets import TargetRegistry, matches_target_pattern, select_target_list
from tm_network import main as network_main
from tm_network import TARGET_MANAGER_PRODUCT_VERSION, sdk_target_text


class USBPipe:
    def __init__(self):
        self.relay, self.target = socket.socketpair()
        self.target.settimeout(2)

    def fileno(self):
        return self.relay.fileno()

    def recv(self, size):
        return self.relay.recv(size)

    def sendall(self, data):
        self.relay.sendall(data)

    def close(self):
        self.relay.close()
        self.target.close()


class TargetManagerNetwork(unittest.TestCase):
    def test_relay_scopes_acknowledged_owner_demotion_and_ignores_peer_eof(self):
        usb = USBPipe()
        events = StringIO()
        identity = bytes(range(16))
        field = encode_string('CPID') + struct.pack('<HH', len(identity), 1) + identity
        answer = struct.pack('<IHHI', 0, 1, 0, len(field) + 4) + field
        with (RelayServer(('127.0.0.1', 0), events, shared=True, owner_lifecycle=True) as relay,
              patch('tm_relay.find_usb_device', return_value=SimpleNamespace(speed=3, bus=1, address=2)),
              patch('tm_relay.connected_usb', return_value=True), patch('tm_relay.UsbLink', return_value=usb),
              patch('tm_relay.ConsoleUsbLink', return_value=SimpleNamespace(ok=False)),
              patch('tm_relay.cp_read', return_value=answer)):
            worker = threading.Thread(target=relay.serve_forever)
            worker.start()
            try:
                with (NetworkLink(*relay.server_address, timeout=2) as owner,
                      NetworkLink(*relay.server_address, timeout=2) as observer):
                    observer.connect_notifications(1, 'same name', protocols=())
                    owner.connect(1, 'same name', hardware_id=identity[::-1].hex())
                    peer_scope = list(owner.socket.getsockname()[:2])
                    owner.register_protocol(PROTOCOL_LOADP)
                    owner.register_protocol(PROTOCOL_DBGP)
                    owner.unregister_protocol(PROTOCOL_LOADP)
                    self.assertNotIn('owner_connection_demoted', events.getvalue())
                    owner.unregister_protocol(PROTOCOL_DBGP)
                    self.assertEqual(observer.registrations(), [])
                    rows = [json.loads(line) for line in events.getvalue().splitlines()]
                    row, = [row for row in rows if row['kind'] == 'owner_connection_demoted']
                    self.assertEqual((row['owner_peer'], row['relay_endpoint'], row['unit'], row['hardware_id'],
                                      row['operation']),
                                     (peer_scope, list(relay.server_address), 1, identity[::-1].hex(), 'unregister'))
                    owner.register_protocol(PROTOCOL_LOADP)
                    owner.socket.close()
                    deadline = time.monotonic() + 2
                    while 'client_disconnected' not in events.getvalue():
                        if time.monotonic() >= deadline:
                            self.fail('Owner EOF was not observed by the relay')
                        time.sleep(.01)
                    self.assertEqual(events.getvalue().count('owner_connection_demoted'), 1)
                    self.assertEqual(observer.units(), [1])
            finally:
                relay.shutdown()
                worker.join()

    def test_borrowed_release_waits_for_its_acks_and_preserves_other_owners(self):
        usb = USBPipe()
        events = StringIO()
        identity = bytes(range(16))
        field = encode_string('CPID') + struct.pack('<HH', len(identity), 1) + identity
        properties = struct.pack('<IHHI', 0, 1, 0, len(field) + 4) + field
        host_script = Path(__file__).resolve().parents[2] / 'devkit' / 'deci4p_host.py'
        with (tempfile.TemporaryDirectory(dir=runtime_temp_dir()) as temporary,
              RelayServer(('127.0.0.1', 0), events, shared=True) as relay,
              patch('tm_relay.find_usb_device', return_value=SimpleNamespace(speed=3, bus=1, address=2)),
              patch('tm_relay.connected_usb', return_value=True), patch('tm_relay.UsbLink', return_value=usb),
              patch('tm_relay.ConsoleUsbLink', return_value=SimpleNamespace(ok=False)),
              patch('tm_relay.cp_read', return_value=properties)):
            root = Path(temporary)
            path, registry = root / 'control.sock', root / 'targets.sqlite3'
            host, port = relay.server_address
            TargetRegistry(registry).register([dict(hardware_id=identity[::-1].hex(), name='Owned fixture',
                                                    host=host, port=port, unit=1)])
            worker = threading.Thread(target=relay.serve_forever)
            worker.start()
            try:
                with NetworkLink(host, port, timeout=2) as other, (root / 'host.log').open('wb') as log:
                    other.connect_notifications(1, 'unrelated-observer', protocols=())
                    args = [sys.executable, '-B', str(host_script), '--target', identity[::-1].hex(),
                            '--registry', str(registry), '--control', str(path), '--host0', str(root),
                            '--log-dir', str(root), '--allow-control-release']
                    owner = subprocess.Popen(args, stdout=log, stderr=log)
                    try:
                        deadline = time.monotonic() + 5
                        while True:
                            try:
                                probe, reply = local_control(path, 'target-session', .1)
                            except (OSError, ValueError):
                                pass
                            else:
                                with probe:
                                    self.assertEqual(json.loads(reply[3:])['hardware_id'], identity[::-1].hex())
                                break
                            if owner.poll() is not None or time.monotonic() >= deadline:
                                self.fail((root / 'host.log').read_text())
                            time.sleep(.02)
                        self.assertTrue(other.registrations())
                        with subscribe(path, 'monitor', timeout=2):
                            with self.assertRaisesRegex(ValueError, 'another client'):
                                local_control(path, 'prepare-session-release', 2)
                        armed, reply = local_control(path, 'prepare-session-release', 2)
                        self.assertEqual(reply, 'ok session-release ready')
                        with armed:
                            with self.assertRaisesRegex(ValueError, 'dedicated prepared connection'):
                                local_control(path, 'release-session', 2)
                            with subscribe(path, 'monitor', timeout=2):
                                armed.sendall(b'release-session\n')
                                self.assertIn('another client', control_reply(armed))
                                self.assertTrue(other.registrations())

                        executable = root / 'fixture.self'
                        executable.touch()
                        announcement = struct.pack('<BBHIIIH2xB3x', 2, 1, 0, PROTOCOL_LOADP,
                                                   0x1000000, 0x20000, NODE_VITA_USB, 1)
                        usb.target.sendall(encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP, announcement))
                        launcher = host_script.with_name('launch_console.py')
                        argv = [sys.executable, '-B', str(launcher), '--psp2run-compat', '--socket', str(path),
                                '/da', '/w', '--', str(executable)]
                        with ThreadPoolExecutor(max_workers=1) as runner:
                            launched = runner.submit(subprocess.run, argv, capture_output=True, timeout=7)
                            deadline = time.monotonic() + 5
                            while True:
                                _, _, _, protocol, body = read_packet(usb.target, deadline)
                                if protocol == PROTOCOL_LOADP:
                                    break
                            self.assertEqual(body[1], 0)
                            self.assertIn(b'host0:/fixture.self\0', body)
                            pid = 0x34001
                            for payload in (struct.pack('<BBHII', 0, 1, 0, 0, pid),
                                            struct.pack('<BBHIIQ', 0, 0x81, 0, pid, 23, 10)):
                                usb.target.sendall(encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_LOADP, payload))
                            result = launched.result(7)
                            self.assertEqual(result.returncode, 23, result.stderr)
                        rows = [json.loads(line) for line in events.getvalue().splitlines()]
                        self.assertEqual([row['kind'] for row in rows[-2:]], ['client_disconnected', 'unit_released'])
                        self.assertNotEqual(rows[-2]['client'], 'unrelated-observer')
                        self.assertEqual(owner.wait(5), 0, (root / 'host.log').read_text())
                        self.assertEqual(other.registrations(), [])
                        self.assertTrue(relay.owner.locked())
                    finally:
                        if owner.poll() is None:
                            owner.terminate()
                            owner.wait(5)
            finally:
                relay.shutdown()
                worker.join()

    def test_explicit_release_does_not_report_success_after_a_lost_unit_ack(self):
        link = object.__new__(NetworkLink)
        link.socket = Mock()
        link.socket.fileno.return_value = 17
        link.connected = True
        link.unit = 9
        link.netmp = Mock(return_value=WORD.pack(0))
        link.tsmp = Mock(side_effect=ConnectionError('lost native unit-release acknowledgment'))
        with self.assertRaisesRegex(ConnectionError, 'lost native'):
            link.close(require_ack=True)
        link.netmp.assert_called_once_with(2, keep_packets=False)
        link.tsmp.assert_called_once_with(2, 2, 9, keep_packets=False)
        link.socket.close.assert_called_once_with()

    def test_error_description_normalizes_hresult_and_keeps_sdk_aliases(self):
        self.assertEqual(len(error_symbols()), 406)
        code = error_description(-2147220705)
        self.assertEqual(code['hex'], '0x8004031f')
        self.assertEqual(code['symbols'], ['TMAPI_SERVER_ERR_CANCELLED'])
        self.assertEqual(error_description(0x8004031f), code)
        self.assertEqual(error_description(0x800402d0)['symbols'], [
            'TMAPI_SERVER_DOKAN_INIT_FAILED', 'TMAPI_SERVER_FSD_INIT_FAILED'])
        self.assertEqual(error_description(0xdeadbeef)['description'], '<unknown>')
        with self.assertRaisesRegex(ValueError, '32-bit result'):
            error_description(1 << 32)

    def test_local_cli_describes_all_known_codes_and_reports_actual_language(self):
        codes = error_symbols()
        symbol_only = {'0x8004021a': 'Server default target'}
        for language, cancellation in (('english', 'The request was canceled.'), ('japanese', '要求がキャンセルされました。')):
            with self.subTest(language=language):
                command = ['tm_network.py', 'error-description', '--language', language, *codes, '-2147220705', '0xdeadbeef']
                with (patch.object(sys, 'argv', command), redirect_stdout(StringIO()) as out,
                      patch('tm_network.NetworkLink') as network):
                    network_main()
                network.assert_not_called()
                descriptions = json.loads(out.getvalue())
                self.assertEqual(len(descriptions), len(codes) + 2)
                by_code = {row['hex']: row for row in descriptions[:-2]}
                self.assertEqual({code: row['symbols'] for code, row in by_code.items()}, codes)
                for code, row in by_code.items():
                    if code in symbol_only:
                        self.assertEqual((row['description_language'], row['description_source']), ('english', 'enum'))
                        self.assertEqual(row['description'], symbol_only[code])
                    else:
                        self.assertEqual((row['description_language'], row['description_source']), (language, 'portable'))
                canceled = by_code['0x8004031f']
                self.assertEqual(canceled['description'], cancellation)
                self.assertEqual(descriptions[-2], canceled)
                unknown = descriptions[-1]
                self.assertEqual((unknown['description_language'], unknown['description_source']), (None, 'unknown'))
                self.assertEqual(unknown['description'], '<unknown>')
                self.assertEqual(unknown['symbols'], [])

    def test_local_descriptions_resolve_the_named_error_families(self):
        missing = error_description(0x800402d9)
        self.assertEqual(missing['description'], 'The file or directory could not be found.')
        self.assertEqual(missing['description'], error_description(0x80040353)['description'])
        self.assertEqual(error_description(0x80040337)['description'], 'The requested file or entry already exists.')
        self.assertEqual(error_description(0x8004028d)['description'], 'The reply contains an invalid breakpoint ID.')
        self.assertEqual(error_description(0x8004028e)['description'], 'The reply contains an invalid watchpoint ID.')
        self.assertEqual(error_description(0x80041003, language='japanese')['description'],
                         'デバッグサービスからの応答がタイムアウトしました。')
        self.assertEqual(error_description(0x80041004, language='japanese')['description'],
                         'コンソール出力サービスからの応答がタイムアウトしました。')
        self.assertEqual(error_description(0x80041010)['description'], 'This value marks the end of the error-code range.')
        self.assertIn('revocation check', error_description(0x800402cc)['description'])

    def test_local_interface_info_compares_all_revision_cases_without_connecting(self):
        for revision, expected in (('17', 0x800402a0), ('0x12', 0), ('19', 0x800402a1)):
            argv = ['tm_network.py', 'interface-info', '--expected-revision', revision]
            with (self.subTest(revision=revision), patch.object(sys, 'argv', argv),
                  redirect_stdout(StringIO()) as out, patch('tm_network.NetworkLink') as network):
                network_main()
                network.assert_not_called()
                report = json.loads(out.getvalue())
                self.assertEqual(report['implementation'], 'vita-devkit-tools')
                self.assertEqual(report['compatibility_revision'], 18)
                self.assertEqual(report['feature_number'], 32)
                self.assertEqual(tuple(report['product_version']), ('major', 'minor', 'patch', 'build'))
                self.assertEqual(tuple(report['product_version'].values()), TARGET_MANAGER_PRODUCT_VERSION)
                check = report['compatibility_check']
                self.assertEqual(check['expected'], int(revision, 0))
                self.assertEqual(check['result'], expected)
                self.assertEqual(check['compatible'], expected == 0)

        for operands in (['interface-info', '--expected-revision', '-1'],
                         ['interface-info', '--expected-revision', '0x100000000'],
                         ['error-description', '0x100000000']):
            with self.subTest(operands=operands):
                with (patch.object(sys, 'argv', ['tm_network.py', *operands]),
                      redirect_stderr(StringIO()) as errors, self.assertRaises(SystemExit) as exit_info):
                    network_main()
                self.assertEqual(exit_info.exception.code, 2)
                self.assertIn('Expected', errors.getvalue())

    def test_local_interface_info_reads_running_relay_and_preserves_native_greeting(self):
        # The daemon may have been started from a different release than this client.
        relay_version = (0, 1, 65536, 0xffffffff)
        with (tempfile.TemporaryDirectory(dir=runtime_temp_dir()) as temp, patch('tm_relay.find_usb_device') as usb,
              patch('tm_network.TARGET_MANAGER_PRODUCT_VERSION', relay_version),
              RelayServer(('127.0.0.1', 0), shared=True) as relay, ThreadPoolExecutor(max_workers=1) as worker):
            path = Path(temp) / 'relay.sock'
            port = relay.server_address[1]
            running = worker.submit(relay.serve_forever, .01)
            try:
                with serve_cp_control(relay, path):
                    argv = ['tm_network.py', 'interface-info', '--relay-control', str(path), '--expected-revision', '18']
                    with (patch('tm_network.TARGET_MANAGER_PRODUCT_VERSION', TARGET_MANAGER_PRODUCT_VERSION),
                          patch.object(sys, 'argv', argv), redirect_stdout(StringIO()) as out):
                        network_main()
                    report = json.loads(out.getvalue())
                    with NetworkLink('127.0.0.1', port) as link:
                        self.assertEqual(link.hello, (0,) * 14)
                        self.assertEqual(report['relay']['network_manager_version'], link.network_manager_version())
                usb.assert_not_called()
            finally:
                relay.shutdown()
                running.result(timeout=3)
        self.assertEqual(report['implementation'], 'vita-devkit-tools')
        self.assertEqual(report['component'], 'target-manager-client')
        self.assertEqual(tuple(report['product_version'].values()), TARGET_MANAGER_PRODUCT_VERSION)
        client_entrypoint = Path(network_main.__code__.co_filename)
        self.assertEqual(report['entrypoint_sha256'], sha256(client_entrypoint.read_bytes()).hexdigest())
        self.assertTrue(report['compatibility_check']['compatible'])
        relay_entrypoint = Path(RelayServer.__init__.__code__.co_filename)
        self.assertEqual(report['relay'], dict(implementation='vita-devkit-tools', component='target-manager-relay',
                                               product_version=dict(major=0, minor=1, patch=65536, build=0xffffffff),
                                               entrypoint_sha256=sha256(relay_entrypoint.read_bytes()).hexdigest(),
                                               network_manager_version=dict(raw=0, version='0.0.0.0')))
        self.assertNotEqual(report['entrypoint_sha256'], report['relay']['entrypoint_sha256'])

    def test_sdk_network_emulation_profile_packs_all_named_fields(self):
        sending = dict(zip(SDK_EMULATION_FIELDS, range(1, 14)), policy_flags=list(range(64)))
        receiving = dict(sending, drop_rate='010', bps_limit='0x2000', policy_flags=list(range(100, 164)))
        profile = dict(SceNetEmulationParam=dict(version=2, option_number=1, current_version=3,
                                                result=0, flags='0x12345678', seed=7,
                                                send=sending, recv=receiving))
        data = encode_sdk_emulation(profile)
        self.assertEqual(len(data), 512)
        self.assertEqual(data[:16], bytes.fromhex('02000100030000007856341200000000'))
        self.assertEqual(struct.unpack_from('<8HI2H2I', data, 16), tuple(range(1, 14)))
        self.assertEqual(struct.unpack_from('<64H', data, 272), tuple(range(100, 164)))
        report = emulation_report('wlan0', data)
        self.assertEqual((report['seed'], report['receive']['drop_rate_percent'],
                          report['receive']['bits_per_second_limit']), (7, 8, 0x2000))
        saved = sdk_emulation_yaml(data)
        self.assertTrue(saved.startswith('SceNetEmulationParam:\n  version: 2\n  option_number: 1\n'))
        self.assertIn('    bps_limit: 0x2000\n', saved)
        receiving['policy_flags'] = [0] * 63
        with self.assertRaisesRegex(ValueError, '64 SDK network emulation recv policy flags'):
            encode_sdk_emulation(profile)

    def test_network_emulation_cli_reimports_profile_through_the_existing_dbgp_owner(self):
        parameters = bytearray(512)
        struct.pack_into('<4HI', parameters, 0, 2, 0, 1, 0, 0)
        struct.pack_into('<I', parameters, 464, 12345)
        parameters = bytes(parameters)
        requests = [
            (bytes((0, 0x70, 8, 0)) + struct.pack('<II', 3, 0),
             bytes((1, 0x70, 9, 0)) + bytes(8) + struct.pack('<II', 3, 512) + parameters),
            (bytes((0, 0x70, 10, 0)) + struct.pack('<III', 3, 0, 512) + parameters,
             bytes((1, 0x70, 11, 0)) + bytes(8)),
        ]

        def serve(listener):
            for request, reply in requests:
                peer, _ = listener.accept()
                with peer, peer.makefile('rb') as wire:
                    peer.settimeout(4)
                    self.assertEqual(wire.readline(), f'pipe {PROTOCOL_DBGP:#x}\n'.encode())
                    peer.sendall(b'ok pipe fixture\n')
                    length, = struct.unpack('<I', wire.read(4))
                    self.assertEqual(wire.read(length), request)
                    peer.sendall(struct.pack('<I', len(reply)) + reply)
                    self.assertEqual(wire.read(1), b'')

        def run(*words):
            with patch.object(sys, 'argv', ['tm_network.py', *words]), redirect_stdout(StringIO()) as out:
                network_main()
            return json.loads(out.getvalue())

        with tempfile.TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            root = Path(temp)
            path, native, yaml = map(str, (root / 'owner.sock', root / 'profile.bin', root / 'profile.yaml'))
            listener.bind(path)
            listener.listen()
            listener.settimeout(4)
            with (patch('tm_network.NetworkLink') as network, ThreadPoolExecutor(max_workers=1) as fixture,
                  patch('tm_network.read_sdk_emulation', return_value=parameters) as load_profile):
                owner = fixture.submit(serve, listener)
                readback = run('network-emulation', '--socket', path, 'wlan0',
                               '--save-parameters', native, '--save-profile', yaml)
                applied = run('network-emulation-set', '--socket', path, 'wlan0', '--sdk-profile', yaml)
                owner.result(5)
                network.assert_not_called()
                load_profile.assert_called_once_with(Path(yaml))
            self.assertEqual(Path(native).read_bytes(), parameters)
            self.assertEqual(Path(yaml).read_text(), sdk_emulation_yaml(parameters))
        self.assertEqual(readback, dict(socket=path, emulation=emulation_report('wlan0', parameters)))
        self.assertEqual(applied, dict(socket=path, interface='wlan0', option=0, acknowledged=True))

    def test_network_emulation_cli_preserves_host_syntax_and_validates_input_before_connect(self):
        def run(*words):
            with patch.object(sys, 'argv', ['tm_network.py', *words]), redirect_stdout(StringIO()) as out:
                network_main()
            return json.loads(out.getvalue())

        with (patch('tm_network.NetworkLink') as network, patch('deci4p_client.Pipe') as pipe,
              redirect_stderr(StringIO()) as errors, tempfile.TemporaryDirectory() as temp):
            with self.assertRaises(SystemExit) as refusal:
                run('network-emulation', '--socket', '/tmp/fixture.sock', 'eth0', '--unit', '7')
            self.assertEqual(refusal.exception.code, 2)
            with self.assertRaises(SystemExit):
                run('network-emulation', '--socket', '/tmp/fixture.sock', 'host.invalid', 'eth0')
            invalid = Path(temp) / 'partial.bin'
            invalid.write_bytes(bytes(511))
            with self.assertRaisesRegex(ValueError, 'exactly 512 native'):
                run('network-emulation-set', '--socket', '/tmp/fixture.sock', 'eth0', '--parameters', str(invalid))
            network.assert_not_called()
            pipe.assert_not_called()
            link = network.return_value.__enter__.return_value
            link.unit = 7
            diagnostics = link.open_network_diagnostics.return_value
            report = run('--port', '28540', 'network-emulation-set', 'host.invalid',
                         '--unit', '0x7', 'wlan0', '--preset', '2')
            network.assert_called_once_with('host.invalid', 28540, 5.0)
            link.connect.assert_called_once_with(7)
            diagnostics.set_emulation.assert_called_once_with('wlan0', None, preset=2)
            pipe.assert_not_called()
        self.assertIn('--unit requires HOST', errors.getvalue())
        self.assertEqual(report, dict(host='host.invalid', unit=7, interface='wlan0', option=2, acknowledged=True))

    def test_discovery_inventory_preserves_other_properties_when_a_unit_query_fails(self):
        with patch('tm_network.NetworkLink') as connection, patch('battery_monitor.Monitor') as monitor:
            link = connection.return_value.__enter__.return_value
            link.network_manager_version.return_value = {'raw': 0x010203ab, 'version': '1.2.3.ab'}
            link.units.return_value = [1, 5]
            link.hardware_id.side_effect = ['01' * 16, '05' * 16]
            link.setting.side_effect = [ValueError('unavailable'), {'value': 'Test DevKit'}]
            link.sdk_version.side_effect = [0x3650080, 0x3650080]
            link.power_state.side_effect = [0, 0x100]
            monitor.return_value.version.return_value = {'package': '1.3.0.1'}

            events = []
            endpoint, = discover_inventory(['127.0.0.1'], 8540, 1,
                                           lambda percent, rows: events.append((percent, rows)))
            first, second = endpoint['units']
            self.assertEqual(endpoint['network_manager_version'], link.network_manager_version.return_value)
            self.assertEqual(first['errors'], {'name': 'unavailable'})
            self.assertEqual(first['hardware_id'], '01' * 16)
            self.assertEqual(second['name'], 'Test DevKit')
            self.assertEqual(second['power_state'], 0x100)
            self.assertEqual(second['cp_version'], {'package': '1.3.0.1'})
            self.assertEqual(events, [(100, [endpoint])])
            link.connect.assert_not_called()

    def test_find_queries_each_requested_host_without_a_udp_probe(self):
        arguments = ['tm_network.py', '--timeout', '2', 'find', 'empty.fixture', 'unreachable.fixture']
        with (patch.object(sys, 'argv', arguments), redirect_stdout(StringIO()) as output,
              patch('tm_network.NetworkLink') as connection, patch('tm_network.discover') as discover_hosts):
            working = connection.return_value
            link = working.__enter__.return_value
            link.network_manager_version.return_value = {'raw': 0x01020304, 'version': '1.2.3.4'}
            link.units.return_value = []
            connection.side_effect = [working, ConnectionRefusedError('unavailable')]
            network_main()
            discover_hosts.assert_not_called()
        self.assertEqual(json.loads(output.getvalue()), [
            dict(host='empty.fixture', port=8540, units=[], network_manager_version=link.network_manager_version()),
            dict(host='unreachable.fixture', port=8540, units=[], error='unavailable'),
        ])

    def test_sdk_connection_info_formats_exclusive_owners_and_find_columns(self):
        owners = [dict(client=name, protocol=protocol) for name, protocol in (
            ('Z,TargetManager', 0x20000), ('Z,TargetManager', 0x14000), ('a,targetmanager', 1),
            ('ignored', 0x80000000), ('\ue000', 2), ('\U00010000', 2),
        )]
        self.assertEqual(connection_info(owners), 'Z: a,targetmanager: \U00010000: \ue000')
        self.assertEqual(connection_info(owners[3:4]), '')
        inventory = [dict(host='host', network_manager_version=dict(version='3.6.0.2'), units=[
            dict(hardware_id='1234', name='kit', connection_info='Z', cp_version=dict(package='1.2.3.4'),
                 sdk_version=0x03650080),
        ])]
        self.assertEqual(inventory_table(inventory),
                         'HardwareId Name Host ConnectionInfo NetMgr  CP      Kernel\n'
                         '1234       kit  host Z              3.6.0.2 1.2.3.4 3.650 \n')

    def test_monitor_connection_state_needs_an_owned_non_tty_protocol(self):
        owner = 'Owner,TargetManager'
        link = Mock(unit=7)
        link.registrations.return_value = [
            dict(client=owner, protocol=0x80030000),
            dict(client='Another owner', protocol=PROTOCOL_LOADP),
        ]
        self.assertIsNone(monitor_connection_state(link, {}))
        link.registrations.assert_not_called()
        self.assertIsNone(monitor_connection_state(link, dict(client=owner)))
        link.registrations.return_value.append(dict(client=owner, protocol=PROTOCOL_DBGP))
        self.assertEqual(monitor_connection_state(link, dict(client=owner)),
                         dict(kind='target_connection_state', source='query', unit=7,
                              connection_state='connected', client=owner, connection_info='Another owner: Owner'))
        link.registrations.side_effect = ValueError('Native registration query refused')
        self.assertIsNone(monitor_connection_state(link, dict(client=owner)))

    def test_monitor_distinguishes_the_four_saved_connection_levels(self):
        row = dict(kind='target_connection_callback', unit=9, source='query')
        self.assertEqual(list(target_connection_callbacks(9, 0)), [dict(row, callback='OnDisconnect')])
        for level in (1, 2):
            self.assertEqual(list(target_connection_callbacks(9, level)), [])
        self.assertEqual(list(target_connection_callbacks(9, 3, connection_info='Fixture host')), [
            dict(row, callback='OnConnect'),
            dict(row, callback='OnConnected', connection_info='Fixture host'),
        ])

    def test_target_events_connect_callbacks_require_actual_transport_loss_or_revocation(self):
        revoked = b'\x02\x05\0\0' + encode_string('Peer')
        independent = (encode_packet(NODE_VITA_SDIO, 0, PROTOCOL_DCMP, revoked)
                       + encode_packet(MANAGEMENT_NODE, NODE_VITA_SDIO, PROTOCOL_DCMP, revoked)
                       + encode_packet(MANAGEMENT_NODE, 0, PROTOCOL_DCMP, b'\x02\x06\0\0'))
        for cause in ('revoked', 'transport', 'normal'):
            wire, peer = socket.socketpair()
            with self.subTest(cause=cause), wire, peer:
                link = NetworkLink.__new__(NetworkLink)
                link.socket, link.unit, link.pending, link.timeout = wire, 9, [], 2
                link.power_state = Mock(return_value=-1)
                link.expiry_time = Mock(side_effect=ValueError('No expiry'))
                link.initial_target_name = link.devkit_mode = Mock(return_value=None)
                peer.sendall(independent)
                if cause == 'revoked':
                    peer.sendall(encode_packet(MANAGEMENT_NODE, 0, PROTOCOL_DCMP, revoked) * 2)
                elif cause == 'transport':
                    peer.shutdown(socket.SHUT_WR)
                observed = link.target_events(.05, connection_callbacks=True)
                if cause == 'normal':
                    self.assertEqual(list(observed), [])
                    continue
                self.assertEqual(next(observed), dict(kind='target_connection_callback', unit=9,
                                                      callback='OnDisconnect', source=cause))
                if cause == 'transport':
                    with self.assertRaises(ConnectionError):
                        next(observed)
                else:
                    self.assertEqual(list(observed), [])

    def test_target_find_progress_completes_with_the_full_inventory(self):
        endpoints = [dict(host='127.0.0.1', units=[dict(unit=1)]),
                     dict(host='127.0.0.2', units=[dict(unit=2)])]

        def inventory(hosts, port, timeout, progress, *, control):
            self.assertEqual(hosts, [row['host'] for row in endpoints])
            progress(50, endpoints[:1])
            progress(100, endpoints[1:])
            return endpoints

        argv = ['tm_network.py', 'discover', '--inventory', '--progress']
        with (patch.object(sys, 'argv', argv), redirect_stdout(StringIO()) as out,
              redirect_stderr(StringIO()) as errors,
              patch('tm_network.discover', return_value=[row['host'] for row in endpoints]),
              patch('tm_network.discover_inventory', side_effect=inventory)):
            network_main()
        self.assertEqual(json.loads(out.getvalue()), endpoints)
        self.assertEqual([json.loads(line) for line in errors.getvalue().splitlines()], [
            dict(kind='target_find_progress', percent=50, endpoints=endpoints[:1]),
            dict(kind='target_find_progress', percent=100, endpoints=endpoints, result=0),
        ])

        with (patch.object(sys, 'argv', argv), redirect_stdout(StringIO()) as out,
              redirect_stderr(StringIO()) as errors, patch('tm_network.discover', return_value=[])):
            network_main()
        self.assertEqual(json.loads(out.getvalue()), [])
        self.assertEqual([json.loads(line) for line in errors.getvalue().splitlines()], [
            dict(kind='target_find_progress', percent=100, endpoints=[], result=0),
        ])

    def test_legacy_find_progress_keeps_probe_and_inventory_phases_separate(self):
        argv = ['tm_network.py', 'find', '--progress']

        def discover_hosts(_addresses, _port, _timeout, *, masked_rule, progress):
            self.assertTrue(masked_rule)
            for percent in (30, 60, 90):
                progress(percent)
            return ['fixture']

        with (patch.object(sys, 'argv', argv), patch.object(sys, 'stderr', StringIO()) as progress,
              patch('tm_network.discover', side_effect=discover_hosts), patch('tm_network.NetworkLink') as connection,
              redirect_stdout(StringIO())):
            link = connection.return_value.__enter__.return_value
            link.network_manager_version.return_value = dict(raw=0, version='0.0.0.0')
            link.units.return_value = []
            network_main()
        rows = [json.loads(line) for line in progress.getvalue().splitlines()]
        self.assertEqual([(row['phase'], row['percent']) for row in rows],
                         [('scan', 30), ('scan', 60), ('scan', 90), ('inventory', 100), ('complete', 100)])
        self.assertTrue(all(row['kind'] == 'server_progress' and row['request_id'] is None for row in rows))

    def test_stock_multi_target_order_and_registered_info_keep_unavailable_kits(self):
        identities = [letter * 32 for letter in 'abc']
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'registry.sqlite3'
            registry = TargetRegistry(path)
            registry.register([dict(hardware_id=key, name=name, host=host, port=8540, unit=1)
                               for key, name, host in zip(identities, ('Default kit', 'Game', 'battery'),
                                                          ('first', 'second', 'third'))])
            roster = registry.targets()
            selected, invalid = select_target_list(roster, ['Default*', 'b*', 'Game', 'absent'])
            self.assertEqual(([row['hardware_id'] for row in selected], invalid),
                             ([identities[1], identities[2], identities[0]], ['absent']))
            self.assertEqual(select_target_list(roster, ['@']), ([roster[1], roster[2], roster[0]], []))
            self.assertEqual(select_target_list(roster, []), ([roster[0]], []))
            self.assertEqual(select_target_list(roster, ['@', 'Game']), ([roster[1]], ['@']))

            control = Path(directory) / 'host.sock'
            cli = ['tm_network.py', '--registry', str(path), 'info', '--registered', 'b*', '--control', str(control)]
            connected = dict(hardware_id=identities[1], unit=7, file_serving_root='/served', console_cache_size=8)
            with (patch.object(sys, 'argv', cli), redirect_stdout(StringIO()) as output,
                  patch('tm_network.NetworkLink') as network, patch('tm_network.target_info') as native,
                  patch('deci4p_client.connect', return_value=(nullcontext(), 'ok ' + json.dumps(connected))) as ctl):
                owner = network.return_value
                owner.__enter__.return_value.registered_unit.return_value = 7
                network.side_effect = [owner, ConnectionRefusedError('offline fixture')]
                native.return_value = dict(unit=7, hardware_id=identities[1], name='Live name', power_state=0x100)
                self.assertEqual(network_main(), 0)
            active, offline = json.loads(output.getvalue())
            self.assertEqual((active['unit'], active['name'], active['registered_name']), (7, 'Live name', 'Game'))
            self.assertEqual(active['connection_sessions'], [connected])
            self.assertEqual(active['connection_state_code'], 1)
            self.assertEqual((offline['hardware_id'], offline['query_error']), (identities[2], 'offline fixture'))
            ctl.assert_called_once_with(control, 'target-session details', 5.0)

    def test_registered_roster_uses_stock_headerless_display_and_unknown_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'registry.sqlite3'
            TargetRegistry(path).register([
                dict(hardware_id='1' * 32, name='Game', host='relay', port=8540, unit=1),
                dict(hardware_id='2' * 32, name='Offline', host='unused', port=8540, unit=2),
            ])
            argument = ['tm_network.py', '--registry', str(path), 'targets', '--sdk-table']

            def report(target, _timeout, *, summary):
                self.assertTrue(summary)
                if target['is_default']:
                    return dict(target, power_state=0x100, connection_info='Debugger')
                return target

            with (patch.object(sys, 'argv', argument), redirect_stdout(StringIO()) as output,
                  patch('tm_network.registered_target_info', side_effect=report)):
                network_main()
            self.assertEqual(output.getvalue(),
                             f"* {'1' * 32} Game    relay  POWER_STATUS_ON Debugger \n"
                             f"  {'2' * 32} Offline unused <unknown>       <unknown>\n")

    def test_sdk_info_labels_keep_native_metadata_and_the_expiry_refusal(self):
        cp = dict(board=3, package='1.2.3.4', protocol='1.0.1.0', flags=0x12, recovery_package='0.0.0.0')
        settings = dict(file_serving_root='/served', case_sensitive_file_serving=None, console_cache_size=8)
        usb = dict(version=0x01000001, flags=USB_NO_DRIVER_INFO | USB_FULL_SPEED,
                   received_packets=2, received_bytes=3, transmitted_packets=4, transmitted_bytes=5)
        report = dict(name='Kit', hardware_id='1' * 32, last_known_host='relay', is_default=True, power_state=0x100,
                      connection_info='Debugger', connection_state_code=1, connection_sessions=[settings],
                      software_versions={'sdk': {'version': '3.650.000'}}, cp_version=cp, usb={'cp': usb},
                      errors={'expiry_seconds': 'CP refused 0x2012'})
        text = sdk_target_text(report)
        self.assertIn('  PowerStatus: POWER_STATUS_ON\n  ConnectionState: CONNECTION_CONNECTED\n', text)
        self.assertIn('  FileServingRoot: /served\n  CaseSensitiveFileServing: inherit\n  ConsoleCacheSize: 8\n', text)
        self.assertIn('  SDKVersion: 3.650.000\n  ExpiryTime: CP refused 0x2012\n', text)
        self.assertIn('    RecoveryPackageVersion: 0.0.0.0\n    ProtocolVersion: 1.0.1.0\n    Flags: 0x12\n', text)
        self.assertIn('  USB(CP):\n    Version: 1.0.0.1\n    Speed: Full\n    Status: No driver information available\n', text)
        self.assertIn('    TransmittedBytes: 5\n', text)
        report['connection_sessions'].append(dict(settings, file_serving_root='/other'))
        self.assertIn('  FileServingRoot: <unknown>\n', sdk_target_text(report))

    def test_find_combines_registered_endpoints_and_broadcast_by_hardware_id(self):
        queries = []
        identities = {'audio': '1' * 32, 'spare': '2' * 32, 'relayed': 'A' * 32}

        def inventory(hosts, port, timeout, *, connections):
            host, = hosts
            queries.append((host, port))
            units = [dict(unit=1, hardware_id='1' * 32 if host == '192.0.2.1' else identities[host])]
            return [dict(host=host, port=port, units=units)]

        def broadcast(addresses, port, timeout, *, masked_rule, progress):
            queries.append(('broadcast', port))
            self.assertTrue(masked_rule)
            progress(90)
            return ['audio', '192.0.2.1', 'spare']

        with tempfile.TemporaryDirectory() as directory:
            registry = TargetRegistry(Path(directory) / 'sulpha.sqlite3')
            registry.register([dict(hardware_id='1' * 32, name='Audio', host='audio', port=8540, unit=1),
                               dict(hardware_id='3' * 32, name='Other', host='audio', port=8540, unit=2),
                               dict(hardware_id='a' * 32, name='Relay', host='relayed', port=18540, unit=1)])
            argv = ['tm_network.py', '--registry', str(registry.path), 'find', '--include-registered', '--progress']
            with (patch.object(sys, 'argv', argv), patch.object(sys, 'stderr', StringIO()) as progress,
                  patch('tm_network.discover', side_effect=broadcast),
                  patch('tm_network.discover_inventory', side_effect=inventory), redirect_stdout(StringIO()) as out):
                network_main()
        self.assertEqual(queries, [('audio', 8540), ('relayed', 18540), ('broadcast', 8540),
                                   ('192.0.2.1', 8540), ('spare', 8540)])
        self.assertEqual([(row['host'], row['port']) for row in json.loads(out.getvalue())],
                         [('audio', 8540), ('relayed', 18540), ('spare', 8540)])
        rows = [json.loads(line) for line in progress.getvalue().splitlines()]
        self.assertEqual([row['phase'] for row in rows],
                         ['registered', 'registered', 'scan', 'inventory', 'inventory', 'complete'])

    def test_name_updates_the_confirmed_device_nickname_and_preserves_the_alias(self):
        with tempfile.TemporaryDirectory() as directory, patch('tm_network.NetworkLink') as connection:
            registry = TargetRegistry(Path(directory) / 'targets.sqlite3')
            identity = '34' * 16
            registry.register([dict(hardware_id=identity, name='Fixture alias', host='fixture', port=8540, unit=1)])
            registry.cached_name(identity, name='Original')
            link = connection.return_value.__enter__.return_value
            link.registered_unit.return_value = 9
            applied = dict(kind='target_name_changed', name='New Ω nickname')
            link.set_setting.return_value = [applied]
            argv = ['tm_network.py', '--registry', str(registry.path), 'name', 'New Ω nickname']
            with patch.object(sys, 'argv', argv), redirect_stdout(StringIO()) as output:
                link.setting.return_value = dict(type=2, value='Original')
                with self.assertRaisesRegex(ValueError, 'did not confirm'):
                    network_main()
                self.assertEqual(registry.cached_name(identity), 'Original')
                link.setting.return_value = dict(type=2, value='New Ω nickname')
                network_main()
            self.assertEqual(json.loads(output.getvalue()),
                             dict(unit=9, cached_name='New Ω nickname', hardware_id=identity, notifications=[applied]))
            link.registered_unit.assert_called_with(identity, 1)
            link.set_setting.assert_called_with(TARGET_NAME, 2, 'New Ω nickname', 9)
            self.assertEqual((registry.get()['name'], registry.cached_name(identity)), ('Fixture alias', 'New Ω nickname'))

    def test_combined_target_info_keeps_successful_fields_when_expiry_is_refused(self):
        link = Mock(host='fixture', port=8540, timeout=2, connected=False)
        link.network_manager_version.return_value = dict(raw=0, version='0.0.0.0')
        link.setting.return_value = dict(value='DevKit A')
        link.hardware_id.return_value = '11' * 16
        link.power_state.return_value = 0x100
        link.expiry_time.side_effect = ValueError('CP refused expiry query')
        link.properties.return_value = ([dict(name='SdkVersion', type=0, value=0x03650011)], b'')
        link.usb_info.return_value = dict(cp=dict(status=0x40000000), direct=dict(status=0x40000000))
        link.cp_exchange.side_effect = lambda _, request, expected: expected + struct.pack('<4I', 0, 1, 2, 3)
        link.registrations.return_value = [dict(protocol=0x20000, client='Debugger')]
        report = target_info(link, 1, connections=True)
        self.assertEqual(report['name'], 'DevKit A')
        self.assertEqual(report['hardware_id'], '11' * 16)
        self.assertEqual(report['software_versions']['sdk']['version'], '3.650.000')
        self.assertEqual(report['errors'], dict(expiry_seconds='CP refused expiry query'))
        self.assertEqual(report['cp_version']['board'], 3)
        self.assertEqual(report['protocol_registrations'], link.registrations.return_value)
        self.assertEqual(report['connection_info'], connection_info(report['protocol_registrations']))
        link.connect_notifications.assert_called_once_with(1, protocols=())

    def test_explicit_session_unit_verifies_cpid_before_connecting_without_enumeration(self):
        identity = '11' * 16
        for current in (identity, '22' * 16):
            with self.subTest(current=current):
                link = object.__new__(NetworkLink)
                link.unit, link.connected, link.connected_hardware_id = None, False, None
                link.socket = Mock()
                link.tsmp = Mock(return_value=WORD.pack(0))
                link.netmp = Mock(return_value=WORD.pack(0))
                link.hardware_id = Mock(return_value=current)
                link.registered_unit = Mock(side_effect=AssertionError('Enumerated unrelated units'))
                link.choose_unit = Mock(side_effect=AssertionError('Resolved a different unit'))
                link.update_routes = Mock()
                if current != identity:
                    with self.assertRaisesRegex(ValueError, 'hardware ID changed'):
                        link.connect(9, name='Read-only report', hardware_id=identity, exact_unit=True)
                    link.netmp.assert_not_called()
                    self.assertFalse(link.connected)
                else:
                    link.connect(9, name='Read-only report', hardware_id=identity, exact_unit=True)
                    link.netmp.assert_called_once_with(0, encode_string('Read-only report'))
                    self.assertTrue(link.connected)
                link.tsmp.assert_called_once_with(2, 0, 9)
                link.hardware_id.assert_called_once_with(9)

    def test_async_reboot_returns_after_ack_without_waiting_for_transition(self):
        link = Mock()
        link.power_state.return_value = 0x100
        link.notifications.return_value = ()
        with patch('tm_network.wait_power_transition') as wait:
            report = execute_power(link, 1, 'reboot', 2, request_id=7)
        wait.assert_not_called()
        link.power_control.assert_called_once_with(POWER_CODES['reboot'], 1, request_tag=7)
        self.assertEqual(report, dict(unit=1, operation='reboot', request_id=7, command='0x8000 (reboot)', acknowledged=True,
                                       transition_pending=True, initial_state='on'))
        with self.assertRaisesRegex(ValueError, 'unsigned 32-bit request ID'):
            execute_power(link, 1, 'off', 2, request_id=7)

    def test_sdk_shutdown_wakes_standby_and_recovers_from_an_acknowledged_failure(self):
        link = Mock()
        link.power_state.return_value = 0x200
        link.notifications.return_value = ()
        modes = [POWER_CODES[name] for name in ('on', 'off', 'syscon-off')]
        with patch('tm_network.wait_power_transition', side_effect=[0x100, PowerOffFailed(), 0]) as wait:
            report = execute_power(link, 7, 'off', 2, sdk_off=True)
        self.assertEqual([call.args for call in link.power_control.call_args_list], [(mode, 7) for mode in modes])
        self.assertEqual([call.args[2] for call in wait.call_args_list], modes)
        self.assertEqual((report['initial_state'], report['state']), ('standby', 'off'))

        link.reset_mock()
        link.power_state.return_value = 0x100
        link.power_control.side_effect = ValueError('native refusal')
        with self.assertRaisesRegex(ValueError, 'native refusal'):
            execute_power(link, 7, 'off', 2, sdk_off=True)
        link.power_control.assert_called_once_with(POWER_CODES['off'], 7)

    def test_cancelling_an_acknowledged_shutdown_ends_only_its_host_wait(self):
        link = Mock(tag=42)
        link.power_state.return_value = 0x100
        link.notifications.return_value = ()
        cancelled = threading.Event()
        with self.assertRaisesRegex(InterruptedError, 'power wait cancelled'):
            execute_power(link, 7, 'off', 2, sdk_off=True, cancelled=cancelled,
                          observe_acknowledged=lambda *_: cancelled.set())
        link.power_control.assert_called_once_with(POWER_CODES['off'], 7)
        with self.assertRaisesRegex(InterruptedError, 'power command cancelled'):
            execute_power(link, 7, 'off', 2, sdk_off=True, cancelled=cancelled)
        link.power_control.assert_called_once_with(POWER_CODES['off'], 7)

    def test_async_reboot_progress_keeps_request_tag_after_client_leaves(self):
        events = StringIO()
        with RelayServer(('127.0.0.1', 0), events=events) as relay:
            stream = relay.cp_stream
            stream.link = object()
            peer = Mock()
            with patch.object(stream, 'start'):
                watch = stream.watch_power(peer, POWER_CODES['reboot'], 81)
            stream.power_notice(0, 0, NODE_PC, bytes((2, 4, 0, 0, 0, 0, 0, 1)))
            self.assertEqual(events.getvalue(), '')
            stream.acknowledge_power(watch)
            stream.forget_power(peer)
            self.assertIsNone(watch.client)
            # Cold boot witness in the retained CP trace at progress 50.
            stream.power_notice(0, 2, NODE_PC, bytes.fromhex('0204000000020032'))
            stream.power_notice(0, 1, NODE_PC, bytes((2, 4, 0, 0, 0, 1, 0, 1)))
            self.assertFalse(stream.power_watchers)
            rows = [json.loads(line) for line in events.getvalue().splitlines()]
            self.assertEqual([(row['unit'], row['request_tag'], row['phase']) for row in rows],
                             [(1, 81, phase) for phase in (0, 2, 1)])
            self.assertEqual([row.get('percent') for row in rows], [None, 50, None])

    def test_cold_loading_projects_exact_relay_and_title_requests(self):
        events = StringIO()
        peer = Mock(client_address=('127.0.0.1', 31000))
        with RelayServer(('127.0.0.1', 0), events=events, shared=True) as relay:
            stream = relay.cp_stream
            stream.link = object()
            stream.buffer = bytearray()
            with patch.object(stream, 'start'):
                watch = stream.watch_power(peer, POWER_CODES['on'], 7)
            stream.acknowledge_power(watch)
            # Exact phases and percentages from the retained cold DevKit trace.
            for phase, percent in [(0, 0), *((2, n) for n in (*range(10, 30), *range(50, 100))), (1, 0)]:
                payload = bytes((2, 4, 0, 0, 0, phase, 0, percent))
                stream.buffer.extend(encode_packet(NODE_CP, NODE_PC, PROTOCOL_DCMP, payload))
                self.assertEqual(list(stream.available()), [])
        self.assertEqual(peer.queue_packet.call_count, 2)
        power = [json.loads(line) for line in events.getvalue().splitlines()]
        self.assertEqual(len(power), 72)
        self.assertTrue(all(row['request_peer'] == ['127.0.0.1', 31000] for row in power))
        unrelated = [dict(power[1], percent=99, request_peer=['127.0.0.1', 31001]),
                     dict(power[1], percent=99, unit=2), dict(power[1], percent=99, request_tag=8)]
        title = dict(kind='target_operation_sdk_progress', queue='title', id='owned', operation='launch',
                     task='Loading', request_id=0, path='host0:fixture.self')
        loading = [dict(title, id='other', phase='process_loading', percent=99),
                   dict(title, phase='start', percent=0), dict(title, phase='target_ready', percent=50),
                   dict(title, phase='process_loading', percent=55, native_percent=10),
                   dict(title, phase='load_reply', percent=100)]
        rows = project_cold_loading([power[0], *unrelated, *power[1:]], loading, unit=1,
                                    peer=['127.0.0.1', 31000], tag=7, operation='owned')
        self.assertEqual([row['percent'] for row in rows],
                         [0, 2, *range(5, 15), *range(25, 50), 50, 55, 100])
        self.assertEqual([row['phase'] for row in rows[:2]], ['start', 'power_acknowledged'])
        self.assertEqual([row['phase'] for row in rows[-3:]], ['target_ready', 'process_loading', 'load_reply'])
        self.assertTrue(all((row['task'], row['request_id'], row['id'], row['power_request_tag'],
                             row['power_request_peer']) == ('Loading', 0, 'owned', 7, ['127.0.0.1', 31000])
                            for row in rows))
        with self.assertRaisesRegex(ValueError, 'No completed cold start'):
            project_cold_loading(power[:-1], loading, unit=1, peer=['127.0.0.1', 31000],
                                 tag=7, operation='owned')
        endpoints = [power[0], power[-1]]
        final_load = [loading[1], loading[2], loading[-1]]
        resumed = project_cold_loading([dict(row, subject=1) for row in endpoints], final_load,
                                       unit=1, peer=['127.0.0.1', 31000], tag=7, operation='owned')
        self.assertEqual([row['percent'] for row in resumed], [0, 2, 50, 100])
        self.assertTrue(all(row['power_subject'] == 1 for row in resumed))
        with self.assertRaisesRegex(ValueError, 'no cold-start percentages'):
            project_cold_loading(endpoints, final_load, unit=1, peer=['127.0.0.1', 31000],
                                 tag=7, operation='owned')

    def test_observing_power_tag_preserves_the_synchronous_request_and_wait(self):
        link = Mock(tag=12)
        link.notifications.return_value = ()
        link.power_state.return_value = 0
        observe = Mock()
        with patch('tm_network.wait_power_transition', return_value=0x100) as wait:
            report = execute_power(link, 1, 'reboot', 2, observe_request=observe)
        link.power_control.assert_called_once_with(POWER_CODES['on'], 1)
        self.assertEqual(wait.call_args.args[:3], (link, 1, POWER_CODES['on']))
        observe.assert_called_once_with(POWER_CODES['on'], 12)
        self.assertEqual(report['state'], 'on')

    def test_tcp_loading_uses_the_power_wait_for_cold_and_resume_notices(self):
        def packet(subject, phase, percent=0, *, source=NODE_CP, destination=0, protocol=PROTOCOL_DCMP, tail=b''):
            return source, destination, protocol, bytes((2, 4, 0, 0, subject, phase, 0, percent)) + tail

        for initial, subject, percentages, projected in (
                (0, 0, [7, 81], [0, 2, 3, 40, 50, 60, 100]),
                (0x200, 1, [], [0, 2, 50, 60, 100])):
            with self.subTest(subject=subject), tempfile.TemporaryDirectory() as temp:
                report = ColdLoadingReport(Path('-'), Path(temp) / 'aggregate.jsonl')
                link = Mock(unit=9, connected=True, tag=17)
                link.socket.getsockname.return_value = ('192.0.2.10', 44100)
                link.power_state.side_effect = (initial, 0x100)
                with self.assertRaisesRegex(ValueError, 'connected DevKit unit'):
                    report.start(link, 8)
                report.start(link, 9)
                report.power_notice(8, 0, packet(subject, 2, 99)[3])
                link.notifications.side_effect = (
                    (packet(subject, 0), packet(subject, 2, 98), packet(subject, 1)),
                    (packet(subject, 2, 97), packet(subject, 0),
                     packet(1 - subject, 2, 96), packet(subject, 2, 95, source=NODE_VITA_USB),
                     packet(subject, 2, 94, destination=0x1234), packet(subject, 2, 93, protocol=TSMP),
                     packet(subject, 2, 92, tail=b'\0'), *(packet(subject, 2, n) for n in percentages),
                     packet(subject, 1)),
                )
                power = execute_power(link, 9, 'reboot', 2, observe_request=report.power_request,
                                      observe_notice=report.power_notice)
                self.assertEqual(power['state'], 'on')
                link.power_control.assert_called_once_with(POWER_CODES['on'], 9)
                link.socket.getpeername.assert_not_called()
                self.assertEqual([row['percent'] for row in report.notices if row['phase'] == 2], percentages)

                report.operation = 'tcp-owned'
                report.title_events = Path(temp) / 'title-events.jsonl'
                row = dict(kind='target_operation_sdk_progress', queue='title', id=report.operation,
                           operation='launch', task='Loading', request_id=0, path='host0:fixture.self')
                title = [dict(row, id='another-operation', phase='process_loading', percent=99),
                         dict(row, phase='start', percent=0), dict(row, phase='target_ready', percent=50),
                         dict(row, phase='process_loading', percent=60, native_percent=20),
                         dict(row, phase='load_reply', percent=100)]
                report.title_events.write_text(''.join(json.dumps(event) + '\n' for event in title))
                report.write()
                rows = [json.loads(line) for line in report.output.read_text().splitlines()]
                self.assertEqual([event['percent'] for event in rows], projected)
                self.assertTrue(all(event['id'] == report.operation and event['unit'] == 9
                                    and event['power_request_tag'] == 17 and event['power_subject'] == subject
                                    and event['power_request_peer'] == ['192.0.2.10', 44100] for event in rows))

    def test_live_loading_reports_power_ack_and_progress_before_readiness(self):
        with tempfile.TemporaryDirectory() as temp:
            live = Path(temp) / 'live.jsonl'
            report = ColdLoadingReport(Path('-'), Path(temp) / 'completed.jsonl', live_path=live)
            link = Mock(unit=9, connected=True, tag=17)
            link.socket.getsockname.return_value = ('192.0.2.10', 44100)
            link.power_state.side_effect = (0, 0x100)

            def observed():
                return [json.loads(row) for row in live.read_text().splitlines()]

            def power_control(mode, unit):
                self.assertEqual((mode, unit), (POWER_CODES['on'], 9))
                rows = observed()
                self.assertEqual([row['percent'] for row in rows], [0])
                self.assertNotIn('power_request_tag', rows[0])

            def notifications(_seconds):
                if not link.power_control.called:
                    return
                self.assertEqual([row['percent'] for row in observed()], [0, 2])
                yield NODE_CP, 0, PROTOCOL_DCMP, bytes.fromhex('0204000000000000')
                yield NODE_CP, 0, PROTOCOL_DCMP, bytes.fromhex('0204000000020010')
                self.assertEqual([row['percent'] for row in observed()], [0, 2, 8])
                yield NODE_CP, 0, PROTOCOL_DCMP, bytes.fromhex('0204000000010000')

            link.power_control.side_effect = power_control
            link.notifications.side_effect = notifications
            report.start(link, 9)
            try:
                execute_power(link, 9, 'reboot', 2, observe_request=report.power_request,
                              observe_notice=report.power_notice, observe_acknowledged=report.acknowledge_power)
                rows = observed()
                self.assertEqual([row['percent'] for row in rows], [0, 2, 8, 50])
                self.assertEqual(len({row['loading_id'] for row in rows}), 1)
                self.assertTrue(all('id' not in row for row in rows))
                self.assertTrue(all(row['power_request_tag'] == 17 for row in rows[1:]))
                self.assertFalse(report.output.exists())
            finally:
                report.close_live()

    def test_units_reports_the_sdk_network_manager_greeting_word(self):
        hello = HELLO.pack(HELLO_MAGIC, HELLO.size, 0xdeadbeef, 0x01020304, 0x0102ab0d, *([0] * 11))
        greeting = SimpleNamespace(size=HELLO.size, pack=lambda *_: hello)
        with (RelayServer(('127.0.0.1', 0)) as server, patch('tm_relay.HELLO', greeting),
              patch('tm_relay.connected_usb', return_value=True)):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            host, port = server.server_address
            try:
                with (patch.object(sys, 'argv', ['tm_network.py', '--port', str(port), 'units', host]),
                      redirect_stdout(StringIO()) as output):
                    network_main()
                report = json.loads(output.getvalue())
                self.assertEqual(report['units'], [1])
                self.assertEqual(report['hello_words'][:3], [0xdeadbeef, 0x01020304, 0x0102ab0d])
                self.assertEqual(report['network_manager_version'], {'raw': 0x0102ab0d, 'version': '1.2.ab.d'})
            finally:
                server.shutdown()
                worker.join()

    def test_two_relay_units_keep_usb_routes_and_cp_queries_isolated(self):
        bindings = usb_units([('1', '1-1.2', '1-1.3'), ('0x9', '2-2.4', '2-2.5')])
        with self.assertRaisesRegex(ValueError, 'USB port path must be distinct'):
            usb_units([('1', '1-1.2', '1-1.3'), ('9', '2-2.4', '1-1.2')])
        devices = {(product, path): SimpleNamespace(unit=unit, bus=path[0], address=path[1][-1], speed=2)
                   for unit, paths in bindings.items() for product, path in paths.items()}

        def open_cp(_vendor, _product, *, device):
            incoming = Queue()

            def read(timeout):
                try:
                    return incoming.get(timeout=timeout)
                except Empty:
                    return b''

            def write(frame):
                protocol, = struct.unpack_from('<I', frame, 8)
                payload = frame[16:]
                if protocol == TSMP:
                    kind, code, _, physical_unit, tag = TSMP_HEADER.unpack_from(payload)
                    self.assertEqual((kind, code, physical_unit), (3, 0, 1))
                    record = setting_payload('CPID', 1, bytes([device.unit] * 16))
                    reply = TSMP_HEADER.pack(3, 1, 0, physical_unit, tag) + WORD.pack(0) + record
                else:
                    command, tag, selector = PMEP_HEADER.unpack(payload)
                    self.assertEqual((protocol, command), (PMEP, 0))
                    reply = PMEP_HEADER.pack(1, tag, selector) + struct.pack('<4I', 0, 0x01020304, device.unit, 12)
                incoming.put(encode_packet(NODE_CP, NODE_PC, protocol, reply))

            return SimpleNamespace(ok=True, read=read, write=write, close=lambda: None, cp_buffer=bytearray())

        for shared in (False, True):
            with self.subTest(shared=shared):
                streams = {unit: USBPipe() for unit in bindings}
                with (RelayServer(('127.0.0.1', 0), units=bindings, shared=shared) as server,
                      patch('tm_relay.find_usb_device', side_effect=lambda product, path: devices.get((product, path))),
                      patch('tm_relay.UsbLink', side_effect=lambda *, device: streams[device.unit]),
                      patch('tm_relay.ConsoleUsbLink', side_effect=open_cp)):
                    worker = threading.Thread(target=server.serve_forever)
                    worker.start()
                    try:
                        with (NetworkLink(*server.server_address, timeout=2) as a,
                              NetworkLink(*server.server_address, timeout=2) as b):
                            self.assertEqual(a.units(), [1, 9])
                            self.assertEqual(a.hardware_id(1), '01' * 16)
                            self.assertEqual(a.hardware_id(9), '09' * 16)
                            a.connect(1, 'first')
                            b.connect(9, 'second')
                            self.assertEqual(WORD.unpack(a.tsmp(2, 2, 9))[0], 1)
                            for unit, client, label in ((1, a, 'first'), (9, b, 'second')):
                                self.assertEqual(Monitor(exchange=client.cp_exchange).version_words()[1], unit)
                                client.register_protocol(PROTOCOL_DBGP)
                                client.sendall(encode_packet(NODE_PC, NODE_VITA_USB, PROTOCOL_DBGP, label.encode()))
                                while True:
                                    _, _, _, protocol, data = read_packet(streams[unit].target, time.monotonic() + 2)
                                    if protocol == PROTOCOL_DBGP:
                                        self.assertEqual(data, label.encode())
                                        break
                                streams[unit].target.sendall(encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DBGP,
                                                                           label.upper().encode()))
                            for client, payload in ((a, b'FIRST'), (b, b'SECOND')):
                                self.assertEqual([data for _, _, protocol, data in client.notifications(.10)
                                                  if protocol == PROTOCOL_DBGP], [payload])
                            a.close()
                            self.assertEqual([row['client'] for row in b.registrations()], ['second'])
                        pid = 0x1000a
                        for unit in (1, 9):
                            owner = Mock()
                            owner.name = str(unit)
                            locks = server.units[unit].process_locks
                            locks.connect(owner)
                            locks.dispatch(owner, dict(id=1, action='request', pid=pid))
                            self.assertTrue(owner.send.call_args.args[0]['ok']['granted'])
                        ended = bytes((0, 0x81, 0, 0)) + struct.pack('<IIQ', pid, 0, 1)
                        server.units[1].observe_process_packet(NODE_VITA_USB, PROTOCOL_LOADP, ended)
                        self.assertNotIn(pid, server.units[1].process_locks.processes)
                        self.assertEqual(server.units[9].process_locks.processes[pid].owner.name, '9')
                    finally:
                        server.shutdown()
                        worker.join()

    def test_software_version_view_matches_sdk_fields_and_keeps_raw_properties(self):
        properties = [dict(name='SdkVersion', type=0, value=0x03650011),
                      dict(name='ScVersion', type=0, value=0x0100060d),
                      dict(name='SysRevision', type=0, value=123),
                      dict(name='VshRevision', type=0, value=456),
                      dict(name='VshBuildNumber', type=1, value='unexpected type')]
        with patch('tm_network.NetworkLink') as connection:
            link = connection.return_value.__enter__.return_value
            link.choose_unit.return_value = 1
            link.properties.return_value = properties, b'\x01'
            for flags in ([], ['--versions']):
                with (patch.object(sys, 'argv', ['tm_network.py', 'software-info', 'fixture', *flags]),
                      redirect_stdout(StringIO()) as output):
                    network_main()
                report = json.loads(output.getvalue())
                self.assertEqual(report['software_info'], properties)
                self.assertEqual(report['property_footer_hex'], '01')
                if not flags:
                    self.assertNotIn('versions', report)
                    continue
                self.assertEqual(report['versions'], {
                    'sdk': dict(raw=0x03650011, major=3, minor=0x650, build=0, version='3.650.000'),
                    'syscon': dict(raw=0x0100060d, version='1.0.6.d'),
                    'sys_revision': 123, 'vsh_revision': 456,
                })

    def test_discovery_range_probes_each_directed_broadcast_and_filters_replies(self):
        bounds, destinations = discovery_range('192.0.2.250', '192.0.3.3', '255.255.255.0')
        success = unit_packet(1, 3, 0, 0, WORD.pack(0))
        with patch('tm_network.socket.socket') as socket_factory:
            wire = socket_factory.return_value.__enter__.return_value
            wire.recvfrom.side_effect = [
                (success, ('192.0.2.249', 8540)), (success, ('192.0.2.250', 8540)),
                (success, ('192.0.3.3', 8540)), (success, ('192.0.3.4', 8540)), socket.timeout(),
            ]
            hosts = discover(destinations, address_range=bounds)
        self.assertEqual(hosts, ['192.0.2.250', '192.0.3.3'])
        self.assertEqual([value.args[1] for value in wire.sendto.call_args_list],
                         [('192.0.2.255', 8540), ('192.0.3.255', 8540)])
        with self.assertRaisesRegex(ValueError, 'precede'):
            discovery_range('192.0.2.4', '192.0.2.3')

    def test_sdk_discovery_rules_use_unicast_bounds_and_merge_hosts(self):
        area, targets, pace = discovery_rule('192.0.255.254', '192.1.0.8', '0')
        self.assertEqual([str(address) for address in area], ['192.0.255.254', '192.0.255.255'])
        self.assertEqual(list(targets), ['192.0.255.254', '192.0.255.255'])
        self.assertEqual(pace, .001)
        _, targets, _ = discovery_rule('127.0.0.0', '127.0.0.2', '0.0.0.0')
        self.assertEqual(list(targets), ['127.0.0.1', '127.0.0.2'])
        area, targets, pace = discovery_rule('192.0.2.250', '192.0.3.3', '255.255.255.0')
        self.assertEqual([str(address) for address in area], ['192.0.2.250', '192.0.3.2'])
        self.assertEqual((targets, pace), (('192.0.2.255',), 0))
        self.assertIsNone(discovery_rule('192.0.2.250', '0.0.0.0', '255.255.255.0')[0])

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, ThreadPoolExecutor() as pool:
            server.bind(('127.0.0.1', 0))
            server.settimeout(2)

            def reply_to_probes():
                payloads = []
                for _ in range(4):
                    request, peer = server.recvfrom(4096)
                    payloads.append(request)
                    server.sendto(unit_packet(1, 3, 0, 0, WORD.pack(0)), peer)
                return payloads

            responder = pool.submit(reply_to_probes)
            cli = ['tm_network.py', '--port', str(server.getsockname()[1]), '--timeout', '.2', 'discover', '--progress',
                   '--rule', '127.0.0.0', '127.0.0.1', '0',
                   '--rule', '127.0.0.1', '127.0.0.2', '255.255.255.255']
            with (patch.object(sys, 'argv', cli), redirect_stdout(StringIO()) as output,
                  patch.object(sys, 'stderr', StringIO()) as progress):
                network_main()
            self.assertEqual(json.loads(output.getvalue()), ['127.0.0.1'])
            self.assertEqual(responder.result(2), [unit_packet(1, 2, 0, 0, WORD.pack(0))] * 4)
            reported = [json.loads(line) for line in progress.getvalue().splitlines()]
            self.assertEqual([row['percent'] for row in reported], [0, 30, 60, 90, 100])
            self.assertEqual([row['rule'] for row in reported[:-1]], [1, 2, 2, 2])

    def test_cancel_discovery_selects_only_the_named_search(self):
        request = unit_packet(1, 2, 0, 0, WORD.pack(0))
        reply = unit_packet(1, 3, 0, 0, WORD.pack(0))
        with tempfile.TemporaryDirectory(prefix='tm-find-') as scratch, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            first, second = (Path(scratch) / name for name in ('a.sock', 'b.sock'))
            server.bind(('127.0.0.1', 0))
            server.settimeout(2)
            host, port = server.getsockname()
            with discovery_control(first) as a, discovery_control(second) as b, ThreadPoolExecutor() as workers:
                with self.assertRaises(OSError), discovery_control(first):
                    pass
                if os.name != 'nt':
                    self.assertEqual(first.stat().st_mode & 0o777, 0o600)
                cancelled = workers.submit(discover, [host], port, 2, control=a)
                self.assertEqual(server.recvfrom(4096)[0], request)
                unaffected = workers.submit(discover, [host], port, 1, control=b)
                probe, peer = server.recvfrom(4096)
                self.assertEqual(probe, request)
                server.sendto(reply, peer)

                cancel_discovery(first, 1)
                with self.assertRaises(DiscoveryCancelled):
                    cancelled.result(1)
                self.assertEqual(unaffected.result(2), [host])
            self.assertFalse(first.exists())
            self.assertFalse(second.exists())

    def test_cancel_discovery_during_inventory_skips_remaining_queries(self):
        started, release = threading.Event(), threading.Event()

        def hardware_id(unit):
            started.set()
            if not release.wait(2):
                raise TimeoutError('fixture did not release identity query')
            return '01' * 16

        with tempfile.TemporaryDirectory(prefix='tm-find-') as scratch, patch('tm_network.NetworkLink') as wire:
            path = Path(scratch) / 'cancel.sock'
            link = wire.return_value.__enter__.return_value
            link.units.return_value = [1]
            link.hardware_id.side_effect = hardware_id
            with discovery_control(path) as control, ThreadPoolExecutor() as workers, \
                    local_socket() as client:
                future = workers.submit(discover_inventory, ['127.0.0.1'], 8540, 1, control=control)
                self.assertTrue(started.wait(2))
                client.settimeout(2)
                client.connect(str(path))
                release.set()
                self.assertEqual(client.recv(1), b'\x01')
                with self.assertRaises(DiscoveryCancelled):
                    future.result(1)
                link.setting.assert_not_called()

    def test_register_discovered_identity_revalidates_a_stale_unit_hint(self):
        wanted = 'ab' * 16
        other = 'cd' * 16
        with (tempfile.TemporaryDirectory(prefix='tm-register-') as scratch,
              RelayServer(('127.0.0.1', 0)) as server):
            directory = Path(scratch)
            registry = directory / 'targets.sqlite'
            inventory = directory / 'inventory.json'
            host, port = server.server_address
            inventory.write_text(json.dumps([dict(host=host, port=port, units=[
                dict(unit=1, hardware_id=wanted), dict(unit=2, hardware_id=other)])]), encoding='utf-8')
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with (patch.object(sys, 'argv', ['tm_network.py', '--registry', str(registry),
                                                 'register', wanted.upper(), '--inventory', str(inventory),
                                                 '--name', 'Discovered']),
                      patch.object(NetworkLink, 'units', return_value=[1, 7]),
                      patch.object(NetworkLink, 'hardware_id', side_effect=[other, wanted]) as read_id,
                      redirect_stdout(StringIO()) as output):
                    network_main()
                self.assertEqual([call.args[0] for call in read_id.call_args_list], [1, 7])
                row, = json.loads(output.getvalue())
                self.assertEqual((row['hardware_id'], row['unit'], row['port']), (wanted, 7, port))
                self.assertEqual(TargetRegistry(registry).get('Discovered'), row)
            finally:
                server.shutdown()
                worker.join()

    def test_register_caches_a_batch_only_after_all_hosts_are_validated(self):
        with tempfile.TemporaryDirectory(prefix='tm-register-') as scratch:
            database = Path(scratch) / 'targets.sqlite'
            argv = ['tm_network.py', '--registry', str(database), 'register', 'first', 'second']
            with (patch.object(sys, 'argv', argv), patch('tm_network.NetworkLink') as connection,
                  redirect_stdout(StringIO()) as output):
                link = connection.return_value.__enter__.return_value
                link.host, link.port = 'fixture', 8540
                link.units.return_value = [1]
                link.hardware_id.side_effect = ['01' * 16, ValueError('No CPID on second host')]
                with self.assertRaisesRegex(ValueError, 'second host'):
                    network_main()
                self.assertFalse(database.exists())

                link.hardware_id.side_effect = ['01' * 16, '02' * 16]
                connection.reset_mock()
                network_main()
                self.assertEqual([entry.args[0] for entry in connection.call_args_list], ['first', 'second'])
                self.assertEqual([row['hardware_id'] for row in json.loads(output.getvalue())],
                                 ['01' * 16, '02' * 16])

    def test_register_defaults_to_the_local_target_manager(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / 'targets.sqlite3'
            argv = ['tm_network.py', '--registry', str(database), '--port', '1234', 'register']
            with (patch.object(sys, 'argv', argv), patch('tm_network.NetworkLink') as connection,
                  redirect_stdout(StringIO())):
                link = connection.return_value.__enter__.return_value
                link.host, link.port = '127.0.0.1', 1234
                link.units.return_value = [1]
                link.hardware_id.return_value = '01' * 16
                network_main()
            connection.assert_called_once_with('127.0.0.1', 1234, 5.0)
            self.assertEqual(TargetRegistry(database).get()['host'], '127.0.0.1')

    def test_cached_target_name_refresh_migrates_v1_and_preserves_alias(self):
        with tempfile.TemporaryDirectory(prefix='tm-registry-') as scratch:
            database = Path(scratch) / 'targets.sqlite'
            hardware_id = 'ab' * 16
            with closing(sqlite3.connect(database)) as db, db:
                db.executescript('''CREATE TABLE targets (
                    internal_id INTEGER PRIMARY KEY AUTOINCREMENT, hardware_id TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
                    unit INTEGER NOT NULL, is_default INTEGER NOT NULL DEFAULT 0);
                    CREATE TABLE events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, utc_us INTEGER, data TEXT);
                    PRAGMA user_version = 1;''')
                db.execute('INSERT INTO targets VALUES (?, ?, ?, ?, ?, ?, ?)',
                           (1, hardware_id, 'Alias', 'fixture', 8540, 1, 1))
            registry = TargetRegistry(database)
            self.assertIsNone(registry.cached_name('Alias'))
            cli = ['tm_network.py', '--registry', str(database), 'cached-name', 'Alias', '--refresh']
            with (patch.object(sys, 'argv', cli), patch('tm_network.NetworkLink') as network,
                  redirect_stdout(StringIO()) as output):
                link = network.return_value.__enter__.return_value
                link.registered_unit.return_value = 4
                link.setting.return_value = dict(name=TARGET_NAME, type=2, value='Kit Ω')
                network_main()
                link.registered_unit.assert_called_once_with(hardware_id, 1)
                link.setting.assert_called_once_with(TARGET_NAME, unit=4)
                self.assertEqual(json.loads(output.getvalue()), dict(hardware_id=hardware_id, cached_name='Kit Ω'))
            self.assertEqual((registry.get()['name'], registry.cached_name()), ('Alias', 'Kit Ω'))
            self.assertEqual(registry.cached_name('Alias', name='Kit Ω'), 'Kit Ω')
            event, = registry.events(0)
            self.assertEqual((event['kind'], event['previous'], event['current']),
                             ('target_name_cached', None, 'Kit Ω'))

    def test_first_connected_uses_verified_session_without_opening_another_link(self):
        with tempfile.TemporaryDirectory(prefix='tm-connected-') as scratch:
            registry = Path(scratch) / 'targets.sqlite'
            identity = 'ab' * 16
            target = dict(hardware_id=identity, host='previous-relay', port=8540, unit=1, name='Kit')
            TargetRegistry(registry).register([target])
            link = NetworkLink.__new__(NetworkLink)
            link.socket = SimpleNamespace(fileno=lambda: 4)
            link.connected, link.connected_hardware_id = True, identity
            link.host, link.port, link.unit, link.client_name = 'current-relay', 8540, 9, 'Debugger'
            manager = TargetManager.__new__(TargetManager)
            manager.stream = SimpleNamespace(sock=link)
            manager.custom_protocols = {0x37000}
            manager.servers = {PROTOCOL_DRFP: SimpleNamespace(root=Path('/served'), case_sensitive=None)}
            manager.console_cache = SimpleNamespace(packets=SimpleNamespace(maxlen=8))
            details = json.loads(manager.command('target-session details')[3:])
            self.assertEqual(details, dict(link.session_info(), file_serving_root=str(Path('/served')),
                                           case_sensitive_file_serving=None, console_cache_size=8))
            path = Path(scratch) / 'host.sock'
            cli = ['tm_network.py', '--registry', str(registry), 'first-connected', '--control', str(path)]
            with (patch.object(sys, 'argv', cli), patch('tm_network.NetworkLink') as connect_wire,
                  patch('deci4p_client.connect', return_value=(nullcontext(), manager.command('target-session')))
                  as read_control, redirect_stdout(StringIO()) as output):
                network_main()
                row = json.loads(output.getvalue())
                self.assertEqual(row['connection_state_code'], 1)
                self.assertEqual(row['connection_sessions'], [link.session_info()])
                self.assertEqual((row['host'], row['unit']), ('previous-relay', 1))
                self.assertEqual((row['connection_sessions'][0]['host'], row['connection_sessions'][0]['unit']),
                                 ('current-relay', 9))
                read_control.assert_called_once_with(path, 'target-session', 5)
                connect_wire.assert_not_called()
            manager.title_operations = Mock()
            manager.handle_dcmp(NODE_PC, b'\x02\x05\0\0' + encode_string('another host'))
            self.assertEqual(manager.custom_protocols, set())
            self.assertIsNone(link.session_info()['hardware_id'])

    def test_cp_control_logging_level_controls_relay_diagnostics(self):
        stderr = StringIO()
        with tempfile.TemporaryDirectory(prefix='tm-log-') as scratch, RelayServer(('127.0.0.1', 0)) as relay:
            control = Path(scratch) / 'control.sock'
            with serve_cp_control(relay, control), patch('tm_relay.find_usb_device', return_value=None), \
                    patch('tm_relay.sys.stderr', stderr):
                worker = threading.Thread(target=relay.serve_forever)
                worker.start()
                try:
                    def setting(**fields):
                        return cp_control_request(control, 2, action='logging-level', **fields)

                    self.assertEqual(setting(), dict(level=2, name='warning'))
                    self.assertEqual(setting(level=6), dict(level=6, name='max'))
                    with NetworkLink(*relay.server_address, timeout=2) as client:
                        self.assertEqual(client.units(), [])
                    self.assertIn('SDK session opened', stderr.getvalue())
                    self.assertIn('TSMP 1/0', stderr.getvalue())
                    self.assertEqual(setting(level=0), dict(level=0, name='none'))
                    stderr.truncate(0)
                    stderr.seek(0)
                    with NetworkLink(*relay.server_address, timeout=2) as client:
                        self.assertEqual(client.units(), [])
                    relay.log(1, 'hidden error')
                    self.assertEqual(stderr.getvalue(), '')
                    with self.assertRaisesRegex(ValueError, 'from 0 to 6'):
                        setting(level=True)
                    self.assertEqual(setting()['level'], 0)
                finally:
                    relay.shutdown()
                    worker.join()

    def test_sdk_packet_log_synthesizes_sequence_numbers_and_udp_headers(self):
        with tempfile.TemporaryDirectory() as directory, patch('packet_log.time.time_ns', return_value=12_345_678_900):
            path = Path(directory, 'router.pcap')
            recorder = PacketLog()
            pc, relay = ('10.0.0.1', 4242), ('10.0.0.2', 8540)
            recorder.start(path)
            recorder.packet(pc, relay, b'DECI')
            recorder.packet(relay, pc, b'reply')
            recorder.packet(pc, relay, b'next')
            recorder.packet(pc, relay, b'find', udp=True)
            recorder.packet(pc, relay, b'x' * 0x8001)
            recorder.stop()

            raw = path.read_bytes()
            self.assertEqual(raw[:24], PCAP_HEADER)
            offset, ethernet = len(PCAP_HEADER), b'\0' * 12 + b'\x08\0'
            frames = []
            while offset < len(raw):
                seconds, us, captured, original = PCAP_RECORD.unpack_from(raw, offset)
                self.assertEqual((seconds, us, original), (12, 345_000, captured))
                offset += PCAP_RECORD.size
                frame = raw[offset:offset + captured]
                self.assertEqual(frame[:14], ethernet)
                frames.append(frame)
                offset += captured
            self.assertEqual([struct.unpack_from('!HHII', item, 34) for item in frames[:3]],
                             [(4242, 8540, 0, 0), (8540, 4242, 0, 4), (4242, 8540, 4, 5)])
            self.assertEqual([frame[54:] for frame in frames[:3]], [b'DECI', b'reply', b'next'])
            self.assertEqual(frames[3][23], 17)
            self.assertEqual(struct.unpack_from('!HHHH', frames[3], 34), (4242, 8540, 12, 0))
            self.assertEqual(frames[3][42:], b'find')
            self.assertEqual([len(frame[54:]) for frame in frames[4:]], [0x8000, 1])
            self.assertEqual([struct.unpack_from('!II', frame, 38) for frame in frames[4:]],
                             [(8, 5), (0x8008, 5)])

    def test_sdk_packet_log_rotates_only_after_threshold_and_preserves_replaced_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            first, second = Path(directory, 'a.pcap'), Path(directory, 'b.pcap')
            log = PacketLog()
            length = PCAP_RECORD.size + 54 + 1
            log.start(first, second, length)
            source, destination = ('127.0.0.1', 12000), ('127.0.0.1', 8540)
            log.packet(source, destination, b'A')
            self.assertFalse(second.exists())
            log.packet(source, destination, b'B')
            self.assertEqual(second.read_bytes(), PCAP_HEADER)
            log.packet(source, destination, b'C')
            log.packet(source, destination, b'D')
            self.assertEqual(first.read_bytes(), PCAP_HEADER)
            second.rename(second.with_suffix('.saved'))
            second.write_bytes(b'new file from a different application')
            log.packet(source, destination, b'E')
            with patch('sys.stderr', new_callable=StringIO) as output:
                log.packet(source, destination, b'F')
            self.assertIn('Packet log was replaced', output.getvalue())
            self.assertEqual(second.read_bytes(), b'new file from a different application')
            self.assertEqual(first.stat().st_size, len(PCAP_HEADER) + 2 * length)
            log.stop()

    def test_netlog_stops_on_input_without_stopping_another_capture(self):
        with tempfile.TemporaryDirectory(prefix='tm-netlog-') as scratch, RelayServer(('127.0.0.1', 0)) as relay:
            control = Path(scratch) / 'control.sock'
            source, destination = ('127.0.0.1', 12000), ('127.0.0.1', 8540)
            completed, previous, replacement = [Path(scratch) / name for name in
                                                ('completed.pcap', 'previous.pcap', 'replacement.pcap')]
            with serve_cp_control(relay, control), patch('sys.stderr', new_callable=StringIO), \
                    patch('sys.stdin', new_callable=StringIO) as stdin:
                def receive_input(_size):
                    relay.packet_log.packet(source, destination, b'SDK payload')
                    return 'x'

                with patch.object(stdin, 'read', side_effect=receive_input):
                    result = netlog(control, 2, completed)
                self.assertEqual(result, dict(active=False, files=[str(completed.resolve())]))
                self.assertTrue(completed.read_bytes().endswith(b'SDK payload'))

                def replace_capture(_size):
                    cp_control_request(control, 2, action='pcap', file=str(replacement.resolve()))
                    return 'x'

                with patch.object(stdin, 'read', side_effect=replace_capture):
                    self.assertEqual(netlog(control, 2, previous), dict(active=True, files=[]))
                with self.assertRaisesRegex(ValueError, 'already active'):
                    netlog(control, 2, Path(scratch) / 'refused.pcap')
                relay.packet_log.packet(source, destination, b'still logging')
                self.assertTrue(replacement.read_bytes().endswith(b'still logging'))

    def test_registry_persists_identity_default_replacement_and_event_order(self):
        with tempfile.TemporaryDirectory() as directory:
            registry = TargetRegistry(Path(directory) / 'targets.sqlite3')
            self.assertEqual(registry.targets(), [])
            self.assertFalse(registry.path.exists())
            first = dict(hardware_id='f' * 32, name='Lab', host='relay', port=8540, unit=3)
            second = dict(first, hardware_id='2' * 32, name='Spare', unit=4)
            third = dict(first, hardware_id='1' * 32, name='Bench', unit=5)
            added, = registry.register([first])
            self.assertTrue(added['is_default'])
            registry.register([second, third])
            self.assertEqual(registry.get()['internal_id'], added['internal_id'])
            registry.register([first])
            self.assertEqual(len(registry.events()), 4)
            updated, = registry.register([dict(first, host='another-relay', unit=10, name=None)])
            self.assertEqual((updated['internal_id'], updated['name'], updated['unit']),
                             (added['internal_id'], 'Lab', 10))
            reopened = TargetRegistry(registry.path)
            self.assertEqual(reopened.get('F' * 32)['host'], 'another-relay')
            reopened.unregister('Lab')
            self.assertEqual(reopened.get()['hardware_id'], third['hardware_id'])
            notices = reopened.events(after=5)
            self.assertEqual([row['kind'] for row in notices], ['default_target_changed', 'target_deleted'])
            self.assertEqual(notices[0]['previous']['internal_id'], added['internal_id'])
            self.assertEqual(notices[0]['current']['hardware_id'], third['hardware_id'])
            self.assertEqual([row['sequence'] for row in notices], [6, 7])

    def test_management_requests_match_sdk_wire_capture(self):
        expected = (
            (1, 0, 0, 0, '1c000040000000400020000000000000010000000000000000000000'),
            (2, 0, 1, 1, '1c000040000000400020000000000000020000000100000001000000'),
            (2, 2, 1, 3, '1c000040000000400020000000000000020200000100000003000000'),
        )
        for kind, code, unit, tag, frame in expected:
            self.assertEqual(unit_packet(kind, code, unit, tag), bytes.fromhex(frame))

    def test_usb_info_respects_record_sizes_and_64_bit_counters(self):
        cp = USB_LINK_INFO.pack(48, 0, USB_NO_DRIVER_INFO, 12, 0x100000009, 8, 990) + bytes(4)
        direct = USB_LINK_INFO.pack(44, 0, USB_NO_DEVICE, 0, 0, 0, 0)
        data = WORD.pack(0) + cp + direct
        links = read_usb_info(data)
        self.assertEqual(links['cp']['received_bytes'], 0x100000009)
        self.assertFalse(links['direct']['present'])
        with self.assertRaisesRegex(ValueError, 'Truncated direct USB link record'):
            read_usb_info(data[:-1])

    def test_typed_setting_requests_preserve_sdk_lengths_and_padding(self):
        cases = (
            (0, 0xffffffff, '01000000 14000000 04000000 6b657900 04000000 ffffffff'),
            (1, b'\x00\xca\xfe', '01000000 13000000 04000000 6b657900 03000100 00cafe'),
            (2, 'Å', '01000000 14000000 04000000 6b657900 03000200 c3850000'),
        )
        for kind, value, expected in cases:
            with self.subTest(kind=kind):
                payload = setting_payload('key', kind, value)
                self.assertEqual(payload, bytes.fromhex(expected))
                validate_setting_payload(payload)
                with self.assertRaises(ValueError):
                    validate_setting_payload(payload[:-1])
        with self.assertRaisesRegex(ValueError, 'unsigned 32-bit'):
            setting_payload('key', 0, -1)
        with self.assertRaisesRegex(ValueError, 'unterminated string'):
            setting_payload('key', 2, 'a\0b')

    def test_setting_notification_decoder_keeps_result_and_apply_flags(self):
        body = WORD.pack(3)
        for kind, value, err, flags in ((0, 5, 0, 0), (2, 'rename', 0, 1), (1, b'\xfe', 0x2013, 0)):
            body += setting_payload(f'key{kind}', kind, value)[WORD.size:] + struct.pack('<II', err, flags)
        notice = TSMP_HEADER.pack(6, 1, 0, 0, 0) + body
        sync = TSMP_HEADER.pack(6, 8, 0, 0, 0)
        wire = b''.join(encode_packet(NODE_CP, NODE_PC, TSMP, message)
                        for message in (sync + WORD.pack(0), notice, sync + WORD.pack(1)))
        events = list(cp_setting_notifications((wire[:19], wire[19:97], wire[97:])))
        self.assertEqual([entry['kind'] for entry in events],
                         ['settings_synchronized', 'setting_accepted', 'setting_applied',
                          'setting_failed', 'settings_synchronized'])
        self.assertEqual((events[0]['phase'], events[-1]['phase']), (0, 1))
        self.assertEqual([(row['result'], row['flags'], row['setting']['value']) for row in events[1:4]],
                         [(0, 0, 5), (0, 1, 'rename'), (0x2013, 0, 'fe')])
        with self.assertRaisesRegex(ValueError, 'Truncated target setting notification result'):
            list(setting_notifications(notice[:-1]))

    def test_relay_forwards_typed_write_result_and_pre_ack_setting_notices(self):
        key = 'registry:/CONFIG/DATE/time_format'
        request = setting_payload(key, 0, 1)
        notice = (TSMP_HEADER.pack(6, 1, 0, 0, 0) + request + bytes(8))
        frames_after_ack = []

        def cp_reply(_protocol, message, *, on_packet):
            _, _, _, unit, tag = TSMP_HEADER.unpack_from(message)
            self.assertEqual(message[TSMP_HEADER.size:], request)
            if tag == 0:
                yield notice
                yield TSMP_HEADER.pack(5, 5, 0, unit + 1, tag) + WORD.pack(1)
                yield TSMP_HEADER.pack(5, 5, 0, unit, tag + 1) + WORD.pack(1)
                yield TSMP_HEADER.pack(5, 5, 0, unit, tag) + WORD.pack(0)
                frames_after_ack.append(tag)
                yield notice
            else:
                yield TSMP_HEADER.pack(5, 5, 0, unit, tag) + WORD.pack(0x2013)

        with RelayServer(('127.0.0.1', 0)) as server, patch(
                'tm_relay.cp_replies', side_effect=cp_reply) as cp:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as client:
                    self.assertEqual(client.set_setting(key, 0, 1, 1),
                                     [dict(kind='setting_accepted', unit=1, tag=0, result=0, flags=0,
                                           setting=dict(name=key, type=0, value=1))])
                    with self.assertRaisesRegex(ValueError, 'Write target setting failed with result 0x00002013'):
                        client.set_setting(key, 0, 1, 1)
                    self.assertEqual(cp.call_count, 2)
                    self.assertFalse(server.owner.locked())
                    self.assertEqual(frames_after_ack, [])
            finally:
                server.shutdown()
                worker.join()

    def test_relay_reserves_one_unit_and_forwards_packets_until_release(self):
        link = USBPipe()
        events = StringIO()
        request = encode_packet(NODE_PC, NODE_VITA_USB, PROTOCOL_LOADP, b'probe')
        response = encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_LOADP, b'reply')
        identity = bytes(range(16))
        prop = encode_string('CPID') + struct.pack('<HH', 16, 1) + identity
        properties = struct.pack('<IHHI', 0, 1, 0, len(prop) + 4) + prop
        with RelayServer(('127.0.0.1', 0), events) as server, patch(
                'tm_relay.find_usb_device', return_value=SimpleNamespace(speed=3, bus=1, address=2)), patch(
                'tm_relay.UsbLink', return_value=link), patch('tm_relay.cp_read', return_value=properties) as read:
            server.service_actions()
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as client:
                    client.connect(99, name='network-fixture', hardware_id=identity[::-1].hex())
                    self.assertEqual(client.unit, 1)
                    self.assertEqual(read.call_count, 2)
                    self.assertEqual(client.routes[PROTOCOL_LOADP][0], NODE_VITA_USB)
                    self.assertEqual(client.netmp(8), bytes(8))
                    registration = struct.pack('<II', 0, PROTOCOL_LOADP)
                    self.assertEqual(client.netmp(4, WORD.pack(PROTOCOL_LOADP)), registration)
                    reconnect = b''.join(encode_packet(NODE_PC, NODE_VITA_USB, PROTOCOL_DCMP,
                                                        bytes((0, code, 0, 0))) for code in (1, 0))
                    self.assertEqual(read_exact(link.target, len(reconnect), time.monotonic() + 2), reconnect)

                    added = struct.pack('<BBHIIIH2xB3x', 2, 1, 0, PROTOCOL_DBGP,
                                        0x1001601, 0x1000300, NODE_VITA_USB, 1)
                    notification = encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP, added, 0x7f)
                    link.target.sendall(notification[:7])
                    link.target.sendall(notification[7:])
                    self.assertEqual(read_exact(client.socket, len(notification), time.monotonic() + 2), notification)
                    table = client.netmp(10)
                    self.assertEqual(ROUTE_LIST.unpack_from(table), (0, 3))
                    self.assertIn((PROTOCOL_DBGP, NODE_VITA_USB, 0x1001601, 0x1000300),
                                  list(ROUTE.iter_unpack(table[ROUTE_LIST.size:])))

                    drfp = struct.pack('<BBHIIIH2xB3x', 2, 1, 0, PROTOCOL_DRFP,
                                       0x1000000, 0x20001, NODE_VITA_USB, 5)
                    alias = struct.pack('<BBHII', 2, 2, 0, PROTOCOL_DRFP, 0x11000)
                    frames = b''.join(encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP, item)
                                      for item in (drfp, alias))
                    link.target.sendall(frames)
                    self.assertEqual(read_exact(client.socket, len(frames), time.monotonic() + 2), frames)
                    table = client.netmp(10)
                    self.assertIn((0x11000, NODE_VITA_USB, 0x1000000, 0x20001),
                                  list(ROUTE.iter_unpack(table[ROUTE_LIST.size:])))

                    registry = client.netmp(8)
                    self.assertEqual(struct.unpack_from('<III', registry), (0, 1, PROTOCOL_LOADP))
                    self.assertEqual(registry[16:], encode_string('network-fixture'))
                    with NetworkLink(*server.server_address, timeout=2) as other:
                        self.assertEqual(other.units(), [1])
                        with self.assertRaisesRegex(ValueError, 'Select DevKit unit'):
                            other.connect(1)
                    client.sendall(request)
                    self.assertEqual(read_exact(link.target, len(request), time.monotonic() + 2), request)
                    link.target.sendall(response)
                    self.assertEqual(read_exact(client.socket, len(response), time.monotonic() + 2), response)
                    info = client.usb_info()['direct']
                    self.assertEqual(info, dict(version=0, flags=USB_NO_DRIVER_INFO, present=True, speed_mbps=480,
                                                received_packets=4, received_bytes=len(notification + frames + response),
                                                transmitted_packets=3, transmitted_bytes=len(reconnect + request)))
                    self.assertEqual(client.netmp(6, WORD.pack(PROTOCOL_LOADP)), registration)
                    self.assertEqual(client.netmp(8), bytes(8))
                self.assertEqual(link.relay.fileno(), -1)
                self.assertFalse(server.owner.locked())
            finally:
                server.shutdown()
                worker.join()
            with patch('tm_relay.find_usb_device', return_value=None):
                server.service_actions()
            self.assertEqual([json.loads(row)['kind'] for row in events.getvalue().splitlines()],
                             ['local_target_plugged_in', 'unit_selected', 'client_connected',
                              'client_disconnected', 'unit_released', 'local_target_unplugged'])

    def test_relay_releases_the_unit_if_its_hardware_id_changed(self):
        link = USBPipe()
        identity = bytes(range(16))

        def properties(cpid):
            field = encode_string('CPID') + struct.pack('<HH', len(cpid), 1) + cpid
            return struct.pack('<IHHI', 0, 1, 0, len(field) + 4) + field

        with RelayServer(('127.0.0.1', 0)) as server, patch(
                'tm_relay.connected_usb', return_value=True), patch('tm_relay.UsbLink', return_value=link), patch(
                'tm_relay.cp_read', side_effect=(properties(identity), properties(bytes(16)))):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with self.assertRaisesRegex(ValueError, 'hardware ID changed'):
                    with NetworkLink(*server.server_address, timeout=2) as client:
                        client.connect(hardware_id=identity[::-1].hex())
                self.assertFalse(server.owner.locked())
                self.assertEqual(link.relay.fileno(), -1)
            finally:
                server.shutdown()
                worker.join()

    def test_shared_relay_keeps_one_link_and_routes_protocol_owners_and_watchers(self):
        link = USBPipe()

        def target_note(protocol, payload):
            link.target.sendall(encode_packet(NODE_VITA_USB, NODE_PC, protocol, payload))

        def target_command(protocol, payload):
            _, source, destination, actual, data = read_packet(link.target, time.monotonic() + 2)
            self.assertEqual((source, destination, actual, data), (NODE_PC, NODE_VITA_USB, protocol, payload))

        def available(protocol):
            target_note(PROTOCOL_DCMP, struct.pack('<BBHIIIH2xB3x', 2, 1, 0, protocol,
                                                   0x1000000, 0x20000, NODE_VITA_USB, 1))

        with RelayServer(('127.0.0.1', 0), shared=True) as server, patch(
                'tm_relay.connected_usb', return_value=True), patch('tm_relay.UsbLink', return_value=link) as usb, patch(
                'tm_relay.ConsoleUsbLink', return_value=SimpleNamespace(ok=False)):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as debugger, \
                        NetworkLink(*server.server_address, timeout=2) as first, \
                        NetworkLink(*server.server_address, timeout=2) as second:
                    debugger.connect(1, 'debugger')
                    debugger.register_protocol(PROTOCOL_DBGP)
                    for code in (1, 0):
                        target_command(PROTOCOL_DCMP, bytes((0, code, 0, 0)))
                    first.connect_notifications(1, 'first', protocols=(PROTOCOL_TTYP,))
                    second.connect_notifications(1, 'second', protocols=(PROTOCOL_TTYP,))
                    usb.assert_called_once_with()
                    self.assertEqual({(row['protocol'], row['client']) for row in second.registrations()},
                                     {(PROTOCOL_DBGP, 'debugger'), (PROTOCOL_TTYP, 'first'),
                                      (PROTOCOL_TTYP, 'second')})
                    for protocol in (PROTOCOL_DBGP, PROTOCOL_TTYP):
                        available(protocol)
                        target_command(PROTOCOL_DCMP, struct.pack('<BBHI', 0, 4, 0, protocol))
                    with self.assertRaisesRegex(ValueError, '0x00001007'):
                        first.register_protocol(PROTOCOL_DBGP)
                    first.sendall(encode_packet(0, NODE_VITA_USB, PROTOCOL_DBGP, b'unregistered'))
                    debugger.sendall(encode_packet(0, NODE_VITA_USB, PROTOCOL_DBGP, b'request'))
                    target_command(PROTOCOL_DBGP, b'request')
                    target_note(PROTOCOL_DBGP, b'reply')
                    target_note(PROTOCOL_TTYP, b'output')
                    traffic = [[(protocol, payload) for _, _, protocol, payload in peer.notifications(.05)]
                               for peer in (debugger, first, second)]
                    self.assertIn((PROTOCOL_DBGP, b'reply'), traffic[0])
                    self.assertNotIn((PROTOCOL_TTYP, b'output'), traffic[0])
                    for received in traffic[1:]:
                        self.assertNotIn((PROTOCOL_DBGP, b'reply'), received)
                        self.assertIn((PROTOCOL_TTYP, b'output'), received)
                    first.force_unregister_protocol(PROTOCOL_DBGP)
                    target_command(PROTOCOL_DCMP, struct.pack('<BBHI', 0, 5, 0, PROTOCOL_DBGP))
                    revocation = next(payload for _, _, received, payload in debugger.notifications(.1)
                                      if received == PROTOCOL_DCMP and payload[:2] == b'\x02\x06')
                    self.assertEqual(revocation, b'\x02\x06\0\0' + WORD.pack(PROTOCOL_DBGP) + encode_string('first'))
                    second.register_protocol(PROTOCOL_DBGP)
                    target_command(PROTOCOL_DCMP, struct.pack('<BBHI', 0, 4, 0, PROTOCOL_DBGP))
                    second.force_disconnect_other_clients()
                    self.assertEqual({row['client'] for row in second.registrations()}, {'second'})
                    self.assertTrue(server.owner.locked())
                self.assertFalse(server.owner.locked())
            finally:
                server.shutdown()
                worker.join()

    def test_protocol_watch_registers_observes_and_releases_native_owner(self):
        usb = USBPipe()
        protocol = 0x631000
        with (RelayServer(('127.0.0.1', 0), shared=True) as server,
              patch('tm_relay.connected_usb', return_value=True), patch('tm_relay.UsbLink', return_value=usb),
              patch('tm_relay.ConsoleUsbLink', return_value=SimpleNamespace(ok=False)),
              ThreadPoolExecutor(max_workers=1) as clients):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as link:
                    link.connect(1, 'observer')
                    seen = Queue()
                    future = clients.submit(watch_protocol, link, protocol, 0.5, seen.put)
                    self.assertEqual(seen.get(timeout=2), dict(kind='protocol_registered', unit=1, protocol=protocol))
                    announced = struct.pack('<BBHIIIH2xB3x', 2, 1, 0, protocol, 3, 4, NODE_VITA_USB, 1)
                    target = usb.target
                    target.sendall(encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP, announced))
                    target.sendall(encode_packet(NODE_VITA_USB, NODE_PC, protocol, b'fixture', 0x12345678))
                    self.assertEqual(seen.get(timeout=2), dict(kind='protocol_state', protocol=protocol, version=3,
                                                               version_limit=4, node=NODE_VITA_USB, state=1))
                    self.assertEqual(seen.get(timeout=2), dict(kind='protocol_data', protocol=protocol,
                                                               source=NODE_VITA_USB, destination=NODE_PC,
                                                               fragment_sequence=0x1234, attributes=0x78,
                                                               payload='66697874757265', payload_redacted=False))
                    future.result(timeout=2)
                    self.assertEqual(seen.get_nowait(), dict(kind='protocol_unregistered', unit=1, protocol=protocol))
                    self.assertEqual(link.registrations(), [])
            finally:
                server.shutdown()
                worker.join()

    def test_protocol_watch_redacts_controller_keys_and_handles_revocation(self):
        protocol = 0x2c000
        header = b'\0\0\x21\0' + b'\0' * 16
        mock = Mock(unit=1)
        mock.notification_packets.return_value = [
            (bytes(16), NODE_VITA_USB, NODE_PC, protocol, header + b'\x05' * 16),
            (bytes(16), MANAGEMENT_NODE, NODE_PC, PROTOCOL_DCMP,
             b'\x02\x06\0\0' + WORD.pack(protocol) + encode_string('next-owner')),
        ]
        events = []
        watch_protocol(mock, protocol, 1, events.append)
        self.assertEqual(events[1]['payload'], header.hex())
        self.assertTrue(events[1]['payload_redacted'])
        self.assertEqual(events[2], dict(kind='protocol_revoked', protocol=protocol, client='next-owner'))
        mock.unregister_protocol.assert_not_called()
        events.clear()
        watch_protocol(mock, protocol, 1, events.append, sdk_callbacks=True)
        self.assertEqual([row['message'] for row in events],
                         ['OnPacketReceived 0x2c000', 'OnStatusForceUnregistered 0x2c000'])
        self.assertTrue(all('payload' not in row for row in events))
        mock.unregister_protocol.assert_not_called()

    def test_shared_cp_console_uses_one_reader_and_delivers_each_ack_only_to_its_owner(self):
        direct = USBPipe()
        to_cp, from_cp = Queue(), Queue()
        closed = threading.Event()

        def cp_read(timeout):
            try:
                return from_cp.get(timeout=timeout)
            except Empty:
                return b''

        def native(payload, protocol=PROTOCOL_DCMP):
            from_cp.put(encode_packet(NODE_VITA_SDIO, NODE_PC, protocol, payload))

        def console_control(command, data=b''):
            return encode_packet(NODE_PC, NODE_VITA_SDIO, PROTOCOL_DCMP, bytes((0, command, 0, 0)) + data)

        cp = SimpleNamespace(ok=True, read=cp_read, write=to_cp.put, close=closed.set)
        with (RelayServer(('127.0.0.1', 0), shared=True, cp_console=True) as server,
              patch('tm_relay.connected_usb', return_value=True), patch('tm_relay.UsbLink', return_value=direct),
              patch('tm_relay.ConsoleUsbLink', return_value=cp) as cp_open):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with (NetworkLink(*server.server_address, timeout=2) as first,
                      NetworkLink(*server.server_address, timeout=2) as second):
                    for client in (first, second):
                        client.connect(1)
                        client.register_protocol(PROTOCOL_TTYP)
                    self.assertEqual(to_cp.get(timeout=2), console_control(0))
                    native(struct.pack('<BBHIIIH2xB3x', 2, 1, 0, PROTOCOL_TTYP, 1, 2, NODE_VITA_SDIO, 1))
                    self.assertEqual(to_cp.get(timeout=2), console_control(4, WORD.pack(PROTOCOL_TTYP)))
                    native(struct.pack('<BBHIIIH2xB3x', 2, 1, 0, PROTOCOL_TTYP, 1, 2, NODE_VITA_SDIO, 3))
                    self.assertEqual(first.protocol_info(PROTOCOL_TTYP)['node'], NODE_VITA_SDIO)
                    text = b'one CP message'
                    output = TTYP_PACKET.pack(0x1000, 0, 0, 7, 9, 0, 100, len(text)) + text
                    direct.target.sendall(encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_TTYP, output))
                    native(output, PROTOCOL_TTYP)
                    for client, body in ((first, b'A'), (second, b'B')):
                        input_data = TTYP_PACKET.pack(0, 0, 0, 7, 9, 123, 0, len(body)) + body
                        client.sendall(encode_packet(NODE_PC, NODE_VITA_USB, PROTOCOL_TTYP, input_data))
                    tagged = {}
                    for _ in range(2):
                        frame = to_cp.get(timeout=2)
                        _, _, node, protocol, _ = struct.unpack_from('<IHHII', frame)
                        self.assertEqual((node, protocol), (NODE_VITA_SDIO, PROTOCOL_TTYP))
                        tagged[frame[-1:]] = TTYP_PACKET.unpack_from(frame, 16)[5]
                    self.assertNotEqual(tagged[b'A'], tagged[b'B'])
                    native(TTYP_PACKET.pack(0, TTYP_ACK, 0, 99, 9, tagged[b'A'], 0, 0), PROTOCOL_TTYP)
                    for body, ticks in ((b'B', 202), (b'A', 101)):
                        native(TTYP_PACKET.pack(0, TTYP_ACK, 0, 7, 9, tagged[body], ticks, 0), PROTOCOL_TTYP)
                    for client, ticks in ((first, 101), (second, 202)):
                        received = [payload for _, _, protocol, payload in client.notifications(.15)
                                    if protocol == PROTOCOL_TTYP]
                        self.assertEqual(received, [output, TTYP_PACKET.pack(0, TTYP_ACK, 0, 7, 9, 123, ticks, 0)])
                    first.unregister_protocol(PROTOCOL_TTYP)
                    with self.assertRaises(Empty):
                        to_cp.get(timeout=.12)
                    second.unregister_protocol(PROTOCOL_TTYP)
                    self.assertEqual(to_cp.get(timeout=2), console_control(5, WORD.pack(PROTOCOL_TTYP)))
                    self.assertFalse(first.protocol_info(PROTOCOL_TTYP)['available'])
                    first.register_protocol(PROTOCOL_TTYP)
                    self.assertEqual(to_cp.get(timeout=2), console_control(4, WORD.pack(PROTOCOL_TTYP)))
                self.assertTrue(closed.wait(2))
                cp_open.assert_called_once()
            finally:
                server.shutdown()
                worker.join()

    def test_custom_protocol_errors_and_space_notifications_use_native_codes(self):
        protocol = 0x631000
        packet = encode_packet(NODE_PC, NODE_VITA_USB, protocol, b'fixture')
        for code, reason in enumerate(('invalid_header', 'no_connection', 'no_protocol', 'no_space', 'suspended')):
            with self.subTest(code=code):
                reply = bytes((3, code, 0, 0)) + packet
                event, = protocol_dcmp_events(MANAGEMENT_NODE, protocol, reply)
                self.assertEqual((event['reason'], event['code'], event['payload']), (reason, code, '66697874757265'))
                self.assertEqual(list(protocol_dcmp_events(MANAGEMENT_NODE, protocol + 1, reply)), [])
        space = b'\x02\x03\0\0'
        self.assertEqual(list(protocol_dcmp_events(MANAGEMENT_NODE, protocol, space)), [dict(kind='protocol_space')])
        self.assertEqual(list(protocol_dcmp_events(MANAGEMENT_NODE, protocol, space + WORD.pack(protocol))),
                         [dict(kind='protocol_space'), dict(kind='protocol_space_resolved', protocol=protocol)])
        disconnected, = protocol_dcmp_events(MANAGEMENT_NODE, protocol, b'\x02\x05\0\0')
        self.assertEqual(disconnected, dict(kind='connection_revoked', protocol=protocol, client=None))

    def test_force_disconnect_cli_resolves_registered_targets_and_releases_its_session(self):
        identity = bytes(range(16))
        field = encode_string('CPID') + struct.pack('<HH', len(identity), 1) + identity
        properties = struct.pack('<IHHI', 0, 1, 0, len(field) + 4) + field
        with tempfile.TemporaryDirectory() as directory, RelayServer(('127.0.0.1', 0), shared=True) as server, patch(
                'tm_relay.connected_usb', return_value=True), patch('tm_relay.UsbLink', side_effect=USBPipe), patch(
                'tm_relay.ConsoleUsbLink', return_value=SimpleNamespace(ok=False)), patch(
                'tm_relay.cp_read', return_value=properties):
            registry = Path(directory, 'targets.sqlite3')
            host, port = server.server_address
            target = dict(hardware_id=identity[::-1].hex(), name='fixture', host=host, port=port, unit=99)
            TargetRegistry(registry).register([target], make_default=True)
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                for selector in ([], ['fixture'], ['*']):
                    with NetworkLink(host, port, timeout=2) as peer:
                        peer.connect(1, 'previous-client')
                        output = StringIO()
                        with patch.object(sys, 'argv', ['tm_network.py', '--registry', str(registry),
                                                        'force-disconnect', *selector]), redirect_stdout(output):
                            self.assertEqual(network_main(), 0, output.getvalue())
                        rows = json.loads(output.getvalue())
                        self.assertEqual(rows, [dict(name='fixture', hardware_id=target['hardware_id'],
                                                     success=True, unit=1)])
                        with self.assertRaises((OSError, ValueError)) as refusal:
                            peer.registrations()
                        if isinstance(refusal.exception, ValueError):
                            self.assertIn('0x00001001', str(refusal.exception))
                    self.assertFalse(server.owner.locked())
            finally:
                server.shutdown()
                worker.join()

    def test_registered_force_launch_replaces_only_its_selected_loadp_owner(self):
        bindings = usb_units([('1', '1-1.2', '1-1.3'), ('9', '2-2.4', '2-2.5')])
        devices = {(product, path): SimpleNamespace(unit=unit, bus=path[0], address=path[1][-1], speed=2)
                   for unit, paths in bindings.items() for product, path in paths.items()}
        usb = {unit: USBPipe() for unit in bindings}

        def open_cp(_vendor, _product, *, device):
            incoming = Queue()

            def read(timeout):
                try:
                    return incoming.get(timeout=timeout)
                except Empty:
                    return b''

            def write(frame):
                kind, code, _, unit, tag = TSMP_HEADER.unpack_from(frame, 16)
                self.assertEqual((kind, code), (3, 0))
                body = WORD.pack(0) + setting_payload('CPID', 1, bytes([device.unit] * 16))
                reply = TSMP_HEADER.pack(kind, code + 1, 0, unit, tag) + body
                incoming.put(encode_packet(NODE_CP, NODE_PC, TSMP, reply))

            return SimpleNamespace(ok=True, read=read, write=write, close=lambda: None, cp_buffer=bytearray())

        opened = []

        def take_loadp(link, *_):
            opened.append(link)
            self.assertEqual((link.connected_hardware_id, link.unit), ('01' * 16, 1))
            link.register_protocol(PROTOCOL_LOADP)
            self.assertEqual([row['protocol'] for row in link.registrations()], [PROTOCOL_LOADP])

        original_force = NetworkLink.force_disconnect_other_clients
        with (tempfile.TemporaryDirectory() as directory,
              RelayServer(('127.0.0.1', 0), units=bindings, shared=True) as relay,
              patch('tm_relay.find_usb_device', side_effect=lambda product, path: devices.get((product, path))),
              patch('tm_relay.UsbLink', side_effect=lambda *, device: usb[device.unit]),
              patch('tm_relay.ConsoleUsbLink', side_effect=open_cp),
              patch('deci4p_host.signal.signal'),
              patch('deci4p_host.run_link', side_effect=take_loadp),
              patch.object(NetworkLink, 'force_disconnect_other_clients', autospec=True,
                           side_effect=original_force) as force):
            worker = threading.Thread(target=relay.serve_forever)
            worker.start()
            try:
                root = Path(directory)
                registry = root / 'targets.sqlite3'
                host, port = relay.server_address
                TargetRegistry(registry).register([dict(hardware_id='01' * 16, name='Selected kit',
                                                        host=host, port=port, unit=9)])
                args = ['deci4p_host.py', '--target', 'Selected kit', '--registry', str(registry),
                        '--host0', str(root), '--log-dir', str(root)]

                def launch(*options):
                    with (patch.object(sys, 'argv', [*args, *options]), redirect_stdout(StringIO()),
                          redirect_stderr(StringIO()) as errors):
                        result = debug_host_main()
                    return result, errors.getvalue()

                with (NetworkLink(host, port, timeout=2) as previous,
                      NetworkLink(host, port, timeout=2) as unrelated):
                    previous.connect(1, 'previous-loader')
                    unrelated.connect(9, 'other-unit-loader')
                    previous.register_protocol(PROTOCOL_LOADP)
                    unrelated.register_protocol(PROTOCOL_LOADP)
                    refused, error = launch()
                    self.assertEqual(refused, 1)
                    self.assertIn('0x00001007', error)
                    force.assert_not_called()
                    self.assertEqual([row['client'] for row in previous.registrations()], ['previous-loader'])

                    self.assertEqual(launch('--force-connect'), (0, ''))
                    force.assert_called_once_with(opened[-1])
                    with self.assertRaisesRegex(ValueError, '0x00001001'):
                        previous.registrations()
                    self.assertEqual([row['client'] for row in unrelated.registrations()], ['other-unit-loader'])

                    with NetworkLink(host, port, timeout=2) as observer:
                        observer.connect_notifications(1, 'notification-viewer', protocols=())
                        self.assertEqual(launch('--force-connect'), (0, ''))
                        force.assert_called_once_with(opened[-2])
                        self.assertEqual(observer.registrations(), [])
            finally:
                relay.shutdown()
                worker.join()

    def test_registered_target_selection_uses_native_protocol_ownership(self):
        identity = bytes(range(16))
        field = encode_string('CPID') + struct.pack('<HH', len(identity), 1) + identity
        properties = struct.pack('<IHHI', 0, 1, 0, len(field) + 4) + field
        with (tempfile.TemporaryDirectory() as directory, RelayServer(('127.0.0.1', 0), shared=True) as server,
              patch('tm_relay.connected_usb', return_value=True), patch('tm_relay.UsbLink', side_effect=USBPipe) as usb,
              patch('tm_relay.ConsoleUsbLink', return_value=SimpleNamespace(ok=False)),
              patch('tm_relay.cp_read', return_value=properties)):
            registry = Path(directory, 'targets.sqlite3')
            host, port = server.server_address
            target = dict(hardware_id=identity[::-1].hex(), name='fixture', host=host, port=port, unit=99)
            missing = dict(target, hardware_id='00' * 16, name='absent')
            TargetRegistry(registry).register([target, missing])

            def query(*args):
                with patch.object(sys, 'argv', ['tm_network.py', '--registry', str(registry), *args]):
                    with redirect_stdout(StringIO()) as output:
                        network_main()
                return json.loads(output.getvalue())

            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(host, port, timeout=2) as observer:
                    observer.connect_notifications(1, 'observer', protocols=(PROTOCOL_TTYP,))
                    unavailable, available = query('targets', '--connection-state')
                    self.assertIsNone(unavailable['connection_state'])
                    self.assertIn('absent from', unavailable['connection_error'])
                    self.assertEqual((available['unit'], available['connection_state_code'],
                                      available['protocol_owners']), (1, 0, []))
                    self.assertEqual(query('first-available'), available)
                    usb.assert_called_once_with()
                    with NetworkLink(host, port, timeout=2) as debugger:
                        debugger.connect(1, 'debugger')
                        debugger.register_protocol(PROTOCOL_DBGP)
                        busy = query('targets', '--connection-state')[1]
                        self.assertEqual((busy['connection_state_code'], busy['protocol_owners']), (2, ['debugger']))
                        self.assertIsNone(query('first-available'))
                        self.assertEqual({row['client'] for row in debugger.registrations()}, {'debugger', 'observer'})
                    self.assertEqual(query('first-available'), available)
            finally:
                server.shutdown()
                worker.join()

    def test_registered_target_filters_use_sdk_patterns(self):
        with tempfile.TemporaryDirectory() as directory:
            registry = Path(directory) / 'targets.sqlite3'
            targets = [dict(hardware_id=f'{index:02x}' * 16, name=name, host='127.0.0.1',
                            port=8540, unit=index) for index, name in enumerate(('QA1', 'Lab', 'qa01'), 1)]
            TargetRegistry(registry).register(targets)

            def query(*args):
                with patch.object(sys, 'argv', ['tm_network.py', '--registry', str(registry), 'targets', *args]):
                    with redirect_stdout(StringIO()) as output:
                        network_main()
                return json.loads(output.getvalue())

            self.assertEqual([row['name'] for row in query('--name', 'Unused; QA??')], ['QA1', 'qa01'])
            self.assertEqual([row['name'] for row in query('--hardware-id', '02*')], ['Lab'])
            self.assertEqual(query('--name', 'Does not exist'), [])
            with self.assertRaisesRegex(ValueError, 'nonempty'):
                query('--name', '')
        for value, pattern, expected in (('a', 'a**', False), ('QA1', 'QA??', True),
                                         ('QA[1]', 'QA[1]', True), ('QA1', 'QA[1]', False),
                                         ('Cold Vita', '**.*', True), ('😀', '?', False), ('😀', '??', True),
                                         ('ı', 'I', False), ('Érable', 'érable', True)):
            with self.subTest(value=value, pattern=pattern):
                self.assertEqual(matches_target_pattern(value, pattern), expected)

    def test_shared_cp_delivers_post_ack_notices_and_separates_client_tags(self):
        key = 'registry:/CONFIG/DATE/time_format'
        physical = USBPipe()
        cp_in = Queue()
        writes = []
        closed = []

        def cp_read(timeout):
            try:
                return cp_in.get(timeout=timeout)
            except Empty:
                return b''

        def cp_write(frame):
            payload = frame[16:]
            kind, code, _, unit, tag = TSMP_HEADER.unpack_from(payload)
            writes.append((kind, code, tag))

            def cp_frame(subtype, physical_tag, body, message_kind=kind, message_unit=unit):
                data = TSMP_HEADER.pack(message_kind, subtype, 0, message_unit, physical_tag) + body
                return encode_packet(NODE_CP, NODE_PC, TSMP, data)

            if code == 4:
                ack = cp_frame(5, tag, WORD.pack(0))
                if len(writes) == 1:
                    notice = cp_frame(1, 0, setting_payload(key, 0, 1) + struct.pack('<II', 0, 1), 6, 0)
                    schema = cp_frame(11, 13, b'schema bytes', 6, 0)
                    events = cp_frame(12, 14, b'event bytes', 6, 0)
                    cp_in.put(ack + notice + schema + events)
                else:
                    cp_in.put(cp_frame(5, tag - 1, WORD.pack(0x2013)) + ack)
            else:
                row = setting_payload(key, 0, 1)[WORD.size:]
                cp_in.put(cp_frame(1, tag, struct.pack('<IHH', 0, 1, 0) + row))

        cp = SimpleNamespace(ok=True, read=cp_read, write=cp_write, close=lambda: closed.append(True))
        with RelayServer(('127.0.0.1', 0), shared=True) as server, patch(
                'tm_relay.connected_usb', return_value=True), patch('tm_relay.UsbLink', return_value=physical), patch(
                'tm_relay.ConsoleUsbLink', return_value=cp) as open_cp:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as observer:
                    observer.connect_notifications(1, 'watch', protocols=())
                    for _ in range(2):
                        with NetworkLink(*server.server_address, timeout=2) as writer:
                            self.assertEqual(writer.set_setting(key, 0, 1, 1), [])
                    with NetworkLink(*server.server_address, timeout=2) as reader:
                        self.assertEqual(reader.setting(key, unit=1)['value'], 1)
                    messages = list(observer.notifications(.2))
                    self.assertEqual(len(messages), 3)
                    self.assertEqual(list(setting_notifications(messages[0][3])),
                                     [dict(kind='setting_applied', unit=1, tag=0, result=0, flags=1,
                                           setting=dict(name=key, type=0, value=1))])
                    self.assertEqual(messages[1:], [
                        (0, MANAGEMENT_NODE, TSMP, TSMP_HEADER.pack(6, 11, 0, 1, 13) + b'schema bytes'),
                        (0, MANAGEMENT_NODE, TSMP, TSMP_HEADER.pack(6, 12, 0, 1, 14) + b'event bytes'),
                    ])
                    self.assertEqual(writes, [(5, 4, 0), (5, 4, 1), (5, 0, 2)])
                    open_cp.assert_called_once()
                self.assertEqual(closed, [True])
                self.assertFalse(server.owner.locked())
            finally:
                server.shutdown()
                worker.join()

    def test_target_events_receive_cp_ip_mode_and_system_error(self):
        physical, cp_in = USBPipe(), Queue()
        values = iter((0, 1))

        def cp_read(timeout):
            try:
                return cp_in.get(timeout=timeout)
            except Empty:
                return b''

        def cp_write(frame):
            payload = frame[16:]
            kind, code, _, unit, tag = TSMP_HEADER.unpack_from(payload)
            if (kind, code) == (4, 0):
                cp_in.put(encode_packet(NODE_CP, NODE_PC, TSMP,
                                       TSMP_HEADER.pack(4, 1, 0, unit, tag) + struct.pack('<II', 0, 0x100)))
                return
            if (kind, code) == (3, 6):
                cp_in.put(encode_packet(NODE_CP, NODE_PC, TSMP,
                                       TSMP_HEADER.pack(3, 7, 0, unit, tag) + struct.pack('<II', 0, 3600)))
                return
            self.assertEqual((kind, code), (5, 0))
            if payload[TSMP_HEADER.size:] == WORD.pack(1) + encode_string(TARGET_NAME):
                row = setting_payload(TARGET_NAME, 2, 'Initial fixture name')
            else:
                self.assertEqual(payload[TSMP_HEADER.size:], WORD.pack(1) + encode_string(TARGET_DOLCE_MODE))
                row = setting_payload(TARGET_DOLCE_MODE, 0, next(values))
            cp_in.put(encode_packet(NODE_CP, NODE_PC, TSMP,
                                   TSMP_HEADER.pack(5, 1, 0, unit, tag) + WORD.pack(0) + row))

        cp = SimpleNamespace(ok=True, read=cp_read, write=cp_write, close=lambda: None)
        with (RelayServer(('127.0.0.1', 0), shared=True) as server,
              patch('tm_relay.connected_usb', return_value=True), patch('tm_relay.UsbLink', return_value=physical),
              patch('tm_relay.ConsoleUsbLink', return_value=cp)):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as observer:
                    observer.connect_notifications(1, 'watch', protocols=())
                    setting = setting_payload(TARGET_IP_ADDRESS, 2, '192.0.2.25') + struct.pack('<II', 0, 1)
                    cp_in.put(encode_packet(NODE_CP, NODE_PC, TSMP,
                                            TSMP_HEADER.pack(6, 1, 0, 0, 12) + setting))
                    name = setting_payload(TARGET_NAME, 2, 'Fixture') + struct.pack('<II', 0, 1)
                    cp_in.put(encode_packet(NODE_CP, NODE_PC, TSMP,
                                            TSMP_HEADER.pack(6, 1, 0, 0, 13) + name))
                    restore = setting_payload(TARGET_NAME, 2, '') + struct.pack('<II', 0, 1)
                    cp_in.put(encode_packet(NODE_CP, NODE_PC, TSMP,
                                            TSMP_HEADER.pack(6, 1, 0, 0, 14) + restore))
                    error = b'\2\7\0\0' + WORD.pack(42) + encode_string('ux0:/data/fault.psp2dmp')
                    cp_in.put(encode_packet(NODE_CP, NODE_PC, PROTOCOL_DCMP, error))
                    cp_in.put(encode_packet(NODE_CP, NODE_PC, PROTOCOL_DCMP, b'\2\4\0\0\0\1\0\0'))
                    initial_power, expiry, initial_name, *reports = observer.target_events(.25)
                self.assertEqual(initial_power, dict(kind='target_power_state', unit=1, source='query',
                                                     state=0x100, subject=0, phase=1))
                self.assertEqual(expiry, dict(kind='target_expiry_time', unit=1, seconds=3600))
                self.assertEqual(initial_name, dict(kind='target_name_state', unit=1, source='query',
                                                    name='Initial fixture name'))
                self.assertEqual(reports[0], dict(kind='target_devkit_mode', unit=1, mode=1, platform='Vita'))
                self.assertEqual(reports[1]['kind'], 'setting_applied')
                self.assertEqual(reports[3]['kind'], 'setting_applied')
                self.assertEqual(reports[5], dict(kind='setting_applied', unit=1, tag=14, result=0, flags=1,
                                                  setting=dict(name=TARGET_NAME, type=2, value='')))
                self.assertEqual(reports[2:3] + reports[4:5] + reports[6:], [
                    dict(kind='target_ip_address_changed', unit=1, address='192.0.2.25'),
                    dict(kind='target_name_changed', unit=1, name='Fixture'),
                    dict(kind='target_system_error', unit=1, error=42, dump_path='ux0:/data/fault.psp2dmp'),
                    dict(kind='target_power', unit=1, subject=0, phase=1),
                    dict(kind='target_devkit_mode', unit=1, mode=2, platform='Dolce'),
                ])
                self.assertIsNone(system_error_notification(error[:8] + bytes(4), 1)['dump_path'])
                with self.assertRaisesRegex(ValueError, 'Truncated DCMP system error dump path'):
                    system_error_notification(error[:12], 1)
            finally:
                server.shutdown()
                worker.join()

    def test_target_events_ignore_refused_or_unrecognized_initial_power_state(self):
        notice = b'\2\4\0\0\0\0\0\0'
        for reply in (struct.pack('<II', 0x2012, 0), struct.pack('<II', 0, 0x400)):
            with self.subTest(reply=reply.hex()):
                observer = NetworkLink.__new__(NetworkLink)
                observer.unit = 7
                with (patch.object(observer, 'tsmp', return_value=reply) as query,
                      patch.object(observer, 'expiry_time', return_value=3600),
                      patch.object(observer, 'initial_target_name', return_value=None),
                      patch.object(observer, 'devkit_mode', return_value=None),
                      patch.object(observer, 'notification_packets',
                                   return_value=[(None, NODE_CP, NODE_PC, PROTOCOL_DCMP, notice)])):
                    self.assertEqual(list(observer.target_events(.25)), [
                        dict(kind='target_expiry_time', unit=7, seconds=3600),
                        dict(kind='target_power', unit=7, subject=0, phase=0),
                    ])
                    query.assert_called_once_with(4, 0, 7)

    def test_target_events_keep_settings_on_the_selected_unit(self):
        observer = NetworkLink.__new__(NetworkLink)
        observer.unit = 7
        selected = setting_payload(TARGET_NAME, 2, 'Selected') + struct.pack('<II', 0, 1)
        foreign = setting_payload(TARGET_NAME, 2, 'Other') + struct.pack('<II', 0, 1)
        packets = [
            (None, 0, MANAGEMENT_NODE, TSMP, TSMP_HEADER.pack(6, 1, 0, 8, 19) + foreign),
            (None, 0, MANAGEMENT_NODE, TSMP, TSMP_HEADER.pack(6, 1, 0, 8, 20) + b'\x01'),
            (None, 0, MANAGEMENT_NODE, TSMP, TSMP_HEADER.pack(6, 1, 0, 7, 21) + selected),
        ]
        with (patch.object(observer, 'power_state', side_effect=ValueError('no current state')),
              patch.object(observer, 'expiry_time', side_effect=ValueError('no current expiry')),
              patch.object(observer, 'initial_target_name', return_value=None),
              patch.object(observer, 'devkit_mode', return_value=None),
              patch.object(observer, 'notification_packets', return_value=packets)):
            self.assertEqual(list(observer.target_events(.25)), [
                dict(kind='setting_applied', unit=7, tag=21, result=0, flags=1,
                     setting=dict(name=TARGET_NAME, type=2, value='Selected')),
                dict(kind='target_name_changed', unit=7, name='Selected'),
            ])

    def test_initial_name_falls_back_to_cache_then_verified_hardware_id(self):
        observer = NetworkLink.__new__(NetworkLink)
        observer.unit = 7
        observer.connected_hardware_id = '01' * 16
        cached = 'Cached observed name'
        with (patch.object(observer, 'setting') as setting, patch.object(observer, 'hardware_id') as hardware):
            setting.return_value = dict(name=TARGET_NAME, type=2, value='Native declared name')
            self.assertEqual(observer.initial_target_name(cached), ('Native declared name', 'query'))
            setting.return_value['value'] = ''
            self.assertEqual(observer.initial_target_name(cached), (cached, 'cached'))
            setting.side_effect = ValueError('Native name refused')
            self.assertEqual(observer.initial_target_name(None), (observer.connected_hardware_id, 'hardware_id'))
            hardware.assert_not_called()
            observer.connected_hardware_id = None
            hardware.return_value = '07' * 16
            self.assertEqual(observer.initial_target_name(None), ('07' * 16, 'hardware_id'))
            hardware.assert_called_once_with(7)
            hardware.side_effect = ValueError('No verified ID')
            self.assertIsNone(observer.initial_target_name(None))
            setting.side_effect = None
            self.assertEqual(observer.initial_target_name(None), ('', 'query'))

    def test_relay_capture_masks_fragmented_mount_passcodes_without_changing_the_wire(self):
        from app_data import MOUNT, PASSCODE_OFFSET, PASSCODE_SIZE, RDRFP, mount_payload
        from packet_log import CapturedStream

        # A generated synthetic credential exists only in the test transport.
        passcode = os.urandom(12).hex().encode()
        request = WORD.pack(MOUNT) + WORD.pack(1) + mount_payload('VDAT00041', passcode)
        request = request[:-8] + b'padding!'
        wire = encode_packet(MANAGEMENT_NODE, NODE_VITA_USB, RDRFP, request)
        independent = encode_packet(MANAGEMENT_NODE, NODE_VITA_USB, TSMP, bytes(range(32)))
        pending = bytearray(b'DECI' + wire + independent)
        sizes = iter((4, 5, 11, 2, 3, 29, 3, 9, 40, 16, 32))
        chunk_lengths = []

        def receive(size):
            count = min(size, next(sizes))
            data = bytes(pending[:count])
            del pending[:count]
            chunk_lengths.append(len(data))
            return data

        stream = SimpleNamespace(recv=receive, settimeout=Mock(),
                                 getsockname=lambda: ('127.0.0.1', 8540),
                                 getpeername=lambda: ('127.0.0.1', 50000))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'mount.pcap'
            log = PacketLog()
            log.start(path)
            captured = CapturedStream(stream, log)
            self.assertEqual(read_exact(captured, 4, time.monotonic() + 2), b'DECI')
            with captured.capture_deci_request():
                received = read_packet(captured, time.monotonic() + 2)
            self.assertTrue(received[0] + received[4] == wire)
            with captured.capture_deci_request():
                received = read_packet(captured, time.monotonic() + 2)
            self.assertEqual(received[0] + received[4], independent)
            log.stop()
            data = path.read_bytes()
        self.assertFalse(passcode in data)
        offset = len(PCAP_HEADER)
        parts = []
        while offset < len(data):
            _, _, size, _ = PCAP_RECORD.unpack_from(data, offset)
            offset += PCAP_RECORD.size
            parts.append(data[offset + 54:offset + size])
            offset += size
        self.assertEqual([len(part) for part in parts], chunk_lengths)
        start = 16 + PASSCODE_OFFSET
        end = start + PASSCODE_SIZE
        expected = b'DECI' + wire[:start] + bytes(PASSCODE_SIZE) + wire[end:] + independent
        self.assertTrue(b''.join(parts) == expected)

    def test_monitor_replays_explicit_server_progress_without_starting_discovery(self):
        identity = '3a' * 16
        owner = Path('/tmp/progress-owner.sock')
        session = dict(hardware_id=identity, host='unused.invalid', port=28880, unit=9)
        inventory = [dict(host='127.0.0.1', units=[dict(unit=9, hardware_id=identity)])]
        rows = [
            dict(kind='target_find_progress', phase='scan', rule=1, rules=1, percent=0),
            dict(kind='target_find_progress', percent=100, endpoints=inventory),
            dict(kind='server_progress', phase='inventory', task='', request_id=None, percent=100,
                 endpoints=inventory),
            dict(kind='target_find_cancelled', percent=100, result=0x8004031f),
        ]
        malformed = [dict(rows[0], rules=0), dict(rows[1], endpoints={}), dict(rows[2], request_id=True)]
        debug, observer = socket.socketpair()
        with debug, observer, tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'progress.jsonl'
            log = 'unrelated diagnostic\n' + ''.join(json.dumps(row) + '\n' for row in [*malformed, *rows])
            path.write_text(log + '{"kind":"target_find_progress"')
            cp = SimpleNamespace(unit=9, target_events=lambda *args, **kwargs: iter(()), close=Mock())
            args = ['tm_network.py', '--registry', str(path.with_suffix('.sqlite3')),
                    'monitor', str(owner), '--seconds', '.25',
                    '--server-progress-events', str(path)]
            with (patch.object(sys, 'argv', args), redirect_stdout(StringIO()) as out,
                  patch('tm_network.target_sessions', return_value={identity: [session]}),
                  patch('tm_network.monitor_connection', return_value=nullcontext((debug, cp, ()))) as observe,
                  patch('tm_network.discover') as discover, patch('tm_network.TargetRegistry') as registry):
                network_main()
                observe.assert_called_once_with(owner, session, 5.0)
                discover.assert_not_called()
                registry.assert_called_once_with(path.with_suffix('.sqlite3'))
                registry.return_value.get.assert_called_once_with(identity)
                registry.return_value.last_discovery_progress_sequence.assert_not_called()
        self.assertEqual(list(map(json.loads, out.getvalue().splitlines())), rows)

    def test_monitor_follows_live_progress_from_only_the_explicit_registry(self):
        identity = '42' * 16
        owner = Path('/tmp/registry-progress-owner.sock')
        session = dict(hardware_id=identity, host='unused.invalid', port=8540, unit=9)
        inventory = [dict(host='127.0.0.1', port=8540, units=[dict(unit=9, hardware_id=identity)])]
        opened = threading.Event()
        delivered = threading.Event()
        events = []

        def emit(event):
            events.append(event)
            if len(events) >= 5:
                delivered.set()

        def targets(hosts, port, timeout, progress=None, **kwargs):
            if progress is not None:
                progress(100, inventory)
            return inventory

        def scan(*args, progress=None, **kwargs):
            if progress is not None:
                progress(0)
                progress(60)
            return ['127.0.0.1']

        def target_events(seconds, *, stop_fd, event_viewer):
            self.assertTrue(delivered.wait(seconds), 'The monitor did not deliver all matching progress rows')
            return iter(())

        def producer(path, *words):
            args = ['tm_network.py', '--registry', str(path), *words]
            with (patch.object(sys, 'argv', args), redirect_stdout(StringIO()) as out,
                  redirect_stderr(StringIO()) as errors):
                network_main()
            self.assertFalse(errors.getvalue())
            return json.loads(out.getvalue())

        debug, observer = socket.socketpair()
        with debug, observer, tempfile.TemporaryDirectory() as temp, ThreadPoolExecutor(max_workers=1) as worker:
            path, other = Path(temp) / 'same.sqlite3', Path(temp) / 'other.sqlite3'
            registry = TargetRegistry(path)
            registry.register([dict(name='Fixture kit', hardware_id=identity,
                                    host='127.0.0.1', port=8540, unit=9)])
            initial = registry.events()
            registry.publish_discovery_progress(dict(kind='target_find_progress', operation_id='old', percent=10))
            cp = SimpleNamespace(unit=9, target_events=target_events, close=Mock())

            def observe(*args):
                opened.set()
                return nullcontext((debug, cp, ()))

            with (patch('tm_network.target_sessions', return_value={identity: [session]}),
                  patch('tm_network.monitor_connection', side_effect=observe) as connect,
                  patch('tm_network.discover_inventory', side_effect=targets),
                  patch('tm_network.discover', side_effect=scan)):
                watched = worker.submit(monitor_target_sessions, (owner,), 5, 5.0, emit,
                                        progress_registry=TargetRegistry(path))
                self.assertTrue(opened.wait(5))
                self.assertEqual(producer(other, 'discover', '--inventory', '127.0.0.1'), inventory)
                self.assertEqual(producer(path, 'find', '127.0.0.1'), inventory)
                self.assertEqual(producer(path, 'discover', '127.0.0.1'), ['127.0.0.1'])
                watched.result(6)
                connect.assert_called_once_with(owner, session, 5)
            self.assertEqual(events, registry.discovery_progress_events(1))
            self.assertEqual(registry.events(), initial)
            self.assertEqual(len(TargetRegistry(other).discovery_progress_events(0)), 1)
            self.assertEqual([(row['operation'], row['percent']) for row in events],
                             [('find', 100), ('find', 100), ('discover', 0), ('discover', 60), ('discover', 100)])
            ids = [row['operation_id'] for row in events]
            self.assertEqual(len(set(ids)), 2)
            self.assertEqual(ids[0], ids[1])
            self.assertEqual(ids[2:], [ids[2]] * 3)

            with patch('tm_targets.DISCOVERY_PROGRESS_LIMIT', 2):
                registry.publish_discovery_progress(dict(kind='target_find_progress', phase='complete',
                                                         percent=100, result=0))
            self.assertEqual(len(registry.discovery_progress_events(0)), 2)
            self.assertEqual(registry.events(), initial)

            args = ['tm_network.py', '--registry', str(path), 'monitor', str(owner), '--seconds', '.25']
            with patch.object(sys, 'argv', args), patch('tm_network.monitor_target_sessions') as follow:
                network_main()
            self.assertEqual(follow.call_args.kwargs['progress_registry'].path, path)

    def test_unknown_unit_event_viewer_query_returns_the_complete_stock_refusal(self):
        from event_capture import NETWORK_CLOCK_TAG, SCHEMA_QUERY, capture_cp_frames, network_cp_frames
        from tm_relay import Relay

        reply = []
        untouched = Mock()
        peer = object.__new__(Relay)
        peer.server = SimpleNamespace(units={1: untouched})
        peer.emit_packet = reply.append
        peer.tsmp(7, 4, 0, 91, NETWORK_CLOCK_TAG + 1, SCHEMA_QUERY)
        untouched.assert_not_called()
        self.assertFalse(untouched.mock_calls)
        self.assertEqual(reply, [bytes.fromhex('24000040000000400020000000000000'
                                              '070500005b000000014356450120000000000000')])
        link = SimpleNamespace(unit=91, sendall=Mock(),
                               notifications=lambda seconds: iter([(0, MANAGEMENT_NODE, TSMP, reply[0][16:])]))
        errors = []
        document = capture_cp_frames(network_cp_frames(link, 1), 73, on_query_error=errors.append)
        error, = errors
        self.assertEqual((error['query'], error['result'], error['target_id']), ('schema', 0x2001, 73))
        self.assertFalse(document['events'] or document['schemas'])

    def test_shared_relay_delivers_title_tool_status_only_to_the_loadp_owner(self):
        cp_in = Queue()
        identity = b'\x35' * 16
        cpid = WORD.pack(0) + setting_payload('CPID', 1, identity)

        def cp_read(timeout):
            try:
                return cp_in.get(timeout=timeout)
            except Empty:
                return b''

        cp = SimpleNamespace(ok=True, read=cp_read, write=Mock(), close=lambda: None)
        # Retained CP payloads from the test DevKit.
        install_progress = bytes.fromhex('020a000000640000000000000100000000000000')
        installed = bytes.fromhex('020b0000000000000000000012000000312066696c657320737563656564656421000000')
        uninstall_progress = bytes.fromhex('020c000000640000000000000100000000000000')
        missing_title = bytes.fromhex('020d000003010000073a108017000000'
                                      '5469746c65204944206973206e6f7420666f756e642e0000')
        save_import_progress = bytes.fromhex('0210000000000100000000001f000000'
                                            '496e7374616c6c696e6720686f7374303a2f656d7074792d696d706f72740000')
        bad_save_import = bytes.fromhex('0211000009010000226b108019000000'
                                       '496e76616c696420736176656461746120666f726d61742e00000000')
        format_progress = bytes.fromhex('0212000001640000000000000100000000000000')
        formatted = bytes.fromhex('0213000000000000000000000b000000537563636565646564210000')
        pair_progress = b'\x02\x0e' + format_progress[2:]
        pair_result = b'\x02\x0f' + formatted[2:]
        valid_notices = [install_progress, installed, uninstall_progress, missing_title,
                         save_import_progress, bad_save_import, format_progress, formatted,
                         pair_progress, pair_result]
        system_error = b'\2\7\0\0' + WORD.pack(42) + encode_string('ux0:/data/fault.psp2dmp')

        with (RelayServer(('127.0.0.1', 0), shared=True) as relay,
              patch('tm_relay.connected_usb', return_value=True),
              patch('tm_relay.UsbLink', side_effect=USBPipe) as usb,
              patch('tm_relay.cp_read', return_value=cpid),
              patch('tm_relay.ConsoleUsbLink', return_value=cp)):
            worker = threading.Thread(target=relay.serve_forever)
            worker.start()
            try:
                with (NetworkLink(*relay.server_address, timeout=2) as owner,
                      NetworkLink(*relay.server_address, timeout=2) as observer):
                    owner.connect(1, 'registered-loader', hardware_id=identity.hex())
                    owner.register_protocol(PROTOCOL_LOADP)
                    observer.connect_notifications(1, 'passive-observer', protocols=())
                    cp_in.put(b''.join(encode_packet(NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP, row)
                                       for row in [installed[:16], formatted[:16], pair_result[:16], *valid_notices]))
                    cp_in.put(encode_packet(NODE_CP, NODE_PC, PROTOCOL_DCMP, installed))
                    cp_in.put(encode_packet(NODE_CP, NODE_PC, PROTOCOL_DCMP, formatted))
                    cp_in.put(encode_packet(NODE_CP, NODE_PC, PROTOCOL_DCMP, pair_result))
                    cp_in.put(encode_packet(NODE_CP, NODE_PC, PROTOCOL_DCMP, system_error))
                    received = list(owner.notifications(.25))
                    self.assertEqual(received, [(NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP, row)
                                                for row in valid_notices]
                                     + [(NODE_CP, NODE_PC, PROTOCOL_DCMP, system_error)])
                    self.assertEqual(list(observer.notifications(.10)),
                                     [(NODE_CP, NODE_PC, PROTOCOL_DCMP, system_error)])
                    self.assertEqual([row['client'] for row in owner.registrations()], ['registered-loader'])
                    usb.assert_called_once_with()
                    owner.unregister_protocol(PROTOCOL_LOADP)
                    cp_in.put(encode_packet(NODE_VITA_SDIO, NODE_PC, PROTOCOL_DCMP, formatted))
                    self.assertEqual(list(observer.notifications(.10)), [])
                    self.assertEqual(list(owner.notifications(.10)), [])
            finally:
                relay.shutdown()
                worker.join()

        emitted = []
        operations = TitleOperations(SimpleNamespace(), emitted.append)
        operations.active = Operation('fixture', dict(id='install', done=False, target_pending=True),
                                      Mock(), Mock(), 0x30)
        for _, _, _, row in received[:2]:
            self.assertTrue(operations.receive_dcmp(row))
        self.assertFalse(operations.status('install')['done'])
        operations.accepted(struct.pack('<BBHII', 1, 0x31, 0, 0, 0x724a7))
        self.assertTrue(operations.status('install')['success'])
        self.assertEqual(operations.status('install')['message'], '1 files suceeded!')
        self.assertEqual(emitted[0]['progress']['percent'], 100)
        operations.active = Operation('fixture', dict(id='uninstall', done=False, target_pending=True),
                                      Mock(), Mock(), 0x32)
        operations.accepted(struct.pack('<BBHII', 1, 0x33, 0, 0, 0x52ff3))
        for _, _, _, row in received[2:4]:
            self.assertTrue(operations.receive_dcmp(row))
        failed = operations.status('uninstall')
        self.assertFalse(failed['success'])
        self.assertEqual((failed['dcmp_status'], failed['tool_result']), (0x103, 0x80103a07))
        operations.active = Operation('fixture', dict(id='sd-install', done=False, target_pending=True),
                                      Mock(), Mock(), 0x36)
        operations.accepted(struct.pack('<BBHII', 1, 0x37, 0, 0, 0x461eb))
        for _, _, _, row in received[4:6]:
            self.assertTrue(operations.receive_dcmp(row))
        refused = operations.status('sd-install')
        self.assertFalse(refused['success'])
        self.assertEqual((refused['dcmp_status'], refused['tool_result']), (0x109, 0x80106b22))
        self.assertEqual(refused['message'], 'Invalid savedata format.')
        operations.active = Operation('fixture', dict(id='sd-format', done=False, target_pending=True),
                                      Mock(), Mock(), 0x38)
        operations.accepted(struct.pack('<BBHII', 1, 0x39, 0, 0, 209387))
        dispatch_next = Mock()
        queued = operations.enqueue('uninstall', 'SDQA97372', None, lambda: True, dispatch_next, loadp_opcode=0x32)
        self.assertTrue(operations.receive_dcmp(received[6][3]))
        self.assertFalse(operations.status('sd-format')['done'])
        self.assertFalse(operations.status(queued)['sent'])
        self.assertTrue(operations.receive_dcmp(received[7][3]))
        result = operations.status('sd-format')
        self.assertTrue(result['success'])
        self.assertFalse(result['target_pending'])
        self.assertEqual((result['progress']['percent'], result['message']), (100, 'Succeeded!'))
        self.assertTrue(operations.status(queued)['sent'])
        dispatch_next.assert_called_once_with()
        operations.active = Operation('fixture', dict(id='pair', done=False, target_pending=True),
                                      Mock(), Mock(), 0x34)
        operations.accepted(struct.pack('<BBHII', 1, 0x35, 0, 0, 1234))
        for _, _, _, row in received[8:10]:
            self.assertTrue(operations.receive_dcmp(row))
        self.assertTrue(operations.status('pair')['success'])
        self.assertEqual(operations.status('pair')['progress']['percent'], 100)

    def test_registered_monitor_merges_console_and_cp_without_claiming_debug(self):
        cp_in = Queue()
        identity = bytes(range(16))
        cpid = encode_string('CPID') + struct.pack('<HH', len(identity), 1) + identity
        properties = struct.pack('<IHHI', 0, 1, 0, len(cpid) + 4) + cpid

        def cp_read(timeout):
            try:
                return cp_in.get(timeout=timeout)
            except Empty:
                return b''

        def cp_write(frame):
            request = frame[16:]
            kind, code, _, unit, tag = TSMP_HEADER.unpack_from(request)
            read_name = request[TSMP_HEADER.size:] == WORD.pack(1) + encode_string(TARGET_NAME)
            if (kind, code) == (3, 0):
                payload = properties
            elif (kind, code) == (4, 0):
                payload = struct.pack('<II', 0, 0x100)
            elif (kind, code) == (3, 6):
                payload = struct.pack('<II', 0, 3600)
            elif (kind, code) == (7, 4):
                from event_capture import SCHEMA_QUERY

                self.assertEqual(request[TSMP_HEADER.size:], SCHEMA_QUERY)
                payload = struct.pack('<II', 0, 0)
            elif read_name:
                self.assertEqual((kind, code), (5, 0))
                payload = WORD.pack(0) + setting_payload(TARGET_NAME, 2, '')
            else:
                self.assertEqual((kind, code), (5, 0))
                payload = WORD.pack(0) + setting_payload(TARGET_DOLCE_MODE, 0, 0)
            cp_in.put(encode_packet(NODE_CP, NODE_PC, TSMP,
                                    TSMP_HEADER.pack(kind, code + 1, 0, unit, tag) + payload))
            if (kind, code) == (5, 0) and not read_name:
                setting = setting_payload(TARGET_IP_ADDRESS, 2, '192.0.2.25') + struct.pack('<II', 0, 1)
                cp_in.put(encode_packet(NODE_CP, NODE_PC, TSMP,
                                        TSMP_HEADER.pack(6, 1, 0, 0, 12) + setting))
                title = b'NPXS19999'
                xml = b'<root><categories/></root>'
                schema = struct.pack('<II12sI', 24 + len(xml), len(title), title, len(xml)) + xml
                batch = (struct.pack('<H2xII12sHHIIIIQQII', 1, 68, len(title), title, 10001, 2,
                                     23, 45, 50, 500, 42, 123456, 1, 4) + b'data')
                cp_in.put(encode_packet(NODE_CP, NODE_PC, TSMP, TSMP_HEADER.pack(6, 11, 0, 0, 13) + schema))
                cp_in.put(encode_packet(NODE_CP, NODE_PC, TSMP, TSMP_HEADER.pack(6, 12, 0, 0, 14) + batch))
                trace.sendall(b'e_output","pid":23}\n{"kind":"process_created","pid":23}\n')

        def read_initial_cpid(kind, code, unit, tag, data, **options):
            self.assertEqual((kind, code, unit, data), (3, 0, 1, WORD.pack(1) + encode_string('CPID')))
            return properties

        def subscribe_monitor(*_):
            # The monitor has taken its startup cursor. Commit the next rows
            # before it starts polling, independently of the CP wire reply.
            registry.register([dict(hardware_id='cd' * 16, host='fixture', port=8540, unit=2,
                                    name='New registration')], make_default=True)
            return subscribed

        cp = SimpleNamespace(ok=True, read=cp_read, write=cp_write, close=lambda: None)
        subscribed, trace = socket.socketpair()
        trace.settimeout(2)
        with (subscribed, trace, tempfile.TemporaryDirectory() as directory,
              RelayServer(('127.0.0.1', 0), shared=True) as server,
              patch('tm_relay.connected_usb', return_value=True), patch('tm_relay.UsbLink', side_effect=USBPipe) as usb,
              patch('tm_relay.cp_read', side_effect=read_initial_cpid),
              patch('tm_relay.ConsoleUsbLink', return_value=cp)):
            registry = TargetRegistry(Path(directory, 'targets.sqlite3'))
            registry.register([dict(hardware_id=identity[::-1].hex(), host='fixture', port=8540, unit=1,
                                    name='Existing registration')], make_default=True)
            registry.cached_name(identity[::-1].hex(), name='Saved native nickname')
            initial_sequence = registry.last_event_sequence()
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                host, port = server.server_address
                with NetworkLink(host, port, timeout=2) as owner:
                    owner.connect(1, 'owned-debugger', hardware_id=identity[::-1].hex())
                    owner.register_protocol(PROTOCOL_DBGP)
                    trace.sendall(b'{"kind":"consol')
                    path = Path('/fixture.sock')
                    reply = 'ok ' + json.dumps(owner.session_info())
                    cli = ['tm_network.py', '--timeout', '2', '--registry', str(registry.path), 'monitor', str(path),
                           '--seconds', '.25', '--event-viewer', '--registry-events']
                    with (patch('deci4p_client.connect', return_value=(nullcontext(), reply)),
                          patch('deci4p_client.subscribe_event_viewer',
                                side_effect=lambda *args: (subscribe_monitor(*args), ())) as subscribe,
                          patch.object(sys, 'argv', cli), redirect_stdout(StringIO()) as output):
                        network_main()
                    reports = [json.loads(line) for line in output.getvalue().splitlines()]
                    subscribe.assert_called_once_with(path, 2)
                    self.assertEqual([row['kind'] for row in reports if row['kind'] in
                                      ('console_output', 'process_created')],
                                     ['console_output', 'process_created'])
                    cp_reports = [row for row in reports if 'unit' in row]
                    self.assertEqual([row['kind'] for row in cp_reports],
                                     ['target_connection_state', 'target_power_state', 'target_expiry_time',
                                      'target_name_state',
                                      'target_devkit_mode', 'setting_applied',
                                      'target_ip_address_changed', 'event_viewer_schema', 'event_viewer_notification'])
                    self.assertEqual(reports[0], dict(kind='target_connection_state', unit=1, source='query',
                                                      connection_state='connected', client='owned-debugger',
                                                      connection_info='owned-debugger'))
                    self.assertEqual(cp_reports[1], dict(kind='target_power_state', unit=1, source='query',
                                                         state=0x100, subject=0, phase=1))
                    self.assertEqual(cp_reports[3], dict(kind='target_name_state', unit=1, source='cached',
                                                         name='Saved native nickname'))
                    schema, notice = cp_reports[-2:]
                    self.assertEqual((schema['unit'], schema['title_id']), (1, 'NPXS19999'))
                    self.assertIn('<header id="0" eng="Header">', schema['xml'])
                    from xml.etree import ElementTree
                    parsed_schema = ElementTree.fromstring(schema['xml'])
                    self.assertTrue(all(f.get('eng') for f in parsed_schema.findall('./header/field')))
                    self.assertEqual(notice, dict(kind='event_viewer_notification', unit=1, title_id='NPXS19999',
                                                  category=10001, type=2, pid=23, tid=45, unix_seconds=50,
                                                  unix_microseconds=500, local_time=42, system_ticks=123456,
                                                  duration_ms=1, payload_size=4, payload_hex='64617461'))
                    registry_reports = [row for row in reports if 'sequence' in row]
                    self.assertEqual({row['kind'] for row in registry_reports}, {'target_added', 'default_target_changed'})
                    self.assertEqual(registry_reports, registry.events(initial_sequence))
                    self.assertEqual([row['client'] for row in owner.registrations()], ['owned-debugger'])
                    self.assertEqual(trace.recv(1), b'')
                    usb.assert_called_once_with()
            finally:
                server.shutdown()
                worker.join()

    def test_registered_monitor_follows_committed_filters_for_only_the_bound_target(self):
        identity = '35' * 16
        expected = []
        with tempfile.TemporaryDirectory() as temp:
            state_path = Path(temp) / 'test filter#1.sqlite3'
            debug, producer = socket.socketpair()
            with (debug, producer, closing(FilterState(state_path)) as writer,
                  closing(FilterState(state_path, read_only=True)) as observer):
                writer.replace(41, [(10, 2, False)])
                normal = dict(kind='target_devkit_mode', unit=9, mode=1, platform='Vita')
                cp = Mock(unit=9)
                cp.target_events.return_value = [normal]
                connection = Mock()
                connection.__enter__ = Mock(return_value=cp)
                connection.__exit__ = Mock(return_value=False)
                session = dict(host='fixture.invalid', port=8540, unit=9, hardware_id=identity)

                def subscribe_monitor(path, timeout):
                    self.assertEqual((path, timeout), (Path('/owned.sock'), 2))
                    # These commits occur after advice starts, before the CP
                    # notification connection or the monitor's first poll.
                    expected.append(writer.replace(41, [(10, 2, True)]))
                    writer.replace(42, [(10, 2, False)])
                    expected.append(writer.replace(41, [(None, None, False), (10, 2, True)]))
                    producer.sendall(b'{"kind":"console_output","pid":23}\n')
                    return debug, ()

                reports = []
                with (patch('tm_network.target_sessions', return_value={identity: [session]}),
                      patch('deci4p_client.subscribe_event_viewer', side_effect=subscribe_monitor),
                      patch('tm_network.NetworkLink', return_value=connection) as link):
                    monitor_target_sessions((Path('/owned.sock'),), 2, .2, reports.append,
                                            event_viewer=True, filter_events=(observer, 41))
                filter_rows = [row for row in reports if row['kind'] == 'event_filter_changed']
                self.assertEqual(filter_rows,
                                 [dict(kind='event_filter_changed', hardware_id=identity, unit=9, **row)
                                  for row in expected])
                self.assertIn(normal, reports)
                self.assertIn(dict(kind='console_output', pid=23), reports)
                link.assert_called_once_with('fixture.invalid', 8540, 2)
                cp.connect_notifications.assert_called_once_with(9, protocols=(), hardware_id=identity)
                cp.register_protocol.assert_not_called()
                cp.close.assert_called_once_with()
                producer.settimeout(2)
                self.assertEqual(producer.recv(1), b'')
                with self.assertRaises(sqlite3.OperationalError):
                    observer.replace(41, [])

    def test_monitor_replays_and_follows_only_queried_schemas_for_the_capture_target(self):
        identity = '35' * 16
        session = dict(host='fixture.invalid', port=8540, unit=7, hardware_id=identity)
        first = dict(kind='event_viewer_schema', source='query', title_id='NPXS19999', target_id=41,
                     packet_index=3, observed_us=101, xml='<root><header id="0" /></root>')
        second = dict(first, packet_index=8, observed_us=None, xml='<root><header id="1" /></root>')
        native = dict(kind='event_viewer_schema', title_id=first['title_id'], unit=7, xml=first['xml'])
        with tempfile.TemporaryDirectory() as temp:
            journal = Path(temp) / 'schema callback.jsonl'
            foreign = [dict(first, target_id=42), dict(first, source='notification'), dict(first, source='host'),
                       dict(first, target_id=True), dict(first, observed_us=False)]
            journal.write_text(''.join(json.dumps(row) + '\n' for row in (first, *foreign)))
            debug, producer = socket.socketpair()
            cp = Mock(unit=7)
            cp.target_events.return_value = [native]

            def subscribe(path, timeout):
                self.assertEqual(path, Path('/owned.sock'))
                with journal.open('a') as writer:
                    writer.write(json.dumps(second) + '\n')
                    writer.write(json.dumps(dict(first, packet_index=9)))
                return debug, ()

            argv = ['tm_network.py', 'monitor', '/owned.sock', '--seconds', '.2', '--event-viewer',
                    '--event-viewer-schema-events', str(journal), '0x29']
            with (debug, producer, patch.object(sys, 'argv', argv),
                  patch('tm_network.target_sessions', return_value={identity: [session]}),
                  patch('deci4p_client.subscribe_event_viewer', side_effect=subscribe),
                  patch('tm_network.NetworkLink', return_value=nullcontext(cp)), redirect_stdout(StringIO()) as output):
                network_main()
            reports = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertIn(native, reports)
            self.assertEqual([row for row in reports if 'target_id' in row], [first, second])
            cp.connect_notifications.assert_called_once_with(7, protocols=(), hardware_id=identity)
            cp.register_protocol.assert_not_called()

    def test_monitor_filter_observer_never_initializes_a_state_file(self):
        with tempfile.TemporaryDirectory() as temp, redirect_stderr(StringIO()) as error:
            state_path = Path(temp) / 'absent.sqlite3'
            with (patch.object(sys, 'argv', ['tm_network.py', 'monitor', '/unused.sock',
                                           '--event-viewer-filter-events', str(state_path), '41']),
                  patch('tm_network.monitor_target_sessions') as monitor,
                  self.assertRaises(SystemExit) as result):
                network_main()
            self.assertEqual(result.exception.code, 2)
            self.assertIn('Invalid Event Viewer filter state', error.getvalue())
            self.assertFalse(state_path.exists())
            monitor.assert_not_called()

    def test_event_viewer_initial_cache_stays_on_the_selected_owner_and_clears_on_boot(self):
        def definition(unit, version):
            title = b'NPXS19999\0'
            xml = f'<root><fixture>{version}</fixture></root>'.encode()
            body = struct.pack('<II12sI', 24 + len(xml), len(title), title, len(xml)) + xml
            return unit_packet(6, 11, unit, 7, body)

        with tempfile.TemporaryDirectory(dir=runtime_temp_dir()) as temp:
            path = Path(temp) / 'owner.sock'
            records = StringIO()
            packets = Queue()
            link, sender = socket.socketpair()
            owner = SimpleNamespace(unit=7, fileno=link.fileno, recv=link.recv)
            stream = Deci4pStream(owner, None, records)
            manager = Mock(servers={PROTOCOL_DRFP: SimpleNamespace(root=Path(temp))})
            manager.receive.side_effect = lambda *args: packets.put(args)
            manager.next_timeout.return_value = .05
            with link, sender, local_socket() as listener, ThreadPoolExecutor() as workers:
                listener.bind(str(path))
                listener.listen()
                work = workers.submit(serve_link, owner, listener, stream, manager)
                try:
                    for unit, version in ((7, 'accepted'), (8, 'unrelated'), (7, 'latest')):
                        sender.sendall(definition(unit, version))
                        packets.get(timeout=2)
                    for _ in range(2):
                        subscribed, rows = subscribe_event_viewer(path, 2)
                        with subscribed:
                            root, cached = rows
                            self.assertEqual(root['kind'], 'file_serving_root_state')
                            self.assertEqual((cached['source'], cached['unit'], cached['title_id']),
                                             ('cached_notification', 7, 'NPXS19999'))
                            self.assertIn('<fixture>latest</fixture>', cached['xml'])
                            self.assertNotIn('target_id', cached)
                    with subscribe(path, 'monitor', 2) as plain:
                        self.assertEqual(json.loads(control_reply(plain))['kind'], 'file_serving_root_state')
                        self.assertFalse(select.select([plain], [], [], .05)[0])
                    # Clear the old provider before a new cold startup uses the same link.
                    sender.sendall(encode_packet(NODE_CP, NODE_PC, PROTOCOL_DCMP,
                                                 b'\x02\x04\x00\x00\x00\x00\x00\x00'))
                    packets.get(timeout=2)
                    subscribed, initial = subscribe_event_viewer(path, 2)
                    with subscribed:
                        self.assertEqual([row['kind'] for row in initial], ['file_serving_root_state'])
                finally:
                    sender.close()
                    work.result(2)
            self.assertNotIn('cached_notification', records.getvalue())

    def test_monitor_passively_reports_the_owned_custom_protocol_callbacks(self):
        protocol = 0x37000
        owned_frame = encode_packet(NODE_VITA_USB, NODE_PC, protocol, b'fixture private packet')

        def dcmp(payload, source=NODE_VITA_USB):
            return encode_packet(source, NODE_PC, PROTOCOL_DCMP, payload)

        def state(service):
            return dcmp(struct.pack('<BBHIIIH2xB3x', 2, 1, 0, service, 0x1000000, 0x1000200, NODE_VITA_USB, 3))

        with (tempfile.TemporaryDirectory(dir=runtime_temp_dir()) as temp,
              local_socket() as listener, ThreadPoolExecutor() as workers):
            root = Path(temp)
            path = root / 'owner.sock'
            listener.bind(str(path))
            listener.listen()
            host, target = socket.socketpair()
            with host, target:
                journal = StringIO()
                stream = Deci4pStream(host, None, journal)
                manager = TargetManager(stream, SimpleNamespace(host0=root), NODE_VITA_USB)
                work = workers.submit(serve_link, host, listener, stream, manager)
                try:
                    target.sendall(state(protocol))
                    with subscribe(path, 'monitor', 2) as monitor:
                        monitor.settimeout(2)
                        self.assertEqual(json.loads(control_reply(monitor))['kind'], 'file_serving_root_state')
                        with Pipe(path, protocol, 2) as consumer:
                            target.sendall(owned_frame)
                            self.assertEqual(consumer.receive(time.monotonic() + 2), b'fixture private packet')
                            target.sendall(state(protocol) + state(protocol + 1))
                            target.sendall(dcmp(b'\x02\x03\0\0'))
                            for code in range(5):
                                target.sendall(dcmp(bytes((3, code, 0, 0)) + owned_frame))
                            revoke = b'\x02\x06\0\0' + WORD.pack(protocol) + encode_string('next owner')
                            target.sendall(dcmp(revoke, MANAGEMENT_NODE) + owned_frame)
                            target.sendall(dcmp(b'\x02\x04\0\0\x55\0\0\0'))
                            callbacks = []
                            while True:
                                row = json.loads(control_reply(monitor))
                                if row['kind'] == 'custom_protocol_callback':
                                    callbacks.append(row)
                                if row.get('subject') == 0x55:
                                    break
                    expected = ['OnPacketReceived', 'OnStatusProtocol', 'OnStatusSpace', 'OnErrorInvalidHeader',
                                'OnErrorNoConnection', 'OnErrorNoProtocol', 'OnErrorNoSpace', 'OnErrorSuspended',
                                'OnStatusForceUnregistered']
                    self.assertEqual([row['callback'] for row in callbacks], expected)
                    for row in callbacks:
                        if row['callback'] == 'OnStatusSpace':
                            self.assertNotIn('protocol', row)
                            self.assertEqual(row['message'], 'OnStatusSpace')
                        else:
                            self.assertEqual(row['protocol'], protocol)
                            self.assertEqual(row['message'], f"{row['callback']} {protocol:#x}")
                        self.assertNotIn('payload', row)
                    self.assertNotIn('custom_protocol_callback', journal.getvalue())
                finally:
                    target.close()
                    work.result(2)
                    manager.close()

    def test_event_viewer_monitor_falls_back_to_an_older_control_host(self):
        with tempfile.TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            path = Path(temp) / 'owner.sock'
            listener.bind(str(path))
            listener.listen()
            listener.settimeout(2)

            def legacy():
                for request, reply in (
                    (b'events monitor event-viewer lifecycle\n',
                     b'error expected events monitor on a dedicated connection\n'),
                    (b'events monitor event-viewer\n', b'error expected events monitor on a dedicated connection\n'),
                    (b'events monitor\n', b'ok events monitor\n{"kind":"file_serving_root_state"}\n'),
                ):
                    client, _ = listener.accept()
                    with client, client.makefile('rb') as stream:
                        client.settimeout(2)
                        self.assertEqual(stream.readline(), request)
                        client.sendall(reply)

            with ThreadPoolExecutor() as workers:
                served = workers.submit(legacy)
                observer, rows = subscribe_event_viewer(path, 2, lifecycle=True)
                with observer:
                    self.assertEqual(rows, ())
                    self.assertEqual(json.loads(control_reply(observer)), dict(kind='file_serving_root_state'))
                served.result(2)

    def test_monitor_advises_the_owned_host_file_schema_before_file_events(self):
        from event_capture import capture_host_events

        identity = '35' * 16
        session = dict(host='fixture.invalid', port=8540, unit=7, hardware_id=identity)
        root = dict(kind='file_serving_root_state', source='snapshot', root='/fixture')
        opened = dict(kind='file_serving', title_id='_TMSERVER_', category=1, type=4,
                      timestamp_us=62_135_596_800_000_000, duration_ms=0, payload_hex='00')
        changed = dict(kind='file_serving_root_changed', previous='/fixture', root='/updated')
        events = [root, opened, changed, opened]
        recorded = capture_host_events([json.dumps(opened)], 41)['schemas'][0]
        expected = dict(kind='event_viewer_schema', source='host', title_id=recorded['title_id'],
                        xml=recorded['xml'], hardware_id=identity, unit=7)
        cached = dict(kind='event_viewer_schema', source='cached_notification', unit=7, title_id='NPXS19999',
                      xml='<root />', time_monotonic_ns=5)
        live = dict(kind='event_viewer_schema', unit=7, title_id='NPXS19999', xml='<root><new /></root>')
        duplicate = dict(kind='event_viewer_schema', source='query', unit=7, title_id=cached['title_id'],
                         xml=cached['xml'], request_tag=12)
        queried = dict(duplicate, title_id='OTHER0001', xml='<other />')

        # Each opted-in subscriber receives its own definition. A normal
        # monitor on the same owner still sees only the original file rows.
        for event_viewer in (True, True, False):
            with self.subTest(event_viewer=event_viewer):
                debug, producer = socket.socketpair()
                cp = Mock(unit=7)
                cp.target_events.return_value = (duplicate, queried, live) if event_viewer else ()
                args = ['tm_network.py', 'monitor', '/owned.sock', '--seconds', '.2']
                if event_viewer:
                    args.append('--event-viewer')
                with (debug, producer, patch.object(sys, 'argv', args),
                      patch('tm_network.target_sessions', return_value={identity: [session]}),
                      patch('deci4p_client.subscribe', return_value=debug) as subscribe,
                      patch('deci4p_client.subscribe_event_viewer',
                            return_value=(debug, [root, cached, dict(cached, unit=8)])) as advice,
                      patch('tm_network.NetworkLink', return_value=nullcontext(cp)),
                      redirect_stdout(StringIO()) as output):
                    producer.sendall(''.join(json.dumps(row) + '\n' for row in
                                             (events[1:] if event_viewer else events)).encode())
                    network_main()
                rows = [json.loads(line) for line in output.getvalue().splitlines()]
                if event_viewer:
                    self.assertEqual(rows[:3], [root, expected, dict(cached, hardware_id=identity)])
                    self.assertEqual([row for row in rows if row not in (live, queried)][3:], events[1:])
                    self.assertEqual([row for row in rows if row in (live, queried)], [queried, live])
                    self.assertNotIn(duplicate, rows)
                    self.assertTrue(cp.target_events.call_args.kwargs['refresh_schema'])
                    advice.assert_called_once_with(Path('/owned.sock'), 5.0)
                    subscribe.assert_not_called()
                else:
                    self.assertEqual(rows, events)
                    self.assertNotIn('refresh_schema', cp.target_events.call_args.kwargs)
                    subscribe.assert_called_once_with(Path('/owned.sock'), 'monitor', 5.0)
                    advice.assert_not_called()
                cp.connect_notifications.assert_called_once_with(7, protocols=(), hardware_id=identity)
                cp.register_protocol.assert_not_called()

    def test_monitor_replays_schema_callbacks_and_refusals_in_one_stream(self):
        identity = '35' * 16
        session = dict(host='fixture.invalid', port=8540, unit=7, hardware_id=identity)
        queried = dict(kind='event_viewer_schema', source='query', target_id=41, title_id='NPXS19999',
                       xml='<root/>', packet_index=1, observed_us=None)
        refused = dict(kind='event_query_error', query='schema', target_id=41, packet_index=2,
                       observed_us=None, result=0x2001)
        announced = dict(queried, source='notification', packet_index=3)
        ignored = [dict(queried, target_id=7), dict(queried, source='host'),
                   dict(refused, query='clock'), dict(refused, result=False)]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'callbacks.jsonl'
            row = json.dumps(announced)
            path.write_text(''.join(json.dumps(event) + '\n' for event in (queried, *ignored, refused)) + row[:50])
            debug, producer = socket.socketpair()
            cp = Mock(unit=7)
            cp.target_events.return_value = [dict(kind='target_devkit_mode', unit=7)]

            def subscribe(pathname, channel, timeout):
                self.assertEqual((pathname, channel), (Path('/owned.sock'), 'monitor'))
                with path.open('a') as writer:
                    writer.write(row[50:] + '\n')
                    writer.write(json.dumps(dict(announced, packet_index=4)))
                return debug

            args = ['tm_network.py', 'monitor', '/owned.sock', '--seconds', '.2',
                    '--event-viewer-callbacks', str(path), '41']
            with (debug, producer, patch.object(sys, 'argv', args), redirect_stdout(StringIO()) as output,
                  patch('tm_network.target_sessions', return_value={identity: [session]}),
                  patch('deci4p_client.subscribe', side_effect=subscribe),
                  patch('tm_network.NetworkLink', return_value=nullcontext(cp))):
                network_main()
            rows = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual([row for row in rows if 'target_id' in row], [queried, refused, announced])
            self.assertIn(dict(kind='target_devkit_mode', unit=7), rows)
            cp.connect_notifications.assert_called_once_with(7, protocols=(), hardware_id=identity)
            cp.register_protocol.assert_not_called()

    def test_monitor_replays_only_the_selected_loading_progress(self):
        identity = '35' * 16
        session = dict(host='fixture.invalid', port=8540, unit=7, hardware_id=identity)
        loading_id = '0123456789abcdef'
        first = dict(kind='target_operation_sdk_progress', queue='title', task='Loading', request_id=0,
                     loading_id=loading_id, unit=1, power_request_peer=['127.0.0.1', 54791],
                     time_monotonic_ns=100, phase='start', percent=0)
        final = dict(first, phase='process_loading', percent=100, native_percent=100,
                     time_monotonic_ns=900, id='abc', power_request_tag=5)
        foreign = [dict(first, loading_id='1' * 16), dict(first, percent=True),
                   dict(first, unit=-1), dict(first, phase='server_progress')]
        with tempfile.TemporaryDirectory() as temp:
            journal = Path(temp) / 'live Loading.jsonl'
            journal.write_text(''.join(json.dumps(row) + '\n' for row in (first, *foreign)))
            debug, producer = socket.socketpair()
            native = dict(kind='target_devkit_mode', unit=7, mode=1, platform='Vita')
            cp = Mock(unit=7)
            cp.target_events.return_value = [native]

            def subscribe(path, channel, timeout):
                self.assertEqual((path, channel), (Path('/owned.sock'), 'monitor'))
                with journal.open('a') as writer:
                    writer.write(json.dumps(final) + '\n')
                    writer.write(json.dumps(dict(first, time_monotonic_ns=901)))
                return debug

            argv = ['tm_network.py', 'monitor', '/owned.sock', '--seconds', '.2',
                    '--loading-progress-events', str(journal), loading_id]
            with (debug, producer, patch.object(sys, 'argv', argv),
                  patch('tm_network.target_sessions', return_value={identity: [session]}),
                  patch('deci4p_client.subscribe', side_effect=subscribe),
                  patch('tm_network.NetworkLink', return_value=nullcontext(cp)), redirect_stdout(StringIO()) as output):
                network_main()
            reports = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertIn(native, reports)
            self.assertEqual([row for row in reports if 'loading_id' in row], [first, final])
            cp.connect_notifications.assert_called_once_with(7, protocols=(), hardware_id=identity)
            cp.register_protocol.assert_not_called()

    def test_monitor_replays_only_requester_schema_errors_for_the_capture_target(self):
        identity = '35' * 16
        session = dict(host='fixture.invalid', port=8540, unit=7, hardware_id=identity)
        first = dict(kind='event_query_error', query='schema', result=0x2001, target_id=41,
                     packet_index=3, observed_us=101)
        second = dict(first, result=0x80100001, packet_index=8, observed_us=None)
        foreign = [dict(first, target_id=42), dict(first, target_id=True), dict(first, query='clock'),
                   dict(first, result=0), dict(first, result=-1), dict(first, result=0x100000000),
                   dict(first, result=True), dict(first, packet_index=-1), dict(first, observed_us=False)]
        with tempfile.TemporaryDirectory() as temp:
            journal = Path(temp) / 'query errors.jsonl'
            journal.write_text(''.join(json.dumps(row) + '\n' for row in (first, *foreign)))
            debug, producer = socket.socketpair()
            cp = Mock(unit=7)
            cp.target_events.return_value = []

            def subscribe(path, channel, timeout):
                self.assertEqual((path, channel), (Path('/owned.sock'), 'monitor'))
                with journal.open('a') as writer:
                    writer.write(json.dumps(second) + '\n')
                    writer.write(json.dumps(dict(first, packet_index=9)))
                return debug

            argv = ['tm_network.py', 'monitor', '/owned.sock', '--seconds', '.2',
                    '--event-viewer-query-errors', str(journal), '0x29']
            with (debug, producer, patch.object(sys, 'argv', argv),
                  patch('tm_network.target_sessions', return_value={identity: [session]}),
                  patch('deci4p_client.subscribe', side_effect=subscribe),
                  patch('tm_network.NetworkLink', return_value=nullcontext(cp)), redirect_stdout(StringIO()) as output):
                network_main()
            self.assertEqual([json.loads(line) for line in output.getvalue().splitlines()], [first, second])
            cp.connect_notifications.assert_called_once_with(7, protocols=(), hardware_id=identity)
            cp.register_protocol.assert_not_called()
            cp.target_events.assert_called_once_with(.2, stop_fd=unittest.mock.ANY, event_viewer=False)

    def test_relay_presence_reader_keeps_a_partial_line_for_next_poll(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'relay-events.jsonl'
            payload = json.dumps(dict(kind='local_target_plugged_in', unit=2, bus=1, address=8, utc_us=5))
            path.write_text('{"kind":"unit_selected"}\n' + payload[:30])
            with path.open('rb') as reader:
                self.assertEqual(list(relay_presence_events(reader)), [])
                with path.open('a') as writer:
                    writer.write(payload[30:] + '\n')
                    writer.write('{malformed}\n{"kind":["bad"],"unit":2}\n')
                self.assertEqual(list(relay_presence_events(reader)), [json.loads(payload)])
                self.assertEqual(list(relay_presence_events(reader)), [])

    def test_monitor_appends_only_complete_new_session_events_without_claiming_protocols(self):
        identity = '35' * 16
        session = dict(host='fixture.invalid', port=8540, unit=7, hardware_id=identity)
        base = dict(unit=7, peer='127.0.0.1')
        selected = dict(base, kind='unit_selected', utc_us=2)
        connected = dict(base, kind='client_connected', client='observer fixture', utc_us=3)
        disconnected = dict(connected, kind='client_disconnected', utc_us=4)
        released = dict(base, kind='unit_released', utc_us=5)
        expected = [selected, connected, disconnected, released]
        with tempfile.TemporaryDirectory() as temp:
            journal = Path(temp) / 'relay-events.jsonl'
            journal.write_text(json.dumps(dict(selected, utc_us=1)) + '\n')
            debug, producer = socket.socketpair()
            cp = Mock(unit=7)
            normal = dict(kind='target_devkit_mode', unit=7, mode=1, platform='Vita')
            cp.target_events.return_value = [normal]

            def subscribe(path, channel, timeout):
                self.assertEqual((path, channel), (Path('/owned.sock'), 'monitor'))
                with journal.open('a') as writer:
                    for row in (*expected, dict(connected, client=None), dict(selected, kind='local_target_plugged_in')):
                        writer.write(json.dumps(row) + '\n')
                    writer.write(json.dumps(dict(released, utc_us=6)))
                producer.sendall(b'{"kind":"console_output","pid":23}\n')
                return debug

            cli = ['tm_network.py', 'monitor', '/owned.sock', '--seconds', '.2',
                   '--relay-session-events', str(journal)]
            with (debug, producer, patch.object(sys, 'argv', cli),
                  patch('tm_network.target_sessions', return_value={identity: [session]}),
                  patch('deci4p_client.subscribe', side_effect=subscribe),
                  patch('tm_network.NetworkLink', return_value=nullcontext(cp)), redirect_stdout(StringIO()) as output):
                network_main()
            reports = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual([row for row in reports if 'peer' in row], expected)
            self.assertIn(normal, reports)
            self.assertIn(dict(kind='console_output', pid=23), reports)
            cp.connect_notifications.assert_called_once_with(7, protocols=(), hardware_id=identity)
            cp.register_protocol.assert_not_called()

    def test_monitor_appends_only_new_presence_events_for_the_supplied_relay_journal(self):
        identity = '35' * 16
        prior = dict(kind='local_target_plugged_in', unit=1, bus=1, address=5, utc_us=1)
        attach = dict(kind='local_target_plugged_in', unit=7, bus=2, address=12, utc_us=2)
        detach = dict(attach, kind='local_target_unplugged', utc_us=3)
        with tempfile.TemporaryDirectory() as temp:
            journal = Path(temp) / 'relay-events.jsonl'
            journal.write_text(json.dumps(prior) + '\n')
            debug, producer = socket.socketpair()
            session = dict(host='fixture.invalid', port=8540, unit=1, hardware_id=identity)
            cp = Mock(unit=1)
            cp.target_events.return_value = [dict(kind='target_devkit_mode', unit=1, mode=1, platform='Vita')]
            connection = Mock()
            connection.__enter__ = Mock(return_value=cp)
            connection.__exit__ = Mock(return_value=False)

            def subscribe(path, channel, timeout):
                self.assertEqual((path, channel), (Path('/owned.sock'), 'monitor'))
                with journal.open('a') as writer:
                    for event in (attach, dict(attach, kind='client_connected'), detach):
                        writer.write(json.dumps(event) + '\n')
                producer.sendall(b'{"kind":"console_output","pid":23}\n')
                return debug

            with (debug, producer, patch('tm_network.target_sessions', return_value={identity: [session]}),
                  patch('tm_network.NetworkLink', return_value=connection) as link,
                  patch('deci4p_client.subscribe', side_effect=subscribe),
                  patch.object(sys, 'argv', ['tm_network.py', 'monitor', '/owned.sock', '--seconds', '.2',
                                            '--relay-presence-events', str(journal)]),
                  redirect_stdout(StringIO()) as output):
                network_main()
                rows = [json.loads(line) for line in output.getvalue().splitlines()]
                self.assertEqual([row for row in rows if row['kind'].startswith('local_target_')],
                                 [attach, detach])
                self.assertIn(dict(kind='console_output', pid=23), rows)
                self.assertIn(dict(kind='target_devkit_mode', unit=1, mode=1, platform='Vita'), rows)
                link.assert_called_once()
                cp.connect_notifications.assert_called_once_with(1, protocols=(), hardware_id=identity)
                cp.register_protocol.assert_not_called()
                producer.settimeout(2)
                self.assertEqual(producer.recv(1), b'')

    def test_follow_registered_advises_only_a_supplied_owner_after_its_addition(self):
        identity, stranger = '35' * 16, '63' * 16
        with tempfile.TemporaryDirectory() as temp:
            registry = TargetRegistry(Path(temp) / 'watch.sqlite3')
            records = []
            connected = Mock(unit=9)
            net = Mock()
            net.__enter__ = Mock(return_value=connected)
            net.__exit__ = Mock(return_value=False)
            session = dict(host='fixture.invalid', port=8540, unit=9, hardware_id=identity)
            known = dict(session, name='Owned kit')
            unrelated = dict(name='Unowned entry', host='unused.invalid', port=8540, unit=10, hardware_id=stranger)
            debug, producer = socket.socketpair()
            added = deleted = False

            def read_cp(seconds, *, stop_fd, event_viewer):
                self.assertTrue(0 < seconds < 1)
                yield dict(kind='target_devkit_mode', unit=9, mode=1, platform='Vita')
                select.select([stop_fd], [], [], seconds)

            def observe(event):
                nonlocal deleted
                records.append(event)
                if event['kind'] == 'target_devkit_mode' and not deleted:
                    deleted = True
                    registry.default(identity)
                    registry.unregister(identity)
                    registry.register([known])
                if event['kind'] == 'target_deleted':
                    connected.close.assert_not_called()
                    producer.sendall(b'{"kind":"console_output","text":"owner retained"}\n')

            def subscribe(path, channel, timeout):
                self.assertEqual((path, channel, timeout), (Path('/owned.sock'), 'monitor', 2))
                self.assertIn(identity, [row['target']['hardware_id'] for row in records
                                         if row['kind'] == 'target_added'])
                return debug

            def registry_poll(after):
                nonlocal added
                if not added:
                    added = True
                    connected.connect_notifications.assert_not_called()
                    registry.register([unrelated])
                    registry.register([known])
                return original_poll(after)

            connected.target_events.side_effect = read_cp
            original_poll = registry.events
            with (debug, producer, patch.object(registry, 'events', side_effect=registry_poll),
                  patch('tm_network.target_sessions', return_value={identity: [session]}),
                  patch('deci4p_client.subscribe', side_effect=subscribe) as advised,
                  patch('tm_network.NetworkLink', return_value=net) as link):
                monitor_target_sessions((Path('/owned.sock'),), 2, .8, observe, registry=registry,
                                        follow_registered=True)
                self.assertEqual([row['target']['hardware_id'] for row in records if row['kind'] == 'target_added'],
                                 [stranger, identity, identity])
                self.assertIn(dict(kind='console_output', text='owner retained', hardware_id=identity, unit=9),
                              records)
                self.assertTrue(any(row['kind'] == 'target_devkit_mode' and row['hardware_id'] == identity
                                    for row in records))
                advised.assert_called_once()
                link.assert_called_once_with('fixture.invalid', 8540, 2)
                connected.connect_notifications.assert_called_once_with(9, protocols=(), hardware_id=identity)
                connected.register_protocol.assert_not_called()
                net.__exit__.assert_called_once()
                producer.settimeout(2)
                self.assertEqual(producer.recv(1), b'')

    def test_passive_monitor_can_advise_a_new_registry_entry_without_a_socket(self):
        identity = '35' * 16
        with tempfile.TemporaryDirectory() as temp:
            registry = TargetRegistry(Path(temp) / 'watch.sqlite3')
            records = []
            cp = Mock(unit=9)
            added = False
            original_targets = registry.targets

            def targets(**filters):
                nonlocal added
                if not added:
                    added = True
                    registry.register([dict(host='fixture.invalid', port=8540, unit=7,
                                            hardware_id=identity, name='New kit')])
                return original_targets(**filters)

            def read_cp(seconds, *, stop_fd, event_viewer, refresh_schema):
                self.assertTrue(event_viewer and refresh_schema)
                yield dict(kind='target_devkit_mode', unit=9, mode=1)
                select.select([stop_fd], [], [], seconds)

            cp.target_events.side_effect = read_cp
            with (patch.object(registry, 'targets', side_effect=targets),
                  patch('tm_network.NetworkLink', return_value=nullcontext(cp)) as link,
                  patch('tm_network.target_sessions') as owners):
                monitor_target_sessions((), 2, .4, records.append, event_viewer=True, registry=registry,
                                        follow_registered=True, passive_selectors=())
            self.assertEqual([row['kind'] for row in records if row['kind'] in ('target_added', 'target_devkit_mode')],
                             ['target_added', 'target_devkit_mode'])
            self.assertIn(dict(kind='target_devkit_mode', hardware_id=identity, unit=9, mode=1), records)
            link.assert_called_once_with('fixture.invalid', 8540, 2)
            cp.connect_notifications.assert_called_once_with(7, protocols=(), hardware_id=identity)
            owners.assert_not_called()
            cp.register_protocol.assert_not_called()

    def test_passive_event_viewer_refresh_keeps_native_notice_order_and_refusals(self):
        from event_capture import CP_SCHEMA, EVENT_BATCH, SCHEMA_QUERY
        from event_schema import CP_EVENT

        def provider(title, revision):
            xml = f'<root revision="{revision}"/>'.encode()
            length = CP_SCHEMA.size + len(xml)
            size = (length + 3) & ~3
            return CP_SCHEMA.pack(size, len(title), title, len(xml)) + xml + bytes(size - length)

        unit, tag = 9, 0x5600
        notice = EVENT_BATCH.pack(1) + CP_EVENT.pack(CP_EVENT.size, 9, b'NPXS19999', 1, 2,
                                                    23, 24, 100, 0, 0, 7, 0, 0)
        event = unit_packet(6, 12, unit, 0, notice)
        for outcome in ('success', 'refused', 'incomplete', 'cold'):
            observer, peer = socket.socketpair()
            with self.subTest(outcome=outcome), observer, peer:
                link = NetworkLink.__new__(NetworkLink)
                link.socket, link.timeout, link.unit = observer, .15 if outcome == 'incomplete' else 2, unit
                link.tag, link.pending = tag, []
                if outcome == 'success':
                    link.pending.append(unit_packet(6, 11, unit, 0, provider(b'OTHER0001', 'queued')))
                link.power_state = Mock(side_effect=ValueError('no power sample'))
                link.expiry_time = Mock(side_effect=ValueError('no expiry sample'))
                link.initial_target_name = Mock(return_value=None)
                link.devkit_mode = Mock(return_value=None)

                def respond():
                    header, _, _, _, payload = read_packet(peer, time.monotonic() + 2)
                    self.assertEqual(header + payload, unit_packet(7, 4, unit, tag, SCHEMA_QUERY))
                    foreign = unit_packet(7, 5, 7, tag, struct.pack('<II', 0x1234, 0))
                    other_tag = unit_packet(7, 5, unit, tag + 1, struct.pack('<II', 0x5678, 0))
                    if outcome == 'refused':
                        records = [unit_packet(7, 5, unit, tag, struct.pack('<II', 0x2001, 0)), event]
                    else:
                        snapshot = struct.pack('<II', 0, 2) + provider(b'NPXS19999', 'stale') + provider(b'OTHER0001', 'current')
                        first = TSMP_HEADER.pack(7, 5, 1, unit, tag) + snapshot[:41]
                        fresh = unit_packet(6, 11, unit, 0, provider(b'NPXS19999', 'inline'))
                        tail = unit_packet(7, 5, unit, tag, snapshot[41:])
                        records = [fresh, encode_packet(0, MANAGEMENT_NODE, TSMP, first), event]
                        if outcome == 'success':
                            records.extend((tail, event))
                        if outcome == 'cold':
                            power = encode_packet(NODE_CP, MANAGEMENT_NODE, PROTOCOL_DCMP,
                                                  bytes((2, 4, 0, 0, 0, 1, 0, unit)))
                            records.extend((power, tail))
                    peer.sendall(foreign + other_tag + b''.join(records))
                    if outcome == 'cold':
                        header, _, _, _, payload = read_packet(peer, time.monotonic() + 2)
                        self.assertEqual(header + payload, unit_packet(7, 4, unit, tag + 1, SCHEMA_QUERY))
                        fresh = struct.pack('<II', 0, 1) + provider(b'NPXS19999', 'after-boot')
                        peer.sendall(unit_packet(7, 5, unit, tag + 1, fresh))

                with ThreadPoolExecutor(max_workers=1) as workers:
                    response = workers.submit(respond)
                    rows = list(link.target_events(.1, event_viewer=True, refresh_schema=True))
                    response.result(2)
                if outcome == 'refused':
                    self.assertEqual(rows[0], dict(kind='event_query_error', source='query', query='schema',
                                                   unit=unit, request_tag=tag, result=0x2001))
                    self.assertEqual(rows[1]['kind'], 'event_viewer_notification')
                    self.assertEqual(len(rows), 2)
                elif outcome == 'success':
                    self.assertEqual([row['kind'] for row in rows], ['event_viewer_schema', 'event_viewer_schema',
                                                                    'event_viewer_notification', 'event_viewer_schema',
                                                                    'event_viewer_notification'])
                    self.assertIn('revision="queued"', rows[0]['xml'])
                    self.assertIn('revision="inline"', rows[1]['xml'])
                    self.assertEqual((rows[3]['title_id'], rows[3]['source'], rows[3]['request_tag']),
                                     ('OTHER0001', 'query', tag))
                    self.assertEqual([row['pid'] for row in rows if row['kind'] == 'event_viewer_notification'], [23, 23])
                elif outcome == 'cold':
                    self.assertEqual([row['kind'] for row in rows],
                                     ['event_viewer_schema', 'event_viewer_notification', 'target_power',
                                      'event_viewer_schema', 'event_viewer_schema'])
                    self.assertEqual([(row['request_tag'], row['title_id']) for row in rows[-2:]],
                                     [(tag, 'OTHER0001'), (tag + 1, 'NPXS19999')])
                    self.assertIn('revision="after-boot"', rows[-1]['xml'])
                else:
                    self.assertEqual([row['kind'] for row in rows], ['event_viewer_schema', 'event_viewer_notification'])

    def test_registered_monitor_key_wakes_a_quiet_cp_observer(self):
        debug, peer = socket.socketpair()
        key, terminal = socket.socketpair()
        peer.settimeout(2)
        identity = 'ab' * 16
        session = dict(hardware_id=identity, host='fixture', port=8540, unit=9)

        def wait_for_key(seconds, *, stop_fd, event_viewer):
            self.assertIsNone(seconds)
            self.assertFalse(event_viewer)
            self.assertEqual(select.select([stop_fd], [], [], 2)[0], [stop_fd])
            return ()

        with (debug, peer, key, terminal, patch('tm_network.NetworkLink') as link,
              patch('deci4p_client.connect', return_value=(nullcontext(), 'ok ' + json.dumps(session))),
              patch('deci4p_client.subscribe', return_value=debug),
              patch('tm_network.single_key_input', return_value=nullcontext()),
              patch.object(sys, 'stdin', SimpleNamespace(isatty=lambda: True, fileno=key.fileno))):
            cp = link.return_value.__enter__.return_value
            cp.unit = 9
            cp.target_events.side_effect = wait_for_key
            terminal.sendall(b'x')
            sink = Mock()
            monitor_target_session(Path('/fixture.sock'), 2, None, sink)
            cp.connect_notifications.assert_called_once_with(9, protocols=(), hardware_id=identity)
            sink.assert_not_called()
            self.assertEqual(peer.recv(1), b'')

    def test_registered_monitor_needs_a_verified_control_session_before_connecting(self):
        with (patch('deci4p_client.connect', return_value=(nullcontext(), 'ok null')),
              patch('tm_network.NetworkLink') as link, patch('deci4p_client.subscribe') as subscribe):
            with self.assertRaisesRegex(ValueError, 'requires an active debug host opened with a registered target'):
                monitor_target_session(Path('/fixture.sock'), 2, 1, Mock())
        link.assert_not_called()
        subscribe.assert_not_called()

    def test_registered_multi_monitor_key_cancels_every_cp_observer(self):
        first, first_peer = socket.socketpair()
        second, second_peer = socket.socketpair()
        key, terminal = socket.socketpair()
        first_peer.settimeout(2)
        second_peer.settimeout(2)
        paths = (Path('/first.sock'), Path('/second.sock'))
        sockets = dict(zip(paths, (first, second)))
        sessions = {path: dict(hardware_id=f'{unit:02x}' * 16, host=path.stem, port=8540, unit=unit)
                    for path, unit in zip(paths, (1, 9))}
        observers = {session['host']: Mock(unit=session['unit']) for session in sessions.values()}
        stopped = Queue()

        def wait_for_stop(seconds, *, stop_fd, event_viewer):
            self.assertEqual(select.select([stop_fd], [], [], 2)[0], [stop_fd])
            stopped.put(stop_fd)
            return ()

        for observer in observers.values():
            observer.target_events.side_effect = wait_for_stop
        with (first, first_peer, second, second_peer, key, terminal,
              patch('tm_network.NetworkLink', side_effect=lambda host, *_: nullcontext(observers[host])),
              patch('deci4p_client.connect',
                    side_effect=lambda path, *_: (nullcontext(), 'ok ' + json.dumps(sessions[path]))),
              patch('deci4p_client.subscribe', side_effect=lambda path, *_: sockets[path]),
              patch('tm_network.single_key_input', return_value=nullcontext()),
              patch.object(sys, 'stdin', SimpleNamespace(isatty=lambda: True, fileno=key.fileno))):
            terminal.sendall(b'x')
            monitor_target_sessions(paths, 2, None, Mock())
            for observer in observers.values():
                observer.target_events.assert_called_once()
            self.assertEqual(stopped.qsize(), 2)
            self.assertEqual(first_peer.recv(1), b'')
            self.assertEqual(second_peer.recv(1), b'')

    def test_registered_monitor_follows_two_owned_units_and_releases_each_observer(self):
        for callbacks in (False, True):
            with self.subTest(connection_callbacks=callbacks):
                self.check_registered_monitor_two_units(callbacks)

    def check_registered_monitor_two_units(self, callbacks):
        bindings = usb_units([('1', '1-1.2', '1-1.3'), ('9', '2-2.4', '2-2.5')])
        devices = {(product, path): SimpleNamespace(unit=unit, bus=path[0], address=path[1][-1], speed=2)
                   for unit, paths in bindings.items() for product, path in paths.items()}
        streams = {unit: USBPipe() for unit in bindings}
        first_debug, first_peer = socket.socketpair()
        second_debug, second_peer = socket.socketpair()
        first_peer.settimeout(2)
        second_peer.settimeout(2)

        def open_cp(_vendor, _product, *, device):
            incoming = Queue()

            def read(timeout):
                try:
                    return incoming.get(timeout=timeout)
                except Empty:
                    return b''

            def write(frame):
                kind, code, _, physical_unit, tag = TSMP_HEADER.unpack_from(frame, 16)
                if (kind, code) == (3, 0):
                    payload = WORD.pack(0) + setting_payload('CPID', 1, bytes([device.unit] * 16))
                elif (kind, code) == (4, 0):
                    payload = struct.pack('<II', 0, 0x100 if device.unit == 1 else 0x200)
                elif (kind, code) == (3, 6):
                    payload = struct.pack('<II', 0, device.unit * 60)
                elif frame[16 + TSMP_HEADER.size:] == WORD.pack(1) + encode_string(TARGET_NAME):
                    payload = WORD.pack(0) + setting_payload(TARGET_NAME, 2, 'Native first' if device.unit == 1 else '')
                else:
                    self.assertEqual((kind, code), (5, 0))
                    payload = WORD.pack(0) + setting_payload(TARGET_DOLCE_MODE, 0, int(device.unit == 9))
                reply = TSMP_HEADER.pack(kind, code + 1, 0, physical_unit, tag) + payload
                incoming.put(encode_packet(NODE_CP, NODE_PC, TSMP, reply))

            return SimpleNamespace(ok=True, read=read, write=write, close=lambda: None, cp_buffer=bytearray())

        def send_second_after_first_releases():
            self.assertEqual(first_peer.recv(1), b'')
            second_peer.sendall(b'{"kind":"console_output","pid":23,"text":"second"}\n')
            if callbacks:
                target = server.units[1]
                notice = bytes([2, 4, 0, 0, 0x80, 1, 0, 0])
                with target.cp_owner:
                    target.cp_stream.power_notice(0x80, 1, NODE_PC, notice)

        with (first_debug, first_peer, second_debug, second_peer,
              RelayServer(('127.0.0.1', 0), units=bindings, shared=True) as server,
              patch('tm_relay.find_usb_device', side_effect=lambda product, path: devices.get((product, path))),
              patch('tm_relay.UsbLink', side_effect=lambda *, device: streams[device.unit]) as usb,
              patch('tm_relay.ConsoleUsbLink', side_effect=open_cp)):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with (NetworkLink(*server.server_address, timeout=2) as first,
                      NetworkLink(*server.server_address, timeout=2) as second):
                    first.connect(1, 'first-owner', hardware_id='01' * 16)
                    second.connect(9, 'second-owner', hardware_id='09' * 16)
                    first.register_protocol(PROTOCOL_DBGP)
                    second.register_protocol(PROTOCOL_DBGP)
                    first_path, absent, second_path = map(Path, ('/first.sock', '/absent.sock', '/second.sock'))
                    sessions = {first_path: first.session_info(), absent: None, second_path: second.session_info()}
                    subs = {first_path: first_debug, second_path: second_debug}
                    first_peer.sendall(b'{"kind":"console_output","pid":23,"text":"first"}\n')
                    first_peer.shutdown(socket.SHUT_WR)
                    cli = ['tm_network.py', 'monitor', str(first_path), str(absent), str(second_path),
                           str(first_path), '--seconds', '.65']
                    if callbacks:
                        cli.append('--connection-callbacks')
                    with (patch('deci4p_client.connect',
                                side_effect=lambda path, *_: (nullcontext(), 'ok ' + json.dumps(sessions[path]))),
                          patch('deci4p_client.subscribe', side_effect=lambda path, *_: subs[path]) as subscribe,
                          patch.object(sys, 'argv', cli), redirect_stdout(StringIO()) as output,
                          redirect_stderr(StringIO()) as warnings, ThreadPoolExecutor(max_workers=1) as producer):
                        second_console = producer.submit(send_second_after_first_releases)
                        network_main()
                        second_console.result()
                    self.assertIn(f'Skipping monitor socket {absent}', warnings.getvalue())
                    self.assertEqual([call.args[0] for call in subscribe.call_args_list], [first_path, second_path])
                    rows = [json.loads(line) for line in output.getvalue().splitlines()]
                    for unit, identity, name, mode in ((1, '01' * 16, 'first', 1), (9, '09' * 16, 'second', 2)):
                        own = [row for row in rows if row['hardware_id'] == identity]
                        self.assertEqual({row['unit'] for row in own}, {unit})
                        owner = f'{name}-owner'
                        if callbacks:
                            base = dict(kind='target_connection_callback', source='query', unit=unit, hardware_id=identity)
                            self.assertEqual([row for row in own if row['kind'] == base['kind']], [
                                dict(base, callback='OnConnect'), dict(base, callback='OnConnected', connection_info=owner),
                            ])
                            self.assertEqual(own[:2], [dict(base, callback='OnConnect'),
                                                       dict(base, callback='OnConnected', connection_info=owner)])
                        else:
                            self.assertEqual(own[0], dict(kind='target_connection_state', source='query', unit=unit,
                                                           hardware_id=identity, connection_state='connected',
                                                           client=owner, connection_info=owner))
                        power, = [row for row in own if row['kind'] == 'target_power_state']
                        self.assertEqual((power['state'], power['subject'], power['phase'], power['source']),
                                         (0x100, 0, 1, 'query') if unit == 1 else (0x200, 0x81, 1, 'query'))
                        nickname, = [row for row in own if row['kind'] == 'target_name_state']
                        self.assertEqual((nickname['name'], nickname['source']),
                                         ('Native first', 'query') if unit == 1 else (identity, 'hardware_id'))
                        self.assertEqual([row['seconds'] for row in own if row['kind'] == 'target_expiry_time'], [unit * 60])
                        self.assertEqual([row['mode'] for row in own if row['kind'] == 'target_devkit_mode'], [mode])
                        self.assertEqual([(row['pid'], row['text']) for row in own if row['kind'] == 'console_output'],
                                         [(23, name)])
                        self.assertEqual([(row['subject'], row['phase']) for row in own if row['kind'] == 'target_power'],
                                         [(0x80, 1)] if callbacks and unit == 1 else [])
                    self.assertEqual([row['client'] for row in first.registrations()], ['first-owner'])
                    self.assertEqual([row['client'] for row in second.registrations()], ['second-owner'])
                    self.assertEqual(second_peer.recv(1), b'')
                    self.assertEqual({call.kwargs['device'].unit for call in usb.call_args_list}, {1, 9})
                    self.assertEqual(usb.call_count, 2)

                    def passive_connect(link, *args, **kwargs):
                        native_connect(link, *args, **kwargs)
                        unit = server.units[link.unit]
                        notice = bytes([2, 4, 0, 0, 0x80, 1, 0, 0])
                        with unit.cp_owner:
                            unit.cp_stream.power_notice(0x80, 1, NODE_PC, notice)

                    native_connect = NetworkLink.connect_notifications
                    with tempfile.TemporaryDirectory() as temp:
                        registry = TargetRegistry(Path(temp) / 'passive.sqlite3')
                        host, port = server.server_address
                        registry.register([dict(host=host, port=port, unit=9, hardware_id='01' * 16, name='First kit'),
                                           dict(host=host, port=port, unit=1, hardware_id='09' * 16, name='Second kit')])
                        registry.cached_name('09' * 16, name='SDK nickname')
                        argv = ['tm_network.py', '--registry', str(registry.path), 'monitor', '--seconds', '.12',
                                '--target', 'first KIT', '--target', 'SDK nickname', '--target', '01' * 16,
                                '--target', 'missing']
                        with (patch.object(sys, 'argv', argv), redirect_stdout(StringIO()) as output,
                              redirect_stderr(StringIO()) as warnings,
                              patch.object(NetworkLink, 'connect_notifications', passive_connect),
                              patch('tm_network.target_sessions') as owners):
                            network_main()
                        owners.assert_not_called()
                        self.assertEqual(warnings.getvalue(), 'Skipping invalid target: missing\n')
                        passive_rows = list(map(json.loads, output.getvalue().splitlines()))
                        self.assertEqual({(row['hardware_id'], row['unit']) for row in passive_rows},
                                         {('01' * 16, 1), ('09' * 16, 9)})
                        self.assertEqual(sorted(row['unit'] for row in passive_rows if row['kind'] == 'target_power'),
                                         [1, 9])
                        self.assertFalse(any(row['kind'] == 'target_connection_state' for row in passive_rows))
                        nickname, = [row for row in passive_rows if row['kind'] == 'target_name_state' and row['unit'] == 9]
                        self.assertEqual((nickname['name'], nickname['source']), ('SDK nickname', 'cached'))
                        self.assertEqual([row['client'] for row in first.registrations()], ['first-owner'])
                        self.assertEqual([row['client'] for row in second.registrations()], ['second-owner'])
            finally:
                server.shutdown()
                worker.join()

    def test_relay_preserves_cp_property_records_and_reply_footer(self):
        identity = bytes(range(16))
        value = encode_string('CPID') + struct.pack('<HH', len(identity), 1) + identity
        tail = bytes(16)
        reply = struct.pack('<IHHI', 0, 1, 0, len(value) + 4) + value + tail
        with RelayServer(('127.0.0.1', 0)) as server, patch(
                'tm_relay.connected_usb', return_value=True), patch('tm_relay.cp_read', return_value=reply) as read:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as client:
                    entries, footer = client.properties(['CPID'], unit=1)
                    self.assertEqual(entries, [{'name': 'CPID', 'type': 1, 'value': identity.hex()}])
                    self.assertEqual(footer, tail)
                    read.assert_called_once_with(3, 0, 1, 0, struct.pack('<I', 1) + encode_string('CPID'),
                                                 on_packet=server.cp_traffic.count)
                    samples = ((3, 6, b'', struct.pack('<II', 0x2012, 0)),
                               (7, 0, b'', struct.pack('<III', 0, 123, 987)))
                    for tag, (kind, code, request, answer) in enumerate(samples, 1):
                        read.return_value = answer
                        self.assertEqual(client.tsmp(kind, code, 1, data=request), answer)
                        read.assert_called_with(kind, code, 1, tag, request, on_packet=server.cp_traffic.count)
                    key = 'registry:/CONFIG/SYSTEM/nickname'
                    value = encode_string(key) + struct.pack('<HH', 4, 2) + b'test'
                    read.return_value = struct.pack('<IHHI', 0, 1, 0, len(value) + 4) + value
                    for at_boot, code, tag in ((False, 0, 3), (True, 2, 4)):
                        self.assertEqual(client.setting(key, at_boot=at_boot, unit=1),
                                         {'name': key, 'type': 2, 'value': 'test'})
                        read.assert_called_with(5, code, 1, tag, WORD.pack(1) + encode_string(key),
                                                on_packet=server.cp_traffic.count)
                    read.side_effect = (bytes(8), read.return_value)
                    self.assertEqual(client.settings(at_boot=True, unit=1),
                                     [{'name': key, 'type': 2, 'value': 'test'}])
                    for tag, selector in ((5, 0), (6, 0xffff)):
                        self.assertEqual(read.call_args_list[tag].args, (5, 2, 1, tag, WORD.pack(selector)))
                    read.side_effect = None

                    self.assertFalse(server.owner.locked())
            finally:
                server.shutdown()
                worker.join()

        with self.assertRaisesRegex(ValueError, 'Invalid target property extent'):
            read_properties(reply[:25])
        with self.assertRaisesRegex(ValueError, 'layout exceeds its reply'):
            read_settings_layout(struct.pack('<II', 0, 5) + b'abc')

    def test_activation_key_queries_and_formats_the_stock_cp_property(self):
        key = bytes.fromhex('01a2bc00 f0f1f2f3 00000000 ee000012 aaff0a09')

        def reply(name='ActivationKey', kind=1, value=key):
            entry = encode_string(name) + struct.pack('<HH', len(value), kind) + value
            return struct.pack('<IHHI', 0, 1, 0, len(entry) + 4) + entry

        with RelayServer(('127.0.0.1', 0)) as server, patch(
                'tm_relay.connected_usb', return_value=True), patch('tm_relay.cp_read', return_value=reply()) as read:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                host, port = server.server_address
                args = ['tm_network.py', '--port', str(port), '--timeout', '2', 'activation-key', host, '--unit', '1']
                with patch.object(sys, 'argv', args), redirect_stdout(StringIO()) as output:
                    network_main()
                self.assertEqual(json.loads(output.getvalue()), dict(
                    host=host, unit=1, activation_key_hex=key.hex(),
                    formatted_activation_key='01a2bc00-f0f1f2f3-00000000-ee000012-aaff0a09'))
                read.assert_called_once_with(3, 0, 1, 0, WORD.pack(1) + encode_string('ActivationKey'),
                                             on_packet=server.cp_traffic.count)
                with NetworkLink(host, port, timeout=2) as link:
                    for malformed, message in ((reply(value=key[:-1]), 'length'),
                                               (reply(name='CPID'), 'binary ActivationKey'),
                                               (reply(kind=2), 'binary ActivationKey')):
                        read.return_value = malformed
                        with self.assertRaisesRegex(ValueError, message):
                            link.activation_key(unit=1)
                self.assertFalse(server.owner.locked())
            finally:
                server.shutdown()
                worker.join()

    def test_activation_file_uses_the_local_cp_queue_and_restarts_after_acceptance(self):
        cp_id = bytes(range(16))
        identity = cp_id[::-1].hex()
        unit = 2
        request_data = b'synthetic activation file\x00\xff'
        expiration = 0x12345678
        calls = []
        staged_files = []
        mode = 'success'

        def exchange_cp(protocol, request, expected, *, on_packet, timeout=5):
            kind, code, flags, a, b = TSMP_HEADER.unpack_from(request)
            self.assertEqual((protocol, flags), (TSMP, 0))
            self.assertEqual(expected, TSMP_HEADER.pack(kind, code + 1, flags, a, b))
            data = request[TSMP_HEADER.size:]
            if (kind, code) == (3, 0):
                self.assertEqual(a, 1)
                self.assertEqual(data, WORD.pack(1) + encode_string('CPID'))
                value = bytes(16) if mode == 'wrong-queue' and b >= 0x80000000 else cp_id
                entry = encode_string('CPID') + struct.pack('<HH', len(value), 1) + value
                return expected + struct.pack('<IHHI', 0, 1, 0, len(entry) + 4) + entry
            if (kind, code) == (4, 0):
                return expected + struct.pack('<II', 0, 0x100)
            self.assertEqual((kind, code, b, timeout), (4, 4, 0, 60))
            self.assertGreaterEqual(a, 0x80000000)
            native_path, end = read_string(data)
            self.assertEqual(end, len(data))
            self.assertEqual(data, encode_string(native_path))
            self.assertTrue(native_path.startswith('host0:/psp2-activation-'))
            staged_file = host0 / native_path.removeprefix('host0:/')
            self.assertEqual(staged_file.read_bytes(), request_data)
            staged_files.append(staged_file)
            calls.append('apply')
            if mode == 'lost':
                raise TimeoutError('activation reply lost')
            if mode == 'refused':
                return expected + struct.pack('<II', 1, 0)
            if mode == 'malformed':
                return expected + WORD.pack(0)
            return expected + struct.pack('<II', 0, expiration)

        def power(link, selected, operation, timeout):
            self.assertEqual((selected, timeout), (unit, 2))
            self.assertEqual(link.hardware_id(selected), identity)
            calls.append(operation)
            return dict(operation=operation)

        with (tempfile.TemporaryDirectory(dir=runtime_temp_dir()) as scratch,
              RelayServer(('127.0.0.1', 0), units={unit: None}) as server,
              patch('tm_relay.connected_usb', return_value=True),
              patch('tm_relay.cp_exchange', side_effect=exchange_cp),
              patch('tm_network.execute_power', side_effect=power)):
            root = Path(scratch)
            host0 = root / 'host0'
            host0.mkdir()
            original = root / 'supplied.afv'
            original.write_bytes(request_data)
            local_cp, owner = root / 'cp.sock', root / 'debug.sock'
            host, port = server.server_address
            sessions = {identity: [dict(host=host, port=port, unit=unit, file_serving_root=str(host0))]}
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with (serve_cp_control(server, local_cp),
                      patch('tm_network.target_sessions', return_value=sessions) as owner_query,
                      redirect_stderr(StringIO())):
                    args = ['tm_network.py', '--timeout', '2', 'activate-file', str(original),
                            '--control', str(owner), '--cp-control', str(local_cp), '--restart-timeout', '2']
                    with patch.object(sys, 'argv', args), redirect_stdout(StringIO()) as output:
                        network_main()
                    owner_query.assert_called_once_with((owner,), 2, details=True)
                    self.assertEqual(json.loads(output.getvalue()), dict(
                        hardware_id=identity, unit=unit, expiration=expiration,
                        restart=[dict(operation='off'), dict(operation='on')]))
                    self.assertEqual(calls, ['apply', 'off', 'on'])
                    self.assertEqual(list(host0.iterdir()), [])
                    self.assertEqual(original.read_bytes(), request_data)

                    for mode, error, expected, retained in (
                            ('wrong-queue', 'must belong to the same DevKit', [], False),
                            ('refused', 'failed with result 0x00000001', ['apply'], False),
                            ('lost', 'staged file remains.*reply lost', ['apply'], True),
                            ('malformed', 'staged file remains.*Invalid activation completion', ['apply'], True)):
                        with self.subTest(mode=mode):
                            calls.clear()
                            with self.assertRaisesRegex(ValueError, error):
                                activate_file(original, owner, local_cp, 2, 2)
                            self.assertEqual(calls, expected)
                            self.assertEqual(list(host0.iterdir()), [staged_files[-1].parent] if retained else [])
                            if retained:
                                staged_files[-1].unlink()
                                staged_files[-1].parent.rmdir()
                    with NetworkLink(host, port, timeout=2) as link:
                        self.assertEqual(link.tsmp(4, 4, unit, data=encode_string('host0:/file.afv')), WORD.pack(1))
                    self.assertEqual(calls, ['apply'])
            finally:
                server.shutdown()
                worker.join()

    def test_cp_only_unit_can_be_discovered_and_powered_on_before_selection(self):
        started = bytes.fromhex('02 04 00 00 00 00 00 00')
        completed = bytes.fromhex('02 04 00 00 00 01 00 00')
        progress = bytes.fromhex('02 04 00 00 00 02 00 0a')
        for shared in (False, True):
            with self.subTest(shared=shared):
                cp_in = Queue()
                release = threading.Event()
                requests = []

                def read(timeout):
                    try:
                        return cp_in.get(timeout=timeout)
                    except Empty:
                        return b''

                def write(frame):
                    payload = frame[16:]
                    kind, code, _, tag, unit = TSMP_HEADER.unpack_from(payload)
                    requests.append((kind, code, tag, unit, payload[TSMP_HEADER.size:]))
                    reply = WORD.pack(0) if code == 2 else struct.pack('<II', 0, 0x100)
                    data = TSMP_HEADER.pack(kind, code + 1, 0, tag, unit) + reply
                    cp_in.put(encode_packet(NODE_CP, 0, TSMP, data))
                    if code == 2:
                        cp_in.put(encode_packet(NODE_CP, 0, PROTOCOL_DCMP, started))

                cp = SimpleNamespace(ok=True, read=read, write=write, close=release.set)
                journal = StringIO()
                with RelayServer(('127.0.0.1', 0), shared=shared, events=journal) as server, patch(
                        'tm_relay.connected_usb', return_value=False), patch(
                        'tm_relay.find_usb_device', return_value=object()) as find, patch(
                        'tm_relay.cp_read', return_value=struct.pack('<II', 0, 0)), patch(
                        'tm_relay.ConsoleUsbLink', return_value=cp) as open_cp, patch.object(server, 'service_actions'):
                    worker = threading.Thread(target=server.serve_forever)
                    worker.start()
                    try:
                        with NetworkLink(*server.server_address, timeout=2) as client, \
                                NetworkLink(*server.server_address, timeout=2) as observer:
                            self.assertEqual(client.units(), [1])
                            self.assertEqual(client.power_state(1), 0)
                            client.power_on(1)
                            self.assertIsNone(client.unit)
                            self.assertEqual(observer.power_state(1), 0x100)
                            cp_in.put(encode_packet(NODE_CP, 0, PROTOCOL_DCMP, progress))
                            cp_in.put(encode_packet(NODE_CP, 0, PROTOCOL_DCMP, completed))
                            with closing(client.notifications(2)) as notices:
                                self.assertEqual(next(notices), (NODE_CP, 0, PROTOCOL_DCMP, started))
                                self.assertEqual(next(notices), (NODE_CP, 0, PROTOCOL_DCMP, completed))
                            self.assertEqual(list(observer.notifications(.05)), [])
                            self.assertTrue(release.wait(2))
                        events = [json.loads(line) for line in journal.getvalue().splitlines()]
                        samples = [row for row in events if row.get('kind') == 'target_power_progress'
                                   and row['phase'] == 2]
                        self.assertEqual([(row['unit'], row['percent']) for row in samples], [(1, 10)])
                        find.assert_called_once_with(CP_USB_PRODUCT)
                        open_cp.assert_called_once()
                        self.assertEqual(requests, [(4, 2, 0, 0, WORD.pack(0x100)), (4, 0, 1, 0, b'')])
                    finally:
                        server.shutdown()
                        worker.join()

    def test_cp_power_progress_only_reaches_connected_peers_on_the_source_unit(self):
        # Retained CP DCMP boot notices from the 3.65 title-lifecycle run.
        bodies = [bytes.fromhex(row) for row in ('02040000 0002000a', '02040000 0002001d',
                                                '02040000 00020032', '02040000 00020063')]
        frames = [encode_packet(NODE_CP, 0, PROTOCOL_DCMP, body) for body in bodies]
        with (RelayServer(('127.0.0.1', 0), shared=True, units={1: None, 9: None}) as server,
              patch('tm_relay.RelayUnit.open_direct', side_effect=OSError('Vita USB is absent')),
              patch('tm_relay.connected_usb', return_value=False),
              patch('tm_relay.find_usb_device', return_value=SimpleNamespace(bus=1, address=24)),
              patch('tm_relay.CpStream.start')):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with (NetworkLink(*server.server_address, timeout=2) as initiator,
                      NetworkLink(*server.server_address, timeout=2) as selected_observer,
                      NetworkLink(*server.server_address, timeout=2) as other_unit,
                      NetworkLink(*server.server_address, timeout=2) as selected_only,
                      NetworkLink(*server.server_address, timeout=2) as unselected):
                    initiator.connect_notifications(1, protocols=())
                    selected_observer.connect_notifications(1, protocols=())
                    other_unit.connect_notifications(9, protocols=())
                    self.assertEqual(selected_only.tsmp(2, 0, 1), WORD.pack(0))
                    unit = server.units[1]
                    with unit.cp_owner:
                        unit.cp_stream.buffer = bytearray(b''.join(frames))
                        self.assertEqual(list(unit.cp_stream.available()), [])
                    for client in (initiator, selected_observer):
                        for expected in frames:
                            header, _, _, _, payload = read_packet(client.socket, time.monotonic() + 2)
                            self.assertEqual(header + payload, expected)
                    for client in (other_unit, selected_only, unselected):
                        self.assertEqual(list(client.notifications(.05)), [])
                    self.assertTrue(all(not client.registered_protocols for client in
                                        (initiator, selected_observer, other_unit)))
            finally:
                server.shutdown()
                worker.join()

    def test_cp_power_progress_reaches_the_connected_exclusive_owner(self):
        physical = USBPipe()
        frame = encode_packet(NODE_CP, 0, PROTOCOL_DCMP, bytes.fromhex('02040000 00020032'))
        with (RelayServer(('127.0.0.1', 0)) as server,
              patch('tm_relay.RelayUnit.open_direct', return_value=physical)):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as client:
                    unit = server.units[1]
                    client.connect_notifications(1, protocols=())
                    with unit.cp_owner:
                        unit.cp_stream.buffer = bytearray(frame)
                        self.assertEqual(list(unit.cp_stream.available()), [])
                    header, _, _, _, payload = read_packet(client.socket, time.monotonic() + 2)
                    self.assertEqual(header + payload, frame)
                self.assertIsNone(unit.exclusive_client)
            finally:
                server.shutdown()
                worker.join()

    def test_cp_finishes_shutdown_after_the_power_client_disconnects(self):
        pending = Queue()
        peer_closed = threading.Event()
        disconnected = threading.Event()
        released = threading.Event()

        def read(timeout):
            try:
                return pending.get(timeout=timeout)
            except Empty:
                return b''

        def write(packet):
            _, source, target, protocol, _ = struct.unpack_from('<IHHII', packet)
            data = packet[16:]
            self.assertEqual(source, NODE_PC)
            if protocol == TSMP:
                self.assertEqual(target, NODE_CP)
                kind, code, flags, tag, unit = TSMP_HEADER.unpack_from(data)
                self.assertEqual((kind, code, flags, unit, data[TSMP_HEADER.size:]),
                                 (4, 2, 0, 0, WORD.pack(POWER_CODES['off'])))
                accepted = TSMP_HEADER.pack(4, 3, 0, tag, 0) + WORD.pack(0)
                pending.put(encode_packet(NODE_CP, 0, TSMP, accepted))
            else:
                self.assertEqual((protocol, target, data),
                                 (PROTOCOL_DCMP, NODE_VITA_SDIO, bytes.fromhex('00 06 00 00 03 01 00 00')))
                disconnected.set()
                pending.put(encode_packet(NODE_CP, 0, PROTOCOL_DCMP, bytes.fromhex('02 04 00 00 80 01 00 00')))

        cp = SimpleNamespace(ok=True, read=read, write=write, close=released.set)
        with RelayServer(('127.0.0.1', 0)) as server, patch('tm_relay.ConsoleUsbLink', return_value=cp):
            forget_power = server.cp_stream.forget_power

            def detach(client):
                forget_power(client)
                peer_closed.set()

            server.cp_stream.forget_power = detach
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as link:
                    link.power_control(POWER_CODES['off'], 1)
                self.assertTrue(peer_closed.wait(2))
                pending.put(encode_packet(NODE_CP, 0, PROTOCOL_DCMP, bytes.fromhex('02 04 00 00 8f 00 00 01')))
                self.assertTrue(disconnected.wait(2))
                self.assertTrue(released.wait(2))
            finally:
                server.shutdown()
                worker.join()

    def test_power_link_loss_leaves_no_explicit_release_to_send(self):
        usb = USBPipe()
        with RelayServer(('127.0.0.1', 0), shared=True) as server, patch(
                'tm_relay.UsbLink', return_value=usb), patch(
                'tm_relay.ConsoleUsbLink', return_value=SimpleNamespace(ok=False)):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as link:
                    link.connect(1, 'power-loss')
                    usb.target.shutdown(socket.SHUT_RDWR)
                    link.socket.settimeout(2)
                    self.assertEqual(link.socket.recv(1), b'')
                self.assertEqual(link.socket.fileno(), -1)
            finally:
                server.shutdown()
                worker.join()

    def test_cp_notification_session_survives_loss_of_the_vita_usb_link(self):
        physical = USBPipe()
        with RelayServer(('127.0.0.1', 0), shared=True) as server, patch(
                'tm_relay.UsbLink', side_effect=(RuntimeError('Vita USB is absent'), physical)), patch(
                'tm_relay.connected_usb', return_value=False), patch(
                'tm_relay.find_usb_device', return_value=SimpleNamespace(bus=1, address=24)), patch(
                'tm_relay.ConsoleUsbLink', return_value=SimpleNamespace(ok=False)):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as observer:
                    observer.connect_notifications(1, 'Event Viewer', protocols=())
                    self.assertEqual(observer.routes, {})
                    self.assertFalse(server.owner.locked())
                    with NetworkLink(*server.server_address, timeout=2) as debugger:
                        debugger.connect(1, 'debugger')
                        self.assertEqual(debugger.routes[PROTOCOL_LOADP][0], NODE_VITA_USB)
                        physical.target.shutdown(socket.SHUT_RDWR)
                        debugger.socket.settimeout(2)
                        self.assertEqual(debugger.socket.recv(1), b'')
                    self.assertEqual(observer.units(), [1])
                    observer.update_routes()
                    self.assertEqual(observer.routes, {})
                    self.assertFalse(server.owner.locked())
            finally:
                physical.close()
                server.shutdown()
                worker.join()

    def test_relay_keeps_native_settings_layout_fragments_and_network_client_joins_them(self):
        xml = b'\xef\xbb\xbf<registry>' + b' ' * 78_438 + b'</registry>'
        body = struct.pack('<II', 0, len(xml)) + xml
        split = 0x11000 - 16 - TSMP_HEADER.size

        def cp_reply(_protocol, request, *, on_packet):
            _, _, _, unit, tag = TSMP_HEADER.unpack(request)
            yield TSMP_HEADER.pack(5, 9, 0, unit + 1, tag) + bytes(8)
            yield TSMP_HEADER.pack(5, 9, 0, unit, tag + 1) + bytes(8)
            yield TSMP_HEADER.pack(5, 9, 1, unit, tag) + body[:split]
            yield TSMP_HEADER.pack(5, 9, 0, unit, tag) + body[split:]

        with RelayServer(('127.0.0.1', 0)) as server, patch(
                'tm_relay.cp_replies', side_effect=cp_reply) as reply:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as client:
                    self.assertEqual(client.settings_layout(1), xml)
                    reply.assert_called_once_with(TSMP, TSMP_HEADER.pack(5, 8, 0, 1, 0),
                                                  on_packet=server.cp_traffic.count)
                    client.sendall(unit_packet(5, 8, 1, 41))
                    for more, chunk in ((1, body[:split]), (0, body[split:])):
                        header, _, node, protocol, payload = read_packet(client.socket, time.monotonic() + 2)
                        self.assertEqual((node, protocol), (MANAGEMENT_NODE, TSMP))
                        self.assertEqual(payload, TSMP_HEADER.pack(5, 9, more, 1, 41) + chunk)
                    self.assertFalse(server.owner.locked())
            finally:
                server.shutdown()
                worker.join()

    def test_relay_preserves_every_fragment_of_an_event_schema_reply(self):
        xml = b'<root>' + b' ' * 78_438 + b'</root>'
        padded = xml + bytes(-len(xml) % 4)
        body = struct.pack('<IIII12sI', 0, 1, 24 + len(padded), 10, b'NPXS19999\0', len(xml)) + padded
        split = 0x11000 - 16 - TSMP_HEADER.size
        query = struct.pack('<QQ', 10, 0)

        def cp_reply(_protocol, request, *, on_packet):
            _, _, _, unit, tag = TSMP_HEADER.unpack_from(request)
            yield TSMP_HEADER.pack(7, 5, 0, unit + 1, tag) + bytes(8)
            yield TSMP_HEADER.pack(7, 5, 1, unit, tag) + body[:split]
            yield TSMP_HEADER.pack(7, 5, 0, unit, tag + 1) + bytes(8)
            yield TSMP_HEADER.pack(7, 5, 0, unit, tag) + body[split:]

        with RelayServer(('127.0.0.1', 0)) as server, patch(
                'tm_relay.cp_replies', side_effect=cp_reply) as reply, patch(
                'tm_relay.cp_read', return_value=body[split:]):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as client:
                    self.assertEqual(client.tsmp(7, 4, 1, data=query), body)
                    reply.assert_called_once_with(TSMP, TSMP_HEADER.pack(7, 4, 0, 1, 0) + query,
                                                  on_packet=server.cp_traffic.count)
                    client.sendall(unit_packet(7, 4, 1, 41, query))
                    for more, chunk in ((1, body[:split]), (0, body[split:])):
                        _, _, node, protocol, payload = read_packet(client.socket, time.monotonic() + 2)
                        self.assertEqual((node, protocol), (MANAGEMENT_NODE, TSMP))
                        self.assertEqual(payload, TSMP_HEADER.pack(7, 5, more, 1, 41) + chunk)
            finally:
                server.shutdown()
                worker.join()

    def test_managed_cp_cancellation_preserves_inflight_reply_and_other_client(self):
        entered, resume = threading.Event(), threading.Event()
        events = StringIO()
        body = struct.pack('<II', 0, 4) + b'<r/>'
        key = 'test-setting'
        property_reply = bytes(4) + struct.pack('<HH', 1, 0) + setting_payload(key, 0, 23)[4:]
        calls = []

        def cp_reply(_protocol, request, *, on_packet):
            kind, code, _, unit, tag = TSMP_HEADER.unpack_from(request)
            calls.append((kind, code))
            self.assertEqual((kind, code), (5, 8))
            entered.set()
            if not resume.wait(3):
                raise TimeoutError('Test did not release the CP reply')
            yield TSMP_HEADER.pack(5, 9, 1, unit, tag) + body[:9]
            yield TSMP_HEADER.pack(5, 9, 0, unit, tag) + body[9:]

        def cp_property(kind, code, unit, tag, data, *, on_packet):
            calls.append((kind, code))
            return property_reply

        with tempfile.TemporaryDirectory(prefix='cp-') as scratch, RelayServer(('127.0.0.1', 0), events) as server, patch(
                'tm_relay.cp_replies', side_effect=cp_reply), patch('tm_relay.cp_read', side_effect=cp_property):
            path = Path(scratch) / 'cp.sock'
            with serve_cp_control(server, path), ThreadPoolExecutor(max_workers=2) as workers:
                def control(action, **fields):
                    return cp_control_request(path, 2, action=action, **fields)

                self.assertEqual(control('busy'), dict(unit=1, busy=False, queue='cp'))

                def await_state(identifier, ready):
                    until = time.monotonic() + 2
                    while time.monotonic() < until:
                        state = control('status', id=identifier, frames=True)
                        if ready(state):
                            return state
                        time.sleep(.01)
                    self.fail('The CP job did not reach its expected state')

                active = workers.submit(CpControlLink(path, 'first', 3).settings_layout)
                try:
                    self.assertTrue(entered.wait(2))
                    self.assertTrue(control('busy')['busy'])
                    owner = control('commands')['active']['id']
                    drop = control('submit', client='first', kind=5, code=4, unit=1,
                                   data=setting_payload(key, 0, 56).hex())['id']
                    other = workers.submit(CpControlLink(path, 'other', 3).setting, key)
                    limit = time.monotonic() + 2
                    while len(control('commands')['queued']) < 2:
                        self.assertLess(time.monotonic(), limit)
                        time.sleep(.01)
                    self.assertEqual(control('cancel-client', client='first')['cancelled'], [owner, drop])
                    with self.assertRaisesRegex(ValueError, '0x80040280'):
                        active.result(2)
                    self.assertTrue(control('status', id=owner)['target_pending'])
                    self.assertTrue(control('busy')['busy'])
                    self.assertFalse(control('status', id=drop)['sent'])
                    self.assertFalse(other.done())
                finally:
                    resume.set()
                report = await_state(owner, lambda row: not row['target_pending'])
                parts = [bytes.fromhex(frame)[16:] for frame in report['frames']]
                self.assertEqual(settings_layout_packets(parts, 1, report['tag']), parts)
                self.assertEqual(read_settings_layout(b''.join(part[TSMP_HEADER.size:] for part in parts)), b'<r/>')
                self.assertEqual(report['host_result'], 0x80040280)
                self.assertFalse(report['success'])
                self.assertTrue(report['target_result']['success'])
                self.assertEqual(other.result(2), dict(name=key, type=0, value=23))
                self.assertEqual(calls, [(5, 8), (5, 0)])
                self.assertFalse(control('busy')['busy'])
                rows = [json.loads(line) for line in events.getvalue().splitlines()]
                changes = [(row['kind'], row['queue'], row['unit']) for row in rows
                           if row['kind'] in ('target_busy', 'target_idle')]
                self.assertEqual(changes, [('target_busy', 'cp', 1), ('target_idle', 'cp', 1)])

    def test_managed_cp_removes_a_request_waiting_for_the_physical_lock(self):
        with tempfile.TemporaryDirectory(prefix='cp-') as scratch, RelayServer(('127.0.0.1', 0)) as server, patch(
                'tm_relay.cp_read', return_value=bytes(12)) as read, patch(
                'tm_relay.cp_exchange', return_value=PMEP_HEADER.pack(1, 0x80000001, 0) + bytes(24)):
            path = Path(scratch) / 'cp.sock'
            with serve_cp_control(server, path):
                def control(action, **fields):
                    return cp_control_request(path, 2, action=action, **fields)

                with server.cp_owner:
                    queued = control('submit', client='first', kind=7, code=0, unit=1)['id']
                    kept = control('submit', client='second', protocol=PMEP, selector=0)['id']
                    self.assertIsNone(control('commands')['active'])
                    self.assertEqual(control('cancel-current')['cancelled'], [])
                    self.assertEqual(control('cancel-client', client='first')['cancelled'], [queued])
                deadline = time.monotonic() + 2
                while not (report := control('status', id=kept))['done']:
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(.01)
                self.assertTrue(report['success'])
                self.assertFalse(control('status', id=queued)['sent'])
                read.assert_not_called()

    def test_settings_layout_checks_the_declared_extent_before_waiting_for_another_frame(self):
        first = TSMP_HEADER.pack(5, 9, 1, 1, 0) + struct.pack('<II', 0, 4)
        last = TSMP_HEADER.pack(5, 9, 0, 1, 0)
        with self.assertRaisesRegex(ValueError, 'Truncated target settings layout body'):
            settings_layout_packets([first + b'a', last + b'bc'], 1, 0)
        with self.assertRaisesRegex(ValueError, 'layout exceeds its declared extent'):
            settings_layout_packets([first + b'abcde'], 1, 0)
        with self.assertRaisesRegex(ValueError, 'Truncated target settings layout header'):
            settings_layout_packets([last + WORD.pack(0)], 1, 0)

    def test_native_network_queries_wait_for_dbgp_route_and_decode_the_replies(self):
        link = USBPipe()
        registration = struct.pack('<BBHIIIH2xB3x', 2, 1, 0, PROTOCOL_DBGP,
                                   0x1001601, 0x1000300, NODE_VITA_USB, 1)
        interface = bytearray(260)
        struct.pack_into('<16s16sII', interface, 0, b'lo0', b'', 1, 0)
        interface[40:56] = bytes.fromhex('0100007f0000000000000000000000ff')
        struct.pack_into('<II', interface, 88, 1500, 1600)
        struct.pack_into('<8I', interface, 96, 1024, 8, 100, 1, 20, 1, 2, 9)
        struct.pack_into('<8I', interface, 128, 1200, 10, 0, 0, 0, 0, 3, 4)
        emulation = bytearray(512)
        struct.pack_into('<4HI', emulation, 0, 1, 0, 1, 0, 0x400)
        struct.pack_into('<H', emulation, 16 + 6, 50)
        struct.pack_into('<H', emulation, 240 + 32, 5)
        struct.pack_into('<I', emulation, 464, 99)
        emulation[12:16] = b'abcd'
        emulation[16 + 160] = 0xa5
        emulation[240 + 160] = 0x5a
        emulation[-1] = 0x7f
        preset = bytearray(emulation)
        struct.pack_into('<H', preset, 2, 4)
        exchanges = (
            (0, b'', struct.pack('<4I', 1000, 1200, 8, 3)),
            (6, b'', bytes.fromhex('010200c0020200c0')),
            (4, struct.pack('<I', 1), struct.pack('<II', 1, 260) + interface),
            (8, struct.pack('<II', 3, 0), struct.pack('<II', 3, 512) + emulation),
            (0x0a, struct.pack('<III', 3, 0, 512) + emulation, b''),
            (8, struct.pack('<II', 3, 4), struct.pack('<II', 3, 512) + preset),
            (0x0a, struct.pack('<III', 3, 4, 512) + bytes(512), b''),
        )

        def target():
            for code in (1, 0):
                _, source, destination, protocol, payload = read_packet(link.target, time.monotonic() + 2)
                self.assertEqual((source, destination, protocol), (NODE_PC, NODE_VITA_USB, PROTOCOL_DCMP))
                self.assertEqual(payload, bytes((0, code, 0, 0)))
            announcement = encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DCMP, registration)
            link.target.sendall(announcement * 2)
            _, source, destination, protocol, payload = read_packet(link.target, time.monotonic() + 2)
            self.assertEqual((source, destination, protocol), (NODE_PC, NODE_VITA_USB, PROTOCOL_DCMP))
            self.assertEqual(payload, struct.pack('<BBHI', 0, 4, 0, PROTOCOL_DBGP))
            for code, request, body in exchanges:
                _, source, destination, protocol, payload = read_packet(link.target, time.monotonic() + 2)
                self.assertEqual((source, destination, protocol), (NODE_PC, NODE_VITA_USB, PROTOCOL_DBGP))
                self.assertEqual(payload, bytes((0, 0x70, code, 0)) + request)
                reply = bytes((1, 0x70, code + 1, 0)) + bytes(8) + body
                link.target.sendall(encode_packet(NODE_VITA_USB, NODE_PC, PROTOCOL_DBGP, reply))

        with RelayServer(('127.0.0.1', 0)) as server, patch(
                'tm_relay.connected_usb', return_value=True), patch(
                'tm_relay.UsbLink', return_value=link), ThreadPoolExecutor(max_workers=1) as pool:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            simulated = pool.submit(target)
            try:
                with NetworkLink(*server.server_address, timeout=2) as client:
                    client.connect(1)
                    diagnostics = client.open_network_diagnostics()
                    self.assertEqual(diagnostics.system(),
                                     dict(minimum_free_memory_bytes=1000, free_memory_bytes=1200,
                                          packet_count=8, qos_packet_count=3))
                    self.assertEqual(diagnostics.resolver(),
                                     dict(primary_dns='192.0.2.1', secondary_dns='192.0.2.2'))
                    info = diagnostics.interface('lo0')
                    self.assertEqual(info['addresses'][0]['address'], '127.0.0.1')
                    self.assertEqual(info['maximum_mtu'], 1600)
                    self.assertEqual((info['driver_tx']['errors'], info['driver_tx']['drops']), (2, 9))
                    self.assertEqual((info['driver_rx']['errors'], info['driver_rx']['drops']), (4, 3))
                    native = diagnostics.emulation_parameters('wlan0', 0)
                    self.assertEqual(native, bytes(emulation))
                    config = emulation_report('wlan0', native)
                    self.assertEqual((config['seed'], config['send']['delay_ms']), (99, 50))
                    self.assertEqual(config['receive']['policy_flags'][0], 5)
                    with self.assertRaisesRegex(ValueError, 'exactly 512'):
                        diagnostics.set_emulation('wlan0', native[:-1])
                    diagnostics.set_emulation('wlan0', native)
                    self.assertEqual(diagnostics.emulation('wlan0', 4)['option'], 4)
                    diagnostics.set_emulation('wlan0', preset=4)
                simulated.result(timeout=2)
                self.assertFalse(server.owner.locked())
            finally:
                server.shutdown()
                worker.join()

    def test_sdk_cp_version_can_use_the_board_selector_zero(self):
        request = PMEP_HEADER.pack(0, 7, 0)
        prefix = PMEP_HEADER.pack(1, 7, 0)
        reply = prefix + struct.pack('<6I', 0, 0x1000700, 0x1030001, 4, 0x1000002, 0)

        def cp_reply(_protocol, data, _expected, *, on_packet):
            on_packet(True, 16 + len(data))
            on_packet(False, 16 + len(reply))
            return reply

        with RelayServer(('127.0.0.1', 0)) as server, patch(
                'tm_relay.cp_exchange', side_effect=cp_reply) as read, patch(
                'tm_relay.find_usb_device', side_effect=lambda product: (
                    SimpleNamespace(speed=2) if product == CP_USB_PRODUCT else None)):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with NetworkLink(*server.server_address, timeout=2) as client:
                    actual = client.exchange(encode_packet(0, NODE_CP, PMEP, request),
                                             PMEP, lambda data: data.startswith(prefix), False)
                    self.assertEqual(actual, reply)
                    read.assert_called_once_with(PMEP, request, prefix, on_packet=server.cp_traffic.count)
                    info = client.usb_info(1)
                    self.assertEqual(info['cp']['speed_mbps'], 12)
                    self.assertEqual((info['cp']['received_packets'], info['cp']['received_bytes']), (1, 16 + len(reply)))
                    self.assertEqual((info['cp']['transmitted_packets'], info['cp']['transmitted_bytes']), (1, 16 + len(request)))
                    self.assertEqual(info['direct']['flags'], USB_NO_DEVICE)
                    self.assertIsNone(info['direct']['speed_mbps'])
            finally:
                server.shutdown()
                worker.join()

    def test_battery_cli_accepts_only_stock_writable_fields_and_ranges(self):
        self.assertEqual(battery_setting('BATTERY_RM=2212'), (2, 2212))
        self.assertEqual(battery_setting('BATTERY_SOC=0'), (8, 0))
        self.assertEqual(battery_setting('BATTERY_SOC=100'), (8, 100))
        for setting in ('BATTERY_TEMP=2982', 'BATTERY_VOLT=4000', 'BATTERY_FCC=2212', 'BATTERY_AI=0',
                        'BATTERY_TTE=0', 'BATTERY_INTTEMP=3000', 'BATTERY_SOH=100', 'BATTERY_RM=-1',
                        'BATTERY_RM=2213', 'BATTERY_SOC=101'):
            with self.subTest(setting=setting), self.assertRaises(argparse.ArgumentTypeError):
                battery_setting(setting)

    def test_battery_writes_pairs_in_caller_order_then_reads_back_the_same_fields(self):
        frames = []

        def exchange(protocol, request, expected):
            self.assertEqual(protocol, BATTERY)
            frames.append(request)
            response = b'' if len(frames) == 1 else struct.pack('<IIIII', 2, 8, 99, 2, 2211)
            return expected + WORD.pack(0) + response

        self.assertEqual(Monitor(selector=5, exchange=exchange).set_values({8: 99, 2: 2211}), {8: 99, 2: 2211})
        self.assertEqual(frames, [struct.pack('<8I', 6, 5, 0, 2, 8, 99, 2, 2211),
                                  struct.pack('<6I', 4, 5, 1, 2, 8, 2)])

    def test_sequenced_battery_callbacks_keep_stock_sequence_word(self):
        packets = []

        def exchange(protocol, request, expected):
            packets.append((protocol, request))
            command, _, _ = struct.unpack('<III', request)
            if command == 2:
                return expected + struct.pack('<IIH', 0, 1, 250)
            return expected + WORD.pack(8)

        monitor = Monitor(selector=1, exchange=exchange)
        monitor.sequence = 0xffffffff
        channels = [dict(id=0, name='VIN', unit='mA', scale=.5)]
        with patch.object(monitor, 'config', return_value=dict(channels=channels)):
            power, voltage = list(monitor.channel_events(.25, 1, show_voltage=True))
        self.assertEqual(packets, [(BATTERY, struct.pack('<III', 2, 1, 0xffffffff)),
                                   (BATTERY, struct.pack('<III', 18, 1, 0))])
        self.assertEqual((power['kind'], power['sequence'], power['result']), ('power_data', 0xffffffff, 0))
        self.assertEqual(power['readings'][0]['value'], 125)
        self.assertEqual((voltage['kind'], voltage['sequence'], voltage['result'], voltage['readings']),
                         ('voltage_data', 0, 8, []))

    def test_sdk_battery_queries_keep_client_tags_on_a_shared_cp(self):
        wire_tags = iter((0x82, 0x83))
        requests = []

        def replies(protocol, payload):
            self.assertEqual(protocol, BATTERY)
            command, selector, tag, count, key = struct.unpack('<5I', payload)
            self.assertEqual((command, selector, count, key), (4, 1, 1, 8))
            requests.append(tag)
            yield struct.pack('<7I', 5, selector, tag - 1, 0, 1, key, 0)
            yield struct.pack('<7I', 5, selector, tag, 0, 1, key, tag & 0x7f)

        with RelayServer(('127.0.0.1', 0)) as server:
            server.cp_stream.link = object()
            server.cp_stream.next_tag = lambda: next(wire_tags)
            server.cp_stream.replies = replies
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                for expected in (2, 3):
                    with NetworkLink(*server.server_address, timeout=2) as client:
                        monitor = Monitor(exchange=client.cp_exchange)
                        self.assertEqual(monitor.battery([8]), {8: expected})
                        self.assertFalse(client.connected)
                self.assertEqual(requests, [0x82, 0x83])
            finally:
                server.shutdown()
                worker.join()

    def test_registry_host_exec_setting_persists_lazily_on_v2_databases(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'targets.sqlite3'
            registry = TargetRegistry(path)
            self.assertFalse(registry.host_exec_enabled())
            self.assertFalse(path.exists())

            # Populate a normal v2 database without server_settings table first.
            registry.register([dict(hardware_id='a' * 32, name='Kit', host='127.0.0.1', port=8540, unit=1)])
            events_before = registry.events()
            self.assertFalse(registry.host_exec_enabled())

            # Lazily creates server_settings while preserving schema version 2 and events.
            self.assertTrue(registry.set_host_exec_enabled(True))
            self.assertTrue(TargetRegistry(path).host_exec_enabled())
            self.assertEqual(registry.events(), events_before)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0], 2)
                row = db.execute("SELECT value FROM server_settings WHERE key = 'EnableHostExec'").fetchone()
                self.assertEqual(row, ('1',))

            self.assertFalse(registry.set_host_exec_enabled(False))
            self.assertFalse(TargetRegistry(path).host_exec_enabled())
            for invalid in (1, 0, 'true', None):
                with self.assertRaises(ValueError):
                    registry.set_host_exec_enabled(invalid)

    def test_cp_control_host_exec_persists_and_tm_network_cli_routes(self):
        with tempfile.TemporaryDirectory(prefix='tm-hexec-') as scratch:
            root = Path(scratch).resolve()
            registry_path = root / 'targets.sqlite3'
            mem_control = root / 'mem.sock'
            persisted_control = root / 'persisted.sock'

            # In-memory default False when registry=None, clean rejection of non-boolean values.
            with RelayServer(('127.0.0.1', 0)) as relay, serve_cp_control(relay, mem_control):
                self.assertEqual(cp_control_request(mem_control, 2, action='host-exec'), dict(enabled=False))
                self.assertEqual(cp_control_request(mem_control, 2, action='host-exec', enabled=True),
                                 dict(enabled=True))
                self.assertEqual(cp_control_request(mem_control, 2, action='host-exec'), dict(enabled=True))
                for bad in (1, 0, 'enable', None):
                    with self.assertRaisesRegex(ValueError, 'boolean'):
                        cp_control_request(mem_control, 2, action='host-exec', enabled=bad)
                self.assertEqual(cp_control_request(mem_control, 2, action='host-exec'), dict(enabled=True))

            # Registry-backed relay persists across restarts and works with tm_network.py CLI subcommands.
            with RelayServer(('127.0.0.1', 0), registry=registry_path) as relay, \
                    serve_cp_control(relay, persisted_control):
                for argv, expected in (
                    (['tm_network.py', 'host-exec-enabled', '--socket', str(persisted_control)], False),
                    (['tm_network.py', 'enable-host-exec', '--socket', str(persisted_control), 'enable'], True),
                    (['tm_network.py', 'host-exec', '--socket', str(persisted_control)], True),
                    (['tm_network.py', '--registry', str(registry_path), 'host-exec-enabled'], True),
                    (['tm_network.py', '--registry', str(registry_path), 'enable-host-exec', 'disable'], False),
                    (['tm_network.py', 'host-exec-enabled', '--socket', str(persisted_control)], False),
                    (['tm_network.py', 'host-exec', '--socket', str(persisted_control), 'ENABLE'], True),
                ):
                    with self.subTest(argv=argv), patch.object(sys, 'argv', argv), \
                            redirect_stdout(StringIO()) as out:
                        network_main()
                    self.assertEqual(json.loads(out.getvalue()), dict(enabled=expected))

            # Re-opening a new RelayServer against the same registry sees persisted True.
            with RelayServer(('127.0.0.1', 0), registry=registry_path) as reopened, \
                    serve_cp_control(reopened, persisted_control):
                self.assertEqual(cp_control_request(persisted_control, 2, action='host-exec'), dict(enabled=True))

    def test_shared_relay_routes_tmcp_exclusively_over_cp_sdio(self):
        from tmcp_host_exec import PROTOCOL_TMCP

        direct = USBPipe()
        to_cp, from_cp = Queue(), Queue()
        closed = threading.Event()

        def cp_read(timeout):
            try:
                return from_cp.get(timeout=timeout)
            except Empty:
                return b''

        def from_sdio(payload, protocol=PROTOCOL_DCMP):
            from_cp.put(encode_packet(NODE_VITA_SDIO, NODE_PC, protocol, payload))

        def sdio_dcmp(command, data=b''):
            return encode_packet(NODE_PC, NODE_VITA_SDIO, PROTOCOL_DCMP, bytes((0, command, 0, 0)) + data)

        cp = SimpleNamespace(ok=True, read=cp_read, write=to_cp.put, close=closed.set)
        with (RelayServer(('127.0.0.1', 0), shared=True) as server,
              patch('tm_relay.connected_usb', return_value=True),
              patch('tm_relay.UsbLink', return_value=direct),
              patch('tm_relay.ConsoleUsbLink', return_value=cp)):
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with (NetworkLink(*server.server_address, timeout=2) as owner,
                      NetworkLink(*server.server_address, timeout=2) as bystander):
                    owner.connect(1, 'tmcp-owner')
                    bystander.connect(1, 'tmcp-bystander')
                    owner.register_protocol(PROTOCOL_TMCP)
                    self.assertEqual(to_cp.get(timeout=2), sdio_dcmp(0))

                    # Vita announces 0x2E000 on NODE_VITA_SDIO -> relay opens with DCMP 0/4 and advertises route.
                    from_sdio(struct.pack('<BBHIIIH2xB3x', 2, 1, 0, PROTOCOL_TMCP, 1, 2, NODE_VITA_SDIO, 1))
                    self.assertEqual(to_cp.get(timeout=2), sdio_dcmp(4, WORD.pack(PROTOCOL_TMCP)))

                    info = bystander.protocol_info(PROTOCOL_TMCP)
                    self.assertTrue(info['available'])
                    self.assertEqual(info['node'], NODE_VITA_SDIO)
                    self.assertEqual((info['version'], info['version_limit']), (1, 2))
                    self.assertEqual(info['registration']['client'], 'tmcp-owner')

                    # Exclusive protocol: bystander cannot register or transmit on 0x2E000.
                    with self.assertRaisesRegex(ValueError, '0x00001007'):
                        bystander.register_protocol(PROTOCOL_TMCP)
                    bystander.sendall(encode_packet(NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP, b'unauthorized'))
                    bystander_dcmp = [payload for _, _, proto, payload in bystander.notifications(.15)
                                      if proto == PROTOCOL_DCMP]
                    self.assertTrue(any(p[:2] == b'\x03\x02' for p in bystander_dcmp))
                    with self.assertRaises(Empty):
                        to_cp.get(timeout=.1)

                    # Bidirectional forwarding to exclusive owner only.
                    from_sdio(b'\x10\x00\x01\x00req-from-vita', PROTOCOL_TMCP)
                    owner.sendall(encode_packet(NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP, b'\x11\x00\x01\x00res-from-host'))
                    self.assertEqual(
                        to_cp.get(timeout=2),
                        encode_packet(NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP, b'\x11\x00\x01\x00res-from-host'),
                    )
                    owner_tmcp = [payload for _, _, proto, payload in owner.notifications(.15) if proto == PROTOCOL_TMCP]
                    bystander_tmcp = [payload for _, _, proto, payload in bystander.notifications(.1)
                                      if proto == PROTOCOL_TMCP]
                    self.assertEqual(owner_tmcp, [b'\x10\x00\x01\x00req-from-vita'])
                    self.assertEqual(bystander_tmcp, [])

                    # Unregistering sends DCMP 0/5; route remains advertised while announced on Vita.
                    owner.unregister_protocol(PROTOCOL_TMCP)
                    self.assertEqual(to_cp.get(timeout=2), sdio_dcmp(5, WORD.pack(PROTOCOL_TMCP)))
                    self.assertTrue(bystander.protocol_info(PROTOCOL_TMCP)['available'])

                    # New owner registers -> relay re-opens with DCMP 0/4.
                    bystander.register_protocol(PROTOCOL_TMCP)
                    self.assertEqual(to_cp.get(timeout=2), sdio_dcmp(4, WORD.pack(PROTOCOL_TMCP)))

                    # Vita unregisters 0x2E000 -> route disappears from NETMP 10.
                    from_sdio(struct.pack('<BBHIIIH2xB3x', 2, 1, 0, PROTOCOL_TMCP, 1, 2, NODE_VITA_SDIO, 0))
                    deadline = time.monotonic() + 2
                    while bystander.protocol_info(PROTOCOL_TMCP)['available'] and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertFalse(bystander.protocol_info(PROTOCOL_TMCP)['available'])
                self.assertTrue(closed.wait(2))
            finally:
                server.shutdown()
                worker.join()

    def test_deci4p_usblink_configures_unconfigured_device_and_ignores_darwin_kernel_driver_error(self):
        from deci4p_host import UsbLink

        class FakeUSBError(OSError):
            pass

        class FakeUSBTimeoutError(FakeUSBError):
            pass

        in_ep = SimpleNamespace(bEndpointAddress=0x81, bmAttributes=2, wMaxPacketSize=512)
        out_ep = SimpleNamespace(bEndpointAddress=0x02, bmAttributes=2, wMaxPacketSize=512)
        iface = SimpleNamespace(bInterfaceNumber=0, bInterfaceClass=0xff)
        config = {(0, 0): iface}
        configured = []

        class FakeDevice:
            bus = 2
            address = 5

            def get_active_configuration(self):
                if not configured:
                    raise FakeUSBError('Entity not found')
                return config

            def set_configuration(self):
                configured.append(True)

            def is_kernel_driver_active(self, _ifnum):
                raise NotImplementedError('Darwin libusb backend')

            def detach_kernel_driver(self, _ifnum):
                raise AssertionError('should not be called')

        def fake_find_desc(parent, **kwargs):
            if parent is config and kwargs.get('bInterfaceClass') == 0xff:
                return iface
            match = kwargs.get('custom_match')
            if parent is iface and match is not None:
                for ep in (in_ep, out_ep):
                    if match(ep):
                        return ep
            return None

        claimed = []
        fake_core = SimpleNamespace(USBError=FakeUSBError, USBTimeoutError=FakeUSBTimeoutError,
                                    find=lambda **_kw: None)
        fake_util = SimpleNamespace(
            find_descriptor=fake_find_desc,
            endpoint_direction=lambda addr: 0x80 if addr & 0x80 else 0x00,
            endpoint_type=lambda attr: attr & 3,
            ENDPOINT_IN=0x80,
            ENDPOINT_OUT=0x00,
            ENDPOINT_TYPE_BULK=2,
            claim_interface=lambda dev, i: claimed.append((dev, i)),
            dispose_resources=lambda _dev: None,
        )
        fake_usb = SimpleNamespace(core=fake_core, util=fake_util)
        device = FakeDevice()
        with (patch.dict(sys.modules, {'usb': fake_usb, 'usb.core': fake_core, 'usb.util': fake_util}),
              patch.object(UsbLink, 'read_endpoint', lambda self: None)):
            link = UsbLink(device=device)
            try:
                self.assertEqual(configured, [True])
                self.assertEqual(claimed, [(device, iface)])
                self.assertIs(link.reader_endpoint, in_ep)
                self.assertIs(link.writer_endpoint, out_ep)
            finally:
                link.stopping.set()
                link.thread.join(timeout=2)
                link.host.close()
                link.worker.close()
