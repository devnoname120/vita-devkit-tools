from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from deci4p_host import NODE_VITA_SDIO, PROTOCOL_DCMP, PROTOCOL_DRFP, PROTOCOL_LOADP
from deci4p_wire import HEADER, encode_packet, encode_string
from system_update import (PUP_FILE, WORKER_FILE, WORKER_PATH, SystemImage, inspect_pup,
                           main, stage_pup, update_system, wait_for_worker)
from tm_network import MANAGEMENT_NODE, NetworkLink, TSMP, TSMP_HEADER
from tm_relay import RelayServer


WORKER = b'SCE\0synthetic updater'
FIRMWARE = 0x03650011
CPID = bytes(range(16)).hex()
VITA = 0xa100


def pup():
    header = bytearray(128)
    header[:8] = b'SCEUF\0\0\1'
    struct.pack_into('<Q', header, 24, 2)
    version = b'3.65\n'
    return bytes(header) + struct.pack('<8Q', 0x100, 192, len(version), 0,
                                       0x204, 192 + len(version), len(WORKER), 0) + version + WORKER


def frame(protocol, payload):
    return b'', VITA, 0, protocol, payload


def detach(unit):
    return b'', 0, MANAGEMENT_NODE, TSMP, TSMP_HEADER.pack(6, 0, 0, unit, 0) + bytes(4)


def updater_reply(result):
    return frame(PROTOCOL_DCMP, struct.pack('<BBHIII', 2, 9, 0, result, 1, 3) + b'ok\0')


def link_fixture(unit, frames):
    link = Mock()
    link.__enter__ = Mock(return_value=link)
    link.__exit__ = Mock(return_value=False)
    link.unit = unit
    link.registrations.return_value = []
    link.routes = {PROTOCOL_DRFP: (VITA, 1, 1), PROTOCOL_LOADP: (VITA, 1, 1)}
    link.open_protocol_route.return_value = VITA
    pending = iter(frames)
    link.notification_packets.side_effect = lambda _: iter((value,)) if (value := next(pending, None)) else iter(())
    return link


class SystemUpdateTest(unittest.TestCase):
    def test_inspect_and_stage_preserve_both_inputs(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            source = root / 'source.PUP'
            source.write_bytes(pup())
            staged = root / 'stage'
            staged.mkdir()
            image = stage_pup(source, staged)
            self.assertEqual(image, SystemImage('3.65', 0x03650000, 197, len(WORKER)))
            self.assertEqual((staged / PUP_FILE).read_bytes(), source.read_bytes())
            self.assertEqual((staged / WORKER_FILE).read_bytes(), WORKER)
            with (patch.object(sys, 'argv', ['system_update.py', str(source), '--inspect']),
                  patch('system_update.NetworkLink') as network, redirect_stdout(StringIO()) as output):
                main()
            network.assert_not_called()
            self.assertEqual(json.loads(output.getvalue())['worker_bytes'], len(WORKER))
            source.write_bytes(pup()[:-1])
            with self.assertRaisesRegex(ValueError, 'extent exceeds'):
                inspect_pup(source)

    def test_complete_update_reuses_staged_files_and_launches_once(self):
        launched = bytearray(100) + encode_string(WORKER_PATH)
        launched[1] = 1
        struct.pack_into('<I', launched, 8, 0x60123)
        open_worker = frame(PROTOCOL_DRFP, struct.pack('<4I', 4, 11, 0, 0) + encode_string(WORKER_FILE))
        open_pup = frame(PROTOCOL_DRFP, struct.pack('<4I', 4, 21, 0, 0) + encode_string(PUP_FILE))
        read_file = lambda tag, size: frame(PROTOCOL_DRFP, struct.pack('<4IQI', 8, tag, 1, 0, 0, size))
        management, preflight = link_fixture(None, []), link_fixture(1, [])
        first = link_fixture(1, [open_worker, read_file(12, len(WORKER)),
                                 frame(PROTOCOL_LOADP, bytes(launched)), updater_reply(0), detach(3), detach(1)])
        second = link_fixture(7, [open_pup, read_file(22, len(pup())), updater_reply(0), detach(7)])
        second.routes = {}
        final = link_fixture(9, [])
        management.registered_unit.return_value = 1
        management.hardware_id.return_value = CPID
        management.power_state.return_value = 0x100
        management.properties.side_effect = [
            ([dict(name='SdkVersion', type=0, value=0x03600011)], b''),
            ([dict(name='SdkVersion', type=0, value=FIRMWARE)], b''),
        ]
        notifies = []
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / WORKER_FILE).write_bytes(WORKER)
            (root / PUP_FILE).write_bytes(pup())
            with (patch('system_update.NetworkLink', side_effect=(management, preflight)),
                  patch('system_update.reconnect_link', side_effect=(first, second, final)) as reconnect,
                  patch('system_update.execute_power') as power):
                report = update_system('fixture', 8540, 9, root, SystemImage('3.65', 0x03650000, 197, len(WORKER)),
                                       timeout=5, reconnect_timeout=12, notify=notifies.append,
                                       expected_hardware_id=CPID)
            self.assertEqual((root / WORKER_FILE).read_bytes(), WORKER)
            self.assertEqual((root / PUP_FILE).read_bytes(), pup())
        self.assertEqual([call.args[2] for call in power.call_args_list], ['off', 'on'])
        management.registered_unit.assert_called_once_with(CPID, 9)
        self.assertEqual([call.args[1:3] for call in reconnect.call_args_list], [(CPID, 1), (CPID, 1), (CPID, 7)])
        self.assertEqual([e['unit'] for e in notifies if e['kind'] == 'unit_detached'], [1, 7])
        self.assertEqual(report['after']['sdk']['raw'], FIRMWARE)
        for link in (preflight, first, second):
            link.socket.close.assert_called_once_with()
        first_packets = [call.args[0] for call in first.sendall.call_args_list]
        second_packets = [call.args[0] for call in second.sendall.call_args_list]
        launches = [packet for packet in first_packets + second_packets if HEADER.unpack_from(packet)[3] == PROTOCOL_LOADP]
        self.assertEqual(len(launches), 1)
        self.assertTrue(first_packets[-1].endswith(WORKER))
        self.assertTrue(second_packets[-1].endswith(pup()))

    def test_zero_worker_status_needs_a_reboot_and_failures_surface(self):
        cases = (
            ([updater_reply(0)], TimeoutError, 'waiting for the updater reboot'),
            ([updater_reply(0x103)], ValueError, 'cpupd returned 0x00000103'),
            ([frame(PROTOCOL_LOADP, struct.pack('<BBHII', 0, 0x81, 0, 11, 0x80010010))],
             ValueError, 'cpupd exited with 0x80010010'),
        )
        for packets, error, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(error, message):
                wait_for_worker(link_fixture(1, packets), Mock(), 1, Mock(), worker_pid=11)

    def test_registered_update_checks_cpid_before_power_or_transfer(self):
        management = link_fixture(None, [])
        management.registered_unit.return_value = 7
        management.hardware_id.return_value = 'f' * 32
        with (patch('system_update.NetworkLink', return_value=management),
              patch('system_update.execute_power') as power,
              patch('system_update.reconnect_link') as reconnect):
            with self.assertRaisesRegex(ValueError, 'does not match the registered DevKit'):
                update_system('fixture', 8540, 1, Path('/unused'), SystemImage('3.65', 0x03650000, 197, len(WORKER)),
                              timeout=5, reconnect_timeout=12, notify=Mock(), expected_hardware_id=CPID)
        management.hardware_id.assert_called_once_with(7)
        management.power_state.assert_not_called()
        power.assert_not_called()
        reconnect.assert_not_called()

    def test_busy_target_is_rejected_before_power_action(self):
        management, preflight = link_fixture(None, []), link_fixture(1, [])
        management.choose_unit.return_value = 1
        management.hardware_id.return_value = CPID
        management.power_state.return_value = 0x100
        preflight.registrations.return_value = [dict(protocol=PROTOCOL_DRFP, client='existing-owner')]
        with (patch('system_update.NetworkLink', side_effect=(management, preflight)),
              patch('system_update.execute_power') as power):
            with self.assertRaisesRegex(ValueError, 'active debug owner'):
                update_system('fixture', 8540, 1, Path('/unused'), SystemImage('3.65', 0x03650000, 197, len(WORKER)),
                              timeout=5, reconnect_timeout=12, notify=Mock())
        power.assert_not_called()

    def test_tcp_loss_requires_independent_direct_usb_loss(self):
        for physical in (False, True):
            with self.subTest(physical=physical):
                link = link_fixture(1, [])
                link.notification_packets.side_effect = ConnectionError('Socket closed')
                notify = Mock()
                if physical:
                    wait_for_worker(link, Mock(), 1, notify, physical_detach=lambda _: True)
                    notify.assert_called_once_with(dict(kind='unit_detached', unit=1, source='direct_usb'))
                else:
                    with self.assertRaisesRegex(ConnectionError, 'Socket closed'):
                        wait_for_worker(link, Mock(), 1, notify, physical_detach=lambda _: False)
                    notify.assert_not_called()

    def test_tool_detach_survives_interleaved_management_queries(self):
        link = object.__new__(NetworkLink)
        link.timeout = 1
        link.socket = Mock()
        link.pending = []
        presence = detach(1)[-1]
        encoded = encode_packet(0, MANAGEMENT_NODE, TSMP, presence)
        reply = [(encoded[:HEADER.size], 0, MANAGEMENT_NODE, TSMP, presence),
                 (b'', 0, MANAGEMENT_NODE, TSMP, b'reply')]
        with patch('tm_network.read_packet', side_effect=reply):
            self.assertEqual(next(link.replies(b'query', TSMP, lambda data: data == b'reply', True)), b'reply')
        self.assertEqual(link.pending, [encoded])

    def test_shared_relay_forwards_native_cp_worker_status(self):
        peer = Mock()
        with RelayServer(('127.0.0.1', 0), shared=True) as relay:
            packet = encode_packet(NODE_VITA_SDIO, 0, PROTOCOL_DCMP, updater_reply(0)[-1])
            relay.cp_stream.buffer = bytearray(packet)
            with patch.object(relay.shared, 'subscribers', return_value=[peer]) as subscribers:
                self.assertEqual(list(relay.cp_stream.available()), [])
            subscribers.assert_called_once_with(PROTOCOL_LOADP)
            peer.queue_packet.assert_called_once_with(packet)
