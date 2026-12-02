from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from queue import Empty, Queue
import struct
import sys
import tempfile
from threading import Event
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from deci4p_host import NODE_CP, NODE_PC, NODE_VITA_USB, PROTOCOL_DCMP, PROTOCOL_DRFP
from deci4p_wire import HEADER, encode_string, read_string
from tm_activation import activate_managed
from tm_network import (POWER_CODES, PowerOffFailed, PowerTransitionTimeout, activate_file, main, restart_after_activation,
                        staged_activation, wait_power_transition)
from tm_reports import main as reports_main
from tm_targets import TargetRegistry


IDENTITY = bytes(range(16)).hex()
ACTIVATION = b'synthetic activation input\0'
OTHER_IDENTITY = 'ff' * 16
PROGRESS = ('\nUpdate Activation\n0        20        40        60        80       100\n'
            '|____.____|____.____|____.____|____.____|____.____|\n')


def activation_roster(root):
    registry = TargetRegistry(root / 'targets.sqlite3')
    registry.register([
        dict(hardware_id=OTHER_IDENTITY, name='Another kit', host='unused.invalid', port=8540, unit=1),
        dict(hardware_id=IDENTITY, name='Default kit', host='default.invalid', port=8541, unit=7),
    ])
    registry.default(IDENTITY)
    return registry


class PromptActivationTests(unittest.TestCase):
    def test_activation_selects_default_and_treats_its_operand_as_a_file(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            registry = activation_roster(root)
            cp_socket = root / 'local CP.sock'
            # A filename which looks like another DevKit's CPID is still the input file.
            source = root / OTHER_IDENTITY
            source.write_bytes(ACTIVATION)
            args = ['--registry', str(registry.path), '--relay-control', str(cp_socket)]
            stages = []

            def activate(file, host, port, unit, cp, timeout, restart_timeout, *, expected_hardware_id, progress):
                stages.append((file, host, port, unit, cp, timeout, restart_timeout, expected_hardware_id))
                for percent in (0, 50, 100):
                    progress(percent)

            with (patch.dict(os.environ, {'SOCK': ''}),
                  patch('tm_activation.activate_managed', side_effect=activate),
                  patch('tm_network.activate_file') as owned,
                  redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as errors):
                self.assertEqual(reports_main([*args, 'activate', str(source)]), 0)
            owned.assert_not_called()
            self.assertEqual(stages, [(source, 'default.invalid', 8541, 7, cp_socket, 5, 120, IDENTITY)])
            self.assertEqual(output.getvalue(), PROGRESS + '=' * 51 + '\n')
            self.assertEqual(errors.getvalue(), '')
            self.assertEqual(source.read_bytes(), ACTIVATION)

    def test_input_and_relay_preflight_precede_any_activation_backend(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            registry = activation_roster(root)
            source = root / 'signed file.afv'
            args = ['--registry', str(registry.path), '--socket', str(root / 'unopened.sock')]
            with (patch('tm_reports.report_owners') as owners,
                  patch('tm_activation.activate_managed') as managed,
                  patch('tm_network.activate_file') as owned,
                  redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as errors):
                self.assertEqual(reports_main([*args, 'activate', str(source)]), 255)
                self.assertRegex(errors.getvalue(), r'No such file|cannot find the file')
                self.assertNotIn('--relay-control', errors.getvalue())
                source.write_bytes(ACTIVATION)
                self.assertEqual(reports_main([*args, 'activate', str(source)]), 255)
                self.assertIn('matching local CP relay', errors.getvalue())
                self.assertEqual(reports_main([*args, 'activate', str(source), 'Another kit']), 255)
                self.assertIn("Invalid arguments for 'activate'", errors.getvalue())
            self.assertEqual(output.getvalue(), '')
            owners.assert_not_called()
            managed.assert_not_called()
            owned.assert_not_called()

    def test_prompt_uses_matching_owned_default_and_preserves_native_refusal(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            registry = activation_roster(root)
            cp_socket = root / 'local CP.sock'
            primary, owner_socket = root / 'other.sock', root / 'default.sock'
            host0 = root / 'host0'
            host0.mkdir()
            source = root / 'signed file.afv'
            source.write_bytes(ACTIVATION)
            session = dict(host='default.invalid', port=8541, unit=8, file_serving_root=str(host0))
            network, cp = Mock(), Mock(unit=3)
            network.hardware_id.return_value = cp.hardware_id.return_value = IDENTITY
            network.power_state.return_value = 0x100
            requests = []

            def sessions(paths, timeout, *, details=False):
                requests.append((paths, details))
                if paths == (primary,):
                    return {OTHER_IDENTITY: [dict(unit=1)]}
                self.assertEqual(paths, (owner_socket,))
                return {IDENTITY: [session]}

            def reply(kind, code, unit, *, data):
                self.assertEqual((kind, code, unit), (4, 4, 3))
                path, size = read_string(data)
                self.assertEqual(size, len(data))
                self.assertTrue(path.startswith('host0:/'))
                staged = host0 / path.removeprefix('host0:/')
                self.assertEqual(staged.read_bytes(), ACTIVATION)
                return struct.pack('<II', 0x2012, 0)

            cp.tsmp.side_effect = reply
            args = ['--registry', str(registry.path), '--socket', str(primary), '--target-socket', str(owner_socket),
                    '--relay-control', str(cp_socket), '--sdk-quoting', 'interactive']
            with (patch.object(sys, 'stdin', StringIO(f'/Activate "{source}"\n')),
                  patch('tm_network.target_sessions', side_effect=sessions),
                  patch('tm_network.NetworkLink', return_value=nullcontext(network)) as link,
                  patch('tm_network.activation_cp_link', return_value=cp) as cp_link,
                  patch('tm_network.restart_after_activation') as restart,
                  patch('tm_activation.activate_managed') as managed,
                  redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as errors):
                self.assertEqual(reports_main(args), 0)
            self.assertEqual(requests, [((primary,), False), ((owner_socket,), False), ((owner_socket,), True)])
            link.assert_called_once_with('default.invalid', 8541, 5)
            cp_link.assert_called_once_with(cp_socket, 5)
            self.assertEqual(output.getvalue(), 'tm-reports> ' + PROGRESS + '=' * 26 + '\ntm-reports> ')
            self.assertEqual(errors.getvalue(), '[ERROR]: Apply DevKit activation file failed with result 0x00002012\n')
            restart.assert_not_called()
            managed.assert_not_called()
            self.assertEqual(list(host0.iterdir()), [])
            self.assertEqual(source.read_bytes(), ACTIVATION)

    def test_changed_owner_is_refused_before_the_cp_queue(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            source = root / 'source.afv'
            source.write_bytes(ACTIVATION)
            with (patch('tm_network.target_sessions', return_value={OTHER_IDENTITY: [{}]}),
                  patch('tm_network.activation_cp_link') as cp,
                  patch('tm_network.NetworkLink') as link):
                with self.assertRaisesRegex(ValueError, 'debug host no longer belongs to the default DevKit'):
                    activate_file(source, root / 'owner.sock', root / 'cp.sock', 5, 120,
                                  expected_hardware_id=IDENTITY)
            cp.assert_not_called()
            link.assert_not_called()

    def test_unrelated_owner_refuses_without_starting_the_default(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            registry = activation_roster(root)
            source = root / 'source.afv'
            source.write_bytes(ACTIVATION)
            with (patch('tm_reports.report_owners', return_value={OTHER_IDENTITY: (root / 'other.sock', {})}),
                  patch('tm_activation.activate_managed') as managed, patch('tm_network.activate_file') as owned,
                  redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as error):
                args = ['--registry', str(registry.path), '--socket', str(root / 'other.sock'),
                        '--relay-control', str(root / 'cp.sock'), 'activate', str(source)]
                self.assertEqual(reports_main(args), 255)
            managed.assert_not_called()
            owned.assert_not_called()
            self.assertEqual(output.getvalue(), '')
            self.assertIn('No supplied control socket for default DevKit Default kit', error.getvalue())


class ManagedActivationTests(unittest.TestCase):
    def test_cold_activation_serves_the_file_and_restarts_after_acceptance(self):
        self.check_cold_activation()

    def test_prompt_cold_activation_serves_the_file_to_the_resolved_default(self):
        self.check_cold_activation(through_prompt=True)

    def check_cold_activation(self, *, through_prompt=False):
        target = Mock()
        target.__enter__ = Mock(return_value=target)
        target.__exit__ = Mock(return_value=False)
        target.choose_unit.return_value = 2
        target.registered_unit.return_value = 2
        target.hardware_id.return_value = IDENTITY
        owner = Mock(unit=2)
        owner.__enter__ = Mock(return_value=owner)
        owner.__exit__ = Mock(return_value=False)
        owner.registrations.return_value = []
        cp = Mock(unit=1)
        cp.hardware_id.return_value = IDENTITY
        incoming = Queue()
        received = Event()
        power_actions = []
        paths = []
        outcomes = []
        restart_timeout = 120 if through_prompt else 2

        def power(link, unit, mode, seconds):
            self.assertIs(link, target)
            self.assertEqual((unit, seconds), (2, restart_timeout))
            if power_actions:
                self.assertEqual(outcomes, ['accepted'])
                owner.__exit__.assert_called_once()
            power_actions.append(mode)
            return dict(unit=unit, operation=mode)

        def packet(seconds):
            try:
                body = incoming.get(timeout=seconds)
            except Empty:
                return iter(())
            return iter(((b'', NODE_VITA_USB, 0, PROTOCOL_DRFP, body),))

        def cp_request(kind, code, unit, *, data):
            self.assertEqual(power_actions, ['on'])
            self.assertEqual((kind, code, unit), (4, 4, 1))
            name, extent = read_string(data)
            self.assertEqual((name, extent), ('host0:/activation.afv', len(data)))
            incoming.put(struct.pack('<4I', 4, 10, 0, 0) + encode_string('activation.afv'))
            incoming.put(struct.pack('<4IQI', 8, 11, 1, 0, 0, len(ACTIVATION)))
            if not received.wait(2):
                raise TimeoutError('Fixture never received the activation file')
            outcomes.append('accepted')
            return struct.pack('<II', 0, 0x12345678)

        def from_file_host(response):
            _, _, destination, protocol, _ = HEADER.unpack_from(response)
            self.assertEqual((destination, protocol), (NODE_VITA_USB, PROTOCOL_DRFP))
            opcode, tag, result = struct.unpack_from('<III', response, HEADER.size)
            self.assertEqual(result, 0)
            if opcode == 8:
                self.assertEqual(tag, 11)
                self.assertTrue(response.endswith(ACTIVATION))
                received.set()

        @contextmanager
        def record_stage(source):
            with staged_activation(source) as staged:
                paths.append(staged.parent)
                yield staged

        owner.notification_packets.side_effect = packet
        owner.sendall.side_effect = from_file_host
        cp.tsmp.side_effect = cp_request
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            source = root / 'file.afv'
            cp_socket = root / 'fixture CP.sock'
            source.write_bytes(ACTIVATION)
            args = ['tm_network.py', 'activate-file', str(source), '--host', 'fixture',
                    '--unit', '2', '--cp-control', str(cp_socket), '--restart-timeout', str(restart_timeout)]
            with (patch.object(sys, 'argv', args), patch.dict(os.environ, {'SOCK': ''}),
                  patch('tm_activation.NetworkLink', return_value=target),
                  patch('tm_activation.activation_cp_link', return_value=cp),
                  patch('tm_activation.reconnect_link', return_value=owner) as reconnect,
                  patch('tm_activation.staged_activation', side_effect=record_stage),
                  patch('tm_activation.execute_power', side_effect=power),
                  patch('tm_network.execute_power', side_effect=power), redirect_stdout(StringIO()) as output):
                if through_prompt:
                    registry = activation_roster(root)
                    self.assertEqual(reports_main(['--registry', str(registry.path), '--relay-control', str(cp_socket),
                                                   'activate', str(source)]), 0)
                else:
                    main()
            reconnect.assert_called_once_with(target, IDENTITY, 2, restart_timeout)
            self.assertFalse(paths[0].exists())
            self.assertEqual(source.read_bytes(), ACTIVATION)
            if through_prompt:
                target.registered_unit.assert_called_once_with(IDENTITY, 7)
                target.choose_unit.assert_not_called()
                self.assertEqual(output.getvalue(), PROGRESS + '=' * 51 + '\n')
            else:
                self.assertEqual(json.loads(output.getvalue())['expiration'], 0x12345678)
            self.assertEqual(power_actions, ['on', 'off', 'on'])

    def test_standalone_activation_checks_cp_identity_before_power(self):
        target = Mock()
        target.__enter__ = Mock(return_value=target)
        target.__exit__ = Mock(return_value=False)
        target.choose_unit.return_value = 2
        target.hardware_id.return_value = IDENTITY
        cp = Mock(unit=1)
        cp.hardware_id.return_value = 'ff' * 16
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'file.afv'
            source.write_bytes(ACTIVATION)
            with (patch('tm_activation.NetworkLink', return_value=target),
                  patch('tm_activation.activation_cp_link', return_value=cp),
                  patch('tm_activation.execute_power') as power):
                with self.assertRaisesRegex(ValueError, 'DevKit and local CP queue must match'):
                    activate_managed(source, 'fixture', 8540, 2, Path('/tmp/unused.sock'), 1, 2)
            power.assert_not_called()
            cp.tsmp.assert_not_called()

    def test_registered_route_rejects_a_reassigned_unit_before_power(self):
        management, cp = Mock(), Mock(unit=2)
        management.registered_unit.return_value = 9
        management.hardware_id.return_value = OTHER_IDENTITY
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'source.afv'
            source.write_bytes(ACTIVATION)
            progress = Mock()
            with (patch('tm_activation.NetworkLink', return_value=nullcontext(management)),
                  patch('tm_activation.activation_cp_link', return_value=cp),
                  patch('tm_activation.execute_power') as power):
                with self.assertRaisesRegex(ValueError, 'registered DevKit changed before activation'):
                    activate_managed(source, 'fixture', 8540, 7, Path('/tmp/unused.sock'), 5, 120,
                                     expected_hardware_id=IDENTITY, progress=progress)
            management.registered_unit.assert_called_once_with(IDENTITY, 7)
            management.hardware_id.assert_called_once_with(9)
            management.choose_unit.assert_not_called()
            cp.hardware_id.assert_not_called()
            cp.tsmp.assert_not_called()
            power.assert_not_called()
            progress.assert_not_called()

    def test_activation_syscon_off_requires_a_native_transition_failure(self):
        for initial in (PowerOffFailed('CP reported failure'), PowerTransitionTimeout('shutdown timeout'),
                        ValueError('refused CP power command'), TimeoutError('management socket timeout')):
            with self.subTest(initial=initial):
                link = Mock()
                link.hardware_id.return_value = IDENTITY
                link.power_state.return_value = 0x100
                with patch('tm_network.execute_power',
                           side_effect=(initial, dict(operation='syscon-off'), dict(operation='on'))) as power:
                    if type(initial) in (PowerOffFailed, PowerTransitionTimeout):
                        response = restart_after_activation(link, 2, IDENTITY, 2)
                        self.assertEqual(response[0]['graceful_shutdown_error'], str(initial))
                        self.assertEqual([item.args[2] for item in power.call_args_list], ['off', 'syscon-off', 'on'])
                    else:
                        with self.assertRaisesRegex(ValueError, 'accepted activation, but restart failed'):
                            restart_after_activation(link, 2, IDENTITY, 2)
                        power.assert_called_once_with(link, 2, 'off', 2)
        self.assertEqual(POWER_CODES['syscon-off'], 0x8001)

    def test_shutdown_recovery_uses_the_cp_failure_notice(self):
        link = Mock()
        link.power_state.return_value = 0x100
        link.notifications.return_value = [(NODE_CP, NODE_PC, PROTOCOL_DCMP, b'\2\4\0\0\x80\3\1\0')]
        with self.assertRaisesRegex(PowerOffFailed, 'CP status 0x01'):
            wait_power_transition(link, 2, POWER_CODES['off'], time.monotonic() + 1)

    def test_activation_resumes_standby_before_trying_graceful_shutdown(self):
        link = Mock()
        link.hardware_id.return_value = IDENTITY
        link.power_state.return_value = 0x200
        with patch('tm_network.execute_power', side_effect=lambda _, unit, operation, timeout:
                   dict(unit=unit, operation=operation)) as power:
            restart = restart_after_activation(link, 2, IDENTITY, 2)
        self.assertEqual([row['operation'] for row in restart], ['on', 'off', 'on'])
        self.assertEqual(power.call_count, 3)
