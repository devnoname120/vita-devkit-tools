from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
import gzip
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
import time
import unittest
from unittest.mock import Mock, patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_process_snapshot import STOCK_REPLY

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from app_data import (CLOSEDIR, DEVICE, DEVICES, FILE_STAT, OPENDIR, RDRFP, READDIR, REQUEST, STAT,
                      RdrfpError, VITA_UNIX_EPOCH_US)
from host_compat import local_socket, runtime_temp_dir
from psp2ctrl_args import split_sdk_args
from process_snapshot import PROCESS_LIST_REQUEST, format_process_table, parse_processes
from psp2ctrl_fs_text import byte_size
from tm_network import (HELLO, HELLO_MAGIC, SETTING_RESYNC_KEY, TARGET_NAME, TSMP, TSMP_HEADER,
                        encode_string, read_exact, read_packet, unit_packet)
from tm_reports import main
from tm_targets import TargetRegistry


SCRIPT = Path(__file__).resolve().parents[2] / 'devkit' / 'tm_reports.py'
FIXTURE_CPID = '00112233445566778899aabbccddeeff'


class TargetReportsTests(unittest.TestCase):
    def test_interactive_touch_keeps_native_order_and_stops_at_a_refusal(self):
        from app_data import CHSTAT

        socket_path = Path('/fixture/control.sock')
        path = 'ux0:/data/fixture root'
        commands = f'touch "{path}/match *.bin"\ntouch "{path}/missing*"\ntouch "{path}/folder/"\n'
        entries = {'entries': [{'name': name} for name in ('match z.bin', 'Match upper.bin',
                                                         'match a.bin', 'match b.bin')]}
        with (patch.object(sys, 'stdin', StringIO(commands)),
              patch('deci4p_client.Pipe', return_value=nullcontext(None)) as pipe,
              patch('app_data.AppData.listdir', return_value=entries) as listing,
              patch('app_data.AppData.chstat', side_effect=[None, RdrfpError(CHSTAT, 0x1200d)]) as touch,
              patch('app_data.time.time_ns', return_value=1_700_000_000_123_456_789),
              redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
            self.assertEqual(main(['--socket', str(socket_path), '--sdk-quoting', 'interactive']), 0)
        self.assertEqual([call.args for call in pipe.call_args_list], [(socket_path, RDRFP)] * 3)
        self.assertEqual([call.args for call in listing.call_args_list], [(path,), (path,), (path + '/folder',)])
        self.assertEqual([call.args for call in touch.call_args_list],
                         [(path + '/match z.bin',), (path + '/match a.bin',)])
        ticks = VITA_UNIX_EPOCH_US + 1_700_000_000_123_456
        self.assertEqual([call.kwargs for call in touch.call_args_list], [dict(atime_us=ticks, mtime_us=ticks)] * 2)
        self.assertEqual(out.getvalue().replace('tm-reports> ', ''), f"[INFO]: Touched `{path}/match z.bin'\n")
        self.assertEqual(err.getvalue(), '[ERROR]: RDRFP_ERROR_EACCES 0x1200d\n')

    def test_touch_only_starts_a_temporary_owner_for_the_powered_on_default(self):
        with TemporaryDirectory() as folder:
            registry = TargetRegistry(Path(folder) / 'targets.sqlite3')
            first, second = 'a' * 32, 'b' * 32
            registry.register([
                dict(hardware_id=first, name='First', host='first.invalid', port=8540, unit=1),
                dict(hardware_id=second, name='Default', host='second.invalid', port=8541, unit=7),
            ])
            registry.default(second)
            link = Mock()
            link.power_state.side_effect = [0, 0x100]
            owner_socket = Path('/fixture/owner.sock')
            path = 'ux0:/data/sample'
            argv = ['--registry', str(registry.path), 'touch', path]

            def connect(identity, root, database, *, notify):
                self.assertEqual((identity, database, notify), (second, registry.path, None))
                self.assertTrue(root.is_dir())
                return nullcontext(owner_socket)

            with (patch.dict(os.environ, {'SOCK': ''}),
                  patch('tm_reports.checked_cp_session', return_value=nullcontext((link, 19))) as cp,
                  patch('managed_target.managed_target', side_effect=connect) as open_owner,
                  patch('tm_reports.stock_file_operation', return_value=0) as operate,
                  redirect_stderr(StringIO()) as err):
                self.assertEqual(main(argv), 255)
                open_owner.assert_not_called()
                operate.assert_not_called()
                self.assertEqual(main(argv), 0)
            self.assertEqual(err.getvalue(), '[ERROR]: Target not powered on!\n')
            self.assertEqual([call.args[0] for call in cp.call_args_list], [second, second])
            self.assertEqual([call.args[1]['unit'] for call in cp.call_args_list], [7, 7])
            self.assertEqual([call.args for call in link.power_state.call_args_list], [(19,), (19,)])
            open_owner.assert_called_once()
            self.assertFalse(open_owner.call_args.args[1].exists())
            operate.assert_called_once_with(owner_socket, 'touch', [path])

    def test_firmware_commands_preserve_registered_target_identity(self):
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            registry = TargetRegistry(root / 'targets.sqlite3')
            first, second = 'a' * 32, 'b' * 32
            registry.register([
                dict(hardware_id=first, name='Main kit', host='main.invalid', port=8540, unit=1),
                dict(hardware_id=second, name='Side kit', host='side.invalid', port=8541, unit=7),
            ])
            registry.default(first)
            file = root / 'firmware.pup'
            file.touch()
            options = ['--registry', str(registry.path)]
            with (patch.dict(os.environ, {'SOCK': ''}), patch('system_update.update_file', return_value={}) as update,
                  patch('cp_firmware.recovery_file', return_value={}) as recover, redirect_stdout(StringIO()),
                  redirect_stderr(StringIO()) as errors):
                self.assertEqual(main([*options, 'update', str(file)]), 0)
                update.assert_called_once_with(file, 'main.invalid', 8540, 1, expected_hardware_id=first)
                self.assertEqual(main([*options, 'update-cp', '--usb-path', '2-3', str(file), 'SIDE KIT']), 0)
                recover.assert_called_once_with('update-cp', file, usb_port='2-3', expected_hardware_id=second)
                recover.reset_mock()
                self.assertEqual(main([*options, 'recover-cp', str(file), 'SIDE KIT']), 255)
                self.assertIn('CP mini-USB interface', errors.getvalue())
                recover.assert_not_called()

    def test_pfs_map_uses_saved_default_wake_flag_and_rejects_invalid_options(self):
        with TemporaryDirectory() as folder:
            mountpoint = Path(folder).resolve()
            registry = mountpoint / 'targets.sqlite3'
            with (patch.dict(os.environ, {'SOCK': ''}), patch('pfs_map.map_pfs') as start,
                  redirect_stdout(StringIO()), redirect_stderr(StringIO()) as errors):
                options = ['--registry', str(registry), 'map', str(mountpoint)]
                expected = [str(mountpoint), '--target=', '--registry', str(registry)]
                self.assertEqual(main(options), 0)
                start.assert_called_once_with([*expected, '--power-on'], mountpoint)
                start.reset_mock()
                self.assertEqual(main([*options, 'NOPOWERON']), 0)
                start.assert_called_once_with(expected, mountpoint)
                start.reset_mock()
                self.assertEqual(main([*options, 'incorrect']), 255)
                start.assert_not_called()
                self.assertIn('Invalid option', errors.getvalue())

    def test_pfs_prompt_retries_unmount_and_releases_before_closing(self):
        with TemporaryDirectory() as folder:
            mountpoint = Path(folder).resolve()
            socket = str(Path('/tmp/pfs-owner.sock'))
            process = Mock()
            process.poll.return_value = None
            commands = f'map "{mountpoint}"\nunmap\nunmap\nmap "{mountpoint}"\n'
            with (patch('pfs_map.map_pfs', return_value=process) as start,
                  patch('pfs_map.unmap_pfs', side_effect=[OSError('mount busy'), mountpoint, mountpoint]) as stop,
                  patch.object(sys, 'stdin', StringIO(commands)),
                  redirect_stdout(StringIO()), redirect_stderr(StringIO()) as errors):
                self.assertEqual(main(['--socket', socket, 'interactive']), 0)
                self.assertEqual(start.call_count, 2)
                start.assert_called_with([socket, str(mountpoint)], mountpoint)
                self.assertEqual([call.kwargs for call in stop.call_args_list],
                                 [{'expected': None}, {'expected': None}, {'expected': mountpoint}])
                self.assertEqual(process.wait.call_count, 2)
                self.assertIn('mount busy', errors.getvalue())

    def test_controller_stream_routes_stock_filters_and_keeps_binary_out_of_the_prompt(self):
        socket_path = str(Path('/tmp/controller-owner.sock'))
        with (patch('controller_capture.main') as controller, redirect_stderr(StringIO()) as errors,
              redirect_stdout(StringIO()) as output):
            self.assertEqual(main(['--socket', socket_path, 'recordex', 'TOUCH', 'filter=19', 'FILTER=999']), 0)
            controller.assert_called_once_with(['record', '--sdk-filters', '--channels', '2', '--filter', '19',
                                                '--deadzone', '32', '--extended', '--socket', socket_path, '-'])
            self.assertIn('using the current noise reduction : 19', errors.getvalue())
            self.assertEqual(output.getvalue(), '')
            controller.reset_mock()
            with patch.object(sys, 'stdin', StringIO('record controller\nplayback\n')):
                self.assertEqual(main(['--socket', socket_path, 'interactive']), 0)
            controller.assert_not_called()
            self.assertIn('Use --output FILE inside the prompt', errors.getvalue())
            self.assertIn('Use --input FILE inside the prompt', errors.getvalue())

    def test_stock_monitor_routes_default_or_literal_selectors_to_passive_observers(self):
        primary, extra, database = map(Path, ('/tmp/primary.sock', '/tmp/extra.sock', '/tmp/registry.sqlite3'))
        event = {'kind': 'target_name_state', 'name': 'Fixture'}

        def observe(paths, timeout, seconds, emit, **options):
            self.assertEqual((paths, timeout, seconds), ((primary, extra), 5, None))
            self.assertEqual(options['registry'].path, database)
            self.assertIs(options['registry'], options['name_registry'])
            self.assertIs(options['registry'], options['progress_registry'])
            self.assertTrue(options['event_viewer'] and options['follow_registered']
                            and options['restrict_initial_owners'])
            emit(event)

        options = ['--socket', str(primary), '--target-socket', str(extra), '--registry', str(database)]
        for selectors, expected in (([], ('',)), (['Side kit', '*'], ['Side kit', '*'])):
            with (self.subTest(selectors=selectors),
                  patch.object(sys, 'stdin', Mock(isatty=Mock(return_value=True))),
                  patch('tm_network.monitor_target_sessions', side_effect=observe) as monitor,
                  redirect_stdout(StringIO()) as out):
                self.assertEqual(main([*options, 'monitor', *selectors]), 255)
                self.assertEqual(monitor.call_args.kwargs['passive_selectors'], expected)
                self.assertEqual(json.loads(out.getvalue()), event)

    def test_stock_monitor_shares_native_observer_sources_and_closes_them(self):
        from contextlib import closing

        from event_filters import FilterState

        with TemporaryDirectory() as folder:
            root = Path(folder)
            sockets = (root / 'owner.sock',)
            registry_path = root / 'targets.sqlite3'
            filter_path, journal = root / 'filters.sqlite3', root / 'relay.jsonl'
            journal.write_text('{"prior":true}\n')
            with closing(FilterState(filter_path)) as writer:
                writer.replace(41, [(10, 2, False)])

            def observe(paths, timeout, seconds, emit, **options):
                self.assertEqual((paths, timeout, seconds), (sockets, 5, None))
                self.assertEqual(options['passive_selectors'], ['First kit', 'Second kit'])
                self.assertTrue(options['connection_callbacks'] and options['follow_registered'])
                self.assertEqual(options['relay_session'].tell(), journal.stat().st_size)
                self.assertEqual(options['server_progress_log'].tell(), 0)
                self.assertIsNone(options['progress_registry'])
                state, target_id = options['filter_events']
                self.assertEqual(target_id, 41)
                self.assertEqual(state.get(target_id)['revision'], 1)

            argv = ['--socket', str(sockets[0]), '--registry', str(registry_path), 'monitor', 'First kit',
                    '--connection-callbacks', '--relay-session-events', str(journal),
                    '--server-progress-events', str(journal), 'Second kit',
                    '--event-viewer-filter-events', str(filter_path), '0x29']
            with (patch.object(sys, 'stdin', Mock(isatty=Mock(return_value=True))),
                  patch('tm_network.monitor_target_sessions', side_effect=observe) as monitor):
                self.assertEqual(main(argv), 255)
            self.assertTrue(monitor.call_args.kwargs['relay_session'].closed)
            self.assertTrue(monitor.call_args.kwargs['server_progress_log'].closed)

    def test_stock_cache_size_bootstraps_and_updates_selected_console_caches(self):
        main_id, side_id = 'a' * 32, 'b' * 32
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            database = TargetRegistry(root / 'targets.sqlite3')
            database.register([dict(hardware_id=identity, name=name, host='fixture.invalid', port=8540, unit=unit)
                               for unit, (identity, name) in enumerate(((main_id, 'Main'), (side_id, 'Side')), 1)])
            database.default(main_id)
            sessions, created = {}, []

            @contextmanager
            def managed(identity, _host0, _registry, *, notify, console_cache_size):
                self.assertIsNone(notify)
                created.append((identity, console_cache_size))
                socket = root / (identity[0] + '.sock')
                sessions[socket] = identity
                try:
                    yield socket
                finally:
                    sessions.pop(socket)

            def metadata(paths, _timeout):
                identity = sessions[paths[0]]
                return {identity: [dict(hardware_id=identity)]}

            commands = ('cache-size 0 @\nconnect Main\ncache-size 0x1001 Main\n'
                        'connect Side\ncache-size -1 @\n')
            with (patch.dict(os.environ, {'SOCK': ''}), patch.object(sys, 'stdin', StringIO(commands)),
                  patch('managed_target.managed_target', side_effect=managed),
                  patch('tm_network.target_sessions', side_effect=metadata),
                  patch('title_lifecycle.command', return_value='4097') as control,
                  redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
                self.assertEqual(main(['--registry', str(database.path), '--host0', str(root),
                                       '--sdk-quoting', 'interactive']), 0)
                control.assert_called_once_with(root / 'a.sock', 'cache-size 4097')
            self.assertEqual(created, [(main_id, 4096), (side_id, 4096)])
            self.assertEqual(sessions, {})
            self.assertEqual(out.getvalue().replace('tm-reports> ', ''), '')
            self.assertEqual(err.getvalue(), '[ERROR]: Invalid arg: -1\n')

    def test_stock_relay_logging_commands_control_the_existing_packet_log(self):
        from tm_relay import RelayServer, serve_cp_control

        with TemporaryDirectory(dir=runtime_temp_dir()) as folder, RelayServer(('127.0.0.1', 0)) as relay:
            root = Path(folder).resolve()
            socket = root / 'relay.sock'
            first, second, capture = (root / name for name in ('first file.pcap', 'second.pcap', 'capture.pcap'))
            options = ['--relay-control', str(socket)]
            with (serve_cp_control(relay, socket), redirect_stdout(StringIO()) as out,
                  redirect_stderr(StringIO()) as err):
                self.assertEqual(main([*options, 'set-logging-level', '42']), 0)
                self.assertEqual(main([*options, 'get-logging-level']), 0)
                self.assertEqual(main([*options, 'set-logging-level', '0xFFFFFFFF']), 0)
                self.assertEqual(main([*options, 'get-logging-level']), 0)
                self.assertEqual(main([*options, 'pcap', str(first), str(second), '0']), 255)
                self.assertFalse(first.exists())
                self.assertEqual(main([*options, 'pcap', str(first), str(second), '0x2']), 0)
                self.assertEqual(main([*options, 'pcap']), 0)

                def key(_count):
                    relay.packet_log.packet(('127.0.0.1', 12000), ('127.0.0.1', 8540), b'prompt fixture')
                    return 'x'

                with patch.object(sys, 'stdin', StringIO()) as stdin, patch.object(stdin, 'read', side_effect=key):
                    self.assertEqual(main([*options, 'netlog', str(capture)]), 0)
                self.assertEqual(main([*options, 'set-logging-level', 'service']), 255)
            self.assertTrue(first.is_file())
            self.assertTrue(capture.read_bytes().endswith(b'prompt fixture'))
            self.assertEqual(out.getvalue().splitlines(), [
                '[INFO] Logging level outside of acceptible range, using maximum value of 6',
                'LOG_LEVEL_MAX (6)',
                '[INFO] Logging level outside of acceptible range, using minimum value of 0',
                'LOG_LEVEL_NONE (0)',
                'Press any key to end...',
            ])
            self.assertEqual(err.getvalue().splitlines(), [
                '[ERROR]: Invalid size', '[ERROR]: Invalid argument, expected integer : service',
            ])

    def test_force_disconnect_uses_owned_and_temporary_paths_in_stock_order(self):
        identities = ['a' * 32, 'b' * 32, 'c' * 32]
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            database = TargetRegistry(root / 'targets.sqlite3')
            database.register([dict(hardware_id=identity, name=name, host='fixture.invalid', port=8540, unit=unit)
                               for unit, (identity, name) in enumerate(zip(identities, ('Main', 'Side', 'Fault')), 1)])
            database.default(identities[0])
            root_socket = root / 'owner.sock'
            actions = []

            @contextmanager
            def managed(identity, *_args, **_kwargs):
                self.assertEqual(identity, identities[0])
                yield root_socket
                actions.append(('release', identity))

            def peers(target):
                identity = target['hardware_id']
                actions.append(('peers', identity))
                if identity == identities[2]:
                    raise OSError('Fixture refused peer operation')

            commands = 'connect Main\nforce-disconnect Main Side Side Fault missing\n'
            with (patch.dict(os.environ, {'SOCK': ''}), patch.object(sys, 'stdin', StringIO(commands)),
                  patch('managed_target.managed_target', side_effect=managed),
                  patch('tm_network.target_sessions', return_value={identities[0]: [
                      dict(hardware_id=identities[0])]}),
                  patch('tm_network.force_disconnect_registered', side_effect=peers),
                  redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
                self.assertEqual(main(['--registry', str(database.path), '--host0', str(root),
                                       '--sdk-quoting', 'interactive']), 0)
            self.assertEqual(actions, [('peers', identities[1]), ('peers', identities[2]), ('release', identities[0])])
            self.assertEqual(out.getvalue().replace('tm-reports> ', ''), '')
            self.assertEqual(err.getvalue().splitlines(), [
                'Invalid target: missing', '[ERROR]: Operation failed on target Fault',
                'Fixture refused peer operation',
            ])

    def test_single_target_commands_route_saved_selectors_across_an_open_roster(self):
        primary_id, side_id, offline_id, duplicate_id = ('a' * 32, 'b' * 32, 'c' * 32, 'd' * 32)
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            database = TargetRegistry(root / 'targets.sqlite3')
            database.register([dict(hardware_id=identity, name=name, host='fixture.invalid', port=8540, unit=unit)
                               for unit, (identity, name) in enumerate(
                                   ((primary_id, side_id), (side_id, 'Side kit'), (offline_id, 'Offline kit'),
                                    (duplicate_id, 'Duplicate')), 1)])
            database.default(primary_id)
            database.cached_name(side_id, name='Native side')
            database.cached_name(primary_id, name='Duplicate')
            primary, side = root / 'main.sock', root / 'side.sock'
            paths = {primary: primary_id, side: side_id}

            def session(sockets, _timeout):
                identity = paths[sockets[0]]
                return {identity: [dict(hardware_id=identity)]}

            common = ['--registry', str(database.path), '--target-socket', str(side)]
            options = ['--socket', str(primary), *common]
            commands = (f'plist {side_id.upper()}\nthreadlist "NATIVE SIDE"\n'
                        'plist Duplicate\nplist "Offline kit"\nplist *\nplist\n')
            with (patch.dict(os.environ, {'SOCK': ''}), patch.object(sys, 'stdin', StringIO(commands)),
                  patch('tm_network.target_sessions', side_effect=session) as owners,
                  patch('tm_reports.subprocess.run', return_value=Mock(returncode=0)) as run,
                  redirect_stdout(StringIO()), redirect_stderr(StringIO()) as err):
                self.assertEqual(main([*options, '--sdk-quoting', 'interactive']), 0)
                self.assertEqual(main([*common, 'plist', 'side KIT']), 0)
                self.assertEqual(main([*common, '--target-socket', str(primary), 'plist']), 0)
                self.assertEqual(main([*common, 'plist']), 255)
            expected_script = str(SCRIPT.with_name('process_snapshot.py'))
            self.assertEqual([call.args[0] for call in run.call_args_list], [
                [sys.executable, expected_script, str(side), '--table'],
                [sys.executable, expected_script, str(side), '--all-threads', '--sdk-table'],
                [sys.executable, expected_script, str(primary), '--table'],
                [sys.executable, expected_script, str(side), '--table'],
                [sys.executable, expected_script, str(primary), '--table'],
            ])
            self.assertEqual(err.getvalue().splitlines(), [
                "[ERROR]: Target 'Duplicate' is ambiguous. Use its hardware ID.",
                '[ERROR]: No supplied control socket for DevKit Offline kit',
                "[ERROR]: This command does not support '*'",
                f'[ERROR]: No supplied control socket for DevKit {side_id}',
            ])
            self.assertTrue(any(call.args == ((side,), 5) for call in owners.call_args_list))

    def test_console_savedata_and_devices_use_the_requested_roster_owner(self):
        identities = ['a' * 32, 'b' * 32]
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            database = TargetRegistry(root / 'targets.sqlite3')
            database.register([dict(hardware_id=identity, name=name, host='fixture.invalid', port=8540, unit=unit)
                               for unit, (identity, name) in enumerate(zip(identities, ('Main', 'Side')), 1)])
            database.default(identities[0])
            primary, side = root / 'main.sock', root / 'side.sock'
            paths = {primary: identities[0], side: identities[1]}
            backup = root / 'save'
            backup.mkdir()

            def session(sockets, _timeout):
                identity = paths[sockets[0]]
                return {identity: [dict(hardware_id=identity)]}

            with (patch.dict(os.environ, {'SOCK': ''}),
                  patch('tm_network.target_sessions', side_effect=session),
                  patch('console_output.subscribed_console', return_value=nullcontext([])) as subscribed,
                  patch('title_lifecycle.command', return_value=str(root)) as control,
                  patch('title_lifecycle.run_operation') as submit,
                  patch('tm_reports.device_report', side_effect=lambda socket, name, identity:
                        dict(hardware_id=identity, name=name)) as devices,
                  redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
                options = ['--socket', str(primary), '--target-socket', str(side), '--registry', str(database.path)]
                self.assertEqual(main([*options, 'console', 'CSV', 'SIDE']), 0)
                self.assertEqual(main([*options, 'sd-install', '--plan', '/raw', str(backup), 'SIDE']), 0)
                self.assertEqual(main([*options, 'devices', '@']), 0)
                subscribed.assert_called_once_with(side)
                control.assert_called_once_with(side, 'file-serving-root')
                submit.assert_not_called()
            self.assertEqual([call.args[0] for call in devices.call_args_list], [side, primary])
            lines = out.getvalue().splitlines()
            self.assertEqual(json.loads(lines[-2])['native_path'], 'host0:/save')
            self.assertEqual([row['hardware_id'] for row in json.loads(lines[-1])], identities[::-1])
            self.assertEqual(err.getvalue(), '')

    def test_roster_selection_rechecks_cpid_before_dispatch(self):
        primary_id, side_id, other_id = ('a' * 32, 'b' * 32, 'c' * 32)
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            database = TargetRegistry(root / 'targets.sqlite3')
            database.register([dict(hardware_id=identity, name=name, host='fixture.invalid', port=8540, unit=unit)
                               for unit, (identity, name) in enumerate(
                                   ((primary_id, 'Main'), (side_id, 'Side'), (other_id, 'Other')), 1)])
            primary, side = root / 'main.sock', root / 'side.sock'
            side_visits = iter((side_id, other_id))

            def session(sockets, _timeout):
                identity = primary_id if sockets[0] == primary else next(side_visits)
                return {identity: [dict(hardware_id=identity)]}

            with (patch('tm_network.target_sessions', side_effect=session),
                  patch('tm_reports.subprocess.run') as run, redirect_stderr(StringIO()) as err):
                self.assertEqual(main(['--socket', str(primary), '--target-socket', str(side), '--registry',
                                       str(database.path), 'plist', 'Side']), 255)
                run.assert_not_called()
            self.assertIn('differs from the one on the control socket', err.getvalue())

    def test_interactive_connect_owns_selected_hosts_until_disconnect_or_eof(self):
        identities = ['a' * 32, 'b' * 32, 'c' * 32]
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            registry = TargetRegistry(root / 'targets.sqlite3')
            registry.register([dict(hardware_id=identity, name=name, host='fixture.invalid', port=8540, unit=unit)
                               for unit, (identity, name) in enumerate(zip(identities, ('Main', 'Side', 'Fault')), 1)])
            registry.default(identities[0])
            sessions, lifecycle = {}, []

            @contextmanager
            def managed(identity, host0, registry_path, *, notify):
                self.assertEqual(host0, root)
                self.assertEqual(registry_path, registry.path)
                self.assertIsNone(notify)
                lifecycle.append(('open', identity))
                if identity == identities[2]:
                    raise OSError('Fixture refused connection')
                path = root / (identity[0] + '.sock')
                sessions[path] = identity
                try:
                    yield path
                finally:
                    self.assertEqual(sessions.pop(path), identity)
                    lifecycle.append(('close', identity))

            def target_session(paths, _timeout):
                identity = sessions[paths[0]]
                return {identity: [dict(hardware_id=identity)]}

            commands = 'conn @\nlist\ndisconnect Side\nlist\nconnect Main\ndisconnect Fault\n'
            with (patch.dict(os.environ, {'SOCK': ''}), patch.object(sys, 'stdin', StringIO(commands)),
                  patch('managed_target.managed_target', side_effect=managed),
                  patch('tm_network.target_sessions', side_effect=target_session),
                  patch('tm_reports.stock_list', return_value=0) as report, redirect_stdout(StringIO()) as out,
                  redirect_stderr(StringIO()) as err):
                self.assertEqual(main(['--registry', str(registry.path), '--host0', str(root),
                                       '--sdk-quoting', 'interactive']), 0)
            self.assertEqual(report.call_args_list[0].args,
                             (root / 'a.sock', (root / 'b.sock',), registry.path))
            self.assertEqual(report.call_args_list[1].args, (root / 'a.sock', (), registry.path))
            self.assertEqual(lifecycle, [('open', identities[1]), ('open', identities[2]),
                                         ('open', identities[0]), ('close', identities[1]),
                                         ('close', identities[0])])
            self.assertEqual(sessions, {})
            self.assertEqual(out.getvalue().replace('tm-reports> ', ''), '[INFO] You are not connected to: Fault\n')
            self.assertEqual(err.getvalue(), '[ERROR]: Operation failed on target Fault\nFixture refused connection\n')

    def test_disconnect_uses_the_same_owner_socket_for_prepared_native_release(self):
        identity = FIXTURE_CPID
        commands = []

        def server(listener):
            for _ in range(3):
                client, _ = listener.accept()
                with client, client.makefile('rb') as stream:
                    client.settimeout(5)
                    command = stream.readline()
                    commands.append(command)
                    if command == b'target-session\n':
                        client.sendall(b'ok ' + json.dumps(dict(hardware_id=identity)).encode() + b'\n')
                    else:
                        self.assertEqual(command, b'prepare-session-release\n')
                        client.sendall(b'ok session-release ready\n')
                        commands.append(stream.readline())
                        client.sendall(b'ok session-release complete\n')

        with TemporaryDirectory(dir=runtime_temp_dir()) as folder, local_socket() as listener:
            root = Path(folder).resolve()
            registry = TargetRegistry(root / 'targets.sqlite3')
            registry.register([dict(hardware_id=identity, name='Fixture Kit', host='fixture.invalid', port=8540, unit=1)])
            path = root / 'control.sock'
            listener.bind(str(path))
            listener.listen()
            listener.settimeout(5)
            with (ThreadPoolExecutor(max_workers=1) as worker, redirect_stdout(StringIO()) as out,
                  redirect_stderr(StringIO()) as err):
                fixture = worker.submit(server, listener)
                self.assertEqual(main(['--registry', str(registry.path), '--socket', str(path), 'disconnect']), 0)
                fixture.result(5)
            self.assertEqual(out.getvalue(), '')
            self.assertEqual(err.getvalue(), '')
        self.assertEqual(commands, [b'target-session\n', b'target-session\n',
                                    b'prepare-session-release\n', b'release-session\n'])

    def test_help_lists_all_stock_variants_but_does_not_dispatch_external_actions(self):
        plain, internal, errors = StringIO(), StringIO(), StringIO()
        with patch('tm_reports.subprocess.run') as execute:
            with redirect_stdout(plain):
                self.assertEqual(main(['help']), 0)
            with redirect_stdout(internal):
                self.assertEqual(main(['help', 'InTeRnAl']), 0)
            with redirect_stderr(errors):
                self.assertEqual(main(['--socket', 'unused.sock', 'update', 'example.pup']), 255)
            execute.assert_not_called()
        def entries(output):
            return [line for line in output.getvalue().splitlines()
                    if line.startswith('  ') and not line.startswith('   ')]
        self.assertEqual(len(entries(plain)), 77)
        self.assertEqual(len(entries(internal)), 106)
        self.assertIn('  default', entries(plain))
        self.assertIn('  default DevKit', entries(plain))
        self.assertNotIn('  fsinfo', entries(plain))
        for command in ('fsinfo', 'get-logging-level', 'power', 'voltages'):
            self.assertIn('  ' + command, entries(internal))
        self.assertIn('tm_reports.py update [--inspect] PUP [DEVKIT]', plain.getvalue())
        self.assertIn('tm_reports.py recover-cp [--inspect | --usb-path PATH] FILE [DEVKIT]', internal.getvalue())
        self.assertIn('tm_reports.py update-cp [--inspect | --usb-path PATH] PUP [DEVKIT]', internal.getvalue())
        self.assertIn('tm_reports.py [--relay-control SOCKET | --registry FILE | --socket SOCKET] hostexec',
                      plain.getvalue())
        self.assertIn('Display state of hostexec flag.', plain.getvalue())
        self.assertIn('Enable/Disable support for launching a process on this host from a process running on a DevKit.',
                      plain.getvalue())
        self.assertIn('battery_monitor.py power', internal.getvalue())

    def test_help_matches_stock_aliases_with_original_command_names(self):
        for alias, expected in (('?', 'help'), ('Conn', 'connect'), ('DEL', 'delete'),
                                ('heap', 'heapdump'), ('kill', 'pkill'), ('PAIR', 'pair-ds3')):
            with self.subTest(alias=alias), redirect_stdout(StringIO()) as output:
                self.assertEqual(main([f'/help::{alias}']), 0)
                entries = [line.split()[0] for line in output.getvalue().splitlines()
                           if line.startswith('  ') and not line.startswith('   ')]
                self.assertEqual(entries, [expected])
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(main(['help', '/pair']), 0)
        self.assertIn('  help\n', output.getvalue())

    def test_help_selects_stock_public_internal_and_qualified_views_without_a_target(self):
        for arguments, visible, hidden in (
                ([], ('plist', 'pobjects', 'psockets'), ('threadlist', 'kernelthreads', 'pobjects-summary',
                                                       'breakpoints', 'pmemory', 'fsinfo', 'get-setting', 'get-swinfo')),
                (['/?', 'InTeRnAl'], ('threadlist', 'kernelthreads', 'pobjects-summary',
                                    'breakpoints', 'pmemory', 'fsinfo', 'get-setting', 'get-swinfo'), ()),
                (['-HELP', 'THREADLIST'], ('threadlist',), ('plist', 'kernelthreads')),
                (['help', 'missing'], ('plist', 'interactive'), ('threadlist',)),
                (['help', 'internal', 'ignored'], ('plist',), ('threadlist',))):
            with self.subTest(arguments=arguments), redirect_stdout(StringIO()) as out, \
                    patch('tm_reports.subprocess.run') as execute:
                result = main(arguments)
            self.assertEqual(result, 0)
            execute.assert_not_called()
            rows = [row.strip().split()[0] for row in out.getvalue().splitlines()
                    if row.startswith('  ') and not row.startswith('    ')]
            for name in visible:
                self.assertIn(name, rows)
            for name in hidden:
                self.assertNotIn(name, rows)

    def test_interactive_reuses_native_report_dispatch_and_continues_after_errors(self):
        commands = '/PoBjEcTs:"name with spaces"\nnot-a-command\npobjects-summary\nTHREADLIST\nBREAKPOINTS 19\n'
        with patch.object(sys, 'stdin', StringIO(commands)), redirect_stdout(StringIO()) as output, \
                redirect_stderr(StringIO()) as errors, patch('tm_reports.subprocess.run') as execute:
            execute.return_value.returncode = 0
            self.assertEqual(main(['--socket', '/tmp/test.sock', 'interactive']), 0)
        self.assertEqual(output.getvalue().count('tm-reports> '), 6)
        self.assertIn('Unknown command', errors.getvalue())
        self.assertIn('Invalid arguments', errors.getvalue())
        sock = str(Path('/tmp/test.sock'))
        self.assertEqual([call.args[0][2:] for call in execute.call_args_list],
                         [[sock, '--pobjects-yaml=name with spaces'],
                          [sock, '--all-threads', '--sdk-table'],
                          [sock, '--sdk-text', '--breakpoints=19']])

    def test_sdk_quoting_preserves_windows_operand_and_first_argument_rules(self):
        self.assertEqual(split_sdk_args(' "/LS" "ux0:/folder with spaces" "" '),
                         ['/LS', 'ux0:/folder with spaces', ''])
        self.assertEqual(split_sdk_args('/LS:"ux0:/folder with spaces"'),
                         ['/LS:"ux0:/folder', 'with', 'spaces'])
        self.assertEqual(split_sdk_args(r'stat "ux0:\data\folder"'), [r'stat', r'ux0:\data\folder'])
        self.assertEqual(split_sdk_args('stat "a""b c"'), ['stat', 'a"b', 'c'])
        self.assertEqual(split_sdk_args("stat 'a b'"), ['stat', "'a", "b'"])

    def test_interactive_network_reports_use_native_query_order_and_resume_after_refusal(self):
        interface = bytearray(260)
        struct.pack_into('<16s16sII', interface, 0, b'pppoe0', b'eth0', 8, 2)
        struct.pack_into('<4I', interface, 40, 0xc0000204, 0xc00002ff, 0xc0000205, 0xffffff00)
        struct.pack_into('<8I', interface, 192, *range(41, 49))
        dns = struct.pack('<2I', 0xc0000235, 0xcb007135)
        system = struct.pack('<4I', 111, 222, 333, 444)
        requests = (
            ((4, struct.pack('<I', 6), 0, struct.pack('<II', 6, 260) + interface),),
            ((6, b'', 0, dns), (0, b'', 0xe0000011, b'')),
            ((6, b'', 0, dns), (0, b'', 0, system)),
        )

        def serve(listener):
            for group in requests:
                client, _ = listener.accept()
                with client, client.makefile('rb') as wire:
                    client.settimeout(3)
                    self.assertEqual(wire.readline(), b'pipe 0x20000\n')
                    client.sendall(b'ok pipe 0x20000\n')
                    for opcode, arguments, result, payload in group:
                        length, = struct.unpack('<I', wire.read(4))
                        self.assertEqual(wire.read(length), bytes((0, 0x70, opcode, 0)) + arguments)
                        reply = struct.pack('<BBBBHHI', 1, 0x70, opcode + 1, 0, 0, 0, result) + payload
                        client.sendall(struct.pack('<I', len(reply)) + reply)
                    self.assertEqual(wire.read(1), b'')

        commands = 'ipconfig\n/IpCoNfIg:0X6\nnetstat extra\nnetstat\nipconfig bogus\nNETSTAT\n'
        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            path = Path(temp) / 'reports.sock'
            listener.bind(str(path))
            listener.settimeout(5)
            listener.listen()
            with ThreadPoolExecutor(max_workers=1) as fixture:
                served = fixture.submit(serve, listener)
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--socket', str(path),
                                         '--sdk-quoting', 'interactive'],
                                        input=commands, text=True, capture_output=True, timeout=8)
                served.result(5)
        self.assertEqual(result.returncode, 0, result.stderr)
        config, dns_only, stats = [report for report in result.stdout.split('tm-reports> ') if report]
        self.assertIn('Destination. . . . . . . . . . . . . . : eth0\n', config)
        self.assertIn('Broadcast Address. . . . . . . . . . . : 192.0.2.255\n', config)
        self.assertEqual(config.count('Emulator Statistics (Tx)'), 2)
        self.assertEqual([line.split(' : ')[1] for line in config.splitlines()[-2:]], ['47', '48'])
        self.assertEqual(dns_only, 'Primary DNS . . . . . . .  : 192.0.2.53\n'
                                   'Secondary DNS . . . . . .  : 203.0.113.53\n')
        self.assertEqual(stats, dns_only + 'Minimum Free Memory . . .  : 111\n'
                                            'Current Free Memory . . .  : 222\n'
                                            'Packet Count. . . . . . .  : 333\n'
                                            'Packet QoS Count. . . . .  : 444\n')
        self.assertIn("Invalid arguments for 'ipconfig'", result.stderr)
        self.assertIn("Invalid arguments for 'netstat'", result.stderr)
        self.assertIn('Not a valid interface name or index.', result.stderr)
        self.assertIn('0xe0000011', result.stderr)

    def test_interactive_sd_install_maps_existing_directories_and_preserves_native_results(self):
        from title_lifecycle import request_payload

        refusal = dict(success=False, done=True, loadp_result=0, dcmp_status=0x109, tool_result=0x80106b22,
                       message='Invalid savedata format.')
        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            path = Path(temp).resolve()
            owner, root = path / 'owner.sock', path / 'served root'
            root.mkdir()
            empty, outside = root / 'empty backup', path / 'outside'
            empty.mkdir()
            outside.mkdir()
            escaped = root / 'escape'
            escaped.symlink_to(outside, target_is_directory=True)
            listener.bind(str(owner))
            listener.listen()
            listener.settimeout(5)

            native = 'host0:/empty backup'
            steps = [('file-serving-root', str(root))]
            for index, (mode, opts) in enumerate(((2, {}), (0, {'userid': 0}), (1, {'raw': True}))):
                expected = struct.pack('<BBHIB3x', 0, 0x36, 0, mode, 0) + encode_string(native)
                self.assertEqual(request_payload('sd-install', native, options=opts), expected)
                if index == 1:
                    steps.append(('target-session', dict(hardware_id=FIXTURE_CPID)))
                steps.append(('file-serving-root', str(root)))
                steps.extend((('target-submit ' + json.dumps([None, 'sd-install', native, opts]), str(index)),
                              (f'title-operation-status {index}', refusal)))

            def serve():
                for command, reply in steps:
                    peer, _ = listener.accept()
                    with peer, peer.makefile('rb') as wire:
                        peer.settimeout(4)
                        self.assertEqual(wire.readline(), command.encode() + b'\n')
                        text = json.dumps(reply) if isinstance(reply, dict) else reply
                        peer.sendall(f'ok {text}\n'.encode())
                        self.assertEqual(wire.read(1), b'')

            commands = ('sd-install /raw\nsd-install /raw /userid:0\n'
                        f'sd-install /userid:0x0 "{empty}"\n'
                        f'sd-install "{path / "missing"}"\n'
                        f'sd-install "{empty}" *\nsd-install "{escaped}"\n'
                        f'/SD-INSTALL "{empty}"\n'
                        f'sd-install /userid:1 /userid:0 "{empty}" {FIXTURE_CPID}\n'
                        f'sd-install /raw /raw "{empty}"\n')
            with ThreadPoolExecutor(max_workers=1) as fixture:
                completed = fixture.submit(serve)
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--socket', str(owner),
                                         '--sdk-quoting', 'interactive'], input=commands, capture_output=True,
                                        text=True, timeout=8)
                completed.result(5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(list(map(json.loads, result.stdout.replace('tm-reports> ', '').splitlines())), [refusal] * 3)
        self.assertIn('No path specified', result.stderr)
        self.assertIn('Cannot use /raw mode and specify /userid', result.stderr)
        self.assertIn('Invalid user ID specified', result.stderr)
        self.assertIn('Path not found!', result.stderr)
        self.assertIn("does not support '*'", result.stderr)
        self.assertIn('under the active host0 root', result.stderr)

    def test_sd_install_plan_reports_served_cma_members_without_submitting(self):
        with TemporaryDirectory() as directory:
            host = Path(directory).resolve()
            root, outside = host / 'root', host / 'outside.psvmd'
            backup = root / 'backup'
            backup.mkdir(parents=True)
            image, metadata = backup / 'SAVEDATA.PSVIMG', backup / 'savedata.psvmd'
            image.write_bytes(b'image fixture')
            outside.write_bytes(b'outside')
            metadata.symlink_to(outside)

            socket_path = Path('/owned.sock')
            calls = []
            case = 'off'

            def query(path, command):
                self.assertEqual(path, socket_path)
                calls.append(command)
                return {'file-serving-root': str(root), 'fscase': case}[command]

            def plan(*flags):
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(main(['--socket', str(socket_path), 'sd-install', '--plan', *flags,
                                           str(backup)]), 0)
                return json.loads(output.getvalue())

            with (patch('title_lifecycle.command', side_effect=query),
                  patch('title_lifecycle.run_operation') as run):
                scoped = plan('/userid:0')
                self.assertEqual((scoped['mode'], scoped['user_slot'], scoped['native_path']),
                                 (0, 0, 'host0:/backup'))
                self.assertEqual(bytes.fromhex(scoped['loadp_payload']),
                                 struct.pack('<BBHIB3x', 0, 0x36, 0, 0, 0) + encode_string('host0:/backup'))
                self.assertFalse(scoped['archive_members_present'])
                self.assertEqual(scoped['archive_members'], {
                    'savedata.psvimg': dict(bytes=13, sha256=sha256(b'image fixture').hexdigest()),
                    'savedata.psvmd': dict(error='outside_host0'),
                })

                metadata.unlink()
                metadata.write_bytes(b'metadata fixture')
                self.assertTrue(plan()['archive_members_present'])
                case = 'on'
                exact = plan()
                self.assertEqual(exact['archive_members']['savedata.psvimg'], dict(error='missing'))
                self.assertFalse(exact['archive_members_present'])
                self.assertEqual((exact['mode'], exact['user_slot']), (2, None))
                raw = plan('/raw')
                self.assertEqual(raw['mode'], 1)
                self.assertNotIn('archive_members', raw)

            self.assertEqual(calls, ['file-serving-root', 'fscase'] * 3 + ['file-serving-root'])
            run.assert_not_called()
            self.assertEqual((image.read_bytes(), metadata.read_bytes(), outside.read_bytes()),
                             (b'image fixture', b'metadata fixture', b'outside'))

    def test_interactive_title_mount_uses_the_owned_rdrfp_pipe_and_preserves_refusal(self):
        from app_data import MOUNT, UNMOUNT, mount_payload

        title = 'VDAT00041'
        passcode = os.urandom(8).hex() + ' é'
        requests = [
            (MOUNT, mount_payload(title, passcode.encode()), 0),
            (MOUNT, mount_payload(title, b''), 0x12080),
            (UNMOUNT, mount_payload(title), 0),
        ]

        def serve(listener):
            for opcode, request, result in requests:
                if opcode == UNMOUNT:
                    peer, _ = listener.accept()
                    with peer, peer.makefile('rb') as wire:
                        peer.settimeout(4)
                        self.assertEqual(wire.readline(), b'target-session\n')
                        peer.sendall(b'ok ' + json.dumps(dict(hardware_id=FIXTURE_CPID)).encode() + b'\n')
                        self.assertEqual(wire.read(1), b'')
                peer, _ = listener.accept()
                with peer, peer.makefile('rb') as wire:
                    peer.settimeout(4)
                    self.assertEqual(wire.readline(), b'pipe 0x12000\n')
                    peer.sendall(b'ok pipe 0x12000\n')
                    length, = struct.unpack('<I', wire.read(4))
                    self.assertTrue(wire.read(length) == struct.pack('<II', opcode, 1) + request)
                    reply = struct.pack('<III', opcode + 1, 1, result)
                    peer.sendall(struct.pack('<I', len(reply)) + reply)
                    self.assertEqual(wire.read(1), b'')

        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            owner = Path(temp) / 'owner.sock'
            listener.bind(str(owner))
            listener.listen()
            listener.settimeout(5)
            words = (f'mount-title {title}\nmount-title {title} "{passcode}" *\n'
                     f'/MOUNT-TITLE {title} "{passcode}"\nmount-title {title} ""\n'
                     f'unmount-title {title} {FIXTURE_CPID}\n')
            with ThreadPoolExecutor(max_workers=1) as fixture:
                completed = fixture.submit(serve, listener)
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--socket', str(owner),
                                         '--sdk-quoting', 'interactive'], input=words, capture_output=True,
                                        text=True, encoding='utf-8', timeout=8)
                completed.result(5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.replace('tm-reports> ', ''), '')
        self.assertFalse(passcode in result.stderr)
        self.assertIn("Invalid arguments for 'mount-title'", result.stderr)
        self.assertIn("does not support '*'", result.stderr)
        self.assertIn('0x00012080', result.stderr)

    def test_interactive_fs_mount_uses_shared_area_mode_and_retains_native_refusal(self):
        from app_data import MOUNT, UNMOUNT

        def serve(listener):
            for opcode, result in ((MOUNT, 0x12002), (UNMOUNT, 0)):
                if opcode == UNMOUNT:
                    peer, _ = listener.accept()
                    with peer, peer.makefile('rb') as wire:
                        peer.settimeout(4)
                        self.assertEqual(wire.readline(), b'target-session\n')
                        peer.sendall(b'ok ' + json.dumps(dict(hardware_id=FIXTURE_CPID)).encode() + b'\n')
                        self.assertEqual(wire.read(1), b'')
                peer, _ = listener.accept()
                with peer, peer.makefile('rb') as wire:
                    peer.settimeout(4)
                    self.assertEqual(wire.readline(), b'pipe 0x12000\n')
                    peer.sendall(b'ok pipe 0x12000\n')
                    length, = struct.unpack('<I', wire.read(4))
                    self.assertEqual(wire.read(length),
                                     struct.pack('<IIB23x', opcode, 1, 0x80))
                    reply = struct.pack('<III', opcode + 1, 1, result)
                    peer.sendall(struct.pack('<I', len(reply)) + reply)
                    self.assertEqual(wire.read(1), b'')

        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            owner = Path(temp) / 'owner.sock'
            listener.bind(str(owner))
            listener.listen()
            listener.settimeout(5)
            words = (f'mount-fs\nmount-fs ux0:\n/MOUNT-FS UX0\n'
                     f'unmount-fs ux0 *\nunmount-fs ux0 {FIXTURE_CPID}\n')
            with ThreadPoolExecutor(max_workers=1) as fixture:
                completed = fixture.submit(serve, listener)
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--socket', str(owner),
                                         '--sdk-quoting', 'interactive'], input=words, capture_output=True,
                                        text=True, encoding='utf-8', timeout=8)
                completed.result(5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.replace('tm-reports> ', ''), '')
        invalid_count, invalid_type, native_refusal, unresolved_owner = result.stderr.splitlines()
        self.assertIn("Invalid arguments for 'mount-fs'", invalid_count)
        self.assertEqual(invalid_type, '[ERROR]: Invalid mount type')
        self.assertIn('0x00012002', native_refusal)
        self.assertIn("does not support '*'", unresolved_owner)

    def test_interactive_get_network_reads_yaml_and_preserves_output_on_refusal(self):
        from tm_diagnostics import sdk_emulation_yaml

        parameters = bytearray(512)
        struct.pack_into('<4HI', parameters, 0, 3, 1, 2, 0, 1)
        struct.pack_into('<64H', parameters, 48, *range(1, 65))
        requests = [(3, 0, 0), (3, 2, 0), (2, 4, 0xe0000011)]

        def serve(listener):
            for interface, config, result in requests:
                client, _ = listener.accept()
                with client, client.makefile('rb') as wire:
                    client.settimeout(3)
                    self.assertEqual(wire.readline(), b'pipe 0x20000\n')
                    client.sendall(b'ok pipe 0x20000\n')
                    length, = struct.unpack('<I', wire.read(4))
                    self.assertEqual(wire.read(length), bytes((0, 0x70, 8, 0)) + struct.pack('<II', interface, config))
                    reply = struct.pack('<BBBBHHI', 1, 0x70, 9, 0, 0, 0, result)
                    if not result:
                        reply += struct.pack('<II', interface, 512) + parameters
                    client.sendall(struct.pack('<I', len(reply)) + reply)
                    self.assertEqual(wire.read(1), b'')

        profile = sdk_emulation_yaml(parameters)
        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            root = Path(temp)
            path, output, refused = root / 'reports.sock', root / 'Profile with spaces.yaml', root / 'refused.yaml'
            output.write_text('old output' * 600)
            refused.write_text('kept on refused read')
            listener.bind(str(path))
            listener.settimeout(5)
            listener.listen()
            commands = ('get-network wlan0\nget-network bogus 0\nget-network wlan0 bogus\n'
                        f'/GET-NETWORK WLan0 0\nget-network 0x3 0x2 "{output}"\n'
                        f'get-network eth0 4 "{refused}"\n')
            with ThreadPoolExecutor(max_workers=1) as fixture:
                served = fixture.submit(serve, listener)
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--socket', str(path),
                                         '--sdk-quoting', 'interactive'],
                                        input=commands, text=True, capture_output=True, timeout=8)
                served.result(5)
            self.assertEqual(output.read_bytes(), profile.encode())
            self.assertEqual(refused.read_text(), 'kept on refused read')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.replace('tm-reports> ', ''), profile)
        self.assertIn("Invalid arguments for 'get-network'", result.stderr)
        self.assertIn('Not a valid interface name or index.', result.stderr)
        self.assertIn('Expected a decimal or hexadecimal unsigned integer', result.stderr)
        self.assertIn('0xe0000011', result.stderr)

    def test_interactive_set_network_reuses_the_owner_and_waits_for_native_ack(self):
        parameters = struct.pack('<H', 3) + bytes(510)
        requests = [(3, 0, parameters, 0), (3, 1, bytes(512), 0), (2, 2, bytes(512), 0xe0000011)]

        def serve(listener):
            for interface, config, profile, result in requests:
                client, _ = listener.accept()
                with client, client.makefile('rb') as wire:
                    client.settimeout(3)
                    self.assertEqual(wire.readline(), b'pipe 0x20000\n')
                    client.sendall(b'ok pipe 0x20000\n')
                    length, = struct.unpack('<I', wire.read(4))
                    header = bytes((0, 0x70, 10, 0)) + struct.pack('<III', interface, config, 512)
                    self.assertEqual(wire.read(length), header + profile)
                    reply = struct.pack('<BBBBHHI', 1, 0x70, 11, 0, 0, 0, result)
                    client.sendall(struct.pack('<I', len(reply)) + reply)
                    self.assertEqual(wire.read(1), b'')

        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            root = Path(temp)
            path, profile, invalid = root / 'owner.sock', root / 'WLAN fixture 2', root / 'invalid.yaml'
            profile.write_text('stock profile fixture')
            invalid.write_text('invalid profile fixture')
            listener.bind(str(path))
            listener.settimeout(5)
            listener.listen()
            commands = ('set-network wlan0\nset-network bogus 1\nset-network wlan0 missing.yaml\n'
                        f'set-network wlan0 "{invalid}"\n'
                        f'/SET-NETWORK WLan0 "{profile}"\nset-network 0x3 0x1\nset-network eth0 2\n')
            with (ThreadPoolExecutor(max_workers=1) as fixture, patch.object(sys, 'stdin', StringIO(commands)),
                  redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err,
                  patch('tm_diagnostics.read_sdk_emulation', side_effect=[ValueError('invalid profile'), parameters])
                  as load):
                served = fixture.submit(serve, listener)
                self.assertEqual(main(['--socket', str(path), '--sdk-quoting', 'interactive']), 0)
                served.result(5)
            self.assertEqual([call.args for call in load.call_args_list], [(invalid,), (profile,)])
        self.assertEqual(out.getvalue().replace('tm-reports> ', ''), '')
        errors = err.getvalue()
        self.assertIn("Invalid arguments for 'set-network'", errors)
        self.assertIn('Not a valid interface name or index.', errors)
        self.assertIn('Expected a decimal or hexadecimal unsigned integer', errors)
        self.assertIn('invalid profile', errors)
        self.assertIn('0xe0000011', errors)

    def test_interactive_read_only_additions_preserve_order_after_invalid_commands(self):
        commands = '''
devices kit other
devices
/LS "ux0:/folder with spaces"
stat --literal-path
stat ux0:/data/*.txt
undefined
settings
SWINFO
'''
        device_state = [dict(name='ux0:', used_bytes=17, free_bytes=91)]
        entries = dict(entries=[dict(name='example.dat')])
        metadata = dict(size=19, mode=0x81ff)
        matches = [dict(path='ux0:/data/example.txt', metadata=metadata)]
        cp = Mock()
        cp.settings.return_value = [dict(name='ExampleInteger', type=0, value=23)]
        cp.properties.return_value = ([dict(name='FixtureFirmware', type=2, value='3.650')], b'')
        with (patch.object(sys, 'stdin', StringIO(commands)), redirect_stdout(StringIO()) as out,
              redirect_stderr(StringIO()) as err, patch('deci4p_client.Pipe') as pipe,
              patch('app_data.AppData') as app_data, patch('app_data.stat_files', return_value=matches) as stat_glob,
              patch('tm_reports.registered_cp', side_effect=lambda *_args: nullcontext((cp, 9))) as connect,
              patch('tm_reports.subprocess.run') as process):
            device = app_data.return_value
            device.devices.return_value = device_state
            device.listdir.return_value = entries
            device.stat.return_value = metadata
            self.assertEqual(main(['--socket', '/tmp/test.sock', '--sdk-quoting', 'interactive']), 0)
            self.assertEqual([call.args for call in pipe.call_args_list], [(Path('/tmp/test.sock'), RDRFP)] * 4)
            device.devices.assert_called_once_with()
            device.listdir.assert_called_once_with('ux0:/folder with spaces')
            device.stat.assert_called_once_with('--literal-path')
            stat_glob.assert_called_once_with(device, 'ux0:/data/*.txt')
            self.assertEqual([call.args for call in connect.call_args_list], [(Path('/tmp/test.sock'), None)] * 2)
            cp.settings.assert_called_once_with(unit=9)
            cp.properties.assert_called_once_with([], runtime=True, unit=9)
            cp.set_setting.assert_not_called()
            process.assert_not_called()
        output = out.getvalue().replace('tm-reports> ', '').splitlines()
        self.assertEqual([json.loads(line) for line in output[:4]], [device_state, entries, metadata, matches])
        self.assertEqual(output[4:], ['ExampleInteger', '<integer>:0x17', '',
                                       'FixtureFirmware', '<string>:3.650', ''])
        self.assertIn("Invalid arguments for 'devices'", err.getvalue())
        self.assertIn("Unknown command 'undefined'", err.getvalue())

    def test_devices_validates_an_explicit_selector_without_opening_an_unmatched_target(self):
        identity = FIXTURE_CPID
        session = dict(hardware_id=identity, unit=9)
        with (patch('tm_network.target_sessions', return_value={identity: [session]}),
              patch('tm_targets.TargetRegistry') as registry, patch('deci4p_client.Pipe') as pipe,
              redirect_stderr(StringIO()) as error):
            registry.return_value.get.return_value = dict(hardware_id='5a' * 16)
            self.assertEqual(main(['--socket', '/tmp/test.sock', 'devices', 'different target']), 255)
            self.assertEqual(main(['--socket', '/tmp/test.sock', 'devices', '*']), 255)
            pipe.assert_not_called()
        self.assertIn('differs from the one on the control socket', error.getvalue())
        self.assertIn("does not support '*'", error.getvalue())

    def test_devices_selector_order_results_and_owned_scope(self):
        identities = ['a' * 32, 'b' * 32, 'c' * 32, 'd' * 32]
        names = ['Default', 'Kit Game', 'Kit Tools', 'Without Owner']
        devices = [dict(name='ux0:', free_bytes=17)]
        with TemporaryDirectory(dir=runtime_temp_dir()) as sandbox:
            directory = Path(sandbox).resolve()
            registry = directory / 'targets.sqlite3'
            TargetRegistry(registry).register([dict(hardware_id=identity, name=name, host='invalid.test',
                                                   port=8540, unit=index + 1)
                                              for index, (identity, name) in enumerate(zip(identities, names))])
            TargetRegistry(registry).default(identities[0])
            paths = tuple(directory / (f'owner-{i}.sock') for i in range(3))
            def session(sockets, _timeout):
                identity = identities[paths.index(sockets[0])]
                return {identity: [{'hardware_id': identity}]}
            options = ['--registry', str(registry)]
            for path in (*paths, paths[0]):
                options.extend(('--devices-socket', str(path)))
            for selectors, expected, operations, invalid in (
                    ([], [0], [0], []), (['*'], [1, 2, 3, 0], [1, 2, 0], []), (['@'], [1, 2, 3, 0], [1, 2, 0], []),
                    (['Default', 'Kit Tools', 'KIT GAME', 'Kit*', 'absent'], [2, 1, 0], [2, 1, 0], ['absent']),
                    (['@', 'Kit Game'], [1], [1], ['@']), (['Kit Tools'], [2], [2], []), (['nobody'], [], [], ['nobody'])):
                with (self.subTest(selectors=selectors), patch('tm_network.target_sessions', side_effect=session) as owners,
                      patch('tm_network.NetworkLink') as network, patch('deci4p_client.Pipe') as pipe,
                      patch('app_data.AppData') as app_data, redirect_stdout(StringIO()) as out,
                      redirect_stderr(StringIO()) as err):
                    replies = {0: devices, 1: RdrfpError(DEVICES, RDRFP + 13), 2: OSError('fixture read failure')}
                    app_data.return_value.devices.side_effect = [replies[i] for i in operations]
                    result = main([*options, 'devices', *selectors])
                    self.assertEqual(result, 0 if {0, 1}.intersection(expected) else 255)
                    self.assertEqual([call.args for call in pipe.call_args_list], [(paths[i], RDRFP) for i in operations])
                    self.assertEqual(len(owners.call_args_list), 3 if expected else 0)
                    network.assert_not_called()
                    for unmatched in invalid:
                        self.assertIn(f'Invalid target: {unmatched}', err.getvalue())
                    if not expected:
                        self.assertEqual(out.getvalue(), '')
                        self.assertIn('[INFO] No DevKits found\n', err.getvalue())
                        continue
                    report = json.loads(out.getvalue())
                    self.assertEqual([row['hardware_id'] for row in report], [identities[i] for i in expected])
                    if 0 in expected:
                        self.assertEqual(report[expected.index(0)]['devices'], devices)
                    if 1 in expected:
                        self.assertEqual(report[expected.index(1)]['result'], RDRFP + 13)
                        self.assertIn('RDRFP_ERROR_EACCES 0x1200d', err.getvalue())
                    if 3 in expected:
                        self.assertIn('No supplied control socket', report[expected.index(3)]['error'])

    def test_collections_reject_multi_target_selectors_before_any_target_read(self):
        for operation in ('settings', 'swinfo'):
            for selectors in (['*'], ['@'], ['Kit One', 'Kit Two']):
                with (self.subTest(operation=operation, selectors=selectors), redirect_stderr(StringIO()) as err,
                      patch('tm_network.target_sessions') as sockets, patch('tm_network.NetworkLink') as network):
                    self.assertEqual(main(['--socket', '/tmp/test.sock', operation, *selectors]), 255)
                    self.assertTrue(err.getvalue())
                    sockets.assert_not_called()
                    network.assert_not_called()

    def test_devices_combined_stock_table_uses_only_checked_owner_metadata(self):
        identities = [letter * 32 for letter in 'abcd']
        live_names = ['', 'Visible kit 😀', 'Standby kit', 'Wrong kit']
        paths = tuple(Path(f'/tmp/device-table-{index}.sock').resolve() for index in range(4))
        sessions = [dict(hardware_id=identity, unit=index + 1, host='fixture.test', port=8540 + index)
                    for index, identity in enumerate(identities)]
        records = [dict(session, name=f'Saved alias {index}', is_default=index == 0)
                   for index, session in enumerate(sessions)]
        cp = [Mock() for _ in sessions]
        for index, link in enumerate(cp):
            link.hardware_id.return_value = 'e' * 32 if index == 3 else identities[index]
            link.setting.return_value = dict(value=live_names[index])
            link.power_state.return_value = 0x200 if index == 2 else 0x100

        def owner(sockets, _timeout):
            session = sessions[paths.index(sockets[0])]
            return {session['hardware_id']: [session]}

        def metadata(host, port, timeout):
            self.assertEqual((host, timeout), ('fixture.test', 5))
            return nullcontext(cp[port - 8540])

        options = ['--sdk-fs-text']
        for path in paths:
            options.extend(('--devices-socket', str(path)))
        with (patch('tm_network.target_sessions', side_effect=owner) as owners,
              patch('tm_network.NetworkLink', side_effect=metadata) as network,
              patch('tm_targets.TargetRegistry') as registry,
              patch('deci4p_client.Pipe') as pipe, patch('app_data.AppData') as app_data,
              redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
            registry.return_value.targets.return_value = records
            app_data.return_value.devices.side_effect = [
                [dict(name='ux0:', used_bytes=32, free_bytes=240)],
                [dict(name='ux0:', used_bytes=5135335424, free_bytes=2867396608),
                 dict(name='Memory Card:', used_bytes=32, free_bytes=240)],
            ]
            self.assertEqual(main([*options, 'devices', '@']), 0)

        self.assertEqual([call.args for call in owners.call_args_list], [((path,), 5) for path in paths])
        self.assertEqual([call.args[1] for call in network.call_args_list], [8541, 8542, 8543, 8540])
        self.assertEqual([call.args for call in pipe.call_args_list], [(paths[1], RDRFP), (paths[0], RDRFP)])
        for index, link in enumerate(cp):
            link.hardware_id.assert_called_once_with(index + 1)
            link.connect.assert_not_called()
            if index != 3:
                link.setting.assert_called_once_with(TARGET_NAME, unit=index + 1)
                link.power_state.assert_called_once_with(index + 1)
            else:
                link.setting.assert_not_called()
                link.power_state.assert_not_called()
        lines = out.getvalue().splitlines()
        self.assertEqual(lines[0].split(), ['Target', 'Device', 'Used', 'Free'])
        self.assertTrue(lines[1].startswith('Visible kit 😀'))
        self.assertTrue(lines[2].startswith('Standby kit'))
        self.assertTrue(lines[3].startswith('a' * 32))
        self.assertTrue(lines[4].startswith(' ' * 33 + 'Memory Card:'))
        self.assertEqual(lines[5], '')
        self.assertIn('Operation failed on target Saved alias 3', err.getvalue())
        self.assertIn('hardware ID changed', err.getvalue())

    def test_interactive_file_copy_mutates_only_explicit_paths_on_the_owned_socket(self):
        from app_data import CLOSE, CREATE, EXCLUSIVE, MKDIR, OPEN, OPTIONS, OWNER_READ_WRITE, READ, READ_ONLY
        from app_data import READ_PIECE, RENAME, RMDIR, WRITE, WRITE_FIRST, WRITE_ONLY
        from deci4p_wire import read_string

        base = 'ux0:/data/scratch directory'
        native = base + '/posted.bin'
        renamed = base + '/renamed.bin'
        data = b'fixture transfer'
        regular = FILE_STAT.pack(0o100600, 0, 0, len(data), 0, 0, 0)
        directory = FILE_STAT.pack(0o40700, 0, 0, 0, 0, 0, 0)
        fd = struct.pack('<I', 31)
        options = struct.pack('<4I', 1, 0x10000000, 4, 8)
        staged = ''

        def serve(listener):
            nonlocal staged
            for operation in ('mkdir', 'upload', 'download', 'mv', 'rmdir'):
                client, _ = listener.accept()
                with client, client.makefile('rb') as wire:
                    client.settimeout(3)
                    self.assertEqual(wire.readline(), b'pipe 0x12000\n')
                    client.sendall(b'ok pipe 0x12000\n')

                    def reply(opcode, expected, result=0, payload=b''):
                        length, = struct.unpack('<I', wire.read(4))
                        request = wire.read(length)
                        actual, tag = REQUEST.unpack_from(request)
                        self.assertEqual(actual, opcode)
                        if expected is not None:
                            self.assertEqual(request[REQUEST.size:], expected)
                        frame = REQUEST.pack(opcode + 1, tag) + struct.pack('<I', result) + payload
                        client.sendall(struct.pack('<I', len(frame)) + frame)
                        return request[REQUEST.size:]

                    if operation == 'mkdir':
                        reply(MKDIR, struct.pack('<I', OWNER_READ_WRITE) + encode_string(base))
                    elif operation == 'upload':
                        reply(STAT, encode_string(native), RDRFP + 2)
                        request = reply(OPEN, None, payload=fd + regular)
                        self.assertEqual(struct.unpack_from('<II', request),
                                         (WRITE_ONLY | CREATE | EXCLUSIVE, OWNER_READ_WRITE))
                        staged, end = read_string(request, 8)
                        self.assertEqual(end, len(request))
                        self.assertTrue(staged.startswith(base + '/.cpio-'))
                        reply(OPTIONS, b'', payload=options)
                        reply(WRITE, struct.pack('<IIQI', 31, WRITE_FIRST, 0, len(data)) + data,
                              payload=struct.pack('<I', len(data)))
                        reply(CLOSE, fd)
                        reply(RENAME, encode_string(staged) + encode_string(native))
                    elif operation == 'download':
                        reply(STAT, encode_string(native), payload=regular)
                        reply(OPEN, struct.pack('<II', READ_ONLY, 0) + encode_string(native), payload=fd + regular)
                        reply(READ, struct.pack('<IIQI', 31, 0, 0, len(data)),
                              payload=READ_PIECE.pack(0, 1, 1, len(data)) + data)
                        reply(CLOSE, fd)
                    elif operation == 'mv':
                        reply(RENAME, encode_string(native) + encode_string(renamed))
                    else:
                        name = b'empty Alpha\0'
                        entry = directory + struct.pack('<I', len(name)) + name
                        entry += bytes((-len(entry)) % 8)
                        reply(OPENDIR, encode_string(base), payload=fd)
                        request = struct.pack('<III', 31, 0, 0x10000)
                        reply(READDIR, request, payload=fd + directory + struct.pack('<II', 1, len(entry)) + entry)
                        reply(READDIR, request, payload=fd + directory + bytes(8))
                        reply(CLOSEDIR, fd)
                        reply(RMDIR, encode_string(base + '/empty Alpha'))
                    self.assertEqual(wire.read(1), b'')

        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            root = Path(temp)
            path, source, output = root / 'reports.sock', root / 'input α.bin', root / 'output β.bin'
            source.write_bytes(data)
            output.write_bytes(b'older destination has a trailing part')
            commands = (f'mkdir "{base}"\ncp --recursive "{source}" "{base}"\n'
                        f'cp "{source}" "{native}"\ncp "{native}" "{output}"\n'
                        f'mv "{native}" "{renamed}"\nrmdir "{base}/empty A*"\n')
            listener.bind(str(path))
            listener.settimeout(5)
            listener.listen()
            with ThreadPoolExecutor(max_workers=1) as fixture:
                served = fixture.submit(serve, listener)
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--socket', str(path),
                                         '--sdk-quoting', 'interactive'], input=commands, text=True,
                                        encoding='utf-8', capture_output=True, timeout=10)
                served.result(5)
            self.assertEqual(output.read_bytes(), data)
            expected = (f"[INFO]: `{source}' -> `{native}'\n. Success\n"
                        f"[INFO]: `{native}' -> `{output}'\n. Success\n"
                        f"[INFO]: Removed `{base}/empty Alpha'\n")
            self.assertEqual(result.stdout.replace('tm-reports> ', ''), expected)
        self.assertEqual((result.returncode, result.stderr),
                         (0, "[ERROR]: Invalid argument to cp, '--recursive'\n"))

    def test_interactive_manifest_and_rm_preserve_stock_forms_and_native_refusal(self):
        from app_data import NoMatchingFiles, UNLINK

        root = Path('/fixture/private-root')
        native = 'ux0:/data/private-root'
        control = Path('/fixture/copy.sock')
        commands = (
            f'cpio --reverse "{native}" "entries list.txt"\n'
            f'cpio "{native}" "entries list.txt"\n'
            f'/CpIo -R "{native}" "entries list.txt"\n'
            f'rm --recursive "{native}/tree"\n'
            f'rm "{native}/odd*.dat"\nrm "{native}/missing"\n'
            f'rm "{native}/vanished"\n/rm -r "{native}/tree"\n'
        )
        directions = []

        def copy(device, target, manifest, cwd, *, reverse, replace, on_copy, stock_order):
            self.assertEqual((target, manifest, cwd), (native, Path('entries list.txt'), root))
            self.assertTrue(replace and stock_order)
            directions.append(reverse)
            host_file = str(root / 'sub folder/data.bin')
            remote_file = native + '/sub folder/data.bin'
            source, destination = (remote_file, host_file) if reverse else (host_file, remote_file)
            on_copy(source, destination, 42)

        def remove(device, path, *, recursive, on_remove):
            if path.endswith('/missing'):
                raise NoMatchingFiles(UNLINK, RDRFP + 2)
            if path.endswith('/vanished'):
                raise RdrfpError(UNLINK, RDRFP + 2)
            if recursive:
                self.assertEqual(path, native + '/tree')
                on_remove(path + '/nested.dat', False)
                on_remove(path, True)
            else:
                self.assertEqual(path, native + '/odd*.dat')
                on_remove(native + '/odd one.dat', False)
                on_remove(native + '/odd two.dat', False)

        with (patch.object(sys, 'stdin', StringIO(commands)), redirect_stdout(StringIO()) as out,
              redirect_stderr(StringIO()) as err, patch('deci4p_client.Pipe') as pipe,
              patch('tm_reports.Path.cwd', return_value=root),
              patch('app_data.copy_manifest', side_effect=copy),
              patch('app_data.remove_files', side_effect=remove)):
            self.assertEqual(main(['--socket', str(control), '--sdk-quoting', 'interactive']), 0)
        self.assertEqual(directions, [False, True])
        self.assertEqual([call.args for call in pipe.call_args_list], [(control, RDRFP)] * 6)
        self.assertEqual(out.getvalue().replace('tm-reports> ', ''),
                         f"[INFO]: `sub folder/data.bin' -> `{native}/sub folder/data.bin'\n. Success\n"
                         f"[INFO]: `{native}/sub folder/data.bin' -> `sub folder/data.bin'\n. Success\n"
                         f"[INFO]: Removed `{native}/odd one.dat'\n[INFO]: Removed `{native}/odd two.dat'\n"
                         f"[INFO]: removed : `{native}/tree/nested.dat'\n"
                         f"[INFO]: removed directory: `{native}/tree'\n")
        self.assertEqual(err.getvalue(), "[ERROR]: Invalid argument to cpio, '--reverse'\n"
                         "[ERROR]: Invalid argument to rm, '--recursive'\n"
                         f"[ERROR]: Cannot remove `{native}/missing': No such file or directory.\n"
                         "[ERROR]: RDRFP_ERROR_ENOENT 0x12002\n")

    def test_interactive_filesystem_reports_use_only_read_requests_on_one_framed_socket(self):
        folder = 'ux0:/folder with spaces'
        file_name = 'example α.dat'
        file_path = 'ux0:/fixture.bin'
        directory = FILE_STAT.pack(0o40755, 1, 2, 0, 0, 0, 0)
        metadata = FILE_STAT.pack(0o100644, 1, 23, 42, 0, 0, 0)
        label = b'ux0:\0'
        native_device = DEVICE.pack(DEVICE.size + 8, 0, 1, b'\xff\0\0\0', 1024, 512, len(label))
        native_device += label.ljust(8, b'\0')
        name = file_name.encode() + b'\0'
        entry = metadata + struct.pack('<I', len(name)) + name
        entry += bytes((-len(entry)) % 8)
        fd = struct.pack('<I', 0x3a)
        read = struct.pack('<III', 0x3a, 0, 0x10000)
        groups = (
            ((DEVICES, b'', struct.pack('<I', 1) + native_device),),
            ((OPENDIR, encode_string(folder), fd),
             (READDIR, read, fd + directory + struct.pack('<II', 1, len(entry)) + entry),
             (READDIR, read, fd + directory + struct.pack('<II', 0, 0)),
             (CLOSEDIR, fd, b'')),
            ((STAT, encode_string(file_path), metadata),),
        )

        def serve(listener):
            for group in groups:
                client, _ = listener.accept()
                with client, client.makefile('rb') as wire:
                    client.settimeout(3)
                    self.assertEqual(wire.readline(), b'pipe 0x12000\n')
                    client.sendall(b'ok pipe 0x12000\n')
                    for opcode, request, payload in group:
                        size, = struct.unpack('<I', wire.read(4))
                        body = wire.read(size)
                        actual, tag = REQUEST.unpack_from(body)
                        self.assertEqual((actual, body[REQUEST.size:]), (opcode, request))
                        reply = REQUEST.pack(opcode + 1, tag) + struct.pack('<I', 0) + payload
                        client.sendall(struct.pack('<I', len(reply)) + reply)

        commands = f'devices\n"/LS" "{folder}"\nstat\nunknown-command\nKiLl\nstat "{file_path}"\n'
        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            path = Path(temp) / 'reports.sock'
            listener.bind(str(path))
            listener.settimeout(5)
            listener.listen()
            with ThreadPoolExecutor(max_workers=1) as fixture:
                served = fixture.submit(serve, listener)
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--socket', str(path),
                                         '--sdk-quoting', 'interactive'],
                                        input=commands, text=True, capture_output=True, timeout=8)
                served.result(5)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [json.loads(line) for line in result.stdout.replace('tm-reports> ', '').splitlines()]
        self.assertEqual(len(rows), 3)
        self.assertEqual((rows[0][0]['name'], rows[0][0]['free_bytes']), ('ux0:', 512))
        self.assertEqual((rows[1]['entries'][0]['name'], rows[1]['entries'][0]['size']), (file_name, 42))
        self.assertEqual((rows[2]['file_id'], rows[2]['size']), (23, 42))
        self.assertIn("Invalid arguments for 'stat'", result.stderr)
        self.assertIn("Unknown command 'unknown-command'", result.stderr)
        self.assertIn("Invalid arguments for 'pkill'", result.stderr)

    def test_opt_in_filesystem_layout_and_stock_stat_result_rules(self):
        commands = 'devices\n"/LS" "ux0:/folder with spaces"\nstat ux0:/gone\nstat ux0:/fixture.*\n'
        device = Mock()
        device.devices.return_value = [dict(name='ux0:', used_bytes=5135335424, free_bytes=2867396608),
                                       dict(name='Memory Card:', used_bytes=32, free_bytes=240)]
        device.opendir.return_value = 19
        native = dict(mode=0x4180, size=32768, file_id=23, device=7,
                      atime_us=VITA_UNIX_EPOCH_US, mtime_us=VITA_UNIX_EPOCH_US + 3600000000,
                      ctime_us=VITA_UNIX_EPOCH_US + 12 * 3600000000)
        directory = dict(native, name='native α')
        device.readdir.side_effect = [({}, [directory]), ({}, []), ({}, []),
                                      ({}, [dict(native, name='fixture.bin')]),
                                      ({}, [dict(native, name='fixture.raw')]), ({}, [])]
        device.stat.side_effect = [RdrfpError(STAT, RDRFP + 2), native]
        link = Mock()
        link.setting.return_value = dict(value='Fixture 😀')
        link.power_state.return_value = 0x100
        try:
            with (patch.dict(os.environ, {'TZ': 'UTC'}), patch.object(sys, 'stdin', StringIO(commands)),
                  redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err,
                  patch('deci4p_client.Pipe'), patch('app_data.AppData', return_value=device),
                  patch('tm_reports.registered_cp', return_value=nullcontext((link, 9)))):
                if hasattr(time, 'tzset'):
                    time.tzset()
                self.assertEqual(main(['--socket', '/tmp/test.sock', '--sdk-quoting', '--sdk-fs-text', 'interactive']), 0)
        finally:
            if hasattr(time, 'tzset'):
                time.tzset()
        self.assertEqual(out.getvalue().replace('tm-reports> ', ''),
                         'Target     Device       Used     Free     \n'
                         'Fixture 😀 ux0:         4.78 GB  2.67 GB  \n'
                         '           Memory Card: 32 bytes 240 bytes\n\n'
                         'drw 32.0 KB 1/1/1970 1:00:00 AM native α\n'
                         '  File: `ux0:/fixture.raw`\n  Size: 32.0 KB\n  Node: 23\nDevice: 7\n'
                         'Access: drw\nAccess: 1/1/1970 12:00:00 AM\n'
                         'Modify: 1/1/1970 1:00:00 AM\nCreate: 1/1/1970 12:00:00 PM\n\n')
        self.assertEqual(err.getvalue(), '[ERROR]:  No such file or directory\n')
        link.setting.assert_called_once_with(TARGET_NAME, unit=9)
        link.hardware_id.assert_not_called()
        self.assertEqual([call.args for call in device.opendir.call_args_list],
                         [('ux0:/folder with spaces',), ('ux0:/',), ('ux0:/',)])
        self.assertEqual([call.args for call in device.readdir.call_args_list], [(19, 0)] * 2 + [(19, 1)] * 4)
        self.assertEqual(device.closedir.call_count, 3)
        self.assertEqual([call.args for call in device.stat.call_args_list], [('ux0:/fixture.bin',), ('ux0:/fixture.raw',)])

    def test_stock_filesystem_size_legacy_windows_thresholds(self):
        # Legacy published Shlwapi conversion examples and unit-transition cases.
        for size, expected in ((532, '532 bytes'), (1340, '1.30 KB'), (23506, '22.9 KB'),
                               (2400016, '2.28 MB'), (2400000000, '2.23 GB'),
                               (1022286, '998 KB'), (1046862, '0.99 MB'), (1073741775, '0.99 GB')):
            with self.subTest(size=size):
                self.assertEqual(byte_size(size), expected)

    def test_interactive_saved_core_commands_use_only_the_local_reader(self):
        from core_bridge import note_bytes

        process = bytearray(92)
        struct.pack_into('<4I', process, 0, 1, 0, 0x2345, 0x1000d)
        filename = b'host0:/demo.self\0'
        struct.pack_into('<I', process, 88, len(filename))
        process += filename + bytes(-len(filename) % 4) + struct.pack('<4IQ', 0, 0, 0, 0, 0)
        payload = b'callback-bytes'
        notes = (
            note_bytes('PROCESS_INFO', 0x1002, process)
            + note_bytes('USER_INFO', 0x1022, struct.pack('<3I', 6, 0, len(payload)) + payload)
        )
        with TemporaryDirectory() as folder:
            root = Path(folder)
            dump = root / 'Saved dump.psp2dmp'
            other = root / 'other.psp2dmp'
            exported = root / 'Callback bytes.bin'
            raw = self.core_report_fixture(notes)
            dump.write_bytes(raw)
            other.write_bytes(raw)
            commands = (f'/COREdump-OBJECT-summary "{dump}"\n'
                        f'extract-userdata "{dump}" "{exported}"\n')
            with (patch.object(sys, 'stdin', StringIO(commands)), patch.dict(os.environ, {'SOCK': ''}),
                  patch('deci4p_client.connect') as owner, patch('tm_targets.TargetRegistry') as registry,
                  redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
                self.assertEqual(main(['--sdk-quoting', 'interactive']), 0)
                # Both verbs are local even when the caller has supplied a stale control socket.
                self.assertEqual(main(['--socket', '/tmp/unused.sock', 'coredump-object-summary', str(other)]), 0)
            owner.assert_not_called()
            registry.assert_not_called()
            self.assertEqual(err.getvalue(), '')
            self.assertIn('Semaphore', out.getvalue())
            self.assertEqual(exported.read_bytes(), payload)

    def test_coredump_report_reads_local_native_notes_in_direct_and_prompt_modes(self):
        from core_bridge import note_bytes

        process = bytearray(92)
        struct.pack_into('<4I', process, 0, 1, 0, 0x2345, 0x1000d)
        name = b"fixture's app"
        process[16:16 + len(name)] = name
        struct.pack_into('<4I', process, 52, 7, 0x81000101, 0x12345678, 0xffffffff)
        struct.pack_into('<2I', process, 72, 0x30002, 0)
        filename = b'host0:/fixtures/demo.self\0'
        # The variable-length path is followed by the unwind record and process time.
        struct.pack_into('<I', process, 88, len(filename))
        process += filename + bytes(-len(filename) % 4) + struct.pack('<4IQ', 0, 0, 0, 0, 4321)
        system = bytearray(96)
        struct.pack_into('<I', system, 0, 4)
        struct.pack_into('<I', system, 8, 0x03650011)
        struct.pack_into('<I', system, 88, 0x200)
        device = struct.pack('<18I', 6, 0, *range(1, 15), 0, 0)
        payload = b'abc\0'
        console = b'first\r\nlast\r'
        notes = b''.join(note_bytes(name, kind, value) for name, kind, value in (
            ('PROCESS_INFO', 0x1002, process),
            ('SYSTEM_INFO', 0x1001, system),
            ('DEVICE_INFO', 0x1021, device),
            ('USER_INFO', 0x1022, struct.pack('<3I', 6, 0, len(payload)) + payload),
            ('TTY_INFO', 0x102a, struct.pack('<3I', 9, 0, len(console)) + console),
        ))
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'saved core.psp2dmp'
            path.write_bytes(gzip.compress(self.core_report_fixture(notes)))
            direct = subprocess.run([sys.executable, '-B', str(SCRIPT), 'coredump', str(path)],
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(direct.returncode, 0, direct.stderr)
            self.assertEqual(direct.stderr, '\nLoading\n0        20        40        60        80       100\n'
                             '|____.____|____.____|____.____|____.____|____.____|\n' + '=' * 51 + '\n')
            self.assertIn('GPI Switch:  0x00000200\nProcess Time: 4321 usec\n', direct.stdout)
            self.assertIn("    Id: 0x2345\n    Name: 'fixture''s app'\n"
                          "    Path: 'host0:/fixtures/demo.self'\n", direct.stdout)
            self.assertIn('      Code: STOP_REASON_EXCEPTION_UNDEF\n', direct.stdout)
            self.assertIn('MemoryRanges:\n  - Address: 0x81000000\n    Length: 0x4\n', direct.stdout)
            self.assertIn('UserData: |\n  00000000  61 62 63 00', direct.stdout)
            self.assertIn('|abc.|\nConsoleOutput: |\n  first\n  last\n  \n', direct.stdout)
            self.assertIn('DeviceInfo:\n  - ActiveAppID: 0xa\n', direct.stdout)
            self.assertTrue(direct.stdout.endswith('Applications:\nExternalProcesses:\nBudgetInfo:\n'))
            with (patch.object(sys, 'stdin', StringIO(f'/CoreDump "{path}"\n')),
                  patch('deci4p_client.connect') as target, redirect_stdout(StringIO()) as out,
                  redirect_stderr(StringIO()) as err):
                self.assertEqual(main(['--socket', '/tmp/stale.sock', '--sdk-quoting', 'interactive']), 0)
            target.assert_not_called()
            self.assertEqual(out.getvalue(), 'tm-reports> ' + direct.stdout + 'tm-reports> ')
            self.assertEqual(err.getvalue(), direct.stderr)

    def test_coredump_report_refuses_malformed_input_and_diagnoses_missing_process(self):
        with (TemporaryDirectory() as folder, redirect_stdout(StringIO()) as out,
              redirect_stderr(StringIO()) as err):
            path = Path(folder) / 'partial.psp2dmp'
            path.write_bytes(self.core_report_fixture(b''))
            self.assertEqual(main(['coredump', str(path)]), 0)
            self.assertIn('incomplete process information', err.getvalue())
            path.write_bytes(b'\x1f\x8b' + b'invalid gzip')
            self.assertEqual(main(['coredump', str(path)]), 255)
            self.assertIn('Unable to decompress the saved core dump', err.getvalue())
            self.assertEqual(out.getvalue(), '')

    @staticmethod
    def core_report_fixture(notes):
        header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01', 4, 40, 1, 0, 52, 0,
                             0x05000000, 52, 32, 2, 0, 0, 0)
        note = struct.pack('<8I', 4, 116, 0, 0, len(notes), 0, 0, 4)
        segment = struct.pack('<8I', 1, 116 + len(notes), 0x81000000, 0x81000000, 4, 4, 7, 4)
        return header + note + segment + notes + b'data'

    def test_snapshot_prompt_reads_one_saved_note_and_preserves_existing_outputs(self):
        from core_bridge import screenshot_png

        name = b'SCREENSHOT_INFO\0'
        bits = struct.pack('<6I', 8, 0, 19, 2, 1, 0) + bytes.fromhex('ff0000ff 0000ff80')
        note = struct.pack('<3I', len(name), len(bits), 0) + name + bits
        header = bytearray(52)
        header[:6] = b'\x7fELF\x01\x01'
        struct.pack_into('<HH', header, 16, 4, 40)  # ET_CORE, EM_ARM
        struct.pack_into('<I', header, 28, 52)
        struct.pack_into('<HHH', header, 40, 52, 32, 1)
        segment = struct.pack('<8I', 4, 84, 0, 0, len(note), len(note), 0, 0)
        with TemporaryDirectory() as temp:
            root = Path(temp)
            core = root / 'saved core.psp2dmp'
            core.write_bytes(header + segment + note)
            image = root / 'image folder' / '.PNG'
            lines = f'SNAPSHOT "{core}" "{image}"\nsnapshot "{core}" "{image}"\n'
            with (patch.object(sys, 'stdin', StringIO(lines)), patch('deci4p_client.connect') as owner,
                  redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
                self.assertEqual(main(['--socket', '/tmp/stale.sock', '--sdk-quoting', 'interactive']), 0)
            owner.assert_not_called()
            self.assertEqual(out.getvalue(), 'tm-reports> ' * 3)
            self.assertIn('File exists', err.getvalue())
            self.assertEqual(image.read_bytes(), screenshot_png(bits))

    def test_pdump_prompt_validates_owned_target_directory_and_preserves_level(self):
        identity = FIXTURE_CPID
        control = Path('/tmp/dump-owner.sock')
        session = dict(hardware_id=identity)
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            host0, outside = root / 'host0', root / 'outside'
            folder = host0 / 'dump results'
            folder.mkdir(parents=True)
            outside.mkdir()
            registry = root / 'named-targets.sqlite3'
            requests = (f'pdump 72 "{folder}" unsupported\n'
                        f'pdump 72 "{folder}" mini "*"\n'
                        f'pdump 72 "{outside}" mini\n'
                        f'pdump 000072 "{folder}" MINI "My kit"\n'
                        f'pdump "Fixture App" "{host0}" FuLl\n')
            result = dict(success=True, operation='snapshot', path='host0:/dump results/core.psp2dmp')
            with (patch.object(sys, 'stdin', StringIO(requests)), redirect_stdout(StringIO()) as out,
                  redirect_stderr(StringIO()) as err,
                  patch('tm_network.target_sessions', return_value={identity: [session]}) as owner,
                  patch('tm_targets.TargetRegistry') as target_registry,
                  patch('title_lifecycle.command', return_value=str(host0)) as command,
                  patch('title_lifecycle.process_target', side_effect=['72', '0x123']) as process,
                  patch('title_lifecycle.run_operation', return_value=result) as run):
                target_registry.return_value.get.return_value = dict(hardware_id=identity)
                self.assertEqual(main(['--socket', str(control), '--registry', str(registry),
                                       '--sdk-quoting', 'interactive']), 0)
            target_registry.assert_called_once_with(registry)
            target_registry.return_value.get.assert_called_once_with('My kit')
            owner.assert_called_once_with((control,), 5)
            self.assertEqual([call.args for call in command.call_args_list], [(control, 'file-serving-root')] * 3)
            self.assertEqual([call.args for call in process.call_args_list], [(control, '72'), (control, 'Fixture App')])
            expected = [[None, 'snapshot', '72', 'mini', '--directory', 'host0:/dump results'],
                        [None, 'snapshot', '0x123', 'full', '--directory', 'host0:/']]
            self.assertEqual([call.args for call in run.call_args_list],
                             [(control, 'target-submit ' + json.dumps(row), None, 180, False) for row in expected])
            mini, full = map(json.loads, out.getvalue().replace('tm-reports> ', '').splitlines())
            self.assertEqual(mini, dict(result, command='pdump', level='mini', directory=str(folder)))
            self.assertEqual(full, dict(result, command='pdump', level='full', directory=str(host0)))
            self.assertIn('Unexpected core dump type', err.getvalue())
            self.assertIn("does not support '*'", err.getvalue())
            self.assertIn('under the active host0 root', err.getvalue())

    def test_interactive_process_controls_use_one_exact_owned_pid_and_keep_success_quiet(self):
        from dbgp_objects import PROCESS_INFO

        native_path = b'host0:/fixture.self\0'
        padded = native_path + bytes((-len(native_path)) % 4)

        def row(pid, name):
            return (PROCESS_INFO.pack(PROCESS_INFO.size + len(padded), pid, 2, name.encode(),
                                      0, 0, 0, 0, 0, 20, 0, 0, 0, len(native_path)) + padded)

        records = b''.join(row(pid, name) for pid, name in (
            (72, 'Fixture App'), (58, 'Other PID'), (75, 'Duplicate'), (76, 'DUPLICATE')))
        snapshot = struct.pack('<BBBBHH2I', 1, 0x20, 1, 0, 0, 0, 0, 4) + records
        pipe_request = ('pipe 0x20000', None)
        steps = [('target-session', dict(hardware_id=FIXTURE_CPID))]
        actions = ('app-suspend', 'app-resume', 'kill')
        for index, action in enumerate(actions):
            steps.extend((pipe_request, ('target-submit ' + json.dumps([None, action, '0x48']), str(index)),
                          (f'title-operation-status {index}', dict(done=True, success=True))))
        steps.extend([pipe_request] * 5)
        refusal = dict(done=True, success=False, dbgp_result=0x20052, message='Fixture refused')
        steps.extend((('target-submit ' + json.dumps([None, 'app-resume', '0x48']), '3'),
                      ('title-operation-status 3', refusal)))

        def serve(listener):
            for command, reply in steps:
                client, _ = listener.accept()
                with client, client.makefile('rb') as stream:
                    client.settimeout(3)
                    self.assertEqual(stream.readline(), command.encode() + b'\n')
                    if reply is None:
                        client.sendall(b'ok pipe 0x20000\n')
                        length, = struct.unpack('<I', stream.read(4))
                        self.assertEqual(stream.read(length), PROCESS_LIST_REQUEST)
                        client.sendall(struct.pack('<I', len(snapshot)) + snapshot)
                    else:
                        text = json.dumps(reply) if isinstance(reply, dict) else reply
                        client.sendall(f'ok {text}\n'.encode())
                    self.assertEqual(stream.read(1), b'')

        commands = (f'psuspend "fixture app" {FIXTURE_CPID.upper()}\n'
                    'presume 000072\nKiLl "FIXTURE APP"\npsuspend missing\npresume missing\n'
                    'pkill 0o72\npresume duplicate\npsuspend 72 "*"\npresume 0x48\n')
        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            path = Path(temp) / 'process.sock'
            listener.bind(str(path))
            listener.listen()
            listener.settimeout(5)
            with ThreadPoolExecutor(max_workers=1) as fixture:
                served = fixture.submit(serve, listener)
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--socket', str(path),
                                         '--sdk-quoting', 'interactive'], input=commands, text=True,
                                        encoding='utf-8', capture_output=True, timeout=10)
                served.result(5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.replace('tm-reports> ', ''), '[ERROR]: No matching process found! missing\n')
        self.assertIn('[ERROR]: No matching process found! missing', result.stderr)
        self.assertIn('[ERROR]: No matching process found! 0o72', result.stderr)
        self.assertIn("Expected one process matching 'duplicate', found 2", result.stderr)
        self.assertIn("does not support '*'", result.stderr)
        self.assertIn('[ERROR]: ' + json.dumps(refusal, separators=(',', ':')), result.stderr)
        self.assertNotIn('Target operation', result.stderr)

    def test_interactive_installed_app_resolves_the_supplied_owner_and_prints_native_pid(self):
        title = 'NPXB01693'
        submit = 'target-submit ' + json.dumps([None, 'spawn-app', title])
        kill = 'target-submit ' + json.dumps([None, 'kill-app', title])
        refusal = dict(done=True, success=False, loadp_result=0x30012)
        steps = [(submit, 'default'), ('title-operation-status default', dict(done=True, success=True, pid=0x82bee)),
                 ('target-session', dict(hardware_id=FIXTURE_CPID)),
                 (submit, 'named'), ('title-operation-status named', dict(done=True, success=True, pid=0x82c37)),
                 ('target-session', dict(hardware_id=FIXTURE_CPID)),
                 (submit, 'refused'), ('title-operation-status refused', refusal),
                 ('target-session', dict(hardware_id=FIXTURE_CPID)),
                 (kill, 'killed'), ('title-operation-status killed', dict(done=True, success=True, pid=0x82c37)),
                 (kill, 'missing'), ('title-operation-status missing', refusal)]

        def serve(listener):
            for command, reply in steps:
                peer, _ = listener.accept()
                with peer, peer.makefile('rb') as wire:
                    peer.settimeout(4)
                    self.assertEqual(wire.readline(), command.encode() + b'\n')
                    text = json.dumps(reply) if isinstance(reply, dict) else reply
                    peer.sendall(f'ok {text}\n'.encode())
                    self.assertEqual(wire.read(1), b'')

        commands = (f'spawn-app\nspawn-app host0:/fixture.self\nspawn-app {title} "*"\n'
                    f'SPAWN-APP {title}\nspawn-app {title} "Fixture kit"\n'
                    f'spawn-app {title} {FIXTURE_CPID.upper()}\n'
                    f'kill-app 0x82bee\nkill-app {title} @\n'
                    f'/KILL-APP {title} "Fixture kit"\nkill-app {title}\n')
        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            root = Path(temp)
            owner, registry = root / 'owner.sock', root / 'targets.sqlite3'
            TargetRegistry(registry).register([dict(name='Fixture kit', hardware_id=FIXTURE_CPID,
                                                    host='unused.invalid', port=8540, unit=9)])
            listener.bind(str(owner))
            listener.listen()
            listener.settimeout(5)
            with ThreadPoolExecutor(max_workers=1) as fixture:
                served = fixture.submit(serve, listener)
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--socket', str(owner),
                                         '--registry', str(registry), '--sdk-quoting', 'interactive'],
                                        input=commands, text=True, capture_output=True, timeout=8)
                served.result(5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.replace('tm-reports> ', ''),
                         '[INFO]: PID=0x82bee\n[INFO]: PID=0x82c37\n[INFO]: PID=0x82c37\n')
        self.assertIn("Invalid arguments for 'spawn-app'", result.stderr)
        self.assertIn('Expected an installed title ID', result.stderr)
        self.assertIn("does not support '*'", result.stderr)
        self.assertEqual(result.stderr.count('[ERROR]: ' + json.dumps(refusal, separators=(',', ':'))), 2)

    def test_interactive_livearea_preserves_app_home_title_grammar_and_native_result(self):
        control = Path('/tmp/livearea-owner.sock')
        title = 'NPXB01693'
        actions = ('open', 'activate', 'close', 'reopen')
        commands = [line for action in actions for line in ('l' + action.upper(), 'l' + action + ' ' + title)]
        commands.extend(('lactivate ' + title + ' extra', 'lopen invalid', 'lclose ""', 'lopen ' + title))
        result = dict(success=False, done=True, loadp_result=0x3000a, target=title)
        with (patch.object(sys, 'stdin', StringIO('\n'.join(commands) + '\n')),
              patch('title_lifecycle.run_operation', side_effect=[dict(success=True)] * 9 + [result]) as run,
              patch('tm_network.target_sessions') as sessions,
              redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
            self.assertEqual(main(['--socket', str(control), '--sdk-quoting', 'interactive']), 0)
        operations = [[action, target] for action in actions for target in (None, title)]
        operations.extend((['close', ''], ['open', title]))
        self.assertEqual([call.args for call in run.call_args_list],
                         [(control, 'title-operation ' + json.dumps(row), None, 30, False) for row in operations])
        self.assertTrue(all(call.kwargs == dict(announce=False) for call in run.call_args_list))
        sessions.assert_not_called()
        self.assertFalse(out.getvalue().replace('tm-reports> ', ''))
        self.assertIn("Invalid arguments for 'lactivate'", err.getvalue())
        self.assertIn('Expected a title ID', err.getvalue())
        self.assertIn('[ERROR]: ' + json.dumps(result, separators=(',', ':')), err.getvalue())

    def test_interactive_heapdump_routes_stock_modes_and_uses_the_owned_process(self):
        socket_path = Path('/tmp/heap-owner.sock')
        source = Path('/fixture/saved core.psp2dmp').resolve()
        lines = (f'heap -c "{source}"\nheapdump ChEcK -C "{source}" 81002000\n'
                 'heapdump View -P 00065537 810020ab\n'
                 'heapdump -p "Fixture App" 0x81003000\n'
                 f'heapdump both -c "{source}"\nheapdump info -p 65537\n')
        with (patch.object(sys, 'stdin', StringIO(lines)), patch('tm_reports.subprocess.run') as run,
              patch('tm_reports.select_owned_process', return_value=dict(pid=0x12a)) as process,
              redirect_stdout(StringIO()), redirect_stderr(StringIO()) as errors):
            run.return_value.returncode = 0
            self.assertEqual(main(['--socket', str(socket_path), '--sdk-quoting', 'interactive']), 0)
        process.assert_called_once_with(socket_path, 'Fixture App')
        heap_script = str(SCRIPT.with_name('heapdump.py'))
        self.assertEqual([call.args[0][1:] for call in run.call_args_list],
                         [['-B', heap_script, '--core', str(source), '--sdk-text', 'both'],
                          ['-B', heap_script, '--core', str(source), '--sdk-text', 'check', '--mspace', hex(81002000)],
                          ['-B', heap_script, str(socket_path), '0x10001', '--sdk-text', 'view', '--mspace', '0x810020ab'],
                          ['-B', heap_script, str(socket_path), '0x12a', '--sdk-text', 'both', '--mspace', '0x81003000']])
        self.assertIn("[ERROR] Invalid argument to heapdump, 'both'", errors.getvalue())
        self.assertIn("[ERROR] Invalid argument to heapdump, 'info'", errors.getvalue())

    def test_saved_heapdump_uses_no_control_socket(self):
        with (patch.dict(os.environ, {'SOCK': ''}), patch('tm_reports.subprocess.run') as run,
              patch('deci4p_client.connect') as connect, redirect_stderr(StringIO()) as errors):
            run.return_value.returncode = 0
            self.assertEqual(main(['heapdump', 'view', '-c', '/fixture/saved.psp2dmp']), 0)
            self.assertEqual(main(['heapdump', '-p', '72']), 255)
        self.assertEqual(run.call_count, 1)
        connect.assert_not_called()
        self.assertIn('Select an existing control socket', errors.getvalue())

    def test_heapdump_forwarding_preserves_zero_and_plus_prefixed_hex_for_both_sources(self):
        source = str(Path('/fixture/saved.psp2dmp').resolve())
        owner_sock = str(Path('/fixture/owner.sock'))
        cases = [('0', '0x0'), ('-0', '0x0'), ('+0x0', '0x0'),
                 ('+810ff2d8', '0x810ff2d8'), ('+0x810ff2d8', '0x810ff2d8')]
        with patch('tm_reports.subprocess.run') as run:
            run.return_value.returncode = 0
            for operand, _ in cases:
                self.assertEqual(main(['heapdump', 'check', '-c', source, operand]), 0)
                self.assertEqual(main(['--socket', owner_sock, 'heapdump', 'check', '-p', '42', operand]), 0)
        self.assertEqual([call.args[0][3:] for call in run.call_args_list],
                         [command for _, expected in cases for command in (
                             ['--core', source, '--sdk-text', 'check', '--mspace', expected],
                             [owner_sock, '0x2a', '--sdk-text', 'check', '--mspace', expected])])

    def test_interactive_console_releases_only_its_subscription_and_resumes_the_prompt(self):
        def event(port, text):
            return dict(kind='console_output', port=port, pid=11, tid=22, pa_ticks=33, text=text)

        stdout = event(0, 'file, "quoted" α')
        kernel = event(0x90, 'kernel-return-marker')

        def send(peer, *records):
            peer.sendall(b'ok events console\n' + ''.join(json.dumps(row) + '\n' for row in records).encode())

        def run_owner(listener):
            peer, _ = listener.accept()
            with peer, peer.makefile('rb') as wire:
                peer.settimeout(4)
                self.assertEqual(wire.readline(), b'events console\n')
                send(peer, stdout, kernel)
            peer, _ = listener.accept()
            with peer, peer.makefile('rb') as wire:
                peer.settimeout(4)
                self.assertEqual(wire.readline(), b'target-session\n')
                peer.sendall(b'ok ' + json.dumps(dict(hardware_id=FIXTURE_CPID)).encode() + b'\n')
                self.assertEqual(wire.read(1), b'')
            peer, _ = listener.accept()
            with peer, peer.makefile('rb') as wire:
                peer.settimeout(4)
                self.assertEqual(wire.readline(), b'events console\n')
                send(peer, kernel)
                self.assertEqual(wire.read(1), b'')

        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            root = Path(temp)
            path, log = root / 'console.sock', root / 'stdout.txt'
            listener.bind(str(path))
            listener.listen()
            listener.settimeout(4)
            words = ('console *\nconsole kit csv\n/CONSOLE USER CSV\n'
                     f'console XML {FIXTURE_CPID}\nhelp console\n')
            with ThreadPoolExecutor(max_workers=1) as fixture, log.open('wb') as output:
                served = fixture.submit(run_owner, listener)
                argv = [sys.executable, '-B', str(SCRIPT), '--socket', str(path), '--sdk-quoting', 'interactive']
                popen_kwargs = dict(creationflags=subprocess.CREATE_NEW_PROCESS_GROUP) if os.name == 'nt' else {}
                child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.PIPE,
                                         **popen_kwargs)
                try:
                    child.stdin.write(words.encode())
                    child.stdin.close()
                    child.stdin = None
                    deadline = time.monotonic() + 4
                    while b'kernel-return-marker' not in log.read_bytes():
                        self.assertIsNone(child.poll())
                        if time.monotonic() >= deadline:
                            self.fail('Console XML chunk did not arrive')
                        time.sleep(.01)
                    child.send_signal(signal.CTRL_BREAK_EVENT if os.name == 'nt' else signal.SIGINT)
                    _, error = child.communicate(timeout=5)
                    self.assertEqual(child.returncode, 0, error)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.communicate()
                served.result(5)

            text = log.read_bytes().decode('utf-8')
            csv = ('Sink ID, Process ID, Thread ID, Time (Ticks), Text\r\n'
                   'STREAM_STDOUT,11,22,33,"file, ""quoted"" α"\r\n')
            self.assertIn(csv + 'tm-reports> ', text)
            xml = ('\ufeff<?xml version="1.0" encoding="utf-8"?><log><chunk><stream>STREAM_KERNEL0</stream>'
                   '<pid>11</pid><tid>22</tid><timestamp>33</timestamp><text>kernel-return-marker</text></chunk></log>')
            self.assertIn(xml + '\ntm-reports> ', text)
            self.assertEqual(text.count('kernel-return-marker'), 1)
            self.assertIn('console [channel] [format] [devkit]', text)
            self.assertIn(b"does not support '*'", error)
            self.assertIn(b'Invalid number of arguments', error)

    def test_interactive_default_reads_only_the_saved_current_default(self):
        with TemporaryDirectory(dir=runtime_temp_dir()) as temp:
            path = Path(temp) / 'targets.sqlite3'
            registry = TargetRegistry(path)
            registry.register([dict(name='Fixture alias', hardware_id='b' * 32,
                                    host='saved.invalid', port=8540, unit=1)], make_default=True)
            registry.cached_name('b' * 32, name='Cached Ω 🎮')
            original = path.read_bytes()
            with (patch.object(sys, 'stdin', StringIO('default another-kit\n/DeFaUlT\n')),
                  redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as error,
                  patch('tm_network.NetworkLink') as link, patch('tm_network.target_sessions') as owner):
                self.assertEqual(main(['--registry', str(path), '--sdk-quoting', 'interactive']), 0)
                link.assert_not_called()
                owner.assert_not_called()
            self.assertEqual(output.getvalue().replace('tm-reports> ', ''),
                             '  ' + 'b' * 32 + ' Cached Ω 🎮' + ' ' * 22 + 'saved.invalid\n')
            self.assertEqual(error.getvalue(), 'Invalid DevKit: another-kit\n')
            self.assertEqual(path.read_bytes(), original)
            absent = path.with_name('absent.sqlite3')
            with redirect_stderr(StringIO()) as error:
                self.assertEqual(main(['--registry', str(absent), 'default']), 255)
            self.assertEqual(error.getvalue(), '[ERROR]: Empty target list\n')
            self.assertFalse(absent.exists())

    def test_default_set_and_delete_use_stock_registered_selectors(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / 'targets.sqlite3'
            registry = TargetRegistry(path)
            registry.register([dict(hardware_id=key * 32, name=name, host='fixture.invalid',
                                    port=8540, unit=index)
                               for index, (key, name) in enumerate((('a', 'Main'), ('b', 'Side'),
                                                                    ('c', 'b' * 32)), 1)])
            registry.cached_name('c' * 32, name='Native nickname')

            def command(*args):
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    result = main(['--registry', str(path), *args])
                self.assertEqual(out.getvalue(), '')
                return result, err.getvalue()

            self.assertEqual(command('default', 'B' * 32), (0, ''))
            self.assertEqual(registry.default()['hardware_id'], 'b' * 32)
            self.assertEqual(command('default', 'NATIVE NICKNAME'), (0, ''))
            self.assertEqual(registry.default()['hardware_id'], 'c' * 32)
            self.assertEqual(command('default', '*'), (255, 'Invalid DevKit: *\n'))
            self.assertEqual(registry.default()['hardware_id'], 'c' * 32)
            self.assertEqual(command('delete'), (0, ''))
            self.assertEqual(registry.default()['hardware_id'], 'a' * 32)
            after = registry.last_event_sequence()
            self.assertEqual(command('/DeL', 'Main', 'missing', '*', 'Side'),
                             (0, 'Invalid target: missing\n'))
            self.assertEqual([row['target']['hardware_id'] for row in registry.events(after)
                              if row['kind'] == 'target_deleted'], ['b' * 32, 'a' * 32])
            self.assertEqual(registry.targets(), [])
            self.assertEqual(command('delete', '@'), (255, '[INFO] No DevKits found\n'))

    def test_interactive_find_reports_only_explicit_hosts_in_stock_order(self):
        hosts = ['first.invalid', 'empty.invalid', 'failure.invalid', 'second.invalid']
        manager = dict(version='3.60.0.2')
        inventory = [
            dict(host=hosts[0], network_manager_version=manager, units=[
                dict(hardware_id='b' * 32, name='Fixture Ω 🎮', connection_info='Existing debugger',
                     sdk_version=0x03650000, cp_version=dict(package='3.65.0.0'))]),
            dict(host=hosts[1], units=[]),
            dict(host=hosts[2], units=[], error='Fixture TCP refusal'),
            dict(host=hosts[3], network_manager_version=manager, units=[
                dict(hardware_id='a' * 32, name='Secondary', connection_info='',
                     sdk_version=0x03600000, cp_version=dict(package='3.60.0.0'))]),
        ]

        def discover(queried, port, timeout, progress, *, connections):
            self.assertEqual((queried, port, timeout, connections), (hosts, 8540, 5, True))
            for index, endpoint in enumerate(inventory, 1):
                progress(index * 25, [endpoint])
            return inventory

        with (patch.object(sys, 'stdin', StringIO('/FiNd ' + ' '.join(hosts) + '\n')),
              redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as error,
              patch('tm_network.discover_inventory', side_effect=discover) as run,
              patch('tm_network.discover') as subnet):
            self.assertEqual(main(['--sdk-quoting', 'interactive']), 0)
            run.assert_called_once()
            subnet.assert_not_called()
        self.assertEqual(output.getvalue().replace('tm-reports> ', ''),
                         '[INFO] No DevKits found on empty.invalid!\n'
                         'HardwareId                       Name         Host           ConnectionInfo    NetMgr   CP       Kernel\n'
                         + 'b' * 32 + ' Fixture Ω 🎮 first.invalid  Existing debugger 3.60.0.2 3.65.0.0 3.650 \n'
                         + 'a' * 32 + ' Secondary    second.invalid                   3.60.0.2 3.60.0.0 3.600 \n')
        self.assertEqual(error.getvalue(),
                         '[ERROR]: Failure checking failure.invalid\n[ERROR]: Fixture TCP refusal\n')

    def test_zero_argument_find_scans_and_prints_the_stock_progress_bar(self):
        def scan(addresses, port, timeout, *, masked_rule, progress):
            self.assertEqual((addresses, port, timeout, masked_rule), (('255.255.255.255',), 8540, 5, True))
            for percent in (30, 60, 90):
                progress(percent)
            return []

        with (patch.object(sys, 'stdin', StringIO('/FiNd\n')),
              patch('tm_network.discover', side_effect=scan) as discover,
              patch('tm_network.discover_inventory', return_value=[]) as read_units,
              redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as error):
            self.assertEqual(main(['--sdk-quoting', 'interactive']), 0)
        discover.assert_called_once()
        read_units.assert_called_once_with([], 8540, 5, connections=True)
        self.assertEqual(output.getvalue().replace('tm-reports> ', ''), '[INFO] No DevKits found!\n')
        self.assertEqual(error.getvalue(), '\n0        20        40        60        80       100\n'
                         '|____.____|____.____|____.____|____.____|____.____|\n' + '=' * 51 + '\n\n')

    def test_prompt_add_uses_discovery_and_revalidates_the_discovered_unit(self):
        valid, missing = 'a' * 32, 'b' * 32
        inventory = [dict(host='fixture.invalid', port=8540, units=[
            dict(hardware_id=valid, name='Known DevKit', unit=4, sdk_version=0x03650000)])]
        candidate = dict(hardware_id=valid, name='Known DevKit', host='fixture.invalid', port=8540, unit=8)
        commands = f'find fixture.invalid\nadd {valid.upper()} {missing}\n'
        with TemporaryDirectory() as temp:
            registry = Path(temp) / 'targets.sqlite3'
            with (patch.object(sys, 'stdin', StringIO(commands)),
                  patch('tm_network.discover_inventory', return_value=inventory),
                  patch('tm_network.verify_inventory_registration', return_value=candidate) as verify,
                  redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as error):
                self.assertEqual(main(['--registry', str(registry), '--sdk-quoting', 'interactive']), 0)
            verify.assert_called_once_with('fixture.invalid', 8540, 4, valid, 5, name='Known DevKit')
            self.assertEqual(TargetRegistry(registry).get(valid)['unit'], 8)
        self.assertIn(f'ADDED {valid} Known DevKit', output.getvalue())
        self.assertIn(f'[ERROR]: Error adding {missing}', error.getvalue())

    def test_pop_preserves_existing_and_concurrently_registered_routes(self):
        first, second, third = 'a' * 32, 'b' * 32, 'c' * 32
        with TemporaryDirectory() as temp:
            path = Path(temp) / 'targets.sqlite3'
            registry = TargetRegistry(path)
            registry.register([dict(hardware_id=first, name='Saved', host='existing.invalid', port=8540, unit=8)])
            inventory = [dict(host='fixture.invalid', port=8540, units=[
                dict(hardware_id=identity, name=name, unit=number)
                for identity, name, number in ((first, 'Existing', 1), (second, 'Raced', 2),
                                                (third, 'New', 3))])]

            def verify(host, port, unit, identity, timeout, *, name):
                if identity == second:
                    registry.register([dict(hardware_id=second, name='Concurrent', host='concurrent.invalid',
                                            port=8540, unit=9)])
                return dict(hardware_id=identity, name=name, host=host, port=port, unit=unit)

            with (patch('tm_network.discover_inventory', return_value=inventory),
                  patch('tm_network.verify_inventory_registration', side_effect=verify) as recheck,
                  redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as error):
                self.assertEqual(main(['--registry', str(path), 'pop', 'fixture.invalid']), 0)
            self.assertEqual([call.args[3] for call in recheck.call_args_list], [second, third])
            self.assertEqual([registry.get(key)['host'] for key in (first, second, third)],
                             ['existing.invalid', 'concurrent.invalid', 'fixture.invalid'])
        self.assertEqual([line.split()[:2] for line in output.getvalue().splitlines()],
                         [['SKIPPED', first], ['SKIPPED', second], ['ADDED', third]])
        self.assertEqual(error.getvalue(), '')

    def test_prompt_discover_uses_the_stock_range_and_validation(self):
        def scan(addresses, port, timeout, bounds, *, probe_interval, masked_rule, progress):
            self.assertEqual(tuple(addresses), ('127.0.0.1', '127.0.0.2', '127.0.0.3'))
            self.assertEqual(tuple(map(str, bounds)), ('127.0.0.1', '127.0.0.3'))
            self.assertEqual((port, timeout, probe_interval, masked_rule), (8540, 5.003, .001, False))
            progress(30)
            return ['127.0.0.2']

        commands = '/DiScOvEr 127.1 0x7f000003\ndiscover 127.0.0.1 127.0.0.1\n'
        with (patch.object(sys, 'stdin', StringIO(commands)),
              patch('tm_network.discover', side_effect=scan) as discover,
              patch('tm_network.discover_inventory', return_value=[]) as read_units,
              redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as error):
            self.assertEqual(main(['--sdk-quoting', 'interactive']), 0)
        discover.assert_called_once()
        read_units.assert_called_once_with(['127.0.0.2'], 8540, 5, connections=True)
        self.assertEqual(output.getvalue().replace('tm-reports> ', ''),
                         '\n0        20        40        60        80       100\n'
                         '|____.____|____.____|____.____|____.____|____.____|\n' + '=' * 51 + '\n')
        self.assertEqual(error.getvalue(), '[ERROR]: Start address must be less than end address.\n')

    def test_process_report_selectors_dispatch_only_on_the_checked_owner(self):
        identity = FIXTURE_CPID
        owner_fields = dict(hardware_id=identity)
        cases = [
            ('breakpoints 123 "fixture kit"', ('--sdk-text', '--breakpoints=123')),
            ('kernelthreads ' + identity.upper(), ('--kernel-threads', '--sdk-table')),
            ('plist "CACHED NAME"', ('--table',)),
            ('pobjects 123 "fixture kit"', ('--pobjects-yaml=123',)),
            ('pobjects-summary 123 "fixture kit"', ('--objects-summary=123',)),
            ('psockets 123 "fixture kit"', ('--sdk-text', '--sockets=123')),
            ('threadlist "fixture kit"', ('--all-threads', '--sdk-table')),
            ('plist', ('--table',)),
        ]
        with TemporaryDirectory(dir=runtime_temp_dir()) as temp:
            root = Path(temp)
            owner = root / 'owner.sock'
            registry = TargetRegistry(root / 'targets.sqlite3')
            rows = [(identity, 'Fixture Kit'), ('a' * 32, 'Other kit'),
                    ('b' * 32, 'Duplicate'), ('c' * 32, 'dUPLICATE')]
            registry.register([dict(hardware_id=hardware_id, name=name, host='saved.invalid',
                                    port=8540, unit=index)
                               for index, (hardware_id, name) in enumerate(rows, 1)])
            registry.cached_name(identity, name='Cached Name')
            input_rows = ['plist *', 'plist @', 'plist ghost', 'plist duplicate',
                          'plist "Other kit"', 'pmemory 123 0x81000000 64 "Fixture Kit"']
            input_rows.extend(command for command, _ in cases)
            with (patch.object(sys, 'stdin', StringIO('\n'.join(input_rows))),
                  redirect_stdout(StringIO()), redirect_stderr(StringIO()) as error,
                  patch('tm_network.target_sessions', return_value={identity: [owner_fields]}) as session,
                  patch('tm_reports.subprocess.run', return_value=Mock(returncode=0)) as query,
                  patch('tm_reports.stock_memory') as read_memory):
                self.assertEqual(main(['--socket', str(owner), '--registry', str(registry.path),
                                       '--sdk-quoting', 'interactive']), 0)
            program = str(SCRIPT.with_name('process_snapshot.py'))
            self.assertEqual([call.args[0] for call in query.call_args_list], [
                [sys.executable, program, str(owner), *options] for _, options in cases])
            read_memory.assert_called_once_with(owner, '123', '0x81000000', '64')
            self.assertEqual(error.getvalue().splitlines(), [
                "[ERROR]: This command does not support '*'",
                "[ERROR]: This command does not support '*'",
                "[ERROR]: No target found called 'ghost'",
                "[ERROR]: Target 'duplicate' is ambiguous. Use its hardware ID.",
                '[ERROR]: The requested DevKit differs from the one on the control socket',
            ])
            self.assertEqual(session.call_count, 11)
            self.assertTrue(all(call.args == ((owner,), 5) for call in session.call_args_list))

    def test_interactive_list_keeps_registration_order_and_reads_only_supplied_owners(self):
        identities = [letter * 32 for letter in 'fba']
        with TemporaryDirectory(dir=runtime_temp_dir()) as temp:
            root = Path(temp).resolve()
            registry = TargetRegistry(root / 'targets.sqlite3')
            registry.register([dict(name=name, hardware_id=identity, host=host, port=8540, unit=1)
                               for name, identity, host in zip(('First', 'Default kit', 'Tool kit'), identities,
                                                               ('first.invalid', 'default.invalid', 'tool.invalid'))])
            registry.default(identities[1])
            registry.cached_name(identities[1], name='Cached default')
            owner, auxiliary = root / 'owner.sock', root / 'auxiliary.sock'
            sessions = {owner: dict(hardware_id=identities[0], host='active.invalid', unit=9, port=19840),
                        auxiliary: dict(hardware_id=identities[2], host='unavailable.invalid', unit=2, port=8540)}

            def owner_session(paths, _timeout):
                session = sessions[paths[0]]
                return {session['hardware_id']: [session]}

            def read(target, _timeout, *, summary, session):
                self.assertTrue(summary)
                self.assertEqual(session['hardware_id'], target['hardware_id'])
                if session['unit'] == 9:
                    return dict(target, name='Live First', host=session['host'], power_state=0x100,
                                connection_info='Current debugger')
                return dict(target, query_error='metadata unavailable')

            with (patch.dict(os.environ, {'SOCK': ''}), redirect_stdout(StringIO()) as offline,
                  patch('tm_network.NetworkLink') as link, patch('tm_network.target_sessions') as control):
                self.assertEqual(main(['--registry', str(registry.path), 'list']), 0)
                link.assert_not_called()
                control.assert_not_called()
            cached_rows = offline.getvalue().splitlines()
            self.assertEqual([line.removeprefix('*').split()[0] for line in cached_rows], identities)
            self.assertTrue(all(line.rstrip().endswith('<unknown> <unknown>') for line in cached_rows))
            self.assertIn('Cached default', cached_rows[1])

            with (patch.object(sys, 'stdin', StringIO('list *\n/LIST\n')), redirect_stdout(StringIO()) as out,
                  redirect_stderr(StringIO()) as err,
                  patch('tm_network.target_sessions', side_effect=owner_session) as owners,
                  patch('tm_network.registered_target_info', side_effect=read) as query):
                self.assertEqual(main(['--socket', str(owner), '--target-socket', str(auxiliary), '--registry',
                                       str(registry.path), '--sdk-quoting', 'interactive']), 0)
            self.assertEqual([call.args[0] for call in owners.call_args_list], [(owner,), (auxiliary,)])
            self.assertEqual([call.args[0]['hardware_id'] for call in query.call_args_list],
                             [identities[0], identities[2]])
            self.assertIn("Invalid arguments for 'list'", err.getvalue())
            rows = out.getvalue().replace('tm-reports> ', '').splitlines()
            self.assertEqual(len(rows), 3)
            self.assertIn('Live First', rows[0])
            self.assertIn('active.invalid', rows[0])
            self.assertIn('POWER_STATUS_ON Current debugger', rows[0])
            self.assertTrue(rows[1].startswith('* ' + identities[1]))
            self.assertTrue(rows[2].rstrip().endswith('<unknown>       <unknown>'))

    def test_interactive_battery_queries_all_stock_ids_on_the_exact_owned_cp(self):
        from battery_monitor import BATTERY, HEADER

        native = [2995, 4169, 2212, 2212, 0xffffffff, 65535, 2991, 100, 100]
        path = Path('/tmp/battery-owned.sock')
        identity = FIXTURE_CPID
        session = dict(hardware_id=identity, host='relay.invalid', port=28880, unit=9)
        commands = f'battery *\nbattery @\nbattery one two\n/BATTERY {identity.upper()}\nbattery\n'

        def reply(protocol, request, prefix):
            self.assertEqual(protocol, BATTERY)
            self.assertEqual(request, HEADER.pack(4, 1, 0) + struct.pack('<10I', 9, *range(9)))
            self.assertEqual(prefix, HEADER.pack(5, 1, 0))
            rows = b''.join(struct.pack('<II', key, native[key]) for key in reversed(range(9)))
            return prefix + struct.pack('<II', 0, 9) + rows

        with (patch.object(sys, 'stdin', StringIO(commands)),
              patch('tm_network.target_sessions', return_value={identity: [session]}) as owner,
              patch('tm_network.NetworkLink') as network, redirect_stdout(StringIO()) as out,
              redirect_stderr(StringIO()) as err):
            link = network.return_value.__enter__.return_value
            link.timeout = 5
            link.hardware_id.return_value = identity
            link.cp_exchange.side_effect = reply
            self.assertEqual(main(['--socket', str(path), '--sdk-quoting', 'interactive']), 0)
        self.assertEqual(owner.call_count, 2)
        self.assertEqual([call.args for call in network.call_args_list], [('relay.invalid', 28880, 5)] * 2)
        self.assertEqual([call.args for call in link.hardware_id.call_args_list], [(9,)] * 2)
        self.assertEqual([call.args for call in link.connect.call_args_list], [(9,)] * 2)
        self.assertEqual([call.kwargs for call in link.connect.call_args_list],
                         [dict(hardware_id=identity, exact_unit=True)] * 2)
        self.assertEqual(link.cp_exchange.call_count, 2)
        link.register_protocol.assert_not_called()
        lines = ('BATTERY_TEMP := 299.5 K\nBATTERY_VOLT := 4169 mV\nBATTERY_RM := 2212 mAh\n'
                 'BATTERY_FCC := 2212 mAh\nBATTERY_AI := 4294967295 mA\nBATTERY_TTE := 65535 mins\n'
                 'BATTERY_INTTEMP := 299.1 K\nBATTERY_SOH := 100 %\nBATTERY_SOC := 100 %\n')
        self.assertEqual(out.getvalue().replace('tm-reports> ', ''), lines * 2)
        self.assertEqual(err.getvalue().count("does not support '*'"), 2)
        self.assertIn("Invalid arguments for 'battery'", err.getvalue())

    def test_battery_charge_writes_one_value_then_prints_actual_nine_field_readback(self):
        from battery_monitor import BATTERY, HEADER, sdk_battery_text

        native = [2995, 4169, 2212, 2212, 0xffffffff, 65535, 2991, 100, 97]
        identity = FIXTURE_CPID
        session = dict(hardware_id=identity, host='relay.invalid', port=28880, unit=9)
        commands = ('set-battery-charge 101%\nset-battery-charge 0x63\n'
                    'set-battery-charge 99% @\nset-battery-charge 99% "Fixture Kit"\n')
        requests = []

        def reply(protocol, request, prefix):
            self.assertEqual(protocol, BATTERY)
            requests.append(request)
            if len(requests) == 1:
                self.assertEqual(prefix, HEADER.pack(7, 1, 0))
                return prefix + bytes(4)
            self.assertEqual(prefix, HEADER.pack(5, 1, 1))
            rows = b''.join(struct.pack('<II', key, native[key]) for key in reversed(range(9)))
            return prefix + struct.pack('<II', 0, 9) + rows

        with TemporaryDirectory() as folder:
            root = Path(folder)
            registry = TargetRegistry(root / 'targets.sqlite3')
            registry.register([dict(session, name='Fixture Kit')])
            with (patch.object(sys, 'stdin', StringIO(commands)),
                  patch('tm_network.target_sessions', return_value={identity: [session]}) as owner,
                  patch('tm_network.NetworkLink') as network, redirect_stdout(StringIO()) as out,
                  redirect_stderr(StringIO()) as err):
                link = network.return_value.__enter__.return_value
                link.timeout = 5
                link.hardware_id.return_value = identity
                link.cp_exchange.side_effect = reply
                self.assertEqual(main(['--socket', str(root / 'control.sock'), '--registry', str(registry.path),
                                       '--sdk-quoting', 'interactive']), 0)
            owner.assert_called_once()
            link.hardware_id.assert_called_once_with(9)
            link.connect.assert_called_once_with(9, hardware_id=identity, exact_unit=True)
        self.assertEqual(requests, [
            HEADER.pack(6, 1, 0) + struct.pack('<III', 1, 8, 99),
            HEADER.pack(4, 1, 1) + struct.pack('<10I', 9, *range(9)),
        ])
        self.assertEqual(out.getvalue().replace('tm-reports> ', ''), sdk_battery_text(dict(enumerate(native))))
        self.assertEqual(err.getvalue().splitlines(), [
            '[ERROR]: Invalid percentage', '[ERROR]: Invalid percentage',
            "[ERROR]: This command does not support '*'",
        ])

    def test_interactive_protocol_info_reads_routes_without_claiming_protocols(self):
        path = Path('/tmp/protocol-owned.sock')
        identity = FIXTURE_CPID
        session = dict(hardware_id=identity, host='relay.invalid', port=28880, unit=9)
        protocol = dict(available=True, version=0x1000001, version_limit=0x10000, node=0xa100)
        commands = ('protocol-info\nfsroot\nfscase\nprotocol-info 0x20000 *\n'
                    f'/PrOtOcOl-InFo:0X12000 {identity.upper()}\n'
                    'protocol-info 0xffffffff\nprotocol-info 131072\n')

        with (patch.object(sys, 'stdin', StringIO(commands)),
              patch('tm_network.target_sessions', return_value={identity: [session]}) as owner,
              patch('tm_network.NetworkLink') as network,
              redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
            link = network.return_value.__enter__.return_value
            link.hardware_id.return_value = identity
            link.protocol_info.side_effect = [
                dict(protocol, registration=None),
                dict(available=False),
                dict(protocol, registration=dict(client='Current owner', seconds_registered=13)),
            ]
            self.assertEqual(main(['--socket', str(path), '--sdk-quoting', 'interactive']), 0)
        self.assertEqual([call.args for call in owner.call_args_list], [((path,), 5)] * 3)
        self.assertEqual([call.args for call in network.call_args_list], [('relay.invalid', 28880, 5)] * 3)
        self.assertEqual([call.args for call in link.connect.call_args_list], [(9,)] * 3)
        self.assertEqual([call.kwargs for call in link.connect.call_args_list],
                         [dict(hardware_id=identity, exact_unit=True)] * 3)
        self.assertEqual([call.args for call in link.protocol_info.call_args_list],
                         [(0x12000,), (0xffffffff,), (0x20000,)])
        link.register_protocol.assert_not_called()
        link.force_unregister_protocol.assert_not_called()
        link.force_disconnect_other_clients.assert_not_called()
        self.assertEqual(network.return_value.__exit__.call_count, 3)
        header = '-\n  Version: 16777217\n  VersionLimit: 65536\n  NodeID: 41216\n'
        self.assertEqual(out.getvalue().replace('tm-reports> ', ''), header + '  Time: 0\n  ConnectionInfo: \n'
                         + header + '  Time: 13\n  ConnectionInfo: Current owner\n')
        self.assertIn("Invalid arguments for 'protocol-info'", err.getvalue())
        self.assertIn("Unknown command 'fsroot'", err.getvalue())
        self.assertIn("Unknown command 'fscase'", err.getvalue())
        self.assertIn("does not support '*'", err.getvalue())
        self.assertIn('has not announced protocol 0xffffffff', err.getvalue())

    def test_interactive_file_settings_use_utf8_and_keep_the_single_socket_as_default(self):
        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            root = Path(temp).resolve()
            path = root / 'owner.sock'
            name = 'Stage α' if os.name == 'nt' else 'Stage α '
            (root / name).mkdir()
            listener.bind(str(path))
            listener.listen()
            listener.settimeout(4)
            requests = [f'file-serving-root {root / name}/.\n', 'fscase on\n', 'fscase off\n']

            def serve():
                for request in requests:
                    client, _ = listener.accept()
                    with client, client.makefile('rb') as wire:
                        client.settimeout(4)
                        self.assertEqual(wire.readline(), request.encode('utf-8'))
                        client.sendall(f'ok {root / name}\n'.encode('utf-8'))

            commands = f'fsroot\nfscase\nfsroot ""\nfscase nope\n/fsroot "{name}"\nfscase CASESEN\nfscase ""\n'
            with ThreadPoolExecutor(max_workers=1) as fixture:
                served = fixture.submit(serve)
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--socket', str(path),
                                         '--sdk-quoting', 'interactive'], cwd=root, input=commands,
                                        text=True, encoding='utf-8', capture_output=True, timeout=8)
                served.result(5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(result.stdout.replace('tm-reports> ', ''))
            self.assertIn("Unknown command 'fsroot'", result.stderr)
            self.assertIn("Unknown command 'fscase'", result.stderr)
            self.assertIn('[ERROR]: Invalid arg: nope', result.stderr)

    def test_file_settings_select_only_supplied_owners_and_stop_on_first_failed_update(self):
        identities = ['a' * 32, 'b' * 32, 'c' * 32, 'd' * 32]
        names = ['Default', 'Kit Game', 'Kit Tools', 'Kit Other']
        paths = [Path('/fixture/stage-' + str(index)).resolve() for index in range(3)]
        records = [dict(hardware_id=identity, name=name, is_default=index == 0)
                   for index, (identity, name) in enumerate(zip(identities, names))]
        options = [word for path in reversed(paths) for word in ('--target-socket', str(path))]
        calls = []

        def session(sockets, timeout):
            path, = sockets
            identity = identities[paths.index(path)]
            return {identity: [dict(hardware_id=identity)]}

        def command(path, request):
            calls.append((path, request))
            if path == paths[2] and request == 'fscase on':
                raise ValueError('fixture owner refused')
            return 'ok'

        with (patch('tm_network.target_sessions', side_effect=session),
              patch('tm_targets.TargetRegistry') as registry,
              patch('title_lifecycle.command', side_effect=command), redirect_stderr(StringIO()) as err):
            registry.return_value.targets.return_value = records
            self.assertEqual(main([*options, 'fscase', 'iGN', 'Default', identities[2],
                                   'Kit*', 'Kit Other', identities[2]]), 0)
            self.assertEqual(main([*options, 'fscase', 'c', '@']), 255)
            self.assertEqual(main([*options, 'fsroot', '/fixture/second root', 'Kit Other']), 255)
            self.assertEqual(main([*options, 'fscase', 'i']), 0)
        self.assertEqual(calls, [(paths[2], 'fscase off'), (paths[1], 'fscase off'), (paths[0], 'fscase off'),
                                 (paths[1], 'fscase on'), (paths[2], 'fscase on'), (paths[0], 'fscase off')])
        self.assertIn('Invalid target: Kit Other', err.getvalue())
        self.assertIn('[ERROR]: No target found', err.getvalue())
        self.assertIn('[ERROR]: Failed to update target Kit Tools\nfixture owner refused', err.getvalue())

    def test_power_fallback_record_precedes_forced_request_and_uses_verified_scope(self):
        from tm_network import POWER_CODES, PowerOffFailed, power_fallback_events

        with TemporaryDirectory() as folder:
            root = Path(folder)
            identity = '09' * 16
            registry = TargetRegistry(root / 'targets.sqlite3')
            registry.register([dict(hardware_id=identity, host='unused.invalid', port=8540, unit=4, name='Side')])
            destination = root / 'power.jsonl'
            link = Mock(tag=203)
            link.power_state.return_value = 0x100
            link.notifications.return_value = ()
            graceful, fallback = (POWER_CODES[name] for name in ('off', 'syscon-off'))

            def power_control(mode, unit):
                self.assertEqual(unit, 9)
                with destination.open('rb') as source:
                    records = list(power_fallback_events(source))
                if mode == graceful:
                    self.assertEqual(records, [])
                elif mode == fallback:
                    record, = records
                    self.assertEqual((record['hardware_id'], record['unit'], record['request_tag'], record['reason']),
                                     (identity, 9, 203, 'graceful_off_failed'))
                else:
                    self.fail(f'Unexpected power command {mode:#x}')
                link.tag += 1

            link.power_control.side_effect = power_control
            argv = ['--registry', str(registry.path), 'off', '--power-events', str(destination), 'Side']
            with (patch('tm_reports.checked_cp_session', return_value=nullcontext((link, 9))) as checked,
                  patch('tm_network.wait_power_transition', side_effect=[PowerOffFailed(), 0]),
                  redirect_stdout(StringIO()) as output):
                self.assertEqual(main(argv), 0)
            self.assertEqual([call.args for call in link.power_control.call_args_list], [(graceful, 9), (fallback, 9)])
            self.assertEqual(checked.call_args.args[0], identity)
            self.assertEqual(json.loads(output.getvalue())['targets'][0]['commands'],
                             ['0x0 (off)', '0x8001 (syscon-off)'])

            before = destination.read_bytes()
            link.power_control.side_effect = ValueError('native refusal')
            with (patch('tm_reports.checked_cp_session', return_value=nullcontext((link, 9))),
                  redirect_stdout(StringIO())):
                self.assertEqual(main(argv), 255)
            self.assertEqual(destination.read_bytes(), before)

    def test_power_batch_waits_for_each_selected_registered_target_in_roster_order(self):
        identities = ['a' * 32, 'b' * 32, 'c' * 32]
        records = [dict(hardware_id=identity, name=name, host=f'local-{index}', port=8540, unit=index,
                        is_default=index == 0)
                   for index, (identity, name) in enumerate(zip(identities, ('Default', 'Kit Game', 'Kit Tools')))]
        links = {row['host']: Mock() for row in records}
        for index, row in enumerate(records):
            links[row['host']].registered_unit.return_value = index + 10
        barrier = Barrier(3, timeout=2)

        def change(link, unit, operation, timeout, *, cancelled, sdk_off):
            self.assertFalse(cancelled.is_set() or sdk_off)
            self.assertEqual(operation, 'reboot-lock-screen')
            self.assertEqual(link, links[f'local-{unit - 10}'])
            barrier.wait()
            if unit == 12:
                raise ValueError('fixture refused')
            return dict(unit=unit, state='on')

        with (patch('tm_targets.TargetRegistry') as registry,
              patch('tm_network.NetworkLink', side_effect=lambda host, *_: nullcontext(links[host])),
              patch('tm_network.execute_power', side_effect=change), redirect_stdout(StringIO()) as output):
            registry.return_value.targets.return_value = records
            self.assertEqual(main(['--registry', '/fixture/targets.db', 'reboot-locked', '@']), 255)
        result = json.loads(output.getvalue())
        self.assertEqual([row['hardware_id'] for row in result['targets']], identities[1:] + identities[:1])
        self.assertEqual([row['success'] for row in result['targets']], [True, False, True])
        self.assertEqual(result['targets'][1]['error'], 'fixture refused')
        for row in records:
            links[row['host']].registered_unit.assert_called_once_with(row['hardware_id'], row['unit'])

    def test_power_batch_verifies_the_existing_owner_before_submitting(self):
        identity = 'a' * 32
        session = dict(host='fixture', port=8540, unit=9)
        link = Mock()
        link.hardware_id.side_effect = [identity, 'b' * 32]
        with (patch('tm_reports.report_owners', return_value={identity: (Path('/fixture/owner'), session)}),
              patch('tm_targets.TargetRegistry') as registry,
              patch('tm_network.NetworkLink', return_value=nullcontext(link)),
              patch('tm_network.execute_power', return_value=dict(unit=9, state='standby')) as change,
              redirect_stdout(StringIO()) as output):
            registry.return_value.targets.return_value = []
            self.assertEqual(main(['--socket', '/fixture/owner', 'suspend']), 0)
            self.assertEqual(main(['--socket', '/fixture/owner', 'suspend']), 255)
        ok, refused = map(json.loads, output.getvalue().splitlines())
        self.assertTrue(ok['success'])
        self.assertFalse(refused['success'])
        self.assertIn('hardware ID changed', refused['targets'][0]['error'])
        self.assertEqual(change.call_count, 1)
        self.assertEqual(change.call_args.args[:3], (link, 9, 'standby'))

    def test_interactive_packages_prepare_each_owned_root_and_keep_quiet_completion(self):
        first, second = 'a' * 32, 'b' * 32
        owners = {first: Path('/fixture/package-default').resolve(), second: Path('/fixture/package-peer').resolve()}
        targets = [dict(hardware_id=first, name='Default', is_default=True),
                   dict(hardware_id=second, name='Peer', is_default=False),
                   dict(hardware_id='c' * 32, name='Unowned', is_default=False)]
        title = 'PKGW81742'
        status_ok = dict(success=True, loadp_result=0, dcmp_status=0, tool_result=0)
        raw_error = dict(status_ok, success=False, tool_result=17)
        missing = dict(status_ok, success=True, ignored_missing=True, dcmp_status=0x103, tool_result=0x80103a07)

        def session(paths, timeout):
            identity = next(key for key, path in owners.items() if path == paths[0])
            return {identity: [dict(hardware_id=identity)]}

        with TemporaryDirectory() as temp:
            root = Path(temp)
            nested = root / 'peer root'
            nested.mkdir()
            source = nested / 'fixture package.pkg'
            source.touch()
            unrelated = root / 'unrelated root'
            unrelated.mkdir()
            commands = (f'pkg-install "{root / "missing.pkg"}" "*"\n'
                        f'pkg-install "{source}" "*"\npkg-uninstall --quiet\n'
                        f'pkg-uninstall --quiet {title} "@"\npkg-install "{source}" "*"\n')
            options = [word for path in owners.values() for word in ('--target-socket', str(path))]
            with (patch.object(sys, 'stdin', StringIO(commands)), patch('tm_network.target_sessions', side_effect=session),
                  patch('tm_targets.TargetRegistry') as registry, patch('title_lifecycle.command') as control,
                  patch('package_targets.run_operation', side_effect=[raw_error, status_ok, missing]) as run,
                  redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
                registry.return_value.targets.return_value = targets
                control.side_effect = [str(nested), str(root), str(nested), str(unrelated)]
                self.assertEqual(main([*options, '--sdk-quoting', 'interactive']), 0)
        self.assertEqual([call.args for call in control.call_args_list],
                         [(owners[second], 'file-serving-root'), (owners[first], 'file-serving-root')] * 2)
        expected = [(owners[second], ['install', 'host0:/fixture package.pkg'], None, 180, False),
                    (owners[first], ['install', 'host0:/peer root/fixture package.pkg'], None, 180, False),
                    (owners[second], ['uninstall', title], None, 180, False)]
        self.assertEqual([call.args for call in run.call_args_list],
                         [(path, 'title-operation ' + json.dumps(request), *rest)
                          for path, request, *rest in expected])
        self.assertEqual([call.kwargs for call in run.call_args_list], [dict(quiet=False)] * 2 + [dict(quiet=True)])
        install, uninstall = map(json.loads, out.getvalue().replace('tm-reports> ', '').splitlines())
        self.assertTrue(install['success'] and uninstall['success'])
        self.assertEqual(install['results'][second]['result'], raw_error)
        self.assertEqual(uninstall['results'][second]['result'], missing)
        self.assertEqual(uninstall['unattempted'], [first])
        self.assertIn('[ERROR]: File not found!', err.getvalue())
        self.assertIn('[ERROR]: Insufficient arguments.', err.getvalue())
        self.assertIn('Expected one package file under the served host0 root', err.getvalue())

    def test_interactive_power_and_voltages_read_samples_from_the_verified_owner(self):
        from deci4p_wire import encode_string

        control = Path('/tmp/voltage-owner.sock')
        session = dict(hardware_id=FIXTURE_CPID, host='relay.invalid', port=28880, unit=9)
        config = struct.pack('<II', 0x1003000, 3)
        for name, unit, scale in [('VIN', 1, 1.2890629768371582), ('', 0, 0), ('Thermal', 2, 1)]:
            fields = (encode_string(name) if name else bytes(4)) + struct.pack('<If', unit, scale)
            config += struct.pack('<I', len(fields) + 4) + fields
        voltages = struct.pack('<IHHfHHfHHf', 3, 255, 1, 4.169, 0, 0, 9.5, 25, 1, 0)
        power = struct.pack('<I3H', 3, 667, 99, 24)
        requests = []

        def exchange(proto, request, expected):
            requests.append((proto, struct.unpack('<III', request)))
            body = {0: config, 2: power, 18: voltages}[request[0]]
            self.assertEqual(expected, bytes([request[0] + 1]) + request[1:])
            return expected + bytes(4) + body

        commands = 'voltages fixture\npower fixture\n/VOLTAGES\n/POWER\n'
        with (patch.object(sys, 'stdin', StringIO(commands)), redirect_stdout(StringIO()) as out,
              redirect_stderr(StringIO()) as err,
              patch('tm_network.target_sessions', return_value={FIXTURE_CPID: [session]}) as owner,
              patch('tm_network.NetworkLink') as network):
            link = network.return_value.__enter__.return_value
            link.hardware_id.return_value = FIXTURE_CPID
            link.cp_exchange.side_effect = exchange
            self.assertEqual(main(['--socket', str(control), '--sdk-quoting', 'interactive']), 0)
        self.assertEqual([call.args for call in owner.call_args_list], [((control,), 5)] * 2)
        self.assertEqual([call.args for call in network.call_args_list], [('relay.invalid', 28880, 5)] * 2)
        self.assertEqual([(call.args, call.kwargs) for call in link.connect.call_args_list],
                         [((9,), dict(hardware_id=FIXTURE_CPID, exact_unit=True))] * 2)
        self.assertEqual([call.args for call in link.hardware_id.call_args_list], [(9,)] * 2)
        link.register_protocol.assert_not_called()
        self.assertEqual(requests, [(0x4000, (cmd, 1, 0)) for cmd in (0, 18, 0, 2)])
        self.assertEqual(out.getvalue().replace('tm-reports> ', ''),
                         '---\nSequence: 0\nVIN: 4.17\n: 0.00\nThermal: 0.00\n'
                         '---\nSequence: 0\nVIN: 859.80 MilliAmps\nThermal: 24.00 Celcius\n')
        self.assertIn("Invalid arguments for 'voltages'", err.getvalue())
        self.assertIn("Invalid arguments for 'power'", err.getvalue())

    def test_interactive_settings_xml_exports_only_the_checked_owner_bytes(self):
        identity = FIXTURE_CPID
        control = Path('/tmp/layout-owner.sock')
        native = b'<?xml version="1.0"?>\r\n<registry><node /></registry>\n'
        session = dict(hardware_id=identity, host='relay.invalid', port=28880, unit=9)
        with TemporaryDirectory() as temp:
            root = Path(temp)
            name = root / 'Owned Layout.xml'
            existing = root / 'Previous.xml'
            existing.write_bytes(b'previous output' * 10)
            refused = root / 'Refused.xml'
            refused.write_bytes(b'keep this output')
            registry = root / 'owned registry.sqlite3'
            commands = (f'/SETTINGS-XML "{name}" "Fixture kit"\n'
                        f'settings-xml "{existing}"\nsettings-xml "{refused}"\n'
                        f'settings-xml "{root / "unselected.xml"}" "*"\n')
            with (patch.object(sys, 'stdin', StringIO(commands)), redirect_stdout(StringIO()) as out,
                  redirect_stderr(StringIO()) as err,
                  patch('tm_network.target_sessions', return_value={identity: [session]}) as owner,
                  patch('tm_network.NetworkLink') as network,
                  patch('tm_targets.TargetRegistry') as targets):
                link = network.return_value.__enter__.return_value
                link.hardware_id.return_value = identity
                link.settings_layout.side_effect = [native, native, ValueError('Fixture read refused')]
                targets.return_value.get.return_value = dict(hardware_id=identity)
                self.assertEqual(main(['--socket', str(control), '--registry', str(registry),
                                       '--sdk-quoting', 'interactive']), 0)
            self.assertEqual(name.read_bytes(), native)
            self.assertEqual(existing.read_bytes(), native)
            self.assertEqual(refused.read_bytes(), b'keep this output')
            self.assertFalse((root / 'unselected.xml').exists())
        self.assertEqual([call.args for call in owner.call_args_list], [((control,), 5)] * 3)
        self.assertEqual([call.args for call in network.call_args_list], [('relay.invalid', 28880, 5)] * 3)
        self.assertEqual([call.args for call in link.settings_layout.call_args_list], [(9,)] * 3)
        self.assertEqual([call.args for call in link.hardware_id.call_args_list], [(9,)] * 3)
        targets.assert_called_once_with(registry)
        targets.return_value.get.assert_called_once_with('Fixture kit')
        link.connect.assert_not_called()
        link.register_protocol.assert_not_called()
        self.assertFalse(out.getvalue().replace('tm-reports> ', ''))
        self.assertIn('Fixture read refused', err.getvalue())
        self.assertIn("does not support '*'", err.getvalue())

    def test_interactive_info_reads_only_the_supplied_owner_with_live_session_details(self):
        identity = 'b' * 32
        owner = Path('/tmp/info-owned.sock').resolve()
        session = dict(hardware_id=identity, host='active.invalid', port=28880, unit=9,
                       file_serving_root='/fixture/active', console_cache_size=17,
                       case_sensitive_file_serving=False)
        records = [dict(hardware_id='a' * 32, name='Other kit', host='unused.invalid', port=8540,
                        unit=1, is_default=True),
                   dict(hardware_id=identity, name='Named kit', host='stale.invalid', port=8540,
                        unit=1, is_default=False)]
        lines = 'info "Other kit"\n/INFO "Named kit"\ninfo\n'
        with (patch.object(sys, 'stdin', StringIO(lines)), patch('tm_targets.TargetRegistry') as registry,
              patch('tm_network.target_sessions', return_value={identity: [session]}) as owners,
              patch('tm_network.NetworkLink') as transport, redirect_stdout(StringIO()) as out,
              redirect_stderr(StringIO()) as err):
            registry.return_value.targets.return_value = records
            link = transport.return_value.__enter__.return_value
            link.host, link.port, link.timeout = session['host'], session['port'], 5
            link.connected = False
            link.hardware_id.return_value = identity
            link.network_manager_version.return_value = {'version': '3.6.0.2'}
            link.setting.return_value = {'value': 'Live nickname'}
            link.expiry_time.side_effect = ValueError('Read DevKit expiry time failed with result 0x00002012')
            link.power_state.return_value = 0x100
            link.properties.return_value = ([dict(name='SdkVersion', type=0, value=0x03650080)], b'')
            link.usb_info.return_value = {}
            link.registrations.return_value = [dict(protocol=0x20000, client='Existing Debugger')]
            link.cp_exchange.side_effect = lambda _unit, _request, expected: expected + struct.pack('<4I', 0, 1, 2, 3)
            self.assertEqual(main(['--socket', str(owner), '--sdk-quoting', 'interactive']), 0)
        self.assertEqual([call.args for call in transport.call_args_list], [('active.invalid', 28880, 5)] * 2)
        self.assertEqual([call.kwargs for call in owners.call_args_list], [dict(details=True)] * 3)
        self.assertEqual([call.args for call in link.connect.call_args_list], [(9,)] * 2)
        self.assertEqual([call.kwargs for call in link.connect.call_args_list],
                         [dict(hardware_id=identity, exact_unit=True)] * 2)
        link.registered_unit.assert_not_called()
        link.register_protocol.assert_not_called()
        self.assertIn('Invalid target: Other kit\n[INFO] No DevKits found\n', err.getvalue())
        output = out.getvalue().replace('tm-reports> ', '')
        self.assertEqual(output.count('  HardwareId: ' + identity), 2)
        self.assertEqual(output.count('  ConnectionState: CONNECTION_CONNECTED\n'), 2)
        self.assertIn('  FileServingRoot: /fixture/active\n', output)
        self.assertIn('  SDKVersion: 3.650.000\n  ExpiryTime: Read DevKit expiry time failed with result 0x00002012\n',
                      output)

    def test_info_selector_order_and_explicit_owned_roster(self):
        sockets = tuple(Path(f'/tmp/info-roster-{index}.sock').resolve() for index in range(2))
        targets = [dict(hardware_id=letter * 32, name=name, is_default=index == 0)
                   for index, (letter, name) in enumerate(zip('abc', ('Default', 'Kit Game', 'No owner')))]
        sessions = [dict(hardware_id=target['hardware_id'], unit=index + 1) for index, target in enumerate(targets[:2])]

        def lookup(paths, _timeout, *, details):
            self.assertTrue(details)
            session = sessions[sockets.index(paths[0])]
            return {session['hardware_id']: [session]}

        with (patch('tm_targets.TargetRegistry') as registry, patch('tm_network.target_sessions', side_effect=lookup),
              patch('tm_network.registered_target_info', side_effect=lambda target, *_args, **_kwargs: dict(target)) as info,
              redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
            registry.return_value.targets.return_value = targets
            self.assertEqual(main(['--target-socket', str(sockets[0]), '--target-socket', str(sockets[1]),
                                   'info', '@']), 0)
            self.assertEqual([call.args[0] for call in info.call_args_list], [targets[1], targets[0]])
            self.assertEqual([call.kwargs['session'] for call in info.call_args_list], [sessions[1], sessions[0]])
        self.assertLess(out.getvalue().index('  Name: Kit Game'), out.getvalue().index('  Name: Default'))
        self.assertIn('Operation failed on target No owner: No supplied control socket', err.getvalue())

    def test_interactive_screenshot_uses_only_requested_views_and_recovers_after_errors(self):
        pixels = bytes.fromhex('2156a94cf1a20508')
        compressed = zlib.compress(pixels)

        def request(wire):
            extent, = struct.unpack('<I', wire.read(4))
            return wire.read(extent)

        def reply(device, body):
            device.sendall(struct.pack('<I', len(body)) + body)

        def serve(listener):
            for selector, refuse, check_target in ((1, False, False), (0, False, True),
                                                   (1, True, False), (0, False, False)):
                if check_target:
                    peer, _ = listener.accept()
                    with peer, peer.makefile('rb') as wire:
                        peer.settimeout(3)
                        self.assertEqual(wire.readline(), b'target-session\n')
                        peer.sendall(b'ok ' + json.dumps(dict(hardware_id=FIXTURE_CPID)).encode() + b'\n')
                peer, _ = listener.accept()
                with peer, peer.makefile('rb') as wire:
                    peer.settimeout(3)
                    self.assertEqual(wire.readline(), b'pipe 0x2b000\n')
                    peer.sendall(b'ok pipe 0x2b000\n')
                    self.assertEqual(request(wire), struct.pack('<III', 0x10, 1 | selector << 16, 0))
                    if refuse:
                        reply(peer, struct.pack('<II', 0x11, 0x2b002))
                    else:
                        reply(peer, struct.pack('<7I', 0x11, 0, 23, 107, 2, 1, 0))
                        self.assertEqual(request(wire), struct.pack('<I', 0x16))
                        reply(peer, struct.pack('<4I', 0x17, 0, 0, len(compressed)) + compressed)
                        self.assertEqual(request(wire), struct.pack('<III', 0x10, selector << 16, 0))
                        reply(peer, struct.pack('<II', 0x11, 0))
                    self.assertEqual(wire.read(1), b'')

        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            root = Path(temp)
            path = root / 'screen.sock'
            listener.bind(str(path))
            listener.settimeout(5)
            listener.listen()
            commands = ('screenshot app\n'
                        'screenshot hdmi invalid.png\n'
                        'screenshot app unwanted.png *\n'
                        '/SCREENSHOT SYSTEM "nested/system frame.PNG"\n'
                        f'screenshot app explicit.png {FIXTURE_CPID}\n'
                        'screenshot system refused.png\n'
                        'screenshot app resume.png\n')
            with ThreadPoolExecutor(max_workers=1) as fixture:
                replies = fixture.submit(serve, listener)
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--socket', str(path),
                                         '--sdk-quoting', 'interactive'], cwd=root, input=commands,
                                        capture_output=True, text=True, timeout=12)
                replies.result(5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.replace('tm-reports> ', ''), '')
            self.assertIn("Invalid arguments for 'screenshot'", result.stderr)
            self.assertIn('Invalid capture type', result.stderr)
            self.assertIn("does not support '*'", result.stderr)
            self.assertIn('VCP 0x10 failed: 0x2b002', result.stderr)
            outputs = ('nested/system frame.PNG', 'explicit.png', 'resume.png')
            self.assertEqual(sorted(file.relative_to(root).as_posix() for file in root.rglob('*')
                                    if file.is_file() and file != path),
                             sorted(outputs))
            for output in outputs:
                png = (root / output).read_bytes()
                self.assertEqual(png[:8], b'\x89PNG\r\n\x1a\n')
                self.assertEqual(struct.unpack_from('>II', png, 16), (2, 1))

    def test_plist_matches_the_existing_stock_table_on_a_framed_loopback(self):
        def reply(listener):
            conn, _ = listener.accept()
            with conn, conn.makefile('rb') as stream:
                self.assertEqual(stream.readline(), b'pipe 0x20000\n')
                conn.sendall(b'ok pipe 0x20000\n')
                size, = struct.unpack('<I', stream.read(4))
                self.assertEqual(stream.read(size), PROCESS_LIST_REQUEST)
                conn.sendall(struct.pack('<I', len(STOCK_REPLY)) + STOCK_REPLY)

        with TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as listener:
            path = Path(temp) / 'reports.sock'
            listener.bind(str(path))
            listener.settimeout(5)
            listener.listen()
            with ThreadPoolExecutor(max_workers=1) as fixture:
                served = fixture.submit(reply, listener)
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), '--socket', str(path), '/PlIsT'],
                                        capture_output=True, timeout=5)
                served.result(5)
        expected = format_process_table(parse_processes(STOCK_REPLY[12:])) + '\n'
        self.assertEqual((result.returncode, result.stdout.decode(), result.stderr), (0, expected, b''))

    def test_fsinfo_dispatches_only_the_fixed_read_only_options_command(self):
        with patch('tm_reports.subprocess.run') as execute:
            execute.return_value.returncode = 0
            self.assertEqual(main(['--socket', '/tmp/test.sock', '/FsInFo']), 0)
            command, = execute.call_args.args
            self.assertEqual(Path(command[1]).name, 'app_data.py')
            self.assertEqual(command[2:], [str(Path('/tmp/test.sock')), 'options', '--sdk-text'])
            with redirect_stderr(StringIO()):
                self.assertEqual(main(['--socket', '/tmp/test.sock', 'fsinfo', '--unsafe-extra']), 255)
            execute.assert_called_once()

    def test_pmemory_treats_process_selector_as_data_and_normalizes_native_numbers(self):
        with (patch('deci4p_client.Pipe') as pipe, patch('process_snapshot.read_memory') as read,
              patch('tm_reports.subprocess.run') as execute):
            self.assertEqual(main(['--socket', '/tmp/test.sock', 'pmemory', '--memory-output',
                                   '0x81000000', '000016']), 0)
            read.assert_called_once_with(pipe.return_value.__enter__.return_value, '--memory-output',
                                         0x81000000, 16, None, sdk_text=True)
            with redirect_stderr(StringIO()):
                self.assertEqual(main(['--socket', '/tmp/test.sock', 'pmemory', 'name', '0x100000000', '4']), 255)
            pipe.assert_called_once()
            execute.assert_not_called()


    def get_setting_report(self, key, kind, boot, latest, selector=(), *, observed_cpid=FIXTURE_CPID):
        reads = ((5, 2, key, kind, boot), (5, 0, key, kind, latest))
        return self.cp_report('/GeT-SeTtInG', key, reads, selector, observed_cpid=observed_cpid)

    def cp_report(self, command, key, reads, selector=(), *, observed_cpid=FIXTURE_CPID, writes=(), sdk_prompt=False):
        # A registered control socket followed by auxiliary TCP CP requests.
        def property_record(name, value_kind, value):
            record = encode_string(name) + struct.pack('<HH', len(value), value_kind)
            return record + value + bytes(-len(value) % 4)

        def reply(control, cp, metadata):
            local, _ = control.accept()
            with local, local.makefile('rb') as stream:
                local.settimeout(5)
                self.assertEqual(stream.readline(), b'target-session\n')
                local.sendall(b'ok ' + json.dumps(metadata).encode() + b'\n')
            tcp, _ = cp.accept()
            with tcp:
                deadline = time.monotonic() + 5
                self.assertEqual(read_exact(tcp, 4, deadline), b'DECI')
                tcp.sendall(HELLO.pack(HELLO_MAGIC, HELLO.size, *([0] * 14)))
                requests = [(3, 0, 'CPID', 1, bytes.fromhex(observed_cpid)[::-1])]
                if observed_cpid == FIXTURE_CPID:
                    requests.extend(writes)
                    requests.extend(reads)
                for request_tag, (family, command, name, value_kind, value) in enumerate(requests):
                    _, _, _, protocol, payload = read_packet(tcp, deadline)
                    self.assertEqual(protocol, TSMP)
                    self.assertEqual(TSMP_HEADER.unpack_from(payload),
                                     (family, command, 0, metadata['unit'], request_tag))
                    row = property_record(name, value_kind, value)
                    if (family, command) == (5, 4):
                        self.assertEqual(payload[TSMP_HEADER.size:], struct.pack('<II', 1, len(row) + 4) + row)
                        response = bytes(4)
                    else:
                        self.assertEqual(payload[TSMP_HEADER.size:], struct.pack('<I', 1) + encode_string(name))
                        response = struct.pack('<IHHI', 0, 1, 0, len(row) + 4) + row
                    tcp.sendall(unit_packet(family, command + 1, metadata['unit'], request_tag, response))
                self.assertEqual(tcp.recv(1), b'')

        with (TemporaryDirectory(dir=runtime_temp_dir()) as temp, local_socket() as control,
              socket.socket(socket.AF_INET) as cp, patch.dict(os.environ, {'XDG_CONFIG_HOME': temp})):
            path = Path(temp) / 'setting.sock'
            control.bind(str(path))
            cp.bind(('127.0.0.1', 0))
            control.settimeout(5)
            cp.settimeout(5)
            control.listen()
            cp.listen()
            host, port = cp.getsockname()
            metadata = dict(host=host, port=port, unit=7, hardware_id=FIXTURE_CPID)
            TargetRegistry().register([dict(metadata, name='Sample kit')])
            with ThreadPoolExecutor(max_workers=1) as fixture:
                served = fixture.submit(reply, control, cp, metadata)
                argv = [sys.executable, '-B', str(SCRIPT), '--socket', str(path)]
                words = [command, key, *selector]
                if sdk_prompt:
                    line = (subprocess.list2cmdline(words) + '\n').encode()
                    result = subprocess.run([*argv, '--sdk-quoting', 'interactive'], input=line,
                                            capture_output=True, timeout=10)
                else:
                    result = subprocess.run([*argv, *words], capture_output=True, timeout=10)
                served.result(5)
        return result

    def test_nickname_and_settings_resync_use_verified_native_writes(self):
        nickname = 'Test kit Ω'
        value = nickname.encode() + b'\0'
        name = self.cp_report('name', nickname, ((5, 0, TARGET_NAME, 2, value),),
                              ('SAMPLE KIT',), writes=((5, 4, TARGET_NAME, 2, value),))
        self.assertEqual((name.returncode, name.stdout, name.stderr), (0, b'', b''))
        resync = self.cp_report('resync-settings', '@', (),
                                writes=((5, 4, SETTING_RESYNC_KEY, 0, struct.pack('<I', 0x80)),))
        self.assertEqual((resync.returncode, resync.stdout, resync.stderr), (0, b'', b''))
        mismatched = self.cp_report('name', nickname, (), observed_cpid='f' * 32)
        self.assertEqual(mismatched.returncode, 255)
        self.assertIn(b'hardware ID changed', mismatched.stderr)

    def test_set_setting_writes_exact_native_integer_and_string_records(self):
        for kind, native_type, operands, encoded, sdk_prompt in (
                ('integer', 0, ('0xFFFFFFFF', 'sample kit'), struct.pack('<I', 0xffffffff), False),
                ('integer', 0, (' +42 ',), struct.pack('<I', 42), False),
                ('string', 2, (), b'\0', False),
                ('string', 2, (' 日本語 Ω ',), ' 日本語 Ω '.encode() + b'\0', True),
                ('string', 2, ('', 'SAMPLE KIT'), b'\0', True)):
            with self.subTest(kind=kind, operands=operands):
                key = 'registry:/TEST/fixture'
                command = self.cp_report('/SeT-SeTtInG', kind, (), (key, *operands),
                                         writes=((5, 4, key, native_type, encoded),), sdk_prompt=sdk_prompt)
                output = command.stdout.replace(b'tm-reports> ', b'')
                self.assertEqual((command.returncode, output, command.stderr), (0, b'', b''))

    def test_set_setting_rejects_invalid_types_values_and_selectors_before_writing(self):
        with TemporaryDirectory() as folder:
            registry = TargetRegistry(Path(folder) / 'targets.sqlite3')
            registry.register([dict(hardware_id=FIXTURE_CPID, name='Fixture', host='fixture.invalid',
                                    port=8540, unit=1)])
            options = ['--registry', str(registry.path), 'set-setting']
            for args, diagnostic in (
                    (['String', 'key'], 'Unrecognized setting type'),
                    (['binary', 'key', '00'], 'Unrecognized setting type'),
                    (['integer', 'key'], 'unsigned integer'),
                    (['integer', 'key', '4294967296'], 'unsigned integer'),
                    (['integer', 'key', '-1'], 'unsigned integer'),
                    (['integer', 'key', ' 0x1'], 'unsigned integer'),
                    (['string', 'key', '', '@'], "This command does not support '*'"),
                    (['string', 'key', '', 'missing'], "No target found called 'missing'"),
                    (['string'], 'Invalid arguments'),
                    (['string', 'key', '', 'Fixture', 'extra'], 'Invalid arguments')):
                with self.subTest(args=args), patch.dict(os.environ, {'SOCK': ''}), \
                        patch('tm_reports.checked_cp_session') as cp, redirect_stdout(StringIO()) as out, \
                        redirect_stderr(StringIO()) as err:
                    self.assertEqual(main([*options, *args]), 255)
                    self.assertEqual(out.getvalue(), '')
                    self.assertIn(diagnostic, err.getvalue())
                    cp.assert_not_called()

    def test_interactive_settings_preserve_target_order_aliases_and_confirmed_nickname(self):
        default_id, backup_id, collision_id = ('a' * 32, 'b' * 32, 'c' * 32)
        with TemporaryDirectory() as folder:
            registry = TargetRegistry(Path(folder) / 'registry.sqlite3')
            registry.register([dict(hardware_id=identity, name=name, host='fixture.invalid',
                                    port=8540, unit=unit)
                               for unit, (identity, name) in enumerate(
                                   ((default_id, 'Main'), (backup_id, 'Side'), (collision_id, backup_id)), 1)])
            registry.default(default_id)
            registry.cached_name(default_id, name='Previous main')
            calls = []

            def open_cp(identity, session, *, exact_unit):
                self.assertFalse(exact_unit)
                self.assertEqual(session['hardware_id'], identity)
                link = Mock()

                def write(name, kind, value, unit):
                    calls.append((identity, name, kind, value, unit))
                    if name == SETTING_RESYNC_KEY and identity == backup_id:
                        raise ValueError('Native write refused')
                    link.setting.return_value = {'type': kind, 'value': value if value != 'Mismatch' else 'Other'}

                link.set_setting.side_effect = write
                return nullcontext((link, session['unit'] + 10))

            commands = (f'name "New side Ω" {backup_id.upper()}\nname Mismatch\n'
                        'name unused @\nname unused missing\n'
                        'resync-settings "Previous main" absent Side Side\n')
            options = ['--registry', str(registry.path)]
            with (patch.object(sys, 'stdin', StringIO(commands)), patch.dict(os.environ, {'SOCK': ''}),
                  patch('tm_reports.checked_cp_session', side_effect=open_cp), redirect_stdout(StringIO()) as out,
                  redirect_stderr(StringIO()) as err):
                self.assertEqual(main([*options, '--sdk-quoting', 'interactive']), 0)
                self.assertEqual(main([*options, 'resync-settings', 'Side']), 255)
                self.assertEqual(main([*options, 'resync-settings', 'Main', 'Side']), 0)
            self.assertEqual(out.getvalue().replace('tm-reports> ', ''), '')
            self.assertEqual(calls, [
                (backup_id, TARGET_NAME, 2, 'New side Ω', 12),
                (default_id, TARGET_NAME, 2, 'Mismatch', 11),
                (backup_id, SETTING_RESYNC_KEY, 0, 0x80, 12),
                (default_id, SETTING_RESYNC_KEY, 0, 0x80, 11),
                (backup_id, SETTING_RESYNC_KEY, 0, 0x80, 12),
                (backup_id, SETTING_RESYNC_KEY, 0, 0x80, 12),
                (default_id, SETTING_RESYNC_KEY, 0, 0x80, 11),
            ])
            self.assertEqual(err.getvalue().splitlines()[:6], [
                "[ERROR]: DevKit did not confirm the requested nickname: 'Other'",
                "[ERROR]: This command does not support '*'",
                "[ERROR]: No target found called 'missing'",
                'Invalid target: absent',
                '[ERROR]: Operation failed on target New side Ω',
                'Native write refused',
            ])
            self.assertEqual(registry.cached_name(backup_id), 'New side Ω')
            self.assertEqual(registry.get(backup_id)['name'], 'Side')
            self.assertEqual(registry.cached_name(default_id), 'Previous main')

    def test_target_settings_limit_explicit_owner_scope(self):
        identities = ['a' * 32, 'b' * 32, 'c' * 32]
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            registry = TargetRegistry(root / 'targets.sqlite3')
            targets = [dict(hardware_id=identity, name=name, host='fixture.invalid', port=8540, unit=unit)
                       for unit, (identity, name) in enumerate(zip(identities, ('Main', 'Side', 'Other')), 1)]
            registry.register(targets)
            registry.default(identities[0])
            sockets = {root / 'primary.sock': targets[0], root / 'secondary.sock': targets[1]}
            calls = []

            def owner(paths, _timeout):
                session = sockets[paths[0]]
                return {session['hardware_id']: [session]}

            def cp(identity, session, *, exact_unit):
                self.assertTrue(exact_unit)
                self.assertIs(session, targets[identities.index(identity)])
                calls.append(identity)
                link = Mock()
                link.setting.return_value = {'type': 2, 'value': 'Stored Ω'}
                return nullcontext((link, session['unit']))

            options = ['--registry', str(registry.path)]
            for path in sockets:
                options.extend(('--target-socket', str(path)))
            with (patch.dict(os.environ, {'SOCK': ''}), patch('tm_network.target_sessions', side_effect=owner),
                  patch('tm_reports.checked_cp_session', side_effect=cp), redirect_stdout(StringIO()) as out,
                  redirect_stderr(StringIO()) as err):
                self.assertEqual(main([*options, 'name', 'unused', 'Other']), 255)
                self.assertEqual(main([*options, 'name', 'Stored Ω', 'side']), 0)
                self.assertEqual(main([*options, 'resync-settings', '@']), 0)
            self.assertEqual(calls, [identities[1], identities[1], identities[0]])
            self.assertEqual(out.getvalue(), '')
            self.assertEqual(err.getvalue(), "[ERROR]: No target found called 'Other'\n")
            self.assertEqual(registry.cached_name(identities[1]), 'Stored Ω')

    def test_get_setting_formats_boot_and_latest_using_only_read_operations(self):
        for key, kind, boot, latest, selector, expected, code in (
                (TARGET_NAME, 2, '測定 Ω'.encode() + b'\0', '測定 Ω'.encode() + b'\0', (),
                 '<string>:測定 Ω\n', 0),
                (TARGET_NAME, 2, b'\0', b'TM settings fixture\0', (FIXTURE_CPID.upper(),),
                 '<string>: -> TM settings fixture\n', 0),
                (TARGET_NAME, 2, b'\0', b'\0', ('Sample kit',), '<string>:\n', 0),
                ('registry:/CONFIG/DATE/time_format', 0, b'\xff' * 4, bytes(4), (),
                 '<integer>:4294967295 -> 0\n', 0),
                ('fixture', 1, b'\x12', b'\x34\x12', (), '<binary>:System.Byte[]\n', 0),
                ('fixture', 255, b'', b'', (), '<unknown>\n', 255)):
            with self.subTest(key=key, kind=kind, selector=selector):
                result = self.get_setting_report(key, kind, boot, latest, selector)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (code, expected.encode(), b''))

    def test_get_setting_rejects_a_reused_cp_unit_before_reading_the_key(self):
        result = self.get_setting_report(TARGET_NAME, 2, b'\0', b'\0', observed_cpid='ff' * 16)
        self.assertEqual((result.returncode, result.stdout), (255, b''))
        self.assertIn(b'hardware ID changed', result.stderr)

    def test_get_swinfo_formats_one_runtime_property_using_only_read_operations(self):
        for key, kind, value, selector, output in (
                ('SdkVersion', 0, struct.pack('<I', 0x3650000), (), '<integer>:0x3650000'),
                ('Scalar', 0, b'\xff' * 4, (FIXTURE_CPID.upper(),), '<integer>:0xffffffff'),
                ('VersionText', 2, '測定 Ω'.encode() + b'\0', ('Sample kit',), '<string>:測定 Ω'),
                ('Bytes', 1, b'\x34\x12', (), '<binary>:System.Byte[]'),
                ('UnnamedType', 255, b'', (), '<unknown>')):
            with self.subTest(key=key, kind=kind):
                result = self.cp_report('/GeT-SwInFo', key, ((3, 4, key, kind, value),), selector)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (0, f'{key}\n{output}\n\n'.encode(), b''))

    def test_cp_reports_refuse_other_targets_and_stock_wildcard_selectors(self):
        for command, key in (('get-setting', TARGET_NAME), ('get-swinfo', 'SdkVersion')):
            for selector in ('Another kit', '*', '@'):
                with (self.subTest(command=command, selector=selector), redirect_stderr(StringIO()),
                      patch('tm_network.target_sessions', return_value={FIXTURE_CPID: [{}]}),
                      patch('tm_targets.TargetRegistry.get', return_value={'hardware_id': 'ff' * 16}),
                      patch('tm_network.NetworkLink') as cp):
                    self.assertEqual(main(['--socket', '/tmp/test.sock', command, key, selector]), 255)
                    cp.assert_not_called()

    def test_hostexec_cli_and_interactive_prompt_match_stock_output_and_exit_codes(self):
        from tm_relay import RelayServer, serve_cp_control

        with TemporaryDirectory(dir=runtime_temp_dir()) as folder:
            root = Path(folder).resolve()
            registry_path = root / 'targets.sqlite3'
            relay_socket = root / 'relay.sock'
            host_socket = root / 'host.sock'
            host_state = {'enabled': False}
            seen_host_cmds = []

            def fake_host_server(listener, stop):
                listener.settimeout(0.1)
                while not stop.is_set():
                    try:
                        client, _ = listener.accept()
                    except TimeoutError:
                        continue
                    except OSError:
                        break
                    with client, client.makefile('rb') as stream:
                        line = stream.readline().decode('utf-8').strip()
                        seen_host_cmds.append(line)
                        if line == 'hostexec enable':
                            host_state['enabled'] = True
                        elif line == 'hostexec disable':
                            host_state['enabled'] = False
                        reply = 'ok ' + ('enabled' if host_state['enabled'] else 'disabled') + '\n'
                        client.sendall(reply.encode('utf-8'))

            stop = threading.Event() if 'threading' in globals() else __import__('threading').Event()
            with (local_socket() as listener,
                  RelayServer(('127.0.0.1', 0), registry=registry_path) as relay,
                  serve_cp_control(relay, relay_socket)):
                listener.bind(str(host_socket))
                listener.listen(4)
                thread = __import__('threading').Thread(target=fake_host_server, args=(listener, stop), daemon=True)
                thread.start()
                try:
                    # Registry-backed CLI checks
                    with patch.dict(os.environ, {'SOCK': ''}), redirect_stdout(StringIO()) as out, \
                            redirect_stderr(StringIO()) as err:
                        self.assertEqual(main(['--registry', str(registry_path), 'hostexec']), 0)
                        self.assertEqual(main(['--registry', str(registry_path), 'hostexec', 'ENABLE']), 0)
                        self.assertEqual(main(['--registry', str(registry_path), 'hostexec']), 0)
                        self.assertEqual(main(['--registry', str(registry_path), 'hostexec', 'invalid']), 255)
                        self.assertEqual(main(['--registry', str(registry_path), 'hostexec', 'enable', 'extra']), 255)
                        self.assertEqual(main(['--registry', str(registry_path), 'hostexec', 'DiSaBlE']), 0)
                        self.assertEqual(main(['--registry', str(registry_path), 'hostexec']), 0)
                    self.assertEqual(out.getvalue().splitlines(), [
                        'Launching host processes: disabled',
                        'Launching host processes: enabled',
                        'Launching host processes: disabled',
                    ])
                    self.assertEqual(err.getvalue().splitlines(), [
                        '[ERROR]: Invalid argument, expected either "enable" or "disable".',
                        "Invalid arguments for 'hostexec'. Run 'tm_reports.py help hostexec'.",
                    ])

                    # Relay control + live host socket sync + interactive prompt
                    commands = 'hostexec\nhostexec enable\nhostexec\nhostexec nope\nhostexec disable\nhostexec\n'
                    with (patch.dict(os.environ, {'SOCK': ''}),
                          patch.object(sys, 'stdin', StringIO(commands)),
                          redirect_stdout(StringIO()) as out,
                          redirect_stderr(StringIO()) as err):
                        self.assertEqual(main([
                            '--relay-control', str(relay_socket),
                            '--socket', str(host_socket),
                            'interactive',
                        ]), 0)
                    self.assertEqual(out.getvalue().replace('tm-reports> ', '').splitlines(), [
                        'Launching host processes: disabled',
                        'Launching host processes: enabled',
                        'Launching host processes: disabled',
                    ])
                    self.assertEqual(err.getvalue().splitlines(), [
                        '[ERROR]: Invalid argument, expected either "enable" or "disable".',
                    ])
                    self.assertEqual(seen_host_cmds, ['hostexec enable', 'hostexec disable'])
                    self.assertFalse(TargetRegistry(registry_path).host_exec_enabled())

                    # Standalone --socket query/toggle (without touching any registry)
                    with patch.dict(os.environ, {'SOCK': ''}), redirect_stdout(StringIO()) as out, \
                            redirect_stderr(StringIO()) as err:
                        self.assertEqual(main(['--socket', str(host_socket), 'hostexec', 'enable']), 0)
                        self.assertEqual(main(['--socket', str(host_socket), 'hostexec']), 0)
                    self.assertEqual(out.getvalue(), 'Launching host processes: enabled\n')
                    self.assertEqual(err.getvalue(), '')
                    self.assertTrue(host_state['enabled'])
                finally:
                    stop.set()
                    thread.join(timeout=2)

    def test_unknown_command_prints_curated_or_fuzzy_hints_without_aliasing(self):
        import tm_reports

        real_names = tm_reports.COMMAND_NAMES | set(tm_reports.ALIASES)
        self.assertTrue(set(tm_reports.UNKNOWN_COMMAND_HINTS).isdisjoint(real_names))
        for target, _description in tm_reports.UNKNOWN_COMMAND_HINTS.values():
            self.assertIn(target, tm_reports.COMMAND_NAMES)

        for cmd, expected in (('ps', "use 'plist'"), ('stop', "use 'kill-app'"), ('launch', "use 'spawn-app'")):
            with redirect_stderr(StringIO()) as err:
                self.assertEqual(main([cmd]), 255)
            self.assertIn(f'Unknown command {cmd!r}', err.getvalue())
            self.assertIn(expected, err.getvalue())

        with redirect_stderr(StringIO()) as err:
            self.assertEqual(main(['plst']), 255)
        self.assertIn("Unknown command 'plst'. Did you mean 'plist'", err.getvalue())

        with redirect_stderr(StringIO()) as err:
            self.assertEqual(main(['zzzzzz']), 255)
        self.assertEqual(err.getvalue(), "Unknown command 'zzzzzz'. Run 'tm_reports.py help'.\n")

        with redirect_stderr(StringIO()) as err:
            self.assertEqual(main(['fsroot']), 255)
        self.assertEqual(err.getvalue(), "Unknown command 'fsroot'. Run 'tm_reports.py help'.\n")


if __name__ == '__main__':
    unittest.main()
