from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from occam_control import capture_socket, launch_only, launch_option_path, main, record
import pamp
from pamp import validate_capture


class OccamLaunchPathTests(unittest.TestCase):
    def test_quiet_launch_retains_the_managed_native_warnings_in_its_log(self):
        from occam import main as occam_main

        with TemporaryDirectory() as directory, redirect_stdout(StringIO()), redirect_stderr(StringIO()) as stderr:
            log = Path(directory, 'launch.log')
            child = SimpleNamespace(stdout=json.dumps(dict(success=True, pid=0x50009)), returncode=0,
                                    stderr='Target operation 037c23\nwarning: native fallback\n')
            with patch('occam_control.subprocess.run', return_value=child):
                occam_main(['-q', '--log', str(log), 'load', 'host0:/game.self', '--socket', 'control'])
            self.assertEqual(stderr.getvalue(), 'warning: native fallback\n')
            self.assertIn('Target operation 037c23\n', log.read_text())
            self.assertIn('warning: native fallback\n', log.read_text())

    def test_scoped_launch_waits_for_the_replacement_exit_without_stopping_it(self):
        args = SimpleNamespace(socket=None, spawn=False, launch_options=[], program='host0:/game.self', args=[])
        notices = SimpleNamespace(makefile=lambda *_args, **_opts: StringIO(
            '{"kind":"process_load_exec","pid":327689,"replacement_pid":327690}\n'
            '{"kind":"process_exit","pid":327689,"exit_code":0}\n'
            '{"kind":"process_exit","pid":327690,"exit_code":37}\n'))
        with patch('occam_control.capture_socket', return_value=nullcontext('control')), \
                patch('occam_control.subscribe', return_value=nullcontext(notices)) as subscribe, \
                patch('occam_control.target_request', return_value=dict(pid=327689)) as request, \
                redirect_stdout(StringIO()):
            self.assertEqual(launch_only(args), 37)
        subscribe.assert_called_once_with('control', 'loading')
        request.assert_called_once_with('control', 'launch', 'host0:/game.self')

    def test_scoped_launch_connection_failure_stops_only_its_child(self):
        args = SimpleNamespace(socket=None, spawn=False, launch_options=[], program='host0:/game.self', args=[])
        notices = SimpleNamespace(makefile=lambda *_args, **_opts: StringIO(''))
        with patch('occam_control.capture_socket', return_value=nullcontext('control')), \
                patch('occam_control.subscribe', return_value=nullcontext(notices)), \
                patch('occam_control.target_request', return_value=dict(pid=327689)) as request, \
                redirect_stdout(StringIO()):
            with self.assertRaisesRegex(ConnectionError, 'closed before reporting the title exit'):
                launch_only(args)
        self.assertEqual([call.args for call in request.call_args_list],
                         [('control', 'launch', 'host0:/game.self'), ('control', 'kill', '0x50009')])

    def test_managed_reboot_matches_hardware_and_waits_for_loadp_before_capture(self):
        with TemporaryDirectory() as directory:
            args = SimpleNamespace(socket=None, host0=Path(directory), registry=None, target='Kit', reboot=True)
            registered = dict(name='Kit', hardware_id='test-hardware', host='fixture', port=8541, unit=7)
            link = Mock()
            link.__enter__ = Mock(return_value=link)
            link.__exit__ = Mock()
            link.registered_unit.return_value = 2
            host, closed, opened = Mock(), Mock(), Mock()
            host.poll.return_value = None
            operations = []

            def power(cp, unit, operation, timeout):
                self.assertIs(cp, link)
                self.assertEqual((unit, operation, timeout), (2, 'reboot', 60))
                operations.append('reboot')
                return dict(commands=['reboot'], initial_state='on', state='on')

            def connect_host(command, *, stdout, stderr, start_new_session):
                link.__exit__.assert_called_once()
                self.assertTrue(start_new_session)
                self.assertEqual(command[command.index('--target') + 1], registered['hardware_id'])
                stdout.write('connected to fixture\n')
                stdout.flush()
                operations.append('open host')
                return host

            def loader_ready(socket, command, timeout):
                self.assertEqual(command, 'launchstatus')
                self.assertLessEqual(timeout, 1)
                self.assertEqual(socket.name, 'control.sock')
                opened_loader = operations[-1] == 'LOADP closed'
                operations.append('LOADP open' if opened_loader else 'LOADP closed')
                return ((opened, 'ok loadp open queued 0') if opened_loader
                        else (closed, 'ok loadp closed queued 0'))

            with patch('managed_target.TargetRegistry.get', return_value=registered) as get_target, \
                    patch('managed_target.NetworkLink', return_value=link) as network, \
                    patch('managed_target.execute_power', side_effect=power), \
                    patch('managed_target.subprocess.Popen', side_effect=connect_host), \
                    patch('managed_target.connect', side_effect=loader_ready), patch('pathlib.Path.is_socket', return_value=True):
                with capture_socket(args) as socket:
                    self.assertEqual(socket.name, 'control.sock')
                    operations.append('launch')
            get_target.assert_called_once_with('Kit')
            self.assertEqual(operations, ['reboot', 'open host', 'LOADP closed', 'LOADP open', 'launch'])
            network.assert_called_once_with('fixture', 8541)
            link.registered_unit.assert_called_once_with('test-hardware', 7)
            closed.close.assert_called_once()
            opened.close.assert_called_once()
            host.terminate.assert_called_once()

    def test_symbol_search_carries_snapshot_and_digest_to_archive_and_sample_export(self):
        with TemporaryDirectory() as directory, patch.dict(os.environ, {'XDG_CONFIG_HOME': directory}):
            output = Path(directory, 'sample.xml')
            exe = Path(directory, 'fixture.velf')
            spec, digest = f'{exe}=0x81040000', 'a' * 64
            matched = {spec: digest}

            def record_target(args, capture, elf, executable):
                self.assertTrue(capture.capture_module_identity)
                capture.pid = 0x10009
                capture.runtime_maps.mkdir()
                (capture.runtime_maps / 'run.json').write_text('{"pid":65545}', encoding='utf-8')
                return None, 'fixture', 0x81041221

            with patch('occam_control.record', side_effect=record_target), \
                    patch('occam_control.local_elf_specs', return_value=matched) as discovery, \
                    patch('rzr_write.main') as writer, patch('occam.main') as export, redirect_stdout(StringIO()):
                main('cpu-trace', [str(output), '--socket', 'control', '--mode', 'pc-sample', '--elf-path', str(exe)])
            discovery.assert_called_once_with({'pid': 65545}, (exe.resolve(),), 0x81041221, 'fixture', [])
            arguments, = writer.call_args.args
            self.assertEqual(arguments[arguments.index('--elf') + 1], spec)
            self.assertEqual(writer.call_args.kwargs, {'elf_digests': matched})
            self.assertIn('--runtime-maps', arguments)
            self.assertIn('--runtime-entry', arguments)
            export.assert_called_once_with([arguments[1], '--xml', str(output), '--elf', spec], elf_digests=matched)

    def test_occam_startup_record_passes_the_stopped_title_to_pamp(self):
        args = SimpleNamespace(action='load', program='host0:/app/eboot.bin', socket='control')
        options = SimpleNamespace(pid=None, listen='all', frames=4)
        elf, executable, entry, pid = object(), (), 0x81000001, 0x10009
        debugger = Mock()
        debugger.modules.return_value = [(b'app', [(1, 0x81000000, 32)])]

        def capture(scope, *, stopped_title):
            self.assertIs(scope, options)
            self.assertEqual((scope.pid, scope.listen, scope.frames), (pid, 'all', 4))
            stopped_title(debugger)

        with patch('occam_control.staged_process', return_value=nullcontext(dict(pid=pid, entry=entry))), \
                patch('occam_control.suspended_debugger') as separate_attach, \
                patch('occam_control.loaded_elf_spec', return_value='image.elf=0x81000000') as match, \
                patch('occam_control.pamp.capture', side_effect=capture), redirect_stdout(StringIO()):
            self.assertEqual(record(args, options, elf, executable), ('image.elf=0x81000000', 'eboot.bin', entry))
        separate_attach.assert_not_called()
        match.assert_called_once_with(elf, executable, entry, debugger.modules.return_value)

    def test_startup_pamp_orders_title_hooks_and_missing_hook_fallback(self):
        cases = (('start', 0, True, ('listen', ('arm', 0, False))),
                 ('stop', 0, True, (('arm', 0, True),)),
                 ('all', 4, True, ('listen', ('arm', 4, True))),
                 ('none', 4, True, (('arm', 4, False),)),
                 ('stop', 4, False, ()),
                 ('all', 4, False, ('listen',)))
        for listen, frames, present, hooks in cases:
            with self.subTest(listen=listen, frames=frames, present=present), TemporaryDirectory() as directory:
                output = Path(directory, 'trace.raw')
                maps = Path(directory, 'maps')
                args = SimpleNamespace(output=output, socket=Path(directory, 'control'), listen=listen, frames=frames,
                                       listen_timeout=3, runtime_maps=maps, screenshots=None, event_buffer=None,
                                       pid=0x10009, mib=1, mode='pc-sample', wrap=False, seconds=1,
                                       arm_config=(0, 0, 1200))
                calls = []
                client = Mock()
                client.words.side_effect = [(333,), (0, 128, 0)]
                client.configure.return_value = 128
                client.request.side_effect = lambda command: calls.append(command)
                client.wait.side_effect = lambda *_: calls.append('capture') or 'elapsed'
                client.stop.side_effect = lambda: calls.append('stop') or True
                client.download.side_effect = lambda out, size, **_: out.write(bytes(size))
                control = Mock(pid=args.pid, hooks={'title-start': 4} if present else {})
                control.modules.return_value = [(b'app', [(1, 0x81000000, 16)])]
                control.read.return_value = bytes(16)
                control.begin.side_effect = lambda *opts: calls.append(('arm', *opts))
                control.run.side_effect = lambda: calls.append('resume')

                def wait_start(seconds):
                    calls.append('listen')
                    self.assertEqual(seconds, 3)
                    if not present:
                        raise TimeoutError('No start hook')

                control.wait_start.side_effect = wait_start
                prepare = Mock(side_effect=lambda _: calls.append('prepare'))
                with patch.object(pamp, 'Pipe', return_value=nullcontext()), \
                        patch.object(pamp, 'Pamp', return_value=nullcontext(client)), \
                        patch.object(pamp, 'CaptureControl', return_value=nullcontext(control)) as factory, \
                        redirect_stdout(StringIO()), redirect_stderr(StringIO()) as diagnostics:
                    if listen == 'all' and not present:
                        with self.assertRaisesRegex(TimeoutError, 'No start hook'):
                            pamp.capture(args, stopped_title=prepare)
                    else:
                        pamp.capture(args, stopped_title=prepare)
                factory.assert_called_once_with(None, args.pid, startup=True)
                prepare.assert_called_once_with(control)
                if listen == 'all' and not present:
                    self.assertEqual(calls, ['prepare', *hooks])
                    self.assertFalse(output.exists())
                    self.assertFalse(maps.exists())
                else:
                    self.assertEqual(calls, ['prepare', *hooks, pamp.START, 'resume', 'capture', 'stop'])
                    self.assertEqual(output.read_bytes(), bytes(128))
                    manifest = json.loads((maps / 'run.json').read_text())
                    self.assertEqual(manifest['ptm_config'],
                                     dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1200))
                    self.assertEqual(client.configure.call_args.kwargs['arm_config'], args.arm_config)
                self.assertEqual('ScePerf is absent' in diagnostics.getvalue(), not present)

    def test_staged_sampling_self_can_export_without_an_elf_or_decoder(self):
        with TemporaryDirectory() as directory, patch.dict(os.environ, {'XDG_CONFIG_HOME': directory}):
            output = Path(directory, 'sample.xml')
            socket = Path(directory, 'socket')

            def record(args, capture, elf, executable):
                self.assertEqual(args.program, 'host0:/app/eboot.bin')
                self.assertIsNone(elf)
                self.assertEqual(executable, ())
                capture.pid = 0x10009
                validate_capture(capture)
                self.assertEqual(capture.runtime_maps, capture.output.parent / 'maps')
                return None, 'eboot.bin', 0x81000501

            with patch('occam_control.record', side_effect=record), patch('rzr_write.main') as writer, \
                    patch('occam.main') as export:
                main('load', ['host0:/app/eboot.bin', str(output), '--socket', str(socket),
                              '--cpu-trace', '--mode', 'pc-sample', '--listen', 'none', '--frames', '0',
                              '--format', 'xml'])
            arguments, = writer.call_args.args
            self.assertIn('--runtime-maps', arguments)
            self.assertEqual(arguments[arguments.index('--runtime-entry') + 1], '0x81000501')
            self.assertNotIn('--elf', arguments)
            self.assertNotIn('--decoder', arguments)
            export.assert_called_once_with([arguments[1], '--xml', str(output)])

    def test_host_paths_are_relative_to_the_served_directory(self):
        with TemporaryDirectory() as directory:
            root = Path(directory, 'host')
            root.mkdir()
            work = root / 'app assets'
            work.mkdir()
            mapping = root / 'overlay.psp2path'
            mapping.touch()
            self.assertEqual(launch_option_path(str(work), root), 'host0:/app assets')
            self.assertEqual(launch_option_path(str(root), root), 'host0:/')
            self.assertEqual(launch_option_path(str(mapping), root, mapping_file=True), 'host0:/overlay.psp2path')
            with self.assertRaisesRegex(ValueError, 'inside the directory served'):
                launch_option_path(directory, root)
            with self.assertRaisesRegex(ValueError, 'not a file'):
                launch_option_path(str(work), root, mapping_file=True)
            with self.assertRaisesRegex(ValueError, 'not a directory'):
                launch_option_path(str(mapping), root)

    def test_device_paths_are_passed_as_native_strings(self):
        self.assertEqual(launch_option_path('ux0:/data/fixture', None), 'ux0:/data/fixture')
        self.assertEqual(launch_option_path('sd0:/map.psp2path', None, mapping_file=True), 'sd0:/map.psp2path')
        with self.assertRaisesRegex(ValueError, 'cannot contain'):
            launch_option_path('host0:/dir/../test.psp2path', None, mapping_file=True)
        with self.assertRaisesRegex(ValueError, 'file on host0: or sd0:'):
            launch_option_path('ux0:/map.psp2path', None, mapping_file=True)


if __name__ == '__main__':
    unittest.main()
