from contextlib import contextmanager
import errno
import io
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))

from app_data import (AppData, CHSTAT, DEVICE, DEVICES, FILE_STAT, OPTIONS, READ_LIMIT, RDRFP, RdrfpError,
                      copy_file_tree, copy_manifest, manifest_paths, mount_payload, remove_files, stat_files, touch_files,
                      upload_file)
from deci4p_client import subscribe
from deci4p_host import (DBGP_HDR, PROTOCOL_DBGP, PROTOCOL_DCMP, PROTOCOL_LOADP, PROTOCOL_TTYP, TTYP_PACKET,
                         ConsoleCache, DbgpClient, Deci4pStream, LoadpClient, TargetManager, listener_socket, loadp_command,
                         packet_event, pdump_arguments, serve_link)
from deci4p_wire import encode_packet, encode_string
from devkit_console import NODE_CP
from host_compat import local_socket
from pfs_map import map_pfs, unmap_pfs
from pfs_mount import BOOT_SETTLE_SECONDS, Filesystem, PowerOnAccess, start_mount
from title_lifecycle import (COMMAND_INTERRUPTED, TitleOperations, command as control_command,
                             main as lifecycle_main, module_load_info, process_load_info, request_payload,
                             run_operation)


def report(opcode, status, result, message=b''):
    return struct.pack('<BBHIII', 2, opcode, 0, status, result, len(message) + 1) + message + b'\0'


class TitleLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.loadp = LoadpClient(self.sent.append, lambda text: None)
        self.loadp.opened()
        self.tools = TitleOperations(self.loadp)

    def test_stock_spawn_app_requires_the_matching_native_title_reply(self):
        title = 'SDXW11062'
        reply = bytes.fromhex('06070000 00000000 c5220800 0a000000 53445857 31313036 32000000')
        request = loadp_command('spawn-app', [title])
        self.assertEqual(request, bytes.fromhex('00060000 0a000000 53445857 31313036 32000000'))
        token = self.tools.submit(request, 'spawn-app', title)
        self.loadp.receive(reply)
        self.assertTrue(self.tools.status(token)['success'])
        self.assertEqual(self.tools.status(token)['pid'], 0x822c5)

        for malformed in (reply[:12], reply[:12] + encode_string('OTHER1234')):
            token = self.tools.submit(request, 'spawn-app', title)
            self.loadp.receive(malformed)
            result = self.tools.status(token)
            self.assertTrue(result['done'])
            self.assertFalse(result['success'] or result['target_pending'])
            self.assertNotIn('pid', result)
            self.assertIn('title', result['error'])

        token = self.tools.submit(request, 'spawn-app', title)
        self.loadp.receive(struct.pack('<BBHI', 6, 7, 0, 0x30012))
        self.assertEqual(self.tools.status(token)['loadp_result'], 0x30012)
        self.assertFalse(self.tools.status(token)['success'])
        ordinary = self.tools.submit(loadp_command('launch', [title]), 'launch', title)
        self.loadp.receive(reply[:12])
        self.assertEqual(self.tools.status(ordinary)['pid'], 0x822c5)
        with self.assertRaisesRegex(ValueError, 'installed title ID'):
            loadp_command('spawn-app', ['host0:/fixture.self'])

    def test_stock_kill_app_requires_title_echo_and_preserves_native_refusal(self):
        title = 'NPXB01693'
        pid = 0x73861
        request = loadp_command('kill-app', [title])
        self.assertEqual(request, bytes.fromhex('00080000 0a000000 4e505842 30313639 33000000'))
        self.assertEqual(request, loadp_command('kill', [title]))
        with self.assertRaisesRegex(ValueError, 'installed title ID'):
            loadp_command('kill-app', [hex(pid)])

        # Success shape established by the stock LOADP 0x09 parser.
        reply = struct.pack('<BBHII', 8, 9, 0, 0, pid)
        for echo, expected in ((encode_string(title), True), (encode_string('OTHER1234'), False), (b'', False)):
            token = self.tools.submit(request, 'kill-app', title)
            self.loadp.receive(reply + echo)
            result = self.tools.status(token)
            self.assertTrue(result['done'])
            self.assertFalse(result['target_pending'])
            self.assertEqual(result['success'], expected)
            self.assertEqual(result.get('pid'), pid if expected else None)
        token = self.tools.submit(request, 'kill-app', title)
        self.loadp.receive(bytes.fromhex('08090000 12000300'))
        result = self.tools.status(token)
        self.assertFalse(result['success'])
        self.assertEqual(result['loadp_result'], 0x30012)
        self.assertNotIn('pid', result)

        ordinary = self.tools.submit(loadp_command('kill', [title]), 'kill', title)
        self.loadp.receive(reply[:8])
        self.assertTrue(self.tools.status(ordinary)['success'])
        self.assertNotIn('pid', self.tools.status(ordinary))

    def test_stock_appmgr_loading_weights_only_matching_native_notices(self):
        events = []
        self.tools.emit = events.append
        host = SimpleNamespace(title_operations=self.tools, servers={PROTOCOL_LOADP: self.loadp},
                               observe_console_processes=Mock(), custom_protocols=set())
        target = 'host0:/fixture.self'
        token = self.tools.submit(loadp_command('launch', [target]), 'launch', target)
        for opcode, path, percent in ((0x83, 'host0:unrelated.self', 100), (0x92, 'host0:fixture.self', 100),
                                      (0x83, 'host0:Fixture.self', 100), (0x83, 'host0:fixture.self', 0),
                                      (0x83, 'host0:fixture.self', 18), (0x83, 'host0:fixture.self', 18),
                                      (0x83, 'host0:fixture.self', 4), (0x83, 'host0:fixture.self', 75),
                                      (0x83, 'host0:fixture.self', 500)):
            payload = struct.pack('<BBHI', 0, opcode, 0, percent) + encode_string(path)
            TargetManager.receive(host, 0xa100, 0, PROTOCOL_LOADP, 0, payload)
            self.assertEqual(packet_event('<<', PROTOCOL_LOADP, payload)['progress'], percent)
        malformed = struct.pack('<BBHII', 0, 0x83, 0, 100, 0x20)
        TargetManager.receive(host, 0xa100, 0, PROTOCOL_LOADP, 0, malformed)
        self.loadp.receive(struct.pack('<BBHII', 0, 1, 0, 0, 123))
        progress = [row for row in events if row['kind'] == 'target_operation_sdk_progress']
        self.assertEqual([(row['phase'], row['percent'], row.get('native_percent')) for row in progress], [
            ('start', 0, None), ('target_ready', 50, None), ('process_loading', 59, 18),
            ('process_loading', 87, 75), ('process_loading', 100, 500),
        ])
        self.assertTrue(all((row['id'], row['request_id'], row['task'], row['path']) ==
                            (token, 0, 'Loading', 'host0:fixture.self') for row in progress))
        self.assertEqual(self.tools.status(token), dict(id=token, target=target, operation='launch',
                                                       done=True, sent=True, target_pending=False,
                                                       loadp_result=0, success=True, pid=123))

    def test_stock_appmgr_progress_completes_on_reply_and_ignores_cancelled_or_other_loads(self):
        events = []
        self.tools.emit = events.append
        target = 'host0:/fixture.self'
        for operation, path, sequence, cancel in (
                ('launch', target, [0, 50, 100], False),
                ('launch-suspended', target, [0, 50], True),
                ('launch', 'FJKL00001', [], False),
                ('spawn', target, [], False),
                ('launch', 'sd0:/fixture.self', [], False)):
            with self.subTest(operation=operation, path=path, cancel=cancel):
                request = loadp_command(operation, [path])
                token = self.tools.submit(request, operation, path)
                if cancel:
                    self.assertEqual(self.tools.cancel(), [token])
                # A failed LOADP reply still finishes the stock callback.
                self.loadp.receive(struct.pack('<BBHI', request[1], request[1]+1, 0, 0x3003b))
                emitted = [row for row in events if row.get('id') == token
                           and row['kind'] == 'target_operation_sdk_progress']
                self.assertEqual([row['percent'] for row in emitted], sequence)
                self.assertFalse(self.tools.status(token)['success'])

    def test_save_data_scope_flags_and_native_arguments(self):
        path, title = 'host0:/game-save', 'SAVE00001'
        for operation, target, options, opcode, mode, slot in (
            ('sd-install', path, {}, 0x36, 2, 0),
            ('sd-install', path, {'raw': True}, 0x36, 1, 0),
            ('sd-install', path, {'userid': 63}, 0x36, 0, 63),
            ('sd-format', title, {}, 0x38, 2, 0),
            ('sd-format', 'save00001', {}, 0x38, 2, 0),
            ('sd-format', title, {'userid': 0}, 0x38, 0, 0),
            ('sd-format', title, {'all_users': True}, 0x38, 4, 0),
            ('sd-format', None, {'raw': True}, 0x38, 1, 0),
        ):
            with self.subTest(operation=operation, options=options):
                arguments = [] if target is None else [target]
                self.assertEqual(loadp_command(operation, arguments, options=options),
                                 struct.pack('<BBHIB3x', 0, opcode, 0, mode, slot) + encode_string(target or ''))
        for operation, target, options in (
            ('sd-install', None, {}),
            ('sd-install', path, {'userid': 64}),
            ('sd-install', path, {'all_users': True}),
            ('sd-install', path, {'raw': True, 'userid': 0}),
            ('sd-format', title, {'raw': True}),
            ('sd-format', 'SDAEE6486', {}),
            ('sd-format', None, {'all_users': True}),
        ):
            with self.subTest(operation=operation, target=target, options=options), self.assertRaises(ValueError):
                request_payload(operation, target, options=options)

    def test_save_data_progress_and_completion_hold_the_serial_queue(self):
        events = []
        self.tools.emit = events.append
        install = self.tools.start('sd-install', 'host0:/save')
        target = 'SAVE00001'
        remove = self.tools.submit(request_payload('sd-format', target), 'sd-format', target)
        self.loadp.receive(struct.pack('<BBHII', 0x36, 0x37, 0, 0, 734))
        self.assertTrue(self.tools.receive_dcmp(report(0x10, 0x012000, 9, b'importing')))
        self.assertEqual(self.tools.status(install)['progress'],
                         dict(kind=0, percent=32, flags=1, value=9, message='importing'))
        self.assertFalse(self.tools.status(remove)['sent'])
        self.assertIsNone(self.tools.receive_dcmp(report(0x13, 0, 0)))
        self.assertTrue(self.tools.receive_dcmp(report(0x11, 0, 0)))
        self.assertTrue(self.tools.status(install)['success'])
        self.assertTrue(self.tools.status(remove)['sent'])
        self.assertTrue(self.tools.receive_dcmp(report(0x12, 0x6400, 0, b'formatted')))
        self.assertTrue(self.tools.receive_dcmp(report(0x13, 0, 0)))
        self.assertFalse(self.tools.status(remove)['done'])
        self.loadp.receive(struct.pack('<BBHII', 0x38, 0x39, 0, 0, 735))
        self.assertEqual(self.tools.status(remove)['tool_pid'], 735)
        self.assertEqual(self.tools.status(remove)['progress']['percent'], 100)
        self.assertTrue(self.tools.status(remove)['success'])
        operations = [event for event in events if event['kind'].startswith('target_operation_')]
        self.assertEqual([(row['kind'], row['id'], row['progress']['percent']) for row in operations],
                         [('target_operation_progress', install, 32), ('target_operation_complete', install, 32),
                          ('target_operation_progress', remove, 100), ('target_operation_complete', remove, 100)])
        self.assertFalse(operations[0]['done'])
        self.assertTrue(operations[-1]['done'])

    def test_pairing_retains_native_progress_and_uses_the_first_completion_word(self):
        events = []
        self.tools.emit = events.append
        pair = self.tools.start('pair', None)
        self.assertEqual(self.sent[-1], struct.pack('<BBH', 0, 0x34, 0))
        self.assertIsNone(self.tools.receive_dcmp(report(0x10, 0, 0)))
        self.assertTrue(self.tools.receive_dcmp(report(0x0e, 0x012501, 40, b'Controller search')))
        self.assertTrue(self.tools.receive_dcmp(report(0x0f, 0, 9, b'Pairing complete')))
        self.assertFalse(self.tools.status(pair)['done'])
        self.loadp.receive(struct.pack('<BBHII', 0x34, 0x35, 0, 0, 734))
        self.assertTrue(self.tools.status(pair)['success'])
        self.assertEqual(self.tools.status(pair)['tool_result'], 9)
        progress = [row for row in events if row['kind'] == 'target_operation_progress']
        self.assertEqual([row['id'] for row in progress], [pair])
        self.assertEqual(progress[0]['progress'],
                         dict(kind=1, percent=37, flags=1, value=40, message='Controller search'))

    def test_native_tool_success_preserves_a_nonzero_raw_completion_word(self):
        cases = (('install', 'host0:/test.pkg', 0x30, 0x0b),
                 ('uninstall', 'VSDK00007', 0x32, 0x0d),
                 ('sd-install', 'host0:/save', 0x36, 0x11),
                 ('sd-format', 'VSDK00007', 0x38, 0x13))
        for tool, target, loadp, dcmp in cases:
            with self.subTest(tool=tool):
                token = self.tools.start(tool, target)
                self.loadp.receive(struct.pack('<BBHII', loadp, loadp + 1, 0, 0, 123))
                self.assertTrue(self.tools.receive_dcmp(report(dcmp, 0, 0x80106b22)))
                result = self.tools.status(token)
                self.assertTrue(result['success'])
                self.assertEqual((result['dcmp_status'], result['tool_result']), (0, 0x80106b22))

    def test_operation_progress_subscribes_before_submit_and_filters_other_tokens(self):
        reader, writer = socket.socketpair()
        control = Path('/tmp/fixture-control.sock')
        phase = dict(kind=1, percent=17, flags=0, value=45, message='Copying package')
        result = dict(id='owned', done=True, success=True, dcmp_status=0, tool_result=9)
        progress = []

        def send(kind, **payload):
            event = dict(kind=kind, queue='title', **payload)
            writer.sendall(json.dumps(event).encode('utf-8') + b'\n')

        def submit(path, request):
            opened.assert_called_once_with(control, 'operations', 5)
            self.assertEqual((path, request), (control, 'title-operation ["install", "host0:/test.pkg"]'))
            send('target_operation_progress', id='other', progress={'percent': 100})
            send('target_operation_progress', id='owned', progress=phase)
            return 'owned'

        def observe(row):
            progress.append(row)
            send('target_operation_complete', **result)

        with (reader, writer, patch('title_lifecycle.subscribe', return_value=reader) as opened,
              patch('title_lifecycle.command', side_effect=submit)):
            self.assertEqual(run_operation(control, 'title-operation ["install", "host0:/test.pkg"]',
                                           None, 1, False, announce=False, on_progress=observe), result)
        self.assertEqual(progress, [phase])

    def test_operation_progress_timeout_leaves_one_pending_native_request(self):
        reader, writer = socket.socketpair()
        control = Path('/tmp/fixture-control.sock')
        request = 'title-operation ["install", "host0:/test.pkg"]'
        with (reader, writer, patch('title_lifecycle.subscribe', return_value=reader),
              patch('title_lifecycle.command', return_value='waiting') as submit):
            with self.assertRaisesRegex(TimeoutError, 'Target operation waiting is still pending'):
                run_operation(control, request, None, .01, False, announce=False, on_progress=Mock())
        submit.assert_called_once_with(control, request)

    def test_package_cli_waits_on_each_selected_socket(self):
        primary = Path('/tmp/package-primary.sock').resolve()
        second = Path('/tmp/package-second.sock').resolve()
        third = Path('/tmp/package-third.sock').resolve()
        argv = ['title_lifecycle.py', str(primary), 'install', 'host0:/fixture.pkg',
                '--also-on', str(second), '--also-on', str(primary), '--also-on', str(third)]
        first = dict(done=True, success=True, tool_result=0)
        last = dict(done=True, success=False, tool_result=0x80101005)
        with (patch.object(sys, 'argv', argv), patch.object(sys, 'stdout', io.StringIO()) as stdout,
              patch.object(sys, 'stderr', io.StringIO()),
              patch('title_lifecycle.command', side_effect=['first', OSError('not connected'), 'last']) as send,
              patch('title_lifecycle.wait_operation', side_effect=[first, last]) as wait):
            self.assertEqual(lifecycle_main(), 1)
        self.assertEqual([call.args[0] for call in send.call_args_list], [primary, second, third])
        self.assertEqual([call.args[1] for call in send.call_args_list],
                         ['title-operation ["install", "host0:/fixture.pkg"]'] * 3)
        self.assertEqual([call.args for call in wait.call_args_list],
                         [(primary, 'first', 180), (third, 'last', 180)])
        self.assertEqual(json.loads(stdout.getvalue()), dict(success=False, targets={
            str(primary): first, str(second): dict(success=False, error='not connected'), str(third): last
        }))

    def test_devices_decodes_sdk_max_filename_from_the_native_record(self):
        def record(name, maximum):
            raw_name = name.encode('utf-8') + b'\0'
            padded = raw_name.ljust((len(raw_name) + 3) & ~3, b'\0')
            return DEVICE.pack(DEVICE.size + len(padded), 0, 10, struct.pack('<I', maximum),
                               2097152, 1048576, len(raw_name)) + padded

        devices = AppData(Mock())
        devices.request = Mock(return_value=struct.pack('<I', 2) +
                               record('ux0:', 1024) + record('Vita Card:', 512))
        rows = devices.devices()
        devices.request.assert_called_once_with(DEVICES)
        self.assertEqual([(row['name'], row['max_filename_length']) for row in rows],
                         [('ux0:', 1024), ('Vita Card:', 512)])
        self.assertEqual(rows[0]['attributes'], [0, 4, 0, 0])
        self.assertEqual(rows[0]['flags'], 10)
        self.assertEqual(rows[0]['used_bytes'], 1048576)

    def test_rdrfp_options_decode_all_documented_types_from_the_high_nibble(self):
        def option(identifier, value):
            return struct.pack('<II', identifier, len(value)) + value + bytes(-len(value) % 4)

        device = AppData(Mock())
        device.request = Mock(return_value=struct.pack('<I', 5) + option(0x10000000, struct.pack('<I', 8))
                              + option(0x22, 'text Ω\0'.encode()) + option(0x23, b'')
                              + option(0x24000002, struct.pack('<Q', 0x1234567890abcdef))
                              + option(0x34000002, b'OTHER'))
        integer, named, empty, wide, unknown = device.options()
        self.assertEqual((integer['type'], integer['integer_value'], device.max_concurrent_writes), ('int4', 8, 8))
        self.assertEqual((named['type_code'], named['string_value'], empty['string_value']), (0, 'text Ω', ''))
        self.assertEqual((wide['type_code'], wide['integer_value']), (2, 0x1234567890abcdef))
        self.assertEqual((unknown['type'], unknown['data_hex']), ('unknown', b'OTHER'.hex()))
        device.request.assert_called_once_with(OPTIONS)
        device.request.return_value = struct.pack('<I', 1) + option(0x23, b'unterminated')
        with self.assertRaisesRegex(ValueError, 'Unterminated RDRFP option string'):
            device.options()

    def test_quiet_uninstall_preserves_native_error_and_accepts_only_no_file(self):
        absent = dict(done=True, success=False, loadp_result=0, dcmp_status=0x103, tool_result=0x80103a07)
        denied = dict(done=True, success=False, loadp_result=0x3000a)
        busy = dict(done=True, success=False, loadp_result=4)
        for flags, native, expected in (([], absent, 1), (['--quiet'], absent, 0),
                                        (['--quiet'], denied, 1), (['--quiet'], busy, 1)):
            argv = ['title_lifecycle.py', '/tmp/unit.sock', 'uninstall', 'SAVE00001', *flags]
            with (self.subTest(flags=flags, native=native), patch.object(sys, 'argv', argv),
                  patch.object(sys, 'stdout', io.StringIO()) as stdout,
                  patch.object(sys, 'stderr', io.StringIO()), patch('title_lifecycle.command', return_value='123'),
                  patch('title_lifecycle.wait_operation', return_value=native)):
                self.assertEqual(lifecycle_main(), expected)
            result = json.loads(stdout.getvalue())
            if expected == 0:
                self.assertEqual(result, dict(native, success=True, ignored_missing=True))
            else:
                self.assertEqual(result, native)

    def test_process_actions_reject_ambiguous_case_insensitive_names(self):
        from process_snapshot import select_process

        rows = [dict(pid=0x20006, name='Sample'), dict(pid=0x30006, name='sample')]
        with patch('process_snapshot.snapshot', return_value=rows):
            with self.assertRaisesRegex(ValueError, 'found 2'):
                select_process(None, 'SAMPLE', case_insensitive=True)
            self.assertEqual(select_process(None, 'Sample'), rows[0])
            self.assertEqual(select_process(None, '0x30006', case_insensitive=True), rows[1])

    def test_file_manifest_keeps_hidden_names_and_validates_all_relatives_before_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / 'paths.txt'
            output = root / 'output'
            device = Mock()
            device.stat.return_value = {'mode': 0o100600}
            device.get.side_effect = lambda path, stream: stream.write(bytes.fromhex('1234'))
            manifest.write_bytes(b'\xef\xbb\xbf# note\r\n\r\n.hidden\r\n')
            copied = copy_manifest(device, 'ux0:', manifest, output, reverse=True)
            self.assertEqual(copied['files'], [dict(path='.hidden', bytes=2)])
            self.assertEqual((output / '.hidden').read_bytes(), b'\x12\x34')
            device.stat.assert_called_once_with('ux0:/.hidden')
            for encoding in ('utf-16', 'utf-32'):
                manifest.write_bytes('# comment\r\nnested\\ファイル.bin\r\n'.encode(encoding))
                self.assertEqual([str(path) for path in manifest_paths(manifest)], ['nested/ファイル.bin'])
            device.reset_mock()
            manifest.write_text('.hidden\n../elsewhere\n')
            with self.assertRaisesRegex(ValueError, 'manifest line 2'):
                copy_manifest(device, 'ux0:', manifest, output)
            self.assertEqual(device.mock_calls, [])

    def test_recursive_copy_preserves_source_basename_and_empty_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            (source / 'nested' / 'empty').mkdir(parents=True)
            (source / 'nested' / '.data').write_bytes(b'example')
            device = Mock()
            path = 'ux0:/data/source/nested/.data'
            native_dirs = {'ux0:/data'}

            def stat_file(name):
                if name in native_dirs:
                    return {'mode': 0o040700}
                if name == path:
                    return {'mode': 0o100600}
                raise RdrfpError(0x12, RDRFP + errno.ENOENT)

            device.stat.side_effect = stat_file
            device.mkdir.side_effect = native_dirs.add
            device.put.side_effect = lambda stream, *_args, **_kwargs: len(stream.read())
            result = copy_file_tree(device, str(source), 'ux0:/data', recursive=True)
            self.assertEqual(result['directories'], ['source', 'source/nested', 'source/nested/empty'])
            self.assertEqual(result['files'], [dict(path='source/nested/.data', bytes=7)])
            self.assertEqual(device.put.call_args.args[1], path)
            self.assertIn('ux0:/data/source/nested/empty', native_dirs)

            children = {'source': ['nested'], 'nested': ['.data', 'empty'], 'empty': []}
            device.listdir.side_effect = lambda name: {'entries': [
                {'name': child} for child in children[name.rsplit('/', 1)[-1]]
            ]}
            device.get.side_effect = lambda name, stream: stream.write(b'example')
            output = root / 'output'
            result = copy_file_tree(device, 'ux0:/data/source', str(output), recursive=True)
            self.assertEqual(result['bytes'], 7)
            self.assertEqual((output / 'source/nested/.data').read_bytes(), b'example')
            self.assertTrue((output / 'source/nested/empty').is_dir())
            self.assertEqual(device.get.call_args.args[0], path)

    def test_device_copy_globs_are_case_sensitive_and_reject_invalid_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            device = Mock()
            device.listdir.return_value = {'entries': [
                {'name': 'sample1.bin', 'mode': 0o100600},
                {'name': 'sample2.bin', 'mode': 0o100600},
                {'name': 'Sample3.bin', 'mode': 0o100600},
                {'name': 'sampled.bin', 'mode': 0o040700},
            ]}
            device.get.side_effect = lambda name, stream: stream.write(name.encode())
            source = 'ux0:/data/sample?.bin'
            with self.assertRaisesRegex(ValueError, 'existing destination directory'):
                copy_file_tree(device, source, str(root / 'not_a_directory'))
            device.get.assert_not_called()
            copied = copy_file_tree(device, source, str(root))
            self.assertEqual([item.name for item in sorted(root.iterdir())], ['sample1.bin', 'sample2.bin'])
            self.assertEqual((root / 'sample2.bin').read_bytes(), b'ux0:/data/sample2.bin')
            self.assertEqual(len(copied['files']), 2)
            device.get.reset_mock()
            device.listdir.return_value['entries'].append({'name': 'sample/../../outside.bin', 'mode': 0o100600})
            with self.assertRaisesRegex(ValueError, 'Invalid Vita filename'):
                copy_file_tree(device, 'ux0:/data/sample*.bin', str(root))
            device.get.assert_not_called()

    def test_stat_glob_retains_the_native_result_after_an_entry_disappears(self):
        device = Mock()
        device.listdir.return_value = {'entries': [{'name': name} for name in ('entry1', 'entry2', 'Entry3')]}
        info = dict(mode=0o100600, size=17)
        device.stat.side_effect = [info, RdrfpError(0x0e, RDRFP + errno.ENOENT)]
        result = stat_files(device, 'ux0:/data/entry?')
        self.assertEqual(result, [dict(path='ux0:/data/entry1', metadata=info),
                                  dict(path='ux0:/data/entry2', result=RDRFP + errno.ENOENT)])
        self.assertEqual([request.args[0] for request in device.stat.call_args_list],
                         ['ux0:/data/entry1', 'ux0:/data/entry2'])
        with self.assertRaises(RdrfpError) as failure:
            stat_files(device, 'ux0:/data/missing?')
        self.assertEqual(failure.exception.result, RDRFP + errno.ENOENT)

    def test_touch_uses_the_same_native_access_and_modification_time_for_all_matches(self):
        device = AppData(Mock())
        device.listdir = Mock(return_value={'entries': [{'name': name} for name in
                                                       ('sample1', 'sample2', 'Sample3', 'other')]})
        device.command = Mock()
        with patch('app_data.time.time_ns', return_value=1_700_000_000_123_456_789):
            result = touch_files(device, 'ux0:/data/sample?')
        native = 63_835_596_800_123_456
        paths = ['ux0:/data/sample1', 'ux0:/data/sample2']
        self.assertEqual(result, dict(paths=paths, atime_us=native, mtime_us=native))
        payload = struct.pack('<I4x', 0x30) + FILE_STAT.pack(0, 0, 0, 0, native, native, 0)
        self.assertEqual([call.args for call in device.command.call_args_list],
                         [(CHSTAT, payload + encode_string(path)) for path in paths])

    def test_recursive_removal_validates_the_tree_and_never_dispatches_a_root_removal(self):
        device = Mock()
        parent, child = 'ux0:/fixture', 'ux0:/fixture/nested'
        contents = {parent: [{'name': 'one', 'mode': 0o100600}, {'name': 'nested', 'mode': 0o040700}],
                    child: [{'name': 'two', 'mode': 0o100600}, {'name': '..', 'mode': 0o040700}]}
        device.listdir.side_effect = lambda path: {'entries': contents[path]}
        contents[child].append({'name': '../other', 'mode': 0o100600})
        with self.assertRaisesRegex(ValueError, 'Invalid Vita filename'):
            remove_files(device, parent, recursive=True)
        device.unlink.assert_not_called()
        device.rmdir.assert_not_called()
        contents[child].pop()
        result = remove_files(device, parent, recursive=True)
        self.assertEqual(result, dict(files=[parent + '/one', child + '/two'], directories=[child, parent]))
        removals = [(call[0], call.args[0]) for call in device.method_calls if call[0] in ('rmdir', 'unlink')]
        self.assertEqual(removals, [('unlink', parent + '/one'), ('unlink', child + '/two'),
                                    ('rmdir', child), ('rmdir', parent)])
        with self.assertRaisesRegex(ValueError, 'below the Vita device root'):
            remove_files(device, 'ux0:/', recursive=True)
        self.assertEqual(remove_files(device, 'ux0:/fixture/o?e'), dict(files=[parent + '/one'], directories=[]))

    def test_manifest_replacement_restores_the_original_after_failed_install(self):
        device = Mock()
        device.stat.return_value = {'mode': 0o100600}
        copy_failure = OSError('Cannot move staged file')
        device.rename.side_effect = [RdrfpError(0x1e, RDRFP + errno.EEXIST), None, copy_failure, None]
        target = 'ux0:/data/example.bin'
        with tempfile.TemporaryDirectory() as directory:
            item = Path(directory) / 'example.bin'
            item.write_bytes(b'new content')
            with self.assertRaisesRegex(OSError, 'Cannot move staged file'):
                upload_file(device, item, target, True)
            staged = device.put.call_args.args[1]
        backup = staged + '.backup'
        self.assertEqual([entry.args for entry in device.rename.call_args_list], [
            (staged, target), (target, backup), (staged, target), (backup, target),
        ])
        device.unlink.assert_called_once_with(staged)

    def test_managed_load_reply_decodes_segments_path_and_unwind(self):
        path = 'host0:/λ.self'
        pid, tid, entry = 0x52345, 0x40010003, 0x81000121
        body = struct.pack('<BBH8I12xIIiI26s6x5I', 0, 1, 0, 0, pid, 0x03650011, 0xabcdef01,
                           entry, 0x81010000, 0x80, 0x81010010, 0xffffffff, tid, 123,
                           0x60000, b'Fixture', 1, 5, 0x81000000, 8192, 4096)
        body = body[:36] + struct.pack('<3I', 91, 92, 93) + body[48:]
        unwind = struct.pack('<4I', 0x81001000, 0x81001008, 0x81002000, 0x8100200c)
        token = self.tools.submit(loadp_command('launch-suspended', [path]), 'launch-suspended', path)
        payload = body + encode_string(path)
        self.loadp.receive(payload + unwind)
        result = self.tools.status(token)
        self.assertTrue(result['success'])
        self.assertEqual((result['pid'], result['main_thread'], result['entry']), (pid, tid, entry))
        self.assertEqual(result['process_info'], dict(
            pid=pid, sdk_version=0x03650011, fingerprint=0xabcdef01, entry=entry, cpu_affinity=0, application_id=0,
            tls_base=0x81010000, tls_size=0x80, tls_data=0x81010010, parent_pid=0xffffffff,
            main_thread=tid, main_thread_priority=123, main_thread_stack_size=0x60000,
            name='Fixture', path=path,
            segments=[dict(attributes=5, start=0x81000000, size=8192, align=4096)],
            unwind=dict(exidx_start=0x81001000, exidx_end=0x81001008,
                        extab_start=0x81002000, extab_end=0x8100200c)))
        self.assertIsNone(process_load_info(payload)['unwind'])
        with self.assertRaisesRegex(ValueError, 'unwind extent'):
            process_load_info(payload + unwind[:-1])

    def test_loadp_prx_reply_and_typed_native_notices(self):
        pid, module = 0x12345, 0x40010003
        name = b'CaptureModule'
        path = 'host0:/capture.suprx'
        segments = struct.pack('<5I48x', 4, 5, 0x81000000, 8192, 4096)
        reply = (struct.pack('<BBH10I26s6x', 0x10, 0x11, 0, 0, pid, module, 0x5a5a0100, 0x03650011,
                             0xaaaa5555, 0x123400a5, 0x81000001, 0, 0, name)
                 + segments + encode_string(path) + struct.pack('<4I', 0x81001000, 0x81001008, 0, 0))
        result = module_load_info(reply)
        self.assertEqual((result['pid'], result['id'], result['path']), (pid, module, path))
        self.assertEqual((result['version'], result['sdk_module_version'], result['flags']), (0x5a5a0100, 0x100, 0xa5))
        self.assertEqual(result['unwind']['exidx_end'], 0x81001008)
        notice = (struct.pack('<BBHIIQH26sI', 0, 0x90, 0, pid, module, 900, 0x0100, name, 0xaaaa5555)
                  + segments + encode_string(path) + struct.pack('<I', 3) + b'\x01\x00\x02\x00')
        events = [packet_event('<<', PROTOCOL_LOADP, payload) for payload in
                  (notice, struct.pack('<BBHIIQ', 0, 0x91, 0, pid, module, 1000))]
        self.assertEqual([event['kind'] for event in events], ['module_loaded', 'module_unloaded'])
        self.assertEqual(events[0]['segments'], result['segments'])
        self.assertEqual(events[0]['metadata_hex'], '010002')
        self.assertEqual(events[1]['ticks_us'], 1000)

    def test_control_subscriptions_filter_and_close_without_claiming_protocols(self):
        pid = 0x12345
        manager = Mock()
        manager.next_timeout.return_value = None
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'control.sock'
            host, vita = socket.socketpair()
            with host, vita, listener_socket(path, 4) as control:
                stream = Deci4pStream(host, None)

                def change_root_and_case(_line):
                    stream.emit(dict(kind='file_serving_root_changed', previous='/previous', root='/new'))
                    stream.emit(dict(kind='file_serving_case_changed', case_sensitive=True))
                    return 'ok done'

                manager.command.side_effect = change_root_and_case
                server = threading.Thread(target=serve_link, args=(host, control, stream, manager), daemon=True)
                server.start()
                try:
                    with (subscribe(path, 'loading') as loading, subscribe(path, 'debug') as debug,
                          subscribe(path, 'file-serving') as files):
                        with local_socket() as other:
                            other.settimeout(2)
                            other.connect(str(path))
                            other.sendall(b'events lo')
                            other.sendall(b'ading\n')
                            with other.makefile('rb') as lines:
                                self.assertEqual(lines.readline(), b'ok events loading\n')
                                vita.sendall(encode_packet(0xa100, 0x4000, PROTOCOL_LOADP,
                                                           struct.pack('<BBHIIQ', 0, 0x80, 0, 0, pid, 900)))
                                self.assertEqual(json.loads(lines.readline())['pid'], pid)
                        completion = DBGP_HDR.pack(1, 0x80, 0x22, 0, 0, 0) + struct.pack('<III', pid, 3, 42)
                        vita.sendall(encode_packet(0xa100, 0x4000, PROTOCOL_DBGP, completion))
                        storage = (DEVICE.pack(DEVICE.size + 8, 1, 0, b'\xff\0\0\0', 4096, 2048, 5)
                                   + b'ux0:\0\0\0\0')
                        notice = struct.pack('<III', 0x40, 0, 1) + storage
                        vita.sendall(encode_packet(0xa100, 0x4000, RDRFP, notice))
                        files.settimeout(2)
                        with files.makefile('rb') as lines:
                            event = json.loads(lines.readline())
                            self.assertEqual(control_command(path, 'fixture-root-and-case'), 'done')
                            choices = [json.loads(lines.readline()), json.loads(lines.readline())]
                        self.assertEqual(event['kind'], 'file_device_ready')
                        self.assertTrue(event['mounted'])
                        self.assertEqual(event['device']['name'], 'ux0:')
                        self.assertEqual(event['device']['free_bytes'], 2048)
                        self.assertEqual(choices[0]['root'], '/new')
                        self.assertTrue(choices[1]['case_sensitive'])
                        self.assertIsNone(packet_event('<<', RDRFP, notice[:-1]))
                        for connection, kind in ((loading, 'process_created'), (debug, 'dbgp_coredump_progress')):
                            connection.settimeout(2)
                            with connection.makefile('rb') as lines:
                                row = json.loads(lines.readline())
                            self.assertEqual((row['kind'], row['pid']), (kind, pid))
                            self.assertGreater(row['time_monotonic_ns'], 0)
                        manager.pipe.assert_not_called()
                finally:
                    vita.shutdown(socket.SHUT_WR)
                    server.join(timeout=2)
                    self.assertFalse(server.is_alive())

    def test_pfs_background_mount_waits_for_local_mount_confirmation(self):
        path = Path('/tmp/pfs-target')
        child = Mock()
        child.poll.return_value = None
        with (patch('pfs_mount.subprocess.Popen', return_value=child) as launch,
              patch('pfs_mount.os.path.ismount', side_effect=[False, True]) as mounted,
              patch('pfs_mount.time.sleep') as pause):
            self.assertIs(start_mount([str(path), '--target=', '--power-on'], path), child)
        self.assertEqual(launch.call_args.args[0][-3:], [str(path), '--target=', '--power-on'])
        self.assertTrue(launch.call_args.kwargs['start_new_session'])
        self.assertEqual(mounted.call_count, 2)
        pause.assert_called_once_with(.05)
        child.terminate.assert_not_called()

    @unittest.skipIf(os.name == 'nt', 'pfs_map requires POSIX pass_fds and FUSE/NFS mount')
    def test_pfs_map_lease_and_mount_identity_survive_the_starting_command(self):
        def start(_arguments, _mountpoint, *, pass_fds):
            return subprocess.Popen([sys.executable, '-B', '-c', 'import sys; sys.stdin.buffer.read()'],
                                    stdin=subprocess.PIPE, pass_fds=pass_fds)

        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {'XDG_RUNTIME_DIR': folder}):
            mountpoint = Path(folder, 'mount')
            mountpoint.mkdir()
            with patch('pfs_map.start_mount', side_effect=start) as launch:
                child = map_pfs([], mountpoint)
                try:
                    with self.assertRaisesRegex(ValueError, 'already active'):
                        map_pfs([], mountpoint)
                    launch.assert_called_once()
                    with (patch('pfs_map.os.path.ismount', return_value=True),
                          patch('pfs_map.unmount') as release):
                        self.assertIsNone(unmap_pfs(expected=Path(folder, 'elsewhere')))
                        with patch('pfs_map.mount_identity', return_value=[-1, -1]):
                            with self.assertRaisesRegex(ValueError, 'no longer belongs to PFS'):
                                unmap_pfs()
                        release.assert_not_called()
                        release.side_effect = [OSError('mount busy'), None]
                        with self.assertRaisesRegex(OSError, 'mount busy'):
                            unmap_pfs()
                        self.assertEqual(unmap_pfs(), mountpoint)
                finally:
                    child.stdin.close()
                    child.wait(timeout=5)
            self.assertIsNone(unmap_pfs())

    def test_pfs_keeps_completed_bytes_when_a_later_packet_hits_enospc(self):
        target = Mock()
        target.write.side_effect = (READ_LIMIT, RdrfpError(0x0a, 0x1201c))
        filesystem = Filesystem(target)
        filesystem.handles[42] = 42
        data = bytes(READ_LIMIT + 5)
        self.assertEqual(filesystem.write('/file', data, 17, 42), READ_LIMIT)
        self.assertEqual([call.args for call in target.write.call_args_list], [
            (42, 17, data[:READ_LIMIT]), (42, 17 + READ_LIMIT, data[READ_LIMIT:])])
        self.assertFalse(filesystem.failed)

    def test_monitor_attach_records_the_current_root_for_only_the_new_subscriber(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            initial, before, after = [base / name for name in ('initial', 'before attach', 'after attach')]
            for path in (initial, before, after):
                path.mkdir()
            control_path = base / 'control.sock'
            host, vita = socket.socketpair()
            journal = io.StringIO()
            with host, vita, listener_socket(control_path, 4) as control:
                stream = Deci4pStream(host, None, events=journal)
                manager = TargetManager(stream, SimpleNamespace(host0=initial), 0xa100)
                server = threading.Thread(target=serve_link, args=(host, control, stream, manager), daemon=True)
                server.start()
                try:
                    control_command(control_path, f'file-serving-root {before}')
                    with (subscribe(control_path, 'file-serving') as files,
                          subscribe(control_path, 'monitor') as first):
                        files.settimeout(2)
                        first.settimeout(2)
                        with files.makefile('rb') as changes, first.makefile('rb') as records:
                            control_command(control_path, f'file-serving-root {after}')
                            startup, change = [json.loads(records.readline()) for _ in range(2)]
                            self.assertEqual(startup, dict(kind='file_serving_root_state', source='snapshot',
                                                           root=str(before), time_monotonic_ns=startup['time_monotonic_ns']))
                            self.assertEqual((change['kind'], change['previous'], change['root']),
                                             ('file_serving_root_changed', str(before), str(after)))
                            self.assertLessEqual(startup['time_monotonic_ns'], change['time_monotonic_ns'])
                            self.assertEqual(json.loads(changes.readline()), change)
                            with subscribe(control_path, 'monitor') as late:
                                late.settimeout(2)
                                with late.makefile('rb') as new_records:
                                    latest = json.loads(new_records.readline())
                                self.assertEqual((latest['kind'], latest['root']), ('file_serving_root_state', str(after)))
                            # An existing monitor's next record comes from the real host, never the late snapshot.
                            control_command(control_path, f'file-serving-root {before}')
                            self.assertEqual(json.loads(records.readline())['kind'], 'file_serving_root_changed')
                        self.assertEqual([json.loads(row)['kind'] for row in journal.getvalue().splitlines()],
                                         ['file_serving_root_changed'] * 3)
                finally:
                    vita.shutdown(socket.SHUT_WR)
                    server.join(timeout=2)
                    self.assertFalse(server.is_alive())

    def test_console_subscription_replays_retained_packets_before_live_packets(self):
        manager = Mock(next_timeout=Mock(return_value=None))
        manager.console_cache = ConsoleCache()
        manager.console_cache.resize(2)
        old, first, second = b'evicted', b'A' * 1400, b'second'
        for text in (old, first, second):
            manager.console_cache.append(0, 0x1000, 50, text, tid=15, pa_ticks=7)
        manager.receive.side_effect = lambda _src, _dst, _protocol, _reserved, payload: (
            manager.console_cache.append(0, 0x1000, 50, payload[TTYP_PACKET.size:], tid=15, pa_ticks=11))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'control.sock'
            host, vita = socket.socketpair()
            with (host, vita, listener_socket(path, 4) as control,
                  patch('deci4p_host.EVENT_QUEUE_LIMIT', 2048)):
                stream = Deci4pStream(host, None)
                server = threading.Thread(target=serve_link, args=(host, control, stream, manager), daemon=True)
                server.start()
                try:
                    with self.assertRaisesRegex(ValueError, 'index is outside this session'):
                        subscribe(path, 'console', from_index=99)
                    with subscribe(path, 'console', from_index=0) as console:
                        text = b'live'
                        payload = TTYP_PACKET.pack(0x1000, 0, 0, 50, 15, 0, 11, len(text)) + text
                        vita.sendall(encode_packet(0xa100, 0x4000, PROTOCOL_TTYP, payload))
                        console.settimeout(2)
                        with console.makefile('rb') as lines:
                            boundary, *received = [json.loads(lines.readline()) for _ in range(4)]
                    self.assertEqual(boundary, dict(kind='console_cache_snapshot', requested_index=0,
                                                    first_index=1, next_index=3))
                    self.assertEqual([row['text'] for row in received], [first.decode(), second.decode(), 'live'])
                    self.assertEqual([row.get('index') for row in received], [1, 2, None])
                    self.assertEqual([row.get('cached', False) for row in received], [True, True, False])
                    self.assertEqual(received[0]['data_hex'], first.hex())
                    self.assertEqual([row.index for row in manager.console_cache.packets], [2, 3])
                    manager.pipe.assert_not_called()
                finally:
                    vita.shutdown(socket.SHUT_WR)
                    server.join(timeout=2)
                    self.assertFalse(server.is_alive())

    def test_pfs_ftruncate_and_chmod_follow_the_open_handle(self):
        target = Mock()
        filesystem = Filesystem(target)
        filesystem.handles[42] = 7
        filesystem.truncate(None, 8096, 42)
        filesystem.chmod(None, 0o777, 42)
        target.ftruncate.assert_called_once_with(7, 8096)
        target.fchstat.assert_called_once_with(7, mode=0o600)
        target.stat.assert_not_called()

    def test_pfs_defers_a_scoped_connection_until_directory_data_is_read(self):
        target = Mock()
        target.stat.return_value = dict(mode=0x4180)
        target.listdir.return_value = dict(entries=[dict(name='capture')])
        connections = []

        @contextmanager
        def open_device():
            connections.append('connect')
            try:
                yield target
            finally:
                connections.append('close')

        idle = Filesystem(None, 'ux0:/data', open_device=open_device)
        idle.getattr('/')
        self.assertEqual(idle.statfs('/')['f_blocks'], 0)
        idle.destroy('/')
        self.assertEqual(connections, [])

        active = Filesystem(None, 'ux0:/data', open_device=open_device)
        directory = active.opendir('/')
        self.assertEqual(connections, [])
        self.assertEqual(active.readdir('/', directory), ['.', '..', 'capture'])
        self.assertEqual(active.readdir('/', directory), ['.', '..', 'capture'])
        target.stat.assert_called_once_with('ux0:/data/')
        active.destroy('/')
        self.assertEqual(connections, ['connect', 'close'])

    def test_pfs_reopens_after_disconnect_and_rejects_stale_handles(self):
        old, new = Mock(), Mock()
        for target in (old, new):
            target.pipe.disconnected.return_value = False
            target.stat.return_value = dict(mode=0x4180)
            target.open.return_value = (0, {})
        new.read.return_value = b'new'
        devices = iter((old, new))
        closed = []

        @contextmanager
        def open_device():
            target = next(devices)
            try:
                yield target
            finally:
                closed.append(target)

        filesystem = Filesystem(None, 'ux0:/data', open_device=open_device, reconnect=True)
        try:
            stale = filesystem.open('/file', os.O_RDONLY)
            old.pipe.disconnected.return_value = True
            self.assertEqual(filesystem.statfs('/')['f_blocks'], 0)
            self.assertEqual(closed, [old])
            with self.assertRaises(OSError) as error:
                filesystem.read('/file', 3, 0, stale)
            self.assertEqual(error.exception.errno, errno.ESTALE)
            new.open.assert_not_called()
            handle = filesystem.open('/file', os.O_RDONLY)
            self.assertNotEqual(handle, stale)
            self.assertEqual(filesystem.read('/file', 3, 0, handle), b'new')
            new.read.assert_called_once_with(0, 0, 3)
            filesystem.release('/file', stale)
            new.close.assert_not_called()
        finally:
            filesystem.destroy('/')
        self.assertEqual(closed, [old, new])

    def test_pfs_waits_for_a_cold_boot_even_after_access_times_out(self):
        link = Mock()
        link.power_state.side_effect = lambda unit: 0 if link.power_on.call_count == 0 else 0x100
        link.usb_info.return_value = {'direct': {'present': True}}
        link.notifications.return_value = ()
        clock = SimpleNamespace(now=100.0)

        def advance(seconds):
            clock.now += seconds

        wake = PowerOnAccess(timeout=60)
        with patch('pfs_mount.time.monotonic', side_effect=lambda: clock.now), patch(
                'pfs_mount.time.sleep', side_effect=advance):
            with self.assertRaises(TimeoutError):
                wake.wait(link, 1, clock.now + 5)
            self.assertEqual(clock.now, 105)
            wake.wait(link, 1, clock.now + 60)
        self.assertGreaterEqual(clock.now, 100 + BOOT_SETTLE_SECONDS)
        link.power_on.assert_called_once_with(1)

    def test_pfs_accepts_only_a_current_completion_and_still_waits_for_usb(self):
        clock = SimpleNamespace(now=100.0)
        replies = iter(((101, 1, 1), (102, 1, 0), (103, 0, 1), (104, 1, 1)))
        upcoming = next(replies)

        def notifications(_seconds):
            nonlocal upcoming
            while upcoming is not None and upcoming[0] <= clock.now:
                _, subject, phase = upcoming
                upcoming = next(replies, None)
                yield NODE_CP, 0, PROTOCOL_DCMP, bytes((2, 4, 0, 0, subject, phase, 0, 0))

        def advance(seconds):
            clock.now += seconds

        link = Mock()
        link.power_state.side_effect = lambda unit: 0x200 if link.power_on.call_count == 0 else 0x100
        link.usb_info.side_effect = lambda unit: {'direct': {'present': clock.now >= 105}}
        link.notifications.side_effect = notifications
        wake = PowerOnAccess(timeout=60)
        with patch('pfs_mount.time.monotonic', side_effect=lambda: clock.now), patch(
                'pfs_mount.time.sleep', side_effect=advance):
            wake.wait(link, 1, 106)
        self.assertEqual(clock.now, 105)
        link.power_on.assert_called_once_with(1)

    def test_native_requests(self):
        self.assertEqual(request_payload('install', 'host0:/hello.pkg'),
                         bytes.fromhex('00 30 00 00 11 00 00 00') + b'host0:/hello.pkg\0\0\0\0')
        for action, opcode in (('open', 0x20), ('activate', 0x22), ('close', 0x24),
                               ('reopen', 0x26), ('uninstall', 0x32)):
            self.assertEqual(request_payload(action, 'VSDK00007'),
                             struct.pack('<BBHI', 0, opcode, 0, 10) + b'VSDK00007\0\0\0')
        self.assertEqual(request_payload('pair', None), b'\0\x34\0\0')

    def test_livearea_app_home_uses_the_stock_fixed_zero_title_field(self):
        for action, opcode in (('open', 0x20), ('activate', 0x22), ('close', 0x24), ('reopen', 0x26)):
            with self.subTest(action=action):
                expected = struct.pack('<BBH16x', 0, opcode, 0)
                self.assertEqual(request_payload(action, None), expected)
                self.assertEqual(request_payload(action, ''), expected)
                self.assertEqual(loadp_command(action, []), expected)
                token = self.tools.start(action, None)
                self.assertEqual(self.sent[-1], expected)
                self.loadp.receive(struct.pack('<BBHI', opcode, opcode + 1, 0, 0))
                self.assertTrue(self.tools.status(token)['success'])
                self.assertIsNone(self.tools.status(token)['target'])

    def test_install_waits_for_native_completion_after_spawn(self):
        token = self.tools.start('install', 'host0:/hello.pkg')
        self.loadp.receive(struct.pack('<BBHII', 0x32, 0x31, 0, 0, 123))
        self.assertNotIn('tool_pid', self.tools.status(token))
        self.loadp.receive(struct.pack('<BBHII', 0x30, 0x31, 0, 0, 123))
        self.assertEqual(self.tools.status(token)['tool_pid'], 123)
        self.assertFalse(self.tools.status(token)['done'])
        self.tools.receive_dcmp(report(0x0d, 0, 0))
        self.tools.receive_dcmp(report(0x0a, 2 | 50 << 8, 0, b'Copying'))
        self.assertEqual(self.tools.status(token)['progress']['percent'], 50)
        self.assertFalse(self.tools.status(token)['done'])
        self.tools.receive_dcmp(report(0x0b, 0x103, 0x80101005, b'Package missing'))
        self.assertEqual(self.tools.status(token)['tool_result'], 0x80101005)
        self.assertFalse(self.tools.status(token)['success'])

    def test_early_completion_and_synchronous_live_area(self):
        token = self.tools.start('uninstall', 'VSDK00007')
        with self.assertRaisesRegex(ValueError, 'already active'):
            self.tools.start('open', 'VSDK00007')
        self.tools.receive_dcmp(report(0x0d, 0, 0))
        self.assertFalse(self.tools.status(token)['done'])
        self.loadp.receive(struct.pack('<BBHII', 0x32, 0x33, 0, 0, 456))
        self.assertTrue(self.tools.status(token)['success'])
        token = self.tools.start('open', 'VSDK00007')
        self.loadp.receive(struct.pack('<BBHI', 0x20, 0x21, 0, 0))
        self.assertTrue(self.tools.status(token)['success'])
        self.assertNotIn('tool_result', self.tools.status(token))

    def submit(self, client, operation, target):
        return self.tools.submit(loadp_command(operation, [target]), operation, target, client)

    def test_create_only_uses_native_header_and_reports_the_initial_context(self):
        path = 'host0:/test.self'
        for command in ('launch', 'spawn'):
            with self.subTest(command=command):
                operation = command + '-suspended'
                arguments = [path, '--fixture-argument']
                normal = loadp_command(command, arguments)
                suspended = loadp_command(operation, arguments)
                self.assertEqual(normal[:4], bytes((2 if command == 'launch' else 0, 0, 0, 0)))
                self.assertEqual(suspended, b'\x03' + normal[1:])
                token = self.tools.submit(suspended, operation, path)
                reply = bytearray(0xa4)
                struct.pack_into('<BBHII', reply, 0, 0, 1, 0, 0, 456)
                struct.pack_into('<I', reply, 0x14, 0x81002001)
                struct.pack_into('<I', reply, 0x34, 0x40010001)
                self.loadp.receive(reply)
                report = self.tools.status(token)
                self.assertEqual((report['pid'], report['entry'], report['main_thread']),
                                 (456, 0x81002001, 0x40010001))
                self.assertEqual(self.loadp.last, 'pid 0x1c8 created suspended')
                self.tools.submit(normal, command, path)
                self.loadp.receive(reply)
                self.assertEqual(self.loadp.last, 'pid 0x1c8 running')
                with self.assertRaisesRegex(ValueError, 'requires a SELF path'):
                    loadp_command(operation, ['VSDK00007'])
        title = b'VSDK00007\0'
        self.assertEqual(loadp_command('launch', [title[:-1].decode()]),
                         struct.pack('<BBHI12s', 0, 6, 0, len(title), title))

    def test_appmgr_paths_fill_stock_options_fields_without_changing_argv(self):
        target = ['host0:/app/eboot.bin', '--fixture-argument', 'one two']
        work = 'host0:/test/wörk'
        mapping = 'sd0:/map/test.psp2path'
        old = loadp_command('launch-suspended', target)
        packet = loadp_command('launch-suspended', target,
                               options=dict(working_directory=work, mapping_file=mapping))
        expected = bytearray(0x814)
        struct.pack_into('<I', expected, 0, len(expected))
        expected[0x004:0x004 + len(mapping)] = mapping.encode()
        directory = work.encode('utf-8')
        expected[0x404:0x404 + len(directory)] = directory
        self.assertEqual(packet, old[:-0x814] + expected)
        self.assertEqual(old[-0x814:], b'\x14\x08\0\0' + bytes(0x810))
        for operation, arguments, options, error in (
            ('spawn', target, dict(working_directory=work), 'require an AppMgr'),
            ('launch', ['VSDK00007'], dict(mapping_file=mapping), 'require a SELF path'),
            ('launch', target, dict(mapping_file='ux0:/map.psp2path'), 'on host0: or sd0:'),
            ('launch', target, dict(working_directory='host0:' + 'é' * 510), '1024 UTF-8 bytes'),
            ('kill', ['0x40009'], dict(mapping_file=mapping), 'require an AppMgr'),
        ):
            with self.subTest(operation=operation, options=options), self.assertRaisesRegex(ValueError, error):
                loadp_command(operation, arguments, options=options)

    def test_lifecycle_cli_sends_paths_separately_from_app_arguments(self):
        argv = ['title_lifecycle.py', '/tmp/unit.sock', '--submit-only', 'launch', '--suspended',
                '-d', 'host0:/work', '-M', 'host0:/map.psp2path', 'host0:/eboot.bin',
                '--working-directory', 'fixture-argument']
        with patch.object(sys, 'argv', argv), patch.object(sys, 'stdout', io.StringIO()), \
                patch('title_lifecycle.command', return_value='123') as send:
            self.assertEqual(lifecycle_main(), 0)
        _, request = send.call_args.args
        prefix, value = request.split(' ', 1)
        self.assertEqual(prefix, 'target-submit')
        self.assertEqual(json.loads(value), [None, 'launch-suspended', 'host0:/eboot.bin',
                                             '--working-directory', 'fixture-argument',
                                             {'working_directory': 'host0:/work',
                                              'mapping_file': 'host0:/map.psp2path'}])

    def test_sdk_device_selection_qualifies_only_the_native_launch_path(self):
        for action, selected, args, native in (
                ('launch', 'host0', ['/title.self', 'one'], ['host0:/title.self', 'one']),
                ('launch', 'sd0', ['/title.self'], ['sd0:/title.self']),
                ('launch', 'raw', ['host0:/title.self'], ['host0:/title.self']),
                ('launch', 'raw', ['VSDK00007'], ['VSDK00007', {'raw_path': True}]),
                ('spawn', 'raw', ['VSDK00007'], ['VSDK00007', {'raw_path': True}]),
                ('moduleload', 'sd0', ['0x40009', '/sample.suprx'], ['0x40009', 'sd0:/sample.suprx'])):
            argv = ['title_lifecycle', '/tmp/unit.sock', '--submit-only', action, '--device', selected, *args]
            with (self.subTest(device=selected, action=action), patch.object(sys, 'argv', argv),
                  patch.object(sys, 'stdout', io.StringIO()),
                  patch('title_lifecycle.command', return_value='123') as send):
                self.assertEqual(lifecycle_main(), 0)
                _, request = send.call_args.args
                self.assertEqual(json.loads(request.split(' ', 1)[1]), [None, action, *native])

    def test_raw_self_selects_loadp_zero_even_when_its_basename_matches_a_title(self):
        target = 'VSDK00007'
        self.assertEqual(loadp_command('launch', [target])[:4], bytes([0, 6, 0, 0]))
        for operation, flags in (('launch', 2), ('launch-suspended', 3), ('spawn', 0), ('spawn-suspended', 3)):
            with self.subTest(operation=operation):
                packet = loadp_command(operation, [target, '', 'two words'], options={'raw_path': True})
                self.assertEqual(packet[:4], bytes([flags, 0, 0, 0]))
                strings = b''.join(encode_string(text) for text in (target, '', 'two words'))
                self.assertEqual(packet[24:24 + len(strings)], strings)
                self.assertEqual(len(packet) - 24 - len(strings), 0x814 if operation.startswith('launch') else 0)
        with self.assertRaisesRegex(ValueError, 'Invalid SELF launch options'):
            loadp_command('launch', [target], options={'raw_path': 'yes'})
        with tempfile.TemporaryDirectory() as folder:
            manager = TargetManager(Deci4pStream(None, None), SimpleNamespace(host0=Path(folder)), 0xa100)
            with patch.object(manager.loadp, 'send') as send:
                manager.loadp.opened()
                result = manager.command('target-submit ' + json.dumps(['fixture', 'launch', target, {'raw_path': True}]))
                self.assertTrue(result.startswith('ok '), result)
                send.assert_called_once_with(loadp_command('launch', [target], options={'raw_path': True}))

    def test_client_cancel_interrupts_only_its_active_and_queued_waits(self):
        stream = Deci4pStream(None, None)
        subscriber, events = object(), bytearray()
        stream.subscribers[subscriber] = ('operations', events)
        run_events = bytearray()
        stream.subscribers[object()] = ('run', run_events)
        self.tools.emit = stream.emit
        self.assertFalse(self.tools.busy)
        current = self.submit('one', 'install', 'host0:/test.pkg')
        cancelled = self.submit('one', 'uninstall', 'VSDK00007')
        unrelated = self.submit('two', 'open', 'VSDK00007')
        removed = self.submit('three', 'activate', 'VSDK00007')

        self.assertEqual(self.tools.cancel('three'), [removed])
        self.assertFalse(self.tools.status(current)['done'])
        self.assertEqual(self.tools.cancel('one'), [current, cancelled])
        self.assertEqual(self.tools.cancel('one'), [])
        for token in (current, cancelled, removed):
            self.assertTrue(self.tools.status(token)['done'])
            self.assertFalse(self.tools.status(token)['success'])
            self.assertEqual(self.tools.status(token)['host_result'], COMMAND_INTERRUPTED)
        self.assertFalse(self.tools.status(cancelled)['sent'])
        self.assertFalse(self.tools.status(unrelated)['sent'])
        self.assertTrue(self.tools.status(current)['target_pending'])
        self.assertTrue(self.tools.busy)

        self.loadp.receive(struct.pack('<BBHII', 0x30, 0x31, 0, 0, 456))
        self.assertEqual([p[1] for p in self.sent], [0x30])
        self.tools.receive_dcmp(report(0x0b, 0, 0))
        self.assertEqual([p[1] for p in self.sent], [0x30, 0x20])
        self.assertFalse(self.tools.status(current)['target_pending'])
        self.assertTrue(self.tools.status(current)['target_result']['success'])
        self.assertFalse(self.tools.status(current)['success'])
        self.assertFalse(self.tools.status(unrelated)['done'])
        self.assertTrue(self.tools.busy)
        self.loadp.receive(struct.pack('<BBHI', 0x20, 0x21, 0, 0))
        self.assertTrue(self.tools.status(unrelated)['success'])
        self.assertFalse(self.tools.busy)
        rows = list(map(json.loads, events.splitlines()))
        self.assertEqual([(row['kind'], row['queue']) for row in rows if row['kind'] in ('target_busy', 'target_idle')],
                         [('target_busy', 'title'), ('target_idle', 'title')])
        cancelled_report = next(row for row in rows if row['kind'] == 'target_operation_cancelled'
                                and row['id'] == current)
        final_report = next(row for row in rows if row['kind'] == 'target_operation_complete' and row['id'] == current)
        self.assertTrue(cancelled_report['target_pending'])
        self.assertFalse(final_report['target_pending'])
        self.assertTrue(final_report['target_result']['success'])
        self.assertEqual(run_events, b'')

    def test_cancel_current_keeps_same_client_queue_and_waits_for_native_reply(self):
        current = self.submit('client', 'open', 'VSDK00007')
        next_command = self.submit('client', 'open', 'VSDK00008')
        self.assertEqual(self.tools.cancel(), [current])
        self.assertEqual(self.tools.cancel(), [])
        self.assertFalse(self.tools.status(next_command)['sent'])
        self.loadp.receive(struct.pack('<BBHI', 0x20, 0x21, 0, 0x30012))
        self.assertEqual(self.tools.status(current)['loadp_result'], 0x30012)
        self.assertEqual(self.tools.status(current)['host_result'], COMMAND_INTERRUPTED)
        self.assertTrue(self.tools.status(next_command)['sent'])
        self.assertFalse(self.tools.status(next_command)['done'])
        self.loadp.receive(struct.pack('<BBHI', 0x20, 0x21, 0, 0))
        self.assertEqual(self.tools.status(next_command)['loadp_result'], 0)

    def test_queue_dispatches_when_legacy_loadp_request_finishes(self):
        self.loadp.close()
        self.loadp.kill('456')
        queued = self.submit('next', 'launch', 'VSDK00007')
        self.assertFalse(self.tools.status(queued)['sent'])
        self.loadp.opened()
        self.assertEqual([p[1] for p in self.sent], [0x04])
        self.loadp.receive(struct.pack('<BBHI', 0x04, 0x05, 0, 0))
        self.assertEqual([p[1] for p in self.sent], [0x04, 0x06])
        self.loadp.receive(struct.pack('<BBHII', 0x06, 0x07, 0, 0, 456))
        self.assertEqual(self.tools.status(queued)['pid'], 456)

    def test_cancel_dump_wait_drains_completion_and_detach_before_next_command(self):
        packets = []
        dbgp = DbgpClient(packets.append, lambda text: None)
        dump = self.tools.enqueue('pdump', '456', 'crash', lambda: dbgp.job is None,
                                  lambda: dbgp.pdump(456, 'mini', self.tools.complete))
        after = self.submit('crash', 'kill', '456')
        self.assertEqual(self.tools.cancel(), [dump])
        self.assertFalse(self.tools.status(after)['sent'])
        attach = DBGP_HDR.pack(1, 0x20, 0x11, 1, 456, 0)
        dbgp.receive(attach)
        path = b'host0:/fixture.psp2dmp\0'
        done = DBGP_HDR.pack(1, 0x80, 0x20, 2, 0, 0)
        dbgp.receive(done + struct.pack('<5I', 456, 0, 1, 0, len(path)) + path.ljust(24, b'\0'))
        self.assertTrue(self.tools.status(dump)['target_pending'])
        self.assertFalse(self.tools.status(after)['sent'])
        self.assertEqual([(p[1], p[2]) for p in packets], [(0x20, 0x10), (0x80, 0), (0x20, 0x12)])
        dbgp.receive(DBGP_HDR.pack(1, 0x20, 0x13, 3, 456, 0))
        report = self.tools.status(dump)
        self.assertFalse(report['success'])
        self.assertEqual(report['host_result'], COMMAND_INTERRUPTED)
        self.assertEqual(report['target_result']['path'], path[:-1].decode())
        self.assertEqual(report['target_result']['detach_result'], 0)
        self.assertTrue(self.tools.status(after)['sent'])

    def test_snapshot_restores_only_a_process_it_suspended(self):
        pid = 456
        for suspend_result in (0, 0x20056):
            with self.subTest(suspend_result=suspend_result):
                packets = []
                dbgp = DbgpClient(packets.append, lambda _: None)
                dbgp.pdump(pid, 'mini', snapshot=True, directory='host0:/live dumps')
                dbgp.receive(DBGP_HDR.pack(1, 0x20, 0x11, 1, pid, 0))
                self.assertEqual(packets[-1][1:3], b'\x20\x20')
                dbgp.receive(DBGP_HDR.pack(1, 0x20, 0x21, 2, pid, suspend_result))
                directory = b'/live dumps\0'
                self.assertEqual(packets[-1][8:], struct.pack('<III', 0, 10, len(directory))
                                 + directory + struct.pack('<I', 1))
                dbgp.receive(DBGP_HDR.pack(1, 0x80, 0x01, 3, 0, 7))
                self.assertEqual(packets[-1][1:3], b'\x20\x12')
                self.assertEqual(packets[-1][8:], struct.pack('<I', suspend_result == 0))

    def test_dump_destinations_preserve_native_selectors(self):
        for name, selector in (('system', 0), ('host', 1), ('media', 2)):
            with self.subTest(destination=name):
                pid, level, options = pdump_arguments(['0x12345', 'mini', '--destination', name])
                packets = []
                dbgp = DbgpClient(packets.append, lambda _: None)
                dbgp.pdump(pid, level, **options)
                dbgp.receive(DBGP_HDR.pack(1, 0x20, 0x11, 1, pid, 0))
                self.assertEqual(packets[-1][8:], struct.pack('<IIII', 0, selector, 0, 1))
        with self.assertRaisesRegex(ValueError, 'destination'):
            pdump_arguments(['0x12345', '--destination', 'unknown'])

    def test_app_suspend_waits_for_detach_before_queued_resume(self):
        pid = 456
        packets = []
        dbgp = DbgpClient(packets.append, lambda _: None)

        def enqueue(operation):
            return self.tools.enqueue(operation, str(pid), None, lambda: dbgp.job is None,
                                      lambda: dbgp.change_application(pid, operation, self.tools.complete))

        suspended = enqueue('app-suspend')
        resumed = enqueue('app-resume')
        for token, request, notice in ((suspended, 0x24, 0xd0), (resumed, 0x26, 0xd1)):
            self.assertEqual(packets[-1][1:3], b'\x20\x10')
            dbgp.receive(DBGP_HDR.pack(1, 0x20, 0x11, 0, 0, 0))
            self.assertEqual(packets[-1], struct.pack('<BBBBI', 1, 0x20, request, dbgp.tag, pid))
            dbgp.receive(DBGP_HDR.pack(1, 0x10, notice, 0, 0, 0) + struct.pack('<IQ', pid, 70))
            self.assertEqual(packets[-1][2], request)
            dbgp.receive(DBGP_HDR.pack(1, 0x20, request + 1, 0, 0, 0) + struct.pack('<I', pid))
            self.assertEqual(packets[-1][1:3], b'\x20\x12')
            self.assertEqual(packets[-1][8:], bytes(4))
            self.assertTrue(self.tools.status(token)['target_pending'])
            if token == suspended:
                self.assertFalse(self.tools.status(resumed)['sent'])
            dbgp.receive(DBGP_HDR.pack(1, 0x20, 0x13, 0, 0, 0))
            self.assertTrue(self.tools.status(token)['success'])
        self.assertEqual(dbgp.last, 'no core dump')

    def test_app_resume_preserves_native_errors_and_existing_attachments(self):
        pid = 456
        for attach_result in (0x20052, 0):
            with self.subTest(attach_result=attach_result):
                packets, completed = [], []
                dbgp = DbgpClient(packets.append, lambda _: None)
                dbgp.change_application(pid, 'app-resume', lambda **result: completed.append(result))
                dbgp.receive(DBGP_HDR.pack(1, 0x20, 0x11, 1, 0, attach_result))
                if attach_result:
                    self.assertEqual(len(packets), 1)
                    self.assertEqual(completed[0]['dbgp_result'], attach_result)
                else:
                    dbgp.receive(DBGP_HDR.pack(1, 0x20, 0x27, 2, 0, 0x20081))
                    self.assertEqual(packets[-1][1:3], b'\x20\x12')
                    self.assertEqual(completed, [])
                    dbgp.receive(DBGP_HDR.pack(1, 0x20, 0x13, 0, 0, 0))
                    self.assertEqual(completed[0]['dbgp_result'], 0x20081)
                    self.assertEqual(completed[0]['detach_result'], 0)
                self.assertFalse(completed[0]['success'])
                self.assertIsNone(dbgp.job)

    def test_native_dump_cancel_uses_task_id_and_waits_for_both_replies(self):
        pid, task = 456, 29
        packets, completed = [], []
        dbgp = DbgpClient(packets.append, lambda _: None)
        dbgp.pdump(pid, 'mini', lambda **result: completed.append(result))
        dbgp.receive(DBGP_HDR.pack(1, 0x20, 0x11, 1, pid, 0))
        self.assertEqual(packets[-1][8:], struct.pack('<4I', 0, 1, 0, 1))
        self.assertTrue(dbgp.cancel_dump()['dump_cancel_requested'])
        self.assertEqual(len(packets), 2)
        dbgp.receive(DBGP_HDR.pack(1, 0x80, 0x01, 2, 0, 0) + struct.pack('<II', pid, task))
        self.assertEqual(packets[-1], DBGP_HDR.pack(1, 0x80, 0x02, 3, pid, task))
        dbgp.receive(DBGP_HDR.pack(1, 0x80, 0x22, 0, 0, 0) + struct.pack('<III', pid, task + 1, 90))
        self.assertIsNone(dbgp.info()['dump_percent'])
        dbgp.receive(DBGP_HDR.pack(1, 0x80, 0x22, 0, 0, 0) + struct.pack('<III', pid, task, 23))
        self.assertEqual(dbgp.info()['dump_percent'], 23)
        dbgp.receive(DBGP_HDR.pack(1, 0x80, 0x20, 0, 0, 0) + struct.pack('<5I', pid, task, 12, 0x200e2, 0))
        self.assertEqual(len(packets), 3)
        dbgp.receive(DBGP_HDR.pack(1, 0x80, 0x03, 3, 0, 0) + struct.pack('<II', pid, task))
        self.assertEqual(packets[-1][1:3], b'\x20\x12')
        dbgp.receive(DBGP_HDR.pack(1, 0x20, 0x13, 4, pid, 0))
        result, = completed
        self.assertEqual((result['dump_id'], result['dump_cancel_result']), (task, 0))
        self.assertTrue(result['dump_cancelled'])
        self.assertFalse(result['success'])
        self.assertIsNone(dbgp.job)

    def test_cancel_blocked_queue_head_dispatches_another_clients_ready_work(self):
        dump = self.tools.enqueue('pdump', '456', 'crash', lambda: False,
                                  lambda: self.fail('A DBGP pipe owns the protocol'))
        after = self.submit('other', 'launch', 'VSDK00007')
        self.assertFalse(self.tools.status(after)['sent'])
        self.assertEqual(self.tools.cancel('crash'), [dump])
        self.assertTrue(self.tools.status(after)['sent'])

    def test_rdrfp_mount_matches_sdk_and_hides_passcode_in_packet_log(self):
        secret = b'fixture passcode'
        body = mount_payload('NPXB01693', secret)
        expected = b'\0' * 8 + b'NPXB01693' + b'\0' * 7 + secret.ljust(40, b'\0')
        self.assertEqual(body, expected)
        self.assertEqual(mount_payload('NPXB01693'), expected[:24])
        log = io.StringIO()
        packet = struct.pack('<II', 0x28, 1) + body
        Deci4pStream(None, log).record('>>', 0x4000, 0xa100, RDRFP, packet)
        self.assertIn('[passcode redacted]', log.getvalue())
        self.assertNotIn(secret.hex(' ', 4), log.getvalue())

    def test_rdrfp_read_uses_bounded_requests_and_closes_the_file(self):
        notes = []
        size = READ_LIMIT + 3
        stat = FILE_STAT.pack(0x8100, 0, 7, size, 0, 0, 0)
        replies = iter((struct.pack('<IIII', 5, 1, 0, 42) + stat,
                        struct.pack('<IIIB3xHHI', 9, 2, 0, 0, 1, 1, READ_LIMIT) + b'x' * READ_LIMIT,
                        struct.pack('<IIIB3xHHI', 9, 3, 0, 0, 1, 1, 3) + b'end',
                        struct.pack('<III', 7, 4, 0)))

        class Pipe:
            timeout = 1

            def send(self, data):
                notes.append(data)

            def receive(self, _deadline):
                return next(replies)

        output = io.BytesIO()
        self.assertEqual(AppData(Pipe()).get('Memory Card:/game titles/VSDK00007/app0/eboot.bin', output), size)
        self.assertEqual(output.getvalue(), b'x' * READ_LIMIT + b'end')
        self.assertEqual(notes[1], struct.pack('<IIIIQI', 8, 2, 42, 0, 0, READ_LIMIT))
        self.assertEqual(notes[2], struct.pack('<IIIIQI', 8, 3, 42, 0, READ_LIMIT, 3))
        self.assertEqual(notes[3], struct.pack('<III', 6, 4, 42))

    def test_rdrfp_directory_entries_are_aligned_and_the_descriptor_is_closed(self):
        info = FILE_STAT.pack(0x4180, 0, 0, 0, 0, 0, 0)
        file_info = FILE_STAT.pack(0x8180, 0, 0, 23, 0, 0, 0)

        def entry(name):
            data = file_info + struct.pack('<I', len(name) + 1) + name + b'\0'
            return data + bytes((-len(data)) & 7)

        rows = entry(b'a') + entry('with space é.bin'.encode())
        for truncated in (False, True):
            with self.subTest(truncated=truncated):
                sent = []
                replies = [struct.pack('<IIII', 0x15, 1, 0, 42),
                           struct.pack('<IIII', 0x19, 2, 0, 0) + info + struct.pack('<II', 2, len(rows))
                           + (rows[:-1] if truncated else rows)]
                if not truncated:
                    replies.append(struct.pack('<IIII', 0x19, 3, 0, 0) + info + bytes(8))
                close_tag = 3 if truncated else 4
                replies.append(struct.pack('<III', 0x17, close_tag, 0))
                pending = iter(replies)
                pipe = SimpleNamespace(timeout=1, send=sent.append, receive=lambda _: next(pending))
                device = AppData(pipe)
                if truncated:
                    with self.assertRaisesRegex(ValueError, 'directory extent'):
                        device.listdir('ux0:/data')
                else:
                    directory = device.listdir('ux0:/data')
                    self.assertEqual([row['name'] for row in directory['entries']], ['a', 'with space é.bin'])
                    self.assertEqual([row['size'] for row in directory['entries']], [23, 23])
                self.assertEqual(sent[1], struct.pack('<5I', 0x18, 2, 42, 0, READ_LIMIT))
                self.assertEqual(sent[-1], struct.pack('<3I', 0x16, close_tag, 42))

    def test_rdrfp_write_results_survive_an_interleaved_stat(self):
        info = FILE_STAT.pack(0x8180, 0, 0, 6, 0, 0, 0)
        for unsupported in (False, True):
            with self.subTest(unsupported=unsupported):
                error_reply = (struct.pack('<2I', 0xffffffff, 2) if unsupported
                               else struct.pack('<4I', 0x0b, 2, 0x1201c, 0))
                replies = iter((struct.pack('<7I', 3, 1, 0, 1, 0x10000000, 4, 2),
                                struct.pack('<4I', 0x0b, 3, 0, 3), error_reply,
                                struct.pack('<3I', 0x0d, 4, 0) + info))
                sent = []
                device = AppData(SimpleNamespace(timeout=1, send=sent.append, receive=lambda _: next(replies)))
                first = device.async_write(42, 0, b'abc')
                last = device.async_write(42, 3, b'def')
                with self.assertRaisesRegex(ValueError, 'Wait for an RDRFP write'):
                    device.async_write(42, 6, b'ghi')
                self.assertEqual(device.fstat(42)['size'], 6)
                self.assertEqual(device.wait_write_complete(last), 3)
                if unsupported:
                    with self.assertRaisesRegex(ValueError, 'unsupported'):
                        device.wait_write_complete(first)
                else:
                    with self.assertRaises(RdrfpError) as error:
                        device.wait_write_complete(first)
                    self.assertEqual(error.exception.result, 0x1201c)
                self.assertEqual(sent[1], struct.pack('<IIIIQI', 0x0a, 2, 42, 4, 0, 3) + b'abc')
                self.assertEqual(sent[2], struct.pack('<IIIIQI', 0x0a, 3, 42, 4, 3, 3) + b'def')
