from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from package_targets import execute_plan, main, package_plan
from tm_targets import TargetRegistry


DEFAULT = 'a' * 32
SECOND = 'b' * 32
THIRD = 'c' * 32


class RegisteredPackageTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name).resolve()
        self.registry = self.directory / 'registry.sqlite3'
        roster = TargetRegistry(self.registry)
        roster.register([dict(hardware_id=identity, name=name, host='fixture.invalid', port=8540, unit=unit)
                         for unit, (identity, name) in enumerate(((DEFAULT, 'Default'),
                                                                  (SECOND, 'Kit Game'),
                                                                  (THIRD, 'Kit Tools')), 1)])
        roster.cached_name(SECOND, name='Game alternate')
        self.host0 = self.directory / 'served'
        self.host0.mkdir()
        self.package = self.host0 / 'game build.pkg'
        self.package.write_bytes(b'\x7fPKG example')
        self.sockets = {name: self.directory / (name[0] + '.sock') for name in (DEFAULT, SECOND, THIRD)}

    def plan(self, selectors=('*',)):
        return package_plan(self.registry, 'install', str(self.package), selectors, host0=self.host0)

    def sessions(self, path, request):
        self.assertEqual(request, 'target-session details')
        identity, = [identity for identity, socket in self.sockets.items() if socket == path]
        return json.dumps(dict(hardware_id=identity, file_serving_root=str(self.host0)))

    def test_selection_uses_stock_default_last_order_and_only_globs_devkit_arguments(self):
        for selectors, order in (((), [DEFAULT]), (('@',), [SECOND, THIRD, DEFAULT]),
                                 (('*',), [SECOND, THIRD, DEFAULT]),
                                 (('Default', 'KIT*', 'game alternate', 'b*'), [SECOND, THIRD, DEFAULT]),
                                 ((THIRD.upper(), 'Game*'), [THIRD, SECOND])):
            with self.subTest(selectors=selectors):
                plan = self.plan(selectors)
                self.assertEqual([row['hardware_id'] for row in plan['targets']], order)
                self.assertEqual(plan['argument'], 'host0:/game build.pkg')
                self.assertTrue(plan['success'])
        with self.assertRaises(FileNotFoundError):
            package_plan(self.registry, 'install', str(self.host0 / '*.pkg'), ('*',), host0=self.host0)
        with self.assertRaisesRegex(ValueError, 'Expected a title ID'):
            package_plan(self.registry, 'uninstall', 'GAME*', ('*',))

    def test_default_cli_is_an_offline_plan_and_preserves_invalid_selectors(self):
        with (redirect_stdout(StringIO()) as output, patch('package_targets.command') as connect,
              patch('package_targets.run_operation') as run):
            result = main(['--registry', str(self.registry), 'install', '--host0', str(self.host0),
                           str(self.package), 'Kit Game', 'unknown'])
        self.assertEqual(result, 1)
        plan = json.loads(output.getvalue())
        self.assertEqual(plan['invalid_selectors'], ['unknown'])
        self.assertEqual([row['hardware_id'] for row in plan['targets']], [SECOND])
        connect.assert_not_called()
        run.assert_not_called()

    def test_rejects_out_of_root_package_and_its_symlink(self):
        external = self.directory / 'external.pkg'
        external.write_bytes(self.package.read_bytes())
        linked = self.host0 / 'linked.pkg'
        linked.symlink_to(external)
        for path in (linked, external, self.host0):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'under the served host0 root'):
                package_plan(self.registry, 'install', str(path), ('*',), host0=self.host0)

    def test_execute_matches_existing_sockets_and_preserves_stock_install_error_order(self):
        paths = [self.sockets[DEFAULT], self.sockets[THIRD], self.sockets[SECOND], self.sockets[DEFAULT]]
        with (patch('package_targets.command', side_effect=self.sessions) as inspect,
              patch('package_targets.run_operation',
                    side_effect=[{'success': False}, OSError('link dropped'), {'success': True}]) as send):
            outcome = execute_plan(self.plan(), paths, 180)
        self.assertFalse(outcome['success'])
        self.assertEqual([call.args[0] for call in inspect.call_args_list], paths[:3])
        self.assertEqual([call.args for call in send.call_args_list],
                         [(self.sockets[item], 'title-operation ["install", "host0:/game build.pkg"]',
                           None, 180, False) for item in (SECOND, THIRD, DEFAULT)])
        self.assertEqual(outcome['results'][THIRD]['result'], {'success': False, 'error': 'link dropped'})

    def test_unverified_identity_or_root_refuses_the_entire_operation(self):
        cases = (([self.sockets[DEFAULT]], self.sessions, 'Missing a control socket'),
                 (list(self.sockets.values()), lambda *_: 'null', 'no registered DevKit session'),
                 ([self.sockets[DEFAULT], self.sockets[SECOND]],
                  lambda *_: json.dumps(dict(hardware_id=DEFAULT, file_serving_root=str(self.host0))),
                  'More than one control socket'),
                 (list(self.sockets.values()),
                  lambda *_: json.dumps(dict(hardware_id=DEFAULT, file_serving_root=str(self.directory))),
                  'must serve the selected host0 root'),
                 (list(self.sockets.values()),
                  lambda *_: json.dumps(dict(hardware_id='d' * 32, file_serving_root=str(self.host0))),
                  'outside the selection'))
        for paths, responses, expected in cases:
            with (self.subTest(expected=expected), patch('package_targets.command', side_effect=responses),
                  patch('package_targets.run_operation') as send):
                with self.assertRaisesRegex(ValueError, expected):
                    execute_plan(self.plan(), paths, 180)
                send.assert_not_called()
        with patch('package_targets.command') as connect:
            with self.assertRaisesRegex(ValueError, 'every selector matched'):
                execute_plan(self.plan(('Kit*', 'unknown')), list(self.sockets.values()), 180)
            connect.assert_not_called()

    def test_uninstall_stops_on_first_failure_or_quiet_no_file_using_simulated_replies(self):
        for quiet in (False, True):
            plan = package_plan(self.registry, 'uninstall', 'GAMX00001', ('*',), quiet=quiet)
            report = dict(success=quiet, dcmp_status=0x103)
            if quiet:
                report['ignored_missing'] = True
            with (self.subTest(quiet=quiet), patch('package_targets.command', side_effect=self.sessions),
                  patch('package_targets.run_operation', return_value=report) as send):
                outcome = execute_plan(plan, list(self.sockets.values()), 30)
            send.assert_called_once_with(self.sockets[SECOND], 'title-operation ["uninstall", "GAMX00001"]',
                                         None, 30, False, quiet=quiet)
            self.assertEqual(outcome['success'], quiet)
            self.assertEqual(outcome['unattempted'], [THIRD, DEFAULT])

    def test_callback_only_tool_error_keeps_batch_status_and_native_result_distinct(self):
        callback = dict(success=False, loadp_result=0, dcmp_status=0, tool_result=0x80103a07)
        plans = [self.plan(), package_plan(self.registry, 'uninstall', 'GAMX00001', ('*',))]
        for plan in plans:
            with (self.subTest(operation=plan['operation']),
                  patch('package_targets.command', side_effect=self.sessions),
                  patch('package_targets.run_operation', side_effect=[callback, {'success': True}, {'success': True}])):
                outcome = execute_plan(plan, list(self.sockets.values()), 30)
            self.assertTrue(outcome['success'])
            self.assertEqual(list(outcome['results']), [SECOND, THIRD, DEFAULT])
            self.assertEqual(outcome['results'][SECOND]['result'], callback)
            self.assertEqual(outcome['unattempted'], [])

    def test_uninstall_stops_at_a_failed_request_after_a_callback_only_error(self):
        callback = dict(success=False, loadp_result=0, dcmp_status=0, tool_result=0x80103a07)
        failures = [dict(success=False, loadp_result=0, dcmp_status=0x109, tool_result=0x80103a07),
                    dict(success=False, loadp_result=0x30012), OSError('link dropped')]
        plan = package_plan(self.registry, 'uninstall', 'GAMX00001', ('*',))
        for failure in failures:
            with (self.subTest(failure=failure), patch('package_targets.command', side_effect=self.sessions),
                  patch('package_targets.run_operation', side_effect=[callback, failure])):
                outcome = execute_plan(plan, list(self.sockets.values()), 30)
            self.assertFalse(outcome['success'])
            self.assertEqual(list(outcome['results']), [SECOND, THIRD])
            self.assertEqual(outcome['unattempted'], [DEFAULT])

    def test_cli_uninstall_defaults_to_180_second_timeout(self):
        from package_targets import main as package_main

        recorded = []

        def fake_execute(plan, paths, timeout):
            recorded.append((plan['operation'], timeout, len(paths)))
            return dict(plan, success=True, results={}, unattempted=[])

        with (patch('package_targets.execute_plan', side_effect=fake_execute),
              patch('sys.stdout', StringIO())):
            rc = package_main(['--registry', str(self.registry), '--execute',
                               '--socket', str(self.sockets[DEFAULT]),
                               'uninstall', 'GAMX00001'])
        self.assertEqual(rc, 0)
        self.assertEqual(recorded, [('uninstall', 180, 1)])


if __name__ == '__main__':
    unittest.main()
