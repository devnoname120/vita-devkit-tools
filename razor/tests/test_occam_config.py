from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from occam_config import CAPTURE_OPTIONS, change, config_path, defaults, load, load_last_capture, validate, warning_settings
from occam_control import main as capture_main
from occam import main
from pamp import MAX_DURATION_MS, MAX_DURATION_SECONDS, MIB, buffer_bytes


class OccamSettingsTests(unittest.TestCase):
    def test_shared_quiet_preserves_results_and_leaves_game_arguments_untouched(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, {'XDG_CONFIG_HOME': folder}), \
                patch('occam_control.capture_output', side_effect=lambda _: print('capture progress')) as capture:
            output = StringIO()
            with redirect_stdout(output):
                main(['config', 'cpu-trace.mode', '-q'])
                main(['-q', 'load', 'host0:/game.self', 'out.rzr', '--socket', 'control.sock',
                      '-l', '1250', '-b', 'normal', '-w', 'yes', '-f', 'rzr',
                      '--args', '--quiet', '--version', '-q'])
            args, = capture.call_args.args
            self.assertEqual((args.seconds, args.mib, args.wrap, args.format), (1.25, 'normal', True, 'rzr'))
            self.assertEqual(args.args, ['--quiet', '--version', '-q'])
            self.assertEqual(output.getvalue(), defaults()['cpu-trace.mode'] + '\n')

    def test_stock_args_equals_splits_quoted_words_without_taking_host_options(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, {'XDG_CONFIG_HOME': folder}), \
                patch('occam_control.capture_output') as capture:
            main(['load', 'host0:/game.self', 'out.rzr', '--socket', 'control.sock',
                  '--args=-titleid ABCD00001 "two words" --quiet --version ""'])
            args, = capture.call_args.args
            self.assertEqual(args.args, ['-titleid', 'ABCD00001', 'two words', '--quiet', '--version', ''])

    def test_shared_width_verbose_and_log_apply_to_config_and_errors(self):
        output, errors = StringIO(), StringIO()
        with TemporaryDirectory() as folder, patch.dict(os.environ, {'XDG_CONFIG_HOME': folder}), \
                redirect_stdout(output), redirect_stderr(errors):
            with self.assertRaises(SystemExit) as help_exit:
                main(['--console-width=55', '--help=config'])
            self.assertEqual(help_exit.exception.code, 0)
            self.assertLessEqual(max(map(len, output.getvalue().splitlines())), 57)
            output.seek(0)
            output.truncate(0)
            log = Path(folder, 'present.log')
            main(['config', 'cpu-trace.mode', '-vv', '--log', str(log)])
            self.assertIn('reading configuration', errors.getvalue())
            self.assertIn(defaults()['cpu-trace.mode'] + '\n', log.read_text())
            with self.assertRaises(FileExistsError):
                main(['--log', str(log), 'config'])
            failed = Path(folder, 'failed.log')
            with self.assertRaises(FileNotFoundError):
                main(['--log', str(failed), 'export', str(log.with_suffix('.rzr'))])
            self.assertIn('occam:', failed.read_text())

    def test_load_and_capture_share_ordered_elf_paths_with_invocation_local_clear(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, {'XDG_CONFIG_HOME': folder}), \
                patch('occam_control.capture_output') as capture:
            saved, dropped, first, second = (Path(folder, name) for name in ('saved', 'drop', 'first', 'second'))
            change(config_path(), 'cpu-trace.elf-path', str(saved), False)
            for action, positional in (('cpu-trace', ['out.rzr']), ('load', ['host0:/game.self', 'out.rzr'])):
                capture_main(action, [*positional, '--socket', 'socket', '--elf-path', str(dropped),
                                      '--clear-elf-path', '--elf-path', f'{first};{second}', '--elf-path', str(first),
                                      '--elf', 'explicit.elf'])
                args, = capture.call_args.args
                self.assertEqual(args.elf_paths, (first.resolve(), second.resolve()))
                self.assertEqual(args.elf, Path('explicit.elf'))
                capture_main(action, [*positional, '--socket', 'socket', '--elf-path', str(first)])
                args, = capture.call_args.args
                self.assertEqual(args.elf_paths, (saved.resolve(), first.resolve()))
            self.assertEqual(load(config_path())['cpu-trace.elf-path'], str(saved))

    def test_repeatable_elf_search_paths_precede_saved_and_command_fallback_paths(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, {'XDG_CONFIG_HOME': folder}), \
                patch('occam_control.capture_output') as capture:
            saved, first, second, third = (Path(folder, name) for name in ('saved', 'first', 'second', 'third'))
            first.mkdir()
            change(config_path(), 'cpu-trace.elf-path', str(saved), False)
            arguments = ['host0:/game.self', 'out.rzr', '--socket', 'socket']
            capture_main('load', [*arguments, '--elf', str(first)])
            args, = capture.call_args.args
            self.assertIsNone(args.elf)
            self.assertEqual(args.elf_paths, (first.resolve(), saved.resolve()))
            capture_main('load', [*arguments, '--elf', f'{first};{second}', '--elf', str(third),
                                  '--clear-elf-path', '--elf-path', str(first), '--elf-path', str(saved)])
            args, = capture.call_args.args
            self.assertIsNone(args.elf)
            self.assertEqual(args.elf_paths, tuple(path.resolve() for path in (first, second, third, saved)))

    def test_repeat_last_reuses_only_capture_controls_and_respects_explicit_overrides(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, {'XDG_CONFIG_HOME': folder}), \
                patch('occam_control.capture_output') as capture:
            first = ['first.rzr', '--socket', 'first.sock', '--pid', '0x20001', '--mode', 'pft',
                     '--elf', 'first.elf', '--decoder', 'old-decoder', '--event-mib', '6', '--format', 'rzr',
                     '--frames', '7', '--seconds', '0.000125', '--buffer-size', 'max', '--listen', 'all',
                     '--listen-timeout', '3500', '--wrap', '--take-screenshots']
            with self.assertRaisesRegex(ValueError, 'No last CPU capture settings'):
                capture_main('cpu-trace', ['repeat.rzr', '--repeat-last'])
            capture.assert_not_called()
            capture_main('cpu-trace', first)
            remembered = load_last_capture()
            self.assertEqual(set(remembered), set(CAPTURE_OPTIONS))
            self.assertEqual(remembered, dict(mode='pft', frames=7, seconds=0.000125, mib='max', listen='all',
                                             listen_timeout=3.5, wrap=True, take_screenshots=True))
            change(config_path(), 'cpu-trace.buffer-size', '8', False)
            change(config_path(), 'cpu-trace.format', 'sqlite', False)
            capture_main('cpu-trace', ['repeat.db', '--socket', 'fresh.sock', '--repeat-last'])
            resumed, = capture.call_args.args
            self.assertEqual({name: getattr(resumed, name) for name in CAPTURE_OPTIONS}, remembered)
            self.assertEqual((resumed.output, resumed.socket, resumed.format, resumed.event_mib),
                             (Path('repeat.db'), Path('fresh.sock'), 'sqlite', 0))
            self.assertEqual((resumed.pid, resumed.elf, resumed.decoder), (None, None, None))
            capture.side_effect = RuntimeError('mock capture failed')
            with self.assertRaisesRegex(RuntimeError, 'mock capture failed'):
                capture_main('cpu-trace', ['repeat.db', '--repeat-last', '--length', '0', '--no-wrap'])
            self.assertEqual(load_last_capture(), remembered)
            capture.side_effect = None
            capture_main('load', ['host0:/game.self', 'repeat.db', '--repeat-last', '--length', '0',
                                  '--frames', '0', '--listen', 'none', '--no-wrap', '--no-take-screenshots'])
            overridden = load_last_capture()
            self.assertEqual(overridden, dict(remembered, seconds=0, frames=0, listen='none', wrap=False,
                                              take_screenshots=False))
            capture_main('cpu-trace', ['ordinary.db', '--socket', 'fresh.sock'])
            self.assertEqual(load_last_capture()['mib'], 8)

    def test_warning_settings_store_independent_overrides(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, {'XDG_CONFIG_HOME': folder}):
            path = config_path()
            for name, value in (('warning.4.enabled', 'no'), ('warning.6.severity', '1'),
                                ('warning.1.threshold', '95')):
                validate(name, value)
                change(path, name, value, False)
            rules, threshold = warning_settings()
            self.assertEqual(rules[4], dict(enabled=False, severity=2))
            self.assertEqual(rules[6], dict(enabled=True, severity=1))
            self.assertEqual(threshold, 95)
            with self.assertRaisesRegex(ValueError, 'in 0..2'):
                validate('warning.4.severity', '3')
            change(path, 'warning.4.enabled', None, True)
            self.assertTrue(warning_settings()[0][4]['enabled'])
            self.assertEqual(warning_settings()[0][6]['severity'], 1)

    def test_named_buffers_follow_sdk_free_memory_thresholds(self):
        self.assertEqual([buffer_bytes(key, 32 * MIB) for key in ('min', 'normal', 'max')],
                         [32 * MIB, 32 * MIB, 32 * MIB])
        self.assertEqual([buffer_bytes(key, 96 * MIB) for key in ('min', 'normal', 'max')],
                         [64 * MIB, 64 * MIB, 96 * MIB])
        self.assertEqual([buffer_bytes(key, 192 * MIB) for key in ('min', 'normal', 'max')],
                         [64 * MIB, 96 * MIB, 192 * MIB])
        self.assertEqual(buffer_bytes(10, 96 * MIB), 10 * MIB)

    def test_settings_persist_and_reset_one_or_all_keys(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, {'XDG_CONFIG_HOME': folder}):
            path = config_path()
            change(path, 'cpu-trace.length', '1234', False)
            change(path, 'cpu-trace.buffer-size', 'normal', False)
            self.assertEqual(defaults()['cpu-trace.length'], 1.234)
            self.assertEqual(defaults()['cpu-trace.buffer-size'], 'normal')
            change(path, 'cpu-trace.length', None, True)
            self.assertEqual(load(path), {'cpu-trace.buffer-size': 'normal'})
            self.assertEqual(defaults()['cpu-trace.length'], 1)
            self.assertEqual(validate('cpu-trace.length', '600001'), 600.001)
            self.assertEqual(validate('cpu-trace.listen-timeout', '0xFFFFFFFF'), MAX_DURATION_SECONDS)
            with self.assertRaisesRegex(ValueError, 'in 0..4294967295'):
                validate('cpu-trace.length', str(MAX_DURATION_MS + 1))
            change(path, None, None, True)
            self.assertEqual(load(path), {})
            self.assertEqual(defaults()['cpu-trace.buffer-size'], 16)


if __name__ == '__main__':
    unittest.main()
