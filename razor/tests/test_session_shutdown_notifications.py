import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SESSION = Path(__file__).resolve().parents[2] / 'devkit' / 'session.sh'


def shell_function(source, name):
    start = source.index(f'\n{name}() {{') + 1
    return source[start:source.index('\n}\n', start) + 2]


@unittest.skipIf(os.name == 'nt', 'session.sh is a POSIX bash script')
class SessionShutdownNotificationTests(unittest.TestCase):
    def simulate(self, entry='off', *, probe='state off', graceful=0, fallback=0, bad_output=False):
        source = SESSION.read_text()
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            trace = directory / 'commands'
            events = directory / 'power-events.jsonl'
            if bad_output:
                events.mkdir()
            env = dict(os.environ, BASH_ENV='', OUT=str(directory), HOST0=str(directory), TRACE=str(trace), RETAIL='',
                       current='', PROBE=probe, GRACEFUL=str(graceful), FALLBACK=str(fallback))
            mock = '''
set -u
lsusb() { return 1; }
down() { printf '%s\\n' down >> "$TRACE"; }
sleep() { :; }
console() {
    printf '%s\\n' "$*" >> "$TRACE"
    case "$1" in
        20) return "$GRACEFUL" ;;
        15) printf '%s\\n' "$PROBE" ;;
        30)
            if [ -f "$OUT/power-events.jsonl" ] && [ -s "$OUT/power-events.jsonl" ]; then
                printf '%s\\n' 'notification present before force-off' >> "$TRACE"
            fi
            return "$FALLBACK" ;;
    esac
}
'''
            script = '\n'.join((mock, shell_function(source, 'off'), shell_function(source, 'force_off'), entry))
            process = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, timeout=5)
            notifications = [json.loads(line) for line in events.read_text().splitlines()] if events.is_file() else []
            commands = [line.replace(str(directory), 'OUT') for line in trace.read_text().splitlines()]
            return process.returncode, commands, notifications

    def test_confirmed_off_keeps_existing_commands_and_emits_no_event(self):
        for accepted in (0, 9):
            with self.subTest(graceful_result=accepted):
                code, commands, events = self.simulate(graceful=accepted)
                self.assertEqual((code, events), (0, []))
                self.assertEqual(commands, ['20 --log OUT/cp-off.log --power off --wait off --timeout 15',
                                             '15 --state --timeout 5'])

    def test_unconfirmed_off_emits_one_event_before_the_original_fallback(self):
        for probe in ('state on', ''):
            with self.subTest(probe=probe):
                code, commands, events = self.simulate(probe=probe, fallback=9)
                self.assertEqual(code, 9)
                self.assertEqual(commands, ['20 --log OUT/cp-off.log --power off --wait off --timeout 15',
                                             '15 --state --timeout 5', '30 --power force-off --wait off --timeout 10',
                                             'notification present before force-off'])
                record, = events
                self.assertGreater(record.pop('utc_us'), 0)
                self.assertGreater(record.pop('time_monotonic_ns'), 0)
                self.assertEqual(record, dict(kind='target_forced_power_off', source='session', operation='off',
                                              fallback='force-off', reason='graceful_off_not_confirmed'))

    def test_explicit_force_off_has_no_ordered_fallback_notification(self):
        code, commands, events = self.simulate(entry='force_off')
        self.assertEqual((code, events), (0, []))
        self.assertEqual(commands, ['down', '30 --power force-off --wait off --timeout 10', '15 --state --timeout 5'])

    def test_unwritable_event_path_preserves_the_fallback_result(self):
        code, commands, events = self.simulate(probe='state on', fallback=8, bad_output=True)
        self.assertEqual(code, 8)
        self.assertEqual(commands[-1], '30 --power force-off --wait off --timeout 10')
        self.assertEqual(events, [])
