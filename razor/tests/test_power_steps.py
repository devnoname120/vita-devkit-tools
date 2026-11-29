from contextlib import redirect_stderr
import io
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))

from devkit_console import HEADER, Steps, power_step


class PowerSequenceTests(unittest.TestCase):
    def run_operation(self, operation, initial, transitions):
        sent = []
        steps = Steps([power_step(operation)], timeout=8)
        steps.attach(sent.append)
        state = initial
        commands = []
        with redirect_stderr(io.StringIO()):
            now = 1
            steps.tick(now)
            while not steps.finished:
                self.assertTrue(sent)
                data = sent.pop(0)[HEADER.size:]
                kind, code, reserved, tag, _ = struct.unpack_from('<BBHII', data)
                self.assertEqual((kind, reserved), (4, 0))
                now += .001
                reply = struct.pack('<BBHII', 4, code + 1, 0, tag, 0)
                if code == 0:
                    steps.answer(reply + struct.pack('<II', 0, state), now)
                else:
                    self.assertEqual(code, 2)
                    command, = struct.unpack_from('<I', data, 12)
                    commands.append(command)
                    state = transitions[command]
                    steps.answer(reply + bytes(4), now)
                self.assertLess(now, 1.02)
        self.assertFalse(steps.failed)
        return commands

    def test_lock_screen_boot_is_idempotent_when_on(self):
        self.assertEqual(self.run_operation('on-lock-screen', 0x100, {}), [])
        self.assertEqual(self.run_operation('on-lock-screen', 0, {0x40000100: 0x100}), [0x40000100])

    def test_reboot_orders_syscon_off_before_the_power_key(self):
        values = {0x8001: 0, 0x40000100: 0x100}
        self.assertEqual(self.run_operation('reboot-lock-screen', 0x100, values), [0x8001, 0x40000100])
        self.assertEqual(self.run_operation('reboot-lock-screen', 0, values), [0x40000100])
        self.assertEqual(self.run_operation('force-reboot-lock-screen', 0, values), [0x8001, 0x40000100])
