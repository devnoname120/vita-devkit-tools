from contextlib import redirect_stderr
import io
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))

from devkit_console import (
    Console,
    HEADER,
    HEADER_MAGIC,
    KERNEL_TTY,
    NODE_CP,
    NODE_PC,
    NODE_VITA_SDIO,
    POWER_CODES,
    PROTOCOL_CP_CONSOLE,
    PROTOCOL_DCMP,
    Steps,
    TTY_LEN,
    power_step,
)


def make_packet(src, dst, protocol, payload):
    size = HEADER.size + len(payload)
    return HEADER.pack(HEADER_MAGIC << 24 | size, src, dst, protocol, 0) + payload


def make_tty_packet(src, protocol, text):
    payload = bytes(TTY_LEN) + struct.pack('<I', len(text)) + text
    return make_packet(src, NODE_PC, protocol, payload)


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

    def _pop_tsmp(self, sent):
        self.assertTrue(sent)
        data = sent.pop(0)[HEADER.size:]
        kind, code, reserved, tag, _ = struct.unpack_from('<BBHII', data)
        self.assertEqual((kind, reserved), (4, 0))
        arg = struct.unpack_from('<I', data, 12)[0] if code == 2 else None
        return code, tag, arg

    def _answer_state(self, steps, tag, state, now):
        reply = struct.pack('<BBHIIII', 4, 1, 0, tag, 0, 0, state)
        steps.answer(reply, now)

    def _answer_power(self, steps, tag, status, now):
        reply = struct.pack('<BBHIII', 4, 3, 0, tag, 0, status)
        steps.answer(reply, now)

    def test_lock_screen_boot_is_idempotent_when_on(self):
        self.assertEqual(self.run_operation('on-lock-screen', 0x100, {}), [])
        self.assertEqual(self.run_operation('on-lock-screen', 0, {0x40000100: 0x100}), [0x40000100])

    def test_reboot_orders_syscon_off_before_the_power_key(self):
        values = {0x8001: 0, 0x40000100: 0x100}
        self.assertEqual(self.run_operation('reboot-lock-screen', 0x100, values), [0x8001, 0x40000100])
        self.assertEqual(self.run_operation('reboot-lock-screen', 0, values), [0x40000100])
        self.assertEqual(self.run_operation('force-reboot-lock-screen', 0, values), [0x8001, 0x40000100])

    def test_off_falls_back_immediately_on_deci_reject_suspending_ktty(self):
        sent = []
        out = io.StringIO()
        err = io.StringIO()
        steps = Steps([('power', POWER_CODES['off']), ('wait', 'off')], timeout=30)
        steps.attach(sent.append)
        console = Console(sent.append, out, None, None, quiet_cp=True, power=steps)

        with redirect_stderr(err):
            # Probe -> on, then send off -> accepted, then start waiting for off.
            steps.tick(1.0)
            code, tag, _ = self._pop_tsmp(sent)
            self.assertEqual(code, 0)
            self._answer_state(steps, tag, 0x100, 1.01)

            code, tag, arg = self._pop_tsmp(sent)
            self.assertEqual((code, arg), (2, POWER_CODES['off']))
            self._answer_power(steps, tag, 0, 1.02)

            # First wait poll still sees on.
            code, tag, _ = self._pop_tsmp(sent)
            self.assertEqual(code, 0)
            self._answer_state(steps, tag, 0x100, 1.03)

            # Split KTTY3 message announcing DECI refusal.
            console.feed(make_tty_packet(NODE_VITA_SDIO, KERNEL_TTY + 3, b'[DECI] reject '))
            console.feed(make_tty_packet(NODE_VITA_SDIO, KERNEL_TTY + 3,
                                         b'suspending system due to a busy process\r\n'))

            # Next tick immediately triggers force-off well before the 30 s timeout.
            steps.tick(1.10)
            code, tag, arg = self._pop_tsmp(sent)
            self.assertEqual((code, arg), (2, POWER_CODES['force-off']))
            self._answer_power(steps, tag, 0, 1.11)

            code, tag, _ = self._pop_tsmp(sent)
            self.assertEqual(code, 0)
            self._answer_state(steps, tag, 0, 1.20)

        self.assertTrue(steps.finished)
        self.assertFalse(steps.failed)
        self.assertIn('rejected by VitaOS', err.getvalue())
        self.assertIn('falling back to 0xa0000000 (force-off)', err.getvalue())

    def test_off_detects_reject_on_cp_console_even_when_quiet_cp(self):
        sent = []
        steps = Steps([('power', POWER_CODES['off']), ('wait', 'off')], timeout=30)
        steps.attach(sent.append)
        console = Console(sent.append, io.StringIO(), None, None, quiet_cp=True, power=steps)

        with redirect_stderr(io.StringIO()):
            steps.tick(1.0)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.01)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_power(steps, tag, 0, 1.02)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.03)

            console.feed(make_tty_packet(NODE_CP, PROTOCOL_CP_CONSOLE,
                                         b'[DECI] reject suspending system due to a busy process\n'))
            steps.tick(1.10)
            code, tag, arg = self._pop_tsmp(sent)
            self.assertEqual((code, arg), (2, POWER_CODES['force-off']))
            self._answer_power(steps, tag, 0, 1.11)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0, 1.15)

        self.assertTrue(steps.finished)
        self.assertFalse(steps.failed)

    def test_off_falls_back_on_cp_power_off_failed_event(self):
        sent = []
        steps = Steps([('power', POWER_CODES['off']), ('wait', 'off')], timeout=30)
        steps.attach(sent.append)
        console = Console(sent.append, io.StringIO(), None, None, quiet_cp=False, power=steps)

        with redirect_stderr(io.StringIO()):
            steps.tick(1.0)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.01)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_power(steps, tag, 0, 1.02)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.03)

            # CP DCMP 2/4 event 0x380 (subject 0x80, state 3 = power-off failed).
            console.feed(make_packet(NODE_CP, NODE_PC, PROTOCOL_DCMP,
                                     struct.pack('<BBHH', 2, 4, 0, 0x380)))
            steps.tick(1.10)
            code, tag, arg = self._pop_tsmp(sent)
            self.assertEqual((code, arg), (2, POWER_CODES['force-off']))
            self._answer_power(steps, tag, 0, 1.11)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0, 1.15)

        self.assertTrue(steps.finished)
        self.assertFalse(steps.failed)

    def test_off_falls_back_on_wait_timeout_and_does_not_loop(self):
        sent = []
        err = io.StringIO()
        steps = Steps([('power', POWER_CODES['off']), ('wait', 'off')], timeout=5)
        steps.attach(sent.append)

        with redirect_stderr(err):
            steps.tick(1.0)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.01)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_power(steps, tag, 0, 1.02)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.03)

            # Wait times out at 6.1 s -> triggers force-off once.
            steps.tick(6.1)
            code, tag, arg = self._pop_tsmp(sent)
            self.assertEqual((code, arg), (2, POWER_CODES['force-off']))
            self._answer_power(steps, tag, 0, 6.11)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 6.12)

            # If force-off also times out, fail cleanly instead of looping.
            steps.tick(12.0)

        self.assertTrue(steps.finished)
        self.assertTrue(steps.failed)
        self.assertEqual(sent, [])
        self.assertIn('falling back to 0xa0000000 (force-off)', err.getvalue())
        self.assertIn('gave up after 5 s waiting for the Vita to be off', err.getvalue())

    def test_reboot_falls_back_to_cycle_on_reject(self):
        sent = []
        err = io.StringIO()
        steps = Steps([('power', POWER_CODES['reboot']), ('wait', 'off'), ('wait', 'on')], timeout=30)
        steps.attach(sent.append)

        with redirect_stderr(err):
            steps.tick(1.0)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.01)
            code, tag, arg = self._pop_tsmp(sent)
            self.assertEqual((code, arg), (2, POWER_CODES['reboot']))
            self._answer_power(steps, tag, 0, 1.02)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.03)

            steps.observe_console('KTTY3', b'[DECI] reject suspending system due to a busy process\n')
            steps.tick(1.10)
            code, tag, arg = self._pop_tsmp(sent)
            self.assertEqual((code, arg), (2, POWER_CODES['cycle']))
            self._answer_power(steps, tag, 0, 1.11)

            # Wait off succeeds, then wait on succeeds.
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0, 1.20)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.30)

        self.assertTrue(steps.finished)
        self.assertFalse(steps.failed)
        self.assertIn('falling back to 0x8002 (cycle)', err.getvalue())

    def test_no_force_fallback_fails_fast_on_reject_and_on_timeout(self):
        # 1. Fast-fail on DECI rejection without sending force-off.
        sent = []
        err = io.StringIO()
        steps = Steps([('power', POWER_CODES['off']), ('wait', 'off')], timeout=30, force_fallback=False)
        steps.attach(sent.append)
        with redirect_stderr(err):
            steps.tick(1.0)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.01)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_power(steps, tag, 0, 1.02)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.03)
            steps.observe_console('KTTY3', b'[DECI] reject suspending system due to a busy process\n')
            steps.tick(1.10)
        self.assertTrue(steps.finished)
        self.assertTrue(steps.failed)
        self.assertEqual(sent, [])
        self.assertIn('rejected by VitaOS', err.getvalue())
        self.assertNotIn('falling back', err.getvalue())

        # 2. Timeout fails without sending force-off.
        sent = []
        err = io.StringIO()
        steps = Steps([('power', POWER_CODES['off']), ('wait', 'off')], timeout=5, force_fallback=False)
        steps.attach(sent.append)
        with redirect_stderr(err):
            steps.tick(1.0)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.01)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_power(steps, tag, 0, 1.02)
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.03)
            steps.tick(6.5)
        self.assertTrue(steps.finished)
        self.assertTrue(steps.failed)
        self.assertEqual(sent, [])
        self.assertIn('gave up after 5 s waiting for the Vita to be off', err.getvalue())

    def test_dfcpm_refusal_does_not_trigger_fallback(self):
        for status in (0x2007, 0x2014):
            with self.subTest(status=hex(status)):
                sent = []
                steps = Steps([('power', POWER_CODES['off']), ('wait', 'off')], timeout=30)
                steps.attach(sent.append)
                with redirect_stderr(io.StringIO()):
                    steps.tick(1.0)
                    _, tag, _ = self._pop_tsmp(sent)
                    self._answer_state(steps, tag, 0x100, 1.01)
                    _, tag, _ = self._pop_tsmp(sent)
                    self._answer_power(steps, tag, status, 1.02)
                self.assertTrue(steps.finished)
                self.assertTrue(steps.failed)
                self.assertEqual(sent, [])

    def test_stale_reject_during_probe_is_ignored(self):
        sent = []
        steps = Steps([('power', POWER_CODES['off']), ('wait', 'off')], timeout=30)
        steps.attach(sent.append)
        with redirect_stderr(io.StringIO()):
            steps.tick(1.0)
            steps.observe_console('KTTY3', b'[DECI] reject suspending system due to a busy process\n')
            _, tag, _ = self._pop_tsmp(sent)
            self._answer_state(steps, tag, 0x100, 1.01)
            code, tag, arg = self._pop_tsmp(sent)
            self.assertEqual((code, arg), (2, POWER_CODES['off']))
            self._answer_power(steps, tag, 0, 1.02)
            code, tag, _ = self._pop_tsmp(sent)
            self.assertEqual(code, 0)
            self._answer_state(steps, tag, 0, 1.05)
        self.assertTrue(steps.finished)
        self.assertFalse(steps.failed)
