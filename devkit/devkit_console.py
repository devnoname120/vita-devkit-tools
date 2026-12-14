#!/usr/bin/env python3
"""Console text from a real DevKit's mini-USB debug port, with no Target Manager.

The mini-USB port belongs to the CP board: its gadget (sce_usb.ko) enumerates as
054C:0432 "PSP2 Devkit", one vendor interface with bulk endpoints 0x81 and 0x01,
and carries nothing but DECI4p.  Two kinds of text arrive on
it:

- The CP console, protocol 0x80030081, sent from boot without any handshake.
  dfcpm relays its ttyS1 there line by line, and on a DevKit that line is the
  Vita's UART1.
- The Vita OS's own TTY channels, 0x80030000 + n.
  The Vita sends them only after the PC has sent the DCMP connect (0/0) and an
  open (0/4) for each channel; this tool does both for
  every TTY channel the Vita announces with a 2/1.

    devkit/devkit_console.py                   # print everything, Ctrl-C to stop
    devkit/devkit_console.py --log log.txt     # also write the text to a file (wiped at start)
    devkit/devkit_console.py --raw raw.bin     # keep the raw DECI4p stream too

It can also ask the CP to switch the Vita's power: dfcpm's 0x2000 service,
request 4/2 with a power code, answered by 4/3 with a status, and 4/0 for the
power state, answered by 4/1.  Power steps
run in the order given, each one after the previous has been answered; the tool
then exits, or keeps printing the console with --follow:

    devkit/devkit_console.py --state                           # on, off or standby
    devkit/devkit_console.py --power reset --wait off --power on --wait on --follow
    devkit/devkit_console.py --power cycle --follow            # off, then on again

Codes (a number is sent as it is): off asks the Vita to shut down (dfcpm falls
back to Syscon power-off if VitaOS does not answer, and when waiting for off
this tool also falls back to force-off if VitaOS rejects suspending — e.g. due
to a crashed process stopped in DBGP — or if the wait times out; pass
--no-force-fallback to disable); syscon-off powers off through Syscon at once;
on powers on (or resumes); on-key powers on with the power-key pulse; cycle
hard-cycles through Syscon and reboot asks VitaOS to reboot (falling back to
cycle when waiting, unless --no-force-fallback); reset pulses Ernie's reset
line and leaves the Vita off; force-off is Syscon power-off without the Vita's
shutdown.  dfcpm's power lock (set by the Vita) and a wrong power state refuse a
request; the status says which.  The CP's own power events print as [POWER]
lines.  A suspend needs the PC's answer: the tool sends it as Target Manager
does.

The SDK lock-screen operations are on-lock-screen, reboot-lock-screen
and force-reboot-lock-screen. They use the power-key pulse to start
VitaOS. Stop the direct debug host first when rebooting.

On a retail Vita (retail-cp/: the ported dbgusb and the retail-cp plugin) there
is no CP board.  --retail reads the Vita's own debug port, 054C:04CD, instead: no CP console,
and the TTY channels as above once it has connected DfMgr itself.  Power goes to retail-cp
as a line of TTY input on TTYP7, which it hands to Syscon: reset is a cold reset (the
Vita restarts; unlike a DevKit reset it does not stay off), reboot and off ask ScePower.
--wait off waits for the Vita to leave USB, --wait on for it to come back, and --state reports
which of the two it is.

    devkit/devkit_console.py --retail --power reset --wait off --wait on --follow

Target Manager must not hold the device.  Linux needs read/write access to it,
for example a udev rule:
    SUBSYSTEM=="usb", ATTR{idVendor}=="054c", ATTR{idProduct}=="0432", MODE="0666"
Requires pyusb (python3-usb).
"""

import argparse
from contextlib import suppress
import errno
import json
import os
from pathlib import Path
import queue
import select
import signal
import socket
import struct
import sys
import threading
import time
import zlib

from host_compat import (AsyncUsbBulkInReader, UsbAccessError, VITA_USB_READ_SIZE, apply_socket_mode,
                         drain_usb_in, format_usb_error, local_socket, parse_octal_mode)

HEADER = struct.Struct('<IHHII')
HEADER_MAGIC = 0x40
PACKET_MAX = 0x11000

NODE_PC = 0x4000
NODE_CP = 0x6000
NODE_VITA_SDIO = 0xA000
NODE_VITA_USB = 0xA100

PROTOCOL_DCMP = 0x00000100
# dfcpm's settings and power service; the Vita's side is TSMP.
PROTOCOL_TSMP = 0x00002000
PROTOCOL_CP_CONSOLE = 0x80030081
TTY_FAMILY = 0x80030000
# The kernel's per-core consoles STTYP0-3 (0x90030080 + core): module start-up,
# heap warnings and the exception reports of a crashed process (its waypoints
# and the "Print Backtrace(User stack)" PC/SP list).
KERNEL_TTY = 0x90030080
# The TTY layout after the 16-byte DECI4p header: 0x18 bytes of fields, the u32
# length at +0x18 (packet +0x28) and the text at +0x1C (packet +0x2C).
TTY_LEN = 0x18
TTY_DATA = 0x1C

USB_VENDOR = 0x054C
USB_PRODUCT = 0x0432
RETAIL_PRODUCT = 0x04CD     # the Vita's own debug port (dbgusb)
# retail-cp reads its power words from this TTY channel's input (TTYP7)
RETAIL_POWER_TTY = TTY_FAMILY + 7
RETAIL_POWER = {0x80000000: 'reset', 0x00008000: 'reboot', 0x00000000: 'off'}

# 4/2 power request codes
POWER_CODES = {
    'off': 0x00000000,          # ask the Vita to shut down; Syscon power-off if nobody answers
    'on': 0x00000100,           # Syscon 0x205 {02}; from standby, a resume
    'standby': 0x00000200,      # ask VitaOS to enter standby
    'reboot': 0x00008000,       # as off, then an automatic power-on
    'syscon-off': 0x00008001,   # Syscon 0x205 {00}
    'cycle': 0x00008002,        # Syscon power-off, the off edge, then power-on
    'on-key': 0x40000100,       # power on with the F0023 power-key pulse
    'reset': 0x80000000,        # the reset pulse on F0021; the Vita ends off
    'force-off': 0xA0000000,    # Syscon power-off without asking the Vita
}
LOCK_SCREEN_OPERATIONS = ('on-lock-screen', 'reboot-lock-screen', 'force-reboot-lock-screen')
# 4/3 statuses
POWER_STATUS = {
    0: 'accepted',
    4: 'no target registered 0x10000100 to ask',
    8: 'unknown code',
    0x2007: 'refused: wrong power state for this code',
    0x2011: 'refused: the Syscon link is gated',
    0x2014: 'refused: the Vita holds the power lock',
}
# 4/1 values
POWER_STATE = {0x100: 'on', 0: 'off', 0x200: 'standby', 1: 'unknown (Syscon link gated)',
               0x2009: 'unknown state'}
WAIT_STATES = {'on': 0x100, 'off': 0, 'standby': 0x200}


def lock_screen_steps(operation, state):
    """Expand the SDK's lock-screen power operations into CP requests."""
    if operation == 'on-lock-screen' and state == WAIT_STATES['on']:
        return []
    boot = [('power', POWER_CODES['on-key']), ('wait', 'on')]
    if operation == 'force-reboot-lock-screen' or (operation == 'reboot-lock-screen' and state != 0):
        boot[:0] = [('power', POWER_CODES['syscon-off']), ('wait', 'off')]
    return boot

# Framebuffer formats (DRM fourccs) -> (bytes per pixel, byte offsets of R, G, B)
FB_FORMATS = {
    'XR24': (4, 2, 1, 0), 'AR24': (4, 2, 1, 0),     # B, G, R, X in memory
    'XB24': (4, 0, 1, 2), 'AB24': (4, 0, 1, 2),     # R, G, B, X
    'RX24': (4, 3, 2, 1), 'RA24': (4, 3, 2, 1),     # X, B, G, R
    'BX24': (4, 1, 2, 3), 'BA24': (4, 1, 2, 3),     # X, R, G, B
    'RG16': (2, None, None, None),                  # RGB565
}
# DCMP 2/4 values dfcpm sends the PC on its own
POWER_EVENTS = {
    0: 'on (from off)',
    1: 'on (from standby)',
    0x80: 'power-off requested',
    0x180: 'off',
    0x181: 'standby',
    0x300: 'power-on timed out',
    0x301: 'resume timed out',
    0x380: 'power-off failed',
}


def packets(buffer):
    """Yields (src, dst, protocol, payload) for each whole packet, consuming them."""
    while len(buffer) >= HEADER.size:
        word, src, dst, protocol, _ = HEADER.unpack_from(buffer)
        size = word & 0xFFFFFF
        valid = (word >> 24 == HEADER_MAGIC and HEADER.size <= size <= PACKET_MAX
                 and protocol != 0
                 and (src != 0 or dst != 0)
                 and all(n in (0, NODE_PC, NODE_CP) or (0xA000 <= n <= 0xAFFF and (n & 0xFF) == 0)
                         for n in (src, dst)))
        if not valid:
            # Lost framing (a partial packet from before this tool started): skip
            # to the next plausible header.
            pos = buffer.find(bytes([HEADER_MAGIC]), 4)
            del buffer[:pos - 3 if pos >= 4 else max(len(buffer) - 3, 1)]
            continue
        if len(buffer) < size:
            return
        payload = bytes(buffer[HEADER.size:size])
        del buffer[:size]
        yield src, dst, protocol, payload


def tty_text(payload):
    """The text of a TTY-layout payload, or None when it is malformed."""
    if len(payload) < TTY_DATA:
        return None
    length = struct.unpack_from('<I', payload, TTY_LEN)[0]
    if length > len(payload) - TTY_DATA:
        return None
    return payload[TTY_DATA:TTY_DATA + length]


def dcmp(dst, kind, code, body=b''):
    payload = struct.pack('<BBH', kind, code, 0) + body
    return HEADER.pack(HEADER_MAGIC << 24 | (HEADER.size + len(payload)), NODE_PC, dst,
                       PROTOCOL_DCMP, 0) + payload


def tty_input(dst, protocol, text):
    """TTY input: the output layout, with the text after the 0x1C bytes of fields."""
    payload = bytes(TTY_LEN) + struct.pack('<I', len(text)) + text
    return HEADER.pack(HEADER_MAGIC << 24 | (HEADER.size + len(payload)), NODE_PC, dst,
                       protocol, 0) + payload


def tsmp(kind, code, tag, data=b''):
    """A request to dfcpm's 0x2000 service: {u8 type, u8 code, u16 0, A, B, data}."""
    payload = struct.pack('<BBHII', kind, code, 0, tag, 0) + data
    return HEADER.pack(HEADER_MAGIC << 24 | (HEADER.size + len(payload)), NODE_PC, NODE_CP,
                       PROTOCOL_TSMP, 0) + payload


def png_bytes(width, height, stride, fourcc, data):
    """Encode an RGB PNG from a framebuffer in one of FB_FORMATS."""
    size, r, g, b = FB_FORMATS[fourcc]
    row = width * size
    pixels = b''.join(data[y * stride:y * stride + row] for y in range(height))
    rgb = bytearray(width * height * 3)
    if size == 4:
        rgb[0::3] = pixels[r::4]
        rgb[1::3] = pixels[g::4]
        rgb[2::3] = pixels[b::4]
    else:
        for i, (value,) in enumerate(struct.iter_unpack('<H', pixels)):
            rgb[i * 3] = (value >> 11) * 255 // 31
            rgb[i * 3 + 1] = (value >> 5 & 0x3F) * 255 // 63
            rgb[i * 3 + 2] = (value & 0x1F) * 255 // 31
    line = width * 3
    raw = b''.join(b'\0' + bytes(rgb[y * line:(y + 1) * line]) for y in range(height))

    def chunk(kind, body):
        return (struct.pack('>I', len(body)) + kind + body +
                struct.pack('>I', zlib.crc32(kind + body)))

    return (b'\x89PNG\r\n\x1a\n' +
            chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)) +
            chunk(b'IDAT', zlib.compress(raw, 6)) + chunk(b'IEND', b''))


def write_png(path, width, height, stride, fourcc, data):
    with open(path, 'wb') as out:
        out.write(png_bytes(width, height, stride, fourcc, data))


def power_code(text):
    try:
        return POWER_CODES[text]
    except KeyError:
        pass
    try:
        return int(text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f'{text!r} is neither a number nor one of {", ".join(POWER_CODES)}') from None


def power_name(code):
    names = [name for name, value in POWER_CODES.items() if value == code]
    return f'0x{code:x} ({names[0]})' if names else f'0x{code:x}'


def note(text):
    print(text, file=sys.stderr, flush=True)


class Steps:
    """Runs the --power, --state and --wait steps in order.

    A 4/2 is sent once only: first a 4/0, repeated each second, has to be
    answered, so dfcpm is known to be listening.  The answer to a request
    carries its A field back, which tells stale answers apart.
    """

    POLL = 0.25
    RETRY = 1.0
    FALLBACK_POWER = {
        POWER_CODES['off']: POWER_CODES['force-off'],
        POWER_CODES['reboot']: POWER_CODES['cycle'],
    }

    def __init__(self, steps, timeout, *, force_fallback=True, emit=note):
        self.steps = [('probe', None)] + list(steps)
        self.timeout = timeout
        self.force_fallback = force_fallback
        self.emit = emit
        self.write = None
        self.tag = 0x50570000       # 'PW'
        self.pending = None         # (tag, answer code, sent at)
        self.started = None         # when the current step began
        self.next_query = 0.0
        self.failed = False
        self.last_power = None      # last accepted power code
        self.fallback_used = False
        self.rejected_reason = None
        self._console_bufs = {}

    @property
    def finished(self):
        return self.failed or not self.steps

    def attach(self, write):
        # A step under way keeps its deadline: a wedged dfcpm times out every
        # write, and the link then drops and comes back without end.  Queries
        # go out again at once; a 4/2 in flight fails the run instead (lost()).
        self.write = write
        self.next_query = 0.0

    def lost(self):
        """The link dropped; True when that has to end the run."""
        if self.pending and self.pending[1] == 3:
            self.fail('the link dropped before dfcpm answered the power request')
        self.pending = None
        self.write = None
        return self.failed

    def fail(self, text):
        self.emit(f'power: {text}')
        self.failed = True

    def send(self, code, data, now):
        self.tag += 1
        self.pending = (self.tag, code + 1, now)
        self.write(tsmp(4, code, self.tag, data))

    def _fallback_code(self, step, arg):
        if step != 'wait' or self.fallback_used:
            return None
        if self.last_power == POWER_CODES['off'] and arg == 'off':
            return POWER_CODES['force-off']
        if self.last_power == POWER_CODES['reboot'] and arg in ('off', 'on'):
            return POWER_CODES['cycle']
        return None

    def _graceful_active(self):
        if self.finished or not self.steps or self.fallback_used:
            return False
        step, arg = self.steps[0]
        if step == 'power' and arg in self.FALLBACK_POWER:
            return True
        return self._fallback_code(step, arg) is not None

    def observe_rejection(self, reason):
        if self._graceful_active() and self.rejected_reason is None:
            self.rejected_reason = reason

    def observe_console(self, channel, text):
        """Watch KTTY/CP output for VitaOS rejecting a graceful suspend/shutdown."""
        if self.finished:
            return
        buf = self._console_bufs.get(channel, '') + text.decode('utf-8', 'replace')
        lines = buf.split('\n')
        tail = lines.pop()
        for raw in lines:
            line = raw.strip()
            if 'reject suspending' in line.lower():
                self.observe_rejection(line)
        if 'reject suspending' in tail.lower():
            self.observe_rejection(tail.strip())
            tail = ''
        elif len(tail) > 4096:
            tail = tail[-1024:]
        self._console_bufs[channel] = tail

    def _trigger_fallback(self, fallback, message):
        self.emit(f'power: {message}; falling back to {power_name(fallback)}')
        self.fallback_used = True
        self.rejected_reason = None
        self.pending = None
        self.started = None
        self.steps.insert(0, ('power', fallback))

    def tick(self, now):
        """Advance the current step; also called while detached, for its deadline."""
        if self.finished:
            return
        step, arg = self.steps[0]
        if step == 'wait' and self.rejected_reason is not None:
            reason = self.rejected_reason
            self.rejected_reason = None
            fallback = self._fallback_code(step, arg)
            if self.force_fallback and fallback is not None:
                self._trigger_fallback(fallback, f'{power_name(self.last_power)} rejected by VitaOS ({reason})')
                step, arg = self.steps[0]
            else:
                self.fail(f'{power_name(self.last_power)} rejected by VitaOS ({reason})')
                return
        if self.started is not None and now - self.started > self.timeout:
            fallback = self._fallback_code(step, arg)
            if self.force_fallback and fallback is not None:
                self._trigger_fallback(
                    fallback,
                    f'timed out after {self.timeout:g} s waiting for the Vita to be {arg}')
                step, arg = self.steps[0]
            else:
                what = {'probe': 'dfcpm to answer',
                        'power': lambda: f'the answer to {power_name(arg)}',
                        'state': 'the power state', 'lock-screen': 'the power state',
                        'wait': lambda: f'the Vita to be {arg}'}[step]
                what = what() if callable(what) else what
                self.fail(f'gave up after {self.timeout:g} s waiting for {what}')
                return
        if self.write is None:
            return
        if self.started is None:
            self.started = now
            self.next_query = now
            if step == 'power':
                self.rejected_reason = None
                self.send(2, struct.pack('<I', arg), now)
                return
        if step in ('probe', 'state', 'wait', 'lock-screen') and now >= self.next_query:
            if self.pending is None or now - self.pending[2] >= self.RETRY:
                self.send(0, b'', now)
                self.next_query = now + (self.POLL if step == 'wait' else self.RETRY)

    # -- dfcpm's power service ----------------------------------------------

    def answer(self, payload, now):
        if len(payload) < 0x10 or self.finished:
            return
        kind, code, _, tag, _ = struct.unpack_from('<BBHII', payload)
        if kind != 4 or self.pending is None or (tag, code) != self.pending[:2]:
            return
        value = struct.unpack_from('<I', payload, 0x0C)[0]
        if code == 1 and len(payload) >= 0x14:
            # 4/1 is {A, B, 0, value}
            value = struct.unpack_from('<I', payload, 0x10)[0]
        self.pending = None
        step, arg = self.steps[0]
        elapsed = now - self.started
        if step == 'power':
            text = POWER_STATUS.get(value, 'unknown status')
            self.emit(f'power: {power_name(arg)}: 0x{value:x} {text} after {elapsed:.1f} s')
            if value != 0:
                self.failed = True
                return
            self.last_power = arg
            if arg in self.FALLBACK_POWER:
                self.fallback_used = False
        elif step == 'wait':
            if value != WAIT_STATES[arg]:
                return
            self.emit(f'power: {arg} after {elapsed:.1f} s')
        elif step == 'state':
            self.emit(f'power: state {POWER_STATE.get(value, "0x%x" % value)}')
        elif step == 'lock-screen':
            # SDK psp2tm 3.60 uses the F0023 pulse for PowerOnAndGotoLockScreen.
            # Its reboot paths use 0x8001 first, with an off-state shortcut on normal reboot.
            boot = lock_screen_steps(arg, value)
            if not boot:
                self.emit('power: state on')
            self.steps[:1] = boot
            self.started = None
            self.tick(now)
            return
        elif step == 'probe':
            self.emit(f'power: dfcpm answers after {elapsed:.1f} s; state '
                      f'{POWER_STATE.get(value, "0x%x" % value)}')
        self.steps.pop(0)
        self.started = None
        self.tick(now)


class RetailSteps:
    """The --power, --state and --wait steps on a retail Vita, through retail-cp.

    A power word goes out as TTYP7 input once DfMgr has the channel open; it has no answer
    (retail-cp prints the result on the kernel console).  The power state is whether the
    Vita's debug port is attached.
    """

    def __init__(self, steps, timeout, *, emit=note):
        self.steps = list(steps)
        self.timeout = timeout
        self.emit = emit
        self.write = None
        self.ready = False          # TTYP7 open
        self.sent = None            # the last power word, until the Vita leaves USB
        self.sent_at = 0.0
        self.started = None
        self.failed = False

    @property
    def finished(self):
        return self.failed or not self.steps

    def attach(self, write):
        self.write = write
        self.ready = False

    def lost(self):
        self.write = None
        self.ready = False
        self.sent = None
        # The Vita left USB: that is the "off" a --wait off is after, however soon it is back.
        if self.steps and self.steps[0] == ('wait', 'off'):
            self.emit(f'power: off after {time.monotonic() - (self.started or time.monotonic()):.1f} s')
            self.steps.pop(0)
            self.started = None
        return False

    def tty_open(self):
        self.ready = True
        # ttyp flushes a port's input when DfMgr closes it (a 0/1 from a reconnect during
        # boot): a word sent before that never reached retail-cp, so it goes again.
        if self.sent and self.steps and self.steps[0] == ('wait', 'off'):
            self.resend(time.monotonic(), 'TTYP7 reopened')

    def resend(self, now, why):
        self.write(tty_input(NODE_VITA_USB, RETAIL_POWER_TTY, self.sent.encode() + b'\n'))
        self.sent_at = now
        self.emit(f'power: {self.sent} sent again ({why})')

    def answer(self, payload, now):
        pass

    def observe_console(self, channel, text):
        pass

    def observe_rejection(self, reason):
        pass

    def fail(self, text):
        self.emit(f'power: {text}')
        self.failed = True

    def tick(self, now):
        while not self.finished:
            step, arg = self.steps[0]
            if self.started is None:
                self.started = now
            elapsed = now - self.started
            if step == 'power':
                if arg not in RETAIL_POWER:
                    self.fail(f'{power_name(arg)} has no retail equivalent '
                              f'(retail: {", ".join(RETAIL_POWER.values())})')
                    return
                if not self.ready:
                    break
                self.write(tty_input(NODE_VITA_USB, RETAIL_POWER_TTY,
                                     RETAIL_POWER[arg].encode() + b'\n'))
                self.sent = RETAIL_POWER[arg]
                self.sent_at = now
                self.emit(f'power: {RETAIL_POWER[arg]} sent to retail-cp after {elapsed:.1f} s')
            elif step == 'state':
                self.emit(f'power: state {"on" if self.write else "off (not on USB)"}')
            elif step == 'wait':
                if arg == 'standby':
                    self.fail('retail cannot tell standby from off')
                    return
                if (arg == 'on') != (self.write is not None and self.ready):
                    # Input that reaches TTYP7 before retail-cp's reader has tty7: open (a
                    # boot still starting the plugin) is lost: repeat the word until the
                    # Vita leaves USB. reset acts at once; a second off or reboot is idle.
                    if arg == 'off' and self.sent and self.ready and now - self.sent_at >= 5.0:
                        self.resend(now, f'no change in {now - self.sent_at:.0f} s')
                    break
                self.emit(f'power: {arg} after {elapsed:.1f} s')
            self.steps.pop(0)
            self.started = None
        if not self.finished and now - self.started > self.timeout:
            step, arg = self.steps[0]
            what = {'power': 'TTYP7 to open', 'wait': f'the Vita to be {arg}'}.get(step, step)
            self.fail(f'gave up after {self.timeout:g} s waiting for {what}')


class Console:
    def __init__(self, write, out, log, raw, quiet_cp, power=None):
        self.write = write
        self.out, self.log, self.raw = out, log, raw
        self.quiet_cp = quiet_cp
        self.power = power
        self.reopen = False
        self.disconnecting = set()  # retail: units answered a suspend or shutdown status
        self.replayed = True        # retail: DfMgr answered the last 0/0 with its 2/1s
        self.connect_at = 0.0
        self.connected = set()
        self.opened = set()
        self.buffer = bytearray()
        self.line_start = {}

    def emit(self, channel, text):
        # One prefix per line and channel, so interleaved channels stay readable.
        shown = bytearray()
        for byte in text:
            if self.line_start.get(channel, True):
                shown += f'[{channel}] '.encode()
            shown.append(byte)
            self.line_start[channel] = byte == 0x0A
        self.out.write(shown.decode('utf-8', 'replace'))
        self.out.flush()
        if self.log:
            self.log.write(shown)
            self.log.flush()

    def feed(self, data):
        if self.raw:
            self.raw.write(data)
            self.raw.flush()
        self.buffer += data
        for src, dst, protocol, payload in packets(self.buffer):
            if protocol == PROTOCOL_DCMP:
                self.dcmp(src, payload)
            elif protocol == PROTOCOL_TSMP and src == NODE_CP and self.power:
                self.power.answer(payload, time.monotonic())
            elif protocol == PROTOCOL_CP_CONSOLE:
                text = tty_text(payload)
                if text:
                    if self.power:
                        self.power.observe_console('CP', text)
                    if not self.quiet_cp:
                        self.emit('CP', text)
            elif protocol & 0xFFFF0000 == TTY_FAMILY:
                text = tty_text(payload)
                if text:
                    self.emit(f'TTY{protocol & 0xFFFF:x}', text)
            elif protocol & 0xFFFFFFFC == KERNEL_TTY:
                text = tty_text(payload)
                if text:
                    channel = f'KTTY{protocol & 3}'
                    if self.power:
                        self.power.observe_console(channel, text)
                    self.emit(channel, text)

    def connect(self, now):
        """Retail: connect DfMgr, again every 3 s until it replays its protocols.

        A 0/0 that reaches DfMgr while it still sends the backlog of a link nobody read
        is lost (no "USB: connected", no replay), and DfMgr then waits for another; the
        backlog's own 2/1s do not count (see dcmp).
        """
        if self.replayed and self.connect_at:
            return
        if self.connect_at and now - self.connect_at < 3.0:
            return
        # Disconnect first, as Target Manager does, so the 0/0 starts a fresh connection.
        self.replayed = False
        self.connect_at = now
        self.write(dcmp(NODE_VITA_USB, 0, 1))
        self.write(dcmp(NODE_VITA_USB, 0, 0))

    def dcmp(self, src, payload):
        if len(payload) < 4:
            return
        kind, code = payload[0], payload[1]
        if (kind, code) == (2, 4) and src == NODE_CP and len(payload) >= 6:
            # dfcpm's own power event
            value = struct.unpack_from('<H', payload, 4)[0]
            subject, state = payload[4], payload[5]
            unit = payload[7] if len(payload) >= 8 else 0
            if (subject, state) == (0x0E, 1):
                # DfMgr's resume sysevent 0x100000: the disconnect is over, and its 0x100002
                # handler waits (100 tries) for every unit it had to connect again. The 0/0
                # also makes it replay its 2/1s, which reopens the TTY channels below.
                self.connected.discard(NODE_VITA_SDIO)
                self.opened.clear()
                self.write(dcmp(NODE_VITA_SDIO, 0, 0))
            elif subject in (0x8E, 0x8F) and state == 0:
                # A suspend (0x8E) or shutdown (0x8F) status, forwarded with the CP target in
                # byte 7 (0 for 0x101, 1 for 0x102). DfMgr's sysevent 0x401 sends one and its
                # 0x402 answers busy until the PC disconnects; SDfMgr's suspend callback sends
                # one per call and spins until its own connection is disconnected
                # (deci4p_sdfmgr.c SDfMgrSuspendCallback). Target Manager's temporary
                # disconnect answers each: the PC-only 0/6 has dfcpm send that target 0/1
                # (0/3 for 0x8F). Unanswered, the Vita never reaches standby or off.
                kind = 1 if subject == 0x8E else 3
                self.write(dcmp(NODE_VITA_SDIO, 0, 6, struct.pack('<BBH', kind, unit, 0)))
                self.emit('POWER', f'status (0x{value:x}) unit {unit}: answered 0/6 kind {kind}\n'.encode())
                return
            if subject == 0x80 and state == 3 and self.power:
                self.power.observe_rejection('CP reported power-off failed (0x380)')
            self.emit('POWER', f'{POWER_EVENTS.get(value, "status")} (0x{value:x})\n'.encode())
            return
        if (kind, code) == (2, 4) and self.reopen and len(payload) >= 8:
            # Retail: DfMgr's own statuses, with no CP to answer them. Answer as Target
            # Manager does on the Vita's USB link (as deci4p_host.py does): a suspend (0x8E)
            # or shutdown (0x8F) waits in DfMgr's sysevent 0x402 for the PC's 0/1 or 0/3,
            # and after a resume (0x0E/1) or a fresh start (0x0F/1) it waits for a 0/0.
            subject, state, _, unit = payload[4:8]
            if (subject, state) in ((0x0F, 1), (0x0E, 1)):
                # Sent once per DfMgr unit: answer only the first. A second 0/0 while DfMgr
                # replays leaves it "connecting" for good, deaf to the next client's 0/0.
                now = time.monotonic()
                self.disconnecting.clear()
                if self.replayed or now - self.connect_at >= 3.0:
                    self.opened.clear()
                    self.replayed = False
                    self.connect_at = now
                    self.write(dcmp(src, 0, 0))
            elif subject in (0x8E, 0x8F) and state == 0 and unit not in self.disconnecting:
                self.disconnecting.add(unit)
                self.write(dcmp(src, 0, 1 if subject == 0x8E else 3))
                self.emit('POWER', f'{"suspend" if subject == 0x8E else "shutdown"} '
                                   f'(0x{subject:x}) unit {unit}: disconnected\n'.encode())
            return
        if (kind, code) != (2, 1) or len(payload) < 0x15:
            return
        protocol = struct.unpack_from('<I', payload, 4)[0]
        status = payload[0x14]
        # Retail: only the power TTY counts as the replay. A client that left mid-replay
        # leaves the rest of it queued, and those 2/1s arrive before (and hide the loss of)
        # this client's 0/0; DfMgr replays the TTY entries first.
        if not self.reopen or protocol == RETAIL_POWER_TTY:
            self.replayed = True
        # A Vita's DECI4p manager announcing itself: connect to it, which makes it
        # replay a 2/1 for every protocol it has registered.
        if src >= NODE_VITA_SDIO and src not in self.connected:
            self.connected.add(src)
            self.write(dcmp(src, 0, 0))
        # A registered TTY channel not yet open: open it. Retail's DfMgr keeps an entry's open
        # bit across this link's 0/1 and a lost transport, while its client waits for a new
        # 0/4: there, open every TTY channel announced.
        if (protocol & 0xFFFF0000 == TTY_FAMILY and protocol != PROTOCOL_CP_CONSOLE
                and status & 1 and (self.reopen or not status & 2)
                and (src, protocol) not in self.opened):
            self.opened.add((src, protocol))
            self.write(dcmp(src, 0, 4, struct.pack('<I', protocol)))
            if protocol == RETAIL_POWER_TTY and isinstance(self.power, RetailSteps):
                self.power.tty_open()


class LinkLost(Exception):
    pass


class UsbLink:
    """The DevKit's mini-USB port: the CP board's 054C:0432 gadget."""

    def __init__(self, vendor, product, *, device=None, drain=False):
        import usb.core
        import usb.util
        from host_compat import usb_find

        self.usb = usb
        self.product = product
        self.device = device if device is not None else usb_find(idVendor=vendor, idProduct=product)
        self.ok = self.device is not None
        if not self.ok:
            return
        # A SET_CONFIGURATION resets the endpoints: retail's dbgusb then never sees the
        # OUT transfers that follow. Only configure a device that is not configured yet.
        try:
            try:
                configuration = self.device.get_active_configuration()
            except usb.core.USBError:
                self.device.set_configuration()
                configuration = self.device.get_active_configuration()
            # DECI4p is the vendor interface: on retail other plugins' USB functions can share the
            # device ahead of it (udcd_uvc's video interfaces), and their kernel drivers stay bound.
            interface = (usb.util.find_descriptor(configuration, bInterfaceClass=0xff) or
                         configuration[(0, 0)])
            try:
                if self.device.is_kernel_driver_active(interface.bInterfaceNumber):
                    self.device.detach_kernel_driver(interface.bInterfaceNumber)
            except (NotImplementedError, usb.core.USBError):
                pass
            usb.util.claim_interface(self.device, interface)
        except usb.core.USBError as error:
            with suppress(Exception):
                usb.util.dispose_resources(self.device)
            raise UsbAccessError(
                getattr(error, 'errno', None) or errno.EIO,
                format_usb_error(vendor, product, error),
            ) from None

        def endpoint(direction):
            return usb.util.find_descriptor(interface, custom_match=lambda e: (
                usb.util.endpoint_direction(e.bEndpointAddress) == direction and
                usb.util.endpoint_type(e.bmAttributes) == usb.util.ENDPOINT_TYPE_BULK))

        self.reader = endpoint(usb.util.ENDPOINT_IN)
        self.writer = endpoint(usb.util.ENDPOINT_OUT)
        self.packet = self.reader.wMaxPacketSize
        self.read_size = VITA_USB_READ_SIZE if product == RETAIL_PRODUCT else self.packet
        self.drained_bytes = drain_usb_in(self.device, self.reader, self.read_size) if drain else 0
        self._async_reader = AsyncUsbBulkInReader.create(
            self.device, self.reader, self.read_size,
            num_transfers=2 if product == RETAIL_PRODUCT else 1,
        )
        self.name = (f'{vendor:04x}:{product:04x} on bus {self.device.bus} address '
                     f'{self.device.address}')
        # The IN endpoint is read all the time, as Target Manager does: the Vita's dbgusb
        # takes no OUT transfer while an IN transfer of its own waits for the PC.
        self.received = queue.Queue()
        self.cp_buffer = bytearray()
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.read_endpoint, daemon=True)
        self.thread.start()

    def read_endpoint(self):
        if self._async_reader is not None:
            try:
                self._async_reader.run(self.received.put, self.stopping)
            except self.usb.core.USBError as error:
                self.received.put(error)
            return
        # Fallback for mocked devices or non-libusb1 backends.
        while not self.stopping.is_set():
            try:
                data = self.reader.read(self.read_size, timeout=250)
            except self.usb.core.USBTimeoutError:
                continue
            except self.usb.core.USBError as error:
                self.received.put(error)
                return
            if data:
                self.received.put(bytes(data))

    def read(self, timeout):
        try:
            data = self.received.get(timeout=timeout)
        except queue.Empty:
            return b''
        if isinstance(data, Exception):
            raise LinkLost(data)
        return data

    def write(self, data):
        try:
            self.writer.write(data, timeout=1000)
            if self.product == RETAIL_PRODUCT and data and len(data) % self.writer.wMaxPacketSize == 0:
                self.writer.write(b'', timeout=1000)
        except self.usb.core.USBError as error:
            raise LinkLost(error) from None

    def close(self):
        self.stopping.set()
        if self._async_reader is not None:
            self._async_reader.cancel()
        self.thread.join(2)
        self.usb.util.dispose_resources(self.device)



def cp_replies(protocol, request, timeout=5.0, *, on_packet=None, link=None):
    """Send a CP request and yield frames from that protocol until the caller closes the iterator."""
    size = HEADER.size + len(request)
    if size > PACKET_MAX:
        raise ValueError(f'CP packet of {size} bytes is too large')
    owns_link = link is None
    if owns_link:
        link = UsbLink(USB_VENDOR, USB_PRODUCT)
    if not link.ok:
        raise OSError('The DevKit CP USB cable is missing')
    try:
        link.write(HEADER.pack(HEADER_MAGIC << 24 | size, NODE_PC, NODE_CP, protocol, 0) + request)
        if on_packet is not None:
            on_packet(True, size)
        buffer = link.cp_buffer
        deadline = time.monotonic() + timeout
        while True:
            for src, _, received, reply in packets(buffer):
                if on_packet is not None:
                    on_packet(False, HEADER.size + len(reply))
                if src == NODE_CP and received == protocol:
                    yield reply
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            buffer.extend(link.read(remaining))
        raise TimeoutError(f'CP did not reply on protocol {protocol:#x}')
    finally:
        if owns_link:
            link.close()


def cp_exchange(protocol, request, expected, timeout=5.0, *, on_packet=None, link=None):
    """Return a matching CP reply. An existing link may be reused by sequential requests."""
    replies = cp_replies(protocol, request, timeout, on_packet=on_packet, link=link)
    try:
        for reply in replies:
            if len(reply) >= len(expected) + 4 and reply.startswith(expected):
                return reply
    finally:
        replies.close()


def step(kind, parse=None):
    """An argparse type that tags a value with its step kind, so all steps keep their order."""
    def convert(text):
        return (kind, parse(text) if parse else text)
    return convert


def power_step(text):
    if text in LOCK_SCREEN_OPERATIONS:
        return 'lock-screen', text
    return 'power', power_code(text)


def wait_state(text):
    if text not in WAIT_STATES:
        raise argparse.ArgumentTypeError(f'expected one of {", ".join(WAIT_STATES)}')
    return text


class StateStep(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        steps = getattr(namespace, self.dest) or []
        steps.append(('state', None))
        setattr(namespace, self.dest, steps)


def _validate_control_steps(raw_steps, *, retail=False):
    if not isinstance(raw_steps, list) or not raw_steps:
        raise ValueError('expected a non-empty list of power steps')
    parsed = []
    for item in raw_steps:
        if not isinstance(item, list) or len(item) != 2:
            raise ValueError(f'malformed step: {item!r}')
        kind, arg = item
        if kind == 'power':
            if not isinstance(arg, int) or isinstance(arg, bool) or not 0 <= arg <= 0xffffffff:
                raise ValueError(f'invalid power code: {arg!r}')
        elif kind == 'state':
            if arg is not None:
                raise ValueError(f'invalid state step arg: {arg!r}')
        elif kind == 'wait':
            if arg not in WAIT_STATES:
                raise ValueError(f'invalid wait state: {arg!r}')
        elif kind == 'lock-screen':
            if retail:
                raise ValueError('SDK lock-screen operations require a DevKit CP')
            if arg not in LOCK_SCREEN_OPERATIONS:
                raise ValueError(f'invalid lock-screen operation: {arg!r}')
        else:
            raise ValueError(f'unknown step kind: {kind!r}')
        parsed.append((kind, arg))
    return parsed


class ControlServer:
    """Serve --power/--state/--wait clients over a local socket while console owns USB."""

    def __init__(self, path, *, retail=False, mode=None):
        self.path = Path(path)
        self.retail = retail
        with suppress(FileNotFoundError):
            os.unlink(self.path)
        self.listener = local_socket()
        self.listener.bind(str(self.path))
        apply_socket_mode(self.path, mode)
        self.listener.listen(8)
        self.listener.setblocking(False)
        self.pending = {}           # sock -> bytearray
        self.queue = []             # [(sock, steps, timeout, force_fallback)]
        self.active_sock = None
        self.active_power = None

    def _send_json(self, sock, obj):
        try:
            sock.sendall((json.dumps(obj, separators=(',', ':')) + '\n').encode('utf-8'))
            return True
        except OSError:
            return False

    def _drop_client(self, sock):
        self.pending.pop(sock, None)
        with suppress(OSError):
            sock.close()

    def _accept_clients(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except BlockingIOError:
                return
            except OSError:
                return
            client.settimeout(2.0)
            self.pending[client] = bytearray()

    def _read_pending(self):
        if not self.pending:
            return
        readable = select.select(list(self.pending), [], [], 0)[0]
        for client in readable:
            buf = self.pending.get(client)
            if buf is None:
                continue
            try:
                chunk = client.recv(4096)
            except OSError:
                self._drop_client(client)
                continue
            if not chunk:
                self._drop_client(client)
                continue
            buf.extend(chunk)
            if b'\n' not in buf:
                if len(buf) > 16384:
                    self._send_json(client, {'note': 'power: request too large', 'done': True, 'ok': False})
                    self._drop_client(client)
                continue
            line, _ = bytes(buf).split(b'\n', 1)
            self.pending.pop(client, None)
            try:
                req = json.loads(line.decode('utf-8'))
                if not isinstance(req, dict):
                    raise ValueError('expected JSON object')
                steps = _validate_control_steps(req.get('steps'), retail=self.retail)
                timeout = float(req.get('timeout', 30.0))
                if not (timeout > 0 and timeout < 1e7):
                    raise ValueError('timeout must be positive')
                force_fallback = bool(req.get('force_fallback', True))
            except (ValueError, TypeError, UnicodeDecodeError) as error:
                self._send_json(client, {'note': f'power: invalid request: {error}', 'done': True, 'ok': False})
                with suppress(OSError):
                    client.close()
                continue
            self.queue.append((client, steps, timeout, force_fallback))

    def _finish_active(self, console, *, ok):
        if self.active_sock is not None:
            self._send_json(self.active_sock, {'done': True, 'ok': bool(ok)})
            with suppress(OSError):
                self.active_sock.close()
        if console is not None and console.power is self.active_power:
            console.power = None
        self.active_sock = None
        self.active_power = None

    def _start_next(self, console, link_write, now):
        if self.active_power is not None or not self.queue:
            return
        if console is not None and console.power is not None and not console.power.finished:
            return
        client, steps, timeout, force_fallback = self.queue.pop(0)

        def emit(text):
            note(text)
            self._send_json(client, {'note': text})

        power = (RetailSteps(steps, timeout, emit=emit) if self.retail
                 else Steps(steps, timeout, force_fallback=force_fallback, emit=emit))
        if link_write is not None:
            power.attach(link_write)
            if self.retail and console is not None and (NODE_VITA_USB, RETAIL_POWER_TTY) in console.opened:
                power.tty_open()
        self.active_sock = client
        self.active_power = power
        if console is not None:
            console.power = power
        power.tick(now)

    def on_link_attached(self, console, link_write):
        if self.active_power is not None:
            self.active_power.attach(link_write)
            console.power = self.active_power

    def on_link_lost(self, console):
        if self.active_power is not None and self.active_power.lost():
            self._finish_active(console, ok=False)

    def poll(self, now, console=None, link_write=None):
        self._accept_clients()
        self._read_pending()
        # Drop active request cleanly if the client disconnected early.
        if self.active_sock is not None:
            if select.select([self.active_sock], [], [], 0)[0]:
                try:
                    data = self.active_sock.recv(1)
                except OSError:
                    data = b''
                if not data:
                    if console is not None and console.power is self.active_power:
                        console.power = None
                    with suppress(OSError):
                        self.active_sock.close()
                    self.active_sock = None
                    self.active_power = None
        self._start_next(console, link_write, now)
        if self.active_power is not None:
            self.active_power.tick(now)
            if self.active_power.finished:
                self._finish_active(console, ok=not self.active_power.failed)
                self._start_next(console, link_write, now)

    def close(self):
        with suppress(OSError):
            self.listener.close()
        for client in list(self.pending):
            self._drop_client(client)
        for client, *_ in self.queue:
            self._send_json(client, {'note': 'power: console control daemon stopped', 'done': True, 'ok': False})
            with suppress(OSError):
                client.close()
        self.queue.clear()
        if self.active_sock is not None:
            self._send_json(self.active_sock, {'note': 'power: console control daemon stopped', 'done': True, 'ok': False})
            with suppress(OSError):
                self.active_sock.close()
            self.active_sock = None
            self.active_power = None
        with suppress(FileNotFoundError, OSError):
            os.unlink(self.path)


def run_via_control_socket(path, steps, timeout, *, force_fallback=True, retail=False):
    """Execute power/state/wait steps via an already-running devkit_console.py --control daemon."""
    try:
        sock = local_socket()
        sock.settimeout(max(5.0, timeout + 5.0))
        sock.connect(str(path))
    except OSError as error:
        note(f'power: cannot connect to CP control socket {path}: {error}')
        return 1
    payload = json.dumps({
        'steps': [[kind, arg] for kind, arg in steps],
        'timeout': timeout,
        'force_fallback': force_fallback,
        'retail': retail,
    }, separators=(',', ':')).encode('utf-8') + b'\n'
    try:
        with sock:
            sock.sendall(payload)
            sock.settimeout(None)
            with sock.makefile('r', encoding='utf-8') as stream:
                for line in stream:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    if 'note' in msg:
                        note(msg['note'])
                    if msg.get('done'):
                        return 0 if msg.get('ok') else 1
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError) as error:
        note(f'power: CP control socket {path}: {error}')
        return 1
    note(f'power: CP control daemon closed {path} before finishing')
    return 1


def _stop_on_sigterm(_signum, _frame):
    raise KeyboardInterrupt


def drain(console, link):
    """Retail: read until DfMgr goes quiet before leaving.

    A client that leaves mid-replay leaves the rest of it queued for the next one, and that
    client's replay then has no TTY entries: TTYP7 never opens and its power word never goes.
    """
    end = time.monotonic() + 3.0
    try:
        while time.monotonic() < end and (data := link.read(0.5)):
            console.feed(data)
    except LinkLost:
        pass


def normalize_power_steps(steps, *, retail=False, follow=False, no_wait=False):
    """Append ('wait', 'off') after a trailing DevKit --power off so force-off fallback runs."""
    items = list(steps or ())
    if (not retail and not follow and not no_wait
            and items and items[-1] == ('power', POWER_CODES['off'])):
        items.append(('wait', 'off'))
    return items


def main():
    parser = argparse.ArgumentParser(
        description=__doc__.split('\n\n')[0],
        epilog='Power codes: ' + ', '.join(f'{name} (0x{code:x})' for name, code in POWER_CODES.items())
        + '. SDK lock-screen operations: ' + ', '.join(LOCK_SCREEN_OPERATIONS))
    parser.add_argument('--log', type=argparse.FileType('wb'),
                        help='write the text here too; an existing file is wiped')
    parser.add_argument('--raw', type=argparse.FileType('ab'),
                        help='append the raw DECI4p byte stream here')
    parser.add_argument('--no-cp', action='store_true',
                        help='hide the CP console (the CP\'s own log and the Vita\'s UART1)')
    parser.add_argument('--retail', action='store_true',
                        help="a retail Vita with retail-cp (retail-cp/): its own 054C:04CD port, "
                             'power through retail-cp')
    parser.add_argument('--vid', type=lambda t: int(t, 0), default=USB_VENDOR)
    parser.add_argument('--pid', type=lambda t: int(t, 0))
    parser.add_argument('--control', type=Path, metavar='SOCKET',
                        help='listen on this local socket for power/state/wait requests while '
                             'holding the console USB link (implies --follow)')
    parser.add_argument('--control-mode', metavar='OCTAL',
                        help='optional POSIX permission mode for --control socket (e.g. 0660)')
    parser.add_argument('--socket', type=Path, metavar='SOCKET',
                        help='send --power/--state/--wait steps through a running '
                             'devkit_console.py --control socket instead of opening USB')
    parser.add_argument('--power', dest='steps', action='append', metavar='CODE',
                        type=power_step,
                        help='send a CP power request or run an SDK lock-screen operation '
                             '(repeatable; codes below)')
    parser.add_argument('--state', dest='steps', action=StateStep, nargs=0,
                        help='print the power state dfcpm reports')
    parser.add_argument('--wait', dest='steps', action='append', metavar='STATE',
                        type=step('wait', wait_state),
                        help='poll the power state until it is on, off or standby')
    parser.add_argument('--timeout', type=float, default=30.0, metavar='SECONDS',
                        help='give up on a step after this long without progress (default 30)')
    parser.add_argument('--no-wait', action='store_true',
                        help='do not implicitly wait for state off (with force-off fallback) after --power off')
    parser.add_argument('--no-force-fallback', action='store_true',
                        help='do not fall back from off/reboot to force-off/cycle when VitaOS '
                             'rejects suspending or the wait times out')
    parser.add_argument('--follow', action='store_true',
                        help='after the steps, keep printing the console')
    args = parser.parse_args()
    if args.retail and any(kind == 'lock-screen' for kind, _ in (args.steps or ())):
        parser.error('SDK lock-screen operations require a DevKit CP')
    if args.control and args.socket:
        parser.error('--control and --socket cannot be used together')
    if args.control_mode is not None and not args.control:
        parser.error('--control-mode requires --control')
    control_mode = None
    if args.control_mode is not None:
        try:
            control_mode = parse_octal_mode(args.control_mode)
        except ValueError as error:
            parser.error(f'--control-mode: {error}')
    steps = normalize_power_steps(args.steps, retail=args.retail, follow=args.follow, no_wait=args.no_wait)
    if args.socket:
        if not steps:
            parser.error('--socket requires --power, --state, or --wait')
        if args.follow:
            parser.error('--socket cannot be combined with --follow')
        return run_via_control_socket(
            args.socket, steps, args.timeout,
            force_fallback=not args.no_force_fallback, retail=args.retail,
        )

    try:
        import usb.core  # noqa: F401
    except ImportError:
        sys.exit('pyusb is missing: apt install python3-usb, or pip install pyusb')

    if args.pid is None:
        args.pid = RETAIL_PRODUCT if args.retail else USB_PRODUCT
    if args.control:
        args.follow = True
        signal.signal(signal.SIGTERM, _stop_on_sigterm)
    power = (RetailSteps(steps, args.timeout) if args.retail
             else Steps(steps, args.timeout, force_fallback=not args.no_force_fallback)) if steps else None
    control = ControlServer(args.control, retail=args.retail, mode=control_mode) if args.control else None
    announced = False
    try:
        while True:
            try:
                link = UsbLink(args.vid, args.pid)
                if not link.ok:
                    now = time.monotonic()
                    if power:
                        power.tick(now)
                        if power.finished and not args.follow:
                            return 1 if power.failed else 0
                    if control:
                        control.poll(now)
                    if not announced:
                        note(f'waiting for {args.vid:04x}:{args.pid:04x} '
                             f'({"the Vita" if args.retail else "the DevKit"}\'s {"debug" if args.retail else "mini-USB"} port)')
                        announced = True
                    time.sleep(0.05 if control else 1.0)
                    continue
            except UsbAccessError as error:
                note(f'usb: {error.strerror or error}')
                return 1
            except KeyboardInterrupt:
                return 130
            note(f'attached to {link.name}')
            console = Console(link.write, sys.stdout, args.log, args.raw, args.no_cp, power)
            if power:
                power.attach(link.write)
            if control:
                control.on_link_attached(console, link.write)
            console.reopen = args.retail
            try:
                if args.retail:
                    # No CP connects DfMgr here: the host does, and DfMgr replays a 2/1 for every
                    # protocol, which opens the TTY channels.
                    console.connected.add(NODE_VITA_USB)
                while True:
                    now = time.monotonic()
                    if args.retail:
                        console.connect(now)
                    if power:
                        power.tick(now)
                        if power.finished:
                            if not args.follow:
                                if args.retail:
                                    drain(console, link)
                                # Stop the IN reader before leaving: libusb torn down under a read
                                # in flight asserts (refcnt) and prints after the result line.
                                link.close()
                                return 1 if power.failed else 0
                            if console.power is power:
                                console.power = None
                            power = None
                    if control:
                        control.poll(now, console, link.write)
                    active = (power is not None and not power.finished) or (control is not None and control.active_power is not None)
                    poll_timeout = 0.05 if control else (0.1 if active else 0.5)
                    console.feed(link.read(poll_timeout))
            except LinkLost as error:
                # Unplugged or the CP rebooted: wait for it to come back.
                note(f'\nlink: {error}')
                if power and power.lost():
                    link.close()
                    return 1
                if control:
                    control.on_link_lost(console)
                note('waiting to reattach')
                announced = False
                link.close()
                time.sleep(1)
            except KeyboardInterrupt:
                link.close()
                return 130
    finally:
        if control:
            control.close()


if __name__ == '__main__':
    sys.exit(main())
