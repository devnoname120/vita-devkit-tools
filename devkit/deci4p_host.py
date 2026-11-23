#!/usr/bin/env python3
"""Stand-in for the PC's Target Manager on a DevKit's DECI4p links (HLE).

A DevKit PC runs Target Manager, which speaks DECI4p to the Vita.  Neither the
PC nor its software is in the firmware dump, so this tool plays that part.  It
answers the DECI4p connection manager (DCMP), serves host0: through DRFP, the
remote file protocol, presses buttons, moves the sticks and places touch
contacts through CTRLP, the controller protocol, which the Vita's own
deci4p_ctrlp module feeds into SceCtrl and SceTouch, and with --launch starts an
application through LOADP, the process loader, as psp2run does.

With --control it also listens on a second Unix socket for one-line input
commands, "launch host0:/app/eboot.bin" among them; devkit/psp2_input.py is the
client.

There are three ways to reach the Vita.  With --usb it drives the Vita's own USB
port (the UDC port, 054C:04CD) through this machine's USB stack with libusb, as
a PC does.  With --cp-usb it uses the DevKit's mini-USB 054C:0432 and addresses the Vita's
debug-SDIO node 0xA000 through the CP board. Only protocols registered on
that SDIO unit respond; VitaOS VCP on the tested 3.65 DevKit uses USB unit 1.
With --socket it listens on a Unix socket for the raw DECI4p byte stream of an
emulated Vita instead, which an emulator connects to as a socket chardev, for
example QEMU's -chardev socket,id=usb-host,path=SOCKET,reconnect-ms=100.  A
link that closes, as on an emulated reset, is accepted again. --network
connects to an SDK TCP host and opens a DevKit unit over that connection.

It writes deci4p.log, a decoded record of every packet, to --log-dir,
and tty.log (named after --log-name: deci4p-cp.log gives tty-cp.log), the text of
the Vita's TTYP console ports.
"""

import argparse
from collections import deque
from contextlib import closing, nullcontext, suppress
from dataclasses import dataclass
import errno
from itertools import chain
import json
import math
import os
import re
import select
import signal
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Optional
from xml.etree.ElementTree import ParseError

from app_data import DEVICE_READY, MOUNT as RDRFP_MOUNT, PASSCODE_OFFSET, RDRFP, device_ready
from dbgp import (APPLICATION_CONTROL, COREDUMP_CANCEL, COREDUMP_CANCELLED, COREDUMP_PROGRESS,
                  PROCESS_SUSPENDED, REPLY as DBGP_REPLY, REQUEST as DBGP_REQUEST,
                  SYSTEM as DBGP_SYSTEM, core_dump_arguments, core_dump_notice, lifecycle_notice)
from console_output import channel as console_stream, match_text
from console_processes import ConsoleProcesses
from deci4p_client import EVENT_CHANNELS, EVENT_SCHEMA_CACHE_LIMIT, PA_EVENTS
from deci4p_wire import (CTRLP_BT_LINK_KEY_OFFSET, HEADER, HEADER_MAGIC, PACKET_MAX, contains_controller_link_key,
                         encode_packet)
from error_names import describe, name as error_name
from event_host import HostFileEvents
from host_compat import (AsyncUsbBulkInReader, UsbAccessError, VITA_USB_READ_SIZE, apply_socket_mode,
                         drain_usb_in, format_usb_error, local_socket, parse_octal_mode, pread, pwrite)
from pamp_wire import PROTOCOL as PROTOCOL_PAMP, trace_notice, unpack_packet as unpack_pamp_packet
from process_snapshot import PROCESS_LIST_REQUEST, parse_processes
from title_lifecycle import (INSTALLED_APP_OPCODES, LIVE_AREA, MODULE_COMMANDS, SAVE_DATA, TITLE_ID, TOOLS,
                             TitleOperations, loadp_is_title, module_notice, process_load_info, process_notice,
                             request_payload, validate_load_thread_overrides)
from tm_network import (MANAGEMENT_NODE, NetworkLink, PORT as NETWORK_PORT, POWER_COMPLETE, POWER_STARTED,
                        SYSTEM_ERROR_NOTICE, TSMP, custom_protocol_callback, power_notification,
                        system_error_notification)
from tm_targets import TargetRegistry
from tmcp_host_exec import PROTOCOL_TMCP, TmcpServer

NODE_PC = 0x4000
NODE_CP = 0x6000
CONNECT_RETRY = 5.0          # seconds without any answer from DfMgr before connecting again
NODE_VITA_SDIO = 0xA000
NODE_VITA_USB = 0xA100

PROTOCOL_DCMP = 0x00000100
PROTOCOL_DRFP = 0x00011100
EVENT_QUEUE_LIMIT = 1 << 20


# The TTYP7 words retail-cp acts on (see the "power" control command): power states, the QA
# flag unlock, and reports.
POWER_WORDS = ('reset', 'reboot', 'off', 'suspend', 'wake', 'qaf', 'scratch', 'threads', 'memory', 'debugmem',
               'uninstall')

def plausible_deci4p_header(word, src, dst, protocol, _reserved=0):
    """True when a 16-byte DECI4p header has plausible framing, node, and protocol fields."""
    size = word & 0xFFFFFF
    if word >> 24 != HEADER_MAGIC or not HEADER.size <= size <= PACKET_MAX:
        return False
    if protocol == 0:
        return False
    for node in (src, dst):
        if node not in (0, NODE_PC, NODE_CP) and not (0xA000 <= node <= 0xAFFF and (node & 0xFF) == 0):
            return False
    return src != 0 or dst != 0


class UsbLinkLost(OSError):
    """Raised when an active USB link drops or resets and needs to reattach."""


class Deci4pStream:
    """Splits the byte stream into DECI4p packets and frames replies."""

    def __init__(self, sock, log, events=None):
        self.sock = sock
        self.log = log
        self.events = events
        self.subscribers = {}
        self.console_clock = None
        self.console_logs = None
        self.console_processes = None
        self.event_viewer_schemas = {}
        self.buffer = bytearray()
        self.started = time.monotonic()
        self.synced = False
        self._skip_bytes = 0
        self._skip_sample = b''

    def note(self, text):
        if self.log is None:
            return
        self.log.write(f'{time.monotonic() - self.started:10.3f} {text}\n')
        self.log.flush()

    def emit(self, event):
        kind = event['kind']
        if kind == 'console_output':
            if self.console_processes is not None:
                self.console_processes.annotate(event)
            if self.console_logs is not None:
                self.console_logs.write(event, include_process=self.console_processes is None
                                        or self.console_processes.includes(event))
        event_channel = {'console_output': 'console', 'console_cache_updated': 'cache',
                         'console_cache_cleared': 'cache', 'target_busy': 'operations',
                         'target_idle': 'operations', 'file_serving_root_changed': 'file-serving',
                         'file_serving_case_changed': 'file-serving',
                         'custom_protocol_callback': 'monitor'}.get(kind)
        if kind.startswith('target_operation_'):
            event_channel = 'operations'
        if event_channel is None and kind != 'load_reply':
            event_channel = EVENT_PROTOCOLS.get(event.get('protocol'))
        for_run = event_channel in ('console', 'loading', 'debug') or kind == 'target_system_error'
        event_log = None if event_channel in (PA_EVENTS, 'monitor') else self.events
        listeners = [queue for channel, queue in self.subscribers.values() if len(queue) <= EVENT_QUEUE_LIMIT
                     and (channel == event_channel or event_channel != PA_EVENTS
                          and (channel == 'monitor' or channel == 'run' and for_run))]
        if event_log is None and not listeners:
            return
        event.setdefault('time_monotonic_ns', time.monotonic_ns())
        line = json.dumps(event, separators=(',', ':')) + '\n'
        if event_log is not None:
            event_log.write(line)
            event_log.flush()
        if listeners:
            encoded = line.encode('utf-8')
            for queue in listeners:
                queue.extend(encoded)

    def record(self, direction, src, dst, protocol, payload):
        passcode = (direction == '>>' and protocol == RDRFP and len(payload) > PASSCODE_OFFSET
                    and struct.unpack_from('<I', payload)[0] == RDRFP_MOUNT)
        link_key = direction == '<<' and contains_controller_link_key(protocol, payload)
        limit = PASSCODE_OFFSET if passcode else CTRLP_BT_LINK_KEY_OFFSET if link_key else 96
        shown = payload[:limit].hex(' ', 4)
        more = (' [passcode redacted]' if passcode else ' [link key redacted]' if link_key
                else ' ...' if len(payload) > limit else '')
        self.note(f'{direction} {src:04x}>{dst:04x} proto {protocol:08x} len {len(payload):5d}: '
                  f'{shown}{more}')
        if direction == '<<':
            if self.event_viewer_schemas and power_notification(src, protocol, payload) in (
                    (0, POWER_STARTED), (0x80, POWER_COMPLETE)):
                self.event_viewer_schemas.clear()
            if (src, dst, protocol) == (0, MANAGEMENT_NODE, TSMP) and payload.startswith(b'\x06\x0b'):
                self.cache_event_viewer_schema(payload)
        if protocol == PROTOCOL_PAMP and (direction != '<<' or not any(
                channel == PA_EVENTS for channel, _ in self.subscribers.values())):
            return
        tty = direction == '<<' and console_channel(protocol) is not None
        observed = self.subscribers and (protocol in EVENT_PROTOCOLS or protocol == PROTOCOL_DCMP
                                        and payload.startswith(SYSTEM_ERROR_NOTICE))
        monitoring = any(channel == 'monitor' for channel, _ in self.subscribers.values())
        if tty or self.events is not None or observed or monitoring:
            event = packet_event(direction, protocol, payload)
            if event is not None:
                event.update(time_monotonic_ns=time.monotonic_ns(), source_node=src,
                             destination_node=dst, protocol=protocol, direction=direction)
                if event['kind'] == 'console_output':
                    self.console_clock = event['pa_ticks'], event['time_monotonic_ns']
                self.emit(event)

    def cache_event_viewer_schema(self, payload):
        unit = getattr(self.sock, 'unit', None)
        if unit is None:
            return
        from event_capture import monitor_event_viewer

        try:
            schema, = monitor_event_viewer(payload, unit)
        except (ParseError, ValueError, struct.error):
            return
        schema.update(source='cached_notification', time_monotonic_ns=time.monotonic_ns())
        title = schema['title_id']
        line = (json.dumps(schema, separators=(',', ':')) + '\n').encode()
        size = sum(map(len, self.event_viewer_schemas.values())) - len(self.event_viewer_schemas.get(title, b''))
        if len(line) + size <= EVENT_SCHEMA_CACHE_LIMIT:
            self.event_viewer_schemas[title] = line
        else:
            self.event_viewer_schemas.pop(title, None)

    def echo_console_input(self, pid, tid, data):
        now = time.monotonic_ns()
        ticks, received = self.console_clock or (0, now)
        # Target Manager advances the last device timestamp at 333 MHz.
        ticks += 333 * ((now - received) // 1000)
        self.emit(dict(kind='console_output', port=0, origin=0x1000, pid=pid, tid=tid, pa_ticks=ticks,
                       text=data.decode('utf-8', 'replace'), data_hex=data.hex(), protocol=PROTOCOL_TTYP,
                       direction='host', echo=True, time_monotonic_ns=now))
        return ticks

    def send(self, src, dst, protocol, payload):
        frame = encode_packet(src, dst, protocol, payload)
        self.record('>>', src, dst, protocol, payload)
        self.sock.sendall(frame)

    def packets(self, data, *, skip_console=False):
        """Yields (src, dst, protocol, reserved, payload) for each whole packet."""
        self.buffer += data
        while len(self.buffer) >= HEADER.size:
            word, src, dst, protocol, reserved = HEADER.unpack_from(self.buffer)
            size = word & 0xFFFFFF
            valid_basic = word >> 24 == HEADER_MAGIC and HEADER.size <= size <= PACKET_MAX
            if self.synced:
                if not valid_basic:
                    self.note(f'framing lost (bad DECI4p header {bytes(self.buffer[:16]).hex()}); resyncing')
                    self.synced = False
                    self._skip_bytes = 0
                    self._skip_sample = bytes(self.buffer[:16])
                    continue
            else:
                plausible = valid_basic and plausible_deci4p_header(word, src, dst, protocol, reserved)
                if plausible and len(self.buffer) >= size + HEADER.size:
                    if not plausible_deci4p_header(*HEADER.unpack_from(self.buffer, size)):
                        plausible = False
                if not plausible:
                    # A link dropped mid-transfer can leave stale payload bytes in the Vita's IN
                    # endpoint: scan forward to the next candidate header (magic sits at byte +3).
                    if not self._skip_bytes:
                        self._skip_sample = bytes(self.buffer[:16])
                    pos = self.buffer.find(bytes([HEADER_MAGIC]), 4)
                    skip = pos - 3 if pos >= 4 else max(len(self.buffer) - 3, 1)
                    self._skip_bytes += skip
                    del self.buffer[:skip]
                    continue
            if len(self.buffer) < size:
                return
            if self._skip_bytes:
                self.note(f'skipped {self._skip_bytes} stale bytes before sync: '
                          f'{self._skip_sample.hex()}')
                self._skip_bytes = 0
                self._skip_sample = b''
            payload = bytes(self.buffer[HEADER.size:size])
            del self.buffer[:size]
            self.synced = True
            if skip_console and console_channel(protocol) is not None:
                continue
            self.record('<<', src, dst, protocol, payload)
            yield src, dst, protocol, reserved, payload


def packet_event(direction, protocol, payload):
    """Decode host-visible device events."""
    if direction == '<<':
        if protocol == PROTOCOL_PAMP:
            try:
                return trace_notice(*unpack_pamp_packet(payload))
            except ValueError:
                return None
        channel = console_channel(protocol)
        if channel is not None and len(payload) >= TTYP_HEADER:
            origin, kind, _, pid, tid, _, pa_ticks, length = TTYP_PACKET.unpack_from(payload)
            if kind == 0 and length <= len(payload) - TTYP_HEADER:
                data = payload[TTYP_HEADER:TTYP_HEADER + length]
                return dict(kind='console_output', port=channel, origin=origin, pid=pid, tid=tid,
                            pa_ticks=pa_ticks, text=data.decode('utf-8', 'replace'), data_hex=data.hex())
        if protocol == PROTOCOL_DBGP and len(payload) >= DBGP_REPLY.size:
            version, group, opcode, _, _, _, result = DBGP_REPLY.unpack_from(payload)
            if version == 1 and not result:
                body = payload[DBGP_REPLY.size:]
                try:
                    if group == DBGP_SYSTEM:
                        return lifecycle_notice(opcode, body)
                    if group == DBGP_COREDUMP:
                        if opcode == COREDUMP_PROGRESS and len(body) == 12:
                            pid, task, percent = struct.unpack('<3I', body)
                            return dict(kind='dbgp_coredump_progress', pid=pid, task_id=task, percent=percent)
                        if opcode == DBGP_DUMP_DONE:
                            pid, status, path = core_dump_notice(body)
                            task, = struct.unpack_from('<I', body, 4)
                            return dict(kind='dbgp_coredump_completed', pid=pid, task_id=task,
                                        result=status, path=path)
                except ValueError:
                    return None
    if protocol == PROTOCOL_DCMP and len(payload) >= 4:
        if direction == '<<' and payload.startswith(SYSTEM_ERROR_NOTICE):
            try:
                return system_error_notification(payload, None)
            except ValueError:
                return None
        kind, code = payload[:2]
        if (kind, code) == (2, 4) and len(payload) >= 8:
            subject, state, _, unit = payload[4:8]
            return dict(kind='device_state', subject=subject, state=state, unit=unit)
        if (kind, code) == (2, 1) and len(payload) >= 24:
            service, version, limit, node = struct.unpack_from('<IIIH', payload, 4)
            return dict(kind='protocol_state', service=service, version=version, limit=limit,
                        node=node, state=payload[20])
    if protocol == PROTOCOL_LOADP and direction == '<<' and len(payload) >= 8:
        echo, opcode, _ = LOADP_HDR.unpack_from(payload)
        if opcode >= LOADP_NOTICE:
            try:
                if opcode in (0x90, 0x91):
                    return module_notice(payload, opcode)
                return process_notice(payload, opcode)
            except (ValueError, struct.error):
                return None
        first, = struct.unpack_from('<I', payload, 4)
        event = dict(kind='load_reply', request=echo, opcode=opcode, result=first)
        if not first and len(payload) >= 12:
            event['pid'], = struct.unpack_from('<I', payload, 8)
        return event
    if protocol == RDRFP and direction == '<<' and len(payload) >= 8:
        if struct.unpack_from('<I', payload)[0] == DEVICE_READY:
            try:
                return device_ready(payload)
            except ValueError:
                return None
    if protocol == PROTOCOL_DRFP and len(payload) >= 8:
        opcode, tag = struct.unpack_from('<II', payload)
        event = dict(kind='file_request' if direction == '<<' else 'file_reply',
                     opcode=opcode, tag=tag, bytes=len(payload))
        if direction == '>>' and len(payload) >= 12:
            event['result'], = struct.unpack_from('<I', payload, 8)
        return event
    return None


# DRFP opcodes.  Payload offsets below are from the end of
# the 16-byte DECI4p header, so the document's +0x18 is 0x08 here.
DRFP_OPEN = 0x04
DRFP_CLOSE = 0x06
DRFP_READ = 0x08
DRFP_WRITE = 0x0A
DRFP_FGETSTAT = 0x0C
DRFP_GETSTAT = 0x0E
DRFP_MKDIR = 0x10
DRFP_RMDIR = 0x12
DRFP_DOPEN = 0x14
DRFP_DCLOSE = 0x16
DRFP_DREAD = 0x18
DRFP_FTRUNCATE = 0x1A
DRFP_TRUNCATE = 0x1C
DRFP_RENAME = 0x1E
DRFP_REMOVE = 0x20
DRFP_CREATE = 0x26
DRFP_FCHSTAT_TIMES = 0x28
DRFP_CHSTAT_TIMES = 0x2A
DRFP_RESOLVE = 0x2C

# Host open flags, the SceIoOpen bits DRFP forwards.
DRFP_O_READ = 0x001
DRFP_O_WRITE = 0x002
DRFP_O_APPEND = 0x100
DRFP_O_CREAT = 0x200
DRFP_O_TRUNC = 0x400
DRFP_O_EXCL = 0x800

# SceIoStat change bits carried by the time requests.
SCE_CST_CT = 0x08
SCE_CST_AT = 0x10
SCE_CST_MT = 0x20

DRFP_UNSUPPORTED = 0xFFFFFFFF
DRFP_ERROR_BASE = 0x11000
DRFP_ENOTSUP = 0xC0

# The host error numbers DRFP maps to Vita errors; they follow Linux numbering.
# Anything unlisted is reported as an I/O error.
DRFP_ERRNO = {
    errno.ENOENT: 2, errno.EIO: 5, errno.EBADF: 9, errno.ENOMEM: 12, errno.EACCES: 13,
    errno.EPERM: 13, errno.EBUSY: 16, errno.EEXIST: 17, errno.ENOTDIR: 20, errno.EISDIR: 21,
    errno.EINVAL: 22, errno.EMFILE: 24, errno.ENOSPC: 28, errno.EROFS: 30,
    errno.ENAMETOOLONG: 36, errno.ENOTEMPTY: 39, errno.EOPNOTSUPP: DRFP_ENOTSUP,
}

DRFP_READ_CHUNK = 0x10000
DRFP_READ_MAX = 0x400000
DRFP_DREAD_NAME_MAX = 0x400

# Stat times are microseconds since 0001-01-01 00:00:00.
TICKS_AT_UNIX_EPOCH = 62135596800 * 1000000

STAT = struct.Struct('<IIQQQQQ')


class DrfpError(Exception):
    def __init__(self, code):
        super().__init__(f'DRFP error {code:#x}')
        self.code = code


def drfp_error(error):
    return DRFP_ERROR_BASE | DRFP_ERRNO.get(error.errno, errno.EIO)


def ns_to_ticks(ns):
    return max(0, ns // 1000 + TICKS_AT_UNIX_EPOCH)


def ticks_to_ns(ticks):
    return (ticks - TICKS_AT_UNIX_EPOCH) * 1000


def drfp_stat(st):
    """The 0x30-byte host stat record.

    Device and node are 0, so the Vita keys its name cache on the path text
    rather than on "dev0x.../node0x...".
    """
    birth = getattr(st, 'st_birthtime_ns', st.st_ctime_ns)
    return STAT.pack(st.st_mode & 0xFFFF, 0, 0, st.st_size,
                     ns_to_ticks(st.st_atime_ns), ns_to_ticks(st.st_mtime_ns), ns_to_ticks(birth))


def drfp_string(payload, offset):
    """A length-prefixed, 4-byte padded string; returns (text, next offset)."""
    if offset + 4 > len(payload):
        raise DrfpError(DRFP_ERROR_BASE | errno.EINVAL)
    length, = struct.unpack_from('<I', payload, offset)
    raw = payload[offset + 4:offset + 4 + length]
    text = raw.split(b'\0', 1)[0].decode('utf-8', 'surrogateescape')
    return text, offset + 4 + ((length + 3) & ~3)


class DrfpServer:
    """Serves one directory as host0:."""

    def __init__(self, root, send, note, emit=None, *, case_sensitive=False):
        self.root = Path(root).resolve()
        self.case_sensitive = case_sensitive
        self.send = send
        self.note = note
        self.files = {}
        self.dirs = {}
        self.write_errors = {}
        self.events = HostFileEvents(emit, drfp_string, self.event_path) if emit is not None else None
        self.event_stamp = None

    def host_path(self, text):
        parts = [part for part in text.replace('\\', '/').split('/') if part not in ('', '.')]
        if '..' in parts:
            raise DrfpError(DRFP_ERROR_BASE | errno.EACCES)
        if self.case_sensitive is None:
            return self.root.joinpath(*parts)
        if not self.case_sensitive:
            exact = self.root.joinpath(*parts)
            if os.path.lexists(exact):
                return exact
        directory = self.root
        for part in parts:
            candidate = directory / part
            exists = os.path.lexists(candidate)
            if self.case_sensitive:
                # Enforce exact spelling on backing filesystems that fold case.
                if exists and part not in os.listdir(directory):
                    raise DrfpError(DRFP_ERROR_BASE | errno.ENOENT)
            elif not exists and directory.is_dir():
                matches = [name for name in os.listdir(directory) if name.casefold() == part.casefold()]
                if len(matches) > 1:
                    raise DrfpError(DRFP_ERROR_BASE | errno.EEXIST)
                if matches:
                    candidate = directory / matches[0]
            directory = candidate
        return directory

    def set_root(self, root):
        path = Path(root)
        if not path.is_absolute():
            raise ValueError('Expected an absolute directory for host0:')
        try:
            new_root = path.resolve(strict=True)
            if not new_root.is_dir():
                raise ValueError('Expected an absolute directory for host0:')
        except OSError as error:
            raise ValueError(f'Cannot resolve host0: directory ({error})') from error
        self.root = new_root

    def event_path(self, text):
        try:
            return str(self.host_path(text))
        except (DrfpError, OSError):
            return ''

    def file_event(self, method, *args):
        try:
            method(*args)
        except (DrfpError, ValueError, struct.error) as error:
            self.note(f'DRFP event could not be encoded: {error}')

    @staticmethod
    def new_handle(table):
        handle = 1
        while handle in table:
            handle += 1
        return handle

    def file(self, handle):
        try:
            return self.files[handle]
        except KeyError:
            raise DrfpError(DRFP_ERROR_BASE | errno.EBADF) from None

    def reply(self, opcode, tag, result, body=b''):
        self.send(struct.pack('<III', opcode, tag, result) + body)

    def receive(self, payload):
        if len(payload) < 8:
            self.note(f'DRFP short request {payload.hex()}')
            return
        opcode, tag = struct.unpack_from('<II', payload)
        handler = self.HANDLERS.get(opcode)
        if handler is None:
            self.note(f'DRFP tag {tag:#06x} unsupported opcode {opcode:#x}')
            self.reply(DRFP_UNSUPPORTED, tag, DRFP_ERROR_BASE | DRFP_ENOTSUP)
            return
        name, method, size = handler
        if self.events is not None:
            self.event_stamp = time.time_ns() // 1000, time.monotonic_ns()
        try:
            text, result, body = method(self, tag, payload)
        except DrfpError as error:
            text, result, body = '', error.code, b''
        except OSError as error:
            text, result, body = str(error), drfp_error(error), b''
        except struct.error:
            text, result, body = f'malformed {payload[:0x40].hex()}', DRFP_ERROR_BASE | errno.EINVAL, b''
        if text is None:
            return
        self.note(f'DRFP tag {tag:#06x} {name} {text} -> {result:#x}')
        if size:
            body = body.ljust(size - 0x1C, b'\0')
        self.reply(opcode, tag, result, body)
        if self.events is not None and opcode not in (DRFP_READ, DRFP_WRITE):
            self.file_event(self.events.request, opcode, payload, self.event_stamp, result, body)

    def op_open(self, tag, payload):
        flags, mode = struct.unpack_from('<II', payload, 0x08)
        text, _ = drfp_string(payload, 0x10)
        path = self.host_path(text)
        os_flags = os.O_RDWR if flags & DRFP_O_WRITE else os.O_RDONLY
        for bit, os_bit in ((DRFP_O_APPEND, os.O_APPEND), (DRFP_O_CREAT, os.O_CREAT),
                            (DRFP_O_TRUNC, os.O_TRUNC), (DRFP_O_EXCL, os.O_EXCL)):
            if flags & bit:
                os_flags |= os_bit
        if flags & DRFP_O_WRITE and os.path.isdir(path):
            raise DrfpError(DRFP_ERROR_BASE | errno.EISDIR)
        host_mode = 0o666 if mode & 0x80 or not mode else 0o444
        fd = os.open(path, os_flags | getattr(os, 'O_BINARY', 0), host_mode)
        handle = self.new_handle(self.files)
        self.files[handle] = (fd, bool(flags & DRFP_O_APPEND))
        return (f'{text!r} flags {flags:#x} = {handle}', 0,
                struct.pack('<I', handle) + drfp_stat(os.fstat(fd)))

    def op_close(self, tag, payload):
        handle, = struct.unpack_from('<I', payload, 0x08)
        fd, _ = self.file(handle)
        del self.files[handle]
        self.write_errors.pop(handle, None)
        os.close(fd)
        return f'{handle}', 0, b''

    def op_read(self, tag, payload):
        handle, _, offset, length = struct.unpack_from('<IIQI', payload, 0x08)
        try:
            fd, _ = self.file(handle)
            data = pread(fd, min(length, DRFP_READ_MAX), offset)
            result = 0
        except DrfpError as error:
            data, result = b'', error.code
        except OSError as error:
            data, result = b'', drfp_error(error)
        self.note(f'DRFP tag {tag:#06x} read {handle} at {offset:#x} {length:#x} '
                  f'= {len(data):#x} -> {result:#x}')
        # Every chunk but the last is exactly 0x10000 bytes; a shorter chunk or the
        # last index ends the request, and one empty chunk reports end of file.
        count = max(1, -(-len(data) // DRFP_READ_CHUNK))
        for index in range(count):
            chunk = data[index * DRFP_READ_CHUNK:(index + 1) * DRFP_READ_CHUNK]
            self.reply(DRFP_READ, tag, result,
                       struct.pack('<IHHI', 0, count, index + 1, len(chunk)) + chunk)
        if self.events is not None:
            self.file_event(self.events.read, handle, offset, length, len(data), self.event_stamp, result)
        return None, 0, b''

    def op_write(self, tag, payload):
        handle, flags, offset, length = struct.unpack_from('<IB3xQI', payload, 0x08)
        data = payload[0x1C:0x1C + length]
        written = 0
        try:
            fd, append = self.file(handle)
            if append:
                written = os.write(fd, data)
            else:
                written = pwrite(fd, data, offset)
            if written != len(data):
                raise DrfpError(DRFP_ERROR_BASE | errno.ENOSPC)
        except DrfpError as error:
            self.write_errors.setdefault(handle, error.code)
        except OSError as error:
            self.write_errors.setdefault(handle, drfp_error(error))
        result = 0 if flags else self.write_errors.pop(handle, 0)
        if self.events is not None:
            self.file_event(self.events.write, handle, offset, length, written, bool(flags),
                            self.event_stamp, result)
        if flags:
            # More chunks follow and the Vita waits for none of them; the last
            # chunk's reply carries the sequence's first failure.
            return None, 0, b''
        return f'{handle} at {offset:#x} {length:#x}', result, b''

    def op_fgetstat(self, tag, payload):
        handle, = struct.unpack_from('<I', payload, 0x08)
        fd, _ = self.file(handle)
        return f'{handle}', 0, drfp_stat(os.fstat(fd))

    def op_getstat(self, tag, payload):
        text, _ = drfp_string(payload, 0x08)
        return f'{text!r}', 0, drfp_stat(os.stat(self.host_path(text)))

    def op_mkdir(self, tag, payload):
        text, _ = drfp_string(payload, 0x0C)
        path = self.host_path(text)
        os.mkdir(path)
        return f'{text!r}', 0, struct.pack('<I', 0) + drfp_stat(os.stat(path))

    def op_rmdir(self, tag, payload):
        text, _ = drfp_string(payload, 0x08)
        os.rmdir(self.host_path(text))
        return f'{text!r}', 0, b''

    def op_dopen(self, tag, payload):
        text, _ = drfp_string(payload, 0x08)
        path = self.host_path(text)
        names = sorted(os.listdir(path))
        handle = self.new_handle(self.dirs)
        self.dirs[handle] = (path, names)
        return f'{text!r} = {handle}', 0, struct.pack('<I', handle)

    def op_dclose(self, tag, payload):
        handle, = struct.unpack_from('<I', payload, 0x08)
        if self.dirs.pop(handle, None) is None:
            raise DrfpError(DRFP_ERROR_BASE | errno.EBADF)
        return f'{handle}', 0, b''

    def op_dread(self, tag, payload):
        handle, = struct.unpack_from('<I', payload, 0x08)
        try:
            path, names = self.dirs[handle]
        except KeyError:
            raise DrfpError(DRFP_ERROR_BASE | errno.EBADF) from None
        while names:
            name = names.pop(0)
            try:
                st = os.stat(path / name)
            except OSError:
                continue
            raw = os.fsencode(name)[:DRFP_DREAD_NAME_MAX] + b'\0'
            blob = drfp_stat(st) + struct.pack('<I', len(raw)) + raw
            return (f'{handle} {name!r}', 0,
                    bytes(0x34) + struct.pack('<II', 1, len(blob)) + blob)
        return f'{handle} end', 0, bytes(0x34) + struct.pack('<II', 0, 0)

    def op_ftruncate(self, tag, payload):
        handle, _, size = struct.unpack_from('<IIQ', payload, 0x08)
        fd, _ = self.file(handle)
        os.ftruncate(fd, size)
        return f'{handle} {size:#x}', 0, b''

    def op_truncate(self, tag, payload):
        size, = struct.unpack_from('<Q', payload, 0x08)
        text, _ = drfp_string(payload, 0x10)
        os.truncate(self.host_path(text), size)
        return f'{text!r} {size:#x}', 0, b''

    def op_rename(self, tag, payload):
        old, offset = drfp_string(payload, 0x08)
        new, _ = drfp_string(payload, offset)
        path = self.host_path(new)
        source = self.host_path(old)
        if self.case_sensitive is False and path == source and path != self.root:
            # Preserve the requested spelling for case-only renames.
            leaf = Path(new.replace('\\', '/')).name
            if leaf and leaf.casefold() == source.name.casefold():
                path = source.with_name(leaf)
        os.rename(source, path)
        return f'{old!r} {new!r}', 0, struct.pack('<I', 0) + drfp_stat(os.stat(path))

    def op_remove(self, tag, payload):
        text, _ = drfp_string(payload, 0x08)
        os.remove(self.host_path(text))
        return f'{text!r}', 0, b''

    def op_create(self, tag, payload):
        text, _ = drfp_string(payload, 0x10)
        path = self.host_path(text)
        # The request carries no exclusive or truncate bit: create the file if it
        # is missing and leave an existing one as it is.
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | getattr(os, 'O_BINARY', 0), 0o666))
        return f'{text!r}', 0, struct.pack('<I', 0) + drfp_stat(os.stat(path))

    @staticmethod
    def set_times(target, cbit, record):
        _, _, _, _, atime, mtime, _ = STAT.unpack(record)
        if not cbit & (SCE_CST_AT | SCE_CST_MT):
            return
        st = os.stat(target)
        times = (ticks_to_ns(atime) if cbit & SCE_CST_AT else st.st_atime_ns,
                 ticks_to_ns(mtime) if cbit & SCE_CST_MT else st.st_mtime_ns)
        os.utime(target, ns=times)

    def op_fchstat_times(self, tag, payload):
        handle, cbit = struct.unpack_from('<II', payload, 0x08)
        fd, _ = self.file(handle)
        self.set_times(fd, cbit, payload[0x10:0x40])
        return f'{handle} cbit {cbit:#x}', 0, b''

    def op_chstat_times(self, tag, payload):
        cbit, = struct.unpack_from('<I', payload, 0x08)
        text, _ = drfp_string(payload, 0x40)
        self.set_times(self.host_path(text), cbit, payload[0x10:0x40])
        return f'{text!r} cbit {cbit:#x}', 0, b''

    def op_resolve(self, tag, payload):
        first, offset = drfp_string(payload, 0x08)
        second, _ = drfp_string(payload, offset)
        # Unsupported: the Vita then keeps the second string unchanged.
        return f'{first!r} {second!r}', DRFP_ERROR_BASE | DRFP_ENOTSUP, b''

    # opcode: (name, handler, smallest full reply size; 0 when the handler replies itself).
    # The Vita copies a reply over its request buffer, so short replies are padded.
    HANDLERS = {
        DRFP_OPEN: ('open', op_open, 0x50),
        DRFP_CLOSE: ('close', op_close, 0x1C),
        DRFP_READ: ('read', op_read, 0),
        DRFP_WRITE: ('write', op_write, 0x1C),
        DRFP_FGETSTAT: ('fgetstat', op_fgetstat, 0x4C),
        DRFP_GETSTAT: ('getstat', op_getstat, 0x4C),
        DRFP_MKDIR: ('mkdir', op_mkdir, 0x50),
        DRFP_RMDIR: ('rmdir', op_rmdir, 0x1C),
        DRFP_DOPEN: ('dopen', op_dopen, 0x20),
        DRFP_DCLOSE: ('dclose', op_dclose, 0x1C),
        DRFP_DREAD: ('dread', op_dread, 0x58),
        DRFP_FTRUNCATE: ('ftruncate', op_ftruncate, 0x1C),
        DRFP_TRUNCATE: ('truncate', op_truncate, 0x1C),
        DRFP_RENAME: ('rename', op_rename, 0x50),
        DRFP_REMOVE: ('remove', op_remove, 0x1C),
        DRFP_CREATE: ('create', op_create, 0x50),
        DRFP_FCHSTAT_TIMES: ('fchstat-times', op_fchstat_times, 0x1C),
        DRFP_CHSTAT_TIMES: ('chstat-times', op_chstat_times, 0x1C),
        DRFP_RESOLVE: ('resolve', op_resolve, 0x20),
    }

    def close(self):
        for fd, _ in self.files.values():
            os.close(fd)
        self.files.clear()
        self.dirs.clear()
        self.write_errors.clear()


PROTOCOL_CTRLP = 0x0002C000

# CTRLP sub-header at payload +0x00: length (8 + body), opcode, tag.
CTRLP_HDR = struct.Struct('<HHI')

CTRLP_RECORD_START = 0x02
CTRLP_RECORD_STOP = 0x04
CTRLP_PLAY_START = 0x08
CTRLP_PLAY_STOP = 0x0A
CTRLP_PLAY_DATA = 0x0C
CTRLP_SET_PAD = 0x10
CTRLP_PANEL_INFO = 0x16
CTRLP_DATA = 0x07
CTRLP_SPACE = 0x0F

# Channel bits for a playback session, and the "match records by sequence" sync mode.
CTRLP_CHANNEL_PAD = 1
CTRLP_CHANNEL_TOUCH = 2
CTRLP_SYNC_SEQUENCE = 3

CTRLP_BUTTON_MASK = 0x0031FFFF     # gCtrlpButtonMask: no POWER, no HEADPHONE
CTRLP_ANALOG_CENTRE = 0x80         # an emulation offset of 0x80 leaves the axis alone
CTRLP_TOUCH_CONTACTS = 6           # a touch payload always carries all six entries
CTRLP_TOUCH_FORCE = 0x80
CTRLP_RECORD_TOUCH = 0x6C
CTRLP_PAYLOAD_TOUCH = 0x54
CTRLP_ENTRY = 0x0C
CTRLP_KIND_TOUCH = 1
CTRLP_KIND_PAD = 0
CTRLP_RECORD_PAD = 0x28
CTRLP_PAYLOAD_PAD = 0x10
CTRLP_PAD_BODY = 0x10

# The front panel's active area, which is exactly twice the 960x544 screen
# (SceTouch's TouchDecodeReport clamps to these).
CTRLP_PANEL_MAX_X = 0x77F
CTRLP_PANEL_MAX_Y = 0x43F

CTRLP_BUTTONS = {
    'select': 0x000001, 'l3': 0x000002, 'r3': 0x000004, 'start': 0x000008,
    'up': 0x000010, 'right': 0x000020, 'down': 0x000040, 'left': 0x000080,
    'l2': 0x000100, 'r2': 0x000200, 'l': 0x000400, 'r': 0x000800,
    'triangle': 0x001000, 'circle': 0x002000, 'cross': 0x004000, 'square': 0x008000,
    'ps': 0x010000, 'volup': 0x100000, 'voldown': 0x200000,
}


def parse_buttons(text):
    """"cross", "cross+square", or a number."""
    try:
        return int(text, 0)
    except ValueError:
        pass
    value = 0
    for name in text.split('+'):
        if name not in CTRLP_BUTTONS:
            raise ValueError(f'unknown button {name!r}; known: '
                             + ', '.join(sorted(CTRLP_BUTTONS)))
        value |= CTRLP_BUTTONS[name]
    return value


def ctrlp_pad_record(sequence, timestamp, buttons, axes, port=0):
    return (struct.pack('<IIQBBHHBB', CTRLP_RECORD_PAD, sequence, timestamp,
                        CTRLP_KIND_PAD, port, 0, 0, 0, 0)
            + struct.pack('<II8B', CTRLP_PAYLOAD_PAD, buttons, *axes, *axes))


def ctrlp_touch_record(sequence, timestamp, contacts, panel=0):
    entries = bytearray()
    for index in range(CTRLP_TOUCH_CONTACTS):
        identifier, force, x, y = contacts[index] if index < len(contacts) else (0, 0, 0, 0)
        entries.extend(struct.pack('<IBBHHH', CTRLP_ENTRY, identifier, force, 0, x, y))
    return (struct.pack('<IIQBBHHBB', CTRLP_RECORD_TOUCH, sequence, timestamp,
                        CTRLP_KIND_TOUCH, panel, 0, 0, 0, 0)
            + struct.pack('<III', CTRLP_PAYLOAD_TOUCH, 0, len(contacts)) + entries)


class CtrlpClient:
    """The PC's end of CTRLP, DECI4p's controller protocol.

    The firmware does the injecting: ctrlp feeds SceCtrl and SceTouch through
    ksceCtrlSetButtonEmulation, ksceCtrlSetAnalogEmulation and the two Ctrlp
    callbacks, so nothing here synthesises a Syscon reply.

    Buttons take the stateless 0x10 message, which SceCtrl merges with the physical
    pad and which expires by itself after 3600 polls, about 60 seconds.  Touch has no
    stateless path, so a contact needs a playback session: 0x08 opens one for the
    panel alone, 0x0C queues a record, and 0x0A closes it and gives the panel back.
    A record with timestamp 0 plays on the next frame, so no clock sync is needed.
    """

    def __init__(self, send, note):
        self.send = send
        self.note = note
        self.tag = 0
        self.buttons = 0
        # The sticks (lx, ly, rx, ry), 0..255; 0x80 leaves a physical axis as it is.
        self.axes = [CTRLP_ANALOG_CENTRE] * 4
        self.contacts = []
        self.touch_open = False
        self.touch_panel = 0  # the panel the open touch session's contacts are on
        self.play_open = False
        self.play_buttons = 0
        self.record_open = False
        self.sequence = 0
        self.waiting = False        # a request whose reply has not arrived
        self.queue = []

    def request(self, opcode, body=b''):
        """Queues one request.

        The Vita answers one at a time, and DfMgr drops a second one that arrives
        while a reply is still outstanding, with a DCMP 3/3 receiver overflow
        rather than a CTRLP error.  Sending a session's start
        and its first record together therefore loses the record.
        """
        self.queue.append((opcode, body))
        self.pump()

    def pump(self):
        if self.waiting or not self.queue:
            return
        opcode, body = self.queue.pop(0)
        self.tag = (self.tag + 1) & 0xFFFFFFFF
        self.waiting = True
        self.send(CTRLP_HDR.pack(8 + len(body), opcode, self.tag) + body)

    def receive(self, payload):
        if len(payload) < 8:
            return
        _, opcode, tag = CTRLP_HDR.unpack_from(payload)
        if opcode in (CTRLP_DATA, CTRLP_SPACE):
            # Unsolicited, so it answers nothing and releases no request.
            # 0x60 bytes reach past a touch record's header into its contact entries.
            head = payload[8:8 + 0x60]
            self.note(f'CTRLP unsolicited {opcode:#04x} ({len(payload)} bytes)'
                      + (f' head {head.hex(" ", 4)}' if head else ''))
            return
        if len(payload) < 0x0C:
            return
        result, = struct.unpack_from('<I', payload, 8)
        body = payload[0x0C:]
        if contains_controller_link_key(PROTOCOL_CTRLP, payload):
            body = body[:CTRLP_BT_LINK_KEY_OFFSET - 0x0C]
        self.note(f'CTRLP reply {opcode:#04x} tag {tag} result {result:#x}'
                  + (f' body {body.hex(" ", 4)}' if body else ''))
        self.waiting = False
        self.pump()

    def set_pad(self, buttons):
        """0x10: hold these buttons and the sticks at self.axes (centred: left alone).

        The axes go out twice: SceCtrl hands a process that samples in
        SCE_CTRL_MODE_ANALOG the first four bytes and one in
        SCE_CTRL_MODE_ANALOG_WIDE the further four, so axes sent in the first
        four only would not move a game's sticks.
        """
        self.buttons = buttons & CTRLP_BUTTON_MASK
        self.request(CTRLP_SET_PAD,
                     struct.pack('<III8B', 0, CTRLP_PAD_BODY, self.buttons,
                                 *self.axes, *self.axes))

    def touch_record(self, contacts, panel=0):
        """One 0x6C-byte touch record."""
        self.sequence += 1
        return ctrlp_touch_record(self.sequence, 0, contacts, panel)

    def touch(self, contacts, panel=0):
        """Holds these contacts down on `panel` (0 the front, 1 the rear); the Vita re-applies the
        last record every frame."""
        if not self.touch_open:
            # Only the touch channel, so the physical pad keeps working.
            self.request(CTRLP_PLAY_START,
                         struct.pack('<II', CTRLP_CHANNEL_TOUCH, CTRLP_SYNC_SEQUENCE))
            self.touch_open = True
            self.sequence = 0
        self.request(CTRLP_PLAY_DATA,
                     struct.pack('<II', 1, 4) + self.touch_record(contacts, panel))
        self.contacts = list(contacts)
        self.touch_panel = panel

    def untouch(self):
        if not self.touch_open:
            return
        self.touch([], self.touch_panel)
        self.request(CTRLP_PLAY_STOP)
        self.touch_open = False
        self.contacts = []

    def record_start(self, channels=CTRLP_CHANNEL_TOUCH):
        """0x02: the Vita sends the real pad and touch back as 0x07 records.

        Recording is the read-only half of the same callback playback drives, so
        records arriving here prove the callback is being invoked for that
        channel at all.
        """
        self.request(CTRLP_RECORD_START, struct.pack('<II', channels, 0))
        self.record_open = True

    def record_stop(self):
        if not self.record_open:
            return
        self.request(CTRLP_RECORD_STOP)
        self.record_open = False

    def panel_info(self, panel=0):
        """0x16: what ctrlp cached from ksceTouchGetPanelInfo at module_start.

        Every playback contact is clamped against this descriptor, so its
        minAaX/minAaY/maxAaX/maxAaY and minForce/maxForce say whether a contact
        the host sends can reach the screen at all.
        """
        self.request(CTRLP_PANEL_INFO, struct.pack('<I', panel))

    def pad_record(self, buttons, port=0):
        """One 0x28-byte pad record."""
        self.sequence += 1
        return ctrlp_pad_record(self.sequence, 0, buttons, self.axes, port)

    def play_pad(self, buttons, port=0):
        """Drives the pad through a playback session, the path touch has to use.

        The stateless 0x10 reaches SceCtrl through ksceCtrlSetButtonEmulation and
        needs no session; touch has no such path, so it can only
        arrive as playback records.  Driving the pad the same way tells the two
        apart: playback replaces the sample rather than merging into it (4.3).
        """
        if not self.play_open:
            self.request(CTRLP_PLAY_START,
                         struct.pack('<II', CTRLP_CHANNEL_PAD, CTRLP_SYNC_SEQUENCE))
            self.play_open = True
            self.sequence = 0
        self.play_buttons = buttons & CTRLP_BUTTON_MASK
        self.request(CTRLP_PLAY_DATA,
                     struct.pack('<II', 1, 4) + self.pad_record(self.play_buttons, port))

    def play_both(self, buttons, contacts, port=0, panel=0):
        """One playback session carrying a pad record and a touch record.

        The pad half is the control: it is known to reach SceCtrl, so if it moves
        the screen while the touch half does nothing, the session is live and touch
        records alone are being dropped.
        """
        if not self.play_open:
            self.request(CTRLP_PLAY_START,
                         struct.pack('<II', CTRLP_CHANNEL_PAD | CTRLP_CHANNEL_TOUCH,
                                     CTRLP_SYNC_SEQUENCE))
            self.play_open = True
            self.touch_open = True
            self.sequence = 0
        self.play_buttons = buttons & CTRLP_BUTTON_MASK
        self.request(CTRLP_PLAY_DATA,
                     struct.pack('<II', 1, 4) + self.pad_record(self.play_buttons, port))
        self.request(CTRLP_PLAY_DATA,
                     struct.pack('<II', 1, 4) + self.touch_record(contacts, panel))
        self.contacts = list(contacts)

    def play_stop(self):
        if not self.play_open:
            return
        self.play_pad(0)
        self.request(CTRLP_PLAY_STOP)
        self.play_open = False
        self.touch_open = False
        self.play_buttons = 0
        self.contacts = []

    def close(self):
        self.touch_open = False
        self.play_open = False
        self.record_open = False
        self.play_buttons = 0
        self.contacts = []
        self.waiting = False
        self.queue.clear()


PROTOCOL_LOADP = 0x00024000

# LOADP sub-header at payload +0x00: a flags byte, the opcode, and an unused u16.
# A reply carries the request's opcode where the flags were and
# its own opcode, the request's plus 1; a u32 result follows.
LOADP_HDR = struct.Struct('<BBH')

LOADP_CREATE_PROCESS = 0x00
LOADP_KILL_PROCESS = 0x04
LOADP_LAUNCH_TITLE = 0x06
LOADP_KILL_TITLE = 0x08
LOADP_NOTICE = 0x80                # opcodes from here up are unsolicited
LOADP_REPORT_PROCESS_LOADING = 0x02
LOADP_CREATE_ONLY = 0x01 | LOADP_REPORT_PROCESS_LOADING  # SDK LOAD_ACTION_CREATE_ONLY
LOADP_ARG_PRIORITY = 0x0200
LOADP_ARG_STACK_SIZE = 0x0400

LOADP_PATH_MAX = 0x400
LOADP_ARGS_MAX = 0x40
LOADP_TITLE_SIZE = 10              # nine characters and the NUL
LOADP_OPT_SIZE = 0x814             # SceAppMgr debugger launch options
LOADP_OPT_PATH_SIZE = 0x400        # stock Target Manager's UTF-8 path slots

LOADP_NOTICES = {
    0x80: 'process created', 0x81: 'process exited', 0x82: 'process killed',
    0x83: 'process text', 0x84: 'process event 0x84', 0x85: 'process event 0x85',
    0x90: 'module loaded', 0x91: 'module unloaded',
}

# The results LOADP maps kernel errors to; the rest print as numbers.
LOADP_RESULTS = {
    0: 'ok', 4: 'a helper process is still running', 7: 'bad argument',
    8: 'unknown opcode', 9: 'bad size', 0x30002: 'malformed request',
    0x30008: 'out of memory', 0x3000A: 'no such file, or the path is not allowed',
    0x30010: 'path too long', 0x30012: 'no such process or title',
    0x30026: 'not allowed for this process', 0x3003A: 'unmapped kernel error',
    0x3003E: 'process suspended',
    0x30083: 'not available (0x80010058)',
}


def loadp_string(text):
    """A length-prefixed string, NUL counted, zero-padded to 4 bytes."""
    raw = text.encode('utf-8', 'surrogateescape') + b'\0'
    return struct.pack('<I', len(raw)) + raw.ljust((len(raw) + 3) & ~3, b'\0')


def loadp_app_options(working_directory=None, mapping_file=None):
    # PSP2TM 1401140F0 writes the mapping file first, then the app0
    # directory. 1400DBEC0 appends this whole record to the LOADP request.
    # The SDK client supplies host0: for unqualified option paths.
    paths = []
    for value, label in ((mapping_file, 'Mapping file'), (working_directory, 'Working directory')):
        raw = b''
        if value not in (None, ''):
            if not isinstance(value, str) or '\0' in value or value.startswith(':'):
                raise ValueError(f'{label} must be a Vita device path')
            if ':' not in value:
                value = 'host0:' + value
            if label == 'Mapping file' and (not value.startswith(('host0:', 'sd0:'))
                                            or not value.partition(':')[2].strip('/\\')):
                raise ValueError('Mapping file must name a file on host0: or sd0:')
            raw = value.encode('utf-8', 'surrogateescape')
            if len(raw) >= LOADP_OPT_PATH_SIZE:
                raise ValueError(f'{label} must be shorter than {LOADP_OPT_PATH_SIZE} UTF-8 bytes')
        paths.append(raw.ljust(LOADP_OPT_PATH_SIZE, b'\0'))
    return (struct.pack('<I', LOADP_OPT_SIZE) + b''.join(paths)).ljust(LOADP_OPT_SIZE, b'\0')


def loadp_create_process(path, arguments=(), appmgr=True, flags=0, *, working_directory=None, mapping_file=None,
                         priority=None, stack_size=None):
    """Opcode 0x00: run a SELF by path.

    With the option block the Vita launches through ksceAppMgrLaunchAppByPath, as
    it does for its own helper applications; without it, it creates a bare process.
    The optional paths select the app0 directory and path mapping file in
    the native launch record.
    """
    if len(path.encode('utf-8', 'surrogateescape')) + 1 > LOADP_PATH_MAX:
        raise ValueError(f'PATH must be shorter than {LOADP_PATH_MAX} bytes')
    if len(arguments) > LOADP_ARGS_MAX:
        raise ValueError(f'at most {LOADP_ARGS_MAX} arguments')
    if not appmgr and (working_directory is not None or mapping_file is not None):
        raise ValueError('Working directory and mapping file require an AppMgr launch')
    validate_load_thread_overrides(priority, stack_size)
    attributes = 0
    if priority is not None:
        attributes |= LOADP_ARG_PRIORITY
    if stack_size is not None:
        attributes |= LOADP_ARG_STACK_SIZE
    body = struct.pack('<IIIII', attributes, 0, priority or 0, stack_size or 0, len(arguments)) + loadp_string(path)
    for argument in arguments:
        body += loadp_string(argument)
    if appmgr:
        body += loadp_app_options(working_directory, mapping_file)
    return LOADP_HDR.pack(flags, LOADP_CREATE_PROCESS, 0) + body


def loadp_title(opcode, title):
    """Opcodes 0x06 and 0x08: launch or kill an installed title."""
    if not loadp_is_title(title):
        raise ValueError(f'{title!r} is not a title ID such as VSDK00007')
    raw = title.encode() + b'\0'
    return LOADP_HDR.pack(0, opcode, 0) + struct.pack('<I', len(raw)) + raw.ljust(12, b'\0')


def loadp_launch(target, arguments, appmgr, *, suspended=False, working_directory=None, mapping_file=None,
                 priority=None, stack_size=None, raw_path=False):
    title = not raw_path and loadp_is_title(target)
    if title:
        if suspended:
            raise ValueError('Starting suspended requires a SELF path')
        if working_directory is not None or mapping_file is not None:
            raise ValueError('Working directory and mapping file require a SELF path')
        if priority is not None or stack_size is not None:
            raise ValueError('Priority and stack size require a SELF path')
        if not arguments:
            return loadp_title(LOADP_LAUNCH_TITLE, target)
    flags = LOADP_CREATE_ONLY if suspended else (LOADP_REPORT_PROCESS_LOADING if appmgr and not title else 0)
    return loadp_create_process(target, arguments, appmgr,
                                flags=flags,
                                working_directory=working_directory, mapping_file=mapping_file,
                                priority=priority, stack_size=stack_size)


def loadp_kill(target):
    if loadp_is_title(target):
        return loadp_title(LOADP_KILL_TITLE, target)
    pid = int(target, 0)
    if not 0 <= pid <= 0xffffffff:
        raise ValueError('PID must fit in 32 bits')
    return LOADP_HDR.pack(0, LOADP_KILL_PROCESS, 0) + struct.pack('<I', pid)


def loadp_module(opcode, pid, target):
    if not 0 <= pid <= 0xffffffff:
        raise ValueError('PID must fit in 32 bits; 0 selects the kernel')
    body = struct.pack('<I', pid)
    if opcode == 0x10:
        if len(target.encode()) + 1 > LOADP_PATH_MAX:
            raise ValueError('module path too long')
        body += loadp_string(target)
    elif opcode in (0x12, 0x14, 0x16):
        module = int(target, 0)
        if not 0 <= module <= 0xffffffff:
            raise ValueError('module ID must fit in 32 bits')
        body += struct.pack('<I', module)
        if opcode != 0x16:
            body += struct.pack('<I', 0)
    else:
        raise ValueError('unsupported module operation')
    return LOADP_HDR.pack(0, opcode, 0) + body


def loadp_command(operation, arguments, *, options=None):
    if operation in SAVE_DATA and len(arguments) <= 1:
        return request_payload(operation, arguments[0] if arguments else None, options=options)
    if options is not None:
        if operation not in ('launch', 'spawn', 'launch-suspended', 'spawn-suspended') or not arguments:
            raise ValueError('Process options require an AppMgr or bare SELF launch')
        if (not isinstance(options, dict) or set(options) - {'working_directory', 'mapping_file',
                                                             'priority', 'stack_size', 'raw_path'}
                or ('raw_path' in options and type(options['raw_path']) is not bool)
                or any(not isinstance(options[path], str)
                       for path in ('working_directory', 'mapping_file') if path in options)):
            raise ValueError('Invalid SELF launch options')
    if operation in ('launch', 'spawn', 'launch-suspended', 'spawn-suspended') and arguments:
        command, _, mode = operation.partition('-')
        return loadp_launch(arguments[0], arguments[1:], command == 'launch',
                            suspended=mode == 'suspended', **(options or {}))
    if operation in INSTALLED_APP_OPCODES and len(arguments) == 1:
        if not TITLE_ID.fullmatch(arguments[0]):
            raise ValueError('Expected an installed title ID such as VSDK00007')
        return loadp_title(INSTALLED_APP_OPCODES[operation], arguments[0])
    if operation == 'kill' and len(arguments) == 1:
        return loadp_kill(arguments[0])
    if operation in MODULE_COMMANDS and len(arguments) == 2:
        return loadp_module(MODULE_COMMANDS[operation], int(arguments[0], 0), arguments[1])
    if operation == 'pair' and not arguments:
        return request_payload(operation, None)
    if operation in LIVE_AREA and not arguments:
        return request_payload(operation, None)
    if (operation in LIVE_AREA or operation in TOOLS) and len(arguments) == 1:
        return request_payload(operation, arguments[0])
    raise ValueError(f'Invalid LOADP command or arguments for {operation!r}')


class LoadpClient:
    """The PC's end of LOADP, DECI4p's process loader.

    The Vita's deci4p_loadp module does the launching, through SceAppMgr or
    SceProcessmgr; this only asks.  It works on one request at a time and refuses
    a second one that arrives meanwhile, so requests queue here until the reply.
    """

    def __init__(self, send, note, host0_problem=lambda: None):
        self.send = send
        self.note = note
        self.host0_problem = host0_problem
        self.open = False
        self.waiting = None         # the opcode whose reply has not arrived
        self.waiting_create_only = False
        self.reply = None
        self.queue = []
        self.when_idle = None
        self.last = 'nothing launched'
        self.live_pids = set()
        self.on_process_end = None

    def request(self, payload, text, reply=None, path=''):
        self.queue.append((payload, text, reply, path))
        self.pump()

    def pump(self):
        if not self.open or self.waiting is not None:
            return
        if not self.queue:
            if self.when_idle is not None:
                self.when_idle()
            return
        payload, text, self.reply, path = self.queue.pop(0)
        problem = self.host0_problem() if path.lower().startswith('host0:') else None
        if problem:
            warning = f'warning: launching {path}, but {problem}'
            print(warning, file=sys.stderr, flush=True)
            self.note(warning)
        self.waiting = payload[1]
        self.waiting_create_only = self.waiting == LOADP_CREATE_PROCESS and payload[0] == LOADP_CREATE_ONLY
        self.note(f'LOADP request {self.waiting:#04x} {text}')
        self.send(payload)

    def opened(self):
        """DCMP reported the protocol open, or this host has just opened it."""
        self.open = True
        self.pump()

    def launch(self, target, arguments=(), appmgr=True):
        payload = loadp_launch(target, arguments, appmgr)
        if loadp_is_title(target) and not arguments:
            text = f'launch title {target}'
            path = ''
        else:
            text = f'{"launch" if appmgr else "spawn"} {target!r} {list(arguments)}'
            path = target
        self.request(payload, text, path=path)

    def kill(self, target):
        self.request(loadp_kill(target), f'kill {target}')

    def receive(self, payload):
        if len(payload) < 8:
            return
        echo, opcode, _ = LOADP_HDR.unpack_from(payload)
        words = struct.unpack_from(f'<{(len(payload) - 4) // 4}I', payload, 4)
        if opcode >= LOADP_NOTICE:
            name = LOADP_NOTICES.get(opcode, 'notice')
            self.note(f'LOADP {name} {opcode:#04x}: ' + ' '.join(f'{word:#x}' for word in words[:5]))
            if opcode in (0x81, 0x82):
                self.last = f'pid {words[0]:#x} {name.split()[1]}' + (
                    f' status {words[1]:#x}' if opcode == 0x81 else '')
                self.live_pids.discard(words[0])
                if self.on_process_end is not None:
                    self.on_process_end(words[0])
            return
        result = words[0]
        text = LOADP_RESULTS.get(result) or error_name(result) or 'error'
        pid = words[1] if result == 0 and len(words) > 1 else None
        self.note(f'LOADP reply {opcode:#04x} to {echo:#04x} result {result:#x} ({text})'
                  + (f' pid {pid:#x}' if pid is not None else '')
                  + (f' module {words[2]:#x}' if opcode in (0x11, 0x13, 0x15, 0x17)
                     and result == 0 and len(words) > 2 else ''))
        if (opcode in (LOADP_CREATE_PROCESS + 1, LOADP_LAUNCH_TITLE + 1) and result == 0
                and len(payload) >= 0xA4):
            # The main module: its name at +0x40 and three
            # segment records at +0x64; profile/vita_prof.py reads the text base from here.
            module = payload[0x40:0x5A].split(b'\0')[0].decode('ascii', 'replace')
            segments = struct.unpack_from('<12I', payload, 0x64)
            self.note(f'LOADP main module {module!r} segments '
                      + ' | '.join(' '.join(f'{w:#x}' for w in segments[i:i + 4])
                                   for i in range(0, 12, 4)))
        if opcode in (LOADP_CREATE_PROCESS + 1, LOADP_LAUNCH_TITLE + 1):
            state = ('created suspended' if opcode == LOADP_CREATE_PROCESS + 1 and self.waiting_create_only
                     else 'running')
            self.last = f'pid {pid:#x} {state}' if pid is not None else f'failed {result:#x} ({text})'
            if pid is not None:
                self.live_pids.add(pid)
        if self.waiting is not None and opcode == self.waiting + 1:
            if self.reply is not None and echo != self.waiting:
                return
            reply = self.reply
            self.waiting = None
            self.waiting_create_only = False
            self.reply = None
            if reply is not None:
                reply(payload)
            self.pump()

    def close(self):
        self.open = False
        self.waiting = None
        self.waiting_create_only = False
        self.reply = None
        self.queue.clear()
        self.live_pids.clear()


PROTOCOL_DBGP = 0x00020000

# DBGP sub-header at payload +0x00: version 1, a command group, the opcode, a tag the reply
# echoes; then a pid (requests) and, in replies, the result. A reply's opcode is the request's
# plus one; a failed request's reply carries the error in the result word.
DBGP_HDR = struct.Struct('<BBBBII')
DBGP_PROCESS = 0x20               # group: process list, attach and detach
DBGP_ATTACH = 0x10
DBGP_DETACH = 0x12
DBGP_SUSPEND = 0x20
DBGP_COREDUMP = 0x80              # group: core dumps
DBGP_DUMP = 0x00
DBGP_DUMP_DONE = 0x20             # notice: pid, dump id, status, the core file's path
EVENT_PROTOCOLS = {PROTOCOL_LOADP: 'loading', PROTOCOL_DBGP: 'debug', RDRFP: 'file-serving', PROTOCOL_PAMP: PA_EVENTS}
DBGP_ALREADY_ATTACHED = 0x20052


def pdump_arguments(arguments):
    options = {}
    if len(arguments) >= 2 and arguments[-2] in ('--directory', '--destination'):
        options[arguments[-2][2:]] = arguments[-1]
        arguments = arguments[:-2]
    if len(arguments) not in (1, 2):
        raise ValueError('Expected PID [full|mini] [--destination system|host|media | --directory PATH]')
    pid = int(arguments[0], 0)
    if not 0 <= pid <= 0xffffffff:
        raise ValueError('PID must fit in 32 bits')
    level = arguments[1] if len(arguments) == 2 else None
    if HEADER.size + DBGP_REQUEST.size + 4 + len(core_dump_arguments(level, **options)) > PACKET_MAX:
        raise ValueError('Core dump directory exceeds the DECI4p packet limit')
    return pid, level, options


@dataclass
class DumpJob:
    pid: int
    arguments: bytes
    snapshot: bool
    step: str = 'attach'
    resume: bool = False
    task_id: Optional[int] = None
    percent: Optional[int] = None
    cancel_requested: bool = False
    cancel_pending: bool = False
    cancel_result: Optional[int] = None
    outcome: Optional[dict] = None


@dataclass
class ApplicationJob:
    pid: int
    operation: str
    step: str = 'attach'
    outcome: Optional[dict] = None


@dataclass
class ConsoleProcessJob:
    deadline: float
    pid: int = 0


class DbgpClient:
    """Manage core dumps and application transitions on the host's DBGP connection."""

    def __init__(self, send, note):
        self.send = send
        self.note = note
        self.tag = 0
        self.job = None
        self.last = 'no core dump'
        self.completed = None
        self.when_idle = None
        self.console_snapshot_timed_out = False
        self.stopped_pids = {}

    def refresh_console_processes(self, now):
        self.job = ConsoleProcessJob(now + 2)
        self.send(PROCESS_LIST_REQUEST)

    def finish_console_processes(self):
        self.job = None
        if self.when_idle is not None:
            self.when_idle()

    def request(self, group, opcode, pid, body=b''):
        self.tag = (self.tag + 1) & 0xFF
        self.note(f'DBGP request {group:#04x}/{opcode:#04x} pid {pid:#x}')
        self.send(DBGP_REQUEST.pack(1, group, opcode, self.tag, pid) + body)

    def pdump(self, pid, level=None, completed=None, *, directory=None, destination=None, snapshot=False):
        encoded = core_dump_arguments(level, directory, destination=destination)
        self.attach(DumpJob(pid, encoded, snapshot), completed)

    def change_application(self, pid, operation, completed):
        self.attach(ApplicationJob(pid, operation), completed)

    def attach(self, job, completed):
        if self.job is not None:
            raise ValueError(f'DBGP is busy with pid {self.job.pid:#x}')
        self.job = job
        if isinstance(job, DumpJob):
            self.last = f'pid {job.pid:#x} attaching'
        self.completed = completed
        self.request(DBGP_PROCESS, DBGP_ATTACH, job.pid, bytes(4))

    def dump(self):
        job = self.job
        job.step = 'dump'
        self.last = f'pid {job.pid:#x} dumping'
        self.request(DBGP_COREDUMP, DBGP_DUMP, job.pid, bytes(4) + job.arguments)

    def info(self):
        job = self.job
        if not isinstance(job, DumpJob):
            return {}
        return dict(dump_id=job.task_id, dump_percent=job.percent, dump_stage=job.step,
                    dump_cancel_requested=job.cancel_requested, dump_cancel_result=job.cancel_result)

    def cancel_dump(self):
        job = self.job
        if not isinstance(job, DumpJob) or job.step != 'dump' or job.outcome is not None:
            raise ValueError('No native core dump can be cancelled at this stage')
        if not job.cancel_pending and job.cancel_result != 0:
            job.cancel_requested = True
            job.cancel_result = None
            self.send_cancel()
        return self.info()

    def send_cancel(self):
        job = self.job
        if job.cancel_requested and job.task_id is not None and not job.cancel_pending:
            job.cancel_pending = True
            self.request(DBGP_COREDUMP, COREDUMP_CANCEL, job.pid, struct.pack('<I', job.task_id))

    def detach(self):
        job = self.job
        job.step = 'detach'
        resume = isinstance(job, DumpJob) and job.resume
        self.request(DBGP_PROCESS, DBGP_DETACH, job.pid, struct.pack('<I', resume))

    def finish(self, text, **result):
        if isinstance(self.job, DumpJob):
            self.last = text
            operation = 'pdump'
        else:
            operation = self.job.operation
        self.note(f'DBGP {operation}: {text}')
        metadata = self.info()
        self.job = None
        completed, self.completed = self.completed, None
        if completed is not None:
            completed(message=text, **metadata, **result)
        if self.when_idle is not None:
            self.when_idle()

    def receive_dump(self, opcode, result, body, words):
        job = self.job
        if opcode == DBGP_DUMP + 1:
            if result:
                self.last = f'pid {job.pid:#x} core dump refused {describe(result, dbgp=True)}'
                job.outcome = dict(path=None, dbgp_result=result)
            elif len(words) == 2 and words[0] == job.pid and job.task_id is None:
                job.task_id = words[1]
                self.send_cancel()
        elif opcode == COREDUMP_PROGRESS and len(words) == 3:
            pid, task_id, percent = words
            if pid == job.pid and job.task_id in (None, task_id) and percent < 100:
                job.percent = percent if job.percent is None else max(job.percent, percent)
        elif opcode == DBGP_DUMP_DONE and len(words) >= 5:
            if words[0] != job.pid or job.task_id not in (None, words[1]):
                return
            try:
                pid, status, path = core_dump_notice(body)
            except ValueError as error:
                self.note(f'DBGP pdump: {error}')
                return
            job.task_id = words[1]
            if status == 0:
                self.last = f'pid {pid:#x} core file {path}'
            elif status == COREDUMP_CANCELLED:
                self.last = f'pid {pid:#x} core dump cancelled'
            else:
                self.last = f'pid {pid:#x} core dump failed {describe(status, dbgp=True)}'
            job.outcome = dict(path=path or None, dbgp_result=status, dump_cancelled=status == COREDUMP_CANCELLED)
        elif opcode == COREDUMP_CANCEL + 1 and job.cancel_pending:
            if result or words == (job.pid, job.task_id):
                job.cancel_result = result
                job.cancel_pending = False
        if job.outcome is not None and not job.cancel_pending:
            self.detach()

    def receive_application(self, opcode, result, body):
        job = self.job
        request = APPLICATION_CONTROL[job.operation]
        if job.step == 'attach' and opcode == DBGP_ATTACH + 1:
            if result:
                self.finish(f'pid {job.pid:#x} attach failed {describe(result, dbgp=True)}',
                            success=False, dbgp_result=result)
            else:
                job.step = 'application'
                self.request(DBGP_PROCESS, request, job.pid)
        elif job.step == 'application' and opcode == request + 1:
            job.outcome = dict(dbgp_result=result)
            if result == 0 and body != struct.pack('<I', job.pid):
                job.outcome['error'] = 'DBGP application reply did not identify the requested PID'
            self.detach()
        elif job.step == 'detach' and opcode == DBGP_DETACH + 1:
            native_result = job.outcome['dbgp_result']
            self.finish(f'pid {job.pid:#x} {job.operation} result {describe(native_result, dbgp=True)}'
                        f' (detach {describe(result, dbgp=True)})',
                        success=native_result == result == 0 and 'error' not in job.outcome,
                        detach_result=result, **job.outcome)

    def _handle_system_notice(self, opcode, body):
        if opcode in (0xc8, 0xca):
            try:
                notice = lifecycle_notice(opcode, body)
            except ValueError:
                return
            if notice is not None:
                self.stopped_pids.pop(notice['pid'], None)
            return
        if opcode != 0xc0:
            return
        try:
            notice = lifecycle_notice(0xc0, body)
        except ValueError:
            notice = None
        if notice is not None:
            pid = notice['pid']
            self.stopped_pids[pid] = notice
            if self.job is not None:
                return
            proc = notice['process']
            tid = notice['tid']
            name = proc.get('name') or ''
            thread = next((t for t in notice['threads'] if t['thread_id'] == tid), None)
            t_reason = thread['stop_reason'] if thread is not None else None
            if t_reason and t_reason.get('code'):
                reason_code = t_reason['code']
                reason_name = t_reason.get('sdk_name')
            else:
                p_reason = proc['stop_reason']
                reason_code = p_reason['reason']
                reason_name = p_reason.get('sdk_name')
            reason_text = f'{reason_name} ({reason_code:#x})' if reason_name else f'{reason_code:#x}'
            proc_label = f'{pid:#x} ({name})' if name else f'{pid:#x}'
            pc_text = f' pc {thread["pc"]:#x}' if thread is not None and thread.get('pc') else ''
            warning = (
                f'warning: DBGP stopped pid {proc_label} tid {tid:#x}{pc_text}: {reason_text} '
                f'with no debugger attached; process stays suspended and blocks graceful shutdown '
                f'(attach gdb, pdump {pid:#x}, or kill {pid:#x})'
            )
        else:
            if self.job is not None:
                return
            warning = (
                'warning: DBGP process stop received with no debugger attached; '
                'process stays suspended and blocks graceful shutdown (attach gdb, pdump, or kill)'
            )
        print(warning, file=sys.stderr, flush=True)
        self.note(warning)

    def receive(self, payload):
        if len(payload) < DBGP_HDR.size:
            return
        version, group, opcode, code, _, result = DBGP_HDR.unpack_from(payload)
        words = struct.unpack_from(f'<{(len(payload) - 12) // 4}I', payload, 12)
        self.note(f'DBGP {group:#04x}/{opcode:#04x} result {describe(result, dbgp=True)} '
                  + ' '.join(f'{word:#x}' for word in words[:6]))
        if version == 1 and group == DBGP_SYSTEM and result == 0:
            self._handle_system_notice(opcode, payload[DBGP_HDR.size:])
        job = self.job
        if job is None:
            return
        if isinstance(job, ConsoleProcessJob):
            if version == 1 and group == DBGP_PROCESS and opcode == 1:
                self.finish_console_processes()
            return
        if isinstance(job, ApplicationJob):
            # A successful native reply clears the request code. An error may echo it.
            if version == 1 and group == DBGP_PROCESS and code in (0, self.tag):
                self.receive_application(opcode, result, payload[DBGP_HDR.size:])
            return
        if group == DBGP_COREDUMP and job.step == 'dump':
            self.receive_dump(opcode, result, payload[DBGP_HDR.size:], words)
        elif group != DBGP_PROCESS:
            return
        elif job.step == 'attach' and opcode == DBGP_ATTACH + 1:
            if result == 0 and job.snapshot:
                job.step = 'suspend'
                self.last = f'pid {job.pid:#x} suspending'
                self.request(DBGP_PROCESS, DBGP_SUSPEND, job.pid)
            elif result == 0 or (result == DBGP_ALREADY_ATTACHED and not job.snapshot):
                self.dump()
            else:
                self.finish(f'pid {job.pid:#x} attach failed {describe(result, dbgp=True)}',
                            success=False, dbgp_result=result)
        elif job.step == 'suspend' and opcode == DBGP_SUSPEND + 1:
            if result in (0, PROCESS_SUSPENDED):
                job.resume = result == 0
                self.dump()
            else:
                self.last = f'pid {job.pid:#x} suspend failed {describe(result, dbgp=True)}'
                job.outcome = dict(path=None, dbgp_result=result)
                self.detach()
        elif job.step == 'detach' and opcode == DBGP_DETACH + 1:
            self.finish(self.last + ('' if result == 0 else f' (detach {describe(result, dbgp=True)})'),
                        success=job.outcome['dbgp_result'] == result == 0,
                        detach_result=result, **job.outcome)

    def close(self):
        self.stopped_pids.clear()
        if isinstance(self.job, ConsoleProcessJob):
            self.finish_console_processes()
        elif self.job is not None:
            self.finish(f'pid {self.job.pid:#x}: the link closed', success=False)


PROTOCOL_TTYP = 0x80030000
TTYP_PORTS = 8
TTYP_PACKET = struct.Struct('<HBBIIIQI')
TTYP_HEADER = TTYP_PACKET.size  # after the DECI4p header
TTYP_ACK = 1


def console_channel(protocol):
    if PROTOCOL_TTYP <= protocol < PROTOCOL_TTYP + TTYP_PORTS or protocol == 0x80030081:
        return protocol - PROTOCOL_TTYP
    if 0x80030090 <= protocol <= 0x80030093:
        return protocol - PROTOCOL_TTYP
    if 0x90030080 <= protocol <= 0x90030083:
        return 0x90 + (protocol & 3)
    return None


# retail-cp's power port: the last console, which no process writes.
POWER_TTYP = 7


def tty_input(text):
    """A TTYP input packet's payload: the output layout, read back by the port's tty reader."""
    data = text.encode()
    return bytes(TTYP_HEADER - 4) + struct.pack('<I', len(data)) + data


@dataclass(frozen=True)
class ConsolePacket:
    index: int
    port: int
    origin: int
    pid: int
    tid: int
    pa_ticks: int
    time_monotonic_ns: int
    data: bytes
    process_metadata: tuple = ()

    def record(self, text=None):
        return dict(index=self.index, port=self.port, origin=self.origin, pid=self.pid, tid=self.tid,
                    pa_ticks=self.pa_ticks, time_monotonic_ns=self.time_monotonic_ns,
                    text=self.data.decode('utf-8', 'replace') if text is None else text, data_hex=self.data.hex(),
                    **dict(self.process_metadata))


class ConsoleCache:
    def __init__(self, emit=None, processes=None):
        self.emit = emit
        self.processes = processes
        self.next_index = 0
        self.packets = deque(maxlen=0)

    def resize(self, packets):
        if not 0 <= packets <= 0xffffffff:
            raise ValueError('Console cache size must be an unsigned packet count')
        self.packets = deque(self.packets, maxlen=packets)

    def append(self, port, origin, pid, data, *, tid=0, pa_ticks=0):
        index = self.next_index
        self.next_index += 1
        if self.packets.maxlen:
            metadata = ()
            if self.processes is not None:
                properties = {'pid': pid}
                self.processes.annotate(properties)
                del properties['pid']
                metadata = tuple(properties.items())
            self.packets.append(ConsolePacket(index, port, origin, pid, tid, pa_ticks,
                                              time.monotonic_ns(), bytes(data), metadata))
            if self.emit is not None:
                self.emit(dict(kind='console_cache_updated', index=index, next_index=self.next_index))

    def clear(self, port=None, pid=None):
        if port is None and pid is None:
            self.packets.clear()
        else:
            self.packets = deque((row for row in self.packets if not self.channel_matches(row, port, pid)),
                                 maxlen=self.packets.maxlen)
        if self.emit is not None:
            self.emit(dict(kind='console_cache_cleared', next_index=self.next_index))

    @staticmethod
    def channel_matches(row, port, pid):
        return (port is None or row.port == port) and (pid is None or row.pid == pid)

    def history(self, index):
        if not 0 <= index <= self.next_index:
            raise ValueError('Console cache index is outside this session')
        first = self.packets[0].index if self.packets else self.next_index
        boundary = dict(kind='console_cache_snapshot', requested_index=index, first_index=first,
                        next_index=self.next_index)
        # Hold references to immutable packets while the live cache advances.
        return boundary, tuple(row for row in self.packets if row.index >= index)

    def read(self, index, port=None, pid=None, pattern=None, replacement=None):
        if not 0 <= index <= self.next_index:
            raise ValueError('Console cache index is outside this session')
        first_index = self.packets[0].index if self.packets else self.next_index
        packets = []
        for row in self.packets:
            if row.index < index or not self.channel_matches(row, port, pid):
                continue
            text = row.data.decode('utf-8', 'replace')
            if pattern is not None:
                text = match_text(text, pattern, replacement)
                if text is None:
                    continue
            packets.append(row.record(text))
        return dict(first_index=first_index, next_index=self.next_index, packets=packets)

    def query(self, options, *, clear=False):
        keys = ('port', 'pid') if clear else ('index', 'port', 'pid', 'match', 'replacement')
        if not isinstance(options, dict) or set(options) - set(keys):
            raise ValueError('Invalid console cache selection')
        for name, limit in (('index', self.next_index), ('port', 0xff), ('pid', 0xffffffff)):
            if name in options and (type(options[name]) is not int or not 0 <= options[name] <= limit):
                raise ValueError(f'Invalid console cache {name}')
        port, pid = options.get('port'), options.get('pid')
        if clear:
            self.clear(port, pid)
            return dict(next_index=self.next_index)
        pattern, replacement = options.get('match'), options.get('replacement')
        if pattern is not None and not isinstance(pattern, str):
            raise ValueError('Console cache match must be a regular expression string')
        if replacement is not None and (not isinstance(replacement, str) or pattern is None):
            raise ValueError('Console cache replacement requires a regular expression')
        try:
            compiled = re.compile(pattern) if pattern is not None else None
            if replacement is not None:
                compiled.sub(replacement, '', count=1)
            return self.read(options.get('index', 0), port, pid, compiled, replacement)
        except (re.error, IndexError) as error:
            raise ValueError(f'Invalid console cache filter ({error})') from error


class ChannelLog:
    def __init__(self, path, limit, retain):
        self.path = path
        self.limit = limit
        self.retain = retain
        self.file = None

    def write(self, text):
        if self.file is None:
            self.file = self.path.open('ab')
        data = text.encode('utf-8')
        size = self.file.tell()
        if self.limit and size and size + len(data) > self.limit:
            self.close()
            for index in range(self.retain - 1, 0, -1):
                source = self.path.with_name(f'{self.path.name}.{index}')
                if source.exists():
                    source.replace(self.path.with_name(f'{self.path.name}.{index + 1}'))
            self.path.replace(self.path.with_name(f'{self.path.name}.1'))
            self.file = self.path.open('ab')
        self.file.write(data)
        self.file.flush()

    def close(self):
        if self.file is not None:
            self.file.close()
            self.file = None


def console_log_mapping(text):
    name, equals, streams = text.partition('=')
    if (not equals or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', name)
            or re.fullmatch(r'(?:ttyp[0-7]|pid-[0-9a-f]{8})', name, re.IGNORECASE)):
        raise argparse.ArgumentTypeError('Expected a custom channel NAME=STREAM[,STREAM...]')
    ports = {console_stream(stream.strip()) for stream in streams.split(',')}
    if not all(isinstance(port, int) for port in ports):
        raise argparse.ArgumentTypeError('Custom channels require individual fixed streams')
    return name, ports


class ConsoleLogs:
    def __init__(self, directory, limit, keep, mappings, processes, *, whole_lines=False):
        self.directory = directory
        self.limit = limit
        self.keep = keep
        self.channels = [(ports, self.log(name)) for name, ports in mappings]
        self.processes = processes
        self.pending_lines = {} if whole_lines else None

    def log(self, name):
        return ChannelLog(self.directory / f'{name}.log', self.limit, self.keep)

    def write(self, event, *, include_process=True):
        text = event['text']
        if not text:
            return
        port = event['port']
        for ports, log in self.channels:
            if port not in ports:
                continue
            if self.pending_lines is None or len(ports) == 1:
                log.write(text)
            else:
                key = log, port
                pending = self.pending_lines.pop(key, '') + text.partition('\0')[0]
                # Console Output drains through the last LF in a short
                # buffer. At 255 UTF-8 bytes it drains everything.
                end = len(pending) if len(pending.encode('utf-8')) >= 255 else pending.rfind('\n') + 1
                if end:
                    log.write(pending[:end])
                if end < len(pending):
                    self.pending_lines[key] = pending[end:]
        pid = event['pid']
        if self.processes and include_process and 0 < pid < 0xffffffff:
            # PIDs can change throughout a session. Keep only the fixed log
            # writers open so process churn cannot exhaust the descriptor limit.
            with closing(self.log(f'pid-{pid:08x}')) as log:
                log.write(text)

    def close(self):
        if self.pending_lines is not None:
            self.pending_lines.clear()
        for _, log in self.channels:
            log.close()


class TtyServer:
    """TTYP0-7, the Vita's console ports.

    Kernel console writes and processes' stdout arrive as kind 0 packets; after the
    16-byte DECI4p header: +0x00 origin (0x1000 a process or user thread, 0x8000 the
    kernel), +0x02 kind, +0x04 pid, +0x18 length, +0x1c text.  Kind 2 is ttyp's notice
    that a process exited or was killed.  Each port's text goes to tty.log, one
    "[TTYPn pid]" prefix per line.
    """

    def __init__(self, port, log, note, cache=None, channel_log=None):
        self.port = port
        self.log = log
        self.note = note
        self.cache = cache
        self.channel_log = channel_log
        self.line_start = True

    def receive(self, payload):
        if len(payload) < TTYP_HEADER:
            return
        origin, kind, _, pid, tid, _, pa_ticks, length = TTYP_PACKET.unpack_from(payload)
        if kind == 2:
            self.note(f'TTYP{self.port} pid {pid:#x} exited')
            return
        if kind != 0:
            return
        data = payload[TTYP_HEADER:TTYP_HEADER + length]
        if self.cache is not None and len(data) == length:
            self.cache.append(self.port, origin, pid, data, tid=tid, pa_ticks=pa_ticks)
        if self.log is None and self.channel_log is None:
            return
        text = data.decode('utf-8', 'replace')
        out = []
        for ch in text:
            if self.line_start:
                out.append(f'{time.monotonic():.3f} [TTYP{self.port} {pid:#x}] ')
            out.append(ch)
            self.line_start = ch == '\n'
        formatted = ''.join(out)
        if not formatted:
            return
        if self.log is not None:
            self.log.write(formatted)
            self.log.flush()
        if self.channel_log is not None:
            self.channel_log.write(formatted)

    def close(self):
        if self.channel_log is not None:
            self.channel_log.close()


PIPE_FRAME = struct.Struct('<I')


class PipeServer:
    """A protocol relayed to a control-socket client ("pipe PROTOCOL").

    The client and this host exchange frames of a u32 length and a DECI4p payload (the
    packet after its 16-byte header). Payloads the client sends go to the Vita on the
    protocol; payloads the Vita sends on it go to the client. profile/vita_prof.py uses it
    for DTRACEP.
    """

    def __init__(self, protocol, send, note):
        self.protocol = protocol
        self.send = send
        self.note = note
        self.client = None
        self.buffer = bytearray()
        self.when_idle = None

    def attach(self, client):
        self.client = client
        self.buffer.clear()

    def detach(self):
        had_client = self.client is not None
        self.client = None
        if had_client and self.when_idle is not None:
            self.when_idle()

    def from_client(self, data):
        self.buffer += data
        while len(self.buffer) >= PIPE_FRAME.size:
            size = PIPE_FRAME.unpack_from(self.buffer)[0]
            if len(self.buffer) < PIPE_FRAME.size + size:
                return
            self.forward(bytes(self.buffer[PIPE_FRAME.size:PIPE_FRAME.size + size]))
            del self.buffer[:PIPE_FRAME.size + size]

    def forward(self, payload):
        self.send(payload)

    def receive(self, payload):
        if self.client is None:
            self.note(f'pipe {self.protocol:#x}: no client for {len(payload)} bytes')
            return
        try:
            self.client.sendall(PIPE_FRAME.pack(len(payload)) + payload)
        except OSError:
            self.detach()

    def close(self):
        pass


class ConsoleInputPipe(PipeServer):
    def __init__(self, send, note, echo_input):
        super().__init__(PROTOCOL_TTYP, send, note)
        self.echo_input = echo_input
        self.echo = False
        self.pending = {}

    def forward(self, payload):
        if self.echo and len(payload) >= TTYP_HEADER:
            _, kind, _, pid, tid, tag, _, length = TTYP_PACKET.unpack_from(payload)
            if kind == 0 and length == len(payload) - TTYP_HEADER:
                self.pending[tag] = (pid, tid, payload[TTYP_HEADER:])
        super().forward(payload)

    def receive(self, payload):
        if self.pending and len(payload) == TTYP_HEADER:
            _, kind, _, pid, tid, tag, _, length = TTYP_PACKET.unpack(payload)
            sent = self.pending.get(tag)
            if kind == TTYP_ACK and length == 0 and sent is not None and sent[:2] == (pid, tid):
                del self.pending[tag]
                self.echo_input(*sent)
        super().receive(payload)

    def detach(self):
        self.pending.clear()
        self.echo = False
        super().detach()


class CpConsole:
    """Open console protocols on CP while the main host owns USB debugging."""

    def __init__(self, link, stream):
        self.link = link
        self.stream = stream
        self.announced = {}
        self.retry_at = 0

    def send(self, protocol, body):
        self.stream.record('>>', NODE_PC, NODE_VITA_SDIO, protocol, body)
        self.link.sendall(encode_packet(NODE_PC, NODE_VITA_SDIO, protocol, body))

    def dcmp(self, code, body=b''):
        self.send(PROTOCOL_DCMP, struct.pack('<BBH', 0, code, 0) + body)

    def connect(self):
        self.announced.clear()
        self.retry_at = time.monotonic() + CONNECT_RETRY
        self.dcmp(1)
        self.dcmp(0)

    def receive_dcmp(self, src, payload):
        if src < NODE_VITA_SDIO:
            return
        if len(payload) >= 0x18 and payload[:2] == b'\x02\x01':
            protocol, = struct.unpack_from('<I', payload, 4)
            if console_channel(protocol) is None:
                return
            announced = payload[0x14]
            if announced & 1:
                self.retry_at = None
                if not (announced | self.announced.get(protocol, 0)) & 2:
                    self.dcmp(4, struct.pack('<I', protocol))
                self.announced[protocol] = announced | 2
            else:
                self.announced.pop(protocol, None)
        elif len(payload) >= 8 and payload[:2] == b'\x02\x04' and payload[5] == 1:
            if payload[4] == 0x0e:
                self.announced.clear()
                self.dcmp(0)
            elif payload[4] == 0x0f and self.retry_at is None:
                self.connect()


class TargetManager:
    """The PC's end of one DECI4p link: the DCMP host side and the protocol servers.

    It connects the Vita with DCMP 0/0 when the link opens, and again when a Vita
    manager first announces a protocol or reports itself ready, because a Vita that
    starts after the link opened gets no 0/0 from the CP relay.
    A repeated 0/0 changes nothing on the Vita.  Every protocol this host serves is
    opened with 0/4 as the Vita announces it.
    """

    def __init__(self, stream, args, vita_node):
        self.stream = stream
        self.vita_node = vita_node
        self.vita_managers = set()
        self.disconnecting_units = set()
        self.wait_for_ready = getattr(args, 'wait_for_ready', False)
        self.kill_on_exit = bool(getattr(args, 'kill_on_exit', False))
        self.kill_on_exit_wait = getattr(args, 'kill_on_exit_wait', 0.15)
        self.cp_console = None
        self.cp_status = None
        self.cp_tmcp_active = False
        self.tmcp_node = None
        self.ctrlp = CtrlpClient(self.sender(PROTOCOL_CTRLP), stream.note)
        self.loadp = LoadpClient(self.sender(PROTOCOL_LOADP), stream.note, self.host0_problem)
        self.title_operations = TitleOperations(self.loadp, stream.emit)
        self.dbgp = DbgpClient(self.sender(PROTOCOL_DBGP), stream.note)
        self.loadp.on_process_end = lambda pid: self.dbgp.stopped_pids.pop(pid, None)
        self.dbgp_pipe = PipeServer(PROTOCOL_DBGP, self.send_dbgp_pipe, stream.note)
        self.dbgp_raw_process_queries = 0
        self.console_refresh_at = 0
        self.dbgp.when_idle = self.title_operations.pump
        self.dbgp_pipe.when_idle = self.release_dbgp_pipe
        self.ctrlp_pipe = PipeServer(PROTOCOL_CTRLP, self.sender(PROTOCOL_CTRLP), stream.note)
        self.tty_input_pipe = ConsoleInputPipe(self.send_console_input, stream.note, self.echo_console_input)
        tmcp_registry = getattr(args, 'tmcp_registry', None)
        if tmcp_registry is None and getattr(args, 'registry', None) is not None:
            tmcp_registry = TargetRegistry(args.registry)
        fscase = {'off': False, 'on': True, 'inherit': None}[getattr(args, 'fscase', 'off')]
        drfp = (DrfpServer(args.host0, self.sender(PROTOCOL_DRFP), stream.note,
                           stream.emit if getattr(stream, 'events', None) is not None else None,
                           case_sensitive=fscase)
                if args.host0 is not None else None)
        self.tmcp = TmcpServer(lambda: drfp.root if drfp is not None else None,
                               self.send_tmcp, stream.note, registry=tmcp_registry)
        self.servers = {
            PROTOCOL_CTRLP: self.ctrlp,
            PROTOCOL_LOADP: self.loadp,
            PROTOCOL_DBGP: self.dbgp,
            PROTOCOL_TMCP: self.tmcp,
        }
        if drfp is not None:
            self.servers[PROTOCOL_DRFP] = drfp
        tty_log = getattr(args, 'tty_log', None)
        self.console_cache = ConsoleCache(stream.emit, getattr(stream, 'console_processes', None))
        self.console_cache.resize(getattr(args, 'console_cache_size', 0))
        console_log_dir = getattr(args, 'console_log_dir', None)
        for port in range(TTYP_PORTS):
            channel_log = None
            if console_log_dir is not None and getattr(args, 'console_log_mode', 'fixed') != 'process':
                channel_log = ChannelLog(console_log_dir / f'TTYP{port}.log',
                                         args.console_log_mib * (1 << 20), args.console_log_keep)
            self.servers[PROTOCOL_TTYP + port] = TtyServer(port, tty_log, stream.note, self.console_cache, channel_log)
        # Protocols the Vita announced, with their last 2/1 status.
        self.announced = {}
        self.custom_protocols = set()
        self.release_at = None
        # --launch: asked once, LAUNCH_AFTER seconds after LOADP opens.
        self.launch = list(getattr(args, 'launch', None) or [])
        self.launch_after = getattr(args, 'launch_after', 0.0)
        self.launch_at = None
        # The connect is repeated while DfMgr sends nothing at all (connect_due).
        self.answered = False
        self.connect_at = None

    def host0_problem(self):
        """Why host0: is not served over this link, or None."""
        if PROTOCOL_DRFP not in self.servers:
            return 'no --host0 was given'
        if PROTOCOL_DRFP not in self.announced:
            return ('the Vita has announced no host0: (DRFP) on this link; a DevKit announces it '
                    'on its own USB port (--usb) unless DIP switch 0xC3 is set')
        return None

    def next_timeout(self):
        """Seconds until a timed press has to be released or --launch is due, or None."""
        cp_retry = self.cp_console.retry_at if self.cp_console is not None else None
        tmcp_poll = time.monotonic() + 0.05 if self.tmcp.has_active_processes() else None
        due = [at for at in (self.release_at, self.launch_at, self.connect_due(),
                             self.console_refresh_due(), cp_retry, tmcp_poll)
               if at is not None]
        if not due:
            return None
        return max(0.0, min(due) - time.monotonic())

    def connect_due(self):
        return None if self.answered or self.connect_at is None else self.connect_at + CONNECT_RETRY

    def run_timers(self):
        self.tmcp.poll()
        due = self.connect_due()
        if due is not None and time.monotonic() >= due:
            self.stream.note(f'DCMP: no answer {CONNECT_RETRY:g} s after the connect, connecting again')
            self.connect()
        if self.release_at is not None and time.monotonic() >= self.release_at:
            self.release_at = None
            self.ctrlp.set_pad(0)
        if self.launch_at is not None and time.monotonic() >= self.launch_at:
            self.launch_at = None
            self.loadp.launch(self.launch[0], self.launch[1:])
            self.launch = []
        due = self.console_refresh_due()
        now = time.monotonic()
        if self.cp_console is not None and self.cp_console.retry_at is not None and now >= self.cp_console.retry_at:
            self.cp_console.connect()
        if due is not None and now >= due:
            if isinstance(self.dbgp.job, ConsoleProcessJob):
                self.stream.note('DBGP console process snapshot timed out')
                self.dbgp.console_snapshot_timed_out = True
                self.dbgp.finish_console_processes()
            else:
                self.console_refresh_at = now + 1
                self.stream.console_processes.refresh = False
                self.dbgp.refresh_console_processes(now)

    def console_refresh_due(self):
        processes = getattr(self.stream, 'console_processes', None)
        if processes is None:
            return None
        if isinstance(self.dbgp.job, ConsoleProcessJob):
            return self.dbgp.job.deadline
        if (processes.refresh and not self.dbgp.console_snapshot_timed_out and self.dbgp_idle()
                and self.title_operations.active is None and not self.title_operations.pending):
            return self.console_refresh_at
        return None

    def dbgp_idle(self):
        return (bool(self.announced.get(PROTOCOL_DBGP, 0) & 1)
                and self.dbgp.job is None and self.dbgp_pipe.client is None)

    def command(self, text):
        """One line from the control socket; returns the line to answer with."""
        word = text.split()
        if not word or word[0].startswith('#'):
            return ''
        try:
            if word == ['target-protocols']:
                # A passive snapshot of the latest DCMP registrations. Never open a pipe.
                return 'ok ' + json.dumps(sorted(p for p, flags in self.announced.items() if flags & 1))
            if word in (['target-session'], ['target-session', 'details'], ['target-session', 'transport']):
                link = self.stream.sock
                session = link.session_info() if isinstance(link, NetworkLink) else None
                if session is not None and word[-1] == 'details':
                    files = self.servers[PROTOCOL_DRFP]
                    session.update(file_serving_root=str(files.root), case_sensitive_file_serving=files.case_sensitive,
                                   console_cache_size=self.console_cache.packets.maxlen)
                if session is not None and word[-1] == 'transport':
                    session.update(owner_peer=link.socket.getsockname()[:2], relay_endpoint=link.socket.getpeername()[:2])
                return 'ok ' + json.dumps(session)
            if word == ['target-busy']:
                return 'ok ' + json.dumps(dict(queue='title', busy=self.title_operations.busy))
            if word[0] == 'title-operation':
                args = json.loads(text[len(word[0]):])
                if (not isinstance(args, list) or len(args) != 2 or not isinstance(args[0], str)
                        or args[1] is not None and not isinstance(args[1], str)):
                    raise ValueError('Expected a title operation and target')
                return 'ok ' + self.title_operations.start(*args)
            if word[0] == 'title-operation-status' and len(word) == 2:
                report = self.title_operations.status(word[1])
                if report['target_pending'] and report['operation'] in ('pdump', 'snapshot'):
                    report = dict(report, **self.dbgp.info())
                return 'ok ' + json.dumps(report)
            if word[0] == 'target-submit':
                args = json.loads(text[len(word[0]):])
                if (not isinstance(args, list) or len(args) < 2
                        or args[0] is not None and not isinstance(args[0], str)
                        or not isinstance(args[1], str)):
                    raise ValueError('Expected a client ID, a target command and its arguments')
                client, operation, *arguments = args
                options = arguments.pop() if arguments and isinstance(arguments[-1], dict) else None
                if not all(isinstance(value, str) for value in arguments):
                    raise ValueError('Expected string arguments for the target command')
                if options is not None and operation not in ('launch', 'spawn', 'launch-suspended',
                                                              'spawn-suspended') and operation not in SAVE_DATA:
                    raise ValueError('Target options require a SELF launch or save data command')
                if operation in ('pdump', 'snapshot'):
                    pid, level, dump_options = pdump_arguments(arguments)
                    token = self.title_operations.enqueue(
                        operation, arguments[0], client, self.dbgp_idle,
                        lambda: self.dbgp.pdump(pid, level, self.title_operations.complete,
                                               snapshot=operation == 'snapshot', **dump_options))
                    return 'ok ' + token
                if operation in APPLICATION_CONTROL:
                    if len(arguments) != 1:
                        raise ValueError(f'Expected {operation} PID')
                    pid = int(arguments[0], 0)
                    if not 0 < pid <= 0xffffffff:
                        raise ValueError('Expected a native DBGP process ID')
                    token = self.title_operations.enqueue(
                        operation, arguments[0], client, self.dbgp_idle,
                        lambda: self.dbgp.change_application(pid, operation, self.title_operations.complete))
                    return 'ok ' + token
                payload = loadp_command(operation, arguments, options=options)
                if HEADER.size + len(payload) > PACKET_MAX:
                    raise ValueError('LOADP command exceeds the maximum DECI4p packet size')
                target = arguments[0] if arguments else None
                return 'ok ' + self.title_operations.submit(payload, operation, target, client)
            if word == ['target-cancel-current']:
                return 'ok ' + json.dumps(self.title_operations.cancel())
            if word[0] == 'target-cancel-client' and len(word) == 2:
                return 'ok ' + json.dumps(self.title_operations.cancel(word[1]))
            if word[0] == 'target-cancel-dump' and len(word) == 2:
                active = self.title_operations.active
                if (active is None or active.report['id'] != word[1]
                        or active.report['operation'] not in ('pdump', 'snapshot')):
                    raise ValueError('The operation ID is not the active core dump')
                return 'ok ' + json.dumps(self.dbgp.cancel_dump())
            if word[0] == 'file-serving-root':
                files = self.servers[PROTOCOL_DRFP]
                previous = files.root
                _, _, value = text.partition(' ')
                if value.strip():
                    files.set_root(value.strip())
                if files.root != previous:
                    self.stream.emit(dict(kind='file_serving_root_changed', previous=str(previous), root=str(files.root)))
                return 'ok ' + str(files.root)
            if word[0] == 'fscase':
                files = self.servers[PROTOCOL_DRFP]
                modes = {'inherit': None, 'on': True, 'off': False}
                if len(word) > 2 or len(word) == 2 and word[1] not in modes:
                    raise ValueError('Expected fscase [on|off|inherit]')
                if len(word) == 2:
                    setting = modes[word[1]]
                    if setting is not files.case_sensitive:
                        files.case_sensitive = setting
                        self.stream.emit(dict(kind='file_serving_case_changed', case_sensitive=setting))
                return 'ok ' + next(name for name, value in modes.items() if value is files.case_sensitive)
            if word[0] == 'hostexec':
                if len(word) > 2:
                    raise ValueError('Expected hostexec [enable|disable]')
                if len(word) == 2:
                    mode = word[1].lower()
                    if mode not in ('enable', 'disable'):
                        raise ValueError('Expected hostexec [enable|disable]')
                    self.tmcp.set_enabled(mode == 'enable')
                return 'ok ' + ('enabled' if self.tmcp.is_enabled() else 'disabled')
            if word[0] == 'cache-size' and len(word) in (1, 2):
                if len(word) == 2:
                    self.console_cache.resize(int(word[1], 0))
                return f'ok {self.console_cache.packets.maxlen}'
            if word == ['console-cache-index']:
                return f'ok {self.console_cache.next_index}'
            if word == ['console-cache-clear']:
                self.console_cache.clear()
                return f'ok {self.console_cache.next_index}'
            if word[0] in ('console-cache-query', 'console-cache-clear'):
                options = json.loads(text[len(word[0]):])
                result = self.console_cache.query(options, clear=word[0] == 'console-cache-clear')
                return 'ok ' + json.dumps(result)
            if word[0] == 'console-cache' and len(word) in (1, 2):
                index = int(word[1], 0) if len(word) == 2 else 0
                return 'ok ' + json.dumps(self.console_cache.read(index))
            if self.ctrlp_pipe.client is not None and word[0] in (
                    'buttons', 'press', 'pad', 'playpad', 'release', 'playpress', 'playboth', 'playstop',
                    'touch', 'backtouch', 'untouch', 'record', 'recordstop', 'panelinfo'):
                raise ValueError('CTRLP is in use by a pipe client')
            if word[0] == 'echo' and len(word) == 2:
                challenge = bytes.fromhex(word[1])
                if not 1 <= len(challenge) <= 32:
                    raise ValueError('echo requires 1..32 bytes in hexadecimal')
                self.dcmp(1, 0, struct.pack('<HH', 0, 0) + challenge)
                return f'ok echo {challenge.hex()}; the reply is in the packet log'
            if word[0] == 'buttons' and len(word) == 2:
                self.release_at = None
                self.ctrlp.set_pad(parse_buttons(word[1]))
                return f'ok buttons {self.ctrlp.buttons:#x}'
            if word[0] == 'press' and len(word) in (2, 3):
                # The Vita drops the emulation by itself after about 60 seconds.
                seconds = float(word[2]) if len(word) == 3 else 0.5
                if not 0 < seconds <= 60:
                    raise ValueError('SECONDS must be above 0 and at most 60')
                self.ctrlp.set_pad(parse_buttons(word[1]))
                self.release_at = time.monotonic() + seconds
                return f'ok press {self.ctrlp.buttons:#x} for {seconds:g} s'
            if word[0] in ('pad', 'playpad') and len(word) == (6 if word[0] == 'pad' else 7):
                # Buttons and both sticks; playpad drives them through a playback session.
                playback = word[0] == 'playpad'
                port = int(word[1], 0) if playback else 0
                if not 0 <= port <= 4:
                    raise ValueError('PORT must be in 0..4')
                start = 2 if playback else 1
                axes = [int(v, 0) for v in word[start + 1:]]
                if any(not 0 <= v <= 0xFF for v in axes):
                    raise ValueError('axes must be in 0..255 (128: left alone)')
                self.release_at = None
                self.ctrlp.axes = axes
                if playback:
                    self.ctrlp.play_pad(parse_buttons(word[start]), port)
                    return f'ok playpad port {port} {self.ctrlp.play_buttons:#x} axes {axes}'
                self.ctrlp.set_pad(parse_buttons(word[start]))
                return f'ok pad {self.ctrlp.buttons:#x} axes {axes}'
            if word[0] == 'release' and len(word) == 1:
                self.release_at = None
                self.ctrlp.axes = [CTRLP_ANALOG_CENTRE] * 4
                self.ctrlp.set_pad(0)
                return 'ok release'
            if word[0] == 'playpress' and len(word) == 2:
                self.ctrlp.play_pad(parse_buttons(word[1]))
                return f'ok playpress {self.ctrlp.play_buttons:#x}'
            if word[0] == 'playboth' and len(word) == 4:
                x, y = int(word[2], 0), int(word[3], 0)
                if not 0 <= x <= CTRLP_PANEL_MAX_X // 2 or not 0 <= y <= CTRLP_PANEL_MAX_Y // 2:
                    raise ValueError(f'X must be in 0..{CTRLP_PANEL_MAX_X // 2} and Y in '
                                     f'0..{CTRLP_PANEL_MAX_Y // 2}')
                self.ctrlp.play_both(parse_buttons(word[1]),
                                     [(0, CTRLP_TOUCH_FORCE, x * 2, y * 2)])
                return f'ok playboth {self.ctrlp.play_buttons:#x} at {x},{y}'
            if word[0] == 'playstop' and len(word) == 1:
                self.ctrlp.play_stop()
                return 'ok playstop'
            if word[0] in ('touch', 'backtouch') and len(word) in (3, 4):
                # Screen coordinates; the panel grid is exactly twice the screen. The rear panel
                # takes the same grid, which ctrlp clamps to its own active area (panelinfo 1).
                panel = 1 if word[0] == 'backtouch' else 0
                x, y = int(word[1], 0), int(word[2], 0)
                force = int(word[3], 0) if len(word) == 4 else CTRLP_TOUCH_FORCE
                if not 0 <= x <= CTRLP_PANEL_MAX_X // 2 or not 0 <= y <= CTRLP_PANEL_MAX_Y // 2:
                    raise ValueError(f'X must be in 0..{CTRLP_PANEL_MAX_X // 2} and Y in '
                                     f'0..{CTRLP_PANEL_MAX_Y // 2}')
                if not 0 < force <= 0xFF:
                    raise ValueError('FORCE must be in 1..255')
                self.ctrlp.touch([(0, force, x * 2, y * 2)], panel)
                return f'ok {word[0]} {x} {y} force {force}'
            if word[0] == 'untouch' and len(word) == 1:
                self.ctrlp.untouch()
                return 'ok untouch'
            if word[0] == 'record' and len(word) in (1, 2):
                channels = int(word[1], 0) if len(word) == 2 else CTRLP_CHANNEL_TOUCH
                if not 0 < channels <= 3:
                    raise ValueError('CHANNELS must be 1 (pad), 2 (touch) or 3 (both)')
                self.ctrlp.record_start(channels)
                return f'ok record channels {channels}'
            if word[0] == 'recordstop' and len(word) == 1:
                self.ctrlp.record_stop()
                return 'ok recordstop'
            if word[0] == 'panelinfo' and len(word) in (1, 2):
                panel = int(word[1], 0) if len(word) == 2 else 0
                if panel not in (0, 1):
                    raise ValueError('PANEL must be 0 or 1')
                self.ctrlp.panel_info(panel)
                return f'ok panelinfo {panel}; the reply is in the packet log'
            if word[0] in ('launch', 'spawn') and len(word) >= 2:
                # launch goes through SceAppMgr, spawn creates a bare process; a
                # title ID alone launches the installed title.
                self.loadp.launch(word[1], word[2:], appmgr=word[0] == 'launch')
                return (f'ok {word[0]} {word[1]}; the reply is in the packet log'
                        + ('' if self.loadp.open else ', once the Vita opens LOADP'))
            if word[0] == 'power' and ((len(word) == 2 and word[1] in POWER_WORDS)
                                       or (len(word) == 4 and word[1] == 'copy')
                                       or (len(word) == 3 and word[1] == 'list')
                                       or (len(word) in (4, 5) and word[1] in ('hwbp', 'hwwp'))):
                # A retail Vita has no CP to cut power: retail-cp reads TTYP7's input and asks
                # Syscon (retail-cp/words.c). "copy SRC DST" moves a file
                # over this link (host0: is DRFP), "list DIR" lists a directory, and "hwbp" and
                # "hwwp PID ADDRESS [CONTROL]" set a process's hardware breakpoint and watchpoint.
                text = ' '.join(word[1:])
                self.sender(PROTOCOL_TTYP + POWER_TTYP)(tty_input(text + '\n'))
                return f'ok power {text}; the result is on the kernel console'
            if word[0] == 'kill' and len(word) == 2:
                self.loadp.kill(word[1])
                return f'ok kill {word[1]}; the reply is in the packet log'
            if word[0] == 'pdump':
                # The legacy command defaults to the served host0: root.
                if self.dbgp_pipe.client is not None:
                    raise ValueError('DBGP is in use by a pipe client')
                pid, level, dump_options = pdump_arguments(word[1:])
                self.dbgp.pdump(pid, level, **dump_options)
                return f'ok pdump {word[1]}; "pdumpstatus" tells when the file is written'
            if word[0] == 'pdumpstatus' and len(word) == 1:
                state = 'busy' if isinstance(self.dbgp.job, DumpJob) else 'idle'
                return f'ok {state} last {self.dbgp.last}'
            if word[0] in MODULE_COMMANDS and len(word) == 3:
                payload = loadp_module(MODULE_COMMANDS[word[0]], int(word[1], 0), word[2])
                self.loadp.request(payload, ' '.join(word))
                return f'ok {word[0]}; the reply is in the packet log'
            if word[0] == 'connect' and len(word) == 1:
                # DfMgr answers a 0/0 with a 2/1 for every protocol it has
                # registered, so this picks up ones registered after the first.
                self.dcmp(0, 0)
                return 'ok connect; the announcements are in the packet log'
            if word[0] == 'launchstatus' and len(word) == 1:
                return (f'ok loadp {"open" if self.loadp.open else "closed"} '
                        f'queued {len(self.loadp.queue)} last {self.loadp.last}')
            if word[0] == 'status' and len(word) == 1:
                contacts = ' '.join(f'{x // 2},{y // 2}'
                                    for _, _, x, y in self.ctrlp.contacts) or 'none'
                return (f'ok buttons {self.ctrlp.buttons:#x} '
                        f'touch-session {"open" if self.ctrlp.touch_open else "closed"} '
                        f'pad-playback {"open" if self.ctrlp.play_open else "closed"} '
                        f'contacts {contacts}')
        except ValueError as error:
            return f'error {error}'
        return ('error commands: buttons BUTTONS | press BUTTONS [SECONDS] | release | '
                'pad BUTTONS LX LY RX RY | playpad PORT BUTTONS LX LY RX RY | '
                'playpress BUTTONS | playstop | touch X Y [FORCE] | untouch | status | '
                'hostexec [enable|disable] | '
                'launch PATH_OR_TITLEID [ARG...] | spawn PATH [ARG...] | connect | echo HEX | '
                'kill PID_OR_TITLEID | launchstatus | pdump PID [full|mini] | pdumpstatus | '
                'moduleload PID PATH | '
                'modulestart PID ID | modulestop PID ID | moduleunload PID ID | '
                'pipe PROTOCOL (the connection then carries binary frames)')

    def pipe(self, protocol, client, *, echo=False):
        """Relays PROTOCOL to a control client, opening it on the Vita (0/4) if needed."""
        if echo and protocol != PROTOCOL_TTYP:
            raise ValueError('Console echo is available on the TTYP0 input pipe')
        if protocol == PROTOCOL_DBGP:
            if self.dbgp.job is not None:
                raise ValueError('DBGP is in use by a managed job')
            server = self.dbgp_pipe
        elif protocol == PROTOCOL_CTRLP:
            if (self.ctrlp.waiting or self.ctrlp.record_open or self.ctrlp.play_open
                    or self.ctrlp.touch_open or self.release_at is not None):
                raise ValueError('CTRLP is in use by the host controller')
            server = self.ctrlp_pipe
        elif protocol == PROTOCOL_TTYP:
            server = self.tty_input_pipe
        else:
            server = self.servers.get(protocol)
        if server is None:
            server = self.servers[protocol] = PipeServer(protocol, self.sender(protocol),
                                                         self.stream.note)
        if not isinstance(server, PipeServer):
            raise ValueError(f'protocol {protocol:#x} is served by this host')
        if server.client is not None:
            raise ValueError(f'protocol {protocol:#x} already has a pipe client')
        announcements = (self.cp_console.announced if protocol == PROTOCOL_TTYP and self.cp_console is not None
                         else self.announced)
        status = announcements.get(protocol)
        if status is None:
            raise ValueError(f'the Vita has not announced protocol {protocol:#x}')
        link = self.stream.sock
        if isinstance(link, NetworkLink) and protocol not in link.registered_protocols:
            link.register_protocol(protocol)
        server.attach(client)
        if server is self.tty_input_pipe:
            server.echo = echo
        if not status & 2:
            # A 0/4 is never acknowledged on the wire, so the announced status keeps saying
            # closed: remember the open, or every later pipe re-opens the protocol. A second
            # 0/4 for DTRACEP, right before the next session's first packet, hangs a real
            # PCH-2000.
            self.dcmp(0, 4, struct.pack('<I', protocol))
            self.announced[protocol] = status | 2
        self.custom_protocols.add(protocol)
        return server

    def sender(self, protocol):
        return lambda payload: self.stream.send(NODE_PC, self.vita_node, protocol, payload)

    def send_tmcp(self, payload):
        if self.cp_tmcp_active and self.cp_status is not None:
            self.stream.record('>>', NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP, payload)
            self.cp_status.sendall(encode_packet(NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP, payload))
            return
        node = self.tmcp_node
        if node is None:
            link = self.stream.sock
            if isinstance(link, NetworkLink) and PROTOCOL_TMCP in link.routes:
                node = link.routes[PROTOCOL_TMCP][0] & 0xffff
        self.stream.send(NODE_PC, node or self.vita_node, PROTOCOL_TMCP, payload)

    def send_console_input(self, payload):
        if self.cp_console is not None:
            self.cp_console.send(PROTOCOL_TTYP, payload)
        else:
            self.stream.send(NODE_PC, self.vita_node, PROTOCOL_TTYP, payload)

    def send_dbgp_pipe(self, payload):
        if len(payload) >= 4 and payload[1:3] == PROCESS_LIST_REQUEST[1:3]:
            self.dbgp_raw_process_queries += 1
        self.dbgp.send(payload)

    def release_dbgp_pipe(self):
        self.dbgp_raw_process_queries = 0
        self.title_operations.pump()

    def observe_console_processes(self, protocol, payload):
        processes = getattr(self.stream, 'console_processes', None)
        if processes is None:
            return
        try:
            if protocol == PROTOCOL_LOADP and len(payload) >= 8:
                opcode = payload[1]
                if opcode in (1, 7) and not struct.unpack_from('<I', payload, 4)[0]:
                    processes.loaded(process_load_info(payload))
                elif opcode in (0x80, 0x81, 0x82):
                    notice = process_notice(payload, opcode)
                    if opcode == 0x80:
                        processes.observe(notice['pid'])
                    else:
                        processes.forget(notice['pid'])
            elif protocol == PROTOCOL_DBGP and len(payload) >= DBGP_HDR.size:
                version, group, opcode, _, _, result = DBGP_HDR.unpack_from(payload)
                body = payload[DBGP_HDR.size:]
                if version != 1 or result:
                    return
                if group == DBGP_PROCESS and opcode == 1:
                    processes.snapshot(parse_processes(body))
                elif group == DBGP_SYSTEM and opcode in (0xc6, 0xc8, 0xca):
                    notice = lifecycle_notice(opcode, body)
                    if opcode == 0xc6:
                        processes.observe(notice['pid'])
                    else:
                        processes.forget(notice['pid'])
        except (ValueError, struct.error):
            # Legacy and short replies remain valid for other host consumers.
            pass

    def echo_console_input(self, pid, tid, data):
        ticks = self.stream.echo_console_input(pid, tid, data)
        self.console_cache.append(0, 0x1000, pid, data, tid=tid, pa_ticks=ticks)

    def dcmp(self, kind, code, body=b''):
        self.stream.send(NODE_PC, self.vita_node, PROTOCOL_DCMP,
                         struct.pack('<BBH', kind, code, 0) + body)

    def start(self):
        """Connects: the Vita answers with a 2/1 status for every registered protocol."""
        if self.wait_for_ready:
            self.stream.note('waiting for a genuine manager ready/status announcement')
            return
        self.connect()

    def connect(self):
        """Disconnect, then connect: DfMgr replays a 2/1 for every registered protocol.

        Early in a boot nothing is registered yet and the replay is empty; each protocol sends its
        2/1 when it registers. connect_due repeats the pair only while the Vita sends nothing at
        all: a 0/1 makes DfMgr tell every client it disconnected, and ttyp drops a port's
        pending input then. (A link that stayed silent after the PC's first transfers was
        dbgusb's lost wakeup, fixed in retail-cp, dbgusb_wake_pending.)
        """
        self.vita_managers.add(self.vita_node)
        self.answered = False
        self.connect_at = time.monotonic()
        self.dcmp(0, 1)
        self.dcmp(0, 0)

    def receive(self, src, dst, protocol, reserved, payload):
        if protocol == PROTOCOL_DCMP or (protocol in self.custom_protocols and self.stream.subscribers):
            if callback := custom_protocol_callback(self.custom_protocols, src, protocol, payload):
                self.stream.emit(callback)
                if callback['callback'] == 'OnStatusForceUnregistered':
                    revoked = callback['protocol']
                    self.custom_protocols.discard(revoked)
                    if isinstance(self.stream.sock, NetworkLink):
                        self.stream.sock.registered_protocols.discard(revoked)
        if protocol == PROTOCOL_DCMP:
            self.receive_dcmp(src, payload)
            return
        if protocol == PROTOCOL_LOADP:
            self.title_operations.receive_loadp_loading(payload)
        self.observe_console_processes(protocol, payload)
        if protocol == PROTOCOL_DBGP:
            if len(payload) >= DBGP_HDR.size and payload[1:3] == bytes((DBGP_PROCESS, 1)):
                late = self.dbgp.console_snapshot_timed_out
                if self.dbgp_raw_process_queries:
                    self.dbgp_raw_process_queries -= 1
                elif late:
                    # Keep a belated console reply out of a subsequently opened debugger pipe.
                    return
            if self.dbgp_pipe.client is not None:
                self.dbgp_pipe.receive(payload)
                return
        if protocol == PROTOCOL_CTRLP and self.ctrlp_pipe.client is not None:
            self.ctrlp_pipe.receive(payload)
            return
        if (protocol == PROTOCOL_TTYP and self.tty_input_pipe.client is not None
                and len(payload) >= TTYP_HEADER and payload[2] == TTYP_ACK):
            self.tty_input_pipe.receive(payload)
            return
        if protocol == PROTOCOL_TMCP and src >= NODE_VITA_SDIO:
            self.tmcp_node = src
        server = self.servers.get(protocol)
        if server is None:
            if console_channel(protocol) is not None and (event := packet_event('<<', protocol, payload)) is not None:
                self.console_cache.append(event['port'], event['origin'], event['pid'], bytes.fromhex(event['data_hex']),
                                          tid=event['tid'], pa_ticks=event['pa_ticks'])
                return
            self.stream.note(f'no server for protocol {protocol:#x} from {src:#06x}')
            return
        server.receive(payload)

    def receive_dcmp(self, src, payload):
        self.handle_dcmp(src, payload)
        # After the handling: a 0x0F/1 that answers this host's own connect must not connect again.
        if len(payload) >= 4 and payload[0] == 2:
            self.answered = True

    def handle_dcmp(self, src, payload):
        self.title_operations.receive_dcmp(payload)
        if len(payload) < 4:
            return
        kind, code = payload[0], payload[1]
        if (kind, code) == (2, 0):
            if len(payload) < 5 or payload[4] == 0:
                self.tmcp.reset()
        elif (kind, code) == (2, 1) and len(payload) >= 0x18:
            protocol, version, limit, node = struct.unpack_from('<IIIH', payload, 0x04)
            status = payload[0x14]
            self.announced[protocol] = status
            self.stream.note(f'DCMP {src:#06x} protocol {protocol:#x} version {version:#x} '
                             f'limit {limit:#x} node {node:#06x} status {status:#x}')
            if src >= NODE_VITA_SDIO and src not in self.vita_managers:
                self.vita_managers.add(src)
                self.dcmp(0, 0)
            if protocol == PROTOCOL_TMCP and status & 1:
                if node >= NODE_VITA_SDIO:
                    self.tmcp_node = node
                elif src >= NODE_VITA_SDIO:
                    self.tmcp_node = src
            # Registered and not yet open: open the protocols this host serves.
            # The Vita sends nothing back for an open.
            cp_owned = self.cp_console is not None and console_channel(protocol) is not None
            if protocol in self.servers and status & 1 and not status & 2 and not cp_owned:
                if protocol == PROTOCOL_TMCP and node == NODE_VITA_SDIO and self.vita_node != NODE_VITA_SDIO:
                    self.stream.send(NODE_PC, NODE_VITA_SDIO, PROTOCOL_DCMP,
                                     struct.pack('<BBHI', 0, 4, 0, protocol))
                else:
                    self.dcmp(0, 4, struct.pack('<I', protocol))
            if protocol == PROTOCOL_TMCP:
                self.tmcp.on_protocol_status(status)
            if protocol == PROTOCOL_LOADP and status & 1:
                # Open now either way; the Vita confirms no 0/4.
                self.loadp.opened()
                if self.launch and self.launch_at is None:
                    self.launch_at = time.monotonic() + self.launch_after
            elif protocol == PROTOCOL_LOADP:
                self.loadp.open = False
            if protocol == PROTOCOL_DBGP and status & 1:
                self.title_operations.pump()
        elif (kind, code) == (2, 2) and len(payload) >= 0x0C:
            protocol, alias = struct.unpack_from('<II', payload, 0x04)
            self.stream.note(f'DCMP {src:#06x} protocol {protocol:#x} alias {alias:#x}')
        elif (kind, code) == (2, 5) and src == NODE_PC:
            self.custom_protocols.clear()
            link = self.stream.sock
            if isinstance(link, NetworkLink):
                # The relay uses this notice for both session and protocol
                # revocation. Require a fresh verified connect before reporting ownership.
                link.connected_hardware_id = None
        elif (kind, code) == (2, 4) and len(payload) >= 0x08:
            subject, state, _, unit = payload[4:8]
            self.stream.note(f'DCMP {src:#06x} status subject {subject:#x} state {state:#x} '
                             f'unit {unit}')
            if (subject, state) in ((0x0F, 1), (0x0E, 1)):
                # 0x0F/1: DfMgr started with its transports up; 0x0E/1: resume
                # sysevent 0x100000.  Either way the temporary
                # disconnect is over and DfMgr's 0x100002 handler waits, 100
                # retries (22 s) long, for every unit that was connected at the
                # suspend to be connected again by a 0/0.  The resume status
                # names unit 0 only, so forget every unit: the next suspend's
                # 0x8E/0 for unit 1 needs its 0/6 again or DfMgr answers busy to
                # ScePower forever (2026-09-22).
                self.disconnecting_units.clear()
                if (subject, state) == (0x0E, 1):
                    # The resume waits for a plain 0/0 (no 0/1 first).
                    self.dcmp(0, 0)
                elif self.answered:
                    # DfMgr's link came up again under a connected host: connect afresh.
                    self.connect()
                else:
                    # DfMgr started after this host's connect went out, on a link that was
                    # open before the Vita booted, and the connect reached nobody: the
                    # protocols registered so far (DRFP, LOADP) are announced only on a
                    # connect. A plain 0/0 connects it; to a connected DfMgr it changes nothing.
                    self.dcmp(0, 0)
            elif subject in (0x8E, 0x8F) and state == 0:
                # Sony Target Manager performs a temporary target disconnect here. On the
                # direct Vita USB link 0/1 or 0/3 goes straight to DfMgr. Across the CP link,
                # its PC-only 0/6 command asks genuine dfcpm to send that disconnect to the
                # selected SDIO unit, which lets the matching suspend callback finish.
                if unit not in self.disconnecting_units:
                    self.disconnecting_units.add(unit)
                    disconnect_kind = 1 if subject == 0x8E else 3
                    if src == NODE_CP:
                        self.dcmp(0, 6, struct.pack('<BBH', disconnect_kind, unit, 0))
                    else:
                        self.dcmp(0, disconnect_kind)
        elif kind == 3 and len(payload) >= 0x14:
            word, _, _, protocol, _ = HEADER.unpack_from(payload, 0x04)
            reason = {2: 'no such protocol', 3: 'receiver overflow'}.get(code, f'code {code}')
            self.stream.note(f'DCMP {src:#06x} {reason}: protocol {protocol:#x}')
            if code == 2 and protocol == PROTOCOL_TMCP:
                orig_len = word & 0xffffff
                orig_end = 0x04 + orig_len if HEADER.size <= orig_len <= len(payload) - 4 else len(payload)
                self.tmcp.on_no_protocol(payload[0x14:orig_end])

    def close(self):
        if getattr(self, 'kill_on_exit', False) and self.loadp.open and self.loadp.live_pids:
            sent = 0
            for pid in sorted(self.loadp.live_pids):
                try:
                    self.stream.note(f'LOADP kill-on-exit pid {pid:#x}')
                    self.loadp.send(loadp_kill(f'{pid:#x}'))
                    sent += 1
                except (OSError, RuntimeError):
                    break
            self.loadp.live_pids.clear()
            wait = getattr(self, 'kill_on_exit_wait', 0.15)
            if sent and wait > 0:
                time.sleep(wait)
        self.title_operations.pending.clear()
        try:
            for server in self.servers.values():
                server.close()
        finally:
            self.title_operations.clear()


USB_VENDOR = 0x054C
USB_PRODUCT = 0x04CD
CP_USB_PRODUCT = 0x0432


class UsbLink:
    """The PC's end of the Vita's USB cable, through this machine's USB stack.

    An ordinary libusb program bound to the 054C:04CD (or the CP's 054C:0432);
    the DECI4p stream is that device's bulk endpoint pair.

    It stands in for a socket so serve_link() can poll it: a reader thread owns
    the IN endpoint, because libusb offers no descriptor to select on, and
    forwards what it reads to a socketpair.  Reading one packet at a time keeps
    a transfer that does not end on a short packet from being lost to a timeout.
    """

    def __init__(self, timeout=1000, product=USB_PRODUCT, *, device=None, drain=False):
        import usb.core
        import usb.util
        from host_compat import usb_find

        self.timeout = timeout
        if device is None:
            device = usb_find(idVendor=USB_VENDOR, idProduct=product)
        if device is None:
            raise RuntimeError(
                f'no {USB_VENDOR:04x}:{product:04x} on this machine')
        # A SET_CONFIGURATION resets the endpoints: retail's dbgusb then never sees the
        # OUT transfers that follow. Only configure a device that is not configured yet.
        try:
            try:
                configuration = device.get_active_configuration()
            except usb.core.USBError:
                device.set_configuration()
                configuration = device.get_active_configuration()
            # DECI4p is the vendor interface: on retail other plugins' USB functions can share the
            # device ahead of it (udcd_uvc's video interfaces), and their kernel drivers stay bound.
            interface = (usb.util.find_descriptor(configuration, bInterfaceClass=0xff) or
                         configuration[(0, 0)])
            try:
                if device.is_kernel_driver_active(interface.bInterfaceNumber):
                    device.detach_kernel_driver(interface.bInterfaceNumber)
            except (NotImplementedError, usb.core.USBError):
                pass

            def endpoint(direction):
                return usb.util.find_descriptor(interface, custom_match=lambda e: (
                    usb.util.endpoint_direction(e.bEndpointAddress) == direction and
                    usb.util.endpoint_type(e.bmAttributes) == usb.util.ENDPOINT_TYPE_BULK))

            self.device = device
            self.product = product
            self.reader_endpoint = endpoint(usb.util.ENDPOINT_IN)
            self.writer_endpoint = endpoint(usb.util.ENDPOINT_OUT)
            if self.reader_endpoint is None or self.writer_endpoint is None:
                raise RuntimeError('the device has no bulk endpoint pair')
            usb.util.claim_interface(device, interface)
        except usb.core.USBError as error:
            with suppress(Exception):
                usb.util.dispose_resources(device)
            raise UsbAccessError(
                getattr(error, 'errno', None) or errno.EIO,
                format_usb_error(USB_VENDOR, product, error),
            ) from None
        self.packet = self.writer_endpoint.wMaxPacketSize
        # SceDbgUsb (054c:04cd) ends every bulk IN transfer with a short packet or ZLP, so larger
        # reads complete immediately on small DECI4p packets while cutting VCP/dump USB transfers 64x.
        self.read_size = VITA_USB_READ_SIZE if product == USB_PRODUCT else self.packet
        self.read_error = None
        self.drained_bytes = self._drain_stale_in() if drain else 0
        self._async_reader = AsyncUsbBulkInReader.create(
            self.device, self.reader_endpoint, self.read_size,
            num_transfers=2 if product == USB_PRODUCT else 1,
        )
        self.host, self.worker = socket.socketpair()
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.read_endpoint, daemon=True)
        self.thread.start()

    def _drain_stale_in(self, max_bytes=2 * 1024 * 1024, max_seconds=2.0, max_halts=32):
        """Drain finite stale residue left in the bulk IN FIFO from a prior unclean disconnect."""
        return drain_usb_in(
            self.device, self.reader_endpoint, self.read_size,
            max_bytes=max_bytes, max_seconds=max_seconds, max_halts=max_halts,
        )

    def describe(self):
        return (f'attached to {USB_VENDOR:04x}:{self.product:04x} on bus {self.device.bus} '
                f'device {self.device.address}, bulk IN '
                f'{self.reader_endpoint.bEndpointAddress:#04x} OUT '
                f'{self.writer_endpoint.bEndpointAddress:#04x}, {self.packet}-byte packets')

    def fileno(self):
        return self.host.fileno()

    def recv(self, size):
        return self.host.recv(size)

    def sendall(self, data):
        import usb.core

        try:
            self.writer_endpoint.write(data, self.timeout)
            # SceDbgUsb ends an OUT transfer on a short packet, so a packet-sized
            # write needs a zero-length one to say the transfer is over.
            if len(data) % self.packet == 0:
                self.writer_endpoint.write(b'', self.timeout)
        except usb.core.USBTimeoutError:
            # dbgusb takes no OUT transfer while one of its IN transfers waits for a PC that
            # is gone (a host killed mid-link): the link stays stuck,
            # whatever is sent. A port reset restarts the device's endpoints so the host can
            # reattach cleanly.
            self.stopping.set()
            with suppress(Exception):
                self.device.reset()
            raise UsbLinkLost('the Vita took no USB write: its port was reset') from None
        except usb.core.USBError as error:
            self.stopping.set()
            raise UsbLinkLost(f'USB write: {error}') from None

    def read_endpoint(self):
        import usb.core

        if self._async_reader is not None:
            try:
                self._async_reader.run(self.worker.sendall, self.stopping)
            except usb.core.USBError as error:
                self.read_error = error
                print(f'USB read: {error}', file=sys.stderr, flush=True)
        else:
            while not self.stopping.is_set():
                try:
                    data = self.reader_endpoint.read(self.read_size, self.timeout)
                except usb.core.USBTimeoutError:
                    continue
                except usb.core.USBError as error:
                    self.read_error = error
                    print(f'USB read: {error}', file=sys.stderr, flush=True)
                    break
                try:
                    if data:
                        self.worker.sendall(bytes(data))
                except OSError:
                    break
        with suppress(OSError):
            self.worker.close()

    def close(self):
        import usb.util

        self.stopping.set()
        if self._async_reader is not None:
            self._async_reader.cancel()
        with suppress(OSError):
            self.host.close()
        self.thread.join(timeout=2 * self.timeout / 1000)
        with suppress(Exception):
            usb.util.dispose_resources(self.device)


def local_peer_uid(client):
    try:
        if hasattr(socket, 'SO_PEERCRED'):
            _, uid, _ = struct.unpack('=iII', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            return uid
        if hasattr(socket, 'LOCAL_PEERCRED'):
            credentials = client.getsockopt(0, socket.LOCAL_PEERCRED, 256)  # SOL_LOCAL, struct xucred
            version, uid = struct.unpack_from('=II', credentials)
            if version == 0:
                return uid
    except (OSError, struct.error):
        pass
    return None


def serve_link(sock, control, stream, manager, cp_status=None, *, cp_console=None, allow_control_release=False):
    """Runs one DECI4p link, taking input commands from the control socket meanwhile."""
    clients = {}    # control client -> incomplete command line
    pipes = {}      # control client -> PipeServer, once it asked for "pipe PROTOCOL"
    histories = {}  # send retained console packets before that subscriber's live queue
    lifecycle_observers = set()
    cp_stream = Deci4pStream(None, None)
    release_client = None
    if cp_status is not None and manager.cp_status is None:
        manager.cp_status = cp_status

    def disconnect_client(client):
        nonlocal release_client
        if client is release_client:
            release_client = None
        del clients[client]
        stream.subscribers.pop(client, None)
        lifecycle_observers.discard(client)
        histories.pop(client, None)
        if pipe := pipes.pop(client, None):
            pipe.detach()
        client.close()

    def release_busy():
        # A lifecycle observer opts in to finishing its local event stream
        # while its independently selected relay observer receives the release.
        active = clients.keys() - lifecycle_observers
        return (len(active) != 1 or manager.title_operations.busy or manager.loadp.waiting is not None
                or manager.loadp.queue or manager.dbgp.job is not None or manager.launch
                or manager.release_at is not None)

    def close_cp_status(readable=()):
        nonlocal cp_status, cp_console
        if cp_console is not None:
            stream.note('CP console link closed')
            client = manager.tty_input_pipe.client
            if client in clients:
                if client in readable:
                    readable.remove(client)
                disconnect_client(client)
            else:
                manager.tty_input_pipe.detach()
            manager.cp_console = cp_console = None
        else:
            stream.note('CP title status link closed')
        if manager.cp_tmcp_active:
            manager.tmcp.reset()
        manager.cp_tmcp_active = False
        manager.cp_status = None
        cp_status = None

    returned_client = None
    try:
        while True:
            for client, (_, queue) in list(stream.subscribers.items()):
                if len(queue) > EVENT_QUEUE_LIMIT:
                    stream.note('control: disconnecting an event subscriber that fell behind')
                    disconnect_client(client)
            pending = getattr(sock, 'pending', None)
            if pending:
                for frame in pending:
                    for packet in stream.packets(frame, skip_console=cp_console is not None):
                        manager.receive(*packet)
                pending.clear()
            sources = [sock, *clients] + ([control] if control is not None else [])
            if cp_status is not None:
                sources.append(cp_status)
            writers = [client for client, (_, queue) in stream.subscribers.items() if queue or client in histories]
            readable, writable, _ = select.select(sources, writers, [], manager.next_timeout())
            manager.run_timers()
            if cp_status is not None and cp_status in readable:
                readable.remove(cp_status)
                try:
                    data = cp_status.recv(0x10000)
                except OSError:
                    data = b''
                if not data:
                    close_cp_status(readable)
                else:
                    for packet in cp_stream.packets(data):
                        src, dst, protocol, reserved, payload = packet
                        if protocol == PROTOCOL_DCMP and (payload.startswith(SYSTEM_ERROR_NOTICE)
                                                          or payload[:2] in (b'\x02\x01', b'\x02\x04')):
                            stream.record('<<', src, dst, protocol, payload)
                        if protocol == PROTOCOL_DCMP and src >= NODE_VITA_SDIO:
                            if manager.title_operations.receive_dcmp(payload):
                                stream.note(f'CP DCMP title status {src:#06x}: {payload.hex(" ")}')
                            if cp_console is not None:
                                try:
                                    cp_console.receive_dcmp(src, payload)
                                except UsbLinkLost:
                                    close_cp_status(readable)
                                    break
                            if (len(payload) >= 0x18 and payload[:2] == b'\x02\x01'
                                    and struct.unpack_from('<I', payload, 4)[0] == PROTOCOL_TMCP):
                                status = payload[0x14]
                                manager.announced[PROTOCOL_TMCP] = status
                                manager.cp_tmcp_active = True
                                manager.tmcp_node = NODE_VITA_SDIO
                                if status & 1 and not status & 2:
                                    open_body = struct.pack('<BBHI', 0, 4, 0, PROTOCOL_TMCP)
                                    stream.record('>>', NODE_PC, NODE_VITA_SDIO, PROTOCOL_DCMP, open_body)
                                    try:
                                        cp_status.sendall(encode_packet(NODE_PC, NODE_VITA_SDIO, PROTOCOL_DCMP, open_body))
                                    except OSError:
                                        close_cp_status(readable)
                                        break
                                manager.tmcp.on_protocol_status(status)
                            elif len(payload) >= 4 and payload[:2] == b'\x02\x00':
                                if len(payload) < 5 or payload[4] == 0:
                                    manager.tmcp.reset()
                            elif len(payload) >= 0x14 and payload[:2] == b'\x03\x02':
                                word, _, _, bounced_proto, _ = HEADER.unpack_from(payload, 0x04)
                                if bounced_proto == PROTOCOL_TMCP:
                                    orig_len = word & 0xffffff
                                    orig_end = 0x04 + orig_len if HEADER.size <= orig_len <= len(payload) - 4 else len(payload)
                                    manager.tmcp.on_no_protocol(payload[0x14:orig_end])
                        elif protocol == PROTOCOL_TMCP and src >= NODE_VITA_SDIO:
                            stream.record('<<', src, dst, protocol, payload)
                            manager.cp_tmcp_active = True
                            manager.tmcp_node = src
                            manager.receive(*packet)
                        elif cp_console is not None and console_channel(protocol) is not None:
                            stream.record('<<', src, dst, protocol, payload)
                            manager.receive(*packet)
            if control is not None and control in readable:
                readable.remove(control)
                client, _ = control.accept()
                clients[client] = b''
            if sock in readable:
                readable.remove(sock)
                try:
                    data = sock.recv(0x10000)
                except ConnectionResetError:
                    data = b''
                if not data:
                    return
                for packet in stream.packets(data, skip_console=cp_console is not None):
                    manager.receive(*packet)
            if release_client in readable:
                # The launcher closes its other pipes first. Process their EOF before release.
                readable.remove(release_client)
                readable.append(release_client)
            for client in readable:
                try:
                    data = client.recv(0x10000)
                except BlockingIOError:
                    continue
                except ConnectionResetError:
                    data = b''
                if not data or client in stream.subscribers:
                    disconnect_client(client)
                    continue
                if client in pipes:
                    pipes[client].from_client(data)
                    continue
                data = clients[client] + data
                while b'\n' in data:
                    head, _, data = data.partition(b'\n')
                    line = head.decode('utf-8', 'replace')
                    words = line.split()
                    if client is release_client:
                        if words != ['release-session'] or data:
                            reply = 'error expected release-session on the dedicated connection'
                        elif release_busy():
                            reply = 'error the registered host still has another client or a pending operation'
                        else:
                            del clients[client]
                            returned_client = client
                            return client  # The caller answers after the two native release ACKs.
                    elif words == ['prepare-session-release']:
                        from host_compat import same_local_user
                        if data or not allow_control_release or not same_local_user(client, local_peer_uid):
                            reply = 'error session release requires an opted-in local registered host owned by this user'
                        elif release_busy():
                            reply = 'error the registered host still has another client or a pending operation'
                        else:
                            release_client = client
                            reply = 'ok session-release ready'
                    elif words == ['release-session']:
                        reply = 'error session release requires the dedicated prepared connection'
                    elif words and words[0] == 'events':
                        lifecycle = words[1:2] == ['monitor'] and words[-1] == 'lifecycle'
                        if lifecycle:
                            words = words[:-1]
                        event_viewer = words == ['events', 'monitor', 'event-viewer']
                        if len(words) == 4 and words[1:3] == ['console', 'from'] and not data:
                            try:
                                boundary, cached = manager.console_cache.history(int(words[3], 10))
                            except ValueError as error:
                                reply = f'error {error}'
                            else:
                                client.setblocking(False)
                                stream.subscribers[client] = ('console', bytearray())
                                records = chain((boundary,),
                                                (dict(kind='console_output', cached=True, **row.record()) for row in cached))
                                histories[client] = (bytearray(b'ok events console\n'), records)
                                break
                        elif not data and (event_viewer or len(words) == 2 and words[1] in EVENT_CHANNELS):
                            client.setblocking(False)
                            ack = f'ok events {words[1]}\n'.encode()
                            queue = bytearray(ack)
                            if words[1] == 'monitor':
                                files = manager.servers[PROTOCOL_DRFP]
                                current = dict(kind='file_serving_root_state', source='snapshot', root=str(files.root),
                                               time_monotonic_ns=time.monotonic_ns())
                                root = (json.dumps(current, separators=(',', ':')) + '\n').encode()
                                if event_viewer:
                                    snapshot = root + b''.join(stream.event_viewer_schemas.values())
                                    queue = bytearray(f'ok events monitor {len(snapshot)}\n'.encode())
                                    queue.extend(snapshot)
                                else:
                                    queue.extend(root)
                            stream.subscribers[client] = (words[1], queue)
                            if lifecycle:
                                lifecycle_observers.add(client)
                            break
                        else:
                            reply = 'error expected events ' + '|'.join(EVENT_CHANNELS) + ' on a dedicated connection'
                    elif words and words[0] == 'pipe':
                        try:
                            if len(words) < 2 or words[2:] not in ([], ['echo']):
                                raise ValueError('Expected pipe PROTOCOL [echo]')
                            protocol = int(words[1], 0)
                            pipes[client] = manager.pipe(protocol, client, echo=bool(words[2:]))
                            reply = f'ok pipe {protocol:#x}'
                        except ValueError as error:
                            reply = f'error {error}'
                    else:
                        reply = manager.command(line)
                    if reply:
                        stream.note(f'control: {line.strip()} -> {reply}')
                        try:
                            client.sendall((reply + '\n').encode())
                        except OSError:
                            disconnect_client(client)
                            break
                    if client in pipes:
                        if data:
                            pipes[client].from_client(data)
                            data = b''
                        break
                if client in clients:
                    if len(data) >= 0x10000:
                        disconnect_client(client)
                    else:
                        clients[client] = data
            for client in writable:
                if client not in stream.subscribers:
                    continue
                _, queue = stream.subscribers[client]
                if len(queue) > EVENT_QUEUE_LIMIT:
                    continue  # The next iteration closes it before any further delivery.
                if client in histories:
                    history, records = histories[client]
                    if not history:
                        record = next(records, None)
                        if record is None:
                            del histories[client]
                        else:
                            history.extend((json.dumps(record, separators=(',', ':')) + '\n').encode())
                    if history:
                        queue = history
                if not queue:
                    continue
                try:
                    sent = client.send(queue)
                except BlockingIOError:
                    continue
                except OSError:
                    disconnect_client(client)
                else:
                    del queue[:sent]
    finally:
        for client in list(clients):
            if client is not returned_client:
                disconnect_client(client)
        stream.subscribers.clear()


def listener_socket(path, backlog, mode=None):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    sock = local_socket()
    sock.bind(str(path))
    apply_socket_mode(path, mode)
    sock.listen(backlog)
    return sock


def run_link(link, control, args, log, opened, transport='usb', cp_status=None):
    stream = Deci4pStream(link, log, getattr(args, 'events_file', None))
    process_selection = getattr(args, 'console_processes', None)
    if process_selection is not None:
        stream.console_processes = ConsoleProcesses(process_selection)
    console_log_mode = getattr(args, 'console_log_mode', 'fixed')
    mappings = getattr(args, 'console_log_map', [])
    if mappings or console_log_mode != 'fixed':
        stream.console_logs = ConsoleLogs(args.console_log_dir, args.console_log_mib * (1 << 20),
                                         args.console_log_keep, mappings, console_log_mode != 'fixed',
                                         whole_lines=getattr(args, 'console_log_lines', False))
    manager = TargetManager(stream, args, args.vita_node)
    cp_console = CpConsole(cp_status, stream) if getattr(args, 'cp_console', False) else None
    manager.cp_console = cp_console
    manager.cp_status = cp_status
    stream.note(opened)
    stream.emit(dict(kind='target_connected', transport=transport, node=args.vita_node,
                     utc_us=time.time_ns() // 1000))
    try:
        if cp_console is not None:
            cp_console.connect()
        manager.start()
        if isinstance(link, NetworkLink):
            for protocol in manager.servers:
                link.register_protocol(protocol)
        allow_release = (getattr(args, 'allow_control_release', False) and isinstance(link, NetworkLink)
                         and link.connected_hardware_id is not None)
        return serve_link(link, control, stream, manager, cp_status, cp_console=cp_console,
                          allow_control_release=allow_release)
    finally:
        if PROTOCOL_DRFP in manager.servers:
            drfp = manager.servers[PROTOCOL_DRFP]
            args.host0 = drfp.root
            args.fscase = {False: 'off', True: 'on', None: 'inherit'}[drfp.case_sensitive]
        try:
            manager.close()
        finally:
            for client in stream.subscribers:
                client.close()
            stream.subscribers.clear()
            if stream.console_logs is not None:
                stream.console_logs.close()
            stream.emit(dict(kind='target_disconnected', transport=transport, node=args.vita_node,
                             utc_us=time.time_ns() // 1000))
            stream.note('disconnected')


def _wait_with_control(control, seconds, *, sleep=time.sleep):
    """Sleep up to seconds while answering any incoming control clients with a reconnect error."""
    if control is None:
        sleep(seconds)
        return
    deadline = time.monotonic() + seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        readable, _, _ = select.select([control], [], [], min(0.2, remaining))
        if control in readable:
            try:
                client, _ = control.accept()
            except OSError:
                continue
            with client:
                with suppress(OSError):
                    client.settimeout(0.1)
                    with suppress(OSError):
                        client.recv(1024)
                    client.sendall(b'error target USB disconnected; waiting to reattach\n')


def serve_usb(args, control, log, *, link_factory=UsbLink, sleep=time.sleep):
    """Serve a direct USB or CP-USB link, reattaching automatically after USB drops."""
    product = CP_USB_PRODUCT if args.cp_usb else USB_PRODUCT
    transport_name = 'cp-usb' if args.cp_usb else 'usb'
    cp_enabled = getattr(args, 'cp_title_status', False) or getattr(args, 'cp_console', False)
    drain_in = not getattr(args, 'wait_for_ready', False)
    reconnect = not getattr(args, 'no_reconnect', False)
    attempt = 0
    announced_wait = False

    while True:
        try:
            link = link_factory(product=product, drain=drain_in)
        except (RuntimeError, UsbAccessError, UsbLinkLost, OSError):
            if attempt == 0 or not reconnect:
                raise
            if not announced_wait:
                print(f'waiting to reattach {USB_VENDOR:04x}:{product:04x}...', file=sys.stderr, flush=True)
                announced_wait = True
            _wait_with_control(control, 0.5, sleep=sleep)
            continue

        announced_wait = False
        desc = link.describe()
        if attempt > 0:
            desc = f'reattached: {desc}'
        if getattr(link, 'drained_bytes', 0):
            desc = f'{desc} (drained {link.drained_bytes} stale IN bytes)'
        print(desc, flush=True)
        try:
            if cp_enabled:
                try:
                    cp_status = closing(link_factory(product=CP_USB_PRODUCT, drain=True))
                except (RuntimeError, UsbAccessError, UsbLinkLost, OSError) as error:
                    if attempt == 0:
                        raise
                    print(f'warning: CP USB unavailable on reattach ({error}); continuing without CP',
                          file=sys.stderr, flush=True)
                    cp_status = nullcontext()
            else:
                cp_status = nullcontext()
            with cp_status as cp:
                try:
                    run_link(link, control, args, log, desc, transport_name, cp)
                except UsbLinkLost as error:
                    print(f'USB link lost: {error}', file=sys.stderr, flush=True)
        finally:
            link.close()

        # Do not re-fire one-shot --launch on automatic USB reattach.
        args.launch = None
        if not reconnect:
            return
        attempt += 1
        print('USB link lost; waiting to reattach', file=sys.stderr, flush=True)
        _wait_with_control(control, 1.0, sleep=sleep)


def serve(args):
    args.log_dir.mkdir(parents=True, exist_ok=True)
    control_mode = getattr(args, 'control_mode_int', None)
    control = listener_socket(args.control, 4, mode=control_mode) if args.control else None
    event_path = getattr(args, 'events', None)
    event_output = event_path.open('x') if event_path else nullcontext()
    with (control or nullcontext()), event_output as events, open(args.log_dir / args.log_name, 'w') as log, \
            open(args.log_dir / args.log_name.replace('deci4p', 'tty'), 'w', encoding='utf-8') as tty_log:
        args.tty_log = tty_log
        args.events_file = events
        if args.socket:
            with listener_socket(args.socket, 1) as listener:
                while True:
                    sock, _ = listener.accept()
                    with sock:
                        run_link(sock, control, args, log, 'connected', 'socket')
        if args.network:
            with NetworkLink(args.network, args.network_port, args.network_timeout) as link:
                link.connect(args.unit, hardware_id=getattr(args, 'registered_hardware_id', None))
                if (getattr(args, 'force_connect', False)
                        and any(row['protocol'] < 0x80000000 for row in link.registrations())):
                    link.force_disconnect_other_clients()
                if args.vita_node is None:
                    args.vita_node = link.routes.get(PROTOCOL_LOADP, (NODE_VITA_SDIO,))[0] & 0xffff
                    if args.vita_node < NODE_VITA_SDIO:
                        args.vita_node = NODE_VITA_SDIO
                opened = f'connected to {args.network}:{args.network_port}, DevKit unit {link.unit:#x}'
                print(opened, flush=True)
                release_client = run_link(link, control, args, log, opened, 'network')
                if release_client is not None:
                    with release_client:
                        try:
                            link.close(require_ack=True)
                        except (OSError, ValueError, struct.error) as error:
                            with suppress(ConnectionError):
                                release_client.sendall(f'error releasing registered session: {error}\n'.encode())
                            raise
                        with suppress(ConnectionError):
                            release_client.sendall(b'ok session-release complete\n')
            return
        serve_usb(args, control, log)


def stop_network_session(_signal, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    transport = parser.add_mutually_exclusive_group(required=True)
    transport.add_argument('--usb', action='store_true',
                           help=f'drive the Vita\'s USB port, {USB_VENDOR:04x}:{USB_PRODUCT:04x}')
    transport.add_argument('--cp-usb', action='store_true',
                           help='drive the DevKit mini-USB 054c:0432 through its CP board')
    parser.add_argument('--cp-title-status', action='store_true',
                        help='receive native package, save data and pairing results on CP while using --usb')
    parser.add_argument('--cp-console', action='store_true',
                        help='use CP for native console I/O while --usb handles launch and debugging')
    transport.add_argument('--socket', type=Path,
                           help="listen on this Unix socket for an emulated Vita's DECI4p stream")
    transport.add_argument('--network', metavar='HOST',
                           help='connect to an SDK DECI4p TCP host')
    transport.add_argument('--target', nargs='?', const='', metavar='NAME_OR_HWID',
                           help='connect to a registered DevKit (omit the value for the default)')
    parser.add_argument('--force-connect', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--registry', type=Path,
                        help='DevKit registry to use with --target and persisted server settings')
    parser.add_argument('--network-port', type=int, help='override the SDK host port')
    parser.add_argument('--network-timeout', type=float, default=5.0)
    parser.add_argument('--unit', type=lambda value: int(value, 0),
                        help='DevKit unit ID on the SDK host, if it has several')
    parser.add_argument('--log-dir', type=Path, default=Path('.'),
                        help='directory for the packet log')
    parser.add_argument('--log-name', default='deci4p.log',
                        help='file name of the packet log (default deci4p.log)')
    parser.add_argument('--console-log-dir', type=Path, help='also save a separate log for each TTYP channel')
    parser.add_argument('--console-cache-size', type=lambda value: int(value, 0), default=0,
                        metavar='COUNT', help='retain up to COUNT native console packets from startup')
    parser.add_argument('--console-log-mode', choices=('fixed', 'process', 'both'), default='fixed',
                        help='choose fixed channel logs, per-PID logs, or both')
    parser.add_argument('--console-processes', choices=('all', 'known', 'games'),
                        help='resolve process names and optionally filter per-PID logs using SDK channel rules')
    parser.add_argument('--console-log-map', type=console_log_mapping, action='append', default=[],
                        metavar='NAME=STREAM[,STREAM...]', help='combine fixed streams into a named log')
    parser.add_argument('--console-log-lines', action='store_true',
                        help='apply SDK line buffering to named combined logs')
    parser.add_argument('--console-log-mib', type=int, default=0, help='rotate each console log at this size in MiB')
    parser.add_argument('--console-log-keep', type=int, default=3, help='number of rotated files to retain per channel')
    parser.add_argument('--events', type=Path, help='write typed process, device, and file-serving events as JSON lines')
    parser.add_argument('--host0', type=Path,
                        help='directory served as host0: (optional with --usb; defaults to an empty temporary directory)')
    parser.add_argument('--no-reconnect', action='store_true',
                        help='exit if the USB link drops instead of waiting to reattach')
    parser.add_argument('--fscase', choices=('off', 'on', 'inherit'), default='off',
                        help='host0: filename case sensitivity (default off: case-insensitive fallback on '
                             'case-sensitive filesystems)')
    parser.add_argument('--wait-for-ready', action='store_true',
                        help='do not send startup packets before a genuine manager announcement; '
                             'needed when retail DbgUsb configures before DfMgr binds')
    parser.add_argument('--control', type=Path,
                        help='Unix socket to listen on for one-line input commands, which '
                             'become CTRLP packets (see devkit/psp2_input.py)')
    parser.add_argument('--control-mode', metavar='OCTAL',
                        help='optional POSIX permission mode for --control socket (e.g. 0660); '
                             'avoid 0666 on shared hosts since the socket controls host0: and HostExec')
    parser.add_argument('--allow-control-release', action='store_true',
                        help='allow a same-user local runner to release this registered TCP session on exit')
    parser.add_argument('--launch', nargs='+', metavar=('PATH_OR_TITLEID', 'ARG'),
                        help='ask LOADP to run this once it opens: a SELF path such as '
                             'host0:/app/eboot.bin with its arguments, or an installed '
                             'title ID such as VSDK00007')
    parser.add_argument('--launch-after', type=float, default=0.0, metavar='SECONDS',
                        help='wait this long after LOADP opens before --launch (default 0); '
                             'LOADP registers long before SceShell is up')
    parser.add_argument('--kill-on-exit', action='store_true',
                        help='send LOADP kill for live processes launched through this host when exiting')
    parser.add_argument('--vita-node', type=lambda text: int(text, 0),
                        help='destination node for packets to the Vita (default 0xA000 with '
                             '--cp-usb, 0xA100 with --usb, and the advertised LOADP node on TCP)')
    args = parser.parse_args()
    if not 0 <= args.console_cache_size <= 0xffffffff:
        parser.error('Console cache size must be an unsigned packet count')
    if args.console_log_mib < 0 or args.console_log_keep < 1:
        parser.error('Console rotation size must be nonnegative and retention must be positive')
    if args.console_log_mib and args.console_log_dir is None:
        parser.error('--console-log-mib requires --console-log-dir')
    if (args.console_log_map or args.console_log_mode != 'fixed') and args.console_log_dir is None:
        parser.error('Console log mapping and process logs require --console-log-dir')
    if len({name.lower() for name, _ in args.console_log_map}) != len(args.console_log_map):
        parser.error('Console log names must be unique')
    if args.console_log_lines and not args.console_log_map:
        parser.error('--console-log-lines requires --console-log-map')
    if args.cp_title_status and not args.usb:
        parser.error('--cp-title-status requires --usb')
    if args.cp_console and not args.usb:
        parser.error('--cp-console requires --usb')
    if args.force_connect and args.target is None:
        parser.error('--force-connect requires --target')
    if args.allow_control_release and (args.target is None or args.control is None):
        parser.error('--allow-control-release requires --target and --control')
    args.control_mode_int = None
    if args.control_mode is not None:
        if args.control is None:
            parser.error('--control-mode requires --control')
        try:
            args.control_mode_int = parse_octal_mode(args.control_mode)
        except ValueError as error:
            parser.error(f'--control-mode: {error}')
    if args.target is not None:
        try:
            tmcp_registry = TargetRegistry(args.registry)
            registered = tmcp_registry.get(args.target or None)
        except (ValueError, OSError, sqlite3.Error) as error:
            parser.error(str(error))
        args.tmcp_registry = tmcp_registry
        args.network = registered['host']
        args.registered_hardware_id = registered['hardware_id']
        if args.network_port is None:
            args.network_port = registered['port']
        if args.unit is None:
            args.unit = registered['unit']
    if args.network:
        if args.network_port is None:
            args.network_port = NETWORK_PORT
        if not 0 < args.network_port < 65536 or not math.isfinite(args.network_timeout) or args.network_timeout <= 0:
            parser.error('Expected a valid network port and positive finite timeout')
        if args.unit is not None and not 0 <= args.unit <= 0xffffffff:
            parser.error('--unit must be a 32-bit unit ID')
        signal.signal(signal.SIGTERM, stop_network_session)
    elif args.vita_node is None:
        args.vita_node = NODE_VITA_SDIO if args.cp_usb else NODE_VITA_USB
    if args.kill_on_exit or args.usb or args.cp_usb:
        signal.signal(signal.SIGTERM, stop_network_session)
    temp_host0 = None
    if args.host0 is None:
        if not args.cp_usb:
            temp_host0 = tempfile.TemporaryDirectory(prefix='deci4p-host0-')
            args.host0 = Path(temp_host0.name)
    elif not args.host0.is_dir():
        parser.error(f'--host0 {args.host0} is not a directory')
    elif args.cp_usb:
        # DRFP registers on the USB unit, unless DIP switch 0xC3 is set.
        print('warning: --host0 with --cp-usb: the Vita serves host0: (DRFP) over its debug SDIO '
              'only with DIP switch 0xC3 set; otherwise use --usb', file=sys.stderr, flush=True)
    try:
        if args.console_log_dir is not None:
            args.console_log_dir.mkdir(parents=True, exist_ok=True)
        serve(args)
    except KeyboardInterrupt:
        pass
    except UsbAccessError as error:
        print(f'deci4p_host: {error.strerror or error}', file=sys.stderr)
        return 1
    except (OSError, ValueError, struct.error, RuntimeError) as error:
        print(f'deci4p_host: {error}', file=sys.stderr)
        return 1
    finally:
        if temp_host0 is not None:
            temp_host0.cleanup()
    return 0


if __name__ == '__main__':
    sys.exit(main())
