"""DECI4p TMCP (0x0002E000) target-originated host process execution service."""

from collections import deque
from dataclasses import dataclass
import os
from pathlib import Path
import shlex
import struct
import subprocess

from tm_targets import TargetRegistry


PROTOCOL_TMCP = 0x0002E000

TMCP_HOST_PROCESS_CREATE = 0x10
TMCP_HOST_PROCESS_CREATE_RES = 0x11
TMCP_HOST_PROCESS_EXIT = 0x81

TMCP_ERR_OK = 0
TMCP_ERR_INVALID = 7
TMCP_ERR_UNSUPPORTED = 8
TMCP_ERR_DISABLED = 0x2E001
TMCP_ERR_SPAWN_FAILED = 0x2E002

TMCP_FLAG_DETACHED = 0x1
TMCP_CWD_MASK = 0x6
TMCP_CWD_HOST0 = 0x0
TMCP_CWD_EXE_DIR = 0x2
TMCP_CWD_EXPLICIT = 0x4

TMCP_HDR = struct.Struct('<BBH')
TMCP_UNSUPPORTED_RES = struct.Struct('<BBHI')
TMCP_CREATE_RES = struct.Struct('<BBHIII')
TMCP_EXIT_NOTIFY = struct.Struct('<BBHIII')


def encode_tmcp_string(text: str) -> bytes:
    """Encode a length-prefixed, NUL-terminated, 4-byte-padded UTF-8 string."""
    raw = text.encode('utf-8') + b'\0'
    padded = (len(raw) + 3) & ~3
    return struct.pack('<I', len(raw)) + raw.ljust(padded, b'\0')


def decode_tmcp_string(payload: bytes, offset: int) -> tuple[str, int]:
    """Decode one TMCP string and return (text, next_offset)."""
    if offset + 4 > len(payload):
        raise ValueError('Truncated TMCP string length')
    length, = struct.unpack_from('<I', payload, offset)
    if length < 1:
        raise ValueError('TMCP string length must be at least 1 byte for NUL terminator')
    padded = (length + 3) & ~3
    start = offset + 4
    end = start + padded
    if end > len(payload):
        raise ValueError('Truncated TMCP string payload')
    if payload[start + length - 1] != 0:
        raise ValueError('TMCP string is missing trailing NUL byte')
    raw = payload[start:start + length - 1].split(b'\0', 1)[0]
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError(f'Invalid UTF-8 in TMCP string: {error}') from error
    return text, end


def encode_host_process_create(tag: int, flags: int, executable_path: str,
                               arguments: str = '', working_directory: str = '') -> bytes:
    """Build a TMCP 0x10 HOST_PROCESS_CREATE request payload."""
    return (
        TMCP_HDR.pack(TMCP_HOST_PROCESS_CREATE, 0, tag & 0xFFFF)
        + struct.pack('<I', flags & 0xFFFFFFFF)
        + encode_tmcp_string(executable_path)
        + encode_tmcp_string(arguments)
        + encode_tmcp_string(working_directory)
    )


def decode_host_process_create(payload: bytes) -> tuple[int, int, str, str, str]:
    """Parse a TMCP 0x10 request into (tag, flags, executable_path, arguments, working_directory)."""
    if len(payload) < TMCP_HDR.size + 4:
        raise ValueError('Truncated TMCP host process create request')
    opcode, _reserved, tag = TMCP_HDR.unpack_from(payload, 0)
    if opcode != TMCP_HOST_PROCESS_CREATE:
        raise ValueError(f'Expected TMCP opcode 0x10, got {opcode:#x}')
    flags, = struct.unpack_from('<I', payload, TMCP_HDR.size)
    executable_path, offset = decode_tmcp_string(payload, TMCP_HDR.size + 4)
    arguments, offset = decode_tmcp_string(payload, offset)
    working_directory, _ = decode_tmcp_string(payload, offset)
    return tag, flags, executable_path, arguments, working_directory


def encode_unsupported_reply(opcode: int, tag: int) -> bytes:
    """Build the 8-byte TMCP unsupported-opcode response."""
    return TMCP_UNSUPPORTED_RES.pack((opcode + 1) & 0xFF, 0, tag & 0xFFFF, TMCP_ERR_UNSUPPORTED)


def encode_create_reply(tag: int, result: int, host_error: int = 0, pid: int = 0) -> bytes:
    """Build a 16-byte TMCP 0x11 HOST_PROCESS_CREATE response."""
    return TMCP_CREATE_RES.pack(
        TMCP_HOST_PROCESS_CREATE_RES,
        0,
        tag & 0xFFFF,
        result & 0xFFFFFFFF,
        host_error & 0xFFFFFFFF,
        pid & 0xFFFFFFFF,
    )


def encode_exit_notify(tag: int, pid: int, host_error: int = 0, exit_code: int = 0) -> bytes:
    """Build a 16-byte TMCP 0x81 HOST_PROCESS_EXIT notification."""
    return TMCP_EXIT_NOTIFY.pack(
        TMCP_HOST_PROCESS_EXIT,
        0,
        tag & 0xFFFF,
        pid & 0xFFFFFFFF,
        host_error & 0xFFFFFFFF,
        exit_code & 0xFFFFFFFF,
    )


def decode_exit_notify(payload: bytes) -> tuple[int, int, int, int]:
    """Parse a TMCP 0x81 notification into (tag, pid, host_error, exit_code)."""
    if len(payload) < TMCP_EXIT_NOTIFY.size:
        raise ValueError('Truncated TMCP exit notification')
    opcode, _reserved, tag, pid, host_error, exit_code = TMCP_EXIT_NOTIFY.unpack_from(payload, 0)
    if opcode != TMCP_HOST_PROCESS_EXIT:
        raise ValueError(f'Expected TMCP exit opcode 0x81, got {opcode:#x}')
    return tag, pid, host_error, exit_code


def resolve_tmcp_path(raw_path: str, host0_root: Path, *, allow_root: bool = False) -> Path:
    """Expand a TMCP path relative to host0: root and reject escaping '..' traversal."""
    if not raw_path or '\0' in raw_path:
        raise ValueError('TMCP path must be a non-empty string without NUL bytes')
    root = Path(host0_root).resolve()
    normalized = raw_path.replace('\\', '/')
    relative = False
    abs_root = Path('/')
    if normalized[:6].lower() == 'host0:':
        relative = True
        remainder = normalized[6:].lstrip('/')
    elif len(normalized) >= 3 and normalized[0].isalpha() and normalized[1:3] == ':/':
        abs_root = Path(normalized[:3])
        remainder = normalized[3:].lstrip('/')
    elif not normalized.startswith('/'):
        relative = True
        remainder = normalized
    else:
        remainder = normalized.lstrip('/')

    if relative:
        parts = []
        for part in remainder.split('/'):
            if part in ('', '.'):
                continue
            if part == '..':
                if not parts:
                    raise ValueError('TMCP path traversal escapes above host0: root')
                parts.pop()
            else:
                parts.append(part)
        if not parts and not allow_root:
            raise ValueError('TMCP executable path cannot be the host0: root directory')
        candidate = root.joinpath(*parts)
        resolved = candidate.resolve(strict=False)
        if not resolved.is_relative_to(root):
            raise ValueError('TMCP path escapes above host0: root')
        return resolved

    parts = []
    entered_root = False
    has_parent = False
    for part in remainder.split('/'):
        if part in ('', '.'):
            continue
        if part == '..':
            has_parent = True
            if not parts:
                raise ValueError('TMCP path traversal escapes above filesystem root')
            parts.pop()
        else:
            parts.append(part)
            if not entered_root and abs_root.joinpath(*parts).resolve(strict=False).is_relative_to(root):
                entered_root = True
    if not parts and not allow_root:
        raise ValueError('TMCP executable path cannot be the filesystem root')
    resolved = abs_root.joinpath(*parts).resolve(strict=False)
    if has_parent and entered_root and not resolved.is_relative_to(root):
        raise ValueError('TMCP path traversal escapes above host0: root')
    return resolved


def parse_tmcp_arguments(arguments: str) -> list[str]:
    """Tokenize TMCP command-line arguments without invoking a shell."""
    if not arguments or not arguments.strip():
        return []
    return shlex.split(arguments, posix=True)


@dataclass
class TrackedProcess:
    tag: int
    pid: int
    process: subprocess.Popen


class TmcpServer:
    """Host-side DECI4p TMCP (0x0002E000) server matching PSP2TM 3.60.0.2."""

    def __init__(self, host0_root, send, note=None, *, registry=None, enabled: bool = False):
        self._root = host0_root if callable(host0_root) else (lambda path=Path(host0_root): path)
        self.send = send
        self.note = note if note is not None else (lambda _text: None)
        if registry is None or isinstance(registry, TargetRegistry):
            self.registry = registry
        else:
            self.registry = TargetRegistry(registry)
        self._enabled = bool(enabled)
        self.active: list[TrackedProcess] = []
        self.pending_exits: deque[tuple[int, int, int, int]] = deque()

    def host0_root(self) -> Path:
        return Path(self._root()).resolve()

    def is_enabled(self) -> bool:
        if self.registry is not None:
            return self.registry.host_exec_enabled()
        return self._enabled

    def set_enabled(self, enabled: bool) -> bool:
        if type(enabled) is not bool:
            raise ValueError('Expected a boolean EnableHostExec setting')
        self._enabled = enabled
        if self.registry is not None:
            self.registry.set_host_exec_enabled(enabled)
        return enabled

    def has_active_processes(self) -> bool:
        return bool(self.active)

    def receive(self, payload: bytes):
        if len(payload) < TMCP_HDR.size:
            self.note(f'TMCP short packet {payload.hex()}')
            return
        opcode, _reserved, tag = TMCP_HDR.unpack_from(payload, 0)
        if opcode != TMCP_HOST_PROCESS_CREATE:
            self.note(f'TMCP tag {tag:#06x} unsupported opcode {opcode:#04x}')
            self.send(encode_unsupported_reply(opcode, tag))
            return
        try:
            tag, flags, executable_path, arguments, working_directory = decode_host_process_create(payload)
            root = self.host0_root()
            resolved_exe = resolve_tmcp_path(executable_path, root, allow_root=False)
            cwd_mode = flags & TMCP_CWD_MASK
            if cwd_mode == TMCP_CWD_HOST0:
                resolved_cwd = root
            elif cwd_mode == TMCP_CWD_EXE_DIR:
                resolved_cwd = resolved_exe.parent
            elif cwd_mode == TMCP_CWD_EXPLICIT:
                resolved_cwd = resolve_tmcp_path(working_directory, root, allow_root=True)
            else:
                raise ValueError(f'Invalid TMCP working directory mode {cwd_mode}')
            argv = parse_tmcp_arguments(arguments)
        except (ValueError, struct.error) as error:
            self.note(f'TMCP tag {tag:#06x} invalid host process create request: {error}')
            self.send(encode_create_reply(tag, TMCP_ERR_INVALID, 0, 0))
            return

        if not self.is_enabled():
            self.note(f'TMCP tag {tag:#06x} refused host process create (hostexec disabled)')
            self.send(encode_create_reply(tag, TMCP_ERR_DISABLED, 0, 0))
            return

        popen_kwargs = dict(
            cwd=str(resolved_cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if flags & TMCP_FLAG_DETACHED:
            if os.name == 'nt':
                popen_kwargs['creationflags'] = (
                    getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0)
                    | getattr(subprocess, 'DETACHED_PROCESS', 0)
                )
            else:
                popen_kwargs['start_new_session'] = True

        try:
            proc = subprocess.Popen([str(resolved_exe), *argv], **popen_kwargs)
        except OSError as error:
            host_error = (error.errno or 1) & 0xFFFFFFFF
            self.note(f'TMCP tag {tag:#06x} spawn failed for {resolved_exe}: {error}')
            self.send(encode_create_reply(tag, TMCP_ERR_SPAWN_FAILED, host_error, 0))
            return

        pid = proc.pid & 0xFFFFFFFF
        self.note(f'TMCP tag {tag:#06x} started pid {pid}: {resolved_exe}')
        self.send(encode_create_reply(tag, TMCP_ERR_OK, 0, pid))
        self.active.append(TrackedProcess(tag=tag, pid=pid, process=proc))

    def poll(self):
        if not self.active:
            return
        remaining = []
        for entry in self.active:
            code = entry.process.poll()
            if code is None:
                remaining.append(entry)
                continue
            exit_code = code & 0xFFFFFFFF
            self.note(f'TMCP host process pid {entry.pid} (tag {entry.tag:#06x}) exited with code {code}')
            self.send(encode_exit_notify(entry.tag, entry.pid, 0, exit_code))
        self.active = remaining

    def on_no_protocol(self, original_payload: bytes) -> bool:
        """Queue bounced TMCP 0x81 exit notifications from DCMP 3/2 (NO_SUCH_PROTOCOL)."""
        if len(original_payload) < TMCP_EXIT_NOTIFY.size or original_payload[0] != TMCP_HOST_PROCESS_EXIT:
            return False
        tag, pid, host_error, exit_code = decode_exit_notify(original_payload)
        self.pending_exits.append((tag, pid, host_error, exit_code))
        self.note(f'TMCP queued undelivered exit notification for pid {pid} (tag {tag:#06x})')
        return True

    def on_protocol_status(self, status: int):
        """Replay queued TMCP 0x81 notifications when DCMP 2/1 announces 0x2E000 ready."""
        if not (status & 1) or not self.pending_exits:
            return
        queued = list(self.pending_exits)
        self.pending_exits.clear()
        for tag, pid, host_error, exit_code in queued:
            self.note(f'TMCP replaying exit notification for pid {pid} (tag {tag:#06x})')
            self.send(encode_exit_notify(tag, pid, host_error, exit_code))

    def reset(self):
        for entry in self.active:
            entry.process.poll()
        self.active.clear()
        self.pending_exits.clear()

    def close(self):
        self.reset()
