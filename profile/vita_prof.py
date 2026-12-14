#!/usr/bin/env python3
"""Sample a Vita process's program counters through the DevKit's DTrace (DTRACEP).

The DevKit firmware carries Sony's DTrace port (os0/kd/deci4p_dtracep.elf): the kernel half of
DTrace, whose ioctls a PC reaches over DECI4p protocols 0x29000-0x29003.
This tool is a minimal DTrace consumer. It enables one probe, profile-HZ, which fires on every
CPU HZ times a second with the interrupted kernel PC (arg0) and user PC (arg1), records the
timestamp, both PCs, the thread and the process, and reads the per-CPU buffers back.
Nothing of ours runs on the Vita, so any process can be sampled.

It needs devkit/deci4p_host.py running with --control SOCKET on the Vita's USB link; the
profiler asks it for a binary pipe to DTRACEP0 ("pipe 0x29000").

    profile/vita_prof.py --socket RUN/deci4p.sock --deci-log RUN/deci4p.log \\
        --elf app.elf --seconds 10 --out RUN/prof

--deci-log takes the pid and the main module's text base from deci4p_host's record of the
LOADP launch; --pid and --base override them. Without a pid the probe samples every process.
The report lists the hottest functions of the user PCs inside the ELF, overall and per thread;
the raw samples are written to OUT.samples (text, one per line).
"""

import argparse
import bisect
import collections
import hashlib
import json
import re
import shutil
import socket
import struct
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import NamedTuple

sys.path.append(str(Path(__file__).resolve().parents[1] / 'devkit'))
from error_names import describe  # noqa: E402
from host_compat import local_socket  # noqa: E402

PROTOCOL_DTRACEP0 = 0x29000
PIPE_FRAME = struct.Struct('<I')

# DTRACEP requests (the byte at payload +0); replies are request + 1.
CMD_HELLO, CMD_OPEN, CMD_CLOSE, CMD_MORE, CMD_UPLOAD = 0, 2, 4, 6, 8
CMD_MODULE_INFO, CMD_PROCESS_INFO = 0x50, 0x52
CMD_MESSAGE = 0x80
# DTRACEIOC_n travels as 0x20 + 2 * (its index among the defined ioctls 1, 2, 4..13, 15..21).
IOCTLS = [1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17, 18, 19, 20, 21]
IOC_BUFSNAP, IOC_ENABLE, IOC_EPROBE, IOC_CONF, IOC_STATUS, IOC_GO, IOC_STOP = 4, 6, 8, 10, 11, 12, 13
IOC_AGGSNAP, IOC_AGGDESC = 7, 15
IOC_PROBES, IOC_PROBEMATCH, IOC_FORMAT = 2, 5, 16
IOC_PROVIDER, IOC_PROBEARG, IOC_DOFGET = 1, 9, 17
IOC_ALLPROBES, IOC_ALLPROBEMATCH, IOC_ALLEPROBES = 19, 20, 21
DTRACE_ESRCH = 0x80010003
DTRACE_ENOENT = 0x80010002
DTRACE_E2BIG = 0x80010007


def ioctl_cmd(n):
    return 0x20 + 2 * IOCTLS.index(n)


# sys/dtrace.h (Sony's, #pragma pack(4)).
DOF_HEADER = struct.Struct('<16sIIIIQQQQ')
DOF_SECTION = struct.Struct('<IIIIQQ')
DOF_VARIABLE = struct.Struct('<IIBBHBBBBI')
DTRACE_DOF_LOAD_LIMIT = 384 * 1024  # Firmware rejects load sizes at or above this value.
DTRACEP_INLINE_DOF = 0xff9c
DTRACEP_UPLOAD_CHUNK = 0xffd8
DOF_SECT_ECBDESC, DOF_SECT_PROBEDESC, DOF_SECT_ACTDESC = 3, 4, 5
DOF_SECT_DIFOHDR, DOF_SECT_DIF, DOF_SECT_STRTAB = 6, 7, 8
DOF_SECT_VARTAB = 9
DOF_SECT_URELHDR = 12
DOF_SECT_OPTDESC, DOF_SECT_INTTAB = 14, 19
DOF_SECF_LOAD = 1
DOF_SECIDX_NONE = 0xFFFFFFFF
DTRACEACT_DIFEXPR, DTRACEACT_EXIT, DTRACEACT_USTACK = 1, 2, 0x101
DTRACEOPT_BUFSIZE, DTRACEOPT_BUFPOLICY, DTRACEOPT_DYNVARSIZE, DTRACEOPT_AGGSIZE = 0, 1, 2, 3
# The profile actions use no dynamic variables, but dtracep reserves the 1-MiB default for
# them; on a retail console its whole heap is 4 MiB (the DevKit's is 16).
DYNVARSIZE = 8 * 1024
DTRACEOPT_BUFPOLICY_RING, DTRACEOPT_BUFPOLICY_FILL, DTRACEOPT_BUFPOLICY_SWITCH = 0, 1, 2
DIF_OP_AND, DIF_OP_MOV, DIF_OP_CMP, DIF_OP_BA, DIF_OP_BE, DIF_OP_BNE, DIF_OP_BGEU, DIF_OP_BLU = \
    3, 14, 15, 17, 18, 19, 23, 25
DIF_OP_ADD = 7
DIF_OP_RET, DIF_OP_SETX, DIF_OP_LDGA, DIF_OP_LDGS, DIF_OP_CALL, DIF_OP_PUSHTV, DIF_OP_FLUSHTS = \
    35, 37, 40, 41, 47, 49, 51
DIF_TYPE_CTF, DIF_TYPE_STRING = 0, 1
CTF_K_INTEGER = 1
DIF_VAR_UREGS = 2
DIF_VAR_TIMESTAMP, DIF_VAR_ARG0, DIF_VAR_PID, DIF_VAR_TID = 0x101, 0x106, 0x116, 0x117
DIF_SUBR_COPYIN, DIF_TF_BYREF = 8, 1
# Two register buffers a CPU on four CPUs come out of SceDeci4pDtracep's 16 MiB pHeap, which
# does not grow: 4 MiB buffers (32 MiB) panic the DevKit kernel a few windows later.
MAX_STACK_BYTES, MAX_REGISTER_BUFSIZE = 32768, 512 * 1024
RAW_CAPTURE_VERSION = 1
EPROBEDESC = struct.Struct('<IIQIi')         # epid, probe id, uarg, size, nrecs
PROBEDESC = struct.Struct('<I64s64s128s64s')
PROVIDERDESC = struct.Struct('<64s15Bx2Ii')
PROBEARG = struct.Struct('<Iii128s128s')
MAX_PROBE_ARGUMENTS = 32  # Stock libdtrace's _dtrace_argmax.
PROBELIST = struct.Struct('<I')
EPROBELIST = struct.Struct('<II')
PROCESSINFO = struct.Struct('<7I32sI')
MODULEINFO = struct.Struct('<4IBxH4I28s4I')
MODULESEGMENT = struct.Struct('<5I')
MODULEUNWIND = struct.Struct('<4I')
MODULEPATH = struct.Struct('<2I')
STABILITIES = ('Internal', 'Private', 'Obsolete', 'External', 'Unstable',
               'Evolving', 'Stable', 'Standard')
DEPENDENCIES = ('Unknown', 'CPU', 'Platform', 'Group', 'ISA', 'Common')
# The complete 3.65 probe inventory includes thousands of syscall probes.
# Leave room for their descriptors while bounding the target allocation.
MAX_PROBE_LIST_BYTES = 2 * 1024 * 1024
FORMATDESC = struct.Struct('<QiH2x')
NOTIFICATION = struct.Struct('<B3xi8xiI')  # command, token, test value, message size
AGGDESC = struct.Struct('<QqiIIIiI')
RECDESC = struct.Struct('<HHIIHHQQ')         # action, pad, size, offset, alignment, format,
#                                              arg, uarg: 0x20 bytes
MAX_ENABLED_RECORDS = (0x10000 - 0x40) // RECDESC.size
DTRACE_STATUS = struct.Struct('<10Q??6x')


class DtraceStatus(NamedTuple):
    dynamic_drops: int
    dynamic_rinsing_drops: int
    dynamic_dirty_drops: int
    speculation_drops: int
    speculation_busy_drops: int
    speculation_unavailable_drops: int
    errors: int
    filled_buffers: int
    stack_overflows: int
    double_errors: int
    killed: bool
    exiting: bool


class RecordDescriptor(NamedTuple):
    action: int
    size: int
    offset: int
    alignment: int
    format_id: int
    arg: int
    uarg: int
BUFDESC = struct.Struct('<QIIQIIQ')          # size, cpu, errors, drops, data, pad, oldest


def dif(op, r1=0, r2=0, rd=0):
    return op << 24 | r1 << 16 | r2 << 8 | rd


def dif_var(op, var, rd):
    return op << 24 | var << 8 | rd


class Dof:
    """Builds a DOF image section by section, as libdtrace's dt_dof.c lays it out."""

    def __init__(self):
        self.sections = []          # (type, align, entsize, bytes)

    def add(self, kind, align, entsize, data):
        self.sections.append((kind, align, entsize, data))
        return len(self.sections) - 1

    def difo(self, code, ints=(), byte_size=0, *, return_type=None, strings=None, variables=b''):
        """Add code and its linked tables, returning the DIFOHDR section index."""
        links = [self.add(DOF_SECT_DIF, 4, 4, struct.pack(f'<{len(code)}I', *code))]
        if ints:
            links.append(self.add(DOF_SECT_INTTAB, 8, 8, struct.pack(f'<{len(ints)}Q', *ints)))
        if strings is not None:
            links.append(self.add(DOF_SECT_STRTAB, 1, 0, strings))
        if variables:
            links.append(self.add(DOF_SECT_VARTAB, 4, DOF_VARIABLE.size, variables))
        if return_type is None:
            return_type = struct.pack('<BBBBI', DIF_TYPE_CTF, CTF_K_INTEGER,
                                      DIF_TF_BYREF if byte_size else 0, 0, byte_size or 8)
        return self.add(DOF_SECT_DIFOHDR, 4, 0,
                        return_type + struct.pack(f'<{len(links)}I', *links))

    def image(self):
        header_size, section_size = DOF_HEADER.size, DOF_SECTION.size
        offset = header_size + section_size * len(self.sections)
        headers, body = [], bytearray()
        for kind, align, entsize, data in self.sections:
            start = offset + len(body)
            pad = (-start) % align
            body += bytes(pad)
            headers.append(DOF_SECTION.pack(kind, align, DOF_SECF_LOAD, entsize,
                                            offset + len(body), len(data)))
            body += data
        body += bytes((-len(body)) % 8)
        total = offset + len(body)
        ident = bytes([0x7F, ord('D'), ord('O'), ord('F'), 1, 1, 2, 2, 8, 8]) + bytes(6)
        header = DOF_HEADER.pack(ident, 0, header_size, section_size,
                                 len(self.sections), header_size, total, total, 0)
        return header + b''.join(headers) + bytes(body)


def error_dof():
    """Build the SDK's internal dtrace:::ERROR enabling."""
    dof = Dof()
    strings = dof.add(DOF_SECT_STRTAB, 1, 0, b'\0dtrace\0ERROR\0')
    probes = dof.add(DOF_SECT_PROBEDESC, 4, 0, struct.pack('<6I', strings, 1, 0, 0, 8, 0))
    actions = bytearray()
    for argument in range(1, 6):
        expression = dof.difo([dif_var(DIF_OP_LDGS, DIF_VAR_ARG0 + argument, 1), dif(DIF_OP_RET, rd=1)])
        actions += struct.pack('<IIIIQQ', expression, DOF_SECIDX_NONE, DTRACEACT_DIFEXPR, 0, 0, 0)
    action_list = dof.add(DOF_SECT_ACTDESC, 8, 32, actions)
    # DT_ECB_ERROR tells consumers to decode this enabling separately from
    # ordinary clauses in the user's D program, including ERROR clauses.
    dof.add(DOF_SECT_ECBDESC, 8, 0, struct.pack('<IIIIQ', probes, DOF_SECIDX_NONE, action_list, 0, 1))
    return dof.image()


# What each sample records, in order (arg1 is the user PC, arg0 the kernel PC).
RECORDS = [('timestamp', DIF_VAR_TIMESTAMP), ('upc', DIF_VAR_ARG0 + 1),
           ('kpc', DIF_VAR_ARG0), ('tid', DIF_VAR_TID), ('pid', DIF_VAR_PID)]


def profile_dof(hz, pid, bufsize, stack_depth=0, registers=False, stack_bytes=0):
    if not 0 <= stack_depth <= 256:
        raise ValueError("User stack depth must be 0..256")
    if (type(stack_bytes) is not int or not 0 <= stack_bytes <= MAX_STACK_BYTES or
        stack_bytes and (stack_bytes < 16 or stack_bytes % 4)):
        raise ValueError("Stack bytes must be zero or an aligned extent of 16..32768")
    registers = registers or bool(stack_bytes)
    if registers and not 2 * stack_bytes + 512 <= bufsize <= MAX_REGISTER_BUFSIZE:
        raise ValueError("Register capture buffer must fit two snapshot extents and be at most 512 KiB")
    dof = Dof()
    name = f'profile-{hz}'.encode()
    strtab = b'\0profile\0' + name + b'\0'
    strs = dof.add(DOF_SECT_STRTAB, 1, 0, strtab)
    probes = dof.add(DOF_SECT_PROBEDESC, 4, 0,
                     struct.pack('<IIIIII', strs, 1, 0, 0, 9, 0))
    pred = DOF_SECIDX_NONE
    if pid is not None:
        # pid == PID: %r1 = pid; %r2 = PID; branch to 1 or 0.
        pred = dof.difo([
            dif_var(DIF_OP_LDGS, DIF_VAR_PID, 1),
            dif_var(DIF_OP_SETX, 0, 2),
            dif(DIF_OP_CMP, 1, 2),
            DIF_OP_BE << 24 | 6,
            dif(DIF_OP_MOV, 0, 0, 1),
            DIF_OP_BA << 24 | 7,
            dif_var(DIF_OP_SETX, 1, 1),
            dif(DIF_OP_RET, rd=1),
        ], ints=(pid, 1))
    actions = b''
    for _, var in RECORDS:
        difo = dof.difo([dif_var(DIF_OP_LDGS, var, 1), dif(DIF_OP_RET, rd=1)])
        actions += struct.pack('<IIIIQQ', difo, DOF_SECIDX_NONE, DTRACEACT_DIFEXPR, 0, 0, 0)
    if stack_depth:
        # Sony sys/dtrace.h: DTRACE_USTACK_ARG(nframes, 0), no string helper.
        # USTACK has no DIFO and records uint64 PID followed by nframes PCs.
        actions += struct.pack('<IIIIQQ', DOF_SECIDX_NONE, DOF_SECIDX_NONE,
                               DTRACEACT_USTACK, 0, stack_depth, 0)
    acts = dof.add(DOF_SECT_ACTDESC, 8, 32, actions)
    dof.add(DOF_SECT_ECBDESC, 8, 0, struct.pack('<IIIIQ', probes, pred, acts, 0, 0))
    if registers:
        # A separate ECB preserves the PC-only denominator if copyin faults.
        # Its timestamp is independent: never approximate a primary-event join.
        raw_actions = b''
        for _, var in RECORDS:
            difo = dof.difo([dif_var(DIF_OP_LDGS, var, 1), dif(DIF_OP_RET, rd=1)])
            raw_actions += struct.pack('<IIIIQQ', difo, DOF_SECIDX_NONE, DTRACEACT_DIFEXPR, 0, 0, 0)
        for register in range(16):
            difo = dof.difo([dif_var(DIF_OP_SETX, 0, 1),
                            dif(DIF_OP_LDGA, DIF_VAR_UREGS, 1, 2),
                            dif(DIF_OP_RET, rd=2)], ints=(register,))
            raw_actions += struct.pack('<IIIIQQ', difo, DOF_SECIDX_NONE, DTRACEACT_DIFEXPR, 0, 0, 0)
        if stack_bytes:
            # Sony dt_action_tracemem: DIFEXPR + BYREF flag + exact byte size.
            # copyin's tuple values occupy PUSHTV's rd field (SDK DIF format).
            difo = dof.difo([dif(DIF_OP_FLUSHTS), dif_var(DIF_OP_SETX, 0, 1),
                            dif(DIF_OP_LDGA, DIF_VAR_UREGS, 1, 2),
                            dif(DIF_OP_PUSHTV, rd=2), dif_var(DIF_OP_SETX, 1, 3),
                            dif(DIF_OP_PUSHTV, rd=3), dif_var(DIF_OP_CALL, DIF_SUBR_COPYIN, 4),
                            dif(DIF_OP_RET, rd=4)], ints=(13, stack_bytes), byte_size=stack_bytes)
            raw_actions += struct.pack('<IIIIQQ', difo, DOF_SECIDX_NONE, DTRACEACT_DIFEXPR, 0, 0, 0)
        raw_acts = dof.add(DOF_SECT_ACTDESC, 8, 32, raw_actions)
        raw_pred = register_predicate(dof, pid, stack_bytes)
        dof.add(DOF_SECT_ECBDESC, 8, 0, struct.pack('<IIIIQ', probes, raw_pred, raw_acts, 0, 0))
    dof.add(DOF_SECT_OPTDESC, 8, 16,
            struct.pack('<IIQ', DTRACEOPT_BUFSIZE, DOF_SECIDX_NONE, bufsize)
            + struct.pack('<IIQ', DTRACEOPT_BUFPOLICY, DOF_SECIDX_NONE,
                          DTRACEOPT_BUFPOLICY_SWITCH)
            + struct.pack('<IIQ', DTRACEOPT_DYNVARSIZE, DOF_SECIDX_NONE, DYNVARSIZE))
    return dof.image()


def register_predicate(dof, pid, stack_bytes):
    """Filter non-user events; validate exact PC/SP before any user copy."""
    code, ints, reject = [], [], []
    def constant(value, rd):
        index = len(ints)
        ints.append(value)
        code.append(dif_var(DIF_OP_SETX, index, rd))
    def branch(op):
        reject.append(len(code))
        code.append(op << 24)
    if pid is not None:
        code.append(dif_var(DIF_OP_LDGS, DIF_VAR_PID, 1))
        constant(pid, 2)
        code.append(dif(DIF_OP_CMP, 1, 2))
        branch(DIF_OP_BNE)
    code.append(dif_var(DIF_OP_LDGS, DIF_VAR_ARG0 + 1, 1))
    constant(0x40000000, 2)
    code.append(dif(DIF_OP_CMP, 1, 2))
    branch(DIF_OP_BLU)
    constant(0xffffffff, 2)
    code.append(dif(DIF_OP_CMP, 1, 2))
    branch(DIF_OP_BGEU)
    if stack_bytes:
        constant(15, 2)
        code.append(dif(DIF_OP_LDGA, DIF_VAR_UREGS, 2, 3))
        constant(0xfffffffe, 4)
        code.extend([dif(DIF_OP_AND, 1, 4, 1), dif(DIF_OP_AND, 3, 4, 3),
                     dif(DIF_OP_CMP, 1, 3)])
        branch(DIF_OP_BNE)
        constant(13, 2)
        code.append(dif(DIF_OP_LDGA, DIF_VAR_UREGS, 2, 1))
        constant(0x40000000, 2)
        code.append(dif(DIF_OP_CMP, 1, 2))
        branch(DIF_OP_BLU)
        constant(0x100000000 - stack_bytes, 2)
        code.append(dif(DIF_OP_CMP, 1, 2))
        branch(DIF_OP_BGEU)  # Native copyin rejects 32-bit address addition carry.
        constant(3, 2)
        code.extend([dif(DIF_OP_AND, 1, 2, 3), dif(DIF_OP_CMP, 3, 0)])
        branch(DIF_OP_BNE)
    constant(1, 1)
    code.append(dif(DIF_OP_RET, rd=1))
    target = len(code)
    code.extend([dif(DIF_OP_MOV, 0, rd=1), dif(DIF_OP_RET, rd=1)])
    for at in reject:
        code[at] |= target
    return dof.difo(code, ints=ints)


class DtraceError(Exception):
    pass


class DtraceIoctlError(DtraceError):
    def __init__(self, operation, result):
        self.result = result & 0xFFFFFFFF
        super().__init__(f'{operation}: {describe(self.result)}')


def wire_text(raw):
    return raw.partition(b'\0')[0].decode('utf-8', 'replace')


def wire_name(text, width):
    raw = text.encode('utf-8')
    if len(raw) >= width or b'\0' in raw:
        raise ValueError(f'DTRACEP name exceeds its {width}-byte field')
    return raw


class Dtracep:
    """One DTRACEP port through deci4p_host's pipe."""

    def __init__(self, path, protocol=PROTOCOL_DTRACEP0, verbose=False, on_notification=None):
        self.sock = local_socket()
        self.sock.connect(str(path))
        self.sock.sendall(f'pipe {protocol:#x}\n'.encode())
        line = b''
        while not line.endswith(b'\n'):
            chunk = self.sock.recv(1)
            if not chunk:
                raise DtraceError('deci4p_host closed the control connection')
            line += chunk
        if not line.startswith(b'ok'):
            raise DtraceError(line.decode().strip())
        self.buffer = bytearray()
        self.verbose = verbose
        self.on_notification = on_notification
        self.handle = 0

    def send(self, cmd, tag, body=b''):
        payload = struct.pack('<BxxxI8x', cmd, tag) + body
        alignment = 4 if cmd == CMD_OPEN else 8
        payload += bytes((-len(payload)) % alignment)
        self.sock.sendall(PIPE_FRAME.pack(len(payload)) + payload)

    def receive(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            if len(self.buffer) >= PIPE_FRAME.size:
                size = PIPE_FRAME.unpack_from(self.buffer)[0]
                if not 16 <= size <= 0x10000:
                    raise DtraceError('Invalid DTRACEP frame extent')
                if len(self.buffer) >= PIPE_FRAME.size + size:
                    payload = bytes(self.buffer[4:4 + size])
                    del self.buffer[:4 + size]
                    return payload
            left = deadline - time.monotonic()
            if left <= 0:
                raise DtraceError('no reply from DTRACEP')
            self.sock.settimeout(left)
            data = self.sock.recv(0x20000)
            if not data:
                raise DtraceError('deci4p_host closed the pipe')
            self.buffer += data

    def request(self, cmd, body=b'', tag=None, timeout=10):
        self.send(cmd, self.handle if tag is None else tag, body)
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise DtraceError(f'No DTRACEP reply to request {cmd:#x}')
            reply = self.receive(left)
            if reply[0] == CMD_MESSAGE:
                notice = self.notification(reply)
                if self.verbose:
                    print(f'dtracep message: {notice["message"]}', file=sys.stderr)
                if self.on_notification is not None:
                    self.on_notification(notice)
                continue
            if reply[0] != (cmd + 1) & 0xFF:
                raise DtraceError(f'reply {reply[0]:#x} to request {cmd:#x}')
            return reply

    @staticmethod
    def notification(raw):
        if len(raw) <= NOTIFICATION.size:
            raise DtraceError('Truncated DTRACEP notification')
        command, token, value, length = NOTIFICATION.unpack_from(raw)
        if command != CMD_MESSAGE:
            raise DtraceError('Invalid DTRACEP notification command')
        end = NOTIFICATION.size + length
        message = raw[NOTIFICATION.size:end]
        # The packet factory zeroes its storage and eight-byte alignment.
        # A relay may omit that padding while keeping the terminated text.
        if (length > 255 or len(raw) not in (end + 1, (end + 8) & ~7)
                or b'\0' in message or any(raw[end:])):
            raise DtraceError('Invalid DTRACEP notification string extent')
        return dict(token=token, value=value, message=wire_text(message))

    def hello(self, version=1):
        reply = self.request(CMD_HELLO, struct.pack('<I', version), tag=0)
        status, answer = struct.unpack_from('<Ii', reply, 0x10)
        if status:
            raise DtraceError(f'hello refused: {describe(status)}')
        return answer

    def open(self, path='/dev/dtrace/dtrace'):
        name = wire_name(path, 0x100) + b'\0'
        # Match the SDK's device open flags and pre-handle request token.
        reply = self.request(CMD_OPEN, struct.pack('<II', 0x8002, len(name)) + name, tag=0xffffffff)
        if len(reply) < 0x14:
            raise DtraceError('Truncated DTRACEP OPEN reply')
        handle = struct.unpack_from('<i', reply, 0x10)[0]
        if handle < 0:
            raise DtraceError(f'open {path}: {describe(handle)}')
        self.handle = handle
        return handle

    def close(self):
        # dtracep's close handler (deci4p_dtracep FUN_81002924) refuses a request with no
        # body (0x40002) and closes the handle in the tag only when 4 more bytes follow.
        return struct.unpack_from('<i', self.request(CMD_CLOSE, bytes(4)), 0x10)[0]

    def ioctl(self, n, arg=b''):
        """A fixed-size ioctl: returns (rv, the argument as the kernel left it)."""
        reply = self.request(ioctl_cmd(n), arg)
        if len(reply) < 0x14:
            raise DtraceError('Truncated DTRACEP ioctl reply')
        return struct.unpack_from('<i', reply, 0x10)[0], reply[0x14:0x14 + len(arg)]

    def ioctl_data(self, n, arg, echo, *, errors_with_data=()):
        """An ioctl with trailing output: returns (rv, arg, data). BUFSNAP's reply echoes the
        argument before the data (echo), EPROBE's carries the data alone."""
        reply = self.request(ioctl_cmd(n), arg)
        if len(reply) < 0x14:
            raise DtraceError('Truncated DTRACEP ioctl reply')
        rv, = struct.unpack_from('<i', reply, 0x10)
        if rv < 0 and (rv & 0xffffffff) not in errors_with_data:
            return rv, b'', b''
        start = 0x1C + (len(arg) if echo else 0)
        out_arg = reply[0x1C:0x1C + len(arg)] if echo else b''
        data = bytearray()
        while True:
            if len(reply) < start:
                raise DtraceError('Truncated DTRACEP data header')
            more, length = struct.unpack_from('<II', reply, 0x14)
            if more not in (0, 1) or length > len(reply) - start or (more and not length):
                raise DtraceError('Invalid DTRACEP data extent')
            data += reply[start:start + length]
            if not more:
                return rv, out_arg, bytes(data)
            reply = self.request(CMD_MORE)
            if len(reply) < 0x14 or struct.unpack_from('<i', reply, 0x10)[0]:
                raise DtraceError('DTRACEP continuation failed')
            start = 0x1C

    def check(self, what, rv):
        # The reply carries the ioctl's rv (ENABLE: the probes matched) or, when
        # dtrace_ioctl fails, its negative error.
        if rv < 0:
            raise DtraceIoctlError(what, rv)
        return rv

    def enable(self, dof):
        if len(dof) < DOF_HEADER.size:
            raise DtraceError('Truncated DOF header')
        _, _, _, stride, count, start, load_size, *_ = DOF_HEADER.unpack_from(dof)
        if not DOF_HEADER.size <= load_size <= len(dof) or load_size >= DTRACE_DOF_LOAD_LIMIT:
            raise DtraceError('Invalid DOF load size for the DevKit')
        # Inline ENABLE puts the DOF four bytes off an eight-byte boundary.
        # The 3.65 user SETX relocator checks its actual integer-slot address.
        sections_end = start + count * stride
        user_relocations = (stride == DOF_SECTION.size and DOF_HEADER.size <= start <= sections_end <= load_size
                            and any(kind == DOF_SECT_URELHDR and flags & DOF_SECF_LOAD
                                    for kind, _, flags, _, _, _ in DOF_SECTION.iter_unpack(dof[start:sections_end])))
        inline = dof[:load_size]
        if user_relocations or load_size > DTRACEP_INLINE_DOF:
            for offset in range(0, load_size, DTRACEP_UPLOAD_CHUNK):
                chunk = inline[offset:offset + DTRACEP_UPLOAD_CHUNK]
                reply = self.request(CMD_UPLOAD, struct.pack('<II', load_size, len(chunk)) + chunk)
                if len(reply) < 0x14:
                    raise DtraceError('Truncated DTRACEP upload acknowledgement')
                result, = struct.unpack_from('<I', reply, 0x10)
                if result:
                    raise DtraceError(f'DOF upload at offset {offset:#x} failed: {result:#010x}')
            inline = b''
        # Sony's ENABLE always reserves a DOF header in the request. A staged
        # program uses a zero flag and an empty inline header.
        reply = self.request(ioctl_cmd(IOC_ENABLE), bytes(4) + inline + bytes(DOF_HEADER.size))
        return struct.unpack_from('<i', reply, 0x10)[0]

    def status(self):
        reply = self.request(ioctl_cmd(IOC_STATUS), bytes(4))
        if len(reply) < 0x14:
            raise DtraceError('Truncated DTRACEP status reply')
        result, = struct.unpack_from('<i', reply, 0x10)
        self.check('STATUS', result)
        if len(reply) < 0x14 + DTRACE_STATUS.size:
            raise DtraceError('Truncated native DTrace status')
        return DtraceStatus(*DTRACE_STATUS.unpack_from(reply, 0x14))

    def probe(self, identifier):
        rv, raw = self.ioctl(IOC_PROBES, PROBEDESC.pack(identifier, b'', b'', b'', b''))
        self.check(f'PROBES {identifier}', rv)
        probe = self.probe_description(raw)
        if probe['id'] != identifier:
            raise DtraceError(f'Probe {identifier} is unavailable')
        return probe

    @staticmethod
    def probe_description(raw):
        if len(raw) != PROBEDESC.size:
            raise DtraceError('Invalid DTRACEP probe descriptor extent')
        identifier, *parts = PROBEDESC.unpack(raw)
        strings = [wire_text(part) for part in parts]
        return dict(zip(('id', 'provider', 'module', 'function', 'name'), (identifier, *strings)))

    @staticmethod
    def probe_selector(selector):
        parts = selector.split(':')
        widths = (64, 64, 128, 64)
        if len(parts) > len(widths):
            raise ValueError('A probe selector has at most provider:module:function:name')
        parts = [''] * (len(widths) - len(parts)) + parts
        return tuple(wire_name(value, width) for value, width in zip(parts, widths))

    def probes(self, selector):
        fields = self.probe_selector(selector)
        command = IOC_PROBEMATCH if any(fields) else IOC_PROBES
        identifier = 0
        while True:
            rv, raw = self.ioctl(command, PROBEDESC.pack(identifier, *fields))
            if (rv & 0xffffffff) == DTRACE_ESRCH:
                return
            self.check('Probe enumeration', rv)
            probe = self.probe_description(raw)
            if not max(1, identifier) <= probe['id'] < 0xffffffff:
                raise DtraceError('DTRACEP probe enumeration did not advance')
            yield probe
            identifier = probe['id'] + 1

    def provider(self, name):
        raw_name = wire_name(name, 64)
        if not raw_name:
            raise ValueError('A DTrace provider name is required')
        rv, raw = self.ioctl(IOC_PROVIDER, PROVIDERDESC.pack(raw_name, *([0] * 18)))
        self.check(f'PROVIDER {name}', rv)
        if rv or len(raw) != PROVIDERDESC.size:
            raise DtraceError('Invalid DTRACEP provider descriptor extent')
        returned, *fields = PROVIDERDESC.unpack(raw)
        if returned.rstrip(b'\0') != raw_name:
            raise DtraceError('DTRACEP returned the wrong provider')
        attributes = {}
        for index, part in enumerate(('provider', 'module', 'function', 'name', 'args')):
            name_id, data_id, dependency = fields[index * 3:index * 3 + 3]
            if max(name_id, data_id) >= len(STABILITIES) or dependency >= len(DEPENDENCIES):
                raise DtraceError('Unknown native DTrace provider attribute')
            attributes[part] = dict(name=STABILITIES[name_id], data=STABILITIES[data_id],
                                    dependency=DEPENDENCIES[dependency])
        flags, uid, zone = fields[15:]
        return dict(name=name, attributes=attributes, privileges=dict(flags=flags, uid=uid, zone=zone))

    def probe_argument(self, identifier, index):
        if not 0 < identifier < 0xffffffff or not 0 <= index <= 0x7fffffff:
            raise ValueError('Invalid DTrace probe ID or argument index')
        arg = PROBEARG.pack(identifier, index, 0, b'', b'')
        rv, raw = self.ioctl(IOC_PROBEARG, arg)
        self.check(f'PROBE_ARG {identifier}[{index}]', rv)
        if rv or len(raw) != PROBEARG.size:
            raise DtraceError('Invalid DTRACEP probe-argument extent')
        returned, number, mapping, native_type, translated_type = PROBEARG.unpack(raw)
        if returned != identifier or number not in (index, -1):
            raise DtraceError('DTRACEP returned the wrong probe argument')
        if number == -1:
            return None
        if mapping < 0 or b'\0' not in native_type or b'\0' not in translated_type:
            raise DtraceError('Invalid DTRACEP probe-argument descriptor')
        return dict(index=index, mapping=mapping, native_type=wire_text(native_type),
                    translated_type=wire_text(translated_type))

    def probe_arguments(self, identifier):
        for index in range(MAX_PROBE_ARGUMENTS):
            argument = self.probe_argument(identifier, index)
            if argument is None:
                return
            yield argument

    def all_probes(self, selector=':::'):
        fields = self.probe_selector(selector)
        command = IOC_ALLPROBEMATCH if any(fields) else IOC_ALLPROBES
        capacity = 0
        while True:
            request = PROBELIST.pack(capacity) + PROBEDESC.pack(0, *fields)
            rv, _, data = self.ioctl_data(command, request, echo=False, errors_with_data=(DTRACE_E2BIG,))
            error = rv & 0xffffffff
            if error == DTRACE_ESRCH:
                return
            self.check_bulk('Bulk probe enumeration', rv)
            if len(data) < PROBELIST.size:
                raise DtraceError('Truncated DTRACEP probe list')
            count, = PROBELIST.unpack_from(data)
            if error != DTRACE_E2BIG:
                break
            if count <= capacity or PROBELIST.size + (count + 1) * PROBEDESC.size > MAX_PROBE_LIST_BYTES:
                raise DtraceError('Invalid DTRACEP bulk probe capacity')
            capacity = count
        if len(data) != PROBELIST.size + count * PROBEDESC.size:
            raise DtraceError('Invalid DTRACEP probe list extent')
        identifier = 0
        for offset in range(PROBELIST.size, len(data), PROBEDESC.size):
            probe = self.probe_description(data[offset:offset + PROBEDESC.size])
            if not identifier < probe['id'] < 0xffffffff:
                raise DtraceError('DTRACEP bulk probe IDs did not advance')
            identifier = probe['id']
            yield probe

    @staticmethod
    def check_bulk(operation, rv):
        error = rv & 0xffffffff
        if rv and error != DTRACE_E2BIG:
            raise DtraceError(f'{operation}: {describe(error)}')

    def all_eprobes(self, *, metadata=False, include_user_arg=False):
        probes, records = 0, 0
        last_extent = 0
        while True:
            request = EPROBELIST.pack(probes, records) + bytes(EPROBEDESC.size + RECDESC.size)
            rv, _, data = self.ioctl_data(IOC_ALLEPROBES, request, echo=False,
                                         errors_with_data=(DTRACE_E2BIG,))
            self.check_bulk('Bulk enabled-probe enumeration', rv)
            if len(data) < EPROBELIST.size:
                raise DtraceError('Truncated DTRACEP enabled-probe list')
            count, total_records = EPROBELIST.unpack_from(data)
            if not rv:
                break
            extent = (len(request) + count * (EPROBEDESC.size + RECDESC.size)
                      + total_records * RECDESC.size)
            if not last_extent < extent <= MAX_PROBE_LIST_BYTES:
                raise DtraceError('Invalid DTRACEP bulk enabled-probe capacity')
            probes, records = count, total_records
            last_extent = extent
        offset = EPROBELIST.size
        layouts = {}
        seen_records = 0
        for _ in range(count):
            if offset + EPROBEDESC.size > len(data):
                raise DtraceError('Truncated DTRACEP enabled-probe descriptor')
            epid, probe, user_arg, size, nrecs = EPROBEDESC.unpack_from(data, offset)
            offset += EPROBEDESC.size
            end = offset + max(nrecs, 1) * RECDESC.size
            if not epid or not probe or epid in layouts or nrecs < 0 or end > len(data):
                raise DtraceError('Invalid DTRACEP enabled-probe descriptor')
            layout = (probe, size, self.records(data, offset, nrecs, metadata=metadata))
            layouts[epid] = (*layout, user_arg) if include_user_arg else layout
            seen_records += nrecs
            offset = end
        if offset != len(data) or seen_records != total_records:
            raise DtraceError('Invalid DTRACEP enabled-probe list extent')
        return layouts

    def option_dof(self):
        # The first reply reports the full load size in its DOF header.
        capacity = DOF_HEADER.size
        for _ in range(2):
            header = bytes(40) + struct.pack('<Q', capacity) + bytes(16)
            rv, _, data = self.ioctl_data(IOC_DOFGET, header, echo=False)
            self.check('DOF_GET', rv)
            if rv or len(data) < DOF_HEADER.size:
                raise DtraceError('Truncated DTRACEP option DOF')
            required = DOF_HEADER.unpack_from(data)[6]
            if not DOF_HEADER.size <= required < DTRACE_DOF_LOAD_LIMIT:
                raise DtraceError('Invalid DTRACEP option DOF size')
            if required <= capacity:
                if len(data) != required:
                    raise DtraceError('Invalid DTRACEP option DOF extent')
                return data
            capacity = required
        raise DtraceError('DTRACEP option DOF changed size during read')

    def process_info(self, pid):
        if not 0 < pid <= 0xffffffff:
            raise ValueError('Invalid DTrace PID')
        reply = self.request(CMD_PROCESS_INFO, struct.pack('<I', pid), tag=0)
        start = 0x10
        end = start + PROCESSINFO.size
        if len(reply) < end + 1:
            raise DtraceError('Truncated DTRACEP process descriptor')
        returned, state, parent, fingerprint, affinity, parameter, entry, name, size = (
            PROCESSINFO.unpack_from(reply, start))
        if returned == 0:
            return None
        if returned != pid or state > 5 or size > 256 or end + size >= len(reply):
            raise DtraceError('Invalid DTRACEP process descriptor')
        path = reply[end:end + size]
        if reply[end + size] or b'\0' in path:
            raise DtraceError('Invalid DTRACEP process path')
        return dict(pid=pid, state=state, parent_pid=parent, fingerprint=fingerprint,
                    cpu_affinity=affinity, parameter=parameter, entry=entry, name=wire_text(name),
                    path=wire_text(path))

    def module_info(self, pid):
        if not 0 < pid <= 0xffffffff:
            raise ValueError('Invalid DTrace PID')
        reply = self.request(CMD_MODULE_INFO, struct.pack('<I', pid), tag=0)
        offset = 0x18
        if len(reply) < offset:
            raise DtraceError('Truncated DTRACEP module reply')
        returned, count = struct.unpack_from('<II', reply, 0x10)
        if returned != pid or count > (len(reply) - offset) // MODULEINFO.size:
            raise DtraceError('Invalid DTRACEP module list')
        modules = []
        for _ in range(count):
            if offset + MODULEINFO.size > len(reply):
                raise DtraceError('Truncated DTRACEP module descriptor')
            (size, modid, sdk, version, module_type, flags, start, _, stop, exit_, name, _,
             state, fingerprint, nsegments) = MODULEINFO.unpack_from(reply, offset)
            end = offset + size
            offset += MODULEINFO.size
            if end < offset or end > len(reply) or nsegments > (end - offset) // MODULESEGMENT.size:
                raise DtraceError('Invalid DTRACEP module descriptor extent')
            segments = []
            for _ in range(nsegments):
                stride, permissions, address, memsize, alignment = MODULESEGMENT.unpack_from(reply, offset)
                if stride < MODULESEGMENT.size or stride > end - offset:
                    raise DtraceError('Invalid DTRACEP module segment extent')
                segments.append(dict(permissions=permissions, address=address,
                                     size=memsize, alignment=alignment))
                offset += stride
            module = dict(id=modid, sdk_version=sdk, version=version, type=module_type,
                          flags=flags, start=start, stop=stop, exit=exit_, name=wire_text(name),
                          state=state, fingerprint=fingerprint, segments=segments)
            if end - offset == MODULEUNWIND.size:
                exidx_start, exidx_end, extab_start, extab_end = MODULEUNWIND.unpack_from(reply, offset)
                module['unwind'] = dict(exidx_start=exidx_start, exidx_end=exidx_end,
                                        extab_start=extab_start, extab_end=extab_end)
            elif end != offset:
                raise DtraceError('Invalid DTRACEP module unwind extent')
            modules.append(module)
            offset = end
        # The firmware may send only the module records if path lookup fails.
        if len(reply) - offset >= MODULEPATH.size:
            for module in modules:
                if offset + MODULEPATH.size > len(reply):
                    raise DtraceError('Truncated DTRACEP module path table')
                size, length = MODULEPATH.unpack_from(reply, offset)
                start = offset + MODULEPATH.size
                if size != ((MODULEPATH.size + length + 5) & ~3) or offset + size > len(reply):
                    raise DtraceError('Invalid DTRACEP module path extent')
                path = reply[start:start + length]
                if reply[start + length] or b'\0' in path:
                    raise DtraceError('Invalid DTRACEP module path')
                module['path'] = wire_text(path)
                offset += size
        if len(reply) - offset >= 8:
            raise DtraceError('Trailing bytes in DTRACEP module list')
        return modules

    def format_string(self, identifier):
        # Firmware 3.65 request 0x3a queries capacity first, then sends the
        # 16-byte description followed by the terminated format string.
        def request(capacity):
            rv, desc, data = self.ioctl_data(IOC_FORMAT, FORMATDESC.pack(0, capacity, identifier), echo=True)
            self.check(f'FORMAT {identifier}', rv)
            if len(desc) != FORMATDESC.size:
                raise DtraceError('Truncated DTRACEP format descriptor')
            _, size, returned = FORMATDESC.unpack(desc)
            if returned != identifier or not 0 < size <= 0x10000:
                raise DtraceError('Invalid DTRACEP format descriptor')
            return size, data

        size, _ = request(0)
        returned, data = request(size)
        if returned != size or len(data) != size or data[-1:] != b'\0' or b'\0' in data[:-1]:
            raise DtraceError('Invalid DTRACEP format string extent')
        return data[:-1]

    def eprobe(self, epid, *, metadata=False, include_user_arg=False):
        # The request stays one record long. Firmware reports the number
        # of actual actions even when it copies only the requested capacity.
        capacity = 64
        for _ in range(2):
            arg = EPROBEDESC.pack(epid, 0, 0, 0, capacity) + bytes(RECDESC.size)
            rv, _, data = self.ioctl_data(IOC_EPROBE, arg, echo=False)
            self.check(f'EPROBE {epid}', rv)
            if len(data) < EPROBEDESC.size:
                raise DtraceError(f'EPROBE {epid}: {len(data)} bytes')
            returned, probe, user_arg, size, nrecs = EPROBEDESC.unpack_from(data)
            if returned != epid or not 0 <= nrecs <= MAX_ENABLED_RECORDS:
                raise DtraceError(f'Invalid EPROBE descriptor for {epid}')
            if nrecs <= capacity:
                layout = (probe, size, self.records(data, EPROBEDESC.size, nrecs, metadata=metadata))
                return (*layout, user_arg) if include_user_arg else layout
            capacity = nrecs
        raise DtraceError(f'EPROBE {epid} changed while reading the record layout')

    @staticmethod
    def records(data, start, count, *, metadata=False):
        if not 0 <= count <= (len(data) - start) // RECDESC.size:
            raise DtraceError('Invalid DTRACEP record descriptor count')
        recs = RECDESC.iter_unpack(data[start:start + count * RECDESC.size])
        if metadata:
            return [RecordDescriptor(action, size, offset, alignment, fmt, arg, uarg)
                    for action, _, size, offset, alignment, fmt, arg, uarg in recs]
        return [(action, size, offset) for action, _, size, offset, *_ in recs]

    def aggdesc(self, aggid, *, metadata=False, include_epid=False):
        arg = AGGDESC.pack(0, 0, 0, aggid, 0, 0, 64, 0) + bytes(RECDESC.size)
        rv, _, data = self.ioctl_data(IOC_AGGDESC, arg, echo=False)
        self.check(f'AGGDESC {aggid}', rv)
        if len(data) < AGGDESC.size:
            raise DtraceError(f'AGGDESC {aggid}: {len(data)} bytes')
        _, _, _, returned, epid, size, count, _ = AGGDESC.unpack_from(data)
        if returned != aggid:
            raise DtraceError(f'AGGDESC {aggid} returned descriptor {returned}')
        layout = size, self.records(data, AGGDESC.size, count, metadata=metadata)
        return (*layout, epid) if include_epid else layout

    def snapshot(self, cpu, aggregation=False, *, include_oldest=False):
        arg = BUFDESC.pack(0, cpu, 0, 0, 0, 0, 0)
        request = IOC_AGGSNAP if aggregation else IOC_BUFSNAP
        rv, out, data = self.ioctl_data(request, arg, echo=True)
        if rv < 0:
            empty = (rv, b'', 0, 0)
            return (*empty, 0) if include_oldest else empty
        size, _, errors, drops, _, _, oldest = BUFDESC.unpack(out)
        if size != len(data):
            raise DtraceError(f'Invalid DTRACEP snapshot size {size} (received {len(data)})')
        if oldest > size or oldest % 4:
            raise DtraceError('Invalid DTRACEP ring snapshot offset')
        if oldest:
            data = data[oldest:] + data[:oldest]
        result = (rv, data, errors, drops)
        return (*result, oldest) if include_oldest else result

    def bufsnap(self, cpu):
        rv, data, errors, drops = self.snapshot(cpu)
        return (None if rv < 0 else data), errors, drops


def parse_records(data, layouts, byte_size=0):
    """Yields (epid, fields) for each record of a switched-out buffer."""
    offset = 0
    while offset + 4 <= len(data):
        epid = struct.unpack_from('<I', data, offset)[0]
        if epid == 0:                       # alignment padding (DTRACE_EPIDNONE)
            offset += 4
            continue
        layout = layouts.get(epid)
        if layout is None:
            raise DtraceError(f'record with unknown epid {epid} at {offset:#x}')
        size, recs = layout
        if size < 4 or offset + size > len(data):
            raise DtraceError(f'truncated record for epid {epid} at {offset:#x}')
        fields = []
        for action, rsize, roff in recs:
            if roff < 4 or rsize < 1 or roff + rsize > size:
                raise DtraceError(f'invalid record layout for epid {epid}')
            raw = data[offset + roff:offset + roff + rsize]
            if action == DTRACEACT_USTACK:
                if rsize < 16 or rsize % 8 or rsize > 257 * 8:
                    raise DtraceError('invalid USTACK record extent')
                fields.append(struct.unpack(f'<{rsize // 8}Q', raw))
            elif action == DTRACEACT_DIFEXPR and rsize <= 8:
                fields.append(int.from_bytes(raw, 'little'))
            elif action == DTRACEACT_DIFEXPR and rsize == byte_size and 8 < rsize <= MAX_STACK_BYTES:
                fields.append(bytes(raw))
            else:
                raise DtraceError(f'unsupported DTrace action {action:#x}')
        yield epid, fields
        offset += size
    if any(data[offset:]):
        raise DtraceError('nonzero partial record at end of buffer')


def user_stack(sample, raw, requested_depth):
    """Preserve verified native USTACK PCs; never fabricate a caller.

    CSTK flags: 1=depth cap reached, 2=unwind unavailable/inconsistent.
    Kernel samples have no interrupted user PC and do not get a user stack.
    Sony reports errors per CPU buffer, not a per-stack completeness status.
    """
    upc, pid = sample[2], sample[5]
    if not 0x40000000 <= upc < 0xffffffff:
        return None
    flags = 0
    if len(raw) != requested_depth + 1 or raw[0] != pid:
        return {'flags': 2, 'frames': [upc]}
    values = raw[1:]
    frames = []
    for index, pc in enumerate(values):
        if pc == 0:
            if any(values[index + 1:]):
                flags |= 2
            break
        if pc > 0xffffffff or pc == 0xffffffff or not (pc & ~1):
            flags |= 2
            break
        frames.append(pc)
    if not frames or (frames[0] & ~1) != (upc & ~1):
        return {'flags': 2, 'frames': [upc]}
    frames[0] = upc
    if len(frames) == requested_depth:
        flags |= 1
    return {'flags': flags, 'frames': frames}


def raw_context(sample, registers, stack):
    """Keep raw input; context consistency does not establish any caller."""
    if len(registers) != 16 or any(type(v) is not int or not 0 <= v <= 0xffffffff for v in registers):
        raise DtraceError('invalid ARM32 register record')
    upc, sp, pc = sample[2], registers[13], registers[15]
    if not 0x40000000 <= upc < 0xffffffff:
        return 'invalid_sampled_user_pc'
    if (pc & ~1) != (upc & ~1):
        return 'register_pc_mismatch'
    if not 0x40000000 <= sp < 0xffffffff or sp % 4:
        return 'invalid_user_stack_pointer'
    if sp + len(stack) > 0xffffffff:
        return 'stack_address_overflow'
    return None


def write_register_capture(output, raw_events, primary, stack_bytes, hz, base, elf, errors, drops, pid=None):
    """Versioned independent events plus a binary payload; never add CSTK frames."""
    output = Path(output)
    manifest = Path(f'{output}.registers.jsonl')
    binary = Path(f'{output}.stack.bin')
    snapshots = Path(f'{output}.snapshot.samples')
    payload = bytearray()
    valid = 0
    with manifest.open('w') as stream, snapshots.open('w') as samples:
        samples.write('cpu timestamp upc kpc tid pid\n')
        for index, (sample, registers, stack) in enumerate(raw_events):
            cpu, timestamp, upc, kpc, tid, pid = sample
            problem = raw_context(sample, registers, stack)
            valid += problem is None
            row = dict(schema_version=RAW_CAPTURE_VERSION, event_index=index, cpu=cpu,
                       timestamp=timestamp, upc=upc, kpc=kpc, tid=tid, pid=pid,
                       registers=list(registers), stack_address=registers[13],
                       stack_offset=len(payload), stack_size=len(stack),
                       context_error=problem, unwind_status='raw_unwound_pending')
            stream.write(json.dumps(row) + '\n')
            samples.write(' '.join(str(v) if i == 0 else f'{v:#x}' for i, v in enumerate(sample)) + '\n')
            payload.extend(stack)
    binary.write_bytes(payload)
    user_count = sum(0x40000000 <= s[2] < 0xffffffff for s in primary)
    info = dict(schema_version=RAW_CAPTURE_VERSION, source='Sony DTrace uregs + fault-checked copyin',
                method='Independent register ECB; no timestamp pairing with primary samples',
                hz=hz, requested_stack_bytes=stack_bytes, max_stack_bytes=MAX_STACK_BYTES,
                primary_samples=len(primary), primary_user_samples=user_count,
                raw_events=len(raw_events), consistent_context_events=valid,
                primary_user_minus_raw_events=user_count - len(raw_events),
                missing_event_note='Count difference only; ECB events are not paired',
                with_derived_callers=0, unwind_status='raw_unwound_pending',
                aggregate_errors=errors, aggregate_drops=drops,
                selected_pid=pid, loaded_text_base=base,
                recorded_elf_sha256=hashlib.sha256(elf.read_bytes()).hexdigest() if elf else None,
                register_manifest=manifest.name, register_manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
                stack_binary=binary.name, stack_binary_size=len(payload),
                stack_binary_sha256=hashlib.sha256(payload).hexdigest(),
                snapshot_samples=snapshots.name,
                snapshot_samples_sha256=hashlib.sha256(snapshots.read_bytes()).hexdigest())
    Path(f'{output}.register-info.json').write_text(json.dumps(info, indent=2) + '\n')
    return info


def loadp_launch(log_path):
    """(pid, text base) of the last LOADP launch in a deci4p_host log.

    A launched process that starts a child and exits (an eboot that re-executes itself:
    "process created 0x80: PARENT CHILD") is followed to the child, the process that runs.
    """
    pid = base = None
    for line in Path(log_path).read_text(errors='replace').splitlines():
        m = re.search(r'LOADP reply 0x(?:01|0b) to .* result 0x0 .* pid (0x[0-9a-f]+)', line)
        if m:
            pid = int(m.group(1), 16)
        m = re.search(r'LOADP process created 0x80: (0x[0-9a-f]+) (0x[0-9a-f]+)', line)
        if m and pid is not None and int(m.group(1), 16) == pid:
            pid = int(m.group(2), 16)
        m = re.search(r'LOADP main module .* segments (.*)', line)
        if m:
            words = [int(w, 16) for w in m.group(1).replace('|', ' ').split()]
            text = [w for w in words if 0x81000000 <= w < 0xA0000000]
            base = text[0] if text else None
    return pid, base


_ARM_MAPPING_RE = re.compile(r'^\$[atd](?:\.|$)')


def _demangle_names(names):
    """Best-effort batch C++ demangling via host c++filt when available."""
    cxxfilt = shutil.which('c++filt')
    mangled_indices = [i for i, name in enumerate(names) if name.startswith('_Z')]
    if not cxxfilt or not mangled_indices:
        return names
    batch = '\n'.join(names[i] for i in mangled_indices) + '\n'
    try:
        res = subprocess.run([cxxfilt], input=batch, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return names
    if res.returncode != 0:
        return names
    demangled = res.stdout.splitlines()
    if len(demangled) != len(mangled_indices):
        return names
    result = list(names)
    for idx, text in zip(mangled_indices, demangled):
        if text:
            result[idx] = text
    return result


class Symbols:
    def __init__(self, elf, nm=None):
        if nm is None:
            default_nm = os.environ.get('VITASDK', '/usr/local/vitasdk') + '/bin/arm-vita-eabi-nm'
            nm = (default_nm if os.path.isfile(default_nm)
                  else shutil.which('arm-vita-eabi-nm') or shutil.which('arm-none-eabi-nm'))
        readelf = (nm[:-2] + 'readelf') if nm and nm.endswith('nm') else None
        if nm and readelf and (os.path.isfile(nm) or shutil.which(nm)) and (os.path.isfile(readelf) or shutil.which(readelf)):
            self._load_with_binutils(elf, nm, readelf)
        else:
            self._load_with_pyelftools(elf)

    def _load_with_binutils(self, elf, nm, readelf):
        out = subprocess.run([nm, '-nC', '--defined-only', str(elf)], capture_output=True,
                             text=True, check=True).stdout
        self.addrs, self.names = [], []
        for line in out.splitlines():
            parts = line.split(' ', 2)
            if len(parts) == 3 and parts[1] in 'tTwW':
                self.addrs.append(int(parts[0], 16) & ~1)
                self.names.append(parts[2])
        text = subprocess.run([readelf, '-lW', str(elf)],
                              capture_output=True, text=True, check=True).stdout
        load = [line.split() for line in text.splitlines() if line.strip().startswith('LOAD')]
        if not load:
            raise ValueError(f'{elf}: no PT_LOAD segments')
        self.link_base = int(load[0][2], 16)
        self.end = self.link_base + int(load[0][4], 16)

    def _load_with_pyelftools(self, elf):
        try:
            from elftools.common.exceptions import ELFError
            from elftools.elf.elffile import ELFFile
            from elftools.elf.sections import SymbolTableSection
        except ImportError as error:
            raise OSError('arm-vita-eabi-nm and pyelftools are both unavailable') from error

        try:
            with open(elf, 'rb') as stream:
                ef = ELFFile(stream)
                loads = [seg for seg in ef.iter_segments() if seg['p_type'] == 'PT_LOAD']
                if not loads:
                    raise ValueError(f'{elf}: no PT_LOAD segments')
                self.link_base = int(loads[0]['p_vaddr'])
                self.end = self.link_base + int(loads[0]['p_memsz'])

                exec_sections = {
                    idx for idx, sec in enumerate(ef.iter_sections())
                    if sec['sh_flags'] & 0x4  # SHF_EXECINSTR
                }
                tables = [sec for sec in ef.iter_sections() if isinstance(sec, SymbolTableSection)]
                # Prefer .symtab over .dynsym when present.
                tables.sort(key=lambda sec: 0 if sec.name == '.symtab' else 1)
                entries = []
                for table in tables:
                    for sym in table.iter_symbols():
                        name = sym.name
                        if not name or _ARM_MAPPING_RE.match(name):
                            continue
                        shndx = sym['st_shndx']
                        if not isinstance(shndx, int):
                            continue
                        sym_type = sym['st_info']['type']
                        if sym_type == 'STT_FUNC' or shndx in exec_sections:
                            if sym_type not in ('STT_SECTION', 'STT_FILE'):
                                entries.append((int(sym['st_value']) & ~1, name))
                    if entries:
                        break
        except ELFError as error:
            raise ValueError(f'{elf}: invalid ELF ({error})') from error

        entries.sort(key=lambda item: (item[0], item[1]))
        self.addrs = [addr for addr, _ in entries]
        self.names = _demangle_names([name for _, name in entries])

    def lookup(self, address):
        i = bisect.bisect_right(self.addrs, address) - 1
        return self.names[i] if i >= 0 else f'{address:#x}'


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--socket', '--control', dest='socket', type=Path, required=True,
                        help="deci4p_host's --control socket")
    parser.add_argument('--deci-log', type=Path, help="deci4p_host's deci4p.log (pid, base)")
    parser.add_argument('--pid', type=lambda t: int(t, 0), help='process to sample')
    parser.add_argument('--all', action='store_true', help='sample every process')
    parser.add_argument('--base', type=lambda t: int(t, 0),
                        help="the ELF's loaded text base (default from --deci-log)")
    parser.add_argument('--elf', type=Path, help='the main module, unstripped, for symbols')
    parser.add_argument('--hz', type=int, help='samples per second per CPU (default: 997; registers: 199)')
    parser.add_argument('--seconds', type=float, default=10.0)
    parser.add_argument('--interval', type=float, default=0.2, help='buffer read interval')
    parser.add_argument('--bufsize', type=int, help='per-CPU buffer (default: 256 KiB; registers: 512 KiB, the most)')
    parser.add_argument('--stack-depth', type=int, default=0, help='native user-stack frames per sample (0 disables, maximum 256)')
    parser.add_argument('--registers', action='store_true', help='record independent raw ARM32 register events')
    parser.add_argument('--stack-bytes', type=int, help='raw bytes at exact user SP (register default: 8192; 0 is registers only; maximum 32768)')
    parser.add_argument('--top', type=int, default=40)
    parser.add_argument('--out', type=Path, help='write OUT.samples and OUT.txt')
    parser.add_argument('--verbose', action='store_true')
    args = parser.parse_args()
    if not 0 <= args.stack_depth <= 256:
        parser.error('stack depth must be 0..256')

    if args.stack_bytes is None:
        args.stack_bytes = 8192 if args.registers else 0
    if (not 0 <= args.stack_bytes <= MAX_STACK_BYTES or
        args.stack_bytes and (args.stack_bytes < 16 or args.stack_bytes % 4)):
        parser.error('stack bytes must be zero or an aligned extent of 16..32768')
    args.registers = args.registers or bool(args.stack_bytes)
    if args.hz is None:
        args.hz = 199 if args.registers else 997
    if args.hz <= 0:
        parser.error('sample rate must be positive')
    if args.bufsize is None:
        args.bufsize = MAX_REGISTER_BUFSIZE if args.registers else 256 * 1024
    if args.registers and not 2 * args.stack_bytes + 512 <= args.bufsize <= MAX_REGISTER_BUFSIZE:
        parser.error('register capture buffer must fit two snapshot extents and be at most 512 KiB')

    pid, base = (loadp_launch(args.deci_log) if args.deci_log else (None, None))
    pid = args.pid if args.pid is not None else pid
    base = args.base if args.base is not None else base
    if args.all:
        pid = None
    elif pid is None:
        parser.error('no pid: give --pid, --deci-log or --all')

    dt = Dtracep(args.socket, verbose=args.verbose)
    print(f'dtracep hello: {dt.hello()}', file=sys.stderr)
    print(f'dtrace handle {dt.open()}', file=sys.stderr)
    rv, conf = dt.ioctl(IOC_CONF, bytes(0x30))
    dt.check('CONF', rv)
    print('conf: DIF version %d, %d integer and %d tuple registers, CTF model %d'
          % struct.unpack_from('<4I', conf), file=sys.stderr)
    dof = profile_dof(args.hz, pid, args.bufsize, args.stack_depth, args.registers, args.stack_bytes)
    next(dt.probes(f'profile:::profile-{args.hz}'), None)
    matched = dt.check('ENABLE', dt.enable(dof))
    print(f'ENABLE matched {matched} probe(s)', file=sys.stderr)
    if not matched:
        raise DtraceError(f'no probe matched profile-{args.hz}')
    layouts = {}
    for epid in range(1, 16):
        try:
            probe, size, recs = dt.eprobe(epid)
        except DtraceError:
            break
        layouts[epid] = (size, recs)
        print(f'epid {epid}: probe {probe}, {size} bytes, records {recs}', file=sys.stderr)
    if not layouts:
        raise DtraceError('the enabling has no probes')
    rv, _ = dt.ioctl(IOC_GO, bytes(4))
    dt.check('GO', rv)
    target = f'pid {pid:#x}' if pid is not None else 'all processes'
    print(f'sampling {target} at {args.hz} Hz for {args.seconds:g} s', file=sys.stderr)

    samples, stacks, raw_events, errors, drops = [], [], [], 0, 0
    started = time.monotonic()
    stopped = False
    try:
        while True:
            done = time.monotonic() - started >= args.seconds
            if done and not stopped:
                rv, _ = dt.ioctl(IOC_STOP, bytes(4))
                stopped = True
            for cpu in range(4):
                data, errs, dr = dt.bufsnap(cpu)
                errors, drops = errors + errs, drops + dr
                if data:
                    for _, fields in parse_records(data, layouts, args.stack_bytes):
                        if args.registers and len(fields) == 21 + bool(args.stack_bytes):
                            if (any(type(v) is not int for v in fields[:21]) or
                                args.stack_bytes and (type(fields[-1]) is not bytes or len(fields[-1]) != args.stack_bytes)):
                                raise DtraceError('register action layout differs from requested probe')
                            raw_events.append(((cpu, *fields[:5]), tuple(fields[5:21]),
                                               fields[-1] if args.stack_bytes else b''))
                            continue
                        expected = len(RECORDS) + bool(args.stack_depth)
                        if len(fields) != expected or any(not isinstance(v, int) for v in fields[:5]):
                            raise DtraceError('sample action layout differs from requested probe')
                        sample = (cpu, *fields[:5])
                        if args.stack_depth:
                            stack = user_stack(sample, fields[5], args.stack_depth)
                            if stack is not None:
                                # Retain the native payload even when leaf/PID validation
                                # rejects it, so firmware failures remain diagnosable.
                                stacks.append({'sample_index': len(samples), **stack,
                                               'native_pid': fields[5][0],
                                               'native_frames': list(fields[5][1:])})
                        samples.append(sample)
            if done:
                break
            time.sleep(args.interval)
    finally:
        # A failed parse or interrupted host must not leave profile probes active.
        try:
            if not stopped:
                dt.ioctl(IOC_STOP, bytes(4))
        finally:
            dt.close()

    names = [name for name, _ in RECORDS]
    print(f'{len(samples)} samples, {errors} errors, {drops} drops', file=sys.stderr)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with open(f'{args.out}.samples', 'w') as f:
            f.write('cpu ' + ' '.join(names) + '\n')
            for s in samples:
                f.write(' '.join(f'{v:#x}' if i > 0 else str(v) for i, v in enumerate(s)) + '\n')
    if args.stack_depth:
        stack_info = dict(source='Sony DTrace native USTACK / SceBacktrace',
                          requested_depth=args.stack_depth, samples=len(samples),
                          user_samples=sum(bool(s[2]) for s in samples),
                          stack_records=len(stacks),
                          with_callers=sum(len(s['frames']) > 1 for s in stacks),
                          cap_reached=sum(bool(s['flags'] & 1) for s in stacks),
                          unavailable_or_inconsistent=sum(bool(s['flags'] & 2) for s in stacks),
                          errors=errors, drops=drops)
        print('stack coverage: ' + json.dumps(stack_info), file=sys.stderr)
        if args.out:
            with open(f'{args.out}.stacks.jsonl', 'w') as out:
                for stack in stacks:
                    out.write(json.dumps(stack) + '\n')
            Path(f'{args.out}.stack-info.json').write_text(json.dumps(stack_info, indent=2) + '\n')
    if args.registers:
        if args.out:
            raw_info = write_register_capture(args.out, raw_events, samples, args.stack_bytes,
                                              args.hz, base, args.elf, errors, drops, pid)
            print('raw register coverage: ' + json.dumps(raw_info), file=sys.stderr)
        else:
            print(f'{len(raw_events)} independent raw register events; no derived callers', file=sys.stderr)
    report = summarize(samples, names, args, base)
    print(report)
    if args.out:
        Path(f'{args.out}.txt').write_text(report + '\n')


def summarize(samples, names, args, base):
    lines = []
    col = {name: i + 1 for i, name in enumerate(names)}
    total = len(samples)
    if not total:
        return 'no samples'
    symbols = None
    if args.elf:
        try:
            symbols = Symbols(args.elf)
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            print(f'warning: could not load symbols from {args.elf} ({error}); '
                  'continuing without live symbolization', file=sys.stderr)
    offset = (base - symbols.link_base) if symbols and base is not None else 0

    def where(s):
        upc, kpc = s[col['upc']], s[col['kpc']]
        if upc == 0:
            return f'[kernel {kpc:#x}]' if not symbols else '[kernel]'
        if symbols:
            linked = upc - offset
            if symbols.link_base <= linked < symbols.end:
                return symbols.lookup(linked)
            return '[other module]'
        return f'{upc:#x}'

    by_cpu = collections.Counter(s[0] for s in samples)
    lines.append(f'{total} samples; per CPU: '
                 + ', '.join(f'{c}: {n}' for c, n in sorted(by_cpu.items())))
    by_pid = collections.Counter(s[col['pid']] for s in samples)
    lines.append('per process: ' + ', '.join(f'{p:#x}: {n}' for p, n in by_pid.most_common(8)))
    if base is not None:
        lines.append(f'main module text at {base:#x}' + (f' (linked at {symbols.link_base:#x})'
                                                        if symbols else ''))
    functions = collections.Counter(where(s) for s in samples)
    lines.append('')
    lines.append(f'Hottest functions (all threads, {total} samples):')
    for name, n in functions.most_common(args.top):
        lines.append(f'{100.0 * n / total:6.2f}% {n:7d}  {name}')
    threads = collections.Counter(s[col['tid']] for s in samples)
    for tid, count in threads.most_common(8):
        lines.append('')
        lines.append(f'Thread {tid:#x}: {count} samples ({100.0 * count / total:.1f}%)')
        per = collections.Counter(where(s) for s in samples if s[col['tid']] == tid)
        for name, n in per.most_common(min(args.top, 20)):
            lines.append(f'{100.0 * n / count:6.2f}% {n:7d}  {name}')
    return '\n'.join(lines)


if __name__ == '__main__':
    try:
        main()
    except DtraceError as error:
        sys.exit(f'vita_prof: {error}')
