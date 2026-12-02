#!/usr/bin/env python3
"""Watch one DevKit process and submit its native minidump to the crash service."""
import argparse
import hashlib
import http.client
import json
import math
import os
from pathlib import Path, PurePosixPath
import struct
import sys
import time
from urllib.parse import urlsplit

from crash_server import MAX_DUMP, load_minidump, validate_identity
from dbgp import DBGP, DebugPort
from deci4p_client import Pipe
from core_bridge import decode_process


CRASH_REASONS = {0x10006, 0x10007, 0x10008, 0x10009, 0x30002, 0x30003, 0x30004, 0x40001, 0x50001}


def wait_for_crash(port, deadline):
    while True:
        event = port.read_event(deadline)
        if event is None:
            continue
        opcode, payload = event
        if opcode in (0xc8, 0xca) and len(payload) >= 4:
            pid, = struct.unpack_from('<I', payload)
            if pid == port.pid:
                raise ValueError(f'Process {pid:#x} exited before producing a crash')
        if opcode != 0xc0:
            continue
        if len(payload) < 88:
            raise ValueError('Truncated DBGP stop notification')
        size, pid = struct.unpack_from('<II', payload)
        if pid != port.pid:
            continue
        if not 88 <= size <= len(payload) - 12:
            raise ValueError('Invalid DBGP stop record extent')
        reason, = struct.unpack_from('<I', payload, 0x44)
        if reason in CRASH_REASONS or 0x80000 <= reason < 0x80100:
            return reason
        raise ValueError(f'Process {pid:#x} stopped with debugger reason {reason:#x} before a crash')


def host_path(root, filename):
    device, _, name = filename.partition(':')
    suffix = PurePosixPath(name.lstrip('/'))
    if device.lower() != 'host0' or not suffix.parts or '..' in suffix.parts or '\\' in name:
        raise ValueError('DBGP returned an invalid host0: dump path')
    path = (root / suffix).resolve()
    if not path.is_relative_to(root):
        raise ValueError('DBGP dump path escapes host0:')
    return path


def upload(endpoint, token, title, version, data):
    digest = hashlib.sha256(data).hexdigest()
    factory = http.client.HTTPSConnection if endpoint.scheme == 'https' else http.client.HTTPConnection
    client = factory(endpoint.hostname, endpoint.port, timeout=30)
    try:
        client.request('POST', f'{endpoint.path.rstrip("/")}/reports/{title}/{version}', body=data,
                       headers={'Authorization': f'Bearer {token}', 'Content-Type': 'application/octet-stream'})
        response = client.getresponse()
        payload = response.read(4097)
        if response.status != 201:
            raise ValueError(f'Crash upload returned HTTP {response.status}: {payload.decode(errors="replace").strip()}')
        result = json.loads(payload)
        if not isinstance(result, dict) or result.get('sha256') != digest or type(result.get('id')) is not int:
            raise ValueError('Crash service reply does not identify the uploaded minidump')
        return result
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', '--control', dest='socket', required=True, type=Path)
    parser.add_argument('--pid', required=True, type=lambda value: int(value, 0))
    parser.add_argument('--host0', required=True, type=Path)
    parser.add_argument('--title', required=True, help='nine-character title ID for the report')
    parser.add_argument('--version', required=True, help='application version for the report')
    parser.add_argument('--server', default='http://127.0.0.1:8782')
    parser.add_argument('--timeout', type=float, default=60, help='seconds to wait for the crash')
    args = parser.parse_args()
    validate_identity(args.title, args.version)
    if not 0x10006 <= args.pid <= 0xffffffff:
        parser.error('--pid must identify a debuggable user process')
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('--timeout must be positive and finite')
    token = os.environ.get('PSP2_CRASH_TOKEN')
    if not token:
        parser.error('Set PSP2_CRASH_TOKEN for the crash service')
    endpoint = urlsplit(args.server)
    if (endpoint.scheme not in ('http', 'https') or not endpoint.hostname or endpoint.username is not None
            or endpoint.query or endpoint.fragment):
        parser.error('--server must be an HTTP(S) URL without credentials, query, or fragment')
    root = args.host0.resolve(strict=True)
    if not root.is_dir():
        parser.error('--host0 must be the directory served by the debug host')
    with Pipe(args.socket, DBGP) as pipe:
        port = DebugPort(pipe, args.pid)
        port.attach()
        try:
            print(f'Watching PID {args.pid:#x} for a crash', file=sys.stderr, flush=True)
            reason = wait_for_crash(port, time.monotonic() + args.timeout)
            dumped = port.dump_minidump(time.monotonic() + 60)
        finally:
            port.detach(resume=False)
    path = host_path(root, dumped)
    with path.open('rb') as source:
        data = source.read(MAX_DUMP + 1)
    if not 0 < len(data) <= MAX_DUMP:
        raise ValueError('Minidump exceeds the crash service upload extent')
    metadata = load_minidump(data).note('PROCESS_INFO')
    if metadata is None or decode_process(metadata)['pid'] != args.pid:
        raise ValueError('Captured minidump does not identify the watched PID')
    report = upload(endpoint, token, args.title, args.version, data)
    print(json.dumps(dict(report, pid=args.pid, reason=reason, path=str(path))))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, EOFError, http.client.HTTPException, struct.error) as error:
        sys.exit(f'collect_crash: {error}')
