#!/usr/bin/env python3
"""Report an identified SceLibc mspace through a bounded DBGP snapshot."""
import argparse
import json
import math
from pathlib import Path
import signal
import sys
import time
from types import SimpleNamespace

from core_heap import (ADDRESS_LIMIT, STATE_SIZE, MissingSegmentDescriptor, exported_mspaces, heap_report,
                       mspace_address, segment_descriptions, state_top, stock_mspace_address)
from core_heap_text import SDK_HEAP_MODES, heap_sdk_text
from core_libraries import decode_libraries
from dbgp import DBGP, MODULE, DebugPort
from deci4p_client import Pipe
from host_compat import normalize_socket_argv
from process_snapshot import snapshot


READ_SIZE = 0x10000


class LiveReads:
    """Limit the stopped process interval and bytes read across all selected heaps."""

    def __init__(self, port, max_bytes, seconds, interrupted):
        self.port = port
        self.remaining = max_bytes
        self.deadline = time.monotonic() + seconds
        self.interrupted = interrupted
        self.blocks = []

    def call(self, operation, *args):
        if self.interrupted():
            raise KeyboardInterrupt
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError('The heap snapshot reached its time limit')
        timeout = self.port.pipe.timeout
        self.port.pipe.timeout = min(timeout, left)
        try:
            return operation(*args)
        finally:
            self.port.pipe.timeout = timeout

    def mapped(self, address, size):
        end = address + size
        return 0 < address < end <= ADDRESS_LIMIT and any(
            row['base'] <= address and end <= row['base'] + row['size'] for row in self.blocks)

    def read(self, address, size):
        if not self.mapped(address, size):
            raise ValueError('The heap range is outside the selected process memory blocks')
        if size > self.remaining:
            raise ValueError('The heap snapshot reached its byte limit')
        self.remaining -= size
        return b''.join(self.call(self.port.read, address + offset, min(READ_SIZE, size - offset))
                        for offset in range(0, size, READ_SIZE))

    def capture(self, address, *, sdk_text=False):
        segments = []
        capture = SimpleNamespace(segments=segments)

        def remember(start, size):
            if sdk_text and not self.mapped(start, size):
                return None
            data = self.read(start, size)
            segments.append(SimpleNamespace(address=start, data=data))
            return data

        raw = remember(address, STATE_SIZE)
        try:
            top = state_top(raw, address)
        except ValueError:
            if not sdk_text:
                raise
            return capture
        if top:
            try:
                for base, size, _ in segment_descriptions(raw, address, remember, stop_at_empty=sdk_text):
                    if remember(base, size) is None:
                        break
            except MissingSegmentDescriptor:
                if not sdk_text:
                    raise
        return capture


def inspect(pipe, pid, addresses, *, listing, check, max_bytes, seconds, interrupted, bins=False, sdk_text=None):
    process = next((row for row in snapshot(pipe) if row['pid'] == pid), None)
    if interrupted():
        raise KeyboardInterrupt
    if process is None:
        raise ValueError(f'PID {pid:#x} is absent from the process snapshot')
    if not process['attributes'] & 0x10000:
        raise ValueError(f'PID {pid:#x} is not marked as debuggable')
    if sdk_text and addresses and not any(addresses):
        return dict(pid=pid, name=process['name'], mspaces=[dict(address=0, source='supplied address')],
                    reports=[heap_sdk_text(SimpleNamespace(segments=[]), None, 0, mode=sdk_text)])
    port = DebugPort(pipe, pid)
    port.attach()
    resume = False
    samples = []
    try:
        reads = LiveReads(port, max_bytes, seconds, interrupted)
        resume = reads.call(port.suspend)
        selected = dict.fromkeys(addresses, 'supplied address')
        if not addresses or listing:
            libraries = decode_libraries(reads.call(port.request, MODULE, 0x10), expected_pid=pid)
            defaults = exported_mspaces(libraries)
            if not listing and len(defaults) != 1:
                raise ValueError('Expected one exported SceLibc malloc state. Supply --mspace.')
            for address in defaults:
                selected.setdefault(address, 'SceLibc export')
        if not listing:
            reads.blocks = reads.call(port.memory_blocks)
            samples = [(address, reads.capture(address, sdk_text=bool(sdk_text))) for address in selected]
    finally:
        try:
            port.detach(resume)
        except (OSError, ValueError) as error:
            raise RuntimeError(f'Could not confirm debugger detach for PID {pid:#x}: {error}') from error
    if interrupted():
        raise KeyboardInterrupt
    result = dict(pid=pid, name=process['name'],
                  mspaces=[dict(address=address, source=source) for address, source in selected.items()])
    if sdk_text:
        result['reports'] = [heap_sdk_text(capture, None, address, mode=sdk_text) for address, capture in samples]
    elif not listing:
        result['reports'] = [heap_report(capture, None, address, check=check, bins=bins)
                             for address, capture in samples]
    return result


def inspect_core(path, addresses, *, check=False, bins=False, sdk_text=None):
    from core_bridge import Core

    core = Core(Path(path).read_bytes())
    selected = list(addresses) or [None]
    libraries = None
    if any(addr is None for addr in selected):
        library_note = core.note('LIBRARY_INFO')
        libraries = decode_libraries(library_note) if library_note is not None else None
    if sdk_text:
        return ''.join(heap_sdk_text(core, libraries, addr, mode=sdk_text) for addr in selected)
    reports = [heap_report(core, libraries, addr, check=check, bins=bins) for addr in selected]
    return reports[0] if len(reports) == 1 else {'path': str(path), 'reports': reports}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('socket', nargs='?', type=Path, help='control socket of deci4p_host.py')
    parser.add_argument('--socket', '--control', dest='_socket_opt', metavar='SOCKET',
                        help='control socket of deci4p_host.py (alternative to positional SOCKET)')
    parser.add_argument('pid', nargs='?', type=lambda value: int(value, 0), help='the exact debuggable process ID')
    parser.add_argument('--core', '-c', type=Path, metavar='COREFILE',
                        help='inspect a saved .psp2dmp/.spsp2dmp core dump offline instead of a live process')
    parser.add_argument('--mspace', action='append', default=[], metavar='ADDRESS',
                        help='report an application-supplied mspace address; repeat to select multiple')
    parser.add_argument('--list', action='store_true', help='list exported and explicitly supplied addresses')
    parser.add_argument('--check', action='store_true', help='include adjacent chunk consistency checks')
    parser.add_argument('--bins', action='store_true', help='include chunk and free-list consistency checks')
    parser.add_argument('--sdk-text', nargs='?', const='both', choices=SDK_HEAP_MODES,
                        help='render stock SceLibc heap text instead of JSON')
    parser.add_argument('--max-bytes', type=lambda value: int(value, 0), default=4 << 20,
                        help='maximum snapshot bytes across all selected heaps (default 4 MiB)')
    parser.add_argument('--seconds', type=float, default=8, help='stop-time budget for reading, in seconds')
    args = parser.parse_args(normalize_socket_argv(parser, allow_trailing=True))
    if args.list and (args.check or args.bins or args.sdk_text):
        parser.error('--check, --bins and --sdk-text require reading a selected heap')
    if args.sdk_text and (args.check or args.bins):
        parser.error('--sdk-text selects text output and its own check mode')
    try:
        parse_address = stock_mspace_address if args.sdk_text else mspace_address
        addresses = [parse_address(value) for value in args.mspace]
    except ValueError as error:
        parser.error(f'--mspace: {error}')
    if args.core is not None:
        if args.socket is not None or args.pid is not None:
            parser.error('--core cannot be combined with a live socket or PID')
        if args.list:
            parser.error('--list requires a live process')
        result = inspect_core(args.core, addresses, check=args.check, bins=args.bins, sdk_text=args.sdk_text)
        if args.sdk_text:
            sys.stdout.write(result)
        else:
            print(json.dumps(result, indent=2))
        return
    if args.socket is None or args.pid is None:
        parser.error('supply SOCKET and PID for live inspection, or --core COREFILE for a saved dump')
    if not 0 < args.pid < ADDRESS_LIMIT:
        parser.error('PID must be a nonzero 32-bit process ID')
    if not STATE_SIZE <= args.max_bytes <= 32 << 20 or not math.isfinite(args.seconds) or not 0 < args.seconds <= 30:
        parser.error('Choose a byte limit from 568 to 32 MiB and a stop-time limit up to 30 seconds')
    cancelled = 0

    def stop(signum, frame):
        nonlocal cancelled
        cancelled = signum

    handlers = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        with Pipe(args.socket, DBGP, timeout=min(5, args.seconds)) as pipe:
            result = inspect(pipe, args.pid, addresses, listing=args.list, check=args.check,
                             max_bytes=args.max_bytes, seconds=args.seconds, interrupted=lambda: bool(cancelled),
                             bins=args.bins, sdk_text=args.sdk_text)
        if args.sdk_text:
            sys.stdout.write(''.join(result['reports']))
        else:
            print(json.dumps(result, indent=2))
    except KeyboardInterrupt:
        sys.exit(128 + (cancelled or signal.SIGINT))
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(f'heapdump: {error}')
