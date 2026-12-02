#!/usr/bin/env python3
"""Send input to a DevKit's native TTYP0 console through the debug host."""
import argparse
from contextlib import contextmanager, nullcontext
from io import BytesIO, TextIOWrapper
from pathlib import Path
from secrets import randbits
import sys
import time

from deci4p_client import MAX_PAYLOAD, Pipe
from deci4p_host import PROTOCOL_TTYP, TTYP_ACK, TTYP_PACKET
from host_compat import cbreak_terminal, msvcrt


def u32(text):
    try:
        value = int(text, 0)
    except ValueError as error:
        raise argparse.ArgumentTypeError('Expected an unsigned 32-bit integer') from error
    if not 0 <= value <= 0xffffffff:
        raise argparse.ArgumentTypeError('Expected an unsigned 32-bit integer')
    return value


@contextmanager
def keyboard(source):
    if not source.isatty():
        raise ValueError('--keys requires a terminal on stdin')
    with cbreak_terminal(source) as terminal:
        yield terminal


def input_chunks(source, *, keys=False, lines=False):
    if lines:
        # The SDK runner uses a StreamReader and sends every line with CRLF.
        prefix = source.peek(4)[:4]
        encoding = ('utf-32' if prefix.startswith((b'\xff\xfe\0\0', b'\0\0\xfe\xff'))
                    else 'utf-16' if prefix.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig')
        decoded = TextIOWrapper(source, encoding=encoding, errors='replace')
        chunk_bytes = MAX_PAYLOAD - TTYP_PACKET.size
        try:
            for text in decoded:
                data = text.removesuffix('\n').encode('utf-8') + b'\r\n'
                for start in range(0, len(data), chunk_bytes):
                    yield data[start:start + chunk_bytes]
        finally:
            decoded.detach()
        return
    if keys and msvcrt is not None and source is sys.stdin.buffer:
        while True:
            ch = msvcrt.getwch()
            if ch in ('\x03', '\x1a'):
                return
            data = ('\r\n' if ch in ('\r', '\n') else '\x08' if ch == '\x7f' else ch).encode('utf-8')
            yield data
    read = source.read1 if keys else source.readline
    while data := read(128 if keys else 256):
        if keys:
            data = data.replace(b'\n', b'\r\n').replace(b'\x7f', b'\x08')
        yield data


def send_input(pipe, source, pid, tid, echo=None, *, keys=False, lines=False):
    sequence = randbits(32)
    total = 0
    for data in input_chunks(source, keys=keys, lines=lines):
        pipe.send(TTYP_PACKET.pack(0, 0, 0, pid, tid, sequence, 0, len(data)) + data)
        deadline = time.monotonic() + pipe.timeout
        while True:
            reply = pipe.receive(deadline)
            if len(reply) != TTYP_PACKET.size:
                raise ValueError('Unexpected TTYP acknowledgment length')
            _, kind, _, acknowledged_pid, acknowledged_tid, tag, _, length = TTYP_PACKET.unpack(reply)
            if kind == TTYP_ACK and tag == sequence:
                if (acknowledged_pid, acknowledged_tid, length) != (pid, tid, 0):
                    raise ValueError('TTYP acknowledgment disagrees with the input request')
                break
        total += len(data)
        sequence = (sequence + 1) & 0xffffffff
        if echo is not None:
            echo.write(data)
            echo.flush()
    return total


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', '--control', dest='socket', type=Path, required=True)
    parser.add_argument('--pid', type=u32, default=0, help='process ID recorded in the packet header')
    parser.add_argument('--tid', type=u32, default=0, help='thread ID recorded in the packet header')
    parser.add_argument('--echo', action='store_true', help='echo acknowledged input to console subscribers and local stdout')
    parser.add_argument('--lines', action='store_true', help='decode a file or stdin and send each line with CRLF')
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument('--text', help='send a UTF-8 line with a CRLF terminator')
    inputs.add_argument('--file', type=Path, help='read bytes from a file, or - for stdin (the default)')
    inputs.add_argument('--keys', action='store_true', help='forward terminal keystrokes as they arrive')
    args = parser.parse_args(argv)
    if args.lines and (args.text is not None or args.keys):
        parser.error('--lines reads only a file or stdin')
    echo = sys.stdout.buffer if args.echo else None
    try:
        if args.text is not None:
            source = BytesIO(args.text.encode('utf-8') + b'\r\n')
        elif args.keys:
            source = keyboard(sys.stdin.buffer)
        elif args.file is None or args.file == Path('-'):
            source = nullcontext(sys.stdin.buffer)
        else:
            source = args.file.open('rb')
        with source as input_file, Pipe(args.socket, PROTOCOL_TTYP, timeout=2, echo=args.echo) as pipe:
            send_input(pipe, input_file, args.pid, args.tid, echo, keys=args.keys, lines=args.lines)
    except KeyboardInterrupt:
        parser.exit(130)
    except (OSError, ValueError) as error:
        parser.exit(1, f'{parser.prog}: {error}\n')


if __name__ == '__main__':
    main()
