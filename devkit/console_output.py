#!/usr/bin/env python3
"""Display or export native console events from the debug host's JSONL log."""
import argparse
from contextlib import closing, contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import select
import sys
import time
from xml.sax.saxutils import escape
from xml.etree import ElementTree

from deci4p_client import subscribe


STREAMS = {
    0: 'STREAM_STDOUT', 1: 'STREAM_STDERR', 0x81: 'STREAM_CP',
    **{port: f'STREAM_USER{port}' for port in range(2, 8)},
    **{0x90 + core: f'STREAM_KERNEL{core}' for core in range(4)},
    **{0xc0 + port: f'STREAM_TMAPI{port}' for port in range(8)},
}


def channel(value):
    if value in ('all', 'user', 'stdonly'):
        return value
    name = value.upper()
    for port, stream in STREAMS.items():
        if name in (stream, stream.removeprefix('STREAM_')):
            return port
    try:
        port = int(value, 0)
        if 0 <= port <= 255:
            return port
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('Expected all, user, stdonly, a stream name, or a number in 0..255')


def match_text(text, pattern, replacement):
    match = pattern.search(text)
    if match is None:
        return None
    if replacement is None:
        return text
    return text[:match.start()] + match.expand(replacement) + text[match.end():]


def read_console_records(source, follow=False):
    while True:
        offset = source.tell() if follow else None
        line = source.readline()
        if follow and not line.endswith('\n'):
            source.seek(offset)
            time.sleep(.1)
            continue
        if not line:
            return
        event = json.loads(line)
        if event.get('kind') == 'target_disconnected' and follow:
            return
        if event.get('kind') == 'console_cache_snapshot' and event['first_index'] > event['requested_index']:
            print(f"Console cache starts at index {event['first_index']}. Requested index "
                  f"{event['requested_index']} is outside the retained range.",
                  file=sys.stderr, flush=True)
        yield event


def selected_stream(selection, port):
    return (selection == 'all' or selection == port or selection == 'user' and 0 <= port <= 7
            or selection == 'stdonly' and port in (0, 1))


def filter_console(records, selection, *, pid=None, name=None, pattern=None, replacement=None):
    for event in records:
        if event.get('kind') != 'console_output' or (pid is not None and event['pid'] != pid):
            continue
        if name is not None and event.get('process_name') != name:
            continue
        port = event['port']
        if not selected_stream(selection, port):
            continue
        if pattern is not None:
            text = match_text(event['text'], pattern, replacement)
            if text is None:
                continue
            if replacement is not None:
                event = dict(event, text=text)
        yield event


def console_rows(source, selection, follow=False, *, pid=None, name=None, pattern=None, replacement=None):
    return filter_console(read_console_records(source, follow), selection, pid=pid, name=name,
                          pattern=pattern, replacement=replacement)


class _InterruptibleSocketReader:
    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()

    def readline(self):
        while True:
            nl = self.buf.find(b'\n')
            if nl >= 0:
                line = bytes(self.buf[:nl + 1]).decode('utf-8', 'replace')
                del self.buf[:nl + 1]
                return line
            if not select.select([self.sock], [], [], 0.1)[0]:
                continue
            chunk = self.sock.recv(65536)
            if not chunk:
                if self.buf:
                    line = bytes(self.buf).decode('utf-8', 'replace')
                    self.buf.clear()
                    return line
                return ''
            self.buf.extend(chunk)


@contextmanager
def subscribed_console(path, *, from_index=None):
    options = {} if from_index is None else dict(from_index=from_index)
    with subscribe(path, 'console', **options) as sock:
        if os.name == 'nt':
            yield read_console_records(_InterruptibleSocketReader(sock))
        else:
            with sock.makefile(encoding='utf-8') as stream:
                yield read_console_records(stream)


def registered_console(target, registry, selection):
    from deci4p_host import PROTOCOL_DCMP, console_channel, packet_event
    from tm_network import MANAGEMENT_NODE, NOTIFICATION_PROTOCOLS, NetworkLink
    from tm_targets import TargetRegistry

    protocols = tuple(protocol for protocol in NOTIFICATION_PROTOCOLS
                      if (port := console_channel(protocol)) is not None and selected_stream(selection, port))
    if not protocols:
        raise ValueError('The selected port has no native Target Manager console protocol')
    saved = TargetRegistry(registry).get(target or None)
    with NetworkLink(saved['host'], saved['port']) as link:
        link.connect(saved['unit'], 'Console Output', hardware_id=saved['hardware_id'])
        for protocol in protocols:
            link.register_protocol(protocol)
        for source, _, protocol, payload in link.notifications(None):
            if protocol == PROTOCOL_DCMP and source == MANAGEMENT_NODE and payload[:2] == b'\x02\x05':
                raise ConnectionError('The registered console connection was revoked')
            port = console_channel(protocol)
            if (port is not None and selected_stream(selection, port)
                    and (event := packet_event('<<', protocol, payload)) is not None):
                event['time_monotonic_ns'] = time.monotonic_ns()
                yield event


def xml_text(text):
    # The stock writer checks individual UTF-16 code units, so its XML output
    # skips supplementary characters as well as XML 1.0 control characters.
    legal = ''.join(ch for ch in text
                    if ch in '\t\n\r' or 0x20 <= ord(ch) <= 0xd7ff or 0xe000 <= ord(ch) <= 0xfffd)
    normalized = legal.replace('\r\n', '\n').replace('\r', '\n').replace('\n', '\r\n')
    return '<text>' + escape(normalized) + '</text>' if normalized else '<text />'


class ConsoleWriter:
    def __init__(self, format, out, err, *, xml_bom=True):
        self.format = format
        self.out = out
        self.err = err
        self.xml_started = False
        if format == 'csv':
            out.write('Sink ID, Process ID, Thread ID, Time (Ticks), Text\r\n')
        elif format == 'xml':
            if xml_bom:
                out.write('\ufeff')
            out.write('<?xml version="1.0" encoding="utf-8"?>')

    def xml_fragment(self, fragment):
        if not self.xml_started:
            self.out.write('<log>')
            self.xml_started = True
        self.out.write(fragment)

    def metadata(self, element):
        if self.format == 'xml':
            self.xml_fragment(ElementTree.tostring(element, encoding='unicode'))

    def write(self, event):
        port, pid, tid, ticks, text = (event[key] for key in ('port', 'pid', 'tid', 'pa_ticks', 'text'))
        stream = STREAMS.get(port, str(port))
        if self.format == 'csv':
            quoted = text.replace('"', '""')
            self.out.write(f'{stream},{pid},{tid},{ticks},"{quoted}"\r\n')
        elif self.format == 'xml':
            self.xml_fragment(f'<chunk><stream>{stream}</stream><pid>{pid}</pid><tid>{tid}</tid>'
                              f'<timestamp>{ticks}</timestamp>{xml_text(text)}</chunk>')
        elif port == 1:
            self.err.write(text)
            self.err.flush()
            return
        else:
            self.out.write(text)
        self.out.flush()

    def close(self):
        if self.format == 'xml':
            self.out.write('</log>' if self.xml_started else '<log />')
        self.out.flush()


def write_console(records, format, out, err):
    with closing(ConsoleWriter(format, out, err)) as writer:
        for event in records:
            writer.write(event)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('events', nargs='?', type=Path, help='JSONL written by deci4p_host.py --events, or - for stdin')
    parser.add_argument('--socket', '--control', dest='socket', type=Path, help='subscribe to the live console on this control socket')
    parser.add_argument('--target', nargs='?', const='', metavar='KIT',
                        help='read console output from a registered Target Manager unit')
    parser.add_argument('--registry', type=Path, help='use this registry with --target')
    parser.add_argument('--from-index', type=lambda value: int(value, 0), metavar='INDEX',
                        help='display retained console packets from this cache index, then follow live')
    parser.add_argument('--follow', action='store_true', help='wait for further console output until disconnect')
    parser.add_argument('--format', choices=('text', 'csv', 'xml'), default='text')
    parser.add_argument('--channel', type=channel, default='all')
    parser.add_argument('--match', metavar='REGEX', help='show only packets matching this regular expression')
    parser.add_argument('--replace', metavar='TEXT', help='replace the first match in each displayed packet')
    parser.add_argument('--literal', action='store_true', help='treat --match as literal text')
    parser.add_argument('--ignore-case', action='store_true', help='match without case sensitivity')
    parser.add_argument('--whole-word', action='store_true', help='match text with no adjacent word characters')
    process = parser.add_mutually_exclusive_group()
    process.add_argument('--pid', type=lambda value: int(value, 0), help='show only packets for this process ID')
    process.add_argument('--process-name', help='show only packets with this resolved executable name')
    args = parser.parse_args(argv)
    if sum(value is not None for value in (args.events, args.socket, args.target)) != 1:
        parser.error('Specify a JSONL input, --socket or --target')
    if args.registry is not None and args.target is None:
        parser.error('--registry requires --target')
    if args.target is not None and args.process_name is not None:
        parser.error('--process-name requires process annotations from a debug host. Use --pid with --target')
    if args.follow and args.events in (None, Path('-')):
        parser.error('--follow applies to a log file')
    if args.from_index is not None and (args.socket is None or args.from_index < 0):
        parser.error('--from-index requires --socket and a nonnegative cache index')
    if args.pid is not None and not 0 <= args.pid <= 0xffffffff:
        parser.error('--pid must be an unsigned 32-bit process ID')
    if args.match is None and (args.replace is not None or args.literal or args.ignore_case or args.whole_word):
        parser.error('--replace, --literal, --ignore-case and --whole-word require --match')
    try:
        pattern = None
        if args.match is not None:
            source = re.escape(args.match) if args.literal else args.match
            if args.whole_word:
                source = r'(?<!\w)(?:' + source + r')(?!\w)'
            pattern = re.compile(source, re.IGNORECASE if args.ignore_case else 0)
        if args.replace is not None:
            pattern.sub(args.replace, '', count=1)
    except (re.error, IndexError) as error:
        parser.error(f'Invalid console filter: {error}')
    try:
        sys.stdout.reconfigure(encoding='utf-8', newline='')
        sys.stderr.reconfigure(encoding='utf-8', newline='')
        with ExitStack() as stack:
            if args.target is not None:
                records = stack.enter_context(closing(registered_console(args.target, args.registry, args.channel)))
            elif args.socket is not None:
                records = stack.enter_context(subscribed_console(args.socket, from_index=args.from_index))
            elif args.events == Path('-'):
                records = read_console_records(sys.stdin)
            else:
                stream = stack.enter_context(args.events.open(encoding='utf-8'))
                records = read_console_records(stream, args.follow)
            write_console(filter_console(records, args.channel, pid=args.pid, name=args.process_name,
                                         pattern=pattern, replacement=args.replace),
                          args.format, sys.stdout, sys.stderr)
    except KeyboardInterrupt:
        parser.exit(130)
    except (OSError, ValueError, KeyError, AttributeError) as error:
        parser.exit(1, f'{parser.prog}: {error}\n')


if __name__ == '__main__':
    from host_compat import configure_utf8_stdio
    configure_utf8_stdio()
    main()
