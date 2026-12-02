#!/usr/bin/env python3
"""Record, inspect and write native PSP2 Event Viewer captures."""
import argparse
from contextlib import closing, nullcontext
from hashlib import sha256
from heapq import merge
from itertools import chain
import json
import math
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import time
from xml.etree import ElementTree

from deci4p_wire import encode_packet
from devkit_console import (Console, LinkLost, NODE_CP, NODE_PC, NODE_VITA_SDIO, POWER_CODES,
                            PROTOCOL_DCMP, PROTOCOL_TSMP, Steps, USB_PRODUCT, USB_VENDOR, UsbLink,
                            dcmp, packets, tsmp)
from event_filters import FilterState
from event_host import COMMON_FIELDS, FILE_EVENTS, HOST_CATEGORY, HOST_PROVIDER, host_schema
from event_reports import DEFAULT_COLUMNS, report_rows, write_report
from event_schema import CP_EVENT, cp_event_records, decode_capture
from sdk_host_events import sdk_host_event_viewer
from tm_network import (EVENT_NOTIFICATION_CODES, MANAGEMENT_NODE, PORT, POWER_COMPLETE, TSMP_HEADER,
                        NetworkLink, event_schema_request, execute_power, power_notification, result,
                        target_sessions, unit_packet)


# StorageFileEvent in the reference Event Viewer, SDK 3.60.
HEADER = struct.Struct('<4sII')
SECTION = struct.Struct('<IQ')
INDEX = struct.Struct('<II')
OFFSET = struct.Struct('<Q')
EVENT = struct.Struct('<I12sIHHQI')
SCHEMA = struct.Struct('<12sII')
COUNT = struct.Struct('<H')
BOOKMARK_WORD = struct.Struct('<I')

# TSMP 6/12 event batches, 6/11 schema notifications and 7/5 schema replies.
EVENT_BATCH = struct.Struct('<H2x')
CP_SCHEMA = struct.Struct('<II12sI')
EXTENDED_HEADER = struct.Struct('<IIQQQ')
UNIX_EPOCH_US = 62_135_596_800_000_000
SCHEMA_QUERY = struct.pack('<QQ', 10, 0)
POWER_PROBE_TAG = 0x45565000
SCHEMA_SYNC_TAG = 0x45565300
NETWORK_CLOCK_TAG = 0x45564300
NETWORK_POWER_TAG = NETWORK_CLOCK_TAG + 2
BOOT_SHUTDOWN_STEPS = (('off', 15), ('force-off', 10))


def cp_schemas(body, *, notification=False):
    if notification:
        at, count = 0, 1
    else:
        if len(body) < 8:
            raise ValueError('Truncated CP Event Viewer schema reply header')
        result, count = struct.unpack_from('<II', body)
        if result:
            raise ValueError(f'CP schema request returned {result:#x}')
        at = 8
    for _ in range(count):
        if len(body) - at < CP_SCHEMA.size:
            raise ValueError('Truncated CP Event Viewer schema header')
        size, title_length, title, length = CP_SCHEMA.unpack_from(body, at)
        start = at + CP_SCHEMA.size
        end = start + length
        if title_length > len(title) or end > len(body):
            raise ValueError('Invalid CP Event Viewer schema extent')
        if not notification:
            aligned = (CP_SCHEMA.size + length + 3) & ~3
            if size != aligned or size > len(body) - at:
                raise ValueError('Invalid CP Event Viewer schema extent')
        root = ElementTree.fromstring(body[start:end])
        if root.tag != 'root':
            raise ValueError('CP Event Viewer schema has no root element')
        if root.find('header') is None:
            header = ElementTree.Element('header', id='0', eng='Header')
            for name, kind, display in COMMON_FIELDS:
                field = ElementTree.SubElement(header, 'field', name=name, type=kind, display_as=display, eng=name)
                if kind == 'array':
                    field.set('length', '12')
            root.insert(0, header)
        title_id = title[:title_length].rstrip(b'\0').decode('utf-8', errors='surrogateescape')
        yield title_id, ElementTree.tostring(root, encoding='unicode')
        at += size
    if not notification and at != len(body):
        raise ValueError('Trailing bytes in CP Event Viewer schema reply')


def cp_event_batch(body):
    count, = EVENT_BATCH.unpack_from(body)
    at = EVENT_BATCH.size
    for event in cp_event_records(body, count, at):
        at += event['size']
        yield event
    if at != len(body):
        raise ValueError('Trailing bytes in CP Event Viewer notification')


def cp_events(body, target_id, clock_delta):
    for event in cp_event_batch(body):
        timestamp = UNIX_EPOCH_US + event['unix_seconds'] * 1_000_000 + event['unix_microseconds']
        payload = EXTENDED_HEADER.pack(event['pid'], event['tid'], timestamp,
                                       event['system_ticks'], event['local_time']) + event['payload']
        yield dict(title_id=event['title_id'], target_id=target_id,
                   category=event['category'], type=event['type'], timestamp_us=timestamp + clock_delta,
                   duration_ms=event['duration_ms'], payload_hex=payload.hex())


class EventViewerSchemaRefresh:
    """Assemble one ordered native response on an Event Viewer observer."""

    def __init__(self, tag):
        self.tag = tag
        self.pending = bytearray()
        self.revised_titles = set()
        self.complete = False

    def receive(self, unit, flags, body):
        if self.complete:
            return
        self.pending.extend(body)
        if flags & 1:
            return
        self.complete = True
        if len(self.pending) < 8:
            raise ValueError('Truncated CP Event Viewer schema reply header')
        code, = struct.unpack_from('<I', self.pending)
        if code:
            yield dict(kind='event_query_error', source='query', query='schema', unit=unit,
                       request_tag=self.tag, result=code)
        else:
            # An inline change observed during the query is the live
            # definition. Publish the other providers only after validation.
            for title, xml in list(cp_schemas(self.pending)):
                if title not in self.revised_titles:
                    yield dict(kind='event_viewer_schema', source='query', unit=unit, request_tag=self.tag,
                               title_id=title, xml=xml)
        self.pending.clear()


def monitor_event_viewer(payload, unit, *, refresh=None):
    """Project native Event Viewer packets for the selected relay unit."""
    if len(payload) < TSMP_HEADER.size:
        raise ValueError('Truncated CP Event Viewer notification')
    kind, code, flags, packet_unit, tag = TSMP_HEADER.unpack_from(payload)
    if packet_unit != unit:
        return
    body = payload[TSMP_HEADER.size:]
    if (kind, code) == (6, 11):
        for title, xml in cp_schemas(body, notification=True):
            if refresh is not None and not refresh.complete:
                refresh.revised_titles.add(title)
            yield dict(kind='event_viewer_schema', unit=unit, title_id=title, xml=xml)
    elif (kind, code) == (6, 12):
        for event in cp_event_batch(body):
            raw = event.pop('payload')
            del event['offset'], event['size']
            yield dict(kind='event_viewer_notification', unit=unit, **event,
                       payload_size=len(raw), payload_hex=raw.hex())
    elif (kind, code) == (7, 5) and refresh is not None and tag == refresh.tag:
        yield from refresh.receive(unit, flags, body)


def iter_query_viewer_schemas(host, port, unit, timeout, target_id, *, hardware_id=None):
    """Yield the host provider and one requester's ordered CP schema responses."""
    with NetworkLink(host, port, timeout) as link:
        link.connect_notifications(unit, 'Event Viewer schema query', protocols=(), hardware_id=hardware_id)
        if hardware_id is not None and link.unit != unit:
            raise ValueError('The registered DevKit unit changed since the debug host connected')
        # The host provider remains available if the selected target's
        # schema refresh later fails.
        yield dict(kind='event_viewer_schema', source='host', title_id=HOST_PROVIDER, xml=host_schema(),
                   target_id=target_id, unit=link.unit, packet_index=0, observed_us=None)
        refresh = EventViewerSchemaRefresh(link.tag)
        start = len(link.pending)
        link.tsmp(7, 4, link.unit, data=SCHEMA_QUERY, keep_reply=True)
        for index, frame in enumerate(link.pending[start:], start + 1):
            for source, destination, protocol, payload in packets(bytearray(frame)):
                if ((source, destination, protocol) != (0, MANAGEMENT_NODE, PROTOCOL_TSMP)
                        or payload[:2] not in (b'\x06\x0b', b'\x07\x05')):
                    continue
                for notice in monitor_event_viewer(payload, link.unit, refresh=refresh):
                    notice.setdefault('source', 'notification')
                    yield dict(notice, target_id=target_id, packet_index=index, observed_us=None)
        if not refresh.complete:
            raise ValueError('The relay did not return a complete Event Viewer reply')


def query_viewer_schemas(host, port, unit, timeout, target_id, *, hardware_id=None):
    return list(iter_query_viewer_schemas(host, port, unit, timeout, target_id, hardware_id=hardware_id))


def event_filter(value):
    try:
        category, rest = value.split(':', 1)
        event, enabled = rest.split('=', 1)
        codes = tuple(None if text == '*' else int(text, 0) for text in (category, event))
        if enabled in ('on', 'off') and all(code is None or 0 <= code <= 0xffff for code in codes):
            category, event = (None if code == 0xffff else code for code in codes)
            return (category, event, enabled == 'on')
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('Expected CATEGORY:TYPE=on or CATEGORY:TYPE=off, with * as a wildcard')


def selected_event(event, filters):
    include = True
    for category, event_type, enabled in filters:
        if category in (None, event['category']) and event_type in (None, event['type']):
            include = enabled
    return include


def row_range(value):
    first, separator, last = value.partition(':')
    try:
        start = int(first, 0)
        stop = int(last, 0) if separator else start
        if 0 <= start <= stop:
            return start, stop
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('Expected a nonnegative row index or inclusive FIRST:LAST')


def read_bookmarks(path, data, count):
    saved = json.loads(path.read_text())
    if not isinstance(saved, dict) or saved.get('version') != 1 or saved.get('capture_sha256') != sha256(data).hexdigest():
        raise ValueError('The bookmarks belong to a different Event Viewer capture')
    rows = saved.get('rows')
    if not isinstance(rows, list) or any(type(row) is not int or not 0 <= row < count for row in rows):
        raise ValueError('Invalid Event Viewer bookmark rows')
    return rows


def write_bookmarks(path, data, rows):
    with path.open('x') as output:
        json.dump(dict(version=1, capture_sha256=sha256(data).hexdigest(), rows=rows), output, indent=2)
        output.write('\n')


def bookmark_view_order(path, count):
    order = json.loads(path.read_bytes())
    if not isinstance(order, list) or any(type(row) is not int or not 0 <= row < count for row in order):
        raise ValueError('Expected a JSON array of capture row indices in stock view order')
    if len(set(order)) != len(order):
        raise ValueError('The stock view order repeats a capture row')
    return order


def read_sdk_bookmarks(path, count):
    data = path.read_bytes()
    if len(data) < BOOKMARK_WORD.size:
        raise ValueError('Truncated SDK bookmark count')
    rows, = BOOKMARK_WORD.unpack_from(data)
    values = data[BOOKMARK_WORD.size:]
    if len(values) != rows * BOOKMARK_WORD.size:
        raise ValueError('SDK bookmark count disagrees with the binary value')
    selected = sorted({row for row, in BOOKMARK_WORD.iter_unpack(values)})
    if selected and selected[-1] >= count:
        raise ValueError('An SDK bookmark is outside the supplied view order')
    return selected


def write_sdk_bookmarks(path, rows):
    selected = sorted(set(rows))
    with path.open('xb') as output:
        output.write(BOOKMARK_WORD.pack(len(selected)) + b''.join(BOOKMARK_WORD.pack(row) for row in selected))


def capture_cp_frames(frames, target_id, filters=(), *, filter_at=None, on_query_error=None, on_schema=None):
    events, schemas, latest = [], [], {}
    first_schema_packet, last_inline = {}, {}
    schema_fragments = {}
    clock_delta = None

    def report_error(query, data, packet_index, observed_us):
        if on_query_error is None or len(data) < 4:
            return False
        code, = struct.unpack_from('<I', data)
        if code == 0:
            return False
        on_query_error(dict(kind='event_query_error', query=query, result=code, target_id=target_id,
                            packet_index=packet_index, observed_us=observed_us))
        return True

    for packet_index, (observed_us, (source, destination, protocol, payload)) in enumerate(frames):
        if source != NODE_CP or protocol != PROTOCOL_TSMP or len(payload) < TSMP_HEADER.size:
            continue
        command, body = payload[:2], payload[TSMP_HEADER.size:]
        if command == b'\x07\x01':
            if report_error('clock', body, packet_index, observed_us) or observed_us is None:
                continue
            result, seconds, micros = struct.unpack_from('<III', body)
            if result == 0:
                delta = observed_us - (seconds * 1_000_000 + micros)
                if clock_delta is None:
                    for event in events:
                        event['timestamp_us'] += delta
                clock_delta = delta
        elif command in (b'\x06\x0b', b'\x07\x05'):
            # psp2tm handles TSMP 6/11 inline before processing the next event.
            inline = command == b'\x06\x0b'
            began = packet_index
            if not inline:
                # USB and network envelopes use the same flag location.
                # Keep both addressing words so overlapping replies stay distinct.
                _, _, flags, first, second = TSMP_HEADER.unpack_from(payload)
                key = destination, first, second
                if flags & 1:
                    _, buffer = schema_fragments.setdefault(key, (began, bytearray()))
                    buffer.extend(body)
                    continue
                pending = schema_fragments.pop(key, None)
                if pending is not None:
                    began, prefix = pending
                    prefix.extend(body)
                    body = prefix
                if report_error('schema', body, packet_index, observed_us):
                    continue
            # Validate the complete response before publishing any schema.
            for title, xml in list(cp_schemas(body, notification=inline)):
                if inline:
                    last_inline[title] = packet_index
                elif last_inline.get(title, -1) > began:
                    # A snapshot already in flight predates the inline update.
                    # It can fill the initial schema for earlier events, but
                    # cannot replace the schema used after the update.
                    if first_schema_packet[title] > began:
                        schemas.append((began, dict(title_id=title, key=0, xml=xml)))
                        first_schema_packet[title] = began
                    continue
                if on_schema is not None:
                    on_schema(dict(kind='event_viewer_schema', title_id=title, target_id=target_id,
                                   xml=xml, source='notification' if inline else 'query',
                                   packet_index=packet_index, observed_us=observed_us))
                if latest.get(title) != xml:
                    entry = dict(title_id=title, key=len(events) if inline or title in latest else 0, xml=xml)
                    schemas.append((packet_index, entry))
                    first_schema_packet.setdefault(title, packet_index)
                    latest[title] = xml
        elif command == b'\x06\x0c':
            rules = filters if filter_at is None else (*filter_at(observed_us), *filters)
            for event in cp_events(body, target_id, clock_delta or 0):
                if selected_event(event, rules):
                    events.append(event)
    if schema_fragments:
        raise ValueError('Incomplete CP Event Viewer schema reply')
    ordered = [entry for _, entry in sorted(schemas, key=lambda revision: revision[0])]
    return dict(version=1, events=events, schemas=ordered)


def capture_sdk_events(stream, target_id):
    events, schemas = [], {}
    for row in sdk_host_event_viewer(stream, target_id):
        if row['kind'] == 'event_viewer_notification':
            fields = ('title_id', 'category', 'type', 'timestamp_us', 'duration_ms', 'payload_hex')
            events.append(dict(target_id=row['event_target_id'], **{key: row[key] for key in fields}))
        elif row['kind'] == 'event_viewer_schema':
            title, key = row['title_id'], len(events)
            schemas[title_bytes(title), key] = dict(title_id=title, key=key, xml=row['xml'].partition('\0')[0])
    # StorageFileEvent writes the provider map in title and revision order.
    return dict(version=1, events=events, schemas=[schemas[key] for key in sorted(schemas)])


def capture_host_events(lines, target_id, filters=(), *, filter_at=None):
    events = []
    for line in lines:
        row = json.loads(line)
        if row.get('kind') != 'file_serving':
            continue
        if (row['title_id'] != HOST_PROVIDER or row['category'] != HOST_CATEGORY
                or row['type'] not in FILE_EVENTS):
            raise ValueError('Invalid native host file event in DECI4p log')
        observed = row.get('published_utc_us', row['timestamp_us'] - UNIX_EPOCH_US)
        rules = filters if filter_at is None else (*filter_at(observed), *filters)
        if selected_event(row, rules):
            fields = ('title_id', 'category', 'type', 'timestamp_us', 'duration_ms', 'payload_hex')
            events.append(dict(target_id=target_id, **{key: row[key] for key in fields}))
    return dict(version=1, events=events, schemas=[
        dict(title_id=HOST_PROVIDER, key=0, xml=host_schema()),
    ])


def merge_captures(target, host):
    documents = (target, host)
    providers = [{row['title_id'] for row in doc['events'] + doc['schemas']} for doc in documents]
    if providers[0] & providers[1]:
        raise ValueError('Host and CP captures contain the same provider title')

    def source_rows(index, document):
        for position, event in enumerate(document['events']):
            yield event, index, position

    events, schemas = [], []
    indices = [{} for _ in documents]
    for event, source, position in merge(*(source_rows(index, doc) for index, doc in enumerate(documents)),
                                         key=lambda row: row[0]['timestamp_us']):
        indices[source][position] = len(events)
        events.append(event)
    for document, positions in zip(documents, indices):
        for entry in document['schemas']:
            key = entry['key']
            schemas.append(dict(entry, key=positions.get(key, len(events)) if key else 0))
    return dict(version=1, events=events, schemas=schemas)


def require_powered_off(link):
    link.write(tsmp(4, 0, POWER_PROBE_TAG))
    buffer = bytearray()
    deadline = time.monotonic() + 5
    while (remaining := deadline - time.monotonic()) > 0:
        buffer.extend(link.read(remaining))
        for source, _, protocol, payload in packets(buffer):
            if (source, protocol) != (NODE_CP, PROTOCOL_TSMP) or len(payload) < 20:
                continue
            kind, code, _, tag, _, result, state = struct.unpack_from('<BBHIIII', payload)
            if (kind, code, tag) == (4, 1, POWER_PROBE_TAG):
                if result != 0:
                    raise ValueError(f'CP power query failed with result {result:#x}')
                if state != 0:
                    raise ValueError(f'Event capture --boot requires the DevKit off (state {state:#x})')
                return
    raise TimeoutError('CP did not report the DevKit power state')


class BootEventConsole(Console):
    """Request the firmware's Event Viewer definition when it announces TSMP."""

    def __init__(self, link):
        power = Steps([('power', POWER_CODES['on']), ('wait', 'on')], 12)
        super().__init__(link.write, sys.stderr, None, None, True, power)
        power.attach(link.write)
        self.schema_requested = False

    def dcmp(self, source, payload):
        super().dcmp(source, payload)
        if (source < NODE_VITA_SDIO or self.schema_requested or len(payload) < 21
                or not payload.startswith(b'\x02\x01')):
            return
        protocol, = struct.unpack_from('<I', payload, 4)
        flags = payload[20]
        if protocol != PROTOCOL_TSMP or not flags & 1:
            return
        if not flags & 2:
            self.write(dcmp(source, 0, 4, struct.pack('<I', protocol)))
        # TSMP 6/4 uses bit 2 to request the event definition alone.
        request = event_schema_request(SCHEMA_SYNC_TAG)
        self.write(encode_packet(NODE_PC, source, PROTOCOL_TSMP, request))
        self.schema_requested = True
        print(f'Requested Event Viewer definitions from node {source:#x}', file=sys.stderr, flush=True)


def stop_boot_capture():
    console = Path(__file__).with_name('devkit_console.py')
    for operation, timeout in BOOT_SHUTDOWN_STEPS:
        try:
            result = subprocess.run([sys.executable, str(console), '--power', operation, '--wait', 'off',
                                     '--timeout', str(timeout)], stdout=sys.stderr, timeout=3 * timeout + 5)
        except subprocess.TimeoutExpired:
            continue
        if result.returncode == 0:
            return
    raise ValueError('Could not verify the DevKit powered off after event capture')


def stop_network_boot_capture(host, port, unit):
    last_error = None
    for operation, timeout in BOOT_SHUTDOWN_STEPS:
        try:
            with NetworkLink(host, port) as link:
                execute_power(link, unit, operation, timeout)
            return
        except (OSError, ValueError) as error:
            last_error = error
    raise ValueError('Could not verify the DevKit powered off after event capture') from last_error


def live_cp_frames(link, seconds, *, console=None):
    # The clock reply relates incoming CP timestamps to the host's UTC clock.
    link.write(tsmp(7, 0, 1))
    tag = 1
    buffer = bytearray()
    deadline = time.monotonic() + seconds
    while (remaining := deadline - time.monotonic()) > 0:
        if console is not None:
            console.power.tick(time.monotonic())
            if console.power.failed:
                raise ValueError('DevKit boot failed during event capture')
            remaining = min(remaining, .08)
        buffer.extend(link.read(remaining))
        observed = time.time_ns() // 1000
        for frame in packets(buffer):
            source, _, protocol, payload = frame
            if console is not None:
                if protocol == PROTOCOL_DCMP:
                    console.dcmp(source, payload)
                elif source == NODE_CP and protocol == PROTOCOL_TSMP:
                    console.power.answer(payload, time.monotonic())
            if source == NODE_CP and protocol == PROTOCOL_TSMP and payload[:2] == b'\x07\x01':
                tag += 1
                link.write(tsmp(7, 4, tag, SCHEMA_QUERY))
            yield observed, frame
    if console is not None:
        if console.power.failed:
            raise ValueError('DevKit boot failed during event capture')
        if not console.power.finished:
            raise ValueError('Event capture ended before the DevKit reported power on')


def network_cp_frames(link, seconds, *, boot=False):
    unit = link.unit
    power_accepted = False
    power_complete = False
    schema_flags = 0
    schema_requested = False
    link.sendall(unit_packet(7, 0, unit, NETWORK_CLOCK_TAG))
    link.sendall(unit_packet(7, 4, unit, NETWORK_CLOCK_TAG + 1, SCHEMA_QUERY))
    if boot:
        link.sendall(unit_packet(4, 2, unit, NETWORK_POWER_TAG, struct.pack('<I', POWER_CODES['on'])))
    # Requests and unsolicited notices share the socket. Keep their receive
    # order so a schema change takes effect before the following event.
    for source, dest, protocol, payload in link.notifications(seconds):
        if boot:
            if power_notification(source, protocol, payload) == (0, POWER_COMPLETE):
                power_complete = True
            if ((source, protocol) == (NODE_VITA_SDIO, PROTOCOL_DCMP)
                    and len(payload) >= 24 and payload[:2] == b'\x02\x01'
                    and struct.unpack_from('<I', payload, 4)[0] == PROTOCOL_TSMP):
                schema_flags = payload[20]
            if not schema_requested and schema_flags & 1 and (schema_flags & 2 or power_complete):
                link.sendall(encode_packet(0, NODE_VITA_SDIO, PROTOCOL_TSMP, event_schema_request(SCHEMA_SYNC_TAG)))
                schema_requested = True
        if (source, dest, protocol) != (0, MANAGEMENT_NODE, PROTOCOL_TSMP) or len(payload) < TSMP_HEADER.size:
            continue
        kind, code, _, packet_unit, tag = TSMP_HEADER.unpack_from(payload)
        if packet_unit != unit:
            continue
        if boot and (kind, code, tag) == (4, 3, NETWORK_POWER_TAG):
            result(payload[TSMP_HEADER.size:], 'Power on DevKit for Event Viewer')
            power_accepted = True
        if ((kind, code, tag) in ((7, 1, NETWORK_CLOCK_TAG), (7, 5, NETWORK_CLOCK_TAG + 1))
                or payload[:2] in EVENT_NOTIFICATION_CODES):
            yield time.time_ns() // 1000, (NODE_CP, dest, protocol, payload)
    if boot and not (power_accepted and power_complete):
        raise ValueError('Event capture ended before the CP reported startup completion')


def read_capture(data):
    if len(data) < HEADER.size:
        raise ValueError('Truncated Event Viewer file')
    magic, version, count = HEADER.unpack_from(data)
    if magic != b'EVNT' or version != 1:
        raise ValueError('Expected an SDK EVNT version 1 capture')
    end = HEADER.size + count * SECTION.size
    if count < 2 or end > len(data):
        raise ValueError('Invalid Event Viewer section table')
    sections = list(SECTION.iter_unpack(data[HEADER.size:end]))
    starts = dict(sections)
    if len(starts) != count or not {1, 2} <= starts.keys():
        raise ValueError('Missing or duplicate Event Viewer sections')
    if any(not end <= at <= len(data) for at in starts.values()):
        raise ValueError('Event Viewer section offset exceeds file')
    ordered = sorted(sections, key=lambda row: (row[1], row[0] != 2))
    stops = {kind: offset for (kind, _), (_, offset) in zip(ordered, ordered[1:] + [(0, len(data))])}
    if starts[1] + INDEX.size > stops[1]:
        raise ValueError('Truncated Event Viewer index')
    entries, width = INDEX.unpack_from(data, starts[1])
    begin = starts[1] + INDEX.size
    if (entries and width != OFFSET.size) or entries > (stops[1] - begin) // OFFSET.size:
        raise ValueError('Invalid Event Viewer index width or count')
    indices = [at for at, in OFFSET.iter_unpack(data[begin:begin + entries * OFFSET.size])]
    events = []
    for at, stop in zip(indices, indices[1:] + [stops[2]]):
        if at < starts[2] or not at + EVENT.size <= stop <= stops[2]:
            raise ValueError('Invalid Event Viewer event extent')
        size, title, target, category, event_type, timestamp, duration = EVENT.unpack_from(data, at)
        if size != stop - at:
            raise ValueError('Event Viewer record size disagrees with its index')
        events.append(dict(title_id=title.rstrip(b'\0').decode('utf-8', errors='surrogateescape'),
                           target_id=target, category=category, type=event_type,
                           timestamp_us=timestamp, duration_ms=duration,
                           payload_hex=data[at + EVENT.size:stop].hex()))
    schemas = []
    if 3 in starts:
        at, stop = starts[3], stops[3]
        if at + COUNT.size > stop:
            raise ValueError('Truncated Event Viewer schema count')
        entries, = COUNT.unpack_from(data, at)
        at += COUNT.size
        for _ in range(entries):
            if at + SCHEMA.size > stop:
                raise ValueError('Truncated Event Viewer schema header')
            title, key, size = SCHEMA.unpack_from(data, at)
            at += SCHEMA.size
            if size < 1 or at + size > stop or data[at + size - 1] != 0:
                raise ValueError('Invalid Event Viewer schema extent')
            schemas.append(dict(title_id=title.rstrip(b'\0').decode('utf-8', errors='surrogateescape'),
                                key=key, xml=data[at:at + size - 1].decode('utf-8', errors='surrogateescape')))
            at += size
        if at != stop:
            raise ValueError('Trailing bytes in Event Viewer schemas')
    extra = {str(kind): data[at:stops[kind]].hex() for kind, at in sections if kind not in (1, 2, 3)}
    return dict(version=version, events=events, schemas=schemas, extra_sections=extra)


def title_bytes(title):
    data = title.encode('utf-8', errors='surrogateescape')
    if len(data) > 12:
        raise ValueError('Event Viewer title ID exceeds 12 bytes')
    return data


def encode_capture(document):
    if document.get('version', 1) != 1:
        raise ValueError('Unsupported Event Viewer capture version')
    extra = {int(kind): bytes.fromhex(payload) for kind, payload in document.get('extra_sections', {}).items()}
    if any(kind in (1, 2, 3) for kind in extra):
        raise ValueError('Additional section conflicts with a standard Event Viewer section')
    data = bytearray()
    events = document['events']
    offsets = bytearray(INDEX.pack(len(events), OFFSET.size))
    base = HEADER.size + SECTION.size * (3 + len(extra))
    for event in events:
        payload = bytes.fromhex(event['payload_hex'])
        offsets += OFFSET.pack(base + len(data))
        data += EVENT.pack(EVENT.size + len(payload), title_bytes(event['title_id']), event['target_id'],
                           event['category'], event['type'], event['timestamp_us'], event['duration_ms'])
        data += payload
    schemas = document.get('schemas', [])
    xml = bytearray(COUNT.pack(len(schemas)))
    for entry in schemas:
        value = entry['xml'].encode('utf-8', errors='surrogateescape') + b'\0'
        xml += SCHEMA.pack(title_bytes(entry['title_id']), entry['key'], len(value)) + value
    sections = [(2, data), (1, offsets), (3, xml), *extra.items()]
    header = bytearray(HEADER.pack(b'EVNT', 1, len(sections)))
    cursor = base
    for kind, body in sections:
        header += SECTION.pack(kind, cursor)
        cursor += len(body)
    return b''.join([header, *(body for _, body in sections)])


def record_document(args, filter_at, on_query_error=None, *, on_schema=None):
    def capture(frames):
        return capture_cp_frames(frames, args.target_id, args.filter, filter_at=filter_at,
                                 on_query_error=on_query_error, on_schema=on_schema)

    document = None
    if args.cp_stream is not None:
        frames = ((None, frame) for frame in packets(bytearray(args.cp_stream.read_bytes())))
        document = capture(frames)
    if args.host is not None:
        booting = False
        try:
            with NetworkLink(args.host, args.port) as link:
                unit = link.choose_unit(args.unit)
                if args.boot and (state := link.power_state(unit)) != 0:
                    raise ValueError(f'Event capture --boot requires the DevKit off (state {state:#x})')
                link.connect_notifications(unit, 'Event Viewer capture', protocols=())
                booting = args.boot
                document = capture(network_cp_frames(link, args.seconds, boot=booting))
        finally:
            if booting:
                stop_network_boot_capture(args.host, args.port, unit)
    elif args.seconds is not None:
        link = UsbLink(USB_VENDOR, USB_PRODUCT)
        if not link.ok:
            raise OSError('The DevKit CP USB cable is missing')
        booting = False
        try:
            with closing(link):
                if args.boot:
                    require_powered_off(link)
                    booting = True
                frames = (live_cp_frames(link, args.seconds, console=BootEventConsole(link)) if booting
                          else live_cp_frames(link, args.seconds))
                print(f'Recording CP events for {args.seconds:g} seconds', file=sys.stderr, flush=True)
                document = capture(frames)
        finally:
            if booting:
                stop_boot_capture()
    if args.host_events is not None:
        with args.host_events.open(encoding='utf-8') as log:
            host = capture_host_events(log, args.target_id, args.filter, filter_at=filter_at)
        if on_schema is not None:
            for entry in host['schemas']:
                on_schema(dict(kind='event_viewer_schema', title_id=entry['title_id'], target_id=args.target_id,
                               xml=entry['xml'], source='host', packet_index=None, observed_us=None))
        document = host if document is None else merge_captures(document, host)
    return document


def filter_command(args):
    with closing(FilterState(args.state)) as state:
        if args.action == 'get':
            print(json.dumps(state.get(args.target_id), indent=2))
        elif args.action == 'set':
            print(json.dumps(state.replace(args.target_id, args.rule), indent=2))
        else:
            after = args.after
            deadline = time.monotonic() + args.seconds
            while True:
                for change in state.events(args.target_id, after):
                    print(json.dumps(change, separators=(',', ':')), flush=True)
                    after = change['revision']
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(.1, remaining))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    inspect = commands.add_parser('inspect', help='read native event headers and preserve their payloads in JSON')
    inspect.add_argument('capture', type=Path)
    inspect.add_argument('--decode', action='store_true', help='decode payloads using recorded provider schemas')
    inspect.add_argument('--schema', type=Path, help='base provider XML for events without an embedded definition')
    inspect.add_argument('--ansi-codepage', default='cp1252', help='codec used by cp_acp fields (default cp1252)')
    export = commands.add_parser('export', help='write selected Event Viewer rows as CSV, text or HTML')
    export.add_argument('capture', type=Path)
    export.add_argument('output', type=Path)
    export.add_argument('--format', choices=('csv', 'text', 'html'), help='default comes from the output extension')
    export.add_argument('--row', type=row_range, action='append', default=[], metavar='FIRST[:LAST]',
                        help='include zero-based file rows in this inclusive range')
    export.add_argument('--bookmarks', type=Path, help='include rows from a matching bookmark file')
    export.add_argument('--column', action='append', metavar='NAME',
                        help='select a report column or a typed field such as field.result.code')
    export.add_argument('--match', metavar='TEXT', help='search the selected columns without regard to case')
    export.add_argument('--filter', action='append', type=event_filter, default=[], metavar='CATEGORY:TYPE=on|off')
    export.add_argument('--schema', type=Path, help='base provider XML for events without an embedded definition')
    export.add_argument('--ansi-codepage', default='cp1252')
    export.add_argument('--sdk-values', action='store_true',
                        help='use SDK scalar, set and nested display formats in typed columns and Details')
    bookmark = commands.add_parser('bookmarks', help='save or read selected Event Viewer row bookmarks')
    bookmark.add_argument('capture', type=Path)
    bookmark.add_argument('file', type=Path)
    bookmark_mode = bookmark.add_mutually_exclusive_group()
    bookmark_mode.add_argument('--row', type=row_range, action='append', default=[], metavar='FIRST[:LAST]',
                               help='write a new bookmark file from these zero-based rows')
    bookmark_mode.add_argument('--import-sdk-binary', type=Path, metavar='VALUE_BIN',
                               help='import the saved binary value for one stock view')
    bookmark_mode.add_argument('--export-sdk-binary', type=Path, metavar='VALUE_BIN',
                               help='export this bookmark file as a stock view binary value')
    bookmark.add_argument('--view-order', type=Path, metavar='JSON',
                          help='array of capture indices in the stock view order, required for SDK binary conversion')
    pack = commands.add_parser('pack', help='write native EVNT from inspected JSON')
    pack.add_argument('report', type=Path)
    pack.add_argument('output', type=Path)
    for name, events in (('sdk-query-errors', 'query errors'), ('sdk-callbacks', 'events, schemas and query errors')):
        ipc = commands.add_parser(name, help=f'read Event Viewer {events} from a saved SDK host IPC stream')
        ipc.add_argument('stream', type=Path)
        ipc.add_argument('--target-id', type=lambda text: int(text, 0), help='select an original SDK target ID')
    sdk_import = commands.add_parser('sdk-import', help='write native EVNT from a saved SDK host IPC stream')
    sdk_import.add_argument('stream', type=Path)
    sdk_import.add_argument('output', type=Path)
    sdk_import.add_argument('--target-id', type=lambda text: int(text, 0), required=True,
                            help='select an original SDK target ID')
    schema_query = commands.add_parser('query-schemas', help='read current Event Viewer definitions as JSON lines')
    query_endpoint = schema_query.add_mutually_exclusive_group(required=True)
    query_endpoint.add_argument('--host', help='use the specified SDK TCP host')
    query_endpoint.add_argument('--socket', '--control', dest='socket', type=Path, help='use the registered target of this debug host')
    schema_query.add_argument('--port', type=int, help='override the SDK TCP port for --host')
    schema_query.add_argument('--unit', type=lambda text: int(text, 0), help='select an SDK unit for --host')
    schema_query.add_argument('--target-id', type=lambda text: int(text, 0), default=1,
                              help='assign this capture target ID to the JSON rows')
    schema_query.add_argument('--timeout', type=float, default=5, help='timeout for each native request')
    filters = commands.add_parser('filter', help='get, replace or watch an Event Viewer host filter')
    actions = filters.add_subparsers(dest='action', required=True)
    for action in ('get', 'set', 'watch'):
        command = actions.add_parser(action)
        command.add_argument('state', type=Path, help='local SQLite filter state')
        command.add_argument('--target-id', type=lambda text: int(text, 0), default=1)
        if action == 'set':
            command.add_argument('--rule', action='append', type=event_filter, default=[],
                                 metavar='CATEGORY:TYPE=on|off', help='replacement rule, in evaluation order')
        elif action == 'watch':
            command.add_argument('--after', type=int, default=0, help='start after this revision')
            command.add_argument('--seconds', type=float, default=0, help='time to follow filter changes')
    record = commands.add_parser('record', help='capture typed CP and host file-serving events')
    source = record.add_mutually_exclusive_group()
    source.add_argument('--seconds', type=float, help='time to listen on the CP or SDK TCP link')
    source.add_argument('--cp-stream', type=Path, help='read a raw DECI4p stream from devkit_console.py --raw')
    record.add_argument('--host', help='receive CP events from a shared relay or SDK TCP host')
    record.add_argument('--port', type=int, default=PORT, help='override the SDK TCP port')
    record.add_argument('--unit', type=lambda text: int(text, 0), help='select an SDK unit for --host')
    record.add_argument('--boot', action='store_true',
                        help='boot an off DevKit, request its provider schema during startup, and power off after recording')
    record.add_argument('--host-events', type=Path, help='include file events from deci4p_host.py --events JSONL')
    record.add_argument('--target-id', type=lambda text: int(text, 0), default=1)
    record.add_argument('--filter', action='append', type=event_filter, default=[], metavar='CATEGORY:TYPE=on|off')
    record.add_argument('--filter-state', type=Path, help='apply and follow a local Event Viewer filter state')
    record.add_argument('--query-errors', type=Path, metavar='JSONL',
                        help='record native clock and schema query errors while continuing capture')
    record.add_argument('--schema-events', type=Path, metavar='JSONL',
                        help='stream accepted CP definitions and any explicitly supplied host schema')
    record.add_argument('--schema-callbacks', type=Path, metavar='JSONL',
                        help='stream CP schema definitions and requester refusals together in callback order')
    record.add_argument('output', type=Path)
    args = parser.parse_args()
    if args.command == 'query-schemas':
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            parser.error('--timeout must be positive')
        if not 0 <= args.target_id <= 0xffffffff:
            parser.error('--target-id must be unsigned 32-bit')
        identity = None
        host, port, unit = args.host, args.port, args.unit
        if args.socket is not None:
            if port is not None or unit is not None:
                parser.error('--port and --unit require --host')
            sessions = target_sessions((args.socket,), args.timeout)
            if not sessions:
                raise ValueError('The control socket has no registered DevKit session')
            identity, (session,) = next(iter(sessions.items()))
            host, port, unit = (session.get(field) for field in ('host', 'port', 'unit'))
            if (not isinstance(host, str) or not host or type(port) is not int or not 0 < port <= 65535
                    or type(unit) is not int or not 0 <= unit <= 0xffffffff):
                raise ValueError('The active DevKit session did not report a valid endpoint and unit')
        elif port is None:
            port = PORT
        if not 0 < port <= 65535 or unit is not None and not 0 <= unit <= 0xffffffff:
            parser.error('Specify a valid TCP port and an unsigned 32-bit unit')
        refused = False
        try:
            for row in iter_query_viewer_schemas(host, port, unit, args.timeout, args.target_id, hardware_id=identity):
                print(json.dumps(row, separators=(',', ':')), flush=True)
                refused |= row['kind'] == 'event_query_error'
        except (OSError, ValueError, ElementTree.ParseError) as error:
            print(f'Event Viewer schema query failed: {error}', file=sys.stderr)
            return 1
        return int(refused)
    if args.command == 'inspect':
        document = read_capture(args.capture.read_bytes())
        if args.decode or args.schema:
            base = args.schema.read_bytes() if args.schema else None
            document = decode_capture(document, base, args.ansi_codepage)
        print(json.dumps(document, indent=2))
    elif args.command == 'export':
        kind = args.format or {'.csv': 'csv', '.txt': 'text', '.tsv': 'text', '.html': 'html',
                              '.htm': 'html'}.get(args.output.suffix.lower())
        if kind is None:
            parser.error('Choose a .csv, .txt or .html output or specify --format')
        data = args.capture.read_bytes()
        capture = read_capture(data)
        base = args.schema.read_bytes() if args.schema else None
        events = decode_capture(capture, base, args.ansi_codepage)['events']
        columns = args.column or DEFAULT_COLUMNS
        selected = ((index, event) for index, event in enumerate(events) if selected_event(event, args.filter))
        bookmarked = read_bookmarks(args.bookmarks, data, len(events)) if args.bookmarks is not None else None
        rows = report_rows(selected, columns, ranges=args.row, search=args.match, bookmarks=bookmarked,
                           sdk_values=args.sdk_values)
        first = next(rows, None)
        with args.output.open('x', encoding='utf-8', errors='replace', newline='') as output:
            write_report(output, kind, columns, chain((first,) if first is not None else (), rows))
    elif args.command == 'bookmarks':
        data = args.capture.read_bytes()
        count = len(read_capture(data)['events'])
        if args.import_sdk_binary is not None or args.export_sdk_binary is not None:
            if args.view_order is None:
                parser.error('SDK bookmark conversion requires --view-order')
            order = bookmark_view_order(args.view_order, count)
            if args.import_sdk_binary is not None:
                selected = read_sdk_bookmarks(args.import_sdk_binary, len(order))
                write_bookmarks(args.file, data, sorted(order[index] for index in selected))
            else:
                positions = {index: row for row, index in enumerate(order)}
                rows = read_bookmarks(args.file, data, count)
                if any(index not in positions for index in rows):
                    raise ValueError('A bookmark is outside the supplied view order')
                write_sdk_bookmarks(args.export_sdk_binary, [positions[index] for index in rows])
        elif args.view_order is not None:
            parser.error('--view-order requires SDK bookmark import or export')
        elif not args.row:
            print(json.dumps(dict(rows=read_bookmarks(args.file, data, count)), indent=2))
        else:
            if any(last >= count for _, last in args.row):
                raise ValueError('A bookmark selection is outside the capture')
            indices = sorted({row for first, last in args.row for row in range(first, last + 1)})
            write_bookmarks(args.file, data, indices)
    elif args.command == 'pack':
        encoded = encode_capture(json.loads(args.report.read_text()))
        with args.output.open('xb') as stream:
            stream.write(encoded)
    elif args.command in ('sdk-query-errors', 'sdk-callbacks', 'sdk-import'):
        if args.target_id is not None and not 0 <= args.target_id <= 0xffffffff:
            parser.error('--target-id must fit an unsigned 32-bit integer')
        if not args.stream.is_file():
            parser.error('Expected an existing SDK host IPC file')
        if args.command == 'sdk-import' and args.output.exists():
            parser.error(f'Capture already exists at {args.output}')
        with args.stream.open('rb') as source:
            if args.command == 'sdk-import':
                encoded = encode_capture(capture_sdk_events(source, args.target_id))
                with args.output.open('xb') as destination:
                    destination.write(encoded)
            else:
                callbacks = args.command == 'sdk-callbacks'
                for event in sdk_host_event_viewer(source, args.target_id, schemas=callbacks, events=callbacks):
                    print(json.dumps(event, separators=(',', ':')))
    elif args.command == 'filter':
        if not 0 <= args.target_id <= 0xffffffff:
            parser.error('--target-id must fit an unsigned 32-bit integer')
        if args.action == 'watch' and (not 0 <= args.after <= 0x7fffffffffffffff
                                       or not math.isfinite(args.seconds) or args.seconds < 0):
            parser.error('Choose a nonnegative revision and a finite time to follow')
        filter_command(args)
    else:
        if not 0 <= args.target_id <= 0xffffffff:
            parser.error('--target-id must fit an unsigned 32-bit integer')
        if args.output.exists():
            parser.error(f'Capture already exists at {args.output}')
        if args.seconds is None and args.cp_stream is None and args.host_events is None:
            parser.error('Specify --seconds, --cp-stream, or --host-events')
        if args.boot and args.seconds is None:
            parser.error('--boot requires a live --seconds capture')
        if args.host is not None and args.seconds is None:
            parser.error('--host requires --seconds')
        if args.host is None and args.unit is not None:
            parser.error('--unit requires --host')
        if not 0 < args.port <= 65535:
            parser.error('--port must be between 1 and 65535')
        if args.seconds is not None and (not math.isfinite(args.seconds) or args.seconds <= 0):
            parser.error('--seconds must be positive')
        if args.query_errors is not None and args.query_errors.resolve() == args.output.resolve():
            parser.error('The query error log must use a separate path from the capture')
        if args.schema_events is not None and args.schema_events.resolve() in {
                path.resolve() for path in (args.output, args.query_errors, args.cp_stream, args.host_events,
                                            args.filter_state) if path is not None}:
            parser.error('The schema event log needs its own path')
        if args.schema_callbacks is not None and args.schema_callbacks.resolve() in {
                path.resolve() for path in (args.output, args.query_errors, args.schema_events, args.cp_stream,
                                            args.host_events, args.filter_state) if path is not None}:
            parser.error('The schema callback log needs its own path')
        errors = args.query_errors.open('x', encoding='utf-8', buffering=1) if args.query_errors else nullcontext()
        with (errors as log,
              args.schema_events.open('x', encoding='utf-8', buffering=1) if args.schema_events else nullcontext()
              as schema_log,
              args.schema_callbacks.open('x', encoding='utf-8', buffering=1) if args.schema_callbacks else nullcontext()
              as callback_log,
              closing(FilterState(args.filter_state)) if args.filter_state else nullcontext() as state):
            filter_at = None if state is None else lambda observed: state.get(args.target_id, observed)['rules']

            def publish_error(event):
                if log is not None:
                    print(json.dumps(event), file=log)
                if callback_log is not None and event['query'] == 'schema':
                    print(json.dumps(event), file=callback_log)

            def publish_schema(event):
                if schema_log is not None:
                    print(json.dumps(event), file=schema_log)
                if callback_log is not None and event['source'] in ('query', 'notification'):
                    print(json.dumps(event), file=callback_log)

            on_query_error = publish_error if log is not None or callback_log is not None else None
            on_schema = publish_schema if schema_log is not None or callback_log is not None else None
            document = record_document(args, filter_at, on_query_error, on_schema=on_schema)
        with args.output.open('xb') as stream:
            stream.write(encode_capture(document))
        print(f"{len(document['events'])} events and {len(document['schemas'])} provider schemas")


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (ElementTree.ParseError, LinkLost, LookupError, OSError, ValueError, sqlite3.Error, struct.error) as error:
        sys.exit(f'event_capture: {error}')
