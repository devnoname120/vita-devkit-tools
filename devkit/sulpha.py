#!/usr/bin/env python3
"""Inspect native Sulpha packets, reconstruct NGS state and export PCM."""
import argparse
from bisect import bisect_left
from collections import defaultdict
from contextlib import contextmanager, nullcontext, suppress
import errno
import heapq
from io import BytesIO
import json
import math
import os
from pathlib import Path
from select import select
import shutil
import signal
import struct
import sys
from tempfile import NamedTemporaryFile, TemporaryFile
import time
import wave
from uuid import UUID

from deci4p_client import Pipe
from sulpha_audio import update_live_pcm
from sulpha_datetime import LOCAL_KIND, StockDateTime, signed_binary

FILE = struct.Struct('<4sI')
FRAME = struct.Struct('>BBH')
PROTOCOL = 0x2a000  # SDK Sulpha Deci4Transport
INT_WIDTHS = {1: 8, 2: 16, 3: 32, 4: 64, 129: 8, 130: 16, 131: 32, 132: 64, 141: 32, 255: 64}
CLR_TYPES = {'System.Byte': 1, 'System.UInt16': 2, 'System.UInt32': 3, 'System.UInt64': 4,
             'System.SByte': 129, 'System.Int16': 130, 'System.Int32': 131, 'System.Int64': 132,
             'System.Single': 7, 'System.Double': 8, 'System.String': 142, 'System.Byte[]': 254,
             'System.DateTime': 255, 'System.Char': 'char'}

# Property IDs used by the SDK's NgsSynth profiles and routing view.
NGS_NODES = {'Synth': 'synth', 'Rack': 'rack', 'Voice': 'voice', 'Output': 'patch'}
VOICE_PAUSE, VOICE_ACTIVE, VOICE_UID = 2, 3, 6
PATCH_DESTINATION, PATCH_STATE = 2, 5
OUTPUT_TYPES = {'error': 0, 'warning': 1, 'info': 2}
COMMAND_ERRORS = (EOFError, KeyError, OSError, OverflowError, ValueError, struct.error, wave.Error)


def attributes(data):
    """Iterate the Sulpha tag/length/value records without expanding objects."""
    offset = 0
    while offset < len(data):
        if offset + 2 > len(data):
            raise ValueError('Truncated Sulpha attribute')
        tag, size = data[offset:offset + 2]
        offset += 2
        if size & 0x80:
            width = size & 0x7f
            if not 1 <= width <= 4 or offset + width > len(data):
                raise ValueError('Invalid Sulpha attribute length')
            size = int.from_bytes(data[offset:offset + width], 'big')
            offset += width
        if size > len(data) - offset:
            raise ValueError('Sulpha attribute exceeds its message')
        yield tag, data[offset:offset + size]
        offset += size


def number(raw):
    if len(raw) > 8:
        raise ValueError('Sulpha numeric attribute exceeds eight bytes')
    return int.from_bytes(raw, 'big')


def name(fields):
    return fields.get(143, b'').decode('utf-8', errors='replace')


def wire_properties(raw):
    properties = {}
    for _, data in attributes(raw):
        fields = dict(attributes(data))
        kind = number(fields.get(131, b''))
        property = dict(name=name(fields), type=kind)
        for label, tag in (('description', 144), ('format', 136)):
            if tag in fields:
                property[label] = fields[tag].decode('utf-8', errors='replace')
        for label, tag in (('minimum', 146), ('maximum', 147), ('default', 148)):
            if tag in fields:
                property[label] = typed_value(fields[tag], kind)
        properties[number(fields[129])] = property
    return properties


def profile(raw):
    fields = dict(attributes(raw))
    version = '.'.join(str(number(value)) for _, value in attributes(fields.get(164, b'')))
    agent = dict(name=name(fields), description=fields.get(144, b'').decode('utf-8', errors='replace'),
                 version=version, events={}, commands={}, string_tables={})
    for _, event_data in attributes(fields.get(177, b'')):
        event = dict(attributes(event_data))
        properties = wire_properties(event.get(49, b''))
        required = bool(number(event.get(134, b'')))
        default = required or bool(number(event.get(135, b'')))
        agent['events'][number(event[129])] = dict(
            name=name(event), description=event.get(144, b'').decode('utf-8', errors='replace'),
            properties=properties, node_type=bool(number(event.get(140, b''))),
            required=required, default=default, tracing=default,
        )
    for _, command_raw in attributes(fields.get(182, b'')):
        command = dict(attributes(command_raw))
        agent['commands'][number(command[129])] = dict(
            name=name(command), description=command.get(144, b'').decode('utf-8', errors='replace'),
            properties=wire_properties(command.get(49, b'')),
        )
    for _, map_raw in attributes(fields.get(183, b'')):
        table = dict(attributes(map_raw))
        entries = {}
        for _, entry_raw in attributes(table.get(49, b'')):
            entry = dict(attributes(entry_raw))
            entries[typed_value(entry[129], 131)] = name(entry)
        agent['string_tables'][number(table[129])] = dict(
            name=name(table), flags=bool(number(table.get(152, b''))), entries=entries,
        )
    return agent


def typed_value(raw, kind):
    if kind == 142:
        return raw.decode('utf-8', errors='replace')
    if kind in INT_WIDTHS:
        bits = INT_WIDTHS[kind]
        value = number(raw) & ((1 << bits) - 1)
        if 129 <= kind <= 132 and value & (1 << (bits - 1)):
            value -= 1 << bits
        return value
    if kind in (7, 8):
        width, layout = (4, '>f') if kind == 7 else (8, '>d')
        if len(raw) > width:
            raise ValueError('Invalid Sulpha floating-point field')
        return struct.unpack(layout, raw.rjust(width, b'\0'))[0]
    return raw


def packets(stream):
    while header := stream.read(FRAME.size):
        if len(header) != FRAME.size:
            raise ValueError('Truncated Sulpha packet header')
        agent, request, size = FRAME.unpack(header)
        data = stream.read(size)
        if len(data) != size or not size:
            raise ValueError('Invalid Sulpha packet length')
        yield agent, request, header + data, list(attributes(data))


def field(tag, value=b''):
    length = len(value)
    if length < 128:
        prefix = bytes((tag, length))
    elif length <= 255:
        prefix = bytes((tag, 0x81, length))
    elif length <= 65535:
        prefix = bytes((tag, 0x82)) + struct.pack('>H', length)
    else:
        raise ValueError('Sulpha attribute is too large')
    return prefix + value


class SulphaWindow:
    """Keep the newest target-time window and reconstruct its leading node state."""

    def __init__(self, output, duration, *, interval=None):
        self.output = output
        self.duration = duration
        self.metadata = []
        self.pending = []
        self.nodes = {}
        self.sequence = 0
        self.latest = 0
        self.folded_before = 0
        self.interval = interval

    def write(self, packet):
        if self.sequence == 0:
            if packet != FILE.pack(b'SULP', 1000):
                raise ValueError('Expected a native SULP v1000 raw Sulpha file')
            self.output.write(packet)
            self.sequence += 1
            return
        payload = dict(attributes(packet[FRAME.size:]))
        sequence = self.sequence
        self.sequence += 1
        if (packet[0] == 0 and 120 in payload) or (120 not in payload and 122 not in payload):
            self.metadata.append((sequence, packet))
            return
        stamp = dict(attributes(payload.get(96, b'')))
        if 128 not in stamp:
            raise ValueError('Cannot retain a Sulpha event without a target timestamp')
        ticks = number(stamp[128])
        if self.interval is not None and ticks >= self.interval[1]:
            return
        if ticks < self.folded_before:
            raise ValueError('Sulpha event arrived older than the retention buffer')
        heapq.heappush(self.pending, (ticks, sequence, packet))
        self.latest = max(self.latest, ticks)
        self.fold(self.latest - 2 * self.duration)

    def fold(self, cutoff):
        while self.pending and self.pending[0][0] < cutoff:
            ticks, _, packet = heapq.heappop(self.pending)
            for tag, value in attributes(packet[FRAME.size:]):
                if tag != 120:
                    continue
                fields = dict(attributes(value))
                if 126 in fields:
                    node = number(dict(attributes(fields[126]))[138])
                    self.nodes.pop(node, None)
                elif 124 in fields and 125 in fields:
                    node_fields = dict(attributes(fields[125]))
                    node = number(node_fields[138])
                    event = dict(attributes(fields[124]))
                    key = packet[0], event[129]
                    if node not in self.nodes or self.nodes[node][0] != key:
                        self.nodes[node] = (key, {}, {}, ticks)
                    _, identity, props, _ = self.nodes[node]
                    identity.update(node_fields)
                    props.update(attributes(event.get(49, b'')))
        self.folded_before = max(self.folded_before, cutoff)

    def finish(self, *, snapshot=False):
        cutoff = max(self.latest - self.duration, 0) if self.interval is None else self.interval[0]
        self.fold(cutoff)
        first_trace = min((sequence for _, sequence, _ in self.pending), default=self.sequence)
        for sequence, packet in self.metadata:
            if sequence < first_trace:
                self.output.write(packet)
        if not snapshot:
            stamp = field(96, field(128, cutoff.to_bytes(8, 'big')))
            for (ticket, event), identity, props, _ in self.nodes.values():
                properties = field(49, b''.join(field(tag, data) for tag, data in props.items()))
                node = field(125, b''.join(field(tag, data) for tag, data in identity.items()))
                payload = stamp + field(120, field(124, field(129, event) + properties) + node)
                if len(payload) > 65535:
                    raise ValueError('Sulpha node state exceeds the size of a raw packet')
                self.output.write(FRAME.pack(ticket, 0, len(payload)) + payload)
        remaining = self.metadata + [(sequence, packet) for _, sequence, packet in self.pending]
        for sequence, packet in sorted(remaining):
            if sequence >= first_trace:
                self.output.write(packet)
        if snapshot:
            return cutoff, self.nodes


def profile_selector(value):
    value = value.strip()
    if not value:
        raise ValueError
    try:
        identifier = int(value, 0)
    except ValueError:
        return value
    if not 0 <= identifier <= 255:
        raise ValueError
    return identifier


def filter_argument(value):
    parts = [part.strip() for part in value.split(':')]

    try:
        if len(parts) not in (2, 3):
            raise ValueError
        ticket = profile_selector(parts[0])
        if len(parts) == 2 and not parts[1]:
            return ticket, None, None
        event = profile_selector(parts[1])
        props = None
        if len(parts) == 3:
            props = {profile_selector(item) for item in parts[2].split(',')} if parts[2] else set()
        return ticket, event, props
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('expected AGENT:EVENT[:PROPERTY,...] or AGENT: with byte IDs or profile names')


def interval_argument(value):
    try:
        start, stop = (float(part) for part in value.split(':'))
        if 0 <= start < stop < 2**64 / 1e9:
            return start, stop
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('expected nonnegative START:STOP seconds with START < STOP')


def stock_event_range_argument(value):
    try:
        start, stop = (float(part) for part in value.split(':'))
        if 0 <= start <= stop < 2**62 / 10_000_000:
            return start, stop
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('expected nonnegative START:STOP seconds with START <= STOP')


def capture_interval(stream, interval):
    first, last = None, 0
    for row in capture(stream):
        if row['kind'] == 'event':
            stamp = row['timestamp']
            first = stamp if first is None else min(first, stamp)
            last = max(last, stamp)
    if first is None:
        raise ValueError('Sulpha capture has no events to select by time')
    stream.seek(0)
    start, stop = (first + round(seconds * 1e9) for seconds in interval)
    if start > last:
        raise ValueError('The selected interval begins after the last Sulpha event')
    return start, stop


def capture_filters(agents, selections):
    """Resolve event and property IDs against the profiles returned by this server."""
    empty = {ticket for ticket, event, _ in selections if event is None}
    limits = {}
    for ticket, event, props in selections:
        mask = limits.setdefault(ticket, {})
        if event is None:
            continue
        if ticket in empty:
            raise ValueError(f'Cannot combine an empty and nonempty Sulpha filter for agent {ticket}')
        previous = mask.get(event, set())
        mask[event] = None if previous is None or props is None else previous | props

    enabled = {}
    for ticket, agent in agents.items():
        events = agent['events']
        # Server session events remain selected whenever the server advertises them.
        mask = limits[ticket] if ticket and ticket in limits else dict.fromkeys(events)
        enabled[ticket] = {}
        for identifier, props in mask.items():
            if identifier not in events:
                raise ValueError(f'Unknown Sulpha event {ticket}:{identifier}')
            properties = events[identifier]['properties']
            if props is None:
                props = set(properties)
            if unknown := props.difference(properties):
                raise ValueError(f'Unknown Sulpha properties for {ticket}:{identifier}: {sorted(unknown)}')
            enabled[ticket][identifier] = props
    return enabled


def profile_id(entries, selector, context):
    if isinstance(selector, int):
        return selector
    matches = [key for key, entry in entries.items() if entry.get('name') == selector]
    if len(matches) != 1:
        raise ValueError(f'Expected one Sulpha {context} named {selector!r}, found {len(matches)}')
    return matches[0]


def resolve_filter_names(agents, selections):
    """Resolve exact names in the profiles advertised for this capture."""
    for agent, event, properties in selections:
        ticket = profile_id(agents, agent, 'agent')
        if event is not None:
            events = agents[ticket]['events']
            event = profile_id(events, event, f'event in agent {ticket}')
            if event not in events:
                raise ValueError(f'Unknown Sulpha event {ticket}:{event}')
            if properties is not None:
                schema = events[event]['properties']
                properties = {profile_id(schema, prop, f'property in {ticket}:{event}') for prop in properties}
        yield ticket, event, properties


def add_pcm_dependencies(agents, masks):
    """Keep the PCM packet identity and the SDK's Voice, Output and sink prerequisites."""
    pcm = [(ticket, identifier) for ticket, mask in masks.items()
           if agents[ticket]['name'] == 'NGS PCM Audio Capture'
           for identifier, props in mask.items()
           if agents[ticket]['events'][identifier]['name'] == 'PCM Sink Data Update'
           and any(agents[ticket]['events'][identifier]['properties'][prop]['name'] == 'Data' for prop in props)]
    for pcm_ticket, pcm_event in pcm:
        schema = agents[pcm_ticket]['events'][pcm_event]['properties']
        routing = {prop['name']: identifier for identifier, prop in schema.items()
                   if prop['name'] in ('SinkId', 'Seq')}
        if len(routing) != 2:
            raise ValueError('The PCM data profile needs SinkId and Seq properties')
        masks[pcm_ticket][pcm_event].update(routing.values())
        for agent_name, event_name in (('NGS PCM Audio Capture', 'PCM Sink Register'),
                                       ('NGS Synth Trace', 'Voice'), ('NGS Module Trace', 'Output')):
            matches = [(ticket, identifier, event['properties'])
                       for ticket, agent in agents.items() if agent['name'] == agent_name
                       for identifier, event in agent['events'].items() if event['name'] == event_name
                       if agent_name != 'NGS PCM Audio Capture' or ticket == pcm_ticket]
            if len(matches) != 1:
                raise ValueError(f'The PCM filter needs a unique Sulpha profile for {agent_name}/{event_name}')
            ticket, identifier, props = matches[0]
            masks.setdefault(ticket, {}).setdefault(identifier, set()).update(props)


def filter_payload(mask):
    events = bytearray()
    for identifier, mask_properties in sorted(mask.items()):
        properties = bytes(sorted(mask_properties))
        item = field(129, bytes((identifier,)))
        if properties:
            item += field(4, properties)
        events.extend(field(48, item))
    return field(49, events) if events else b''


def command_payload(properties, assignments):
    values = dict(assignments)
    if len(values) != len(assignments) or values.keys() - properties.keys():
        raise ValueError('Sulpha command properties must be known and unique')
    raw = bytearray()
    for identifier, value in sorted(values.items()):
        kind = properties[identifier]['type']
        if kind == 142:
            data = value.encode('utf-8')
        elif kind == 254:
            data = bytes.fromhex(value)
        elif kind in (1, 2, 3, 4, 131, 255):
            data = int(value, 0).to_bytes(INT_WIDTHS[kind] // 8, 'big', signed=kind == 131)
        else:
            raise ValueError(f'The SDK cannot serialize Sulpha command property kind {kind}')
        raw.extend(field(identifier, data))
    return bytes(raw)


def project_event(ticket, raw, masks, nodes):
    fields = dict(attributes(raw))
    if 124 not in fields:
        return raw
    event = dict(attributes(fields[124]))
    props = masks.get(ticket, {}).get(number(event[129]))
    if 126 in fields:
        node = number(dict(attributes(fields[126]))[138])
        if node in nodes and props is None:
            # The NGS PCM agent can destroy a registered sink using the
            # PCM Source Update event ID instead of the registration ID.
            props = set()
        nodes.discard(node)
    elif 125 in fields and props is not None:
        nodes.add(number(dict(attributes(fields[125]))[138]))
    if props is None:
        return None
    if 49 in event:
        values = list(attributes(event[49]))
        if any(tag not in props for tag, _ in values):
            event[49] = b''.join(field(tag, value) for tag, value in values if tag in props)
            fields[124] = b''.join(field(tag, value) for tag, value in event.items())
            return b''.join(field(tag, value) for tag, value in fields.items())
    return raw


class SulphaServer:
    def __init__(self, pipe, output, live_events=None, *, live_ngs=False, live_pcm_sinks=()):
        self.pipe = pipe
        self.output = output
        self.live_events = live_events
        self.live_nodes = {} if live_ngs else None
        self.live_pcm = dict.fromkeys(live_pcm_sinks)
        self.live_node_profiles = {}
        self.live_position = dict(event_index=-1)
        self.buffer = bytearray()
        self.request_id = 0
        self.capture_masks = None
        self.capture_nodes = set()
        self.trace_count = 0
        self.trace_time = None
        self.live_channels = {}
        self.live_profiles = {}
        self.user_bookmarks = []
        self.stop_requested = False
        self.session_ended = False

    def request_stop(self, signum, frame):
        self.stop_requested = True

    def observe(self, agent, payload):
        events = [value for tag, value in payload if tag == 120 and value is not None]
        self.trace_count += len(events)
        if not events:
            return
        stamp = dict(attributes(dict(payload).get(96, b'')))
        ticks = number(stamp.get(128, b''))
        if 128 in stamp:
            self.trace_time = ticks if self.trace_time is None else max(self.trace_time, ticks)
        live_graph = self.live_nodes is not None
        if not (self.live_channels or self.live_events is not None or live_graph or self.live_pcm):
            return
        profile = self.live_profiles.get(agent, {})
        catalog = profile.get('events', {})
        for raw in events:
            message = dict(attributes(raw))
            if 124 in message and (self.live_events is not None or live_graph or self.live_pcm):
                record = trace_event(agent, ticks, message, profile)
                if self.live_events is not None:
                    try:
                        self.live_events.write(json.dumps(record, default=json_bytes) + '\n')
                        self.live_events.flush()
                    except OSError:
                        self.live_events = None  # Let the recording cleanup send its stop commands.
                        raise
                if live_graph:
                    index = self.live_position['event_index'] + 1
                    self.live_position = ngs_event_position(record, index)
                    update_ngs_graph_node(self.live_nodes, self.live_node_profiles, self.live_profiles, record, index)
                if self.live_pcm:
                    update_live_pcm(self.live_pcm, record)
            if not self.live_channels:
                continue
            if 126 in message:
                node = number(dict(attributes(message[126]))[138])
                for selector in self.live_channels:
                    if selector[0] == node:
                        self.live_channels[selector] = None
            elif 124 in message and 125 in message:
                node = number(dict(attributes(message[125]))[138])
                event = dict(attributes(message[124]))
                schema = catalog.get(number(event[129]), {}).get('properties', {})
                for prop, value in attributes(event.get(49, b'')):
                    if (node, prop) in self.live_channels and prop in schema:
                        self.live_channels[node, prop] = typed_value(value, schema[prop]['type'])

    def receive(self, deadline):
        while len(self.buffer) < FRAME.size:
            self.buffer.extend(self.pipe.receive(deadline))
        agent, request, size = FRAME.unpack_from(self.buffer)
        extent = FRAME.size + size
        while len(self.buffer) < extent:
            self.buffer.extend(self.pipe.receive(deadline))
        packet = bytes(self.buffer[:extent])
        del self.buffer[:extent]
        payload = list(attributes(packet[FRAME.size:]))
        if not agent and any(tag == 116 for tag, _ in payload):
            self.session_ended = True
        if self.capture_masks is not None and agent and any(tag == 120 for tag, _ in payload):
            saved = [(tag, project_event(agent, value, self.capture_masks, self.capture_nodes)
                      if tag == 120 else value) for tag, value in payload]
            if saved != payload:
                self.observe(agent, saved)
                if any(tag != 96 and value is not None for tag, value in saved):
                    data = b''.join(field(tag, value) for tag, value in saved if value is not None)
                    self.output.write(FRAME.pack(agent, request, len(data)) + data)
                return agent, request, payload
        self.observe(agent, payload)
        self.output.write(packet)
        return agent, request, payload

    def command(self, opcode, agent=0, payload=b'', *, reply=True, allow_timeout=False):
        if self.session_ended:
            if opcode == 115:
                return None
            raise ConnectionError('The Sulpha server ended the session')
        self.request_id = (self.request_id + 1) & 255
        message = field(opcode, payload)
        # The Vita's Sulpha server reads the four-byte header and body separately.
        # DECI4p Userp rejects a packet larger than the current read buffer.
        self.pipe.send(FRAME.pack(agent, self.request_id, len(message)))
        self.pipe.send(message)
        if not reply:
            return None
        deadline = time.monotonic() + self.pipe.timeout
        while True:
            try:
                ticket, request, response = self.receive(deadline)
            except TimeoutError:
                if allow_timeout:
                    return None
                raise
            if self.session_ended:
                raise ConnectionError('The Sulpha server ended the session')
            if (ticket, request) != (agent, self.request_id):
                continue
            fields = dict(response)
            if 96 in fields:
                response_state = dict(attributes(fields[96]))
                result = number(response_state.get(129, b''))
                if result:
                    message = response_state.get(12, b'').decode('utf-8', errors='replace')
                    raise ValueError(f'Sulpha command {opcode} failed ({result}) {message}')
            if opcode + 1 in fields:
                return dict(attributes(fields[opcode + 1]))
            if any(code in (116, 118) for code in fields):
                raise ValueError(f'Sulpha rejected command {opcode}')

    def live_analysis(self):
        result = {}
        if self.live_channels:
            result['properties'] = {f'{node}:{prop}': value for (node, prop), value in self.live_channels.items()}
        if self.live_nodes is not None:
            result['ngs'] = dict(self.live_position, **ngs_graph_snapshot(self.live_nodes, self.live_node_profiles))
        if self.live_pcm:
            result['pcm'] = self.live_pcm
        return result

    def trace(self, seconds, progress, started_at, initial_count, control=None, *, save_bookmarks=False):
        deadline = time.monotonic() + seconds
        next_progress = started_at + progress if progress is not None else math.inf
        while not (self.stop_requested or self.session_ended) and (now := time.monotonic()) < deadline:
            if now >= next_progress:
                update = dict(elapsed_seconds=now - started_at, events=self.trace_count - initial_count,
                              **self.live_analysis())
                print(json.dumps(update, default=json_bytes),
                      file=sys.stderr, flush=True)
                next_progress = now + progress
            if len(self.buffer) < FRAME.size:
                readers = [self.pipe.sock] if control is None else [self.pipe.sock, control]
                ready = select(readers, [], [], min(deadline, next_progress, now + 0.1) - now)[0]
                if control is not None and control in ready:
                    line = control.readline()
                    if not line:
                        control = None
                    elif line.strip() == 'stop':
                        break
                    elif line.startswith('bookmark '):
                        mark = line.removeprefix('bookmark ').strip()
                        if not save_bookmarks or self.trace_time is None or not mark:
                            print('A live bookmark requires --record-datastore, a captured event and a name.',
                                  file=sys.stderr, flush=True)
                        else:
                            self.user_bookmarks.append((self.trace_time, mark))
                if self.pipe.sock not in ready:
                    continue
            self.receive(time.monotonic() + self.pipe.timeout)

    def handshake(self):
        self.output.write(FILE.pack(b'SULP', 1000))
        return self.command(97, payload=field(129, b'HELO') + field(130, b'\x01') + field(131, b'\x01'))

    @contextmanager
    def session(self):
        try:
            yield self.handshake()
        except BaseException:
            with suppress(OSError, ValueError):
                self.command(115, reply=False)
            raise
        else:
            self.command(115, reply=False)

    def profiles_only(self, selected, *, detailed, negotiate, query_status, run_command=None, assignments=()):
        with self.session() as hello:
            tickets = hello.get(4, b'')
            selected = set(selected)
            numeric = {item for item in selected if isinstance(item, int)}
            if numeric.difference(tickets):
                raise ValueError('Requested Sulpha agent is absent')
            agents = {}
            flags = field(130, bytes((negotiate,))) + field(131, bytes((detailed,)))
            for ticket in tickets:
                if selected and selected == numeric and ticket not in numeric:
                    continue
                response = self.command(99, ticket, flags)
                row = dict(ticket=ticket, negotiated=bool(number(response.get(130, b''))))
                if len(response.get(131, b'')) == 16:
                    row['guid'] = str(UUID(bytes=response[131]))
                if 123 in response:
                    row.update(profile(response[123]))
                agents[ticket] = row
            if selected:
                selected = {profile_id(agents, item, 'agent') for item in selected}
                agents = {ticket: row for ticket, row in agents.items() if ticket in selected}
            self.command(103)
            version = '.'.join(str(number(raw)) for _, raw in attributes(hello.get(164, b'')))
            result = dict(agents=list(agents.values()), negotiated=bool(number(hello.get(130, b''))),
                          protocol_version=number(hello.get(131, b'')), server_version=version)
            if query_status is not None:
                payload = field(129, bytes((query_status,))) if query_status else b''
                reply = self.command(113, payload=payload, allow_timeout=True)
                result['status_reply_received'] = reply is not None
                if reply is not None:
                    result['status_attributes'] = {tag: val.hex() for tag, val in reply.items()}
            if run_command is not None:
                ticket, identifier = run_command
                agent = agents.get(ticket, {})
                details = agent.get('commands', {}).get(identifier)
                if details is None:
                    raise ValueError(f'No Sulpha command profile {ticket}:{identifier}')
                # Stock CommandMessage uses the profile to choose the ticket and encode
                # its properties. It does not include the profile ID in the packet.
                self.command(116, ticket, command_payload(details['properties'], assignments), reply=False)
                result['command_sent'] = dict(ticket=ticket, id=identifier, name=details['name'])
            return result

    def capture_agents(self, tickets, selected, selections, live_channels):
        if not tickets:
            raise ValueError('The Sulpha server announced no agents')
        selected = set(selected)
        numeric = {item for item in selected if isinstance(item, int)}
        numeric.update(ticket for ticket, _, _ in selections if isinstance(ticket, int))
        if numeric.difference(tickets):
            raise ValueError('Requested Sulpha agent is absent')
        agents = {}
        needs_profiles = bool(selections or selected.difference(numeric))
        for ticket in tickets:
            if not needs_profiles and ticket and numeric and ticket not in numeric:
                continue
            details = self.command(99, ticket, field(130, b'\x01') + field(131, b'\x01'))
            agents[ticket] = profile(details[123])
        self.live_profiles = agents
        self.live_channels = dict.fromkeys(live_channels)
        selections = list(resolve_filter_names(agents, selections))
        selected = {profile_id(agents, item, 'agent') for item in selected}
        selected.update(ticket for ticket, _, _ in selections)
        masks = capture_filters({ticket: agent for ticket, agent in agents.items()
                                 if not ticket or not selected or ticket in selected}, selections)
        if selections:
            add_pcm_dependencies(agents, masks)
            self.capture_masks = masks
            # The target's SetFilter handler requires a list. An explicitly
            # empty mask means leave this producer stopped.
            masks = {ticket: mask for ticket, mask in masks.items() if mask}
        for ticket, mask in masks.items():
            self.command(101, ticket, filter_payload(mask))
        self.command(103)
        return agents, masks

    def record(self, seconds, selected, selections=(), *, wait_start=False, progress=None,
               control=None, live_channels=(), save_bookmarks=False, signal_stop=False):
        with self.session() as hello:
            agents, masks = self.capture_agents(hello.get(4, b''), selected, selections, live_channels)
            started = []
            try:
                if wait_start:
                    print('Sulpha is connected. Press Enter to start recording.', file=sys.stderr, flush=True)
                    if sys.stdin.readline() == '':
                        raise ValueError('Sulpha start cancelled before recording')
                initial_count = self.trace_count
                started_at = time.monotonic()
                for ticket in masks:
                    self.command(107, ticket)
                    started.append(ticket)
                handler = signal.signal(signal.SIGINT, self.request_stop) if signal_stop else None
                try:
                    self.trace(seconds, progress, started_at, initial_count, control, save_bookmarks=save_bookmarks)
                except KeyboardInterrupt:
                    # Stop all started producers and publish the completed stream.
                    pass
                finally:
                    if handler is not None:
                        signal.signal(signal.SIGINT, handler)
            finally:
                if not self.session_ended:
                    for ticket in started:
                        self.command(111, ticket)
        return [f'{ticket:#x} {agents[ticket]["name"]}' for ticket in masks]


def trace_event(agent_id, timestamp, fields, agent):
    event = dict(attributes(fields[124]))
    event_id = number(event[129])
    schema = agent.get('events', {}).get(event_id, {})
    properties = []
    for identifier, data in attributes(event.get(49, b'')):
        prop = schema.get('properties', {}).get(identifier, {})
        properties.append(dict(id=identifier, name=prop.get('name'), value=typed_value(data, prop.get('type'))))
    row = dict(kind='event', agent_id=agent_id, agent=agent.get('name'), event_id=event_id,
               event=schema.get('name'), timestamp=timestamp, properties=properties)
    for tag, state in ((125, 'update'), (126, 'destroy')):
        if tag in fields:
            node = dict(attributes(fields[tag]))
            row.update(node=number(node[138]), node_action=state)
            if 139 in node:
                row['parent'] = number(node[139])
    return row


def capture(stream, *, profile_records=None, fallback_profiles=None, profiles_only=False, emit_fallback_profiles=False):
    """Read raw messages using any supplied fallback event definitions."""
    header = stream.read(FILE.size)
    if len(header) != FILE.size or FILE.unpack(header) != (b'SULP', 1000):
        raise ValueError('Expected a native SULP v1000 raw Sulpha file')
    profiles = dict(fallback_profiles or ())
    pending_profiles = set(profiles) if emit_fallback_profiles else set()
    for agent_id, request, _, payload in packets(stream):
        timestamp = response = 0
        if payload and payload[0][0] == 96:
            status = dict(attributes(payload.pop(0)[1]))
            timestamp = number(status.get(128, b''))
            response = number(status.get(129, b''))
        for opcode, raw in payload:
            fields = dict(attributes(raw)) if opcode == 100 or (opcode == 120 and not profiles_only) else {}
            if opcode == 100 and 123 in fields:
                if profile_records is not None:
                    record = fields.get(131, bytes(16)), fields[123]
                    if profile_records.setdefault(agent_id, record) != record:
                        raise ValueError(f'Sulpha agent {agent_id} changed its profile during capture')
                agent = profile(fields[123])
                if len(fields.get(131, b'')) == 16:
                    agent['guid'] = str(UUID(bytes=fields[131]))
                profiles[agent_id] = agent
                pending_profiles.discard(agent_id)
                yield dict(kind='profile', agent_id=agent_id, **agent)
            elif profiles_only:
                continue
            elif opcode == 120 and 124 in fields:
                agent = profiles.get(agent_id, {})
                row = trace_event(agent_id, timestamp, fields, agent)
                if agent_id in pending_profiles and row['event_id'] in agent['events']:
                    pending_profiles.remove(agent_id)
                    yield dict(agent, kind='profile', agent_id=agent_id)
                yield row
            else:
                row = dict(kind='message', agent_id=agent_id, request=request, code=opcode,
                           timestamp=timestamp, result=response, attributes=raw)
                if opcode == 116 and not agent_id:
                    row['kind'] = 'session_end'
                if opcode == 122:
                    bookmark = dict(attributes(raw))
                    # The file writer emits typed tag 0x8a. The SDK host
                    # decoder also recognizes the untyped ID tag 10.
                    identifier = bookmark.get(0x8a, bookmark.get(10))
                    row.update(bookmark_id=typed_value(identifier, 131) if identifier is not None else -1,
                               bookmark_name=bookmark.get(12, b'').decode('utf-8', errors='replace'))
                yield row


def raw_schema_fallback(stream, schema_raw, *, profile_records=None):
    """Load exact companion definitions for agents absent from the raw input."""
    # An embedded definition belongs to the input even if it was advertised
    # after an event. The companion must never take precedence for that agent.
    start = stream.tell()
    embedded = {row['agent_id'] for row in capture(stream, profiles_only=True)}
    stream.seek(start)
    records = {} if profile_records is None else profile_records
    return {row['agent_id']: row for row in capture(schema_raw, profile_records=records, profiles_only=True)
            if row['agent_id'] not in embedded}


def json_bytes(value):
    if isinstance(value, bytes):
        return dict(hex=value.hex(), bytes=len(value))
    raise TypeError(type(value).__name__)


def publish_capture(output, destination):
    output.flush()
    try:
        os.link(output.name, destination)
    except OSError as error:
        if error.errno != errno.EXDEV:
            raise
        with NamedTemporaryFile(dir=destination.parent, prefix='.sulpha-') as copy:
            output.seek(0)
            shutil.copyfileobj(output, copy)
            copy.flush()
            os.link(copy.name, destination)


class AnalysisInput:
    def __init__(self, stream, interval):
        self.stream = stream
        self.interval = interval
        self.started = time.monotonic()
        self.next_update = self.started + interval
        self.bytes_read = 0

    def __getattr__(self, name):
        return getattr(self.stream, name)

    def report(self, phase):
        now = time.monotonic()
        print(json.dumps(dict(analysis=phase, elapsed_seconds=now - self.started,
                              bytes_read=self.bytes_read)), file=sys.stderr, flush=True)
        self.next_update = now + self.interval

    def read(self, size=-1):
        data = self.stream.read(size)
        self.bytes_read += len(data)
        if time.monotonic() >= self.next_update:
            self.report('reading')
        return data


@contextmanager
def analysis_input(stream, interval):
    if interval is None:
        yield stream
        return
    input_stream = AnalysisInput(stream, interval)
    input_stream.report('started')
    try:
        yield input_stream
    except KeyboardInterrupt:
        input_stream.report('cancelled')
        raise
    else:
        input_stream.report('complete')


def save_pcm_raw(path, chunks):
    with NamedTemporaryFile(dir=path.parent, prefix='.sulpha-pcm-') as output:
        for chunk in chunks:
            output.write(chunk)
        publish_capture(output, path)


def dotnet_string(raw, offset):
    size = shift = 0
    for _ in range(5):
        if offset >= len(raw):
            raise ValueError('Truncated Sulpha string')
        byte = raw[offset]
        offset += 1
        size |= (byte & 0x7f) << shift
        if not byte & 0x80:
            if offset + size > len(raw):
                raise ValueError('Sulpha string exceeds its event')
            return raw[offset:offset + size].decode('utf-8', errors='replace'), offset + size
        shift += 7
    raise ValueError('Invalid Sulpha string length')


def datastore_properties(raw, event):
    offset = 0
    node = {}
    if event['node_type']:
        state, node_id, parent = struct.unpack_from('<BII', raw, offset)
        node = dict(node=node_id, parent=parent, node_state=state)
        offset += 9
    count, = struct.unpack_from('<I', raw, offset)
    offset += 4
    fields = []
    for _ in range(count):
        if offset >= len(raw):
            raise ValueError('Truncated Sulpha property list')
        prop_id = raw[offset]
        offset += 1
        prop = event['properties'].get(prop_id)
        if prop is None:
            raise ValueError(f'No schema for Sulpha property {prop_id}')
        kind = prop['type']
        if kind == 142:
            value, offset = dotnet_string(raw, offset)
        elif kind == 'char':
            if offset >= len(raw):
                raise ValueError('Truncated Sulpha character')
            lead = raw[offset]
            size = 1 if lead < 0x80 else 2 if lead < 0xe0 else 3 if lead < 0xf0 else 4
            value = raw[offset:offset + size].decode('utf-8')
            offset += size
        elif kind == 254:
            length, = struct.unpack_from('<I', raw, offset)
            offset += 4
            if offset + length > len(raw):
                raise ValueError('Truncated Sulpha PCM or binary property')
            value = raw[offset:offset + length]
            offset += length
        elif kind in (7, 8):
            layout = struct.Struct('<f' if kind == 7 else '<d')
            value, = layout.unpack_from(raw, offset)
            offset += layout.size
        elif kind in INT_WIDTHS:
            size = INT_WIDTHS[kind] // 8
            if offset + size > len(raw):
                raise ValueError('Truncated Sulpha integer field')
            value = int.from_bytes(raw[offset:offset + size], 'little', signed=129 <= kind <= 132)
            offset += size
        else:
            raise ValueError(f'Unrecognized Sulpha property type {kind}')
        fields.append(dict(id=prop_id, name=prop['name'], value=value))
    return node, fields


def datastore_profiles(registry):
    def children(record, field_name):
        container = record.get(f'<{field_name}>k__BackingField', {})
        return [profile for profile in container.get('m_profiles', ())
                if isinstance(profile, dict) and 'ProfileBase+<Id>k__BackingField' in profile]

    identity = 'ProfileBase+<Id>k__BackingField'
    title = 'ProfileBase+<Name>k__BackingField'
    description = 'ProfileBase+<Description>k__BackingField'

    def properties(event):
        props = {}
        for item in children(event, 'PropertyProfiles'):
            kind = item['<PropertyType>k__BackingField']['Data']
            prop = dict(name=item[title], type=141 if item.get('<IsNodeRef>k__BackingField') else CLR_TYPES.get(kind))
            for label, key in (('description', description), ('format', '<Format>k__BackingField'),
                               ('minimum', '<Min>k__BackingField'), ('maximum', '<Max>k__BackingField'),
                               ('default', '<Default>k__BackingField')):
                value = item.get(key)
                if value not in (None, ''):
                    prop[label] = value
            props[item[identity]] = prop
        return props

    result = {}
    for agent in children(registry, 'Agents'):
        events = {}
        for event in children(agent, 'EventProfiles'):
            events[event[identity]] = dict(
                name=event[title], description=event.get(description, ''), node_type=event['<IsNodeType>k__BackingField'],
                properties=properties(event), required=bool(event.get('ProfileBase+<IsRequired>k__BackingField')),
                default=bool(event.get('ProfileBase+<IsDefault>k__BackingField')),
                tracing=bool(event.get('ProfileBase+<IsTracing>k__BackingField')),
            )
        commands = {cmd[identity]: dict(name=cmd[title], description=cmd.get(description, ''), properties=properties(cmd))
                    for cmd in children(agent, 'CommandProfiles')}
        tables = {}
        for table in children(agent, 'StringTables'):
            entries = {pair['key']: pair['value'] for pair in table['m_table'].get('KeyValuePairs', ())}
            tables[table[identity]] = dict(name=table[title], flags=bool(table.get('m_valuesAreFlags')), entries=entries)
        result[agent[identity]] = dict(name=agent[title], description=agent.get(description, ''),
                                       version=agent.get('<Version>k__BackingField', ''), events=events,
                                       commands=commands, string_tables=tables)
        guid = agent.get('<Guid>k__BackingField')
        if isinstance(guid, dict):
            packed = struct.pack('>ihh8B', *(guid[f'_{key}'] for key in 'abcdefghijk'))
            result[agent[identity]]['guid'] = str(UUID(bytes=packed))
    return result


def datastore_header(stream):
    try:
        from netfleece import parse
    except ImportError as error:
        raise ValueError('.sulpha datastore headers require the optional netfleece package') from error
    # Parse data records only; never instantiate the serialized .NET classes.
    header = parse(stream, crunch=True)
    if not isinstance(header, dict) or header.get('Version') != '1.0.3':
        raise ValueError('Expected a version 1.0.3 .sulpha DataStore header')
    after_header = stream.tell()
    stream.seek(0, 2)
    total = stream.tell()
    start, count = header['EventsOffset'], header['EventsCount']
    end = header['EventOffsetsTableOffset']
    if not after_header <= start <= end <= total or not 0 <= count <= (end - start) // 22:
        raise ValueError('Invalid .sulpha event section')
    agents, bookmarks = header['AgentOffset'], header['BookmarkOffset']
    if not end <= agents <= bookmarks <= total:
        raise ValueError('Invalid .sulpha agent catalog section')
    return header


def datastore_bookmarks(stream, header):
    stream.seek(header['BookmarkOffset'])
    footer = stream.read()
    count = header['BookmarksCount']
    if not 0 <= count <= len(footer) // 9:
        raise ValueError('Invalid .sulpha bookmark count')
    offset = 0
    for index in range(count):
        name, offset = dotnet_string(footer, offset)
        timestamp, = struct.unpack_from('<Q', footer, offset)
        offset += 8
        yield dict(source='user', index=index, name=name, dotnet_time=timestamp)


def stock_event_block(times, target):
    # Array.BinarySearch selects the first midpoint it finds on an exact tick.
    low, high = 0, len(times) - 1
    while low <= high:
        middle = (low + high) // 2
        if times[middle] == target:
            return middle
        if times[middle] < target:
            low = middle + 1
        else:
            high = middle - 1
    return high


def datastore(stream, profiles, *, first=0, limit=None, since=None, include_records=False, include_snapshot=False,
              timeline_only=False, stock_range=None):
    header = datastore_header(stream)
    from netfleece import parse
    from sulpha_export import dotnet_ticks
    start, count = header['EventsOffset'], header['EventsCount']
    end, agents, bookmarks = header['EventOffsetsTableOffset'], header['AgentOffset'], header['BookmarkOffset']
    if not profiles and not timeline_only:
        stream.seek(agents)
        registry = parse(BytesIO(stream.read(bookmarks - agents)), expand=True, backfill=True, crunch=True)
        profiles = datastore_profiles(registry)
    yield dict(kind='datastore', version=header['Version'], event_count=count)
    for agent_id, agent in profiles.items():
        yield dict(agent, kind='profile', agent_id=agent_id)
    if include_snapshot and header['SnapshotSize']:
        from sulpha_snapshot import snapshot_records

        yield from snapshot_records(stream, header, profiles, include_records=include_records)
    layout = struct.Struct('<IQQBB')
    if first >= count or limit == 0:
        return
    target = None
    through = None
    clock = None
    local_clock = False
    if stock_range is not None:
        clock = StockDateTime()
        origin, last = (signed_binary(header[field]) for field in ('FirstEventTime', 'LastEventTime'))
        origin_ticks, daylight_fold = clock.decode(origin)
        last_ticks = clock.ticks(last)
        local_clock = bool((origin | last) & LOCAL_KIND)
        if origin_ticks > last_ticks and not local_clock:
            raise ValueError('The stock event range requires a chronological capture clock')
        # AddTicks preserves the origin's kind. The SDK clips its query
        # using signed ToBinary values, then uses DateTime for comparisons.
        target_ticks, through = (origin_ticks + round(value * 10_000_000) for value in stock_range)
        target = clock.encode(target_ticks, origin, daylight_fold)
        stop = clock.encode(through, origin, daylight_fold)
        if target > last or stop < origin:
            return
        if target < origin:
            target_ticks = origin_ticks
            target = clock.encode(target_ticks, origin, daylight_fold)
        if stop > last:
            through = last_ticks
    elif since is not None:
        target = dotnet_ticks(header['FirstEventTime']) + round(since * 10_000_000)
        if target > dotnet_ticks(header['LastEventTime']):
            return
    anchor = 0
    if first or target is not None:
        period = header['EventOffsetsPeriod']
        snapshots = header['EventOffsetsCount']
        if not 1 <= period or snapshots != (count + period - 1) // period or end + snapshots * 16 > agents:
            raise ValueError('Invalid .sulpha seek index')
        if target is None:
            block = first // period
            stream.seek(end + block * 16)
            offset, expected_time = struct.unpack('<QQ', stream.read(16))
        else:
            stream.seek(end)
            entries = list(struct.iter_unpack('<QQ', stream.read(snapshots * 16)))
            read_ticks = clock.ticks if clock is not None else dotnet_ticks
            times = [read_ticks(stamp) for _, stamp in entries]
            # Wall time can go backwards across a Local-kind DST transition.
            if clock is not None:
                local_clock |= any(stamp & LOCAL_KIND for _, stamp in entries)
            if not local_clock and times != sorted(times):
                raise ValueError('Sulpha seek timestamps are out of order')
            if clock is not None:
                block = stock_event_block(times, target_ticks)
                if local_clock and block < 0:
                    raise ValueError('The stock event range has no preceding seek checkpoint')
                block = max(0, block)
            else:
                # Start on the preceding checkpoint so equal-time events in the
                # previous block are retained.
                block = max(0, bisect_left(times, target) - 1)
            offset, expected_time = entries[block]
        anchor = block * period
        if offset > end - start - layout.size:
            raise ValueError('Sulpha seek entry points outside the event section')
        stream.seek(start + offset)
        peek = layout.unpack(stream.read(layout.size))
        if peek[2] != expected_time:
            raise ValueError('Sulpha seek entry timestamp disagrees with its event')
        stream.seek(start + offset)
    else:
        stream.seek(start)
    remaining = count if limit is None else limit
    # The SDK includes the first selected record in its skip count when
    # seeking to a positive tick, then rewinds to read that record again.
    seeking = stock_range is not None and target > 0
    end_index = count - int(seeking)
    for index in range(anchor, end_index):
        if remaining == 0:
            break
        item = stream.read(layout.size)
        if len(item) != layout.size:
            raise ValueError('Truncated Sulpha event header')
        size, ticks, binary_time, agent_id, event_id = layout.unpack(item)
        if size < layout.size or stream.tell() + size - layout.size > end:
            raise ValueError('Invalid Sulpha event extent')
        if clock is not None:
            # SkipEvents compares the serialized kind bits only until the
            # first match. ReadEvent then compares the decoded clock to STOP.
            if seeking and signed_binary(binary_time) < target:
                stream.seek(size - layout.size, 1)
                continue
            seeking = False
            if clock.ticks(binary_time) > through:
                break
        elif index < first or (target is not None and dotnet_ticks(binary_time) < target):
            stream.seek(size - layout.size, 1)
            continue
        row = dict(kind='event', agent_id=agent_id, event_id=event_id, timestamp=ticks,
                   dotnet_time=binary_time)
        if first or target is not None or timeline_only:
            row['event_index'] = index
        if timeline_only:
            stream.seek(size - layout.size, 1)
            remaining -= 1
            yield row
            continue
        raw = stream.read(size - layout.size)
        agent = profiles.get(agent_id, {})
        event = agent.get('events', {}).get(event_id)
        if include_records:
            row['record'] = item + raw
        if event is None:
            row['raw'] = raw
        else:
            node, props = datastore_properties(raw, event)
            row.update(agent=agent['name'], event=event['name'], properties=props, **node)
        remaining -= 1
        yield row


def ngs_node_type(event):
    agent, kind = event.get('agent'), event.get('event')
    if agent == 'NGS Synth Trace':
        return NGS_NODES.get(kind)
    if agent == 'NGS Module Trace':
        return 'module'
    if agent == 'NGS PCM Audio Capture':
        return {'PCM Sink Register': 'pcm_sink', 'PCM Source Update': 'pcm_source'}.get(kind)
    if agent == 'NGS Named Objects' and kind == 'Named Object':
        return 'named_object'
    return None


def ngs_property(node, identifier):
    return node['properties'].get(identifier, {}).get('value')


def ngs_voice_state(node):
    if node is None or node['kind'] != 'voice':
        return None
    return dict(instance_uid=ngs_property(node, VOICE_UID),
                active_state=ngs_property(node, VOICE_ACTIVE), pause_state=ngs_property(node, VOICE_PAUSE))


def ngs_routes(nodes):
    voice_synths = {}
    instances = defaultdict(list)
    for voice in nodes.values():
        if voice['kind'] != 'voice':
            continue
        rack = nodes.get(voice['parent'], {})
        synth = nodes.get(rack.get('parent'), {})
        if rack.get('kind') == 'rack' and synth.get('kind') == 'synth':
            voice_synths[voice['node']] = synth['node']
            uid = ngs_property(voice, VOICE_UID)
            if isinstance(uid, int):
                instances[synth['node'], uid].append(voice['node'])

    for patch in nodes.values():
        if patch['kind'] != 'patch':
            continue
        parent = nodes.get(patch['parent'], {})
        source = parent.get('node') if parent.get('kind') == 'voice' else None
        synth = voice_synths.get(source)
        uid = ngs_property(patch, PATCH_DESTINATION)
        state = ngs_property(patch, PATCH_STATE)
        connected = bool(state) if isinstance(state, int) else None
        # A playback instance can change while the Voice node remains live.
        # Match only an unambiguous instance in the source synthesizer.
        candidates = instances.get((synth, uid), ()) if connected else ()
        yield dict(patch=patch['node'], synth=synth, source_voice=source, connected=connected,
                   destination_instance_uid=uid, destination_voice=candidates[0] if len(candidates) == 1 else None)


def ngs_event_position(event, index):
    position = dict(event_index=index, timestamp=event['timestamp'])
    if 'dotnet_time' in event:
        position['dotnet_time'] = event['dotnet_time']
    return position


def ngs_apply_node(nodes, event, index, *, include_generic=False):
    """Apply one recorded node lifetime/update to a graph keyed by trace ID."""
    identifier = event.get('node')
    if identifier is None:
        return
    action = event.get('node_action')
    if action is None:
        action = {0: 'update', 1: 'destroy'}.get(event.get('node_state'))
    if action == 'destroy':
        # Some sink deletes use the PCM Source Update event ID.
        nodes.pop(identifier, None)
        return
    kind = ngs_node_type(event)
    if kind is None and include_generic:
        kind = 'trace_node'
    if action != 'update' or kind is None:
        return
    previous = nodes.get(identifier)
    if previous is None or (previous['kind'], previous['event']) != (kind, event['event']):
        nodes[identifier] = dict(node=identifier, parent=None, kind=kind, event=event['event'],
                                 first_event=index, properties={})
    node = nodes[identifier]
    if 'parent' in event:
        node['parent'] = event['parent']
    node['last_event'] = index
    node['properties'].update((prop['id'], prop) for prop in event['properties'])


def ngs_events(records, at_seconds=None, *, profiles=None):
    """Yield state-bearing records and their capture event indices through a time cursor."""
    first_time = None
    if at_seconds is not None:
        from sulpha_query import event_ticks

        cutoff = round(at_seconds * 10_000_000)
    index = -1
    for event in records:
        kind = event['kind']
        if kind == 'profile' and profiles is not None:
            profiles[event['agent_id']] = event
        if kind not in ('event', 'snapshot'):
            continue
        if kind == 'event':
            index += 1
            if at_seconds is not None:
                current_time = event_ticks(event)
                if first_time is None:
                    first_time = current_time
                if current_time - first_time > cutoff:
                    break
        yield event, index


def ngs_voice_output(records, voice_id, seconds):
    """Find a cursor voice's sink and the stock analysis audio time bounds."""
    from sulpha_query import event_ticks

    nodes, cursor_voice = {}, {}
    cutoff = audio_start = last_time = None
    in_cursor = True
    offset = round(seconds * 10_000_000)
    for event, index in ngs_events(records):
        if event['kind'] == 'event':
            last_time = event_ticks(event)
            if index == 0:
                cutoff = last_time + offset
                audio_start = last_time
            elif index == 1:
                # DataStore.FetchStartTime uses event 1 when it is available.
                audio_start = last_time
            in_cursor = in_cursor and last_time <= cutoff
        identifier = event.get('node')
        if identifier is not None:
            # The SDK analysis context preserves the first node and its parent
            # across destruction. Its wrappers see the complete loaded tree.
            if identifier not in nodes:
                ngs_apply_node(nodes, event, index)
            if in_cursor and identifier == voice_id:
                ngs_apply_node(cursor_voice, event, index)
    if audio_start is None:
        raise ValueError('The voice meter needs a recorded capture clock')
    voice = cursor_voice.get(voice_id)
    if voice is None or voice['kind'] != 'voice':
        raise ValueError(f'NGS voice {voice_id} is absent at the PCM cursor')
    # Voice.AddModuleChild assigns each Output module to Voice.OutputModule.
    module = next((node for node in reversed(nodes.values())
                   if node['parent'] == voice_id and node['kind'] == 'module' and node['event'] == 'Output'), None)
    if module is None:
        raise ValueError(f'NGS voice {voice_id} has no Output module')
    # OutputModule.AddChannels uses its first PCM Sink Register child.
    sink = next((node for node in nodes.values() if node['parent'] == module['node']
                 and node['kind'] == 'pcm_sink'), None)
    sink_id = ngs_property(sink, 1) if sink is not None else None
    if sink_id is None:
        raise ValueError(f'NGS voice {voice_id} has no registered Output PCM sink')
    if ngs_property(sink, 2) != int.from_bytes(b'lpcm', 'little'):
        raise ValueError('The voice Output sink does not declare linear PCM')
    if any(node is not sink and node['kind'] == 'pcm_sink' and ngs_property(node, 1) == sink_id
           for node in nodes.values()):
        raise ValueError(f'PCM sink ID {sink_id} is shared across registered nodes in the analysis')
    name = next((prop['value'] for prop in voice['properties'].values() if prop['name'] == 'Name'), voice['event'])
    output = dict(node=voice_id, name=name, output_module=module['node'], sink=sink_id, sink_node=sink['node'])
    return output, audio_start, last_time - audio_start


def update_ngs_graph_node(nodes, node_profiles, profiles, event, index):
    from sulpha_query import event_property_profiles

    identifier = event.get('node')
    if identifier is None:
        return
    existing = nodes.get(identifier)
    ngs_apply_node(nodes, event, index)
    current = nodes.get(identifier)
    if current is None:
        node_profiles.pop(identifier, None)
    elif current is not existing:
        node_profiles[identifier] = event_property_profiles(profiles, event)


def ngs_graph_snapshot(nodes, node_profiles):
    from sulpha_query import ngs_view_flags

    graph_nodes = [dict(node, properties=sorted(node['properties'].values(), key=lambda prop: prop['id']),
                        **ngs_view_flags(node, node_profiles[identifier]))
                   for identifier, node in sorted(nodes.items())]
    return dict(nodes=graph_nodes, routes=list(ngs_routes(nodes)))


def ngs_graph(records, at_event=None, *, at_seconds=None):
    """Reconstruct the NGS nodes after a zero-based event, in capture order."""

    nodes, transitions = {}, []
    profiles, node_profiles = {}, {}
    last = None
    for event, index in ngs_events(records, at_seconds, profiles=profiles):
        last = event, index
        identifier = event.get('node')
        if identifier is not None:
            before = ngs_voice_state(nodes.get(identifier))
            update_ngs_graph_node(nodes, node_profiles, profiles, event, index)
            after = ngs_voice_state(nodes.get(identifier))
            if before != after:
                transitions.append(dict(node=identifier, state=after, **ngs_event_position(event, index)))
        if event['kind'] == 'event' and index == at_event:
            break
    if last is None or (at_event is not None and last[1] != at_event):
        raise ValueError('The requested NGS event index is outside the capture')
    return dict(**ngs_event_position(*last), **ngs_graph_snapshot(nodes, node_profiles),
                voice_transitions=transitions)


def bookmark_argument(value, *, index=False):
    key, separator, name = value.partition(':')
    try:
        number = int(key, 0) if index else float(key) * 10_000_000
        if separator and name and math.isfinite(number) and 0 <= number < 1 << 62:
            return round(number), name
    except ValueError:
        pass
    raise argparse.ArgumentTypeError(f'expected {"INDEX" if index else "SECONDS"}:NAME')


def history_argument(value):
    try:
        node, prop = (int(part, 0) for part in value.split(':'))
        if 0 <= node <= 0xffffffff and 0 <= prop <= 255:
            return node, prop
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('expected NODE:PROPERTY with numeric IDs')


def step_kind_argument(value):
    if value == 'current':
        return value
    agent, event = history_argument(value)
    if agent > 255:
        raise argparse.ArgumentTypeError('expected AGENT:EVENT with byte IDs, or current')
    return agent, event


def command_property(value):
    key, delimiter, text = value.partition('=')
    try:
        identifier = int(key, 0)
        if delimiter and 0 <= identifier <= 255:
            return identifier, text
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('expected PROPERTY=VALUE with a numeric property ID')


def bookmark_rows(records, saved):
    from sulpha_export import dotnet_ticks

    origin = None
    marks = []
    for row in records:
        if row['kind'] != 'event' and row.get('code') != 122:
            continue
        tick = row['dotnet_time'] if 'dotnet_time' in row else (row['timestamp'] + 50) // 100
        clock = dotnet_ticks(tick)
        origin = clock if origin is None else min(origin, clock)
        if row['kind'] == 'event':
            if row['agent_id'] == 0 and row['event_id'] == 13:
                props = {prop['id']: prop['value'] for prop in row['properties']}
                marks.append(dict(source='server', id=props.get(2), name=props.get(1), dotnet_time=tick))
        else:
            marks.append(dict(source='server', id=row['bookmark_id'], name=row['bookmark_name'],
                              dotnet_time=tick))
    # AnalysisDocument loads the saved user marks before replaying server marks.
    ordered = sorted([*saved, *marks], key=lambda mark: dotnet_ticks(mark['dotnet_time']))
    for index, mark in enumerate(ordered):
        elapsed = dotnet_ticks(mark['dotnet_time']) - (origin or 0)
        yield dict(mark, bookmark_index=index, elapsed_ticks=elapsed, seconds=elapsed / 10_000_000)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--record', type=Path, metavar='SOCKET',
                      help='record to INPUT from the Sulpha server through a DECI4p control socket')
    mode.add_argument('--ngs', action='store_true', help='show NGS nodes, patch routes and voice state transitions')
    mode.add_argument('--write-sulpha', type=Path, metavar='OUTPUT',
                      help='convert a raw .sul capture to an SDK .sulpha datastore')
    mode.add_argument('--trim', type=Path, metavar='OUTPUT',
                      help='save a time interval with --retain-seconds or --capture-range')
    mode.add_argument('--csv', type=Path, metavar='OUTPUT',
                      help='export analyzed event text in the format written by the SDK CSV plugin')
    mode.add_argument('--save-as', type=Path, metavar='OUTPUT',
                      help='copy a .sulpha archive or save a selection with its native starting snapshot')
    mode.add_argument('--bookmarks', action='store_true', help='list user and server bookmarks')
    mode.add_argument('--call-log', action='store_true', help='query NGS API calls and their return codes')
    mode.add_argument('--trace-log', action='store_true', help='query chronological trace messages and severity')
    mode.add_argument('--node-references', action='store_true', help='resolve captured Node properties across the event stream')
    mode.add_argument('--history', type=history_argument, action='append', metavar='NODE:PROPERTY',
                      help='show a node property’s value changes; repeat to query multiple properties')
    mode.add_argument('--step', choices=('previous', 'next'), help='show the next or previous matching event')
    mode.add_argument('--play', action='store_true', help='print events at capture-time pace')
    mode.add_argument('--pcm-levels', action='store_true', help='show signed 16-bit PCM waveform bounds and peak dB')
    mode.add_argument('--waveform-columns', type=int, metavar='COUNT',
                      help='show the stock waveform envelope for this many columns in the PCM range')
    mode.add_argument('--bus-timing', action='store_true', help='show PCM packet placement and silence gaps')
    mode.add_argument('--pcm-raw', type=Path, metavar='OUTPUT',
                      help='export concatenated PCM bytes in the stock raw-audio format')
    mode.add_argument('--voice-timeline', action='store_true', help='show active voice and voice-to-bus intervals')
    mode.add_argument('--schema', nargs='?', const='', metavar='AGENT[:EVENT[:PROPERTY]]',
                      help='show captured profiles by ID or exact name, with descriptions, ranges and string tables')
    parser.add_argument('--voice', type=lambda value: int(value, 0), metavar='NODE',
                        help='select a voice for --voice-timeline or --pcm-levels --pcm-at')
    parser.add_argument('--from-index', type=int, metavar='INDEX',
                        help='event index to step relative to or to start playback from')
    parser.add_argument('--step-kind', type=step_kind_argument, metavar='AGENT:EVENT|current',
                        help='step among an explicit profile or the profile at the selected cursor')
    parser.add_argument('--play-control', action='store_true',
                        help='accept pause, resume and quit on piped stdin during playback')
    parser.add_argument('--plot-csv', type=Path, metavar='OUTPUT',
                        help='save one --history channel in the SDK plot CSV format')
    parser.add_argument('--log-type', action='append', default=[], metavar='NAME',
                        help='filter the selected log by event name or severity; repeat to include more')
    parser.add_argument('--errors-only', action='store_true', help='show calls with a negative signed return code')
    parser.add_argument('--handle', type=lambda value: int(value, 0), metavar='ID',
                        help='show calls with this typed NGS node reference')
    parser.add_argument('--resolve-handles', action='store_true',
                        help='resolve NGS node arguments against their recorded lifetimes in --call-log')
    parser.add_argument('--format-calls', action='store_true',
                        help='include the SDK call signature and return text in --call-log')
    parser.add_argument('--add-bookmark', type=bookmark_argument, action='append', default=[], metavar='SECONDS:NAME')
    parser.add_argument('--rename-bookmark', type=lambda value: bookmark_argument(value, index=True),
                        action='append', default=[], metavar='INDEX:NAME')
    parser.add_argument('--delete-bookmark', type=int, action='append', default=[], metavar='INDEX')
    parser.add_argument('--clear-bookmarks', action='store_true')
    navigation = parser.add_mutually_exclusive_group()
    navigation.add_argument('--bookmark-name', metavar='NAME', help='show bookmarks by exact name')
    navigation.add_argument('--bookmark-next', type=float, metavar='SECONDS', help='show the first later bookmark')
    navigation.add_argument('--bookmark-previous', type=float, metavar='SECONDS', help='show the last earlier bookmark')
    navigation.add_argument('--bookmark-step', choices=('previous', 'next'),
                            help='show the adjacent bookmark in the chronological list')
    parser.add_argument('--from-bookmark', type=int, metavar='INDEX',
                        help='bookmark index to step relative to, including equal-time bookmarks')
    parser.add_argument('--event-start', type=int, default=0, metavar='INDEX',
                        help='start the event listing at this zero-based index')
    parser.add_argument('--event-count', type=int, metavar='N', help='limit the number of listed events')
    parser.add_argument('--from-time', type=float, metavar='SECONDS',
                        help='list, step or start playback at this time after the first saved event')
    parser.add_argument('--stock-event-range', type=stock_event_range_argument, metavar='START:STOP',
                        help='list a closed range of elapsed seconds with the SDK .sulpha time-query behavior')
    parser.add_argument('--at-event', type=int, metavar='INDEX', help='show NGS state after this zero-based event')
    parser.add_argument('--at-time', type=float, metavar='SECONDS',
                        help='show NGS state or selected parameter histories through this capture time')
    parser.add_argument('--pcm-playback', action='store_true',
                        help='include the current buffer, byte position and named sample for each PCM voice')
    parser.add_argument('--hide-inactive', action='store_true', help='hide inactive voices and their children in --ngs')
    parser.add_argument('--hide-bypassed', action='store_true', help='hide bypassed modules and their children in --ngs')
    parser.add_argument('--hide-inactive-items', action='store_true',
                        help='apply the SDK Synth Explorer filter to inactive voices, bypassed modules and PCM sinks')
    parser.add_argument('--active-voices', action='store_true', help='include active-voice intervals in --ngs')
    parser.add_argument('--seconds', type=float, default=5)
    parser.add_argument('--wait-start', action='store_true', help='wait for Enter after connecting and setting filters')
    parser.add_argument('--progress', type=float, metavar='SECONDS', help='report elapsed time and events to stderr')
    parser.add_argument('--analysis-progress', type=float, metavar='SECONDS',
                        help='report input bytes read while opening or analyzing a capture')
    parser.add_argument('--output-log', type=Path, metavar='JSONL', help='save typed Sulpha tool output')
    parser.add_argument('--output-type', choices=OUTPUT_TYPES, action='append', default=[],
                        help='include this kind of tool output, repeat to select more')
    parser.add_argument('--record-datastore', action='store_true', help='write a native .sulpha archive after recording')
    parser.add_argument('--cache-dir', type=Path, metavar='DIRECTORY',
                        help='store the temporary raw capture in this directory')
    parser.add_argument('--interactive', action='store_true',
                        help='accept stop or bookmark NAME on stdin during recording')
    parser.add_argument('--live-channel', type=history_argument, action='append', default=[], metavar='NODE:PROPERTY',
                        help='include a live property value in progress updates; repeat for multiple values')
    parser.add_argument('--live-events', type=Path, metavar='JSONL',
                        help='write retained typed Sulpha events as they arrive during recording')
    parser.add_argument('--live-ngs', action='store_true', help='include the current NGS graph in progress updates')
    parser.add_argument('--live-pcm-sink', type=lambda value: int(value, 0), action='append', default=[],
                        help='include the latest signed 16-bit PCM packet levels for a sink in progress updates')
    parser.add_argument('--profiles-only', choices=('brief', 'detailed'), metavar='brief|detailed',
                        help='query native profiles with --record, then disconnect before starting producers')
    parser.add_argument('--no-negotiate', action='store_true', help='clear the negotiation flag in profile-only requests')
    parser.add_argument('--query-status', type=lambda value: int(value, 0), metavar='CODE',
                        help='probe native Status with this byte code and report whether the target replies')
    parser.add_argument('--command', type=history_argument, metavar='AGENT:ID',
                        help='send a registered agent command after a detailed profile-only handshake')
    parser.add_argument('--command-property', type=command_property, action='append', default=[], metavar='PROPERTY=VALUE',
                        help='set a command property by its numeric ID; binary values use hex')
    parser.add_argument('--retain-seconds', type=float, metavar='N',
                        help='retain the last N target-time seconds and the node state at the cut')
    parser.add_argument('--capture-range', type=interval_argument, metavar='START:STOP',
                        help='select elapsed target-time seconds from the first event, with --trim or --save-as')
    parser.add_argument('--pcm-range', type=interval_argument, metavar='START:STOP',
                        help='clip the selected audio by seconds on the chosen PCM clock')
    parser.add_argument('--pcm-selection', type=interval_argument, metavar='START:STOP',
                        help='apply SDK Save Selection event boundaries before exporting whole PCM packets')
    parser.add_argument('--pcm-clock', choices=('samples', 'capture'),
                        help='use contiguous samples or align packets and silence to capture time')
    parser.add_argument('--pcm-at', type=float, metavar='SECONDS',
                        help='query the peak meter at seconds from the first event; the --voice meter uses '
                             'stock analysis peaks for signed 16-bit captures')
    parser.add_argument('--agent', type=profile_selector, action='append', default=[],
                        help='select a whole agent by ticket or advertised name, repeat to select more')
    parser.add_argument('--event', type=filter_argument, action='append', default=[],
                        metavar='AGENT:EVENT[:PROPERTY,...]',
                        help='select events and properties by advertised names or numeric IDs; an empty '
                             'property suffix selects none, AGENT: leaves that producer stopped; repeat to select more')
    parser.add_argument('--schema-raw', type=Path,
                        help='raw .sul agent profiles for analysis, --write-sulpha or --save-as --capture-range')
    parser.add_argument('--pcm', metavar='AGENT:EVENT:PROPERTY',
                        help='write PCM bytes from this property to --wav, IDs accept hexadecimal')
    parser.add_argument('--sink', type=lambda value: int(value, 0), help='select an NGS PCM sink ID')
    parser.add_argument('--node', type=lambda value: int(value, 0), help='select the PCM bus node')
    parser.add_argument('--wav', type=Path)
    parser.add_argument('--rate', type=int)
    parser.add_argument('--channels', type=int)
    parser.add_argument('--sample-bytes', type=int, choices=(1, 2, 3, 4))
    args = parser.parse_args()
    if args.output_type and args.output_log is None:
        parser.error('--output-type requires --output-log')
    if args.output_log is None:
        return run(args, parser)
    output_path = args.output_log.resolve()
    paths = [value.resolve() for key, value in vars(args).items()
             if key != 'output_log' and isinstance(value, Path)]
    if output_path in paths:
        parser.error('--output-log must be separate from the capture and export paths')
    selected = set(args.output_type) or OUTPUT_TYPES.keys()
    operation = 'capture' if args.record else 'open'
    with args.output_log.open('x', encoding='utf-8') as stream:
        def message(kind, event, **fields):
            if kind in selected:
                row = dict(type=kind, type_id=OUTPUT_TYPES[kind], operation=operation, event=event,
                           path=str(args.input), **fields)
                print(json.dumps(row), file=stream, flush=True)

        message('info', 'started')
        try:
            run(args, parser)
        except KeyboardInterrupt:
            message('warning', 'cancelled')
            raise
        except COMMAND_ERRORS as error:
            message('error', 'failed', message=str(error))
            raise
        else:
            message('info', 'finished')


def run(args, parser):
    waveform = args.waveform_columns is not None
    audio_json = args.pcm_levels or args.bus_timing or waveform
    voice_meter = args.pcm_levels and args.voice is not None
    if waveform and args.waveform_columns <= 0:
        parser.error('--waveform-columns requires a positive count')
    if args.at_event is not None and (
            not (args.ngs or args.history or args.voice_timeline or args.node_references) or args.at_event < 0):
        parser.error('--at-event requires a saved graph, history, voice timeline or node-reference query and a nonnegative index')
    if args.voice is not None and (not (args.voice_timeline or voice_meter) or not 0 <= args.voice <= 0xffffffff):
        parser.error('--voice needs a 32-bit node ID and --voice-timeline or --pcm-levels')
    if voice_meter and (args.pcm_at is None or any(value is not None for value in (
            args.pcm, args.sink, args.node, args.rate, args.channels, args.sample_bytes))):
        parser.error('The voice meter requires --pcm-at and uses the registered Output sink and PCM format')
    if args.voice_timeline and args.wav is not None:
        parser.error('--voice-timeline and --wav select different outputs')
    if args.schema is not None and args.wav is not None:
        parser.error('--schema and --wav select different outputs')
    if args.at_time is not None and (not (args.ngs or args.history) or args.at_event is not None
                                    or not 0 <= args.at_time < 2**64 / 10_000_000):
        parser.error('--at-time requires --ngs or --history and a nonnegative duration instead of --at-event')
    node_filter = args.hide_inactive or args.hide_bypassed or args.hide_inactive_items
    if (args.pcm_playback or node_filter or args.active_voices) and not args.ngs:
        parser.error('--pcm-playback, --active-voices and node filters require --ngs')
    if args.plot_csv is not None and len(args.history or ()) != 1:
        parser.error('--plot-csv requires exactly one --history channel')
    if args.history and args.wav is not None:
        parser.error('--history and --wav select different outputs')
    if args.from_index is not None and not (args.step or args.play):
        parser.error('--from-index requires --step or --play')
    if args.step_kind is not None and args.step is None:
        parser.error('--step-kind requires --step')
    if args.step and args.from_index is None and args.from_time is None:
        parser.error('--step requires --from-index or --from-time')
    if args.from_index is not None and args.from_time is not None:
        parser.error('Choose --from-index or --from-time')
    if args.from_index is not None and args.from_index < -1:
        parser.error('--from-index must be -1 or a zero-based event index')
    if args.step_kind == 'current' and args.from_index == -1:
        parser.error('--step-kind current needs an event at the selected cursor')
    if args.play_control and not args.play:
        parser.error('--play-control requires --play')
    if (args.play or args.step) and args.wav is not None:
        parser.error('event navigation and --wav select different outputs')
    if args.ngs and args.wav is not None:
        parser.error('--ngs and --wav select different outputs')
    if args.event and args.record is None:
        parser.error('--event requires --record')
    if args.log_type and not (args.call_log or args.trace_log):
        parser.error('--log-type requires --call-log or --trace-log')
    if (args.errors_only or args.resolve_handles) and not args.call_log:
        parser.error('--errors-only and --resolve-handles require --call-log')
    if args.format_calls and not args.call_log:
        parser.error('--format-calls requires --call-log')
    if args.handle is not None and not (args.call_log or args.node_references):
        parser.error('--handle requires --call-log or --node-references')
    if args.handle is not None and not 0 < args.handle <= 0xffffffff:
        parser.error('--handle requires a nonzero 32-bit node reference')
    if (args.call_log or args.trace_log or args.node_references) and args.wav is not None:
        parser.error('a log query and --wav select different outputs')
    if (args.wait_start or args.progress is not None) and args.record is None:
        parser.error('--wait-start and --progress require --record')
    if args.analysis_progress is not None and (not math.isfinite(args.analysis_progress)
                                               or args.analysis_progress <= 0
                                               or (args.record and not args.record_datastore)):
        parser.error('--analysis-progress requires a positive interval, and --record needs --record-datastore')
    if ((args.record_datastore or args.interactive or args.live_channel or args.live_events
         or args.live_ngs or args.live_pcm_sink)
            and (args.record is None or args.profiles_only)):
        parser.error('Recording output and live analysis options require active recording')
    if any(not 0 <= sink <= 0xffffffff for sink in args.live_pcm_sink):
        parser.error('--live-pcm-sink requires a 32-bit sink ID')
    if args.live_events is not None and args.live_events.resolve() == args.input.resolve():
        parser.error('--live-events must write a separate file from the capture')
    if args.cache_dir is not None and args.record is None:
        parser.error('--cache-dir requires --record')
    if args.profiles_only and (args.record is None or args.event or args.retain_seconds is not None
                              or args.wait_start or args.progress is not None):
        parser.error('--profiles-only requires --record and standalone profile collection')
    if (args.no_negotiate or args.query_status is not None) and not args.profiles_only:
        parser.error('--no-negotiate and --query-status require --profiles-only')
    if args.query_status is not None and not 0 <= args.query_status <= 255:
        parser.error('--query-status expects a byte code')
    if args.command is not None and (args.profiles_only != 'detailed' or args.command[0] > 255):
        parser.error('--command requires --profiles-only detailed and byte IDs')
    if args.command_property and args.command is None:
        parser.error('--command-property requires --command')
    if args.capture_range is not None and (not (args.trim or args.save_as) or args.retain_seconds is not None):
        parser.error('--capture-range requires --trim or --save-as and selects its own time interval')
    if args.pcm_range is not None and not (args.wav or args.pcm_levels or args.pcm_raw or waveform):
        parser.error('--pcm-range requires --wav, --pcm-raw, --pcm-levels or --waveform-columns')
    if args.pcm_selection is not None and (args.pcm_raw is None or args.pcm_range is not None or args.pcm_clock == 'capture'):
        parser.error('--pcm-selection requires --pcm-raw with whole captured packets')
    if args.pcm_clock is not None and not (args.wav or args.pcm_raw or audio_json):
        parser.error('--pcm-clock requires a PCM export or query')
    if args.pcm_at is not None and (not args.pcm_levels or args.pcm_range is not None or args.pcm_clock == 'samples'
                                    or not math.isfinite(args.pcm_at) or args.pcm_at < 0):
        parser.error('--pcm-at requires --pcm-levels and a nonnegative time on the capture clock')
    if (args.add_bookmark or args.rename_bookmark or args.delete_bookmark or args.clear_bookmarks) and args.save_as is None:
        parser.error('bookmark edits require --save-as')
    if args.capture_range is not None and args.save_as and (
            args.add_bookmark or args.rename_bookmark or args.delete_bookmark or args.clear_bookmarks):
        parser.error('Save the selection before editing its bookmarks')
    if (args.bookmark_step is None) != (args.from_bookmark is None) or (args.from_bookmark is not None
                                                                      and args.from_bookmark < 0):
        parser.error('--bookmark-step requires a nonnegative --from-bookmark index')
    if any(value is not None for value in (args.bookmark_name, args.bookmark_next,
                                           args.bookmark_previous, args.bookmark_step)):
        if not args.bookmarks:
            parser.error('bookmark navigation requires --bookmarks')
        if any(value is not None and not abs(value) < 2**62 / 10_000_000
               for value in (args.bookmark_next, args.bookmark_previous)):
            parser.error('bookmark navigation time exceeds the supported capture clock')
    if args.event_start < 0 or (args.event_count is not None and args.event_count < 0):
        parser.error('event index and count must be nonnegative')
    if args.from_time is not None and (args.event_start or not 0 <= args.from_time < 2**62 / 10_000_000):
        parser.error('--from-time requires a nonnegative time instead of --event-start')
    if args.stock_event_range is not None and (args.event_start or args.event_count is not None
                                               or args.from_time is not None):
        parser.error('--stock-event-range selects its own listing bounds')
    listing_bounds = args.stock_event_range is not None or args.event_start or args.event_count is not None or (
        args.from_time is not None and not (args.step or args.play))
    if listing_bounds and (
            args.record or args.ngs or args.write_sulpha or args.trim or args.csv or args.save_as or args.bookmarks
            or args.call_log or args.trace_log or args.node_references or args.history or args.play or args.step or args.wav
            or audio_json or args.pcm_raw or args.voice_timeline or args.schema is not None):
        parser.error('--event-start, --from-time, --event-count and --stock-event-range apply to the JSON event listing')
    retention = None
    if args.retain_seconds is not None:
        if args.record is None and args.trim is None:
            parser.error('--retain-seconds requires --record or --trim')
        if not math.isfinite(args.retain_seconds) or not 1e-9 <= args.retain_seconds < 2**64 / 1e9:
            parser.error('Invalid Sulpha retention duration')
        retention = round(args.retain_seconds * 1e9)
    if args.record is not None:
        if not math.isfinite(args.seconds) or args.seconds <= 0:
            parser.error('Invalid Sulpha recording duration')
        if args.progress is not None and (not math.isfinite(args.progress) or args.progress <= 0):
            parser.error('Sulpha progress interval must be positive and finite')
        if args.input.exists():
            parser.error(f'Capture already exists at {args.input}')
        cache_dir = args.cache_dir if args.cache_dir is not None else args.input.parent
        with Pipe(args.record, PROTOCOL) as pipe, NamedTemporaryFile(dir=cache_dir, prefix='.sulpha-') as output, \
                (args.live_events.open('x', encoding='utf-8') if args.live_events else nullcontext()) as live_events:
            writer = SulphaWindow(output, retention) if retention is not None else output
            server = SulphaServer(pipe, writer, live_events, live_ngs=args.live_ngs,
                                  live_pcm_sinks=args.live_pcm_sink)
            if args.profiles_only:
                result = server.profiles_only(args.agent, detailed=args.profiles_only == 'detailed',
                                              negotiate=not args.no_negotiate, query_status=args.query_status,
                                              run_command=args.command, assignments=args.command_property)
            else:
                control = sys.stdin if args.interactive else None
                if control is not None:
                    print('Type stop or bookmark NAME and press Enter.', file=sys.stderr, flush=True)
                monitoring = args.live_channel or args.live_ngs or args.live_pcm_sink
                progress = 0.1 if monitoring and args.progress is None else args.progress
                agents = server.record(args.seconds, args.agent, args.event, wait_start=args.wait_start,
                                       progress=progress, control=control, live_channels=args.live_channel,
                                       save_bookmarks=args.record_datastore, signal_stop=True)
                result = dict(agents=agents, **server.live_analysis())
            starting_snapshot = writer.finish(snapshot=args.record_datastore) if retention is not None else None
            output.flush()
            if args.record_datastore:
                from sulpha_datastore import write_datastore

                output.seek(0)
                with (analysis_input(output, args.analysis_progress) as raw_capture,
                      NamedTemporaryFile(dir=args.input.parent, prefix='.sulpha-') as archive):
                    result['archived_events'] = write_datastore(raw_capture, archive, user_bookmarks=server.user_bookmarks,
                                                               starting_snapshot=starting_snapshot)
                    publish_capture(archive, args.input)
            else:
                publish_capture(output, args.input)
        print(json.dumps(result, default=json_bytes))
        return
    if args.trim is not None:
        if (retention is None and args.capture_range is None) or args.wav is not None or args.schema_raw is not None:
            parser.error('--trim requires --retain-seconds or --capture-range and a saved capture')
        with (args.input.open('rb') as raw_capture, analysis_input(raw_capture, args.analysis_progress) as stream,
              NamedTemporaryFile(dir=args.trim.parent, prefix='.sulpha-') as output):
            if stream.read(4) != b'SULP':
                from sulpha_datastore import select_datastore

                stream.seek(0)
                select_datastore(stream, output, args.capture_range, retention)
                output.flush()
                os.link(output.name, args.trim)
                return
            stream.seek(0)
            interval = None if args.capture_range is None else capture_interval(stream, args.capture_range)
            duration = retention if interval is None else interval[1] - interval[0]
            if not duration:
                parser.error('The selected time interval is shorter than one target tick')
            writer = SulphaWindow(output, duration, interval=interval)
            writer.write(stream.read(FILE.size))
            for _, _, packet, _ in packets(stream):
                writer.write(packet)
            writer.finish()
            output.flush()
            os.link(output.name, args.trim)
        return
    if args.save_as is not None:
        from sulpha_datastore import save_datastore, save_selection

        if args.wav is not None:
            parser.error('--save-as writes a .sulpha datastore')
        if args.schema_raw is not None and args.capture_range is None:
            parser.error('--schema-raw with --save-as requires --capture-range on a raw .sul capture')
        with (args.input.open('rb') as raw_capture, analysis_input(raw_capture, args.analysis_progress) as stream,
              (args.schema_raw.open('rb') if args.schema_raw is not None else nullcontext()) as schema,
              NamedTemporaryFile(dir=args.save_as.parent, prefix='.sulpha-') as output):
            if args.capture_range is not None:
                save_selection(stream, output, args.capture_range, schema_raw=schema)
            else:
                save_datastore(stream, output, additions=args.add_bookmark, renames=args.rename_bookmark,
                               deletions=args.delete_bookmark, clear=args.clear_bookmarks)
            output.flush()
            os.link(output.name, args.save_as)
        return
    if (audio_json or args.pcm_raw) and args.wav is not None:
        parser.error('Choose only one audio output')
    if bool(args.pcm or args.sink is not None or voice_meter) != bool(args.wav or args.pcm_raw or audio_json):
        parser.error('Audio output requires --pcm, --sink or --voice with --pcm-levels')
    if args.write_sulpha is not None:
        if args.wav is not None:
            parser.error('--write-sulpha reads a raw .sul capture and writes one datastore')
        from sulpha_datastore import write_datastore

        with (args.input.open('rb') as raw_capture, analysis_input(raw_capture, args.analysis_progress) as stream,
              (args.schema_raw.open('rb') if args.schema_raw is not None else nullcontext()) as schema,
              NamedTemporaryFile(dir=args.write_sulpha.parent, prefix='.sulpha-') as output):
            count = write_datastore(stream, output, schema_raw=schema)
            output.flush()
            os.link(output.name, args.write_sulpha)
        print(f'{args.write_sulpha}  {count} events')
        return
    if args.rate is not None and args.rate <= 0 or args.channels is not None and not 1 <= args.channels <= 32:
        parser.error('Invalid WAV rate or channel count')
    with args.input.open('rb') as raw_capture, analysis_input(raw_capture, args.analysis_progress) as stream:
        magic = stream.read(4)
        stream.seek(0)
        raw = magic == b'SULP'
        if raw and args.stock_event_range is not None:
            parser.error('--stock-event-range requires a saved .sulpha datastore')
        profiles, fallback_profiles = {}, {}
        if args.schema_raw:
            with args.schema_raw.open('rb') as companion:
                if raw and args.pcm_selection is None:
                    fallback_profiles = raw_schema_fallback(stream, companion)
                else:
                    profiles = {item['agent_id']: item for item in capture(companion) if item['kind'] == 'profile'}
        include_snapshot = bool(args.ngs or args.history or args.sink is not None or args.resolve_handles or args.node_references
                                or args.voice_timeline or voice_meter)
        cursor_step = args.step and (args.from_time is not None or args.step_kind == 'current')
        playback_start = max(args.from_index or 0, 0) if args.play else 0

        def records():
            if raw:
                return capture(stream, fallback_profiles=fallback_profiles, emit_fallback_profiles=True)
            return datastore(stream, profiles, first=playback_start if args.play else args.event_start,
                             limit=args.event_count, since=None if args.step else args.from_time,
                             include_snapshot=include_snapshot, timeline_only=bool(cursor_step),
                             stock_range=args.stock_event_range)

        events = records()
        if args.schema is not None:
            from sulpha_query import query_schema

            print(json.dumps(query_schema(events, args.schema), default=json_bytes, indent=2))
            return
        if args.voice_timeline:
            from sulpha_query import voice_timeline

            print(json.dumps(voice_timeline(events, args.voice, args.at_event), indent=2))
            return
        if args.step:
            from sulpha_query import indexed_events, step_cursor_index, step_event

            if cursor_step:
                index = step_cursor_index(events, args.step, args.step_kind, start_index=args.from_index,
                                          seconds=args.from_time)
                row = None
                if index is not None:
                    stream.seek(0)
                    selected = records() if raw else datastore(stream, profiles, first=index, limit=1)
                    row = next((event for event in indexed_events(selected) if event['event_index'] == index), None)
            else:
                row = step_event(events, args.from_index, args.step, args.step_kind)
            print(json.dumps(row, default=json_bytes, indent=2))
            return
        if args.play:
            from sulpha_query import PlaybackControl, play_events

            interactive = sys.stdin.isatty()
            control = PlaybackControl(sys.stdin) if interactive or args.play_control else None
            if interactive:
                print('Type pause, resume or quit and press Enter.', file=sys.stderr, flush=True)
            start_ticks = None
            if not raw and args.from_time is not None:
                from sulpha_export import dotnet_ticks

                header = datastore_header(stream)
                start_ticks = dotnet_ticks(header['FirstEventTime']) + round(args.from_time * 10_000_000)
                stream.seek(0)
            play_events(events, lambda row: print(json.dumps(row, default=json_bytes), flush=True), control,
                        start_index=playback_start, start_seconds=args.from_time if raw else None,
                        start_ticks=start_ticks)
            return
        if args.history:
            from sulpha_query import property_history, write_plot_csv

            history = property_history(events, args.history, args.at_event, at_seconds=args.at_time)
            if args.plot_csv is None:
                print(json.dumps(history, default=json_bytes, indent=2))
                return
            with NamedTemporaryFile(mode='w', encoding='utf-8', newline='', dir=args.plot_csv.parent,
                                    prefix='.sulpha-') as output:
                write_plot_csv(history[0], output)
                output.flush()
                os.link(output.name, args.plot_csv)
            return
        if args.call_log or args.trace_log:
            from sulpha_query import NGS_CALL_AGENT, TRACE_AGENT, event_log

            agent_guid = NGS_CALL_AGENT if args.call_log else TRACE_AGENT
            log = event_log(events, agent_guid, set(args.log_type), errors_only=args.errors_only,
                            handle=args.handle, resolve_handles=args.resolve_handles, format_calls=args.format_calls)
            print(json.dumps(log, default=json_bytes, indent=2))
            return
        if args.node_references:
            from sulpha_query import trace_node_references

            print(json.dumps(trace_node_references(events, args.handle, args.at_event), default=json_bytes, indent=2))
            return
        if args.bookmarks:
            if args.wav is not None:
                parser.error('--bookmarks and --wav select different outputs')
            saved = [] if raw else list(datastore_bookmarks(stream, datastore_header(stream)))
            stream.seek(0)
            bookmarks = list(bookmark_rows(events, saved))
            if args.bookmark_name is not None:
                bookmarks = [mark for mark in bookmarks if mark['name'] == args.bookmark_name]
            elif args.bookmark_next is not None:
                selection_ticks = round(args.bookmark_next * 10_000_000)
                bookmarks = [mark for mark in bookmarks if mark['elapsed_ticks'] > selection_ticks][:1]
            elif args.bookmark_previous is not None:
                selection_ticks = round(args.bookmark_previous * 10_000_000)
                bookmarks = [mark for mark in bookmarks if mark['elapsed_ticks'] < selection_ticks][-1:]
            elif args.bookmark_step:
                if args.from_bookmark >= len(bookmarks):
                    raise ValueError('The requested bookmark index is outside the capture')
                adjacent = args.from_bookmark + (1 if args.bookmark_step == 'next' else -1)
                bookmarks = bookmarks[adjacent:adjacent + 1] if adjacent >= 0 else []
            print(json.dumps(bookmarks, indent=2))
            return
        if args.csv is not None:
            from sulpha_export import write_csv

            if args.wav is not None:
                parser.error('--csv and --wav select different outputs')
            with NamedTemporaryFile(mode='w', encoding='utf-8', newline='', dir=args.csv.parent,
                                    prefix='.sulpha-') as output:
                write_csv(events, output)
                output.flush()
                os.link(output.name, args.csv)
            return
        if args.ngs:
            from sulpha_query import active_voice_intervals, pcm_playback, visible_nodes

            graph = ngs_graph(events, args.at_event, at_seconds=args.at_time)
            if args.pcm_playback:
                graph['pcm_playback'] = list(pcm_playback(graph['nodes']))
            if args.active_voices:
                graph['active_voice_intervals'] = active_voice_intervals(graph['voice_transitions'])
            if node_filter:
                graph['nodes'] = visible_nodes(graph['nodes'], args.hide_inactive, args.hide_bypassed,
                                               args.hide_inactive_items)
            print(json.dumps(graph, default=json_bytes, indent=2))
            return
        if args.wav is None and not (audio_json or args.pcm_raw):
            event_index = 0 if raw else args.event_start
            printed_events = 0
            origin = None
            for item in events:
                if item['kind'] == 'event':
                    item.setdefault('event_index', event_index)
                    event_index += 1
                    if raw and item['event_index'] < args.event_start:
                        continue
                    if raw and args.from_time is not None:
                        stamp = (item['timestamp'] + 50) // 100
                        if origin is None:
                            origin = stamp
                        if stamp - origin < round(args.from_time * 10_000_000):
                            continue
                    if raw and args.event_count is not None and printed_events >= args.event_count:
                        break
                    printed_events += 1
                print(json.dumps(item, default=json_bytes))
            return
        selection = tuple(int(value, 0) for value in args.pcm.split(':')) if args.pcm else None
        if selection is not None and len(selection) != 3:
            raise ValueError('--pcm must be AGENT:EVENT:PROPERTY')
        from sulpha_audio import SIGNED_16, Timeline, collect_pcm

        voice = None
        analysis_duration_ticks = None
        sink, node = args.sink, args.node
        if voice_meter:
            voice, audio_start, analysis_duration_ticks = ngs_voice_output(events, args.voice, args.pcm_at)
            # Stock AudioEventsProcessor dispatches packets by sink ID.
            sink = voice['sink']
            stream.seek(0)
            events = records()
        if args.pcm_selection is not None:
            from sulpha_datastore import save_selection

            with TemporaryFile() as subset:
                save_selection(stream, subset, args.pcm_selection)
                subset.seek(0)
                origin, registered, packets = collect_pcm(datastore(subset, profiles, include_snapshot=True),
                                                          sink, node, selection)
        else:
            origin, registered, packets = collect_pcm(events, sink, node, selection)
        if voice_meter and (origin is None or registered is None):
            raise ValueError('The voice Output sink has no captured PCM format or clock')
        if not packets and args.pcm_selection is not None:
            save_pcm_raw(args.pcm_raw, ())
            return
        if not packets and not voice_meter:
            raise ValueError('The selected property has no PCM data')
        clock = args.pcm_clock or ('capture' if args.bus_timing or waveform or args.pcm_at is not None else 'samples')
        if args.pcm_raw is not None and args.pcm_range is None and clock == 'samples':
            save_pcm_raw(args.pcm_raw, (packet.data for packet in packets))
            return
        channels, rate, width = 2, 48000, 2
        if registered:
            channels, rate, fmt = registered
            if voice_meter and fmt != SIGNED_16:
                raise ValueError('The voice meter requires a signed 16-bit Output PCM sink')
            if fmt != SIGNED_16 and args.sample_bytes is None:
                raise ValueError('Unknown PCM format. Supply --sample-bytes for signed integer PCM.')
        channels, rate, width = args.channels or channels, args.rate or rate, args.sample_bytes or width
        if not 1 <= channels <= 32 or rate <= 0:
            raise ValueError('Invalid PCM rate or channel count')
        timeline = Timeline(packets, audio_start if voice_meter else origin, rate, channels, width, clock)
        if args.pcm_at is not None:
            if width != 2:
                raise ValueError('Sulpha waveform levels require signed 16-bit PCM')
            window = dict(rate=rate, channels=channels, clock=clock, origin_ticks=timeline.origin,
                          level=timeline.level(args.pcm_at, channels, cursor_origin=origin,
                                               analysis_duration_ticks=analysis_duration_ticks))
            if voice is not None:
                window['capture_origin_ticks'] = origin
                window['voice'] = voice
            print(json.dumps(window))
            return
        if args.bus_timing:
            print(json.dumps(dict(clock=clock, origin_ticks=origin, rate=rate, channels=channels,
                                  frames=timeline.frames, dropped_event_indices=timeline.dropped,
                                  packets=list(timeline.timing())), indent=2))
            return
        if waveform:
            if width != 2:
                raise ValueError('Sulpha waveform envelopes require signed 16-bit PCM')
            print(json.dumps(dict(clock=clock, origin_ticks=origin, rate=rate, channels=channels,
                                  columns=list(timeline.waveform(args.waveform_columns, channels, args.pcm_range)))))
            return
        start, end = 0, timeline.frames
        if args.pcm_range is not None:
            start, end = (math.ceil(seconds * rate) for seconds in args.pcm_range)
        if start >= end or end > timeline.frames:
            raise ValueError('PCM range selects no complete frames or exceeds the exported stream')
        if args.pcm_levels:
            from sulpha_query import waveform_windows

            if width != 2:
                raise ValueError('Sulpha waveform levels require signed 16-bit PCM')
            window = dict(rate=rate, channels=channels, clock=clock, origin_ticks=origin)
            samples = b''.join(timeline.chunks(start, end))
            window['windows'] = list(waveform_windows(samples, rate, channels, start))
            print(json.dumps(window))
            return
        if args.pcm_raw is not None:
            save_pcm_raw(args.pcm_raw, timeline.chunks(start, end))
            return
        if (end - start) * timeline.frame_size > 0xffffffff - 36:
            raise ValueError('Selected PCM range exceeds the RIFF/WAV size limit')
        with NamedTemporaryFile(dir=args.wav.parent, prefix='.sulpha-wav-') as wav_file:
            with wave.open(wav_file, 'wb') as audio:
                audio.setparams((channels, width, rate, end - start, 'NONE', 'not compressed'))
                for chunk in timeline.chunks(start, end):
                    audio.writeframesraw(chunk)
            publish_capture(wav_file, args.wav)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except COMMAND_ERRORS as error:
        sys.exit(f'sulpha: {error}')
