"""Query Sulpha events through their typed agent and property profiles."""
from array import array
from bisect import bisect_left, bisect_right
import math
import os
from select import select
import struct
import sys
import time

from sulpha_export import csv_property, dotnet_ticks


NGS_CALL_AGENT = 'a198299a-c012-491d-bfcc-8c7fb026af45'
TRACE_AGENT = '79ea2a0a-147c-494a-bd67-11cb53db0eb7'
UNSIGNED_DEFAULTS = {1: 127, 2: 32767, 3: 2147483647, 141: 2147483647}


def event_ticks(event):
    return dotnet_ticks(event['dotnet_time']) if 'dotnet_time' in event else (event['timestamp'] + 50) // 100


def string_table_for(agent, prop):
    tag, separator, table_id = prop.get('format', '').partition(':')
    if tag == 'STRING_TABLE' and separator and table_id.isdecimal():
        return agent.get('string_tables', {}).get(int(table_id))
    return None


def query_schema(records, selector):
    from sulpha import profile_id, profile_selector

    profiles = {row['agent_id']: row for row in records if row['kind'] == 'profile'}
    if not selector:
        return list(profiles.values())
    try:
        selectors = [profile_selector(part) for part in selector.split(':')]
        if not 1 <= len(selectors) <= 3:
            raise ValueError
    except ValueError:
        raise ValueError('Expected AGENT[:EVENT[:PROPERTY]] with byte IDs or profile names') from None
    try:
        agent_id = profile_id(profiles, selectors[0], 'agent')
        agent = profiles[agent_id]
        if len(selectors) == 1:
            return agent
        event_id = profile_id(agent['events'], selectors[1], f'event in agent {agent_id}')
        event = agent['events'][event_id]
        context = dict(agent_id=agent_id, agent=agent['name'], event_id=event_id, event=event['name'])
        if len(selectors) == 2:
            return dict(context, schema=event)
        prop_id = profile_id(event['properties'], selectors[2], f'property in {agent_id}:{event_id}')
        prop = event['properties'][prop_id]
    except KeyError:
        raise ValueError(f'No captured Sulpha profile for {selector}') from None
    result = dict(context, property_id=prop_id, schema=prop)
    bounds = analysis_schema_bounds(prop)
    if bounds is not None:
        result['analysis_bounds'] = bounds
    table = string_table_for(agent, prop)
    if table is not None:
        result['string_table'] = table
    return result


def indexed_events(records):
    for index, event in enumerate(row for row in records if row['kind'] == 'event'):
        yield dict(event, event_index=event.get('event_index', index))


def step_event(records, start, direction, kind=None):
    previous = None
    for event in indexed_events(records):
        index = event['event_index']
        if direction == 'previous' and index >= start:
            return previous
        if kind is not None and (event['agent_id'], event['event_id']) != kind:
            continue
        if direction == 'next' and index > start:
            return event
        previous = event
    return previous if direction == 'previous' else None


def step_cursor_index(records, direction, kind=None, *, start_index=None, seconds=None):
    """Pick an event using the stock time cursor and optional current profile."""
    times = array('Q')
    profiles = array('H')
    for row in records:
        if row['kind'] == 'event':
            stamp = event_ticks(row)
            if seconds is not None and times and stamp < times[-1]:
                raise ValueError('Time-cursor stepping requires chronological events')
            times.append(stamp)
            profiles.append(row['agent_id'] << 8 | row['event_id'])
    if not times:
        return None
    if seconds is not None:
        # AnalysisDocument clamps its cursor using DataStore.FetchStartTime.
        begin, end = times[min(1, len(times) - 1)], times[-1]
        cursor = min(max(times[0] + round(seconds * 10_000_000), begin), end)
        if cursor == (begin if direction == 'previous' else end):
            return None
        # CaptureClient.FastSearch selects the first occurrence of the greatest
        # timestamp at or before the cursor, including equal-time groups.
        prior = times[max(0, bisect_right(times, cursor) - 1)]
        start_index = bisect_left(times, prior)
    if start_index is None or not 0 <= start_index < len(times):
        return None
    if kind == 'current':
        wanted = profiles[start_index]
        # The stock backwards-by-type loop stops before row zero.
        first = 1
    else:
        wanted = None if kind is None else kind[0] << 8 | kind[1]
        first = 0
    indices = (range(start_index - 1, first - 1, -1) if direction == 'previous'
               else range(start_index + 1, len(times)))
    return next((index for index in indices if wanted is None or profiles[index] == wanted), None)


class PlaybackControl:
    """Read line commands without hiding buffered commands from select()."""

    def __init__(self, stream):
        self.fd = stream.fileno()
        self.buffer = bytearray()
        self.eof = False

    def _poll_windows(self, wait):
        import ctypes
        import msvcrt

        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        peek = kernel32.PeekNamedPipe
        peek.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong,
                         ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p]
        peek.restype = ctypes.c_int
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(self.fd))
        avail = ctypes.c_ulong(0)
        deadline = None if wait is None else time.monotonic() + wait
        while True:
            if not peek(handle, None, 0, None, ctypes.byref(avail), None):
                return True
            if avail.value > 0:
                return True
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                time.sleep(min(0.005, remaining))
            else:
                time.sleep(0.005)

    def __call__(self, timeout):
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            line, delimiter, rest = self.buffer.partition(b'\n')
            if delimiter or self.eof:
                self.buffer = rest
                command = line.decode('ascii', errors='replace').strip().lower()
                return command or ('ignore' if delimiter else '')
            if len(self.buffer) > 4096:
                raise ValueError('Playback control line exceeds 4096 bytes')
            wait = None if deadline is None else max(0, deadline - time.monotonic())
            if os.name == 'nt':
                if not self._poll_windows(wait):
                    return None
                chunk = os.read(self.fd, 4096)
            else:
                if not select([self.fd], [], [], wait)[0]:
                    return None
                chunk = os.read(self.fd, 4096)
            self.eof = not chunk
            self.buffer.extend(chunk)


def play_events(records, emit, control=None, *, start_index=0, start_seconds=None, start_ticks=None):
    started = origin = None
    for event in indexed_events(records):
        ticks = event_ticks(event)
        if start_seconds is not None and start_ticks is None:
            start_ticks = ticks + round(start_seconds * 10_000_000)
        if event['event_index'] < start_index or (start_ticks is not None and ticks < start_ticks):
            continue
        if origin is None:
            origin = ticks if start_ticks is None else start_ticks
            started = time.monotonic()
        while True:
            wait = max(0, started + (ticks - origin) / 10_000_000 - time.monotonic())
            if control is None:
                if wait:
                    time.sleep(wait)
                break
            action = control(wait)
            if action is None:
                break
            if action == '':
                control = None
            elif action == 'pause':
                paused_at = time.monotonic()
                while True:
                    action = control(None)
                    if action in ('quit', ''):
                        return
                    if action == 'resume':
                        started += time.monotonic() - paused_at
                        break
            elif action == 'quit':
                return
        emit(event)


def update_reference_nodes(nodes, closed, event, index, *, include_generic=False):
    from sulpha import ngs_apply_node

    identifier = event.get('node')
    original = nodes.get(identifier)
    ngs_apply_node(nodes, event, index if event['kind'] == 'event' else -1, include_generic=include_generic)
    if original is not None and identifier not in nodes:
        closed[identifier] = dict(node_reference(original), destroyed_event=index)


def property_references(values, properties, nodes, closed):
    for identifier, value in values.items():
        prop = properties.get(identifier, {})
        if prop.get('type') != 141:
            continue
        if value in nodes:
            target = dict(node_reference(nodes[value]), alive=True)
        elif value in closed:
            target = dict(closed[value], alive=False)
        else:
            target = None
        yield dict(property_id=identifier, property=prop['name'], node=value, object=target)


def trace_node_references(records, handle=None, at_event=None):
    from sulpha import ngs_events

    profiles, nodes, closed, matches = {}, {}, {}, []
    index = -1
    for event, index in ngs_events(records, profiles=profiles):
        if at_event is not None and index > at_event:
            break
        update_reference_nodes(nodes, closed, event, index, include_generic=True)
        if event['kind'] != 'event':
            continue
        schema = event_property_profiles(profiles, event)
        values = {prop['id']: prop['value'] for prop in event['properties']}
        refs = [ref for ref in property_references(values, schema, nodes, closed)
                if handle is None or handle == ref['node']]
        if refs:
            matches.append(dict(event_index=index, timestamp=event['timestamp'], agent=event['agent'],
                                event=event['event'], references=refs))
    if at_event is not None and index < at_event:
        raise ValueError('The selected event is outside the Sulpha capture')
    return dict(event_count=len(matches), events=matches)


def format_call_value(agent, prop, value):
    if value is None:
        return None
    if table := string_table_for(agent, prop):
        if not table['flags'] and value in table['entries']:
            return table['entries'][value]
    display = prop.get('format')
    if display == '0x{0:x8}' and isinstance(value, int):
        return f'0x{value & 0xffffffff:08x}'
    if display == '0':
        return display
    return csv_property(value, prop['type'])


def event_log(records, agent_guid, kinds, *, errors_only=False, handle=None, resolve_handles=False, format_calls=False):
    profiles = {}
    matches = []
    nodes, closed = {}, {}
    index = 0
    for event in records:
        if event['kind'] == 'profile':
            profiles[event['agent_id']] = event
            continue
        if event['kind'] not in ('event', 'snapshot'):
            continue
        if resolve_handles:
            update_reference_nodes(nodes, closed, event, index)
        if event['kind'] != 'event':
            continue
        position = index
        index += 1
        agent = profiles.get(event['agent_id'], {})
        if agent.get('guid') != agent_guid or (kinds and event['event'] not in kinds):
            continue
        definition = agent['events'].get(event['event_id'])
        if definition is None:
            continue
        properties = definition['properties']
        values = {item['id']: item['value'] for item in event['properties']}
        if errors_only and (properties.get(1, {}).get('type') != 131 or not values.get(1, 0) < 0):
            continue
        handles = [value for identifier, value in values.items() if properties.get(identifier, {}).get('type') == 141]
        if handle is not None and handle not in handles:
            continue
        row = dict(event, event_index=position)
        if agent_guid == NGS_CALL_AGENT:
            row['handles'] = handles
            if 1 in values and properties.get(1, {}).get('type') == 131:
                table = string_table_for(agent, properties[1])
                if table is not None and not table['flags']:
                    row['return_label'] = table['entries'].get(values[1], str(values[1]))
            if format_calls:
                arguments = [format_call_value(agent, prop, values.get(identifier)) or ''
                             for identifier, prop in properties.items() if identifier != 1]
                row['call_text'] = f"{event['event']}({', '.join(arguments)})"
                row['return_text'] = format_call_value(agent, properties[1], values.get(1)) if 1 in properties else None
            if resolve_handles:
                row['references'] = list(property_references(values, properties, nodes, closed))
        else:
            row.update(severity=event['event'], **{
                key.lower(): values.get(identifier)
                for identifier, prop in properties.items() if (key := prop['name']) in ('File', 'Line', 'Component', 'Message')
            })
        matches.append(row)
    return dict(event_count=len(matches), events=matches)


def event_property_profiles(profiles, record):
    agent = profiles.get(record.get('agent_id'), {})
    return agent.get('events', {}).get(record.get('event_id'), {}).get('properties', {})


def analysis_property_default(profile):
    """Resolve the scalar default used to initialize a stock TraceNode channel."""
    from sulpha import INT_WIDTHS

    kind, value = profile.get('type'), profile.get('default')
    if kind == 142:
        return value if value is not None else ''
    if kind in (7, 8):
        try:
            value = float(value) if value not in (None, '') else 0.0
            return struct.unpack('<f', struct.pack('<f', value))[0] if kind == 7 else value
        except (TypeError, ValueError, OverflowError):
            return 0.0
    if kind not in INT_WIDTHS or kind == 255:
        # The SDK initializes an absent DateTime using the host's current time.
        return None
    if value in (None, ''):
        return UNSIGNED_DEFAULTS.get(kind, 0)
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return 0
    signed = 129 <= kind <= 132
    bits = INT_WIDTHS[kind] - signed
    return parsed if (-1 << bits if signed else 0) <= parsed < 1 << bits else 0


def analysis_schema_bounds(profile):
    """Report numeric bounds from the stock PropertyProfileAdapter."""
    from sulpha import INT_WIDTHS

    kind = profile.get('type')
    if kind in (7, 8):
        maximum = struct.unpack('<f', b'\xff\xff\x7f\x7f')[0] if kind == 7 else sys.float_info.max
        minimum = -maximum
    elif kind in INT_WIDTHS and kind != 255:
        signed = 129 <= kind <= 132
        limit = 1 << (INT_WIDTHS[kind] - signed)
        minimum = -limit if signed else 0
        maximum = limit - 1
    else:
        return None
    low, high = profile.get('minimum'), profile.get('maximum')
    if low not in (None, ''):
        minimum = analysis_property_default(dict(profile, default=low))
    # The Int32 adapter uses the Min-presence check for both limits.
    if kind == 131 and low not in (None, '') and high in (None, ''):
        maximum = 0
    elif high not in (None, '') and (kind != 131 or low not in (None, '')):
        maximum = analysis_property_default(dict(profile, default=high))
    return dict(minimum=minimum, maximum=maximum, default=analysis_property_default(profile))


def property_history(records, selectors, at_event=None, *, at_seconds=None):
    from sulpha import ngs_events

    selectors = dict.fromkeys(selectors)
    histories = {}
    for node, identifier in selectors:
        histories.setdefault(node, {})[identifier] = []
    selected = {}
    destroyed = set()
    profiles = {}
    index = -1

    def append(points, index, ticks, name, value):
        if points:
            previous = points[-1]['value']
            if previous == value or (isinstance(previous, float) and isinstance(value, float)
                                     and math.isnan(previous) and math.isnan(value)):
                return
        points.append(dict(event_index=index, dotnet_ticks=ticks, name=name, value=value))

    for row, index in ngs_events(records, at_seconds, profiles=profiles):
        if at_event is not None and index > at_event:
            break
        node = row.get('node')
        channels = histories.get(node)
        if channels is None:
            continue
        ticks = event_ticks(row)
        if row.get('node_action') == 'destroy' or row.get('node_state') == 1:
            if node in selected:
                destroyed.add(node)
                for points in channels.values():
                    if points and points[0]['name'] == 'ActiveState':
                        append(points, index, ticks, 'ActiveState', 0)
            continue
        identity = row.get('agent_id'), row.get('event_id')
        first = node not in selected
        if first:
            selected[node] = identity
        elif selected[node] != identity:
            continue
        props = {prop['id']: prop for prop in row.get('properties', ())}
        schema = event_property_profiles(profiles, row)
        if row['kind'] == 'snapshot':
            ticks = row.get('creation_ticks', ticks)
        for identifier, points in channels.items():
            prop = props.get(identifier)
            if prop is not None and prop['value'] is not None:
                append(points, index, ticks, prop['name'], prop['value'])
            elif first and identifier in schema:
                prop = schema[identifier]
                value = analysis_property_default(prop)
                if value is not None:
                    append(points, index, ticks, prop['name'], value)
    if at_event is not None and index < at_event:
        raise ValueError('The selected event is outside the Sulpha capture')
    result = []
    for node, identifier in selectors:
        points = histories[node][identifier]
        result.append(dict(node=node, property_id=identifier, points=points,
                           current=points[-1]['value'] if points else None,
                           node_present=node in selected and node not in destroyed))
    return result


def write_plot_csv(history, output):
    for point in history['points']:
        try:
            value = float(point['value'])
        except (TypeError, ValueError) as error:
            raise ValueError('The SDK plot CSV requires scalar numeric values') from error
        output.write(f"{point['dotnet_ticks']}, {csv_property(value, 8)}\r\n")


def node_values(node):
    return {item['id']: item['value'] for item in node['properties']}


def node_reference(node):
    name = next((prop['value'] for prop in node['properties'].values() if prop['name'] == 'Name'), node['event'])
    return dict(name=name, kind=node['kind'], parent=node['parent'], first_event=node['first_event'])


def pcm_playback(nodes):
    by_id = {node['node']: node for node in nodes}
    names = []
    for node in nodes:
        if node['kind'] == 'named_object':
            values = node_values(node)
            if all(prop in values for prop in (1, 2, 3)):
                names.append((values[1], values[1] + values[2], values[3]))
    for source in nodes:
        if source['kind'] != 'pcm_source':
            continue
        module = by_id.get(source['parent'], {})
        stride = {'PCM/VAG player': 4, 'AT9 player': 6}.get(module.get('event'))
        if stride is None:
            continue
        state = node_values(source)
        index = state.get(2)
        if not isinstance(index, int) or not 0 <= index < min(state.get(1, 0), 4):
            continue
        buffer = node_values(module)
        address, length = buffer.get(4 + index * stride), buffer.get(5 + index * stride)
        name = next((name for start, stop, name in names if start <= address and address + length <= stop), None
                    ) if address is not None and length is not None and length > 0 else None
        yield dict(voice=module['parent'], module=module['node'], node=source['node'], buffer_index=index,
                   address=address, length=length, position=state.get(3), loop_count=state.get(4), sample_name=name)


def active_voice_intervals(transitions):
    opened, intervals = {}, []
    for state in transitions:
        node, value = state['node'], state['state']
        active = value is not None and bool(value['active_state'])
        position = {key: state[key] for key in ('event_index', 'timestamp', 'dotnet_time') if key in state}
        if active and node not in opened:
            opened[node] = position
        elif not active and node in opened:
            intervals.append(dict(node=node, start=opened.pop(node), end=position))
    intervals.extend(dict(node=node, start=start, end=None) for node, start in opened.items())
    return sorted(intervals, key=lambda interval: interval['start']['event_index'])


def connected_sinks(nodes, voices):
    from sulpha import ngs_property, ngs_routes

    edges = {}
    for route in ngs_routes(nodes):
        if route['destination_voice'] is not None:
            edges.setdefault(route['source_voice'], []).append(route['destination_voice'])
    sinks = {}
    for node in nodes.values():
        if node['kind'] != 'pcm_sink':
            continue
        parent = nodes.get(node['parent'], {})
        if parent.get('kind') == 'module' and parent.get('event') == 'Output':
            sinks.setdefault(parent['parent'], []).append(node)
    for source, voice in voices.items():
        pending = list(edges.get(source, ()))
        visited = {source}
        while pending:
            destination = pending.pop()
            if destination in visited:
                continue
            visited.add(destination)
            pending.extend(edges.get(destination, ()))
            for sink in sinks.get(destination, ()):
                yield dict(voice=source, destination_voice=destination, sink_node=sink['node'],
                           sink_id=ngs_property(sink, 1), pause_state=voice['pause_state'])


def routing_signature(node):
    from sulpha import PATCH_DESTINATION, PATCH_STATE, VOICE_ACTIVE, VOICE_PAUSE, VOICE_UID, ngs_property

    if node is None:
        return None
    kind = node['kind']
    fields = {'voice': (VOICE_ACTIVE, VOICE_PAUSE, VOICE_UID), 'patch': (PATCH_DESTINATION, PATCH_STATE),
              'pcm_sink': (1,), 'rack': (), 'synth': ()}
    if kind in fields:
        return kind, node['parent'], tuple(ngs_property(node, identifier) for identifier in fields[kind])
    if kind == 'module' and node['event'] == 'Output':
        return kind, node['parent']
    return None


def voice_timeline(records, selected=None, stop_at=None):
    from sulpha import ngs_apply_node, ngs_voice_state

    nodes, active, routed = {}, {}, {}
    activity, routing = [], []
    origin = last = None
    index = -1
    for event in records:
        if event['kind'] not in ('event', 'snapshot'):
            continue
        if event['kind'] == 'event':
            index += 1
        stamp = event_ticks(event)
        if origin is None and event['kind'] == 'event':
            origin = stamp
        position = dict(event_index=index, ticks=stamp)
        last = position
        identifier = event.get('node')
        if identifier is not None:
            before = routing_signature(nodes.get(identifier))
            ngs_apply_node(nodes, event, index)
            node = nodes.get(identifier)
            state = ngs_voice_state(node)
            if selected is None or identifier == selected:
                if state and state['active_state'] and identifier not in active:
                    flat_nodes = (dict(item, properties=item['properties'].values()) for item in nodes.values())
                    sample = next((pcm['sample_name'] for pcm in pcm_playback(list(flat_nodes))
                                   if pcm['voice'] == identifier), None)
                    active[identifier] = dict(voice=identifier, name=node_reference(node)['name'],
                                              sample_name=sample, start=position)
                elif identifier in active and (state is None or not state['active_state']):
                    activity.append(dict(active.pop(identifier), end=position,
                                         ended_by='destroy' if state is None else 'inactive'))
            if routing_signature(node) != before:
                active_states = {voice: ngs_voice_state(nodes[voice]) for voice in active}
                current = {(item['voice'], item['destination_voice'], item['sink_node'],
                            item['sink_id'], item['pause_state']): item
                           for item in connected_sinks(nodes, active_states)}
                for key in routed.keys() - current.keys():
                    routing.append(dict(routed[key], end=position))
                routed = {key: routed[key] if key in routed else dict(span, start=position)
                          for key, span in current.items()}
        if event['kind'] == 'event' and index == stop_at:
            break
    if last is None or stop_at is not None and index < stop_at:
        raise ValueError('The selected event is outside the Sulpha capture')
    activity.extend(dict(value, end=last, ended_by='capture_end') for value in active.values())
    routing.extend(dict(value, end=last, open_at_end=True) for value in routed.values())
    for span in [*activity, *routing]:
        span['duration_ticks'] = span['end']['ticks'] - span['start']['ticks']
    return dict(origin_ticks=origin if origin is not None else last['ticks'], last=last,
                activity=sorted(activity, key=lambda item: (item['start']['event_index'], item['voice'])),
                routing=sorted(routing, key=lambda item: (item['start']['event_index'], item['voice'], item['sink_node'])))


def ngs_view_flags(node, schema):
    """Project the stock NGS voice activity and module bypass fields."""
    from sulpha import VOICE_ACTIVE

    values = node['properties']
    if node['kind'] == 'voice':
        profile = schema.get(VOICE_ACTIVE, {})
        if profile and profile['type'] != 3:
            return dict(active=None)
        active = (values[VOICE_ACTIVE]['value'] if VOICE_ACTIVE in values else analysis_property_default(profile))
        return dict(active=bool(active) if isinstance(active, int) else None)
    if node['kind'] == 'module':
        # Module's constructor identifies BypassFlag by its exact name.
        profile = next(((identifier, prop) for identifier, prop in schema.items()
                        if prop['name'] == 'BypassFlag'), None)
        if profile is None:
            bypass = None if schema else next(
                (prop['value'] for prop in values.values() if prop['name'] == 'BypassFlag'), None)
        else:
            identifier, prop = profile
            if prop['type'] != 1:
                return dict(bypassed=None)
            bypass = values[identifier]['value'] if identifier in values else analysis_property_default(prop)
        return dict(bypassed=bool(bypass) if isinstance(bypass, int) and 0 <= bypass <= 255 else None)
    return {}


def visible_nodes(nodes, hide_inactive, hide_bypassed, hide_inactive_items=False):
    hidden = set()
    children = {}
    for node in nodes:
        kind = node['kind']
        children.setdefault(node['parent'], []).append(node['node'])
        if (((hide_inactive or hide_inactive_items) and kind == 'voice' and node.get('active') is False)
                or ((hide_bypassed or hide_inactive_items) and kind == 'module' and node.get('bypassed') is True)
                or (hide_inactive_items and kind == 'pcm_sink')):
            hidden.add(node['node'])
    pending = list(hidden)
    while pending:
        for child in children.get(pending.pop(), []):
            if child not in hidden:
                hidden.add(child)
                pending.append(child)
    return [node for node in nodes if node['node'] not in hidden]


def pcm_extrema(samples, channels):
    frames = struct.iter_unpack(f'<{channels}h', samples)
    # Materialize the short meter window so min and max see the same values.
    return [(min(channel), max(channel)) for channel in zip(*frames)]


def pcm_level(minimum, maximum):
    peak = max(abs(minimum), abs(maximum)) / 32768.0
    return dict(minimum=minimum, maximum=maximum,
                peak_db=math.log(peak) * 8.685889638065037 if peak else -64.0)


def pcm_peak_levels(samples, channels):
    return [pcm_level(minimum, maximum) for minimum, maximum in pcm_extrema(samples, channels)]


def waveform_windows(samples, rate, channels, start_frame=0):
    """Return the waveform extrema and SDK peak conversion for signed 16-bit PCM."""
    tick_window = 0x1a00
    denominator = 10_000_000
    slope = tick_window * rate
    width = channels * 2
    frame_count = len(samples) // width
    start = 0
    while start < frame_count:
        bucket = start * denominator // slope
        end = min(frame_count, ((bucket + 1) * slope + denominator - 1) // denominator)
        levels = pcm_peak_levels(samples[start * width:end * width], channels)
        yield dict(start_frame=start_frame + start, end_frame=start_frame + end, channels=levels)
        start = end
