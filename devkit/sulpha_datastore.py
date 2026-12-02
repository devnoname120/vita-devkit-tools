"""Write the SDK's v1.0.3 Sulpha datastore from captured DECI4p records."""
from collections import deque
from dataclasses import dataclass
import math
import struct
from tempfile import TemporaryFile
from uuid import uuid4

from sulpha import (CLR_TYPES, INT_WIDTHS, attributes, capture, datastore, datastore_bookmarks, datastore_header, field,
                    number, profile, raw_schema_fallback, typed_value)
from sulpha_datetime import DATETIME_MAX_TICKS, LOCAL_KIND, TICKS_CEILING, TICKS_PER_SECOND, StockDateTime, signed_binary


ASSEMBLY_SUFFIX = 'Version=3.0.0.0, Culture=neutral, PublicKeyToken=990ee839410f2842'
COMMS = f'Sulpha.Comms, {ASSEMBLY_SUFFIX}'
APPLICATION = f'Sulpha for PlayStation®Vita, {ASSEMBLY_SUFFIX}'
MSCORLIB = 'mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089'
OBJECT_STRING = f'[[System.Object, {MSCORLIB}],[System.String, {MSCORLIB}]]'
DICT = 'System.Collections.Generic.Dictionary`2' + OBJECT_STRING
PAIR = 'System.Collections.Generic.KeyValuePair`2' + OBJECT_STRING
COMPARER = f'System.Collections.Generic.ObjectEqualityComparer`1[[System.Object, {MSCORLIB}]]'
CLR_NAMES = {kind: name for name, kind in CLR_TYPES.items() if kind != 'char'}
CLR_NAMES[141] = CLR_NAMES[3]  # A node reference is stored as UInt32.
EVENT = struct.Struct('<IQQBB')
EVENT_OFFSET = struct.Struct('<QQ')
INDEX_PERIOD = 100
DATETIME_KIND_MASK = LOCAL_KIND | TICKS_CEILING
DATETIME_BINARY_MASK = (1 << 64) - 1

# Member type identifiers from MS-NRBF. All class names in the writer are
# fixed SDK types. Capture data supplies only the scalar values and names.
BOOL, BYTE, I16, I32, I64 = (0, 1), (0, 2), (0, 7), (0, 8), (0, 9)
U32, DATETIME = (0, 15), (0, 13)
STRING, OBJECT = (1, None), (2, None)
PRIMITIVES = {1: '<?', 2: '<B', 6: '<d', 7: '<h', 8: '<i', 9: '<q', 10: '<b',
              11: '<f', 13: '<Q', 14: '<H', 15: '<I', 16: '<Q'}
SNAPSHOT_PRIMITIVES = {1: 2, 2: 14, 3: 15, 4: 16, 7: 11, 8: 6, 129: 10, 130: 7, 131: 8, 132: 9,
                       141: 15, 255: 13, 'char': 3}


def net_string(value):
    raw = value.encode('utf-8')
    length = len(raw)
    prefix = bytearray()
    while length >= 0x80:
        prefix.append((length & 0x7f) | 0x80)
        length >>= 7
    prefix.append(length)
    return prefix + raw


@dataclass(frozen=True)
class NrbfClass:
    name: str
    fields: tuple
    system: bool = False
    inline: bool = False

    @property
    def member_type(self):
        return (3 if self.system else 4), self.name


@dataclass(frozen=True)
class NrbfArray:
    element_type: tuple
    items: tuple


@dataclass(frozen=True)
class NrbfPrimitive:
    kind: int
    value: object


class NrbfWriter:
    """Serialize the SDK header and registry without loading CLR objects."""

    def __init__(self, library, root):
        self.pending = deque([(1, root)])
        self.objects = {id(root): 1}
        self.metadata = {}
        self.next_id = 3
        self.data = bytearray(struct.pack('<BiiiiBi', 0, 1, -1, 1, 0, 12, 2))
        self.data.extend(net_string(library))

    def allocate(self):
        result = self.next_id
        self.next_id += 1
        return result

    def additional(self, member_type):
        kind, info = member_type
        if kind == 0:
            self.data.append(info)
        elif kind in (3, 4):
            self.data.extend(net_string(info))
            if kind == 4:
                self.data.extend(struct.pack('<i', 2))

    def member(self, member_type, value):
        if member_type[0] == 0:
            self.data.extend(struct.pack(PRIMITIVES[member_type[1]], value))
        elif isinstance(value, NrbfPrimitive):
            self.data.extend((8, value.kind))  # MemberPrimitiveTyped
            payload = value.value.encode('utf-8') if value.kind == 3 else struct.pack(PRIMITIVES[value.kind], value.value)
            self.data.extend(payload)
        elif isinstance(value, str):
            self.data.extend(struct.pack('<Bi', 6, self.allocate()))
            self.data.extend(net_string(value))
        elif isinstance(value, int):
            self.data.extend(struct.pack('<BBi', 8, 8, value))
        elif value is None:
            self.data.append(10)
        elif isinstance(value, NrbfClass) and value.inline:
            self.record(-self.allocate(), value)
        else:
            identity = id(value)
            if identity not in self.objects:
                self.objects[identity] = self.allocate()
                self.pending.append((self.objects[identity], value))
            self.data.extend(struct.pack('<Bi', 9, self.objects[identity]))

    def record(self, identity, value):
        if isinstance(value, NrbfArray):
            # A single-dimensional, zero-based BinaryArray.
            self.data.extend(struct.pack('<BiBiiB', 7, identity, 0, 1, len(value.items), value.element_type[0]))
            self.additional(value.element_type)
            for item in value.items:
                self.member(value.element_type, item)
            return
        names = tuple(name for name, _, _ in value.fields)
        types = tuple(kind for _, kind, _ in value.fields)
        signature = value.name, names, types
        definition = self.metadata.get(signature)
        if definition is None and identity > 0:
            self.metadata[signature] = identity
        if definition is None:
            self.data.extend(struct.pack('<Bi', 4 if value.system else 5, identity))
            self.data.extend(net_string(value.name))
            self.data.extend(struct.pack('<i', len(names)))
            for name in names:
                self.data.extend(net_string(name))
            self.data.extend(kind[0] for kind in types)
            for kind in types:
                self.additional(kind)
            if not value.system:
                self.data.extend(struct.pack('<i', 2))
        else:
            self.data.extend(struct.pack('<Bii', 1, identity, definition))
        for _, kind, member in value.fields:
            self.member(kind, member)

    def finish(self):
        while self.pending:
            self.record(*self.pending.popleft())
        self.data.append(11)
        return self.data


def backing(name, kind, value):
    return f'<{name}>k__BackingField', kind, value


def guid(raw):
    parts = struct.unpack('>ihh8B', raw)
    types = (I32, I16, I16) + (BYTE,) * 8
    return NrbfClass('System.Guid', tuple((f'_{key}', kind, value)
                                         for key, kind, value in zip('abcdefghijk', types, parts)),
                     system=True, inline=True)


def text(raw):
    return raw.decode('utf-8', errors='replace')


def profile_members(identifier, parent, fields, *, required=False, default=False, desc=None):
    values = (('Id', BYTE, identifier), ('ParentId', BYTE, parent), ('Name', STRING, text(fields.get(143, b''))),
              ('Description', STRING, text(fields.get(144, b'')) if desc is None else desc),
              ('IsDefault', BOOL, default), ('IsRequired', BOOL, required), ('IsTracing', BOOL, default))
    return tuple(('ProfileBase+' + member, kind, value) for member, kind, value in
                 (backing(*item) for item in values))


def collection(interface, profiles):
    if any(not 0 <= identifier <= 255 for identifier in profiles):
        raise ValueError('Sulpha profile ID exceeds one byte')
    last = max(profiles, default=-1)
    slots = [None] * (last + 1)
    for identifier, value in profiles.items():
        slots[identifier] = value
    interface = 'Sulpha.' + interface
    name = f'Sulpha.ProfilesCollection`1[[{interface}, {COMMS}]]'
    return NrbfClass(name, (('m_profiles', (4, interface + '[]'), NrbfArray((4, interface), tuple(slots))),
                            backing('MaxProfileId', BYTE, max(last, 0)),
                            backing('Count', I32, len(profiles))))


def display_value(fields, tag, kind):
    if tag not in fields or kind not in (*INT_WIDTHS, 7, 8, 142) or kind in (141, 255):
        return ''
    value = typed_value(fields[tag], kind)
    if kind in (7, 8):
        if math.isnan(value):
            return 'NaN'
        if math.isinf(value):
            return '-Infinity' if value < 0 else 'Infinity'
        return format(value, '.7g' if kind == 7 else '.15g')
    return str(value & 0xffffffff if kind == 4 else value)


def property_profiles(raw, owner):
    profiles = {}
    for _, item in attributes(raw):
        fields = dict(attributes(item))
        identifier, kind = number(fields[129]), number(fields[131])
        typename = CLR_NAMES.get(kind)
        if typename is None:
            raise ValueError(f'Unknown Sulpha property type {kind}')
        clr_type = NrbfClass('System.UnitySerializationHolder', (('Data', STRING, typename),
                             ('UnityType', I32, 4), ('AssemblyName', STRING, MSCORLIB)), system=True)
        details = (backing('PropertyType', clr_type.member_type, clr_type),
                   backing('Format', STRING, text(fields.get(136, b''))),
                   *(backing(label, STRING, display_value(fields, tag, kind))
                     for label, tag in (('Min', 146), ('Max', 147), ('Default', 148))),
                   backing('IsNodeRef', BOOL, kind == 141))
        profiles[identifier] = NrbfClass('Sulpha.PropertyProfile', details +
                                         profile_members(identifier, owner, fields, required=True, default=True))
    return collection('IPropertyProfile', profiles)


def event_profiles(raw, owner, *, commands=False):
    profiles = {}
    for _, item in attributes(raw):
        fields = dict(attributes(item))
        identifier = number(fields[129])
        props = property_profiles(fields.get(49, b''), identifier)
        details = (backing('PropertyProfiles', props.member_type, props),)
        required = not commands and bool(number(fields.get(134, b'')))
        default = required or not commands and bool(number(fields.get(135, b'')))
        if not commands:
            details = (backing('IsNodeType', BOOL, bool(number(fields.get(140, b'')))),) + details
        classname = 'CommandProfile' if commands else 'EventProfile'
        profiles[identifier] = NrbfClass('Sulpha.' + classname, details +
                                        profile_members(identifier, owner, fields, required=required, default=default))
    return collection('ICommandProfile' if commands else 'IEventProfile', profiles)


def string_tables(raw, owner):
    profiles = {}
    for _, item in attributes(raw):
        fields = dict(attributes(item))
        identifier = number(fields[129])
        labels = {}
        for _, data in attributes(fields.get(49, b'')):
            row = dict(attributes(data))
            labels[typed_value(row[129], 131)] = text(row.get(143, b''))
        pairs = tuple(NrbfClass(PAIR, (('key', OBJECT, k), ('value', STRING, v)), system=True, inline=True)
                      for k, v in labels.items())
        comparer = NrbfClass(COMPARER, (), system=True)
        table = NrbfClass(DICT, (('Version', I32, len(pairs)), ('Comparer', comparer.member_type, comparer),
                                ('HashSize', I32, len(pairs)),
                                ('KeyValuePairs', (3, PAIR + '[]'), NrbfArray((3, PAIR), pairs))), system=True)
        details = (('m_valuesAreFlags', BOOL, bool(number(fields.get(152, b'')))),
                   ('m_table', table.member_type, table))
        profiles[identifier] = NrbfClass('Sulpha.StringTable', details +
                                         profile_members(identifier, owner, fields, desc=text(fields.get(143, b''))))
    return collection('IStringTable', profiles)


def registry(records):
    agents = {}
    for agent, (identifier, raw) in records.items():
        fields = dict(attributes(raw))
        parts = [number(value) for _, value in attributes(fields.get(164, b''))][:3]
        version = '.'.join(map(str, parts + [0] * (3 - len(parts))))
        events = event_profiles(fields.get(177, b''), agent)
        commands = event_profiles(fields.get(182, b''), agent, commands=True)
        names = string_tables(fields.get(183, b''), agent)
        identity = guid(identifier)
        details = (backing('Guid', identity.member_type, identity), backing('Version', STRING, version),
                   backing('EventProfiles', events.member_type, events),
                   backing('CommandProfiles', commands.member_type, commands),
                   backing('StringTables', names.member_type, names))
        agents[agent] = NrbfClass('Sulpha.AgentProfile', details + profile_members(agent, 0, fields, default=True))
    members = collection('IAgentProfile', agents)
    return NrbfWriter(COMMS, NrbfClass('Sulpha.AgentRegistry',
                                      (backing('Agents', members.member_type, members),))).finish()


def header(identity, values):
    fields = [('ID', identity.member_type, identity), ('Version', STRING, '1.0.3')]
    for name in ('EventsOffset', 'EventsCount', 'FirstEventTime', 'LastEventTime',
                 'EventOffsetsTableOffset', 'EventOffsetsCount', 'EventOffsetsPeriod', 'SnapshotOffset',
                 'SnapshotSize', 'AgentOffset', 'BookmarkOffset', 'BookmarksCount'):
        fields.append((name, I64 if name in ('FirstEventTime', 'LastEventTime') else I32, values.get(name, 0)))
    return NrbfWriter(APPLICATION, NrbfClass('SulphaTool.Data.DataStore+Header', tuple(fields))).finish()


def snapshot_state(nodes, profiles, timestamp):
    """Serialize the separate SDK context and preorder trace-node records."""
    parent_kind = 'SulphaTool.SulphaContext+Snapshot'
    counter_kind = parent_kind + '+CounterData'
    counters = NrbfClass(f'System.Collections.Generic.List`1[[{counter_kind}, {APPLICATION}]]',
                         (('_items', (4, counter_kind + '[]'), NrbfArray((4, counter_kind), ())),
                          ('_size', I32, 0), ('_version', I32, 0)), system=True)
    generic_args = f'[[System.Byte, {MSCORLIB}],[System.Object, {MSCORLIB}]]'
    dictionary_name = 'System.Collections.Generic.Dictionary`2' + generic_args
    pair_name = 'System.Collections.Generic.KeyValuePair`2' + generic_args
    comparer = NrbfClass(f'System.Collections.Generic.GenericEqualityComparer`1[[System.Byte, {MSCORLIB}]]',
                         (), system=True)
    tree = {}
    by_id = {identity[2]: (identity, record) for identity, record in nodes.values()}
    for identity, node in by_id.values():
        parent = node['parent'] if node['parent'] in by_id else 0
        tree.setdefault(parent, []).append(identity[2])
    roots = tree.get(0, ())
    root = NrbfClass(parent_kind, (('m_nodeCount', I32, len(roots)), backing('Version', STRING, '1.0.1'),
                                   backing('Timestamp', DATETIME, timestamp),
                                   backing('CountersSnapshots', counters.member_type, counters),
                                   backing('TotalEventsCount', I32, 0)))
    yield NrbfWriter(APPLICATION, root).finish()
    pending = list(reversed(roots))
    serialized = set()
    while pending:
        node = pending.pop()
        if node in serialized:
            raise ValueError('Duplicate Sulpha snapshot node')
        serialized.add(node)
        (ticket, event, _), data = by_id[node]
        schema = profiles[ticket][event]
        entries = []
        for prop in data['properties'].values():
            identifier, value = prop['id'], prop['value']
            kind = schema['properties'][identifier]['type']
            if kind == 254:
                value = NrbfArray(BYTE, tuple(value))
            elif kind in SNAPSHOT_PRIMITIVES:
                value = NrbfPrimitive(SNAPSHOT_PRIMITIVES[kind], value)
            elif kind != 142:
                raise ValueError(f'Unsupported Sulpha snapshot property type {kind}')
            entries.append(NrbfClass(pair_name, (('key', BYTE, identifier), ('value', OBJECT, value)),
                                     system=True, inline=True))
        size = next((size for size in (3, 7, 17, 37, 89, 197, 431) if len(entries) <= size), 0) if entries else 0
        fields = [('Version', I32, len(entries)), ('Comparer', comparer.member_type, comparer), ('HashSize', I32, size)]
        if entries:
            fields.append(('KeyValuePairs', (3, pair_name + '[]'), NrbfArray((3, pair_name), tuple(entries))))
        properties = NrbfClass(dictionary_name, tuple(fields), system=True)
        children = tree.get(node, ())
        data_name = next((prop['value'] for prop in data['properties'].values()
                          if prop['name'] == 'Name' and isinstance(prop['value'], str)), data['name'])
        snapshot = NrbfClass('SulphaTool.TraceNode+Snapshot', (
            backing('Version', STRING, '1.0.2'), backing('Timestamp', DATETIME, data['created']),
            backing('DestructionTime', DATETIME, data.get('destroyed', data.get('known_destruction', DATETIME_MAX_TICKS))),
            backing('Name', STRING, data_name),
            backing('ObjectId', U32, node), backing('AgentId', BYTE, ticket), backing('EventId', BYTE, event),
            backing('PropertyValues', properties.member_type, properties), backing('ChildCount', I32, len(children)),
        ))
        yield NrbfWriter(APPLICATION, snapshot).finish()
        pending.extend(reversed(children))
    if len(serialized) != len(by_id):
        raise ValueError('Sulpha snapshot parent graph contains a cycle')


def event_value(value, kind, *, from_datastore=False):
    if kind == 142:
        return net_string(value)
    if kind == 254:
        return struct.pack('<I', len(value)) + value
    if kind in (7, 8):
        return struct.pack('<f' if kind == 7 else '<d', value)
    if kind == 'char':
        return value.encode('utf-8')
    if kind in INT_WIDTHS:
        if kind == 255 and not from_datastore:
            value = (value + 50) // 100
        return value.to_bytes(INT_WIDTHS[kind] // 8, 'little', signed=129 <= kind <= 132)
    raise ValueError(f'Unsupported Sulpha event property type {kind}')


def event_payload(event, schema, *, from_datastore=False):
    props = sorted(event['properties'], key=lambda prop: prop['id'])
    data = bytearray()
    if schema['node_type']:
        data.extend(struct.pack('<BII', event.get('node_action') == 'destroy', event.get('node', 0),
                                event.get('parent', 0)))
    data.extend(struct.pack('<I', len(props)))
    for prop in props:
        identifier = prop['id']
        if identifier not in schema['properties']:
            raise ValueError(f'Sulpha event property has no definition for ID {identifier}')
        data.append(identifier)
        data.extend(event_value(prop['value'], schema['properties'][identifier]['type'], from_datastore=from_datastore))
    return data


def server_bookmark_profile():
    values = b''.join(field(48, field(129, bytes((identifier,))) + field(131, bytes((kind,))) + field(143, name))
                      for identifier, kind, name in ((1, 142, b'Name'), (2, 131, b'Id')))
    bookmark = field(129, b'\x0d') + field(134, b'\x01') + field(143, b'Bookmark') + field(49, values)
    version = field(2, b'\x01') + field(2, b'\x00') * 2
    schema = field(143, b'Server') + field(144, b'Server Events') + field(164, version) + field(177, field(48, bookmark))
    return bytes.fromhex('bcac3410ac4046369e29a01cc486e9c2'), schema


def retained_snapshot(nodes, profiles):
    """Decode folded raw node fields for the native context snapshot."""
    state = {}
    for node, ((ticket, event), identity, properties, created) in nodes.items():
        event_id = number(event)
        schema = profiles[ticket][event_id]
        values = {}
        for identifier, raw in sorted(properties.items()):
            prop = schema['properties'][identifier]
            value = typed_value(raw, prop['type'])
            if prop['type'] == 255:
                value = (value + 50) // 100
            values[identifier] = dict(id=identifier, name=prop['name'], value=value)
        state[node] = (ticket, event_id, node), dict(node=node, parent=number(identity.get(139, b'')),
                                                     created=(created + 50) // 100, name=schema['name'],
                                                     properties=values)
    return state


def write_datastore(stream, output, *, user_bookmarks=(), starting_snapshot=None, schema_raw=None):
    profiles, wire_profiles = {}, {}
    fallback_profiles, fallback_records = {}, {}
    if schema_raw is not None:
        fallback_profiles = raw_schema_fallback(stream, schema_raw, profile_records=fallback_records)
    identity = guid(uuid4().bytes)
    output.write(header(identity, {}))
    events_start = output.tell()
    events = []
    # Keep PCM on disk while ordering events by their acquisition clock.
    with TemporaryFile() as payload:
        for row in capture(stream, profile_records=wire_profiles, fallback_profiles=fallback_profiles):
            if row['kind'] == 'profile':
                profiles[row['agent_id']] = row['events']
                continue
            if row.get('code') == 122:
                if 0 not in profiles and 0 not in fallback_profiles:
                    wire_profiles[0] = server_bookmark_profile()
                    profiles[0] = profile(wire_profiles[0][1])['events']
                row = dict(row, kind='event', agent_id=0, event_id=13,
                           properties=[dict(id=1, value=row['bookmark_name']), dict(id=2, value=row['bookmark_id'])])
            if row['kind'] != 'event':
                continue
            agent, event = row['agent_id'], row['event_id']
            if agent not in profiles and agent in fallback_profiles:
                wire_profiles[agent] = fallback_records[agent]
                profiles[agent] = fallback_profiles[agent]['events']
            schema = profiles.get(agent, {}).get(event)
            if schema is None:
                raise ValueError(f'No Sulpha profile for agent {agent} event {event}')
            data = event_payload(row, schema)
            ticks = (row['timestamp'] + 50) // 100
            events.append((ticks, payload.tell(), len(data), agent, event))
            payload.write(data)
        events.sort()  # Equal ticks retain their order in the raw capture.
        offsets = []
        for index, (ticks, position, length, agent, event) in enumerate(events):
            if index % INDEX_PERIOD == 0:
                offsets.append((output.tell() - events_start, ticks))
            payload.seek(position)
            output.write(EVENT.pack(EVENT.size + length, index, ticks, agent, event))
            output.write(payload.read(length))
    index_start = output.tell()
    for position, ticks in offsets:
        output.write(EVENT_OFFSET.pack(position, ticks))
    snapshot_start = snapshot_size = 0
    if starting_snapshot is not None:
        cutoff, nodes = starting_snapshot
        snapshot_start = output.tell()
        for record in snapshot_state(retained_snapshot(nodes, profiles), profiles, (cutoff + 50) // 100):
            output.write(record)
        snapshot_size = output.tell() - snapshot_start
    agent_start = output.tell()
    output.write(registry(wire_profiles))
    bookmark_start = output.tell()
    marks = 0
    for stamp, name in user_bookmarks:
        ticks = (stamp + 50) // 100
        if events and events[0][0] <= ticks <= events[-1][0]:
            output.write(net_string(name))
            output.write(struct.pack('<Q', ticks))
            marks += 1
    output.seek(0)
    completed = header(identity, dict(EventsOffset=events_start, EventsCount=len(events),
                       FirstEventTime=events[0][0] if events else 0, LastEventTime=events[-1][0] if events else 0,
                       EventOffsetsTableOffset=index_start, EventOffsetsCount=len(offsets), EventOffsetsPeriod=INDEX_PERIOD,
                       SnapshotOffset=snapshot_start, SnapshotSize=snapshot_size,
                       AgentOffset=agent_start, BookmarkOffset=bookmark_start, BookmarksCount=marks))
    if len(completed) != events_start:
        raise ValueError('Sulpha header size changed during finalization')
    output.write(completed)
    return len(events)


def save_datastore(stream, output, *, additions=(), renames=(), deletions=(), clear=False):
    """Copy a native archive and optionally replace its trailing user bookmarks."""
    import shutil

    original = datastore_header(stream)
    if not (additions or renames or deletions or clear):
        stream.seek(0)
        shutil.copyfileobj(stream, output)
        return
    marks = list(datastore_bookmarks(stream, original))
    if any(not 0 <= index < len(marks) for index in [*(item[0] for item in renames), *deletions]):
        raise ValueError('No user bookmark at the requested index')
    for index, name in renames:
        marks[index]['name'] = name
    marks = [] if clear else [mark for mark in marks if mark['index'] not in deletions]
    first = original['FirstEventTime']
    for offset, name in additions:
        time = first + offset
        if not original['EventsCount'] or time > original['LastEventTime']:
            raise ValueError(f'Bookmark {name!r} is outside the capture')
        marks.append(dict(name=name, dotnet_time=time))
    parts = original['ID']
    identity = guid(struct.pack('>ihh8B', *(parts[f'_{key}'] for key in 'abcdefghijk')))
    rewritten = header(identity, {**original, 'BookmarksCount': len(marks)})
    start = original['EventsOffset']
    if len(rewritten) != start:
        raise ValueError('Editing bookmarks requires the SDK v1.0.3 header layout')
    output.write(rewritten)
    stream.seek(start)
    remaining = original['BookmarkOffset'] - start
    while remaining:
        block = stream.read(min(remaining, 1 << 20))
        if not block:
            raise ValueError('Sulpha archive changed during bookmark export')
        output.write(block)
        remaining -= len(block)
    for mark in marks:
        output.write(net_string(mark['name']))
        output.write(struct.pack('<Q', mark['dotnet_time']))


def select_datastore(stream, output, interval, retention=None, *, sdk_selection=False):
    """Save an interval with the starting state and a rebuilt event index."""
    original = datastore_header(stream)
    first_binary, last_binary = original['FirstEventTime'], original['LastEventTime']
    kind = first_binary & DATETIME_KIND_MASK
    local = kind == LOCAL_KIND
    clock_kinds = (LOCAL_KIND,) if local else (0, TICKS_CEILING)
    if not original['EventsCount']:
        raise ValueError('The Sulpha archive has no usable capture-time event range')
    last_kind = last_binary & DATETIME_KIND_MASK
    if kind not in clock_kinds or last_kind not in clock_kinds:
        raise ValueError('Sulpha selection requires UTC and Unspecified events or one Local clock')
    clock = StockDateTime()
    first, daylight_fold = clock.decode(first_binary)
    last = clock.ticks(last_binary)
    if first > last:
        raise ValueError('The Sulpha archive has no usable capture-time event range')
    # Header kinds alone cannot identify a mixed archive. Scan event headers
    # before writing and compare DateTime ticks as the stock ordinal loop does.
    stream.seek(0)
    first_stamp = last_stamp = None
    previous = first
    chronological = True
    tagged = False
    previous_stored = first_binary & (TICKS_CEILING - 1)
    origin_offset = previous_offset = first - previous_stored
    for row in datastore(stream, {}, timeline_only=True):
        if row['kind'] != 'event':
            continue
        stamp = row['dotnet_time']
        event_kind = stamp & DATETIME_KIND_MASK
        if event_kind not in clock_kinds:
            raise ValueError('Sulpha selection requires UTC and Unspecified events or one Local clock')
        tagged |= bool(event_kind)
        ticks = clock.ticks(stamp)
        if local:
            stored = stamp & (TICKS_CEILING - 1)
            offset = ticks - stored
            if stored < previous_stored or offset < previous_offset:
                raise ValueError('Sulpha selection cannot cross a backward Local clock transition')
            previous_stored, previous_offset = stored, offset
        chronological &= ticks >= previous
        previous = ticks
        last_stamp = signed_binary(stamp)
        if first_stamp is None:
            first_stamp = last_stamp
    if tagged or kind or last_kind:
        if not chronological:
            raise ValueError('Sulpha selection requires chronological event times')
        if first_stamp != first_binary or last_stamp != last_binary:
            raise ValueError('Sulpha capture bounds disagree with the recorded events')
    if interval is None:
        begin, end = max(first, last - (retention + 50) // 100), last + 1
    else:
        begin, end = (first + round(seconds * TICKS_PER_SECOND) for seconds in interval)
        if begin > last or begin >= end:
            raise ValueError('The selected interval is outside the captured events')
    begin_binary = clock.encode(begin, first_binary, daylight_fold) & DATETIME_BINARY_MASK
    if local:
        if clock.ticks(begin_binary) != begin:
            raise ValueError('Sulpha selection start is not a representable Local wall time')
        if begin - (begin_binary & (TICKS_CEILING - 1)) != origin_offset:
            alternate = clock.encode(begin, first_binary, not daylight_fold) & DATETIME_BINARY_MASK
            if alternate != begin_binary and clock.ticks(alternate) == begin:
                # Save Selection compares wall ticks and serializes the cursor
                # as CLR dateData. It can retain the sole recorded fold even
                # when the cursor's ToBinary lies in the other occurrence.
                captured_fold = (previous_offset == origin_offset
                                 and begin - (alternate & (TICKS_CEILING - 1)) == origin_offset
                                 and first_binary <= signed_binary(alternate) <= last_binary
                                 and not first_binary <= signed_binary(begin_binary) <= last_binary)
                if not sdk_selection or not captured_fold:
                    raise ValueError('Sulpha selection start is ambiguous on the Local clock')

    def date_data(ticks, stamp):
        date_kind = stamp & DATETIME_KIND_MASK
        if date_kind == LOCAL_KIND and clock.decode(stamp)[1]:
            date_kind |= TICKS_CEILING  # The CLR's hidden Local daylight-fold flag.
        return ticks | date_kind

    # The cursor is the origin DateTime plus the selected wall duration.
    # AddTicks preserves its internal Kind and fold bits.
    snapshot_begin = begin | kind | (TICKS_CEILING if daylight_fold else 0)
    if tagged and sdk_selection and end > last:
        # AnalysisDocument clamps an out-of-range selection using new DateTime
        # objects, which drops the cursor's Kind without changing event Kind.
        end = last
        snapshot_begin = begin
    marks = [] if sdk_selection else [
        mark for mark in datastore_bookmarks(stream, original) if begin <= clock.ticks(mark['dotnet_time']) < end
    ]
    use_snapshot = sdk_selection or interval is None
    identity = guid(uuid4().bytes)
    output.write(header(identity, {}))
    events_start = output.tell()
    index, first_written, last_written, offsets = 0, None, None, []
    state, profiles = {}, {}
    pending_destruction = None
    selection_finished = False

    def write(record, timestamp):
        nonlocal index, first_written, last_written
        if index % INDEX_PERIOD == 0:
            offsets.append((output.tell() - events_start, timestamp))
        output.write(record[:4] + struct.pack('<Q', index) + record[12:])
        index += 1
        first_written = timestamp if first_written is None else first_written
        last_written = timestamp

    def write_state():
        for (ticket, event, node), record in state.values():
            schema = profiles[ticket][event]
            payload = event_payload(dict(record, properties=list(record['properties'].values())),
                                    schema, from_datastore=True)
            write(EVENT.pack(EVENT.size + len(payload), 0, begin_binary, ticket, event) + payload, begin_binary)

    stream.seek(0)
    for row in datastore(stream, {}, include_records=True, include_snapshot=True):
        if row['kind'] == 'profile':
            profiles[row['agent_id']] = row['events']
            continue
        if row['kind'] not in ('event', 'snapshot'):
            continue
        stamp = row['dotnet_time']
        saved_snapshot = row['kind'] == 'snapshot'
        if use_snapshot and saved_snapshot and row['destruction_ticks'] < begin:
            continue
        timestamp = stamp if saved_snapshot else clock.ticks(stamp)
        node = row.get('node')
        if sdk_selection and chronological and not saved_snapshot and timestamp > begin:
            if pending_destruction is None:
                # The snapshot's graph and properties are fixed at the cursor.
                # Stock analysis still knows when these same nodes later die.
                pending_destruction = {
                    identifier for identifier, (_, record) in state.items()
                    if 'destroyed' not in record
                    and (record.get('known_destruction', DATETIME_MAX_TICKS) & (TICKS_CEILING - 1))
                    == DATETIME_MAX_TICKS
                }
            if node in pending_destruction:
                identity_key, record = state[node]
                if row['node_state'] == 1:
                    record['known_destruction'] = date_data(timestamp, stamp)
                    pending_destruction.remove(node)
                elif row['node_state'] == 0 and identity_key[:2] != (row['agent_id'], row['event_id']):
                    # A different node profile replaced this identity before
                    # any teardown proved the selected incarnation's end.
                    pending_destruction.remove(node)
            if selection_finished:
                if not pending_destruction:
                    break
                continue
        if not saved_snapshot and timestamp >= end and not sdk_selection:
            break
        if not saved_snapshot and timestamp >= begin:
            if first_written is None and not use_snapshot:
                write_state()
            write(row['record'], stamp)
            if sdk_selection and timestamp >= end:
                if not pending_destruction:
                    break
                selection_finished = True
                continue
            if not sdk_selection or timestamp != begin:
                continue
        if node is None:
            continue
        if row['node_state'] == 1:
            if sdk_selection and timestamp == begin and node in state:
                state[node][1]['destroyed'] = date_data(timestamp, stamp)
            else:
                state.pop(node, None)
            continue
        key = row['agent_id'], row['event_id'], node
        if node not in state or state[node][0] != key or 'destroyed' in state[node][1]:
            state[node] = key, dict(node=node, parent=row['parent'], properties={},
                                    created=row['creation_date_data'] if saved_snapshot else date_data(timestamp, stamp),
                                    name=row.get('snapshot_name', row['event']))
            if saved_snapshot:
                state[node][1]['known_destruction'] = row['destruction_date_data']
        record = state[node][1]
        record['properties'].update((prop['id'], prop) for prop in row['properties'])
        record['parent'] = row['parent']
    if first_written is None and not use_snapshot:
        write_state()
    index_start = output.tell()
    for offset, ticks in offsets:
        output.write(EVENT_OFFSET.pack(offset, ticks))
    snapshot_start = output.tell() if use_snapshot else 0
    if use_snapshot:
        for record in snapshot_state(state, profiles, snapshot_begin):
            output.write(record)
    agents_start = output.tell()
    stream.seek(original['AgentOffset'])
    output.write(stream.read(original['BookmarkOffset'] - original['AgentOffset']))
    bookmark_start = output.tell()
    for mark in marks:
        output.write(net_string(mark['name']))
        output.write(struct.pack('<Q', mark['dotnet_time']))
    output.seek(0)
    output.write(header(identity, dict(EventsOffset=events_start, EventsCount=index,
                                       FirstEventTime=signed_binary(first_written or 0),
                                       LastEventTime=signed_binary(last_written or 0),
                                       EventOffsetsTableOffset=index_start, EventOffsetsCount=len(offsets),
                                       EventOffsetsPeriod=INDEX_PERIOD, SnapshotOffset=snapshot_start,
                                       SnapshotSize=agents_start - snapshot_start if use_snapshot else 0,
                                       AgentOffset=agents_start,
                                       BookmarkOffset=bookmark_start, BookmarksCount=len(marks))))
    return index


def save_selection(stream, output, interval, *, schema_raw=None):
    raw = stream.read(4) == b'SULP'
    stream.seek(0)
    if not raw:
        if schema_raw is not None:
            raise ValueError('--schema-raw with --save-as requires a raw .sul capture')
        return select_datastore(stream, output, interval, sdk_selection=True)
    with TemporaryFile() as native:
        write_datastore(stream, native, schema_raw=schema_raw)
        native.seek(0)
        return select_datastore(native, output, interval, sdk_selection=True)
