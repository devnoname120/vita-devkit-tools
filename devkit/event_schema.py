"""Read native event records and decode Event Viewer payloads with their XML definitions."""
from bisect import bisect_right
import codecs
from collections import defaultdict
import math
import struct
from xml.etree import ElementTree


INTEGERS = {f'{prefix}{bits}': (bits // 8, signed)
            for prefix, signed in (('uint', False), ('int', True))
            for bits in (8, 16, 32, 64)}
FLOATS = {'float': 'f', 'double': 'd'}
CP_EVENT = struct.Struct('<II12sHHIIIIQQII')
CODE_PAGES = {
    'cp_acp': None, 'cp_thread_acp': None, 'cp_0': None, 'cp_3': None,
    'cp_oemcp': 'cp437', 'cp_1': 'cp437', 'cp_maccp': 'mac_roman',
    'cp_2': 'mac_roman', 'cp_utf7': 'utf-7', 'cp_65000': 'utf-7',
    'cp_utf8': 'utf-8', 'cp_65001': 'utf-8',
    'cp_1200': 'utf-16-le', 'cp_1201': 'utf-16-be', 'cp_20127': 'ascii',
}


def cp_event_records(data, count, offset=0):
    """Read counted records from a CP batch or saved EVENT_LOG_INFO buffer."""
    for _ in range(count):
        (size, title_length, title, category, event_type, pid, tid, seconds, micros,
         local, tick, duration, length) = CP_EVENT.unpack_from(data, offset)
        aligned = (CP_EVENT.size + length + 3) & ~3
        if title_length > len(title) or size != aligned or size > len(data) - offset or micros >= 1_000_000:
            raise ValueError('Invalid CP Event Viewer record')
        start = offset + CP_EVENT.size
        title_id = title[:title_length].rstrip(b'\0').decode('utf-8', errors='surrogateescape')
        yield dict(offset=offset, size=size, title_id=title_id, category=category, type=event_type, pid=pid, tid=tid,
                   unix_seconds=seconds, unix_microseconds=micros, local_time=local, system_ticks=tick,
                   duration_ms=duration, payload=data[start:start + length])
        offset += size


def integer(text):
    return int(text, 16 if text.lstrip('+-').lower().startswith('0x') else 10)


def encoding(style, ansi):
    if style in CODE_PAGES:
        return CODE_PAGES[style] or ansi
    if style.startswith('cp_') and style[3:].isdecimal():
        return 'cp' + style[3:]
    if style.startswith('cp_'):
        raise ValueError(f'unsupported Event Viewer code page {style!r}')
    return 'utf-16-le'


class Payload:
    def __init__(self, data):
        self.data = data
        self.offset = 0

    def read(self, size):
        end = self.offset + size
        if size < 0 or end > len(self.data):
            raise ValueError(f'truncated field at payload offset {self.offset:#x}')
        result = self.data[self.offset:end]
        self.offset = end
        return result

    def text(self, kind, size, codec):
        if kind == 'decistring':
            # Both SDK readers use a little-endian byte count and round the
            # string's storage up to a word. The padding is outside the text.
            size, = struct.unpack('<I', self.read(4))
            if not size:
                raise ValueError('zero-length DECI string')
            value = self.read((size + 3) & ~3)[:size]
            return value.decode(codec, errors='replace').rstrip('\0')
        if kind == 'array':
            return self.read(size).decode(codec, errors='replace').split('\0', 1)[0]
        start = self.offset
        width = 2 if codec in ('utf-16-le', 'utf-16-be') else 1
        if width == 1:
            end = self.data.find(b'\0', start)
        else:
            end = next((i for i in range(start, len(self.data) - 1, 2)
                        if self.data[i:i + 2] == b'\0\0'), -1)
        if end == -1:
            raise ValueError(f'unterminated string at payload offset {start:#x}')
        self.offset = end + width
        return self.data[start:end].decode(codec, errors='replace')


def labels(field, style, value, width):
    if style not in ('enum', 'set'):
        return {}
    entries = {}
    default = None
    for item in field.findall('item' if style == 'enum' else 'bit'):
        label = item.get('eng') or item.get('name') or item.text or ''
        key = item.get('value', '')
        if key:
            entries[integer(key)] = label
        else:
            default = label
    if style == 'enum':
        label = entries.get(value, default)
        return {} if label is None else {'label': label}
    matched = [(bit, label) for bit, label in entries.items() if 0 <= bit < width and value & (1 << bit)]
    marked = [label for _, label in matched]
    sdk_display = ' | '.join(label for _, label in sorted(matched, reverse=True)) if matched else default or ''
    return {'labels': marked or ([default] if default is not None else []), 'sdk_display': sdk_display}


class EventSchema:
    def __init__(self, xml, base=None):
        root = ElementTree.fromstring(xml)
        if root.tag != 'root':
            raise ValueError('Event Viewer schema has no root element')
        self.types = {} if base is None else base.types.copy()
        self.events = {} if base is None else base.events.copy()
        header = root.find('header')
        # StorageFileEvent already consumed the seven fixed header fields.
        if header is not None:
            self.header = header.findall('field')[7:]
        else:
            self.header = () if base is None else base.header
        for node in root.findall('types/type'):
            display = node.find('display')
            template = display.get('format') if display is not None else None
            self.types[node.attrib['name']] = node.findall('field'), template
        for category in root.findall('categories/category'):
            category_id = integer(category.attrib['id'])
            for event in category.findall('event'):
                self.events[category_id, integer(event.attrib['id'])] = category, event

    def fields(self, fields, payload, ansi, ancestors=()):
        results = []
        for field in fields:
            name, kind = field.get('name', ''), field.attrib['type']
            style = field.get('display_as', '')
            row = dict(name=name, type=kind, offset=payload.offset)
            if caption := field.get('eng'):
                row['display_name'] = caption
            if style:
                row['display_as'] = style
            if field.get('timezone'):
                row['timezone'] = field.get('timezone')
            try:
                self.field_value(row, field, kind, style, payload, ansi, ancestors)
            except (ValueError, LookupError) as error:
                raise ValueError(f'{name}: {error}') from error
            row['bytes'] = payload.offset - row['offset']
            results.append(row)
        return results

    def field_value(self, row, field, kind, style, payload, ansi, ancestors):
        big = field.get('endian') == 'big'
        if kind in INTEGERS:
            width, signed = INTEGERS[kind]
            value = int.from_bytes(payload.read(width), 'big' if big else 'little', signed=signed)
            row.update(value=value, **labels(field, style, value, width * 8))
        elif kind in FLOATS:
            spec = struct.Struct(('>' if big else '<') + FLOATS[kind])
            value, = spec.unpack(payload.read(spec.size))
            row['value'] = value if math.isfinite(value) else str(value)
        elif kind in ('string', 'decistring', 'array'):
            length = integer(field.attrib['length']) if kind == 'array' else None
            if kind == 'array' and not style.startswith('cp_'):
                row.update(value=payload.read(length).hex(), encoding='hex')
            else:
                codec = encoding(style, ansi)
                row.update(value=payload.text(kind, length, codec), encoding=codec)
        elif kind in self.types:
            if kind in ancestors:
                raise ValueError(f'recursive Event Viewer type {kind!r}')
            fields, template = self.types[kind]
            row['fields'] = self.fields(fields, payload, ansi, (*ancestors, kind))
            if template is not None:
                row['display_format'] = template
        else:
            raise ValueError(f'unknown Event Viewer field type {kind!r}')

    def decode(self, event, ansi):
        return self.decode_payload(event['category'], event['type'], bytes.fromhex(event['payload_hex']), ansi,
                                   has_header=True)

    def decode_payload(self, category_id, event_type, data, ansi, *, has_header=False):
        key = category_id, event_type
        if key not in self.events:
            raise ValueError(f'no definition for category {key[0]} event {key[1]}')
        category, definition = self.events[key]
        payload = Payload(data)
        header = self.fields(self.header, payload, ansi) if has_header else []
        fields = self.fields(definition.findall('field'), payload, ansi)
        decoded = dict(category_name=category.get('name'), event_name=definition.get('name'), fields=fields)
        if header:
            decoded['header_fields'] = header
        display = definition.find('display')
        if display is not None and 'format' in display.attrib:
            decoded['display_format'] = display.attrib['format']
        if payload.offset != len(payload.data):
            decoded['trailing_payload_hex'] = payload.data[payload.offset:].hex()
        return decoded


def decode_capture(document, base_xml=None, ansi='cp1252'):
    """Return the native document with decoded fields alongside raw payloads."""
    ansi = codecs.lookup(ansi).name
    base = None if base_xml is None else EventSchema(base_xml)
    timelines = defaultdict(list)
    errors = []
    for entry in document['schemas']:
        title, first = entry['title_id'], entry['key']
        try:
            schema = EventSchema(entry['xml'], base)
        except (ElementTree.ParseError, KeyError, ValueError) as error:
            errors.append(dict(title_id=title, key=first, error=str(error)))
            schema = None
        timelines[title].append((first, schema))
    # The viewer looks backward for the title's latest schema whose first
    # event index does not follow this event (the reference Event Viewer 0x1400A9780).
    by_title = {title: tuple(zip(*sorted(versions, key=lambda row: row[0])))
                for title, versions in timelines.items()}
    events = []
    for index, event in enumerate(document['events']):
        keys, schemas = by_title.get(event['title_id'], ((), ()))
        selected = bisect_right(keys, index) - 1
        schema = schemas[selected] if selected >= 0 else base
        try:
            if schema is None:
                reason = 'schema is invalid' if selected >= 0 else 'no schema for this title'
                raise ValueError(reason)
            decoded = schema.decode(event, ansi)
        except (LookupError, ValueError, RecursionError) as error:
            decoded = dict(decode_error=str(error))
        if selected >= 0:
            decoded['schema_key'] = keys[selected]
        events.append({**event, **decoded})
    return {**document, 'events': events, 'schema_errors': errors}
