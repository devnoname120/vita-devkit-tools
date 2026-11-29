"""Render selected typed Event Viewer records as tabular reports."""
import csv
from datetime import datetime, timedelta, timezone
from html import escape
import re
import time


DEFAULT_COLUMNS = ('index', 'time', 'title', 'target', 'category', 'event', 'duration_ms', 'details')
COLUMNS = (*DEFAULT_COLUMNS, 'timestamp_us', 'category_id', 'event_id', 'payload_hex')
EVENT_EPOCH = datetime(1, 1, 1, tzinfo=timezone.utc)
FILETIME_EPOCH_US = 50_491_123_200_000_000
FILETIME_UNIX_SECONDS = 11_644_473_600
FILETIME_TICKS_PER_SECOND = 10_000_000
SDK_TIMESTAMP_TYPES = {'filetime': ('uint64',), 'unixtime': ('uint32', 'uint64')}
FIELD_REFERENCE = re.compile(r'\{([^{}]+)\}')


def sdk_timestamp(value, style, stored_timezone):
    if style == 'filetime':
        ticks = (value - FILETIME_EPOCH_US) * 10
    else:
        ticks = (value + FILETIME_UNIX_SECONDS) * FILETIME_TICKS_PER_SECOND
    ticks &= 0xffffffffffffffff
    if ticks >= 1 << 63:
        return ''
    seconds, subsecond = divmod(ticks, FILETIME_TICKS_PER_SECOND)
    calendar = time.gmtime if stored_timezone == 'local' else time.localtime
    try:
        year, month, day, hour, minute, second = calendar(seconds - FILETIME_UNIX_SECONDS)[:6]
    except (OverflowError, OSError):
        return ''
    if year < 1601:
        return ''
    milliseconds = subsecond // 10_000
    if (style == 'unixtime'
            and (year, month, day, hour, minute, second, milliseconds) == (1970, 1, 1, 0, 0, 0, 0)):
        return ''
    return f'{year:04d}.{month:02d}.{day:02d} {hour:02d}:{minute:02d}:{second:02d}.{milliseconds:03d}'


def sdk_field_value(item, value):
    style = item.get('display_as')
    if style in ('hex', '0hex'):
        width = item['bytes'] * 2 if style == '0hex' else 0
        return f'0x{value & 0xffffffffffffffff:0{width}X}'
    if item['type'] in SDK_TIMESTAMP_TYPES.get(style, ()):
        return sdk_timestamp(value, style, item.get('timezone'))
    return value


def format_details(template, values):
    def replace(match):
        field = values.get(match[1])
        if field is None:
            return match[0]
        value, caption = field
        return f'{caption}=[{value}]' if caption else value

    return FIELD_REFERENCE.sub(replace, template)


def fields(items, *, sdk_values=False):
    for item in items:
        key = item['name']
        if 'fields' in item:
            children = dict(fields(item['fields'], sdk_values=sdk_values))
            if sdk_values and (template := item.get('display_format')):
                yield key, (format_details(template, children), None)
            yield from ((f'{key}.{name}', value) for name, value in children.items())
            continue
        value = item['value']
        if 'label' in item:
            value = item['label']
        elif sdk_values and 'sdk_display' in item:
            value = item['sdk_display']
        elif item.get('labels'):
            value = ', '.join(item['labels'])
        elif sdk_values and isinstance(value, int):
            value = sdk_field_value(item, value)
        elif isinstance(value, int) and item.get('display_as') == '0hex':
            value = f'{value:#x}'
        yield key, (str(value), item.get('display_name') if sdk_values else None)


def event_values(index, event, *, sdk_values=False):
    header = dict(fields(event.get('header_fields', ()), sdk_values=sdk_values))
    payload = dict(fields(event.get('fields', ()), sdk_values=sdk_values))
    timestamp = event['timestamp_us']
    try:
        date = (EVENT_EPOCH + timedelta(microseconds=timestamp)).isoformat().replace('+00:00', 'Z')
    except OverflowError:
        date = str(timestamp)
    if template := event.get('display_format'):
        details = format_details(template, {**header, **payload})
    elif payload:
        details = ', '.join(f'{key}={value}' for key, (value, _) in payload.items())
    else:
        details = event.get('decode_error') or event['payload_hex']
    row = dict(index=index, time=date, title=event['title_id'], target=event['target_id'], timestamp_us=timestamp,
               category=event.get('category_name') or event['category'], category_id=event['category'],
               event=event.get('event_name') or event['type'], event_id=event['type'],
               duration_ms=event['duration_ms'], details=details, payload_hex=event['payload_hex'])
    row.update(('field.' + key, value) for key, (value, _) in payload.items())
    row.update(('header.' + key, value) for key, (value, _) in header.items())
    return row


def report_rows(events, columns, *, ranges=(), search=None, bookmarks=None, sdk_values=False):
    for column in columns:
        if column not in COLUMNS and not column.startswith(('field.', 'header.')):
            raise ValueError(f'Unknown Event Viewer column {column!r}')
    needle = search.casefold() if search else None
    restrict = bookmarks is not None or bool(ranges)
    bookmarked = set(bookmarks or ())
    for index, event in events:
        if restrict and index not in bookmarked and not any(first <= index <= last for first, last in ranges):
            continue
        values = event_values(index, event, sdk_values=sdk_values)
        row = [str(values.get(column, '')) for column in columns]
        if needle and not any(needle in cell.casefold() for cell in row):
            continue
        yield row


def write_report(output, kind, columns, rows):
    if kind == 'csv':
        writer = csv.writer(output, quoting=csv.QUOTE_ALL, lineterminator='\r\n')
        writer.writerow(columns)
        writer.writerows(rows)
    elif kind == 'text':
        output.write('\t'.join(columns) + '\t\r\n')
        for row in rows:
            output.write('\t'.join(row) + '\t\r\n')
    else:
        output.write('<!DOCTYPE>\r\n<html>\r\n<head>\r\n'
                     '<meta http-equiv="Content-Type" content="text/html; charset=utf-8">\r\n'
                     '</head>\r\n<body>\r\n<table>\r\n')
        output.write('<tr>' + ''.join(f'<th>{escape(column)}</th>' for column in columns) + '</tr>\r\n')
        for row in rows:
            output.write('<tr>' + ''.join(f'<td>{escape(cell)}</td>' for cell in row) + '</tr>\r\n')
        output.write('</table>\r\n</body>\r\n</html>\r\n')
