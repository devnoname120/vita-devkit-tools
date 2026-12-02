"""Read native Target Manager IPC notification records from a saved stream."""

import os
import struct


IPC_HEADER = struct.Struct('<4I')
NOTIFICATION_HEADER = struct.Struct('<2I')
WORD = struct.Struct('<I')
NOTIFICATION = 1
QUERY_ERROR = 0x56aec0a5
XML_CHANGED = 0x2b3546d4
EVENT_NOTIFICATION = 0x2e87902e
# SDK IPC copies the aligned struct, including four bytes after duration.
# The record size inside the struct counts the 36-byte disk header instead.
EVENT_HEADER = struct.Struct('<I12sIHHQI4x')


def _read_xml_changed(stream, end, offset):
    def take(size):
        if size > end - stream.tell():
            raise ValueError(f'Truncated SDK Event Viewer XML notification at {offset:#x}')
        value = stream.read(size)
        if len(value) != size:
            raise ValueError(f'Truncated SDK Event Viewer XML notification at {offset:#x}')
        return value

    units, = WORD.unpack(take(WORD.size))
    title = take(units * 2)
    if not title.endswith(b'\0\0'):
        raise ValueError(f'Unterminated SDK Event Viewer provider name at {offset:#x}')
    title_id = title.decode('utf-16-le', 'surrogatepass').partition('\0')[0]
    length, = WORD.unpack(take(WORD.size))
    xml = take(length).decode('utf-8', 'surrogateescape')
    return dict(kind='event_viewer_schema', title_id=title_id, xml=xml)


def _read_event_notification(stream, end, offset):
    prefix_size = EVENT_HEADER.size + WORD.size
    error = f'Invalid SDK Event Viewer event extent at {offset:#x}'
    available = end - stream.tell()
    if available < prefix_size:
        raise ValueError(error)
    prefix = stream.read(prefix_size)
    if len(prefix) != prefix_size:
        raise ValueError(error)
    size, title, target, category, event_type, timestamp, duration = EVENT_HEADER.unpack_from(prefix)
    length, = WORD.unpack_from(prefix, EVENT_HEADER.size)
    if size != EVENT_HEADER.size - 4 + length or length != available - prefix_size:
        raise ValueError(error)
    payload = stream.read(length)
    if len(payload) != length:
        raise ValueError(error)
    return dict(kind='event_viewer_notification', event_target_id=target, category=category, type=event_type,
                title_id=title.rstrip(b'\0').decode('utf-8', 'surrogateescape'),
                timestamp_us=timestamp, duration_ms=duration, payload_hex=payload.hex())


def sdk_host_event_viewer(stream, target_id=None, *, follow=False, schemas=True, events=True):
    """Yield Event Viewer notifications in original IPC order."""
    offset = stream.tell()
    extent = stream.seek(0, os.SEEK_END)
    stream.seek(offset)
    while offset < extent:
        header = stream.read(IPC_HEADER.size)
        if len(header) != IPC_HEADER.size:
            if follow:
                stream.seek(offset)
                return
            raise ValueError(f'Truncated SDK IPC header at {offset:#x}')
        _, size, _, _ = IPC_HEADER.unpack(header)
        end = offset + IPC_HEADER.size + size
        prefix_size = min(size, NOTIFICATION_HEADER.size + WORD.size)
        prefix = stream.read(prefix_size) if end <= extent else b''
        if end > extent or len(prefix) != prefix_size:
            if follow:
                stream.seek(offset)
                return
            raise ValueError(f'Truncated SDK IPC body at {offset:#x}')
        event = None
        if len(prefix) >= NOTIFICATION_HEADER.size:
            kind, message_type = NOTIFICATION_HEADER.unpack_from(prefix)
            if (kind, message_type) == (NOTIFICATION, QUERY_ERROR):
                expected = NOTIFICATION_HEADER.size + 2 * WORD.size
                if size < expected:
                    raise ValueError(f'Truncated SDK Event Viewer query error at {offset:#x}')
                observed, = WORD.unpack_from(prefix, NOTIFICATION_HEADER.size)
                if target_id is None or target_id == observed:
                    value = stream.read(WORD.size)
                    if len(value) != WORD.size:
                        raise ValueError(f'Truncated SDK Event Viewer query error at {offset:#x}')
                    result, = WORD.unpack(value)
                    event = dict(kind='event_query_error', result=result)
            elif schemas and (kind, message_type) == (NOTIFICATION, XML_CHANGED):
                if len(prefix) < NOTIFICATION_HEADER.size + WORD.size:
                    raise ValueError(f'Truncated SDK Event Viewer XML notification at {offset:#x}')
                observed, = WORD.unpack_from(prefix, NOTIFICATION_HEADER.size)
                if target_id is None or target_id == observed:
                    event = _read_xml_changed(stream, end, offset)
            elif events and (kind, message_type) == (NOTIFICATION, EVENT_NOTIFICATION):
                if len(prefix) < NOTIFICATION_HEADER.size + WORD.size:
                    raise ValueError(f'Truncated SDK Event Viewer event notification at {offset:#x}')
                observed, = WORD.unpack_from(prefix, NOTIFICATION_HEADER.size)
                if target_id is None or target_id == observed:
                    event = _read_event_notification(stream, end, offset)
        stream.seek(end)
        if event is not None:
            yield dict(event, source='sdk_host', target_id=observed, message_offset=offset)
        offset = end


def sdk_host_query_errors(stream, target_id=None, *, follow=False):
    return sdk_host_event_viewer(stream, target_id, follow=follow, schemas=False, events=False)
