"""Native Target Manager file-serving events for the host's DRFP service."""
import struct
import time
from xml.etree import ElementTree


HOST_PROVIDER = '_TMSERVER_'
HOST_CATEGORY = 1
FILETIME_UNIX_EPOCH_US = 62_135_596_800_000_000
STAT_BYTES = 48
COMMON_FIELDS = (
    ('datasize', 'uint32', ''), ('titleid', 'array', 'cp_utf8'),
    ('targetid', 'uint32', ''), ('category', 'uint16', ''), ('id', 'uint16', ''),
    ('timestamp', 'uint64', 'filetime'), ('duration', 'uint32', ''),
    ('pid', 'uint32', '0hex'), ('tid', 'uint32', '0hex'), ('cptime', 'uint64', 'filetime'),
    ('systemtime', 'uint64', ''), ('localtime', 'uint64', 'unixtime'),
)
PATH_FIELDS = (('reqpath', 'string'), ('path', 'string'), ('filename', 'string'))
HANDLE = (('handle', 'uint32'),)
OFFSET = (('offset', 'uint64'),)
STAT = (('stat', 'sceDeciStat'),)
CHANGE = (('change', 'uint32'),)
MODES = (('mode', 'uint32'),)

# PSP2 Target Manager 3.60 emits category 1 with the direct USB request
# opcode as the event ID. Its alternate legacy schema uses different IDs.
FILE_EVENTS = {
    4: ('open', HANDLE + PATH_FIELDS + MODES + (('flags', 'uint32'),)),
    6: ('close', HANDLE),
    8: ('read', HANDLE + OFFSET + (('reqbytes', 'uint32'), ('bytesread', 'uint32'))),
    10: ('write', HANDLE + OFFSET + (('reqbytes', 'uint32'), ('byteswritten', 'uint32'))),
    12: ('fstat', HANDLE + STAT),
    14: ('stat', PATH_FIELDS + STAT),
    16: ('mkdir', PATH_FIELDS),
    18: ('rmdir', PATH_FIELDS),
    20: ('opendir', HANDLE + PATH_FIELDS),
    22: ('closedir', HANDLE),
    24: ('readdir', HANDLE + (('entries', 'uint32'),)),
    26: ('ftruncate', HANDLE + OFFSET),
    28: ('truncate', PATH_FIELDS + OFFSET),
    30: ('rename', (('fnfrom', 'string'), ('fnto', 'string'))),
    32: ('unlink', PATH_FIELDS),
    38: ('create', PATH_FIELDS + MODES),
    40: ('fchstat', HANDLE + CHANGE + STAT),
    42: ('chstat', PATH_FIELDS + CHANGE + STAT),
    44: ('translatepath', PATH_FIELDS + (('result_path', 'string'),)),
}
PATH_OFFSETS = {4: 0x10, 14: 0x08, 16: 0x0c, 18: 0x08, 20: 0x08, 28: 0x10,
                32: 0x08, 38: 0x10, 42: 0x40, 44: 0x08}
STAT_FIELDS = (('mode', 'uint32'), ('deviceinfo', 'uint32'), ('nodeinfo', 'uint64'),
               ('size', 'uint64'), ('atime', 'uint64'), ('mtime', 'uint64'), ('ctime', 'uint64'))


def host_schema(common_fields=COMMON_FIELDS[:7]):
    def field(parent, name, kind, display=None):
        node = ElementTree.SubElement(parent, 'field', name=name, type=kind, eng=name)
        if display or kind == 'string':
            node.set('display_as', display or 'cp_utf8')
        return node

    root = ElementTree.Element('root')
    header = ElementTree.SubElement(root, 'header', id='0', eng='Header')
    for name, kind, display in common_fields:
        node = field(header, name, kind, display)
        if kind == 'array':
            node.set('length', '12')
    types = ElementTree.SubElement(root, 'types')
    stat = ElementTree.SubElement(types, 'type', name='sceDeciStat')
    for name, kind in STAT_FIELDS:
        field(stat, name, kind, 'filetime' if name in ('atime', 'mtime', 'ctime') else None)
    result = ElementTree.SubElement(types, 'type', name='sceDRFPResult')
    field(result, 'code', 'uint32', '0hex')
    categories = ElementTree.SubElement(root, 'categories')
    category = ElementTree.SubElement(categories, 'category', id=str(HOST_CATEGORY), name='drfp',
                                      eng='File serving')
    for opcode, (name, fields) in FILE_EVENTS.items():
        event = ElementTree.SubElement(category, 'event', id=str(opcode), name=name, eng=name.upper())
        for label, kind in fields:
            field(event, label, kind)
        field(event, 'result', 'sceDRFPResult')
    return ElementTree.tostring(root, encoding='unicode')


def utf8z(text):
    return text.encode('utf-8', errors='surrogateescape') + b'\0'


class HostFileEvents:
    def __init__(self, emit, read_string, host_path):
        self.emit = emit
        self.read_string = read_string
        self.host_path = host_path
        self.writes = {}

    def path_fields(self, text):
        name = text.replace('\\', '/').rstrip('/').rsplit('/', 1)[-1]
        return utf8z(text) + utf8z(self.host_path(text)) + utf8z(name)

    def publish(self, opcode, stamp, result, data):
        utc_us, start_ns = stamp
        duration = min((time.monotonic_ns() - start_ns) // 1_000_000, 0xffffffff)
        self.emit(dict(kind='file_serving', title_id=HOST_PROVIDER, category=HOST_CATEGORY, type=opcode,
                       timestamp_us=utc_us + FILETIME_UNIX_EPOCH_US, duration_ms=duration,
                       published_utc_us=time.time_ns() // 1000,
                       payload_hex=(data + struct.pack('<I', result)).hex()))

    def request(self, opcode, request, stamp, result, reply):
        if opcode not in FILE_EVENTS:
            return
        data = b''
        if opcode in PATH_OFFSETS:
            text, _ = self.read_string(request, PATH_OFFSETS[opcode])
            data = self.path_fields(text)
        if opcode == 4:
            flags, mode = struct.unpack_from('<II', request, 8)
            data = reply[:4].ljust(4, b'\0') + data + struct.pack('<II', mode, flags)
        elif opcode in (6, 12, 22, 24, 26, 40):
            handle, = struct.unpack_from('<I', request, 8)
            data = struct.pack('<I', handle)
            if opcode == 6:
                self.writes.pop(handle, None)
        if opcode in (12, 14):
            data += reply[:STAT_BYTES].ljust(STAT_BYTES, b'\0')
        elif opcode == 20:
            data = reply[:4].ljust(4, b'\0') + data
        elif opcode == 24:
            data += reply[0x34:0x38].ljust(4, b'\0')
        elif opcode in (26, 28):
            data += struct.pack('<Q', struct.unpack_from('<Q', request, 0x10 if opcode == 26 else 8)[0])
        elif opcode == 30:
            old, next_offset = self.read_string(request, 8)
            new, _ = self.read_string(request, next_offset)
            data = utf8z(self.host_path(old)) + utf8z(self.host_path(new))
        elif opcode == 38:
            data += struct.pack('<I', struct.unpack_from('<I', request, 12)[0])
        elif opcode in (40, 42):
            offset = 12 if opcode == 40 else 8
            change, = struct.unpack_from('<I', request, offset)
            data += struct.pack('<I', change) + request[0x10:0x40].ljust(STAT_BYTES, b'\0')
        elif opcode == 44:
            data += b'\0'
        self.publish(opcode, stamp, result, data)

    def read(self, handle, offset, requested, transferred, stamp, result):
        self.publish(8, stamp, result, struct.pack('<IQII', handle, offset, requested, transferred))

    def write(self, handle, offset, requested, transferred, more, stamp, result):
        origin, first, pending_bytes, written = self.writes.pop(handle, (stamp, offset, 0, 0))
        requested += pending_bytes
        transferred += written
        if more:
            self.writes[handle] = origin, first, requested, transferred
        else:
            self.publish(10, origin, result, struct.pack('<IQII', handle, first, requested, transferred))
