#!/usr/bin/env python3
"""Collect and inspect Vita dumps and matching ELF symbols in a local crash service."""
import argparse
from contextlib import contextmanager
import csv
from email.message import Message
from email.parser import BytesHeaderParser
from email.policy import default
import gzip
import hashlib
import io
import json
import mmap
import os
from pathlib import Path
import re
import secrets
import sqlite3
import struct
import sys
import tempfile
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from core_exceptions import select_exception_thread
from core_bridge import Core, Symbols, decode, sdk_elf_fingerprint


MAX_DUMP = 64 * 1024 * 1024
MAX_CORE = 256 * 1024 * 1024
MAX_PART_HEADER = 4096
MAX_COMMENT = 64 * 1024
MIB = 1 << 20
SDK_UPLOAD_OVERHEAD = MAX_COMMENT + 2 * MAX_PART_HEADER + 256
SDK_UPLOAD_LIMIT = MAX_DUMP + SDK_UPLOAD_OVERHEAD
TITLE_ID = re.compile(r'[A-Z0-9]{9}')
VERSION = re.compile(r'[0-9A-Za-z._-]{1,32}')
SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY, title TEXT NOT NULL, version TEXT NOT NULL,
    digest TEXT NOT NULL, module TEXT NOT NULL, segment INTEGER NOT NULL,
    base INTEGER NOT NULL, address INTEGER NOT NULL,
    reason INTEGER NOT NULL, received TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS symbols (
    title TEXT NOT NULL, version TEXT NOT NULL, module TEXT NOT NULL, digest TEXT NOT NULL,
    PRIMARY KEY(title, version, module)
);
CREATE TABLE IF NOT EXISTS sdk_uploads (
    report_id INTEGER PRIMARY KEY REFERENCES reports(id),
    filename TEXT NOT NULL, comment TEXT
);
CREATE TABLE IF NOT EXISTS report_fingerprints (
    report_id INTEGER PRIMARY KEY REFERENCES reports(id), fingerprint INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS fingerprint_symbols (
    title TEXT NOT NULL, version TEXT NOT NULL, module TEXT NOT NULL,
    fingerprint INTEGER NOT NULL, digest TEXT NOT NULL,
    PRIMARY KEY(title, version, module, fingerprint)
);
"""
REPORT_COLUMNS = 'r.*, s.filename, s.comment, f.fingerprint'
REPORT_TABLES = ('reports r LEFT JOIN sdk_uploads s ON s.report_id = r.id '
                 'LEFT JOIN report_fingerprints f ON f.report_id = r.id')
REPORT_FILTERS = {'title': 'r.title', 'version': 'r.version', 'module': 'r.module',
                  'segment': 'r.segment', 'offset': '(r.address - r.base)', 'reason': 'r.reason',
                  'fingerprint': 'f.fingerprint'}
REPORT_ORDER = {'recent': 'r.received DESC,r.id DESC', 'oldest': 'r.received ASC,r.id ASC'}
GROUP_ORDER = {'frequency': 'count DESC,title,version,module,offset,segment,reason,f.fingerprint',
               'recent': 'MAX(r.received) DESC,MAX(r.id) DESC,title,version,module,offset,segment,reason,f.fingerprint'}
REPORT_CSV = ('id', 'title', 'version', 'module', 'segment', 'base', 'address', 'offset',
              'reason', 'fingerprint', 'received', 'sha256', 'filename', 'comment')
GROUP_CSV = ('title', 'version', 'module', 'segment', 'offset', 'reason', 'fingerprint',
             'count', 'symbol', 'symbol_binding')


def load_minidump(data):
    if data[:2] == b'\x1f\x8b':
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as source:
            data = source.read(MAX_CORE + 1)
        if len(data) > MAX_CORE:
            raise ValueError('Decompressed dump exceeds the service limit')
        if data[:4] != b'\x7fELF':
            raise ValueError('Expected Vita ELF core data inside gzip')
    return Core(data)


def validate_identity(title, version):
    if not TITLE_ID.fullmatch(title) or not VERSION.fullmatch(version):
        raise ValueError('Invalid title ID or version')


def report_query(query, orders, default_order):
    fields = parse_qs(query, keep_blank_values=True, strict_parsing=True) if query else {}
    if any(len(values) != 1 for values in fields.values()):
        raise ValueError('Each report query parameter can appear once')
    params = {name: values[0] for name, values in fields.items()}
    order = params.pop('order', default_order)
    output = params.pop('format', 'json')
    limit = int(params.pop('limit', '-1'), 10)
    offset = int(params.pop('skip', '0'), 10)
    if (order not in orders or output not in ('json', 'csv')
            or not -1 <= limit < 1 << 63 or not 0 <= offset < 1 << 63
            or set(params) - set(REPORT_FILTERS)):
        raise ValueError('Invalid report query, order, or pagination')
    if any(name in params and not pattern.fullmatch(params[name])
           for name, pattern in (('title', TITLE_ID), ('version', VERSION))):
        raise ValueError('Invalid title ID or version')
    for name in ('segment', 'offset', 'reason', 'fingerprint'):
        if name in params:
            number = int(params[name], 16 if params[name].lower().startswith('0x') else 10)
            if not 0 <= number <= 0xffffffff:
                raise ValueError('Report addresses and reasons must be unsigned 32-bit values')
            params[name] = number
    return params, orders[order], limit, offset, output


def report_where(filters):
    clause = ' AND '.join(f'{REPORT_FILTERS[field]} = ?' for field in filters)
    return (' WHERE ' + clause if clause else ''), tuple(filters.values())


def report_record(row):
    report = dict(row)
    report['sha256'] = report.pop('digest')
    if report.get('fingerprint') is None:
        report.pop('fingerprint', None)
    return report


def report_csv(rows, fields):
    out = io.StringIO(newline='')
    writer = csv.DictWriter(out, fieldnames=fields)
    writer.writeheader()
    for row in rows:
        cells = {}
        for field in fields:
            value = row.get(field)
            # Leave report text inert when opened in a spreadsheet.
            if isinstance(value, str) and value.lstrip().startswith(('=', '+', '-', '@')):
                value = "'" + value
            cells[field] = value
        writer.writerow(cells)
    return out.getvalue().encode('utf-8')


def sdk_upload(content_type, data, max_dump=MAX_DUMP, *, view=False):
    """Extract the stock uploader's corefile and optional UTF-8 comment."""
    envelope = Message()
    envelope['Content-Type'] = content_type
    boundary = envelope.get_boundary('')
    if (envelope.get_content_type() != 'multipart/form-data'
            or not re.fullmatch(r"[0-9A-Za-z'()+_,./:=? -]{1,70}", boundary)):
        raise ValueError('Expected a multipart/form-data core upload')
    marker = b'--' + boundary.encode('ascii')
    opening = marker + b'\r\n'
    # Firmware 3.65 sends a CRLF before its first multipart delimiter.
    cursor = 2 if data[:2] == b'\r\n' else 0
    if data[cursor:cursor + len(opening)] != opening:
        raise ValueError('Missing core upload boundary')
    delimiter = re.compile(rb'\r\n' + re.escape(marker) + rb'(\r\n|--(?=\r\n|\Z))')
    cursor += len(opening)
    filename, comment, extent = None, None, None
    for part, mime, limit in (('corefile', 'application/octet-stream', max_dump),
                              ('comment', 'text/plain', MAX_COMMENT)):
        header_end = data.find(b'\r\n\r\n', cursor, cursor + MAX_PART_HEADER + 4)
        if header_end == -1:
            raise ValueError('Invalid core upload part header')
        fields = BytesHeaderParser(policy=default).parsebytes(data[cursor:header_end])
        if (fields.defects or len(fields.get_all('Content-Disposition', ())) != 1
                or len(fields.get_all('Content-Type', ())) != 1
                or fields.get('Content-Transfer-Encoding') is not None
                or fields.get_content_disposition() != 'form-data'
                or fields.get_param('name', header='Content-Disposition') != part
                or fields.get_content_type() != mime):
            raise ValueError(f'Expected the native {part} part')
        start = header_end + 4
        end = delimiter.search(data, start)
        if end is None or end.start() - start > limit:
            raise ValueError(f'Invalid {part} extent')
        name = fields.get_filename('')
        if part == 'corefile':
            if (not name.lower().endswith('.psp2dmp') or len(name) > 255
                    or re.search(r'[/\\\x00-\x1f\x7f]', name) or end.start() == start):
                raise ValueError('Invalid corefile name or extent')
            filename, extent = name, slice(start, end.start())
        else:
            if name != filename[:-len('.psp2dmp')] + '-comment.txt':
                raise ValueError('Mismatched core upload comment filename')
            comment = data[start:end.start()].decode('utf-8')
        cursor = end.end()
        if end[1] == b'--':
            remainder = len(data) - cursor
            if remainder and (remainder != 2 or data[cursor:] != b'\r\n'):
                raise ValueError('Trailing data after the core upload')
            return (memoryview(data)[extent] if view else data[extent]), filename, comment
    raise ValueError('Unexpected extra core upload part')


class BufferReader(io.RawIOBase):
    """Read a bytes-like HTTP body or multipart slice in bounded chunks."""
    def __init__(self, data):
        self.data = data
        self.offset = 0

    def readable(self):
        return True

    def readinto(self, output):
        size = min(len(output), len(self.data) - self.offset)
        output[:size] = self.data[self.offset:self.offset + size]
        self.offset += size
        return size


def crash_metadata(data, max_core, directory):
    if data[:2] != b'\x1f\x8b':
        if len(data) > max_core:
            raise ValueError('Dump exceeds the expanded size limit')
        return decode(Core(data, include_segments=False))
    with tempfile.TemporaryFile(dir=directory) as expanded, io.BufferedReader(BufferReader(data)) as compressed:
        with gzip.GzipFile(fileobj=compressed) as source:
            size = 0
            while chunk := source.read(min(MIB, max_core - size + 1)):
                size += len(chunk)
                if size > max_core:
                    raise ValueError('Decompressed dump exceeds the service limit')
                expanded.write(chunk)
        if not size:
            raise ValueError('Compressed dump contains no Vita ELF data')
        expanded.flush()
        with mmap.mmap(expanded.fileno(), size, access=mmap.ACCESS_READ) as image:
            if image[:4] != b'\x7fELF':
                raise ValueError('Expected Vita ELF core data inside gzip')
            return decode(Core(image, include_segments=False))


def crash_location(data, max_core=MAX_CORE, directory=None):
    decoded = crash_metadata(data, max_core, directory)
    fault = select_exception_thread(decoded['threads'])
    if fault is None:
        raise ValueError('Dump contains no Vita thread records')
    address = fault['pc'] or ((fault['registers'] or {}).get('r') or [0])[-1]
    module_name, segment_index, base, fingerprint = '', 0, 0, None
    for module in decoded['modules']:
        for segment in module['segments']:
            if segment['start'] <= (address & ~1) < segment['start'] + segment['size']:
                module_name, segment_index, base = module['name'], segment['index'], segment['start']
                fingerprint = module['fingerprint'] or None
                break
        if module_name:
            break
    return module_name, segment_index, base, address & ~1, fault['stop_reason'], fingerprint


def load_segments(data):
    if len(data) < 52 or data[:6] != b'\x7fELF\x01\x01' or struct.unpack_from('<H', data, 18)[0] != 40:
        raise ValueError('Expected a little-endian ARM ELF for symbols')
    offset, = struct.unpack_from('<I', data, 28)
    width, count = struct.unpack_from('<HH', data, 42)
    if width < 32 or offset + width * count > len(data):
        raise ValueError('Invalid ELF program headers')
    result = []
    for i in range(count):
        kind, _, address, _, _, extent, _, _ = struct.unpack_from('<8I', data, offset + i * width)
        if kind == 1:
            result.append((address, extent))
    if not result:
        raise ValueError('ELF has no loadable segments')
    return result


class CrashStore:
    def __init__(self, root, max_dump=MAX_DUMP, max_core=MAX_CORE):
        self.root = root
        self.max_dump = max_dump
        self.max_core = max_core
        self.blobs = root / 'blobs'
        self.blobs.mkdir(parents=True, exist_ok=True)
        self.database = root / 'crashes.sqlite'
        with self.connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.database)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def put(self, blob):
        digest = hashlib.sha256(blob).hexdigest()
        path = self.blobs / digest
        temp = self.blobs / ('.' + secrets.token_hex(16))
        try:
            with temp.open('xb') as output:
                output.write(blob)
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)
        return digest

    def report(self, title, version, data, *, sdk=None):
        *location, fingerprint = crash_location(data, self.max_core, self.root)
        digest = self.put(data)
        with self.connect() as db:
            if sdk is not None:
                # Retried stock uploads should keep the same report ID.
                db.execute('BEGIN IMMEDIATE')
                previous = db.execute(
                    'SELECT r.id FROM reports r JOIN sdk_uploads s ON s.report_id=r.id '
                    'WHERE r.title=? AND r.version=? AND r.digest=? AND s.filename=? AND s.comment IS ?',
                    (title, version, digest, *sdk)).fetchone()
                if previous:
                    if fingerprint is not None:
                        db.execute('INSERT OR IGNORE INTO report_fingerprints VALUES(?,?)',
                                   (previous['id'], fingerprint))
                    return dict(id=previous['id'], sha256=digest)
            cursor = db.execute('INSERT INTO reports(title,version,digest,module,segment,base,address,reason) '
                                'VALUES(?,?,?,?,?,?,?,?)',
                                (title, version, digest, *location))
            if sdk is not None:
                db.execute('INSERT INTO sdk_uploads VALUES(?,?,?)', (cursor.lastrowid, *sdk))
            if fingerprint is not None:
                db.execute('INSERT INTO report_fingerprints VALUES(?,?)', (cursor.lastrowid, fingerprint))
            return dict(id=cursor.lastrowid, sha256=digest)

    def add_symbols(self, title, version, module, data):
        load_segments(data)
        digest = self.put(data)
        kind, = struct.unpack_from('<H', data, 16)
        fingerprint = sdk_elf_fingerprint(self.blobs / digest, kind)
        with self.connect() as db:
            if fingerprint is not None:
                db.execute('INSERT OR REPLACE INTO fingerprint_symbols VALUES(?,?,?,?,?)',
                           (title, version, module, fingerprint, digest))
            else:
                db.execute('INSERT OR REPLACE INTO symbols VALUES(?,?,?,?)', (title, version, module, digest))
        result = dict(sha256=digest)
        if fingerprint is not None:
            result['fingerprint'] = fingerprint
        return result

    def reports(self, filters, order, limit, skip):
        where, bindings = report_where(filters)
        request = (f'SELECT {REPORT_COLUMNS},r.address-r.base AS offset FROM {REPORT_TABLES}'
                   f'{where} ORDER BY {order} LIMIT ? OFFSET ?')
        with self.connect() as db:
            return [report_record(row) for row in db.execute(request, (*bindings, limit, skip))]

    def symbol_for(self, db, title, version, module, fingerprint):
        key = title, version, module
        if fingerprint:
            matched = db.execute(
                'SELECT digest FROM fingerprint_symbols WHERE title=? AND version=? AND module=? AND fingerprint=?',
                (*key, fingerprint)).fetchone()
            if matched:
                return self.blobs / matched['digest'], 'fingerprint'
        explicit = db.execute('SELECT digest FROM symbols WHERE title=? AND version=? AND module=?',
                              key).fetchone()
        if explicit:
            elf = self.blobs / explicit['digest']
            if fingerprint:
                # Older stores can have a fingerprinted ELF in the generic slot.
                with elf.open('rb') as source:
                    source.seek(16)
                    kind, = struct.unpack('<H', source.read(2))
                stored = sdk_elf_fingerprint(elf, kind)
                if stored is not None:
                    return (elf, 'fingerprint') if stored == fingerprint else (None, None)
            return elf, 'title_version_module'
        return None, None

    def groups(self, filters=None, order=GROUP_ORDER['frequency'], limit=-1, skip=0):
        where, bindings = report_where(filters or {})
        with self.connect() as db:
            rows = [dict(row) for row in db.execute(
                'SELECT title,version,module,segment,address-base AS offset,reason,f.fingerprint,COUNT(*) AS count '
                f'FROM reports r LEFT JOIN report_fingerprints f ON f.report_id=r.id{where} '
                'GROUP BY title,version,module,segment,address-base,reason,f.fingerprint '
                f'ORDER BY {order} LIMIT ? OFFSET ?', (*bindings, limit, skip))]
            for row in rows:
                fingerprint = row['fingerprint']
                if fingerprint is None:
                    del row['fingerprint']
                elf, binding = self.symbol_for(db, row['title'], row['version'], row['module'], fingerprint)
                if elf and row['segment']:
                    loads = load_segments(elf.read_bytes())
                    if row['segment'] <= len(loads):
                        base, extent = loads[row['segment'] - 1]
                        address = base + row['offset']
                        lookup = Symbols(None, ())
                        lookup.elf = elf
                        lookup.ranges = [(base, base + extent, 0)]
                        row['symbol'] = lookup.lookup([address])[address]
                        row['symbol_binding'] = binding
        return rows

    def stack(self, report_id):
        from psp2coreview import DumpView

        with self.connect() as db, tempfile.TemporaryDirectory(prefix='psp2-crash-stack-') as directory:
            report = db.execute('SELECT * FROM reports WHERE id=?', (report_id,)).fetchone()
            if report is None:
                raise ValueError(f'Unknown report ID {report_id}')
            path = self.blobs / report['digest']
            view = DumpView(Path(directory), io.StringIO(), (), None)
            view.load_snapshot(path, report['digest'][:32], report['digest'])
            bindings = []
            for module in view.info['modules']:
                elf, binding = self.symbol_for(db, report['title'], report['version'],
                                               module['name'], module['fingerprint'])
                if elf is not None:
                    symbols = Symbols(elf, [module])
                    if symbols.ranges:
                        view.symbols.append((elf, symbols))
                        view.module_symbols[module['uid']] = elf
                        bindings.append(dict(module=module['name'], sha256=elf.name, binding=binding))
            return dict(report_id=report_id, thread=view.attached_thread()['uid'],
                        symbols=bindings, frames=view.frame_rows())


class Requests(BaseHTTPRequestHandler):
    def log_request(self, code='-', size='-'):
        path = unquote(getattr(self, 'path', '').partition('?')[0])
        if path.startswith('/sdk-upload/'):
            self.log_message('"%s /sdk-upload %s" %s %s', self.command, self.request_version, code, size)
        else:
            super().log_request(code, size)

    def send_json(self, code, value):
        payload = json.dumps(value).encode() + b'\n'
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def authorized(self):
        header = self.headers.get('Authorization', '')
        if secrets.compare_digest(header.encode(), self.server.authorization):
            return True
        self.send_json(401, {'error': 'Authorization required'})
        return False

    def do_GET(self):
        if not self.authorized():
            return
        url = urlsplit(self.path)
        if url.path in ('/reports', '/groups'):
            groups = url.path == '/groups'
            try:
                filters, order, limit, skip, output = report_query(
                    url.query, GROUP_ORDER if groups else REPORT_ORDER, 'frequency' if groups else 'recent')
            except ValueError as error:
                self.send_json(400, {'error': str(error)})
                return
            query = self.server.store.groups if groups else self.server.store.reports
            rows = query(filters, order, limit, skip)
            if output == 'csv':
                data = report_csv(rows, GROUP_CSV if groups else REPORT_CSV)
                self.send_response(200)
                self.send_header('Content-Type', 'text/csv; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Content-Disposition', f'attachment; filename="{url.path[1:]}.csv"')
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_json(200, rows)
            return
        match = re.fullmatch(r'/reports/([0-9]{1,19})(/dump)?', url.path)
        if match and int(match[1]) < 1 << 63:
            with self.server.store.connect() as db:
                row = db.execute(f'SELECT {REPORT_COLUMNS} FROM {REPORT_TABLES} WHERE r.id=?',
                                 (int(match[1]),)).fetchone()
            if row:
                if match[2] is None:
                    self.send_json(200, report_record(row))
                    return
                with (self.server.store.blobs / row['digest']).open('rb') as source:
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/octet-stream')
                    self.send_header('Content-Length', str(os.fstat(source.fileno()).st_size))
                    self.end_headers()
                    while chunk := source.read(65536):
                        self.wfile.write(chunk)
                return
        self.send_json(404, {'error': 'Unknown report or route'})

    @contextmanager
    def read_upload(self, limit):
        lengths = self.headers.get_all('Content-Length', ())
        if len(lengths) != 1 or self.headers.get('Transfer-Encoding') is not None:
            raise ValueError('Expected an upload with one Content-Length')
        size = int(lengths[0])
        if not 0 < size <= limit:
            raise ValueError('Invalid upload extent')
        self.connection.settimeout(30)
        with tempfile.TemporaryFile(dir=self.server.store.root) as upload:
            remaining = size
            while remaining:
                chunk = self.rfile.read(min(remaining, MIB))
                if not chunk:
                    raise ValueError('Truncated upload')
                upload.write(chunk)
                remaining -= len(chunk)
            upload.flush()
            with mmap.mmap(upload.fileno(), size, access=mmap.ACCESS_READ) as data:
                yield data

    def do_POST(self):
        parts = [unquote(part) for part in urlsplit(self.path).path.strip('/').split('/')]
        if parts[0] == 'sdk-upload':
            return self.post_sdk(parts)
        if not self.authorized():
            return
        if len(parts) not in (3, 4) or parts[0] not in ('reports', 'symbols'):
            self.send_json(404, {'error': 'Unknown route'})
            return
        try:
            title, version = parts[1:3]
            validate_identity(title, version)
            with self.read_upload(self.server.store.max_dump) as data:
                if parts[0] == 'reports' and len(parts) == 3:
                    result = self.server.store.report(title, version, data)
                elif parts[0] == 'symbols' and len(parts) == 4 and 0 < len(parts[3]) <= 255:
                    result = self.server.store.add_symbols(title, version, parts[3], data)
                else:
                    raise ValueError('Supply the module name when uploading symbols')
        except (ValueError, OSError, EOFError, struct.error, zlib.error) as error:
            self.send_json(400, {'error': str(error)})
            return
        self.send_json(201, result)

    def post_sdk(self, parts):
        key = getattr(self.server, 'sdk_upload_token', None)
        if len(parts) != 4 or key is None or not secrets.compare_digest(parts[1].encode(), key):
            self.send_json(404, {'error': 'Unknown route'})
            return
        try:
            title, version = parts[2:]
            validate_identity(title, version)
            store = self.server.store
            with self.read_upload(store.max_dump + SDK_UPLOAD_OVERHEAD) as data:
                dump, filename, comment = sdk_upload(self.headers.get('Content-Type', ''), data, store.max_dump, view=True)
                with dump:
                    result = store.report(title, version, dump, sdk=(filename, comment))
        except (ValueError, OSError, EOFError, struct.error, zlib.error) as error:
            self.send_json(400, {'error': str(error)})
            return
        # The 3.65 uploader compares the response code with HTTP 200.
        self.send_json(200, result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('storage', type=Path)
    parser.add_argument('--bind', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8782)
    parser.add_argument('--max-upload-mib', type=int, default=MAX_DUMP // MIB,
                        help='maximum uploaded dump or symbol size in MiB')
    parser.add_argument('--max-expanded-mib', type=int, default=MAX_CORE // MIB,
                        help='maximum expanded dump size in MiB')
    parser.add_argument('--report-stack', type=int, metavar='ID',
                        help='print a saved report stack from disk with local GDB')
    args = parser.parse_args()
    if args.max_upload_mib <= 0 or args.max_expanded_mib <= 0:
        parser.error('Upload and expanded size limits must be positive')
    if args.report_stack is not None:
        if not 0 < args.report_stack < 1 << 63:
            parser.error('Expected a positive report ID')
        if not (args.storage / 'crashes.sqlite').is_file():
            parser.error('Expected an existing crash report store')
        print(json.dumps(CrashStore(args.storage).stack(args.report_stack), indent=2))
        return
    token = os.environ.get('PSP2_CRASH_TOKEN')
    if not token:
        parser.error('Set PSP2_CRASH_TOKEN for authorized uploads and downloads')
    sdk_token = os.environ.get('PSP2_CRASH_SDK_TOKEN')
    if sdk_token is not None and not re.fullmatch(r'[A-Za-z0-9_-]+', sdk_token):
        parser.error('PSP2_CRASH_SDK_TOKEN must contain URL-safe characters')
    with ThreadingHTTPServer((args.bind, args.port), Requests) as server:
        server.authorization = ('Bearer ' + token).encode()
        server.sdk_upload_token = sdk_token.encode() if sdk_token is not None else None
        server.store = CrashStore(args.storage, args.max_upload_mib * MIB, args.max_expanded_mib * MIB)
        print(f'Vita crash service listening on {server.server_address}', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'crash_server: {error}')
