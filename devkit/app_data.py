#!/usr/bin/env python3
"""Manage DevKit files and title-data mounts through native RDRFP."""
import argparse
from codecs import BOM_UTF16_BE, BOM_UTF16_LE, BOM_UTF32_BE, BOM_UTF32_LE
from contextlib import contextmanager
from errno import EACCES, EEXIST, EINVAL, ENOENT, EOVERFLOW
from io import TextIOWrapper
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import sys
from tempfile import NamedTemporaryFile
import time
from uuid import uuid4

from deci4p_client import Pipe
from deci4p_wire import WORD, encode_string
from error_names import name as error_name
from host_compat import normalize_socket_argv
from title_lifecycle import TITLE_ID


RDRFP = 0x12000
OPTIONS, OPEN, CLOSE, READ, WRITE, FSTAT, STAT = range(0x02, 0x10, 2)
MKDIR, RMDIR, OPENDIR, CLOSEDIR, READDIR = range(0x10, 0x1a, 2)
FTRUNCATE, TRUNCATE, RENAME, UNLINK, DEVICES, FCHSTAT, CHSTAT = range(0x1a, 0x28, 2)
MOUNT, UNMOUNT = 0x28, 0x2a
DEVICE_READY = 0x40
COMMAND_NAMES = {
    OPTIONS: 'GET_OPTIONS',
    OPEN: 'OPEN',
    CLOSE: 'CLOSE',
    READ: 'READ',
    WRITE: 'WRITE',
    FSTAT: 'FSTAT',
    STAT: 'STAT',
    MKDIR: 'MKDIR',
    RMDIR: 'RMDIR',
    OPENDIR: 'OPENDIR',
    CLOSEDIR: 'CLOSEDIR',
    READDIR: 'READDIR',
    FTRUNCATE: 'FTRUNCATE',
    TRUNCATE: 'TRUNCATE',
    RENAME: 'RENAME',
    UNLINK: 'UNLINK',
    DEVICES: 'GET_DEVICE_LIST',
    FCHSTAT: 'FCHSTAT',
    CHSTAT: 'CHSTAT',
    MOUNT: 'MOUNT_APP_DATA',
    UNMOUNT: 'UMOUNT_APP_DATA',
}
REQUEST = struct.Struct('<II')
FILE_STAT = struct.Struct('<IIQQQQQ')
DEVICE = struct.Struct('<III4sQQI')
READ_PIECE = struct.Struct('<B3xHHI')
READ_LIMIT = 0x10000
FS_OPT_MAX_CONCURRENT = 0x10000000
READ_ONLY, WRITE_ONLY, CREATE, EXCLUSIVE = 1, 2, 0x200, 0x800
OWNER_READ_WRITE = 0x180
WRITE_FIRST = 4
PASSCODE_OFFSET = 32
PASSCODE_SIZE = 32
SAVEDATA_AREA = struct.pack('<B23x', 0x80)
VITA_UNIX_EPOCH_US = 62135596800000000


def mount_payload(title_id, passcode=None):
    if not TITLE_ID.fullmatch(title_id):
        raise ValueError('Expected a title ID such as VSDK00007')
    body = struct.pack('<8x16s', title_id.encode('ascii'))
    if passcode is None:
        return body
    if len(passcode) > PASSCODE_SIZE or b'\0' in passcode:
        raise ValueError('Expected at most 32 non-NUL passcode bytes')
    return body + passcode.ljust(40, b'\0')


def file_stat(data):
    if len(data) != FILE_STAT.size:
        raise ValueError('Invalid RDRFP file metadata')
    mode, device, file_id, size, last_read, modified, created = FILE_STAT.unpack(data)
    return dict(mode=mode, device=device, file_id=file_id, size=size,
                atime_us=last_read, mtime_us=modified, ctime_us=created)


def terminated_name(raw):
    if not raw or raw[-1] or b'\0' in raw[:-1]:
        raise ValueError('Invalid RDRFP name')
    return raw[:-1].decode('utf-8', errors='surrogateescape')


def device_record(data, offset):
    if offset + DEVICE.size > len(data):
        raise ValueError('Truncated RDRFP device record')
    size, _, flags, attributes, total, free, name_size = DEVICE.unpack_from(data, offset)
    end = offset + size
    if size != DEVICE.size + ((name_size + 3) & ~3) or end > len(data):
        raise ValueError('Invalid RDRFP device record extent')
    start = offset + DEVICE.size
    return dict(name=terminated_name(data[start:start + name_size]), type=flags, flags=flags,
                attributes=list(attributes), max_filename_length=int.from_bytes(attributes, 'little'),
                total_bytes=total, free_bytes=free, used_bytes=(total - free) % (1 << 64)), end


def device_ready(data):
    if len(data) < REQUEST.size + WORD.size:
        raise ValueError('Truncated RDRFP device notification')
    opcode, tag = REQUEST.unpack_from(data)
    if opcode != DEVICE_READY:
        raise ValueError('Expected a native RDRFP device notification')
    state, = WORD.unpack_from(data, REQUEST.size)
    item, end = device_record(data, REQUEST.size + WORD.size)
    if end != len(data):
        raise ValueError('Trailing bytes in RDRFP device notification')
    return dict(kind='file_device_ready', action=state, mounted=bool(state), tag=tag, device=item)


def target_time(ns):
    tick = VITA_UNIX_EPOCH_US + ns // 1000
    if not 0 <= tick < 1 << 64:
        raise OSError(EOVERFLOW, os.strerror(EOVERFLOW))
    return tick


def metadata_change(mode=None, atime_us=None, mtime_us=None, ctime_us=None):
    changes = ((0x01, mode), (0x08, ctime_us), (0x10, atime_us), (0x20, mtime_us))
    flags = sum(bit for bit, value in changes if value is not None)
    if not flags:
        raise ValueError('Specify at least one RDRFP metadata field to change')
    return flags, FILE_STAT.pack(mode or 0, 0, 0, 0, atime_us or 0, mtime_us or 0, ctime_us or 0)


def format_command(opcode):
    label = COMMAND_NAMES.get(opcode)
    return f'{opcode:#04x} ({label})' if label else f'{opcode:#04x}'


class RdrfpError(ValueError):
    def __init__(self, opcode, result):
        self.opcode = opcode
        self.result = result
        if opcode == MOUNT and result == 0x12080:
            detail = ' (title passcode mismatch)'
        else:
            label = error_name(result, rdrfp=True)
            detail = f' ({label})' if label else ''
        super().__init__(f'RDRFP command {format_command(opcode)} failed with result {result:#010x}{detail}')


def rdrfp_error_hint(error):
    """Return an actionable hint for common stock SceDeci4pRDrfp rejections, or None."""
    if error.result == RDRFP + EINVAL and error.opcode in (OPEN, MKDIR, CHSTAT, FCHSTAT, RENAME, UNLINK, RMDIR):
        return (
            'hint: stock SceDeci4pRDrfp rejects restricted paths or create modes (e.g. ux0:data/ '
            'or non-whitelisted partitions) with EINVAL; install deci4p_unlock.skprx '
            '(vita-devkit plugin install) or use a Memory Card:/... path if supported'
        )
    if error.result == RDRFP + EACCES:
        return (
            'hint: stock SceDeci4pRDrfp blocks protected partitions (such as ur0:, os0:, vs0:, or tai/); '
            'install deci4p_unlock.skprx (vita-devkit plugin install) to unlock full RDRFP access'
        )
    return None


class NoMatchingFiles(RdrfpError):
    """The basename pattern matched no file before any unlink."""


class AppData:
    def __init__(self, pipe):
        self.pipe = pipe
        self.tag = 0
        self.pending_writes = {}
        self.write_replies = {}
        self.max_concurrent_writes = None

    def send(self, opcode, data):
        for _ in range(0x10000):
            self.tag = (self.tag + 1) & 0xffff
            if self.tag not in self.pending_writes:
                self.pipe.send(REQUEST.pack(opcode, self.tag) + data)
                return self.tag
        raise ValueError('All RDRFP request IDs are in use')

    def response(self, opcode, tag):
        deadline = time.monotonic() + self.pipe.timeout
        while True:
            reply = self.write_replies.pop(tag, None) if opcode == WRITE else None
            if reply is None:
                reply = self.pipe.receive(deadline)
            if len(reply) < REQUEST.size:
                raise ValueError('Truncated RDRFP response')
            command, reply_tag = REQUEST.unpack_from(reply)
            reply_tag &= 0xffff
            if (command, reply_tag) == (opcode + 1, tag):
                break
            if command == 0xffffffff and reply_tag == tag:
                raise ValueError(f'RDRFP command {format_command(opcode)} is unsupported by the target')
            if command in (WRITE + 1, 0xffffffff) and reply_tag in self.pending_writes:
                self.write_replies[reply_tag] = reply
        if len(reply) < REQUEST.size + WORD.size:
            raise ValueError('Truncated RDRFP result')
        result, = WORD.unpack_from(reply, REQUEST.size)
        if result:
            raise RdrfpError(opcode, result)
        return reply[REQUEST.size + WORD.size:]

    def request(self, opcode, data=b''):
        return self.response(opcode, self.send(opcode, data))

    def command(self, opcode, data):
        if self.request(opcode, data):
            raise ValueError(f'Unexpected RDRFP command {format_command(opcode)} response data')

    def mount(self, title_id, passcode=b''):
        self.command(MOUNT, mount_payload(title_id, passcode))

    def unmount(self, title_id):
        self.command(UNMOUNT, mount_payload(title_id))

    def mount_savedata(self, mounted):
        self.command(MOUNT if mounted else UNMOUNT, SAVEDATA_AREA)

    def options(self):
        reply = self.request(OPTIONS)
        if len(reply) < WORD.size:
            raise ValueError('Truncated RDRFP options reply')
        count, = WORD.unpack_from(reply)
        options = []
        offset = WORD.size
        for _ in range(count):
            if offset + 8 > len(reply):
                raise ValueError('Truncated RDRFP option')
            identifier, size = struct.unpack_from('<II', reply, offset)
            offset += 8
            end = offset + ((size + 3) & ~3)
            if end > len(reply):
                raise ValueError('Invalid RDRFP option length')
            value = reply[offset:offset + size]
            kind = identifier >> 28
            row = dict(id=identifier, type_code=kind, data_hex=value.hex())
            if kind == 0:
                string, terminator, _ = value.partition(b'\0')
                if value and not terminator:
                    raise ValueError('Unterminated RDRFP option string')
                row.update(type='string', string_value=string.decode('utf-8', errors='replace'))
            elif kind in (1, 2):
                width = 4 * kind
                if size < width:
                    raise ValueError(f'Truncated RDRFP {width * 8}-bit option')
                row.update(type=f'int{width}', integer_value=int.from_bytes(value[:width], 'little'))
            else:
                row['type'] = 'unknown'
            if identifier == FS_OPT_MAX_CONCURRENT:
                if size != WORD.size:
                    raise ValueError('Invalid RDRFP concurrent write limit')
                row.update(name='FS_OPT_MAX_CONCURRENT', max_concurrent_writes=row['integer_value'])
            options.append(row)
            offset = end
        if offset != len(reply):
            raise ValueError('Trailing bytes in RDRFP options reply')
        self.max_concurrent_writes = next((row['max_concurrent_writes'] for row in options
                                           if 'max_concurrent_writes' in row), 1)
        return options

    def devices(self):
        reply = self.request(DEVICES)
        if len(reply) < WORD.size:
            raise ValueError('Truncated RDRFP device count')
        count, = WORD.unpack_from(reply)
        devices = []
        offset = WORD.size
        for _ in range(count):
            device, offset = device_record(reply, offset)
            devices.append(device)
        if offset != len(reply):
            raise ValueError('Trailing bytes in RDRFP device list')
        return devices

    def stat(self, path):
        return file_stat(self.request(STAT, encode_string(path)))

    def fstat(self, handle):
        return file_stat(self.request(FSTAT, WORD.pack(handle)))

    def open(self, path, flags=READ_ONLY, mode=0):
        response = self.request(OPEN, struct.pack('<II', flags, mode) + encode_string(path))
        if len(response) != WORD.size + FILE_STAT.size:
            raise ValueError('Invalid RDRFP open reply')
        handle, = WORD.unpack_from(response)
        return handle, file_stat(response[WORD.size:])

    def close(self, handle):
        self.command(CLOSE, WORD.pack(handle))

    @contextmanager
    def opened(self, path, flags=READ_ONLY, mode=0):
        handle, info = self.open(path, flags, mode)
        try:
            yield handle, info
        finally:
            self.close(handle)

    def read(self, handle, offset, length):
        if not 1 <= length <= READ_LIMIT:
            raise ValueError(f'RDRFP read length must be between 1 and {READ_LIMIT}')
        packet = self.request(READ, struct.pack('<IIQI', handle, 0, offset, length))
        if len(packet) < READ_PIECE.size:
            raise ValueError('Truncated RDRFP read reply')
        multi, total, sequence, received = READ_PIECE.unpack_from(packet)
        if ((multi, total, sequence) != (0, 1, 1) or received > length
                or len(packet) != READ_PIECE.size + received):
            raise ValueError('Invalid RDRFP read reply')
        return packet[READ_PIECE.size:]

    def async_write(self, handle, offset, data):
        if not 1 <= len(data) <= READ_LIMIT:
            raise ValueError(f'RDRFP write length must be between 1 and {READ_LIMIT}')
        if self.max_concurrent_writes is None:
            self.options()
        if len(self.pending_writes) - len(self.write_replies) >= self.max_concurrent_writes:
            raise ValueError('Wait for an RDRFP write to complete before queuing another')
        tag = self.send(WRITE, struct.pack('<IIQI', handle, WRITE_FIRST, offset, len(data)) + data)
        self.pending_writes[tag] = len(data)
        return tag

    def wait_write_complete(self, tag):
        if tag not in self.pending_writes:
            raise ValueError(f'Unknown RDRFP write request {tag}')
        try:
            reply = self.response(WRITE, tag)
        except ValueError:
            del self.pending_writes[tag]
            raise
        length = self.pending_writes.pop(tag)
        if len(reply) != WORD.size:
            raise ValueError('Invalid RDRFP write response')
        written, = WORD.unpack(reply)
        if written > length:
            raise ValueError('RDRFP write count exceeds the request')
        return written

    def write(self, handle, offset, data):
        return self.wait_write_complete(self.async_write(handle, offset, data))

    def get(self, path, output):
        with self.opened(path) as (handle, info):
            size = info['size']
            offset = 0
            while offset < size:
                length = min(size - offset, READ_LIMIT)
                data = self.read(handle, offset, length)
                if len(data) != length:
                    raise ValueError('The RDRFP file size changed during the read')
                output.write(data)
                offset += length
        return size

    def put(self, source, path):
        created = False
        try:
            with self.opened(path, WRITE_ONLY | CREATE | EXCLUSIVE, OWNER_READ_WRITE) as (handle, _):
                created = True
                offset = 0
                while data := source.read(READ_LIMIT):
                    written = self.write(handle, offset, data)
                    if written != len(data):
                        raise ValueError('The DevKit accepted only part of an RDRFP write')
                    offset += written
        except (OSError, ValueError, KeyboardInterrupt) as error:
            if created:
                try:
                    self.unlink(path)
                except (OSError, ValueError) as cleanup:
                    raise ValueError(f'Upload failed and the partial file {path!r} could not be removed: {cleanup}') from error
            raise
        return offset

    def opendir(self, path):
        reply = self.request(OPENDIR, encode_string(path))
        if len(reply) != WORD.size:
            raise ValueError('Invalid RDRFP directory open reply')
        handle, = WORD.unpack(reply)
        return handle

    def closedir(self, handle):
        self.command(CLOSEDIR, WORD.pack(handle))

    def readdir(self, handle, count=0):
        reply = self.request(READDIR, struct.pack('<III', handle, count, READ_LIMIT))
        stat_end = WORD.size + FILE_STAT.size
        offset = stat_end + 8
        if len(reply) < offset:
            raise ValueError('Truncated RDRFP directory reply')
        directory = file_stat(reply[WORD.size:stat_end])
        entries, size = struct.unpack_from('<II', reply, stat_end)
        if size != len(reply) - offset or (count and entries > count):
            raise ValueError('Invalid RDRFP directory extent')
        rows = []
        for _ in range(entries):
            name_start = offset + FILE_STAT.size + WORD.size
            if name_start > len(reply):
                raise ValueError('Truncated RDRFP directory entry')
            name_size, = WORD.unpack_from(reply, name_start - WORD.size)
            end = offset + ((FILE_STAT.size + WORD.size + name_size + 7) & ~7)
            if end > len(reply):
                raise ValueError('Invalid RDRFP directory entry extent')
            rows.append(dict(file_stat(reply[offset:offset + FILE_STAT.size]),
                             name=terminated_name(reply[name_start:name_start + name_size])))
            offset = end
        if offset != len(reply):
            raise ValueError('Trailing bytes in RDRFP directory reply')
        return directory, rows

    def listdir(self, path):
        handle = self.opendir(path)
        try:
            entries = []
            while True:
                directory, rows = self.readdir(handle)
                if not rows:
                    return dict(stat=directory, entries=entries)
                entries.extend(rows)
        finally:
            self.closedir(handle)

    def mkdir(self, path, mode=OWNER_READ_WRITE):
        self.command(MKDIR, WORD.pack(mode) + encode_string(path))

    def rmdir(self, path):
        self.command(RMDIR, encode_string(path))

    def rename(self, path, destination):
        self.command(RENAME, encode_string(path) + encode_string(destination))

    def unlink(self, path):
        self.command(UNLINK, encode_string(path))

    def truncate(self, path, size):
        self.command(TRUNCATE, struct.pack('<Q', size) + encode_string(path))

    def ftruncate(self, handle, size):
        self.command(FTRUNCATE, struct.pack('<I4xQ', handle, size))

    def chstat(self, path, **changes):
        flags, data = metadata_change(**changes)
        self.command(CHSTAT, struct.pack('<I4x', flags) + data + encode_string(path))

    def fchstat(self, handle, **changes):
        flags, data = metadata_change(**changes)
        self.command(FCHSTAT, struct.pack('<II', handle, flags) + data)


def integer(value):
    return int(value, 0)


def download_file(device, path, output, replace=False):
    with NamedTemporaryFile(dir=output.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            copied = device.get(path, stream)
            stream.close()
            if replace:
                os.replace(temp, output)
            else:
                os.link(temp, output)
        finally:
            temp.unlink(missing_ok=True)
    return copied


def manifest_paths(manifest):
    with manifest.open('rb') as raw:
        leading = raw.peek(4)
        encoding = 'utf-8-sig'
        if leading.startswith((BOM_UTF32_LE, BOM_UTF32_BE)):
            encoding = 'utf-32'
        elif leading.startswith((BOM_UTF16_LE, BOM_UTF16_BE)):
            encoding = 'utf-16'
        with TextIOWrapper(raw, encoding=encoding) as stream:
            for line_number, line in enumerate(stream, 1):
                name = line.rstrip('\n')
                if not name or name.startswith('#'):
                    continue
                path = PurePosixPath(name.replace('\\', '/'))
                if path.is_absolute() or '..' in path.parts or ':' in name or '\0' in name:
                    raise ValueError(f'Invalid relative path on manifest line {line_number}: {name!r}')
                yield path


def upload_file(device, source, destination, replace):
    with source.open('rb') as stream:
        if not replace:
            return device.put(stream, destination)
        drive, native = split_device_path(destination)
        parent = drive + ':/' + '/'.join(native.parent.parts)
        staged = f"{parent.rstrip('/')}/.cpio-{uuid4().hex}"
        copied = device.put(stream, staged)
    backup = None
    try:
        try:
            device.rename(staged, destination)
        except RdrfpError as error:
            if error.result != RDRFP + EEXIST or not stat.S_ISREG(device.stat(destination)['mode']):
                raise
            # Native RDRFP rename refuses to overwrite. Move the original
            # aside only after the new file is complete.
            backup = staged + '.backup'
            device.rename(destination, backup)
            try:
                device.rename(staged, destination)
            except (OSError, ValueError, KeyboardInterrupt) as error:
                try:
                    device.rename(backup, destination)
                except (OSError, ValueError) as recovery:
                    raise ValueError(f'Copy failed; original retained at {backup!r}: {recovery}') from error
                raise
    except (OSError, ValueError, KeyboardInterrupt) as error:
        try:
            device.unlink(staged)
        except (OSError, ValueError) as cleanup:
            raise ValueError(f'Copy failed and temporary file {staged!r} could not be removed: {cleanup}') from error
        raise
    if backup is not None:
        try:
            device.unlink(backup)
        except (OSError, ValueError) as error:
            raise ValueError(f'Replacement installed; original retained at {backup!r}: {error}') from error
    return copied


def split_device_path(target_root):
    drive, colon, directory = target_root.partition(':')
    root = PurePosixPath(directory.lstrip('/'))
    if (not colon or not drive or '/' in drive or ':' in directory or '..' in root.parts
            or any(c in target_root for c in ('\\', '\0'))):
        raise ValueError('Expected a Vita directory such as ux0:/data')
    return drive, root


def copy_paths(device, target_root, paths, host_root, *, reverse=False, replace=False, on_copy=None, stock_order=False):
    drive, root = split_device_path(target_root)
    if reverse:
        host_root.mkdir(parents=True, exist_ok=True)
    host_root = host_root.resolve(strict=True)
    if not host_root.is_dir():
        raise ValueError('Manifest host root must be a directory')
    files, directories, seen, created = [], [], set(), set()

    def mkdir(relative):
        current = drive + ':/'
        for part in relative.parts:
            current = current.rstrip('/') + '/' + part
            if current in created:
                continue
            try:
                info = device.stat(current)
            except RdrfpError as error:
                if error.result != RDRFP + ENOENT:
                    raise
                try:
                    device.mkdir(current)
                except RdrfpError as collision:
                    if collision.result != RDRFP + EEXIST or not stat.S_ISDIR(device.stat(current)['mode']):
                        raise
            else:
                if not stat.S_ISDIR(info['mode']):
                    raise ValueError(f'Target parent is not a directory: {current}')
            created.add(current)

    def copy(relative):
        if not stock_order:
            if relative in seen:
                return
            seen.add(relative)
        local = host_root.joinpath(*relative.parts)
        if not local.resolve().is_relative_to(host_root):
            raise ValueError(f'Manifest path escapes the host root: {relative}')
        native = drive + ':/' + '/'.join((root / relative).parts)
        source, destination = (native, str(local)) if reverse else (str(local), native)
        mode = device.stat(native)['mode'] if reverse else local.lstat().st_mode
        if stat.S_ISDIR(mode):
            if reverse:
                local.mkdir(parents=True, exist_ok=True)
                names = [entry['name'] for entry in device.listdir(native)['entries']]
            else:
                mkdir(root / relative)
                names = [entry.name for entry in local.iterdir()]
            directories.append(str(relative))
            if on_copy is not None:
                on_copy(source, destination, None)
            names = check_filenames(name for name in names if name not in ('.', '..'))
            if not stock_order:
                names.sort()
            elif not reverse:
                # The SDK visits host files before recursing into child directories.
                names.sort(key=lambda name: (local / name).is_dir())
            for name in names:
                copy(relative / name)
        elif stat.S_ISREG(mode):
            if reverse:
                local.parent.mkdir(parents=True, exist_ok=True)
                copied = download_file(device, native, local, replace)
            else:
                mkdir(root / relative.parent)
                copied = upload_file(device, local, native, replace)
            files.append(dict(path=str(relative), bytes=copied))
            if on_copy is not None:
                on_copy(source, destination, copied)
        else:
            raise ValueError(f'Manifest entry is not a file or directory: {relative}')

    for path in paths:
        copy(path)
    return dict(target=target_root, direction='target_to_host' if reverse else 'host_to_target',
                files=files, directories=directories, bytes=sum(row['bytes'] for row in files))


def copy_manifest(device, target_root, manifest, host_root, *, reverse=False, replace=False,
                  on_copy=None, stock_order=False):
    paths = list(manifest_paths(manifest))
    return copy_paths(device, target_root, paths, host_root, reverse=reverse, replace=replace,
                      on_copy=on_copy, stock_order=stock_order)


def check_filenames(names):
    names = list(names)
    for name in names:
        if not name or name in ('.', '..') or any(character in name for character in ('/', '\\', ':', '\0')):
            raise ValueError(f'Invalid Vita filename: {name!r}')
    return names


def file_pattern(name):
    return re.compile(re.escape(name).replace(r'\*', '.*').replace(r'\?', '.'))


def target_matches(device, parent, basename, *, regular_only=False):
    pattern = file_pattern(basename)
    return check_filenames(entry['name'] for entry in device.listdir(parent)['entries']
                           if entry['name'] not in ('.', '..') and pattern.fullmatch(entry['name'])
                           and (not regular_only or stat.S_ISREG(entry['mode'])))


def stat_files(device, source):
    drive, native = split_device_path(source)
    if not native.name:
        raise ValueError('Expected a file or directory pattern in the Vita path')
    parent = drive + ':/' + '/'.join(native.parent.parts)
    names = target_matches(device, parent, native.name)
    if not names:
        raise RdrfpError(STAT, RDRFP + ENOENT)
    rows = []
    for name in names:
        path = parent.rstrip('/') + '/' + name
        try:
            rows.append(dict(path=path, metadata=device.stat(path)))
        except RdrfpError as error:
            rows.append(dict(path=path, result=error.result))
    return rows


def touch_files(device, source, *, on_touch=None, stock_order=False):
    drive, native = split_device_path(source)
    # The SDK splits at the last separator, so a trailing slash selects
    # an empty basename within that directory.
    if stock_order and source.endswith('/'):
        parent, basename = native, ''
    elif native.name:
        parent, basename = native.parent, native.name
    else:
        raise ValueError('Expected a file or directory name in the Vita path')
    parent = drive + ':/' + '/'.join(parent.parts)
    updated = target_time(time.time_ns())
    names = target_matches(device, parent, basename)
    if not stock_order:
        names.sort()
    paths = [parent.rstrip('/') + '/' + name for name in names]
    for path in paths:
        device.chstat(path, atime_us=updated, mtime_us=updated)
        if on_touch is not None:
            on_touch(path)
    return dict(paths=paths, atime_us=updated, mtime_us=updated)


def remove_files(device, source, *, recursive=False, on_remove=None):
    drive, native = split_device_path(source)
    if not native.name:
        raise ValueError('Specify a named file or directory below the Vita device root')
    parent = drive + ':/' + '/'.join(native.parent.parts)
    operations = []

    def collect(path):
        for entry in device.listdir(path)['entries']:
            name = entry['name']
            if name in ('.', '..'):
                continue
            check_filenames([name])
            child = path + '/' + name
            if stat.S_ISDIR(entry['mode']):
                collect(child)
            else:
                operations.append((child, False))
        operations.append((path, True))

    if recursive:
        if any(marker in native.name for marker in ('*', '?')):
            raise ValueError('Specify one directory for recursive removal')
        collect(drive + ':/' + '/'.join(native.parts))
    else:
        names = target_matches(device, parent, native.name)
        if not names:
            raise NoMatchingFiles(UNLINK, RDRFP + ENOENT)
        operations.extend((parent.rstrip('/') + '/' + name, False) for name in names)

    for path, directory in operations:
        if directory:
            device.rmdir(path)
        else:
            device.unlink(path)
        if on_remove is not None:
            on_remove(path, directory)
    return dict(files=[path for path, directory in operations if not directory],
                directories=[path for path, directory in operations if directory])


def copy_file_tree(device, source, destination, *, recursive=False, replace=False, on_copy=None, stock_order=False):
    def is_device_path(path):
        prefix, colon, _ = path.partition(':')
        return bool(colon and len(prefix) > 1 and '/' not in prefix and '\\' not in prefix)

    reverse = is_device_path(source)
    if reverse == is_device_path(destination):
        raise ValueError('Specify one host path and one Vita path, such as ux0:/data')
    if reverse:
        drive, native = split_device_path(source)
        remote_parent = drive + ':/' + '/'.join(native.parent.parts)
        if recursive:
            if not stat.S_ISDIR(device.stat(source)['mode']):
                raise ValueError('Recursive copy requires a directory source')
            return copy_paths(device, remote_parent, [PurePosixPath(native.name)], Path(destination),
                              reverse=True, replace=replace, on_copy=on_copy, stock_order=stock_order)
        if any(marker in native.name for marker in ('*', '?')):
            names = target_matches(device, remote_parent, native.name, regular_only=True)
        else:
            names = [native.name] if stat.S_ISREG(device.stat(source)['mode']) else []
        host_target = Path(destination)
        is_directory = host_target.is_dir()
        target_dir = source
    else:
        local = Path(source).absolute()
        if recursive:
            if not local.is_dir():
                raise ValueError('Recursive copy requires a directory source')
            return copy_paths(device, destination, [PurePosixPath(local.name)], local.parent,
                              replace=replace, on_copy=on_copy, stock_order=stock_order)
        split_device_path(destination)
        if any(marker in local.name for marker in ('*', '?')):
            pattern = file_pattern(local.name)
            names = [entry.name for entry in local.parent.iterdir()
                     if entry.is_file() and pattern.fullmatch(entry.name)]
        else:
            names = [local.name] if local.is_file() else []
        try:
            is_directory = stat.S_ISDIR(device.stat(destination)['mode'])
        except RdrfpError as error:
            if error.result != RDRFP + ENOENT:
                raise
            is_directory = False
        target_dir = destination
    if not names:
        raise ValueError(f'No regular files matched {source!r}')
    if len(names) > 1 and not is_directory:
        raise ValueError('Copying several files requires an existing destination directory')
    files = []
    names = check_filenames(names)
    if not stock_order:
        names.sort()
    for name in names:
        if reverse:
            native = remote_parent.rstrip('/') + '/' + name
            output = host_target / name if is_directory else host_target
            copied = download_file(device, native, output, replace)
            copied_source, copied_destination = native, str(output)
        else:
            native = destination.rstrip('/') + '/' + name if is_directory else destination
            input_file = local.parent / name
            copied = upload_file(device, input_file, native, replace)
            copied_source, copied_destination = str(input_file), native
        files.append(dict(path=native, bytes=copied))
        if on_copy is not None:
            on_copy(copied_source, copied_destination, copied)
    return dict(target=target_dir, direction='target_to_host' if reverse else 'host_to_target',
                files=files, directories=[], bytes=sum(row['bytes'] for row in files))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('socket', type=Path, help='deci4p_host.py --control socket')
    parser.add_argument('--socket', '--control', dest='_socket_opt', metavar='SOCKET',
                        help='deci4p_host.py --control socket (alternative to positional SOCKET)')
    actions = parser.add_subparsers(dest='action', required=True)
    mount = actions.add_parser('mount')
    mount.add_argument('title_id')
    mount.add_argument('--passcode-file', type=Path)
    unmount = actions.add_parser('unmount')
    unmount.add_argument('title_id')
    for action in ('mount-fs', 'unmount-fs'):
        command = actions.add_parser(action, help='change the native ux0 savedata-area mount')
        command.add_argument('device', type=str.lower, choices=('ux0',))
    fs_options = actions.add_parser('options', help='read native filesystem options')
    fs_options.add_argument('--sdk-text', action='store_true', help='print the documented options in stock fsinfo format')
    actions.add_parser('devices', help='list filesystem devices and their capacities')
    cpio = actions.add_parser('cpio', help='copy the file and directory paths in a manifest')
    cpio.add_argument('-r', '--reverse', action='store_true', help='copy from the DevKit to the host')
    cpio.add_argument('path', help='native directory corresponding to the host root')
    cpio.add_argument('manifest', type=Path)
    cpio.add_argument('--host-root', type=Path, default=Path.cwd(), help='base directory for manifest entries')
    cpio.add_argument('--replace', action='store_true', help='replace existing destination files')
    cp = actions.add_parser('cp', help='copy a file or directory between the host and DevKit')
    cp.add_argument('-r', '-R', '--recursive', action='store_true', help='include a directory and its descendants')
    cp.add_argument('source')
    cp.add_argument('destination')
    cp.add_argument('--replace', action='store_true', help='replace existing destination files')
    rm = actions.add_parser('rm', help='remove matching files or one directory recursively')
    rm.add_argument('-r', '-R', '--recursive', action='store_true')
    rm.add_argument('path')
    path_actions = {
        'stat': 'read file or directory metadata', 'ls': 'list entries in a directory',
        'get': 'download a file from the DevKit', 'put': 'upload a new file to the DevKit',
        'mkdir': 'create a directory', 'rmdir': 'remove an empty directory', 'rename': 'rename a path',
        'unlink': 'remove a file', 'truncate': 'set the length of a file', 'chstat': 'change native metadata',
        'touch': 'set access and modification times to the current host time',
    }
    commands = {action: actions.add_parser(action, help=help_text) for action, help_text in path_actions.items()}
    commands['put'].add_argument('input', type=Path)
    for command in commands.values():
        command.add_argument('path', help='native RDRFP path on the DevKit')
    commands['get'].add_argument('output', type=Path)
    commands['stat'].add_argument('--glob', action='store_true', help='inspect matching basename entries')
    commands['rename'].add_argument('destination')
    commands['truncate'].add_argument('size', type=integer)
    commands['mkdir'].add_argument('--mode', type=integer, default=OWNER_READ_WRITE)
    for flag in ('mode', 'atime-us', 'mtime-us', 'ctime-us'):
        commands['chstat'].add_argument(f'--{flag}', type=integer)
    args = parser.parse_args(normalize_socket_argv(parser, allow_trailing=True))
    with Pipe(args.socket, RDRFP) as pipe:
        device = AppData(pipe)
        if args.action == 'mount':
            code = b''
            if args.passcode_file is not None:
                with args.passcode_file.open('rb') as stream:
                    code = stream.read(33)
            device.mount(args.title_id, code)
            print(json.dumps(dict(title_id=args.title_id, mounted=True)))
        elif args.action == 'unmount':
            device.unmount(args.title_id)
            print(json.dumps(dict(title_id=args.title_id, mounted=False)))
        elif args.action in ('mount-fs', 'unmount-fs'):
            mounted = args.action == 'mount-fs'
            device.mount_savedata(mounted)
            print(json.dumps(dict(device=args.device, path='ux0:data/savedata', mounted=mounted)))
        elif args.action == 'stat':
            report = stat_files(device, args.path) if args.glob else device.stat(args.path)
            print(json.dumps(report))
        elif args.action == 'options':
            options = device.options()
            if args.sdk_text:
                for row in options:
                    key = row['id']
                    if key >= 0x80000000:
                        key -= 1 << 32
                    print(row.get('name', key))
                    if 'integer_value' in row:
                        print(f"<integer>:{row['integer_value']}")
                    elif 'string_value' in row:
                        print(f"<string>:{row['string_value']}")
                    else:
                        print('<unknown>')
                    print()
            else:
                print(json.dumps(options))
        elif args.action == 'devices':
            print(json.dumps(device.devices()))
        elif args.action == 'ls':
            print(json.dumps(device.listdir(args.path)))
        elif args.action == 'get':
            copied = download_file(device, args.path, args.output)
            print(json.dumps(dict(path=args.path, bytes=copied, output=str(args.output))))
        elif args.action == 'put':
            with args.input.open('rb') as file:
                copied = device.put(file, args.path)
            print(json.dumps(dict(path=args.path, bytes=copied)))
        elif args.action == 'cpio':
            report = copy_manifest(device, args.path, args.manifest, args.host_root,
                                   reverse=args.reverse, replace=args.replace)
            print(json.dumps(report))
        elif args.action == 'cp':
            report = copy_file_tree(device, args.source, args.destination, recursive=args.recursive, replace=args.replace)
            print(json.dumps(report))
        elif args.action == 'touch':
            print(json.dumps(touch_files(device, args.path)))
        elif args.action == 'rm':
            print(json.dumps(remove_files(device, args.path, recursive=args.recursive)))
        else:
            values = {
                'mkdir': ('mode',), 'rename': ('destination',), 'truncate': ('size',),
                'chstat': ('mode', 'atime_us', 'mtime_us', 'ctime_us'),
            }
            options = {key: getattr(args, key) for key in values.get(args.action, ())}
            getattr(device, args.action)(args.path, **options)
            print(json.dumps(dict(path=args.path, **options)))


if __name__ == '__main__':
    from host_compat import configure_utf8_stdio
    configure_utf8_stdio()
    try:
        main()
    except RdrfpError as error:
        hint = rdrfp_error_hint(error)
        sys.exit(f'app_data: {error}' + (f'\napp_data: {hint}' if hint else ''))
    except (OSError, ValueError, struct.error) as error:
        sys.exit(f'app_data: {error}')
