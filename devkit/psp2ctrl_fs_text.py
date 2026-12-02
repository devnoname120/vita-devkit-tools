"""Legacy en-US psp2ctrl filesystem report formatting."""
from datetime import datetime, timezone
import os
import sys

from app_data import RDRFP, RdrfpError, VITA_UNIX_EPOCH_US, check_filenames, file_pattern


# eRDRFPErrorCodes is a Vita enum, independent of the host's errno values.
ERROR_NAMES = {
    2: 'ENOENT', 5: 'EIO', 9: 'EBADF', 12: 'ENOMEM', 13: 'EACCES', 16: 'EBUSY',
    17: 'EEXIST', 18: 'EXDEV', 20: 'ENOTDIR', 21: 'EISDIR', 22: 'EINVAL',
    24: 'EMFILE', 28: 'ENOSPC', 30: 'EROFS', 36: 'ENAMETOOLONG', 39: 'ENOTEMPTY',
    192: 'ENOTSUP',
}


def error_text(code):
    name = ERROR_NAMES.get(code - RDRFP)
    label = f'RDRFP_ERROR_{name}' if name else str(code)
    return f'[ERROR]: {label} 0x{code:x}'


def device_error_text(name, code):
    width = len(name.encode('utf-16-le', errors='surrogatepass')) // 2
    return name + ' ' * max(0, 32 - width) + ' ' + error_text(code)


def byte_size(size):
    """Legacy Windows binary units with truncated undisplayed decimals."""
    if size >= 1 << 63:
        size -= 1 << 64  # The SDK casts native unsigned sizes to Int64.
    if size < 1024:
        return f'{size} bytes'
    unit = 1024
    for suffix in ('KB', 'MB', 'GB', 'TB', 'PB', 'EB'):
        if size < unit * 1000:
            break
        unit *= 1024
    decimals = 2 if size < unit * 10 else 1 if size < unit * 100 else 0
    scale = 10 ** decimals
    scaled = size * scale // unit
    digits = str(scaled // scale)
    if decimals:
        digits += f'.{scaled % scale:0{decimals}d}'
    return f'{digits} {suffix}'


def mode_text(mode):
    return ''.join(label if mode & flag else '-' for flag, label in ((0x4000, 'd'), (0x100, 'r'), (0x80, 'w')))


def time_text(tick_us):
    if tick_us < 50491123200000000:  # The native stock converter subtracts the FILETIME epoch.
        raise ValueError('Vita file timestamp precedes the Windows FILETIME epoch')
    try:
        seconds = (tick_us - VITA_UNIX_EPOCH_US) // 1_000_000
        tz = timezone.utc if os.name == 'nt' and os.environ.get('TZ') == 'UTC' else None
        stamp = datetime.fromtimestamp(seconds, timezone.utc).astimezone(tz)
    except (OverflowError, OSError, ValueError) as error:
        raise ValueError('Vita file timestamp is outside the local calendar range') from error
    hour = stamp.hour % 12 or 12
    period = 'PM' if stamp.hour >= 12 else 'AM'
    return f'{stamp.month}/{stamp.day}/{stamp.year:04d} {hour}:{stamp.minute:02d}:{stamp.second:02d} {period}'


def devices_text(reports):
    from tm_network import stock_table

    rows = [('Target', 'Device', 'Used ', 'Free ')]
    for report in reports:
        if 'devices' not in report:
            continue
        name, devices = report['name'], report['devices']
        if devices is None:
            rows.append((name, '---', '---', '---'))
        else:
            for index, item in enumerate(devices):
                target = (name or report['hardware_id']) if index == 0 else ''
                rows.append((target, item['name'], byte_size(item['used_bytes']), byte_size(item['free_bytes'])))
    return stock_table(rows) + '\n'


def directory_rows(device, path, *, count=0):
    handle = device.opendir(path)
    completed = False
    try:
        while True:
            _, rows = device.readdir(handle, count)
            if not rows:
                completed = True
                break
            yield from rows
    finally:
        try:
            device.closedir(handle)
        except RdrfpError:
            if count and completed:
                raise  # Stock stat checks this reply, while ls ignores it.


def print_directory(device, path):
    for row in directory_rows(device, path):
        print(mode_text(row['mode']), byte_size(row['size']), time_text(row['mtime_us']), row['name'])


def print_stat(device, source):
    offset = max(source.rfind('/'), source.rfind('\\')) + 1
    parent, pattern = source[:offset], file_pattern(source[offset:])
    names = check_filenames(row['name'] for row in directory_rows(device, parent, count=1)
                            if row['name'] not in ('.', '..') and pattern.fullmatch(row['name']))
    if not names:
        print('[ERROR]:  No such file or directory', file=sys.stderr)
        return 255
    for name in names:
        path = parent + name
        try:
            row = device.stat(path)
        except RdrfpError:
            continue  # Stock skips an entry that disappears between ReadDir and Stat.
        print(f"  File: `{path}`\n  Size: {byte_size(row['size'])}\n  Node: {row['file_id']}\n"
              f"Device: {row['device']}\nAccess: {mode_text(row['mode'])}\n"
              f"Access: {time_text(row['atime_us'])}\nModify: {time_text(row['mtime_us'])}\n"
              f"Create: {time_text(row['ctime_us'])}\n")
    return 0
