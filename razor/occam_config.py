"""Persistent defaults for the Occam command-line capture and export workflows."""
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

try:
    import fcntl
except ImportError:
    fcntl = None

try:
    import msvcrt
except ImportError:
    msvcrt = None

from cpu_summary import DEFAULT_UTILIZATION_THRESHOLD, WARNING_TYPES
from pamp import BUFFER_PRESETS, MAX_DURATION_MS, MAX_DURATION_SECONDS


def choice(*options):
    def parse(value):
        if value not in options:
            raise ValueError('expected one of ' + ', '.join(options))
        return value
    return parse


def integer(value, minimum, maximum):
    parsed = int(value, 10)
    if not minimum <= parsed <= maximum:
        raise ValueError(f'expected an integer in {minimum}..{maximum}')
    return parsed


def buffer_size(value):
    return value if value in BUFFER_PRESETS else integer(value, 1, 4095)


def seconds(value):
    text = value.strip()
    parsed = int(text, 16 if text.lower().startswith('0x') else 10)
    if not 0 <= parsed <= MAX_DURATION_MS:
        raise ValueError(f'expected integer milliseconds in 0..{MAX_DURATION_MS}')
    return parsed / 1000


def yes_no(value):
    return choice('yes', 'no')(value) == 'yes'


def elf_paths(value):
    if '\0' in value:
        raise ValueError('ELF search paths cannot contain a NUL byte')
    return tuple(Path(os.path.expanduser(item)) for item in value.split(';') if item)


def capture_elf_paths(saved, changes):
    paths = list(saved)
    for change in changes:
        if change is None:
            paths.clear()
        else:
            paths.extend(elf_paths(change))
    return tuple(dict.fromkeys(path.resolve() for path in paths))


SETTINGS = {
    'cpu-trace.buffer-size': ('16', buffer_size),
    'cpu-trace.elf-path': ('', elf_paths),
    'cpu-trace.format': ('auto', choice('auto', 'rzr', 'xml', 'sqlite')),
    'cpu-trace.frames': ('0', lambda value: integer(value, 0, 0xfffffffe)),
    'cpu-trace.length': ('1000', seconds),
    'cpu-trace.listen': ('none', choice('none', 'start', 'stop', 'all')),
    'cpu-trace.listen-timeout': ('30000', seconds),
    'cpu-trace.mode': ('pc-sample', choice('pft', 'pc-sample')),
    'cpu-trace.take-screenshots': ('no', yes_no),
    'cpu-trace.wrap-buffer': ('no', yes_no),
    'export.format': ('sqlite', choice('xml', 'sqlite')),
    'warning.1.threshold': (str(DEFAULT_UTILIZATION_THRESHOLD), lambda value: integer(value, 0, 100)),
}
for kind, severity, _, _ in WARNING_TYPES:
    SETTINGS[f'warning.{kind}.enabled'] = ('yes', yes_no)
    SETTINGS[f'warning.{kind}.severity'] = (str(severity), lambda value: integer(value, 0, 2))

CAPTURE_OPTIONS = {
    'mib': 'buffer-size', 'frames': 'frames', 'listen': 'listen', 'listen_timeout': 'listen-timeout',
    'mode': 'mode', 'seconds': 'length', 'take_screenshots': 'take-screenshots', 'wrap': 'wrap-buffer',
}


def config_path():
    config = os.environ.get('XDG_CONFIG_HOME')
    return (Path(config) if config else Path.home() / '.config') / 'vita-devkit-tools' / 'occam.json'


def last_capture_path():
    return config_path().with_name('occam-last-capture.json')


def load_last_capture():
    path = last_capture_path()
    try:
        options = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError as error:
        raise ValueError('No last CPU capture settings. Complete a new Occam CPU capture first.') from error
    if not isinstance(options, dict) or set(options) != set(CAPTURE_OPTIONS):
        raise ValueError(f'Invalid last CPU capture settings at {path}')
    for attribute, setting in CAPTURE_OPTIONS.items():
        value = options[attribute]
        if attribute in ('seconds', 'listen_timeout'):
            # --seconds accepts fractional milliseconds. Keep seconds here
            # so repeating a capture does not quantize the duration.
            if type(value) in (int, float) and 0 <= value <= MAX_DURATION_SECONDS:
                continue
        else:
            text = ('yes' if value else 'no') if type(value) is bool else str(value)
            parsed = validate('cpu-trace.' + setting, text)
            if type(value) is type(parsed) and value == parsed:
                continue
        raise ValueError(f'Invalid last CPU capture value for {setting} at {path}')
    return options


def save_last_capture(options):
    values = {attribute: getattr(options, attribute) for attribute in CAPTURE_OPTIONS}
    path = last_capture_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    write_settings(path, values)


def validate(name, value):
    if name not in SETTINGS:
        raise ValueError(f'Unknown Occam setting {name!r}')
    if not isinstance(value, str):
        raise ValueError(f'Invalid saved value for {name}')
    try:
        return SETTINGS[name][1](value)
    except ValueError as error:
        raise ValueError(f'Invalid value for {name}: {error}') from None


def load(path):
    try:
        settings = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return {}
    if not isinstance(settings, dict):
        raise ValueError(f'Expected a JSON settings object at {path}')
    for name, value in settings.items():
        validate(name, value)
    return settings


def defaults():
    values = load(config_path())
    return {name: validate(name, values.get(name, default)) for name, (default, _) in SETTINGS.items()}


def warning_settings():
    values = defaults()
    rules = {kind: dict(enabled=values[f'warning.{kind}.enabled'], severity=values[f'warning.{kind}.severity'])
             for kind, _, _, _ in WARNING_TYPES}
    return rules, values['warning.1.threshold']


def write_settings(path, values):
    with NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, prefix='.occam-', delete=False) as out:
        temporary = Path(out.name)
        try:
            json.dump(values, out, indent=2, sort_keys=True)
            out.write('\n')
            out.flush()
            os.fsync(out.fileno())
            out.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def change(path, name, value, reset):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix('.lock').open('a+b') as lock:
        if fcntl is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        elif msvcrt is not None:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        values = load(path) if name is not None else {}
        if reset:
            values.pop(name, None)
        else:
            values[name] = value
        write_settings(path, values)


def main(argv, *, options=None):
    from occam_cli import command_parser, diagnostic

    parser = command_parser(options, prog='occam.py config', description=__doc__)
    parser.add_argument('name', nargs='?', choices=SETTINGS, metavar='NAME',
                        help='setting name; omit to list all settings')
    parser.add_argument('value', nargs='?')
    parser.add_argument('--reset', action='store_true', help='restore one or all application defaults')
    args = parser.parse_args(argv)
    if args.value is not None and args.reset:
        parser.error('Choose a value or --reset')
    path = config_path()
    diagnostic(options, f'reading configuration {path}', level=2)
    if args.reset or args.value is not None:
        if args.value is not None:
            validate(args.name, args.value)
        change(path, args.name, args.value, args.reset)
    values = load(path)
    if args.name:
        print(values.get(args.name, SETTINGS[args.name][0]))
    else:
        for name, (default, _) in SETTINGS.items():
            print(f'{name}={values.get(name, default)}')
