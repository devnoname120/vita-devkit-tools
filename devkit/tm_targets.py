"""Persistent local DevKit registrations and their change notifications."""
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import re
import sqlite3
import struct
import time


SCHEMA_VERSION = 2
DISCOVERY_PROGRESS_LIMIT = 1024
HOST_EXEC_SETTING_KEY = 'EnableHostExec'
HARDWARE_ID = re.compile(r'[0-9a-fA-F]{32}')
SCHEMA = (
    '''CREATE TABLE targets (
        internal_id INTEGER PRIMARY KEY AUTOINCREMENT,
        hardware_id TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        host TEXT NOT NULL,
        port INTEGER NOT NULL,
        unit INTEGER NOT NULL,
        is_default INTEGER NOT NULL DEFAULT 0,
        cached_name TEXT
    )''',
    'CREATE UNIQUE INDEX one_default ON targets (is_default) WHERE is_default = 1',
    '''CREATE TABLE events (
        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
        utc_us INTEGER NOT NULL,
        data TEXT NOT NULL
    )''',
)


def target_registry_path():
    base = os.environ.get('XDG_CONFIG_HOME')
    return (Path(base) if base else Path.home() / '.config') / 'vita-devkit-tools' / 'targets.sqlite3'


def target_record(row):
    if row is None:
        return None
    record = dict(row, is_default=bool(row['is_default']))
    if record.get('cached_name') is None:
        record.pop('cached_name', None)
    return record


def target_identity(row):
    return ({'hardware_id': row['hardware_id'], 'internal_id': row['internal_id']}
            if row is not None else None)


def match_units(value):
    """Case-insensitive UTF-16 code units for the SDK's wildcard matcher."""
    def fold(character):
        mapped = character.lower()
        return mapped if len(mapped) == 1 and mapped.upper() == character else character

    return ''.join(fold(chr(word)) for word, in struct.iter_unpack('<H', value.encode('utf-16-le')))


def matches_target_pattern(value, pattern):
    # The SDK delegates name and hardware-ID selection to PathMatchSpecW.
    if not pattern:
        raise ValueError('Specify a nonempty target pattern')
    name = match_units(value)
    length = len(name)
    for alternative in pattern.split(';'):
        mask = match_units(alternative.lstrip(' '))
        positions = {0}
        index = 0
        while positions and index < len(mask):
            suffix = mask[index:] if len(mask) - index <= 3 else None
            if suffix == '*.*':
                return True
            if length in positions:
                # The shell matcher accepts these suffixes at the end of a name.
                if suffix in ('*', '?', '?.*', '*.?', '?.?'):
                    return True
                positions.remove(length)
                if not positions:
                    break
            unit = mask[index]
            index += 1
            if unit == '*':
                if index == len(mask):
                    return True
                remaining = range(min(positions), length)
                if mask[index] == '.':
                    positions = {position + 1 for position in remaining if name[position] == '.'}
                    index += 1
                else:
                    positions = set(remaining)
                # The shell retries the suffix at each candidate position.
                while index < len(mask) and mask[index] == ' ':
                    index += 1
            elif unit == '?':
                positions = {position + 1 for position in positions}
            else:
                positions = {position + 1 for position in positions
                             if name[position] == unit}
        if index == len(mask) and length in positions:
            return True
    return False


def select_target_list(targets, selectors):
    """Select saved DevKits in the order used by stock multi-target operations."""
    default = next((target for target in targets if target['is_default']), None)
    include_default = not selectors
    selected, invalid = {}, []
    if list(selectors) == ['@']:
        selectors = ['*']
    for pattern in selectors:
        matches = [target for field in ('hardware_id', 'name', 'cached_name') for target in targets
                   if pattern and (value := target.get(field)) and matches_target_pattern(value, pattern)]
        if not matches and pattern != '*':
            invalid.append(pattern)
        for target in matches:
            if target['is_default']:
                include_default = True
            else:
                selected.setdefault(target['hardware_id'], target)
    if include_default and default is not None:
        selected[default['hardware_id']] = default
    return list(selected.values()), invalid


class TargetSelectionError(ValueError):
    pass


class TargetRegistry:
    def __init__(self, registry=None):
        self.path = Path(registry) if registry is not None else target_registry_path()

    @contextmanager
    def open(self, *, write=False, migrate=True):
        if write:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        elif not self.path.exists():
            yield None
            return
        uri = self.path.resolve().as_uri() + ('?mode=rwc' if write else '?mode=ro')
        with closing(sqlite3.connect(uri, uri=True)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            version, = db.execute('PRAGMA user_version').fetchone()
            if version == 0:
                if db.execute('SELECT 1 FROM sqlite_master LIMIT 1').fetchone():
                    raise ValueError(f'{self.path} is not a DevKit registry')
                if not write:
                    yield None
                    return
                for statement in SCHEMA:
                    db.execute(statement)
                db.execute(f'PRAGMA user_version = {SCHEMA_VERSION}')
            elif version == 1:
                if write and migrate:
                    db.execute('ALTER TABLE targets ADD COLUMN cached_name TEXT')
                    db.execute(f'PRAGMA user_version = {SCHEMA_VERSION}')
            elif version != SCHEMA_VERSION:
                raise ValueError(f'Unsupported DevKit registry version {version}')
            yield db

    @staticmethod
    def emit(db, kind, **fields):
        data = json.dumps(dict(kind=kind, **fields), separators=(',', ':'))
        db.execute('INSERT INTO events (utc_us, data) VALUES (?, ?)', (time.time_ns() // 1000, data))

    @staticmethod
    def current_default(db):
        return db.execute('SELECT * FROM targets WHERE is_default = 1').fetchone() if db is not None else None

    def select(self, db, selector, *, sdk_selector=False):
        if selector is None:
            target = self.current_default(db)
            if target is None:
                raise TargetSelectionError('No default DevKit is registered')
            return target
        rows = []
        if db is not None:
            if HARDWARE_ID.fullmatch(selector):
                target = db.execute('SELECT * FROM targets WHERE hardware_id = ?', (selector.lower(),)).fetchone()
                if target is not None:
                    return target
            if sdk_selector:
                key = match_units(selector)
                rows = [row for row in db.execute('SELECT * FROM targets')
                        if any(name and match_units(name) == key
                               for name in (row['name'], target_record(row).get('cached_name')))]
            else:
                rows = db.execute('SELECT * FROM targets WHERE name = ?', (selector,)).fetchall()
        if len(rows) != 1:
            if rows:
                raise TargetSelectionError(f'Target {selector!r} is ambiguous. Use its hardware ID.')
            raise TargetSelectionError(f'Unknown registered DevKit {selector!r}')
        return rows[0]

    def get(self, selector=None):
        with self.open() as db:
            return target_record(self.select(db, selector))

    def cached_name(self, selector=None, *, name=None):
        if name is not None and not isinstance(name, str):
            raise ValueError('Expected a cached DevKit name string')
        with self.open(write=name is not None) as db:
            target = target_record(self.select(db, selector))
            previous = target.get('cached_name')
            if name is None:
                return previous
            if previous != name:
                db.execute('UPDATE targets SET cached_name = ? WHERE internal_id = ?',
                           (name, target['internal_id']))
                self.emit(db, 'target_name_cached', hardware_id=target['hardware_id'], previous=previous, current=name)
            return name

    def targets(self, *, name_pattern=None, hardware_id_pattern=None):
        if name_pattern == '' or hardware_id_pattern == '':
            raise ValueError('Specify a nonempty target pattern')
        with self.open() as db:
            rows = db.execute('SELECT * FROM targets ORDER BY hardware_id') if db is not None else ()
            return [target_record(row) for row in rows
                    if (name_pattern is None or matches_target_pattern(row['name'], name_pattern))
                    and (hardware_id_pattern is None or matches_target_pattern(row['hardware_id'], hardware_id_pattern))]

    def change_default(self, db, old, new):
        before, after = target_identity(old), target_identity(new)
        if before == after:
            return
        db.execute('UPDATE targets SET is_default = 0 WHERE is_default = 1')
        if new is not None:
            db.execute('UPDATE targets SET is_default = 1 WHERE internal_id = ?', (new['internal_id'],))
        self.emit(db, 'default_target_changed', previous=before, current=after)

    def default(self, selector=None, *, sdk_selector=False):
        with self.open(write=selector is not None and (not sdk_selector or self.path.exists())) as db:
            current = self.current_default(db)
            if selector is not None:
                target = self.select(db, selector, sdk_selector=sdk_selector)
                self.change_default(db, current, target)
                current = self.current_default(db)
            return target_record(current)

    def register(self, targets, *, make_default=False, only_new=False):
        if not targets or (make_default and len(targets) != 1):
            raise ValueError('Select one DevKit when registering a default')
        with self.open(write=True) as db:
            registered = []
            for target in targets:
                hardware_id = target['hardware_id'].lower()
                if not HARDWARE_ID.fullmatch(hardware_id):
                    raise ValueError('A DevKit hardware ID must be 32 hexadecimal digits')
                old = db.execute('SELECT * FROM targets WHERE hardware_id = ?', (hardware_id,)).fetchone()
                if only_new and old is not None:
                    continue
                name = target['name']
                if name is None:
                    name = old['name'] if old is not None else hardware_id
                values = name, target['host'], target['port'], target['unit']
                if old is None:
                    db.execute('INSERT INTO targets (hardware_id, name, host, port, unit) VALUES (?, ?, ?, ?, ?)',
                               (hardware_id, *values))
                    event = 'target_added'
                elif values != tuple(old[key] for key in ('name', 'host', 'port', 'unit')):
                    db.execute('UPDATE targets SET name = ?, host = ?, port = ?, unit = ? WHERE hardware_id = ?',
                               (*values, hardware_id))
                    event = 'target_updated'
                else:
                    event = None
                row = db.execute('SELECT * FROM targets WHERE hardware_id = ?', (hardware_id,)).fetchone()
                if event:
                    self.emit(db, event, target=target_record(row))
                current = self.current_default(db)
                if current is None or make_default:
                    self.change_default(db, current, row)
                registered.append(hardware_id)
            return [target_record(db.execute('SELECT * FROM targets WHERE hardware_id = ?', (hwid,)).fetchone())
                    for hwid in registered]

    def unregister(self, selector):
        return self.unregister_many([selector], wildcards=False)[0]

    def unregister_many(self, selectors, *, wildcards=True):
        selectors = tuple(selectors)
        if not selectors:
            return []
        if wildcards and selectors == ('@',):
            selectors = ('*',)
        with self.open(write=True) as db:
            selected = {}
            for selector in selectors:
                matches = (db.execute('SELECT * FROM targets ORDER BY hardware_id') if wildcards and selector == '*'
                           else (self.select(db, selector),))
                for target in matches:
                    selected.setdefault(target['internal_id'], target)
            return self._remove_targets(db, selected.values())

    def unregister_target_list(self, selectors):
        """Resolve and remove the stock prompt's selection in one transaction."""
        with self.open(write=self.path.exists()) as db:
            rows = db.execute('SELECT * FROM targets ORDER BY hardware_id') if db is not None else ()
            targets, invalid = select_target_list([target_record(row) for row in rows], selectors)
            return self._remove_targets(db, targets), invalid

    def _remove_targets(self, db, selected):
        removed = [target_record(target) for target in selected]
        if not removed:
            return []
        previous = self.current_default(db)
        db.executemany('DELETE FROM targets WHERE internal_id = ?',
                       ((target['internal_id'],) for target in removed))
        if previous is not None and any(target['is_default'] for target in removed):
            replacement = db.execute('SELECT * FROM targets ORDER BY hardware_id LIMIT 1').fetchone()
            self.change_default(db, previous, replacement)
        for target in removed:
            self.emit(db, 'target_deleted', target=target)
        return removed

    def last_event_sequence(self):
        with self.open() as db:
            return db.execute('SELECT COALESCE(MAX(sequence), 0) FROM events').fetchone()[0] if db is not None else 0

    def events(self, after=0):
        with self.open() as db:
            rows = (db.execute('SELECT sequence, utc_us, data FROM events WHERE sequence > ? ORDER BY sequence',
                               (after,)) if db is not None else ())
            return [dict(sequence=seq, utc_us=at, **json.loads(body)) for seq, at, body in rows]

    def publish_discovery_progress(self, event):
        """Retain bounded host discovery progress separate from registration changes."""
        data = json.dumps(event, separators=(',', ':'))
        with self.open(write=True, migrate=False) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS discovery_progress (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                utc_us INTEGER NOT NULL,
                data TEXT NOT NULL
            )''')
            cursor = db.execute('INSERT INTO discovery_progress (utc_us, data) VALUES (?, ?)',
                                (time.time_ns() // 1000, data))
            db.execute('DELETE FROM discovery_progress WHERE sequence <= ?',
                       (cursor.lastrowid - DISCOVERY_PROGRESS_LIMIT,))

    @staticmethod
    def has_discovery_progress(db):
        return db is not None and db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'discovery_progress'").fetchone() is not None

    def last_discovery_progress_sequence(self):
        with self.open() as db:
            if self.has_discovery_progress(db):
                return db.execute('SELECT COALESCE(MAX(sequence), 0) FROM discovery_progress').fetchone()[0]
        return 0

    @staticmethod
    def has_server_settings(db):
        return db is not None and db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'server_settings'").fetchone() is not None

    def host_exec_enabled(self) -> bool:
        with self.open() as db:
            if not self.has_server_settings(db):
                return False
            row = db.execute('SELECT value FROM server_settings WHERE key = ?',
                             (HOST_EXEC_SETTING_KEY,)).fetchone()
            return row is not None and row['value'] in ('1', 'true', 'True')

    def set_host_exec_enabled(self, enabled: bool) -> bool:
        if type(enabled) is not bool:
            raise ValueError('Expected a boolean EnableHostExec setting')
        with self.open(write=True) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS server_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )''')
            db.execute(
                'INSERT INTO server_settings (key, value) VALUES (?, ?) '
                'ON CONFLICT(key) DO UPDATE SET value = excluded.value',
                (HOST_EXEC_SETTING_KEY, '1' if enabled else '0'),
            )
        return enabled

    def discovery_progress_events(self, after):
        with self.open() as db:
            if not self.has_discovery_progress(db):
                return []
            rows = db.execute('SELECT sequence, utc_us, data FROM discovery_progress WHERE sequence > ? '
                              'ORDER BY sequence', (after,))
            return [dict(sequence=seq, utc_us=at, **json.loads(body)) for seq, at, body in rows]
