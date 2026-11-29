"""Store host-side Event Viewer filters and their change notifications."""
import json
from pathlib import Path
import sqlite3
import time


class FilterState:
    def __init__(self, path, *, read_only=False):
        if read_only:
            self.db = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True)
            return
        self.db = sqlite3.connect(path)
        try:
            with self.db:
                self.db.execute(
                    'CREATE TABLE IF NOT EXISTS EventFilterRevision ('
                    'revision INTEGER PRIMARY KEY, target INTEGER NOT NULL, '
                    'changed_us INTEGER NOT NULL, rules TEXT NOT NULL)')
                self.db.execute('CREATE INDEX IF NOT EXISTS EventFilterTarget '
                                'ON EventFilterRevision (target, revision)')
        except BaseException:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    @staticmethod
    def report(target, row):
        revision, changed_us, rules = row
        return dict(target_id=target, revision=revision, changed_us=changed_us, rules=json.loads(rules))

    def get(self, target, as_of=None):
        if as_of is None:
            row = self.db.execute(
                'SELECT revision, changed_us, rules FROM EventFilterRevision WHERE target = ? '
                'ORDER BY revision DESC LIMIT 1', (target,)).fetchone()
        else:
            row = self.db.execute(
                'SELECT revision, changed_us, rules FROM EventFilterRevision WHERE target = ? AND changed_us <= ? '
                'ORDER BY revision DESC LIMIT 1', (target, as_of)).fetchone()
        return self.report(target, row or (0, None, '[]'))

    def replace(self, target, rules):
        encoded = json.dumps(rules, separators=(',', ':'))
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            changed = time.time_ns() // 1000
            revision = self.db.execute(
                'INSERT INTO EventFilterRevision (target, changed_us, rules) VALUES (?, ?, ?)',
                (target, changed, encoded)).lastrowid
        return self.report(target, (revision, changed, encoded))

    def changes(self, target, after):
        cursor = self.db.execute(
            'SELECT revision, changed_us, rules FROM EventFilterRevision '
            'WHERE target = ? AND revision > ? ORDER BY revision', (target, after))
        return [self.report(target, row) for row in cursor]

    def events(self, target, after):
        for change in self.changes(target, after):
            yield dict(kind='event_filter_changed', **change)
