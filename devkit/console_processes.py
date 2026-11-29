"""Resolve console process channels from native process metadata."""
from dataclasses import dataclass


def process_label(path):
    # PSP2ConsoleOutput derives its label from Path, not IProcessInfo.Name.
    slash = path.rfind('/')
    return path[slash + 1:] if slash > 0 else ''


def is_game_process(path, parent, parent_is_game):
    # PSP2ConsoleOutput 3.60.1.11, fun_IsConsoleGameProcess (0x1400828a0).
    if parent == 1 or path.startswith('/system/') or '/common/lib/' in path:
        return False
    if process_label(path) == 'eboot.bin' and (path == '/app0/eboot.bin' or 'app/' in path):
        return True
    return path.startswith(('/host/', 'host0:')) or parent_is_game


@dataclass(frozen=True)
class ConsoleProcess:
    path: str
    game: bool

    @property
    def name(self):
        return process_label(self.path)


class ConsoleProcesses:
    """Session-local process metadata and coalesced lookups for unseen PIDs."""

    def __init__(self, selection):
        self.selection = selection
        self.rows = {}
        self.provisional = set()
        self.observed = set()
        self.refresh = True

    def observe(self, pid):
        if 0 < pid < 0xffffffff and pid not in self.rows and pid not in self.observed:
            self.observed.add(pid)
            self.refresh = True

    def forget(self, pid):
        self.rows.pop(pid, None)
        self.provisional.discard(pid)
        self.observed.discard(pid)

    @staticmethod
    def decode(row, games):
        path, parent = row['path'], row['parent_pid']
        return ConsoleProcess(path, is_game_process(path, parent, games.get(parent, False)))

    def loaded(self, row):
        pid = row['pid']
        if pid not in self.rows or pid in self.provisional:
            self.rows[pid] = self.decode(row, {key: value.game for key, value in self.rows.items()})
            self.provisional.add(pid)
        self.observed.discard(pid)

    def snapshot(self, rows):
        games = {pid: item.game for pid, item in self.rows.items()}
        processes = {}
        # Stock walks the process list in reply order, using the game flags
        # already present in its PID map for parent inheritance.
        for row in rows:
            pid = row['pid']
            process = self.decode(row, games)
            processes[pid] = process
            games[pid] = process.game
        # A load reply can arrive after a snapshot was requested but before
        # its response. Keep the load metadata until DBGP sees that process.
        self.provisional.difference_update(processes)
        self.rows = {**processes, **{pid: self.rows[pid] for pid in self.provisional}}
        self.observed.difference_update(processes)

    def annotate(self, event):
        pid = event['pid']
        process = self.rows.get(pid)
        self.observe(pid)
        event['process_name'] = (process.name if process else '') or f'0x{pid:08x}'
        event['process_known'] = process is not None
        event['process_game'] = bool(process and process.game)
        if process is not None:
            event['process_path'] = process.path

    def includes(self, event):
        return (self.selection == 'all'
                or self.selection == 'known' and event['process_known']
                or self.selection == 'games' and event['process_game'])
