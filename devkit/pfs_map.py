"""Track the Target Manager PFS mapping across local invocations."""
from contextlib import contextmanager, suppress
import json
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile, gettempdir

from host_compat import current_uid, lock_file
from pfs_mount import start_mount, unmount


def runtime_directory():
    uid = current_uid()
    base = os.environ.get('XDG_RUNTIME_DIR') or (gettempdir() if os.name == 'nt' else '/tmp')
    path = Path(base) / f'psp2-pfs-{uid}'
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if os.name != 'nt' and (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077):
        raise ValueError(f'Expected a private PFS runtime directory at {path}')
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError(f'Expected a private PFS runtime directory at {path}')
    return path


@contextmanager
def map_state():
    directory = runtime_directory()
    with (directory / 'command.lock').open('a+b') as command:
        lock_file(command)
        with (directory / 'mount.lock').open('a+b') as lease:
            yield directory / 'mount.json', lease


def try_lease(lease):
    try:
        lock_file(lease, nonblocking=True)
    except BlockingIOError:
        return False
    return True


def mount_identity(path):
    info = path.stat()
    return [info.st_dev, info.st_ino]


def write_mount(path, mountpoint):
    state = dict(path=str(mountpoint), identity=mount_identity(mountpoint))
    with NamedTemporaryFile(mode='w', dir=path.parent, prefix='.mount-', delete=False) as staged:
        temporary = Path(staged.name)
        try:
            json.dump(state, staged)
            staged.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def map_pfs(arguments, mountpoint):
    with map_state() as (state, lease):
        if not try_lease(lease):
            raise ValueError('A Target Manager PFS mapping is already active. Use unmap first.')
        state.unlink(missing_ok=True)
        # The frontend keeps this open-file-description lock after the caller exits.
        process = start_mount(arguments, mountpoint, pass_fds=(lease.fileno(),))
        try:
            write_mount(state, mountpoint)
        except BaseException:
            with suppress(OSError, ValueError):
                unmount(mountpoint)
            raise
        return process


def unmap_pfs(expected=None):
    """Release the current map if its frontend and host mount still agree."""
    with map_state() as (state, lease):
        if try_lease(lease):
            state.unlink(missing_ok=True)
            return None
        try:
            record = json.loads(state.read_text())
            mountpoint = Path(record['path'])
            identity = record['identity']
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise ValueError('The live PFS mapping has no readable mount record') from error
        if not mountpoint.is_absolute():
            raise ValueError('The live PFS mapping has an invalid mountpoint record')
        if expected is not None and mountpoint != expected:
            return None
        if os.path.ismount(mountpoint):
            if mount_identity(mountpoint) != identity:
                raise ValueError(f'The local mount at {mountpoint} no longer belongs to PFS')
            unmount(mountpoint)
        if try_lease(lease):
            state.unlink(missing_ok=True)
        return mountpoint
