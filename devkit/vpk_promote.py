#!/usr/bin/env python3
"""Promote a .vpk archive or unpacked Vita app directory onto a PS Vita DevKit or Retail Vita.

Extracts the VPK (or copies an unpacked app directory), synthesizes a clean-room 1,072-byte
sce_sys/package/head.bin from param.sfo (no external VitaShell head.bin required), stages
promoter.bin, and launches it over LOADP while monitoring console output and process exit.

Works either against an already-running deci4p_host.py control socket (--socket, temporarily
switching host0: and restoring it afterward) or standalone directly over USB / CP-USB /
registered target / TCP network (with optional --power-on / --power-off on a DevKit).
"""
from __future__ import annotations

import argparse
from contextlib import suppress
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
from socket import timeout as SocketTimeout
import subprocess
import sys
import tempfile
import time
import zipfile

DEVKIT_DIR = Path(__file__).resolve().parent
PROMOTER_SRC_DIR = DEVKIT_DIR / 'vpk_promoter'
for _path in (str(DEVKIT_DIR), str(PROMOTER_SRC_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from deci4p_client import subscribe  # noqa: E402
from stage import stage_package  # noqa: E402
from title_lifecycle import command, run_operation  # noqa: E402


PROMOTER_HEX_RE = re.compile(r'0x([0-9a-fA-F]+)')
PROMOTER_ERROR_HINTS = {
    0x80010002: 'source package directory was missing or empty',
    0x80010014: 'package path is not a directory (ENOTDIR)',
    0x8010111c: 'missing or rejected sce_sys/package/head.bin',
    0x80871003: 'invalid package header (head.bin rejected by SceNpDrm/ScePromoterUtil)',
    0x80101144: 'invalid or malformed sce_sys/param.sfo',
    0x8001001c: 'insufficient free space on ux0:',
    0x80101105: 'SceShell promoter is busy or not yet booted (wait longer after power-on)',
}


def _source_fingerprint(src_dir: Path, names: tuple[str, ...] = ('main.c', 'CMakeLists.txt')) -> str | None:
    """Compute a SHA-256 fingerprint of helper C sources for binary cache invalidation."""
    digest = hashlib.sha256()
    found = False
    for name in names:
        path = src_dir / name
        if path.is_file():
            found = True
            digest.update(name.encode('utf-8'))
            digest.update(b'\0')
            digest.update(path.read_bytes())
            digest.update(b'\0')
    return digest.hexdigest() if found else None


def _binary_is_fresh(candidate: Path, src_dir: Path, *, stamp_file: Path | None = None,
                     names: tuple[str, ...] = ('main.c', 'CMakeLists.txt')) -> bool:
    """Return True if candidate matches current sources (or no source check applies)."""
    expected = _source_fingerprint(src_dir, names)
    if expected is None:
        return True
    if stamp_file is not None:
        if not stamp_file.is_file():
            return False
        return stamp_file.read_text(encoding='utf-8', errors='replace').strip() == expected
    try:
        bin_mtime = candidate.stat().st_mtime
        src_mtimes = [(src_dir / name).stat().st_mtime for name in names if (src_dir / name).is_file()]
    except OSError:
        return True
    return not src_mtimes or bin_mtime >= max(src_mtimes)


def promoter_cache_dir() -> Path:
    if sys.platform == 'win32':
        base = Path(os.environ.get('LOCALAPPDATA') or (Path.home() / 'AppData' / 'Local'))
    elif sys.platform == 'darwin':
        base = Path.home() / 'Library' / 'Caches'
    else:
        base = Path(os.environ.get('XDG_CACHE_HOME') or (Path.home() / '.cache'))
    return base / 'vita-devkit-tools'


def vitasdk_root() -> Path | None:
    candidates = []
    if env := os.environ.get('VITASDK'):
        candidates.append(Path(env))
    candidates.extend((Path('/usr/local/vitasdk'), Path('/opt/vitasdk'), Path.home() / 'vitasdk'))
    for candidate in candidates:
        if (candidate / 'share' / 'vita.toolchain.cmake').is_file() and (candidate / 'share' / 'vita.cmake').is_file():
            return candidate
    return None


def find_or_build_promoter(explicit: Path | None = None, *, auto_build: bool = True) -> Path:
    """Locate promoter.bin, or build and cache it automatically when VitaSDK + CMake exist."""
    if explicit is not None:
        resolved = explicit.expanduser().resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f'Promoter binary not found: {explicit}')
        return resolved

    if env_path := os.environ.get('VITA_VPK_PROMOTER'):
        resolved = Path(env_path).expanduser().resolve()
        if resolved.is_file():
            return resolved

    cache_dir = promoter_cache_dir()
    cached = cache_dir / 'promoter.bin'
    cached_stamp = cache_dir / 'promoter.bin.src-sha256'
    sdk = vitasdk_root() if auto_build else None
    cmake = shutil.which('cmake') if auto_build else None
    can_build = bool(auto_build and sdk is not None and cmake is not None
                     and (PROMOTER_SRC_DIR / 'CMakeLists.txt').is_file())

    search_paths = (
        (PROMOTER_SRC_DIR / 'build' / 'promoter.bin', None),
        (PROMOTER_SRC_DIR / 'promoter.bin', None),
        (cached, cached_stamp),
    )
    stale_fallback: Path | None = None
    for candidate, stamp in search_paths:
        if not candidate.is_file():
            continue
        if not can_build or _binary_is_fresh(candidate, PROMOTER_SRC_DIR, stamp_file=stamp):
            return candidate.resolve()
        if stale_fallback is None:
            stale_fallback = candidate.resolve()

    if can_build:
        assert sdk is not None and cmake is not None
        build_dir = cache_dir / 'vpk-promoter-build'
        build_dir.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, VITASDK=str(sdk))
        cfg = subprocess.run(
            [cmake, '-S', str(PROMOTER_SRC_DIR), '-B', str(build_dir)],
            env=env, capture_output=True, text=True,
        )
        if cfg.returncode != 0:
            raise RuntimeError(
                f'Failed to configure vpk_promoter with CMake/VitaSDK:\n{cfg.stderr or cfg.stdout}'
            )
        bld = subprocess.run(
            [cmake, '--build', str(build_dir)],
            env=env, capture_output=True, text=True,
        )
        built = build_dir / 'promoter.bin'
        if bld.returncode != 0 or not built.is_file():
            raise RuntimeError(
                f'Failed to build promoter.bin with VitaSDK:\n{bld.stderr or bld.stdout}'
            )
        shutil.copy2(built, cached)
        if fingerprint := _source_fingerprint(PROMOTER_SRC_DIR):
            cached_stamp.write_text(fingerprint + '\n', encoding='utf-8')
        return cached.resolve()

    if stale_fallback is not None:
        return stale_fallback

    raise FileNotFoundError(
        'Could not locate promoter.bin (and VitaSDK/cmake were not found to auto-build it). '
        'Build devkit/vpk_promoter once with VitaSDK:\n'
        f'  cmake -S {PROMOTER_SRC_DIR} -B build/promoter && cmake --build build/promoter\n'
        'Then pass --promoter build/promoter/promoter.bin or set VITA_VPK_PROMOTER.'
    )


def parse_promoter_line(line: str, state: dict[str, object]) -> None:
    """Extract structured status codes from [vpk-promoter] TTY output."""
    if '[vpk-promoter]' not in line:
        return
    text = line[line.index('[vpk-promoter]'):].strip()
    messages = state.setdefault('messages', [])
    messages.append(text)
    if 'copy:' in text:
        if m := PROMOTER_HEX_RE.search(text):
            state['copy_result'] = int(m.group(1), 16)
    elif 'PAF:' in text:
        vals = [int(h, 16) for h in PROMOTER_HEX_RE.findall(text)]
        if vals:
            state['paf_result'] = vals[0]
        if len(vals) > 1:
            state['paf_module_result'] = vals[1]
    elif 'module:' in text:
        if m := PROMOTER_HEX_RE.search(text):
            state['module_result'] = int(m.group(1), 16)
    elif 'init:' in text:
        if m := PROMOTER_HEX_RE.search(text):
            state['init_result'] = int(m.group(1), 16)
    elif 'promote:' in text:
        if m := PROMOTER_HEX_RE.search(text):
            state['promote_result'] = int(m.group(1), 16)
    elif 'result query:' in text:
        vals = [int(h, 16) for h in PROMOTER_HEX_RE.findall(text)]
        if vals:
            state['query_result'] = vals[0]
        if len(vals) > 1:
            state['operation_result'] = vals[1]
    elif 'finished' in text:
        state['finished'] = True


def _format_error_hint(state: dict[str, object]) -> str | None:
    for key in ('operation_result', 'promote_result', 'copy_result', 'init_result', 'module_result', 'paf_result'):
        code = state.get(key)
        if isinstance(code, int) and code != 0:
            hint = PROMOTER_ERROR_HINTS.get(code)
            if hint:
                return f'{key}={code:#010x}: {hint}'
            return f'{key}={code:#010x}'
    return None


def _short_socket_path(prefix: str = 'vpk-promote') -> Path:
    runtime = os.environ.get('XDG_RUNTIME_DIR')
    base = Path(runtime) if runtime and Path(runtime).is_dir() else Path(tempfile.gettempdir())
    # Keep AF_UNIX socket paths short (< 108 bytes).
    path = base / f'{prefix}-{os.getpid()}-{time.monotonic_ns() & 0xffff:04x}.sock'
    if len(str(path).encode('utf-8')) >= 100:
        path = Path('/tmp') / f'{prefix}-{os.getpid()}-{time.monotonic_ns() & 0xffff:04x}.sock'
    return path


def _wait_for_promoter_events(
    events_sock,
    promoter_pid: int,
    timeout: float,
    *,
    on_message=None,
) -> dict[str, object]:
    """Read 'run' events until promoter_pid exits or finishes printing its status."""
    state: dict[str, object] = {
        'messages': [],
        'finished': False,
        'exit_code': None,
    }
    deadline = time.monotonic() + timeout
    finish_grace_deadline: float | None = None
    line_buffers: dict[tuple[int, int], str] = {}

    def ingest_console(pid: int, port: int, chunk: str) -> None:
        key = (pid, port)
        buf = line_buffers.get(key, '') + chunk.replace('\r\n', '\n').replace('\r', '\n')
        while '\n' in buf:
            line, buf = buf.split('\n', 1)
            before = len(state['messages'])
            parse_promoter_line(line, state)
            if on_message is not None and len(state['messages']) > before:
                on_message(state['messages'][-1])
        line_buffers[key] = buf

    with events_sock.makefile(encoding='utf-8') as stream:
        while True:
            now = time.monotonic()
            effective_deadline = deadline if finish_grace_deadline is None else min(deadline, finish_grace_deadline)
            remaining = effective_deadline - now
            if remaining <= 0:
                if state['finished']:
                    break
                raise TimeoutError(
                    f'Timed out after {timeout:.1f}s waiting for promoter (pid {promoter_pid:#x}) to finish'
                )
            events_sock.settimeout(remaining)
            try:
                raw = stream.readline()
            except SocketTimeout:
                if state['finished']:
                    break
                raise TimeoutError(
                    f'Timed out after {timeout:.1f}s waiting for promoter (pid {promoter_pid:#x}) to finish'
                ) from None
            if not raw:
                if state['finished'] or state['exit_code'] is not None:
                    break
                raise ConnectionError('Debug host closed the event stream while promoter was running')
            event = json.loads(raw)
            kind = event.get('kind')
            if kind == 'console_output':
                text = event.get('text') or ''
                if text:
                    ingest_console(int(event.get('pid', 0)), int(event.get('port', 0)), text)
                    if state['finished'] and finish_grace_deadline is None:
                        finish_grace_deadline = time.monotonic() + 2.5
            elif kind == 'process_exit' and event.get('pid') == promoter_pid:
                state['exit_code'] = int(event.get('exit_code', -1))
                # Flush any trailing unterminated line buffers before returning.
                for (pid, port), leftover in list(line_buffers.items()):
                    if leftover:
                        ingest_console(pid, port, '\n')
                break
            elif kind == 'process_kill' and event.get('pid') == promoter_pid:
                state['killed'] = True
                break

    for (pid, port), leftover in list(line_buffers.items()):
        if leftover:
            ingest_console(pid, port, '\n')
    return state


def promote_on_socket(
    socket_path: Path,
    source: Path,
    *,
    promoter: Path | None = None,
    head_template: Path | None = None,
    rebuild_head: bool = False,
    timeout: float = 120.0,
    launch_after: bool = False,
    via_rdrfp: bool = False,
    switch_root: bool = True,
    on_message=None,
) -> dict[str, object]:
    """Stage source and promote it through an existing deci4p_host.py control socket."""
    promoter_bin = find_or_build_promoter(promoter)
    with tempfile.TemporaryDirectory(prefix='vita_vpk_promote_') as tmpdir:
        staging = Path(tmpdir)
        staged = stage_package(
            source,
            staging,
            head_template=head_template,
            promoter=promoter_bin,
            rebuild_head=rebuild_head,
            overwrite=True,
        )

        previous_root: str | None = None
        rdrfp_target: str | None = None
        if switch_root:
            current = command(socket_path, 'file-serving-root')
            if current and current != 'None' and Path(current).is_dir():
                previous_root = current
            command(socket_path, f'file-serving-root {staging.resolve()}')

        try:
            launch_args: list[str] = ['host0:/promoter.bin']
            if via_rdrfp:
                from app_data import AppData, RDRFP, RdrfpError, remove_files, upload_file
                from deci4p_client import Pipe

                rdrfp_target = 'ux0:data/vpk-promoter-package'
                pkg_dir = Path(staged['package'])
                with Pipe(socket_path, RDRFP, timeout=max(30.0, timeout)) as pipe:
                    app = AppData(pipe)
                    with suppress(RdrfpError):
                        app.mkdir('ux0:data')
                    try:
                        remove_files(app, rdrfp_target, recursive=True)
                    except RdrfpError:
                        with suppress(RdrfpError):
                            app.unlink(rdrfp_target)
                    app.mkdir(rdrfp_target)
                    for item in sorted(pkg_dir.rglob('*')):
                        rel = item.relative_to(pkg_dir).as_posix()
                        remote = f'{rdrfp_target}/{rel}'
                        if item.is_dir():
                            with suppress(RdrfpError):
                                app.mkdir(remote)
                        else:
                            upload_file(app, item, remote, False)
                launch_args.append(rdrfp_target)

            with subscribe(socket_path, 'run', min(10.0, timeout)) as events_sock:
                request = 'target-submit ' + json.dumps([None, 'launch', *launch_args])
                launch = run_operation(socket_path, request, None, min(45.0, timeout), False, announce=False)
                if not launch.get('success'):
                    return {
                        'success': False,
                        'source': str(source.expanduser().resolve()),
                        'title_id': staged['title_id'],
                        'content_id': staged['content_id'],
                        'title': staged['title'],
                        'head_source': staged['head_source'],
                        'promoter': str(promoter_bin),
                        'error': 'Failed to launch host0:/promoter.bin over LOADP',
                        'launch': launch,
                    }
                promoter_pid = int(launch['pid'])
                outcome = _wait_for_promoter_events(events_sock, promoter_pid, timeout, on_message=on_message)
                if not outcome['messages']:
                    log_file = staging / 'promoter.log'
                    if log_file.is_file():
                        for line in log_file.read_text(encoding='utf-8', errors='replace').splitlines():
                            before = len(outcome['messages'])
                            parse_promoter_line(line, outcome)
                            if on_message is not None and len(outcome['messages']) > before:
                                on_message(outcome['messages'][-1])
        finally:
            if previous_root is not None:
                with suppress(OSError, ValueError):
                    command(socket_path, f'file-serving-root {previous_root}')

        promote_code = outcome.get('promote_result')
        op_code = outcome.get('operation_result')
        exit_code = outcome.get('exit_code')
        if promote_code is not None or op_code is not None:
            ok = (
                (promote_code is None or promote_code == 0)
                and (op_code is None or op_code == 0)
                and (exit_code is None or exit_code == 0)
                and not outcome.get('killed')
            )
        else:
            ok = (exit_code == 0) and not outcome.get('killed')

        result: dict[str, object] = {
            'success': ok,
            'source': str(source.expanduser().resolve()),
            'title_id': staged['title_id'],
            'content_id': staged['content_id'],
            'title': staged['title'],
            'files': staged['files'],
            'head_source': staged['head_source'],
            'promoter': str(promoter_bin),
            'promoter_pid': promoter_pid,
            'exit_code': exit_code,
            'messages': outcome['messages'],
        }
        for key in ('copy_result', 'paf_result', 'module_result', 'init_result',
                    'promote_result', 'query_result', 'operation_result'):
            if key in outcome:
                result[key] = outcome[key]
        if not ok:
            if hint := _format_error_hint(outcome):
                result['error'] = hint
            elif outcome.get('killed'):
                result['error'] = 'promoter.bin process was killed before finishing'
            elif exit_code is not None and exit_code != 0:
                result['error'] = f'promoter.bin exited with code {exit_code}'

        if ok and launch_after:
            # Give SceShell a moment after promoter exit before spawning the newly registered bubble.
            time.sleep(1.5)
            spawn_req = 'target-submit ' + json.dumps([None, 'spawn-app', staged['title_id']])
            spawn = run_operation(socket_path, spawn_req, None, min(30.0, timeout), False, announce=False)
            result['launch_after'] = spawn
            if spawn.get('success') and 'pid' in spawn:
                result['launched_pid'] = spawn['pid']

        return result


def _devkit_power(action: str, *, wait: str | None = None, timeout: float = 20.0) -> subprocess.CompletedProcess:
    cmd = [sys.executable, str(DEVKIT_DIR / 'devkit_console.py'), '--power', action, '--timeout', str(timeout)]
    if wait:
        cmd.extend(['--wait', wait])
    return subprocess.run(cmd, capture_output=True, text=True)


def _devkit_state() -> str:
    proc = subprocess.run(
        [sys.executable, str(DEVKIT_DIR / 'devkit_console.py'), '--state', '--timeout', '6'],
        capture_output=True, text=True,
    )
    output = (proc.stdout + '\n' + proc.stderr).lower()
    for state in ('state on', 'state off', 'state standby'):
        if state in output:
            return state.split()[1]
    return 'unknown'


def _usb_present(product: int) -> bool:
    try:
        from host_compat import usb_find
        return usb_find(idVendor=0x054c, idProduct=product) is not None
    except Exception:
        return False


def promote_standalone(
    source: Path,
    *,
    transport: str = 'usb',
    target: str | None = None,
    registry: Path | None = None,
    network: str | None = None,
    network_port: int | None = None,
    retail: bool = False,
    power_on: bool = False,
    power_off: bool = False,
    boot_wait: float | None = None,
    promoter: Path | None = None,
    head_template: Path | None = None,
    rebuild_head: bool = False,
    timeout: float = 120.0,
    launch_after: bool = False,
    via_rdrfp: bool = False,
    on_message=None,
) -> dict[str, object]:
    """Start a temporary deci4p_host.py session, promote source, and clean up."""
    promoter_bin = find_or_build_promoter(promoter)
    powered_on_here = False
    try:
        if power_on and not retail and transport in ('usb', 'cp-usb'):
            state = _devkit_state()
            if state != 'on':
                if on_message:
                    on_message(f'Powering on DevKit (current state: {state})...')
                res = _devkit_power('on', wait='on', timeout=30)
                if res.returncode != 0:
                    raise RuntimeError(f'Failed to power on DevKit:\n{res.stderr or res.stdout}')
                powered_on_here = True

        if transport == 'usb':
            deadline = time.monotonic() + (45.0 if powered_on_here else 10.0)
            while not _usb_present(0x04cd):
                if time.monotonic() >= deadline:
                    raise RuntimeError('No PS Vita USB device (054c:04cd) found')
                time.sleep(0.5)
            if powered_on_here:
                time.sleep(1.0)

        with tempfile.TemporaryDirectory(prefix='vita_vpk_host_') as tmpdir:
            tmp = Path(tmpdir)
            logs = tmp / 'logs'
            logs.mkdir()
            sock = _short_socket_path()
            if sock.exists():
                sock.unlink()

            host_cmd = [sys.executable, str(DEVKIT_DIR / 'deci4p_host.py')]
            if transport == 'usb':
                host_cmd.append('--usb')
                if not retail and _usb_present(0x0432):
                    host_cmd.extend(['--cp-title-status', '--cp-console'])
            elif transport == 'cp-usb':
                host_cmd.append('--cp-usb')
            elif transport == 'target':
                host_cmd.extend(['--target', target or ''])
                if registry is not None:
                    host_cmd.extend(['--registry', str(registry)])
            elif transport == 'network':
                assert network is not None
                host_cmd.extend(['--network', network])
                if network_port is not None:
                    host_cmd.extend(['--network-port', str(network_port)])
            else:
                raise ValueError(f'Unsupported transport: {transport}')

            host_cmd.extend([
                '--host0', str(tmp),
                '--control', str(sock),
                '--log-dir', str(logs),
            ])

            host_proc = subprocess.Popen(
                host_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                loadp_deadline = time.monotonic() + max(60.0, timeout)
                while time.monotonic() < loadp_deadline:
                    if host_proc.poll() is not None:
                        output = host_proc.stdout.read() if host_proc.stdout else ''
                        raise RuntimeError(f'deci4p_host.py exited before LOADP opened:\n{output}')
                    if sock.exists():
                        with suppress(OSError, ValueError):
                            status = command(sock, 'launchstatus')
                            if 'loadp open' in status:
                                break
                    time.sleep(0.4)
                else:
                    raise TimeoutError('Timed out waiting for LOADP to open on the Vita')

                wait_s = boot_wait if boot_wait is not None else (25.0 if powered_on_here else 0.0)
                if wait_s > 0:
                    if on_message:
                        on_message(f'Waiting {wait_s:.0f}s for SceShell boot...')
                    time.sleep(wait_s)

                return promote_on_socket(
                    sock,
                    source,
                    promoter=promoter_bin,
                    head_template=head_template,
                    rebuild_head=rebuild_head,
                    timeout=timeout,
                    launch_after=launch_after,
                    via_rdrfp=via_rdrfp,
                    switch_root=True,
                    on_message=on_message,
                )
            finally:
                host_proc.terminate()
                try:
                    host_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    host_proc.kill()
                    host_proc.wait()
                with suppress(OSError):
                    if sock.exists():
                        sock.unlink()
    finally:
        if power_off and not retail:
            if on_message:
                on_message('Powering off DevKit...')
            off = _devkit_power('off', wait='off', timeout=15)
            if off.returncode != 0:
                _devkit_power('force-off', wait='off', timeout=10)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('source', type=Path, help='path to a .vpk archive or unpacked Vita app directory')

    conn = parser.add_mutually_exclusive_group()
    conn.add_argument('--socket', '--control', dest='socket', type=Path, help='existing deci4p_host.py --control socket')
    conn.add_argument('--usb', action='store_true', help='connect directly over Vita USB (054c:04cd; default)')
    conn.add_argument('--cp-usb', action='store_true', help='connect directly over DevKit CP mini-USB (054c:0432)')
    conn.add_argument('--target', nargs='?', const='', metavar='NAME_OR_HWID',
                      help='connect to a registered DevKit (omit value for saved default)')
    conn.add_argument('--network', metavar='HOST', help='connect to a DECI4p TCP relay host')

    parser.add_argument('--registry', type=Path, help='DevKit registry database for --target')
    parser.add_argument('--network-port', type=int, help='override TCP port for --network')
    parser.add_argument('--retail', action='store_true',
                        help='target a retail Vita with retail-cp (skips DevKit CP console/power)')
    parser.add_argument('--power-on', action='store_true',
                        help='power on the DevKit before connecting if it is currently off')
    parser.add_argument('--power-off', action='store_true',
                        help='power off the DevKit cleanly after promotion completes')
    parser.add_argument('--boot-wait', type=float, metavar='SECONDS',
                        help='seconds to wait after LOADP opens for SceShell (default: 25 after --power-on, 0 otherwise)')

    parser.add_argument('--promoter', type=Path,
                        help='path to compiled promoter.bin (or set VITA_VPK_PROMOTER; auto-built if VitaSDK is installed)')
    parser.add_argument('--head-template', type=Path,
                        help='optional head.bin template (omit to synthesize a clean-room debug head.bin automatically)')
    parser.add_argument('--rebuild-head', action='store_true',
                        help='overwrite any sce_sys/package/head.bin already present in the VPK')
    parser.add_argument('--via-rdrfp', action='store_true',
                        help='upload extracted files directly to ux0:data over RDRFP before promoting (DevKit only)')
    parser.add_argument('--launch', action='store_true',
                        help='launch the newly promoted title immediately after promotion succeeds')
    parser.add_argument('--stage-only', type=Path, metavar='OUT_DIR',
                        help='only stage package/ + head.bin (+ promoter.bin if available) into OUT_DIR without connecting')
    parser.add_argument('--force', action='store_true',
                        help='allow --stage-only to overwrite an existing OUT_DIR')
    parser.add_argument('--timeout', type=float, default=120.0,
                        help='seconds to wait for promotion to complete (default: 120)')
    parser.add_argument('--quiet', action='store_true', help='suppress live [vpk-promoter] stderr progress lines')
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('--timeout must be positive and finite')
    if args.boot_wait is not None and (not math.isfinite(args.boot_wait) or args.boot_wait < 0):
        parser.error('--boot-wait must be non-negative and finite')
    if args.retail and (args.cp_usb or args.power_on or args.power_off or args.via_rdrfp):
        parser.error('--retail cannot be combined with --cp-usb, --power-on, --power-off, or --via-rdrfp')

    if args.stage_only is not None:
        promoter_path = None
        with suppress(FileNotFoundError):
            promoter_path = find_or_build_promoter(args.promoter, auto_build=True)
        info = stage_package(
            args.source,
            args.stage_only,
            head_template=args.head_template,
            promoter=promoter_path,
            rebuild_head=args.rebuild_head,
            overwrite=args.force,
        )
        print(json.dumps(info, indent=2))
        return 0

    progress = None if args.quiet else (lambda line: print(line, file=sys.stderr, flush=True))

    if args.socket is not None:
        result = promote_on_socket(
            args.socket,
            args.source,
            promoter=args.promoter,
            head_template=args.head_template,
            rebuild_head=args.rebuild_head,
            timeout=args.timeout,
            launch_after=args.launch,
            via_rdrfp=args.via_rdrfp,
            on_message=progress,
        )
    else:
        if args.cp_usb:
            transport = 'cp-usb'
        elif args.target is not None:
            transport = 'target'
        elif args.network is not None:
            transport = 'network'
        else:
            transport = 'usb'
        result = promote_standalone(
            args.source,
            transport=transport,
            target=args.target,
            registry=args.registry,
            network=args.network,
            network_port=args.network_port,
            retail=args.retail,
            power_on=args.power_on,
            power_off=args.power_off,
            boot_wait=args.boot_wait,
            promoter=args.promoter,
            head_template=args.head_template,
            rebuild_head=args.rebuild_head,
            timeout=args.timeout,
            launch_after=args.launch,
            via_rdrfp=args.via_rdrfp,
            on_message=progress,
        )

    print(json.dumps(result, indent=2))
    return 0 if result.get('success') else 1


if __name__ == '__main__':
    from host_compat import configure_utf8_stdio
    configure_utf8_stdio()
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, RuntimeError, TimeoutError, zipfile.BadZipFile) as error:
        sys.exit(f'vpk_promote: {error}')
