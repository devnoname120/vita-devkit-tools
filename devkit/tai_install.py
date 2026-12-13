#!/usr/bin/env python3
"""Install, remove, or inspect ur0:tai/ plugins on a PS Vita DevKit without Unsafe Homebrew.

Uses a small system-authid helper SELF (devkit/tai_installer/, auto-built and cached when
VitaSDK is installed, or passed via --helper / VITA_TAI_INSTALLER) launched over LOADP
from host0:. All taiHEN config.txt parsing, deduplication, and backup planning happen on
the host; the Vita helper only reads config.txt and atomically applies a tab-delimited
file manifest (backing up config.txt to ur0:tai/config.txt.bak first).
"""
from __future__ import annotations

import argparse
from contextlib import suppress
import difflib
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

DEVKIT_DIR = Path(__file__).resolve().parent
HELPER_SRC_DIR = DEVKIT_DIR / 'tai_installer'
if str(DEVKIT_DIR) not in sys.path:
    sys.path.insert(0, str(DEVKIT_DIR))

from deci4p_client import subscribe  # noqa: E402
from title_lifecycle import command, run_operation  # noqa: E402
from vpk_promote import (  # noqa: E402
    _binary_is_fresh,
    _devkit_power,
    _devkit_state,
    _short_socket_path,
    _source_fingerprint,
    _usb_present,
    promoter_cache_dir,
    vitasdk_root,
)

SCE_ERR_ENOENT = 0x80010002
TAI_DONE_RE = re.compile(r'\[tai-installer\]\s+done:\s+0x([0-9a-fA-F]+)')
TAI_LINE_RE = re.compile(r'\[tai-installer\]\s+(.*)')


def normalize_section(section: str) -> str:
    cleaned = section.strip()
    if not cleaned:
        raise ValueError('section name cannot be empty')
    if not cleaned.startswith('*'):
        cleaned = '*' + cleaned
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f'invalid taiHEN section name: {section!r}')
    return cleaned


def default_section_for(plugin_name: str) -> str:
    lower = plugin_name.lower()
    if lower.endswith('.skprx'):
        return '*KERNEL'
    if lower.endswith('.suprx'):
        return '*ALL'
    raise ValueError(
        f'cannot infer taiHEN section for {plugin_name!r} (expected .skprx or .suprx); pass --section explicitly'
    )


def vita_plugin_path(plugin_name: str, dest_dir: str = 'ur0:tai') -> str:
    base = dest_dir.rstrip('/')
    name = Path(plugin_name).name
    if not name or '/' in name or '\\' in name or '\t' in name or '\n' in name:
        raise ValueError(f'invalid plugin filename: {plugin_name!r}')
    return f'{base}/{name}'


def _detect_newline(text: str) -> str:
    if '\r\n' in text:
        return '\r\n'
    return '\n'


def update_tai_config(
    config_text: str,
    plugin_path: str,
    *,
    action: str = 'install',
    section: str | None = None,
    top: bool = False,
) -> tuple[str, bool]:
    """Update taiHEN config.txt text idempotently while preserving formatting and comments.

    Returns ``(new_text, changed)``.
    """
    if action not in ('install', 'remove'):
        raise ValueError(f'unsupported action: {action!r}')
    newline = _detect_newline(config_text)
    raw_lines = config_text.splitlines()
    target_lower = plugin_path.strip().lower()
    norm_section = normalize_section(section) if section is not None else None
    norm_section_lower = norm_section.lower() if norm_section is not None else None

    if action == 'remove':
        out_lines: list[str] = []
        current_section: str | None = None
        changed = False
        for line in raw_lines:
            stripped = line.strip()
            if stripped.startswith('*') and not stripped.startswith('#'):
                current_section = stripped.split()[0].lower()
                out_lines.append(line)
                continue
            if stripped and not stripped.startswith('#'):
                in_scope = norm_section_lower is None or current_section == norm_section_lower
                if in_scope and stripped.lower() == target_lower:
                    changed = True
                    continue
            out_lines.append(line)
        if not changed:
            return config_text, False
        result = newline.join(out_lines) + (newline if out_lines else '')
        return result, True

    # action == 'install'
    if norm_section is None:
        raise ValueError('install requires a target section such as *KERNEL')

    # Find matching section span and check if already active in that section.
    sec_start: int | None = None
    sec_end: int | None = None
    current_section = None
    for idx, line in enumerate(raw_lines):
        stripped = line.strip()
        if stripped.startswith('*') and not stripped.startswith('#'):
            header = stripped.split()[0].lower()
            if sec_start is not None and sec_end is None:
                sec_end = idx
            current_section = header
            if header == norm_section_lower and sec_start is None:
                sec_start = idx
        elif stripped and not stripped.startswith('#'):
            if current_section == norm_section_lower and stripped.lower() == target_lower:
                return config_text, False

    if sec_start is None:
        out_lines = list(raw_lines)
        if out_lines and out_lines[-1].strip() != '':
            out_lines.append('')
        out_lines.append(norm_section)
        out_lines.append(plugin_path)
        return newline.join(out_lines) + newline, True

    if sec_end is None:
        sec_end = len(raw_lines)

    out_lines = list(raw_lines)
    if top:
        insert_at = sec_start + 1
    else:
        # Insert right after the last non-blank line inside this section.
        insert_at = sec_end
        while insert_at > sec_start + 1 and out_lines[insert_at - 1].strip() == '':
            insert_at -= 1
    out_lines.insert(insert_at, plugin_path)
    return newline.join(out_lines) + newline, True


def build_manifest(operations: list[tuple[str, ...]]) -> str:
    lines = []
    for item in operations:
        if any('\t' in part or '\n' in part or '\r' in part for part in item):
            raise ValueError(f'manifest entry contains control characters: {item!r}')
        lines.append('\t'.join(item))
    return '\n'.join(lines) + '\n'


def find_or_build_helper(explicit: Path | None = None, *, auto_build: bool = True) -> Path:
    """Locate tai_installer.bin, or build and cache it automatically when VitaSDK + CMake exist."""
    if explicit is not None:
        resolved = explicit.expanduser().resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f'tai_installer helper binary not found: {explicit}')
        return resolved

    if env_path := os.environ.get('VITA_TAI_INSTALLER'):
        resolved = Path(env_path).expanduser().resolve()
        if resolved.is_file():
            return resolved

    cache_dir = promoter_cache_dir()
    cached = cache_dir / 'tai_installer.bin'
    cached_stamp = cache_dir / 'tai_installer.bin.src-sha256'
    sdk = vitasdk_root() if auto_build else None
    cmake = shutil.which('cmake') if auto_build else None
    can_build = bool(auto_build and sdk is not None and cmake is not None
                     and (HELPER_SRC_DIR / 'CMakeLists.txt').is_file())

    search_paths = (
        (HELPER_SRC_DIR / 'build' / 'tai_installer.bin', None),
        (HELPER_SRC_DIR / 'tai_installer.bin', None),
        (cached, cached_stamp),
    )
    stale_fallback: Path | None = None
    for candidate, stamp in search_paths:
        if not candidate.is_file():
            continue
        if not can_build or _binary_is_fresh(candidate, HELPER_SRC_DIR, stamp_file=stamp):
            return candidate.resolve()
        if stale_fallback is None:
            stale_fallback = candidate.resolve()

    if not can_build:
        if stale_fallback is not None:
            return stale_fallback
        raise FileNotFoundError(
            'Could not find tai_installer.bin and cannot auto-build it (VitaSDK or CMake not found). '
            'Build devkit/tai_installer/ with VitaSDK and pass --helper PATH or set VITA_TAI_INSTALLER.'
        )

    assert sdk is not None and cmake is not None
    cache_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='vita_tai_build_') as tmp:
        build_dir = Path(tmp) / 'build'
        env = dict(os.environ, VITASDK=str(sdk))
        subprocess.run(
            [cmake, '-S', str(HELPER_SRC_DIR), '-B', str(build_dir)],
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        subprocess.run(
            [cmake, '--build', str(build_dir)],
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        built = build_dir / 'tai_installer.bin'
        if not built.is_file():
            raise FileNotFoundError(f'CMake build finished without producing {built}')
        shutil.copy2(built, cached)
        if fingerprint := _source_fingerprint(HELPER_SRC_DIR):
            cached_stamp.write_text(fingerprint + '\n', encoding='utf-8')
        return cached.resolve()


def _read_status_file(path: Path) -> int | None:
    """Read a hex status code written to host0:/tai_status.txt by tai_installer.bin."""
    if not path.is_file():
        return None
    text = path.read_text(encoding='utf-8', errors='replace').strip()
    if m := re.search(r'0x([0-9a-fA-F]+)', text):
        return int(m.group(1), 16)
    return None


def _run_helper(
    sock: Path,
    helper_args: list[str],
    timeout: float,
    *,
    on_message=None,
) -> tuple[int | None, list[str]]:
    """Launch host0:/tai_installer.bin via LOADP and wait for its [tai-installer] done status."""
    messages: list[str] = []
    done_code: int | None = None
    exit_code: int | None = None
    line_buffers: dict[tuple[int, int], str] = {}

    with subscribe(sock, 'run', timeout=max(10.0, timeout)) as events_sock:
        request = 'target-submit ' + json.dumps([None, 'launch', 'host0:/tai_installer.bin', *helper_args])
        launch_result = run_operation(sock, request, None, min(30.0, timeout), False, announce=False)
        if not launch_result.get('success'):
            raise RuntimeError(f'Failed to launch host0:/tai_installer.bin: {launch_result}')
        helper_pid = int(launch_result['pid'])
        deadline = time.monotonic() + timeout
        finish_grace_deadline: float | None = None

        def ingest(pid: int, port: int, chunk: str) -> None:
            nonlocal done_code
            key = (pid, port)
            buf = line_buffers.get(key, '') + chunk.replace('\r\n', '\n').replace('\r', '\n')
            while '\n' in buf:
                line, buf = buf.split('\n', 1)
                m = TAI_LINE_RE.search(line)
                if m:
                    text = m.group(0).strip()
                    messages.append(text)
                    if on_message is not None:
                        on_message(text)
                    dm = TAI_DONE_RE.search(text)
                    if dm:
                        done_code = int(dm.group(1), 16)
            line_buffers[key] = buf

        with events_sock.makefile(encoding='utf-8') as stream:
            while True:
                now = time.monotonic()
                effective = deadline if finish_grace_deadline is None else min(deadline, finish_grace_deadline)
                remaining = effective - now
                if remaining <= 0:
                    if done_code is not None or exit_code is not None:
                        break
                    raise TimeoutError(f'Timed out after {timeout:.1f}s waiting for tai_installer (pid {helper_pid:#x})')
                events_sock.settimeout(remaining)
                try:
                    raw = stream.readline()
                except SocketTimeout:
                    if done_code is not None or exit_code is not None:
                        break
                    raise TimeoutError(
                        f'Timed out after {timeout:.1f}s waiting for tai_installer (pid {helper_pid:#x})'
                    ) from None
                if not raw:
                    break
                event = json.loads(raw)
                kind = event.get('kind')
                if kind == 'console_output':
                    text = event.get('text') or ''
                    if text:
                        ingest(int(event.get('pid', 0)), int(event.get('port', 0)), text)
                        if done_code is not None and finish_grace_deadline is None:
                            finish_grace_deadline = time.monotonic() + 2.0
                elif kind == 'process_exit' and event.get('pid') == helper_pid:
                    exit_code = int(event.get('exit_code', -1))
                    for (pid, port), leftover in list(line_buffers.items()):
                        if leftover:
                            ingest(pid, port, '\n')
                    break
                elif kind == 'process_kill' and event.get('pid') == helper_pid:
                    break

    if done_code is None and exit_code == 0:
        done_code = 0
    return done_code, messages


def execute_on_socket(
    sock: Path,
    *,
    action: str,
    plugin: Path | str | None = None,
    section: str | None = None,
    dest_dir: str = 'ur0:tai',
    config_path: str = 'ur0:tai/config.txt',
    top: bool = False,
    no_config: bool = False,
    keep_file: bool = False,
    dry_run: bool = False,
    backup_out: Path | None = None,
    helper: Path | None = None,
    timeout: float = 60.0,
    on_message=None,
) -> dict[str, object]:
    """Run show/install/remove on a running deci4p_host.py control socket."""
    helper_bin = find_or_build_helper(helper)
    previous_root: str | None = None
    current_root = command(sock, 'file-serving-root')
    if current_root and current_root != 'None' and Path(current_root).is_dir():
        previous_root = current_root
    with tempfile.TemporaryDirectory(prefix='vita_tai_stage_') as tmpdir:
        stage = Path(tmpdir)
        status_file = stage / 'tai_status.txt'
        shutil.copy2(helper_bin, stage / 'tai_installer.bin')

        confirmed = command(sock, f'file-serving-root {stage.resolve()}')
        if Path(confirmed).resolve() != stage.resolve():
            raise RuntimeError(f'Host did not switch host0: to {stage} (got {confirmed})')
        try:
            orig_host = stage / 'config.orig.txt'
            config_exists = False
            orig_text = ''
            if action == 'show' or not no_config:
                status_file.unlink(missing_ok=True)
                code, _ = _run_helper(
                    sock, ['read', config_path, 'host0:/config.orig.txt'], timeout, on_message=on_message
                )
                if code is None:
                    code = _read_status_file(status_file)
                if code == 0 and orig_host.is_file():
                    config_exists = True
                    orig_text = orig_host.read_text(encoding='utf-8', errors='replace')
                elif code == SCE_ERR_ENOENT:
                    config_exists = False
                    orig_text = ''
                else:
                    raise RuntimeError(f'Failed to read {config_path}: status {code!r}')

            if backup_out is not None and config_exists:
                backup_out.parent.mkdir(parents=True, exist_ok=True)
                backup_out.write_text(orig_text, encoding='utf-8')

            if action == 'show':
                return {
                    'action': 'show',
                    'config_path': config_path,
                    'exists': config_exists,
                    'content': orig_text,
                }

            assert plugin is not None
            if action == 'install':
                src_plugin = Path(plugin).expanduser().resolve()
                if not src_plugin.is_file():
                    raise FileNotFoundError(f'Plugin file not found: {plugin}')
                target_path = vita_plugin_path(src_plugin.name, dest_dir)
                target_section = normalize_section(section) if section else default_section_for(src_plugin.name)
            else:
                plugin_str = str(plugin)
                target_path = plugin_str if ':' in plugin_str else vita_plugin_path(plugin_str, dest_dir)
                target_section = normalize_section(section) if section else None

            new_text = orig_text
            config_changed = False
            if not no_config:
                new_text, config_changed = update_tai_config(
                    orig_text,
                    target_path,
                    action=action,
                    section=target_section,
                    top=top,
                )

            diff_text = ''.join(difflib.unified_diff(
                orig_text.splitlines(keepends=True),
                new_text.splitlines(keepends=True),
                fromfile=f'{config_path} (before)',
                tofile=f'{config_path} (after)',
            ))

            ops: list[tuple[str, ...]] = []
            if action == 'install':
                src_plugin = Path(plugin).expanduser().resolve()
                staged_plugin = stage / src_plugin.name
                shutil.copy2(src_plugin, staged_plugin)
                ops.append(('MKDIR', dest_dir.rstrip('/')))
                ops.append(('COPY', f'host0:/{src_plugin.name}', target_path))
            elif not keep_file:
                ops.append(('DELETE', target_path))

            if config_changed:
                config_parent = config_path.rsplit('/', 1)[0] if '/' in config_path else dest_dir.rstrip('/')
                ops.append(('MKDIR', config_parent))
                if config_exists:
                    ops.append(('COPY', 'host0:/config.orig.txt', f'{config_path}.bak'))
                (stage / 'config.new.txt').write_text(new_text, encoding='utf-8')
                ops.append(('COPY', 'host0:/config.new.txt', config_path))

            result: dict[str, object] = {
                'action': action,
                'plugin_path': target_path,
                'section': target_section,
                'config_path': config_path,
                'config_changed': config_changed,
                'dry_run': dry_run,
                'operations': [list(op) for op in ops],
                'diff': diff_text,
            }

            if dry_run or not ops:
                return result

            (stage / 'tai_plan.txt').write_text(build_manifest(ops), encoding='utf-8')
            status_file.unlink(missing_ok=True)
            apply_code, messages = _run_helper(
                sock, ['apply', 'host0:/tai_plan.txt'], timeout, on_message=on_message
            )
            if apply_code is None:
                apply_code = _read_status_file(status_file)
            result['messages'] = messages
            result['status'] = apply_code
            if apply_code != 0:
                raise RuntimeError(f'tai_installer apply failed with status {apply_code!r}')
            return result
        finally:
            if previous_root is not None:
                with suppress(OSError, ValueError):
                    command(sock, f'file-serving-root {previous_root}')


def execute_standalone(
    *,
    action: str,
    plugin: Path | str | None = None,
    transport: str = 'usb',
    target: str | None = None,
    registry: Path | None = None,
    network: str | None = None,
    network_port: int | None = None,
    retail: bool = False,
    power_on: bool = False,
    reboot: bool = False,
    power_off: bool = False,
    boot_wait: float | None = None,
    section: str | None = None,
    dest_dir: str = 'ur0:tai',
    config_path: str = 'ur0:tai/config.txt',
    top: bool = False,
    no_config: bool = False,
    keep_file: bool = False,
    dry_run: bool = False,
    backup_out: Path | None = None,
    helper: Path | None = None,
    timeout: float = 60.0,
    on_message=None,
) -> dict[str, object]:
    """Start a temporary deci4p_host.py session, execute plugin action, and clean up."""
    helper_bin = find_or_build_helper(helper)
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

        with tempfile.TemporaryDirectory(prefix='vita_tai_host_') as tmpdir:
            tmp = Path(tmpdir)
            logs = tmp / 'logs'
            logs.mkdir()
            sock = _short_socket_path('tai-install')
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
                        on_message(f'Waiting {wait_s:.0f}s for VitaOS boot...')
                    time.sleep(wait_s)

                return execute_on_socket(
                    sock,
                    action=action,
                    plugin=plugin,
                    section=section,
                    dest_dir=dest_dir,
                    config_path=config_path,
                    top=top,
                    no_config=no_config,
                    keep_file=keep_file,
                    dry_run=dry_run,
                    backup_out=backup_out,
                    helper=helper_bin,
                    timeout=timeout,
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
        if reboot and not dry_run and not retail:
            if on_message:
                on_message('Rebooting DevKit so taiHEN reloads plugins...')
            _devkit_power('cycle', timeout=15)
        elif power_off and not retail:
            if on_message:
                on_message('Powering off DevKit...')
            _devkit_power('off', wait='off', timeout=15)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest='action', required=True)

    def add_common(cmd: argparse.ArgumentParser) -> None:
        conn = cmd.add_mutually_exclusive_group()
        conn.add_argument('--socket', '--control', dest='socket', type=Path,
                          help='existing deci4p_host.py --control socket')
        conn.add_argument('--usb', action='store_true',
                          help='connect directly over Vita USB (054c:04cd; default)')
        conn.add_argument('--cp-usb', action='store_true',
                          help='connect directly over DevKit CP mini-USB (054c:0432)')
        conn.add_argument('--target', nargs='?', const='', metavar='NAME_OR_HWID',
                          help='connect to a registered DevKit')
        conn.add_argument('--network', metavar='HOST', help='connect to a DECI4p TCP relay host')
        cmd.add_argument('--registry', type=Path, help='DevKit registry database for --target')
        cmd.add_argument('--network-port', type=int, help='override TCP port for --network')
        cmd.add_argument('--retail', action='store_true', help='target a retail Vita with retail-cp')
        cmd.add_argument('--power-on', action='store_true', help='power on the DevKit before connecting')
        cmd.add_argument('--boot-wait', type=float, metavar='SECONDS',
                         help='seconds to wait after LOADP opens (default: 25 after --power-on, 0 otherwise)')
        cmd.add_argument('--dest-dir', default='ur0:tai', help='target plugin directory (default: ur0:tai)')
        cmd.add_argument('--config-path', default='ur0:tai/config.txt',
                         help='taiHEN config.txt path (default: ur0:tai/config.txt)')
        cmd.add_argument('--helper', type=Path,
                         help='path to compiled tai_installer.bin (or set VITA_TAI_INSTALLER)')
        cmd.add_argument('--backup', type=Path, metavar='FILE',
                         help='save a local host backup copy of config.txt before modifying')
        cmd.add_argument('--timeout', type=float, default=60.0, help='timeout in seconds (default: 60)')
        cmd.add_argument('--json', action='store_true', help='print JSON result')
        cmd.add_argument('--quiet', action='store_true', help='suppress live [tai-installer] stderr lines')

    inst = sub.add_parser('install', help='copy a .skprx/.suprx into ur0:tai/ and add it to config.txt')
    inst.add_argument('plugin', type=Path, help='local .skprx or .suprx file to install')
    inst.add_argument('--section', help='taiHEN section (default: *KERNEL for .skprx, *ALL for .suprx)')
    inst.add_argument('--top', action='store_true', help='insert at the top of the section instead of the end')
    inst.add_argument('--no-config', action='store_true', help='copy plugin binary only; do not edit config.txt')
    inst.add_argument('--dry-run', action='store_true', help='show config.txt diff and planned steps without writing')
    inst.add_argument('--reboot', action='store_true', help='power-cycle the DevKit afterward to load the plugin')
    inst.add_argument('--power-off', action='store_true', help='power off the DevKit afterward')
    add_common(inst)

    rem = sub.add_parser('remove', help='remove a plugin entry from config.txt and delete its file')
    rem.add_argument('plugin', help='plugin filename or Vita path (e.g. rdrfp_unlock.skprx or ur0:tai/foo.skprx)')
    rem.add_argument('--section', help='only remove from this taiHEN section (default: all sections)')
    rem.add_argument('--keep-file', action='store_true', help='only edit config.txt; keep the plugin file on ur0:tai/')
    rem.add_argument('--dry-run', action='store_true', help='show config.txt diff and planned steps without writing')
    rem.add_argument('--reboot', action='store_true', help='power-cycle the DevKit afterward')
    rem.add_argument('--power-off', action='store_true', help='power off the DevKit afterward')
    add_common(rem)

    show = sub.add_parser('show', help='read and print current ur0:tai/config.txt from the Vita')
    add_common(show)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('--timeout must be positive and finite')
    if args.boot_wait is not None and (not math.isfinite(args.boot_wait) or args.boot_wait < 0):
        parser.error('--boot-wait must be non-negative and finite')
    reboot = getattr(args, 'reboot', False)
    power_off = getattr(args, 'power_off', False)
    if reboot and power_off:
        parser.error('--reboot and --power-off cannot be combined')
    if args.retail and (args.cp_usb or args.power_on or reboot or power_off):
        parser.error('--retail cannot be combined with --cp-usb, --power-on, --reboot, or --power-off')

    on_message = None if args.quiet else (lambda line: print(line, file=sys.stderr, flush=True))
    common_kwargs = dict(
        action=args.action,
        plugin=getattr(args, 'plugin', None),
        section=getattr(args, 'section', None),
        dest_dir=args.dest_dir,
        config_path=args.config_path,
        top=getattr(args, 'top', False),
        no_config=getattr(args, 'no_config', False),
        keep_file=getattr(args, 'keep_file', False),
        dry_run=getattr(args, 'dry_run', False),
        backup_out=args.backup,
        helper=args.helper,
        timeout=args.timeout,
        on_message=on_message,
    )

    try:
        if args.socket is not None:
            result = execute_on_socket(args.socket, **common_kwargs)
            if reboot and not getattr(args, 'dry_run', False) and not args.retail:
                if on_message:
                    on_message('Rebooting DevKit so taiHEN reloads plugins...')
                _devkit_power('cycle', timeout=15)
            elif power_off and not args.retail:
                if on_message:
                    on_message('Powering off DevKit...')
                _devkit_power('off', wait='off', timeout=15)
        else:
            transport = (
                'cp-usb' if args.cp_usb else
                'target' if args.target is not None else
                'network' if args.network is not None else
                'usb'
            )
            result = execute_standalone(
                transport=transport,
                target=args.target,
                registry=args.registry,
                network=args.network,
                network_port=args.network_port,
                retail=args.retail,
                power_on=args.power_on,
                reboot=reboot,
                power_off=power_off,
                boot_wait=args.boot_wait,
                **common_kwargs,
            )
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, RuntimeError, TimeoutError, subprocess.CalledProcessError) as error:
        print(f'tai_install: {error}', file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2))
    elif args.action == 'show':
        if result['exists']:
            sys.stdout.write(str(result['content']))
        else:
            print(f'{result["config_path"]} does not exist', file=sys.stderr)
    else:
        if result.get('diff'):
            sys.stdout.write(str(result['diff']))
        verb = 'Planned' if result['dry_run'] else 'Applied'
        print(f'{verb} {result["action"]} for {result["plugin_path"]} ({len(result["operations"])} step(s)).')
    return 0


if __name__ == '__main__':
    sys.exit(main())
