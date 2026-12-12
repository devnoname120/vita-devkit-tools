#!/usr/bin/env python3
"""Drive a retail PS Vita with retail-cp over USB on Linux, macOS, and Windows.

No FTP or network server on the Vita is needed: files move over host0: (DRFP)
through a background deci4p_host.py instance and retail-cp's copy/list/power
words on TTYP7.

    vita-retail get PATH         copy a file off the Vita (ur0:..., ux0:...) into HOST0
    vita-retail put FILE PATH    copy a local file onto the Vita (written to PATH.new,
                                 size-checked, then renamed over PATH)
    vita-retail list DIR         list a directory's entries (size, time, name)
    vita-retail reset            Syscon cold reset; wait until the Vita returns on USB
                                 and its next boot's retail-cp report is complete
    vita-retail word WORD...     send any retail-cp power word (memory, threads, reboot...)
    vita-retail doctor --device  inspect boot results and registered services over USB
    vita-retail doctor --report FILE  inspect a downloaded cp.txt without USB
    vita-retail uninstall        remove retail-cp from taiHEN config.txt, clear dev/debug
                                 mode in Syscon, delete retail-cp's files, and restart
    vita-retail stop             stop the managed background deci4p_host.py instance
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

from host_compat import configure_utf8_stdio, is_local_endpoint, local_socket, usb_find


VITA_VID = 0x054C
VITA_PID = 0x04CD
REPORT_PATH = 'ur0:data/retail-debug/cp.txt'
TAI_CONFIGS = ('ux0:tai/config.txt', 'ur0:tai/config.txt')
TTYP7_PROTOCOL = 'protocol 0x80030007'
DRFP_PROTOCOL = 'protocol 0x11100'
_WIN_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_WIN_STILL_ACTIVE = 259


class RetailVitaError(RuntimeError):
    """Raised when a retail-cp operation cannot complete."""


# Service names match retail-cp/services.c. TTYP7 carries the retail control words.
SERVICE_PROTOCOLS = {
    'syslibtrace': None, 'pamgr': None, 'dbgusb': None, 'dfmgr': None,
    'ttyp': 0x80030007, 'userp': None, 'ctrlp': 0x2c000, 'loadp': 0x24000,
    'drfp': 0x11100, 'rdrfp': 0x12000, 'dbgp': 0x20000, 'dtracep': 0x29000, 'vcp': 0x2b000,
}


def diagnose_boot(text: str, protocols: set[int] | None = None) -> dict:
    """Read the decimal stage records in order. A load writes a UID, then a
    start result under the same key, then an unqualified module-start-status.
    """
    records = {}
    starts = {}
    previous = ''
    for line in text.splitlines():
        key, _, raw = line.partition('=')
        try:
            value = int(raw)
        except ValueError:
            value = None
        if key == 'module-start-status' and previous.endswith('-load'):
            starts[previous] = value
        records.setdefault(key, []).append(value)
        previous = key

    def last(key):
        return records.get(key, [None])[-1]

    issues = []
    boot = {key: last(key) for key in ('complete', 'service-failures', 'report-io-error')}
    for key, value in boot.items():
        if value != 0 or len(records[key]) != 1:
            issues.append(f'{key}={value}' if value is not None else f'Missing or invalid {key}')
    services = {}
    for name, protocol in SERVICE_PROTOCOLS.items():
        key = name + '-load'
        values = records.get(key, [])
        loaded = values[0] if values else None
        started = values[1] if len(values) > 1 else None
        result = starts.get(key)
        if any(v is not None and v < 0 for v in (loaded, started)) or result not in (None, 0):
            state = 'failed'
        elif len(values) == 2 and loaded is not None and started is not None and result == 0:
            state = 'started'
        else:
            state = 'unknown'
        registered = None if protocols is None or protocol is None else protocol in protocols
        services[name] = dict(boot=state, load=loaded, start=started, module_status=result,
                              protocol=protocol, registered=registered)
        if state == 'failed' or (values and state == 'unknown'):
            issues.append(f'{name} boot {state}')
        if registered is False:
            issues.append(f'{name} protocol absent')
    for name in ('dbgusb', 'dfmgr', 'ttyp', 'drfp'):
        if not records.get(name + '-load'):
            issues.append(f'Missing {name} boot records')
    return dict(ok=not issues, source='saved' if protocols is None else 'device',
                version=last('version'), boot=boot, services=services, issues=issues,
                kd_free_bytes=last('services-kd-free'), kd_largest_block_bytes=last('services-kd-block'))


def default_work_dir() -> Path:
    env_work = os.environ.get('WORK')
    if env_work:
        return Path(env_work)
    return Path(tempfile.gettempdir()) / 'retail-vita'


def default_host0_dir(work: Path) -> Path:
    env_host0 = os.environ.get('HOST0')
    if env_host0:
        return Path(env_host0)
    return work / 'host0'


def vita_basename(vita_path: str) -> str:
    cleaned = vita_path.rstrip('/\\')
    name = cleaned.rsplit('/', 1)[-1].rsplit('\\', 1)[-1].rsplit(':', 1)[-1]
    if not name or name in ('.', '..'):
        raise RetailVitaError(f'Invalid Vita file path: {vita_path!r}')
    return name


def vita_on_usb() -> bool:
    try:
        return usb_find(idVendor=VITA_VID, idProduct=VITA_PID) is not None
    except Exception:  # noqa: BLE001
        return False


def pid_is_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == 'nt':
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(_WIN_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == _WIN_STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def terminate_pid(pid: int, *, wait_seconds: float = 3.0) -> None:
    if not pid_is_running(pid):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        if not pid_is_running(pid):
            return
        time.sleep(0.1)
    if os.name != 'nt' and hasattr(signal, 'SIGKILL') and pid_is_running(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def probe_control(sock_path: Path, *, timeout: float = 1.0) -> bool:
    if not is_local_endpoint(sock_path):
        return False
    sock = local_socket()
    try:
        sock.settimeout(timeout)
        sock.connect(str(sock_path))
        with sock, sock.makefile('rw', encoding='utf-8', newline='\n') as link:
            link.write('status\n')
            link.flush()
            reply = link.readline()
            return bool(reply)
    except OSError:
        try:
            sock.close()
        except OSError:
            pass
        return False


def send_control(sock_path: Path, *words: str, timeout: float = 10.0) -> str:
    sock = local_socket()
    try:
        sock.settimeout(timeout)
        sock.connect(str(sock_path))
    except OSError as error:
        try:
            sock.close()
        except OSError:
            pass
        raise RetailVitaError(f'{sock_path}: {error}') from error
    with sock, sock.makefile('rw', encoding='utf-8', newline='\n') as link:
        link.write(' '.join(words) + '\n')
        link.flush()
        reply = link.readline()
    if not reply:
        raise RetailVitaError('the stand-in closed the control socket')
    cleaned = reply.rstrip('\r\n')
    if cleaned.startswith('error'):
        raise RetailVitaError(cleaned)
    return cleaned


def spawn_deci4p_host(tools_dir: Path, host0: Path, sock: Path, work: Path, log_out: Path) -> subprocess.Popen:
    script = tools_dir / 'deci4p_host.py'
    if not script.is_file():
        raise RetailVitaError(f'Missing deci4p_host.py at {script}')
    cmd = [
        sys.executable, '-u', str(script),
        '--usb', '--host0', str(host0), '--control', str(sock), '--log-dir', str(work),
    ]
    kwargs: dict = {'stdin': subprocess.DEVNULL}
    if os.name == 'nt':
        flags = 0
        for name in ('CREATE_NEW_PROCESS_GROUP', 'DETACHED_PROCESS', 'CREATE_NO_WINDOW'):
            flags |= getattr(subprocess, name, 0)
        kwargs['creationflags'] = flags
    else:
        kwargs['start_new_session'] = True
    out_file = log_out.open('wb')
    try:
        kwargs['stdout'] = out_file
        kwargs['stderr'] = subprocess.STDOUT
        return subprocess.Popen(cmd, **kwargs)
    finally:
        out_file.close()


class RetailVitaClient:
    """Manages a local deci4p_host.py daemon and retail-cp operations over USB."""

    def __init__(
        self,
        work: Path | None = None,
        host0: Path | None = None,
        *,
        tools_dir: Path | None = None,
        usb_present=vita_on_usb,
        probe_socket=probe_control,
        send_cmd=send_control,
        spawn_host=spawn_deci4p_host,
        stop_pid=terminate_pid,
        sleep=time.sleep,
        monotonic=time.monotonic,
        stderr=None,
    ):
        self.work = default_work_dir() if work is None else Path(work)
        self.host0 = default_host0_dir(self.work) if host0 is None else Path(host0)
        self.tools_dir = Path(__file__).resolve().parent if tools_dir is None else Path(tools_dir)
        self.sock = self.work / 'deci4p.sock'
        self.pidfile = self.work / 'deci4p.pid'
        self.deci4p_log = self.work / 'deci4p.log'
        self.tty_log = self.work / 'tty.log'
        self.deci4p_out = self.work / 'deci4p.out'
        self._usb_present = usb_present
        self._probe_socket = probe_socket
        self._send_cmd = send_cmd
        self._spawn_host = spawn_host
        self._stop_pid = stop_pid
        self._sleep = sleep
        self._monotonic = monotonic
        self._stderr = sys.stderr if stderr is None else stderr

    def _read_pidfile(self) -> tuple[int | None, str | None]:
        try:
            lines = self.pidfile.read_text(encoding='utf-8').splitlines()
        except OSError:
            return None, None
        if not lines:
            return None, None
        try:
            pid = int(lines[0].strip())
        except ValueError:
            return None, None
        recorded_host0 = lines[1].strip() if len(lines) > 1 else None
        return pid, recorded_host0

    def _write_pidfile(self, pid: int) -> None:
        self.work.mkdir(parents=True, exist_ok=True)
        self.pidfile.write_text(f'{pid}\n{self.host0.resolve()}\n', encoding='utf-8')

    def _wait_until(self, predicate, timeout: float, interval: float = 0.3) -> bool:
        deadline = self._monotonic() + timeout
        while True:
            if predicate():
                return True
            remaining = deadline - self._monotonic()
            if remaining <= 0:
                return False
            self._sleep(min(interval, remaining))

    @staticmethod
    def _log_contains(path: Path, needle: str) -> bool:
        try:
            return needle in path.read_text(encoding='utf-8', errors='replace')
        except OSError:
            return False

    def tty_matches(self, prefix: str) -> list[str]:
        needle = f'[retail-cp] {prefix}'
        try:
            lines = self.tty_log.read_text(encoding='utf-8', errors='replace').splitlines()
        except OSError:
            return []
        return [line for line in lines if needle in line]

    def _last_out_line(self) -> str:
        try:
            lines = [line for line in self.deci4p_out.read_text(encoding='utf-8', errors='replace').splitlines() if line]
            return lines[-1] if lines else ''
        except OSError:
            return ''

    def alive(self) -> bool:
        pid, recorded_host0 = self._read_pidfile()
        if recorded_host0 is not None and recorded_host0 != str(self.host0.resolve()):
            return False
        if not self._probe_socket(self.sock):
            return False
        if pid is not None and not pid_is_running(pid):
            return False
        return True

    def stop(self) -> None:
        pid, _ = self._read_pidfile()
        if pid is not None:
            self._stop_pid(pid)
        for path in (self.pidfile, self.sock):
            try:
                path.unlink()
            except OSError:
                pass

    def ensure_host(self) -> None:
        if self.alive() and self._log_contains(self.deci4p_log, TTYP7_PROTOCOL):
            return
        # Twice: a host that finds the link stuck resets the Vita's USB port and exits.
        for attempt in range(2):
            self.stop()
            for stale in (self.sock, self.deci4p_log, self.tty_log):
                try:
                    stale.unlink()
                except OSError:
                    pass
            self.work.mkdir(parents=True, exist_ok=True)
            self.host0.mkdir(parents=True, exist_ok=True)
            if not self._wait_until(self._usb_present, 120.0, 0.5):
                raise RetailVitaError('the Vita is not on USB (054c:04cd)')
            proc = self._spawn_host(self.tools_dir, self.host0, self.sock, self.work, self.deci4p_out)
            self._write_pidfile(proc.pid)

            # TTYP7 carries retail-cp's words; ttyp loads once the shell is up, ~30 s after a reset.
            exited = False

            def ready() -> bool:
                nonlocal exited
                if proc.poll() is not None:
                    exited = True
                    return True
                return (self._log_contains(self.deci4p_log, TTYP7_PROTOCOL)
                        and self._probe_socket(self.sock))

            if self._wait_until(ready, 120.0, 0.3) and not exited:
                return
            last = self._last_out_line()
            if last:
                print(last, file=self._stderr)
            if attempt == 0:
                self._sleep(3.0)
        raise RetailVitaError('no DECI4p link')

    def _wait_result(self, prefix: str, prior_count: int, timeout: float = 60.0) -> str:
        if not self._wait_until(lambda: len(self.tty_matches(prefix)) > prior_count, timeout, 0.3):
            raise RetailVitaError('no answer from retail-cp')
        last = self.tty_matches(prefix)[-1]
        return last.split('[retail-cp] ', 1)[1]

    def copy(self, src: str, dst: str, *, quiet: bool = False) -> str:
        self.ensure_host()
        # DRFP (host0:) opens after the shell has started.
        if not self._wait_until(lambda: self._log_contains(self.deci4p_log, DRFP_PROTOCOL), 90.0, 0.5):
            raise RetailVitaError('no DRFP (host0:)')
        prefix = f'copy {src} '
        prior = len(self.tty_matches(prefix))
        self._send_cmd(self.sock, 'power', 'copy', src, dst)
        line = self._wait_result(prefix, prior, 60.0)
        if not quiet:
            print(line, file=self._stderr)
        if ': 0x00000000 ' not in line:
            raise RetailVitaError(line)
        return line

    def get(self, vita_path: str, *, quiet: bool = False) -> Path:
        name = vita_basename(vita_path)
        self.copy(vita_path, f'host0:/{name}', quiet=quiet)
        return self.host0 / name

    def put(self, local_file: Path, vita_path: str) -> None:
        source = Path(local_file)
        if not source.is_file():
            raise RetailVitaError(f'local file not found: {source}')
        self.ensure_host()
        staged = self.host0 / source.name
        if source.resolve() != staged.resolve():
            shutil.copy2(source, staged)
        self.copy(f'host0:/{source.name}', vita_path)

    def list_dir(self, vita_dir: str) -> list[str]:
        self.ensure_host()
        prefix = f'list {vita_dir}: '
        prior = len(self.tty_matches(prefix))
        self._send_cmd(self.sock, 'power', 'list', vita_dir)

        def done() -> bool:
            return any(line.endswith(' entries') for line in self.tty_matches(prefix)[prior:])

        self._wait_until(done, 30.0, 0.3)
        marker = f'[retail-cp] {prefix}'
        return [line.split(marker, 1)[1] for line in self.tty_matches(prefix)[prior:]]

    def word(self, words: list[str]) -> str:
        if not words:
            raise RetailVitaError('word requires at least one argument')
        self.ensure_host()
        return self._send_cmd(self.sock, 'power', *words)

    def diagnose(self) -> dict:
        if not self.alive() and not self._usb_present():
            raise RetailVitaError('No retail Vita on USB (054c:04cd)')
        self.ensure_host()
        # A diagnostic read must not overwrite a previously downloaded cp.txt.
        with tempfile.TemporaryDirectory(dir=self.host0, prefix='doctor-') as directory:
            target = Path(directory) / 'cp.txt'
            self.copy(REPORT_PATH, f'host0:/{target.parent.name}/cp.txt', quiet=True)
            report = target.read_text(encoding='utf-8', errors='replace')
        reply = self._send_cmd(self.sock, 'target-protocols')
        if not reply.startswith('ok '):
            raise RetailVitaError('Unable to query the managed host for protocol registrations')
        registered = json.loads(reply[3:])
        if not isinstance(registered, list) or not all(type(p) is int for p in registered):
            raise RetailVitaError('Invalid protocol list from the managed host')
        return diagnose_boot(report, set(registered))

    def reset(self) -> int:
        self.ensure_host()
        self._send_cmd(self.sock, 'power', 'reset')
        if not self._wait_until(lambda: not self._usb_present(), 30.0, 0.2):
            raise RetailVitaError('the Vita did not reset')
        start = self._monotonic()
        self._sleep(1.0)
        self.ensure_host()
        for _ in range(60):
            try:
                report = self.get(REPORT_PATH, quiet=True)
                if any(line.startswith('complete')
                       for line in report.read_text(encoding='utf-8', errors='replace').splitlines()):
                    break
            except (RetailVitaError, OSError):
                pass
            self._sleep(3.0)
        return int(self._monotonic() - start)

    def uninstall(self) -> None:
        self.ensure_host()
        for config in TAI_CONFIGS:
            try:
                fetched = self.get(config, quiet=True)
                raw = fetched.read_bytes()
            except (RetailVitaError, OSError):
                continue
            if b'retail-cp.skprx' not in raw:
                continue
            filtered = b''.join(line for line in raw.splitlines(keepends=True) if b'retail-cp.skprx' not in line)
            edited = self.work / 'config.txt'
            edited.write_bytes(filtered)
            try:
                self.put(edited, config)
            except RetailVitaError as error:
                raise RetailVitaError(f'could not write {config}') from error
        self._send_cmd(self.sock, 'power', 'uninstall')
        if not self._wait_until(lambda: not self._usb_present(), 30.0, 0.2):
            matches = self.tty_matches('uninstall')
            if matches:
                print(matches[-1], file=self._stderr)
            raise RetailVitaError('the Vita did not restart')
        self.stop()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='vita-retail',
        description='Drive a retail PS Vita with retail-cp over USB (Linux, macOS, Windows).',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--work', type=Path, default=None,
                        help='Working directory for socket and logs (default: $WORK or temp/retail-vita)')
    parser.add_argument('--host0', type=Path, default=None,
                        help='Directory served as host0: (default: $HOST0 or WORK/host0)')
    sub = parser.add_subparsers(dest='command', metavar='COMMAND')

    doctor = sub.add_parser('doctor', help='Inspect retail-cp service readiness',
                            description='Use vita-retail doctor [--usb] for host dependency checks alone.')
    source = doctor.add_mutually_exclusive_group(required=True)
    source.add_argument('--device', action='store_true', help='read cp.txt and query the managed USB host')
    source.add_argument('--report', type=Path, help='read a saved cp.txt without opening USB')
    doctor.add_argument('--json', action='store_true', help='print machine-readable findings')

    p_get = sub.add_parser('get', help='Copy a file off the Vita into HOST0')
    p_get.add_argument('path', help='Source Vita path (e.g. ur0:data/retail-debug/cp.txt)')

    p_put = sub.add_parser('put', help='Copy a local file onto the Vita (atomic .new rename)')
    p_put.add_argument('file', type=Path, help='Local source file')
    p_put.add_argument('path', help='Destination Vita path (e.g. ur0:tai/retail-cp.skprx)')

    p_list = sub.add_parser('list', help='List entries of a directory on the Vita')
    p_list.add_argument('dir', help='Directory path on the Vita (e.g. ur0:tai)')

    sub.add_parser('reset', help='Syscon cold reset and wait for the next boot report')

    p_word = sub.add_parser('word', help='Send any retail-cp power word (memory, threads, reboot...)')
    p_word.add_argument('words', nargs='+', help='Power word and optional arguments')

    sub.add_parser('uninstall', help='Remove retail-cp from taiHEN config.txt, clear dev/debug mode, and restart')
    sub.add_parser('stop', help='Stop the managed background deci4p_host.py process')
    return parser


def main(argv: list[str] | None = None) -> int:
    configure_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    client = RetailVitaClient(work=args.work, host0=args.host0)
    try:
        if args.command == 'doctor':
            try:
                result = (client.diagnose() if args.device else
                          diagnose_boot(args.report.read_text(encoding='utf-8', errors='replace')))
            except (OSError, ValueError, RetailVitaError) as error:
                result = dict(ok=False, source='device' if args.device else 'saved', issues=[str(error)])
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print('Retail service check', result['source'], 'OK' if result['ok'] else 'FAILED')
                for name, info in result.get('services', {}).items():
                    live = {True: 'registered', False: 'absent', None: 'unchecked'}[info['registered']]
                    print(f"{name:12s} boot {info['boot']:8s} protocol {live}")
                for issue in result['issues']:
                    print(issue)
            return 0 if result['ok'] else 1
        elif args.command == 'get':
            print(client.get(args.path))
        elif args.command == 'put':
            client.put(args.file, args.path)
        elif args.command == 'list':
            for entry in client.list_dir(args.dir):
                print(entry)
        elif args.command == 'word':
            client.word(args.words)
        elif args.command == 'reset':
            elapsed = client.reset()
            print(f'back after {elapsed} s')
        elif args.command == 'uninstall':
            client.uninstall()
            print('restarting as a retail Vita: retail-cp is uninstalled')
        elif args.command == 'stop':
            client.stop()
        else:
            parser.print_help()
            return 2
    except RetailVitaError as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
