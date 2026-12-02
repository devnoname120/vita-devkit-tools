"""Run a temporary registered DevKit debug host for a foreground operation."""
from contextlib import contextmanager, suppress
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from deci4p_client import connect
from host_compat import is_local_endpoint, runtime_temp_dir
from tm_network import CONNECTION_AVAILABLE, NetworkLink, execute_power, registered_target_state, target_sessions
from tm_targets import TargetRegistry


DEBUG_HOST = Path(__file__).with_name('deci4p_host.py')


def legacy_target(selector, registry, *, control=None):
    """Resolve a registered destination using the SDK compatibility runner order."""
    saved = TargetRegistry(registry).targets()
    if not saved:
        raise ValueError('No DevKits are registered')
    sessions = {}
    if control is not None and is_local_endpoint(control):
        with suppress(OSError, ValueError):
            sessions = target_sessions((control,), 5, details=True)

    selector = selector or os.environ.get('PSP2TARGET')
    if selector:
        matches = [target for target in saved if target['name'] == selector or target.get('cached_name') == selector]
        if not matches:
            matches = [target for target in saved if target['hardware_id'] == selector.lower()]
        if len(matches) != 1:
            suffix = ' is ambiguous' if matches else ' is not registered'
            raise ValueError(f'DevKit {selector!r}{suffix}')
        selected = matches[0]
    elif len(saved) == 1:
        selected = saved[0]
    else:
        selected = next((target for target in saved if target['hardware_id'] in sessions), None)
        if selected is None:
            selected = next((target for target in saved if registered_target_state(target, 5).get('connection_state_code')
                             == CONNECTION_AVAILABLE), None)
        if selected is None:
            raise ValueError('No registered DevKits are available')
    identity = selected['hardware_id']
    owned = sessions.get(identity)
    return identity, owned[0] if owned else None


@contextmanager
def managed_target(target, host0, registry=None, *, reboot=False, force_connect=False, notify=print,
                   loading=None, allow_control_release=False, console_cache_size=None):
    if host0 is None or not host0.is_dir():
        raise ValueError('A registered target needs the directory to serve as --host0')
    registry_path = registry.path if isinstance(registry, TargetRegistry) else registry
    registered = TargetRegistry(registry_path).get(target or None)
    if reboot:
        with NetworkLink(registered['host'], registered['port']) as cp:
            options = {}
            if loading is not None and loading.tcp:
                cp.connect_notifications(registered['unit'], protocols=(), hardware_id=registered['hardware_id'])
                unit = cp.unit
                options['observe_notice'] = loading.power_notice
            else:
                unit = cp.registered_unit(registered['hardware_id'], registered['unit'])
            if loading is not None:
                loading.start(cp, unit)
                options['observe_request'] = loading.power_request
                if loading.live_path is not None:
                    options['observe_acknowledged'] = loading.acknowledge_power
            boot = execute_power(cp, unit, 'reboot', 60, **options)
        if notify is not None:
            notify(f'DevKit power {", ".join(boot["commands"])}: {boot["initial_state"]} to {boot["state"]}')
    with TemporaryDirectory(prefix='vita-target-', dir=runtime_temp_dir()) as temporary:
        directory = Path(temporary)
        socket = directory / 'control.sock'
        log = directory / 'connection.log'
        command = [sys.executable, str(DEBUG_HOST), '--target', registered['hardware_id'],
                   '--host0', str(host0.resolve()), '--control', str(socket), '--log-dir', str(directory)]
        if loading is not None:
            loading.title_events = directory / 'title-events.jsonl'
            command.extend(('--events', str(loading.title_events)))
        if registry_path is not None:
            command.extend(('--registry', str(registry_path)))
        if force_connect:
            command.append('--force-connect')
        if allow_control_release:
            command.append('--allow-control-release')
        if console_cache_size is not None:
            command.extend(('--console-cache-size', str(console_cache_size)))
        with log.open('w', encoding='utf-8') as connection:
            host = subprocess.Popen(command, stdout=connection, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                deadline = time.monotonic() + (45 if reboot else 15)
                while True:
                    detail = log.read_text(encoding='utf-8', errors='replace')
                    if host.poll() is not None:
                        raise ConnectionError(detail.strip() or 'The registered DevKit connection closed')
                    if is_local_endpoint(socket) and detail.startswith('connected to '):
                        if not reboot:
                            break
                        try:
                            control, report = connect(socket, 'launchstatus', timeout=0.5)
                        except (OSError, ValueError):
                            pass
                        else:
                            control.close()
                            if report.startswith('ok loadp open '):
                                break
                    if time.monotonic() >= deadline:
                        raise TimeoutError('The registered DevKit did not open LOADP after reboot' if reboot
                                           else 'The registered DevKit did not open its control socket')
                    time.sleep(0.05)
                if notify is not None:
                    notify(f'Connected to registered DevKit {registered["name"]} ({registered["hardware_id"]})')
                yield socket
            finally:
                if host.poll() is None:
                    host.terminate()
                    try:
                        host.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        host.kill()
                        host.wait()
