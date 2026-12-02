#!/usr/bin/env python3
"""Stage and supervise a DevKit firmware update from a supplied SDK PUP."""

import argparse
from contextlib import closing, contextmanager
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import time

from deci4p_host import DrfpServer, NODE_VITA_SDIO, PROTOCOL_DRFP, PROTOCOL_LOADP
from deci4p_wire import encode_packet
from devkit_console import WAIT_STATES
from pup_file import pup_segments
from system_update_protocol import (UPDATER_LOAD_TIMEOUT, UPDATER_STATUS_TIMEOUT, system_update_launch,
                                    system_update_notice)
from tm_network import NetworkLink, PORT, execute_power, reconnect_link, software_versions


VERSION_SEGMENT = 0x100
WORKER_SEGMENT = 0x204
REATTACH_TIMEOUT = 12.0
WORKER_FILE = 'cpupd.self'
PUP_FILE = 'PSP2UPDAT.PUP'
WORKER_PATH = 'host0:/' + WORKER_FILE
PUP_PATH = 'host0:/' + PUP_FILE


@dataclass(frozen=True)
class SystemImage:
    version: str
    version_word: int
    worker_offset: int
    worker_bytes: int


def inspect_pup(file):
    with file.open('rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('Expected a regular SDK PUP file')
        parts = pup_segments(stream, info.st_size, {VERSION_SEGMENT, WORKER_SEGMENT})
        if VERSION_SEGMENT not in parts or WORKER_SEGMENT not in parts:
            raise ValueError('The SDK PUP must contain the version and cpupd worker segments')
        version_offset, version_bytes = parts[VERSION_SEGMENT]
        worker_offset, worker_bytes = parts[WORKER_SEGMENT]
        if not 0 < version_bytes <= 64 or worker_bytes < 4:
            raise ValueError('Invalid PUP version or updater worker extent')
        stream.seek(version_offset)
        version_text = stream.read(version_bytes).rstrip(b'\0\r\n')
        version = re.fullmatch(rb'([0-9]{1,2})\.([0-9]{2,3})', version_text)
        if version is None:
            raise ValueError('Invalid PUP system version')
        stream.seek(worker_offset)
        if stream.read(4) != b'SCE\0':
            raise ValueError('Invalid native SCE updater in PUP segment 0x204')
        major, minor = version.groups()
        word = (int(major, 16) << 24) | (int(minor.ljust(3, b'0'), 16) << 12)
        return SystemImage(version_text.decode('ascii'), word, worker_offset, worker_bytes)


def stage_pup(source, root):
    target = root / PUP_FILE
    shutil.copyfile(source, target)
    image = inspect_pup(target)
    with target.open('rb') as stream, (root / WORKER_FILE).open('xb') as worker:
        stream.seek(image.worker_offset)
        remaining = image.worker_bytes
        while remaining:
            data = stream.read(min(remaining, 1 << 20))
            if not data:
                raise ValueError('The staged PUP became truncated while extracting cpupd')
            worker.write(data)
            remaining -= len(data)
    return image


def reserve_update_routes(link):
    if any(row['protocol'] < 0x80000000 for row in link.registrations()):
        raise ValueError('DevKit already has an active debug owner')
    for protocol in (PROTOCOL_DRFP, PROTOCOL_LOADP):
        link.register_protocol(protocol)


def wait_for_loadp(link):
    deadline = time.monotonic() + UPDATER_LOAD_TIMEOUT
    # Before its first native announcement the relay lists a provisional
    # LOADP route with version zero. The updater must wait for the real route.
    while True:
        link.update_routes()
        if PROTOCOL_DRFP in link.routes and link.routes.get(PROTOCOL_LOADP, (0, 0))[1]:
            return link.routes[PROTOCOL_LOADP][0]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('DevKit has not announced native DRFP and LOADP routes')
        time.sleep(min(.05, remaining))


@contextmanager
def worker_session(link, root, *, launch=False):
    reserve_update_routes(link)
    loadp_node = wait_for_loadp(link) if launch else None
    files = DrfpServer(root, None, lambda _: None)
    with closing(files):
        yield files, loadp_node


def wait_for_worker(link, files, seconds, notify, *, loading=False, worker_pid=None, physical_detach=None):
    deadline = time.monotonic() + seconds
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            frame = next(link.notification_packets(remaining), None)
        except (ConnectionError, OSError):
            if physical_detach is not None and physical_detach(link.unit):
                notify(dict(kind='unit_detached', unit=link.unit, source='direct_usb'))
                return
            raise
        if frame is None:
            break
        _, source, _, protocol, payload = frame
        if protocol == PROTOCOL_DRFP and source >= NODE_VITA_SDIO:
            files.send = lambda reply: link.sendall(encode_packet(0, source, PROTOCOL_DRFP, reply))
            files.receive(payload)
            continue
        notice = system_update_notice(protocol, payload, unit=link.unit)
        if notice is None:
            continue
        kind = notice['kind']
        if kind == 'updater_status' and notice['status']:
            raise ValueError(f"cpupd returned {notice['status']:#010x}: {notice['message']}")
        if kind == 'process_exit' and notice['pid'] == worker_pid and notice['exit_code']:
            raise ValueError(f"cpupd exited with {notice['exit_code']:#010x}")
        if loading and kind in ('load_reply', 'process_loading'):
            if kind == 'load_reply' and notice['result']:
                raise ValueError(f"Unable to launch cpupd: LOADP result {notice['result']:#010x}")
            if notice.get('path', '').replace('host0:/', 'host0:', 1) != 'host0:' + WORKER_FILE:
                continue
            notify(notice)
            if kind == 'load_reply':
                return notice['pid']
            deadline = time.monotonic() + seconds
        elif not loading and kind == 'unit_detached':
            notify(notice)
            return
        elif kind == 'updater_status':
            notify(notice)
    stage = 'loading cpupd' if loading else 'waiting for the updater reboot'
    raise TimeoutError(f'DevKit timed out while {stage}')


def update_system(host, port, unit, root, image, *, timeout, reconnect_timeout, notify,
                  expected_hardware_id=None):
    with NetworkLink(host, port) as management:
        unit = (management.registered_unit(expected_hardware_id, unit) if expected_hardware_id is not None
                else management.choose_unit(unit))
        hardware_id = management.hardware_id(unit)
        if expected_hardware_id is not None and hardware_id != expected_hardware_id:
            raise ValueError('The selected unit does not match the registered DevKit hardware ID')
        before = None
        if management.power_state(unit) != WAIT_STATES['off']:
            with NetworkLink(host, port) as preflight:
                preflight.connect(unit, hardware_id=hardware_id, exact_unit=True)
                reserve_update_routes(preflight)
                before = software_versions(management.properties([], runtime=True, unit=unit)[0])
                execute_power(management, unit, 'off', timeout)
                preflight.socket.close()
        if management.hardware_id(unit) != hardware_id:
            raise ValueError('The selected DevKit changed before starting its update')
        execute_power(management, unit, 'on', timeout)

        def physical_detach(selected):
            # The local relay closes a direct TCP client when Vita USB drops.
            # A management read distinguishes this from a socket failure.
            return not management.usb_info(selected)['direct']['present']

        with reconnect_link(management, hardware_id, unit, timeout) as first:
            unit = first.unit
            with worker_session(first, root, launch=True) as (files, node):
                first.sendall(encode_packet(0, node, PROTOCOL_LOADP, system_update_launch(WORKER_PATH, PUP_PATH)))
                worker_pid = wait_for_worker(first, files, UPDATER_LOAD_TIMEOUT, notify, loading=True)
                wait_for_worker(first, files, UPDATER_STATUS_TIMEOUT, notify,
                                worker_pid=worker_pid, physical_detach=physical_detach)
            # The native detach ends the registered session. A new link
            # must select the returned CPID before serving the next phase.
            first.socket.close()
        with reconnect_link(management, hardware_id, unit, reconnect_timeout) as second:
            unit = second.unit
            notify(dict(kind='unit_reattached', unit=unit, phase=1))
            with worker_session(second, root) as (files, _):
                wait_for_worker(second, files, UPDATER_STATUS_TIMEOUT, notify, physical_detach=physical_detach)
            second.socket.close()
        with reconnect_link(management, hardware_id, unit, reconnect_timeout) as final:
            unit = final.unit
            notify(dict(kind='unit_reattached', unit=unit, phase=2))
            after = software_versions(management.properties([], runtime=True, unit=unit)[0])
            found = after.get('sdk', {}).get('raw')
            if found is None or found >> 12 != image.version_word >> 12:
                raise ValueError(f'DevKit returned after update but did not report PUP version {image.version}')
    return dict(hardware_id=hardware_id, unit=unit, before=before, after=after, pup_version=image.version)


def update_file(pup, host, port, unit=None, *, expected_hardware_id=None, stage_directory=None,
                timeout=120, reconnect_timeout=REATTACH_TIMEOUT):
    inspect_pup(pup)
    stage = Path(tempfile.mkdtemp(prefix='psp2-system-update-', dir=stage_directory))
    keep = False
    try:
        image = stage_pup(pup, stage)
        keep = True
        report = update_system(host, port, unit, stage, image, timeout=timeout,
                               reconnect_timeout=reconnect_timeout, expected_hardware_id=expected_hardware_id,
                               notify=lambda event: print(json.dumps(event), file=sys.stderr, flush=True))
        keep = False
        return report
    finally:
        if keep:
            print(f'Staged update inputs remain at {stage}', file=sys.stderr)
        else:
            shutil.rmtree(stage)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pup', type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--inspect', action='store_true', help='report package version and worker extent without a target')
    mode.add_argument('--host', help='SDK TCP or relay host for the selected DevKit')
    parser.add_argument('--port', type=int, default=PORT)
    parser.add_argument('--unit', type=lambda value: int(value, 0))
    parser.add_argument('--stage-directory', type=Path, help='parent directory for the private host0 staging area')
    parser.add_argument('--timeout', type=float, default=120, help='target startup and restart deadline in seconds')
    parser.add_argument('--reconnect-timeout', type=float, default=REATTACH_TIMEOUT)
    args = parser.parse_args()
    if (not 0 < args.port < 65536 or args.unit is not None and not 0 <= args.unit <= 0xffffffff
            or not all(math.isfinite(s) and s > 0 for s in (args.timeout, args.reconnect_timeout))):
        parser.error('Expected a valid port, unit and positive deadlines')
    if args.inspect:
        image = inspect_pup(args.pup)
        print(json.dumps(dict(version=image.version, worker_offset=image.worker_offset, worker_bytes=image.worker_bytes),
                         indent=2))
        return
    report = update_file(args.pup, args.host, args.port, args.unit, stage_directory=args.stage_directory,
                         timeout=args.timeout, reconnect_timeout=args.reconnect_timeout)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        print(f'system_update: {error}', file=sys.stderr)
        sys.exit(1)
