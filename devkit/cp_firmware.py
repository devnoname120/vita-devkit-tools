#!/usr/bin/env python3
"""Inspect or apply an SDK-supplied DevKit CP recovery package."""

import argparse
from contextlib import closing, suppress
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
from secrets import randbits
import stat
import struct
import sys
import time

from battery_monitor import Monitor, PMEP, format_version
from deci4p_wire import WORD, encode_string
from devkit_console import LinkLost, USB_PRODUCT, USB_VENDOR, UsbLink
from pup_file import pup_segments
from tm_network import property_hardware_id, read_properties
from tm_relay import RESPONSE_TIMEOUT, UNIT_ID, cp_read, find_usb_device, usb_path


CP_PACKAGE_SEGMENT = 0x2006
CP_HEADER = struct.Struct('<4sI')
CP_CHUNK = 0x4000
RECONNECT_TIMEOUT = 12.0

ENTER, TRANSFER, ABORT, TRIGGER, PROGRESS, FINISH = range(2, 14, 2)


@dataclass(frozen=True)
class Package:
    offset: int
    size: int
    version: int


def read_package(stream, size, *, pup=False):
    """Locate the original signed package bytes without unpacking the CP payload."""
    if pup:
        segments = pup_segments(stream, size, {CP_PACKAGE_SEGMENT})
        if CP_PACKAGE_SEGMENT not in segments:
            raise ValueError('The PUP has no CP recovery segment 0x2006')
        offset, length = segments[CP_PACKAGE_SEGMENT]
    else:
        offset, length = 0, size
    if not CP_HEADER.size <= length <= 0xffffffff:
        raise ValueError('Invalid CP recovery package size')
    stream.seek(offset)
    header = stream.read(CP_HEADER.size)
    if len(header) != CP_HEADER.size:
        raise ValueError('Truncated CP recovery package header')
    magic, version = CP_HEADER.unpack(header)
    if magic != b'pUpC':
        raise ValueError('Expected a pUpC recovery package')
    stream.seek(offset)
    return Package(offset, length, version)


def apply_package(monitor, stream, package, timeout, *, notify):
    """Send one unchanged recovery package over an exclusively held CP link."""
    expires = time.monotonic() + timeout
    response_timeout = monitor.timeout

    def request(code, data):
        remaining = expires - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Timed out waiting for CP firmware recovery')
        monitor.timeout = min(response_timeout, remaining)
        return monitor.query(PMEP, code, data)

    stream.seek(package.offset)
    entered = request(ENTER, struct.pack('<III', package.version, package.size, 0))
    if len(entered) < WORD.size:
        raise ValueError('CP recovery reply has no update context')
    context = entered[:WORD.size]
    try:
        transferred = 0
        while transferred < package.size:
            length = min(package.size - transferred, CP_CHUNK)
            data = stream.read(length)
            if len(data) != length:
                raise ValueError('CP package became truncated during upload')
            request(TRANSFER, context + struct.pack('<II', transferred, length) + data)
            transferred += length
            notify(dict(phase='upload', bytes=transferred, total=package.size))

        request(TRIGGER, context)
        last_progress = None
        while True:
            payload = request(PROGRESS, context)
            if len(payload) < 3 * WORD.size:
                raise ValueError('Truncated CP firmware progress reply')
            progress, = struct.unpack_from('<i', payload)
            if progress < 0:
                raise ValueError(f'CP firmware installation failed with progress {progress & 0xffffffff:#010x}')
            if progress != last_progress:
                report = dict(phase='install', native_progress=progress)
                if progress == 0:
                    report['percent'] = 100
                elif progress in range(0x10100, 0x10a00, 0x100):
                    report['percent'] = 10 * ((progress - 0x10000) >> 8)
                notify(report)
                last_progress = progress
            if progress == 0:
                break
            time.sleep(min(1, max(0, expires - time.monotonic())))
        request(FINISH, context)
    except (ValueError, OSError, LinkLost, KeyboardInterrupt):
        monitor.timeout = response_timeout
        with suppress(ValueError, OSError, LinkLost):
            monitor.query(PMEP, ABORT, context)
        raise
    finally:
        monitor.timeout = response_timeout


def read_cp_identity(link, timeout=RESPONSE_TIMEOUT):
    reply = cp_read(3, 0, UNIT_ID, randbits(32), WORD.pack(1) + encode_string('CPID'), link=link, timeout=timeout)
    entries, _ = read_properties(reply)
    return property_hardware_id(entries, UNIT_ID)


def readback_after_recovery(port, hardware_id, package_version, timeout, *, previous_address, previous_package):
    """Reopen the selected USB port and verify its CP identity and new version."""
    deadline = time.monotonic() + timeout
    expected = format_version(package_version)
    detail = 'CP mini-USB interface did not reappear'
    was_absent = False
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            device = find_usb_device(USB_PRODUCT, port)
            if device is None:
                was_absent = True
            else:
                with closing(UsbLink(USB_VENDOR, USB_PRODUCT, device=device)) as link:
                    observed = read_cp_identity(link, min(RESPONSE_TIMEOUT, remaining))
                    if observed == hardware_id:
                        remaining = deadline - time.monotonic()
                        if remaining > 0:
                            after = Monitor(link=link, timeout=min(RESPONSE_TIMEOUT, remaining)).version()
                            if after['package'] == expected:
                                if was_absent or device.address != previous_address or expected != previous_package:
                                    return after
                                detail = 'same-version CP never reappeared after recovery'
                            else:
                                detail = f"running CP package is {after['package']}, expected {expected}"
                    else:
                        detail = f'USB port returned CPID {observed}, expected {hardware_id}'
        except (OSError, ValueError, LinkLost) as error:
            detail = str(error)
        time.sleep(max(0, min(1, deadline - time.monotonic())))
    raise TimeoutError(f'CP acknowledged recovery, but version readback failed: {detail}')


def recovery_file(action, file, *, usb_port=None, expected_hardware_id=None, timeout=600,
                  reconnect_timeout=RECONNECT_TIMEOUT):
    with file.open('rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('Expected a regular recovery package or PUP file')
        package = read_package(stream, info.st_size, pup=action == 'update-cp')
        report = dict(offset=package.offset, bytes=package.size, package_version=f'{package.version:#010x}')
        if usb_port is None:
            return report
        port = usb_path(usb_port)
        device = find_usb_device(USB_PRODUCT, port)
        if device is None:
            raise OSError(f'No DevKit CP USB interface at {usb_port}')
        with closing(UsbLink(USB_VENDOR, USB_PRODUCT, device=device)) as link:
            hardware_id = read_cp_identity(link)
            if expected_hardware_id is not None and hardware_id != expected_hardware_id:
                raise ValueError(f'The CP USB hardware ID {hardware_id} differs from {expected_hardware_id}')
            monitor = Monitor(link=link)
            report['cp_before'] = monitor.version()
            apply_package(monitor, stream, package, timeout,
                          notify=lambda event: print(json.dumps(event), file=sys.stderr, flush=True))
        report.update(hardware_id=hardware_id, cp_completion='accepted')
        report['cp_after'] = readback_after_recovery(
            port, hardware_id, package.version, reconnect_timeout,
            previous_address=device.address, previous_package=report['cp_before']['package'])
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('recover-cp', 'update-cp'),
                        help='recover with cpupdater.bin, or extract the CP recovery segment of a PUP')
    parser.add_argument('file', type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--inspect', action='store_true', help='read the package locally without opening USB')
    mode.add_argument('--usb-path', metavar='BUS-PORT[.PORT]', help='physical mini-USB path of the selected CP')
    parser.add_argument('--timeout', type=float, default=600, help='upload and native installation deadline in seconds')
    parser.add_argument('--reconnect-timeout', type=float, default=RECONNECT_TIMEOUT,
                        help='seconds to wait for the same CP and updated package version after completion')
    args = parser.parse_args()
    for option, seconds in (('--timeout', args.timeout), ('--reconnect-timeout', args.reconnect_timeout)):
        if not math.isfinite(seconds) or seconds <= 0:
            parser.error(f'{option} must be positive and finite')
    report = recovery_file(args.action, args.file, usb_port=args.usb_path, timeout=args.timeout,
                           reconnect_timeout=args.reconnect_timeout)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, LinkLost) as error:
        print(f'cp_firmware: {error}', file=sys.stderr)
        sys.exit(1)
