#!/usr/bin/env python3
"""Discover PSP2 Target Manager hosts and connect to a network DevKit unit."""
import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager, nullcontext, suppress
from datetime import datetime, timedelta, timezone
from functools import partial
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
import json
import math
import os
from pathlib import Path
import secrets
import select
import shutil
import sqlite3
import socket
import struct
import sys
import tempfile
from threading import Lock
import time

from host_compat import (cbreak_terminal, key_pressed, local_socket, msvcrt, read_stop_signal,
                         select_readable)

from dbgp import DBGP, PROCESS
from app_data import MOUNT, PASSCODE_OFFSET, RDRFP
from deci4p_wire import (CTRLP_BT_LINK_KEY_OFFSET, HEADER, HEADER_MAGIC, PACKET_MAX, WORD,
                         contains_controller_link_key, encode_packet, encode_string, format_version, read_string)
from devkit_console import (LOCK_SCREEN_OPERATIONS, LinkLost, NODE_CP, POWER_CODES, POWER_STATE,
                            PROTOCOL_DCMP, USB_PRODUCT, USB_VENDOR, WAIT_STATES, UsbLink,
                            lock_screen_steps, packets, power_name)
from event_host import HOST_PROVIDER, host_schema
from process_snapshot import parse_processes, pid_or_name, socket_pid
from sdk_host_events import sdk_host_event_viewer, sdk_host_query_errors
from title_lifecycle import validate_client
from tm_diagnostics import (EMULATION_INTERFACES, EMULATION_PRESETS, EMULATION_SIZE, INTERFACES,
                            NetworkDiagnostics, emulation_report, read_sdk_emulation, sdk_emulation_yaml)
from tm_targets import HARDWARE_ID, TargetRegistry, select_target_list


PORT = 8540
TARGET_MANAGER_PRODUCT_VERSION = (0, 1, 0, 0)
HELLO = struct.Struct('>16I')
HELLO_MAGIC = 0x15a3f8e1
NETMP = 0x1000
NETMP_NOT_CONNECTED = 0x1001
NETMP_UNKNOWN_PROTOCOL = 0x1006
NETMP_PROTOCOL_IN_USE = 0x1007
CUSTOM_PROTOCOL_ERRORS = ('invalid_header', 'no_connection', 'no_protocol', 'no_space', 'suspended')
CONNECTION_AVAILABLE = 0
CONNECTION_CONNECTED = 1
CONNECTION_IN_USE = 2
SDK_CONNECTION_STATES = ('CONNECTION_AVAILABLE', 'CONNECTION_CONNECTED', 'CONNECTION_IN_USE')
SDK_POWER_STATES = {0: 'POWER_STATUS_OFF', 1: 'POWER_STATUS_NO_SUPPLY',
                    0x100: 'POWER_STATUS_ON', 0x200: 'POWER_STATUS_SUSPENDED'}
TARGET_FIND_CANCELLED = 0x8004031f
TSMP = 0x2000
MANAGEMENT_NODE = 0x4000
TSMP_HEADER = struct.Struct('<BBHII')
UNIT_LIST = struct.Struct('<IHH')
ROUTE_LIST = struct.Struct('<II')
ROUTE = struct.Struct('<4I')
PROPERTY_VALUE = struct.Struct('<HH')
SETTING_NOTIFICATION_RESULT = struct.Struct('<II')
SETTING_CHANGE_CODES = (b'\x06\x01', b'\x06\x08')
EVENT_NOTIFICATION_CODES = (b'\x06\x0b', b'\x06\x0c')
CP_NOTIFICATION_CODES = SETTING_CHANGE_CODES + EVENT_NOTIFICATION_CODES
SETTING_RESYNC_KEY = 'registry:/CONFIG/SYSTEM/init_settings'
TARGET_NAME = 'registry:/DEVENV/HOST/devkitname'
TARGET_IP_ADDRESS = 'registry:/DEVENV/HOST/current_ip_address'
TARGET_DOLCE_MODE = 'bootparam:/platform_emulation_dolce'
SYSTEM_ERROR_NOTICE = b'\x02\x07'
NOTIFICATION_PROTOCOLS = (*range(0x80030000, 0x80030008), *range(0x80030090, 0x80030094),
                          0x80030080, 0x80030081)
USB_LINK_INFO = struct.Struct('<III4Q')
USB_FULL_SPEED = 1
USB_NO_DRIVER_INFO = 0x40000000
USB_NO_DEVICE = 0x80000000
CP_ACTIONS = ('properties', 'software-info', 'activation-key', 'setting', 'settings', 'settings-layout',
              'set-setting', 'settings-resync')
CP_QUEUE_ACTIONS = ('cp-status', 'cp-commands', 'cp-busy', 'cp-cancel-current', 'cp-cancel-client')
LOG_LEVELS = ('none', 'error', 'warning', 'service', 'info', 'internal', 'max')
POWER_STARTED, POWER_COMPLETE, POWER_PROGRESS, POWER_FAILED = range(4)
ACTIVATION_TIMEOUT = 60.0
POWER_TRANSITION_TIMEOUT = 60.0
# Stock ConnectForNotifications maps TSMP 4/1 states to a completed callback.
INITIAL_POWER_SUBJECTS = {0: 0x80, 1: 0x80000000, 0x100: 0, 0x200: 0x81}
POWER_FINAL_STATE = {
    POWER_CODES[name]: WAIT_STATES[state] for state, names in (
        ('on', ('on', 'on-key', 'reboot', 'cycle')),
        ('off', ('off', 'syscon-off', 'force-off', 'reset')),
        ('standby', ('standby',)),
    ) for name in names
}


def power_notification(source, protocol, payload):
    """Return the CP's power operation subject and phase."""
    if (source == NODE_CP and protocol == PROTOCOL_DCMP and len(payload) >= 8
            and payload[:2] == b'\x02\x04' and payload[4] in (0, 1, 0x80, 0x81)
            and payload[5] <= POWER_FAILED):
        return payload[4], payload[5]
    return None


def event_schema_request(tag):
    """Native Vita TSMP request to synchronize only the event definition."""
    return TSMP_HEADER.pack(6, 4, 0, tag, 0) + WORD.pack(4)


def unit_packet(kind, code, unit, tag, payload=b''):
    return encode_packet(0, MANAGEMENT_NODE, TSMP,
                         TSMP_HEADER.pack(kind, code, 0, unit, tag) + payload)


def result(payload, operation):
    if len(payload) < WORD.size:
        raise ValueError(f'Truncated {operation} result')
    value, = WORD.unpack_from(payload)
    if value:
        raise ValueError(f'{operation} failed with result {value:#010x}')


def property_names(payload):
    if len(payload) < WORD.size:
        raise ValueError('Truncated target property count')
    count, _ = PROPERTY_VALUE.unpack_from(payload)
    position = WORD.size
    names = []
    for _ in range(count):
        name, position = read_string(payload, position)
        names.append(name)
    if position != len(payload):
        raise ValueError('Unexpected bytes after target property names')
    return names


def read_property(payload, position):
    if position + WORD.size > len(payload):
        raise ValueError('Truncated target property extent')
    size, = WORD.unpack_from(payload, position)
    end = position + size
    if size < 3 * WORD.size or end > len(payload):
        raise ValueError('Invalid target property extent')
    name, value_at = read_string(payload[:end], position + WORD.size)
    if value_at + PROPERTY_VALUE.size > end:
        raise ValueError('Truncated target property value')
    length, kind = PROPERTY_VALUE.unpack_from(payload, value_at)
    value_at += PROPERTY_VALUE.size
    if value_at + length > end:
        raise ValueError('Target property value exceeds its record')
    data = payload[value_at:value_at + length]
    if kind == 0 and length == WORD.size:
        value, = WORD.unpack(data)
    elif kind == 2:
        value = data.rstrip(b'\0').decode('utf-8', errors='replace')
    else:
        value = data.hex()
    return dict(name=name, type=kind, value=value), end


def read_properties(payload):
    result(payload, 'Read target properties')
    if len(payload) < UNIT_LIST.size:
        raise ValueError('Truncated target property reply')
    _, count, _ = UNIT_LIST.unpack_from(payload)
    position = UNIT_LIST.size
    entries = []
    for _ in range(count):
        entry, position = read_property(payload, position)
        entries.append(entry)
    return entries, payload[position:]


def format_activation_key(key):
    if len(key) != 20:
        raise ValueError('An activation key must contain exactly 20 bytes')
    return '-'.join(key[offset:offset + 4].hex() for offset in range(0, len(key), 4))


def property_hardware_id(entries, unit):
    for entry in entries:
        if entry['name'] == 'CPID' and entry['type'] == 1 and len(entry['value']) == 32:
            # Target Manager displays the 16-byte property in reverse order.
            return bytes.fromhex(entry['value'])[::-1].hex()
    raise ValueError(f'DevKit unit {unit:#x} did not return a 16-byte CPID')


def activation_file_payload(native_path):
    prefix = 'host0:/'
    relative = native_path[len(prefix):]
    if (not native_path.startswith(prefix) or any(part in ('', '.', '..') for part in relative.split('/'))
            or any(char in relative for char in ('\x00', '\\', ':'))):
        raise ValueError('Activation requires a file path within host0:/')
    return encode_string(native_path)


def setting_payload(name, kind, value):
    if not name:
        raise ValueError('Target setting name is empty')
    if kind == 0:
        if not isinstance(value, int) or not 0 <= value <= 0xffffffff:
            raise ValueError('Target setting integer must fit an unsigned 32-bit word')
        data = WORD.pack(value)
    elif kind == 1:
        if not isinstance(value, (bytes, bytearray)):
            raise ValueError('Expected bytes for a binary target setting')
        data = bytes(value)
    elif kind == 2:
        if not isinstance(value, str) or '\0' in value:
            raise ValueError('Expected an unterminated string for the target setting')
        data = value.encode('utf-8') + b'\0'
    else:
        raise ValueError(f'Unsupported target setting type {kind}')
    if len(data) > 0xffff:
        raise ValueError('Target setting value exceeds the 16-bit length field')
    value_padding = bytes(-len(data) % WORD.size) if kind == 2 else b''
    record = encode_string(name) + PROPERTY_VALUE.pack(len(data), kind) + data + value_padding
    return struct.pack('<II', 1, WORD.size + len(record)) + record


def validate_setting_payload(payload):
    if len(payload) < WORD.size or WORD.unpack_from(payload)[0] != 1:
        raise ValueError('The native write requires exactly one target setting')
    entry, end = read_property(payload, WORD.size)
    value = bytes.fromhex(entry['value']) if entry['type'] == 1 else entry['value']
    if end != len(payload) or setting_payload(entry['name'], entry['type'], value) != payload:
        raise ValueError('Invalid native target setting record')


def setting_notifications(packet):
    if len(packet) < TSMP_HEADER.size or packet[:2] not in SETTING_CHANGE_CODES:
        return
    _, code, _, unit, tag = TSMP_HEADER.unpack_from(packet)
    body = packet[TSMP_HEADER.size:]
    if len(body) < WORD.size:
        raise ValueError('Truncated target settings notification')
    if code == 8:
        phase, = WORD.unpack_from(body)
        yield dict(kind='settings_synchronized', unit=unit, tag=tag, phase=phase)
        return
    count, _ = PROPERTY_VALUE.unpack_from(body)
    at = WORD.size
    for _ in range(count):
        entry, end = read_property(body, at)
        if end + SETTING_NOTIFICATION_RESULT.size > len(body):
            raise ValueError('Truncated target setting notification result')
        setting_result, applied = SETTING_NOTIFICATION_RESULT.unpack_from(body, end)
        if setting_result:
            kind = 'setting_failed'
        else:
            kind = 'setting_applied' if applied else 'setting_accepted'
        yield dict(kind=kind, unit=unit, tag=tag, result=setting_result, flags=applied, setting=entry)
        at = end + SETTING_NOTIFICATION_RESULT.size
    if at != len(body):
        raise ValueError('Unexpected bytes after target setting notifications')


def setting_target_notification(row):
    setting = row.get('setting')
    if setting is None or row['result'] or setting['type'] != 2:
        return None
    if setting['name'] == TARGET_IP_ADDRESS:
        return dict(kind='target_ip_address_changed', unit=row['unit'], address=setting['value'])
    if setting['name'] == TARGET_NAME and setting['value']:
        return dict(kind='target_name_changed', unit=row['unit'], name=setting['value'])
    return None


def system_error_notification(payload, unit):
    if len(payload) < 12:
        raise ValueError('Truncated DCMP system error notification')
    value, size = struct.unpack_from('<II', payload, 4)
    if size > len(payload) - 12:
        raise ValueError('Truncated DCMP system error dump path')
    path = payload[12:12 + size].partition(b'\0')[0].decode('utf-8', 'replace')
    return dict(kind='target_system_error', unit=unit, error=value, dump_path=path or None)


def cp_setting_notifications(chunks):
    buffer = bytearray()
    for chunk in chunks:
        buffer.extend(chunk)
        for source, _, protocol, payload in packets(buffer):
            if source == NODE_CP and protocol == TSMP:
                yield from setting_notifications(payload)


def capture_cp_settings(path, seconds):
    if path is not None:
        with path.open('rb') as stream:
            yield from cp_setting_notifications(iter(lambda: stream.read(65536), b''))
        return
    link = UsbLink(USB_VENDOR, USB_PRODUCT)
    if not link.ok:
        raise OSError('The DevKit CP USB cable is missing')
    deadline = time.monotonic() + seconds

    def incoming():
        while (remaining := deadline - time.monotonic()) > 0:
            yield link.read(remaining)

    with closing(link):
        yield from cp_setting_notifications(incoming())


def read_usb_info(payload):
    result(payload, 'Read USB link information')
    links = {}
    position = WORD.size
    for name in ('cp', 'direct'):
        if position + USB_LINK_INFO.size > len(payload):
            raise ValueError(f'Truncated {name} USB link record')
        size, version, flags, rx_packets, rx_bytes, tx_packets, tx_bytes = USB_LINK_INFO.unpack_from(
            payload, position)
        if size < USB_LINK_INFO.size or position + size > len(payload):
            raise ValueError(f'Invalid {name} USB link record size')
        present = (flags & USB_NO_DEVICE) == 0
        links[name] = dict(version=version, flags=flags, present=present,
                           speed_mbps=(12 if flags & USB_FULL_SPEED else 480) if present else None,
                           received_packets=rx_packets, received_bytes=rx_bytes,
                           transmitted_packets=tx_packets, transmitted_bytes=tx_bytes)
        position += size
    return links


def read_settings_layout(payload):
    result(payload, 'Read target settings layout')
    if len(payload) < 2 * WORD.size:
        raise ValueError('Truncated target settings layout header')
    size, = WORD.unpack_from(payload, WORD.size)
    start = 2 * WORD.size
    if size > len(payload) - start:
        raise ValueError('Target settings layout exceeds its reply')
    return payload[start:start + size]


def settings_layout_packets(replies, unit, tag):
    """Collect the native TSMP 5/9 fragments of a settings layout response."""
    parts = []
    extent = received = 0
    for reply in replies:
        if len(reply) < TSMP_HEADER.size:
            continue
        kind, code, flags, reply_unit, reply_tag = TSMP_HEADER.unpack_from(reply)
        if (kind, code, reply_unit, reply_tag) != (5, 9, unit, tag):
            continue
        more = flags & 1
        body_size = len(reply) - TSMP_HEADER.size
        if not parts:
            if body_size < WORD.size:
                raise ValueError('Truncated target settings layout result')
            error, = WORD.unpack_from(reply, TSMP_HEADER.size)
            if error:
                if more:
                    raise ValueError('Unexpected continuation of a target settings layout error')
                return [reply]
            if body_size < 2 * WORD.size:
                raise ValueError('Truncated target settings layout header')
            size, = WORD.unpack_from(reply, TSMP_HEADER.size + WORD.size)
            extent = size + 2 * WORD.size
        received += body_size
        if received > extent or (more and received == extent):
            raise ValueError('Target settings layout exceeds its declared extent')
        parts.append(reply)
        if not more:
            if received != extent:
                raise ValueError('Truncated target settings layout body')
            return parts
    raise ValueError('Incomplete target settings layout reply')


def tsmp_reply_fragments(replies, kind, code, unit, tag):
    """Yield the matching TSMP packets through the last continuation."""
    for payload in replies:
        if len(payload) < TSMP_HEADER.size:
            continue
        reply_kind, reply_code, flags, reply_unit, reply_tag = TSMP_HEADER.unpack_from(payload)
        if (reply_kind, reply_code, reply_unit, reply_tag) == (kind, code, unit, tag):
            yield payload
            if flags & 1 == 0:
                return
    raise TimeoutError(f'Incomplete TSMP {kind}/{code} reply')


def read_exact(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('SDK TCP response timed out')
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError('SDK TCP connection closed during a response')
        data += chunk
    return bytes(data)


def read_packet(sock, deadline):
    header = read_exact(sock, HEADER.size, deadline)
    word, src, dst, protocol, _ = HEADER.unpack(header)
    size = word & 0xffffff
    if word >> 24 != HEADER_MAGIC or not HEADER.size <= size <= PACKET_MAX:
        raise ValueError('Invalid DECI4p header on the SDK TCP connection')
    return header, src, dst, protocol, read_exact(sock, size - HEADER.size, deadline)


def discovery_range(start, end, subnet=None):
    first, last = IPv4Address(start), IPv4Address(end)
    if first > last:
        raise ValueError('Discovery start address must precede or equal the end address')
    if subnet is None:
        return (first, last), ('255.255.255.255',)
    network = IPv4Network(f'{first}/{subnet}', strict=False)
    step = network.num_addresses
    destinations = (str(IPv4Address(address + step - 1))
                    for address in range(int(network.network_address), int(last) + 1, step))
    return (first, last), destinations


def discovery_rule(start, end, mask):
    if mask not in ('0', '0.0.0.0'):
        first, last = IPv4Address(start), IPv4Address(end)
        network = IPv4Network(f'{first}/{mask}', strict=False)
        if int(last) and first > last:
            raise ValueError('Discovery start address must precede or equal the end address')
        # Stock masked find rules use the start address's broadcast and an
        # exclusive end. A zero end disables the reply address filter.
        bounds = None if int(last) == 0 else (first, last - 1)
        return bounds, (str(network.broadcast_address),), 0
    (first, last), _ = discovery_range(start, end)
    # The stock server bounds an unmasked range to the rest of its first /16
    # and skips addresses ending in .0. It waits 1 ms between unicast probes.
    limit = min(int(last), int(first) | 0xffff, 0xfffffffe)
    addresses = (str(IPv4Address(address)) for address in range(int(first), limit + 1) if address & 255)
    return (first, IPv4Address(limit)), addresses, .001


class DiscoveryCancelled(Exception):
    pass


@contextmanager
def discovery_control(path):
    """Bind a cancellation endpoint belonging solely to this discovery command."""
    with local_socket() as control:
        previous_mask = os.umask(0o177)
        try:
            control.bind(str(path))
        finally:
            os.umask(previous_mask)
        identity = path.lstat()
        try:
            control.listen(1)
            yield control
        finally:
            with suppress(FileNotFoundError):
                if os.path.samestat(identity, path.lstat()):
                    path.unlink()


def check_discovery_cancel(control):
    if control is not None and select.select([control], [], [], 0)[0]:
        with control.accept()[0] as client:
            with suppress(OSError):
                client.sendall(b'\x01')
        raise DiscoveryCancelled


def cancel_discovery(path, timeout):
    with local_socket() as control:
        control.settimeout(timeout)
        control.connect(str(path))
        if control.recv(1) != b'\x01':
            raise ConnectionError('The discovery command exited before acknowledging cancellation')


def collect_discovery_replies(sock, deadline, found, address_range, control):
    while (remaining := deadline - time.monotonic()) > 0:
        if control is not None:
            readable, _, _ = select.select([sock, control], [], [], remaining)
            if control in readable:
                check_discovery_cancel(control)
            if sock not in readable:
                return
        sock.settimeout(remaining)
        try:
            packet, (address, _) = sock.recvfrom(4096)
        except socket.timeout:
            return
        if len(packet) < HEADER.size + TSMP_HEADER.size + WORD.size:
            continue
        word, _, _, protocol, _ = HEADER.unpack_from(packet)
        if word != HEADER_MAGIC << 24 | len(packet) or protocol != TSMP:
            continue
        kind, code, _, _, tag = TSMP_HEADER.unpack_from(packet, HEADER.size)
        if (kind, code, tag) == (1, 3, 0) and WORD.unpack_from(packet, HEADER.size + TSMP_HEADER.size)[0] == 0:
            if address_range is None or address_range[0] <= IPv4Address(address) <= address_range[1]:
                found.add(address)


def discover(addresses, port=PORT, timeout=1.0, address_range=None, *, control=None, probe_interval=0,
             masked_rule=False, progress=None):
    """Collect native TSMP 1/3 replies to TSMP 1/2 UDP probes."""
    found = set()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        request = unit_packet(1, 2, 0, 0, WORD.pack(0))
        rounds = 3 if masked_rule else 1
        if masked_rule:
            addresses = tuple(addresses)
        started = time.monotonic()
        last_percent = -1
        for index in range(rounds):
            deadline = None
            if masked_rule:
                deadline = time.monotonic() + min(.4, timeout / rounds)
            elif address_range is not None or probe_interval:
                deadline = started + timeout
            sent = set()
            for address in addresses:
                check_discovery_cancel(control)
                if deadline is not None and time.monotonic() >= deadline:
                    break
                address = socket.gethostbyname(address)
                if address in sent:
                    continue
                sock.sendto(request, (address, port))
                sent.add(address)
                if probe_interval:
                    collect_discovery_replies(sock, min(deadline, time.monotonic() + probe_interval),
                                              found, address_range, control)
                    if progress is not None and (percent := min(99, int(time.monotonic() - started))) != last_percent:
                        progress(percent)
                        last_percent = percent
            if deadline is None:
                deadline = time.monotonic() + timeout
            collect_discovery_replies(sock, deadline, found, address_range, control)
            if masked_rule and progress is not None:
                progress(30 * (index + 1))
    return sorted(found, key=socket.inet_aton)


def connection_info(registrations):
    names = {row['client'] for row in registrations if row['protocol'] < 0x80000000}
    ordered = sorted(names, key=lambda name: name.encode('utf-16-be', errors='surrogatepass'))
    return ': '.join(name.removesuffix(',TargetManager') for name in ordered)


def discover_inventory(hosts, port, timeout, progress=None, *, control=None, connections=False):
    from battery_monitor import Monitor

    def owner_info(host, unit):
        with NetworkLink(host, port, timeout) as observer:
            observer.connect(unit)
            return connection_info(observer.registrations())

    inventory = []
    for index, host in enumerate(hosts, 1):
        check_discovery_cancel(control)
        endpoint = dict(host=host, port=port, units=[])
        inventory.append(endpoint)
        try:
            with NetworkLink(host, port, timeout) as link:
                endpoint['network_manager_version'] = link.network_manager_version()
                for unit in link.units():
                    row = dict(unit=unit)
                    endpoint['units'].append(row)
                    cp = Monitor(unit, timeout, exchange=link.cp_exchange)
                    queries = {
                        'hardware_id': lambda: link.hardware_id(unit),
                        'name': lambda: link.setting('registry:/DEVENV/HOST/devkitname', unit=unit)['value'],
                        'power_state': lambda: link.power_state(unit),
                        'cp_version': cp.version,
                        'sdk_version': lambda: link.sdk_version(unit),
                    }
                    if connections:
                        queries['connection_info'] = lambda: owner_info(host, unit)
                    for name, query in queries.items():
                        check_discovery_cancel(control)
                        try:
                            row[name] = query()
                        except (LinkLost, OSError, ValueError, struct.error) as error:
                            row.setdefault('errors', {})[name] = str(error)
        except (LinkLost, OSError, ValueError, struct.error) as error:
            endpoint['error'] = str(error)
        check_discovery_cancel(control)
        if progress is not None:
            progress((100 * index) // len(hosts), [endpoint])
    if progress is not None and not hosts:
        progress(100, [])
    return inventory


def discover_registered_inventory(registry, hosts, port, timeout, *, connections=False, progress=None):
    """Query known endpoints before broadcasts, retaining one route per hardware ID."""
    inventory = []
    queried, identities = set(), set()

    def collect(endpoints, phase):
        endpoints = list(dict.fromkeys(endpoint for endpoint in endpoints if endpoint not in queried))
        for index, (host, endpoint_port) in enumerate(endpoints, 1):
            queried.add((host, endpoint_port))
            row, = discover_inventory([host], endpoint_port, timeout, connections=connections)
            unique = []
            for unit in row['units']:
                identity = unit.get('hardware_id')
                if identity:
                    identity = identity.lower()
                    if identity in identities:
                        continue
                    identities.add(identity)
                unique.append(unit)
            accepted = [dict(row, units=unique)] if unique or not row['units'] else []
            inventory.extend(accepted)
            if progress is not None:
                progress(phase, (100 * index) // len(endpoints), accepted)

    known = [(row['host'], row['port']) for row in registry.targets()]
    known.extend((host, port) for host in hosts)
    collect(known, 'registered')
    found = discover(('255.255.255.255',), port, timeout, masked_rule=True,
                     progress=partial(progress, 'scan') if progress is not None else None)
    collect(((host, port) for host in found), 'inventory')
    return inventory


def inventory_row(endpoint, unit):
    unknown = '<unknown>'
    manager = endpoint.get('network_manager_version', {}).get('version', unknown)
    version = unit.get('sdk_version', 0)
    return (unit.get('hardware_id', unknown), unit.get('name', unknown), endpoint['host'],
            unit.get('connection_info', unknown), manager, unit.get('cp_version', {}).get('package', unknown),
            f'{version >> 24:x}.{(version >> 12) & 0xfff:03x}')


def inventory_table(inventory):
    rows = [('HardwareId', 'Name', 'Host', 'ConnectionInfo', 'NetMgr', 'CP', 'Kernel')]
    rows.extend(inventory_row(endpoint, unit) for endpoint in inventory for unit in endpoint['units'])
    if len(rows) == 1:
        return ''
    return stock_table(rows)


def stock_table(rows):
    def width(label):
        return len(label.encode('utf-16-le', errors='surrogatepass')) // 2

    columns = [max(map(width, column)) for column in zip(*rows)]
    return ''.join(' '.join(value + ' ' * (size - width(value)) for value, size in zip(row, columns)) + '\n'
                   for row in rows)


def roster_table(targets):
    rows = [('*' if target['is_default'] else ' ', target['hardware_id'], target['name'], target['host'],
             sdk_power_state(target.get('power_state')), target.get('connection_info', '<unknown>'))
            for target in targets]
    return stock_table(rows)


def sdk_power_state(value):
    return SDK_POWER_STATES.get(value, str(value)) if value is not None else '<unknown>'


def inventory_target(inventory, hardware_id):
    """Find the host and unit hint for a hardware ID in a discovery report."""
    if not isinstance(inventory, list):
        raise ValueError('Expected the JSON array from discover --inventory')
    candidates = set()
    for endpoint in inventory:
        if not isinstance(endpoint, dict) or not isinstance(endpoint.get('units'), list):
            raise ValueError('Invalid discovery inventory endpoint')
        host, port = endpoint.get('host'), endpoint.get('port')
        if not isinstance(host, str) or not host or type(port) is not int or not 0 < port < 65536:
            raise ValueError('Invalid host or port in discovery inventory')
        for target in endpoint['units']:
            if not isinstance(target, dict):
                raise ValueError('Invalid DevKit in discovery inventory')
            candidate_id = target.get('hardware_id')
            if not isinstance(candidate_id, str) or candidate_id.lower() != hardware_id:
                continue
            unit = target.get('unit')
            if type(unit) is not int or not 0 <= unit <= 0xffffffff:
                raise ValueError('Invalid unit ID in discovery inventory')
            candidates.add((host, port, unit))
    if len(candidates) != 1:
        raise ValueError(f'Expected one discovery match for DevKit {hardware_id}, found {len(candidates)}')
    return candidates.pop()


def verify_inventory_registration(host, port, unit, hardware_id, timeout, *, name=None):
    with NetworkLink(host, port, timeout) as link:
        unit = link.registered_unit(hardware_id, unit)
        return dict(hardware_id=hardware_id, name=name, host=link.host, port=link.port, unit=unit)


def software_versions(entries):
    words = {entry['name']: entry['value'] for entry in entries if entry['type'] == 0}
    versions = {}
    if 'SdkVersion' in words:
        raw = words['SdkVersion']
        major, minor = raw >> 24, (raw >> 12) & 0xfff
        # PSP2TM 3.60 sets the build output of FullSDKVersion to zero.
        versions['sdk'] = dict(raw=raw, major=major, minor=minor, build=0, version=f'{major:x}.{minor:03x}.000')
    if 'ScVersion' in words:
        raw = words['ScVersion']
        versions['syscon'] = dict(raw=raw, version=format_version(raw))
    for name, field in (('SysRevision', 'sys_revision'), ('VshRevision', 'vsh_revision'),
                        ('VshBuildNumber', 'vsh_build_number')):
        if name in words:
            versions[field] = words[name]
    return versions


def target_sessions(sockets, timeout, *, details=False, transport=False):
    from deci4p_client import connect

    sessions = {}
    for path in sockets:
        command = 'target-session transport' if transport else 'target-session details' if details else 'target-session'
        try:
            sock, reply = connect(path, command, timeout)
        except ValueError as error:
            if not transport or not str(error).startswith('error commands:'):
                raise
            sock, reply = connect(path, 'target-session', timeout)
        with sock:
            session = json.loads(reply[3:])
        if isinstance(session, dict):
            identity = session.get('hardware_id')
            if isinstance(identity, str) and HARDWARE_ID.fullmatch(identity):
                sessions.setdefault(identity.lower(), []).append(session)
    return sessions


def monitor_target_session(path, timeout, seconds, emit, *, event_viewer=False, registry=None):
    monitor_target_sessions((path,), timeout, seconds, emit, event_viewer=event_viewer, registry=registry)


@contextmanager
def monitor_connection(path, session, timeout, *, event_viewer=False, lifecycle=False):
    from deci4p_client import subscribe, subscribe_event_viewer

    if not {'host', 'port', 'unit'} <= session.keys():
        raise ValueError('The active DevKit session did not report its endpoint and unit')
    options = dict(lifecycle=True) if lifecycle else {}
    debug, initial = (subscribe_event_viewer(path, timeout, **options) if event_viewer
                      else (subscribe(path, 'monitor', timeout, **options), ()))
    with debug, NetworkLink(session['host'], session['port'], timeout) as cp:
        cp.connect_notifications(session['unit'], protocols=(), hardware_id=session['hardware_id'])
        if cp.unit != session['unit']:
            raise ValueError('The DevKit unit changed since the debug host connected')
        yield debug, cp, initial


def monitor_connection_state(link, session):
    client = session.get('client')
    if not isinstance(client, str) or not client:
        return None
    try:
        registrations = link.registrations()
    except ValueError:
        return None
    if not any(row['client'] == client and row['protocol'] < 0x80000000 for row in registrations):
        return None
    return dict(kind='target_connection_state', source='query', unit=link.unit,
                connection_state='connected', client=client, connection_info=connection_info(registrations))


def target_connection_callbacks(unit, level, *, source='query', connection_info=None):
    row = dict(kind='target_connection_callback', unit=unit, source=source)
    if level == 0:
        yield dict(row, callback='OnDisconnect')
    elif level == 3:
        yield dict(row, callback='OnConnect')
        yield dict(row, callback='OnConnected', connection_info=connection_info)


def monitor_saved_targets(registry, selectors):
    """Stock Monitor resolves each selector by hardware ID before trying a name."""
    roster = registry.targets()
    selected = {}
    for selector in selectors:
        if not selector:
            candidates = [target for target in roster if target['is_default']]
        else:
            key = selector.casefold()
            candidates = [target for target in roster if target['hardware_id'] == key]
            if not candidates:
                candidates = [target for target in roster if key in (
                    target['name'].casefold(), (target.get('cached_name') or '').casefold())]
        if len(candidates) == 1:
            target, = candidates
            selected.setdefault(target['hardware_id'], target)
        elif selector:
            print(f'Skipping invalid target: {selector}', file=sys.stderr)
    return tuple(selected.values())


def journal_records(log):
    """Read complete JSON objects, retaining an unfinished record for the next poll."""
    while line := log.readline():
        if not line.endswith(b'\n'):
            log.seek(-len(line), os.SEEK_CUR)
            return
        try:
            event = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(event, dict):
            yield event


def relay_journal_events(log, kinds):
    for event in journal_records(log):
        if (event.get('kind') in kinds
                and all(type(event.get(key)) is int and event[key] >= 0 for key in ('unit', 'utc_us'))):
            yield event


def relay_presence_events(log):
    for event in relay_journal_events(log, ('local_target_plugged_in', 'local_target_unplugged')):
        if all(type(event.get(key)) is int and event[key] >= 0 for key in ('bus', 'address')):
            yield event


def owner_transport_key(row):
    endpoints = row.get('relay_endpoint'), row.get('owner_peer')
    if not all(isinstance(address, (tuple, list)) and len(address) == 2
               and isinstance(address[0], str) and address[0]
               and type(address[1]) is int and 0 < address[1] <= 0xffff for address in endpoints):
        return None
    return tuple(endpoints[0]), tuple(endpoints[1])


def relay_session_events(log, *, connection_callbacks=False):
    clients = ('client_connected', 'client_disconnected')
    lifecycle = ('owner_session_opened', 'owner_connection_demoted') if connection_callbacks else ()
    for event in relay_journal_events(log, ('unit_selected', 'unit_released', *clients, *lifecycle)):
        if event['kind'] in lifecycle:
            if (isinstance(event.get('client'), str) and event['client'] and owner_transport_key(event) is not None
                    and (event['kind'] == 'owner_session_opened' or event.get('operation') in ('disconnect', 'unregister'))):
                yield event
        elif (isinstance(event.get('peer'), str) and event['peer']
                and (event['kind'] not in clients or isinstance(event.get('client'), str))):
            yield event


def event_viewer_recorder_rows(log, target_id):
    for event in journal_records(log):
        observed = event.get('observed_us')
        if (type(event.get('target_id')) is int and event['target_id'] == target_id
                and type(event.get('packet_index')) is int and event['packet_index'] >= 0
                and 'observed_us' in event and (observed is None or type(observed) is int and observed >= 0)):
            yield event


def is_event_viewer_schema(event, sources):
    return (event.get('kind') == 'event_viewer_schema' and event.get('source') in sources
            and isinstance(event.get('title_id'), str) and isinstance(event.get('xml'), str))


def is_event_viewer_query_error(event):
    result = event.get('result')
    return (event.get('kind') == 'event_query_error' and event.get('query') == 'schema'
            and type(result) is int and 0 < result <= 0xffffffff)


def event_viewer_query_schemas(log, target_id):
    for event in event_viewer_recorder_rows(log, target_id):
        if is_event_viewer_schema(event, ('query',)):
            yield event


def event_viewer_query_errors(log, target_id):
    for event in event_viewer_recorder_rows(log, target_id):
        if is_event_viewer_query_error(event):
            yield event


def event_viewer_callbacks(log, target_id):
    for event in event_viewer_recorder_rows(log, target_id):
        if is_event_viewer_schema(event, ('query', 'notification')) or is_event_viewer_query_error(event):
            yield event


def loading_progress_events(log, loading_id):
    for row in journal_records(log):
        percent, unit, timestamp = (row.get(key) for key in ('percent', 'unit', 'time_monotonic_ns'))
        if (row.get('kind') == 'target_operation_sdk_progress' and row.get('task') == 'Loading'
                and row.get('queue') == 'title' and type(row.get('request_id')) is int and row['request_id'] == 0
                and row.get('loading_id') == loading_id
                and row.get('phase') in ('start', 'power_acknowledged', 'power_progress',
                                         'target_ready', 'process_loading', 'load_reply')
                and type(percent) is int and 0 <= percent <= 100 and type(unit) is int and 0 <= unit <= 0xffffffff
                and type(timestamp) is int and timestamp >= 0):
            yield row


def power_fallback_events(log):
    for event in journal_records(log):
        if (event.get('kind') != 'target_forced_power_off' or event.get('operation') != 'off'
                or not all(type(event.get(key)) is int and event[key] >= 0
                           for key in ('utc_us', 'time_monotonic_ns'))):
            continue
        source = event.get('source')
        if source == 'session':
            if ('hardware_id' not in event and 'unit' not in event and event.get('fallback') == 'force-off'
                    and event.get('reason') == 'graceful_off_not_confirmed'):
                yield event
        elif source == 'target_manager':
            identity = event.get('hardware_id')
            if (isinstance(identity, str) and HARDWARE_ID.fullmatch(identity) and event.get('fallback') == 'syscon-off'
                    and event.get('reason') in ('graceful_off_failed', 'graceful_off_timeout')
                    and all(type(event.get(key)) is int and 0 <= event[key] <= 0xffffffff
                            for key in ('unit', 'request_tag'))):
                yield event


def server_progress_events(log):
    for event in journal_records(log):
        kind, percent = event.get('kind'), event.get('percent')
        if type(percent) is not int or not 0 <= percent <= 100:
            continue
        phase = event.get('phase')
        endpoints = event.get('endpoints')
        if 'endpoints' in event and not isinstance(endpoints, list):
            continue
        if kind == 'server_progress':
            request = event.get('request_id')
            if (phase in ('scan', 'inventory', 'complete') and isinstance(event.get('task'), str)
                    and 'request_id' in event
                    and (request is None or type(request) is int and 0 <= request <= 0xffffffff)):
                yield event
        elif kind == 'target_find_progress':
            if phase is None and endpoints is not None:
                yield event
            elif phase == 'scan':
                rule, rules = event.get('rule'), event.get('rules')
                if type(rule) is int and type(rules) is int and 1 <= rule <= rules:
                    yield event
            elif phase == 'complete' and percent == 100 and type(event.get('result')) is int and event['result'] == 0:
                yield event
        elif kind == 'target_find_cancelled' and percent == 100:
            result = event.get('result')
            if type(result) is int and result == TARGET_FIND_CANCELLED:
                yield event


def monitor_target_sessions(paths, timeout, seconds, emit, *, event_viewer=False, registry=None, filter_events=None,
                            follow_registered=False, relay_presence=None, relay_session=None, schema_events=None,
                            query_error_events=None, server_progress_log=None, progress_registry=None,
                            name_registry=None, loading_events=None, callback_events=None, sdk_query_errors=None,
                            sdk_callbacks=None, passive_selectors=None, restrict_initial_owners=False,
                            connection_callbacks=False, power_events=None):
    passive = passive_selectors is not None
    key_poll = seconds is None and sys.stdin is sys.__stdin__ and sys.stdin.isatty() and msvcrt is not None
    key = sys.stdin.fileno() if seconds is None and sys.stdin.isatty() and not key_poll else None
    if follow_registered and registry is None:
        raise ValueError('Registry following needs a target registry')
    after = registry.last_event_sequence() if registry is not None else None
    # Take the event cursor before resolving the initial roster so additions
    # between those reads still reach the follow observer.
    if passive:
        name_registry = name_registry or registry or TargetRegistry()
        passive_targets = monitor_saved_targets(name_registry, passive_selectors)
    else:
        passive_targets = ()
    multiple = len(paths) + len(passive_targets) > 1
    progress_after = progress_registry.last_discovery_progress_sequence() if progress_registry is not None else None
    filter_after = None
    if filter_events is not None:
        if len(paths) != 1 and not restrict_initial_owners:
            raise ValueError('Event Viewer filter monitoring needs one owned SOCKET')
        filter_state, filter_target = filter_events
        filter_after = filter_state.get(filter_target)['revision']
    output = Lock()
    observer_errors = (LinkLost, OSError, ValueError, struct.error)

    def write(event, identity=None, unit=None):
        if identity is not None and (passive or multiple or follow_registered
                                     or event.get('kind') == 'target_connection_callback'):
            event = dict(event, hardware_id=identity)
            event.setdefault('unit', unit)
        with output:
            emit(event)

    def write_debug_event(event, identity, unit):
        if event.get('kind') == 'event_viewer_schema' and event.get('source') == 'cached_notification':
            if not event_viewer or event.get('unit') != unit:
                return
            event = dict(event, hardware_id=identity)
        write(event, identity, unit)
        if event_viewer and event.get('kind') == 'file_serving_root_state' and event.get('source') == 'snapshot':
            write(dict(kind='event_viewer_schema', source='host', title_id=HOST_PROVIDER,
                       xml=host_schema(), hardware_id=identity, unit=unit))

    def read_cp(cp, identity, stop, duration, *, known_schemas):
        options = dict(stop_fd=stop, event_viewer=event_viewer)
        if connection_callbacks:
            options['connection_callbacks'] = True
        if event_viewer:
            options['refresh_schema'] = True
        if name_registry is not None:
            try:
                registered = name_registry.get(identity)
            except ValueError:
                pass
            else:
                if registered['hardware_id'] == identity and registered.get('cached_name'):
                    options['cached_name'] = registered['cached_name']
        for event in cp.target_events(duration, **options):
            if (event.get('kind') == 'target_power' and event.get('subject') == 0
                    and event.get('phase') == POWER_COMPLETE):
                known_schemas.clear()
            if (is_event_viewer_schema(event, ('query',))
                    and known_schemas.get(event['title_id']) == event['xml']):
                continue
            write(event, identity, cp.unit)

    journals = [(log, records) for log, records in (
        (relay_presence, relay_presence_events),
        (relay_session, partial(relay_session_events, connection_callbacks=connection_callbacks)),
        (server_progress_log, server_progress_events), (power_events, power_fallback_events)) if log is not None]
    for source, records in ((schema_events, event_viewer_query_schemas),
                            (query_error_events, event_viewer_query_errors),
                            (callback_events, event_viewer_callbacks)):
        if source is not None:
            log, target_id = source
            journals.append((log, partial(records, target_id=target_id)))
    if loading_events is not None:
        log, loading_id = loading_events
        journals.append((log, partial(loading_progress_events, loading_id=loading_id)))
    for source, reader in ((sdk_query_errors, sdk_host_query_errors), (sdk_callbacks, sdk_host_event_viewer)):
        if source is not None:
            log, target_id = source
            journals.append((log, partial(reader, target_id=target_id, follow=True)))

    owners_by_transport = {}

    def write_journal_events():
        for log, records in journals:
            for event in records(log):
                kind = event['kind']
                if kind == 'owner_session_opened':
                    # A new connection can reuse a closed peer address and port.
                    owners_by_transport.pop(owner_transport_key(event), None)
                elif kind == 'owner_connection_demoted':
                    binding = owner_transport_key(event)
                    identity = event.get('hardware_id')
                    if (owners_by_transport.get(binding) == (identity, event['unit'], event['client'])
                            and identity in targets):
                        del owners_by_transport[binding]
                        for callback in target_connection_callbacks(event['unit'], 0, source='owner_release'):
                            write(callback, identity, event['unit'])
                elif kind == 'target_forced_power_off' and 'hardware_id' in event:
                    target = targets.get(event['hardware_id'])
                    if target is not None and target[2].unit == event['unit']:
                        write(event)
                else:
                    write(event)

    with ExitStack() as connections:
        targets = {}
        schema_snapshots = {}

        def close_targets():
            with ExitStack() as remaining:
                for _, _, _, scope in targets.values():
                    remaining.callback(scope.close)

        connections.callback(close_targets)

        def open_observer(path, eligible):
            identity = None
            try:
                request = dict(transport=True) if relay_session is not None and connection_callbacks else {}
                sessions = target_sessions((path,), timeout, **request)
                if not sessions:
                    raise ValueError('Monitor requires an active debug host opened with a registered target')
                identity, sessions_for_target = next(iter(sessions.items()))
                if identity in targets or (eligible is not None and identity not in eligible):
                    return None
                with ExitStack() as scope:
                    session = sessions_for_target[0]
                    options = dict(event_viewer=True) if event_viewer else {}
                    binding = owner_transport_key(session) if request else None
                    if binding is not None:
                        options['lifecycle'] = True
                    debug, cp, initial = scope.enter_context(
                        monitor_connection(path, session, timeout, **options))
                    if current := monitor_connection_state(cp, session):
                        if connection_callbacks:
                            for event in target_connection_callbacks(cp.unit, 3, connection_info=current['connection_info']):
                                write(event, identity, cp.unit)
                        else:
                            write(current, identity, cp.unit)
                    if event_viewer:
                        schema_snapshots[identity] = {
                            event['title_id']: event['xml'] for event in initial
                            if event.get('unit') == cp.unit
                            and is_event_viewer_schema(event, ('cached_notification',))
                        }
                    for event in initial:
                        write_debug_event(event, identity, cp.unit)
                    targets[identity] = (path, debug, cp, scope.pop_all())
                    if current and binding is not None:
                        owners_by_transport[binding] = identity, cp.unit, session['client']
            except observer_errors as error:
                if not multiple and not follow_registered:
                    raise
                if not follow_registered or identity is not None:
                    print(f'Skipping monitor socket {path}: {error}', file=sys.stderr, flush=True)
                return None
            return identity

        def open_passive(target):
            identity = target['hardware_id']
            if identity in targets:
                return None
            label = target.get('cached_name') or target['name'] or identity
            try:
                with ExitStack() as scope:
                    cp = scope.enter_context(NetworkLink(target['host'], target['port'], timeout))
                    cp.connect_notifications(target['unit'], protocols=(), hardware_id=identity)
                    targets[identity] = (label, None, cp, scope.pop_all())
            except observer_errors as error:
                if not multiple and not follow_registered:
                    raise
                print(f'Skipping monitor target {label}: {error}', file=sys.stderr, flush=True)
                return None
            return identity

        if restrict_initial_owners:
            eligible = {row['hardware_id'] for row in passive_targets}
        else:
            eligible = {row['hardware_id'] for row in registry.targets()} if follow_registered else None
        for path in paths:
            open_observer(path, eligible)
        for target in passive_targets:
            open_passive(target)
        if not targets and not follow_registered:
            raise ValueError('No registered targets to monitor' if passive else 'No active registered debug hosts to monitor')
        if filter_after is not None:
            owned = [(identity, cp) for identity, (_, debug, cp, _) in targets.items() if debug is not None]
            if len(owned) != 1:
                raise ValueError('Event Viewer filter monitoring needs one owned SOCKET')
            filter_identity, filter_cp = owned[0]

        def write_filter_events():
            nonlocal filter_after
            for event in filter_state.events(filter_target, filter_after):
                write(dict(event, hardware_id=filter_identity, unit=filter_cp.unit))
                filter_after = event['revision']

        # Following the registry can attach more passive targets than the initial roster.
        workers = sys.maxsize if passive and follow_registered else max(1, len(targets), len(paths))
        with (single_key_input() if key is not None else nullcontext(),
              ThreadPoolExecutor(max_workers=workers) as reader):
            operations = {}
            pending_lines = {}
            completed = 0
            deadline = time.monotonic() + seconds if follow_registered and seconds is not None else None

            def start_observer(identity):
                _, debug, cp, scope = targets[identity]
                stop_read, stop_write = socket.socketpair()
                scope.enter_context(stop_read)
                scope.enter_context(stop_write)
                duration = seconds if deadline is None else max(0, deadline - time.monotonic())
                try:
                    task = reader.submit(read_cp, cp, identity, stop_read, duration,
                                         known_schemas=schema_snapshots.pop(identity, {}))
                    operations[identity] = stop_write, task
                except BaseException:
                    stop_write.close()
                    raise
                if debug is not None:
                    pending_lines[debug] = identity, b''

            def add_registered(identity):
                if identity in targets or not (matches := registry.targets(hardware_id_pattern=identity)):
                    return
                active_paths = {path for path, _, _, _ in targets.values()}
                for path in paths:
                    if path not in active_paths and open_observer(path, {identity}) is not None:
                        start_observer(identity)
                        return
                if passive and open_passive(matches[0]) is not None:
                    start_observer(identity)

            if key is not None or key_poll:
                print('Press any key to end...', file=sys.stderr, flush=True)
            try:
                for identity in targets:
                    start_observer(identity)
                next_local_poll = time.monotonic()
                while operations or follow_registered:
                    delay = .1 if deadline is None else min(.1, deadline - time.monotonic())
                    if delay <= 0:
                        return
                    if key_poll and key_pressed():
                        return
                    readers = list(pending_lines) if key is None else [*pending_lines, key]
                    ready = select_readable(readers, delay)
                    if key_poll and key_pressed():
                        return
                    if key is not None and key in ready:
                        read_stop_signal(key)
                        return
                    for debug in ready:
                        identity, pending = pending_lines[debug]
                        path, _, cp, _ = targets[identity]
                        try:
                            chunk = debug.recv(65536)
                            if chunk:
                                *lines, pending = (pending + chunk).split(b'\n')
                                pending_lines[debug] = identity, pending
                                for line in lines:
                                    write_debug_event(json.loads(line), identity, cp.unit)
                                continue
                        except observer_errors as error:
                            if not multiple and not follow_registered:
                                raise
                            print(f'Monitor socket {path}: {error}', file=sys.stderr, flush=True)
                        del pending_lines[debug]
                        debug.close()
                        # The local event subscription can close independently
                        # of the verified target transport being observed.
                        if not connection_callbacks:
                            operations[identity][0].close()
                    if ((after is not None or filter_after is not None or progress_after is not None or journals)
                            and time.monotonic() >= next_local_poll):
                        if after is not None:
                            for event in registry.events(after):
                                write(event)
                                after = event['sequence']
                                if (follow_registered and event['kind'] == 'target_added'
                                        and (deadline is None or time.monotonic() < deadline)):
                                    add_registered(event['target']['hardware_id'])
                        if progress_after is not None:
                            for event in progress_registry.discovery_progress_events(progress_after):
                                write(event)
                                progress_after = event['sequence']
                        if filter_after is not None:
                            write_filter_events()
                        write_journal_events()
                        next_local_poll = time.monotonic() + .1
                    for identity, (stop_write, task) in tuple(operations.items()):
                        if task.done():
                            path, debug, cp, scope = targets.pop(identity)
                            for binding, (owner, _, _) in tuple(owners_by_transport.items()):
                                if owner == identity:
                                    del owners_by_transport[binding]
                            del operations[identity]
                            pending_lines.pop(debug, None)
                            stop_write.close()
                            if debug is not None:
                                debug.close()
                            try:
                                try:
                                    task.result()
                                finally:
                                    try:
                                        cp.close()
                                    finally:
                                        scope.close()
                            except observer_errors as error:
                                if not multiple and not follow_registered:
                                    raise
                                print(f'Monitor socket {path}: {error}', file=sys.stderr, flush=True)
                            else:
                                completed += 1
                if filter_after is not None:
                    write_filter_events()
                write_journal_events()
                if not completed:
                    raise ValueError('No monitor observer completed')
            finally:
                for stop_write, _ in operations.values():
                    # EOF stays readable until the CP observer finishes.
                    stop_write.close()


def attach_target_sessions(report, sessions):
    if active := sessions.get(report.get('hardware_id')):
        report.update(connection_state='connected', connection_state_code=CONNECTION_CONNECTED,
                      connection_sessions=active)
    return report


def force_disconnect_registered(target, timeout=5):
    """Evict peers on one registered CPID and release the temporary connection."""
    with NetworkLink(target['host'], target['port'], timeout) as link:
        link.connect(hardware_id=target['hardware_id'])
        link.force_disconnect_other_clients()
        return link.unit


def registered_target_state(target, timeout, sessions=None):
    """Observe stock Target Manager availability through a temporary session."""
    active = sessions.get(target['hardware_id']) if sessions else None
    if active:
        return dict(target, connection_state='connected', connection_state_code=CONNECTION_CONNECTED,
                    connection_sessions=active)
    try:
        with NetworkLink(target['host'], target['port'], timeout) as link:
            link.connect(target['unit'], hardware_id=target['hardware_id'])
            registrations = link.registrations()
            owners = sorted({row['client'] for row in registrations if row['protocol'] < 0x80000000})
            return dict(target, unit=link.unit, protocol_owners=owners, connection_info=connection_info(registrations),
                        connection_state='in_use' if owners else 'available',
                        connection_state_code=CONNECTION_IN_USE if owners else CONNECTION_AVAILABLE)
    except (LinkLost, OSError, ValueError, struct.error) as error:
        return dict(target, connection_state=None, connection_error=str(error))


def target_info(link, unit, *, connections=False, summary=False, hardware_id=None, exact_unit=False):
    from battery_monitor import Monitor

    def nickname():
        value = link.setting(TARGET_NAME, unit=unit)['value']
        if not isinstance(value, str):
            raise ValueError('The DevKit name is not a string setting')
        return value

    report = dict(host=link.host, port=link.port, unit=unit,
                  network_manager_version=link.network_manager_version())
    queries = {
        'name': nickname,
        'hardware_id': lambda: link.hardware_id(unit),
        'power_state': lambda: link.power_state(unit),
    }
    if not summary:
        queries.update(expiry_seconds=lambda: link.expiry_time(unit),
                       software_versions=lambda: software_versions(link.properties([], runtime=True, unit=unit)[0]),
                       usb=lambda: link.usb_info(unit))
    if connections:
        def connection():
            if hardware_id is None:
                link.connect_notifications(unit, protocols=())
            else:
                options = {'exact_unit': True} if exact_unit else {}
                link.connect(unit, hardware_id=hardware_id, **options)
            return link.registrations()

        queries['protocol_registrations'] = connection
    if not summary:
        queries['cp_version'] = lambda: Monitor(1 if link.connected else unit, link.timeout,
                                                 exchange=link.cp_exchange).version()
    for field, query in queries.items():
        try:
            report[field] = query()
        except (LinkLost, OSError, ValueError, struct.error) as error:
            report.setdefault('errors', {})[field] = str(error)
    if 'protocol_registrations' in report:
        registrations = report['protocol_registrations']
        occupied = any(row['protocol'] < 0x80000000 for row in registrations)
        report.update(connection_info=connection_info(registrations),
                      connection_state='in_use' if occupied else 'available',
                      connection_state_code=CONNECTION_IN_USE if occupied else CONNECTION_AVAILABLE)
    return report


def registered_target_info(target, timeout, *, summary=False, session=None):
    hardware_id = target['hardware_id']
    endpoint = target if session is None else session
    report = dict(target, registered_name=target['name'], name=target.get('cached_name', target['name']),
                  last_known_host=endpoint.get('host', target['host']))
    try:
        if not {'host', 'port', 'unit'} <= endpoint.keys():
            raise ValueError('The active DevKit session did not report its endpoint and unit')
        with NetworkLink(endpoint['host'], endpoint['port'], timeout) as link:
            options = {}
            if session is None:
                unit = link.registered_unit(hardware_id, target['unit'])
            else:
                unit = session['unit']
                if type(unit) is not int or not 0 <= unit <= 0xffffffff:
                    raise ValueError('The owned session did not report a valid DevKit unit')
                if link.hardware_id(unit) != hardware_id:
                    raise ValueError('The registered DevKit hardware ID changed since the host connected')
                options['exact_unit'] = True
            native = target_info(link, unit, connections=True, summary=summary, hardware_id=hardware_id, **options)
            if native.get('hardware_id', hardware_id) != hardware_id:
                raise ValueError('The registered DevKit hardware ID changed during the query')
            report.update(native)
    except (LinkLost, OSError, ValueError, struct.error) as error:
        report['query_error'] = str(error)
    return report


def sdk_target_text(report):
    unknown = '<unknown>'
    state = report.get('connection_state_code')

    def session_field(key):
        values = {session.get(key, unknown) for session in report.get('connection_sessions', ())}
        return values.pop() if len(values) == 1 else unknown

    rows = ['-']

    def fields(values, indent=2):
        rows.extend(' ' * indent + f'{label}: {value}' for label, value in values)

    case = session_field('case_sensitive_file_serving')
    fields((('Name', report.get('name', unknown)), ('HardwareId', report.get('hardware_id', unknown)),
            ('LastKnownHost', report.get('last_known_host', report.get('host', unknown))),
            ('Default', report.get('is_default', unknown)), ('PowerStatus', sdk_power_state(report.get('power_state'))),
            ('ConnectionState', SDK_CONNECTION_STATES[state] if type(state) is int and state in range(3) else unknown),
            ('ConnectionInfo', report.get('connection_info', unknown)), ('FileServingRoot', session_field('file_serving_root')),
            ('CaseSensitiveFileServing', 'inherit' if case is None else case),
            ('ConsoleCacheSize', session_field('console_cache_size'))))
    versions = report.get('software_versions', {})
    if 'sdk' in versions:
        fields((('SDKVersion', versions['sdk']['version']),))
    fields((label, versions[field]) for label, field in (('SysRevision', 'sys_revision'),
            ('VshRevision', 'vsh_revision'), ('VshBuildNumber', 'vsh_build_number')) if field in versions)
    if 'syscon' in versions:
        fields((('SCVersion', versions['syscon']['version']),))
    expiry = report.get('expiry_seconds')
    if expiry is None:
        expires = report.get('errors', {}).get('expiry_seconds', unknown)
    else:
        expires = ((datetime.now(timezone.utc) + timedelta(seconds=expiry)).isoformat(timespec='seconds')
                   if expiry else 'Expired')
    network_version = report.get('network_manager_version', {}).get('version', unknown)
    fields((('ExpiryTime', expires), ('NetworkManagerVersion', network_version)))
    if cp := report.get('cp_version'):
        rows.append('  CP:')
        fields((('BoardVersion', cp['board']), ('PackageVersion', cp['package']),
                ('RecoveryPackageVersion', cp.get('recovery_package', unknown)),
                ('ProtocolVersion', cp['protocol']), ('Flags', f"{cp['flags']:#x}")), indent=4)
    for name, label in (('cp', 'CP'), ('direct', 'Direct')):
        if link := report.get('usb', {}).get(name):
            flags = link['flags']
            usb_status = ('No device' if flags & USB_NO_DEVICE else
                          'No driver information available' if flags & USB_NO_DRIVER_INFO else 'OK')
            rows.append(f'  USB({label}):')
            fields((('Version', format_version(link['version'])), ('Speed', 'Full' if flags & USB_FULL_SPEED else 'High'),
                    ('Status', usb_status), ('ReceivedPackets', link['received_packets']),
                    ('ReceivedBytes', link['received_bytes']), ('TransmittedPackets', link['transmitted_packets']),
                    ('TransmittedBytes', link['transmitted_bytes'])), indent=4)
    return '\n'.join(rows) + '\n'


class CpQueries:
    """Typed CP commands shared by the SDK and managed host transports."""

    def power_state(self, unit=None):
        unit = self.choose_unit(self.unit if unit is None else unit)
        payload = self.tsmp(4, 0, unit)
        result(payload, 'Read DevKit power state')
        if len(payload) != 2 * WORD.size:
            raise ValueError('Invalid DevKit power state reply')
        return WORD.unpack_from(payload, WORD.size)[0]

    def expiry_time(self, unit=None):
        unit = self.choose_unit(self.unit if unit is None else unit)
        payload = self.tsmp(3, 6, unit)
        result(payload, 'Read DevKit expiry time')
        if len(payload) != 2 * WORD.size:
            raise ValueError('Invalid DevKit expiry time reply')
        return WORD.unpack_from(payload, WORD.size)[0]

    def power_on(self, unit=None):
        self.power_control(POWER_CODES['on'], unit)

    def power_control(self, mode, unit=None, *, request_tag=None):
        unit = self.choose_unit(self.unit if unit is None else unit)
        options = {} if request_tag is None else dict(request_tag=request_tag)
        result(self.tsmp(4, 2, unit, data=WORD.pack(mode), **options), f'DevKit power command {power_name(mode)}')

    def properties(self, names, runtime=False, unit=None):
        unit = self.choose_unit(self.unit if unit is None else unit)
        data = WORD.pack(len(names)) + b''.join(encode_string(name) for name in names)
        payload = self.tsmp(3, 4 if runtime else 0, unit, data=data)
        return read_properties(payload)

    def hardware_id(self, unit):
        entries, _ = self.properties(['CPID'], unit=unit)
        return property_hardware_id(entries, unit)

    def activation_key(self, unit=None):
        rows, _ = self.properties(['ActivationKey'], unit=unit)
        if len(rows) != 1 or rows[0]['name'] != 'ActivationKey' or rows[0]['type'] != 1:
            raise ValueError('DevKit did not return the requested binary ActivationKey property')
        key = bytes.fromhex(rows[0]['value'])
        if len(key) != 20:
            raise ValueError('Invalid DevKit ActivationKey length')
        return key

    def sdk_version(self, unit=None):
        rows, _ = self.properties(['SdkVersion'], runtime=True, unit=unit)
        for row in rows:
            if row['name'] == 'SdkVersion' and row['type'] == 0:
                return row['value']
        raise ValueError('DevKit did not report SdkVersion')

    def setting(self, name, at_boot=False, unit=None):
        unit = self.choose_unit(self.unit if unit is None else unit)
        data = WORD.pack(1) + encode_string(name)
        entries, _ = read_properties(self.tsmp(5, 2 if at_boot else 0, unit, data=data))
        if len(entries) != 1 or entries[0]['name'] != name:
            raise ValueError(f'Target replied without the requested setting {name!r}')
        return entries[0]

    def set_setting(self, name, kind, value, unit=None):
        data = setting_payload(name, kind, value)
        unit = self.choose_unit(self.unit if unit is None else unit)
        notices = []
        reply = self.tsmp(5, 4, unit, data=data, settings_notices=notices)
        result(reply, 'Write target setting')
        return notices

    def settings(self, at_boot=False, unit=None):
        unit = self.choose_unit(self.unit if unit is None else unit)
        code = 2 if at_boot else 0
        entries, _ = read_properties(self.tsmp(5, code, unit, data=WORD.pack(0)))
        # The SDK appends a second list when the CP accepts selector 0xffff.
        extra = self.tsmp(5, code, unit, data=WORD.pack(0xffff))
        if len(extra) < WORD.size or WORD.unpack_from(extra)[0] == 0:
            more, _ = read_properties(extra)
            entries.extend(more)
        return entries

    def settings_layout(self, unit=None):
        unit = self.choose_unit(self.unit if unit is None else unit)
        return read_settings_layout(self.tsmp(5, 8, unit))


def target_nickname(link, unit, nickname=None):
    notices = None if nickname is None else link.set_setting(TARGET_NAME, 2, nickname, unit)
    setting = link.setting(TARGET_NAME, unit=unit)
    if setting['type'] != 2:
        raise ValueError('The DevKit name is not a string setting')
    current = setting['value']
    if nickname is not None and current != nickname:
        raise ValueError(f'DevKit did not confirm the requested nickname: {current!r}')
    return current, notices


class NetworkLink(CpQueries):
    """An SDK TCP session for one selected DevKit unit."""

    def __init__(self, host, port=PORT, timeout=5.0):
        self.host, self.port, self.timeout = host, port, timeout
        self.unit = None
        self.connected = False
        self.client_name = None
        self.connected_hardware_id = None
        self.routes = {}
        self.registered_protocols = set()
        self.tag = 0
        self.pending = []
        self.socket = socket.create_connection((host, port), timeout)
        try:
            self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.socket.sendall(b'DECI')
            deadline = time.monotonic() + timeout
            magic, size = struct.unpack('>II', read_exact(self.socket, 8, deadline))
            if (magic, size) != (HELLO_MAGIC, HELLO.size):
                raise ValueError(f'Invalid SDK TCP greeting ({magic:#x}, {size} bytes)')
            self.hello = struct.unpack('>14I', read_exact(self.socket, size - 8, deadline))
        except BaseException:
            self.socket.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, exc_type, *_):
        try:
            self.close()
        except (OSError, ValueError):
            if exc_type is None:
                raise

    def fileno(self):
        return self.socket.fileno()

    def network_manager_version(self):
        return greeting_version(self.hello)

    def recv(self, size):
        return self.socket.recv(size)

    def sendall(self, data):
        self.socket.sendall(data)

    def replies(self, request, protocol, matches, keep_packets, *, keep_reply=False):
        self.socket.settimeout(self.timeout)
        self.socket.sendall(request)
        deadline = time.monotonic() + self.timeout
        pending_bytes = 0
        while True:
            header, source, destination, received, payload = read_packet(self.socket, deadline)
            matched = received == protocol and matches(payload)
            preserve = keep_reply if matched else keep_packets and (
                received not in (TSMP, NETMP) or received == TSMP and (payload[:2] in CP_NOTIFICATION_CODES
                    or (source, destination, payload[:2]) == (0, MANAGEMENT_NODE, b'\x06\x00')))
            if preserve:
                pending_bytes += len(header) + len(payload)
                if pending_bytes > PACKET_MAX * 64:
                    raise ValueError('Too many target packets while opening the SDK TCP connection')
                self.pending.append(header + payload)
            if matched:
                yield payload

    def exchange(self, request, protocol, matches, keep_packets):
        return next(self.replies(request, protocol, matches, keep_packets))

    def cp_exchange(self, protocol, request, expected):
        """Exchange a tagged CP request without claiming the direct Vita link."""
        packet = encode_packet(MANAGEMENT_NODE, NODE_CP, protocol, request)
        return self.exchange(packet, protocol,
                             lambda payload: len(payload) >= len(expected) + WORD.size and payload.startswith(expected),
                             keep_packets=False)

    def tsmp(self, kind, code, unit=0, *, data=b'', keep_packets=True, settings_notices=None, request_tag=None,
             keep_reply=False):
        tag = self.tag if request_tag is None else request_tag
        self.tag = (tag + 1) & 0xffffffff
        addressed = kind == 5 or (kind, code) == (7, 4)

        def matches(payload):
            if len(payload) < TSMP_HEADER.size:
                return False
            reply_kind, reply_code, _, reply_unit, reply_tag = TSMP_HEADER.unpack_from(payload)
            if settings_notices is not None and reply_unit == unit and payload[:2] in SETTING_CHANGE_CODES:
                settings_notices.extend(setting_notifications(payload))
            return ((reply_kind, reply_code, reply_tag) == (kind, code + 1, tag)
                    and (not addressed or reply_unit == unit))

        request = unit_packet(kind, code, unit, tag, data)
        if (kind, code) == (5, 8):
            parts = settings_layout_packets(self.replies(request, TSMP, matches, keep_packets), unit, tag)
            return b''.join(part[TSMP_HEADER.size:] for part in parts)
        if (kind, code) == (7, 4):
            options = dict(keep_reply=True) if keep_reply else {}
            parts = tsmp_reply_fragments(self.replies(request, TSMP, matches, keep_packets, **options), 7, 5, unit, tag)
            return b''.join(part[TSMP_HEADER.size:] for part in parts)
        return self.exchange(request, TSMP, matches, keep_packets)[TSMP_HEADER.size:]

    def netmp(self, code, data=b'', keep_packets=True):
        payload = WORD.pack(code) + data
        request = encode_packet(0, MANAGEMENT_NODE, NETMP, payload)
        return self.exchange(request, NETMP, lambda reply: reply[:1] == bytes((code + 1,)),
                             keep_packets)[WORD.size:]

    def units(self):
        payload = self.tsmp(1, 0)
        result(payload, 'List DevKit units')
        if len(payload) < UNIT_LIST.size:
            raise ValueError('Truncated DevKit unit list')
        _, count, _ = UNIT_LIST.unpack_from(payload)
        end = UNIT_LIST.size + count * WORD.size
        if end > len(payload):
            raise ValueError('DevKit unit count exceeds the reply')
        return [u for u, in WORD.iter_unpack(payload[UNIT_LIST.size:end])]

    def choose_unit(self, unit=None):
        if unit is not None:
            return unit
        units = self.units()
        if len(units) != 1:
            detail = ', '.join(f'{u:#x}' for u in units)
            raise ValueError(f'Select one DevKit unit from {detail}' if detail else 'No DevKit units are attached')
        return units[0]

    def registered_unit(self, hardware_id, preferred=None):
        units = self.units()
        matches = []
        first_error = None
        for unit in sorted(units, key=lambda unit: unit != preferred):
            try:
                identity = self.hardware_id(unit)
            except (ValueError, struct.error) as error:
                if first_error is None:
                    first_error = error
                continue
            if identity == hardware_id:
                matches.append(unit)
        if not matches:
            if first_error is not None:
                raise ValueError(f'Could not identify registered DevKit {hardware_id}: {first_error}') from first_error
            raise ValueError(f'Registered DevKit {hardware_id} is absent from {self.host}:{self.port}')
        if len(matches) != 1:
            raise ValueError(f'Multiple units report registered DevKit {hardware_id}')
        return matches[0]

    def connect(self, unit=None, name=None, *, hardware_id=None, exact_unit=False):
        if self.unit is not None:
            raise ValueError('This SDK TCP connection already selected a DevKit unit')
        if exact_unit:
            if type(unit) is not int or not 0 <= unit <= 0xffffffff:
                raise ValueError('The owned session did not report a valid DevKit unit')
        elif hardware_id is not None:
            unit = self.registered_unit(hardware_id, unit)
        else:
            unit = self.choose_unit(unit)
        result(self.tsmp(2, 0, unit), f'Select DevKit unit {unit:#x}')
        self.unit = unit
        if hardware_id is not None and self.hardware_id(unit) != hardware_id:
            raise ValueError('The DevKit hardware ID changed while selecting the unit')
        client_name = name or socket.gethostname()
        result(self.netmp(0, encode_string(client_name)), 'Connect to DevKit unit')
        self.connected = True
        self.client_name = client_name
        self.connected_hardware_id = hardware_id
        self.update_routes()
        self.socket.settimeout(None)

    def session_info(self):
        if not self.connected or self.socket.fileno() == -1:
            return None
        return dict(host=self.host, port=self.port, unit=self.unit, hardware_id=self.connected_hardware_id,
                    client=self.client_name)

    def connect_notifications(self, unit=None, name=None, *, protocols=NOTIFICATION_PROTOCOLS, hardware_id=None):
        self.connect(unit, name, hardware_id=hardware_id)
        for protocol in protocols:
            self.register_protocol(protocol)

    def register_protocol(self, protocol):
        self.change_protocol_registration(4, protocol, 'Register DevKit protocol')
        self.registered_protocols.add(protocol)

    def unregister_protocol(self, protocol):
        self.change_protocol_registration(6, protocol, 'Unregister DevKit protocol')
        self.registered_protocols.discard(protocol)

    def change_protocol_registration(self, code, protocol, operation):
        selector = WORD.pack(protocol)
        reply = self.netmp(code, selector)
        result(reply, operation)
        if reply[WORD.size:] != selector:
            raise ValueError('Unexpected DevKit protocol registration reply')

    def registrations(self):
        payload = self.netmp(8)
        result(payload, 'Read DevKit protocol registrations')
        if len(payload) < ROUTE_LIST.size:
            raise ValueError('Truncated DevKit protocol registration list')
        _, count = ROUTE_LIST.unpack_from(payload)
        at = ROUTE_LIST.size
        registrations = []
        for _ in range(count):
            if at + ROUTE_LIST.size > len(payload):
                raise ValueError('Truncated DevKit protocol registration')
            protocol, age = ROUTE_LIST.unpack_from(payload, at)
            client, at = read_string(payload, at + ROUTE_LIST.size)
            registrations.append(dict(protocol=protocol, seconds_registered=age, client=client))
        if at != len(payload):
            raise ValueError('Unexpected bytes after DevKit protocol registrations')
        return registrations

    def force_disconnect_other_clients(self):
        result(self.netmp(12), 'Disconnect other DevKit clients')

    def force_unregister_protocol(self, protocol):
        result(self.netmp(14, WORD.pack(protocol)), 'Force-unregister DevKit protocol')

    def notification_packets(self, seconds, *, stop_fd=None, key_poll=False):
        deadline = None if seconds is None else time.monotonic() + seconds
        readers = [self.socket] if stop_fd is None else [self.socket, stop_fd]
        while self.pending or deadline is None or (remaining := deadline - time.monotonic()) > 0:
            if self.pending:
                frame = self.pending.pop(0)
                _, source, destination, protocol, _ = HEADER.unpack_from(frame)
                yield frame[:HEADER.size], source, destination, protocol, frame[HEADER.size:]
                continue
            if key_poll and key_pressed():
                return
            wait = None if deadline is None else remaining
            if key_poll:
                wait = .1 if wait is None else min(.1, wait)
            ready = select.select(readers, [], [], wait)[0]
            if key_poll and key_pressed():
                return
            if stop_fd is not None and stop_fd in ready:
                read_stop_signal(stop_fd)
                return
            if not ready:
                if key_poll and (deadline is None or time.monotonic() < deadline):
                    continue
                return
            # Finish any frame already arriving when the watch interval ends.
            yield read_packet(self.socket, time.monotonic() + self.timeout)

    def notifications(self, seconds):
        for _, source, destination, protocol, payload in self.notification_packets(seconds):
            yield source, destination, protocol, payload

    def setting_events(self, seconds):
        for _, _, protocol, payload in self.notifications(seconds):
            if protocol == TSMP:
                yield from setting_notifications(payload)

    def devkit_mode(self):
        try:
            setting = self.setting(TARGET_DOLCE_MODE)
        except ValueError:
            return None
        if setting['type'] != 0:
            return None
        dolce = setting['value'] == 1
        return dict(kind='target_devkit_mode', unit=self.unit, mode=2 if dolce else 1,
                    platform='Dolce' if dolce else 'Vita')

    def initial_target_name(self, cached_name):
        try:
            setting = self.setting(TARGET_NAME)
        except ValueError:
            name = None
        else:
            name = setting['value'] if setting['type'] == 2 else None
        if name:
            return name, 'query'
        if cached_name:
            return cached_name, 'cached'
        # The registered monitor has already bound its native unit to this CPID.
        if self.connected_hardware_id is not None:
            return self.connected_hardware_id, 'hardware_id'
        try:
            return self.hardware_id(self.unit), 'hardware_id'
        except ValueError:
            if name == '':
                return name, 'query'
        return None

    def request_event_viewer_schemas(self):
        from event_capture import EventViewerSchemaRefresh, SCHEMA_QUERY

        refresh = EventViewerSchemaRefresh(self.tag)
        # Keep reply fragments in the same FIFO as intervening notices.
        with suppress(TimeoutError, socket.timeout):
            self.tsmp(7, 4, self.unit, data=SCHEMA_QUERY, keep_reply=True)
        return refresh

    def target_events(self, seconds, *, stop_fd=None, event_viewer=False, cached_name=None, refresh_schema=False,
                      connection_callbacks=False):
        try:
            yield from self._target_events(seconds, stop_fd=stop_fd, event_viewer=event_viewer,
                                           cached_name=cached_name, refresh_schema=refresh_schema,
                                           connection_callbacks=connection_callbacks)
        except ConnectionError:
            if connection_callbacks:
                yield from target_connection_callbacks(self.unit, 0, source='transport')
            raise

    def _target_events(self, seconds, *, stop_fd, event_viewer, cached_name, refresh_schema, connection_callbacks):
        if event_viewer:
            from event_capture import monitor_event_viewer

        try:
            state = self.power_state()
        except ValueError:
            pass
        else:
            subject = INITIAL_POWER_SUBJECTS.get(state)
            if subject is not None:
                yield dict(kind='target_power_state', unit=self.unit, source='query',
                           state=state, subject=subject, phase=POWER_COMPLETE)
        try:
            expiry = self.expiry_time()
        except ValueError:
            pass
        else:
            yield dict(kind='target_expiry_time', unit=self.unit, seconds=expiry)
        if initial_name := self.initial_target_name(cached_name):
            name, source = initial_name
            yield dict(kind='target_name_state', unit=self.unit, source=source, name=name)
        if mode := self.devkit_mode():
            yield mode
        refreshes = deque()
        if event_viewer and refresh_schema:
            refreshes.append((len(self.pending), self.request_event_viewer_schemas()))
        packets = self.notification_packets(seconds, stop_fd=stop_fd)
        for index, (_, source, destination, protocol, payload) in enumerate(packets):
            # A power notice can precede the tail of an earlier query.
            # Keep its refresh active until that earlier FIFO has drained.
            while len(refreshes) > 1 and refreshes[1][0] <= index:
                refreshes.popleft()
            refresh = refreshes[0][1] if refreshes and refreshes[0][0] <= index else None
            if protocol == TSMP:
                if payload[:2] in EVENT_NOTIFICATION_CODES or (refresh is not None and payload[:2] == b'\x07\x05'):
                    if event_viewer and (source, destination) == (0, MANAGEMENT_NODE):
                        yield from monitor_event_viewer(payload, self.unit, refresh=refresh)
                    continue
                if len(payload) < TSMP_HEADER.size or WORD.unpack_from(payload, 4)[0] != self.unit:
                    continue
                for row in setting_notifications(payload):
                    yield row
                    if event := setting_target_notification(row):
                        yield event
            elif protocol == PROTOCOL_DCMP:
                if (connection_callbacks and (source, destination) == (MANAGEMENT_NODE, 0)
                        and payload.startswith(b'\x02\x05\0\0')):
                    yield from target_connection_callbacks(self.unit, 0, source='revoked')
                    return
                if payload.startswith(SYSTEM_ERROR_NOTICE):
                    yield system_error_notification(payload, self.unit)
                elif power := power_notification(source, protocol, payload):
                    subject, phase = power
                    yield dict(kind='target_power', unit=self.unit, subject=subject, phase=phase)
                    if subject == 0 and phase == POWER_COMPLETE:
                        if mode := self.devkit_mode():
                            yield mode
                        if event_viewer and refresh_schema:
                            refreshes.append((index + 1 + len(self.pending), self.request_event_viewer_schemas()))

    def update_routes(self):
        payload = self.netmp(10)
        result(payload, 'Read DevKit routes')
        if len(payload) < ROUTE_LIST.size:
            raise ValueError('Truncated DevKit route table')
        _, count = ROUTE_LIST.unpack_from(payload)
        end = ROUTE_LIST.size + count * ROUTE.size
        if end > len(payload):
            raise ValueError('DevKit route count exceeds the reply')
        self.routes = {entry[0]: entry[1:] for entry in ROUTE.iter_unpack(payload[ROUTE_LIST.size:end])}

    def protocol_info(self, protocol):
        self.update_routes()
        route = self.routes.get(protocol)
        registration = next((row for row in self.registrations() if row['protocol'] == protocol), None)
        info = dict(protocol=protocol, available=route is not None, registration=registration)
        if route is not None:
            info.update(zip(('node', 'version', 'version_limit'), route))
        return info

    def open_protocol_route(self, protocol, *, deadline=None, name=None):
        if deadline is None:
            deadline = time.monotonic() + self.timeout
        self.register_protocol(protocol)
        self.update_routes()
        while protocol not in self.routes:
            # Protocol announcements can arrive after NETMP accepts registration.
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f'DevKit has not announced a {name or hex(protocol)} route')
            time.sleep(min(.05, remaining))
            self.update_routes()
        return self.routes[protocol][0]

    def open_network_diagnostics(self):
        node = self.open_protocol_route(DBGP, name='DBGP')

        def exchange(request, matches):
            return self.exchange(encode_packet(0, node, DBGP, request), DBGP, matches, True)

        return NetworkDiagnostics(exchange)

    def usb_info(self, unit=None):
        unit = self.choose_unit(self.unit if unit is None else unit)
        return read_usb_info(self.tsmp(3, 8, unit))

    def close(self, *, require_ack=False):
        if self.socket.fileno() == -1:
            if require_ack:
                raise ConnectionError('The registered DevKit link is already closed')
            return
        peer_closed = False
        try:
            if require_ack and (not self.connected or self.unit is None):
                raise ConnectionError('The registered DevKit session is no longer connected')
            if self.connected:
                reply = self.netmp(2, keep_packets=False)
                if require_ack or reply != WORD.pack(NETMP_NOT_CONNECTED):
                    result(reply, 'Disconnect from DevKit unit')
        except ConnectionError:
            # Power transitions can close the target connection from the relay.
            peer_closed = True
            if require_ack:
                raise
        finally:
            try:
                if self.unit is not None and not peer_closed:
                    try:
                        result(self.tsmp(2, 2, self.unit, keep_packets=False), 'Release DevKit unit')
                    except ConnectionError:
                        if require_ack:
                            raise
            finally:
                self.socket.close()


@contextmanager
def cp_control_stream(path, timeout, request):
    with local_socket() as link:
        link.settimeout(timeout)
        link.connect(str(path))
        link.sendall(json.dumps(request, separators=(',', ':')).encode() + b'\n')
        with link.makefile('rb') as stream:
            yield link, stream


def cp_control_reply(stream):
    line = stream.readline()
    if not line.endswith(b'\n'):
        raise ConnectionError('The relay closed its CP control socket before replying')
    reply = json.loads(line)
    if not isinstance(reply, dict) or ('ok' not in reply and 'error' not in reply):
        raise ValueError('Invalid CP control response')
    if 'error' in reply:
        raise ValueError(reply['error'])
    return reply['ok']


def cp_control_request(path, timeout, **request):
    with cp_control_stream(path, timeout, request) as (_, stream):
        return cp_control_reply(stream)


def greeting_version(words):
    # The greeting has two header words before the version's offset of 16 bytes.
    raw = words[2]
    return dict(raw=raw, version=format_version(raw))


def component_identity(component, entrypoint):
    major, minor, patch, build = TARGET_MANAGER_PRODUCT_VERSION
    report = dict(implementation='vita-devkit-tools', component=component,
                  product_version=dict(major=major, minor=minor, patch=patch, build=build))
    with suppress(OSError):
        report['entrypoint_sha256'] = sha256(Path(entrypoint).read_bytes()).hexdigest()
    return report


@contextmanager
def single_key_input():
    with cbreak_terminal():
        yield


def reconnect_link(management, hardware_id, preferred, timeout):
    """Claim the wired unit whose CPID matches the previously selected DevKit."""
    deadline = time.monotonic() + timeout
    detail = 'Vita USB has not returned'
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            unit = management.registered_unit(hardware_id, preferred)
            if management.usb_info(unit)['direct']['present']:
                link = NetworkLink(management.host, management.port, min(management.timeout, remaining))
                try:
                    link.connect(unit, hardware_id=hardware_id, exact_unit=True)
                except BaseException:
                    link.socket.close()
                    raise
                return link
        except (OSError, ValueError) as error:
            detail = str(error)
        time.sleep(max(0, min(.25, deadline - time.monotonic())))
    raise TimeoutError(f'DevKit {hardware_id} did not reconnect: {detail}')


def netlog(path, timeout, output, *, message_stream=None):
    with cp_control_stream(path, timeout, dict(action='netlog', file=str(output.resolve()))) as (link, stream):
        cp_control_reply(stream)
        print('Press any key to end...', file=sys.stderr if message_stream is None else message_stream, flush=True)
        with single_key_input():
            sys.stdin.read(1)
        link.shutdown(socket.SHUT_WR)
        return cp_control_reply(stream)


def protocol_payload(protocol, payload):
    if contains_controller_link_key(protocol, payload):
        return payload[:CTRLP_BT_LINK_KEY_OFFSET], True
    if protocol == RDRFP and len(payload) > PASSCODE_OFFSET and WORD.unpack_from(payload)[0] == MOUNT:
        return payload[:PASSCODE_OFFSET], True
    return payload, False


def custom_protocol_callback(owned, source, protocol, payload):
    """Return the metadata printed by the stock Monitor's custom protocol sink."""
    if protocol != PROTOCOL_DCMP:
        callback = 'OnPacketReceived'
    elif len(payload) < 4:
        return None
    elif payload[:2] == b'\x02\x03':
        return dict(kind='custom_protocol_callback', callback='OnStatusSpace', message='OnStatusSpace')
    elif payload[:2] == b'\x02\x01' and len(payload) >= 24:
        protocol, = WORD.unpack_from(payload, 4)
        callback = 'OnStatusProtocol'
    elif payload[:2] == b'\x02\x06' and source == MANAGEMENT_NODE and len(payload) >= 12:
        protocol, = WORD.unpack_from(payload, 4)
        callback = 'OnStatusForceUnregistered'
    elif payload[0] == 3 and payload[1] < len(CUSTOM_PROTOCOL_ERRORS) and len(payload) >= 4 + HEADER.size:
        _, _, _, protocol, _ = HEADER.unpack_from(payload, 4)
        callback = 'OnError' + CUSTOM_PROTOCOL_ERRORS[payload[1]].title().replace('_', '')
    else:
        return None
    if protocol in owned:
        return dict(kind='custom_protocol_callback', protocol=protocol, callback=callback,
                    message=f'{callback} {protocol:#x}')
    return None


def protocol_dcmp_events(source, protocol, payload):
    prefix = payload[:2]
    if prefix == b'\x02\x01' and len(payload) >= 24:
        service, version, limit, node = struct.unpack_from('<IIIH', payload, 4)
        if service == protocol:
            yield dict(kind='protocol_state', protocol=service, version=version, version_limit=limit,
                       node=node, state=payload[20])
    elif prefix == b'\x02\x03' and len(payload) >= 4:
        yield dict(kind='protocol_space')
        if len(payload) >= 8 and WORD.unpack_from(payload, 4)[0] == protocol:
            yield dict(kind='protocol_space_resolved', protocol=protocol)
    elif source == MANAGEMENT_NODE and (prefix == b'\x02\x05' and len(payload) >= 4
                                        or prefix == b'\x02\x06' and len(payload) >= 12):
        connection = prefix[1] == 5
        if not connection and WORD.unpack_from(payload, 4)[0] != protocol:
            return
        offset = 4 if connection else 8
        client = None
        if len(payload) - offset >= 4 and WORD.unpack_from(payload, offset)[0] != 0:
            client, _ = read_string(payload, offset)
        yield dict(kind='connection_revoked' if connection else 'protocol_revoked', protocol=protocol, client=client)
    elif len(payload) >= 4 + HEADER.size and prefix[0] == 3 and prefix[1] < len(CUSTOM_PROTOCOL_ERRORS):
        header, sender, destination, service, flags = HEADER.unpack_from(payload, 4)
        if service == protocol:
            wire_size = header & 0xffffff
            data, redacted = protocol_payload(protocol, payload[4 + HEADER.size:4 + wire_size])
            yield dict(kind='protocol_error', reason=CUSTOM_PROTOCOL_ERRORS[prefix[1]], code=prefix[1],
                       protocol=protocol, header=header, source=sender, destination=destination,
                       flags=flags, payload=data.hex(), payload_redacted=redacted)


def watch_protocol(link, protocol, seconds, emit, *, sdk_callbacks=False):
    """Observe one temporary registration as native events or SDK callback summaries."""
    link.register_protocol(protocol)
    revoked = False
    try:
        if not sdk_callbacks:
            emit(dict(kind='protocol_registered', unit=link.unit, protocol=protocol))
        if seconds is None:
            print('Press any key to end...', file=sys.stdout if sdk_callbacks else sys.stderr, flush=True)
        owned = {protocol}
        with single_key_input() if seconds is None else nullcontext():
            key_poll = seconds is None and sys.stdin is sys.__stdin__ and sys.stdin.isatty() and msvcrt is not None
            stop_fd = sys.stdin.fileno() if seconds is None and not key_poll else None
            for header, source, destination, received, payload in link.notification_packets(
                    seconds, stop_fd=stop_fd, key_poll=key_poll):
                if sdk_callbacks and (callback := custom_protocol_callback(owned, source, received, payload)):
                    emit(callback)
                if received == protocol and not sdk_callbacks:
                    payload, redacted = protocol_payload(received, payload)
                    emit(dict(kind='protocol_data', protocol=received, source=source,
                              fragment_sequence=int.from_bytes(header[14:16], 'little'), attributes=header[12],
                              destination=destination, payload=payload.hex(), payload_redacted=redacted))
                elif received == PROTOCOL_DCMP:
                    for event in protocol_dcmp_events(source, protocol, payload):
                        revoked = event['kind'] in ('connection_revoked', 'protocol_revoked')
                        if not sdk_callbacks:
                            emit(event)
                        if revoked:
                            link.registered_protocols.discard(protocol)
                            return
    except BaseException:
        if not revoked:
            with suppress(LinkLost, OSError, ValueError):
                link.unregister_protocol(protocol)
        raise
    if not revoked:
        link.unregister_protocol(protocol)
        if not sdk_callbacks:
            emit(dict(kind='protocol_unregistered', unit=link.unit, protocol=protocol))


def log_level(value):
    try:
        level = LOG_LEVELS.index(value.lower()) if not value.isdecimal() else int(value)
    except ValueError:
        level = -1
    if not 0 <= level < len(LOG_LEVELS):
        raise argparse.ArgumentTypeError('Expected a logging level from 0 to 6 or an SDK level name')
    return level


def host_exec_flag(value):
    lowered = value.lower()
    if lowered == 'enable':
        return True
    if lowered == 'disable':
        return False
    raise argparse.ArgumentTypeError('Expected "enable" or "disable"')


class CpControlLink(CpQueries):
    """Run the usual CP queries through the relay's local host queue."""

    def __init__(self, path, client, timeout=5.0, *, unit=1):
        self.path = path
        self.client = validate_client(client)
        self.timeout = timeout
        self.unit = unit

    def choose_unit(self, unit=None):
        if unit not in (None, self.unit):
            raise ValueError(f'The local CP relay manages unit {self.unit}')
        return self.unit

    def call(self, **request):
        command = cp_control_request(self.path, self.timeout, action='submit', client=self.client, **request)
        identifier = command['id']
        print(f'CP operation {identifier}', file=sys.stderr, flush=True)
        until = time.monotonic() + self.timeout
        try:
            while (remaining := until - time.monotonic()) > 0:
                report = cp_control_request(self.path, remaining, action='status', id=identifier, frames=True)
                if report['done']:
                    if 'host_result' in report:
                        raise ValueError(f"CP operation {identifier} interrupted ({report['host_result']:#010x})")
                    outcome = report['target_result']
                    if 'transport_error' in outcome:
                        raise OSError(outcome['transport_error'])
                    return report
                time.sleep(min(.05, remaining))
        except KeyboardInterrupt:
            cp_control_request(self.path, self.timeout, action='cancel-client', client=self.client)
            raise
        raise TimeoutError(f'CP operation {identifier} is still pending')

    def tsmp(self, kind, code, unit=1, *, data=b'', settings_notices=None):
        unit = self.choose_unit(unit)
        report = self.call(protocol=TSMP, kind=kind, code=code, unit=unit, data=data.hex())
        replies = [bytes.fromhex(frame)[HEADER.size:] for frame in report['frames']]
        if (kind, code) == (5, 8):
            parts = settings_layout_packets(replies, unit, report['tag'])
            return b''.join(part[TSMP_HEADER.size:] for part in parts)
        if settings_notices is not None:
            for reply in replies:
                settings_notices.extend(setting_notifications(reply))
        response = TSMP_HEADER.pack(kind, code + 1, 0, unit, report['tag'])
        for reply in replies:
            if reply.startswith(response):
                return reply[TSMP_HEADER.size:]
        raise ValueError(f'CP operation {report["id"]} has no matching TSMP reply')


class PowerTransitionTimeout(TimeoutError):
    """An accepted native power request did not reach its final state."""


class PowerOffFailed(ValueError):
    """The CP reported a failure for an accepted shutdown request."""


def wait_power_transition(link, unit, mode, deadline, *, observe_notice=None, cancelled=None):
    target = POWER_FINAL_STATE[mode]
    boot = target == WAIT_STATES['on']
    boot_subject = None
    boot_complete = False
    while time.monotonic() < deadline:
        if cancelled is not None and cancelled.is_set():
            raise InterruptedError('DevKit power wait cancelled')
        state = link.power_state(unit)
        for source, destination, protocol, payload in link.notifications(0):
            notice = power_notification(source, protocol, payload)
            if notice is None:
                continue
            subject, phase = notice
            if boot and subject in (0, 1) and phase == POWER_STARTED:
                boot_subject = subject
                boot_complete = False
            if boot and subject == boot_subject:
                if observe_notice is not None:
                    observe_notice(unit, destination, payload)
                if phase == POWER_FAILED:
                    raise ValueError(f'DevKit boot failed with CP status {payload[6]:#04x}')
                if phase == POWER_COMPLETE:
                    boot_complete = True
            elif target == WAIT_STATES['off'] and subject == 0x80 and phase == POWER_FAILED:
                raise PowerOffFailed(f'DevKit shutdown failed with CP status {payload[6]:#04x}')
        if state == target and (not boot or boot_complete):
            return state
        interval = max(0, min(.25, deadline - time.monotonic()))
        if cancelled is None:
            time.sleep(interval)
        elif cancelled.wait(interval):
            raise InterruptedError('DevKit power wait cancelled')
    expected = 'startup completion' if boot else POWER_STATE[target]
    raise PowerTransitionTimeout(f'DevKit power command {power_name(mode)} timed out waiting for {expected}')


def execute_power(link, unit, operation, timeout, *, request_id=None, observe_request=None, observe_notice=None,
                  observe_acknowledged=None, cancelled=None, sdk_off=False, observe_forced_off=None):
    if request_id is not None and (operation != 'reboot' or not 0 <= request_id < 1 << 32):
        raise ValueError('An asynchronous request needs reboot and an unsigned 32-bit request ID')
    state = link.power_state(unit)
    before = state
    if operation == 'state':
        modes = []
    elif operation in LOCK_SCREEN_OPERATIONS:
        modes = [value for step, value in lock_screen_steps(operation, state) if step == 'power']
    else:
        mode = POWER_CODES[operation]
        if (operation == 'reboot' and state in (WAIT_STATES['off'], WAIT_STATES['standby'])
                or operation == 'cycle' and state == WAIT_STATES['off']):
            mode = POWER_CODES['on']
        if operation == 'off' and state == WAIT_STATES['standby']:
            # A suspended VitaOS refuses a new graceful shutdown request.
            modes = [POWER_CODES['on'], mode] if sdk_off else [POWER_CODES['force-off']]
        else:
            unchanged = operation in ('on', 'on-key', 'off', 'standby') and state == POWER_FINAL_STATE[mode]
            modes = [] if unchanged else [mode]
    deadline = time.monotonic() + timeout
    for mode in modes:
        for _ in link.notifications(0):
            pass
        if cancelled is not None and cancelled.is_set():
            raise InterruptedError('DevKit power command cancelled')
        if request_id is not None:
            link.power_control(mode, unit, request_tag=request_id)
            return dict(unit=unit, operation=operation, request_id=request_id,
                        command=power_name(mode), acknowledged=True, transition_pending=True,
                        initial_state=POWER_STATE.get(before, f'{before:#x}'))
        tagged = observe_request is not None or observe_acknowledged is not None or observe_forced_off is not None
        tag = link.tag if tagged else None
        link.power_control(mode, unit)
        if observe_acknowledged is not None:
            observe_acknowledged(mode, tag)
        options = {} if observe_notice is None else dict(observe_notice=observe_notice)
        if cancelled is not None:
            options['cancelled'] = cancelled
        try:
            state = wait_power_transition(link, unit, mode, deadline, **options)
        except (PowerOffFailed, PowerTransitionTimeout) as failure:
            if not sdk_off or mode != POWER_CODES['off']:
                raise
            # SDK shutdown permits this fallback only after receiving the
            # graceful request's acknowledgement. Refusals propagate above.
            if observe_forced_off is not None:
                reason = 'graceful_off_failed' if isinstance(failure, PowerOffFailed) else 'graceful_off_timeout'
                observe_forced_off(tag, reason)
            modes.append(POWER_CODES['syscon-off'])
            deadline = time.monotonic() + timeout
            continue
        if observe_request is not None:
            observe_request(mode, tag)
    return dict(unit=unit, operation=operation, commands=[power_name(mode) for mode in modes],
                initial_state=POWER_STATE.get(before, f'{before:#x}'), state=POWER_STATE.get(state, f'{state:#x}'))


class ActivationReplyUnconfirmed(ValueError):
    """The CP may still need the staged file."""


def activation_input(file):
    file = file.resolve(strict=True)
    if not file.is_file() or file.stat().st_size == 0:
        raise ValueError('Expected a nonempty activation file')
    return file


def activation_cp_link(cp_socket, timeout):
    unit = cp_control_request(cp_socket, timeout, action='busy')['unit']
    return CpControlLink(cp_socket, f'activation-{os.getpid()}', max(timeout, ACTIVATION_TIMEOUT + 10), unit=unit)


@contextmanager
def staged_activation(file, root=None):
    stage = Path(tempfile.mkdtemp(prefix='psp2-activation-', dir=root))
    staged_file = stage / 'activation.afv'
    retain = False
    try:
        shutil.copyfile(file, staged_file)
        yield staged_file
    except ActivationReplyUnconfirmed:
        retain = True
        raise
    finally:
        if not retain:
            shutil.rmtree(stage)


def apply_staged_activation(staged_file, root, request):
    path = 'host0:/' + staged_file.relative_to(root).as_posix()
    data = activation_file_payload(path)
    try:
        reply = request(data)
        if len(reply) != 2 * WORD.size:
            raise ValueError('Invalid activation completion reply')
    except (OSError, ValueError, KeyboardInterrupt) as error:
        raise ActivationReplyUnconfirmed(
            f'No confirmed activation reply. The staged file remains at {staged_file}: {error}') from error
    result(reply, 'Apply DevKit activation file')
    return WORD.unpack_from(reply, WORD.size)[0]


def restart_after_activation(network, unit, identity, timeout):
    restart = []
    try:
        if network.hardware_id(unit) != identity:
            raise ValueError('The selected DevKit changed before activation restart')
        if network.power_state(unit) == WAIT_STATES['standby']:
            restart.append(execute_power(network, unit, 'on', timeout))
        try:
            shutdown = execute_power(network, unit, 'off', timeout)
        except (PowerOffFailed, PowerTransitionTimeout) as error:
            # Stock uses mode 0x8001 only when graceful shutdown failed
            # after the native request. A refused request is a separate path.
            if network.hardware_id(unit) != identity:
                raise ValueError('The selected DevKit changed during activation shutdown') from error
            mode = 'off' if network.power_state(unit) == WAIT_STATES['off'] else 'syscon-off'
            shutdown = execute_power(network, unit, mode, timeout)
            shutdown['graceful_shutdown_error'] = str(error)
        if network.hardware_id(unit) != identity:
            raise ValueError('The DevKit unit changed during activation restart')
        startup = execute_power(network, unit, 'on', timeout)
    except (OSError, ValueError) as error:
        raise ValueError(f'The target accepted activation, but restart failed: {error}') from error
    return [*restart, shutdown, startup]


def activate_file(file, control_socket, cp_socket, timeout, restart_timeout, *,
                  expected_hardware_id=None, progress=lambda _: None):
    """Apply a supplied activation file through the owned DevKit's CP queue."""
    file = activation_input(file)
    sessions = target_sessions((control_socket,), timeout, details=True)
    owned = [(identity, session) for identity, rows in sessions.items() for session in rows]
    if len(owned) != 1:
        raise ValueError('Expected one active network DevKit session serving host0:')
    identity, session = owned[0]
    if expected_hardware_id is not None and identity != expected_hardware_id:
        raise ValueError('The debug host no longer belongs to the default DevKit')
    if not {'host', 'port', 'unit', 'file_serving_root'} <= session.keys():
        raise ValueError('The owned DevKit session is missing its endpoint or host0 directory')
    root = Path(session['file_serving_root']).resolve(strict=True)
    unit = session['unit']
    cp = activation_cp_link(cp_socket, timeout)

    with NetworkLink(session['host'], session['port'], timeout) as network:
        if network.hardware_id(unit) != identity or cp.hardware_id(cp.unit) != identity:
            raise ValueError('The debug host and local CP queue must belong to the same DevKit')
        progress(0)
        if network.power_state(unit) != WAIT_STATES['on']:
            raise ValueError('The owned DevKit must be on and ready to read host0:')
        progress(50)
        with staged_activation(file, root) as staged_file:
            expiration = apply_staged_activation(staged_file, root, lambda data: cp.tsmp(4, 4, cp.unit, data=data))
        restart = restart_after_activation(network, unit, identity, restart_timeout)
    progress(100)
    return dict(hardware_id=identity, unit=unit, expiration=expiration, restart=restart)


def network_emulation_command(args):
    parameters = None
    write = args.action == 'network-emulation-set'
    if write:
        if args.parameters is not None:
            with args.parameters.open('rb') as stream:
                parameters = stream.read(EMULATION_SIZE + 1)
            if len(parameters) != EMULATION_SIZE:
                raise ValueError(f'Expected exactly {EMULATION_SIZE} native network emulation parameter bytes')
        elif args.sdk_profile is not None:
            parameters = read_sdk_emulation(args.sdk_profile)

    with ExitStack() as session:
        if not args.socket:
            link = session.enter_context(NetworkLink(args.endpoint, args.port, args.timeout))
            link.connect(args.unit)
            diagnostics = link.open_network_diagnostics()
            report = dict(host=args.endpoint, unit=link.unit)
        else:
            from deci4p_client import Pipe

            pipe = session.enter_context(Pipe(Path(args.endpoint), DBGP, args.timeout))
            diagnostics = NetworkDiagnostics.for_pipe(pipe)
            report = dict(socket=args.endpoint)
        if write:
            diagnostics.set_emulation(args.interface, parameters, preset=args.preset)
            report.update(interface=args.interface, option=args.preset or 0, acknowledged=True)
        else:
            parameters = diagnostics.emulation_parameters(args.interface, args.option)
            if args.save_parameters is not None:
                with args.save_parameters.open('xb') as stream:
                    stream.write(parameters)
            if args.save_profile is not None:
                with args.save_profile.open('x', encoding='utf-8') as stream:
                    stream.write(sdk_emulation_yaml(parameters))
            report['emulation'] = emulation_report(args.interface, parameters)
    return report


def add_monitor_source_arguments(parser):
    parser.add_argument('--event-viewer-filter-events', nargs=2, metavar=('STATE', 'TARGET_ID'),
                         help='observe new local Event Viewer filter revisions for one owned socket')
    parser.add_argument('--event-viewer-schema-events', nargs=2, metavar=('JSONL', 'TARGET_ID'),
                         help='replay and follow successful queries in a recorder --schema-events file')
    parser.add_argument('--event-viewer-query-errors', nargs=2, metavar=('JSONL', 'TARGET_ID'),
                         help='replay and follow requester schema failures in a recorder --query-errors file')
    parser.add_argument('--event-viewer-callbacks', nargs=2, metavar=('JSONL', 'TARGET_ID'),
                         help='follow ordered CP definitions and refusals in a recorder --schema-callbacks file')
    parser.add_argument('--sdk-event-viewer-query-errors', nargs=2, metavar=('IPC_FILE', 'SDK_TARGET_ID'),
                         help='replay and follow native query errors from a saved SDK host IPC stream')
    parser.add_argument('--sdk-event-viewer-callbacks', nargs=2, metavar=('IPC_FILE', 'SDK_TARGET_ID'),
                         help='replay and follow events, schemas and query errors from a saved SDK host IPC stream')
    parser.add_argument('--relay-presence-events', type=Path, metavar='JSONL',
                         help='follow new USB presence records from one local relay --events journal')
    parser.add_argument('--relay-session-events', type=Path, metavar='JSONL',
                         help='follow new unit selections, releases and client connections in a relay --events journal')
    parser.add_argument('--server-progress-events', type=Path, metavar='JSONL',
                         help='replay and follow saved find or discover --progress records')
    parser.add_argument('--power-events', type=Path, metavar='JSONL',
                        help='replay and follow forced-off attempts recorded by a managed shutdown')
    parser.add_argument('--loading-progress-events', nargs=2, metavar=('LIVE_JSONL', 'LOADING_ID'),
                         help='replay and follow one launch from a launcher --sdk-loading-live file')
    parser.add_argument('--connection-callbacks', action='store_true',
                        help='emit separate target connection callbacks and observe transport loss')


def monitor_sources(args, resources):
    def journal(path, label):
        path = Path(path)
        if not path.is_file():
            raise ValueError(f'Invalid {label} source: expected an existing journal file')
        try:
            return resources.enter_context(path.open('rb'))
        except OSError as error:
            raise ValueError(f'Invalid {label} source: {error}') from error

    def capture_id(value, label):
        try:
            identifier = int(value, 0)
            if 0 <= identifier <= 0xffffffff:
                return identifier
        except ValueError:
            pass
        raise ValueError(f'Invalid {label} source: expected a 32-bit Event Viewer target ID')

    options = {}
    for option, path, label in (
        ('relay_presence', args.relay_presence_events, 'relay presence'),
        ('relay_session', args.relay_session_events, 'relay session'),
        ('server_progress_log', args.server_progress_events, 'server progress'),
        ('power_events', args.power_events, 'power fallback'),
    ):
        if path is not None:
            log = journal(path, label)
            if option in ('relay_presence', 'relay_session'):
                log.seek(0, os.SEEK_END)
            options[option] = log
    if args.loading_progress_events is not None:
        path, identifier = args.loading_progress_events
        if len(identifier) != 16 or any(char not in '0123456789abcdef' for char in identifier):
            raise ValueError('Invalid Loading progress source: expected the 16-digit hexadecimal loading_id')
        options['loading_events'] = journal(path, 'Loading progress'), identifier
    for option, operand, label in (
        ('schema_events', args.event_viewer_schema_events, 'recorder schema'),
        ('query_error_events', args.event_viewer_query_errors, 'recorder query error'),
        ('callback_events', args.event_viewer_callbacks, 'recorder schema callback'),
        ('sdk_query_errors', args.sdk_event_viewer_query_errors, 'saved host query error'),
        ('sdk_callbacks', args.sdk_event_viewer_callbacks, 'saved host callback'),
    ):
        if operand is not None:
            path, selector = operand
            target_id = capture_id(selector, label)
            options[option] = journal(path, label), target_id
    if args.event_viewer_filter_events is not None:
        from event_filters import FilterState

        path, selector = args.event_viewer_filter_events
        target_id = capture_id(selector, 'Event Viewer filter')
        try:
            filters = resources.enter_context(closing(FilterState(path, read_only=True)))
        except sqlite3.Error as error:
            raise ValueError(f'Invalid Event Viewer filter state: {error}') from error
        options['filter_events'] = filters, target_id
    if args.connection_callbacks:
        options['connection_callbacks'] = True
    return options


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=PORT)
    parser.add_argument('--timeout', type=float, default=5.0)
    parser.add_argument('--registry', type=Path, help='DevKit registry file in place of the user config registry')
    parser.add_argument('--cp-client', type=validate_client, metavar='ID',
                        help='queue a CP command under this client ID using a local control socket as HOST')
    actions = parser.add_subparsers(dest='action', required=True)
    probe = actions.add_parser('discover', help='find hosts with native UDP discovery')
    probe.add_argument('addresses', nargs='*')
    probe.add_argument('--range', nargs=2, metavar=('START', 'END'), help='only report hosts in this IPv4 range')
    probe.add_argument('--subnet', metavar='MASK', help='derive directed broadcast destinations for --range')
    probe.add_argument('--rule', nargs=3, action='append', metavar=('START', 'END', 'MASK'),
                       help='repeat SDK find rules (mask zero probes unicast addresses)')
    probe.add_argument('--inventory', action='store_true', help='include the DevKit units and CP identity for each host')
    probe.add_argument('--progress', action='store_true', help='emit inventory progress as JSON lines on stderr')
    probe.add_argument('--control', type=Path, metavar='SOCKET', help='accept cancellation on a private Unix socket')
    actions.add_parser('discover-cancel', help='cancel an active discovery on its control socket').add_argument(
        'socket', type=Path)
    find = actions.add_parser('find', help='inventory DevKits on the specified hosts or the local network')
    find.add_argument('hosts', nargs='*', help='connect directly to these Target Manager hosts')
    find.add_argument('--include-registered', action='store_true',
                      help='query registered endpoints before broadcast and merge duplicate hardware IDs')
    find.add_argument('--connections', action='store_true', help='query ConnectionInfo from each unit')
    find.add_argument('--sdk-table', action='store_true', help='include ConnectionInfo and print the SDK table')
    find.add_argument('--progress', action='store_true', help='emit legacy discovery progress as JSON Lines')
    units = actions.add_parser('units', help='list DevKit units on an SDK TCP host')
    units.add_argument('host')
    routes = actions.add_parser('routes', help='temporarily connect to a unit and list its routes')
    routes.add_argument('host')
    routes.add_argument('--unit', type=lambda value: int(value, 0))
    protocol_info = actions.add_parser('protocol-info', help='read a native route and its registration details')
    protocol_info.add_argument('host')
    protocol_info.add_argument('protocol', type=lambda value: int(value, 0))
    protocol_info.add_argument('--unit', type=lambda value: int(value, 0))
    protocol_register = actions.add_parser('protocol-register', help='register and observe one DevKit protocol')
    protocol_register.add_argument('host')
    protocol_register.add_argument('protocol', type=lambda value: int(value, 0))
    protocol_register.add_argument('--unit', type=lambda value: int(value, 0))
    protocol_register.add_argument('--seconds', type=float, help='stop after this interval instead of a keypress')
    properties = actions.add_parser('properties', help='read named CP properties without claiming the unit')
    properties.add_argument('host')
    properties.add_argument('names', nargs='+')
    properties.add_argument('--unit', type=lambda value: int(value, 0))
    properties.add_argument('--runtime', action='store_true', help='query properties of the running target')
    usb_info = actions.add_parser('usb-info', help='read CP and direct USB link information')
    usb_info.add_argument('host')
    usb_info.add_argument('--unit', type=lambda value: int(value, 0))
    info = actions.add_parser('info', help='report DevKit identity, software, expiry, CP and USB information')
    info.add_argument('host', nargs='?')
    info.add_argument('--registered', nargs='*', metavar='TARGET',
                      help='inspect saved targets by name or hardware pattern, or the default if omitted')
    info.add_argument('--unit', type=lambda value: int(value, 0))
    info.add_argument('--connections', action='store_true', help='also open a temporary observer to read protocol owners')
    info.add_argument('--sdk-text', action='store_true', help='print portable report fields with stock SDK labels')
    info.add_argument('--control', type=Path, action='append', default=[], metavar='SOCKET',
                      help='include file-serving and console settings from a matching registered host')
    power = actions.add_parser('power', help='query or change the DevKit power state through the CP')
    power.add_argument('host')
    power.add_argument('operation', choices=('state', *POWER_CODES, *LOCK_SCREEN_OPERATIONS))
    power.add_argument('--unit', type=lambda value: int(value, 0))
    power.add_argument('--transition-timeout', type=float, default=POWER_TRANSITION_TIMEOUT, metavar='SECONDS')
    power.add_argument('--async-request', type=lambda value: int(value, 0), metavar='ID',
                       help='acknowledge a reboot without waiting for completion')
    setting = actions.add_parser('setting', help='read one named setting from the CP')
    setting.add_argument('host')
    setting.add_argument('name')
    setting.add_argument('--unit', type=lambda value: int(value, 0))
    setting.add_argument('--at-boot', action='store_true', help='read the value recorded at system start')
    set_setting = actions.add_parser('set-setting', help='submit one typed target setting write to the CP')
    set_setting.add_argument('host')
    set_setting.add_argument('name')
    set_setting.add_argument('--unit', type=lambda value: int(value, 0))
    typed = set_setting.add_mutually_exclusive_group(required=True)
    typed.add_argument('--int', dest='typed_value', type=lambda value: (0, int(value, 0)), metavar='VALUE')
    typed.add_argument('--string', dest='typed_value', type=lambda value: (2, value), metavar='VALUE')
    typed.add_argument('--binary', dest='typed_value', type=lambda value: (1, bytes.fromhex(value)), metavar='HEX')
    settings = actions.add_parser('settings', help='list the target settings cached by the CP')
    settings.add_argument('host')
    settings.add_argument('--unit', type=lambda value: int(value, 0))
    settings.add_argument('--at-boot', action='store_true', help='read values recorded at system start')
    sync = actions.add_parser('settings-resync', help='request the SDK settings cache refresh at next boot')
    sync.add_argument('host')
    sync.add_argument('--unit', type=lambda value: int(value, 0))
    changes = actions.add_parser('settings-events', help='read native setting change notifications from the CP')
    source = changes.add_mutually_exclusive_group()
    source.add_argument('--cp-stream', type=Path, help='decode a saved raw CP DECI4p stream')
    source.add_argument('--host', help='receive notifications through a shared TCP relay')
    changes.add_argument('--unit', type=lambda value: int(value, 0))
    changes.add_argument('--seconds', type=float, help='listen for this long on the CP USB link or TCP relay')
    changes.add_argument('--name', action='append', default=[], help='include only this setting key')
    watch_target = actions.add_parser('target-events', help='stream native target settings, power and system events')
    watch_target.add_argument('host')
    watch_target.add_argument('--unit', type=lambda value: int(value, 0))
    watch_target.add_argument('--seconds', type=float, required=True)
    watch_target.add_argument('--connection-callbacks', action='store_true',
                              help='emit a target disconnect callback on transport loss or revocation')
    monitor = actions.add_parser('monitor', help='monitor registered DevKit notices and optional owned debug sessions')
    monitor.add_argument('socket', type=Path, nargs='*', help='control sockets from registered network sessions')
    monitor.add_argument('--target', action='append', metavar='NAME_OR_ID',
                         help='subscribe to a registered DevKit without an owner socket. Repeat for several targets')
    monitor.add_argument('--seconds', type=float, help='stop after this interval instead of a terminal key')
    monitor.add_argument('--event-viewer', action='store_true', help='include native Event Viewer notices from CP')
    add_monitor_source_arguments(monitor)
    monitor.add_argument('--registry-events', action='store_true', help='include new local target registry notices')
    monitor.add_argument('--follow-registered', action='store_true',
                         help='observe target additions, including passive targets when using registered targets')
    layout = actions.add_parser('settings-layout', help='save the CP settings layout XML')
    layout.add_argument('host')
    layout.add_argument('output', type=Path)
    layout.add_argument('--unit', type=lambda value: int(value, 0))
    cp_status = actions.add_parser('cp-status', help='show the state and result of a managed CP command')
    cp_status.add_argument('socket', type=Path)
    cp_status.add_argument('id')
    cp_status.add_argument('--frames', action='store_true', help='include hexadecimal DECI4p response frames')
    actions.add_parser('cp-commands', help='list active, queued and recent CP commands').add_argument('socket', type=Path)
    actions.add_parser('cp-busy', help='check whether the selected relay unit has managed CP work').add_argument(
        'socket', type=Path)
    actions.add_parser('cp-cancel-current', help='interrupt the active managed CP wait').add_argument('socket', type=Path)
    cp_cancel = actions.add_parser('cp-cancel-client', help='interrupt and remove managed CP work for a client')
    cp_cancel.add_argument('socket', type=Path)
    cp_cancel.add_argument('client', type=validate_client)
    locks = actions.add_parser('process-lock', help='open a relay process-lock session (JSONL on stdin and stdout)')
    locks.add_argument('socket', type=Path, help='the relay --cp-control socket')
    locks.add_argument('name', help='name other clients see in lock notifications')
    uses = actions.add_parser('protocol-use', help='advertise protocol use to other relay clients (JSONL)')
    uses.add_argument('socket', type=Path, help='the relay --cp-control socket')
    uses.add_argument('name', help='identify this local session')
    packet_log = actions.add_parser('pcap', help='start or stop stock-compatible SDK packet logging')
    packet_log.add_argument('socket', type=Path)
    packet_log.add_argument('file', type=Path, nargs='?', help='new capture file, omit to stop logging')
    packet_log.add_argument('alternate', type=Path, nargs='?', help='second capture file for rotation')
    packet_log.add_argument('mib', type=int, nargs='?', help='rotate between files after this many MiB')
    net_log = actions.add_parser('netlog', help='capture SDK network packets until a key is pressed')
    net_log.add_argument('socket', type=Path, help='the relay --cp-control socket')
    net_log.add_argument('file', type=Path)
    get_logging = actions.add_parser('get-logging-level', help='read the relay logging level')
    get_logging.add_argument('socket', type=Path)
    set_logging = actions.add_parser('set-logging-level', help='set the relay logging level')
    set_logging.add_argument('socket', type=Path)
    set_logging.add_argument('level', type=log_level, help='0 through 6, or the SDK level name')
    host_exec_get = actions.add_parser('host-exec-enabled',
                                       help='read whether target-originated host process execution is enabled')
    host_exec_get.add_argument('--socket', type=Path, help='query the running relay --cp-control socket')
    host_exec_set = actions.add_parser('enable-host-exec',
                                       help='enable or disable target-originated host process execution')
    host_exec_set.add_argument('state', type=host_exec_flag, metavar='{enable|disable}')
    host_exec_set.add_argument('--socket', type=Path, help='update the running relay --cp-control socket')
    host_exec = actions.add_parser('host-exec',
                                   help='read or set target-originated host process execution')
    host_exec.add_argument('state', nargs='?', type=host_exec_flag, metavar='{enable|disable}')
    host_exec.add_argument('--socket', type=Path, help='query or update the running relay --cp-control socket')
    software = actions.add_parser('software-info', help='read the native software information collection')
    software.add_argument('host')
    software.add_argument('names', nargs='*', help='read the complete collection when no names are given')
    software.add_argument('--unit', type=lambda value: int(value, 0))
    software.add_argument('--versions', action='store_true', help='also show decoded SDK, SysCon and revision fields')
    activation = actions.add_parser('activation-key', help='read and format the DevKit activation key')
    activation.add_argument('host')
    activation.add_argument('--unit', type=lambda value: int(value, 0))
    activate = actions.add_parser('activate-file', help='apply a signed DevKit activation file and restart')
    activate.add_argument('file', type=Path, help='activation file supplied by the SDK service')
    activation_owner = activate.add_mutually_exclusive_group(required=True)
    activation_owner.add_argument('--control', type=Path, help='active network debug host control socket')
    activation_owner.add_argument('--host', help='SDK TCP or relay host for standalone activation')
    activate.add_argument('--unit', type=lambda value: int(value, 0), help='select a unit on --host')
    activate.add_argument('--cp-control', type=Path, required=True, help='local CP queue socket of the same DevKit')
    activate.add_argument('--restart-timeout', type=float, default=120.0, help='seconds for each power transition')
    network = actions.add_parser('network-info', help='read the target network stack, DNS and interfaces')
    network.add_argument('host')
    network.add_argument('--unit', type=lambda value: int(value, 0))
    network.add_argument('--interface', action='append', choices=INTERFACES, default=[])
    psockets = actions.add_parser('psockets', help='read one DevKit process\'s native socket table')
    psockets.add_argument('host')
    psockets.add_argument('process', type=pid_or_name, metavar='PID_OR_NAME')
    psockets.add_argument('--unit', type=lambda value: int(value, 0))
    emulation = actions.add_parser('network-emulation', help='read target network emulation parameters')
    write_emulation = actions.add_parser('network-emulation-set', help='apply target network emulation parameters')
    for command in (emulation, write_emulation):
        command.add_argument('endpoint', metavar='HOST_OR_SOCKET',
                             help='SDK TCP host, or the path of an existing control socket with --socket')
        command.add_argument('interface', choices=EMULATION_INTERFACES)
        command.add_argument('--socket', action='store_true',
                             help='interpret HOST_OR_SOCKET as the existing debug host control socket')
        command.add_argument('--unit', type=lambda value: int(value, 0), help='select a unit on HOST')
    emulation.add_argument('--option', type=int, choices=range(EMULATION_PRESETS.stop), default=0,
                           help='current parameters (0) or an SDK preset (1–4)')
    emulation.add_argument('--save-parameters', type=Path, metavar='FILE',
                           help='save the exact native 512-byte parameter record')
    emulation.add_argument('--save-profile', type=Path, metavar='FILE',
                           help='save a stock SDK SceNetEmulationParam YAML profile')
    emulation_source = write_emulation.add_mutually_exclusive_group(required=True)
    emulation_source.add_argument('--parameters', type=Path, metavar='FILE',
                                  help='apply a native 512-byte record as custom parameters (option 0)')
    emulation_source.add_argument('--sdk-profile', type=Path, metavar='FILE',
                                  help='apply YAML from the SDK get-network command')
    emulation_source.add_argument('--preset', type=int, choices=EMULATION_PRESETS,
                                  help='apply a built-in SDK preset')
    register = actions.add_parser('register', help='register the DevKits attached to local or specified SDK hosts')
    register.add_argument('targets', nargs='*', metavar='HOST_OR_HARDWARE_ID',
                          help='SDK hosts (defaults to localhost), or hardware IDs with --inventory')
    registration = register.add_mutually_exclusive_group()
    registration.add_argument('--unit', type=lambda value: int(value, 0), help='register only this unit')
    registration.add_argument('--inventory', type=Path, metavar='FILE',
                              help='select TARGET by hardware ID from discover --inventory JSON (or - for stdin)')
    register.add_argument('--name', help='local lookup name for a single DevKit')
    register.add_argument('--make-default', action='store_true')
    targets = actions.add_parser('targets', help='list the locally registered DevKits')
    patterns = targets.add_mutually_exclusive_group()
    patterns.add_argument('--name', metavar='PATTERN', help='match registered names with SDK wildcards')
    patterns.add_argument('--hardware-id', metavar='PATTERN', help='match registered hardware IDs with SDK wildcards')
    targets.add_argument('--connection-state', action='store_true',
                         help='query live protocol ownership for each registered unit')
    targets.add_argument('--sdk-table', action='store_true', help='display the live roster in stock list columns')
    targets.add_argument('--control', type=Path, action='append', default=[], metavar='SOCKET',
                         help='recognize an existing connection owned by one of these control sockets')
    actions.add_parser('first-available', help='select the first registered unit without an exclusive protocol owner')
    first_connected = actions.add_parser('first-connected', help='select the first kit in your active sessions')
    first_connected.add_argument('--control', type=Path, action='append', required=True, metavar='SOCKET')
    force_disconnect = actions.add_parser('force-disconnect', help='disconnect other clients from registered DevKits')
    force_disconnect.add_argument('target', nargs='?',
                                  help='registered name or hardware ID, * for all, or omit for the default')
    default = actions.add_parser('default', help='show or set the default registered DevKit')
    default.add_argument('target', nargs='?', help='registered hardware ID or name')
    cached_name = actions.add_parser('cached-name', help='read or refresh a registered DevKit name cache')
    cached_name.add_argument('target', nargs='?', help='registered hardware ID or name, or omit for the default')
    cached_name.add_argument('--refresh', action='store_true', help='query the selected unit and save its reported name')
    name = actions.add_parser('name', help='change the native nickname of a registered DevKit and update its cache')
    name.add_argument('name')
    name.add_argument('target', nargs='?', help='registered name or hardware ID, defaults to the default DevKit')
    unregister = actions.add_parser('unregister', help='remove DevKits from this host registry')
    unregister.add_argument('targets', nargs='+', metavar='TARGET',
                            help='registered hardware IDs or names, or quote "*" to remove all')
    events = actions.add_parser('events', help='read local registration notifications as JSONL')
    events.add_argument('--after', type=int, default=0, help='only include notifications after this sequence')
    events.add_argument('--seconds', type=float, help='follow changes for this long')
    describe = actions.add_parser('error-description', help='look up numeric Target Manager HRESULTs')
    describe.add_argument('codes', type=lambda value: int(value, 0), nargs='+', metavar='HRESULT')
    describe.add_argument('--language', choices=('english', 'japanese'), default='english',
                          help='choose a local description language when available')
    interface = actions.add_parser('interface-info', help='report local Target Manager interface compatibility')
    interface.add_argument('--expected-revision', type=lambda value: int(value, 0), metavar='NUMBER')
    interface.add_argument('--relay-control', type=Path, metavar='SOCKET',
                           help='also read the running relay metadata from its local control socket')
    args = parser.parse_args()
    if not 0 < args.port < 65536 or not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('Expected a valid port and positive finite timeout')
    if args.cp_client is not None and args.action not in CP_ACTIONS:
        parser.error('--cp-client applies to CP property and settings commands')
    if args.action == 'activate-file':
        if not math.isfinite(args.restart_timeout) or args.restart_timeout <= 0:
            parser.error('--restart-timeout must be positive and finite')
        if args.unit is not None and (not args.host or not 0 <= args.unit <= 0xffffffff):
            parser.error('--unit requires --host and an unsigned 32-bit unit ID')
        if args.host:
            from tm_activation import activate_managed

            report = activate_managed(args.file, args.host, args.port, args.unit, args.cp_control,
                                      args.timeout, args.restart_timeout)
        else:
            report = activate_file(args.file, args.control, args.cp_control, args.timeout, args.restart_timeout)
        print(json.dumps(report, indent=2))
        return
    if args.action == 'interface-info':
        from tm_errors import interface_info

        try:
            report = interface_info(args.expected_revision)
            report.update(component_identity('target-manager-client', __file__))
            if args.relay_control is not None:
                relay = cp_control_request(args.relay_control, args.timeout, action='relay-info')
                if not isinstance(relay, dict):
                    raise ValueError('Invalid relay metadata response')
                report['relay'] = relay
        except (OSError, ValueError) as error:
            parser.error(str(error))
        print(json.dumps(report, indent=2))
        return
    if args.action == 'error-description':
        from tm_errors import error_description

        try:
            descriptions = [error_description(code, language=args.language) for code in args.codes]
        except ValueError as error:
            parser.error(str(error))
        print(json.dumps(descriptions, ensure_ascii=False, indent=2))
        return
    if args.action == 'netlog':
        print(json.dumps(netlog(args.socket, args.timeout, args.file), indent=2))
        return
    if args.action == 'pcap':
        if bool(args.alternate) != (args.mib is not None) or args.mib is not None and args.mib <= 0:
            parser.error('Specify an alternate capture file and a positive size in MiB to rotate')
        if args.alternate is not None and args.file is None:
            parser.error('Specify the first capture file')
        request = dict(action='pcap')
        if args.file is not None:
            request['file'] = str(args.file.resolve())
        if args.alternate is not None:
            request.update(alternate=str(args.alternate.resolve()), rotate_bytes=args.mib * 1024 * 1024)
        print(json.dumps(cp_control_request(args.socket, args.timeout, **request), indent=2))
        return
    if args.action in ('get-logging-level', 'set-logging-level'):
        request = {} if args.action == 'get-logging-level' else dict(level=args.level)
        print(json.dumps(cp_control_request(args.socket, args.timeout, action='logging-level', **request), indent=2))
        return
    if args.action in ('host-exec-enabled', 'enable-host-exec', 'host-exec'):
        desired = None if args.action == 'host-exec-enabled' else args.state
        if args.socket is not None:
            request = {} if desired is None else dict(enabled=desired)
            report = cp_control_request(args.socket, args.timeout, action='host-exec', **request)
        else:
            registry = TargetRegistry(args.registry)
            enabled = registry.host_exec_enabled() if desired is None else registry.set_host_exec_enabled(desired)
            report = dict(enabled=enabled)
        print(json.dumps(report, indent=2))
        return
    if args.action in CP_QUEUE_ACTIONS:
        request = dict(action=args.action[3:])
        if args.action == 'cp-status':
            request.update(id=args.id, frames=args.frames)
        elif args.action == 'cp-cancel-client':
            request['client'] = args.client
        print(json.dumps(cp_control_request(args.socket, args.timeout, **request), indent=2))
        return
    if args.action in ('process-lock', 'protocol-use'):
        from process_locks import lock_console

        lock_console(args.socket, args.name, args.timeout, session_type=args.action)
        return
    if args.action == 'discover-cancel':
        cancel_discovery(args.socket, args.timeout)
        print(json.dumps(dict(cancelled=True)))
        return
    if args.action in ('find', 'discover'):
        progress_registry = TargetRegistry(args.registry) if args.registry is not None else None
        progress_id = secrets.token_hex(8) if progress_registry is not None else None
        observe_progress = args.progress or progress_registry is not None

        def emit_discovery_progress(event, *, terminal_cancel=False):
            nonlocal progress_registry
            if args.progress or terminal_cancel:
                print(json.dumps(event), file=sys.stderr, flush=True)
            if progress_registry is not None:
                try:
                    progress_registry.publish_discovery_progress(
                        dict(event, operation=args.action, operation_id=progress_id))
                except (OSError, ValueError, sqlite3.Error) as error:
                    print(f'Could not publish discovery progress: {error}', file=sys.stderr)
                    progress_registry = None

    if args.action == 'find':
        def server_progress(phase, percent, endpoints=None):
            row = dict(kind='server_progress', task='', request_id=None, phase=phase, percent=percent)
            if endpoints is not None:
                row['endpoints'] = endpoints
            emit_discovery_progress(row)

        connections = args.connections or args.sdk_table
        if args.include_registered:
            inventory = discover_registered_inventory(TargetRegistry(args.registry), args.hosts, args.port,
                                                       args.timeout, connections=connections,
                                                       progress=server_progress if observe_progress else None)
        else:
            probe_progress = partial(server_progress, 'scan') if observe_progress else None
            inventory_progress = partial(server_progress, 'inventory') if observe_progress else None
            hosts = args.hosts or discover(('255.255.255.255',), args.port, args.timeout, masked_rule=True,
                                           progress=probe_progress)
            inventory = discover_inventory(hosts, args.port, args.timeout, inventory_progress,
                                           connections=connections)
        if observe_progress:
            server_progress('complete', 100)
        if args.sdk_table:
            for endpoint in inventory:
                if 'error' in endpoint:
                    print(f"Could not query {endpoint['host']}: {endpoint['error']}", file=sys.stderr)
                elif args.hosts and not endpoint['units']:
                    print(f"[INFO] No DevKits found on {endpoint['host']}!")
            table = inventory_table(inventory)
            if table:
                sys.stdout.write(table)
            elif not args.hosts:
                print('[INFO] No DevKits found!')
        else:
            print(json.dumps(inventory, indent=2))
        return
    if args.action == 'discover':
        if args.progress and not (args.inventory or args.rule):
            parser.error('--progress requires --inventory or --rule')
        bounds, addresses = None, args.addresses or ('255.255.255.255',)
        if args.subnet is not None and args.range is None:
            parser.error('--subnet requires --range')
        if args.rule and (args.addresses or args.range is not None):
            parser.error('--rule cannot be combined with --range or explicit addresses')
        if args.range is not None:
            bounds, broadcasts = discovery_range(*args.range, args.subnet)
            if not args.addresses:
                addresses = broadcasts
        def progress(percent, endpoints):
            if percent < 100:
                emit_discovery_progress(dict(kind='target_find_progress', percent=percent, endpoints=endpoints))

        def scan_progress(percent, *, rule=1, rules=1):
            emit_discovery_progress(dict(kind='target_find_progress', phase='scan',
                                         rule=rule, rules=rules, percent=percent))

        try:
            with discovery_control(args.control) if args.control else nullcontext() as control:
                if args.rule:
                    found = set()
                    for index, rule in enumerate(args.rule):
                        area, destinations, interval = discovery_rule(*rule)

                        report = partial(scan_progress, rule=index + 1, rules=len(args.rule))
                        found.update(discover(destinations, args.port, args.timeout, area, control=control,
                                              probe_interval=interval, masked_rule=not interval,
                                              progress=report if observe_progress else None))
                    result = sorted(found, key=socket.inet_aton)
                else:
                    scan = dict(progress=scan_progress) if observe_progress and not args.inventory else {}
                    result = discover(addresses, args.port, args.timeout, bounds, control=control, **scan)
                if args.inventory:
                    result = discover_inventory(result, args.port, args.timeout,
                                                progress if observe_progress else None, control=control)
                check_discovery_cancel(control)
                if observe_progress:
                    completed = dict(kind='target_find_progress', percent=100, result=0)
                    if args.inventory:
                        completed['endpoints'] = result
                    else:
                        completed['phase'] = 'complete'
                    emit_discovery_progress(completed)
        except DiscoveryCancelled:
            emit_discovery_progress(dict(kind='target_find_cancelled', percent=100, result=TARGET_FIND_CANCELLED),
                                    terminal_cancel=True)
            sys.exit(130)
        print(json.dumps(result, indent=2))
        return
    if args.action == 'settings-events':
        if args.cp_stream is None and (args.seconds is None or not math.isfinite(args.seconds) or args.seconds <= 0):
            parser.error('Specify --cp-stream or a positive finite --seconds')
        if args.cp_stream is not None and args.seconds is not None:
            parser.error('--cp-stream decodes the entire saved stream')

        def emit(notices):
            for notice in notices:
                if not args.name or 'setting' not in notice or notice['setting']['name'] in args.name:
                    print(json.dumps(notice, separators=(',', ':')), flush=True)

        if args.host is not None:
            with NetworkLink(args.host, args.port, args.timeout) as link:
                link.connect_notifications(args.unit, protocols=())
                emit(link.setting_events(args.seconds))
        else:
            emit(capture_cp_settings(args.cp_stream, args.seconds))
        return
    if args.action == 'target-events':
        if not math.isfinite(args.seconds) or args.seconds <= 0:
            parser.error('Expected a positive finite --seconds')
        with NetworkLink(args.host, args.port, args.timeout) as link:
            link.connect_notifications(args.unit, protocols=())
            options = dict(connection_callbacks=True) if args.connection_callbacks else {}
            for event in link.target_events(args.seconds, **options):
                print(json.dumps(event, separators=(',', ':')), flush=True)
        return
    if args.action == 'monitor':
        if args.seconds is not None and (not math.isfinite(args.seconds) or args.seconds <= 0):
            parser.error('Expected a positive finite --seconds')
        with ExitStack() as resources:
            options = {}
            explicit_registry = TargetRegistry(args.registry) if args.registry is not None else None
            if explicit_registry is not None:
                options['name_registry'] = explicit_registry
            if args.target is not None or not args.socket:
                options['passive_selectors'] = args.target or ('',)
            if explicit_registry is not None and args.server_progress_events is None:
                options['progress_registry'] = explicit_registry
            if args.follow_registered:
                if args.event_viewer_filter_events is not None:
                    parser.error('--event-viewer-filter-events needs a fixed owner socket')
                options['follow_registered'] = True
            if args.event_viewer_filter_events is not None and len(args.socket) != 1:
                parser.error('--event-viewer-filter-events needs one owned SOCKET')
            try:
                options.update(monitor_sources(args, resources))
            except ValueError as error:
                parser.error(str(error))
            monitor_target_sessions(args.socket, args.timeout, args.seconds,
                                    lambda event: print(json.dumps(event, separators=(',', ':')), flush=True),
                                    event_viewer=args.event_viewer,
                                    registry=TargetRegistry(args.registry) if args.registry_events or args.follow_registered else None,
                                    **options)
        return
    if args.action == 'register':
        if args.unit is not None and not 0 <= args.unit <= 0xffffffff:
            parser.error('--unit must be a 32-bit unit ID')
        if args.name is not None and not args.name.strip():
            parser.error('--name must be non-empty')
        if args.inventory is not None and not args.targets:
            parser.error('Specify at least one hardware ID with --inventory')
        selectors = list(dict.fromkeys(args.targets)) or ['127.0.0.1']
        if len(selectors) != 1 and (args.unit is not None or args.name is not None or args.make_default):
            parser.error('--unit, --name and --make-default require one host or hardware ID')
        if args.inventory is not None:
            identities = list(dict.fromkeys(selector.lower() for selector in selectors))
            if any(not HARDWARE_ID.fullmatch(identity) for identity in identities):
                parser.error('Specify 32-digit hexadecimal hardware IDs with --inventory')
            source = nullcontext(sys.stdin) if args.inventory == Path('-') else args.inventory.open(encoding='utf-8')
            with source as stream:
                inventory = json.load(stream)
            endpoints = [(*inventory_target(inventory, identity), identity) for identity in identities]
        else:
            endpoints = [(host, args.port, args.unit, None) for host in selectors]
        new = []
        for host, port, unit, hardware_id in endpoints:
            if hardware_id is not None:
                new.append(verify_inventory_registration(host, port, unit, hardware_id, args.timeout,
                                                         name=args.name))
                continue
            with NetworkLink(host, port, args.timeout) as link:
                numbers = link.units() if unit is None else [unit]
                if not numbers:
                    raise ValueError(f'No DevKit units are attached to {host}:{port}')
                if len(numbers) != 1 and (args.name is not None or args.make_default):
                    raise ValueError('Specify --unit to name one DevKit or make it the default')
                units = [(number, link.hardware_id(number)) for number in numbers]
                new.extend(dict(hardware_id=identity, name=args.name, host=link.host, port=link.port, unit=number)
                           for number, identity in units)
        print(json.dumps(TargetRegistry(args.registry).register(new, make_default=args.make_default), indent=2))
        return
    if args.action in ('cached-name', 'name'):
        registry = TargetRegistry(args.registry)
        target = registry.get(args.target)
        identity = target['hardware_id']
        setting_name, notices = None, None
        rename = args.action == 'name'
        if rename or args.refresh:
            with NetworkLink(target['host'], target['port'], args.timeout) as link:
                unit = link.registered_unit(identity, target['unit'])
                setting_name, notices = target_nickname(link, unit, args.name if rename else None)
        cached = registry.cached_name(identity, name=setting_name)
        response = dict(hardware_id=identity, cached_name=cached)
        if rename:
            response.update(unit=unit, notifications=notices)
        print(json.dumps(response, ensure_ascii=False, indent=2))
        return
    if args.action == 'force-disconnect':
        registry = TargetRegistry(args.registry)
        targets = registry.targets() if args.target == '*' else [registry.get(args.target)]
        if not targets:
            raise ValueError('No DevKits are registered')
        results = []
        for target in targets:
            row = dict(name=target['name'], hardware_id=target['hardware_id'], success=False)
            try:
                row['unit'] = force_disconnect_registered(target, args.timeout)
                row['success'] = True
            except (OSError, ValueError) as error:
                row['error'] = str(error)
            results.append(row)
        print(json.dumps(results, indent=2))
        return int(any(not row['success'] for row in results))
    if args.action == 'info':
        if args.registered is None and args.host is None:
            parser.error('Specify HOST or --registered [TARGET ...] for info')
        if args.registered is not None:
            if args.host is not None or args.unit is not None or args.cp_client is not None:
                parser.error('--registered selects the host and unit from the registry')
            targets, invalid = select_target_list(TargetRegistry(args.registry).targets(), args.registered)
            for selector in invalid:
                print(f'Invalid target: {selector}', file=sys.stderr)
            if not targets:
                print('[INFO] No DevKits found', file=sys.stderr)
                return 1
            sessions = target_sessions(args.control, args.timeout, details=True)
            reports = [attach_target_sessions(registered_target_info(target, args.timeout), sessions)
                       for target in targets]
            if args.sdk_text:
                sys.stdout.write(''.join(map(sdk_target_text, reports)))
            else:
                print(json.dumps(reports, indent=2))
            return int(all('query_error' in row for row in reports))
    if args.action in ('targets', 'first-available', 'first-connected', 'default', 'unregister', 'events'):
        registry = TargetRegistry(args.registry)
        if args.action == 'events':
            if not 0 <= args.after <= 0x7fffffffffffffff:
                parser.error('--after must be a non-negative registry sequence')
            if args.seconds is not None and (not math.isfinite(args.seconds) or args.seconds <= 0):
                parser.error('--seconds must be positive and finite')
            stop = time.monotonic() + args.seconds if args.seconds is not None else None
            after = args.after
            while True:
                for row in registry.events(after):
                    print(json.dumps(row, separators=(',', ':')), flush=True)
                    after = row['sequence']
                if stop is None or (remaining := stop - time.monotonic()) <= 0:
                    return
                time.sleep(min(.1, remaining))
        if args.action == 'targets':
            output = registry.targets(name_pattern=args.name, hardware_id_pattern=args.hardware_id)
            if args.sdk_table:
                rows = [registered_target_info(target, args.timeout, summary=True) for target in output]
                sys.stdout.write(roster_table(rows))
                return
            if args.connection_state or args.control:
                sessions = target_sessions(args.control, args.timeout)
                output = [registered_target_state(target, args.timeout, sessions) for target in output]
        elif args.action == 'first-connected':
            sessions = target_sessions(args.control, args.timeout)
            output = next((registered_target_state(target, args.timeout, sessions) for target in registry.targets()
                           if target['hardware_id'] in sessions), None)
        elif args.action == 'first-available':
            states = (registered_target_state(target, args.timeout) for target in registry.targets())
            output = next((state for state in states
                           if state.get('connection_state_code') == CONNECTION_AVAILABLE), None)
        elif args.action == 'default':
            output = registry.default(args.target)
        else:
            removed = registry.unregister_many(args.targets)
            output = removed[0] if len(args.targets) == 1 and args.targets[0] not in ('*', '@') else removed
        print(json.dumps(output, indent=2))
        return
    if args.action == 'power' and (not math.isfinite(args.transition_timeout) or args.transition_timeout <= 0):
        parser.error('--transition-timeout must be positive and finite')
    if args.action in ('protocol-info', 'protocol-register') and not 0 <= args.protocol <= 0xffffffff:
        parser.error('Protocol must be an unsigned 32-bit integer')
    if args.action == 'protocol-register' and args.seconds is not None:
        if not math.isfinite(args.seconds) or args.seconds <= 0:
            parser.error('--seconds must be positive and finite')
    if args.action in ('network-emulation', 'network-emulation-set'):
        if args.socket and args.unit is not None:
            parser.error('--unit requires HOST for network emulation')
        print(json.dumps(network_emulation_command(args), indent=2))
        return
    connection = (NetworkLink(args.host, args.port, args.timeout) if args.cp_client is None
                  else nullcontext(CpControlLink(args.host, args.cp_client, args.timeout)))
    with connection as link:
        if args.action == 'units':
            pairs = dict(host=args.host, hello_words=link.hello, network_manager_version=link.network_manager_version(),
                         units=link.units())
        elif args.action == 'routes':
            link.connect(args.unit)
            pairs = dict(host=args.host, unit=link.unit, routes=link.routes)
        elif args.action == 'protocol-info':
            link.connect(args.unit)
            pairs = dict(host=args.host, unit=link.unit, **link.protocol_info(args.protocol))
        elif args.action == 'protocol-register':
            link.connect(args.unit)
            watch_protocol(link, args.protocol, args.seconds,
                           lambda event: print(json.dumps(event), flush=True))
            return
        elif args.action == 'usb-info':
            unit = link.choose_unit(args.unit)
            pairs = dict(host=args.host, unit=unit, usb=link.usb_info(unit))
        elif args.action == 'info':
            pairs = target_info(link, link.choose_unit(args.unit), connections=args.connections or args.sdk_text)
            if args.control:
                attach_target_sessions(pairs, target_sessions(args.control, args.timeout, details=True))
        elif args.action == 'power':
            unit = link.choose_unit(args.unit)
            pairs = execute_power(link, unit, args.operation, args.transition_timeout, request_id=args.async_request)
        elif args.action == 'activation-key':
            unit = link.choose_unit(args.unit)
            key = link.activation_key(unit)
            pairs = dict(host=args.host, unit=unit, activation_key_hex=key.hex(),
                         formatted_activation_key=format_activation_key(key))
        elif args.action == 'setting':
            unit = link.choose_unit(args.unit)
            pairs = dict(host=args.host, unit=unit, setting=link.setting(args.name, args.at_boot, unit))
        elif args.action in ('set-setting', 'settings-resync'):
            unit = link.choose_unit(args.unit)
            if args.action == 'settings-resync':
                name, kind, value = SETTING_RESYNC_KEY, 0, 128
            else:
                name = args.name
                kind, value = args.typed_value
            notices = link.set_setting(name, kind, value, unit)
            pairs = dict(host=args.host, unit=unit, name=name, type=kind, acknowledged=True, notifications=notices)
        elif args.action == 'settings':
            unit = link.choose_unit(args.unit)
            pairs = dict(host=args.host, unit=unit, settings=link.settings(args.at_boot, unit))
        elif args.action == 'settings-layout':
            layout = link.settings_layout(args.unit)
            with args.output.open('xb') as stream:
                stream.write(layout)
            return
        elif args.action in ('network-info', 'psockets'):
            link.connect(args.unit)
            diagnostics = link.open_network_diagnostics()
            pairs = dict(host=args.host, unit=link.unit)
            if args.action == 'network-info':
                pairs.update(system=diagnostics.system(), resolver=diagnostics.resolver(),
                             interfaces={name: diagnostics.interface(name) for name in args.interface})
            else:
                pid = socket_pid(args.process, lambda: parse_processes(diagnostics.query(0, group=PROCESS)))
                pairs.update(pid=pid, sockets=diagnostics.sockets(pid))
        else:
            unit = link.choose_unit(args.unit)
            software = args.action == 'software-info'
            entries, tail = link.properties(args.names, software or args.runtime, unit)
            pairs = dict(host=args.host, unit=unit)
            pairs['software_info' if software else 'properties'] = entries
            if software and args.versions:
                pairs['versions'] = software_versions(entries)
            if tail:
                pairs['property_footer_hex'] = tail.hex()
        if args.action == 'info' and args.sdk_text:
            sys.stdout.write(sdk_target_text(pairs))
        else:
            print(json.dumps(pairs, indent=2))


if __name__ == '__main__':
    from host_compat import configure_utf8_stdio
    configure_utf8_stdio()
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (LinkLost, OSError, ValueError, sqlite3.Error, struct.error) as error:
        sys.exit(f'tm_network: {error}')
