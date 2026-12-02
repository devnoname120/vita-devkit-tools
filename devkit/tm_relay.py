#!/usr/bin/env python3
"""Serve USB DevKits over the PSP2 Target Manager network transport."""
import argparse
from collections import deque
from contextlib import closing, contextmanager, nullcontext, suppress
from dataclasses import dataclass, field
import json
from pathlib import Path
from queue import Empty, Full, Queue
import secrets
import select
import signal
import socket
from socketserver import (BaseRequestHandler, DatagramRequestHandler, StreamRequestHandler,
                          ThreadingTCPServer, UDPServer)
from host_compat import ThreadingUnixStreamServer
import struct
import sys
import threading
import time

from app_data import RDRFP
from deci4p_host import (CP_USB_PRODUCT, Deci4pStream, NODE_PC, NODE_VITA_USB, PROTOCOL_DBGP,
                         PROTOCOL_DCMP, PROTOCOL_LOADP, PROTOCOL_TTYP, TTYP_ACK, TTYP_PACKET,
                         USB_PRODUCT, USB_VENDOR, UsbLink, console_channel)
from deci4p_wire import HEADER, HEADER_MAGIC, PACKET_MAX, encode_packet
from devkit_console import (LinkLost, NODE_CP, NODE_VITA_SDIO, WAIT_STATES, UsbLink as ConsoleUsbLink,
                            cp_exchange, cp_replies, dcmp as cp_dcmp, packets)
from packet_log import CapturedStream, PacketLog
from process_locks import LockSession, ProcessLocks
from title_lifecycle import (COMMAND_INTERRUPTED, COMPLETED_HISTORY, CP_TITLE_STATUS_OPCODES,
                             dcmp_tool_status, process_notice, validate_client)
from tm_network import (ACTIVATION_TIMEOUT, CP_NOTIFICATION_CODES, HELLO, HELLO_MAGIC, LOG_LEVELS, MANAGEMENT_NODE, NETMP,
                        NETMP_NOT_CONNECTED, NETMP_PROTOCOL_IN_USE,
                        NETMP_UNKNOWN_PROTOCOL, PORT, POWER_COMPLETE, POWER_FAILED, POWER_FINAL_STATE, POWER_PROGRESS,
                        POWER_STARTED, ROUTE, ROUTE_LIST,
                        SETTING_CHANGE_CODES, SYSTEM_ERROR_NOTICE,
                        TSMP, TSMP_HEADER, UNIT_LIST, USB_FULL_SPEED, USB_LINK_INFO, USB_NO_DEVICE,
                        USB_NO_DRIVER_INFO, WORD, activation_file_payload, component_identity, encode_string,
                        event_schema_request, greeting_version,
                        power_notification, property_hardware_id, property_names,
                        read_exact, read_packet, read_properties, read_string, settings_layout_packets,
                        tsmp_reply_fragments, unit_packet,
                        validate_setting_payload)
from tm_targets import TargetRegistry, target_registry_path
from tmcp_host_exec import PROTOCOL_TMCP


UNIT_ID = 1
RELAY_HELLO_WORDS = (0,) * 14
RESPONSE_TIMEOUT = 5.0
POWER_NOTICE_TIMEOUT = 120.0
PMEP = 0x3000
BATTERY = 0x4000
CP_DEVICE_HEADER = PMEP_HEADER = struct.Struct('<III')
AUTO_OPEN_PROTOCOLS = {PROTOCOL_DBGP, RDRFP}
CP_PROPERTY_READS = {(3, 0), (3, 4), (5, 0), (5, 2)}
TSMP_NO_UNIT = 0x2001
# Request size and error reply for the fixed-layout CP queries.
CP_READS = {(3, 6): (0, struct.pack('<II', 1, 0)),    # Expiry time
            (4, 0): (0, struct.pack('<II', 1, 1)),    # Power state
            (7, 0): (0, struct.pack('<III', 1, 0, 0)), # CP clock
            (7, 4): (16, struct.pack('<II', 1, 0))}   # Event log XML
CP_TSMP_OPERATIONS = CP_PROPERTY_READS | CP_READS.keys() | {(4, 2), (5, 4), (5, 8)}
MANAGEMENT_PROTOCOLS = {PROTOCOL_DCMP, NETMP, TSMP, PMEP, BATTERY}
CP_CONTROL_LINE = 2 * PACKET_MAX + 1024


def find_usb_device(product, path=None):
    from host_compat import usb_find

    if path is None:
        return usb_find(idVendor=USB_VENDOR, idProduct=product)
    bus, ports = path
    return usb_find(idVendor=USB_VENDOR, idProduct=product,
                    custom_match=lambda device: device.bus == bus and tuple(device.port_numbers or ()) == ports)


def usb_path(value):
    bus, sep, ports = value.partition('-')
    fields = [bus, *ports.split('.')]
    if not sep or any(not item.isascii() or not item.isdecimal() or not 0 < int(item) <= 255 for item in fields):
        raise ValueError('Expected a USB physical path such as 1-2.3')
    return int(bus), tuple(map(int, fields[1:]))


def usb_units(rows):
    units, used_paths = {}, set()
    for identifier, cp, direct in rows:
        unit = int(identifier, 0)
        if not 0 <= unit <= 0xffffffff or unit in units:
            raise ValueError('Every relay unit needs a distinct 32-bit ID')
        paths = {CP_USB_PRODUCT: usb_path(cp), USB_PRODUCT: usb_path(direct)}
        for path in paths.values():
            if path in used_paths:
                raise ValueError('Every relay USB port path must be distinct')
            used_paths.add(path)
        units[unit] = paths
    return units


def connected_usb():
    return find_usb_device(USB_PRODUCT) is not None


def route_table(routes, aliases, versions):
    entries = [(protocol, node, *versions.get(protocol, (0, 0))) for protocol, node in routes.items()]
    entries.extend((alias, routes[protocol], *versions.get(protocol, (0, 0)))
                   for alias, protocol in aliases.items() if protocol in routes and alias not in routes)
    return ROUTE_LIST.pack(0, len(entries)) + b''.join(ROUTE.pack(*entry) for entry in sorted(entries))


class UsbTraffic:
    """The complete DECI4p frames relayed in each direction on one USB link."""

    def __init__(self):
        self.totals = [0, 0, 0, 0]
        self.lock = threading.Lock()

    def count(self, outgoing, size):
        index = 2 if outgoing else 0
        with self.lock:
            self.totals[index] += 1
            self.totals[index + 1] += size

    def info(self, device):
        if device is None:
            return USB_LINK_INFO.pack(USB_LINK_INFO.size, 0, USB_NO_DEVICE, 0, 0, 0, 0)
        # The native version field belongs to Sony's Windows USB driver.
        flags = USB_NO_DRIVER_INFO
        if device.speed == 2:  # LIBUSB_SPEED_FULL
            flags |= USB_FULL_SPEED
        with self.lock:
            return USB_LINK_INFO.pack(USB_LINK_INFO.size, 0, flags, *self.totals)


def cp_read(kind, code, unit, tag, data, *, on_packet=None, link=None, timeout=RESPONSE_TIMEOUT):
    """Send an SDK request through the separate CP USB interface."""
    # CP's local power protocol echoes the tag in A, unlike network TSMP.
    a, b = (tag, 0) if kind == 4 else (unit, tag)
    request = TSMP_HEADER.pack(kind, code, 0, a, b) + data
    expected = TSMP_HEADER.pack(kind, code + 1, 0, a, b)
    options = {} if link is None else dict(link=link)
    if timeout != RESPONSE_TIMEOUT:
        options['timeout'] = timeout
    return cp_exchange(TSMP, request, expected, on_packet=on_packet, **options)[TSMP_HEADER.size:]


def validate_cp_tsmp(kind, code, data):
    operation = kind, code
    if HEADER.size + TSMP_HEADER.size + len(data) > PACKET_MAX:
        raise ValueError('CP request exceeds the maximum DECI4p packet size')
    if operation in CP_PROPERTY_READS:
        # The SDK also requests the supplemental list after selector zero.
        if kind != 5 or data != WORD.pack(0xffff):
            property_names(data)
        return UNIT_LIST.pack(1, 0, 0)
    if operation == (5, 4):
        validate_setting_payload(data)
        return WORD.pack(1)
    if operation == (5, 8) and not data:
        return struct.pack('<II', 1, 0)
    if operation == (4, 2) and len(data) == WORD.size and WORD.unpack(data)[0] in POWER_FINAL_STATE:
        return WORD.pack(1)
    if operation == (4, 4):
        # The local CP queue accepts an owned host0 file path. This operation
        # is not advertised by the relay's TCP management dispatcher.
        native_path, end = read_string(data, 0)
        if end != len(data) or data != activation_file_payload(native_path):
            raise ValueError('Invalid activation file request')
        return struct.pack('<II', 1, 0)
    if operation in CP_READS:
        size, error_reply = CP_READS[operation]
        if len(data) == size:
            return error_reply
    raise ValueError(f'Unsupported CP request or size for TSMP {kind}/{code}')


class Discovery(DatagramRequestHandler):
    def handle(self):
        packet, socket_out = self.request
        packet_log = getattr(self.server, 'packet_log', None)
        if packet_log is not None:
            packet_log.packet(self.client_address, socket_out.getsockname(), packet, udp=True)
        if len(packet) != HEADER.size + TSMP_HEADER.size + WORD.size:
            return
        word, _, _, protocol, _ = HEADER.unpack_from(packet)
        if word != HEADER_MAGIC << 24 | len(packet) or protocol != TSMP:
            return
        kind, code, _, unit, tag = TSMP_HEADER.unpack_from(packet, HEADER.size)
        if (kind, code) == (1, 2):
            reply = unit_packet(1, 3, unit, tag, WORD.pack(0))
            socket_out.sendto(reply, self.client_address)
            if packet_log is not None:
                packet_log.packet(socket_out.getsockname(), self.client_address, reply, udp=True)


class SharedUnit:
    """Share the Vita USB link and independent CP notification sessions."""

    def __init__(self, server):
        self.server = server
        self.lock = threading.RLock()
        self.link = None
        self.clients = set()
        self.direct_clients = set()
        self.routes = {}
        self.route_versions = {}
        self.aliases = {}
        self.notices = {}
        self.cp_notices = {}
        self.sdio_routes = {}
        self.sdio_route_versions = {}
        self.sdio_notices = {}
        self.opened = set()
        self.started = False

    def attach_usb(self, client):
        if self.link is None:
            if not self.server.owner.acquire(blocking=False):
                return False
            try:
                self.link = self.server.open_direct()
            except (OSError, RuntimeError, ImportError):
                self.server.owner.release()
                return False
            self.routes = {PROTOCOL_DCMP: NODE_VITA_USB, PROTOCOL_LOADP: NODE_VITA_USB}
            reader = threading.Thread(target=self.receive, args=(self.link,), daemon=True)
            reader.start()
        self.direct_clients.add(client)
        return True

    def attach(self, client):
        with self.lock:
            if not self.attach_usb(client) and (self.server.direct_present() or self.server.usb(CP_USB_PRODUCT) is None):
                return False
            self.clients.add(client)
            return True

    def drop_usb(self):
        link, self.link = self.link, None
        self.routes.clear()
        self.route_versions.clear()
        self.aliases.clear()
        self.notices.clear()
        self.opened.clear()
        self.started = False
        try:
            link.close()
        finally:
            self.server.owner.release()

    def detach(self, client):
        with self.lock:
            self.clients.discard(client)
            self.direct_clients.discard(client)
            if not self.direct_clients and self.link is not None:
                self.drop_usb()

    def canonical(self, protocol):
        return self.aliases.get(protocol, protocol)

    def subscribers(self, protocol):
        canonical = self.canonical(protocol)
        matches = [(started, client) for client in self.clients if client.connected
                   for item, started in client.registered.items() if self.canonical(item) == canonical]
        if not matches:
            return []
        if canonical & 0x80000000:
            return list(dict.fromkeys(client for _, client in matches))
        return [min(matches, key=lambda row: row[0])[1]]

    def connected(self):
        return [client for client in self.clients if client.connected]

    def send(self, packet):
        self.link.sendall(packet)
        self.server.direct_traffic.count(True, len(packet))

    def dcmp(self, code, body=b''):
        self.send(encode_packet(NODE_PC, NODE_VITA_USB, PROTOCOL_DCMP, bytes((0, code, 0, 0)) + body))

    def start(self):
        if self.link is not None and not self.started:
            self.routes = {PROTOCOL_DCMP: NODE_VITA_USB, PROTOCOL_LOADP: NODE_VITA_USB}
            self.route_versions.clear()
            self.notices.clear()
            self.opened.clear()
            self.dcmp(1)
            self.dcmp(0)
            self.started = True

    def open_protocol(self, protocol):
        notice = self.notices.get(protocol)
        if notice is not None and protocol not in self.opened and self.subscribers(protocol):
            _, _, _, _, payload = notice
            if payload[20] & 3 == 1:
                self.dcmp(4, WORD.pack(protocol))
            self.opened.add(protocol)

    def close_protocol(self, protocol):
        if protocol in self.opened and not self.subscribers(protocol):
            self.opened.remove(protocol)
            self.dcmp(5, WORD.pack(protocol))
            src, dst, kind, reserved, payload = self.notices[protocol]
            self.notices[protocol] = src, dst, kind, reserved, payload[:20] + bytes((payload[20] & ~2,)) + payload[21:]

    def receive(self, link):
        stream = Deci4pStream(None, None)
        try:
            while data := link.recv(65536):
                for src, dst, protocol, reserved, payload in stream.packets(data):
                    with self.lock:
                        if link is not self.link:
                            return
                        packet = encode_packet(src, dst, protocol, payload, reserved)
                        self.server.direct_traffic.count(False, len(packet))
                        if self.server.cp_console and (console_channel(protocol) is not None
                                or protocol == PROTOCOL_DCMP and len(payload) >= 24
                                and payload[:2] == b'\x02\x01'
                                and console_channel(WORD.unpack_from(payload, 4)[0]) is not None):
                            continue
                        self.server.observe_process_packet(src, protocol, payload)
                        if src == NODE_VITA_USB and protocol == PROTOCOL_DCMP:
                            self.announce(src, dst, protocol, reserved, payload)
                        peers = self.connected() if protocol == PROTOCOL_DCMP else self.subscribers(protocol)
                        for peer in peers:
                            peer.emit_packet(packet)
        except (OSError, RuntimeError):
            pass
        finally:
            with self.lock:
                if link is self.link:
                    for client in self.direct_clients:
                        client.close_socket()
                    self.direct_clients.clear()
                    self.drop_usb()

    def announce(self, src, dst, protocol, reserved, payload):
        if len(payload) >= 24 and payload[:2] == b'\x02\x01':
            route, version, limit = struct.unpack_from('<3I', payload, 4)
            node, = struct.unpack_from('<H', payload, 16)
            if payload[20] & 1:
                self.routes[route] = node
                self.route_versions[route] = (version, limit)
                self.notices[route] = src, dst, protocol, reserved, payload
                self.open_protocol(route)
            else:
                self.routes.pop(route, None)
                self.route_versions.pop(route, None)
                self.notices.pop(route, None)
                self.opened.discard(route)
        elif len(payload) >= 12 and payload[:2] == b'\x02\x02':
            route, alias = struct.unpack_from('<II', payload, 4)
            self.aliases[alias] = route
            self.open_protocol(route)

    def target_packet(self, client, header, src, protocol, payload):
        with self.lock:
            if not client.connected:
                raise ValueError('Select and connect a DevKit unit before sending target packets')
            if protocol == PROTOCOL_DCMP:
                if payload[:2] == b'\0\0':
                    if self.link is not None:
                        self.start()
                        for notice_src, dst, proto, reserved, body in self.notices.values():
                            client.emit_packet(encode_packet(notice_src, dst, proto, body, reserved))
                    for console_protocol, packet in self.cp_notices.items():
                        if client in self.subscribers(console_protocol):
                            client.emit_packet(packet)
                    for sdio_protocol, packet in self.sdio_notices.items():
                        if client in self.subscribers(sdio_protocol):
                            client.emit_packet(packet)
                return
            if self.link is None:
                raise ValueError('Select and connect a DevKit unit before sending target packets')
            if client not in self.subscribers(protocol):
                error = bytes((3, 2, 0, 0)) + header
                client.emit_packet(encode_packet(MANAGEMENT_NODE, src, PROTOCOL_DCMP, error))
                return
            if src == 0:
                header = header[:4] + struct.pack('<H', NODE_PC) + header[6:]
            self.send(header + payload)

    def forced_notice(self, client, name, protocol=None):
        body = bytes((2, 5 if protocol is None else 6, 0, 0))
        if protocol is not None:
            body += WORD.pack(protocol)
        body += encode_string(name)
        client.emit_packet(encode_packet(MANAGEMENT_NODE, 0, PROTOCOL_DCMP, body))

    def register(self, client, code, protocol):
        canonical = self.canonical(protocol)
        if protocol in MANAGEMENT_PROTOCOLS:
            return 4 if code == 4 else NETMP_UNKNOWN_PROTOCOL
        if code == 4:
            if not canonical & 0x80000000 and self.subscribers(canonical):
                return NETMP_PROTOCOL_IN_USE
            if not canonical & 0x80000000 and not self.attach_usb(client):
                if canonical != PROTOCOL_TMCP or (
                        self.server.cp_stream.link is None and self.server.usb(CP_USB_PRODUCT) is None):
                    return NETMP_NOT_CONNECTED
            client.registered[protocol] = time.monotonic()
            self.start()
            self.open_protocol(canonical)
        else:
            if protocol not in client.registered:
                return NETMP_UNKNOWN_PROTOCOL
            del client.registered[protocol]
            self.close_protocol(canonical)
        return 0

    def registrations(self):
        now = time.monotonic()
        rows = [(protocol, int(now - start), client.client_name)
                for client in self.connected() for protocol, start in client.registered.items()]
        return ROUTE_LIST.pack(0, len(rows)) + b''.join(
            struct.pack('<II', protocol, age) + encode_string(name) for protocol, age, name in sorted(rows))

    def force_unregister(self, client, protocol):
        canonical = self.canonical(protocol)
        removed = False
        for peer in self.connected():
            registrations = [item for item in peer.registered if self.canonical(item) == canonical]
            if registrations:
                for item in registrations:
                    del peer.registered[item]
                    self.forced_notice(peer, client.client_name, item)
                removed = True
        if removed:
            self.close_protocol(canonical)
        return 0 if removed else NETMP_UNKNOWN_PROTOCOL

    def netmp(self, client, code, data):
        with self.lock:
            if code == 0 and client.link is self:
                name, end = read_string(data)
                if end != len(data):
                    raise ValueError('Unexpected bytes after the SDK client name')
                if not client.connected:
                    self.server.emit('client_connected', client=name, peer=client.client_address[0])
                    client.emit_owner_lifecycle('owner_session_opened', client=name)
                client.client_name = name
                client.connected = True
                return WORD.pack(0)
            if not client.connected:
                if code in (4, 6) and len(data) == WORD.size:
                    return WORD.pack(NETMP_NOT_CONNECTED) + data
                return WORD.pack(NETMP_NOT_CONNECTED)
            if code == 2 and not data:
                full = any(protocol < 0x80000000 for protocol in client.registered)
                name = client.client_name
                client.disconnect()
                if full:
                    client.emit_owner_lifecycle('owner_connection_demoted', client=name, operation='disconnect')
                return WORD.pack(0)
            if code in (4, 6) and len(data) == WORD.size:
                protocol, = WORD.unpack(data)
                response = self.register(client, code, protocol)
                if (code == 6 and response == 0 and protocol < 0x80000000
                        and not any(item < 0x80000000 for item in client.registered)):
                    client.emit_owner_lifecycle('owner_connection_demoted', client=client.client_name,
                                                operation='unregister')
                return WORD.pack(response) + data
            if code == 8 and not data:
                return self.registrations()
            if code == 10 and not data:
                routes = (self.routes | self.sdio_routes
                          | {protocol: NODE_VITA_SDIO for protocol in self.cp_notices})
                versions = (self.route_versions | self.sdio_route_versions
                            | {protocol: struct.unpack_from('<II', packet, HEADER.size + 8)
                               for protocol, packet in self.cp_notices.items()})
                return route_table(routes, self.aliases, versions)
            if code == 12 and not data:
                for peer in self.connected():
                    if peer is not client:
                        peer.disconnect()
                        self.forced_notice(peer, client.client_name)
                return WORD.pack(0)
            if code == 14 and len(data) == WORD.size:
                protocol, = WORD.unpack(data)
                return WORD.pack(self.force_unregister(client, protocol))
            return WORD.pack(8)


@dataclass(eq=False)
class PowerWatch:
    client: object
    deadline: float
    target_state: int
    request_tag: int
    command: int
    boot_subject: int = None
    pending_events: list = field(default_factory=list)

    def completed(self, subject, phase):
        if self.target_state == WAIT_STATES['on']:
            if subject in (0, 1) and phase == POWER_STARTED:
                self.boot_subject = subject
            return subject == self.boot_subject and phase in (POWER_COMPLETE, POWER_FAILED)
        return (subject == (0x81 if self.target_state == WAIT_STATES['standby'] else 0x80)
                and phase in (POWER_COMPLETE, POWER_FAILED))

    def matches(self, subject):
        if self.target_state == WAIT_STATES['on']:
            return subject in (0, 1) and self.boot_subject in (None, subject)
        return subject == (0x81 if self.target_state == WAIT_STATES['standby'] else 0x80)


class RelayedConsole:
    """Serve one unit's registered TTYP clients over its existing CP stream."""

    def __init__(self, stream):
        self.stream = stream
        self.shared = stream.server.shared
        self.announcements = {}
        self.advertised = {}
        self.opened = set()
        self.inputs = {}
        self.tag = 0
        self.retry_at = 0

    def reset(self):
        self.announcements.clear()
        self.advertised.clear()
        self.opened.clear()
        self.inputs.clear()
        self.retry_at = 0
        with self.shared.lock:
            self.shared.cp_notices.clear()

    def announce(self, destination, payload):
        if len(payload) < 24 or payload[:2] != b'\x02\x01':
            return
        protocol, _, _, node = struct.unpack_from('<IIIH', payload, 4)
        if node != NODE_VITA_SDIO or console_channel(protocol) is None:
            return
        if payload[20] & 1:
            if self.announcements.get(protocol) != (destination, payload):
                self.advertised.pop(protocol, None)
            self.announcements[protocol] = destination, payload
        else:
            self.announcements.pop(protocol, None)
            self.opened.discard(protocol)
            self.advertised.pop(protocol, None)
            with self.shared.lock:
                self.shared.cp_notices.pop(protocol, None)
                packet = encode_packet(NODE_VITA_SDIO, destination, PROTOCOL_DCMP, payload)
                for peer in self.shared.subscribers(protocol):
                    peer.queue_packet(packet)

    def service(self):
        now = time.monotonic()
        with self.shared.lock:
            wanted = {protocol for peer in self.shared.connected() for protocol in peer.registered
                      if console_channel(protocol) is not None}
            self.inputs = {tag: waiting for tag, waiting in self.inputs.items()
                           if waiting[0].connected and waiting[4] > now}
            if wanted and not self.announcements and now >= self.retry_at:
                self.stream.send(cp_dcmp(NODE_VITA_SDIO, 0, 0))
                self.stream.sdio_started = True
                self.retry_at = now + 1
            for protocol in self.announcements.keys() - wanted:
                if protocol in self.opened:
                    self.stream.send(cp_dcmp(NODE_VITA_SDIO, 0, 5, WORD.pack(protocol)))
                    self.opened.remove(protocol)
                    destination, payload = self.announcements[protocol]
                    self.announcements[protocol] = destination, payload[:20] + bytes((payload[20] & ~2,)) + payload[21:]
                self.shared.cp_notices.pop(protocol, None)
                self.advertised.pop(protocol, None)
            for protocol in wanted & self.announcements.keys():
                destination, payload = self.announcements[protocol]
                if not payload[20] & 2 and protocol not in self.opened:
                    self.stream.send(cp_dcmp(NODE_VITA_SDIO, 0, 4, WORD.pack(protocol)))
                    self.opened.add(protocol)
                visible = payload[:20] + bytes((payload[20] | 2,)) + payload[21:]
                packet = encode_packet(NODE_VITA_SDIO, destination, PROTOCOL_DCMP, visible)
                self.shared.cp_notices[protocol] = packet
                peers = set(self.shared.subscribers(protocol))
                for peer in peers - self.advertised.get(protocol, set()):
                    peer.queue_packet(packet)
                self.advertised[protocol] = peers

    def send_input(self, peer, protocol, payload):
        if protocol != PROTOCOL_TTYP or len(payload) < TTYP_PACKET.size:
            return 0
        _, kind, _, pid, tid, tag, _, length = TTYP_PACKET.unpack_from(payload)
        if kind != 0 or length != len(payload) - TTYP_PACKET.size:
            return 0
        with self.shared.lock:
            if protocol not in self.shared.cp_notices or peer not in self.shared.subscribers(protocol):
                return 2
            if len(self.inputs) >= 256:
                return 3
            self.tag = (self.tag + 1) & 0xffffffff
            while self.tag in self.inputs:
                self.tag = (self.tag + 1) & 0xffffffff
            remapped = payload[:12] + WORD.pack(self.tag) + payload[16:]
            self.stream.send(encode_packet(NODE_PC, NODE_VITA_SDIO, protocol, remapped))
            self.inputs[self.tag] = peer, pid, tid, tag, time.monotonic() + RESPONSE_TIMEOUT
        return None

    def receive(self, source, destination, protocol, payload):
        if len(payload) < TTYP_PACKET.size:
            return
        with self.shared.lock:
            peers = self.shared.subscribers(protocol)
            _, kind, _, pid, tid, tag, _, length = TTYP_PACKET.unpack_from(payload)
            if kind == TTYP_ACK:
                row = self.inputs.get(tag)
                if protocol != PROTOCOL_TTYP or length or len(payload) != TTYP_PACKET.size or row is None:
                    return
                peer, expected_pid, expected_tid, original_tag, _ = row
                if (pid, tid) != (expected_pid, expected_tid):
                    return
                del self.inputs[tag]
                peers = [peer] if peer in peers else []
                payload = payload[:12] + WORD.pack(original_tag) + payload[16:]
            packet = encode_packet(source, destination, protocol, payload)
            for peer in peers:
                peer.queue_packet(packet)


class RelayedTmcp:
    """Route exclusive TMCP (0x0002E000) traffic on NODE_VITA_SDIO over the CP stream."""

    def __init__(self, stream):
        self.stream = stream
        self.shared = stream.server.shared
        self.announcement = None
        self.opened = False
        self.advertised_owner = None
        self.retry_at = 0

    def reset(self):
        self.announcement = None
        self.opened = False
        self.advertised_owner = None
        self.retry_at = 0
        with self.shared.lock:
            self.shared.sdio_routes.pop(PROTOCOL_TMCP, None)
            self.shared.sdio_route_versions.pop(PROTOCOL_TMCP, None)
            self.shared.sdio_notices.pop(PROTOCOL_TMCP, None)

    def announce(self, destination, payload):
        if len(payload) < 24 or payload[:2] != b'\x02\x01':
            return
        protocol, version, limit, node = struct.unpack_from('<IIIH', payload, 4)
        if node != NODE_VITA_SDIO or protocol != PROTOCOL_TMCP:
            return
        if payload[20] & 1:
            self.announcement = destination, payload
            if not (payload[20] & 2):
                self.opened = False
            self.advertised_owner = None
            with self.shared.lock:
                self.shared.sdio_routes[PROTOCOL_TMCP] = NODE_VITA_SDIO
                self.shared.sdio_route_versions[PROTOCOL_TMCP] = (version, limit)
                self.shared.sdio_notices[PROTOCOL_TMCP] = encode_packet(
                    NODE_VITA_SDIO, destination, PROTOCOL_DCMP, payload)
        else:
            self.announcement = None
            self.opened = False
            self.advertised_owner = None
            with self.shared.lock:
                self.shared.sdio_routes.pop(PROTOCOL_TMCP, None)
                self.shared.sdio_route_versions.pop(PROTOCOL_TMCP, None)
                self.shared.sdio_notices.pop(PROTOCOL_TMCP, None)
                packet = encode_packet(NODE_VITA_SDIO, destination, PROTOCOL_DCMP, payload)
                for peer in self.shared.subscribers(PROTOCOL_TMCP):
                    peer.queue_packet(packet)

    def service(self):
        now = time.monotonic()
        with self.shared.lock:
            owners = self.shared.subscribers(PROTOCOL_TMCP)
            owner = owners[0] if owners else None
            if owner is not None and self.announcement is None and now >= self.retry_at:
                self.stream.send(cp_dcmp(NODE_VITA_SDIO, 0, 0))
                self.stream.sdio_started = True
                self.retry_at = now + 1
            if self.announcement is None:
                self.advertised_owner = None
                return
            destination, payload = self.announcement
            if owner is None:
                if self.opened:
                    self.stream.send(cp_dcmp(NODE_VITA_SDIO, 0, 5, WORD.pack(PROTOCOL_TMCP)))
                    self.opened = False
                    payload = payload[:20] + bytes((payload[20] & ~2,)) + payload[21:]
                    self.announcement = destination, payload
                    self.shared.sdio_notices[PROTOCOL_TMCP] = encode_packet(
                        NODE_VITA_SDIO, destination, PROTOCOL_DCMP, payload)
                self.advertised_owner = None
                return
            if not self.opened:
                if not (payload[20] & 2):
                    self.stream.send(cp_dcmp(NODE_VITA_SDIO, 0, 4, WORD.pack(PROTOCOL_TMCP)))
                self.opened = True
            visible = payload[:20] + bytes((payload[20] | 2,)) + payload[21:]
            packet = encode_packet(NODE_VITA_SDIO, destination, PROTOCOL_DCMP, visible)
            self.shared.sdio_notices[PROTOCOL_TMCP] = packet
            if self.advertised_owner is not owner:
                owner.queue_packet(packet)
                self.advertised_owner = owner

    def send_packet(self, peer, payload):
        with self.shared.lock:
            if (PROTOCOL_TMCP not in self.shared.sdio_routes
                    or peer not in self.shared.subscribers(PROTOCOL_TMCP)):
                return 2
            self.stream.send(encode_packet(NODE_PC, NODE_VITA_SDIO, PROTOCOL_TMCP, payload))
        return None

    def receive(self, source, destination, protocol, payload):
        with self.shared.lock:
            packet = encode_packet(source, destination, protocol, payload)
            for peer in self.shared.subscribers(PROTOCOL_TMCP):
                peer.queue_packet(packet)

    def forward_dcmp(self, source, destination, payload):
        if len(payload) >= 4 + HEADER.size and payload[:2] == b'\x03\x02':
            if HEADER.unpack_from(payload, 4)[3] == PROTOCOL_TMCP:
                with self.shared.lock:
                    packet = encode_packet(source, destination, PROTOCOL_DCMP, payload)
                    for peer in self.shared.subscribers(PROTOCOL_TMCP):
                        peer.queue_packet(packet)
                return True
        elif len(payload) >= 4 and payload[:2] == b'\x02\x00':
            with self.shared.lock:
                packet = encode_packet(source, destination, PROTOCOL_DCMP, payload)
                for peer in self.shared.subscribers(PROTOCOL_TMCP):
                    peer.queue_packet(packet)
            if len(payload) < 5 or payload[4] == 0:
                self.reset()
            return True
        return False


class CpStream:
    """Keep CP notices flowing while a shared unit or a power operation needs them."""

    def __init__(self, server):
        self.server = server
        self.link = None
        self.tag = 0
        self.power_watchers = []
        self.sdio_started = False
        self.sdio_tsmp_flags = 0
        self.console = RelayedConsole(self) if server.cp_console else None
        self.tmcp = RelayedTmcp(self) if server.shared is not None else None

    def next_tag(self):
        tag = self.tag
        self.tag = (tag + 1) & 0xffffffff
        return tag

    def start(self):
        with self.server.cp_owner:
            if self.link is not None:
                return
            try:
                link = self.server.open_cp()
            except (OSError, RuntimeError, ImportError) as error:
                self.server.log(2, f'CP notification link unavailable ({error})')
                return
            if not link.ok:
                return
            self.link = link
            self.buffer = bytearray()
            self.sdio_started = False
            self.sdio_tsmp_flags = 0
            threading.Thread(target=self.listen, args=(link,), daemon=True).start()

    def close(self):
        self.power_watchers.clear()
        if self.console is not None:
            self.console.reset()
        if self.tmcp is not None:
            self.tmcp.reset()
        if self.link is not None:
            if self.sdio_started:
                with suppress(OSError, LinkLost):
                    self.send(cp_dcmp(NODE_VITA_SDIO, 0, 1))
            link, self.link = self.link, None
            link.close()

    def watch_power(self, client, mode, tag):
        self.start()
        if self.link is not None:
            watch = PowerWatch(client, time.monotonic() + POWER_NOTICE_TIMEOUT, POWER_FINAL_STATE[mode], tag, mode)
            self.power_watchers.append(watch)
            return watch

    def acknowledge_power(self, watch):
        pending, watch.pending_events = watch.pending_events, None
        for event in pending:
            self.server.emit('target_power_progress', **event)

    def forget_power(self, client):
        # The operation still owns its CP handshake after the TCP peer goes away.
        with self.server.cp_owner:
            for watch in self.power_watchers:
                if watch.client is client:
                    watch.client = None

    def settle_power_state(self, value):
        if value in (WAIT_STATES['off'], WAIT_STATES['standby']):
            self.power_watchers[:] = [watch for watch in self.power_watchers if watch.target_state != value]

    def stop_if_idle(self):
        with self.server.cp_owner:
            if self.link is None or self.power_watchers:
                return
            if (shared := self.server.shared) is not None:
                with shared.lock:
                    if shared.clients:
                        return
            self.close()

    def power_notice(self, subject, phase, destination, payload):
        if (subject in (0, 1) and phase == POWER_STARTED
                or subject in (0x80, 0x81) and phase == POWER_COMPLETE):
            self.sdio_started = False
            self.sdio_tsmp_flags = 0
            if self.console is not None:
                self.console.reset()
            if self.tmcp is not None:
                self.tmcp.reset()
        for watch in self.power_watchers:
            if watch.matches(subject):
                event = dict(request_tag=watch.request_tag, command=watch.command, subject=subject,
                             phase=phase, detail=payload[6])
                if isinstance(peer := getattr(watch.client, 'client_address', None), tuple):
                    event['request_peer'] = list(peer[:2])
                if phase == POWER_PROGRESS and subject in (0, 1):
                    event['percent'] = payload[7]
                if watch.pending_events is None:
                    self.server.emit('target_power_progress', **event)
                else:
                    watch.pending_events.append(event)
        if phase == POWER_PROGRESS:
            if subject in (0, 1):
                packet = encode_packet(NODE_CP, destination, PROTOCOL_DCMP, payload)
                # Network Manager fans progress out to active NETMP clients
                # on the physical source unit, even without a protocol claim.
                if (shared := self.server.shared) is not None:
                    with shared.lock:
                        for peer in shared.connected():
                            peer.queue_packet(packet)
                elif (peer := self.server.exclusive_client) is not None and peer.connected:
                    peer.queue_packet(packet)
            return
        packet = encode_packet(NODE_CP, destination, PROTOCOL_DCMP, payload)
        peers = {watch.client for watch in self.power_watchers if watch.client is not None}
        if (shared := self.server.shared) is not None:
            with shared.lock:
                peers.update(shared.connected())
        for peer in peers:
            peer.queue_packet(packet)
        for watch in tuple(self.power_watchers):
            if watch.completed(subject, phase):
                self.power_watchers.remove(watch)

    def power_link_notice(self, payload):
        if len(payload) < 8 or payload[:2] != b'\x02\x04':
            return False
        subject, phase, _, unit = payload[4:8]
        if (subject, phase) == (0x0E, 1):
            self.send(cp_dcmp(NODE_VITA_SDIO, 0, 0))
            self.sdio_started = True
        elif subject in (0x8E, 0x8F) and phase == 0:
            disconnect = 1 if subject == 0x8E else 3
            self.send(cp_dcmp(NODE_VITA_SDIO, 0, 6, struct.pack('<BBH', disconnect, unit, 0)))
        else:
            return False
        return True

    def sdio_announcement(self, destination, payload):
        shared = self.server.shared
        if shared is None or len(payload) < 24 or payload[:2] != b'\x02\x01':
            return
        with shared.lock:
            observers = [client for client in shared.connected() if client not in shared.direct_clients]
        if not observers:
            return
        if not self.sdio_started:
            self.send(cp_dcmp(NODE_VITA_SDIO, 0, 0))
            self.sdio_started = True
        if (WORD.unpack_from(payload, 4)[0] == TSMP
                and struct.unpack_from('<H', payload, 16)[0] == NODE_VITA_SDIO):
            self.sdio_tsmp_flags = payload[20]
            packet = encode_packet(NODE_VITA_SDIO, destination, PROTOCOL_DCMP, payload)
            for peer in observers:
                peer.queue_packet(packet)

    def refresh_event_schema(self, payload):
        if (len(payload) != TSMP_HEADER.size + WORD.size
                or payload != event_schema_request(WORD.unpack_from(payload, 4)[0])):
            raise ValueError('Expected a native Vita Event Viewer schema request')
        if self.link is None or not self.sdio_tsmp_flags & 1:
            raise ValueError('The Vita has no announced CP SDIO TSMP route')
        if not self.sdio_tsmp_flags & 2:
            self.send(cp_dcmp(NODE_VITA_SDIO, 0, 4, WORD.pack(TSMP)))
            self.sdio_tsmp_flags |= 2
        self.send(encode_packet(NODE_PC, NODE_VITA_SDIO, TSMP, payload))

    def available(self):
        for source, destination, protocol, payload in packets(self.buffer):
            self.server.cp_traffic.count(False, HEADER.size + len(payload))
            if source == NODE_VITA_SDIO and protocol == PROTOCOL_DCMP:
                shared = self.server.shared
                if shared is not None and (payload[:2] == b'\x02\x09' or (
                        len(payload) >= 2 and payload[1] in CP_TITLE_STATUS_OPCODES
                        and dcmp_tool_status(payload) is not None)):
                    packet = encode_packet(source, destination, protocol, payload)
                    with shared.lock:
                        for owner in shared.subscribers(PROTOCOL_LOADP):
                            owner.queue_packet(packet)
                    continue
                if self.tmcp is not None and self.tmcp.forward_dcmp(source, destination, payload):
                    continue
                self.sdio_announcement(destination, payload)
                if self.console is not None:
                    self.console.announce(destination, payload)
                if self.tmcp is not None:
                    self.tmcp.announce(destination, payload)
            if self.tmcp is not None and source == NODE_VITA_SDIO and protocol == PROTOCOL_TMCP:
                self.tmcp.receive(source, destination, protocol, payload)
                continue
            if (self.console is not None and source in (NODE_VITA_SDIO, NODE_CP)
                    and console_channel(protocol) is not None):
                self.console.receive(source, destination, protocol, payload)
                continue
            if source != NODE_CP:
                continue
            if (notice := power_notification(source, protocol, payload)) is not None:
                self.power_notice(*notice, destination, payload)
            elif protocol == PROTOCOL_DCMP and self.power_link_notice(payload):
                continue
            elif (self.server.shared is not None and protocol == PROTOCOL_DCMP
                  and payload.startswith(SYSTEM_ERROR_NOTICE)):
                packet = encode_packet(NODE_CP, destination, PROTOCOL_DCMP, payload)
                with self.server.shared.lock:
                    for peer in self.server.shared.connected():
                        peer.queue_packet(packet)
            elif (self.server.shared is not None and protocol == TSMP
                  and len(payload) >= TSMP_HEADER.size and payload[:2] in CP_NOTIFICATION_CODES):
                kind, code, flags, _, tag = TSMP_HEADER.unpack_from(payload)
                notice = TSMP_HEADER.pack(kind, code, flags, self.server.unit, tag) + payload[TSMP_HEADER.size:]
                packet = encode_packet(0, MANAGEMENT_NODE, TSMP, notice)
                with self.server.shared.lock:
                    for peer in self.server.shared.connected():
                        peer.emit_packet(packet)
            else:
                yield protocol, payload

    def listen(self, link):
        while True:
            with self.server.cp_owner:
                if link is not self.link:
                    return
                try:
                    # Drain startup traffic before reacting to its route notices.
                    # Bound the batch so an active console cannot starve CP queries.
                    for attempt in range(64):
                        data = link.read(.05 if attempt == 0 else 0)
                        self.buffer.extend(data)
                        for _ in self.available():
                            pass
                        if not data:
                            break
                    if self.console is not None:
                        self.console.service()
                    if self.tmcp is not None:
                        self.tmcp.service()
                except (OSError, LinkLost):
                    self.close()
                    return
                now = time.monotonic()
                self.power_watchers[:] = [watch for watch in self.power_watchers if now < watch.deadline]
                self.stop_if_idle()
            # Let a request acquire the CP lease between idle reads.
            time.sleep(.01)

    def send(self, packet):
        self.link.write(packet)
        self.server.cp_traffic.count(True, len(packet))

    def replies(self, protocol, request, *, timeout=RESPONSE_TIMEOUT):
        self.send(encode_packet(NODE_PC, NODE_CP, protocol, request))
        deadline = time.monotonic() + timeout
        while (remaining := deadline - time.monotonic()) > 0:
            for reply_protocol, payload in self.available():
                if reply_protocol == protocol:
                    yield payload
            self.buffer.extend(self.link.read(remaining))
        raise TimeoutError(f'CP did not reply on protocol {protocol:#x}')


class CpExchange:
    """Routes one request while its caller holds the physical CP lock."""

    def __init__(self, server, emit_packet):
        self.server = server
        self.emit_packet = emit_packet

    @property
    def stream(self):
        stream = self.server.cp_stream
        return stream if stream.link is not None else None

    def tsmp(self, kind, code, unit, tag, data, error_reply, *, power_client=None):
        if (kind, code) == (5, 8):
            return self.settings_layout(unit, tag)
        if (kind, code) == (5, 4):
            return self.write_setting(unit, tag, data)
        if (kind, code) == (7, 4):
            return self.event_log_xml(unit, tag, data, error_reply)
        control = self.server.cp_stream
        watch = None
        if (kind, code) == (4, 2):
            watch = control.watch_power(power_client, WORD.unpack(data)[0], tag)
            if watch is None:
                self.emit_packet(unit_packet(kind, code + 1, unit, tag, error_reply))
                return 'CP power control needs a live CP link'
        detail = None
        deadline_options = dict(timeout=ACTIVATION_TIMEOUT) if (kind, code) == (4, 4) else {}
        try:
            if (stream := self.stream) is None:
                with self.server.cp_options() as options:
                    answer = cp_read(kind, code, UNIT_ID, tag, data, on_packet=self.server.cp_traffic.count,
                                     **options, **deadline_options)
            else:
                wire_tag = stream.next_tag()
                a, b = (wire_tag, 0) if kind == 4 else (UNIT_ID, wire_tag)
                request = TSMP_HEADER.pack(kind, code, 0, a, b) + data
                expected = TSMP_HEADER.pack(kind, code + 1, 0, a, b)
                answer = self.cp_response(TSMP, request, expected, **deadline_options)[TSMP_HEADER.size:]
        except (OSError, LinkLost) as error:
            self.server.log(1, f'CP request {kind}/{code} failed ({error})')
            answer, detail = error_reply, str(error)
        if watch is not None:
            if answer.startswith(WORD.pack(0)):
                control.acknowledge_power(watch)
            elif detail is not None:
                watch.client = None
            elif watch in control.power_watchers:
                control.power_watchers.remove(watch)
        if (kind, code) == (4, 0) and len(answer) == 2 * WORD.size and answer[:WORD.size] == WORD.pack(0):
            control.settle_power_state(WORD.unpack_from(answer, WORD.size)[0])
        self.emit_packet(unit_packet(kind, code + 1, unit, tag, answer))
        return detail

    def cp_packets(self, protocol, request, *, timeout=RESPONSE_TIMEOUT):
        deadline_options = {} if timeout == RESPONSE_TIMEOUT else dict(timeout=timeout)
        if (stream := self.stream) is not None:
            yield from stream.replies(protocol, request, **deadline_options)
        else:
            with self.server.cp_options() as options:
                yield from cp_replies(protocol, request, on_packet=self.server.cp_traffic.count,
                                      **options, **deadline_options)

    def cp_response(self, protocol, request, expected, *, timeout=RESPONSE_TIMEOUT):
        deadline_options = {} if timeout == RESPONSE_TIMEOUT else dict(timeout=timeout)
        with closing(self.cp_packets(protocol, request, **deadline_options)) as replies:
            for payload in replies:
                if payload.startswith(expected) and len(payload) >= len(expected) + WORD.size:
                    return payload
        raise TimeoutError(f'CP did not reply on protocol {protocol:#x}')

    def write_setting(self, unit, tag, data):
        try:
            stream = self.stream
            wire_tag = stream.next_tag() if stream is not None else tag
            request = TSMP_HEADER.pack(5, 4, 0, UNIT_ID, wire_tag) + data
            expected = TSMP_HEADER.pack(5, 5, 0, UNIT_ID, wire_tag)
            with closing(self.cp_packets(TSMP, request)) as replies:
                for payload in replies:
                    if payload.startswith(expected) and len(payload) >= TSMP_HEADER.size + WORD.size:
                        self.emit_packet(unit_packet(5, 5, unit, tag, payload[TSMP_HEADER.size:]))
                        return
                    if len(payload) >= TSMP_HEADER.size and payload[:2] in SETTING_CHANGE_CODES:
                        kind, code, flags, _, notice_tag = TSMP_HEADER.unpack_from(payload)
                        # Rewrite the physical CP's unit to the relay unit chosen by the client.
                        notice = TSMP_HEADER.pack(kind, code, flags, unit, notice_tag) + payload[TSMP_HEADER.size:]
                        self.emit_packet(encode_packet(0, MANAGEMENT_NODE, TSMP, notice))
        except (OSError, LinkLost) as error:
            self.server.log(1, f'CP write 5/4 failed ({error})')
            self.emit_packet(unit_packet(5, 5, unit, tag, WORD.pack(1)))
            return str(error)

    def settings_layout(self, unit, tag):
        try:
            stream = self.stream
            wire_tag = stream.next_tag() if stream is not None else tag
            request = TSMP_HEADER.pack(5, 8, 0, UNIT_ID, wire_tag)
            with closing(self.cp_packets(TSMP, request)) as replies:
                parts = settings_layout_packets(replies, UNIT_ID, wire_tag)
            for payload in parts:
                _, _, flags, _, _ = TSMP_HEADER.unpack_from(payload)
                frame = TSMP_HEADER.pack(5, 9, flags, unit, tag) + payload[TSMP_HEADER.size:]
                self.emit_packet(encode_packet(0, MANAGEMENT_NODE, TSMP, frame))
        except (OSError, LinkLost, ValueError) as error:
            self.server.log(1, f'CP read 5/8 failed ({error})')
            self.emit_packet(unit_packet(5, 9, unit, tag, struct.pack('<II', 1, 0)))
            return str(error)

    def event_log_xml(self, unit, tag, data, error_reply):
        try:
            stream = self.stream
            wire_tag = stream.next_tag() if stream is not None else tag
            request = TSMP_HEADER.pack(7, 4, 0, UNIT_ID, wire_tag) + data
            with closing(self.cp_packets(TSMP, request)) as replies:
                parts = list(tsmp_reply_fragments(replies, 7, 5, UNIT_ID, wire_tag))
        except (OSError, LinkLost) as error:
            self.server.log(1, f'CP read 7/4 failed ({error})')
            self.emit_packet(unit_packet(7, 5, unit, tag, error_reply))
            return str(error)
        for payload in parts:
            _, _, flags, _, _ = TSMP_HEADER.unpack_from(payload)
            frame = TSMP_HEADER.pack(7, 5, flags, unit, tag) + payload[TSMP_HEADER.size:]
            self.emit_packet(encode_packet(0, MANAGEMENT_NODE, TSMP, frame))

    def device_query(self, src, protocol, data):
        command, first, second = CP_DEVICE_HEADER.unpack_from(data)
        expected = CP_DEVICE_HEADER.pack(command + 1, first, second)
        error = None
        try:
            stream = self.stream
            if stream is None:
                with self.server.cp_options() as options:
                    answer = cp_exchange(protocol, data, expected, on_packet=self.server.cp_traffic.count, **options)
            else:
                wire_tag = stream.next_tag()
                # The BATTERY selector precedes its request tag.
                wire_fields = (first, wire_tag) if protocol == BATTERY else (wire_tag, second)
                request = CP_DEVICE_HEADER.pack(command, *wire_fields) + data[CP_DEVICE_HEADER.size:]
                reply = self.cp_response(protocol, request, CP_DEVICE_HEADER.pack(command + 1, *wire_fields))
                answer = expected + reply[CP_DEVICE_HEADER.size:]
        except (OSError, LinkLost) as failure:
            error = str(failure)
            self.server.log(1, f'CP protocol {protocol:#x} command {command} failed ({error})')
            answer = expected + WORD.pack(8) + (bytes(12) if protocol == PMEP else b'')
        self.emit_packet(encode_packet(NODE_CP, src, protocol, answer))
        return error


@dataclass
class CpJob:
    report: dict
    operation: tuple
    data: bytes
    frames: tuple = ()


class CpQueue:
    """Serialize named local CP operations and let their host waits be cancelled."""

    def __init__(self, relay):
        self.relay = relay
        self.condition = threading.Condition()
        self.pending = deque()
        self.active = None
        self.completed = {}
        self.tag = 0x80000000
        self.busy = False
        self.closed = False
        self.worker = threading.Thread(target=self.run, daemon=True)
        self.worker.start()

    def submit(self, request):
        client = request.get('client')
        if not isinstance(client, str):
            raise ValueError('A managed CP request needs a client ID')
        validate_client(client)
        protocol = request.get('protocol', TSMP)
        if type(protocol) is not int:
            raise ValueError('Expected an integer CP protocol')
        if protocol == TSMP:
            kind, code, unit = (request.get(key) for key in ('kind', 'code', 'unit'))
            if type(kind) is not int or type(code) is not int or type(unit) is not int or unit != self.relay.unit:
                raise ValueError(f'Expected a TSMP kind and code for relay unit {self.relay.unit}')
            payload = request.get('data', '')
            if not isinstance(payload, str):
                raise ValueError('Expected hexadecimal TSMP data')
            data = bytes.fromhex(payload)
            error_reply = validate_cp_tsmp(kind, code, data)
            operation = kind, code, unit, error_reply
            fields = dict(kind=kind, code=code, unit=unit)
        elif protocol == PMEP:
            selector = request.get('selector')
            if type(selector) is not int or not 0 <= selector <= 0xffffffff:
                raise ValueError('Expected an unsigned PMEP version selector')
            operation, data = (selector,), b''
            fields = dict(selector=selector)
        else:
            raise ValueError('Only CP TSMP and PMEP requests can be queued')
        with self.condition:
            if self.closed:
                raise ValueError('The CP queue is closing')
            identifier = secrets.token_hex(8)
            report = dict(id=identifier, client=client, protocol=protocol, tag=self.tag,
                          sent=False, done=False, target_pending=False, **fields)
            self.tag = (self.tag + 1) & 0xffffffff
            self.pending.append(CpJob(report, operation, data))
            self.publish_busy()
            self.condition.notify()
        return dict(id=identifier)

    def publish_busy(self):
        busy = self.active is not None or bool(self.pending)
        if busy != self.busy:
            self.busy = busy
            self.relay.emit('target_busy' if busy else 'target_idle', queue='cp')

    def busy_state(self):
        with self.condition:
            return dict(unit=self.relay.unit, busy=self.busy, queue='cp')

    def remember(self, job):
        self.completed[job.report['id']] = job
        if len(self.completed) > COMPLETED_HISTORY:
            del self.completed[next(iter(self.completed))]

    def cancel(self, client=None):
        if client is not None:
            validate_client(client)
        with self.condition:
            active = self.active
            affected = []
            if active is not None and not active.report['done'] and client in (None, active.report['client']):
                affected.append(active)
            if client is not None:
                kept = deque()
                for job in self.pending:
                    if job.report['client'] == client:
                        affected.append(job)
                    else:
                        kept.append(job)
                self.pending = kept
            for job in affected:
                job.report.update(done=True, success=False, cancelled=True, host_result=COMMAND_INTERRUPTED)
                if job is not active:
                    self.remember(job)
            self.publish_busy()
            return dict(cancelled=[job.report['id'] for job in affected])

    def status(self, identifier, include_frames=False):
        with self.condition:
            active = self.active
            jobs = (*self.pending, active) if active is not None else tuple(self.pending)
            job = next((job for job in jobs if job.report['id'] == identifier),
                       self.completed.get(identifier))
            if job is None:
                raise ValueError('Unknown or expired CP command ID')
            report = dict(job.report)
            if include_frames:
                report['frames'] = [frame.hex() for frame in job.frames]
            return report

    def commands(self):
        with self.condition:
            return dict(active=dict(self.active.report) if self.active is not None else None,
                        queued=[dict(job.report) for job in self.pending],
                        completed=[dict(job.report) for job in self.completed.values()])

    def execute(self, job):
        frames = []
        request = job.report
        tag = request['tag']
        exchange = CpExchange(self.relay, frames.append)
        try:
            if request['protocol'] == TSMP:
                kind, code, unit, error_reply = job.operation
                error = exchange.tsmp(kind, code, unit, tag, job.data, error_reply)
                header_size = TSMP_HEADER.size
                prefix = bytes((kind, code + 1))
            else:
                selector, = job.operation
                error = exchange.device_query(NODE_PC, PMEP, PMEP_HEADER.pack(0, tag, selector))
                header_size = PMEP_HEADER.size
                prefix = PMEP_HEADER.pack(1, tag, selector)
            reply = next(frame for frame in frames if frame[HEADER.size:].startswith(prefix))
            result, = WORD.unpack_from(reply, HEADER.size + header_size)
            outcome = dict(success=result == 0, result=result, frame_count=len(frames))
            if error is not None:
                outcome['transport_error'] = error
        except (OSError, LinkLost, RuntimeError, ValueError, StopIteration, struct.error) as error:
            outcome = dict(success=False, transport_error=str(error) or 'CP reply missing')
        return outcome, tuple(frames)

    def run(self):
        while True:
            with self.condition:
                self.condition.wait_for(lambda: self.closed or self.pending)
                if self.closed:
                    return
            with self.relay.cp_owner:
                with self.condition:
                    if self.closed:
                        return
                    if not self.pending:
                        continue
                    job = self.active = self.pending.popleft()
                    job.report.update(sent=True, target_pending=True)
                outcome, frames = self.execute(job)
            with self.condition:
                job.frames = frames
                job.report.update(target_pending=False, target_result=outcome)
                if not job.report['done']:
                    job.report.update(done=True, success=outcome['success'])
                self.remember(job)
                self.active = None
                self.publish_busy()

    def close(self):
        with self.condition:
            self.closed = True
            self.condition.notify()
        self.worker.join()


class ProtocolUses:
    """Stock's per-client application descriptions, separate from NETMP ownership."""

    def __init__(self):
        self.lock = threading.Lock()
        self.clients = set()
        self.uses = {}
        self.closed = False

    def connect(self, client):
        with self.lock:
            if self.closed:
                raise ValueError('The relay is shutting down')
            self.clients.add(client)

    def disconnect(self, client):
        with self.lock:
            self.clients.discard(client)
            for protocol in list(self.uses):
                self.clear(protocol, client)

    def clear(self, protocol, client):
        if protocol in self.uses:
            applications = self.uses[protocol]
            applications.pop(client, None)
            if not applications:
                del self.uses[protocol]

    def dispatch(self, client, request):
        if not isinstance(request, dict):
            raise ValueError('Expected a protocol-use request object')
        identifier, protocol, action = (request.get(key) for key in ('id', 'protocol', 'action'))
        if any(type(value) is not int or not 0 <= value <= 0xffffffff for value in (identifier, protocol)):
            raise ValueError('Expected unsigned 32-bit request and protocol IDs')
        with self.lock:
            if self.closed:
                raise ValueError('The relay is shutting down')
            applications = self.uses.get(protocol, {})
            if action == 'set':
                description = request.get('application')
                if not isinstance(description, str):
                    raise ValueError('Specify an application description string')
                others = [value for peer, value in applications.items() if peer is not client]
                applications.pop(client, None)
                applications[client] = description
                self.uses[protocol] = applications
                result = dict(applications=others)
            elif action == 'clear':
                self.clear(protocol, client)
                result = {}
            elif action == 'query':
                result = dict(applications=list(applications.values()))
            else:
                raise ValueError('Expected set, clear or query')
        client.send(dict(id=identifier, ok=result))

    def close(self):
        with self.lock:
            self.closed = True
            for client in self.clients:
                client.close()


class CpControlHandler(StreamRequestHandler):
    def handle(self):
        self.request.settimeout(RESPONSE_TIMEOUT)
        queue = self.server.cp_queue
        try:
            line = self.rfile.readline(CP_CONTROL_LINE + 1)
            if len(line) > CP_CONTROL_LINE or not line.endswith(b'\n'):
                raise ValueError('Expected one bounded JSON control request')
            request = json.loads(line)
            if not isinstance(request, dict):
                raise ValueError('Expected a CP control request object')
            action = request.get('action')
            if action in ('process-lock-session', 'protocol-use-session'):
                name = request.get('name')
                if not isinstance(name, str) or not name.strip():
                    raise ValueError('Specify a session name')
                session_type = action.removesuffix('-session')
                service = queue.relay.process_locks if session_type == 'process-lock' else queue.relay.protocol_uses
                with suppress(OSError):
                    LockSession(self.request, name).serve(self.rfile, service, CP_CONTROL_LINE, RESPONSE_TIMEOUT,
                                                          session_type=session_type)
                return
            if action == 'submit':
                result = queue.submit(request)
            elif action == 'status' and isinstance(request.get('id'), str):
                result = queue.status(request['id'], request.get('frames') is True)
            elif action == 'commands':
                result = queue.commands()
            elif action == 'busy':
                result = queue.busy_state()
            elif action == 'relay-info':
                result = queue.relay.server.interface_metadata
            elif action == 'cancel-current':
                result = queue.cancel()
            elif action == 'cancel-client' and isinstance(request.get('client'), str):
                result = queue.cancel(request['client'])
            elif action == 'logging-level':
                relay = queue.relay.server
                level = request.get('level', relay.logging_level)
                if type(level) is not int or not 0 <= level < len(LOG_LEVELS):
                    raise ValueError('Expected an SDK logging level from 0 to 6')
                if 'level' in request:
                    relay.logging_level = level
                result = dict(level=level, name=LOG_LEVELS[level])
            elif action == 'host-exec':
                relay = queue.relay.server
                if 'enabled' in request:
                    enabled = request['enabled']
                    if type(enabled) is not bool:
                        raise ValueError('Expected a boolean enabled value for host-exec')
                    result = dict(enabled=relay.set_host_exec_enabled(enabled))
                else:
                    result = dict(enabled=relay.host_exec_enabled())
            elif action == 'pcap':
                first, alternate = request.get('file'), request.get('alternate')
                rotate_at = request.get('rotate_bytes', 0)
                if first is None and alternate is None and rotate_at == 0:
                    result = self.server.packet_log.stop()
                elif (isinstance(first, str) and Path(first).is_absolute() and
                      (alternate is None or isinstance(alternate, str) and Path(alternate).is_absolute())):
                    result = self.server.packet_log.start(first, alternate, rotate_at)
                else:
                    raise ValueError('Expected absolute paths for the packet log')
            elif action == 'netlog':
                first = request.get('file')
                if not isinstance(first, str) or not Path(first).is_absolute():
                    raise ValueError('Expected an absolute path for the packet log')
                recorder = self.server.packet_log
                started = recorder.start(first, owner=self)
                try:
                    self.wfile.write(json.dumps(dict(ok=started)).encode() + b'\n')
                    self.request.settimeout(None)
                    self.rfile.read(1)
                finally:
                    result = recorder.stop(owner=self)
            else:
                raise ValueError('Unknown or incomplete CP control request')
            response = dict(ok=result)
        except (OSError, ValueError) as error:
            response = dict(error=str(error))
        try:
            self.wfile.write(json.dumps(response, separators=(',', ':')).encode() + b'\n')
        except OSError:
            pass


@contextmanager
def serve_cp_control(relay, path, unit=None):
    control = ThreadingUnixStreamServer(str(path), CpControlHandler, bind_and_activate=False)
    control.daemon_threads = True
    with control:
        control.server_bind()
        bound = path.lstat()
        try:
            path.chmod(0o600)
            control.server_activate()
            target = relay.primary if unit is None else relay.units[unit]
            control.cp_queue = CpQueue(target)
            control.packet_log = relay.packet_log
            thread = threading.Thread(target=control.serve_forever, daemon=True)
            thread.start()
            try:
                yield
            finally:
                target.process_locks.close()
                target.protocol_uses.close()
                control.shutdown()
                thread.join()
                control.cp_queue.close()
        finally:
            try:
                named = path.lstat()
            except FileNotFoundError:
                pass
            else:
                if (named.st_dev, named.st_ino) == (bound.st_dev, bound.st_ino):
                    path.unlink()


class Relay(BaseRequestHandler):
    def handle(self):
        self.link = None
        self.target = None
        self.connected = False
        self.client_name = ''
        self.selected_hardware_id = None
        self.registered = {}
        self.outgoing = Queue(maxsize=64)
        self.wake_read, self.wake_write = socket.socketpair()
        self.wake_read.setblocking(False)
        self.wake_write.setblocking(False)
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.request = CapturedStream(self.request, self.server.packet_log)
        try:
            if read_exact(self.request, 4, time.monotonic() + RESPONSE_TIMEOUT) != b'DECI':
                return
            self.request.sendall(HELLO.pack(HELLO_MAGIC, HELLO.size, *RELAY_HELLO_WORDS))
            self.server.log(4, f'SDK session opened from {self.client_address[0]}')
            self.forward()
        except ConnectionError:
            pass
        except (OSError, RuntimeError, ValueError) as error:
            self.server.log(1, str(error))
        finally:
            try:
                self.release()
            finally:
                try:
                    for target in self.server.units.values():
                        target.cp_stream.forget_power(self)
                finally:
                    self.wake_read.close()
                    self.wake_write.close()

    def close_socket(self):
        try:
            self.request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def emit_packet(self, packet):
        if not self.server.shared_mode:
            self.request.sendall(packet)
        else:
            self.queue_packet(packet)

    def queue_packet(self, packet):
        try:
            self.outgoing.put_nowait(packet)
            self.wake_write.send(b'\0')
        except BlockingIOError:
            pass
        except (Full, OSError):
            self.close_socket()

    def send_outgoing(self):
        try:
            self.wake_read.recv(65536)
        except BlockingIOError:
            pass
        self.request.settimeout(RESPONSE_TIMEOUT)
        while True:
            try:
                packet = self.outgoing.get_nowait()
            except Empty:
                break
            self.request.sendall(packet)

    def release(self):
        self.disconnect()
        self.selected_hardware_id = None
        if self.link is None:
            return
        target, self.target = self.target, None
        if target.shared is not None:
            target.shared.detach(self)
            target.cp_stream.stop_if_idle()
            self.link = None
            target.emit('unit_released', peer=self.client_address[0])
            return
        try:
            self.link.close()
        finally:
            self.link = None
            with target.cp_owner:
                target.exclusive_client = None
            try:
                target.emit('unit_released', peer=self.client_address[0])
            finally:
                target.owner.release()

    def emit_owner_lifecycle(self, kind, **fields):
        if self.server.owner_lifecycle and self.server.events is not None:
            self.target.emit(kind, owner_peer=self.client_address[:2],
                             relay_endpoint=self.request.getsockname()[:2], hardware_id=self.selected_hardware_id,
                             **fields)

    def identify_selected_target(self, packet):
        self.selected_hardware_id = None
        with suppress(ValueError, struct.error):
            entries, _ = read_properties(packet[HEADER.size + TSMP_HEADER.size:])
            self.selected_hardware_id = property_hardware_id(entries, self.target.unit)
        self.emit_packet(packet)

    def disconnect(self):
        target = self.target
        shared = target.shared if target is not None else None
        with shared.lock if shared is not None else nullcontext():
            if self.connected:
                target.emit('client_disconnected', client=self.client_name, peer=self.client_address[0])
            self.connected = False
            self.client_name = ''
            protocols = tuple(self.registered)
            self.registered.clear()
            if shared is not None and shared.link is not None:
                for protocol in protocols:
                    try:
                        shared.close_protocol(shared.canonical(protocol))
                    except (OSError, RuntimeError):
                        break

    def forward(self):
        while True:
            sources = [self.request, self.wake_read]
            if not self.server.shared_mode and self.connected:
                sources.append(self.link)
            ready, _, _ = select.select(sources, [], [])
            if self.wake_read in ready:
                self.send_outgoing()
            if self.link in ready:
                data = self.link.recv(65536)
                if not data:
                    return
                self.forward_usb(data)
            if self.request in ready:
                with self.request.capture_deci_request():
                    packet = read_packet(self.request, time.monotonic() + RESPONSE_TIMEOUT)
                self.dispatch(*packet)

    def forward_usb(self, data):
        for src, dst, protocol, reserved, payload in self.usb_stream.packets(data):
            self.target.direct_traffic.count(False, HEADER.size + len(payload))
            self.target.observe_process_packet(src, protocol, payload)
            if src == NODE_VITA_USB and protocol == PROTOCOL_DCMP:
                if len(payload) >= 24 and payload[:2] == b'\x02\x01':
                    route, version, limit = struct.unpack_from('<3I', payload, 4)
                    node, = struct.unpack_from('<H', payload, 16)
                    flags = payload[20]
                    if flags & 1:
                        self.routes[route] = node
                        self.route_versions[route] = (version, limit)
                    else:
                        self.routes.pop(route, None)
                        self.route_versions.pop(route, None)
                    if route in AUTO_OPEN_PROTOCOLS:
                        self.native_flags[route] = flags
                        if not flags & 1:
                            self.native_open.discard(route)
                        self.open_registered_protocol(route)
                elif len(payload) >= 12 and payload[:2] == b'\x02\x02':
                    route, alias = struct.unpack_from('<II', payload, 4)
                    self.aliases[alias] = route
            self.request.settimeout(RESPONSE_TIMEOUT)
            self.request.sendall(encode_packet(src, dst, protocol, payload, reserved))

    def send_usb(self, packet):
        self.link.sendall(packet)
        self.target.direct_traffic.count(True, len(packet))

    def open_registered_protocol(self, protocol):
        if (protocol in self.registered and self.native_flags.get(protocol, 0) & 3 == 1
                and protocol not in self.native_open):
            # NETMP registration is host-side. Open the announced target protocol over DCMP.
            payload = struct.pack('<BBHI', 0, 4, 0, protocol)
            self.send_usb(encode_packet(NODE_PC, self.routes[protocol], PROTOCOL_DCMP, payload))
            self.native_open.add(protocol)

    def dispatch(self, header, src, dst, protocol, payload):
        if dst == MANAGEMENT_NODE and protocol == TSMP:
            if len(payload) < TSMP_HEADER.size:
                raise ValueError('Truncated SDK target manager request')
            kind, code, reserved, unit, tag = TSMP_HEADER.unpack_from(payload)
            self.server.log(5, f'TSMP {kind}/{code}, unit {unit}, tag {tag}')
            self.tsmp(kind, code, reserved, unit, tag, payload[TSMP_HEADER.size:])
        elif dst == MANAGEMENT_NODE and protocol == NETMP:
            if len(payload) < WORD.size:
                raise ValueError('Truncated SDK connection manager request')
            code, = WORD.unpack_from(payload)
            self.server.log(5, f'NETMP {code:#x}')
            self.netmp(code, payload[WORD.size:])
        elif dst == NODE_VITA_SDIO and protocol == TSMP:
            if not self.server.shared_mode or not self.connected:
                raise ValueError('Select a shared DevKit session before refreshing its Event Viewer schema')
            with self.target.cp_owner:
                self.target.cp_stream.refresh_event_schema(payload)
        elif dst == NODE_CP and protocol in (PMEP, BATTERY):
            if len(payload) < CP_DEVICE_HEADER.size:
                raise ValueError('Truncated CP device query')
            command, = WORD.unpack_from(payload)
            if command & 1 or (protocol == PMEP and (command or len(payload) != CP_DEVICE_HEADER.size)):
                raise ValueError('Invalid CP device query')
            target = self.target
            if target is None and len(self.server.units) == 1:
                target = self.server.primary
            if target is None:
                command, tag, selector = CP_DEVICE_HEADER.unpack_from(payload)
                reply = CP_DEVICE_HEADER.pack(command + 1, tag, selector) + WORD.pack(8)
                self.emit_packet(encode_packet(NODE_CP, src, protocol, reply))
                return
            with target.cp_owner:
                CpExchange(target, self.emit_packet).device_query(src, protocol, payload)
        elif self.connected:
            stream = self.target.cp_stream
            if stream.console is not None and console_channel(protocol) is not None:
                with self.target.cp_owner:
                    error = stream.console.send_input(self, protocol, payload) if stream.link is not None else 2
                if error is not None:
                    body = bytes((3, error, 0, 0)) + header
                    self.emit_packet(encode_packet(MANAGEMENT_NODE, src, PROTOCOL_DCMP, body))
                return
            if (stream.tmcp is not None and protocol == PROTOCOL_TMCP
                    and (dst == NODE_VITA_SDIO
                         or self.target.shared.sdio_routes.get(PROTOCOL_TMCP) == NODE_VITA_SDIO)):
                with self.target.cp_owner:
                    error = stream.tmcp.send_packet(self, payload) if stream.link is not None else 2
                if error is not None:
                    body = bytes((3, error, 0, 0)) + header
                    self.emit_packet(encode_packet(MANAGEMENT_NODE, src, PROTOCOL_DCMP, body))
                return
            if (shared := self.target.shared) is not None:
                shared.target_packet(self, header, src, protocol, payload)
                return
            if protocol == PROTOCOL_DCMP and payload[:2] in (b'\0\0', b'\0\x02'):
                self.usb_started = True
            if protocol == PROTOCOL_DCMP and len(payload) == 8 and payload[:2] == b'\0\x04':
                target, = WORD.unpack_from(payload, 4)
                if target in AUTO_OPEN_PROTOCOLS:
                    if target in self.native_open:
                        return
                    self.native_open.add(target)
            if src == 0:
                header = header[:4] + struct.pack('<H', NODE_PC) + header[6:]
            self.send_usb(header + payload)
        else:
            raise ValueError('Select and connect a DevKit unit before sending target packets')

    def tsmp(self, kind, code, _reserved, unit, tag, data):
        answer = WORD.pack(1)
        operation = kind, code
        target = self.server.units.get(unit)
        if (kind, code) == (1, 0):
            units = [number for number, candidate in self.server.units.items() if candidate.present()]
            answer = UNIT_LIST.pack(0, len(units), 0) + b''.join(WORD.pack(number) for number in units)
        elif operation == (2, 0) and target is not None:
            if self.target is not None:
                answer = WORD.pack(int(self.target is not target))
            elif (shared := target.shared) is not None:
                if shared.attach(self):
                    self.link, self.target = shared, target
                    target.emit('unit_selected', peer=self.client_address[0])
                    answer = WORD.pack(0)
            elif target.owner.acquire(blocking=False):
                try:
                    self.link = target.open_direct()
                except (OSError, RuntimeError):
                    target.owner.release()
                else:
                    self.target = target
                    with target.cp_owner:
                        target.exclusive_client = self
                    self.routes = {PROTOCOL_DCMP: NODE_VITA_USB, PROTOCOL_LOADP: NODE_VITA_USB}
                    self.route_versions = {}
                    self.aliases = {}
                    self.usb_stream = Deci4pStream(None, None)
                    self.usb_started = False
                    self.native_flags = {}
                    self.native_open = set()
                    target.emit('unit_selected', peer=self.client_address[0])
                    answer = WORD.pack(0)
        elif operation == (2, 2) and target is not None and self.target is target:
            self.release()
            answer = WORD.pack(0)
        elif target is not None and operation == (3, 8) and not data:
            answer = (WORD.pack(0) + target.cp_traffic.info(target.usb(CP_USB_PRODUCT))
                      + target.direct_traffic.info(target.usb(USB_PRODUCT)))
        elif target is None and operation == (7, 4):
            validate_cp_tsmp(kind, code, data)
            # Stock NetworkManager returns result and provider count to this requester.
            answer = struct.pack('<II', TSMP_NO_UNIT, 0)
        elif (target is not None and operation in CP_TSMP_OPERATIONS
              and (operation != (5, 8) or not data)):
            error_reply = validate_cp_tsmp(kind, code, data)
            deliver = self.emit_packet
            if (self.server.owner_lifecycle and operation == (3, 0) and target is self.target and not self.connected
                    and data == WORD.pack(1) + encode_string('CPID')):
                # A registered owner reads the selected unit's CPID again
                # between TSMP selection and the NETMP connection request.
                deliver = self.identify_selected_target
            with target.cp_owner:
                exchange = CpExchange(target, deliver)
                exchange.tsmp(kind, code, unit, tag, data, error_reply,
                              power_client=self if operation == (4, 2) else None)
            return
        self.emit_packet(unit_packet(kind, code + 1, unit, tag, answer))

    def netmp(self, code, data):
        if self.server.shared_mode:
            target = self.target or self.server.primary
            answer = target.shared.netmp(self, code, data)
            if code == 0 and answer == WORD.pack(0):
                target.cp_stream.start()
            self.emit_packet(encode_packet(0, MANAGEMENT_NODE, NETMP, WORD.pack(code + 1) + answer))
            return
        answer = WORD.pack(1)
        start_usb = False
        if code == 0 and self.link is not None:
            self.client_name, end = read_string(data)
            if end != len(data):
                raise ValueError('Unexpected bytes after the SDK client name')
            if not self.connected:
                self.target.emit('client_connected', client=self.client_name, peer=self.client_address[0])
                self.emit_owner_lifecycle('owner_session_opened', client=self.client_name)
            self.connected = True
            answer = WORD.pack(0)
        elif code == 2 and self.link is not None:
            full = any(protocol < 0x80000000 for protocol in self.registered)
            name = self.client_name
            self.disconnect()
            if full and not data:
                self.emit_owner_lifecycle('owner_connection_demoted', client=name, operation='disconnect')
            answer = WORD.pack(0)
        elif code in (4, 6) and self.connected and len(data) == WORD.size:
            protocol, = WORD.unpack(data)
            if code == 4:
                self.registered.setdefault(protocol, time.monotonic())
                start_usb = not self.usb_started
                if not start_usb and protocol in AUTO_OPEN_PROTOCOLS:
                    self.open_registered_protocol(protocol)
            else:
                removed = self.registered.pop(protocol, None)
                if (removed is not None and protocol < 0x80000000
                        and not any(item < 0x80000000 for item in self.registered)):
                    self.emit_owner_lifecycle('owner_connection_demoted', client=self.client_name,
                                              operation='unregister')
            # The SDK validates both words in REGISTER_RES and UNREGISTER_RES.
            answer = struct.pack('<II', 0, protocol)
        elif code == 8 and self.connected:
            name = encode_string(self.client_name)
            now = time.monotonic()
            answer = ROUTE_LIST.pack(0, len(self.registered)) + b''.join(
                struct.pack('<II', protocol, int(now - started)) + name
                for protocol, started in self.registered.items())
        elif code == 10 and self.connected:
            answer = route_table(self.routes, self.aliases, self.route_versions)
        self.request.sendall(encode_packet(0, MANAGEMENT_NODE, NETMP, WORD.pack(code + 1) + answer))
        if start_usb:
            # Stock clients wait for NETMP routes before sending a target
            # command. DfMgr replays its current protocols on link connect.
            self.usb_started = True
            for protocol in AUTO_OPEN_PROTOCOLS:
                self.routes.pop(protocol, None)
                self.route_versions.pop(protocol, None)
            self.native_flags.clear()
            self.native_open.clear()
            for command in (1, 0):
                self.send_usb(encode_packet(NODE_PC, NODE_VITA_USB, PROTOCOL_DCMP,
                                            bytes((0, command, 0, 0))))


class RelayUnit:
    """Isolate the two physical links and their ownership for one SDK unit."""

    def __init__(self, server, unit, paths, shared):
        self.server = server
        self.unit = unit
        self.paths = paths
        self.cp_console = server.cp_console
        self.process_locks = ProcessLocks()
        self.protocol_uses = ProtocolUses()
        self.owner = threading.Lock()
        self.exclusive_client = None
        self.shared = SharedUnit(self) if shared else None
        self.cp_owner = threading.RLock()
        self.cp_stream = CpStream(self)
        self.cp_traffic = UsbTraffic()
        self.direct_traffic = UsbTraffic()
        self.local_device = None
        self.log = server.log

    def usb(self, product):
        if self.paths is None:
            return find_usb_device(product)
        return find_usb_device(product, self.paths[product])

    def direct_present(self):
        return connected_usb() if self.paths is None else self.usb(USB_PRODUCT) is not None

    def present(self):
        return self.direct_present() or self.usb(CP_USB_PRODUCT) is not None

    def open_direct(self):
        return UsbLink(**self.device_options(USB_PRODUCT))

    def open_cp(self):
        return ConsoleUsbLink(USB_VENDOR, CP_USB_PRODUCT, **self.device_options(CP_USB_PRODUCT))

    def device_options(self, product):
        if self.paths is None:
            return {}
        device = self.usb(product)
        if device is None:
            raise OSError(f'USB device {product:#06x} is absent for relay unit {self.unit:#x}')
        return dict(device=device)

    @contextmanager
    def cp_options(self):
        if self.paths is None:
            yield {}
        else:
            with closing(self.open_cp()) as link:
                yield dict(link=link)

    def emit(self, kind, **fields):
        self.server.emit(kind, unit=self.unit, **fields)

    def observe_process_packet(self, source, protocol, payload):
        if (source == NODE_VITA_USB and protocol == PROTOCOL_LOADP and len(payload) >= 4
                and payload[1] in (0x80, 0x81, 0x82, 0x84)):
            with suppress(ValueError, struct.error):
                notice = process_notice(payload, payload[1])
                self.process_locks.process_finished(notice['pid'])

    def observe_presence(self):
        try:
            cp = self.usb(CP_USB_PRODUCT)
        except (OSError, RuntimeError, ValueError):
            return
        device = (cp.bus, cp.address) if cp is not None else None
        if device == self.local_device:
            return
        if self.local_device is not None:
            bus, address = self.local_device
            self.log(3, f'DevKit CP disconnected from USB {bus}:{address}')
            self.emit('local_target_unplugged', bus=bus, address=address)
        if device is not None:
            bus, address = device
            self.log(3, f'DevKit CP connected at USB {bus}:{address}')
            self.emit('local_target_plugged_in', bus=bus, address=address)
        self.local_device = device


class RelayServer(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, endpoint, events=None, *, shared=False, units=None, cp_console=False, owner_lifecycle=False,
                 registry=None):
        if cp_console and not shared:
            raise ValueError('CP console forwarding requires shared relay mode')
        self.packet_log = PacketLog()
        self.logging_level = 2
        self.host_exec_lock = threading.Lock()
        if registry is None:
            self.registry = None
            self._host_exec_enabled = False
        else:
            self.registry = registry if isinstance(registry, TargetRegistry) else TargetRegistry(registry)
            self._host_exec_enabled = self.registry.host_exec_enabled()
        self.interface_metadata = component_identity('target-manager-relay', __file__)
        self.interface_metadata['network_manager_version'] = greeting_version(RELAY_HELLO_WORDS)
        self.units = {}
        super().__init__(endpoint, Relay)
        self.shared_mode = shared
        self.cp_console = cp_console
        self.owner_lifecycle = owner_lifecycle
        self.events = events
        self.event_lock = threading.Lock()
        self.units = {unit: RelayUnit(self, unit, paths, shared)
                      for unit, paths in sorted((units or {UNIT_ID: None}).items())}
        self.primary = next(iter(self.units.values()))
        # Keep the single-unit relay and local control entry points compatible.
        self.owner = self.primary.owner
        self.shared = self.primary.shared
        self.cp_owner = self.primary.cp_owner
        self.cp_stream = self.primary.cp_stream
        self.cp_traffic = self.primary.cp_traffic
        self.direct_traffic = self.primary.direct_traffic
        self.process_locks = self.primary.process_locks
        self.observe_process_packet = self.primary.observe_process_packet

    def log(self, level, message):
        if level <= self.logging_level:
            print(f'tm_relay: {message}', file=sys.stderr)

    def host_exec_enabled(self):
        with self.host_exec_lock:
            if self.registry is not None:
                self._host_exec_enabled = self.registry.host_exec_enabled()
            return self._host_exec_enabled

    def set_host_exec_enabled(self, enabled):
        if type(enabled) is not bool:
            raise ValueError('Expected a boolean enabled value for host-exec')
        with self.host_exec_lock:
            if self.registry is not None:
                self.registry.set_host_exec_enabled(enabled)
            self._host_exec_enabled = enabled
            return enabled

    def server_close(self):
        try:
            for target in self.units.values():
                target.process_locks.close()
                target.protocol_uses.close()
            self.packet_log.stop()
        finally:
            super().server_close()

    def emit(self, kind, **fields):
        if self.events is not None:
            with self.event_lock:
                row = dict(kind=kind, utc_us=time.time_ns() // 1000, **fields)
                try:
                    if self.events is not None:
                        self.events.write(json.dumps(row, separators=(',', ':')) + '\n')
                        self.events.flush()
                except (OSError, ValueError) as error:
                    self.events = None
                    self.log(1, f'event log failed ({error})')

    def service_actions(self):
        if self.events is not None:
            for target in self.units.values():
                target.observe_presence()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bind', default='127.0.0.1', help='TCP and UDP listen address')
    parser.add_argument('--port', type=int, default=PORT)
    parser.add_argument('--events', type=Path, help='write host connection and local target notifications as JSONL')
    parser.add_argument('--owner-lifecycle-events', action='store_true',
                        help='include owner release endpoints and selected unit identity in the --events journal')
    parser.add_argument('--shared', action='store_true', help='share the target via native per-protocol registrations')
    parser.add_argument('--cp-console', action='store_true', help='route registered TTYP through the shared CP reader')
    parser.add_argument('--cp-control', type=Path, help='listen on this local socket for relay control commands')
    parser.add_argument('--registry', type=Path,
                        help='DevKit registry file for persisted server settings such as EnableHostExec')
    parser.add_argument('--usb-unit', action='append', nargs=3, default=[], metavar=('ID', 'CP_PATH', 'VITA_PATH'),
                        help='serve one explicit pair of physical USB port paths, such as 1-2.3')
    parser.add_argument('--cp-control-unit', type=lambda value: int(value, 0), metavar='ID',
                        help='choose the unit served by --cp-control (default: lowest configured ID)')
    args = parser.parse_args()
    if not 0 < args.port < 65536:
        parser.error('Expected a valid port')
    if args.cp_console and not args.shared:
        parser.error('--cp-console requires --shared')
    if args.owner_lifecycle_events and args.events is None:
        parser.error('--owner-lifecycle-events requires --events')
    try:
        units = usb_units(args.usb_unit)
    except ValueError as error:
        parser.error(str(error))
    configured_ids = units or {UNIT_ID}
    if args.cp_control_unit is not None and (args.cp_control is None or args.cp_control_unit not in configured_ids):
        parser.error('--cp-control-unit needs --cp-control and a configured unit ID')
    endpoint = args.bind, args.port
    event_output = args.events.open('x') if args.events else nullcontext()

    def stop_relay(_signal, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop_relay)
    with (event_output as events, UDPServer(endpoint, Discovery) as discovery,
          RelayServer(endpoint, events, shared=args.shared, units=units, cp_console=args.cp_console,
                      owner_lifecycle=args.owner_lifecycle_events,
                      registry=args.registry if args.registry is not None else target_registry_path()) as relay):
        discovery.packet_log = relay.packet_log
        control = serve_cp_control(relay, args.cp_control, args.cp_control_unit) if args.cp_control else nullcontext()
        with control:
            udp = threading.Thread(target=discovery.serve_forever, daemon=True)
            udp.start()
            try:
                print(f'PSP2 network relay listening on {args.bind}:{args.port}', flush=True)
                relay.serve_forever()
            finally:
                discovery.shutdown()
                udp.join()


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as error:
        sys.exit(f'tm_relay: {error}')
