"""Target Manager network diagnostics and emulation over the native DBGP network group."""
import re
import socket
import struct
import time

from dbgp import REPLY


NET_GROUP = 0x70
INTERFACES = ('lo0', 'eth0', 'wlan0', 'bt0', 'phone0', 'pppoe')
EMULATION_INTERFACES = ('eth0', 'wlan0')
EMULATION_PRESETS = range(1, 5)
EMULATION_SIZE = 512
COUNTER_NAMES = ('bytes', 'packets', 'broadcast_bytes', 'broadcast_packets',
                 'multicast_bytes', 'multicast_packets')
EMULATION_FIELDS = (
    'drop_rate_percent', 'drop_duration_ms', 'pass_duration_ms', 'delay_ms',
    'delay_jitter_ms', 'reorder_rate_percent', 'reorder_delay_ms', 'duplication_rate_percent',
    'bits_per_second_limit', 'minimum_packet_bytes', 'maximum_packet_bytes',
    'system_policy_pattern', 'game_policy_pattern',
)
EMULATION_DATA = struct.Struct('<8HI2H2I')
SDK_EMULATION_FIELDS = (
    'drop_rate', 'drop_duration', 'pass_duration', 'delay_time', 'delay_jitter', 'order_rate',
    'order_delay_time', 'duplication_rate', 'bps_limit', 'lower_size_limit', 'upper_size_limit',
    'system_policy_pattern', 'game_policy_pattern',
)
SDK_EMULATION_HEADER = ('version', 'option_number', 'current_version', 'result', 'flags', 'seed')
SOCKET_LIST = struct.Struct('<3I')
SOCKET_INFO = struct.Struct('<32sIIbb2xii4s4s4HII32x')
SOCKET_STATES = ('unknown', 'closed', 'opened', 'listen', 'syn_sent', 'syn_received',
                 'established', 'fin_wait_1', 'fin_wait_2', 'close_wait', 'closing',
                 'last_ack', 'time_wait')
SOCKET_TYPES = {1: 'tcp', 2: 'udp', 3: 'raw', 6: 'udp2p', 10: 'tcp2p'}
SOCKET_DISPLAY_FLAGS = (1, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000)


def ipv4_words(data):
    # DFNETM serializes the SDK's octet-ordered integers as little-endian words.
    return [socket.inet_ntoa(data[i:i + 4][::-1]) for i in range(0, len(data), 4)]


def interface_info(data, interface_id):
    if len(data) != 268 or struct.unpack_from('<II', data) != (interface_id, 260):
        raise ValueError('Invalid DBGP network interface reply')
    record = data[8:]
    name, parent, index, parent_index = struct.unpack_from('<16s16sII', record)
    flags, kind = struct.unpack_from('<II', record, 72)
    mtu, maximum_mtu = struct.unpack_from('<II', record, 88)
    addresses = [dict(zip(('address', 'broadcast', 'destination', 'netmask'), ipv4_words(record[i:i + 16])))
                 for i in (40, 56)]
    counters = {}
    for name_in_report, offset, tail in (
            ('driver_tx', 96, ('errors', 'drops')), ('driver_rx', 128, ('drops', 'errors')),
            ('emulation_tx', 160, ('drops', 'errors')), ('emulation_rx', 192, ('drops', 'errors'))):
        counters[name_in_report] = dict(zip(COUNTER_NAMES + tail, struct.unpack_from('<8I', record, offset)))
    connection, idle = struct.unpack_from('<II', record, 224)
    link, emulation = struct.unpack_from('<II', record, 252)
    return dict(name=name.split(b'\0', 1)[0].decode('utf-8', 'replace'), index=index,
                destination_name=parent.split(b'\0', 1)[0].decode('utf-8', 'replace'),
                destination_index=parent_index, flags=flags, type=kind, mtu=mtu,
                maximum_mtu=maximum_mtu, mac_address=record[80:86].hex(':'),
                addresses=addresses, link_status=link, emulation_status=emulation,
                intermittent_connection_status=connection, intermittent_connection_unsent_seconds=idle,
                **counters)


def sdk_interface_text(info, interface_id):
    pppoe = interface_id == INTERFACES.index('pppoe') + 1
    kind = {1: 'ethernet', 2: 'wlan', 3: 'bluetooth', 4: 'phone'}.get(info['type'], info['type'])
    fields = (
        ('Name . . . . . . . . . . . . . . . . .', info['name']),
        ('Destination. . . . . . . . . . . . . .', info['destination_name'] if pppoe else 'n/a'),
        ('Index. . . . . . . . . . . . . . . . .', info['index']),
        ('Destination Index. . . . . . . . . . .', info['destination_index'] if pppoe else 'n/a'),
        ('Flags. . . . . . . . . . . . . . . . .', f"{info['flags']:08x}"),
        ('Type . . . . . . . . . . . . . . . . .', kind),
        ('MTU. . . . . . . . . . . . . . . . . .', info['mtu']),
        ('Max MTU. . . . . . . . . . . . . . . .', info['maximum_mtu']),
        ('Intermittent Connection Mode Status. .', info['intermittent_connection_status']),
        ('ICM Unsent Timer . . . . . . . . . . .', info['intermittent_connection_unsent_seconds']),
        ('Link Status. . . . . . . . . . . . . .', info['link_status']),
        ('Emulation Status . . . . . . . . . . .', info['emulation_status']),
        ('Physical Address . . . . . . . . . . .', info['mac_address'].replace(':', '-')),
    )
    lines = [f'{label} : {value}' for label, value in fields]
    for heading, addresses in zip(('Interface', 'Auto IP'), info['addresses']):
        lines.extend(('', heading))
        for label, key in (
                ('Address. . . . . . . . . . . . . . . .', 'address'),
                ('Destination Address. . . . . . . . . .', 'destination'),
                ('Broadcast Address. . . . . . . . . . .', 'broadcast'),
                ('Net Mask . . . . . . . . . . . . . . .', 'netmask')):
            lines.append(f'{label} : {addresses[key]}')
    # The stock formatter repeats the Tx label for its emulator Rx values.
    for heading, key in (('Driver Statistics (Tx)', 'driver_tx'), ('Driver Statistics (Rx)', 'driver_rx'),
                         ('Emulator Statistics (Tx)', 'emulation_tx'), ('Emulator Statistics (Tx)', 'emulation_rx')):
        lines.extend(('', heading, ''))
        counters = info[key]
        for label, counter in (
                ('All Bytes. . . . . . . . . . . . . . .', 'bytes'),
                ('All Packets. . . . . . . . . . . . . .', 'packets'),
                ('Broadcast Bytes. . . . . . . . . . . .', 'broadcast_bytes'),
                ('Broadcast Packets. . . . . . . . . . .', 'broadcast_packets'),
                ('Multicast Bytes. . . . . . . . . . . .', 'multicast_bytes'),
                ('Multicast Packets. . . . . . . . . . .', 'multicast_packets'),
                ('Dropped Packets. . . . . . . . . . . .', 'drops'),
                ('Error Packets. . . . . . . . . . . . .', 'errors')):
            lines.append(f'{label} : {counters[counter]}')
    return '\n'.join(lines) + '\n'


def sdk_resolver_text(info):
    return (f"Primary DNS . . . . . . .  : {info['primary_dns']}\n"
            f"Secondary DNS . . . . . .  : {info['secondary_dns']}\n")


def sdk_network_system_text(info):
    return (f"Minimum Free Memory . . .  : {info['minimum_free_memory_bytes']}\n"
            f"Current Free Memory . . .  : {info['free_memory_bytes']}\n"
            f"Packet Count. . . . . . .  : {info['packet_count']}\n"
            f"Packet QoS Count. . . . .  : {info['qos_packet_count']}\n")


def socket_info(data, expected_pid):
    if len(data) < SOCKET_LIST.size:
        raise ValueError('Truncated DBGP socket list')
    pid, count, width = SOCKET_LIST.unpack_from(data)
    if (pid != expected_pid or len(data) != SOCKET_LIST.size + count * SOCKET_INFO.size
            or (count and width != SOCKET_INFO.size)):
        raise ValueError('Invalid DBGP socket list extent or process')
    sockets = []
    for (name, owner, sid, kind, policy, recv_queue, send_queue, local, remote_address,
         local_port, remote_port, local_virtual_port, remote_virtual_port, state,
         flags) in SOCKET_INFO.iter_unpack(data[SOCKET_LIST.size:]):
        sockets.append(dict(name=name.partition(b'\0')[0].decode('utf-8', errors='replace'),
                            pid=owner, id=sid, type=kind, policy=policy,
                            receive_queue_bytes=recv_queue, send_queue_bytes=send_queue,
                            local_address=ipv4_words(local)[0], local_port=local_port,
                            remote_address=ipv4_words(remote_address)[0], remote_port=remote_port,
                            local_virtual_port=local_virtual_port, remote_virtual_port=remote_virtual_port,
                            state=state, state_name=SOCKET_STATES[state] if state < len(SOCKET_STATES) else None,
                            flags=flags))
    return sockets


def format_socket_endpoint(address, port, virtual_port):
    endpoint = f"{'*' if address == '0.0.0.0' else address}:{port}"
    return f'{endpoint}:v{virtual_port}' if virtual_port else endpoint


def format_socket_report(sockets):
    lines = []
    for row in sockets:
        sid = (row['id'] ^ 0x80000000) - 0x80000000
        policy = row['policy'] & 0xffffffff
        socket_type = f"({SOCKET_TYPES.get(row['type'], 'unk')},{policy:2d})"
        flags = ''.join('*' if row['flags'] & mask else '.' for mask in SOCKET_DISPLAY_FLAGS)
        receive = row['receive_queue_bytes'] & 0xffffffff
        send = row['send_queue_bytes'] & 0xffffffff
        state = 'STATE_CLOSING' if row['state'] == 10 else (row['state_name'] or 'unknown').upper()
        lines.append(f'ID: {sid:3d} {socket_type:<8}  {flags} '
                     f"R-Q: {receive:<6d} S-Q: {send:<6d} {state:<12} {row['name']}")
        local = format_socket_endpoint(row['local_address'], row['local_port'], row['local_virtual_port'])
        remote = format_socket_endpoint(row['remote_address'], row['remote_port'], row['remote_virtual_port'])
        lines.append(f'  Local: {local:<24}  Remote: {remote:<24}')
    return '\n'.join(lines)


def emulation_direction(data, offset):
    fields = dict(zip(EMULATION_FIELDS, EMULATION_DATA.unpack_from(data, offset)))
    fields['policy_flags'] = list(struct.unpack_from('<64H', data, offset + EMULATION_DATA.size))
    return fields


def emulation_report(name, parameters):
    if len(parameters) != EMULATION_SIZE:
        raise ValueError(f'Expected exactly {EMULATION_SIZE} native network emulation parameter bytes')
    version, option, current_version, result, flags = struct.unpack_from('<4HI', parameters)
    seed, = struct.unpack_from('<I', parameters, 464)
    return dict(interface=name, version=version, option=option, current_version=current_version,
                result=result, flags=flags, seed=seed, send=emulation_direction(parameters, 16),
                receive=emulation_direction(parameters, 240))


def sdk_emulation_integer(value, bits, name):
    literal = str(value).strip()
    if not re.fullmatch(r'[+-]?(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)', literal):
        raise ValueError(f'Invalid integer in SDK network emulation field {name!r}')
    number = literal.lstrip('+-')
    base = 16 if number.lower().startswith('0x') else 8 if number.startswith('0') else 10
    value = int(literal, base)
    limit = (1 << bits) - 1
    if not -limit <= value <= limit:
        raise ValueError(f'SDK network emulation field {name!r} does not fit {bits} bits')
    return value & limit


def encode_sdk_emulation(document):
    entry = document.get('SceNetEmulationParam') if isinstance(document, dict) else None
    if not isinstance(entry, dict):
        raise ValueError('Expected an SDK SceNetEmulationParam profile')
    packed = bytearray(EMULATION_SIZE)
    header = [sdk_emulation_integer(entry.get(field), 16 if index < 4 else 32, field)
              for index, field in enumerate(SDK_EMULATION_HEADER)]
    struct.pack_into('<4HI', packed, 0, *header[:5])
    struct.pack_into('<I', packed, 464, header[5])
    for key, offset in (('send', 16), ('recv', 240)):
        direction = entry.get(key)
        if not isinstance(direction, dict):
            raise ValueError(f'Expected SDK network emulation {key!r} parameters')
        values = [sdk_emulation_integer(direction.get(field), 32 if index in (8, 11, 12) else 16, f'{key}.{field}')
                  for index, field in enumerate(SDK_EMULATION_FIELDS)]
        EMULATION_DATA.pack_into(packed, offset, *values)
        flags = direction.get('policy_flags')
        if not isinstance(flags, list) or len(flags) < 64:
            raise ValueError(f'Expected 64 SDK network emulation {key} policy flags')
        struct.pack_into('<64H', packed, offset + EMULATION_DATA.size,
                         *(sdk_emulation_integer(value, 16, f'{key}.policy_flags') for value in flags[:64]))
    return bytes(packed)


def read_sdk_emulation(path):
    try:
        import yaml
    except ImportError as error:
        raise ValueError('SDK network emulation YAML import requires PyYAML') from error
    with path.open('rb') as stream:
        try:
            document = next(yaml.load_all(stream, Loader=yaml.BaseLoader), None)
        except yaml.YAMLError as error:
            raise ValueError(f'Invalid SDK network emulation YAML profile: {error}') from error
    return encode_sdk_emulation(document)


def sdk_emulation_yaml(parameters):
    if len(parameters) != EMULATION_SIZE:
        raise ValueError(f'Expected exactly {EMULATION_SIZE} native network emulation parameter bytes')
    version, option, current_version, result, flags = struct.unpack_from('<4HI', parameters)
    seed, = struct.unpack_from('<I', parameters, 464)
    lines = ['SceNetEmulationParam:']
    lines.extend(f'  {field}: {value}' for field, value in zip(SDK_EMULATION_HEADER,
                 (version, option, current_version, result, flags, seed)))
    for key, offset in (('send', 16), ('recv', 240)):
        lines.append(f'  {key}:')
        for index, (field, value) in enumerate(zip(SDK_EMULATION_FIELDS, EMULATION_DATA.unpack_from(parameters, offset))):
            text = f'{value:#x}' if index in (8, 11, 12) else str(value)
            lines.append(f'    {field}: {text}')
        policy = struct.unpack_from('<64H', parameters, offset + EMULATION_DATA.size)
        for index in range(0, 64, 8):
            values = ', '.join(str(value) for value in policy[index:index + 8])
            prefix = '    policy_flags: [ ' if index == 0 else ' ' * 20
            lines.append(prefix + values + (' ]' if index == 56 else ', '))
    return '\n'.join(lines) + '\n'


def emulation_interface_id(name):
    if name not in EMULATION_INTERFACES:
        raise ValueError('Network emulation is available on eth0 and wlan0')
    return INTERFACES.index(name) + 1


class NetworkDiagnostics:
    def __init__(self, exchange):
        self.exchange = exchange

    @classmethod
    def for_pipe(cls, pipe):
        def exchange(request, matches):
            pipe.send(request)
            deadline = time.monotonic() + pipe.timeout
            while True:
                reply = pipe.receive(deadline)
                if matches(reply):
                    return reply
        return cls(exchange)

    def query(self, code, body=b'', *, group=NET_GROUP):
        # These unowned DBGP queries use version zero, with no common PID.
        response_code = bytes((group, code + 1))
        try:
            reply = self.exchange(bytes((0, group, code, 0)) + body, lambda item: item[1:3] == response_code)
        except TimeoutError as error:
            raise TimeoutError(f'DevKit did not reply to DBGP {group:#04x}/{code:#04x}') from error
        if len(reply) < REPLY.size:
            raise ValueError('Truncated DBGP network reply')
        _, _, _, _, _, _, result = REPLY.unpack_from(reply)
        if result:
            raise ValueError(f'DBGP query {group:#04x}/{code:#04x} failed with result {result:#010x}')
        return reply[REPLY.size:]

    def system(self):
        reply = self.query(0)
        if len(reply) != 16:
            raise ValueError('Invalid DBGP network system reply')
        minimum, current, packets, qos = struct.unpack('<4I', reply)
        return dict(minimum_free_memory_bytes=minimum, free_memory_bytes=current,
                    packet_count=packets, qos_packet_count=qos)

    def resolver(self):
        reply = self.query(6)
        if len(reply) != 8:
            raise ValueError('Invalid DBGP network resolver reply')
        primary, secondary = ipv4_words(reply)
        return dict(primary_dns=primary, secondary_dns=secondary)

    def interface(self, name):
        return self.interface_by_id(INTERFACES.index(name) + 1)

    def interface_by_id(self, interface_id):
        return interface_info(self.query(4, struct.pack('<I', interface_id)), interface_id)

    def sockets(self, pid):
        if not 0 < pid <= 0xffffffff:
            raise ValueError('Expected a native process ID')
        return socket_info(self.query(2, struct.pack('<I', pid)), pid)

    def emulation_parameters(self, name, option):
        interface_id = emulation_interface_id(name)
        if option != 0 and option not in EMULATION_PRESETS:
            raise ValueError('Expected a network emulation option from 0 to 4')
        return self.emulation_parameters_by_id(interface_id, option)

    def emulation_parameters_by_id(self, interface_id, option):
        reply = self.query(8, struct.pack('<II', interface_id, option))
        if len(reply) != EMULATION_SIZE + 8 or struct.unpack_from('<II', reply) != (interface_id, EMULATION_SIZE):
            raise ValueError('Invalid DBGP network emulation reply')
        return reply[8:]

    def emulation(self, name, option):
        return emulation_report(name, self.emulation_parameters(name, option))

    def set_emulation(self, name, parameters=None, *, preset=None):
        interface_id = emulation_interface_id(name)
        if preset is None:
            option = 0
        else:
            if preset not in EMULATION_PRESETS or parameters is not None:
                raise ValueError('Select one preset from 1 to 4')
            option = preset
            parameters = bytes(EMULATION_SIZE)
        self.set_emulation_by_id(interface_id, option, parameters)

    def set_emulation_by_id(self, interface_id, option, parameters):
        if parameters is None or len(parameters) != EMULATION_SIZE:
            raise ValueError(f'Expected exactly {EMULATION_SIZE} native network emulation parameter bytes')
        # The SDK uses selector zero for custom bytes. A nonzero selector applies a built-in preset.
        request = struct.pack('<III', interface_id, option, EMULATION_SIZE) + bytes(parameters)
        if self.query(0x0a, request):
            raise ValueError('Invalid DBGP network emulation acknowledgement')
