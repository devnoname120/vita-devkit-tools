#!/usr/bin/env python3
"""Read, record and control the SDK Battery Monitor service over CP USB or TCP."""
import argparse
import csv
import json
import math
import os
import re
import struct
import sys
import time
from contextlib import contextmanager
from ctypes import c_float
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from xml.etree import ElementTree as ET

from deci4p_wire import WORD, format_version, read_string
from devkit_console import LinkLost, USB_PRODUCT, USB_VENDOR, UsbLink, cp_exchange
from tm_network import PORT, NetworkLink


PMEP = 0x3000
BATTERY = 0x4000
HEADER = struct.Struct('<III')
BATTERY_VALUE = struct.Struct('<II')
CONFIG = struct.Struct('<II')
CHANNEL_SCALE = struct.Struct('<If')
POWER_SAMPLE = struct.Struct('<H')
VOLTAGE_SAMPLE = struct.Struct('<HHf')

# eBatteryValue, eUnits and BatteryHelper in the SDK Target Manager samples.
FIELDS = (
    ('BATTERY_TEMP', 'K', 0.1),
    ('BATTERY_VOLT', 'mV', 1),
    ('BATTERY_RM', 'mAh', 1),
    ('BATTERY_FCC', 'mAh', 1),
    ('BATTERY_AI', 'mA', 1),
    ('BATTERY_TTE', 'mins', 1),
    ('BATTERY_INTTEMP', 'K', 0.1),
    ('BATTERY_SOH', '%', 1),
    ('BATTERY_SOC', '%', 1),
)
FIELD_IDS = {field[0]: index for index, field in enumerate(FIELDS)}
# The SDK eBatteryValue reference specifies these two writable fields.
BATTERY_WRITE_LIMITS = {'BATTERY_RM': 2212, 'BATTERY_SOC': 100}
UNITS = {1: 'mA', 2: '°C'}
SDK_CHANNEL_UNITS = {1: 'MilliAmps', 2: 'Celcius'}
# PSP2BatteryMonitor 3.60 selects these four fields in BatteryProperties and BatteryData.
LOGGED_BATTERY_FIELDS = ('BATTERY_RM', 'BATTERY_FCC', 'BATTERY_TTE', 'BATTERY_SOC')


def counted_records(data, record, operation):
    if len(data) < WORD.size:
        raise ValueError(f'Truncated {operation} count')
    count, = WORD.unpack_from(data)
    end = WORD.size + count * record.size
    if end > len(data):
        raise ValueError(f'{operation} count exceeds the reply length')
    return list(record.iter_unpack(data[WORD.size:end]))


def read_battery(data):
    records = counted_records(data, BATTERY_VALUE, 'battery value')
    values = dict(records)
    if len(values) != len(records):
        raise ValueError('Duplicate battery value IDs in the reply')
    return values


def format_battery(values):
    rows = []
    for key, raw in values.items():
        if 0 <= key < len(FIELDS):
            name, unit, scale = FIELDS[key]
            rows.append(dict(id=key, name=name, raw=raw, value=round(raw * scale, 1), unit=unit))
        else:
            rows.append(dict(id=key, raw=raw))
    return rows


def sdk_battery_text(values):
    # The stock .NET Framework formatter uses general numeric text with 15 significant digits.
    return ''.join(f'{name} := {values[key] * scale:.15g} {unit}\n'
                   for key, (name, unit, scale) in enumerate(FIELDS))


def read_config(data):
    if len(data) < CONFIG.size:
        raise ValueError('Truncated power channel configuration')
    config, count = CONFIG.unpack_from(data)
    channels = []
    at = CONFIG.size
    for index in range(count):
        if at + 2 * WORD.size > len(data):
            raise ValueError('Truncated power channel descriptor')
        size, name_size = CONFIG.unpack_from(data, at)
        end = at + size
        if size < 2 * WORD.size + CHANNEL_SCALE.size or end > len(data):
            raise ValueError('Invalid power channel extent')
        if name_size:
            name, scale_at = read_string(data[:end], at + WORD.size)
        else:
            name, scale_at = '', at + 2 * WORD.size
        if scale_at + CHANNEL_SCALE.size > end:
            raise ValueError('Truncated power channel scale')
        unit, scale = CHANNEL_SCALE.unpack_from(data, scale_at)
        if not math.isfinite(scale):
            raise ValueError('Invalid power channel scale')
        channels.append(dict(id=index, name=name, unit_code=unit, unit=UNITS.get(unit), scale=scale))
        at = end
    return dict(configuration=config, channels=channels)


def channel_records(channels, data, record, operation):
    readings = counted_records(data, record, operation)
    if len(readings) != len(channels):
        raise ValueError(f'{operation.capitalize()} count disagrees with the channel configuration')
    return zip(channels, readings)


def format_power(channels, data):
    return [dict(channel, raw=raw, value=raw * channel['scale'] if channel['unit'] else None)
            for channel, (raw,) in channel_records(channels, data, POWER_SAMPLE, 'power sample')]


def format_voltages(channels, data):
    return [dict(id=channel['id'], name=channel['name'], channel=reported, flags=flags,
                 volts=volts if flags and math.isfinite(volts) else None)
            for channel, (reported, flags, volts) in
            channel_records(channels, data, VOLTAGE_SAMPLE, 'voltage sample')]


def sdk_voltages_text(sequence, readings):
    return f'---\nSequence: {sequence}\n' + ''.join(
        f"{row['name']}: {row['volts'] if row['volts'] is not None else 0.0:.2f}\n"
        for row in readings)


def sdk_power_text(sequence, readings):
    lines = ['---', f'Sequence: {sequence}']
    for row in readings:
        unit = row['unit_code']
        if unit:
            # The SDK multiplies and formats a System.Single.
            value = c_float(row['raw'] * row['scale']).value
            text = f'{value:.2f}'
            if math.isinf(value):
                text = '-Infinity' if value < 0 else 'Infinity'
            lines.append(f"{row['name']}: {text} {SDK_CHANNEL_UNITS.get(unit, unit)}")
    return '\n'.join(lines) + '\n'


class Monitor:
    def __init__(self, selector=1, timeout=5.0, *, link=None, exchange=None):
        self.selector = selector
        self.timeout = timeout
        self.link = link
        self.exchange = exchange
        self.tag = 0
        self.sequence = 0

    @contextmanager
    def opened(self):
        if self.exchange is not None or self.link is not None:
            yield
            return
        link = UsbLink(USB_VENDOR, USB_PRODUCT)
        if not link.ok:
            raise OSError('The DevKit CP USB cable is missing')
        self.link = link
        try:
            yield
        finally:
            self.link = None
            link.close()

    def query_reply(self, protocol, command, first, second, data=b''):
        request = HEADER.pack(command, first, second) + data
        expected = HEADER.pack(command + 1, first, second)
        if self.exchange is not None:
            reply = self.exchange(protocol, request, expected)
        else:
            reply = cp_exchange(protocol, request, expected, self.timeout, link=self.link)
        if not reply.startswith(expected) or len(reply) < HEADER.size + WORD.size:
            raise ValueError('Invalid CP reply header or result extent')
        result, = WORD.unpack_from(reply, HEADER.size)
        return result, reply[HEADER.size + WORD.size:]

    def query(self, protocol, command, data=b''):
        tag = self.tag
        self.tag = (tag + 1) & 0xffffffff
        first, second = (self.selector, tag) if protocol == BATTERY else (tag, self.selector)
        result, body = self.query_reply(protocol, command, first, second, data)
        if result:
            raise ValueError(f'CP protocol {protocol:#x} command {command} failed with result {result:#x}')
        return body

    def version_words(self):
        data = self.query(PMEP, 0)
        if len(data) < 12 or len(data) % WORD.size:
            raise ValueError('Invalid CP version reply')
        return tuple(value for value, in WORD.iter_unpack(data))

    def version(self):
        protocol, package, board, *extra = self.version_words()
        versions = dict(protocol=format_version(protocol), package=format_version(package), board=board)
        # Stock applies the extension only if both recovery and flags are present.
        extended = len(extra) >= 2
        versions['flags'] = extra[1] if extended else 0
        versions['recovery_package'] = format_version(extra[0] if extended else 0)
        # ICPVersionInfo.Flags bit 0 describes the running CP firmware.
        versions['firmware_mode'] = 'unknown'
        if extended:
            versions['firmware_mode'] = 'recovery' if versions['flags'] & 1 else 'normal'
        if extra:
            versions['extra_words'] = extra[1:] if extended else extra
        return versions

    def supports_voltages(self):
        _, package, board, *_ = self.version_words()
        # PSP2BatteryMonitor checks the CP package and board before polling voltages.
        return (package, board) >= (0x01000700, 3)

    def battery(self, keys):
        data = WORD.pack(len(keys)) + b''.join(WORD.pack(key) for key in keys)
        values = read_battery(self.query(BATTERY, 4, data))
        if set(values) != set(keys):
            raise ValueError('The CP returned different battery value IDs from those requested')
        return {key: values[key] for key in keys}

    def config(self):
        return read_config(self.query(BATTERY, 0))

    def power(self):
        config = self.config()
        return format_power(config['channels'], self.query(BATTERY, 2))

    def voltages(self):
        config = self.config()
        return format_voltages(config['channels'], self.query(BATTERY, 18))

    def query_channel(self, command):
        sequence = self.sequence
        self.sequence = (sequence + 1) & 0xffffffff
        return sequence, *self.query_reply(BATTERY, command, self.selector, sequence)

    def channel_events(self, seconds, interval, show_power=True, show_voltage=False):
        """Stream replies to native sequenced power and voltage queries."""
        queries = [(2, 'power_data', format_power)] if show_power else []
        if show_voltage:
            queries.append((18, 'voltage_data', format_voltages))
        if not queries:
            raise ValueError('Select power data, voltage data or both')
        channels = self.config()['channels']
        stop = time.monotonic() + seconds
        while time.monotonic() < stop:
            poll = time.monotonic()
            for command, kind, decode in queries:
                sequence, result, data = self.query_channel(command)
                yield dict(kind=kind, sequence=sequence, result=result,
                           readings=[] if result else decode(channels, data),
                           timestamp=datetime.now(timezone.utc).isoformat())
            next_poll = poll + interval
            if next_poll >= stop:
                break
            time.sleep(max(0, next_poll - time.monotonic()))

    def ac(self):
        data = self.query(BATTERY, 12)
        if len(data) != WORD.size:
            raise ValueError('Invalid CP AC state reply')
        return bool(WORD.unpack(data)[0])

    def write_values(self, values):
        if not values or any(key not in FIELD_IDS.values() or not 0 <= value <= 0xffffffff
                             for key, value in values.items()):
            raise ValueError('Expected SDK battery fields with 32-bit unsigned raw values')
        payload = WORD.pack(len(values)) + b''.join(BATTERY_VALUE.pack(key, value)
                                                  for key, value in values.items())
        self.query(BATTERY, 6, payload)

    def set_values(self, values):
        self.write_values(values)
        return self.battery(list(values))

    def set_charge(self, level):
        if not 0 <= level <= 100:
            raise ValueError('Battery charge must be between 0 and 100 percent')
        key = FIELD_IDS['BATTERY_SOC']
        readback = self.set_values({key: level})[key]
        if readback != level:
            raise ValueError(f'The CP reported {readback}% after setting the charge to {level}%')
        return readback

    def set_ac(self, connected):
        self.query(BATTERY, 8, WORD.pack(int(connected)))
        readback = self.ac()
        if readback != connected:
            raise ValueError('The CP did not report the requested AC state')
        return readback


def write_xml_element(stream, element):
    stream.write(b'  ' + ET.tostring(element, encoding='utf-8') + b'\n')


def write_sample(stream, tag, readings):
    # The SDK timestamps replies on the host in UTC, with four digits for milliseconds.
    now = datetime.now(timezone.utc)
    sample = ET.Element(tag, Timestamp=f'{now:%H:%M:%S}:{now.microsecond // 1000:04d}')
    for attributes in readings:
        ET.SubElement(sample, 'Data', {key: str(value) for key, value in attributes.items()})
    write_xml_element(stream, sample)


def record(monitor, stream, seconds, interval):
    """Poll the CP and write the native Battery Monitor XML document."""
    channels = monitor.config()['channels']
    with_voltages = monitor.supports_voltages()
    keys = [FIELD_IDS[field] for field in LOGGED_BATTERY_FIELDS]
    stream.write(b'<?xml version="1.0" encoding="UTF-8"?>\n<BatteryMonitor Version="1">\n')
    channel_properties = ET.Element('PowerChannelProperties')
    for channel in channels:
        ET.SubElement(channel_properties, 'Channel', ID=str(channel['id']), Name=channel['name'],
                      ScaleFactor=str(channel['scale']), Units=channel['unit'] or '')
    write_xml_element(stream, channel_properties)
    battery_properties = ET.Element('BatteryProperties')
    for key in keys:
        ET.SubElement(battery_properties, 'Property', ID=str(key), Name=FIELDS[key][0])
    write_xml_element(stream, battery_properties)

    samples = 0
    deadline = time.monotonic() + seconds
    while True:
        next_poll = time.monotonic() + interval
        power = channel_records(channels, monitor.query(BATTERY, 2), POWER_SAMPLE, 'power sample')
        write_sample(stream, 'PowerData', (dict(Type=channel['id'], Value=raw)
                                           for channel, (raw,) in power if channel['unit']))
        battery = monitor.battery(keys)
        write_sample(stream, 'BatteryData', (dict(ID=key, Value=raw) for key, raw in battery.items()))
        if with_voltages:
            volts = channel_records(channels, monitor.query(BATTERY, 18), VOLTAGE_SAMPLE, 'voltage sample')
            write_sample(stream, 'VoltageData', (dict(Type=channel['id'], Value=value, Flags=flags)
                                                 for channel, (_, flags, value) in volts if channel['unit']))
        samples += 1
        now = time.monotonic()
        delay = max(0, next_poll - now)
        if now + delay >= deadline:
            break
        time.sleep(delay)
    stream.write(b'</BatteryMonitor>\n')
    return samples


def inspect_capture(filename):
    root = ET.parse(filename).getroot()
    if root.tag != 'BatteryMonitor' or root.get('Version') != '1':
        raise ValueError('Expected a BatteryMonitor version 1 XML file')
    channels = {}
    for node in root.findall('PowerChannelProperties/Channel'):
        key = int(node.attrib['ID'])
        scale = float(node.attrib['ScaleFactor'])
        if not math.isfinite(scale):
            raise ValueError(f'Invalid scale factor for power channel {key}')
        channels[key] = dict(id=key, name=node.attrib['Name'], unit=node.attrib['Units'], scale=scale)
    properties = [dict(id=int(node.attrib['ID']), name=node.attrib['Name'])
                  for node in root.findall('BatteryProperties/Property')]
    power = []
    for sample in root.findall('PowerData'):
        readings = []
        for node in sample.findall('Data'):
            key, raw = int(node.attrib['Type']), int(node.attrib['Value'])
            channel = channels.get(key, {})
            value = raw * channel['scale'] if channel.get('unit') else None
            readings.append(dict(channel, id=key, raw=raw, value=value))
        power.append(dict(timestamp=sample.attrib['Timestamp'], readings=readings))
    battery = []
    for sample in root.findall('BatteryData'):
        values = {int(node.attrib['ID']): int(node.attrib['Value']) for node in sample.findall('Data')}
        battery.append(dict(timestamp=sample.attrib['Timestamp'], readings=format_battery(values)))
    voltages = []
    for sample in root.findall('VoltageData'):
        readings = []
        for node in sample.findall('Data'):
            key, flags = int(node.attrib['Type']), int(node.attrib['Flags'])
            value = float(node.attrib['Value'])
            raw = value if math.isfinite(value) else None
            readings.append(dict(id=key, flags=flags, raw=raw, volts=raw if flags else None))
        voltages.append(dict(timestamp=sample.attrib['Timestamp'], readings=readings))
    # Battery Monitor pairs the power and voltage streams by sample index.
    if len(power) == len(voltages):
        for current, voltage in zip(power, voltages):
            voltage_by_channel = {reading['id']: reading['volts'] for reading in voltage['readings']}
            for reading in current['readings']:
                volts = voltage_by_channel.get(reading['id'])
                if reading.get('unit') == 'mA' and volts is not None:
                    reading['milliwatts'] = reading['value'] * volts
    return dict(version=1, channels=list(channels.values()), battery_properties=properties,
                power=power, battery=battery, voltages=voltages)


_CLOCK_RE = re.compile(r'^(\d{1,2}):(\d{2}):(\d{2})[:.](\d+)$')


def parse_timestamp_seconds(text):
    """Parse Battery Monitor HH:MM:SS:mmmm (or ISO-8601) timestamps to seconds."""
    if not text:
        return None
    match = _CLOCK_RE.match(text.strip())
    if match:
        hours, minutes, seconds, frac = match.groups()
        # Sony Battery Monitor writes 4 digits for milliseconds (e.g. :0123 = 123 ms);
        # standard 3/6 digit fractional seconds also work cleanly.
        if len(frac) == 4 and frac.startswith('0'):
            sub = int(frac) / 1000.0
        else:
            sub = int(frac) / (10 ** len(frac))
        return int(hours) * 3600 + int(minutes) * 60 + int(seconds) + sub
    try:
        dt = datetime.fromisoformat(text.strip().replace('Z', '+00:00'))
        return dt.timestamp()
    except ValueError:
        return None


def capture_timeseries(capture):
    """Convert inspect_capture() output into ordered PlotJuggler-ready rows and column names."""
    channels = {ch['id']: ch for ch in capture.get('channels', ())}
    power = capture.get('power', ())
    battery = capture.get('battery', ())
    voltages = capture.get('voltages', ())
    count = max(len(power), len(battery), len(voltages))
    if count == 0:
        return ['time_s', 'timestamp'], []

    # Discover stable column ordering across all samples.
    power_cols = []
    seen_cols = set()

    def register(col):
        if col not in seen_cols:
            seen_cols.add(col)
            power_cols.append(col)

    def channel_label(ch_id, reading=None):
        info = channels.get(ch_id, reading or {})
        name = (info.get('name') or f'ch{ch_id}').strip()
        return name

    for sample in power:
        for reading in sample.get('readings', ()):
            name = channel_label(reading['id'], reading)
            unit = reading.get('unit') or ''
            if reading.get('value') is not None:
                register(f'{name}_{unit}' if unit else name)
            if reading.get('milliwatts') is not None:
                register(f'{name}_mW')
    for sample in voltages:
        for reading in sample.get('readings', ()):
            if reading.get('volts') is not None:
                name = channel_label(reading['id'])
                register(f'{name}_V')
    for sample in battery:
        for reading in sample.get('readings', ()):
            name = reading.get('name') or f"BATTERY_{reading['id']}"
            unit = reading.get('unit') or ''
            register(f'{name}_{unit}' if unit else name)
            if unit == 'K' and reading.get('value') is not None:
                register(f'{name}_C')

    columns = ['time_s', 'timestamp', *power_cols]
    rows = []
    origin = None
    day_offset = 0.0
    prev_raw = None
    for index in range(count):
        p_sample = power[index] if index < len(power) else None
        b_sample = battery[index] if index < len(battery) else None
        v_sample = voltages[index] if index < len(voltages) else None
        ts_text = next((s['timestamp'] for s in (p_sample, b_sample, v_sample)
                        if s and s.get('timestamp')), '')
        parsed = parse_timestamp_seconds(ts_text)
        if parsed is not None:
            if prev_raw is not None and parsed + 43200.0 < prev_raw:
                day_offset += 86400.0
            prev_raw = parsed
            abs_s = parsed + day_offset
            if origin is None:
                origin = abs_s
            time_s = round(abs_s - origin, 6)
        else:
            time_s = float(index)

        row = {'time_s': time_s, 'timestamp': ts_text}
        if p_sample:
            for reading in p_sample.get('readings', ()):
                name = channel_label(reading['id'], reading)
                unit = reading.get('unit') or ''
                if reading.get('value') is not None:
                    row[f'{name}_{unit}' if unit else name] = reading['value']
                if reading.get('milliwatts') is not None:
                    row[f'{name}_mW'] = round(reading['milliwatts'], 6)
        if v_sample:
            for reading in v_sample.get('readings', ()):
                if reading.get('volts') is not None:
                    row[f"{channel_label(reading['id'])}_V"] = reading['volts']
        if b_sample:
            for reading in b_sample.get('readings', ()):
                name = reading.get('name') or f"BATTERY_{reading['id']}"
                unit = reading.get('unit') or ''
                val = reading.get('value', reading.get('raw'))
                if val is not None:
                    row[f'{name}_{unit}' if unit else name] = val
                    if unit == 'K':
                        row[f'{name}_C'] = round(val - 273.15, 2)
        rows.append(row)
    return columns, rows


def export_csv(capture, destination):
    """Write PlotJuggler-compatible CSV from inspect_capture() data."""
    columns, rows = capture_timeseries(capture)

    def write_to(stream):
        writer = csv.DictWriter(stream, fieldnames=columns, restval='', lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)

    if hasattr(destination, 'write'):
        write_to(destination)
        return len(rows)
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8', newline='') as handle:
        write_to(handle)
    return len(rows)


def battery_setting(text):
    name, delimiter, raw = text.partition('=')
    if not delimiter or name not in BATTERY_WRITE_LIMITS:
        raise argparse.ArgumentTypeError('Expected BATTERY_RM=VALUE or BATTERY_SOC=VALUE')
    try:
        value = int(raw, 0)
    except ValueError as error:
        raise argparse.ArgumentTypeError('Expected a raw integer battery value') from error
    limit = BATTERY_WRITE_LIMITS[name]
    if not 0 <= value <= limit:
        raise argparse.ArgumentTypeError(f'{name} must be between 0 and {limit}')
    return FIELD_IDS[name], value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selector', type=lambda value: int(value, 0), default=1)
    parser.add_argument('--timeout', type=float, default=5.0)
    parser.add_argument('--host', metavar='HOST', help='use an SDK TCP relay instead of local CP USB')
    parser.add_argument('--port', type=int, default=PORT, help='SDK TCP port (default 8540)')
    parser.add_argument('--unit', type=lambda value: int(value, 0), help='select a specific DevKit unit on the relay')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('version', help='read CP firmware versions and mode through PMEP')
    battery = commands.add_parser('battery', help='read the SDK battery fields')
    battery.add_argument('fields', nargs='*', metavar='FIELD', default=list(FIELD_IDS))
    commands.add_parser('config', help='read the board channel names, units and scale factors')
    commands.add_parser('power', help='read the power monitor current and thermal channels')
    commands.add_parser('voltages', help='read the voltage records')
    watch = commands.add_parser('watch', help='stream sequenced power and voltage query replies as JSON Lines')
    watch.add_argument('--channels', choices=('power', 'voltages', 'both'), default='power')
    watch.add_argument('--seconds', type=float, required=True)
    watch.add_argument('--interval-ms', type=int, default=500)
    capture = commands.add_parser('record', help='save a native .psp2battery or .xml capture')
    capture.add_argument('output', type=Path)
    capture.add_argument('--seconds', required=True, type=float)
    capture.add_argument('--interval-ms', type=int, default=500)
    inspect = commands.add_parser('inspect', help='read an SDK Battery Monitor capture as JSON (or --csv for PlotJuggler)')
    inspect.add_argument('file', type=Path)
    inspect.add_argument('--csv', type=Path, help='export PlotJuggler-ready CSV time series')
    csv_cmd = commands.add_parser('csv', help='export an SDK Battery Monitor capture to PlotJuggler CSV')
    csv_cmd.add_argument('file', type=Path)
    csv_cmd.add_argument('output', type=Path, nargs='?', help='output CSV path (default: stdout)')
    commands.add_parser('ac', help='read the reported AC supply state')
    charge = commands.add_parser('set-charge', help='set and read back the emulated battery charge')
    charge.add_argument('level', type=lambda value: int(value.removesuffix('%')))
    settings = commands.add_parser('set-values', help='set emulated remaining capacity or charge and read it back')
    settings.add_argument('fields', nargs='+', type=battery_setting, metavar='FIELD=VALUE')
    ac = commands.add_parser('set-ac', help='set and read back the emulated AC supply state')
    ac.add_argument('state', choices=('connected', 'disconnected'))
    args = parser.parse_args()
    if not 0 <= args.selector <= 0xffffffff or not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('Expected a 32-bit selector and a positive finite timeout')
    if not 0 < args.port < 65536:
        parser.error('Expected a valid TCP port')
    if args.unit is not None and (not args.host or not 0 <= args.unit <= 0xffffffff):
        parser.error('--unit needs --host and a 32-bit unit ID')
    if args.command == 'csv':
        capture_data = inspect_capture(args.file)
        if args.output is None or str(args.output) == '-':
            export_csv(capture_data, sys.stdout)
        else:
            count = export_csv(capture_data, args.output)
            print(json.dumps(dict(file=str(args.output), samples=count), indent=2, ensure_ascii=False))
        return
    if args.command == 'inspect':
        report = inspect_capture(args.file)
        if args.csv is not None:
            report['csv'] = dict(file=str(args.csv), samples=export_csv(report, args.csv))
    elif args.host:
        with NetworkLink(args.host, args.port, args.timeout) as relay:
            if args.unit is not None:
                relay.connect_notifications(args.unit, protocols=())
            report = run_command(args, parser, Monitor(args.selector, args.timeout, exchange=relay.cp_exchange))
    else:
        report = run_command(args, parser, Monitor(args.selector, args.timeout))
    if args.command != 'watch':
        print(json.dumps(report, indent=2, ensure_ascii=False))


def run_command(args, parser, monitor):
    if args.command == 'watch':
        if not math.isfinite(args.seconds) or args.seconds <= 0 or args.interval_ms <= 0:
            parser.error('Expected a positive duration and polling interval')
        with monitor.opened():
            for event in monitor.channel_events(args.seconds, args.interval_ms / 1000,
                                                args.channels != 'voltages', args.channels != 'power'):
                print(json.dumps(event, ensure_ascii=False), flush=True)
        return None
    if args.command == 'battery':
        unknown = [field for field in args.fields if field not in FIELD_IDS]
        if unknown:
            parser.error(f'Unknown battery field {unknown[0]}. Fields are {", ".join(FIELD_IDS)}')
        keys = list(dict.fromkeys(FIELD_IDS[field] for field in args.fields))
        report = format_battery(monitor.battery(keys))
    elif args.command == 'ac':
        report = dict(connected=monitor.ac())
    elif args.command == 'set-charge':
        report = dict(charge_percent=monitor.set_charge(args.level))
    elif args.command == 'set-values':
        values = dict(args.fields)
        if len(values) != len(args.fields):
            parser.error('Specify each battery field at most once')
        report = format_battery(monitor.set_values(values))
    elif args.command == 'set-ac':
        report = dict(connected=monitor.set_ac(args.state == 'connected'))
    elif args.command == 'record':
        if not math.isfinite(args.seconds) or args.seconds <= 0 or args.interval_ms <= 0:
            parser.error('Expected a positive duration and polling interval')
        if args.output.exists():
            raise FileExistsError(f'{args.output} already exists')
        with NamedTemporaryFile(dir=args.output.parent) as stream:
            with monitor.opened():
                samples = record(monitor, stream, args.seconds, args.interval_ms / 1000)
            stream.flush()
            os.link(stream.name, args.output)
        report = dict(file=str(args.output), samples=samples)
    else:
        read = {'version': monitor.version, 'config': monitor.config, 'power': monitor.power,
                'voltages': monitor.voltages}[args.command]
        report = read()
    return report


if __name__ == '__main__':
    from host_compat import configure_utf8_stdio
    configure_utf8_stdio()
    try:
        main()
    except KeyboardInterrupt:
        pass
    except KeyError as error:
        sys.exit(f'battery_monitor: Missing XML attribute {error}')
    except (OSError, ValueError, ET.ParseError, LinkLost) as error:
        sys.exit(f'battery_monitor: {error}')
