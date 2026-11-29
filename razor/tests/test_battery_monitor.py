from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from battery_monitor import (BATTERY, HEADER, PMEP, Monitor, format_battery, format_power,
                             format_voltages, inspect_capture, main, read_config, record)
from deci4p_wire import encode_string


class BatteryMonitor(unittest.TestCase):
    def test_cp_version_flags_cover_legacy_and_extended_replies(self):
        legacy = struct.pack('<3I', 0x01000100, 0x01000700, 3)
        monitor = Monitor()
        legacy_report = dict(protocol='1.0.1.0', package='1.0.7.0', board=3, flags=0,
                             recovery_package='0.0.0.0', firmware_mode='unknown')
        with patch.object(monitor, 'query', return_value=legacy) as query:
            self.assertEqual(monitor.version(), legacy_report)
            query.assert_called_once_with(PMEP, 0)
        with patch.object(monitor, 'query', return_value=legacy + struct.pack('<I', 0x01020003)):
            self.assertEqual(monitor.version(), dict(legacy_report, extra_words=[0x01020003]))
        with patch.object(monitor, 'query', return_value=legacy + struct.pack('<2I', 0x01020003, 0x40)):
            self.assertEqual(monitor.version(), dict(legacy_report, flags=0x40, recovery_package='1.2.0.3',
                                                     firmware_mode='normal', extra_words=[0x40]))
        with patch.object(monitor, 'query', return_value=legacy + struct.pack('<3I', 0x01020003, 0x41, 0x55)):
            self.assertEqual(monitor.version(), dict(protocol='1.0.1.0', package='1.0.7.0', board=3, flags=0x41,
                                                     recovery_package='1.2.0.3', firmware_mode='recovery',
                                                     extra_words=[0x41, 0x55]))

    def test_battery_request_and_sdk_units(self):
        reply = HEADER.pack(5, 1, 0) + struct.pack('<6I', 0, 2, 0, 2995, 1, 4169)
        with patch('battery_monitor.cp_exchange', return_value=reply) as exchange:
            report = format_battery(Monitor().battery([0, 1]))
        exchange.assert_called_once_with(BATTERY, HEADER.pack(4, 1, 0) + struct.pack('<3I', 2, 0, 1),
                                         HEADER.pack(5, 1, 0), 5.0, link=None)
        self.assertEqual([(row['name'], row['value'], row['unit']) for row in report],
                         [('BATTERY_TEMP', 299.5, 'K'), ('BATTERY_VOLT', 4169, 'mV')])

    def test_channel_scaling_and_voltage_flags(self):
        config = struct.pack('<II', 0x01003000, 3)
        for name, unit, scale in [('VDD', 1, 1.171875), ('', 0, 0), ('Thermal Local', 2, 1)]:
            fields = encode_string(name) if name else bytes(4)
            record = fields + struct.pack('<If', unit, scale)
            config += struct.pack('<I', len(record) + 4) + record
        channels = read_config(config)['channels']
        power = format_power(channels, struct.pack('<I3H', 3, 16, 255, 24))
        self.assertEqual([row['value'] for row in power], [18.75, None, 24])
        self.assertEqual([row['unit'] for row in power], ['mA', None, '°C'])
        volts = struct.pack('<IHHfHHfHHf', 3, 0, 1, 1.125, 0, 0, 5, 24, 1, 0)
        readings = format_voltages(channels, volts)
        self.assertEqual([row['volts'] for row in readings], [1.125, None, 0])
        self.assertEqual([row['channel'] for row in readings], [0, 0, 24])
        with self.assertRaisesRegex(ValueError, 'Voltage sample count'):
            format_voltages(channels, struct.pack('<IHHf', 1, 0, 1, 1.125))

    def test_capture_preserves_sdk_channel_slots_and_battery_ids(self):
        configuration = struct.pack('<6I', 0x01003000, 3, 16, 0, 0, 0)
        for name, unit, scale in [('Thermal & Local', 2, 0.25), ('VIN', 1, 0.5)]:
            channel = encode_string(name) + struct.pack('<If', unit, scale)
            configuration += struct.pack('<I', len(channel) + 4) + channel
        version = struct.pack('<3I', 0x01000100, 0x01000700, 3)
        battery = struct.pack('<9I', 4, 2, 1500, 3, 2000, 5, 65535, 8, 75)
        power = struct.pack('<I3H', 3, 0, 96, 40)
        voltages = struct.pack('<IHHfHHfHHf', 3, 0, 0, 0, 27, 0, 1.125, 2, 1, 2.0)
        monitor, out = Monitor(), BytesIO()
        with patch.object(monitor, 'query', side_effect=[configuration, version, power, battery, voltages]):
            self.assertEqual(record(monitor, out, 0.01, 0.5), 1)
        root = ET.fromstring(out.getvalue())
        self.assertEqual((root.tag, root.attrib), ('BatteryMonitor', {'Version': '1'}))
        self.assertEqual(root.find('PowerData/Data').attrib, {'Type': '1', 'Value': '96'})
        self.assertEqual(root.find('VoltageData/Data').attrib, {'Type': '1', 'Value': '1.125', 'Flags': '0'})
        self.assertRegex(root.find('PowerData').attrib['Timestamp'], r'^\d\d:\d\d:\d\d:0\d\d\d$')
        out.seek(0)
        capture = inspect_capture(out)
        reading, current = capture['power'][0]['readings']
        self.assertEqual((reading['name'], reading['unit'], reading['value']), ('Thermal & Local', '°C', 24))
        self.assertEqual((current['value'], current['milliwatts']), (20.0, 40.0))
        self.assertEqual([row['id'] for row in capture['battery'][0]['readings']], [2, 3, 5, 8])
        self.assertIsNone(capture['voltages'][0]['readings'][0]['volts'])

        out = BytesIO()
        older_version = struct.pack('<3I', 0x01000100, 0x01000700, 2)
        with patch.object(monitor, 'query', side_effect=[configuration, older_version, power, battery]):
            self.assertEqual(record(monitor, out, 0.01, 0.5), 1)
        out.seek(0)
        self.assertEqual(inspect_capture(out)['voltages'], [])

    def test_charge_write_uses_sdk_key_and_checks_readback(self):
        monitor = Monitor()
        with patch.object(monitor, 'query', side_effect=[b'', struct.pack('<3I', 1, 8, 99)]) as query:
            self.assertEqual(monitor.set_charge(99), 99)
            query.assert_any_call(BATTERY, 6, struct.pack('<3I', 1, 8, 99))
        with patch.object(monitor, 'query', side_effect=[b'', struct.pack('<3I', 1, 8, 100)]):
            with self.assertRaisesRegex(ValueError, 'reported 100%'):
                monitor.set_charge(99)

    def test_charge_cli_accepts_stock_percentage_suffix(self):
        arguments = ['battery_monitor.py', 'set-charge', '99%']
        with (patch.object(sys, 'argv', arguments), redirect_stdout(StringIO()),
              patch('battery_monitor.run_command', return_value={'charge_percent': 99}) as command):
            main()
        self.assertEqual(command.call_args.args[0].level, 99)
