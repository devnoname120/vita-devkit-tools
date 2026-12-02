from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from deci4p_host import PROTOCOL_DCMP, PROTOCOL_LOADP
from deci4p_wire import encode_string
from system_update_protocol import system_update_launch, system_update_notice
from tm_network import TSMP, TSMP_HEADER


class SystemUpdateProtocolTest(unittest.TestCase):
    def test_worker_request_has_stock_appmgr_defaults(self):
        worker = 'host0:/update/cpupd.self'
        pup = 'host0:/update/更新.PUP'
        expected = (struct.pack('<BBH5I', 2, 0, 0, 0, 0, 64, 0x10000, 1)
                    + encode_string(worker) + encode_string(pup)
                    + struct.pack('<I', 0x814) + bytes(0x810))
        self.assertEqual(system_update_launch(worker, pup), expected)
        for name in ('ux0:/cpupd.self', 'host0:/', 'host0:/bad\0name', 'host0:/' + 'x' * 1024):
            with self.subTest(path=name), self.assertRaises(ValueError):
                system_update_launch(name, pup)

    def test_native_worker_load_reply_progress_and_exit(self):
        worker = 'host0:/update/cpupd.self'
        launched = bytearray(100) + encode_string(worker)
        launched[1] = 1
        struct.pack_into('<I', launched, 8, 0x60123)
        cases = (
            (bytes(launched), dict(kind='load_reply', result=0, pid=0x60123, path=worker)),
            (struct.pack('<BBHI', 0, 1, 0, 0x3000a), dict(kind='load_reply', result=0x3000a)),
            (struct.pack('<BBHI', 0, 0x83, 0, 58) + encode_string(worker),
             dict(kind='process_loading', progress=58, path=worker)),
            (struct.pack('<BBHIIQ', 0, 0x81, 0, 0x60123, 0x80102101, 50),
             dict(kind='process_exit', pid=0x60123, exit_code=0x80102101)),
            (struct.pack('<BBHII', 0, 0x81, 0, 0x60123, 0x80102101),
             dict(kind='process_exit', pid=0x60123, exit_code=0x80102101)),
            (struct.pack('<BBHIIQ', 1, 0x81, 0, 0x60123, 0x80102101, 50), None),
        )
        for raw, notice in cases:
            with self.subTest(payload=raw):
                self.assertEqual(system_update_notice(PROTOCOL_LOADP, raw, unit=1), notice)
        with self.assertRaisesRegex(ValueError, 'Invalid updater LOADP success reply'):
            system_update_notice(PROTOCOL_LOADP, launched[:12], unit=1)

    def test_worker_status_and_tool_presence_are_distinct(self):
        text = b'Update report\0'
        for status, value in ((0, 28), (0x103, 0x80102b01)):
            message = struct.pack('<BBHIII', 2, 9, 0, status, value, len(text)) + text
            self.assertEqual(system_update_notice(PROTOCOL_DCMP, message, unit=2),
                             dict(kind='updater_status', status=status, value=value, message='Update report'))
            self.assertIsNone(system_update_notice(PROTOCOL_DCMP, message[:-1], unit=2))
        for flags, kind in ((5, 'unit_attached'), (4, 'unit_detached')):
            base = TSMP_HEADER.pack(6, 0, 0, 2, 59)
            packet = base + struct.pack('<I', flags)
            self.assertEqual(system_update_notice(TSMP, packet, unit=2), dict(kind=kind, unit=2, flags=flags))
            self.assertIsNone(system_update_notice(TSMP, packet, unit=3))
            self.assertIsNone(system_update_notice(TSMP, base, unit=2))
        self.assertIsNone(system_update_notice(PROTOCOL_DCMP, b'\x02\x04\0\0\x80\0\0\0', unit=2))
