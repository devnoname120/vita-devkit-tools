from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from battery_monitor import Monitor, format_version
from cp_firmware import CP_CHUNK, apply_package, main, read_package, readback_after_recovery, recovery_file
from deci4p_wire import encode_string
from devkit_console import USB_PRODUCT, USB_VENDOR


VERSION = 0x01030001
PACKAGE = struct.pack('<4sI', b'pUpC', VERSION) + bytes(range(256)) * 128 + b'package-end'
CP_ID = bytes(range(16))


def cp_id_reply(raw):
    entry = encode_string('CPID') + struct.pack('<HH', len(raw), 1) + raw
    return struct.pack('<IHHI', 0, 1, 0, len(entry) + 4) + entry


def pup(package=PACKAGE, segment=0x2006):
    header = bytearray(128)
    header[:8] = b'SCEUF\x00\x00\x01'
    struct.pack_into('<Q', header, 24, 2)
    table = struct.pack('<8Q', 0x204, 192, 4, 0, segment, 196, len(package), 0)
    return bytes(header) + table + b'base' + package


class CpFirmwareTest(unittest.TestCase):
    def test_pup_component_selection_and_bounds(self):
        data = pup()
        with BytesIO(data) as stream:
            package = read_package(stream, len(data), pup=True)
            self.assertEqual((package.offset, package.size, package.version), (196, len(PACKAGE), VERSION))
            self.assertEqual(stream.read(package.size), PACKAGE)
        for invalid, error in ((pup(segment=0x204), 'no CP recovery segment'),
                               (data[:-1], 'exceeds the PUP payload'),
                               (b'bad' + data[3:], 'Expected a Vita PUP header'),
                               (pup(b'bad package'), 'Expected a pUpC recovery package')):
            with self.subTest(error=error):
                with self.assertRaisesRegex(ValueError, error):
                    read_package(BytesIO(invalid), len(invalid), pup=True)

    def test_inspect_does_not_open_usb(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / 'cpupdater.bin'
            file.write_bytes(PACKAGE)
            with (patch.object(sys, 'argv', ['cp_firmware.py', 'recover-cp', str(file), '--inspect']),
                  patch('cp_firmware.find_usb_device') as discover,
                  redirect_stdout(StringIO()) as output):
                main()
            discover.assert_not_called()
            self.assertEqual(json.loads(output.getvalue()), dict(
                offset=0, bytes=len(PACKAGE), package_version='0x01030001'))

    def test_selected_recovery_refuses_a_different_usb_cpid_before_transfer(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / 'cpupdater.bin'
            file.write_bytes(PACKAGE)
            link = Mock()
            with (patch('cp_firmware.find_usb_device', return_value=SimpleNamespace(address=3)),
                  patch('cp_firmware.UsbLink', return_value=link),
                  patch('cp_firmware.read_cp_identity', return_value='b' * 32),
                  patch('cp_firmware.apply_package') as upload,
                  patch('cp_firmware.Monitor') as monitor):
                with self.assertRaisesRegex(ValueError, 'CP USB hardware ID'):
                    recovery_file('recover-cp', file, usb_port='2-3', expected_hardware_id='a' * 32)
            upload.assert_not_called()
            monitor.assert_not_called()
            link.close.assert_called_once_with()

    def test_update_sends_only_the_pup_component_and_waits_for_finish(self):
        context = 0x11223344
        progress = iter((0x10200, 0x10900, 0))
        requests = []
        reads = []
        old, foreign, stale, updated = (Mock() for _ in range(4))
        old_device, foreign_device, stale_device, updated_device = (
            SimpleNamespace(address=address) for address in range(6, 10))

        def exchange(protocol, request, expected, timeout, *, link):
            code, tag, selector = struct.unpack_from('<III', request)
            self.assertEqual((protocol, selector), (0x3000, 1))
            self.assertEqual(expected, struct.pack('<III', code + 1, tag, selector))
            if link is not old:
                self.assertIn(link, (stale, updated))
                self.assertEqual((code, tag), (0, 0))
                self.assertEqual(requests[-1][0], 12)
                old.close.assert_called_once_with()
                reads.append(link)
                return expected + struct.pack('<4I', 0, 0x00010000, VERSION - (link is stale), 3)
            self.assertEqual(tag, len(requests))
            requests.append((code, request[12:]))
            fields = {0: (0, 0x00010000, VERSION - 1, 3), 2: (0, context)}.get(code, (0,))
            if code == 10:
                fields = (0, next(progress), 0, 0)
            return expected + struct.pack(f'<{len(fields)}I', *fields)

        def read_identity(kind, code, unit, tag, data, *, link, timeout):
            self.assertEqual((kind, code, unit), (3, 0, 1))
            self.assertEqual(data, struct.pack('<I', 1) + encode_string('CPID'))
            return cp_id_reply(bytes(16) if link is foreign else CP_ID)

        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / 'PSP2UPDAT.PUP'
            file.write_bytes(pup())
            with (patch.object(sys, 'argv', ['cp_firmware.py', 'update-cp', str(file), '--usb-path', '1-3.2']),
                  patch('cp_firmware.find_usb_device', side_effect=(
                      old_device, None, foreign_device, stale_device, updated_device)) as discover,
                  patch('cp_firmware.UsbLink', side_effect=(old, foreign, stale, updated)) as open_cp,
                  patch('cp_firmware.cp_read', side_effect=read_identity) as identify,
                  patch('battery_monitor.cp_exchange', side_effect=exchange),
                  patch('cp_firmware.time.sleep'),
                  redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as notices):
                main()
            self.assertEqual(discover.call_args_list, [call(USB_PRODUCT, (1, (3, 2)))] * 5)
            self.assertEqual(open_cp.call_args_list, [call(USB_VENDOR, USB_PRODUCT, device=device)
                             for device in (old_device, foreign_device, stale_device, updated_device)])
            self.assertEqual([query.kwargs['link'] for query in identify.call_args_list],
                             [old, foreign, stale, updated])
            for link in (old, foreign, stale, updated):
                link.close.assert_called_once_with()

        expected = [(0, b''), (2, struct.pack('<III', VERSION, len(PACKAGE), 0))]
        for offset in range(0, len(PACKAGE), CP_CHUNK):
            block = PACKAGE[offset:offset + CP_CHUNK]
            expected.append((4, struct.pack('<III', context, offset, len(block)) + block))
        expected.extend((code, struct.pack('<I', context)) for code in (8, 10, 10, 10, 12))
        self.assertEqual(requests, expected)
        self.assertEqual(reads, [stale, updated])
        report = json.loads(output.getvalue())
        self.assertEqual(report['cp_completion'], 'accepted')
        self.assertEqual(report['hardware_id'], CP_ID[::-1].hex())
        self.assertEqual(report['cp_before']['package'], format_version(VERSION - 1))
        self.assertEqual(report['cp_after']['package'], format_version(VERSION))
        self.assertEqual([event['percent'] for event in map(json.loads, notices.getvalue().splitlines())
                          if event['phase'] == 'install'], [20, 90, 100])

    def test_foreign_board_never_counts_as_post_update_readback(self):
        usb = Mock()
        with (patch('cp_firmware.find_usb_device', return_value=object()),
              patch('cp_firmware.UsbLink', return_value=usb),
              patch('cp_firmware.cp_read', return_value=cp_id_reply(bytes(16))),
              patch('cp_firmware.time.monotonic', side_effect=(0, 0, 1, 2)),
              patch('cp_firmware.time.sleep'), patch('battery_monitor.cp_exchange') as exchange):
            with self.assertRaisesRegex(TimeoutError, 'acknowledged recovery.*USB port returned CPID'):
                readback_after_recovery((1, (3, 2)), CP_ID[::-1].hex(), VERSION, 2,
                                        previous_address=6, previous_package=format_version(VERSION - 1))
        exchange.assert_not_called()
        usb.close.assert_called_once_with()

    def test_same_version_requires_a_usb_reappearance(self):
        device, usb = SimpleNamespace(address=6), Mock()
        current_version = dict(package=format_version(VERSION))
        for reappears in (False, True):
            with self.subTest(reappears=reappears):
                ticks = [0]

                def sleep(seconds):
                    ticks[0] += seconds

                with (patch('cp_firmware.find_usb_device', return_value=device,
                            side_effect=(device, None, device) if reappears else None),
                      patch('cp_firmware.UsbLink', return_value=usb),
                      patch('cp_firmware.cp_read', return_value=cp_id_reply(CP_ID)),
                      patch('cp_firmware.Monitor') as monitor,
                      patch('cp_firmware.time.monotonic', side_effect=lambda: ticks[0]),
                      patch('cp_firmware.time.sleep', side_effect=sleep)):
                    monitor.return_value.version.return_value = current_version
                    kwargs = dict(previous_address=device.address, previous_package=current_version['package'])
                    if reappears:
                        actual = readback_after_recovery((1, (3, 2)), CP_ID[::-1].hex(), VERSION, 3, **kwargs)
                        self.assertEqual(actual, current_version)
                    else:
                        with self.assertRaisesRegex(TimeoutError, 'same-version CP never reappeared'):
                            readback_after_recovery((1, (3, 2)), CP_ID[::-1].hex(), VERSION, 3, **kwargs)

    def test_native_failure_aborts_the_open_update_context(self):
        for refused, error, sequence in (
                (2, 'command 2 failed', [2]),
                (4, 'command 4 failed', [2, 4, 6]),
                (10, 'failed with progress 0xffffffff', [2, 4, 4, 4, 8, 10, 6]),
                (12, 'command 12 failed', [2, 4, 4, 4, 8, 10, 12, 6])):
            with self.subTest(refused=refused):
                commands = []

                def exchange(_protocol, request, expected):
                    code, = struct.unpack_from('<I', request)
                    commands.append(code)
                    if code == 2:
                        body = struct.pack('<II', int(refused == code), 7)
                    elif code == 10:
                        body = struct.pack('<4I', 0, 0xffffffff if refused == code else 0, 0, 0)
                    else:
                        body = struct.pack('<I', int(refused == code))
                    return expected + body

                stream = BytesIO(PACKAGE)
                package = read_package(stream, len(PACKAGE))
                with self.assertRaisesRegex(ValueError, error):
                    apply_package(Monitor(exchange=exchange), stream, package, 10, notify=Mock())
                self.assertEqual(commands, sequence)
