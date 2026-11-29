from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cpu_archive import EMPTY_SCREENSHOT, pack_screenshots, read_footer, read_screenshots
import pamp
from rzr import CPU, CPU_SCREENSHOTS, Document, extract_screenshots
from rzr_write import Executable, cpu_document


class CpuScreenshotTests(unittest.TestCase):
    def test_native_footer_and_compressed_rzr_preserve_two_images(self):
        start = (2, 2, 1, bytes.fromhex('ff000000 102030aa'))
        end = (1, 1, 1, bytes.fromhex('0000ff00'))
        shots = pack_screenshots((start, end))
        footer = struct.pack('<I', 6) + shots + struct.pack('<5I', 3, 0, 6, 1000 << 16, 0x10009)
        metadata = read_footer(footer, 0)
        self.assertEqual(metadata['ptm_config']['pid'], 0x10009)
        self.assertEqual([image['file_offset'] for image in metadata['screenshots']], [40, 80])

        image = Executable('app.elf', 'app.elf', 1, 1, ((0x81000000, bytes(32)),), ())
        config = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1000)
        capture = Document(cpu_document(0x10009, 'app', 1, 100, {}, config, image, 1, screenshots=shots))
        record = capture.find(CPU_SCREENSHOTS, capture.find(CPU))
        self.assertTrue(record.in_heap)
        self.assertEqual(capture.read(record), shots)
        decoded = list(capture.screenshots())
        self.assertEqual([bytes(pixels) for _, pixels in decoded], [start[3], end[3]])

        with TemporaryDirectory() as work:
            directory = Path(work) / 'frames'
            extract_screenshots(directory, decoded)
            manifest = json.loads((directory / 'manifest.json').read_text())
            self.assertEqual([item['file'] for item in manifest], ['start.png', 'end.png'])
            for item, expected in zip(manifest, (bytes.fromhex('00 ff0000 102030'), bytes(1) + b'\xff\0\0')):
                png = (directory / item['file']).read_bytes()
                position = png.index(b'IDAT')
                size, = struct.unpack_from('>I', png, position - 4)
                self.assertEqual(zlib.decompress(png[position + 4:position + 4 + size]), expected)

    def test_native_empty_slot_and_malformed_archive(self):
        empty_pair = pack_screenshots((EMPTY_SCREENSHOT, EMPTY_SCREENSHOT))
        self.assertEqual(empty_pair, struct.pack('<I', 2) + (b'SSHT\1\0\0\0\1' + bytes(23)) * 2)
        broken = pack_screenshots(((2, 2, 1, bytes(4)),))
        with self.assertRaisesRegex(ValueError, 'pixel extent'):
            read_screenshots(broken)
        with self.assertRaisesRegex(ValueError, 'Trailing bytes'):
            read_screenshots(empty_pair + b'\0')

    def test_vcp_failure_keeps_armed_title_capture_and_end_image(self):
        actions = []
        client = Mock()
        client.stopped = 0
        client.words.side_effect = [(330,), (0, 128, 0)]
        client.configure.return_value = 128
        client.request.side_effect = lambda command: actions.append(command)
        client.wait.side_effect = lambda *args: actions.append('wait') or 'title-stop'
        client.stop.side_effect = lambda: actions.append('stop')
        client.download.side_effect = lambda out, size, **_options: out.write(bytes(size))
        control = Mock()
        control.wait_start.side_effect = lambda *args: actions.append('title-start')
        control.begin.side_effect = lambda *args: actions.append('arm')
        control.run.side_effect = lambda: actions.append('resume')

        def grab(*args):
            actions.append('screenshot')
            if actions.count('screenshot') == 1:
                raise TimeoutError('VCP timed out')
            return 0, 1, 1, b'\x11\x22\x33\xff'

        with TemporaryDirectory() as work:
            output = Path(work) / 'trace.raw'
            screenshots = Path(work) / 'frames.ssht'
            argv = ['pamp.py', '--socket', 'local.sock', str(output), '--listen', 'all',
                    '--pid', '0x10009', '--screenshots', str(screenshots)]
            error = StringIO()
            with patch.object(sys, 'argv', argv), patch.object(pamp, 'Pipe', return_value=nullcontext()), \
                    patch.object(pamp, 'Pamp', return_value=nullcontext(client)), \
                    patch.object(pamp, 'CaptureControl', return_value=nullcontext(control)), \
                    patch.object(pamp, 'SocketVcp'), patch.object(pamp, 'frame', side_effect=grab), \
                    redirect_stdout(StringIO()), redirect_stderr(error):
                pamp.main()
            self.assertIn('start screenshot unavailable', error.getvalue())
            self.assertEqual(actions, ['title-start', 'arm', 'screenshot', pamp.START,
                                       'resume', 'wait', 'stop', 'screenshot'])
            self.assertEqual(output.read_bytes(), bytes(128))
            archive = screenshots.read_bytes()
            first, second = read_screenshots(archive)
            self.assertEqual(first['bytes'], 0)
            self.assertEqual(archive[second['file_offset']:], bytes.fromhex('112233ff'))


if __name__ == '__main__':
    unittest.main()
