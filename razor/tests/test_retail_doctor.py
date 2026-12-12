"""Retail doctor tests use recorded report layout and a simulated USB owner."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'devkit'))
sys.path.insert(0, str(ROOT))

from deci4p_host import TargetManager
import retail_vita
from vita_devkit_tools import cli


def report():
    lines = ['version=3']
    for i, name in enumerate(retail_vita.SERVICE_PROTOCOLS, 1):
        lines.extend([f'{name}-load={i}', f'{name}-load=0', 'module-start-status=0'])
    lines.extend(['services-kd-free=1200000', 'services-kd-block=600000', 'service-failures=0',
                  'report-io-error=0', 'complete=0'])
    return '\n'.join(lines) + '\n'


class RetailDoctorTests(unittest.TestCase):
    def test_saved_report_never_touches_usb_or_claims_live_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'cp.txt'
            path.write_text(report(), encoding='utf-8')
            buf = StringIO()
            with patch.object(retail_vita.RetailVitaClient, 'ensure_host', side_effect=AssertionError), redirect_stdout(buf):
                rc = retail_vita.main(['doctor', '--report', str(path), '--json'])
            self.assertEqual(rc, 0)
            result = json.loads(buf.getvalue())
            self.assertEqual(result['source'], 'saved')
            self.assertEqual(result['kd_largest_block_bytes'], 600000)
            self.assertEqual(result['services']['pamgr']['boot'], 'started')
            self.assertIsNone(result['services']['vcp']['registered'])

    def test_incomplete_and_failed_reports(self):
        for bad in ('', 'complete=0', 'complete=-1', report().replace('complete=0', 'complete=-1'),
                    report().replace('report-io-error=0', 'report-io-error=1'),
                    report().replace('service-failures=0', 'service-failures=2'),
                    report().replace('complete=0', 'complete=?'), report() + report()):
            self.assertFalse(retail_vita.diagnose_boot(bad)['ok'])
        bad = report().replace('vcp-load=0\nmodule-start-status=0', 'vcp-load=0\nmodule-start-status=1')
        result = retail_vita.diagnose_boot(bad)
        self.assertFalse(result['ok'])
        self.assertEqual(result['services']['vcp']['boot'], 'failed')
        self.assertEqual(result['services']['dtracep']['boot'], 'started')
        failed = report().replace('loadp-load=8\nloadp-load=0\nmodule-start-status=0', 'loadp-load=-3')
        self.assertEqual(retail_vita.diagnose_boot(failed)['services']['loadp']['load'], -3)

    def test_live_snapshot_uses_current_registrations_and_preserves_downloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            existing = root / 'cp.txt'
            existing.write_text('previous')
            manager = Mock()
            manager.announced = {n: 3 for n in retail_vita.SERVICE_PROTOCOLS.values() if n}
            manager.announced[0x2b000] = 0  # VCP deregistered after boot

            def command(sock, word):
                self.assertEqual(word, 'target-protocols')
                return TargetManager.command(manager, word)

            def copy(src, dst, **kwargs):
                self.assertEqual(src, retail_vita.REPORT_PATH)
                self.assertTrue(dst.startswith('host0:/doctor-'))
                (root / dst.removeprefix('host0:/')).write_text(report())

            client = retail_vita.RetailVitaClient(work=root, host0=root, send_cmd=command, usb_present=lambda: True)
            with patch.object(client, 'ensure_host'), patch.object(client, 'copy', side_effect=copy):
                result = client.diagnose()
                self.assertFalse(result['ok'])
                self.assertFalse(result['services']['vcp']['registered'])
                self.assertTrue(result['services']['loadp']['registered'])
                manager.announced[0x2b000] = 1
                self.assertTrue(client.diagnose()['ok'])
            self.assertEqual(existing.read_text(), 'previous')
            self.assertEqual(list(root.iterdir()), [existing])

    def test_device_error_is_json_and_returns_failure(self):
        buf = StringIO()
        with patch.object(retail_vita.RetailVitaClient, 'diagnose',
                          side_effect=retail_vita.RetailVitaError('no link')), redirect_stdout(buf):
            rc = retail_vita.main(['doctor', '--device', '--json'])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(buf.getvalue())['issues'], ['no link'])

    def test_host_and_target_checks_dispatch_separately(self):
        with patch.object(cli, 'run_script') as run, patch.object(cli, 'cmd_doctor', return_value=0) as host:
            with self.assertRaises(SystemExit):
                cli.main_retail(['doctor', '--usb'])
            host.assert_called_once_with(check_usb=True)
            run.assert_not_called()
            args = ['--work', '/tmp/test', 'doctor', '--device', '--json']
            cli.main_retail(args)
            run.assert_called_once_with('devkit/retail_vita.py', args)
