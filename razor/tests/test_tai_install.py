from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))

import tai_install as ti


class TaiConfigTests(unittest.TestCase):
    def test_install_appends_to_existing_kernel_section_and_is_idempotent(self):
        original = (
            "# taiHEN config\r\n"
            "*KERNEL\r\n"
            "ur0:tai/nonpdrm.skprx\r\n"
            "# ur0:tai/rdrfp_unlock.skprx\r\n"
            "\r\n"
            "*main\r\n"
            "ur0:tai/henkaku.suprx\r\n"
        )
        updated, changed = ti.update_tai_config(
            original, 'ur0:tai/rdrfp_unlock.skprx', action='install', section='KERNEL',
        )
        self.assertTrue(changed)
        self.assertEqual(
            updated,
            "# taiHEN config\r\n"
            "*KERNEL\r\n"
            "ur0:tai/nonpdrm.skprx\r\n"
            "# ur0:tai/rdrfp_unlock.skprx\r\n"
            "ur0:tai/rdrfp_unlock.skprx\r\n"
            "\r\n"
            "*main\r\n"
            "ur0:tai/henkaku.suprx\r\n",
        )
        # Re-installing (even with different case) is idempotent.
        again, changed2 = ti.update_tai_config(
            updated, 'UR0:TAI/RDRFP_UNLOCK.SKPRX', action='install', section='*kernel',
        )
        self.assertFalse(changed2)
        self.assertEqual(again, updated)

    def test_install_top_and_new_section(self):
        original = "*KERNEL\nur0:tai/a.skprx\n"
        at_top, changed = ti.update_tai_config(
            original, 'ur0:tai/first.skprx', action='install', section='*KERNEL', top=True,
        )
        self.assertTrue(changed)
        self.assertEqual(at_top, "*KERNEL\nur0:tai/first.skprx\nur0:tai/a.skprx\n")

        new_sec, changed2 = ti.update_tai_config(
            at_top, 'ur0:tai/overlay.suprx', action='install', section='PCSG00123',
        )
        self.assertTrue(changed2)
        self.assertEqual(
            new_sec,
            "*KERNEL\nur0:tai/first.skprx\nur0:tai/a.skprx\n\n*PCSG00123\nur0:tai/overlay.suprx\n",
        )

    def test_remove_respects_section_and_preserves_comments(self):
        original = (
            "*KERNEL\n"
            "# keep comment\n"
            "ur0:tai/foo.skprx\n"
            "ur0:tai/bar.skprx\n"
            "*ALL\n"
            "ur0:tai/foo.skprx\n"
        )
        scoped, changed = ti.update_tai_config(
            original, 'ur0:tai/foo.skprx', action='remove', section='*ALL',
        )
        self.assertTrue(changed)
        self.assertIn("*KERNEL\n# keep comment\nur0:tai/foo.skprx\n", scoped)
        self.assertNotIn("*ALL\nur0:tai/foo.skprx", scoped)

        all_removed, changed2 = ti.update_tai_config(original, 'ur0:tai/foo.skprx', action='remove')
        self.assertTrue(changed2)
        self.assertEqual(all_removed, "*KERNEL\n# keep comment\nur0:tai/bar.skprx\n*ALL\n")

        none_removed, changed3 = ti.update_tai_config(all_removed, 'ur0:tai/foo.skprx', action='remove')
        self.assertFalse(changed3)
        self.assertEqual(none_removed, all_removed)

    def test_helpers_and_manifest(self):
        self.assertEqual(ti.default_section_for('rdrfp_unlock.skprx'), '*KERNEL')
        self.assertEqual(ti.default_section_for('hud.suprx'), '*ALL')
        with self.assertRaises(ValueError):
            ti.default_section_for('readme.txt')
        self.assertEqual(ti.vita_plugin_path('/path/to/foo.skprx'), 'ur0:tai/foo.skprx')
        self.assertEqual(
            ti.build_manifest([('MKDIR', 'ur0:tai'), ('COPY', 'host0:/a', 'ur0:tai/a')]),
            'MKDIR\tur0:tai\nCOPY\thost0:/a\tur0:tai/a\n',
        )
        with self.assertRaises(ValueError):
            ti.build_manifest([('COPY', 'host0:/a\tb', 'ur0:tai/a')])


class TaiSocketWorkflowTests(unittest.TestCase):
    def test_execute_on_socket_install_backs_up_and_restores_host0(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            helper = tmp / 'tai_installer.bin'
            helper.write_bytes(b'SCE\0helper')
            plugin = tmp / 'rdrfp_unlock.skprx'
            plugin.write_bytes(b'SCE\0plugin')
            backup = tmp / 'local_backup.txt'
            orig_root = tmp / 'orig_host0'
            orig_root.mkdir()

            active_root: list[Path] = [orig_root]
            seen_calls: list[list[str]] = []
            saved_manifest: list[str] = []

            def fake_command(_sock, text):
                if text == 'file-serving-root':
                    return str(active_root[0])
                if text.startswith('file-serving-root '):
                    new_root = Path(text.split(' ', 1)[1]).resolve()
                    active_root[0] = new_root
                    return str(new_root)
                raise AssertionError(f'unexpected command: {text}')

            def fake_run_helper(_sock, helper_args, _timeout, *, on_message=None):
                seen_calls.append(list(helper_args))
                if helper_args[0] == 'read':
                    (active_root[0] / 'config.orig.txt').write_text('*KERNEL\nur0:tai/a.skprx\n', encoding='utf-8')
                    return 0, ['[tai-installer] done: 0x00000000']
                if helper_args[0] == 'apply':
                    saved_manifest.append((active_root[0] / 'tai_plan.txt').read_text(encoding='utf-8'))
                    self.assertTrue((active_root[0] / 'rdrfp_unlock.skprx').is_file())
                    self.assertIn('ur0:tai/rdrfp_unlock.skprx',
                                  (active_root[0] / 'config.new.txt').read_text(encoding='utf-8'))
                    return 0, ['[tai-installer] done: 0x00000000']
                raise AssertionError(f'unexpected helper args: {helper_args}')

            with patch.object(ti, 'command', side_effect=fake_command), \
                 patch.object(ti, '_run_helper', side_effect=fake_run_helper):
                res = ti.execute_on_socket(
                    tmp / 'fake.sock',
                    action='install',
                    plugin=plugin,
                    backup_out=backup,
                    helper=helper,
                )

            self.assertEqual(active_root[0], orig_root.resolve())
            self.assertEqual(backup.read_text(encoding='utf-8'), '*KERNEL\nur0:tai/a.skprx\n')
            self.assertEqual(seen_calls, [
                ['read', 'ur0:tai/config.txt', 'host0:/config.orig.txt'],
                ['apply', 'host0:/tai_plan.txt'],
            ])
            self.assertEqual(
                saved_manifest[0].splitlines(),
                [
                    'MKDIR\tur0:tai',
                    'COPY\thost0:/rdrfp_unlock.skprx\tur0:tai/rdrfp_unlock.skprx',
                    'MKDIR\tur0:tai',
                    'COPY\thost0:/config.orig.txt\tur0:tai/config.txt.bak',
                    'COPY\thost0:/config.new.txt\tur0:tai/config.txt',
                ],
            )
            self.assertTrue(res['config_changed'])
            self.assertEqual(res['section'], '*KERNEL')

    def test_execute_on_socket_dry_run_and_missing_config(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            helper = tmp / 'tai_installer.bin'
            helper.write_bytes(b'SCE\0helper')
            plugin = tmp / 'test.skprx'
            plugin.write_bytes(b'SCE\0plugin')
            orig_root = tmp / 'orig_host0'
            orig_root.mkdir()
            active_root = [orig_root]
            calls = []

            def fake_command(_sock, text):
                if text == 'file-serving-root':
                    return str(active_root[0])
                new_root = Path(text.split(' ', 1)[1]).resolve()
                active_root[0] = new_root
                return str(new_root)

            def fake_run_helper(_sock, helper_args, _timeout, *, on_message=None):
                calls.append(list(helper_args))
                return ti.SCE_ERR_ENOENT, ['[tai-installer] done: 0x80010002']

            with patch.object(ti, 'command', side_effect=fake_command), \
                 patch.object(ti, '_run_helper', side_effect=fake_run_helper):
                res = ti.execute_on_socket(
                    tmp / 'fake.sock',
                    action='install',
                    plugin=plugin,
                    dry_run=True,
                    helper=helper,
                )

            self.assertEqual(active_root[0], orig_root.resolve())
            self.assertEqual(calls, [['read', 'ur0:tai/config.txt', 'host0:/config.orig.txt']])
            self.assertTrue(res['dry_run'])
            self.assertTrue(res['config_changed'])
            # Missing config.txt should NOT schedule a backup copy of a nonexistent file.
            self.assertFalse(any(op[0] == 'COPY' and op[2].endswith('.bak') for op in res['operations']))


if __name__ == '__main__':
    unittest.main()
