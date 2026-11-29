import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from dbgp import DbgpError
import error_names


class ErrorNamesTest(unittest.TestCase):
    def test_sce_codes(self):
        self.assertEqual(error_names.describe(0x80010002), '0x80010002 (SCE_ERROR_ERRNO_ENOENT)')
        self.assertEqual(error_names.name(-2147352575), 'SCE_KERNEL_ERROR_ERROR')
        self.assertEqual(error_names.name(0x805B0003), 'SCE_GXM_ERROR_INVALID_VALUE')
        self.assertEqual(error_names.name(0x80080800), 'SCE_KERNEL_ERROR_DECI4P_UNKNOWN')
        self.assertIn('SCE_ERROR_ERRNO_FILE_NOT_FOUND', error_names.names(0x80010002))

    def test_unknown_is_bare_hex(self):
        self.assertIsNone(error_names.name(0x80FFFFFF))
        self.assertEqual(error_names.describe(0x80FFFFFF), '0x80ffffff')
        self.assertEqual(error_names.describe(0x20011), '0x20011')

    def test_dbgp_results(self):
        self.assertEqual(error_names.describe(0x20011, dbgp=True),
                         '0x20011 (SDBGP_RESULT_ILLEGAL_PROCESS_ID: process not found)')
        self.assertEqual(error_names.describe(0x20013, dbgp=True), '0x20013 (module not found)')
        self.assertEqual(error_names.describe(0x80020001, dbgp=True), '0x80020001 (SCE_KERNEL_ERROR_ERROR)')
        self.assertIn('process not found', str(DbgpError(0x40, 0x30, 0x14, 0x20011)))

    def test_every_dbgp_meaning_is_a_dbgp_code(self):
        for code in error_names.DBGP_MEANINGS:
            self.assertFalse(code & 0x80000000)


if __name__ == '__main__':
    unittest.main()
