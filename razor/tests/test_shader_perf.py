from contextlib import redirect_stderr
import gzip
from io import StringIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shader_perf import analyze_gxp, describe_shader, embedded_draw_sources, main, shader_error_text
from shader_debug import cached_sdb, disassembly_sources, extract_sources, read_sdb, standalone_cached_sdb
from shader_analysis import NativeShaderModel, operations, primary_analysis
from shader_diagnostics import ShaderDiagnostic
from shader_disassembly import (align_captured_sources, captured_analysis_image, decode_operands,
                                 operands_at_offsets, resolve_ldr_destinations)
from sgx_capture import inspect_gxp
from usse import INSTRUCTION, captured_program, prepare_for_timing


PHASE = (0, 0xfa440700)
TERMINAL_MOVE = (0x83000000, 0x38840541)


def shader_bytes(*instructions):
    return b''.join(INSTRUCTION.pack(*instruction) for instruction in instructions)


def shader_model_fixture(code=None):
    if code is None:
        code = shader_bytes(PHASE, TERMINAL_MOVE)
    header = bytearray(0x94)
    header[:6] = b'GXP\0\x01\x05'
    struct.pack_into('<I', header, 8, len(header) + len(code))
    struct.pack_into('<4H', header, 0x30, 3, 7, 2, 9)
    struct.pack_into('<H', header, 0x38, 1)
    struct.pack_into('<2I', header, 0x3c, len(code) // INSTRUCTION.size, len(header) - 0x40)
    return bytes(header) + code


class ShaderPerfTests(unittest.TestCase):
    def test_standalone_allocation_failure_reports_the_stock_fatal_message(self):
        data = shader_model_fixture()
        with patch('shader_analysis.operations', side_effect=MemoryError):
            with self.assertRaises(MemoryError):
                analyze_gxp(NativeShaderModel(), data)
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'program.gxp'
                path.write_bytes(data)
                for locale in ('en', 'jp'):
                    with self.subTest(locale=locale):
                        errors = StringIO()
                        argv = ['shader_perf.py', '--standalone', '--language', locale, str(path)]
                        with patch.object(sys, 'argv', argv), redirect_stderr(errors):
                            with self.assertRaises(SystemExit) as error:
                                main()
                        self.assertEqual((error.exception.code, errors.getvalue()),
                                         (1, 'fatal internal error\n'))

    def test_standalone_sop3_interpolation_errors_only_for_stock_listings(self):
        word = (0x00a1c58d, 0x88001928)
        data = shader_model_fixture(shader_bytes(PHASE, word, TERMINAL_MOVE))
        analyze_gxp(NativeShaderModel(True), data, stats=True)
        with self.assertRaisesRegex(ValueError, '^fatal internal error$'):
            analyze_gxp(NativeShaderModel(True), data, listing=True)
        portable = analyze_gxp(NativeShaderModel(), data, listing=True)
        self.assertIn('8800192800a1c58d SOP3', portable['disassembly'])

    def test_stock_listings_only_report_undefined_limm_and_lnk0_register_names(self):
        routes = (
            (0xfc280001, 21, 1),  # LIMM destination
            (0xf8080101, 21, 0),  # LNK0 save destination
            (0xf80200c0, 7, 1 << 30),  # LNK0 restore source
        )
        for high, shift, low_bits in routes:
            for number in (35, 44, 46, 63, 98, 99, 100, 107, 108, 109, 110, 127):
                low = number << shift | low_bits
                missing = number in (99, 108, 110, 127)
                for secondary in (False, True):
                    code = shader_bytes(PHASE, (low, high), TERMINAL_MOVE)
                    if secondary:
                        data = bytearray(shader_model_fixture())
                        struct.pack_into('<II', data, 0x44, 3, len(data) - 0x48)
                        data.extend(code)
                        struct.pack_into('<I', data, 8, len(data))
                        data = bytes(data)
                    else:
                        data = shader_model_fixture(code)
                    with self.subTest(high=hex(high), number=number, secondary=secondary):
                        analyze_gxp(NativeShaderModel(True), data, stats=True)
                        if missing:
                            for language in ('en', 'jp'):
                                with self.assertRaisesRegex(ValueError, '^fatal internal error$'):
                                    analyze_gxp(NativeShaderModel(True), data, listing=True, language=language)
                            report = analyze_gxp(NativeShaderModel(), data, listing=True)
                            self.assertIn(f'{high:08x}{low:08x}', report['disassembly'])
                        else:
                            analyze_gxp(NativeShaderModel(True), data, listing=True)

    def test_legacy_shader_cli_reports_the_same_undefined_register_error(self):
        word = (0x40003180, 0xf80200c0)
        data = shader_model_fixture(shader_bytes(PHASE, word, TERMINAL_MOVE))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'program.gxp'
            path.write_bytes(data)
            for options in (('--standalone', '--language', 'en', '--disasm'),
                            ('-lang', 'jp', '-disasm')):
                with self.subTest(options=options):
                    errors = StringIO()
                    argv = ['shader_perf.py', *options, str(path)]
                    with patch.object(sys, 'argv', argv), redirect_stderr(errors):
                        with self.assertRaises(SystemExit) as error:
                            main()
                    self.assertEqual((error.exception.code, errors.getvalue()),
                                     (1, 'fatal internal error\n'))

    def test_standalone_sample_listings_validate_only_rendered_named_operands(self):
        cases = (
            (0xe002c40040a1f18d, True),   # Sampler name 35
            (0xe002c40040a1f68d, False),  # Sampler name 45
            (0xe002c40040a1d18d, False),  # Numeric sampler constant 35
            (0xe000c40040a1f18d, False),  # Ordinary sampler bank
            (0xe001c400d0a1c5e3, False),  # Default-mode LOD is absent
            (0xe001c600d0a1c5e3, True),   # Replace LOD name 35
            (0xe001c700d0a1c5ec, True),   # Gradient LOD name 44
        )
        for word, missing in cases:
            instruction = word & 0xffffffff, word >> 32
            for secondary in (False, True):
                if secondary:
                    data = bytearray(shader_model_fixture())
                    code = shader_bytes(instruction, TERMINAL_MOVE)
                    struct.pack_into('<II', data, 0x44, 2, len(data) - 0x48)
                    data.extend(code)
                    struct.pack_into('<I', data, 8, len(data))
                    data = bytes(data)
                else:
                    data = shader_model_fixture(shader_bytes(PHASE, instruction, TERMINAL_MOVE))
                with self.subTest(word=f'{word:016x}', secondary=secondary):
                    analyze_gxp(NativeShaderModel(True), data, stats=True)
                    if missing:
                        for language in ('en', 'jp'):
                            with self.assertRaisesRegex(ShaderDiagnostic, '^fatal internal error$'):
                                analyze_gxp(NativeShaderModel(True), data, listing=True, language=language)
                        portable = analyze_gxp(NativeShaderModel(), data, listing=True)
                        self.assertIn(f'{word:016x}', portable['disassembly'])
                    else:
                        analyze_gxp(NativeShaderModel(True), data, listing=True)

    def test_repeated_sample_names_follow_moe_in_each_listing_issue(self):
        stride_zero = (0x00010101, 0xfa100000)
        select_next_name = (0x55010101, 0xfa100008)
        for instruction, encoded_hole in (
            ((0x40a1f10d, 0xe002d600), (0x40a1f18d, 0xe002d600)),
            ((0xd0a1c5e2, 0xe001d600), (0xd0a1c5e3, 0xe001d600)),
        ):
            data = shader_model_fixture(shader_bytes(PHASE, instruction, TERMINAL_MOVE))
            with self.subTest(instruction=instruction):
                analyze_gxp(NativeShaderModel(True), data, stats=True)
                for language in ('en', 'jp'):
                    with self.assertRaisesRegex(ShaderDiagnostic, '^fatal internal error$'):
                        analyze_gxp(NativeShaderModel(True), data, listing=True, language=language)
                portable = analyze_gxp(NativeShaderModel(), data, listing=True)
                self.assertIn(f'{instruction[1]:08x}{instruction[0]:08x}', portable['disassembly'])

                safe = shader_model_fixture(shader_bytes(PHASE, stride_zero, instruction, TERMINAL_MOVE))
                analyze_gxp(NativeShaderModel(True), safe, listing=True)
                safe = shader_model_fixture(shader_bytes(PHASE, select_next_name, encoded_hole, TERMINAL_MOVE))
                analyze_gxp(NativeShaderModel(True), safe, listing=True)

        ignored_lod = (0xd0a1c5e3, 0xe001d400)
        analyze_gxp(NativeShaderModel(True),
                    shader_model_fixture(shader_bytes(PHASE, ignored_lod, TERMINAL_MOVE)), listing=True)

    def test_repeated_sample_uses_separate_moe_state_and_stock_worklist_join_order(self):
        stride_zero = (0x00010101, 0xfa100000)
        stride_one = (0x01010101, 0xfa100000)
        for sample in ((0x40a1f10d, 0xe002d600), (0xd0a1c5e2, 0xe001d600)):
            data = bytearray(shader_model_fixture(shader_bytes(PHASE, stride_zero, TERMINAL_MOVE)))
            secondary = shader_bytes(sample, TERMINAL_MOVE)
            struct.pack_into('<II', data, 0x44, 2, len(data) - 0x48)
            data.extend(secondary)
            struct.pack_into('<I', data, 8, len(data))
            with self.assertRaisesRegex(ShaderDiagnostic, '^fatal internal error$'):
                analyze_gxp(NativeShaderModel(True), bytes(data), listing=True)

            # Stock worklist visits the fallthrough block before the join block, so
            # the fallthrough SMLSI overwrites the taken-edge state on the join block.
            for taken, fallthrough, fatal in ((stride_zero, stride_one, True), (stride_one, stride_zero, False)):
                with self.subTest(sample=sample, taken=taken, fallthrough=fallthrough):
                    joined = shader_model_fixture(
                        shader_bytes(PHASE, taken, (2, 0xf9000040), fallthrough, sample, TERMINAL_MOVE))
                    if fatal:
                        for language in ('en', 'jp'):
                            with self.assertRaisesRegex(ShaderDiagnostic, '^fatal internal error$'):
                                analyze_gxp(NativeShaderModel(True), joined, listing=True, language=language)
                        analyze_gxp(NativeShaderModel(True), joined, stats=True)
                    else:
                        listing = analyze_gxp(NativeShaderModel(True), joined, listing=True)['disassembly']
                        self.assertIn('tex2DReplace.f32', listing)
                        self.assertIn('taskType', listing)

        # Back-edge overwrite to stride 1 makes a loop-header repeated sample fatal on listing.
        backedge_fatal = shader_model_fixture(shader_bytes(
            PHASE, stride_zero, (0x40a1f10d, 0xe002d600), stride_one, (0xffffe, 0xf9000040), TERMINAL_MOVE,
        ))
        with self.assertRaisesRegex(ShaderDiagnostic, '^fatal internal error$'):
            analyze_gxp(NativeShaderModel(True), backedge_fatal, listing=True)
        analyze_gxp(NativeShaderModel(True), backedge_fatal, stats=True)

        # BA with unused high bits matches is_direct_absolute_branch; bit 19 (EXCEPTION) does not.
        from usse import is_direct_absolute_branch
        self.assertTrue(is_direct_absolute_branch(0x10, 0xf807f43f))
        self.assertTrue(is_direct_absolute_branch(0x10, 0xf807f63f))
        self.assertFalse(is_direct_absolute_branch(0x10, 0xf8080000))
        self.assertFalse(is_direct_absolute_branch(0x100010, 0xf8000000))

    def test_stock_listings_validate_named_registers_across_all_remaining_usse_families(self):
        hole = 64 + 35
        valid = 64 + 34
        # (name, fatal_word, safe_word) covering all 16 newly-validated USSE families.
        cases = (
            ('vcomp_dest', (hole << 21 | 7 << 7 | 1, 0x30880001), (valid << 21 | 7 << 7 | 1, 0x30880001)),
            ('vcomp_src1', (1 << 30 | 5 << 21 | hole << 7 | 1, 0x30820000), (1 << 30 | 5 << 21 | valid << 7 | 1, 0x30820000)),
            ('vpck_dest', (hole << 21 | 7 << 7, 0x40880005), (valid << 21 | 7 << 7, 0x40880005)),
            ('vpck_src1_u8', (1 << 30 | 5 << 21 | hole << 7, 0x40820004), (1 << 30 | 5 << 21 | hole << 7, 0x40820a04)),
            ('vtst_src2_bin', (1 << 28 | 2 << 14 | 7 << 7 | hole, 0x48818180), (1 << 28 | 4 << 14 | 7 << 7 | hole, 0x48818180)),
            ('vtstmsk_dest', (hole << 21 | 1 << 18 | 6 << 14 | 7 << 7 | 11, 0x78880181),
             (hole << 21 | 1 << 18 | 6 << 14 | 7 << 7 | 11, 0x48880181)),
            ('vbw_and_dest', (hole << 21 | 7 << 7 | 11, 0x50880001), (valid << 21 | 7 << 7 | 11, 0x50880001)),
            ('vbw_xor_src1', (1 << 30 | 5 << 21 | hole << 7 | 11, 0x58820000), (1 << 30 | 5 << 21 | valid << 7 | 11, 0x58820000)),
            ('vbw_shl_src2', (1 << 28 | 5 << 21 | 7 << 7 | hole, 0x60810000), (1 << 28 | 5 << 21 | 7 << 7 | valid, 0x60810000)),
            ('vbw_shr_src2', (1 << 28 | 5 << 21 | 7 << 7 | hole, 0x68810000), (1 << 28 | 5 << 21 | 7 << 7 | valid, 0x68810000)),
            ('rlp_src1', (1 << 30 | 5 << 21 | 1 << 14 | hole << 7 | 11, 0x70820000),
             (1 << 28 | 5 << 21 | 1 << 14 | 7 << 7 | hole, 0x70810000)),
            ('sop2_used_src1', (1 << 30 | 5 << 21 | hole << 7 | 11, 0x81020000),
             (1 << 30 | 5 << 21 | hole << 7 | 11, 0x80020000)),
            ('sop3_used_src2', (1 << 28 | 5 << 21 | 7 << 7 | hole, 0x88018000),
             (1 << 28 | 5 << 21 | 7 << 7 | hole, 0x88010000)),
            ('sop2m_alpha_min', (1 << 30 | 5 << 21 | hole << 7 | 11, 0x90020c00),
             (1 << 30 | 5 << 21 | hole << 7 | 11, 0x90020400)),
            ('i8mad_dest', (hole << 21 | 7 << 7 | 11, 0x98080001), (valid << 21 | 7 << 7 | 11, 0x98080001)),
            ('i8mad2_src1', (1 << 30 | 5 << 21 | hole << 7 | 11, 0xc8020000), (1 << 30 | 5 << 21 | valid << 7 | 11, 0xc8020000)),
            ('i16mad_src2', (1 << 28 | 5 << 21 | 7 << 7 | hole, 0xa0010000), (1 << 28 | 5 << 21 | 7 << 7 | valid, 0xa0010000)),
            ('i32mad_src1', (1 << 30 | 5 << 21 | hole << 7 | 11, 0xa8020000), (1 << 30 | 5 << 21 | valid << 7 | 11, 0xa8020000)),
            ('i32mad2_dest', (hole << 21 | 7 << 7 | 11, 0xd0080001), (valid << 21 | 7 << 7 | 11, 0xd0080001)),
            ('ld_offset', (1 << 30 | 5 << 21 | hole << 7 | 11, 0xe8020000),
             (1 << 28 | 5 << 21 | 7 << 7 | hole, 0xe8010000)),
            ('st_value', (1 << 28 | 5 << 21 | 7 << 7 | hole, 0xf0010000), (1 << 28 | 5 << 21 | 7 << 7 | valid, 0xf0010000)),
        )
        for name, fatal_word, safe_word in cases:
            for secondary in (False, True):
                for is_fatal, instruction in ((True, fatal_word), (False, safe_word)):
                    if secondary:
                        data = bytearray(shader_model_fixture())
                        code = shader_bytes(instruction, TERMINAL_MOVE)
                        struct.pack_into('<II', data, 0x44, 2, len(data) - 0x48)
                        data.extend(code)
                        struct.pack_into('<I', data, 8, len(data))
                        data = bytes(data)
                    else:
                        data = shader_model_fixture(shader_bytes(PHASE, instruction, TERMINAL_MOVE))
                    with self.subTest(name=name, secondary=secondary, is_fatal=is_fatal):
                        analyze_gxp(NativeShaderModel(True), data, stats=True)
                        if is_fatal:
                            for language in ('en', 'jp'):
                                with self.assertRaisesRegex(ShaderDiagnostic, '^fatal internal error$'):
                                    analyze_gxp(NativeShaderModel(True), data, listing=True, language=language)
                            analyze_gxp(NativeShaderModel(), data, listing=True)
                        else:
                            analyze_gxp(NativeShaderModel(True), data, listing=True)

    def test_repeated_named_register_diagnostics_follow_family_moe_and_block_smlsi(self):
        hole, near_hole = 64 + 35, 64 + 34
        # Per-slot strides: s0, s1, s2, s3.
        def stride(s0, s1, s2, s3):
            return ((s0 & 255) << 24 | (s1 & 255) << 16 | (s2 & 255) << 8 | (s3 & 255), 0xfa100000)

        swiz_slot0 = (0x55000000, 0xfa10000f)
        swiz_slot2 = (0x00005500, 0xfa10000f)
        swiz_slot3 = (0x00000055, 0xfa10000f)
        cases = (
            # VCOMP dest (slot 0) and src1 (slot 2)
            ('vcomp_dest_fail', (stride(1, 0, 0, 0), (near_hole << 21 | 7 << 7 | 1, 0x30881001)), True),
            ('vcomp_dest_ok', (stride(0, 1, 1, 1), (near_hole << 21 | 7 << 7 | 1, 0x30881001)), False),
            ('vcomp_src1_fail', (stride(0, 0, 1, 0), (1 << 30 | 5 << 21 | near_hole << 7 | 1, 0x30821000)), True),
            # VTST unit 0 & 2 src2 use slot 1; unit 1 & 3 src2 use slot 3
            ('vtst_u0_s1_fail', (stride(0, 1, 0, 0), (1 << 28 | 2 << 14 | 7 << 7 | near_hole, 0x48819180)), True),
            ('vtst_u0_s3_ok', (stride(0, 0, 0, 1), (1 << 28 | 2 << 14 | 7 << 7 | near_hole, 0x48819180)), False),
            ('vtst_u2_s1_fail', (stride(0, 1, 0, 0), (1 << 28 | 2 << 18 | 7 << 7 | near_hole, 0x48819180)), True),
            ('vtst_u1_s3_fail', (stride(0, 0, 0, 1), (1 << 28 | 1 << 18 | 6 << 14 | 7 << 7 | near_hole, 0x48819180)), True),
            ('vtst_u1_s1_ok', (stride(0, 1, 0, 0), (1 << 28 | 1 << 18 | 6 << 14 | 7 << 7 | near_hole, 0x48819180)), False),
            # SOP2 / I8MAD bank 5 does not advance on repeat
            ('sop2_rep_no_moe', ((near_hole << 21 | 7 << 7 | 11, 0x80081001),), False),
            ('i8mad_rep_no_moe', ((near_hole << 21 | 7 << 7 | 11, 0x98081001),), False),
            # I16MAD: selector rescues dest 35->36, but raw src1/src2 still abort before MOE
            ('i16mad_dest_rescued', (swiz_slot0, (hole << 21 | 7 << 7 | 11, 0xa0081001)), False),
            ('i16mad_src1_raw_fail', (swiz_slot2, (1 << 30 | 5 << 21 | hole << 7 | 11, 0xa0021000)), True),
            ('i16mad_src2_raw_fail', (swiz_slot3, (1 << 28 | 5 << 21 | 7 << 7 | hole, 0xa0011000)), True),
            # I32MAD: selector rescues src1 35->36
            ('i32mad_src1_rescued', (swiz_slot2, (1 << 30 | 5 << 21 | hole << 7 | 11, 0xa8021000)), False),
            # LD / ST: fetch mode does not advance; repeat mode uses slot 2 (offset) and slot 3 (value)
            ('ld_fetch_ok', ((1 << 30 | 5 << 21 | near_hole << 7 | 11, 0xe8021000),), False),
            ('ld_rep_fail', ((1 << 30 | 5 << 21 | near_hole << 7 | 11, 0xe8221000),), True),
            ('st_rep_s3_ok', (stride(1, 1, 1, 0), (1 << 28 | 5 << 21 | 7 << 7 | near_hole, 0xf0211000)), False),
            ('st_rep_s3_fail', (stride(0, 0, 0, 1), (1 << 28 | 5 << 21 | 7 << 7 | near_hole, 0xf0211000)), True),
            # Same-block SMLSI after a conflicting branch join resolves the repeated load
            ('block_smlsi_join_fail', (stride(0, 0, 0, 0), (2, 0xf9000040), stride(1, 1, 1, 1),
                                       stride(1, 1, 1, 1), (1 << 30 | 5 << 21 | near_hole << 7 | 11, 0xe8221000)), True),
            ('block_smlsi_join_ok', (stride(0, 0, 0, 0), (2, 0xf9000040), stride(1, 1, 1, 1),
                                     stride(0, 0, 0, 0), (1 << 30 | 5 << 21 | near_hole << 7 | 11, 0xe8221000)), False),
        )
        for name, body, expect_fatal in cases:
            data = shader_model_fixture(shader_bytes(PHASE, *body, TERMINAL_MOVE))
            with self.subTest(name=name):
                analyze_gxp(NativeShaderModel(True), data, stats=True)
                if expect_fatal:
                    with self.assertRaisesRegex(ShaderDiagnostic, '^fatal internal error$'):
                        analyze_gxp(NativeShaderModel(True), data, listing=True)
                else:
                    analyze_gxp(NativeShaderModel(True), data, listing=True)

        # Inline discard/main phase boundary followed by same-block SMLSI
        discard_prefix = ((0, 0xfa440100), (0, 0xf8040140), PHASE)
        ld_rep = (1 << 30 | 5 << 21 | near_hole << 7 | 11, 0xe8221000)
        with self.assertRaisesRegex(ShaderDiagnostic, '^fatal internal error$'):
            analyze_gxp(NativeShaderModel(True),
                        shader_model_fixture(shader_bytes(*discard_prefix, stride(1, 1, 1, 1), ld_rep, TERMINAL_MOVE)),
                        listing=True)
        analyze_gxp(NativeShaderModel(True),
                    shader_model_fixture(shader_bytes(*discard_prefix, stride(0, 0, 0, 0), ld_rep, TERMINAL_MOVE)),
                    listing=True)

    def test_unformatted_valid_families_error_in_both_standalone_and_legacy_listings(self):
        cases = (
            ('fam16_f0', (0, 0x16 << 27)),
            ('fam16_f2', (0, (0x16 << 27) | (2 << 20))),
            ('fam16_f3', (0, (0x16 << 27) | (3 << 20))),
            ('fam17', (0, 0x17 << 27)),
            ('fam18', (0, 0x18 << 27)),
            ('extflow3', (0, 0xfb400000)),
            ('extflow3_skipinv', (0, 0xfbc00000)),
            ('extflow4', (0, 0xfc400000)),
            ('extmoe', (0, 0xf8500000)),
            ('sop3_alt', (0x00a1c58d, 0x88001928)),
            ('vtst_bad_comp', (2 << 14, (9 << 27) | 0x8000)),
            ('vtstmsk_bad_comp', (2 << 14, (15 << 27) | 0x8000)),
        )
        with tempfile.TemporaryDirectory() as directory:
            for name, instruction in cases:
                data = shader_model_fixture(shader_bytes(PHASE, instruction, TERMINAL_MOVE))
                path = Path(directory) / f'{name}.gxp'
                path.write_bytes(data)
                with self.subTest(name=name):
                    analyze_gxp(NativeShaderModel(True), data, stats=True)
                    analyze_gxp(NativeShaderModel(), data, listing=True)
                    for options in (('--standalone', '--language', 'en', '--disasm'),
                                    ('-lang', 'en', '-disasm'),
                                    ('-lang', 'jp', '-disasm')):
                        errors = StringIO()
                        argv = ['shader_perf.py', *options, str(path)]
                        with patch.object(sys, 'argv', argv), redirect_stderr(errors):
                            with self.assertRaises(SystemExit) as error:
                                main()
                        self.assertEqual((error.exception.code, errors.getvalue()),
                                         (1, 'fatal internal error\n'))

    def test_shader_debug_reads_compiler_namespace_and_preserves_source_references(self):
        data = br'''
<sdb xmlns="http://sce/sdb" binFileName="fixture.gxp">
  <guid src="0xaabbccdd" bin="0x11223344"/>
  <compileOptions><option name="mainfilename" value="shader.cg"/></compileOptions>
  <allFiles>
    <file fileID="3" primary="1" userSpecifiedFileName="..\shaders\shader.cg">
      <fileInfo creationTime="1" modificationTime="2"/>
      <includeReference refFileID="4" refLineNumber="1" includeText="defs.cg"/>
      <fileSource><![CDATA[float4 f(float x) { return x < 1 ? 0 : 1; }]]></fileSource>
    </file>
  </allFiles>
  <compilerDiagnostics><warning code="7">fixture diagnostic</warning></compilerDiagnostics>
</sdb>'''.lstrip()
        report = read_sdb(gzip.compress(data))
        self.assertEqual(report, read_sdb(data))
        self.assertEqual((report['binary_guid'], report['source_guid']), ('0x11223344', '0xaabbccdd'))
        self.assertEqual(report['compile_options'], [dict(name='mainfilename', value='shader.cg')])
        entry, = report['files']
        self.assertEqual(entry['include_references'][0]['refLineNumber'], '1')
        self.assertEqual(report['compilerDiagnostics']['children'][0]['text'], 'fixture diagnostic')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'sources'
            extracted, = extract_sources(root, report)
            self.assertEqual(extracted['file'], '000-shader.cg')
            self.assertIn('x < 1', (root / extracted['file']).read_text())
        with self.assertRaisesRegex(ValueError, 'Invalid compressed'):
            read_sdb(gzip.compress(data)[:-5])

    def test_legacy_sdb_annotations_use_the_first_cdata_and_native_line_labels(self):
        data = (
            '<sdb xmlns="http://sce/sdb"><allFiles>'
            '<file fileID=" +003 " userSpecifiedFileName="C:/src/绘制.cg">'
            '<fileSource> \n<!-- separator --><![CDATA[    alpha  \r\n   é   \n z ]]>'
            '<![CDATA[appended]]></fileSource></file>'
            '<file fileID="4" userSpecifiedFileName="plain.cg">'
            '<fileSource>plain editor text</fileSource></file>'
            '</allFiles><debuglocations>'
            '<debugloc progid="0" instrid="0" location="3:1:1"/>'
            '<debugloc progid="0" instrid="1" location="3:2:1"/>'
            '<debugloc progid="0" instrid="2" location="3:3:1"/>'
            '<debugloc progid="0" instrid="3" location="3:99:1"/>'
            '<debugloc progid="0" instrid="4" location="4:1:1"/>'
            '</debuglocations></sdb>'
        ).encode('utf-8')
        database = read_sdb(gzip.compress(data), source_schema=True)
        self.assertEqual(disassembly_sources(database), {
            (0, 0): '绘制.cg:1 alpha  \r',
            (0, 1): '绘制.cg:2 é',
            (0, 2): '绘制.cg:3 ',
            (0, 3): '绘制.cg:99 ',
        })
        self.assertEqual(disassembly_sources(read_sdb(data))[0, 4], 'plain.cg:1 plain editor text')

    def test_embedded_draw_sources_selects_the_compiled_resource_and_default_slot(self):
        def record(program, name, ordinal=0):
            return (dict(version=2, stage='fragment', program_index=program,
                         association_index=ordinal, path=name),
                    b'<sdb><guid src="0x76543210" bin="0x89abcdef"/></sdb>')

        native = {(0, 0, 'fragment'): {'program_index': 10},
                  (1, 0, 'fragment'): {'program_index': 11},
                  (2, 0, 'fragment'): {'program_index': 12},
                  (2, 1, 'vertex'): {'program_index': 11}}
        rows = [record(10, 'old.sdb'), record(11, 'default.sdb'),
                record(12, 'alternative.sdb', ordinal=1), record(10, 'duplicate.sdb')]
        with patch('shader_perf.captured_native_draw_programs', return_value=native) as programs:
            bindings, sources, warnings = embedded_draw_sources(object(), rows)
        self.assertEqual(programs.call_args.kwargs, {'first_frame_only': True})
        self.assertEqual(bindings, {1: {(0, 'fragment'): 1}})
        self.assertEqual(sources[1][0]['path'], 'default.sdb')
        self.assertEqual(warnings, ["Ambiguous archived Cg source slot for 'duplicate.sdb'"])
        with patch('shader_perf.captured_native_draw_programs', return_value=native):
            chosen, sources, _ = embedded_draw_sources(object(), rows, {('fragment', 12): 1})
        self.assertEqual(chosen, {1: {(0, 'fragment'): 1}, 2: {(0, 'fragment'): 2}})
        self.assertTrue(sources[2][2])
        self.assertFalse(sources[1][2])
        with self.assertRaisesRegex(ValueError, 'No unique embedded Cg source'):
            embedded_draw_sources(object(), rows, {('fragment', 10): 0})

    def test_host_shader_preparation(self):
        setup = [(0, 0xf8000940), (0xa00c0000, 0x48830282), (0xa0000000, 0xe9833084),
                 (0, 0xf9200000), (0, 0xf8040140)]
        ignored = (0xfffff, 0xfa440200)
        data = shader_bytes(PHASE, *setup, TERMINAL_MOVE, (1, 0), PHASE, TERMINAL_MOVE)
        expected = shader_bytes(PHASE, *([ignored] * 5), TERMINAL_MOVE, ignored, PHASE, TERMINAL_MOVE)
        self.assertEqual(prepare_for_timing(data), expected)

    def test_compiled_span_and_link_metadata(self):
        data = shader_bytes(PHASE, (0xfffff, 0xf9000040), PHASE, TERMINAL_MOVE,
                            (0xdeadc0de, 0x5454110f), (0x81001234, 0xa50c0002))
        self.assertEqual(captured_program(data, 8), (0, 32, (0x81001234, 0x5454110f)))
        with self.assertRaisesRegex(ValueError, 'no reachable end'):
            captured_program(data[:24], 8)

    def test_shader_debug_flattens_witnessed_include_lines_and_duplicate_sources(self):
        xml = b'''<sdb><allFiles>
          <file fileID="1" userSpecifiedFileName="main.cg"><fileSource><![CDATA[#include "common.cg"
float4 main();
#include <dup.cg>
]]></fileSource></file>
          <file fileID="2" userSpecifiedFileName="common.cg">
            <includeReference refFileID="1" refLineNumber="1" includeText="&quot;common.cg&quot;"/>
            <fileSource>#define COLOR 1
</fileSource></file>
          <file fileID="3" userSpecifiedFileName="dup.cg" duplicateID="2">
            <includeReference refFileID="1" refLineNumber="3" includeText="&lt;dup.cg&gt;"/>
          </file>
        </allFiles></sdb>'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            extract_sources(path / 'flat', read_sdb(xml), flatten=True)
            self.assertEqual((path / 'flat/000-main.cg').read_text(),
                             '#include "001-common.cg"\nfloat4 main();\n#include "002-dup.cg"\n')
            self.assertEqual((path / 'flat/002-dup.cg').read_bytes(), (path / 'flat/001-common.cg').read_bytes())
            with self.assertRaisesRegex(ValueError, 'disagrees'):
                extract_sources(path / 'rejected', read_sdb(xml.replace(b'refLineNumber="3"', b'refLineNumber="2"')),
                                flatten=True)
            self.assertFalse((path / 'rejected').exists())

    def test_shader_debug_cache_rejects_mismatches_and_keeps_distinct_candidates(self):
        xml = b'<sdb><guid bin="0x11223344" src="0xaabbccdd"/></sdb>'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'a_11223344aabbccdd.sdb').write_bytes(gzip.compress(xml))
            (path / 'b_11223344aabbccdd.SDB').write_bytes(xml)
            (path / 'bad_11223344aabbccdd.sdb').write_bytes(xml.replace(b'aabbccdd', b'aabbccdc'))
            got = cached_sdb(path, 0x11223344, 0xaabbccdd)
            self.assertEqual(Path(got['file']).name, 'a_11223344aabbccdd.sdb')
            self.assertEqual(got['database'], read_sdb(xml))
            self.assertIn('error', got['candidates'][-1])
            (path / 'b_11223344aabbccdd.SDB').write_bytes(xml.replace(b'</sdb>', b'<allFiles/></sdb>'))
            ambiguous = cached_sdb(path, 0x11223344, 0xaabbccdd)
            self.assertTrue(ambiguous['ambiguous'])
            self.assertIsNone(ambiguous['file'])

    def test_standalone_shader_debug_cache_uses_native_directory_precedence(self):
        xml = b'<sdb><guid bin="0x11223344" src="0xaabbccdd"/></sdb>'
        with tempfile.TemporaryDirectory() as directory:
            cache, local, working = (Path(directory) / name for name in ('cache', 'local', 'working'))
            for folder in (cache, local, working):
                folder.mkdir()
            program = local / 'shader.gxp'
            with patch.object(Path, 'cwd', return_value=working):
                suffix = '_11223344aabbccdd.sdb'
                for folder in (working, local, cache):
                    file = folder / (folder.name + suffix)
                    file.write_bytes(xml)
                    found = standalone_cached_sdb(program, cache, 0x11223344, 0xaabbccdd)
                    self.assertEqual(Path(found['file']), file.resolve())
                    self.assertEqual(found['database'], read_sdb(xml))
                (cache / ('cache' + suffix)).write_bytes(b'invalid')
                malformed = standalone_cached_sdb(program, cache, 0x11223344, 0xaabbccdd)
                self.assertIsNone(malformed['file'])
                self.assertIn('error', malformed['candidates'][0])

    def test_native_source_and_capture_register_accounting_and_cycles(self):
        fixture = shader_model_fixture()
        code = fixture[0x94:]
        model = NativeShaderModel()
        report = analyze_gxp(model, fixture)
        fields = ('primary_registers', 'secondary_registers', 'temporary_registers', 'estimated_cycles',
                  'modeled_instructions')
        self.assertEqual(tuple(report[key] for key in fields), (3, 7, 3, 1.0, 1))
        self.assertEqual(report['alternate_path_cycles'], [])
        self.assertEqual(report['stage'], 'vertex')

        metadata = [0] * 32
        metadata[22:25] = [3, 7, 2]
        metadata[6] = 1
        compiled = model.captured(metadata, code, b'', 0, 0x1d00, True)
        self.assertEqual(tuple(compiled[key] for key in fields), (3, 7, 3, 1.0, 1))
        self.assertEqual(compiled['entry_page_offset'], 0x1d00)
        self.assertIsNone(compiled['texture_queries']['nondependent'])

    def test_standalone_shader_analysis_bindings_and_listing_need_only_input_data(self):
        fixture = shader_model_fixture()
        attributes = struct.pack('<i4B2I', 16, 0, 4, 1, 0, 1, 3) + b'position\0'
        gxp = bytearray(fixture + attributes)
        struct.pack_into('<I', gxp, 8, len(gxp))
        struct.pack_into('<2I', gxp, 0x24, 1, len(fixture) - 0x28)
        script = Path(__file__).resolve().parents[1] / 'shader_perf.py'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shader, database = root / 'test.gxp', root / 'test.sdb'
            shader.write_bytes(gxp)
            database.write_bytes(br'<sdb><guid src="0" bin="0"/><allFiles>'
                                 br'<file fileID="3" userSpecifiedFileName="src\fixture.cg">'
                                 b'<fileSource><![CDATA[start\n    return x;    \n]]></fileSource></file></allFiles>'
                                 b'<debuglocations><debugloc progid="0" instrid="1" location="3:2:5"/>'
                                 b'</debuglocations></sdb>')
            output = subprocess.check_output([
                sys.executable, '-B', str(script), str(shader), '--standalone', '--language', 'jp',
                '--stats', '--symbols', '--disasm', '--disassembler', str(root / 'unavailable'),
                '--sdb', str(database)], text=True, encoding='utf-8')
            shader.write_bytes(fixture[:5] + b'\x03' + fixture[6:])
            refused = subprocess.run([sys.executable, '-B', str(script), str(shader), '--standalone', '-lang', 'jp'],
                                     capture_output=True, text=True, encoding='utf-8')
            self.assertEqual(refused.returncode, 1)
            self.assertEqual(refused.stdout, '')
            self.assertEqual(refused.stderr, 'エラー：GXPバージョンの不一致：予期されたバージョンは1.4、取得したバージョンは1.3 \n')
        envelope = json.loads(output)
        self.assertEqual(envelope['model'], 'native USSE')
        row, = envelope['reports']
        self.assertEqual((row['estimated_cycles'], row['primary_registers'], row['secondary_registers'],
                          row['temporary_registers']), (1.0, 3, 7, 2))
        self.assertEqual(row['instruction_statistics'],
                         dict(alu=1, memory=0, texture=0, float=0, integer=0, pack=0, move=1, nop=0))
        self.assertEqual(row['instruction_statistics_text'],
                         '命令統計：\nalu演算の数:1\nmem演算の数:0\ntex演算の数:0\n'
                         '浮動小数点演算の数:0\n整数演算の数:0\nパック演算の数:0\nmov演算の数:1\nnop演算の数:0\n')
        self.assertEqual(row['performance_warnings_text'], '高水準分析：\n警告はありません。\n')
        self.assertIn('mov.f32 o0.xy, pa0.xy end // fixture.cg:2 return x;', row['disassembly'])
        self.assertFalse(row['disassembly'].isascii())
        parameter, = row['bindings']['parameters']
        self.assertEqual((parameter['category'], parameter['name'], parameter['resource_index']), ('attribute', 'position', 3))
        self.assertEqual(parameter['register'], dict(bank='pa', index=3))
        self.assertEqual(row['shader_debug']['source_guid'], '0x00000000')
        self.assertEqual(row['operand_coverage']['source_annotations'], 1)

        older = fixture[:5] + b'\x03' + fixture[6:]
        with self.assertRaisesRegex(ValueError, r'1\.4.+1\.3'):
            analyze_gxp(NativeShaderModel(True), older)

    def test_localizes_shader_validation_failures_and_nonfatal_sdb_warnings(self):
        fixture = shader_model_fixture()
        bad_magic = b'BAD!' + fixture[4:]
        codes = (27 << 27, (29 << 27) | 0xc00, (30 << 27) | 0xc00)
        bad_code = [fixture[:0x98] + struct.pack('<I', code) + fixture[0x9c:] for code in codes]
        bad_length = fixture[:8] + struct.pack('<I', len(fixture) + 8) + fixture[12:]
        script = Path(__file__).resolve().parents[1] / 'shader_perf.py'
        with self.assertRaises(ValueError) as error:
            analyze_gxp(NativeShaderModel(True), bad_magic)
        self.assertEqual(shader_error_text(error.exception, 'en'),
                         'error: the supplied buffer does not contain valid GXP data')
        self.assertEqual(shader_error_text(error.exception, 'jp'),
                         'エラー：指定されたバッファに有効なGXPデータが含まれていません。')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shader = root / 'shader.gxp'
            database = root / 'bad.sdb'
            database.write_bytes(bytes.fromhex('1f8b08000000000000ffff') + bytes(8))
            cases = [
                (None, [], 1, "error D1402: could not open 'shader.gxp': no such file exists",
                 'error D1402: 「shader.gxp」をオープンできませんでした: 指定されたファイルは存在しません'),
                (bad_magic, [], 1, 'error: shader.gxp is not a valid GXP file',
                 'エラー: shader.gxpは、有効なGXPファイルではありません'),
                (bad_length, [], 1, f'Invalid GXP length {len(fixture) + 8}',
                 f'GXP の長さ {len(fixture) + 8} が無効です'),
                (fixture, ['-lang', 'fr'], 1,
                 "error D0412: 'fr' is not a recognized display language name. Expected 'en' or 'jp'",
                 'error D0412: 「fr」は表示言語名として認められていません。「en」または「jp」が必要です'),
                (fixture, ['-lang'], 1, "error D0406: missing parameter for '-lang'",
                 'error D0406: 「-lang」のパラメータが見つかりません'),
                (fixture, ['-badflag'], 1, "error D0405: '-badflag' is not a recognized flag",
                 'error D0405: 「-badflag」はフラグとして認められていません'),
                (fixture, ['-sdb'], 1, "error D0406: missing parameter for '-sdb'",
                 'error D0406: 「-sdb」のパラメータが見つかりません'),
                (fixture, ['-cachedir'], 1, "error D0406: missing parameter for '-cachedir'",
                 'error D0406: 「-cachedir」のパラメータが見つかりません'),
                (fixture, ['--sdb', 'missing.sdb'], 0, 'Warning: failed to load sdb file  missing.sdb',
                 '警告：sdbファイルのロードに失敗しました  missing.sdb'),
                (fixture, ['--sdb', 'bad.sdb'], 0, 'Warning: failed to parse sdb file  bad.sdb',
                 '警告：sdbファイルの解析に失敗しました  bad.sdb'),
            ]
            cases.extend((data, [], 1, 'error: usse program is invalid or corrupt',
                          'エラー：usseプログラムが無効または不正です。') for data in bad_code)
            for data, options, code, english, japanese in cases:
                if data is not None:
                    shader.write_bytes(data)
                for locale, expected in (('en', english), ('jp', japanese)):
                    with self.subTest(options=options, locale=locale, diagnostic=expected):
                        result = subprocess.run(
                            [sys.executable, '-B', '-S', str(script), '--standalone',
                             '-lang', locale, shader.name, *options],
                            cwd=root, capture_output=True, text=True, encoding='utf-8')
                        self.assertEqual((result.returncode, result.stderr), (code, expected + '\n'))
                        if code:
                            self.assertEqual(result.stdout, '')
                        else:
                            row, = json.loads(result.stdout)['reports']
                            self.assertEqual(row['language'], locale)
                            self.assertNotIn('shader_debug', row)

    def test_reserved_sample_and_test_operands_reject_only_verified_field_values(self):
        sample = (0, 0xe001c484)
        test = (12 << 14, 0x48008000)
        test_mask = (12 << 14, 0x78008000)
        fields = ((sample, 10, 3), (sample, 3, 3), (sample, 14, 1),
                  (test, 10, 3), (test, 8, 3),
                  (test_mask, 10, 3), (test_mask, 8, 3), (test_mask, 4, 3))
        for (low, original_high), shift, invalid in fields:
            for value in range(4):
                high = (original_high & ~(3 << shift)) | (value << shift)
                fixture = shader_model_fixture(shader_bytes(PHASE, (low, high), TERMINAL_MOVE))
                with self.subTest(word=f'{high:08x}{low:08x}'):
                    if value == invalid:
                        with self.assertRaisesRegex(ValueError, 'usse program is invalid or corrupt'):
                            analyze_gxp(NativeShaderModel(True), fixture)
                    else:
                        analyze_gxp(NativeShaderModel(True), fixture)

    def test_reserved_vtest_alu_selectors_follow_the_sgx543_tables(self):
        boundaries = ((0, 1, False), (0, 2, True), (0, 14, True), (0, 15, False),
                      (1, 5, False), (1, 6, True), (1, 14, True), (1, 15, True),
                      (2, 9, True), (2, 10, False), (3, 5, True), (3, 6, False),
                      (3, 7, True), (3, 8, False))
        for family in (0x48000000, 0x78000000):
            for precision in (0, 0x8000):
                for unit, opcode, accepted in boundaries:
                    word = (unit << 18) | (opcode << 14), family | precision
                    fixture = shader_model_fixture(shader_bytes(PHASE, word, TERMINAL_MOVE))
                    with self.subTest(word=word):
                        if accepted:
                            analyze_gxp(NativeShaderModel(True), fixture)
                        else:
                            with self.assertRaisesRegex(ValueError, 'usse program is invalid or corrupt'):
                                analyze_gxp(NativeShaderModel(True), fixture)

    def test_captured_validation_checks_primary_and_secondary_vtest_words(self):
        model = NativeShaderModel()
        metadata = [0] * 32
        accepted = shader_bytes(PHASE, (2 << 14, 0x78008000), TERMINAL_MOVE)
        reserved = shader_bytes(PHASE, (0, 0x78008000), TERMINAL_MOVE)
        model.captured(metadata, accepted, accepted, 0, 0x4000, True)
        for primary, secondary in ((reserved, accepted), (accepted, reserved)):
            with self.assertRaisesRegex(ValueError, 'usse program is invalid or corrupt'):
                model.captured(metadata, primary, secondary, 0, 0x4000, True)

    def test_sgx543_vector_and_sop_operand_validation(self):
        families = (
            ('VCOMP data type', 0x30400000, 0x30600000),
            ('VCOMP source modifier', 0x30000100, 0x30000180),
            ('VMOV operation', 0x38008000, 0x3800c000),
            ('VMOV data type', 0x38000500, 0x38000600),
            ('VPCK conversion to format 7', 0x40000f40, 0x40000f00),
            ('VPCK conversion from format 7', 0x40000bc0, 0x400009c0),
            ('VBW opcode', 0x58000000, 0x58000008),
            ('SOP2 factor 1', 0x80000180, 0x800001c0),
            ('SOP2 factor 2', 0x80000030, 0x80000038),
            ('SOP2M factor 1', 0x90000180, 0x90000140),
            ('SOP2M factor 2', 0x90000018, 0x90000020),
            ('Family 22 profile form', 0xb0000300, 0xb0100000),
            ('Family 22 form 2 source selector', 0xb0200200, 0xb0200300),
            ('Family 22 form 3 source selector', 0xb0300200, 0xb0300300),
            ('Family 23 source selector', 0xb8000204, 0xb8000304),
        )
        model = NativeShaderModel(True)
        for name, valid, invalid in families:
            with self.subTest(name=name):
                good = shader_bytes(PHASE, (0, valid), TERMINAL_MOVE)
                bad = shader_bytes(PHASE, (0, invalid), TERMINAL_MOVE)
                analyze_gxp(model, shader_model_fixture(good))
                model.captured([0] * 32, good, b'', 0, 0x4000, True)
                with self.assertRaisesRegex(ValueError, 'usse program is invalid or corrupt'):
                    analyze_gxp(model, shader_model_fixture(bad))
                for primary, secondary in ((bad, b''), (good, bad)):
                    with self.assertRaisesRegex(ValueError, 'usse program is invalid or corrupt'):
                        model.captured([0] * 32, primary, secondary, 0, 0x4000, True)

    def test_sgx543_vdual_and_special_operand_validation(self):
        neighbors = (
            ('VDUAL scalar primary', (0x80000, 0x20405000), (0x80000, 0x20406000)),
            ('VDUAL family 5 bit 22', (0x80000, 0x28406000), (0x80000, 0x20406000)),
            ('VDUAL scalar secondary', (0x140000, 0x20002800), (0x180000, 0x20002800)),
            ('VDUAL vector secondary', (0x40000, 0x20002000), (0, 0x20002000)),
            ('VDUAL two-source routing', (0xa0000, 0x20001000), (0xb0000, 0x20001000)),
            ('VDUAL three-source pairing', (0xb0000, 0x20000000), (0x40000, 0x20000000)),
            ('I32MAD addend type', (0x02854b17, 0xad006d80), (0x02854b17, 0xad006dc0)),
            ('I32MAD2 format', (0, 0xd0100000), (0, 0xd0200000)),
            ('flow opcode', (0, 0xf8000140), (0, 0xf8000180)),
            ('extended flow opcode', (0, 0xfb400000), (0, 0xfd400000)),
            ('phase dependency', (0, 0xfa440200), (0, 0xfa440300)),
            ('phase selector bit 23', (0, 0xfac41f00), (0, 0xfa441f00)),
            ('MOE opcode', (0, 0xfd100000), (0, 0xfe100000)),
            ('extended MOE opcode', (0, 0xf8500100), (0, 0xf8500140)),
            ('extended MOE source', (0, 0xf8500124), (0, 0xf8500024)),
            ('special operation target', (0x70, 0xfd200000), (0x80, 0xfd200000)),
            ('special move format', (0, 0xfb208000), (0, 0xfb20c000)),
            ('special move submode', (0, 0xfb206000), (0, 0xfb207000)),
            ('special arithmetic opcode', (0, 0xfb300000), (0, 0xfa300000)),
        )
        model = NativeShaderModel(True)
        for name, valid, invalid in neighbors:
            with self.subTest(name=name):
                good = shader_bytes(PHASE, valid, TERMINAL_MOVE)
                bad = shader_bytes(PHASE, invalid, TERMINAL_MOVE)
                analyze_gxp(model, shader_model_fixture(good))
                model.captured([0] * 32, good, b'', 0, 0x4000, True)
                with self.assertRaisesRegex(ValueError, 'usse program is invalid or corrupt'):
                    analyze_gxp(model, shader_model_fixture(bad))
                with self.assertRaisesRegex(ValueError, 'usse program is invalid or corrupt'):
                    model.captured([0] * 32, good, bad, 0, 0x4000, True)

    def test_i32mad_repeats_count_in_statistics_and_cycle_estimates(self):
        model = NativeShaderModel(True)
        for low, high in ((0x02854b17, 0xad006c80), (0x23854eff, 0xd00b0200),
                          (0x63854eff, 0xd01b0201)):
            for repeat in range(1, 9):
                with self.subTest(high=hex(high), repeat=repeat):
                    word = high & ~0x7000 | (repeat - 1) << 12
                    stream = shader_bytes(PHASE, (low, word), TERMINAL_MOVE)
                    report = analyze_gxp(model, shader_model_fixture(stream))
                    self.assertEqual(report['instruction_statistics']['integer'], repeat)
                    self.assertEqual(report['stock_path_estimates']['estimated_cycles'], repeat + 1)

    def test_sgx543_families_22_and_23_count_only_the_encoded_alu_repeats(self):
        model = NativeShaderModel(True)
        for high, repeat_mask in ((0xb0000000, 7), (0xb0200000, 7), (0xb0300000, 7), (0xb8000000, 3)):
            for field in range(8):
                with self.subTest(high=hex(high), field=field):
                    stream = shader_bytes(PHASE, (0, high | field << 12), TERMINAL_MOVE)
                    report = analyze_gxp(model, shader_model_fixture(stream))
                    cycles = (field & repeat_mask) + 2
                    self.assertEqual(report['instruction_statistics']['alu'], cycles)
                    self.assertEqual(report['instruction_statistics']['integer'], 0)
                    self.assertEqual(report['stock_path_estimates']['estimated_cycles'], cycles)

    def test_smp_repeats_affect_cycles_and_memory_ratio_but_count_one_texture_site(self):
        model = NativeShaderModel(True)
        for repeat in range(1, 5):
            with self.subTest(repeat=repeat):
                sample = (0xc0a1c58d, 0xe000c400 | (repeat - 1) << 12)
                stream = shader_bytes(PHASE, sample, TERMINAL_MOVE)
                report = analyze_gxp(model, shader_model_fixture(stream))
                self.assertEqual(report['instruction_statistics']['texture'], 1)
                self.assertEqual(report['instruction_statistics']['memory'], repeat)
                self.assertEqual(report['stock_texture_queries']['dependent_unconditional'], 1)
                self.assertEqual(report['stock_path_estimates']['estimated_cycles'], repeat + 1)

        prefix = shader_bytes(PHASE, (0xc0a1c58d, 0xe000f400))
        code = prefix + shader_bytes((0x83000000, 0x38800541)) * 11 + shader_bytes(TERMINAL_MOVE)
        report = analyze_gxp(model, shader_model_fixture(code))
        self.assertIn(dict(kind='memory_operation_ratio', memory=4, alu=12),
                      report['stock_performance_warnings'])

    def test_load_store_repeats_require_enable_bit(self):
        source_model = NativeShaderModel(True)
        capture_model = NativeShaderModel()
        for family in (29, 30):
            for enabled in (False, True):
                for count in (1, 2, 6, 16):
                    with self.subTest(family=family, enabled=enabled, count=count):
                        high = family << 27 | int(enabled) << 21 | (count - 1) << 12
                        code = shader_bytes(PHASE, (0x01410180, high), TERMINAL_MOVE)
                        source = analyze_gxp(source_model, shader_model_fixture(code))
                        captured = capture_model.captured([0] * 32, code, b'', 0, 0x4000, True)
                        issues = count if enabled else 1
                        for report in (source, captured):
                            self.assertEqual(report['instruction_statistics']['memory'], issues)
                            self.assertEqual(report['instruction_statistics']['texture'], 0)
                            self.assertEqual(report['stock_path_estimates']['estimated_cycles'], issues + 1)

        prefix = shader_bytes(PHASE, (0x01410180, 0xe8203000))
        code = prefix + shader_bytes((0x83000000, 0x38800541)) * 11 + shader_bytes(TERMINAL_MOVE)
        report = analyze_gxp(source_model, shader_model_fixture(code))
        self.assertIn(dict(kind='memory_operation_ratio', memory=4, alu=12),
                      report['stock_performance_warnings'])

    def test_rlp_and_integer_mad_issue_counts(self):
        model = NativeShaderModel(True)
        for family, repeat_mask in ((14, 15), (19, 7), (24, 7), (25, 7)):
            for field in (0, 1, 7, 8, 15):
                with self.subTest(family=family, field=field):
                    word = (0x01410180, family << 27 | field << 12)
                    code = shader_bytes(PHASE, word, TERMINAL_MOVE)
                    report = analyze_gxp(model, shader_model_fixture(code))
                    issues = 1 + (field & repeat_mask)
                    self.assertEqual(report['instruction_statistics']['integer'], issues)
                    self.assertEqual(report['stock_path_estimates']['estimated_cycles'], issues + 1)

    def test_sop2_counts_each_repeat_as_one_issue(self):
        for family, high, expected in ((16, 0x8130f574, 8), (17, 0x89007000, 1)):
            with self.subTest(family=family):
                code = shader_bytes(PHASE, (0x00a0038b, high), TERMINAL_MOVE)
                decoded = operations(code)[1]
                self.assertEqual(decoded.predicate, 0)
                source = analyze_gxp(NativeShaderModel(True), shader_model_fixture(code))
                captured = NativeShaderModel().captured([0] * 32, code, b'', 0, 0x4000, True)
                self.assertEqual(source['stock_instruction_statistics']['integer'], expected)
                for report in (source, captured):
                    self.assertEqual(report['stock_path_estimates']['estimated_cycles'], expected + 1)

    def test_limm_scheduling_flag_preserves_predicated_fallthrough(self):
        model = NativeShaderModel()
        for predicate in (0, 1):
            with self.subTest(predicate=predicate):
                code = shader_bytes(PHASE, (0x01410180, 0xfc640000 | predicate << 9), TERMINAL_MOVE)
                report = model.captured([0] * 32, code, b'', 0, 0x4000, True)
                self.assertEqual(report['instruction_statistics']['move'], 1 + predicate)
                self.assertEqual(report['estimated_cycles'], 1 + predicate)
                self.assertEqual(report['stock_path_estimates']['estimated_cycles'], 2)

    def test_fragment_controls_keep_issue_counts_and_terminal_predicates(self):
        model = NativeShaderModel()
        cases = ((0xf8340e00, 'PCOEFF', 0), (0xf8348e00, 'PTOFF', 0),
                 (0xfbb40400, 'DEPTHF', 2), (0xf9b40200, 'KILL', 1))
        for high, name, predicate in cases:
            with self.subTest(name=name):
                code = shader_bytes(PHASE, (0x01410180, high), TERMINAL_MOVE)
                operation = operations(code)[1]
                self.assertEqual((operation.name, operation.predicate, operation.terminal),
                                 (name, predicate, True))
                report = model.captured([0] * 32, code, b'', 0, 0x4000, True)
                self.assertEqual(report['estimated_cycles'], 2 if predicate else 1)
                self.assertEqual(report['stock_path_estimates']['estimated_cycles'], 2)

    def test_special_control_statistics_follow_stock_issue_classes(self):
        code = shader_bytes(PHASE, (0, 0xf8600000), (0, 0xf9200000),
                            (0, 0xfa200000), (1, 0xfd200000),
                            (0x21410005, 0xfe217000), (0x21410005, 0xfe292200),
                            (0, 0xff200000), TERMINAL_MOVE)
        report = analyze_gxp(NativeShaderModel(True), shader_model_fixture(code))
        self.assertEqual(report['stock_instruction_statistics']['alu'], 15)
        self.assertEqual(report['stock_instruction_statistics']['move'], 1)
        self.assertEqual(report['stock_path_estimates']['estimated_cycles'], 1)

    def test_moe_stock_costs_preserve_unknown_address_aware_state(self):
        code = shader_bytes(PHASE, (0, 0xfb100000), (0, 0xf8100000),
                            (0, 0xf8500000), TERMINAL_MOVE)
        data = shader_model_fixture(code)
        model = NativeShaderModel(True)
        report = analyze_gxp(model, data, stats=True)
        self.assertEqual(report['stock_instruction_statistics']['alu'], 4)
        self.assertEqual(report['stock_path_estimates']['estimated_cycles'], 2)
        self.assertIsNone(report['estimated_cycles'])
        with self.assertRaisesRegex(ValueError, '^fatal internal error$'):
            analyze_gxp(model, data, listing=True)
        portable = analyze_gxp(NativeShaderModel(), data, listing=True)
        self.assertIn('f850000000000000 SPECIAL', portable['disassembly'])

    def test_legacy_language_errors_preserve_argument_order_and_native_options(self):
        script = Path(__file__).resolve().parents[1] / 'shader_perf.py'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shader = root / 'shader.gxp'
            shader.write_bytes(shader_model_fixture())
            cases = [
                (['-badflag', '-lang', 'jp'], "error D0405: '-badflag' is not a recognized flag"),
                (['-lang', 'jp', '-badflag', '-lang', 'en'], 'error D0405: 「-badflag」はフラグとして認められていません'),
                (['-badflag', '-lang', 'xx'], "error D0405: '-badflag' is not a recognized flag"),
                (['-lang', 'jp', '--lang', '--stats'],
                 'error D0412: 「--stats」は表示言語名として認められていません。「en」または「jp」が必要です'),
                (['-lang', 'jp', '--language', '--stats'],
                 'error D0406: 「--language」のパラメータが見つかりません'),
            ]
            cmd = [sys.executable, '-B', '-S', str(script), '--standalone']
            for flags, message in cases:
                with self.subTest(flags=flags):
                    report = subprocess.run([*cmd, *flags, shader.name], cwd=root,
                                            capture_output=True, text=True, encoding='utf-8')
                    self.assertEqual((report.returncode, report.stderr), (1, message + '\n'))
            for flags, message in cases[:2]:
                report = subprocess.run([*cmd, *flags], cwd=root,
                                        capture_output=True, text=True, encoding='utf-8')
                self.assertEqual((report.returncode, report.stderr), (1, message + '\n'))
            missing = subprocess.run([*cmd, '-lang', 'jp'], cwd=root,
                                     capture_output=True, text=True, encoding='utf-8')
            self.assertEqual((missing.returncode, missing.stderr), (1, ''))
            self.assertTrue(missing.stdout.startswith('使用方法:'))
            output = subprocess.check_output([*cmd, '-lang=jp', '--stats', shader.name, shader.name],
                                             cwd=root, text=True, encoding='utf-8')
            self.assertEqual([row['language'] for row in json.loads(output)['reports']], ['jp', 'jp'])

    def test_legacy_shader_help_version_input_and_sdb_precedence(self):
        script = Path(__file__).resolve().parents[1] / 'shader_perf.py'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shader = root / 'shader.gxp'
            shader.write_bytes(shader_model_fixture())
            (root / 'bad.sdb').write_text('invalid XML')
            command = [sys.executable, '-B', '-S', str(script), '--standalone', '-lang', 'jp']

            def run(*flags):
                return subprocess.run([*command, *flags], cwd=root,
                                      capture_output=True, text=True, encoding='utf-8')

            help_result = run('-version', '--help', '-badflag')
            self.assertEqual((help_result.returncode, help_result.stderr), (0, ''))
            self.assertTrue(help_result.stdout.startswith('使用方法:'))
            version = run('-version', '-lang', 'bad')
            self.assertEqual(version.returncode, 0)
            self.assertTrue(version.stdout.startswith('shader_perf: native'))
            self.assertIn('D0412: 「bad」', version.stderr)
            earlier = run('-badflag', '--help')
            self.assertEqual((earlier.returncode, earlier.stdout), (1, ''))
            self.assertIn('D0405: 「-badflag」', earlier.stderr)

            duplicate = run(shader.name, shader.name)
            self.assertEqual((duplicate.returncode, duplicate.stdout), (1, ''))
            self.assertIn('D0404: 指定された入力ファイルが多すぎます', duplicate.stderr)
            explicit = run('-cachedir', 'absent', '-sdb', 'bad.sdb', shader.name)
            self.assertEqual(explicit.returncode, 0)
            self.assertEqual(explicit.stderr, '警告：sdbファイルの解析に失敗しました  bad.sdb\n')
            flag_path = run('-sdb', '--stats', shader.name)
            self.assertEqual(flag_path.returncode, 0)
            self.assertEqual(flag_path.stderr, '警告：sdbファイルのロードに失敗しました  --stats\n')
            report, = json.loads(flag_path.stdout)['reports']
            self.assertNotIn('instruction_statistics_text', report)
            binary, source = struct.unpack_from('<II', shader.read_bytes(), 12)
            cache = root / 'cache'
            cache.mkdir()
            candidate = cache / f'shader_{binary:08x}{source:08x}.sdb'
            incomplete = f'<sdb><guid bin="0x{binary:08x}" src="0x{source:08x}"/></sdb>'
            candidate.write_text(incomplete)
            loaded = run('-cachedir', 'cache', shader.name)
            warning = f'警告：sdbファイルの解析に失敗しました  {Path("cache") / candidate.name}\n'
            self.assertEqual((loaded.returncode, loaded.stderr), (0, warning))
            report, = json.loads(loaded.stdout)['reports']
            self.assertNotIn('shader_debug', report)
            candidate.write_text(incomplete.replace('</sdb>', '<allFiles/></sdb>'))
            loaded = run('-cachedir', 'cache', shader.name)
            self.assertEqual((loaded.returncode, loaded.stderr), (0, ''))
            report, = json.loads(loaded.stdout)['reports']
            self.assertIn('shader_debug', report)
            empty = run('-cachedir', 'cache', '-sdb', '', shader.name)
            self.assertEqual((empty.returncode, empty.stderr), (0, ''))
            report, = json.loads(empty.stdout)['reports']
            self.assertNotIn('shader_debug_cache', report)

    def test_shader_flow_distinguishes_skipped_texture_and_missing_target(self):
        sample = (0, 0xe001c484)
        result = primary_analysis(operations(shader_bytes(PHASE, (2, 0xf9000040), sample, TERMINAL_MOVE)))
        self.assertEqual(result['texture_queries'], dict(dependent_conditional=1, dependent_unconditional=0))
        self.assertEqual(result['estimated_cycles'], 2.25)
        missing = primary_analysis(operations(shader_bytes((40, 0xf8000040))))
        self.assertIsNone(missing['estimated_cycles'])
        self.assertFalse(missing['analysis_complete'])
        self.assertIn('leaves the primary stream', missing['diagnostics'][0])
        for word, reason in (((1, 0xf8000240), 'CALL'), ((0, 0xfa400100), 'PHAS.indirect')):
            indirect = primary_analysis(operations(shader_bytes(word, TERMINAL_MOVE)))
            self.assertIsNone(indirect['estimated_cycles'])
            self.assertIn(reason, indirect['diagnostics'][0])

    def test_captured_shader_resolves_in_range_phase_and_back_edge_cost(self):
        math = (0, 0x08000000)
        words = shader_bytes((0x209, 0xfa440000), math, TERMINAL_MOVE, (0, 0), PHASE, math,
                             (0xfffff, 0xf9000040), TERMINAL_MOVE)
        model = NativeShaderModel()
        got = model.captured([0] * 32, words, b'', 0, 0x205 * 8, False)
        self.assertEqual(got['estimated_cycles'], 4.25)
        self.assertEqual((got['loop_starts'], got['loop_costs']), ([5], [2.25]))

        ambiguous = shader_bytes((0x207, 0xfa440000), math, math, (0xfffff, 0xf9000040), TERMINAL_MOVE)
        got = model.captured([0] * 32, ambiguous, b'', 0, 0x205 * 8, False)
        self.assertIsNone(got['estimated_cycles'])
        self.assertIn('Unmodeled PHAS at instruction 0', got['diagnostics'])

    def test_captured_linked_call_uses_recorded_range_and_nonzero_entry(self):
        nop = (0, 0xf8000140)
        lapc = (0, 0xf8000080)
        base = 0x205
        entry, gpu_pc = 3 * 2, (base + 3) * 8
        words = (nop, lapc, (0xffffe, 0xf8000040), PHASE, (base, 0xf8000200),
                 (3, 0xf8000040), nop, nop, TERMINAL_MOVE)
        model = NativeShaderModel()
        metadata = [0] * 32
        for call in ((base, 0xf8000200), (base, 0xf8000a00), (base, 0xf8800200),
                     (base, 0xf8800a00), (0xffffc, 0xf8000240)):
            code = shader_bytes(*words[:4], call, *words[5:])
            result = model.captured(metadata, code, b'', entry, gpu_pc, False)
            self.assertEqual((result['estimated_cycles'], result['loop_starts'], result['loop_costs']),
                             (2.75, [], []))
        zero = shader_bytes(*words[:4], (0, 0xf8000200), *words[5:])
        self.assertEqual(model.captured(metadata, zero, b'', entry, 24, False)['estimated_cycles'], 2.75)

        outside = shader_bytes(*words[:4], (base + len(words), 0xf8000200), *words[5:])
        result = model.captured(metadata, outside, b'', entry, gpu_pc, False)
        self.assertIsNone(result['estimated_cycles'])
        self.assertIn('Unmodeled CALL.absolute at instruction 4', result['diagnostics'])
        with self.assertRaisesRegex(ValueError, 'Invalid captured USSE metadata'):
            model.captured(metadata, outside, b'', entry, gpu_pc + 1, False)

    def test_nested_loops_keep_independent_header_paths(self):
        math = (0, 0x08000000)
        repeat_four = TERMINAL_MOVE[0], (TERMINAL_MOVE[1] & ~0x40000) | 0x3000
        nested = shader_bytes(PHASE, math, (5, 0xf9000040), math, repeat_four,
                              (0xffffe, 0xf8000040), math, (0xffffa, 0xf9000040), TERMINAL_MOVE)
        result = primary_analysis(operations(nested))
        self.assertEqual(result['loop_starts'], [1, 3])
        self.assertEqual(result['loop_costs'], [2.5, 5.25])
        self.assertEqual(result['estimated_cycles'], 2.5)

        two_latches = shader_bytes(PHASE, math, (0xfffff, 0xf9000040), math,
                                   (0xffffd, 0xf8000040))
        result = primary_analysis(operations(two_latches))
        self.assertEqual((result['loop_starts'], result['loop_costs']), ([1], [2.5]))
        self.assertIsNone(result['estimated_cycles'])
        self.assertTrue(result['analysis_complete'])

        enclosing_return = shader_bytes(PHASE, math, math, (0xfffff, 0xf9000040),
                                        (0xffffd, 0xf8000040), TERMINAL_MOVE)
        result = primary_analysis(operations(enclosing_return))
        self.assertEqual(result['loop_starts'], [1, 2])
        self.assertEqual(result['loop_costs'], [2.5, 2.5])
        self.assertIsNone(result['estimated_cycles'])

    def test_crossing_loops_and_interior_entries_follow_reachable_block_revisits(self):
        math = (0, 0x08000000)
        crossing = shader_bytes(PHASE, math, math, (0xffffe, 0xf9000040),
                                (0xffffe, 0xf9000040), TERMINAL_MOVE)
        result = primary_analysis(operations(crossing))
        self.assertEqual((result['estimated_cycles'], result['loop_starts'], result['loop_costs']),
                         (3.5, [1, 2], [3.5, 2.5]))
        self.assertEqual(result['diagnostics'], [])
        jump_inside = shader_bytes((2, 0xf9000040), math, math, (0xffffe, 0xf9000040), TERMINAL_MOVE)
        result = primary_analysis(operations(jump_inside))
        self.assertEqual((result['estimated_cycles'], result['loop_starts'], result['loop_costs']),
                         (3.5, [1, 2], [3.25, 2.25]))
        inside_only = shader_bytes((2, 0xf8000040), math, math, (0xffffe, 0xf9000040), TERMINAL_MOVE)
        result = primary_analysis(operations(inside_only))
        self.assertEqual((result['estimated_cycles'], result['loop_starts'], result['loop_costs']),
                         (2.5, [2], [2.25]))

        no_cycle = shader_bytes((3, 0xf9000040), math, (3, 0xf8000040), math,
                                (0xffffd, 0xf9000040), TERMINAL_MOVE)
        result = primary_analysis(operations(no_cycle))
        self.assertEqual((result['estimated_cycles'], result['loop_starts'], result['loop_costs']),
                         (3.75, [], []))
        with patch('shader_analysis.NESTED_PATH_STATES', 1):
            diamond = ((2, 0xf9000040), math)
            many_paths = shader_bytes(*(diamond * 12), *struct.iter_unpack('<II', crossing))
            result = primary_analysis(operations(many_paths))
        self.assertIsNone(result['estimated_cycles'])
        self.assertFalse(result['analysis_complete'])
        self.assertIn('General path traversal exceeded the path search limit', result['diagnostics'])

    def test_standalone_resolves_relative_linked_leaf_calls_and_guards_unknown_targets(self):
        math = (0, 0x08000000)
        lapc = (0, 0xf8000080)
        call = (2, 0xf8000240)
        code = shader_bytes(PHASE, call, TERMINAL_MOVE, math, lapc)
        fixture = shader_model_fixture(code)
        model = NativeShaderModel(True)
        report = analyze_gxp(model, fixture)
        self.assertEqual((report['estimated_cycles'], report['loop_starts'], report['loop_costs']), (3.75, [], []))
        per_instance = fixture[:0x14] + b'\x02' + fixture[0x15:]
        self.assertEqual(analyze_gxp(model, per_instance)['estimated_cycles'], 6.0)
        branched = shader_bytes(PHASE, (2, 0xf9000240), TERMINAL_MOVE, (2, 0xf9000040), math, lapc)
        self.assertEqual(analyze_gxp(model, shader_model_fixture(branched))['estimated_cycles'], 4.25)
        repeated = shader_bytes(PHASE, (3, 0xf8000240), call, TERMINAL_MOVE, math, lapc)
        self.assertEqual(analyze_gxp(model, shader_model_fixture(repeated))['estimated_cycles'], 5.25)
        backward = (0xfffff, 0xf9000040)
        cyclic = shader_bytes(PHASE, call, TERMINAL_MOVE, math, backward, lapc)
        report = analyze_gxp(model, shader_model_fixture(cyclic))
        self.assertEqual((report['estimated_cycles'], report['loop_starts'], report['loop_costs']),
                         (4.25, [3], [1.5]))
        call_only = shader_bytes(PHASE, (3, 0xf8000240), (5, 0xf8000040), math, math, backward,
                                 lapc, TERMINAL_MOVE)
        report = analyze_gxp(model, shader_model_fixture(call_only))
        self.assertEqual((report['estimated_cycles'], report['loop_starts'], report['loop_costs']),
                         (3.0, [4], [1.5]))

        unresolved = shader_bytes(PHASE, (3, 0xf8000200), TERMINAL_MOVE, math, lapc)
        report = analyze_gxp(model, shader_model_fixture(unresolved))
        self.assertIsNone(report['estimated_cycles'])
        self.assertIn('Unmodeled CALL.absolute at instruction 1', report['diagnostics'])
        report = analyze_gxp(model, shader_model_fixture(shader_bytes(PHASE, lapc)))
        self.assertIsNone(report['estimated_cycles'])
        self.assertIn('Unmodeled LAPC at instruction 1', report['diagnostics'])

    def test_standalone_resolves_nested_calls_with_separate_saved_links(self):
        math = (0, 0x08000000)
        lapc = (0, 0xf8000080)
        call = (2, 0xf8000240)
        nested_call = (3, 0xf9000240)
        backward = (0xfffff, 0xf9000040)

        def save(register):
            return register << 21, 0xf8000100

        def restore(register):
            return register << 7, 0xf80000c0

        def with_routines(registers):
            words = [PHASE, call, (0, 0)]
            for register in registers:
                words.extend((save(register), nested_call, restore(register), lapc))
            words.extend((math, backward, lapc))
            words[2] = len(words) - 2, 0xf8000040
            return words + [TERMINAL_MOVE]

        def analyze(words, temporary_registers=24):
            fixture = bytearray(shader_model_fixture(shader_bytes(*words)))
            struct.pack_into('<H', fixture, 0x34, temporary_registers)
            return analyze_gxp(NativeShaderModel(True), fixture)

        for registers, cycles, header in (((23,), 5.5, 7), ((23, 7), 8.0, 11), ((23, 7, 4), 10.5, 15)):
            with self.subTest(registers=registers):
                report = analyze(with_routines(registers))
                self.assertEqual((report['estimated_cycles'], report['loop_starts'], report['loop_costs']),
                                 (cycles, [header], [1.5]))
                self.assertTrue(report['analysis_complete'])

        clobbered = with_routines((23, 23))
        mismatched = with_routines((23, 7))
        mismatched[5] = restore(22)
        predicated = with_routines((23,))
        predicated[3] = 23 << 21, 0xf9000100
        unrestored = with_routines((23,))
        unrestored[7] = 23 << 7, 0xf90000c0
        recursive = with_routines((23,))
        recursive[4] = 0xfffff, 0xf8000240
        for words, temps in ((clobbered, 24), (mismatched, 24), (predicated, 24), (unrestored, 24),
                             (recursive, 24), (with_routines((23,)), 23)):
            report = analyze(words, temps)
            self.assertIsNone(report['estimated_cycles'])
            self.assertFalse(report['analysis_complete'])
            self.assertIn('Unmodeled CALL at instruction 1', report['diagnostics'])

    def test_derivative_warning_uses_terminal_dominance_stored_width_and_self_edge(self):
        ddx = (3 << 12, 0x08000000)
        ddy_test = (12 << 14, 0x48008000)
        math = (0, 0x08000000)
        simple = shader_bytes(ddx, *([math] * 7), TERMINAL_MOVE)
        self.assertEqual(primary_analysis(operations(simple))['conditional_derivative_instructions'], [])

        short = shader_bytes((8, 0xf9000040), ddx, *([math] * 6), TERMINAL_MOVE)
        self.assertEqual(primary_analysis(operations(short))['conditional_derivative_instructions'], [])

        long = shader_bytes((9, 0xf9000040), ddx, ddy_test, *([math] * 6), TERMINAL_MOVE)
        result = primary_analysis(operations(long))
        self.assertEqual(result['conditional_derivative_instructions'], [1, 2])
        compiled = NativeShaderModel().captured([0] * 32, long, b'', 0, 0, True)
        self.assertIn(dict(kind='conditional_derivatives', instructions=[1, 2]), compiled['performance_warnings'])

        short_loop = shader_bytes((4, 0xf9000040), ddx, (0xfffff, 0xf9000040), math, TERMINAL_MOVE)
        self.assertEqual(primary_analysis(operations(short_loop))['conditional_derivative_instructions'], [1])

        unmodeled = shader_bytes((0, 0xf8000000), ddx, TERMINAL_MOVE)
        result = primary_analysis(operations(unmodeled))
        self.assertIsNone(result['conditional_derivative_instructions'])

    def test_derivative_warning_resolves_crossing_and_interior_entry_blocks(self):
        ddx = (3 << 12, 0x08000000)
        math = (0, 0x08000000)
        nop = (0, 0xf8000140)

        def branch(offset):
            return offset & 0xfffff, 0xf9000040

        crossing = (ddx, *([math] * 7), branch(3), math, branch(-10), math, branch(-3), TERMINAL_MOVE)
        optional = primary_analysis(operations(shader_bytes(branch(10), *crossing)))
        self.assertTrue(optional['analysis_complete'])
        self.assertEqual(optional['conditional_derivative_instructions'], [1])
        mandatory = primary_analysis(operations(shader_bytes(nop, *crossing)))
        self.assertEqual(mandatory['conditional_derivative_instructions'], [])

        interior = shader_bytes(branch(3), branch(11), math, ddx, *([math] * 7), branch(-10), TERMINAL_MOVE)
        result = NativeShaderModel().captured([0] * 32, interior, b'', 0, 0, True)
        self.assertIn(dict(kind='conditional_derivatives', instructions=[3]), result['performance_warnings'])

    def test_memory_warning_counts_stored_code_even_when_it_is_unreachable(self):
        load = (0, 0xe8000000)
        math = (0, 0x08000000)
        model = NativeShaderModel(True)

        dead_loads = shader_bytes(PHASE, (12, 0xf8000040), *([load] * 11), TERMINAL_MOVE)
        report = analyze_gxp(model, shader_model_fixture(dead_loads))
        self.assertEqual(report['instruction_statistics']['memory'], 0)
        self.assertEqual(report['performance_warnings'], [dict(kind='memory_operation_ratio', memory=11, alu=1)])

        dead_arithmetic = shader_bytes(PHASE, load, (13, 0xf8000040), *([math] * 12), TERMINAL_MOVE)
        report = analyze_gxp(model, shader_model_fixture(dead_arithmetic))
        self.assertIn('memory_operation_ratio', report['warning_kinds_analyzed'])
        self.assertEqual(report['performance_warnings'], [])

        linked = shader_bytes(PHASE, (3, 0xf8000240), (11, 0xf8000040), TERMINAL_MOVE, *([load] * 8),
                              (0, 0xf8000080), TERMINAL_MOVE)
        report = analyze_gxp(model, shader_model_fixture(linked))
        self.assertEqual(report['performance_warnings'], [dict(kind='memory_operation_ratio', memory=8, alu=2)])

        unowned_target = shader_bytes(PHASE, (0, 0xf8000000), (3 << 12, 0x08000000), *([load] * 10),
                                      TERMINAL_MOVE)
        report = analyze_gxp(model, shader_model_fixture(unowned_target))
        self.assertEqual(report['performance_warnings'], [dict(kind='memory_operation_ratio', memory=10, alu=2)])
        self.assertIsNone(report['conditional_derivative_instructions'])
        self.assertNotIn('conditional_derivatives', report['warning_kinds_analyzed'])

    def test_dependent_texture_counts_follow_block_dominance_and_stored_samples(self):
        sample = (0, 0xe001c484)
        predicated = (0, 0xe101c484)
        nop = (0, 0xf8000140)
        crossing = shader_bytes(PHASE, (2, 0xf9000040), sample, sample, (0xffffe, 0xf9000040),
                                (0xffffe, 0xf9000040), TERMINAL_MOVE)
        report = primary_analysis(operations(crossing))
        self.assertEqual(report['texture_queries'], dict(dependent_conditional=1, dependent_unconditional=1))
        self.assertTrue(report['analysis_complete'])

        interior = shader_bytes((2, 0xf8000040), sample, sample, (0xffffe, 0xf9000040), TERMINAL_MOVE)
        report = primary_analysis(operations(interior))
        self.assertEqual(report['texture_queries'], dict(dependent_conditional=1, dependent_unconditional=1))

        skipped = shader_bytes(PHASE, (2, 0xf8000040), sample, predicated, TERMINAL_MOVE)
        report = primary_analysis(operations(skipped))
        self.assertEqual(report['texture_queries'], dict(dependent_conditional=0, dependent_unconditional=2))
        self.assertEqual(report['instruction_statistics']['texture'], 1)

        linked = shader_bytes(PHASE, (3, 0xf8000240), (4, 0xf8000040), TERMINAL_MOVE,
                              sample, (0, 0xf8000080), TERMINAL_MOVE)
        compiled = NativeShaderModel().captured([0] * 32, linked, b'', 0, 0, True)
        self.assertEqual(compiled['texture_queries'],
                         dict(nondependent=None, dependent_conditional=0, dependent_unconditional=1))

        diamond = ((2, 0xf9000040), nop)
        many_paths = shader_bytes(*(diamond * 12), *struct.iter_unpack('<II', crossing))
        with patch('shader_analysis.NESTED_PATH_STATES', 1):
            limited = primary_analysis(operations(many_paths))
        self.assertIsNone(limited['estimated_cycles'])
        self.assertEqual(limited['texture_queries'], dict(dependent_conditional=1, dependent_unconditional=1))

        unknown = primary_analysis(operations(shader_bytes(PHASE, (0, 0xf8000000), sample, TERMINAL_MOVE)))
        self.assertEqual(unknown['texture_queries'], dict(dependent_conditional=None, dependent_unconditional=None))

    def test_stock_texture_projection_keeps_absolute_targets_separate(self):
        sample = (0, 0xe001c484)
        metadata = [0] * 32
        page_offset = 0x4000
        outside = shader_bytes(PHASE, (0, 0xf8000000), sample, TERMINAL_MOVE)
        mapped = shader_bytes(PHASE, (page_offset // 8 + 3, 0xf9000000), sample, TERMINAL_MOVE)
        lexical = dict(nondependent=0, dependent_conditional=0, dependent_unconditional=1)

        model = NativeShaderModel()
        report = model.captured(metadata, outside, b'', 0, page_offset, True)
        self.assertEqual(report['texture_queries'],
                         dict(nondependent=None, dependent_conditional=None, dependent_unconditional=None))
        self.assertEqual(report['stock_texture_queries'], lexical)

        report = model.captured(metadata, mapped, b'', 0, page_offset, True)
        self.assertEqual(report['texture_queries'],
                         dict(nondependent=None, dependent_conditional=1, dependent_unconditional=0))
        self.assertEqual(report['stock_texture_queries'], lexical)

        for standalone in (False, True):
            report = analyze_gxp(NativeShaderModel(standalone), shader_model_fixture(outside))
            self.assertIsNone(report['texture_queries']['dependent_unconditional'])
            self.assertEqual(report['stock_texture_queries'], lexical)

        register_phase = shader_bytes((0, 0xfa400100), sample, TERMINAL_MOVE)
        report = model.captured(metadata, register_phase, b'', 0, page_offset, True)
        self.assertIsNone(report['texture_queries']['dependent_unconditional'])
        self.assertEqual(report['stock_texture_queries'], lexical)

        for target, conditional in ((4, 1), (5, 0), (-1, 0)):
            branch = (target - 1) & 0xfffff, 0xf9000040
            code = shader_bytes(PHASE, branch, sample, TERMINAL_MOVE)
            report = model.captured(metadata, code, b'', 0, page_offset, True)
            self.assertIsNone(report['texture_queries']['dependent_conditional'])
            self.assertEqual(report['stock_texture_queries'],
                             dict(nondependent=0, dependent_conditional=conditional,
                                  dependent_unconditional=1 - conditional))

    def test_standalone_gxp_entry_is_an_instruction_index(self):
        sample = (0, 0xe001c484)
        branch_to_entry = (0, 0xf9000040)
        code = shader_bytes(branch_to_entry, (3, 0xf8000040), (2, 0xf9000040),
                            sample, TERMINAL_MOVE)
        model = NativeShaderModel(True)
        for entry, conditional in ((1, 0), (2, 1), (3, 0)):
            fixture = bytearray(shader_model_fixture(code))
            struct.pack_into('<I', fixture, 0x4c, len(fixture) - 0x4c)
            fixture.extend(struct.pack('<I', entry))
            struct.pack_into('<I', fixture, 8, len(fixture))
            report = analyze_gxp(model, fixture)
            expected = dict(nondependent=0, dependent_conditional=conditional,
                            dependent_unconditional=1 - conditional)
            self.assertEqual(report['stock_texture_queries'], expected)
            self.assertEqual(report['texture_queries'], expected)

    def test_standalone_entry_checks_the_first_block_and_keeps_stored_statistics(self):
        first = (0, 0xf9000040)
        linear = shader_bytes(PHASE, TERMINAL_MOVE)
        loop = shader_bytes(first, TERMINAL_MOVE)
        model = NativeShaderModel(True)
        cases = (
            (linear, 0, 1, 1),
            (linear, 1, None, None),
            (linear, 2, None, None),
            (loop, 1, 1, 1),
            (loop, 2, 0, 1),
            (loop, 0xffffffff, 0, 1),
            (b'', 8, 0, 0),
        )
        for code, entry, cycles, stored_moves in cases:
            with self.subTest(code=code.hex(), entry=entry):
                fixture = bytearray(shader_model_fixture(code))
                struct.pack_into('<I', fixture, 0x4c, len(fixture) - 0x4c)
                fixture.extend(struct.pack('<I', entry))
                struct.pack_into('<I', fixture, 8, len(fixture))
                if cycles is None:
                    with self.assertRaisesRegex(ValueError, '^fatal internal error$'):
                        analyze_gxp(model, fixture)
                    continue
                report = analyze_gxp(model, fixture, stats=True)
                self.assertEqual(report['stock_path_estimates']['estimated_cycles'], cycles)
                self.assertEqual(report['stock_instruction_statistics']['move'], stored_moves)
                self.assertEqual(report['instruction_statistics']['move'], cycles)
                self.assertIn(f'Number of mov ops: {stored_moves}', report['instruction_statistics_text'])

    def test_razor_stats_keep_stored_counts_separate_from_reachable_counts(self):
        code = shader_bytes(PHASE, (2, 0xf8000040), (0x83000000, 0x38800541), TERMINAL_MOVE)
        model = NativeShaderModel()
        source = analyze_gxp(model, shader_model_fixture(code), stats=True)
        captured = model.captured([0] * 32, code, b'', 0, 0x4000, True)
        describe_shader(captured, None, None, (code, b''), compiled=True, stats=True)
        for report in (source, captured):
            self.assertEqual(report['instruction_statistics']['move'], 1)
            self.assertEqual(report['stock_instruction_statistics']['move'], 2)
            self.assertEqual(report['modeled_instructions'], 1)
            self.assertIn('Number of mov ops: 2', report['instruction_statistics_text'])

    def test_stock_paths_follow_lexical_absolute_branches_and_external_relative_sinks(self):
        math = (0, 0x08000000)
        page_offset = 0x4000
        model = NativeShaderModel()
        metadata = [0] * 32
        loop = (0xfffff, 0xf9000040)
        lexical = dict(estimated_cycles=2.5, loop_count=1, loop_starts=[2], loop_costs=[2.25])
        for target, native_cycles in ((0, None), (page_offset // 8 + 4, 1.25)):
            code = shader_bytes(PHASE, (target, 0xf8000000), math, loop, TERMINAL_MOVE)
            report = model.captured(metadata, code, b'', 0, page_offset, False)
            self.assertEqual(report['estimated_cycles'], native_cycles)
            self.assertEqual(report['stock_path_estimates'], lexical)

        for target in (4, 5, -1):
            branch = (target - 1) & 0xfffff, 0xf8000040
            code = shader_bytes(PHASE, branch, math, TERMINAL_MOVE)
            report = model.captured(metadata, code, b'', 0, page_offset, False)
            self.assertIsNone(report['estimated_cycles'])
            self.assertEqual(report['stock_path_estimates'],
                             dict(estimated_cycles=0.25, loop_count=0, loop_starts=[], loop_costs=[]))

    def test_stock_paths_distinguish_no_terminal_from_unknown_or_bounded_analysis(self):
        model = NativeShaderModel(True)
        branch_to_self = (0, 0xf8000040)
        code = shader_bytes(PHASE, branch_to_self)
        report = analyze_gxp(model, shader_model_fixture(code))
        self.assertIsNone(report['estimated_cycles'])
        self.assertEqual(report['stock_path_estimates'],
                         dict(estimated_cycles=0.0, loop_count=1, loop_starts=[1], loop_costs=[0.25]))

        recursive = shader_bytes(PHASE, (0, 0xf8000240), TERMINAL_MOVE)
        report = analyze_gxp(model, shader_model_fixture(recursive))
        self.assertEqual(report['stock_path_estimates'],
                         dict(estimated_cycles=None, loop_count=None, loop_starts=None, loop_costs=None))

        diamond = ((2, 0xf9000040), (0, 0xf8000140))
        forward = shader_bytes(PHASE, *(diamond * 32), TERMINAL_MOVE)
        with patch('shader_analysis.NESTED_PATH_STATES', 1):
            report = analyze_gxp(model, shader_model_fixture(forward))
        self.assertEqual(report['stock_path_estimates'],
                         dict(estimated_cycles=41.0, loop_count=0, loop_starts=[], loop_costs=[]))

    def test_stock_warnings_use_lexical_flow_and_captured_storage_words(self):
        ddx = (3 << 12, 0x08000000)
        math = (0, 0x08000000)
        code = shader_bytes(PHASE, (0, 0xf8000000), (9, 0xf9000040), ddx,
                            *([math] * 7), TERMINAL_MOVE)
        metadata = [0] * 32
        metadata[14:16] = [300, 513]
        report = NativeShaderModel().captured(metadata, code, b'', 0, 0x4000, True)
        self.assertEqual(report['performance_warnings'], [])
        self.assertIsNone(report['conditional_derivative_instructions'])
        self.assertEqual(report['stock_performance_warnings'], [
            dict(kind='register_spill', bytes=1200),
            dict(kind='dynamic_local_storage', bytes=2052),
            dict(kind='conditional_derivatives', instructions=[3]),
        ])

    def test_stock_vertex_alignment_continues_after_an_even_selector(self):
        fixture = bytearray(shader_model_fixture())
        varyings = len(fixture)
        fixture.extend(bytes(32))
        struct.pack_into('<I', fixture, 8, len(fixture))
        struct.pack_into('<I', fixture, 0x2c, varyings - 0x2c)
        struct.pack_into('<I', fixture, varyings + 20, 2 | (3 << 3) | (1 << 6))
        struct.pack_into('<2I', fixture, 0x50, 0x40000001, 513)
        report = analyze_gxp(NativeShaderModel(True), fixture, text=True)
        self.assertNotIn('vertex_texcoord_alignment', [w['kind'] for w in report['performance_warnings']])
        self.assertEqual(report['stock_performance_warnings'], [
            dict(kind='register_spill', bytes=4),
            dict(kind='dynamic_local_storage', bytes=2052),
            dict(kind='vertex_texcoord_alignment', texcoord=2, preceding_words=3),
        ])
        self.assertIn('0KB target memory', report['stock_performance_warnings_text'])

    def test_i32mad_src0_half_selection_is_independent_of_its_short_predicate(self):
        for predicate, high in enumerate((0xa9200840, 0xaa000000, 0xac000000, 0xae000000)):
            op, = operations(shader_bytes((0x00604104, high)))
            self.assertEqual(op.predicate, predicate)
            self.assertEqual(op.name, 'I32MAD')
        code = shader_bytes((0x00604104, 0xa9240840), TERMINAL_MOVE)
        self.assertEqual(primary_analysis(operations(code))['estimated_cycles'], 1.0)

    def test_i16mad_short_predicates_and_repeats_use_the_decoded_fields(self):
        for predicate, high in enumerate((0xa1000800, 0xa2000900, 0xa4000900, 0xa6000900)):
            operation, = operations(shader_bytes((0x00604104, high)))
            self.assertEqual(operation.name, 'I16MAD')
            self.assertEqual(operation.predicate, predicate)
        for count in (1, 2, 4):
            code = shader_bytes(PHASE, (0x00604104, 0xa0000800 | ((count - 1) << 12)), TERMINAL_MOVE)
            instructions = operations(code)
            self.assertEqual(instructions[1].repeat, count)
            for parallel in (True, False):
                self.assertEqual(primary_analysis(instructions, parallel=parallel)['estimated_cycles'], count + 1.0)

    def test_standalone_discard_phase_keeps_main_phase_texture_and_issue_counts(self):
        code = shader_bytes((0, 0xfa440100), (0, 0xf9300406), (0, 0xf8040140), PHASE,
                            (0, 0xe001c484), TERMINAL_MOVE)
        result = primary_analysis(operations(code))
        self.assertEqual(result['estimated_cycles'], 4.0)
        self.assertEqual(result['instruction_statistics'],
                         dict(alu=2, memory=1, texture=1, float=0, integer=0, pack=0, move=1, nop=1))
        self.assertEqual(result['texture_queries'], dict(dependent_conditional=0, dependent_unconditional=1))

    def test_operand_listing_keeps_expanded_repeats_at_their_own_stored_instruction(self):
        move = TERMINAL_MOVE[0], TERMINAL_MOVE[1] | 0x1000
        primary, secondary = shader_bytes(PHASE, move), shader_bytes(move)
        m = f'{move[1]:08x}{move[0]:08x}'
        phase = f'{PHASE[1]:08x}{PHASE[0]:08x}'
        secondary_lines = f'{m}: VMOV.f32 sa0.x sa2.x\n{m}: VMOV.f32 sa1.x sa3.x\n'
        primary_lines = f'{m}: VMOV.f32 o0.x pa2.x\n{m}: VMOV.f32 o1.x pa3.x\n'
        report = operands_at_offsets(secondary_lines + f'{phase}: PHAS\n' + primary_lines, primary, secondary)
        self.assertEqual(report[0, 1], ['VMOV.f32 o0.x pa2.x', 'VMOV.f32 o1.x pa3.x'])
        self.assertEqual(report[1, 0], ['VMOV.f32 sa0.x sa2.x', 'VMOV.f32 sa1.x sa3.x'])
        ambiguous = operands_at_offsets(secondary_lines + primary_lines + f'{phase}: PHAS\n', primary, secondary)
        self.assertEqual(ambiguous, {(0, 0): ['PHAS']})

    def test_operand_listing_groups_repeated_color_and_alpha_output(self):
        sop = 0, 0x90000000
        code = shader_bytes(sop, sop)
        color = '9000000000000000: SOP2M:MUL\n'
        alpha = '9000000000000000: SOP2M:ADD\n'
        decoded = operands_at_offsets((color + alpha) * 2, code, b'')
        self.assertEqual(decoded, {(0, 0): ['SOP2M:MUL', 'SOP2M:ADD'],
                                   (0, 1): ['SOP2M:MUL', 'SOP2M:ADD']})
        mixed = operands_at_offsets(color + alpha + color + '9000000000000000: Other\n', code, b'')
        self.assertFalse(mixed)

    def test_equal_load_words_are_recovered_only_from_exact_phase_listings(self):
        load = 0xa0000000, 0xe9833084
        primary = shader_bytes((6, 0xfa440000), load)
        secondary = shader_bytes(load)
        image = captured_analysis_image(shader_model_fixture(), primary, secondary)
        primary_text = 'fa44000000000006: PHAS\ne9833084a0000000: LDR pa0.x (pa0.x + 0)\n'
        secondary_text = 'e9833084a0000000: LDR sa0.x (sa0.x + 0)\n'
        with patch('shader_disassembly.run_decoder') as run:
            for stable in (True, False):
                mode_counts = []

                def listing(_exe, _file, data):
                    counts = struct.unpack_from('<I', data, 0x3c)[0], struct.unpack_from('<I', data, 0x44)[0]
                    mode_counts.append(counts)
                    if counts == (2, 1):
                        text = secondary_text + primary_text
                    elif counts == (0, 1):
                        text = secondary_text
                    else:
                        text = primary_text if stable else primary_text.replace('pa0', 'pa1')
                    return subprocess.CompletedProcess([], 0, text, '')

                run.side_effect = listing
                matched, report = decode_operands('gxp_disasm', image, primary, secondary)
                self.assertEqual(mode_counts, [(2, 1), (0, 1), (2, 0)])
                if stable:
                    self.assertEqual(matched[0, 1], ['LDR pa0.x (pa0.x + 0)'])
                    self.assertEqual(matched[1, 0], ['LDR sa0.x (sa0.x + 0)'])
                    self.assertEqual(report['recovered_from_phase_listing'], 2)
                else:
                    self.assertEqual(matched, {
                        (0, 0): ['PHAS'],
                        (0, 1): ['p0 lda32.fetch4 pa0, [pa0, 0x0]'],
                        (1, 0): ['p0 lda32.fetch4 sa0, [sa0, 0x0]'],
                    })
                    self.assertNotIn('recovered_from_phase_listing', report)
                    self.assertEqual(report['native_operands'], 2)

    def test_wdf_and_immediate_emitvertex_operands_are_available_without_helper(self):
        raw = shader_bytes((0, 0xf9200000), (0, 0xf9200801), (0xa0200000, 0xfb275000),
                           (0, 0xfb204000))
        matched, report = decode_operands(None, None, raw, b'')
        self.assertEqual(matched, {(0, 0): ['WDF drc0'], (0, 1): ['WDF drc1 nosched'],
                                   (0, 2): ['EMITVERTEX incp=0, #0 freep']})
        self.assertEqual((report['matched'], report['native_operands'], report['with_unresolved_operands']),
                         (3, 3, 0))

    def test_native_nop_listing_keeps_the_stored_words(self):
        primary = shader_bytes((0, 0xf8000940), (0, 0xf8040140), (4, 0xf8000140))
        secondary = shader_bytes((3, 0xf8840940), (0, 0xf9000140))
        matched, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(matched, {(0, 0): ['nop'], (0, 1): ['nop'], (0, 2): ['nop'],
                                   (1, 0): ['nop'], (1, 1): ['nop']})

    def test_native_kill_listing_uses_short_predicate(self):
        code = shader_bytes(*((0xf0002448, 0xf9300006 | predicate << 9) for predicate in range(4)),
                            (0xf0002448, 0xf9700006), (0xf0002448, 0xf9b00406))
        matched, _ = decode_operands(None, None, code, b'')
        self.assertEqual(matched, {(0, 0): ['kill'], (0, 1): ['!p0 kill'],
                                   (0, 2): ['!p1 kill'], (0, 3): ['p0 kill'],
                                   (0, 4): ['kill'], (0, 5): ['!p1 kill']})

    def test_native_absolute_branch_displays_its_page_word(self):
        code = shader_bytes((0x12345, 0xf8800800), (0x20, 0xff000000),
                            (0x20, 0xf8000200), (0x100020, 0xf8000000), (0x20, 0xf8080000))
        matched, _ = decode_operands(None, None, code, b'')
        self.assertEqual(matched, {(0, 0): ['ba 0x12345'], (0, 1): ['Pn ba 0x20'],
                                   (0, 2): ['ba.savelink 0x20'], (0, 3): ['ba 0x20']})

    def test_link_transfers_count_as_alu_without_proving_link_state(self):
        code = shader_bytes(PHASE, (5 << 21, 0xf9000102),
                            ((3 << 30) | (5 << 7), 0xfa0000c0), TERMINAL_MOVE)
        save, restore = operations(code)[1:3]
        self.assertEqual((save.predicate, restore.predicate), (1, 2))
        self.assertIsNone(save.link_temp)
        self.assertIsNone(restore.link_temp)
        report = analyze_gxp(NativeShaderModel(True), shader_model_fixture(code))
        self.assertEqual(report['stock_instruction_statistics']['alu'], 3)
        self.assertEqual(report['stock_instruction_statistics']['move'], 1)
        self.assertEqual(report['stock_path_estimates']['estimated_cycles'], 3)

    def test_load_destination_resolution_checks_phase_width_and_address_mode(self):
        load = 0xa0000000, 0xe9833084
        packed = load[0], load[1] | 0x10
        preincrement = load[0], load[1] | 0x400
        p = 'p0 LDR pa0.? (pa0.x + 0 + 0) [16 bytes]'
        s = 'p0 LDR sa0.? (sa0.x + 0 + 0) [16 bytes]'
        matched = {(0, 0): [p], (0, 1): [s], (0, 2): [p],
                   (0, 3): [p.replace('16 bytes', '12 bytes')], (0, 4): [p], (1, 0): [s]}
        primary, secondary = shader_bytes(load, load, packed, load, preincrement), shader_bytes(load)
        self.assertEqual(resolve_ldr_destinations(matched, primary, secondary), 2)
        self.assertEqual(matched[0, 0], [p.replace('pa0.?', 'pa0..pa3')])
        self.assertEqual(matched[1, 0], [s.replace('sa0.?', 'sa0..sa3')])
        self.assertTrue(all('.?' in matched[0, index][0] for index in (1, 2, 3, 4)))

    def test_blend_registers_and_replace_lod_operands_complete_helper_listing(self):
        blend = (0x90000000, 0x9084f8d9)
        sample_2d, sample_3d = (0xe0000001, 0xe0808684), (0xc0000000, 0xe0808a84)
        code = shader_bytes(blend, sample_2d, sample_3d)
        listing = ('9084f8d990000000: SOP2M:FADD\n9084f8d990000000: SOP2M:FADD\n'
                   'e0808684e0000001: SMP2d.f16.f32 pa0.x pa0.xy sa0 INVALID65535.?\n'
                   'e0808a84c0000000: SMP3d.f16.f32 pa0.x pa0.xyz sa0 INVALID65535.?\n')
        with patch('shader_disassembly.run_decoder', return_value=subprocess.CompletedProcess([], 0, listing, '')):
            matched, report = decode_operands('gxp_disasm', shader_model_fixture(), code, b'')
        self.assertEqual(matched[0, 0],
                         ['add.fx8 o0.xyzw, pa0.www * pa0.xyzw, (1.0 - pa0.www) * o0.xyzw'])
        self.assertEqual(matched[0, 1], ['tex2DReplace.f16 pa0, pa0.xy, sa0, pa2'])
        self.assertEqual(matched[0, 2], ['texCubeReplace.f16 pa0, pa0.xyz, sa0, r0'])
        self.assertEqual((report['matched'], report['native_operands'], report['with_unresolved_operands']), (3, 3, 0))

    def test_extended_blend_resolves_natively_while_reserved_factor_stays_unresolved(self):
        code = shader_bytes((0x90000000, 0x9086f8d9), (0x90000000, 0x9084f919), (0xe0000001, 0xe0808784))
        sample = 'SMP2d.f16.f32 pa0.x pa0.xy sa0 INVALID65535.?'
        listing = (f'9086f8d990000000: SOP2M:FADD\n9086f8d990000000: SOP2M:FADD\n'
                   f'9084f91990000000: SOP2M:FADD\n9084f91990000000: SOP2M:FADD\n'
                   f'e0808784e0000001: {sample}\n')
        with patch('shader_disassembly.run_decoder', return_value=subprocess.CompletedProcess([], 0, listing, '')):
            matched, report = decode_operands('gxp_disasm', shader_model_fixture(), code, b'')
        self.assertEqual(matched, {
            (0, 0): ['add.fx8 o0.xyzw, 0x0 * 0x0, (1.0 - 0x0) * o0.xyzw'],
            (0, 1): ['SOP2M:FADD', 'SOP2M:FADD'],
            (0, 2): ['tex2DGrad.f16 pa0, pa0.xy, sa0, pa2'],
        })
        self.assertEqual(report['with_unresolved_operands'], 1)

    def test_relative_branches_and_format_control_use_only_confirmed_fields(self):
        raw = shader_bytes((1, 0xfd000040), (0x101, 0xfd140000), (9, 0xf9000040), (2, 0xfd100000))
        matched, report = decode_operands(None, None, raw, b'')
        self.assertEqual(matched, {(0, 0): ['BR !p0, +1'], (0, 1): ['SETFC #1, #1 nosched']})
        self.assertEqual((report['matched'], report['native_operands']), (2, 2))

    def test_immediate_blend_complement_is_not_a_predicate_or_fallthrough(self):
        code = shader_bytes((0xe0000880, 0x91851002), TERMINAL_MOVE)
        decoded = operations(code)
        self.assertTrue(decoded[0].terminal)
        self.assertEqual(decoded[0].predicate, 0)
        self.assertEqual(primary_analysis(decoded)['estimated_cycles'], 1.0)
        matched, _ = decode_operands(None, None, code, b'')
        self.assertEqual(matched[0, 0], ['add.fx8 pa0.x, sa17.x, 0'])

    def test_bias_and_secondary_sample_registers_and_global_compare(self):
        bias = (0xf040c701, 0xe000c984)
        replace = (0x800000fc, 0xe080c684)
        compare = (0x7006a815, 0x488a0181)
        # Undefined special register index (63) stays out of native decoding and
        # falls back to global_test_operand; clearing bit 6 leaves INVALID intact.
        unresolved_global = (compare[0] & ~(0x7f << 7)) | (0x7f << 7), compare[1]
        other_compare = compare[0] & ~(0x40 << 7), compare[1]
        primary = shader_bytes(bias, compare, unresolved_global, other_compare)
        secondary = shader_bytes(replace)
        listing = ('e080c684800000fc: SMP2d.f32.f32 sa0.x sa0.xy sa2 INVALID65535.?\n'
                   'e000c984f040c701: SMP3d.f32.f32 pa2.x pa6.xyz sa28 INVALID65535.?\n'
                   '488a01817006a815: CMP.equal.u16 p0 INVALID16.x sa21.x\n'
                   f'{unresolved_global[1]:08x}{unresolved_global[0]:08x}: CMP.equal.u16 p0 INVALID63.x sa21.x\n'
                   f'{other_compare[1]:08x}{other_compare[0]:08x}: CMP.equal.u16 p0 INVALID16.x sa21.x\n')
        with patch('shader_disassembly.run_decoder', return_value=subprocess.CompletedProcess([], 0, listing, '')):
            matched, report = decode_operands('gxp_disasm', shader_model_fixture(), primary, secondary)
        self.assertEqual(matched[0, 0], ['texCubeBias.f32 pa2, pa6.xyz, sa28, sa2'])
        self.assertEqual(matched[1, 0], ['tex2DReplace.f32 sa0, sa0.xy, sa2, i0'])
        self.assertEqual(matched[0, 1], ['cmp.eq.u16 p0, backFaceControl.x, sa21.x'])
        self.assertEqual(matched[0, 2], ['CMP.equal.u16 p0 global63.x sa21.x'])
        self.assertEqual(matched[0, 3], ['CMP.equal.u16 p0 INVALID16.x sa21.x'])
        self.assertEqual(report['resolved_global_test_operands'], 1)
        self.assertEqual(report['with_unresolved_operands'], 1)

    def test_capture_presentation_uses_exact_stored_stream_identity(self):
        blob = shader_model_fixture()
        code = blob[0x94:]
        prefix = shader_bytes((0, 0xf8000940))
        image = captured_analysis_image(blob, prefix + code, b'')
        self.assertEqual(blob[0x94:], code)
        info = inspect_gxp(image)
        item = info['code']['primary']
        self.assertEqual(image[item['offset']:item['offset'] + item['bytes']], prefix + code)
        debug = read_sdb(b'<sdb><allFiles><file fileID="3" userSpecifiedFileName="probe.cg">'
                         b'<fileSource>probe source</fileSource></file></allFiles>'
                         b'<debuglocations><debugloc progid="0" instrid="1" location="3:1:1"/>'
                         b'</debuglocations></sdb>')
        self.assertEqual(align_captured_sources(debug, (code, b''), (prefix + code, b'')),
                         {(0, 2): 'probe.cg:1 probe source'})
        self.assertEqual(align_captured_sources(debug, (code, b''), (code[8:], b'')),
                         {(0, 0): 'probe.cg:1 probe source'})
        unaligned_copy = (b'\x01' + code).ljust(24, b'\xff')
        self.assertEqual(align_captured_sources(debug, (code, b''), (unaligned_copy + code, b'')),
                         {(0, 4): 'probe.cg:1 probe source'})
        self.assertFalse(align_captured_sources(debug, (code, b''), (code + code, b'')))
        self.assertFalse(align_captured_sources(debug, (code + code, b''), (code, b'')))
        self.assertFalse(align_captured_sources(debug, (code, b''), (code[8:-1], b'')))
        self.assertFalse(align_captured_sources(debug, (code, b''), (code[:-1] + b'\0', b'')))

    def test_stock_source_labels_skip_hidden_controls_before_translating_capture_ranges(self):
        words = (PHASE, (0x83000000, 0x38800541), (0, 0xf9200000), (0xa0200000, 0xfb275000))
        code = shader_bytes(*words)
        blob = shader_model_fixture(code)
        debug = read_sdb(b'<sdb><allFiles><file fileID="3" userSpecifiedFileName="probe.cg">'
                         b'<fileSource><![CDATA[source line]]></fileSource></file></allFiles>'
                         b'<debuglocations><debugloc progid="0" instrid="0" location="3:1:1"/>'
                         b'<debugloc progid="0" instrid="1" location="3:1:1"/>'
                         b'<debugloc progid="0" instrid="2" location="3:1:1"/>'
                         b'<debugloc progid="0" instrid="3" location="3:1:1"/></debuglocations></sdb>',
                         source_schema=True)
        standalone = analyze_gxp(NativeShaderModel(True), blob, debug=debug, listing=True)
        portable = analyze_gxp(NativeShaderModel(), blob, debug=debug, listing=True)
        self.assertEqual(portable['operand_coverage']['source_annotations'], 4)
        self.assertEqual(standalone['operand_coverage']['source_annotations'], 1)
        for low, high in words:
            self.assertIn(f'{high:08x}{low:08x}', standalone['disassembly'])
        self.assertRegex(standalone['disassembly'], r'1: 3880054183000000 .* // probe.cg:1 source line')

        report = dict(portable)
        prefix = shader_bytes((0, 0xf8000140))
        describe_shader(report, blob, inspect_gxp(blob), (prefix + code, b''),
                        listing=True, debug=debug, compiled=True)
        self.assertEqual(report['operand_coverage']['source_annotations'], 1)
        self.assertRegex(report['disassembly'], r'2: 3880054183000000 .* // probe.cg:1 source line')
        self.assertEqual(align_captured_sources(debug, (code, b''), (code + code, b''), stock_listing=True), {})

    def test_shader_warning_fields_follow_register_spill_and_texcoord_layout(self):
        blob = bytearray(shader_model_fixture())
        varyings = len(blob)
        blob.extend(bytes(32))
        struct.pack_into('<I', blob, 8, len(blob))
        struct.pack_into('<I', blob, 0x2c, varyings - 0x2c)
        struct.pack_into('<2I', blob, 0x50, 300, 4)
        struct.pack_into('<I', blob, varyings + 20, 3 | (1 << 3))
        report = analyze_gxp(NativeShaderModel(), blob, text=True)
        self.assertEqual(report['performance_warnings'],
                         [dict(kind='register_spill', bytes=1200), dict(kind='dynamic_local_storage', bytes=16),
                          dict(kind='vertex_texcoord_alignment', texcoord=1, preceding_words=3)])
        summary = report['performance_warnings_text'].splitlines()
        self.assertEqual(summary[0], 'High level analysis:')
        self.assertIn('1KB target memory', summary[1])
        self.assertIn('0KB target memory', summary[2])
        self.assertIn('three coefficient TEXCOORD', summary[3])
        japanese = analyze_gxp(NativeShaderModel(), blob, text=True, language='jp')['performance_warnings_text']
        self.assertIn('1KBのターゲットメモリ', japanese)
        self.assertIn('0KBのターゲットメモリ', japanese)
        struct.pack_into('<I', blob, varyings + 20, 1 | (3 << 3))
        self.assertEqual(len(analyze_gxp(NativeShaderModel(), blob)['performance_warnings']), 2)

    def test_shader_symbols_resolve_resident_parameters_and_separate_iterator_and_sampler_registers(self):
        blob = bytearray(shader_model_fixture())
        struct.pack_into('<I', blob, 0x14, 1)

        def table(field, count, rows):
            struct.pack_into('<2I', blob, field, count, len(blob) - field - 4)
            blob.extend(rows)

        table(0x90, 3, struct.pack('<12H', 14, 0, 40, 4, 16, 0, 10, 4, 19, 0, 50, 16))
        table(0x70, 1, struct.pack('<2I', 3, 0x3f800000))
        table(0x78, 1, struct.pack('<HHi', 0, 3, -4))
        parameter = struct.Struct('<i4B2I')
        table(0x24, 2, parameter.pack(32, 1, 0xe1, 0, 0, 1, 2) + parameter.pack(25, 1, 0xe1, 0, 0, 1, 5) +
              b'resident\0buffered\0')
        varying = len(blob)
        blob.extend(bytes(32))
        struct.pack_into('<I', blob, 0x2c, varying - 0x2c)
        struct.pack_into('<H', blob, varying + 12, 1)
        struct.pack_into('<I', blob, varying + 16, 16)
        blob.extend(struct.pack('<4I', (3 << 22) | (2 << 12) | 1, 3, (2 << 6) | (3 << 4), 0))
        struct.pack_into('<I', blob, 8, len(blob))

        report = analyze_gxp(NativeShaderModel(), blob, symbols=True)['bindings']
        resident, buffered = report['parameters']
        self.assertEqual(resident['name'], 'resident')
        self.assertEqual(resident['register'], dict(bank='sa', index=42))
        self.assertEqual(buffered['name'], 'buffered')
        self.assertIsNone(buffered['register'])
        self.assertEqual(report['literals'][0]['register'], dict(bank='sa', index=13))
        self.assertEqual(report['uniform_buffer_bases'][0],
                         dict(buffer=0, byte_offset=-4, register=dict(bank='sa', index=53)))
        iterator, = report['iterators']
        self.assertEqual((iterator['semantic'], iterator['register'], iterator['words']),
                         ('TEXCOORD2', dict(bank='pa', index=0), 4))
        sampler, = report['nondependent_sampler_results']
        self.assertEqual((sampler['unit'], sampler['register'], sampler['words']),
                         (3, dict(bank='pa', index=4), 3))


if __name__ == '__main__':
    unittest.main()
