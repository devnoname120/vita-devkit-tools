from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shader_disassembly import decode_operands


def words(*encoded):
    return b''.join(struct.pack('<Q', int(word, 16)) for word in encoded)


class ShaderRepeatStateTests(unittest.TestCase):
    def test_smlsi_recovers_known_repeats_after_a_discard_phase(self):
        stream = words('fa44010000000000', 'f804014000000000', 'fa44070000000000',
                       'fa100000ff010001', '3800250202080180',
                       'fa100000ff000101', 'a8c23080b11f00bb',
                       'fa10000001000100', 'e8a53404e2069d80')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 4], [
            'mov.f32 pa4.-y, r12.-x', 'mov.f32 pa2.-y, r12.-x', 'mov.f32 pa0.-y, r12.-x',
        ])
        self.assertEqual(matched[0, 6], [
            'mad.u32 r8.x, i0.lo16, 0x1.lo16, sa59.x',
            'mad.u32 r7.x, i0.lo16, 0x1.lo16, sa60.x',
            'mad.u32 r6.x, i0.lo16, 0x1.lo16, sa61.x',
            'mad.u32 r5.x, i0.lo16, 0x1.lo16, sa62.x',
        ])
        self.assertEqual(matched[0, 8], [
            'ldl32 r16, [sa26, sa59]', 'ldl32 r17, [sa26, sa60]',
            'ldl32 r18, [sa26, sa61]', 'ldl32 r19, [sa26, sa62]',
        ])

    def test_worklist_repeat_state_propagates_across_branch_joins_and_stops_at_unknown_controls(self):
        prefix = words('fa44010000000000', 'f804014000000000', 'fa44070000000000')
        joined = prefix + words('f900004000000002', 'fa100000ff010001', '3800250202080180')
        matched, _ = decode_operands(None, None, joined, b'')
        self.assertEqual(matched[0, 5], [
            'mov.f32 pa4.-y, r12.-x', 'mov.f32 pa2.-y, r12.-x', 'mov.f32 pa0.-y, r12.-x',
        ])
        unknown = prefix + words('fa100000ff010001', 'fd10000000000200', '3800250202080180')
        matched, _ = decode_operands(None, None, unknown, b'')
        self.assertNotIn((0, 5), matched)

    def test_stock_worklist_propagates_moe_across_backedges_calls_rets_kills_and_skipinv(self):
        vmov2 = '3800150001000140'
        smlsi0 = 'fa10000000000000'
        smlsi2 = 'fa10000002020202'
        end = '3884054183000000'
        # Back-edge overwrites loop header (slot 2) to stride 2 while already-visited
        # exit successor (slot 6) retains the initial stride 0 from header's first visit.
        loop = words('fa44070000000000', smlsi0, vmov2, 'f900004000000003',
                     smlsi2, 'f8000040000ffffd', vmov2, end)
        matched, _ = decode_operands(None, None, loop, b'')
        self.assertEqual(matched[0, 2], ['mov.f32 r0.x, r10.x', 'mov.f32 r4.x, r14.x'])
        self.assertEqual(matched[0, 6], ['mov.f32 r0.x, r10.x', 'mov.f32 r0.x, r10.x'])

        # CALL propagates to its fallthrough (slot 3) while an unreached callee (slot 5)
        # starts with default stride 1.
        called = words('fa44070000000000', smlsi0, 'f800024000000003', vmov2,
                       'f800004000000003', vmov2, 'f800008000000000', end)
        matched, _ = decode_operands(None, None, called, b'')
        self.assertEqual(matched[0, 3], ['mov.f32 r0.x, r10.x', 'mov.f32 r0.x, r10.x'])
        self.assertEqual(matched[0, 5], ['mov.f32 r0.x, r10.x', 'mov.f32 r2.x, r12.x'])

        # Predicated RET does not add a fallthrough edge; fallthrough resets to default stride 1.
        pred_ret = words('fa44070000000000', smlsi0, 'f900008000000000', vmov2, end)
        matched, _ = decode_operands(None, None, pred_ret, b'')
        self.assertEqual(matched[0, 3], ['mov.f32 r0.x, r10.x', 'mov.f32 r2.x, r12.x'])

        # KILL (with or without END) and SkipInv+NoSched conditional branch propagate MOE state.
        for kill_word in ('f930000600000000', 'f934000600000000'):
            matched, _ = decode_operands(None, None, words('fa44070000000000', smlsi0, kill_word, vmov2, end), b'')
            self.assertEqual(matched[0, 3], ['mov.f32 r0.x, r10.x', 'mov.f32 r0.x, r10.x'])
        skip_join = words('fa44070000000000', smlsi0, 'f980084000000002', smlsi2, vmov2, end)
        matched, _ = decode_operands(None, None, skip_join, b'')
        self.assertEqual(matched[0, 4], ['mov.f32 r0.x, r10.x', 'mov.f32 r4.x, r14.x'])

        # SETFC back-edge overwrites the loop header's packed format state.
        sop2m65 = '9000100008200000'
        setfc_loop = words('fa44070000000000', 'fd10000000000100', sop2m65,
                           'fd10000000000000', 'f9000040000ffffe', end)
        matched, _ = decode_operands(None, None, setfc_loop, b'')
        self.assertEqual(matched[0, 2], ['add.fx8 r65.x, 0, 0'])

        # Selector-rescued named special register (35 + 1 -> edgeMask0) resolves natively.
        rescued = words('fa44070000000000', 'fa10000855010101', 'e002d60040a1f18d', end)
        matched, _ = decode_operands(None, None, rescued, b'')
        self.assertEqual(matched[0, 2], ['tex2DReplace.f32 r6, r15.xy, edgeMask0, r27'] * 2)

    def test_worklist_repeat_state_reaches_all_repeating_opcode_families(self):
        prefix = ('fa44070000000000', 'fa10000000000000', 'f900004000000002', 'fa10000001020304')
        end = '3884054183000000'
        cases = (
            ('vmad',    '18a3938042111104', 'mad.f32 r20.xyz, {128, 256, 512}, i0.xyz, i1.xyz'),
            ('vdp',     '188397005151a204', 'dot.f32 r10.-y, {128, 256, 512}, i1.xyz'),
            ('vcomp',   '3080120801400f03', 'rsq.f32 r22.xy, r66.-y'),
            ('vpck',    '4000100400a00380', 'mov.u8 r6.x, r10.x'),
            ('vtst',    '48809180000c038b', 'and.eqzero.u32 p1, r10.x, r15.x'),
            ('vbw_0a',  '5000100000a0038b', 'and.u32 r6.x, r10.x, r15.x'),
            ('vbw_0b',  '5800100000a0038b', 'xor.u32 r6.x, r10.x, r15.x'),
            ('vbw_0c',  '6000100000a0038b', 'shl.u32 r6.x, r10.x, r15.x'),
            ('vbw_0d',  '6800100000a0038b', 'shr.u32 r6.x, r10.x, r15.x'),
            ('rlp',     '7000100000a0838b', 'rlp.u32 r6.x, r10.x, p6'),
            ('vtstmsk', '7880918000ac038b', 'and.eqzero.u32 r6.x, r10.x, r15.x'),
            ('sop2',    '8000116800a5038b', 'sub.fx8 r6.xyz, min(r10.www,1.0 - r15.www) * r10.xyz, min(r10.www,1.0 - r15.www) * r15.xyz'),
            ('i8mad',   '9800100000a1c58d', 'mad.u8 r6.xyzw, r14.xyzw, r17.xyzw, r9.xyzw'),
            ('i16mad',  'a000100000604104', 'mad.u16 r4.xy, r3.xy, r5, r8.xy'),
            ('i8mad2',  'c800100000a1c58d', 'mad.u8 r6.xyzw, r14.xyzw, r17.xyzw, r9.xyzw'),
            ('i32mad2', 'd000120000a1c58d', 'mad.i32.s0 r6.x, r9.x, r14.x, r17.x'),
            ('smp',     'e000d60000a1c58d', 'tex2DReplace.f32 r6, r15.xy, r23, r27'),
        )
        for name, raw, expected_second in cases:
            with self.subTest(family=name):
                matched, _ = decode_operands(None, None, words(*prefix, raw, end), b'')
                rows = matched[0, 4]
                second = rows[2] if name == 'sop2' else rows[1]
                self.assertEqual(second, expected_second)


class ShaderRelativeCallOperandsTests(unittest.TestCase):
    def test_relative_branch_labels_cover_known_inline_phase_and_hidden_smlsi_entry(self):
        stream = words('fa44210000000000', 'f9300406f0002448', 'f804014000000000', 'fa44070000000000',
                       'fd80004000000002', 'f800014000000000', 'fa10000001000100', 'f800014000000000')
        native, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(native[0, 4], ['!p0 br #4'])
        output = 'fd80004000000002: BR !p0, +2\n'
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            assisted, _ = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(assisted[0, 4], ['!p0 br #4'])

    def test_inline_phase_leaves_uncertain_branch_entries_raw(self):
        prefix = words('fa44210000000000', 'f9300406f0002448', 'f804014000000000', 'fa44070000000000')
        for tail in (
            ('fd80004000000002', 'f800004000000002', 'fa10000001000100', 'f800014000000000'),
            ('fd80004000000002', 'f800014000000000', 'f920000000000000', 'f800014000000000'),
        ):
            with self.subTest(tail=tail):
                native, _ = decode_operands(None, None, prefix + words(*tail), b'')
                self.assertNotIn((0, 4), native)

    def test_relative_branch_uses_display_ordinals_in_each_direction(self):
        for modifier in (0, 0x800, 0x800000, 0x800800):
            with self.subTest(modifier=hex(modifier)):
                forward = f'{0xf900004000000003 | modifier << 32:016x}'
                backward = f'{0xf8000040000ffffd | modifier << 32:016x}'
                stream = words('fa44070000000000', forward, 'c800306000a1c58d',
                               'f920000000000000', 'f800014000000000', backward)
                expected = {(0, 1): ['p0 br #5'], (0, 5): ['br #1']}
                native, _ = decode_operands(None, None, stream, b'')
                self.assertEqual({key: native[key] for key in expected}, expected)
                output = f'{forward}: BR p0, +3\n{backward}: BR -3\n'
                with patch('shader_disassembly.run_decoder',
                           return_value=SimpleNamespace(returncode=0, stdout=output)):
                    assisted, _ = decode_operands('gxp_disasm', b'gxp', stream, b'')
                self.assertEqual({key: assisted[key] for key in expected}, expected)

    def test_relative_branch_self_target_uses_self_ordinal_with_modifiers_and_predicates(self):
        for high, expected in (
            (0xf8000040, 'br #0'),
            (0xf9000040, 'p0 br #0'),
            (0xfd000040, '!p0 br #0'),
            (0xf8800840, 'br #0'),
            (0xf9800840, 'p0 br #0'),
        ):
            raw = f'{high:08x}00000000'
            with self.subTest(raw=raw):
                stream = words('fa44070000000000', raw, '3884054183000000')
                matched, _ = decode_operands(None, None, stream, b'')
                self.assertEqual(matched[0, 1], [expected])
                output = f'{raw}: BR +0\n'
                with patch('shader_disassembly.run_decoder',
                           return_value=SimpleNamespace(returncode=0, stdout=output)):
                    assisted, _ = decode_operands('gxp_disasm', b'gxp', stream, b'')
                self.assertEqual(assisted[0, 1], [expected])

    def test_relative_branch_keeps_raw_displacement_for_hidden_targets_and_unknown_ordinals(self):
        hidden = words('f800004000000001', 'f920000000000000', 'f800014000000000')
        unknown = words('fa44020000000000', 'f800004000000001', 'f800014000000000')
        for stream, index in ((hidden, 0), (unknown, 1)):
            with self.subTest(stream=stream):
                native, _ = decode_operands(None, None, stream, b'')
                self.assertEqual(native[0, index], ['BR +1'])

        modified = words('f880084000000001', 'f920000000000000', 'f800014000000000')
        native, _ = decode_operands(None, None, modified, b'')
        self.assertNotIn((0, 0), native)
        output = 'f880084000000001: BR +1\n'
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            assisted, _ = decode_operands('gxp_disasm', b'gxp', modified, b'')
        self.assertEqual(assisted[0, 0], ['BR +1'])

    def test_relative_call_label_counts_expanded_issues_and_skips_hidden_controls(self):
        stream = words('fa44070000000000', 'f9000a4000000004', 'f820000000000000',
                       'fa10000009070503', 'c800306000a1c58d', 'f800008000000000')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1], ['p0 call #5'])
        self.assertEqual(matched[0, 5], ['ret'])

    def test_relative_calls_use_each_stage_ordinals_for_hidden_and_backward_targets(self):
        primary = words('fa44070000000000', 'f800024000000001', 'f920000000000000', 'f800008000000000')
        secondary = words('f800004000000002', 'f800008000000000', 'f8000240000fffff')
        matched, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(matched[0, 1], ['call #1'])
        self.assertEqual(matched[1, 2], ['call #1'])

    def test_relative_calls_preserve_unqualified_targets_phases_and_helper_rows(self):
        for stream, index in (
            (words('f800024000000003', 'f800008000000000'), 0),
            (words('fa44070000000000', 'f8000240000fffff', 'f800008000000000'), 1),
            (words('f800024000000001', 'f800008000000000', 'fa44070000000000'), 0),
            (words('f800024000000001', 'f800008000000000', 'f800000000000000'), 0),
            (words('f800024000000000', 'f800008000000000'), 0),
        ):
            with self.subTest(stream=stream):
                matched, _ = decode_operands(None, None, stream, b'')
                self.assertNotIn((0, index), matched)

        output = 'f800024000000001: BR savelink 1\n'
        stream = words('f800024000000001', 'f800008000000000')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            matched, _ = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(matched[0, 0], ['BR savelink 1'])


class ShaderLinkOperandsTests(unittest.TestCase):
    def test_absolute_link_save_and_return_use_stock_operands(self):
        stream = words('f800020000012345', 'ff800a00000fffff', 'f800008000001000', 'fa80088000000000')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['ba.savelink 0x12345'],
            (0, 1): ['Pn ba.savelink 0xfffff'],
            (0, 2): ['ret'],
            (0, 3): ['p1 ret'],
        })
        self.assertEqual(report['native_operands'], 4)
        self.assertNotIn('reason', report)

    def test_link_register_transfers_use_direction_and_the_ordinary_register_banks(self):
        stream = words('f800010002e00000', 'f80000c000000b80', 'f808010308400000',
                       'f80208c040002800', 'f80000c000003f80')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['mov r23, lnk0'])
        self.assertEqual(matched[0, 1], ['mov lnk0, r23'])
        self.assertEqual(matched[0, 2], ['mov pa[index2 + 2], lnk0'])
        self.assertEqual(matched[1, 2], ['mov sa[index2 + 2], lnk0'])
        self.assertEqual(matched[0, 3], ['mov lnk0, backFaceControl'])
        self.assertEqual(matched[1, 4], ['mov lnk0, i3'])

    def test_link_control_preserves_raw_words_and_existing_helper_rows(self):
        # Upper low-word bits on BA are ignored; bit 19 (EXCEPTION) and malformed forms stay raw.
        stream = words('f800020000100003', 'f808020000000001', 'f810008000000000',
                       'f800010002e00001', 'f80000c000200b80', 'f80801010fe00000')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {(0, 0): ['ba.savelink 0x3']})
        self.assertIn('reason', report)

        output = 'f800010002e00000: MOV r23 lnk0\nf80000c000000b80: MOV lnk0 r23\n'
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            matched, _ = decode_operands('gxp_disasm', b'gxp', words('f800010002e00000', 'f80000c000000b80'), b'')
        self.assertEqual(matched, {(0, 0): ['MOV r23 lnk0'], (0, 1): ['MOV lnk0 r23']})


class ShaderFragmentControlOperandsTests(unittest.TestCase):
    def test_discard_keeps_stock_predicate_polarity_across_unused_bits(self):
        stream = words('f9300006f000070e', 'f9300206f000070e', 'f9300406f0002448',
                       'f9b00606f000070e', 'f9300c06f000070e')
        expected = {
            (0, 0): ['kill'],
            (0, 1): ['!p0 kill'],
            (0, 2): ['!p1 kill'],
            (0, 3): ['p0 kill'],
            (0, 4): ['!p1 kill'],
        }
        native, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(native, expected)
        legacy = ('f9300006f000070e: KILL\nf9300206f000070e: KILL p0\n'
                  'f9300406f0002448: KILL p1\nf9b00606f000070e: KILL p0\n'
                  'f9300c06f000070e: KILL p1 nosched\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=legacy)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(assisted, expected)
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (5, 0))

    def test_pcoeff_and_ptoff_have_argument_free_stock_rows(self):
        stream = words('f830000000a1c58d', 'f8f779ff50a1ffff', 'f8f4f83800a1c58d')
        matched, report = decode_operands(None, None, stream, stream)
        self.assertEqual(matched, {(phase, index): [name] for phase in range(2)
                                   for index, name in enumerate(('pcoeff', 'pcoeff', 'ptoff'))})
        self.assertEqual(report['native_operands'], 6)
        self.assertNotIn('reason', report)

    def test_depthf_prints_source_zero_and_its_short_predicate(self):
        stream = words('fa10000009070503', 'fbf47e3c00b1458d', 'fb38020000a1c58d',
                       'fb38040400a1c58d', 'fb30060000bfc58d')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 1], ['!p0 depthf pa69'])
        self.assertEqual(matched[1, 1], ['!p0 depthf sa69'])
        self.assertEqual(matched[0, 2], ['p0 depthf o7'])
        self.assertEqual(matched[0, 3], ['p1 depthf sa7'])
        self.assertEqual(matched[0, 4], ['!p0 depthf i3'])

    def test_depthf_helper_keeps_only_the_stock_displayed_source(self):
        stream = words('fb300000f0000204', 'fbf47e3c00b1458d', 'fb30000000a1c58d')
        resolved = 'DEPTHF r7.x nosched skipinv'
        text = ('fb300000f0000204: DEPTHF r0.x sa4.x sa4.x\n'
                'fbf47e3c00b1458d: !p0 DEPTHF pa69.x r11.x r13.x\n'
                f'fb30000000a1c58d: {resolved}\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=text)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(assisted, {(0, 0): ['depthf r0'], (0, 1): ['!p0 depthf pa69'], (0, 2): [resolved]})
        self.assertEqual(report['native_operands'], 2)

    def test_fragment_control_leaves_reserved_selectors_raw_and_preserves_helper_text(self):
        stream = words('fa30000000a1c58d', 'fc30000000a1c58d')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {})
        self.assertIn('reason', report)

        output = 'f830000000a1c58d: PCOEFF\nfb30000000a1c58d: DEPTHF r7\n'
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            matched, _ = decode_operands('gxp_disasm', b'gxp', words('f830000000a1c58d', 'fb30000000a1c58d'), b'')
        self.assertEqual(matched, {(0, 0): ['PCOEFF'], (0, 1): ['DEPTHF r7']})


class ShaderLoadImmediateOperandsTests(unittest.TestCase):
    def test_limm_keeps_unsigned_width_and_indexed_destination_with_helper(self):
        primary = words('fce7fd6208bcba98', 'fc2a0e030a800001', 'fc2800010fe00001')
        secondary = words('fca0000209600004', 'fca000000f801000')
        expected = {
            (0, 0): ['!p1 mov.u32 pa69.x, 0xfedcba98'],
            (0, 1): ['Pn mov.u32 pa[index2 + 20].x, 0x80000001'],
            (1, 0): ['mov.u32 sa75.x, 0x4'],
            (1, 1): ['mov.u32 i0.x, 0x1000'],
        }
        native, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(native, expected)
        unresolved = 'MOV INVALID63.x #0x1'
        text = ('fce7fd6208bcba98: !p1 MOV pa69.x #0xFEDCBA98\n'
                'fc2a0e030a800001: Pn MOV pa[idx2 * 2 + 20].x #0x80000001\n'
                f'fc2800010fe00001: {unresolved}\n'
                'fca0000209600004: MOV sa75.x #0x4\n'
                'fca000000f801000: MOV i0.x #0x1000\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=text)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', primary, secondary)
        self.assertEqual(assisted, {**expected, (0, 2): [unresolved]})
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (4, 1))

    def test_limm_combines_the_literal_fields_and_uses_the_encoded_predicate(self):
        stream = words('fce7fd6208bcba98', 'fc2a0e030a800001', 'fc2bf1f20a9fffff')
        matched, report = decode_operands(None, None, stream, stream)
        self.assertEqual(matched, {
            (0, 0): ['!p1 mov.u32 pa69.x, 0xfedcba98'],
            (0, 1): ['Pn mov.u32 pa[index2 + 20].x, 0x80000001'],
            (0, 2): ['mov.u32 index84, 0xffffffff'],
            (1, 0): ['!p1 mov.u32 sa69.x, 0xfedcba98'],
            (1, 1): ['Pn mov.u32 sa[index2 + 20].x, 0x80000001'],
            (1, 2): ['mov.u32 index84, 0xffffffff'],
        })
        self.assertEqual(report['native_operands'], 6)
        self.assertNotIn('reason', report)

    def test_limm_registers_are_independent_of_earlier_format_and_repeat_controls(self):
        stream = words('fc2bf1c10a000001', 'fc2000000fa00000', 'fd10000000000000',
                       'fa10000009070503', 'fc2222d208abcdef')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['mov.u32 backFaceControl.x, 0xff800001'])
        self.assertEqual(matched[0, 1], ['mov.u32 i1.x, 0x0'])
        self.assertEqual(matched[0, 4], ['p0 mov.u32 pa69.x, 0x89abcdef'])
        self.assertEqual(matched[1, 4], ['p0 mov.u32 sa69.x, 0x89abcdef'])

    def test_limm_keeps_undefined_special_destinations_raw_and_preserves_helper_text(self):
        matched, report = decode_operands(None, None, words('fc2800010fe00001'), b'')
        self.assertEqual(matched, {})
        self.assertIn('reason', report)

        output = 'fc2000000fa00000: LIMM i1, #0\n'
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            matched, _ = decode_operands('gxp_disasm', b'gxp', words('fc2000000fa00000'), b'')
        self.assertEqual(matched, {(0, 0): ['LIMM i1, #0']})


class ShaderSop3OperandsTests(unittest.TestCase):
    def test_sop3_formats_source_zero_and_both_result_rows(self):
        stream = words('8800112800a1c58d', '8800118000a1c58d', '8b00c04800a1c58d')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 0], [
            'add.fx8 r5.xyz, r7.xyz * r11.xyz, r7.www * r13.xyz',
            '+add.fx8 r5.---w, r7.---w * r11.---w, r7.---w * r13.---w',
        ])
        self.assertEqual(matched[0, 1], ['mul.fx8 r5.xyz, r11.xyz, r13.xyz', '+add.fx8 r5.---w, r7.---w * r11.---w, 0'])
        self.assertEqual(matched[0, 2], [
            'p0 add.fx8 r5.xyz, (1.0 - min(r11.www,1.0 - r13.www)) * r11.xyz, '
            '(1.0 - min(r11.www,1.0 - r13.www)) * r13.xyz',
            'p0 +add.fx8 r5.---w, r11.---w, (1.0 - min(r11.---w,1.0 - r13.---w)) * r13.---w',
        ])
        self.assertEqual(report['native_operands'], 3)
        self.assertNotIn('reason', report)

    def test_sop3_uses_special_and_indexed_banks_and_independent_phase_names(self):
        stream = words('8c1b113768b1e5cd')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], [
            'p1 sub.fx8 pa[index2 + 5].xyz, pa7.xyz * g11.xyz, 0xd * 0xd',
            'p1 +add.fx8 pa[index2 + 5].---w, pa7.---w * g11.---w, 0xd * 0xd',
        ])
        self.assertEqual(matched[1, 0], [
            'p1 sub.fx8 sa[index2 + 5].xyz, sa7.xyz * g11.xyz, 0xd * 0xd',
            'p1 +add.fx8 sa[index2 + 5].---w, sa7.---w * g11.---w, 0xd * 0xd',
        ])

    def test_sop3_alpha_factor_bits_do_not_repeat_and_setfc_changes_format(self):
        stream = words('fa10000009070503', '8910631808b1e5cd', 'fd10000000000000', '8910631808b1e5cd')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1], [
            'sub.fx10 r5.xyz, (1.0 - r7.xyz) * r11.xyz, r11.www * r13.xyz',
            '+sub.fx10 r5.---w, (1.0 - r11.---w) * r11.---w, r11.---w * r13.---w',
        ])
        self.assertEqual(matched[0, 3], [
            'sub.fx8 r69.xyz, (1.0 - r71.xyz) * r75.xyz, r75.www * r77.xyz',
            '+sub.fx8 r69.---w, (1.0 - r75.---w) * r75.---w, r75.---w * r77.---w',
        ])

    def test_sop3_leaves_alternate_formatter_branches_raw_and_uses_worklist_setfc(self):
        stream = words('8820112800a1c58d', '8820152800a1c58d', '8800192800a1c58d', '8800152800a1c58d',
                       'f900004000000002', 'fd10000000000000', '8910631808b1e5cd')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertTrue(all((0, offset) not in matched for offset in (0, 1, 2, 3)))
        self.assertEqual(matched[0, 6], [
            'sub.fx8 r69.xyz, (1.0 - r71.xyz) * r75.xyz, r75.www * r77.xyz',
            '+sub.fx8 r69.---w, (1.0 - r75.---w) * r75.---w, r75.---w * r77.---w',
        ])
        self.assertIn('reason', report)

        output = '8800112800a1c58d: SOP3:FADD\n8800112800a1c58d: SOP3:FADD\n'
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            matched, _ = decode_operands('gxp_disasm', b'gxp', words('8800112800a1c58d'), b'')
        self.assertEqual(matched, {(0, 0): ['SOP3:FADD', 'SOP3:FADD']})


class ShaderSop2OperandsTests(unittest.TestCase):
    def test_sop2_helper_placeholders_keep_stock_color_and_alpha_terms(self):
        stream = words('869082ddd0000000', 'fa18000000000000', '8000116800a5038b')
        retained = [
            '!p0 add.fx8 o0.xyz, sa0.www * sa0.xyz, (1.0 - sa0.www) * o0.xyz',
            '!p0 +add.fx8 o0.---w, sa0.---w * sa0.---w, (1.0 - sa0.---w) * o0.---w',
        ]
        text = ('869082ddd0000000: SOP2:FADD\n869082ddd0000000: SOP2:FADD\n'
                '8000116800a5038b: SOP2:FSUB\n8000116800a5038b: SOP2:FSUB\n')
        native, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(native, {(0, 0): retained})
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=text)):
            assisted, _ = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(assisted, {(0, 0): retained, (0, 2): ['SOP2:FSUB', 'SOP2:FSUB']})

    def test_sop2_uses_separate_color_and_alpha_operations(self):
        stream = words('8000000000a0038b', '8000016800bb038b', '8000008000a0038b', '81308fb400a0038b')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 0], ['add.fx8 r5.xyz, 0, 0', '+add.fx8 r5.---w, 0, 0'])
        self.assertEqual(matched[0, 1], [
            'min.fx8 r5.xyz, (1.0 - r7.xyz), r11.xyz', '+max.fx8 r5.---w, r7.---w, r11.---w',
        ])
        self.assertEqual(matched[0, 2], ['mul.fx8 r5.xyz, r7.xyz, r11.xyz', '+add.fx8 r5.---w, 0, 0'])
        self.assertEqual(matched[0, 3], [
            'add.fx8 r5.xyz, (1.0 - r11.xyz) * r7.xyz, (1.0 - ) * r11.xyz -0.5',
            '+add.fx8 r5.---w, (1.0 - r11.---w) * r7.---w, (1.0 - ) * r11.---w -0.5',
        ])
        self.assertEqual(report['native_operands'], 4)
        self.assertNotIn('reason', report)

    def test_sop2_repeat_uses_destination_and_both_source_moe_slots(self):
        stream = words('fa10000009070503', '8000116800a5038b')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1], [
            'sub.fx8 r5.xyz, min(r7.www,1.0 - r11.www) * r7.xyz, min(r7.www,1.0 - r11.www) * r11.xyz',
            '+sub.fx8 r5.---w, 0, 0',
            'sub.fx8 r14.xyz, min(r12.www,1.0 - r14.www) * r12.xyz, min(r12.www,1.0 - r14.www) * r14.xyz',
            '+sub.fx8 r14.---w, 0, 0',
        ])

    def test_sop2_renders_indexed_and_special_banks_and_tracks_setfc(self):
        stream = words('801b045369a0284f', '823006e208a023cb', 'fd10000000000000', '823006e208a023cb')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0][0],
                         'add.fx8 pa[index2 + 13].xyz, backFaceControl.xyz * backFaceControl.xyz, 0xf * 0xf')
        self.assertEqual(matched[1, 0][0],
                         'add.fx8 sa[index2 + 13].xyz, backFaceControl.xyz * backFaceControl.xyz, 0xf * 0xf')
        self.assertEqual(matched[0, 1][0], 'p0 add.fx10 pa5.xyz, r7.www * r7.xyz, r11.www * r11.xyz')
        self.assertEqual(matched[0, 3][0], 'p0 add.fx8 pa69.xyz, r71.www * r71.xyz, r75.www * r75.xyz')

    def test_sop2_preserves_reserved_inputs_and_existing_helper_rows(self):
        stream = words('800001c000a0038b', '8000003800a0038b', 'fa18000000000000', '8000116800a5038b')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {})
        self.assertIn('reason', report)

        output = '8000000000a0038b: SOP2 r5 r7 r11\n'
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            matched, _ = decode_operands('gxp_disasm', b'gxp', words('8000000000a0038b'), b'')
        self.assertEqual(matched, {(0, 0): ['SOP2 r5 r7 r11']})


class ShaderByteMadOperandsTests(unittest.TestCase):
    def test_matching_color_and_alpha_terms_use_one_packed_row(self):
        stream = words('9800000400a1c58d', '9a000c4808b1e5cd')
        matched, report = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['mad.u8 r5.xyzw, r11.xyzw, r13.xyzw, pa7.xyzw'])
        self.assertEqual(matched[1, 0], ['mad.u8 r5.xyzw, r11.xyzw, r13.xyzw, sa7.xyzw'])
        self.assertEqual(matched[0, 1], ['p0 mad.sat.fx10 r5.xyzw, r11.xyzw, r13.xyzw, (1.0 - -r7.xyzw)'])
        self.assertEqual(report['native_operands'], 4)
        self.assertNotIn('reason', report)

    def test_color_and_alpha_rows_expand_together_with_independent_slot_offsets(self):
        stream = words('fa10000009070503', 'c800106000a1c58d', 'c80018000fdf7e7f')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1], [
            'mad.u8 r5.xyz, r11.www, r13.xyz, r7.xyz',
            '+mad.u8 r5.---w, r11.---w, r13.---w, (1.0 - r7.---w)',
            'mad.u8 r14.xyz, r16.www, r16.xyz, r14.xyz',
            '+mad.u8 r14.---w, r16.---w, r16.---w, (1.0 - r14.---w)',
        ])
        inner = 'mad.sat.u8 i2.xyzw, i0.xyzw, i3.xyzw, i1.xyzw'
        self.assertEqual(matched[0, 2], [inner, inner])

    def test_setfc_controls_whether_the_high_register_bit_selects_fx10(self):
        stream = words('9800000008b1e5cd', 'fd10000000000000', '9800000008b1e5cd')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 0], ['mad.fx10 r5.xyzw, r11.xyzw, r13.xyzw, r7.xyzw'])
        self.assertEqual(matched[0, 2], ['mad.u8 r69.xyzw, r75.xyzw, r77.xyzw, r71.xyzw'])

    def test_unresolved_packed_format_register_alias_and_repeat_preserve_the_word(self):
        stream = words('f900004000000002', 'fd10000000000000', '9800000008b1e5cd',
                       '980800010fe1c58d', 'fa18000000000000', 'c800106000a1c58d')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 2], ['mad.u8 r69.xyzw, r75.xyzw, r77.xyzw, r71.xyzw'])
        self.assertNotIn((0, 3), matched)
        self.assertNotIn((0, 5), matched)
        self.assertIn('reason', report)


class ShaderDualOperandsTests(unittest.TestCase):
    def test_retained_pairs_render_internal_routes_swizzles_and_shared_sources(self):
        stream = words('20c094020014208e', '20025502102800fe', '2814603cafad1882', '2894103ee0fc1106')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['add.f32 pa0.x, -r14.x, i2.x', '+mov.f32 i0.x, i0.x'],
            (0, 1): ['mov.f32 pa2.xy, i2.zz', '+dot.f32 i1.x, i0.xyz, i0.xyz'],
            (0, 2): ['rsq.f32 i2.x, i2.x', '+mul.f32 i1.xyzw, pa4.xyzw, i1.xyz1'],
            (0, 3): ['dot.f32 i2.-y, sa12.xyzw, i1.xyz1', '+rcp.f32 pa7.x, i0.x'],
        })
        self.assertEqual(report['native_operands'], 4)
        self.assertNotIn('reason', report)

    def test_pair_predicate_precision_and_indexed_destinations_follow_stock(self):
        stream = words('22e094020014208e', '20845403001804fc', '2084510340080784', '28b4103ee0fc1106')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['!p0 add.f16 pa0.xy, -r14.x, i2.x', '!p0 +mov.f32 i0.x, i0.x'])
        self.assertEqual(matched[1, 0], ['!p0 add.f16 sa0.xy, -r14.x, i2.x', '!p0 +mov.f32 i0.x, i0.x'])
        self.assertEqual(matched[0, 1], ['mov.f32 r[index1 * 2 + 0].xy, i0.xy', '+rsq.f32 i0.x, i1.x'])
        self.assertEqual(matched[0, 2], ['mov.f32 i0.xyz, o8.xyz', '+dot.f32 r[index1 * 2 + 0].x, i1.xyz, i1.xyz'])
        self.assertEqual(matched[0, 3], ['dot.f16 i2.-y, sa12.xyzw, i1.xyz1', '+rcp.f16 pa7.xy, i0.x'])

    def test_bad_pair_selectors_and_routes_keep_original_words(self):
        stream = words('2040600000000000', '2080000000000000', '20c094020017208e')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {})
        self.assertIn('reason', report)

    def test_vdual_retains_both_operations_precision_and_complex_lane_with_the_helper(self):
        raw = ('2081680e102808fd', '28c45802a0140380', '40810d7e2019bc00')
        stream = words(*raw)
        ordinary = 'VPCKF16F32 pa0.xyzw i0.xyzw [noscale]'
        listing = '\n'.join((
            f'{raw[0]}: FRSQ i1.x i1.y + FMUL pa1.x i2.x i0.w',
            f'{raw[1]}: VMOV i2.xyzw pa0.xyzw + FLOG pa0.x i0.x',
            f'{raw[2]}: {ordinary}',
        ))
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=listing)):
            matched, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        expected = {
            (0, 0): ['rsq.f32 i1.x, i1.-y', '+mul.f32 pa1.x, i2.x, i0.w'],
            (0, 1): ['mov.f32 i2.xyzw, pa0.xyzw', '+log.f32 pa0.x, i0.x'],
        }
        self.assertEqual(matched, {**expected, (0, 2): [ordinary]})
        native, _ = decode_operands(None, None, stream, b'')
        self.assertEqual({key: native[key] for key in expected}, expected)
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (2, 0))

class ShaderBitwiseOperandsTests(unittest.TestCase):
    def test_partial_width_bitwise_keeps_both_lanes_with_optional_helper(self):
        stream = words('60c100042fc03e81', '60c90006a0200001', '60890006a0200081', '50810009e0400600')
        expected = {
            (0, 0): ['shl.u16 i2.xy, i1.xy, 0x1'],
            (0, 1): ['shl.u16 index1, pa0.xy, 0x1'],
            (0, 2): ['shl.u16 index1, pa1.xy, 0x1'],
            (0, 3): ['or.u32 o2.x, sa12.x, 0x0'],
        }
        native, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(native, expected)

        ordinary = 'OR32 o2.x sa12.x 0x0'
        output = ('60c100042fc03e81: SHL16 i2.x i1.x 0x1\n'
                  '60c90006a0200001: SHL16 idx1.x pa0.x 0x1\n'
                  '60890006a0200081: SHL16 idx1.x pa1.x 0x1\n'
                  f'50810009e0400600: {ordinary}\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(assisted, {**expected, (0, 3): [ordinary]})
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (3, 0))

    def test_full_width_bitwise_indexes_keep_stock_scale_and_destination_with_optional_helper(self):
        stream = words('50c300082f803780', '500800030460038b', '5001000030a003a3',
                       '50c9000a20203f00', '50810009e0400600', '50c9000a20400600')
        expected = {
            (0, 0): ['or.u32 i0.x, sa[index1 + 15].x, 0x0'],
            (0, 1): ['and.u32 o[index2 + 3].x, r7.x, r11.x'],
            (0, 2): ['and.u32 r5.x, r7.x, o[index2 + 3].x'],
            (0, 3): ['or.u32 index1, i2.x, 0x0'],
            (0, 4): ['or.u32 o2.x, sa12.x, 0x0'],
            (0, 5): ['or.u32 index2, r12.x, 0x0'],
        }
        native, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(native, expected)

        output = ('50c300082f803780: OR i0.x sa[idx1 * 2 + 15].x 0x0\n'
                  '500800030460038b: AND o[idx2 * 2 + 3].x r7.x r11.x\n'
                  '5001000030a003a3: AND r5.x r7.x o[idx2 * 2 + 3].x\n'
                  '50c9000a20203f00: OR idx1.x i2.x 0x0\n'
                  '50810009e0400600: OR o2.x sa12.x 0x0\n'
                  '50c9000a20400600: OR idx2.x r12.x 0x0\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(assisted, {**expected, (0, 4): ['OR o2.x sa12.x 0x0']})
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (5, 0))

    def test_bitwise_special_bank_operands_override_helper_placeholders(self):
        stream = words('50c3000a60800200', '504300086fa00200', '508800090a00038b',
                       '5081000810a003d0', '50810009e0400600')
        expected = {
            (0, 0): ['or.u32 pa4.x, 1073741824, 0x0'],
            (0, 1): ['or.u32 i1.x, 1073741824, 0x0'],
            (0, 2): ['or.u32 backFaceControl.x, r7.x, r11.x'],
            (0, 3): ['or.u32 r5.x, r7.x, backFaceControl.x'],
        }
        ordinary = 'OR o2.x sa12.x 0x0'
        output = ('50c3000a60800200: OR pa4.x c4.x 0x0\n'
                  '504300086fa00200: OR i1.x c4.x 0x0\n'
                  '508800090a00038b: OR INVALID16.x r7.x r11.x\n'
                  '5081000810a003d0: OR r5.x r7.x INVALID16.x\n'
                  f'50810009e0400600: {ordinary}\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(assisted, {**expected, (0, 4): [ordinary]})
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (4, 0))

    def test_retained_bitwise_instructions_resolve_index_and_internal_banks(self):
        stream = words('50810009e0400600', '60c90006a0200001', '50c300082f803780', '50c10030afbfc1ff')
        matched, report = decode_operands(None, None, stream, stream)
        self.assertEqual(matched, {
            (0, 0): ['or.u32 o2.x, sa12.x, 0x0'],
            (0, 1): ['shl.u16 index1, pa0.xy, 0x1'],
            (0, 2): ['or.u32 i0.x, sa[index1 + 15].x, 0x0'],
            (0, 3): ['and.u32 i1.x, pa3.x, 0xffff'],
            (1, 0): ['or.u32 o2.x, sa12.x, 0x0'],
            (1, 1): ['shl.u16 index1, sa0.xy, 0x1'],
            (1, 2): ['or.u32 i0.x, sa[index1 + 15].x, 0x0'],
            (1, 3): ['and.u32 i1.x, sa3.x, 0xffff'],
        })
        self.assertEqual(report['native_operands'], 8)
        self.assertNotIn('reason', report)

    def test_rotated_immediates_and_inversion_follow_stock_spelling(self):
        stream = words('50010a5020b84380', '6001043c20bc439a', '6801080c10a003d5')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['and.u32 r5.x, r7.x, ~0xe10000'],
            (0, 1): ['rol.u16 r5.xy, r7.xy, 0xf89a0000'],
            (0, 2): ['asr.u16 r5.xy, r7.xy, ~taskId.xy'],
        })

    def test_bitwise_repeats_apply_moe_only_to_register_operands(self):
        stream = words('fa10000009070503', '500117c020a00383', '5800100000a0038b')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1], [
            'and.u32 r5.x, r7.x, 0x80000001', 'and.u32 r14.x, r12.x, 0x80000001',
        ])
        self.assertEqual(matched[0, 2], ['xor.u32 r5.x, r7.x, r11.x', 'xor.u32 r14.x, r12.x, r14.x'])

    def test_bitwise_repeat_state_survives_setfc_and_phase_transition(self):
        stream = words('fa44010000000000', 'fa10000009070503', 'fd10000000000000', '500117c020a00383',
                       'f9300406f0002448', 'f804014000000000', 'fa44070000000000', '500117c020a00383')
        expected = ['and.u32 r5.x, r7.x, 0x80000001', 'and.u32 r14.x, r12.x, 0x80000001']
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 3], expected)
        self.assertEqual(matched[0, 7], expected)
        reenter_discard = stream + words('f8000040000ffffb')
        matched, _ = decode_operands(None, None, reenter_discard, b'')
        self.assertEqual(matched[0, 3], expected)

    def test_reserved_bitwise_selector_unknown_alias_and_ambiguous_repeats_remain_raw(self):
        stream = words('5800000800a0038b', '5001000010a003ff', 'fa18000000000000', '500117c020a00383')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {})
        self.assertIn('reason', report)


class ShaderRlpOperandsTests(unittest.TestCase):
    def test_rlp_reads_the_predicate_source_independently_of_bitwise_immediate_fields(self):
        stream = words('7000000000a0838b', '77000fc800a1038b', '7000200000bfc38b')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['rlp.u32 r5.x, r7.x, p2'],
            (0, 1): ['Pn rlp.u32 r5.x, r7.x, p4'],
            (0, 2): ['rlp.u32 r5.x, r7.x, p127', 'rlp.u32 r6.x, r8.x, p128', 'rlp.u32 r7.x, r9.x, p129'],
        })
        self.assertEqual(report['native_operands'], 3)
        self.assertNotIn('reason', report)

    def test_rlp_partial_form_applies_independent_moe_slots_in_each_phase(self):
        stream = words('fa10000009070503', '70001006c0a0c38b')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 1], ['rlp.u16 pa5.xy, sa7.xy, p3', 'rlp.u16 pa14.xy, sa12.xy, p6'])
        self.assertEqual(matched[1, 1], ['rlp.u16 sa5.xy, sa7.xy, p3', 'rlp.u16 sa14.xy, sa12.xy, p6'])

    def test_rlp_keeps_undefined_registers_and_unknown_repeat_state_raw(self):
        stream = words('7002000040a03f8b', 'fa18000000000000', '70001006c0a0c38b')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {})
        self.assertIn('reason', report)

class ShaderMemoryOperandsTests(unittest.TestCase):
    def test_immediate_absolute_offsets_keep_the_encoded_value(self):
        primary = words('e8873084a11d3800', 'f02200008001c28d', 'e9833084a0000000', 'e8853004611d0000')
        secondary = words('e8833084a0d42000')
        zero_offset_span = 'p0 LDR pa0..pa3 (pa0.x + 0 + 0) [16 bytes]'
        register_offset = 'LDR r8..r11 (sa116.x + o0.x + 0) [16 bytes]'
        text = ('e8873084a11d3800: LDR pa8..pa11 (sa116.x + 448 + 0) [16 bytes]\n'
                'f02200008001c28d: STR r13.x (r7.x + 20 + 0) [4 bytes]\n'
                'e9833084a0000000: p0 LDR pa0.? (pa0.x + 0 + 0) [16 bytes]\n'
                f'e8853004611d0000: {register_offset}\n'
                'e8833084a0d42000: LDR sa6..sa9 (sa80.x + 256 + 0) [16 bytes]\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=text)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', primary, secondary)
        self.assertEqual(assisted, {
            (0, 0): ['lda32.fetch4 pa8, [sa116, 0x70]'],
            (0, 1): ['sta32 [r7, 0x5], r13'],
            (0, 2): [zero_offset_span],
            (0, 3): [register_offset],
            (1, 0): ['lda32.fetch4 sa6, [sa80, 0x40]'],
        })
        self.assertEqual((report['native_operands'], report['resolved_ldr_destination_spans']), (3, 1))

    def test_helper_load_and_store_keep_local_addressing_mode(self):
        stream = words('f0a4040400068401', 'e800040000a1c58d', 'f700052800a1c58d', 'e9833084a0000000')
        expected = {
            (0, 0): ['stl32 [sa26, r8], r1'],
            (0, 1): ['ldl32.fetch1 r5, [r7, r11]'],
            (0, 2): ['Pn stl8.fetch1 [r7, --r11], r13'],
            (0, 3): ['p0 lda32.fetch4 pa0, [pa0, 0x0]'],
        }
        native, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(native, expected)

        generic = ('f0a4040400068401: STR r1.x (sa26.x + r8.x + 0) [4 bytes]\n'
                   'e800040000a1c58d: LDR r5.x (r7.x + r11.x + 0) [4 bytes]\n'
                   'f700052800a1c58d: pn STR r13.x (r7.x + r11.x + 0) [1 bytes]\n'
                   'e9833084a0000000: p0 LDR pa0.? (pa0.x + 0 + 0) [16 bytes]\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=generic)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(assisted, {**expected, (0, 3): ['p0 LDR pa0..pa3 (pa0.x + 0 + 0) [16 bytes]']})
        self.assertEqual((report['native_operands'], report['resolved_ldr_destination_spans']), (3, 1))

    def test_retained_loads_keep_fetch_width_predicate_and_phase_banks(self):
        stream = words('e9833084a0000000', 'e8853004611d0000', 'e883b004a0000000')
        matched, report = decode_operands(None, None, stream, stream)
        self.assertEqual(matched, {
            (0, 0): ['p0 lda32.fetch4 pa0, [pa0, 0x0]'],
            (0, 1): ['lda32.fetch4 r8, [sa116, o0]'],
            (0, 2): ['lda32.fetch12 r0, [pa0, 0x0]'],
            (1, 0): ['p0 lda32.fetch4 sa0, [sa0, 0x0]'],
            (1, 1): ['lda32.fetch4 r8, [sa116, o0]'],
            (1, 2): ['lda32.fetch12 r0, [sa0, 0x0]'],
        })
        self.assertEqual(report['native_operands'], 6)
        self.assertNotIn('reason', report)

    def test_load_store_address_forms_render_updates_and_extended_banks(self):
        stream = words('e800001000a1c58d', 'e800080000a1c58d', 'f700052800a1c58d',
                       'f0030a3820a1e8bb', 'e802010040a1e80d')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['lda16.fetch1 r5, [r7, r11]'])
        self.assertEqual(matched[0, 1], ['ldt32.fetch1 r5, [r7, r11]'])
        self.assertEqual(matched[0, 2], ['Pn stl8.fetch1 [r7, --r11], r13'])
        self.assertEqual(matched[0, 3], ['stt64.fetch1 [r7, pa[index1 + 17]--], 0x3b'])
        self.assertEqual(matched[1, 3], ['stt64.fetch1 [r7, sa[index1 + 17]--], 0x3b'])
        self.assertEqual(matched[0, 4], ['lda32.fetch1 r5, [r7, ++backFaceControl]'])

    def test_load_and_store_repeat_use_operand_specific_moe_slots(self):
        stream = words('fa10000009070503', 'e820200000a1c58d', 'f020200000a1c58d')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1], [
            'lda32 r5, [r7, r11]', 'lda32 r14, [r14, r16]', 'lda32 r23, [r21, r21]',
        ])
        self.assertEqual(matched[0, 2], [
            'sta32 [r7, r11], r13', 'sta32 [r14, r16], r16', 'sta32 [r21, r21], r19',
        ])

    def test_unknown_memory_alias_and_repeat_state_keep_raw_words(self):
        stream = words('e8000c0000a1c58d', 'e802010040a1ff8d', 'fa18000000000000',
                       'e820200000a1c58d', 'e9833084a0000000')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {(0, 4): ['p0 lda32.fetch4 pa0, [pa0, 0x0]']})
        self.assertIn('reason', report)


class ShaderPackOperandsTests(unittest.TestCase):
    def test_same_format_pack_uses_typed_move_with_helper(self):
        primary = words('40810006a0600001', '40810b6220000200', '40810d7e2019bc00')
        secondary = words('40850d8ea2001901')
        conversion = 'VPCKF16F32 pa0.xyzw i0.xyzw [noscale]'
        text = ('40810006a0600001: VPCKU8U8 pa3.x pa0.y [noscale]\n'
                '40810b6220000200: VPCKF16F16 pa0.---w r4.---x [noscale]\n'
                '40850d8ea2001901: VPCKF32F32 sa16.xy sa50.yx [noscale]\n'
                f'40810d7e2019bc00: {conversion}\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=text)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', primary, secondary)
        self.assertEqual(assisted, {
            (0, 0): ['mov.u8 pa3.x, pa0.y'],
            (0, 1): ['mov.f16 pa0.---w, r4.---x'],
            (0, 2): [conversion],
            (1, 0): ['mov.f32 sa16.xy, sa50.yx'],
        })
        self.assertEqual(report['native_operands'], 3)

    def test_vpck_preserves_decoded_first_and_second_table_lanes_with_the_helper(self):
        raw = ('40820a0c40b74114', '40820d4c40b74116', '40810c0c10b74702',
               '40820f8c40b75714', '40820f4c00b76314')
        stream = words(*raw)
        register_only = 'VPCKF16C10 r5.xy pa[index1 * 2 + 6].xw [scale]'
        listing = '\n'.join((
            f'{raw[0]}: VPCKU8F16 r5.xy c1.xw [scale]',
            f'{raw[1]}: VPCKF16F32 r5.xy (c1.xw r22.xyzw) [scale]',
            f'{raw[2]}: VPCKU8F32 r5.xy (r14.xw c1.xyzw) [scale]',
            f'{raw[3]}: VPCKF32C10 r5.xy c23.xw [scale]',
            f'{raw[4]}: {register_only}',
        ))
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=listing)):
            matched, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['pack.u8.f16.scl r5.xy, {0, 1.875}'],
            (0, 1): ['pack.f16.f32.scl r5.xy, ({0}, r22.y)'],
            (0, 2): ['pack.u8.f32.scl r5.xy, (r14.x, {1})'],
            (0, 3): ['pack.f32.fx10.scl r5.xy, {0.7854, 12.566}'],
            (0, 4): [register_only],
        })
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (4, 0))

    def test_f32_source_pair_uses_stock_alias_and_split_spelling(self):
        stream = words('40800d7c00b98716', '40800d7c00b9870e', '40800d7c00b98710',
                       '40800d7c00b9bc16', '40800d5800a24797')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['pack.f16.f32 r5.xyzw, (r14.x, r22.y)'],
            (0, 1): ['pack.f16.f32 r5.xyzw, r14.xy'],
            (0, 2): ['pack.f16.f32 r5.xyzw, r14.xyzw'],
            (0, 3): ['pack.f16.f32 r5.xyzw, i0.xyzw'],
            (0, 4): ['pack.f16.f32 r5.-yz, (r14, r22.x)'],
        })
        self.assertEqual(report['native_operands'], 5)
        self.assertNotIn('reason', report)

    def test_f32_pack_source_lanes_survive_the_optional_helper(self):
        primary = words('40c00d9caf818002', '40800d8da1c2010c', '40a40a3da01d8000')
        secondary = words('40840d7ea0198002')
        expected = {
            (0, 0): ['mov.f32 i0.xyz, pa0.xyz'],
            (0, 1): ['mov.f32 o14.xy, (pa2.x, pa12.x)'],
            (0, 2): ['pack.u8.f16.scl o0.xyzw, pa0.xyzw'],
            (1, 0): ['pack.f16.f32 sa0.xyzw, sa0.xyzw'],
        }
        native, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(native, expected)
        f16_source = 'VPCKU8F16 o0.xyzw pa0.xyzw [scale]'
        output = ('40c00d9caf818002: VPCKF32F32 i0.xyz (pa0.xyz pa2.xyzw) [noscale]\n'
                  '40800d8da1c2010c: VPCKF32F32 o14.xy (pa2.xz pa12.xyzw) [noscale]\n'
                  f'40a40a3da01d8000: {f16_source}\n'
                  '40840d7ea0198002: VPCKF16F32 sa0.xyzw (sa0.xyzw sa2.xyzw) [noscale]\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', primary, secondary)
        self.assertEqual(assisted, {**expected, (0, 2): [f16_source]})
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (3, 0))

    def test_retained_source_swizzles_and_normalizing_scale_follow_phase_register_names(self):
        stream = words('40a40a3da01d8000', '40a0018ea0c70202', '40a0018ea0850200', '40850b8ea0030102')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched, {
            (0, 0): ['pack.u8.f16.scl o0.xyzw, pa0.xyzw'],
            (0, 1): ['pack.f32.u8.scl pa6.xy, pa4.zw'],
            (0, 2): ['pack.f32.u8.scl pa4.xy, pa4.xy'],
            (0, 3): ['pack.f32.f16 pa0.xy, pa2.zw'],
            (1, 0): ['pack.u8.f16.scl o0.xyzw, sa0.xyzw'],
            (1, 1): ['pack.f32.u8.scl sa6.xy, sa4.zw'],
            (1, 2): ['pack.f32.u8.scl sa4.xy, sa4.xy'],
            (1, 3): ['pack.f32.f16 sa0.xy, sa2.zw'],
        })

    def test_retained_pack_repeats_use_signed_moe_with_wide_source_offsets(self):
        stream = words('fa1400000201fefe', '40c01dbcff998c1a')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1], ['mov.f32 i0.xyzw, sa24.xyzw', 'mov.f32 i2.xyzw, sa20.xyzw'])

    def test_fx10_input_uses_stock_index_scaling_and_f32_table_rendering(self):
        stream = words('40880f4f00374714', '40820f4c00b76314', '40820f8c40b75714')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['pack.f16.fx10.scl r[index2 * 2 + 1].xy, r14.xw'])
        self.assertEqual(matched[0, 1], ['pack.f16.fx10.scl r5.xy, pa[index1 * 2 + 6].xw'])
        self.assertEqual(matched[1, 1], ['pack.f16.fx10.scl r5.xy, sa[index1 * 2 + 6].xw'])
        self.assertEqual(matched[0, 2], ['pack.f32.fx10.scl r5.xy, {0.7854, 12.566}'])

    def test_reserved_pairs_and_unknown_repeat_state_keep_raw_pack_words(self):
        stream = words('408001fc00b98714', 'fa18000000000000', '40c01dbcff998c1a')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {})
        self.assertIn('reason', report)


class ShaderVectorTestOperandsTests(unittest.TestCase):
    def test_float_compare_mask_keeps_vector_sources_and_table_literals(self):
        stream = words('78c1c282d0938180', '78c1c282d0538100', '78c1c282d0738180',
                       '780001a400a3838b', '7800819400aa038b')
        expected = {
            (0, 0): ['cmp.ne.f32 pa8.x, sa6.xyzw, {0, 0, 0, 0}'],
            (0, 1): ['cmp.ne.f32 pa4.x, sa4.xyzw, {0, 0, 0, 0}'],
            (0, 2): ['cmp.ne.f32 pa6.x, sa6.xyzw, {0, 0, 0, 0}'],
            (0, 3): ['cmp.eq.f16 r10.xyzw, r14.xyzw, r22.xyzw'],
            (0, 4): ['cmp.eq.fx10 r5.x, r7.x, r11.x'],
        }
        native, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(native, expected)
        integer_mask = 'CMPMSK.equal.fx10.fx10 r5.x r7.x r11.x'
        output = ('78c1c282d0938180: CMPMSK.ne.f32.f32 pa8.x sa6.x c0.x\n'
                  '78c1c282d0538100: CMPMSK.ne.f32.f32 pa4.x sa4.x c0.x\n'
                  '78c1c282d0738180: CMPMSK.ne.f32.f32 pa6.x sa6.x c0.x\n'
                  '780001a400a3838b: CMPMSK.equal.f16.f16 r10.xyzw r14.x r22.x\n'
                  f'7800819400aa038b: {integer_mask}\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(assisted, {**expected, (0, 4): [integer_mask]})
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (4, 0))

    def test_scalar_float_tests_show_each_selected_lane_and_source_modifier(self):
        stream = words('4888ca95b0038180', '488cca9180008107', '48c8c9313003be20', '48888a85b0038200')
        expected = {
            (0, 0): ['cmp.gt.f32 p1, pa6.y, sa0.x'],
            (0, 1): ['add.gtzero.f32 p0, -pa4.y, r14.x'],
            (0, 2): ['cmp.ge.f32 p0, i0.w, sa64.x'],
            (0, 3): ['cmp.gt.f32 p1, pa8.x, sa0.x'],
        }
        native, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(native, expected)
        x_test = 'CMP.gt.f32 p1 pa8.x sa0.x'
        listing = ('4888ca95b0038180: CMP.gt.f32 p1 pa6.-y sa0.-x\n'
                   '488cca9180008107: VADD.gtzero.f32 p0 -pa4.-y r14.-x\n'
                   '48c8c9313003be20: CMP.ge.f32 p0 i0.---w sa64.---x\n'
                   f'48888a85b0038200: {x_test}\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=listing)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(assisted, {**expected, (0, 3): [x_test]})
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (3, 0))

    def test_vtst_resolves_table_literals_when_the_helper_names_a_constant_register(self):
        raw = ('48898a81d0038500', '488985011003be00', '4889c9119003810c', '488a01817006a815')
        stream = words(*raw)
        listing = '\n'.join((
            f'{raw[0]}: CMP.gt.f32 p0 sa20.x c0.x',
            f'{raw[1]}: CMP.le.f32 p0 i0.x c0.x',
            f'{raw[2]}: CMP.ge.f32 p0 pa4.y c12.y',
            f'{raw[3]}: CMP.eq.u16 p0 backFaceControl.x sa21.x',
        ))
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=listing)):
            matched, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['cmp.gt.f32 p0, sa20.x, {0}'],
            (0, 1): ['cmp.le.f32 p0, i0.x, {0}'],
            (0, 2): ['cmp.ge.f32 p0, pa4.y, {0.5}'],
            (0, 3): ['CMP.eq.u16 p0 backFaceControl.x sa21.x'],
        })
        self.assertEqual(report['native_operands'], 3)
        self.assertEqual(report['with_unresolved_operands'], 0)

    def test_vtst_and_vtstmsk_override_misdecoded_zero_disabled_conditions_and_specials(self):
        msaa = ('48c90881a00cc217', '48890881a00cc31f', '48890881a00cc417')
        always_f32 = '4800808000a0838b'
        poszero_i16 = '4800048000a5838b'
        negzero_mask = '7889088020bcc397'
        named_vtst = '488a01817006a815'
        const_vtst = '488a018170068215'
        valid_gtzero = '48890a81a00cc217'
        stream = words(*msaa, always_f32, poszero_i16, negzero_mask, named_vtst, const_vtst, valid_gtzero)
        valid_row = 'SHL.gtzero.u32 p0 pa4.x 23'
        listing = '\n'.join((
            f'{msaa[0]}: SHL.gtzero.u32 p0 pa4.x 23',
            f'{msaa[1]}: SHL.gtzero.u32 p0 pa6.x 31',
            f'{msaa[2]}: SHL.gtzero.u32 p0 pa8.x 23',
            f'{always_f32}: VADD.nezero.f32 p0 r14.x r22.x',
            f'{poszero_i16}: IADD16.ltzero.i16 p0 r7.x r11.x',
            f'{negzero_mask}: SHL.gtzero.u32.u32 sa5.x r7.x 23',
            f'{named_vtst}: CMP.equal.u16 p0 INVALID16.x sa21.x',
            f'{const_vtst}: CMP.equal.u16 p0 c4.x sa21.x',
            f'{valid_gtzero}: {valid_row}',
        ))
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=listing)):
            matched, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['shl.negzero.u32 p0, pa4.x, 0x17'],
            (0, 1): ['shl.negzero.u32 p0, pa6.x, 0x1f'],
            (0, 2): ['shl.negzero.u32 p0, pa8.x, 0x17'],
            (0, 3): ['add.always.f32 p0, r14.x, r22.x'],
            (0, 4): ['add.poszero.i16 p0, r7.x, r11.x'],
            (0, 5): ['shl.negzero.u32 sa5.x, r7.x, 0x17'],
            (0, 6): ['cmp.eq.u16 p0, backFaceControl.x, sa21.x'],
            (0, 7): ['cmp.eq.u16 p0, 1073741824, sa21.x'],
            (0, 8): [valid_row],
        })
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (8, 0))

    def test_retained_test_operands_include_constants_and_named_special_registers(self):
        stream = words('48830282a00c0000', '488a01817006a815', '4889c9119003810c', '488cca91800081fc',
                       '4d880181b007c006')
        matched, report = decode_operands(None, None, stream, stream)
        self.assertEqual(matched, {
            (0, 0): ['and.nezero.u32 p0, 0x0, 0x0'],
            (0, 1): ['cmp.eq.u16 p0, backFaceControl.x, sa21.x'],
            (0, 2): ['cmp.ge.f32 p0, pa4.y, {0.5}'],
            (0, 3): ['add.gtzero.f32 p0, -pa6.y, i0.x'],
            (0, 4): ['!p0 cmp.eq.u32 p0, pa0.x, sa6.x'],
            (1, 0): ['and.nezero.u32 p0, 0x0, 0x0'],
            (1, 1): ['cmp.eq.u16 p0, backFaceControl.x, sa21.x'],
            (1, 2): ['cmp.ge.f32 p0, sa4.y, {0.5}'],
            (1, 3): ['add.gtzero.f32 p0, -sa6.y, i0.x'],
            (1, 4): ['!p0 cmp.eq.u32 p0, sa0.x, sa6.x'],
        })
        self.assertEqual(report['native_operands'], 10)
        self.assertNotIn('reason', report)

    def test_mask_destinations_and_reductions_follow_original_lane_widths(self):
        stream = words('4800c6c400a2038b', '780001a400a3838b', '7800018400a1038b', '7800819400aa038b')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['dot.ltzero.andall.f32 p1, r14.xyzw, r22.xxxx'],
            (0, 1): ['cmp.eq.f16 r10.xyzw, r14.xyzw, r22.xyzw'],
            (0, 2): ['rcp.eqzero.f32.f16 r10.x, r14.x'],
            (0, 3): ['cmp.eq.fx10 r5.x, r7.x, r11.x'],
        })

    def test_test_repeat_uses_family_specific_moe_slots(self):
        stream = words('fa10000005030709', '4800919400a3838b', '4800919400a6838b', '780091a400aa038b')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1], ['cmp.eq.f32 p1, r14.y, r22.y', 'cmp.eq.f32 p11, r28.y, r28.y'])
        self.assertEqual(matched[0, 2], ['cmp.eq.u16 p1, r7.x, r11.x', 'cmp.eq.u16 p6, r14.x, r20.x'])
        self.assertEqual(matched[0, 3], ['cmp.eq.fx10 r5.x, r7.x, r11.x', 'cmp.eq.fx10 r10.x, r14.x, r14.x'])

    def test_unknown_test_aliases_mask_banks_and_repeat_state_keep_raw_words(self):
        stream = words('4800010400a3838b', '780001b400a3838b', '780881a50fe3838b',
                       'fa18000000000000', '4800919400a3838b')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {})
        self.assertIn('reason', report)

    def test_mask_destinations_follow_float_and_integer_index_units_across_phases(self):
        stream = words('fa10000005030709', '780891a708a3838b', '780891a70466838b', '780891a60463838b')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 1], [
            'cmp.eq.f32 pa[index2 * 2 + 10].xyzw, r14.xyzw, r22.xyzw',
            'cmp.eq.f32 pa[index2 * 2 + 20].xyzw, r28.xyzw, r28.xyzw',
        ])
        self.assertEqual(matched[1, 1][0], 'cmp.eq.f32 sa[index2 * 2 + 10].xyzw, r14.xyzw, r22.xyzw')
        self.assertEqual(matched[0, 2], [
            'cmp.eq.u16 o[index2 + 3].x, r7.x, r11.x',
            'cmp.eq.u16 o[index2 + 8].x, r14.x, r20.x',
        ])
        self.assertEqual(matched[0, 3], [
            'cmp.eq.f32 index70, r14.xyzw, r22.xyzw', 'cmp.eq.f32 index75, r28.xyzw, r28.xyzw',
        ])

    def test_mask_destinations_resolve_named_and_numeric_table_records_with_moe(self):
        stream = words('fa10000005030709', '780891a50a03838b', '780891a50023838b', '780811a50026838b')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1], [
            'cmp.eq.f32 backFaceControl.xyzw, r14.xyzw, r22.xyzw',
            'cmp.eq.f32 taskId.xyzw, r28.xyzw, r28.xyzw',
        ])
        self.assertEqual(matched[0, 2], [
            'cmp.eq.f32 {0, 1, 1, 0}, r14.xyzw, r22.xyzw',
            'cmp.eq.f32 {32, 64, 128, 256}, r28.xyzw, r28.xyzw',
        ])
        self.assertEqual(matched[0, 3], ['cmp.eq.u16 0, r7.x, r11.x', 'cmp.eq.u16 1107296256, r14.x, r20.x'])

    def test_packed_tests_decode_six_bit_registers_and_internal_window(self):
        stream = words('780481a408aa25cd', '480401840f897e7d')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['cmp.eq.fx10 r5.x, r11.x, r13.x'],
            (0, 1): ['mul.eqzero.u8 p1, i0.x, i1.x'],
        })
        self.assertEqual(report['native_operands'], 2)
        self.assertNotIn('reason', report)

    def test_packed_indexed_tests_keep_four_bit_displacements_through_setfc(self):
        stream = words('fa10000005030709', 'fd10000000000000', '780f91a7cbaa31fa')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 2], [
            'cmp.eq.fx10 o[index2 + 13].x, pa[index2 + 3].x, sa[index1 + 10].x',
            'cmp.eq.fx10 o[index2 + 18].x, pa[index2 + 10].x, sa[index1 + 13].x',
        ])
        self.assertEqual(matched[1, 2][0],
                         'cmp.eq.fx10 o[index2 + 13].x, sa[index2 + 3].x, sa[index1 + 10].x')

    def test_packed_tests_preserve_full_special_fields_and_unresolved_repeat_state(self):
        stream = words('fa10000005030709', '780f91966ba9e87d',
                       'fa18000000000000', '780f91a7cbaa31fa')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1], [
            'add.eqzero.fx10 index93, backFaceControl.x, 0x7d',
            'add.eqzero.fx10 index98, pixelX.x, 0x7d',
        ])
        self.assertNotIn((0, 3), matched)
        beyond_table = words('fa10000005030709', '780c91a5076a25cd')
        matched, _ = decode_operands(None, None, beyond_table, b'')
        self.assertNotIn((0, 1), matched)


class ShaderSampleOperandsTests(unittest.TestCase):
    def test_bias_and_replace_keep_result_and_lod_registers(self):
        primary = words('e0808584e0000001', 'e080c604f0008004')
        secondary = words('e080c684a0008004', 'e080c584a0008004')
        expected = {
            (0, 0): ['tex2DBias.f16 pa0, pa0.xy, sa0, pa2'],
            (0, 1): ['tex2DReplace.f32 r0, pa4.xy, sa0, sa8'],
            (1, 0): ['tex2DReplace.f32 sa0, sa4.xy, sa0, sa8'],
            (1, 1): ['tex2DBias.f32 sa0, sa4.xy, sa0, sa8'],
        }
        native, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(native, expected)
        resolved = 'SMP2d.f32.f32 sa0 sa4.xy sa0 sa8'
        listing = ('e0808584e0000001: SMP2d.f16.f32 pa0.x pa0.xy sa0 INVALID65535.?\n'
                   'e080c604f0008004: SMP2d.f32.f32 r0.x pa4.xy sa0 sa8.x lod=replace drc0 skipinv\n'
                   'e080c684a0008004: SMP2d.f32.f32 sa0.x sa4.xy sa0 INVALID65535.?\n'
                   f'e080c584a0008004: {resolved}\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=listing)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', primary, secondary)
        self.assertEqual(assisted, {**expected, (1, 1): [resolved]})
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (3, 0))

    def test_default_2d_sampling_keeps_the_destination_register(self):
        primary = words('e0018484e0404280', 'e001c404e0000e80')
        secondary = words('e001c484e0004100')
        expected = {
            (0, 0): ['tex2D.f16 pa2, pa2.xy, sa10'],
            (0, 1): ['tex2D.f32 r0, pa0.xy, sa58'],
            (1, 0): ['tex2D.f32 sa0, sa2.xy, sa4'],
        }
        native, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(native, expected)
        listing = ('e0018484e0404280: SMP2d.f16.f32 pa2.x pa2.xy sa10\n'
                   'e001c404e0000e80: SMP2d.f32.f32 r0.x pa0.xy sa58\n'
                   'e001c484e0004100: SMP2d.f32.f32 sa0.x sa2.xy sa4\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=listing)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', primary, secondary)
        self.assertEqual(assisted, expected)
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (3, 0))

    def test_2d_gradient_samples_preserve_fourth_operand_in_both_phases(self):
        primary = words('e0908784c0808701', 'e0808700c040c701', 'e0808684e0000001')
        secondary = words('e080c784e0008580')
        expected = {
            (0, 0): ['tex2DGrad.f16 pa4, pa4.xy, sa28, r2'],
            (0, 1): ['tex2DGrad.f16 r2, r6.xy, sa28, r2'],
            (0, 2): ['tex2DReplace.f16 pa0, pa0.xy, sa0, pa2'],
            (1, 0): ['tex2DGrad.f32 sa0, sa4.xy, sa22, sa0'],
        }
        native, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(native, expected)
        listing = ('e0908784c0808701: SMP2d.f16.f32 pa4.x pa4.xy sa28 INVALID65535.?\n'
                   'e0808700c040c701: SMP2d.f16.f32 r2.x r6.xy sa28 INVALID65535.?\n'
                   'e0808684e0000001: SMP2d.f16.f32 pa0.x pa0.xy sa0 INVALID65535.?\n'
                   'e080c784e0008580: SMP2d.f32.f32 sa0.x sa4.xy sa22 INVALID65535.?\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=listing)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', primary, secondary)
        self.assertEqual(assisted, expected)
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (4, 0))

    def test_cube_sampling_keeps_mode_and_register_shape_with_optional_helper(self):
        stream = words('e001c881e01f0600', 'e000c984f040c701', 'e0808a84c0000000',
                       'e7088b70c7bf4aff', 'e001c484e0004100')
        expected = {
            (0, 0): ['texCube.f32 pa0, i0.xyz, sa24'],
            (0, 1): ['texCubeBias.f32 pa2, pa6.xyz, sa28, sa2'],
            (0, 2): ['texCubeReplace.f16 pa0, pa0.xyz, sa0, r0'],
            (0, 3): ['Pn texCubeGrad.irsd.minp.f16 r61, i1.xyz, sa42, i3'],
            (0, 4): ['tex2D.f32 pa0, pa2.xy, sa4'],
        }
        native, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(native, expected)

        sample_2d = 'SMP2d.f32.f32 pa0 pa2.xy sa4'
        listing = ('e001c881e01f0600: SMP3d.f32.f32 pa0.x i0.xyz sa24\n'
                   'e000c984f040c701: SMP3d.f32.f32 pa2.x pa6.xyz sa28 sa2.x lod=bias drc0\n'
                   'e0808a84c0000000: SMP3d.f16.f32 pa0.x pa0.xyz sa0 INVALID65535.?\n'
                   'e7088b70c7bf4aff: pn SMP3d.f16.f32 r61.x i1.xyz sa42 INVALID65535.?\n'
                   f'e001c484e0004100: {sample_2d}\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=listing)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', stream, b'')
        self.assertEqual(assisted, {**expected, (0, 4): [sample_2d]})
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (4, 0))

    def test_retained_texture_operands_are_native_in_both_phases(self):
        stream = words('e001c484e0004100', 'e000c984f040c701', 'e0808784e0000001', 'e7088b70c7bf4aff')
        matched, report = decode_operands(None, None, stream, stream)
        self.assertEqual(matched, {
            (0, 0): ['tex2D.f32 pa0, pa2.xy, sa4'],
            (0, 1): ['texCubeBias.f32 pa2, pa6.xyz, sa28, sa2'],
            (0, 2): ['tex2DGrad.f16 pa0, pa0.xy, sa0, pa2'],
            (0, 3): ['Pn texCubeGrad.irsd.minp.f16 r61, i1.xyz, sa42, i3'],
            (1, 0): ['tex2D.f32 sa0, sa2.xy, sa4'],
            (1, 1): ['texCubeBias.f32 sa2, sa6.xyz, sa28, sa2'],
            (1, 2): ['tex2DGrad.f16 sa0, sa0.xy, sa0, sa2'],
            (1, 3): ['Pn texCubeGrad.irsd.minp.f16 r61, i1.xyz, sa42, i3'],
        })
        self.assertEqual(report['native_operands'], 8)
        self.assertNotIn('reason', report)

    def test_texture_sample_expands_destination_moe_offset_for_each_register(self):
        stream = words('fa10000005090703', 'e000f500c0a1c58d', 'e003d60060a1d1a3',
                       'e002c60000a1ea8d', 'e001c600d0a1c5a3')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1], [
            'tex2DBias.f32 r5, r14.xy, sa22, r26',
            'tex2DBias.f32 r10, r19.xy, sa27, r31',
            'tex2DBias.f32 r15, r24.xy, sa32, r36',
            'tex2DBias.f32 r20, r29.xy, sa37, r41',
        ])
        self.assertEqual(matched[0, 2], [
            'tex2DReplace.f32 r5, r14.xy, 1140867072, 0x23',
            'tex2DReplace.f32 r10, r19.xy, 603990016, 0x23',
        ])
        self.assertEqual(matched[0, 3], ['tex2DReplace.f32 r5, r14.xy, pa[index1 + 42], r26'])
        self.assertEqual(matched[0, 4], ['tex2DReplace.f32 r5, r14.xy, sa22, {}'])

    def test_reserved_sample_fields_and_unresolved_state_keep_raw_words(self):
        stream = words('e000cc00c0a1c58d', 'e0004400c0a1c58d', 'e000c618c0a1c58d',
                       'e002c60040a1ff8d', 'e001c600d0a1c5ff', 'fa18000000000000', 'e000d500c0a1c58d')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {})
        self.assertIn('reason', report)


class ShaderSop2MaskOperandsTests(unittest.TestCase):
    def test_helper_placeholders_keep_stock_blend_format_and_source_terms(self):
        primary = words('9084f8d990000000', '91c11002e0001280', '96807e7800a0038b')
        secondary = words('908178b0284003d7')
        expected = {
            (0, 0): ['add.fx8 o0.xyzw, pa0.www * pa0.xyzw, (1.0 - pa0.www) * o0.xyzw'],
            (0, 1): ['add.fx8 pa0.x, sa37.x, 0'],
            (0, 2): ['!p0 add.fx8 r5.xyz, min(r7.www,1.0 - r11.www) * r7.xyz, r11.www * r11.xyz',
                     '!p0 +max.fx8 r5.---w, r7.---w, r11.---w'],
            (1, 0): ['add.fx10 r2.xyzw, r7.xyzw * r7.xyzw, 0x17 * 0x17'],
        }
        native, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(native, expected)
        output = ('9084f8d990000000: SOP2M:FADD\n9084f8d990000000: SOP2M:FADD\n'
                  '91c11002e0001280: SOP2M:FADD\n91c11002e0001280: SOP2M:FADD\n'
                  '96807e7800a0038b: SOP2M:FADD\n96807e7800a0038b: SOP2M:FMAX\n'
                  '908178b0284003d7: SOP2M:FADD\n908178b0284003d7: SOP2M:FADD\n')
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=output)):
            assisted, report = decode_operands('gxp_disasm', b'gxp', primary, secondary)
        self.assertEqual(assisted, expected)
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (4, 0))

    def test_retained_blend_and_immediate_moves_use_stock_operands_in_both_phases(self):
        shader = words('9084f8d990000000', '91811002e0002280', '908178b0284003d7')
        matched, report = decode_operands(None, None, shader, shader)
        self.assertEqual(matched, {
            (0, 0): ['add.fx8 o0.xyzw, pa0.www * pa0.xyzw, (1.0 - pa0.www) * o0.xyzw'],
            (1, 0): ['add.fx8 o0.xyzw, sa0.www * sa0.xyzw, (1.0 - sa0.www) * o0.xyzw'],
            (0, 1): ['add.fx8 pa0.x, sa5.x, 0'],
            (1, 1): ['add.fx8 sa0.x, sa5.x, 0'],
            (0, 2): ['add.fx10 r2.xyzw, r7.xyzw * r7.xyzw, 0x17 * 0x17'],
            (1, 2): ['add.fx10 r2.xyzw, r7.xyzw * r7.xyzw, 0x17 * 0x17'],
        })
        self.assertEqual((report['matched'], report['native_operands'], report['with_unresolved_operands']),
                         (6, 6, 0))
        self.assertNotIn('reason', report)

    def test_stock_predicates_factors_and_separate_alpha_operations(self):
        cases = (
            ('96807e7800a0038b', ['!p0 add.fx8 r5.xyz, min(r7.www,1.0 - r11.www) * r7.xyz, r11.www * r11.xyz',
                                  '!p0 +max.fx8 r5.---w, r7.---w, r11.---w']),
            ('92807b8000a0038b', ['p0 mul.fx8 r5.xyz, r7.xyz, r11.xyz',
                                  'p0 +mul.fx8 r5.---w, r7.---w, r11.---w']),
            ('90800af800a0038b', ['add.fx8 r5.----, r7.www * r7, r11.www * r11',
                                  '+sub.fx8 r5.---w, r7.---w * r7.---w, r11.---w * r11.---w']),
            ('9180f84800a0038b', ['add.fx8 r5.xyzw, (1.0 - min(r7.www,1.0 - r11.www)) * r7.xyzw, '
                                  '(1.0 - min(r7.www,1.0 - r11.www)) * r11.xyzw']),
            ('908078b00fe003ff', ['add.fx8 i3.xyzw, r7.xyzw * r7.xyzw, i3.xyzw * i3.xyzw']),
        )
        shader = words(*(raw for raw, _ in cases))
        matched, report = decode_operands(None, None, shader, b'')
        self.assertEqual(matched, {(0, i): rows for i, (_, rows) in enumerate(cases)})
        self.assertEqual(report['native_operands'], len(cases))

    def test_setfc_packed_format_uses_second_operand_and_resets_per_phase(self):
        after_setfc = words('fd14000000000001', '91811002e0002280', 'fd10000000000100', '91811002e0002280')
        secondary = words('91811002e0002280')
        matched, _ = decode_operands(None, None, after_setfc, secondary)
        self.assertEqual(matched[0, 1], ['add.fx8 pa0.x, sa69.x, 0'])
        self.assertEqual(matched[0, 3], ['add.fx8 pa0.x, sa5.x, 0'])
        self.assertEqual(matched[1, 0], ['add.fx8 sa0.x, sa5.x, 0'])

    def test_packed_format_join_follows_stock_worklist_order_until_setfc(self):
        shader = words('f900004000000002', 'fd10000000000000', '91811002e0002280',
                       '9084f8d990000000', 'fd10000000000100', '91811002e0002280')
        matched, _ = decode_operands(None, None, shader, b'')
        self.assertEqual(matched[0, 2], ['add.fx8 pa0.x, sa69.x, 0'])
        self.assertIn((0, 3), matched)
        self.assertEqual(matched[0, 5], ['add.fx8 pa0.x, sa5.x, 0'])

    def test_extended_indexed_and_unused_bit_sop2m_resolve_while_reserved_factors_stay_raw(self):
        shader = words('9080793000a0038b', '908078a800a0038b', '908878b000a0038b',
                       '9086f8d990000000', '908078b300a0038b', '908178b010a0038b',
                       '9008100000000000', '9008000200000000', '9008100208000000',
                       '9002100040003180', '90001004001fc000')
        matched, report = decode_operands(None, None, shader, b'')
        self.assertNotIn((0, 0), matched)
        self.assertNotIn((0, 1), matched)
        self.assertEqual(matched[0, 2], ['add.fx8 sa5.xyzw, r7.xyzw * r7.xyzw, r11.xyzw * r11.xyzw'])
        self.assertEqual(matched[0, 3], ['add.fx8 o0.xyzw, 0x0 * 0x0, (1.0 - 0x0) * o0.xyzw'])
        self.assertEqual(matched[0, 4], ['add.fx8 r[index1 + 5].xyzw, r7.xyzw * r7.xyzw, r11.xyzw * r11.xyzw'])
        self.assertEqual(matched[0, 5], ['add.fx8 r5.xyzw, r7.xyzw * r7.xyzw, 1191182336 * 1191182336'])
        self.assertEqual(matched[0, 6], ['add.fx8 sa0.x, 0, 0'])
        self.assertEqual(matched[0, 7], ['add.fx8 index0.----, 0, 0'])
        self.assertEqual(matched[0, 8], ['add.fx10 index0, 0, 0'])
        self.assertEqual(matched[0, 9], ['add.fx8 r0.x, 0, 0'])
        self.assertEqual(matched[0, 10], ['add.fx8 r0.x, 0, 0'])
        self.assertIn('reason', report)


class ShaderMadOperandsTests(unittest.TestCase):
    def test_native_i16mad_matches_sdk_modes_byte_selectors_and_index_destination(self):
        cases = (
            ('a000000000604104', 'mad.u16 r3.xy, r1.xy, r2, r4.xy'),
            ('a010066000604104', 'mad.u16.sat r3.xy, r1.xy, r2.hi8, r4.xy.hi8'),
            ('a0200fc000604104', 'mad.i16.sat r3.xy, r1.xy, r2.lo8, -r4.xy.lo8'),
            ('a100080000604104', 'mad.i16 abs(r3.xy), r1.xy, r2, r4.xy'),
            ('a008080000404104', 'mad.i16 sa2.xy, r1.xy, r2, r4.xy'),
            ('a0000800007f4104', 'mad.i16 r3.xy, i1.xy, r2, r4.xy'),
            ('a081090020604102', 'mad.i16 r3.xy, r1.xy, r2, 0x2.lo8'),
            ('a0cb0942a0230102', 'mad.i16 index1, r12.xy, 0x2.lo8, 0x2.lo8'),
            ('a108000200000000', 'mad.u16 abs(index0), r0.xy, r0, r0.xy'),
            ('a108000200a00000', 'mad.u16 abs(index5), r0.xy, r0, r0.xy'),
            ('a000800000000000', 'mad.u16 r0.xy, r0.xy, r0, r0.xy'),
            ('a6c4090000604104', '!p0 mad.i16 r3.xy, r1.xy, r2, r4.xy.lo8'),
        )
        primary = words(*(raw for raw, _ in cases))
        matched, report = decode_operands(None, None, primary, b'')
        self.assertEqual(matched, {(0, index): [text] for index, (_, text) in enumerate(cases)})
        self.assertEqual((report['matched'], report['native_operands'], report['with_unresolved_operands']),
                         (len(cases), len(cases), 0))
        self.assertNotIn('reason', report)

    def test_legacy_i16mad_refines_both_single_and_expanded_rows(self):
        decoded = 'a0cb0942a0230102'
        repeated = 'a000180000604104'
        legacy = 'IMAD16 idx1.x r12.x 2-8bits 2-8bits'
        partial = 'IMAD16 r3.x r1.x r2.x r4.x'
        listing = f'{decoded}: {legacy}\n{repeated}: {partial}\n{repeated}: {partial}'
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=listing)):
            matched, report = decode_operands('decoder', b'fixture', words(decoded, repeated), b'')
        self.assertEqual(matched, {(0, 0): ['mad.i16 index1, r12.xy, 0x2.lo8, 0x2.lo8'],
                                   (0, 1): ['mad.i16 r3.xy, r1.xy, r2, r4.xy',
                                            'mad.i16 r4.xy, r2.xy, r3, r5.xy']})
        self.assertEqual((report['matched'], report['resolved_i16mad_operands'], report['with_unresolved_operands']),
                         (2, 2, 0))

    def test_unverified_i16mad_banks_keep_the_raw_word(self):
        cases = (
            (words('a000080000604104', 'fb11000000000000'), b''),  # Unqualified SMBO bank extension.
            (words('a7320fe042857197'), b''),  # Undefined named special-register source.
            (b'', words('a7320fe042857197')),  # The same undefined name in the secondary program.
        )
        for primary, secondary in cases:
            with self.subTest(primary=primary.hex(), secondary=secondary.hex()):
                matched, report = decode_operands(None, None, primary, secondary)
                self.assertEqual(matched, {})
                self.assertIn('reason', report)

    def test_native_i32mad_matches_integer_format_and_halves(self):
        # Retained ShaderPerf operand text for words generated by Azahar's encoder.
        cases = (
            ('a800000000604104', 'mad.u32 r3.x, r1.lo16, r2.lo16, r4.x'),
            ('a9b00c8000604104', 'mad.i32.sat r3.x, r1.hi16, r2.hi16, r4.x'),
            ('a800000400604104', 'mad.u32 r3.x, pa1.lo16, r2.lo16, r4.x'),
            ('a800000100604104', 'mad.u32 o3.x, r1.lo16, r2.lo16, r4.x'),
            ('a8000000c0604104', 'mad.u32 r3.x, r1.lo16, sa2.lo16, r4.x'),
            ('a800000000607f04', 'mad.u32 r3.x, r1.lo16, i2.lo16, r4.x'),
            ('a882088080604384', 'mad.i32 r3.x, r1.lo16, 0x7.lo16, r4.x'),
            ('a8a2088080604384', 'mad.i32 r3.x, r1.lo16, 0x7.hi16, r4.x'),
            ('ae00000000604104', '!p0 mad.u32 r3.x, r1.lo16, r2.lo16, r4.x'),
        )
        shader = words(*(raw for raw, _ in cases))
        matched, report = decode_operands(None, None, shader, b'')
        self.assertEqual(matched, {(0, index): [text] for index, (_, text) in enumerate(cases)})
        self.assertEqual((report['matched'], report['native_operands'], report['with_unresolved_operands']),
                         (len(cases), len(cases), 0))
        self.assertNotIn('reason', report)

    def test_legacy_i32mad_rows_are_refined_and_unverified_forms_keep_unresolved_status(self):
        decoded = 'a920084000604104'
        repeated = 'ad281c4107e54b17'
        repaired = 'IMAD2 r3.x r1.x r2.x r4.x'
        unverified = ('IMAD2 r3.x r1.x r2.x r4.x', 'IMAD2 r4.x r2.x r3.x r5.x')
        listing = '\n'.join((f'{decoded}: {repaired}', *(f'{repeated}: {row}' for row in unverified)))
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=listing)):
            matched, report = decode_operands('decoder', b'fixture', words(decoded, repeated), b'')
        self.assertEqual(matched, {(0, 0): ['mad.i32 r3.x, r1.hi16, r2.hi16, r4.x'], (0, 1): list(unverified)})
        self.assertEqual((report['matched'], report['resolved_i32mad_operands'], report['with_unresolved_operands']),
                         (2, 1, 1))

    def test_nonnative_i32mad_widths_and_bank_encodings_stay_unmodeled(self):
        controls = (
            (words('a80000c000604104'), b''),  # Reserved addend type.
            (words('a80800010fe04104'), b''),  # Undefined named destination register.
            (words('a800000000604104', 'fb11000000000000'), b''),  # Unqualified SMBO bank extension.
            (words('fa18000000000000', 'a800100000604104'), b''),  # Reserved SMLSI field.
            (b'', words('a801000010604163')),  # Undefined special-register addend in the secondary program.
        )
        for primary, secondary in controls:
            with self.subTest(primary=primary.hex(), secondary=secondary.hex()):
                matched, report = decode_operands(None, None, primary, secondary)
                self.assertEqual(matched, {})
                self.assertIn('reason', report)

    def test_i32mad_extended_destinations_use_native_bank_names_and_offsets(self):
        stream = words('a808000000604104', 'fa10000005030709', 'a8089bba04604104')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['mad.u32 sa3.x, r1.lo16, r2.lo16, r4.x'])
        expected = ['mad.i32 index35, r1.lo16, r2.lo16, r4.x',
                    'mad.i32 index40, r4.lo16, r9.lo16, r13.x']
        self.assertEqual(matched[0, 2], expected)
        self.assertEqual(matched[1, 2], expected)

    def test_i32mad_arithmetic_controls_keep_stock_visible_operands(self):
        stream = words('a800833800604104', 'ab30033800604104', 'ac2b0fb268a0687d')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['mad.u32 r3.x, r1.lo16, r2.lo16, r4.x'],
            (0, 1): ['p0 mad.u32 r3.x, r1.hi16, r2.hi16, r4.x'],
            (0, 2): ['p1 mad.i32.sat index69, r1.lo16, backFaceControl.hi16, 0x7d'],
        })

    def test_indexed_mad_operands_preserve_slot_widths_and_stage_names(self):
        stream = words('a800000300604104', 'a7380d6308054b17', 'ad320c80c2856197',
                       'ad310c8032854b43', 'a7310fe032854b43')
        matched, _ = decode_operands(None, None, stream, stream)
        expected = (
            'mad.u32 r[index1 + 3].x, r1.lo16, r2.lo16, r4.x',
            '!p0 mad.i16.sat abs(pa[index2 + 0].xy), r21.xy, r22.hi8, -r23.xy.hi8',
            'p1 mad.i32.sat r20.x, r21.hi16, pa[index2 + 3].hi16, r23.x',
            'p1 mad.i32.sat r20.x, r21.hi16, r22.hi16, pa[index2 + 3].x',
            '!p0 mad.i16.sat abs(r20.xy), r21.xy, r22.hi8, -pa[index2 + 3].xy.hi8',
        )
        for index, row in enumerate(expected):
            self.assertEqual(matched[0, index], [row])
            self.assertEqual(matched[1, index], [row.replace('pa[', 'sa[')])

    def test_indexed_mad_repeat_offsets_do_not_wrap_or_change_bank(self):
        primary = words('ad302c8307e54b17', 'fa100000fdfefdff', 'ad383c8308054b17')
        matched, _ = decode_operands(None, None, primary, b'')
        self.assertEqual(matched[0, 0][-1], 'p1 mad.i32.sat o[index1 + 33].x, r23.hi16, r24.hi16, r25.x')
        self.assertEqual(matched[0, 2][-1], 'p1 mad.i32.sat pa[index2 - 9].x, r15.hi16, r13.hi16, r20.x')

    def test_mad_immediate_sources_use_byte_selectors_or_a_full_addend_literal(self):
        stream = words('a6230c00a2854b17', 'a6330fa0a2854b17', 'a6230ec0a2854b17',
                       'a801000020604104', 'ad330c40a2854b17')
        matched, report = decode_operands(None, None, stream, stream)
        expected = (
            '!p0 mad.i16.sat r20.xy, r21.xy, 0x16, -0x17',
            '!p0 mad.i16.sat r20.xy, r21.xy, 0x16.hi8, -0x17.hi8',
            '!p0 mad.i16.sat r20.xy, r21.xy, 0x16.lo8, -0x17.lo8',
            'mad.u32 r3.x, r1.lo16, r2.lo16, 0x4',
            'p1 mad.i32.sat r20.x, r21.hi16, 0x16.hi16, 0x17',
        )
        self.assertEqual(matched, {(stage, index): [row] for stage in (0, 1) for index, row in enumerate(expected)})
        self.assertEqual((report['matched'], report['with_unresolved_operands']), (10, 0))

    def test_smlsi_repeats_keep_immediate_addends_unchanged(self):
        primary = words('fa10000f1b0fe455', 'ad337c40a2857f80')
        matched, _ = decode_operands(None, None, primary, b'')
        expanded = matched[0, 1]
        self.assertEqual(len(expanded), 8)
        self.assertEqual(expanded[0], 'p1 mad.i32.sat r23.x, r24.hi16, 0x7f.hi16, 0x0')
        self.assertEqual(expanded[-1], 'p1 mad.i32.sat r20.x, r21.hi16, 0x7f.hi16, 0x0')
        self.assertTrue(all(row.endswith('0x7f.hi16, 0x0') for row in expanded))

    def test_mad_special_bank_prints_unsigned_words_operands_and_names(self):
        cases = (
            ('a001090010604104', 'mad.i16 r3.xy, r1.xy, r2, 1073741824.lo8'),
            ('a6210d4012854b39', '!p0 mad.i16.sat r20.xy, r21.xy, r22.lo8, -4294967295.lo8'),
            ('a7380fe10ae54b17', '!p0 mad.i16.sat abs(pixelX.xy), r21.xy, r22.hi8, -r23.xy.hi8'),
            ('a808000100604104', 'mad.u32 1065353216, r1.lo16, r2.lo16, r4.x'),
            ('ad310c0012854b57', 'p1 mad.i32.sat r20.x, r21.hi16, r22.hi16, pixelX.x'),
        )
        stream = words(*(word for word, _ in cases))
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched, {(stage, index): [row] for stage in (0, 1)
                                   for index, (_, row) in enumerate(cases)})

    def test_mad_special_bank_repeats_adjust_table_index_without_crossing_bounds(self):
        stride = 'fa100000fdfefdff'
        primary = words(stride, 'ad223c4042856b17', 'ad281c4100054b17')
        secondary = words('a6213d4012854b1b', 'ad281c4107e54b17', 'a6221d4042857117')
        matched, report = decode_operands(None, None, primary, secondary)
        self.assertEqual(matched[0, 1][-1], 'p1 mad.i32.sat r11.x, r15.hi16, g13.hi16, r20.x')
        self.assertEqual(matched[1, 0][0], '!p0 mad.i16.sat r20.xy, r21.xy, r22.lo8, -931135616.lo8')
        self.assertEqual(matched[1, 0][-1], '!p0 mad.i16.sat r23.xy, r24.xy, r25.lo8, -1017817771.lo8')
        for key in ((0, 2), (1, 1), (1, 2)):
            self.assertNotIn(key, matched)
        self.assertIn('reason', report)

    def test_mad_repeats_keep_immediates_and_use_the_original_register_bank(self):
        primary = words('a63b1d42a0254102', 'ad001c800f654b17')
        matched, report = decode_operands(None, None, primary, b'')
        self.assertEqual(matched, {
            (0, 0): ['!p0 mad.i16.sat index1, r21.xy, 0x2.hi8, -0x2.lo8',
                     '!p0 mad.i16.sat index2, r22.xy, 0x2.hi8, -0x2.lo8'],
            (0, 1): ['p1 mad.i32.sat r123.x, r21.hi16, r22.lo16, r23.x',
                     'p1 mad.i32.sat r124.x, r22.hi16, r23.lo16, r24.x'],
        })
        self.assertEqual((report['matched'], report['with_unresolved_operands']), (2, 0))

    def test_native_mad_repeats_resolve_signed_strides_and_packed_selectors(self):
        primary = words('fa100000fd020003', 'ad026c8082854397',
                        'fa10000f1b0fe455', 'a6306d4002854b17')
        matched, _ = decode_operands(None, None, primary, b'')
        self.assertEqual(matched, {
            (0, 0): ['smlsi 0xfffffffd, 0x2, 0x0, 0x3, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0'],
            (0, 1): [f'p1 mad.i32.sat r{20 - 3 * step}.x, r{21 + 2 * step}.hi16, 0x7.lo16, r{23 + 3 * step}.x'
                     for step in range(7)],
            (0, 2): ['smlsi wzyx, wwxx, xyzw, yyyy, 0x1, 0x1, 0x1, 0x1, 0x0, 0x0, 0x0'],
            (0, 3): ['!p0 mad.i16.sat r23.xy, r24.xy, r22.hi8, -r24.xy.lo8',
                     '!p0 mad.i16.sat r22.xy, r24.xy, r23.hi8, -r24.xy.lo8',
                     '!p0 mad.i16.sat r21.xy, r21.xy, r24.hi8, -r24.xy.lo8',
                     '!p0 mad.i16.sat r20.xy, r21.xy, r25.hi8, -r24.xy.lo8',
                     '!p0 mad.i16.sat r23.xy, r24.xy, r22.hi8, -r24.xy.lo8',
                     '!p0 mad.i16.sat r22.xy, r24.xy, r23.hi8, -r24.xy.lo8',
                     '!p0 mad.i16.sat r21.xy, r21.xy, r24.hi8, -r24.xy.lo8'],
        })

    def test_mad_repeats_follow_worklist_across_backedges_calls_and_phases_and_keep_unknown_smlsi_raw(self):
        repeated = 'a800100000604104'
        matched, report = decode_operands(None, None, words('fa18000000000000', repeated), b'')
        self.assertNotIn((0, 1), matched)
        self.assertIn('reason', report)

        expected_stride = ['mad.u32 r3.x, r1.lo16, r2.lo16, r4.x', 'mad.u32 r0.x, r3.lo16, r2.lo16, r7.x']
        expected_packed = ['mad.u32 r6.x, r4.lo16, r2.lo16, r5.x', 'mad.u32 r5.x, r4.lo16, r3.lo16, r5.x']
        for primary, secondary, key, expected in (
            (words('fa100000fd020003', 'f9000040000fffff', repeated), b'', (0, 2), expected_stride),
            (words('fa100000fd020003', 'f800024000000001', repeated), b'', (0, 2), expected_stride),
            (words('fa10000f1b0fe455', 'fa44070000000000', repeated), b'', (0, 2), expected_packed),
            (b'', words('fa10000f1b0fe455', 'fa44070000000000', repeated), (1, 2), expected_packed),
        ):
            with self.subTest(primary=primary.hex(), secondary=secondary.hex()):
                matched, _ = decode_operands(None, None, primary, secondary)
                self.assertEqual(matched[key], expected)

    def test_native_secondary_mad_uses_secondary_attribute_names_for_all_slots(self):
        both = words('a6200d46a2854b17', 'ad000c86a2854b17')
        matched, report = decode_operands(None, None, both, both)
        self.assertEqual(matched, {
            (0, 0): ['!p0 mad.i16.sat pa20.xy, pa21.xy, pa22.lo8, -pa23.xy.lo8'],
            (0, 1): ['p1 mad.i32.sat pa20.x, pa21.hi16, pa22.lo16, pa23.x'],
            (1, 0): ['!p0 mad.i16.sat sa20.xy, sa21.xy, sa22.lo8, -sa23.xy.lo8'],
            (1, 1): ['p1 mad.i32.sat sa20.x, sa21.hi16, sa22.lo16, sa23.x'],
        })
        self.assertEqual((report['matched'], report['with_unresolved_operands']), (4, 0))

    def test_each_stage_uses_its_own_repeat_and_unknown_moe_state(self):
        mad = 'ad006c8002854b17'
        primary = words('fa44070000000000', 'fa101230fd020003', mad, '3884054183000000')
        secondary = words('fa10000f1b0fe455', mad, '3884054183000000')
        matched, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(matched[0, 2][-1], 'p1 mad.i32.sat r2.x, r33.hi16, r22.lo16, r41.x')
        self.assertEqual(matched[1, 1][-1], 'p1 mad.i32.sat r21.x, r21.hi16, r24.lo16, r24.x')

        unknown = words('fb11000000000000', mad)
        matched, _ = decode_operands(None, None, primary, unknown)
        self.assertIn((0, 2), matched)
        self.assertNotIn((1, 1), matched)

    def test_secondary_mad_branch_follows_stock_worklist_order_at_join(self):
        stride, branch, packed, mad, end = ('fa101230fd020003', 'f900004000000002',
                                           'fa10000f1b0fe455', 'a6306d4002854b17', '3884054183000000')
        shared, _ = decode_operands(None, None, b'', words(stride, branch, mad, mad, end))
        self.assertEqual(shared[1, 2], shared[1, 3])
        self.assertEqual(shared[1, 3][-1], '!p0 mad.i16.sat r2.xy, r33.xy, r22.hi8, -r41.xy.lo8')
        conflicting, _ = decode_operands(None, None, b'', words(stride, branch, packed, mad, end))
        self.assertEqual(conflicting[1, 3][-1], '!p0 mad.i16.sat r21.xy, r21.xy, r24.hi8, -r24.xy.lo8')

    def test_smlsi_bank_limits_are_listed_and_do_not_change_mad_repeat_rows(self):
        mad = 'ad026c8082854397'
        normal, _ = decode_operands(None, None, words('fa100000fd020003', mad), b'')
        limited, _ = decode_operands(None, None, words('fa101230fd020003', mad), b'')
        self.assertEqual(limited[0, 0],
                         ['smlsi 0xfffffffd, 0x2, 0x0, 0x3, 0x0, 0x0, 0x0, 0x0, 0x4, 0x8, 0xc'])
        self.assertEqual(limited[0, 1], normal[0, 1])

    def test_mad_repeat_state_takes_unconditional_edge_and_resets_separate_root(self):
        primary = words('fa44070000000000', 'fa10fff0fd020003', 'f800004000000003',
                        'a6306d4002854b17', 'f800004000000002', 'ad006c8002854b17', '3884054183000000')
        matched, _ = decode_operands(None, None, primary, b'')
        self.assertEqual(matched[0, 3][-1], '!p0 mad.i16.sat r26.xy, r27.xy, r28.hi8, -r29.xy.lo8')
        self.assertEqual(matched[0, 5][-1], 'p1 mad.i32.sat r2.x, r33.hi16, r22.lo16, r41.x')

    def test_mad_repeat_state_follows_worklist_at_join_and_explicit_update(self):
        phase, stride, limited, packed = ('fa44070000000000', 'fa100000fd020003',
                                          'fa10fff0fd020003', 'fa10000f1b0fe455')
        branch, mad, end = 'f900004000000002', 'a6306d4002854b17', '3884054183000000'
        same, _ = decode_operands(None, None, words(phase, stride, branch, limited, mad, end), b'')
        conflicting, _ = decode_operands(None, None, words(phase, stride, branch, packed, mad, end), b'')
        overwritten, _ = decode_operands(None, None, words(phase, stride, branch, packed, limited, mad, end), b'')
        self.assertEqual(same[0, 4][-1], '!p0 mad.i16.sat r2.xy, r33.xy, r22.hi8, -r41.xy.lo8')
        self.assertEqual(conflicting[0, 4][-1], '!p0 mad.i16.sat r21.xy, r21.xy, r24.hi8, -r24.xy.lo8')
        self.assertEqual(overwritten[0, 5], same[0, 4])

    def test_native_smbo_lists_the_four_immediate_bases(self):
        first = 'fb10fffe3086d14b'
        second = 'fb1407f080100ffe'
        matched, _ = decode_operands(None, None, words(first), words(second))
        self.assertEqual(matched, {(0, 0): ['smbo 0xfff, 0xe30, 0x86d, 0x14b'],
                                   (1, 0): ['smbo 0x7f, 0x80, 0x100, 0xffe']})

    def test_smbo_keeps_stock_operand_format_with_optional_decoder(self):
        raw = 'fb10001002004008'
        listing = f'{raw}: SMBO 1, 2, 4, 8'
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=listing)):
            matched, report = decode_operands('decoder', b'fixture', words(raw), b'')
        self.assertEqual(matched, {(0, 0): ['smbo 0x1, 0x2, 0x4, 0x8']})
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (1, 0))

    def test_smbo_keeps_mad_encoded_registers_and_existing_repeat_increments(self):
        smbo = 'fb10001002004008'
        primary = words('a000080000604104', 'fa100000fd020003', smbo,
                        'a000180000604104', 'fb10000000000000', 'a800100000604104')
        matched, _ = decode_operands(None, None, primary, b'')
        self.assertEqual(matched, {
            (0, 0): ['mad.i16 r3.xy, r1.xy, r2, r4.xy'],
            (0, 1): ['smlsi 0xfffffffd, 0x2, 0x0, 0x3, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0'],
            (0, 2): ['smbo 0x1, 0x2, 0x4, 0x8'],
            (0, 3): ['mad.i16 r3.xy, r1.xy, r2, r4.xy', 'mad.i16 r0.xy, r3.xy, r2, r7.xy'],
            (0, 4): ['smbo 0x0, 0x0, 0x0, 0x0'],
            (0, 5): ['mad.u32 r3.x, r1.lo16, r2.lo16, r4.x', 'mad.u32 r0.x, r3.lo16, r2.lo16, r7.x'],
        })

    def test_register_marked_smbo_keeps_scalar_listing_and_existing_repeat_state(self):
        raw = 'fb1f001002004008'
        stride, mad, move = 'fa100000fd020003', 'a800100000604104', '38821520430c0100'
        matched, _ = decode_operands(None, None, words(stride, raw, mad, move), b'')
        self.assertEqual(matched[0, 1], ['smbo 0x1, 0x2, 0x4, 0x8'])
        self.assertEqual(matched[0, 2][-1], 'mad.u32 r0.x, r3.lo16, r2.lo16, r7.x')
        self.assertEqual(matched[0, 3], ['mov.f32 r6.xy, {2, 4}', 'mov.f32 r0.xy, {2, 4}'])

        # SMBO leaves the worklist-propagated SMLSI state intact at a branch join.
        conditional, packed = 'f900004000000002', 'fa10000f1b0fe455'
        matched, _ = decode_operands(None, None, words(stride, conditional, packed, raw, mad, move), b'')
        self.assertEqual(matched[0, 3], ['smbo 0x1, 0x2, 0x4, 0x8'])
        self.assertEqual(matched[0, 4], ['mad.u32 r6.x, r4.lo16, r2.lo16, r5.x',
                                         'mad.u32 r5.x, r4.lo16, r3.lo16, r5.x'])
        self.assertEqual(matched[0, 5], ['mov.f32 r12.xy, {2, 4}', 'mov.f32 r10.xy, {8, 16}'])


class ShaderConstantMoveTests(unittest.TestCase):
    def test_vmov_resolves_packed_half_words_sparse_lanes_and_fixed_one(self):
        stream = words('38820422440c08c0', '388205204af40580', '3f8205784ff40100', '38820520440c0580')
        matched, report = decode_operands(None, None, stream, stream)
        self.assertEqual(matched, {
            (0, 0): ['mov.f16 pa6.--zw, {0, 0, 8, 16}'],
            (1, 0): ['mov.f16 sa6.--zw, {0, 0, 8, 16}'],
            **{(stage, 1): ['mov.f32 i1.-y-w, {0, 1.5708, 0, 0.3927}'] for stage in (0, 1)},
            **{(stage, 2): ['Pn mov.f32 i1.xyzw, {2, 4, 8, 1}'] for stage in (0, 1)},
            **{(stage, 3): ['mov.f32 r6, {}'] for stage in (0, 1)},
        })
        self.assertEqual((report['matched'], report['with_unresolved_operands']), (8, 0))

    def test_vmov_constant_rows_agree_with_and_without_the_optional_decoder(self):
        raw = '38820520430c0100'
        legacy = f'{raw}: VMOV.f32 r6.xy c4.xy'
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=legacy)):
            matched, report = decode_operands('decoder', b'fixture', words(raw), b'')
        self.assertEqual(matched, {(0, 0): ['mov.f32 r6.xy, {2, 4}']})
        self.assertEqual((report['native_operands'], report['with_unresolved_operands']), (1, 0))

    def test_vmov_uses_stock_float_rounding_and_scientific_format(self):
        stream = words('388204204ff40a00', '388205204ff40680')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['mov.f16 i1.xyzw, {0.03125, 0.015625, 0.0078125, 0.0039063}'],
            (0, 1): ['mov.f32 i1.xyzw, {1.5259e-05, 3.0518e-05, 1.5259e-05, 3.0519e-05}'],
        })

    def test_vmov_repeats_advance_direct_and_internal_destinations_with_fixed_masks(self):
        stream = words('3882352043ec0100', '388234204af408c0')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 0], ['mov.f32 r118.xy, {2, 4}', 'mov.f32 r120.xy, {8, 16}',
                                         'mov.f32 r122.xy, {32, 64}', 'mov.f32 r124.xy, {128, 256}'])
        self.assertEqual(matched[0, 1], ['mov.f16 i1.-y-w, {0, 4, 0, 16}', 'mov.f16 i2.-y-w, {0, 64, 0, 256}',
                                         'mov.f16 i3.-y-w, {0, 1024, 0, 4096}', 'mov.f16 i4.-y-w, {0, 16384, 0, 0}'])

    def test_vmov_repeats_use_destination_and_source1_slots_independently_per_program(self):
        raw = '388235204af40580'
        primary, secondary = words('fa100000fd06ff05', raw), words('fa10000f1bffe455', raw)
        matched, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(matched[0, 1], ['mov.f32 i1.-y-w, {0, 1.5708, 0, 0.3927}',
                                         'mov.f32 i-2.-y-w, {0, 0.70711, 0, 1.5708}',
                                         'mov.f32 i-5.-y-w, {0, 0.36788, 0, 0.70711}',
                                         'mov.f32 i-8.-y-w, {0, 1.5259e-05, 0, 0.36788}'])
        self.assertEqual(matched[1, 1], ['mov.f32 i4.-y-w, {0, 1.5708, 0, 0.3927}',
                                         'mov.f32 i3.-y-w, {0, 0.3927, 0, 12.566}',
                                         'mov.f32 i2.-y-w, {0, 12.566, 0, 0}',
                                         'mov.f32 i1.-y-w, {0, 0, 0, 3.0518e-05}'])

    def test_vmov_repeats_only_read_table_entries_for_selected_nonconstant_lanes(self):
        primary = words('fa100000fd06ff05', '3882352044f40000', '3882357848f40fc0', '38823420420c0fc0')
        matched, _ = decode_operands(None, None, primary, b'')
        self.assertNotIn((0, 1), matched)
        self.assertEqual(matched[0, 2][-1], 'mov.f32 i-8.---w, {0, 0, 0, 1}')
        self.assertEqual(matched[0, 3][-1], 'mov.f16 r-12, {}')

    def test_vmov_ignores_unused_bits_and_keeps_bad_table_indexes_unresolved(self):
        for raw, expected in (
                ('38a345a0530c4116', ['cmov.nezero.f32 r6.xy, r8.xy, {2, 4}, {3.1416, 1.5708}']),
                ('38c20520430c0100', ['mov.f32 r6.xy, {2, 4}']),
                ('38820520430c0101', ['mov.f32 r6.xy, {2, 4}']),
        ):
            with self.subTest(raw=raw):
                matched, _ = decode_operands(None, None, words(raw), b'')
                self.assertEqual(matched, {(0, 0): expected})
        # F32 z/w reads beyond the constant table stay unresolved.
        matched, report = decode_operands(None, None, words('388205204ff40fc0'), b'')
        self.assertEqual(matched, {})
        self.assertIn('reason', report)

    def test_vmov_formats_in_table_quiet_nans_and_preserves_their_signs(self):
        stream = words('388205204ff40e00', '388204204ff40e00', '388204204ff40f00',
                       '3882052043f40fc0', '388205204ff40dc0')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['mov.f32 i1.xyzw, {-1.#QNB, 0, -1.#QNB, 0}'],
            (0, 1): ['mov.f16 i1.xyzw, {-1.#QNB, -1.#QNB, 0, 0}'],
            (0, 2): ['mov.f16 i1.xyzw, {1.#QNB, 1.#QNB, 0, 0}'],
            (0, 3): ['mov.f32 i1.xy, {1.#QNB, 0}'],
            (0, 4): ['mov.f32 i1.xyzw, {0, 0, -1.#QNB, 0}'],
        })

    def test_cmov_uses_an_identity_test_and_a_shared_candidate_swizzle(self):
        stream = words('388245fc6af7c589', '38c385a0530c4116', '388244fc6af7c849')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['cmov.nezero.f32 i1.-y-w, pa120.-y-w, {0, 1.5708, 0, 1}, pa18.-y-1'])
        self.assertEqual(matched[1, 0], ['cmov.nezero.f32 i1.-y-w, sa120.-y-w, {0, 1.5708, 0, 1}, sa18.-y-1'])
        self.assertEqual(matched[0, 1], ['cmov8.lezero.f32 r6.xy, r8.xy, {2, 4}, {3.1416, 1.5708}'])
        self.assertEqual(matched[0, 2], ['cmov.nezero.f16 i1.-y-w, pa120.-y-w, {0, 0, 0, 1}, pa18.-y-1'])

    def test_cmov_repeat_state_uses_all_four_moe_slots(self):
        raw = '388375a0530c4116'
        primary, secondary = words('fa100000fd06ff05', raw), words('fa10000f1bffe455', raw)
        matched, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(matched[0, 1][1], 'cmov.nezero.f32 r0.xy, r20.xy, {1, 1}, {1.5259e-05, 3.0519e-05}')
        self.assertEqual(matched[1, 1][1], 'cmov.nezero.f32 r10.xy, r14.xy, {8, 16}, {0.7854, 0.3927}')
        self.assertEqual(len(matched[0, 1]), 4)
        self.assertEqual(len(matched[1, 1]), 4)

    def test_cmov_leaves_reserved_operation_and_types_unresolved(self):
        for raw in ('3883c5a0530c4116', '388346a0530c4116', '388347a0530c4116'):
            with self.subTest(raw=raw):
                matched, report = decode_operands(None, None, words(raw), b'')
                self.assertEqual(matched, {})
                self.assertIn('reason', report)

    def test_vmov_indexed_destination_uses_the_stage_bank_and_scaled_address(self):
        stream = words('388b44a3558c48e4', '3880052303400100')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched, {
            (0, 0): ['cmov.nezero.f16 pa[index2 * 2 + 6].xyzw, r8.xyzw, {2, 4, 8, 16}, {32, 64, 128, 256}'],
            (1, 0): ['cmov.nezero.f16 sa[index2 * 2 + 6].xyzw, r8.xyzw, {2, 4, 8, 16}, {32, 64, 128, 256}'],
            (0, 1): ['mov.f32 o[index1 * 2 + 0].xy, r8.xy'],
            (1, 1): ['mov.f32 o[index1 * 2 + 0].xy, r8.xy'],
        })

    def test_cmov_repeats_adjust_indexed_displacements_without_changing_bank_or_index(self):
        raw = '388b75a333804c10'
        primary, secondary = words('fa100000fd06ff05', raw), words('fa10000f1bffe455', raw)
        matched, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(matched[0, 1][1],
                         'cmov.nezero.f32 pa[index2 * 2 - 6].xy, r20.xy, sa[index1 * 2 - 2].xy, o[index2 * 2 + 10].xy')
        self.assertEqual(matched[1, 1][1],
                         'cmov.nezero.f32 sa[index2 * 2 + 4].xy, r14.xy, sa[index1 * 2 + 2].xy, o[index2 * 2 + 2].xy')

    def test_vmov_immediates_are_invariant_over_repeats_and_fixed_swizzles_resolve(self):
        stream = words('fa100000fd06ff05', '38823520830c0fc0', '3882057888f40fc0', '38820520800c0fc0')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1], ['mov.f32 r6.xy, 0x3f', 'mov.f32 r0.xy, 0x3f',
                                         'mov.f32 r-6.xy, 0x3f', 'mov.f32 r-12.xy, 0x3f'])
        self.assertEqual(matched[0, 2], ['mov.f32 i1.---w, {0, 0, 0, 1}'])
        self.assertEqual(matched[0, 3], ['mov.f32 r6, 0x3f'])

    def test_vmov_prefers_verified_immediate_text_over_the_optional_listing(self):
        raw = '38820520830c0fc0'
        legacy = f'{raw}: VMOV.f32 r6.xy #63'
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=legacy)):
            matched, report = decode_operands('decoder', b'fixture', words(raw), b'')
        self.assertEqual(matched, {(0, 0): ['mov.f32 r6.xy, 0x3f']})
        self.assertEqual(report['native_operands'], 1)

    def test_vmov_direct_registers_keep_their_lane_masks_swizzles_and_banks(self):
        primary = words('fa100000fd06ff05', '38803522030c0f40', '388045f8baf444db')
        secondary = words('fa10000f1bffe455', '38803522030c0f40', '388045f8baf444db')
        matched, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(matched[0, 1][-1], 'mov.f32 pa-12.xy, i-2.xy')
        self.assertEqual(matched[1, 1][-1], 'mov.f32 sa6.xy, i4.xy')
        self.assertEqual(matched[0, 2], ['cmov.nezero.f32 i1.-y-w, r8.-y-w, pa38.-y-1, sa54.-y-1'])
        self.assertEqual(matched[1, 2], ['cmov.nezero.f32 i1.-y-w, r8.-y-w, sa38.-y-1, sa54.-y-1'])

    def test_vmov_extended_destinations_format_table_lanes_and_index_registers(self):
        primary = words('fa100000fd06ff05', '38883521035800c0', '38883522030c00c0', '38880421058c00c0',
                        '388884fa550bd116')
        matched, _ = decode_operands(None, None, primary, b'')
        self.assertEqual(matched[0, 1][-1], 'mov.f32 {0.125, 0.0625}, r0.xy')
        self.assertEqual(matched[0, 2], ['mov.f32 index6, r6.xy', 'mov.f32 index3, r4.xy',
                                         'mov.f32 index0, r2.xy', 'mov.f32 index-3, r0.xy'])
        self.assertEqual(matched[0, 3], ['mov.f16 {2, 4, 8, 16}, r6.xyzw'])
        self.assertEqual(matched[0, 4], ['cmov8.nezero.f16 index4, i1.xyzw, o8.xyz1, o44.xyz1'])

    def test_integer_and_fx10_moves_keep_full_masks_and_type_specific_index_spelling(self):
        stream = words('388001780a0c0f40', '388a0023c58c04c0', '388a0223c58c04c0', '388a0323c58c04c0')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['mov.i16 r3.-y-w, i1.-y-1'])
        self.assertEqual(matched[0, 1], ['mov.i8 pa[index2 + 3].x-z, o[index2 + 3].x-z'])
        self.assertEqual(matched[0, 2], ['mov.i32 pa[index2 * 2 + 3].x-z, o[index2 * 2 + 3].x-z'])
        self.assertEqual(matched[1, 3], ['mov.fx10 sa[index2 * 2 + 6].x-z, o[index2 * 2 + 6].x-z'])

    def test_integer_and_fx10_moves_format_unsigned_table_words_and_fixed_lanes(self):
        stream = words('388a037949e00580', '38820120400c0580', '38820078480c0580')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['mov.fx10 4294967295, 1078530011'],
            (0, 1): ['mov.i16 r3, 1078530011'],
            (0, 2): ['mov.i8 r3.---w, {0, 0, 0, 1}'],
        })

    def test_integer_and_fx10_repeats_scale_only_their_ordinary_register_banks(self):
        primary = words('fa100000fd06ff05', '38cbb2222f10447f', '38cbb3222f10447f')
        matched, _ = decode_operands(None, None, primary, b'')
        self.assertEqual(matched[0, 1][-1], 'cmov8.ltzero.i32 index-5, r22.xyzw, o[index1 * 2 - 2].xyzw, 0x3f')
        self.assertEqual(matched[0, 2][-1], 'cmov8.ltzero.fx10 index-1, r44.xyzw, o[index1 * 2 - 4].xyzw, 0x3f')


class ShaderVectorMadOperandsTests(unittest.TestCase):
    def test_vmad_table_operands_and_internal_swizzles_match_retained_words(self):
        stream = words('18e3818142918041', '183388c251088004', '18b3878042111138')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['mad.f32 o20.xy, {1, 1}, i0.xy, {0, 0}'])
        self.assertEqual(matched[0, 1], ['mad.f32 pa8.x, -{2}, i1.z, i0.z'])
        self.assertEqual(matched[1, 1], ['mad.f32 sa8.x, -{2}, i1.z, i0.z'])
        self.assertEqual(matched[0, 2], ['mad.f32 r16.xyzw, {-1.#QNB, 0, -1.#QNB, 0}, i0.xyzw, i1.xyzw'])

    def test_vmad_repeats_keep_stock_destination_and_use_selected_increment_mode(self):
        stream = words('fa100000fd06ff05', '18a3338042111104', '18a3b38042111104')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1][0], 'mad.f32 r20.xyz, {2, 4, 8}, i0.xyz, i1.xyz')
        self.assertEqual(matched[0, 1][-1], 'mad.f32 r20.xyz, {0.0019531, 0.00097656, 0.00048828}, i3.xyz, i4.xyz')
        self.assertEqual(matched[0, 2][1], 'mad.f32 r20.xyz, {1, 1, 2}, i0.xyz, i1.xyz')

    def test_vmad_resolves_extended_predicates_half_swizzles_and_worklist_joins(self):
        stream = words('18b387804211113f', '18a38384423d1104', '1ca3838042111104',
                       '1da3838042111104', '1ea3838042111104', '1fa3838042111104')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertNotIn((0, 0), matched)
        self.assertEqual(matched[0, 1], ['mad.f32 r16.xyz, {2, 4, 8}, {0.5, 0.5, 0.5}, i1.xyz'])
        self.assertEqual(matched[0, 2], ['!p0 mad.f32 r16.xyz, {2, 4, 8}, i0.xyz, i1.xyz'])
        self.assertEqual(matched[0, 3], ['!p1 mad.f32 r16.xyz, {2, 4, 8}, i0.xyz, i1.xyz'])
        self.assertEqual(matched[0, 4], ['!p2 mad.f32 r16.xyz, {2, 4, 8}, i0.xyz, i1.xyz'])
        self.assertEqual(matched[0, 5], ['Pn mad.f32 r16.xyz, {2, 4, 8}, i0.xyz, i1.xyz'])
        self.assertIn('reason', report)
        stream = words('fa100000fd06ff05', 'f900004000000002', 'fa10000f1bffe455', '18a3b38042111104')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 3][-1], 'mad.f32 r20.xyz, {128, 256, 512}, i0.xyz, i1.xyz')


class ShaderVectorDotOperandsTests(unittest.TestCase):
    def test_vdp_sources_use_full_vector_lanes_independently_of_destination_mask(self):
        stream = words('188380805151a204', '1893c7e05151a204', '1e8380805151a204')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['dot.f32 r10.x, {2, 4, 8}, i1.xyz'],
            (0, 1): ['dot.f32 r10.xyzw, -abs({2, 4, 8, 16}), abs(i1.xyzw)'],
            (0, 2): ['!p2 dot.f32 r10.x, {2, 4, 8}, i1.xyz'],
        })

    def test_vdp_repeats_rotate_destination_lanes_and_use_mode_specific_sources(self):
        stream = words('fa100000fd06ff05', '1883b7005151a204', '189137009f91a204')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 1][1], 'dot.f32 r10.-y, {1, 1, 2}, i1.xyz')
        self.assertEqual(matched[0, 1][-1], 'dot.f32 r10.---w, {0, 1, 1}, i1.xyz')
        self.assertEqual(matched[0, 2][-1], 'dot.f32 i2.---w, pa20.xyzw, i4.xyzw')
        self.assertEqual(matched[1, 2][-1], 'dot.f32 i2.---w, sa20.xyzw, i4.xyzw')

    def test_vdp_ignores_unqualified_clip_bits_resolves_joins_and_guards_table_bounds(self):
        stream = words('189380805151a23f', '188380845151a204')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {(0, 1): ['dot.f32 r10.x, {2, 4, 8}, i1.xyz']})
        self.assertIn('reason', report)
        stream = words('fa100000fd06ff05', 'f900004000000002', 'fa10000f1bffe455', '1883b7005151a204')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 3][-1], 'dot.f32 r10.---w, {128, 256, 512}, i1.xyz')


class ShaderExtendedVectorBankTests(unittest.TestCase):
    def test_vecmad_dp_extended_destinations_use_their_own_repeat_rules(self):
        sequence = ('18bbb58348d11104', '189bb58358d1a204', '18bbb58248d11104', '189bb58158d1a204')
        primary, secondary = words('fa100000fd06ff05', *sequence), words('fa10000f1bffe455', *sequence)
        matched, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(matched[0, 1][1], 'mad.f32 pa[index2 * 2 + 10].xy-w, {1, 1, 0, 4}, i0.xy-w, i1.xy-w')
        self.assertEqual(matched[1, 2][1], 'dot.f32 sa[index2 * 2 + 6].-y, {8, 16, 32, 64}, i1.xyzw')
        self.assertTrue(all(row.startswith('mad.f32 index74,') for row in matched[0, 3]))
        self.assertEqual(matched[0, 4][1], 'dot.f32 {0, 3.3628e+07}, {1, 1, 2, 4}, i1.xyzw')

    def test_vecmad_dp_extended_sources_distinguish_fixed_and_moe_increment_modes(self):
        stream = words('fa100000fd06ff05', '18b335808211113f', '1893b5801151a220')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched[0, 1][-1], 'mad.f32 r20.xy-w, 0x4b, i3.xy-w, i4.xy-w')
        self.assertEqual(matched[0, 2][-1], 'dot.f32 r10.---w, pa[index1 * 2 - 6].xyzw, i1.xyzw')

    def test_vecmad_dp_immediates_and_indexed_sources_follow_worklist_at_branch_join(self):
        stream = words('fa100000fd06ff05', 'f900004000000002', 'fa10000f1bffe455',
                       '18b3b5808211113f', '1893b5801151a220', '1893b5809151a23f')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertTrue(all('0x3f' in row for row in matched[0, 3]))
        self.assertEqual(matched[0, 4][-1], 'dot.f32 r10.---w, pa[index1 * 2 + 6].xyzw, i1.xyzw')
        self.assertEqual(matched[0, 5][-1], 'dot.f32 r10.---w, 0x3f, i1.xyzw')


class ShaderV32NmadOperandsTests(unittest.TestCase):
    def test_v32nmad_dot_widens_sources_without_widening_the_destination_mask(self):
        stream = words('08a6458471040583', '08a6458471047583', '08ae458778c40583')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['mul.f32 r8.xy-w, {3.1416, 1.5708, 0, 0.3927}, sa6.xy-w'])
        self.assertEqual(matched[0, 1], ['dot.f32 r8.xy-w, {3.1416, 1.5708, 0.7854, 0.3927}, sa6.xyzw'])
        self.assertTrue(matched[0, 2][0].startswith('mul.f32 pa[index2 * 2 + 6].xy-w,'))
        self.assertTrue(matched[1, 2][0].startswith('mul.f32 sa[index2 * 2 + 6].xy-w,'))

    def test_v32nmad_high_swizzle_bits_do_not_expand_rows_or_consume_moe_state(self):
        code = words('fa100000fd06ff05', 'f900004000000002', 'fa10000f1bffe455', '08e7f78c511605bb')
        matched, _ = decode_operands(None, None, code, b'')
        self.assertEqual(matched[0, 3], ['mul.f32 r8.xyzw, {0, 1, 2, 0.5}, {-1.#QNB, 0, 1.#QNB, 1}'])

    def test_v32nmad_required_out_of_table_lanes_use_fallback(self):
        stream = words('08a6458471047fc3')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {})
        self.assertIn('reason', report)


class ShaderV16NmadOperandsTests(unittest.TestCase):
    def test_v16nmad_uses_one_packed_half_record_and_preserves_the_stored_mask(self):
        stream = words('10a74584510408e4', '10a74584510478e4', '10a444048104033d')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['mul.f16 r8.xy-w, {2, 4, 0, 16}, {32, 64, 0, 256}'])
        self.assertEqual(matched[0, 1], ['dot.f16 r8.xy-w, {2, 4, 8, 16}, {32, 64, 128, 256}'])
        self.assertEqual(matched[0, 2], ['mul.f16 r8.---w, pa24.---w, i1.---w'])
        self.assertEqual(matched[1, 2], ['mul.f16 r8.---w, sa24.---w, i1.---w'])

    def test_v16nmad_keeps_widened_indexes_and_packed_half_table_destinations(self):
        stream = words('10af46873fc408df', '10ae4605b8c40fc3')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0],
                         ['mul.f16 sa[index2 * 2 + 30].x-zw, pa[index1 * 2 + 6].x-zw, o[index2 * 2 + 30].x-zw'])
        self.assertEqual(matched[0, 1], ['mul.f16 {0, 0, 8, 16}, 0x3f, sa6.--zw'])

    def test_v16nmad_last_table_record_is_valid_for_full_width_without_adjacent_read(self):
        stream = words('08a7408451047fff', '10a7408451047fff')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertNotIn((0, 0), matched)
        self.assertEqual(matched[0, 1], ['dot.f16 r8.x, {1.#QNB, 1.#QNB, 0, 0}, {1.#QNB, 1.#QNB, 0, 0}'])


class ShaderVmad2OperandsTests(unittest.TestCase):
    def test_vmad2_effective_masks_depend_on_precision_and_destination_bank(self):
        stream = words('00a39200510078e4', '04a39200510078e4', '00a392005f4078e4')
        matched, _ = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['mad.f32 r8, r14, {}, {}'],
            (0, 1): ['mad.f16 r8.--zw, r14.--zw, {0, 0, 8, 16}, {0, 0, 128, 256}'],
            (0, 2): ['mad.f32 i1.--z, r14.--z, {0, 0, 2.2044e+12}, {0, 0, 9.4724e+21}'],
        })

    def test_vmad2_uses_independent_source_swizzles_modifiers_and_stage_banks(self):
        stream = words('04a7f7fc5f6c78e4', '00ab928358c078e4')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0],
                         ['mad.f16 i1.xyzw, abs(pa14.zwxy), -abs({4, 4, 16, 16}), -abs({32, 64, 128, 128})'])
        self.assertEqual(matched[1, 0],
                         ['mad.f16 i1.xyzw, abs(sa14.zwxy), -abs({4, 4, 16, 16}), -abs({32, 64, 128, 128})'])
        self.assertEqual(matched[0, 1], ['mad.f32 pa[index2 * 2 + 6].x, r14.x, {513}, {2.2044e+12}'])

    def test_vmad2_ignores_unused_bit_22_and_guards_out_of_table_reads(self):
        stream = words('00e39280514078e4', '00a397805f407fff', '04a397805f407fff')
        matched, report = decode_operands(None, None, stream, b'')
        self.assertEqual(matched, {
            (0, 0): ['mad.f32 r10.x, r14.x, {513}, {2.2044e+12}'],
            (0, 2): ['mad.f16 i1.xyzw, r14.xyzw, {1.#QNB, 1.#QNB, 0, 0}, {1.#QNB, 1.#QNB, 0, 0}'],
        })
        self.assertIn('reason', report)


class ShaderVectorComplexOperandsTests(unittest.TestCase):
    def test_vcomp_mixed_width_table_sources_use_destination_format_and_one_selected_lane(self):
        code = words('308202f040a01185', '30a2027040a01185', '30c2047040a01185')
        matched, _ = decode_operands(None, None, code, b'')
        self.assertEqual(matched, {
            (0, 0): ['rsq.f32.f16 r10.x, -abs({0, 0, 2.2044e+12})'],
            (0, 1): ['rsq.f16.f32 r10.x-z, -abs({0, 0, 8})'],
            (0, 2): ['log.fx10.f32 r10.x-z, -abs(1140867072)'],
        })

    def test_vcomp_repeats_use_seven_bit_banks_and_smlsi_slots_zero_and_two(self):
        words_to_decode = ('308a3013c8201305', '308a30114a602e85')
        primary = words('fa100000fd06ff05', *words_to_decode)
        secondary = words('fa10000f1bffe455', *words_to_decode)
        matched, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(matched[0, 1][-1], 'rcp.f32 pa[index2 * 2 - 16].x, o[index2 * 2 + 6].--z')
        self.assertEqual(matched[1, 1][-1], 'rcp.f32 sa[index2 * 2 + 2].x, o[index2 * 2 + 18].--z')
        self.assertEqual(matched[0, 2][-1], 'rcp.f32 g10.x, moeIteration.--z')

    def test_vcomp_expands_sixteen_rows_and_follows_worklist_at_branch_join(self):
        raw = '3080f20801400f03'
        matched, _ = decode_operands(None, None, words(raw), b'')
        self.assertEqual(len(matched[0, 0]), 16)
        self.assertEqual(matched[0, 0][-1], 'rsq.f32 r50.xy, r90.-y')
        joined = words('fa100000fd06ff05', 'f900004000000002', 'fa10000f1bffe455', raw)
        matched, _ = decode_operands(None, None, joined, b'')
        self.assertEqual(len(matched[0, 3]), 16)
        self.assertEqual(matched[0, 3][0], 'rsq.f32 r26.xy, r60.-y')
        self.assertEqual(matched[0, 3][-1], 'rsq.f32 r20.xy, r66.-y')

    def test_vcomp_reserved_widths_and_table_bounds_use_fallback_while_unused_bits_resolve(self):
        code = words('30e2001040a01185', '3083001040a01185', '3082001840a01f85', '30a2001840a01f85')
        matched, report = decode_operands(None, None, code, b'')
        self.assertEqual(matched, {
            (0, 1): ['rcp.f32 r10.x, {0, 0, 2.2044e+12}'],
            (0, 3): ['rcp.f16.f32 r10.x-z, {0, 0, 0, 0}'],
        })
        self.assertIn('reason', report)


class ShaderI32Mad2OperandsTests(unittest.TestCase):
    def test_i32mad2_retained_words_show_result_format_and_hex_immediates(self):
        raw = 'd0c30200af9f4180'
        helper = f'{raw}: IMAD i0.x i1.x 3 0 [sn=0]'
        with patch('shader_disassembly.run_decoder', return_value=SimpleNamespace(returncode=0, stdout=helper)):
            matched, _ = decode_operands('decoder', b'fixture', words(raw), b'')
        self.assertEqual(matched[0, 0], ['mad.i32.s0 i0.x, i1.x, 0x3, 0x0'])
        stream = words('d0920206800001fc', 'd410038000a1c58d')
        matched, _ = decode_operands(None, None, stream, stream)
        self.assertEqual(matched[0, 0], ['mad.i32.s1 pa0.x, pa0.x, 0x3, i0.x'])
        self.assertEqual(matched[1, 0], ['mad.i32.s1 sa0.x, sa0.x, 0x3, i0.x'])
        self.assertEqual(matched[0, 1], ['p3 mad.i32.s1 r5.x, r7.x, -r11.x, -r13.x'])

    def test_i32mad2_repeat_slots_skip_the_hidden_formatter_operand(self):
        raw = 'd00bb206a0a1df8d'
        primary = words('fa100000fd06ff05', raw)
        secondary = words('fa10000f1bffe455', raw)
        matched, _ = decode_operands(None, None, primary, secondary)
        self.assertEqual(matched[0, 1][1], 'mad.i32.s0 index2, sa13.x, 0x3f, 0xd')
        self.assertEqual(matched[1, 1][0], 'mad.i32.s0 index8, sa10.x, 0x3f, 0xd')

    def test_i32mad2_leaves_reserved_results_raw_while_unused_bits_and_joins_resolve(self):
        code = words('d020020000a1c58d', 'd0000a0000a1c58d', 'd0000c7800a1c58d')
        matched, report = decode_operands(None, None, code, b'')
        self.assertEqual(matched, {
            (0, 1): ['mad.i32.s0 r5.x, r7.x, r11.x, r13.x'],
            (0, 2): ['mad.u32.s0 r5.x, r7.x, r11.x, r13.x'],
        })
        self.assertIn('reason', report)
        code = words('fa100000fd06ff05', 'f900004000000002', 'fa10000f1bffe455', 'd00bb206a0a1df8d')
        matched, _ = decode_operands(None, None, code, b'')
        self.assertEqual(matched[0, 3][0], 'mad.i32.s0 index8, sa10.x, 0x3f, 0xd')
        self.assertEqual(matched[0, 3][-1], 'mad.i32.s0 index5, sa10.x, 0x3f, 0xd')
