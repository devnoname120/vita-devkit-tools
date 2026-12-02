"""Structured English and Japanese validation diagnostics for shader reports."""

from usse import INSTRUCTION, is_extended_moe


SHADER_MESSAGES = {
    'invalid_gxp_file': (
        'error: {path} is not a valid GXP file',
        'エラー: {path}は、有効なGXPファイルではありません',
    ),
    'invalid_gxp_buffer': (
        'error: the supplied buffer does not contain valid GXP data',
        'エラー：指定されたバッファに有効なGXPデータが含まれていません。',
    ),
    'unsupported_gxp_version': (
        'error: gxp version mismatch: expected version 1.4, got version {version}',
        'エラー：GXPバージョンの不一致：予期されたバージョンは1.4、取得したバージョンは{version} ',
    ),
    'invalid_usse': (
        'error: usse program is invalid or corrupt',
        'エラー：usseプログラムが無効または不正です。',
    ),
    'fatal_internal_error': ('fatal internal error', 'fatal internal error'),
    'missing_option_value': (
        "error D0406: missing parameter for '{option}'",
        'error D0406: 「{option}」のパラメータが見つかりません',
    ),
    'invalid_option': (
        "error D0405: '{option}' is not a recognized flag",
        'error D0405: 「{option}」はフラグとして認められていません',
    ),
    'too_many_inputs': (
        "error D0404: too many input files provided. '{file}' could not be added",
        'error D0404: 指定された入力ファイルが多すぎます。「{file}」を追加できませんでした',
    ),
    'invalid_language': (
        "error D0412: '{value}' is not a recognized display language name. Expected 'en' or 'jp'",
        'error D0412: 「{value}」は表示言語名として認められていません。「en」または「jp」が必要です',
    ),
    'input_read_failed': (
        "error D1402: could not open '{path}': {detail}",
        'error D1402: 「{path}」をオープンできませんでした: {detail_jp}',
    ),
    'output_write_failed': (
        "Could not write '{path}': {detail}",
        '「{path}」に書き込めませんでした: {detail}',
    ),
    'truncated_gxp_header': (
        'Truncated GXP header',
        'GXP ヘッダーが途中で切れています',
    ),
    'invalid_gxp_length': (
        'Invalid GXP length {size}',
        'GXP の長さ {size} が無効です',
    ),
    'invalid_gxp_parameters': (
        'GXP parameter table exceeds program',
        'GXP のパラメーターテーブルがプログラムの範囲外です',
    ),
    'invalid_gxp_primary_range': (
        'GXP primary instruction range exceeds program',
        'GXP の1次命令がプログラムの範囲外です',
    ),
    'invalid_gxp_secondary_range': (
        'GXP secondary instruction range exceeds program',
        'GXP の2次命令がプログラムの範囲外です',
    ),
    'invalid_gxp_entry_field': (
        'GXP primary entry field exceeds the program',
        'GXP の1次プログラムの開始位置を示すフィールドがプログラムの範囲外です',
    ),
    'invalid_gxp_varying_header': (
        'GXP {stage} varying header exceeds the program',
        'GXP の{stage_jp}の varying ヘッダーがプログラムの範囲外です',
    ),
    'invalid_gxp_varying_table': (
        'Fragment varying table exceeds the GXP',
        'GXP のフラグメント varying テーブルがプログラムの範囲外です',
    ),
    'invalid_gxp_parameter_name': (
        'GXP parameter name exceeds the program',
        'GXP のパラメーター名がプログラムの範囲外です',
    ),
    'invalid_gxp_table': (
        'GXP {table} table exceeds the program',
        'GXP の{table_jp}テーブルがプログラムの範囲外です',
    ),
    'truncated_gxp_table_header': (
        'Truncated {table} table header',
        'GXP の{table_jp}テーブルのヘッダーが途中で切れています',
    ),
    'missing_gxp_sampler_container': (
        'The GXP has no dependent sampler container',
        'GXP に依存サンプラーコンテナーがありません',
    ),
    'gxp_metadata_mismatch': (
        'GXP fields disagree with native program metadata',
        'GXP のフィールドがキャプチャ内のプログラムメタデータと一致しません',
    ),
    'invalid_captured_shader_stage': (
        'Compiled shader stage disagrees with its captured GXP',
        'コンパイル済みシェーダーのステージがキャプチャ内の GXP と一致しません',
    ),
    'invalid_captured_shader_metadata': (
        'Invalid captured USSE metadata',
        'キャプチャ内の USSE メタデータが無効です',
    ),
    'gxp_sdb_mismatch': (
        'SDB source or binary GUID differs from the GXP',
        'SDB のソースまたはバイナリ GUID が GXP と一致しません',
    ),
    'capture_sdb_mismatch': (
        'The capture has no GXP matching the SDB source and binary GUIDs',
        'キャプチャ内に SDB のソース GUID とバイナリ GUID に一致する GXP がありません',
    ),
    'sdb_load_failed': (
        'Warning: failed to load sdb file  {path}',
        '警告：sdbファイルのロードに失敗しました  {path}',
    ),
    'sdb_parse_failed': (
        'Warning: failed to parse sdb file  {path}',
        '警告：sdbファイルの解析に失敗しました  {path}',
    ),
    'sdb_invalid': (
        "Invalid shader debug database '{path}': {detail}",
        'シェーダーデバッグデータベース「{path}」の解析に失敗しました: {detail}',
    ),
}


class ShaderDiagnostic(ValueError):
    def __init__(self, kind, *, location='', **fields):
        self.kind = kind
        self.fields = fields
        self.location = location
        super().__init__(self.text('en'))

    def text(self, language):
        return SHADER_MESSAGES[self.kind][language == 'jp'].format(**self.fields) + self.location


class UnsupportedGxpVersion(ShaderDiagnostic):
    def __init__(self, major, minor):
        self.version = f'{major}.{minor}'
        super().__init__('unsupported_gxp_version', version=self.version)


def validate_gxp_version(data):
    if len(data) >= 6 and (data[4] != 1 or data[5] < 4):
        raise UnsupportedGxpVersion(data[4], data[5])


_VTST_LISTING_COMPARISONS = frozenset((5, 6, 16, 17, 18, 20, 24, 25, 26))
_SOP2_COLOR_FACTORS = ((0, 5, 6, 8, 9, 2, 24), (0, 5, 6, 8, 9, 2, 25))
_SOP2_ALPHA_FACTORS = ((0, 8, 9, 24), (0, 8, 9, 25))
_SOP3_FACTORS = (0, 2, 5, 8, 4, 7, 6, 9)
_SOP3_ALPHA_FACTORS = (0, 7, 8, 9)
_SOP2M_FACTORS = (0, 2, 5, 8, None, None, 6, 9)


def _missing_named_register(index):
    # The stock SGX543 formatter has no names at 35, 44 or above 45.
    return index < 0 or index in (35, 44) or index >= 46


def _special_name(extended, bank, number):
    # Extended bank 1 with bit 6 selects the named special-register catalogue.
    if extended and bank == 1 and number & 64:
        return number & 63
    return None


def _blend_used_sources(operation, factor1, factor2, complement1, complement2, source_complement=False):
    if operation in (2, 3):
        return True, True
    if not source_complement and not complement1 and not complement2 and (factor1, factor2) in ((6, 0), (0, 5)):
        return True, True
    used1 = used2 = False
    for base, factor, complement in ((1, factor1, complement1), (2, factor2, complement2)):
        if not complement and factor == 0:
            continue
        if base == 1:
            used1 = True
        else:
            used2 = True
        if factor == 2:
            used1 = used2 = True
        elif factor in (5, 8):
            used1 = True
        elif factor in (6, 9, 24):
            used2 = True
    return used1, used2


def unformatted_usse_listing_instruction(low, high):
    """Check valid SGX543 instructions whose stock listing formatter aborts."""
    family = high >> 27
    if family in (0x16, 0x17, 0x18):
        return True
    if family == 0x11:
        return bool(high & 0x200c00)
    if family in (9, 15):
        code = ((high >> 10) & 3) | (((high >> 8) & 3) << 2) | ((high >> 3) & 16)
        return code not in _VTST_LISTING_COMPARISONS
    if family == 0x1f:
        return is_extended_moe(high) or high & 0xff700000 in (0xfb400000, 0xfc400000)
    return False


def _usse_named_operands(low, high):
    """Return (repeat, fixed_names, moe_entries) consumed by the stock listing."""
    family = high >> 27
    if family == 0x1f:
        pc_control = high & 0xf87001c0
        if high & 0xff300000 == 0xfc200000 or pc_control == 0xf8000100:
            name = _special_name(high & 0x80000, high & 3, (low >> 21) & 0x7f)
            return 1, (name,) if name is not None else (), ()
        if pc_control == 0xf80000c0:
            name = _special_name(high & 0x20000, low >> 30, (low >> 7) & 0x7f)
            return 1, (name,) if name is not None else (), ()
        return 1, (), ()

    if family in (0, 1, 2, 3, 4, 5, 7, 0x16, 0x17, 0x18, 0x1b) or not high & 0xb0000:
        return 1, (), ()

    dest = _special_name(high & 0x80000, high & 3, (low >> 21) & 0x7f)
    src1 = _special_name(high & 0x20000, low >> 30, (low >> 7) & 0x7f)
    src2 = _special_name(high & 0x10000, (low >> 28) & 3, low & 0x7f)
    if dest is None and src1 is None and src2 is None:
        return 1, (), ()

    fixed = ()
    if family == 0x06:
        repeat, slots = 1 + ((high >> 12) & 15), ((dest, 0), (src1, 2))
    elif family == 0x08:
        # 6-bit float/fx10 VPCK sources only index the constant table, never bank 5.
        repeat = 1 + ((high >> 12) & 15)
        slots = ((dest, 0), (src1, 2)) if (high >> 9) & 7 < 5 else ((dest, 0),)
    elif family in (0x09, 0x0f):
        repeat = 1 + ((high >> 12) & 3)
        unit, alu = (low >> 18) & 3, (low >> 14) & 15
        unary = unit == 0 and 4 <= alu <= 7
        second_slot = 1 if unit in (0, 2) else 3
        slots = (((dest, 0),) if family == 0x0f else ()) + ((src1, 2),) + (() if unary else ((src2, second_slot),))
    elif 0x0a <= family <= 0x0d:
        repeat, slots = 1 + ((high >> 12) & 15), ((dest, 0), (src1, 2), (src2, 3))
    elif family == 0x0e:
        repeat, slots = 1 + ((high >> 12) & 15), ((dest, 0), (src1, 2))
    elif family == 0x10:
        f1_index, f2_index = (high >> 6) & 7, (high >> 3) & 7
        if 7 in (f1_index, f2_index):
            return 1, (), ()
        # Packed blend and byte-MAD formatters do not apply MOE offsets to bank 5.
        cu1, cu2 = _blend_used_sources((low >> 18) & 3, _SOP2_COLOR_FACTORS[0][f1_index],
                                       _SOP2_COLOR_FACTORS[1][f2_index], bool(high & 0x1000000),
                                       bool(high & 0x8000), bool(low & 0x100000))
        au1, au2 = _blend_used_sources((low >> 16) & 3, _SOP2_ALPHA_FACTORS[0][(high >> 20) & 3],
                                       _SOP2_ALPHA_FACTORS[1][(high >> 9) & 3], bool(high & 0x800),
                                       bool(high & 4))
        return 1, tuple(n for n in (dest, src1 if cu1 or au1 else None, src2 if cu2 or au2 else None) if n is not None), ()
    elif family == 0x11:
        if high & 0x200c00:
            return 1, (), ()
        f2, c2 = _SOP3_FACTORS[(high >> 3) & 7], bool(high & 0x8000)
        cu1, cu2 = _blend_used_sources((high >> 20) & 3, _SOP3_FACTORS[(high >> 6) & 7], f2,
                                       bool(high & 0x1000000), c2)
        au1, au2 = _blend_used_sources((high >> 9) & 3, _SOP3_ALPHA_FACTORS[(high >> 12) & 3], f2,
                                       bool(high & 0x4000), c2)
        return 1, tuple(n for n in (dest, src1 if cu1 or au1 else None, src2 if cu2 or au2 else None) if n is not None), ()
    elif family == 0x12:
        f1, f2 = _SOP2M_FACTORS[(high >> 6) & 7], _SOP2M_FACTORS[(high >> 3) & 7]
        if f1 is None or f2 is None:
            return 1, (), ()
        color_op, alpha_op = (high >> 20) & 3, (high >> 9) & 3
        c1, c2 = bool(high & 0x1000000), bool(high & 0x8000)
        u1, u2 = _blend_used_sources(color_op, f1, f2, c1, c2)
        if high & 0x800 and color_op != alpha_op:
            au1, au2 = _blend_used_sources(alpha_op, f1, f2, c1, c2)
            u1, u2 = u1 or au1, u2 or au2
        return 1, tuple(n for n in (dest, src1 if u1 else None, src2 if u2 else None) if n is not None), ()
    elif family in (0x13, 0x19):
        return 1, tuple(n for n in (dest, src1, src2) if n is not None), ()
    elif family == 0x14:
        # I16MAD queries special-register format flags on unexpanded src1/src2 first.
        repeat = 1 + ((high >> 12) & 7)
        fixed = tuple(n for n in (src1, src2) if n is not None)
        slots = ((dest, 0), (src1, 2), (src2, 3))
    elif family in (0x15, 0x1a):
        repeat, slots = 1 + ((high >> 12) & 7), ((dest, 0), (src1, 2), (src2, 3))
    elif family == 0x1c:
        # SMP displays the sampler in every mode and LOD in Bias/Replace/Grad, both on slot 0.
        repeat = 1 + ((high >> 12) & 3)
        slots = ((src1, 0), (src2, 0)) if high & 0x300 else ((src1, 0),)
    elif family == 0x1d:
        repeat = 1 + ((high >> 12) & 15) if high & 0x200000 else 1
        slots = ((src1, 2),)
    elif family == 0x1e:
        repeat = 1 + ((high >> 12) & 15) if high & 0x200000 else 1
        slots = ((src1, 2), (src2, 3))
    else:
        return 1, (), ()

    present = tuple((name, slot) for name, slot in slots if name is not None)
    if repeat == 1:
        return 1, fixed + tuple(name for name, _ in present), ()
    return repeat, fixed, present


def missing_usse_register_name(low, high):
    """Check the unexpanded named operands consumed by the stock listing formatter."""
    _, fixed, _ = _usse_named_operands(low, high)
    return any(_missing_named_register(index) for index in fixed)


def missing_repeated_usse_register_name(stream):
    """Check MOE-expanded named special registers when repeat state is known."""
    words = tuple(INSTRUCTION.iter_unpack(stream))
    pending = []
    for index, (low, high) in enumerate(words):
        repeat, _, repeated = _usse_named_operands(low, high)
        if repeated:
            pending.append((index, repeat, repeated))
    if not pending:
        return False

    from shader_disassembly import propagate_moe_states

    states, _ = propagate_moe_states(stream, words)
    for index, repeat, repeated in pending:
        offsets = states[index]
        if offsets is not None and any(_missing_named_register(name + step[slot])
                                       for step in offsets[:repeat] for name, slot in repeated):
            return True
    return False


missing_repeated_sample_register_name = missing_repeated_usse_register_name
