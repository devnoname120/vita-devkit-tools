"""Associate the open-source operand listing with stored USSE instructions."""
import heapq
import re
import struct
import subprocess
from collections import defaultdict
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from tempfile import TemporaryDirectory

from shader_analysis import (VDUAL_SCALAR_SOURCES, VDUAL_VECTOR_SOURCES, operations,
                             reserved_usse, reserved_vdual)
from shader_debug import disassembly_sources
from usse import INSTRUCTION, instruction_ends, is_extended_moe, is_link_restore, is_link_save


OPERAND_LINE = re.compile(r'^\s*([0-9a-fA-F]{16}):\s+(\S.*)$')
LOAD_DESTINATION = re.compile(r'\bLDR (?P<register>(?:pa|sa|r)\d+)\.\?(?= \()')
LOAD_WIDTH = re.compile(r' \[(\d+) bytes\]$')
GLOBAL_TEST = re.compile(r'\bCMP\.equal\.u16 p[0-3] (?P<register>INVALID\d+)(?=\.x )')
SMP2D_SCALAR_DESTINATION = re.compile(r'\bSMP2d\.\S+ (?:r|pa|sa)\d+\.x(?= )')
VTST_PADDED_COMPONENT = re.compile(r'\.-{1,3}[xyzw](?= |$)')
HELPER_INVALID_REGISTER = re.compile(r'\bINVALID\d+\.[xyzw]+\b')
HELPER_CONSTANT_REGISTER = re.compile(r'\bc\d+\.[xyzw]+\b')
STOCK_RELATIVE_BRANCH = re.compile(r'^(?:(?:p[0-3]|!p[01]|Pn) )?br #')
STOCK_FRAGMENT_DISCARD = re.compile(r'^(?:(?:!p[01]|p0) )?kill$')
HELPER_IMMEDIATE_MOVE = re.compile(r'\bMOV .+ #[+-]?(?:0[xX][0-9a-fA-F]+|[0-9]+)(?= |$)')
HELPER_DEPTHF_SOURCES = re.compile(r'\bDEPTHF (?:[a-z]+\d+(?:\.[xyzw]+)? ){2}[a-z]+\d+(?:\.[xyzw]+)?(?= |$)')
I16MAD_LINE = re.compile(r'^(?:(?:p[01]|!p0) )?IMAD16 ')
I32MAD_LINE = re.compile(r'^(?:(?:p[01]|!p0) )?IMAD2 ')
SPLIT_SOP = ('SOP2:', 'SOP2M:', 'SOP3:')
PACKED_BLEND_PLACEHOLDERS = {0x10: 'SOP2:', 0x12: 'SOP2M:'}
SOP_OPERATIONS = ('FADD', 'FSUB', 'FMIN', 'FMAX')
SOP_FACTORS = {0: '0', 2: 'src1', 3: 'src1.a', 6: 'src2', 7: 'src2.a'}
SOP2M_OPERATIONS = ('add', 'sub', 'min', 'max')
SOP2M_FACTORS = (0, 2, 5, 8, None, None, 6, 9)
SOP2_COLOR_FACTORS = ((0, 5, 6, 8, 9, 2, 24), (0, 5, 6, 8, 9, 2, 25))
SOP2_ALPHA_FACTORS = ((0, 8, 9, 24), (0, 8, 9, 25))
SOP3_FACTORS = (0, 2, 5, 8, 4, 7, 6, 9)
SOP3_ALPHA_FACTORS = (0, 7, 8, 9)
SMP_DIMENSIONS = ('1D', '2D', 'Cube')
SMP_LOD_MODES = ('', 'Bias', 'Replace', 'Grad')
SMP_RESULT_TYPES = ('', None, '.f16', '.f32')
SMP_SIDEBAND = ('', '.rsd', '.info', '.irsd')
VPCK_FORMATS = ('u8', 's8', 'o8', 'u16', 's16', 'f16', 'f32', 'fx10')
VPCK_UPPER_PAIR_LANES = str.maketrans('zw', 'xy')
MEMORY_ADDRESS_FORMS = ('a', 'l', 't')
MEMORY_ACCESS_WIDTHS = (32, 16, 8, 64)
VBW_OPERATIONS = (('and', 'or'), ('xor', None), ('shl', 'rol'), ('shr', 'asr'))
VDUAL_SCALAR_OPERATIONS = ('mad', 'add', 'mul', 'subflr', 'exp', 'log')
VDUAL_VECTOR_OPERATIONS = ('mad', 'dot', 'dot', 'mul', 'add', 'mov', 'rsq', 'rcp')
VDUAL_PRIMARY_ROUTES = (
    ((3,), (0,), (1,), (2,)),
    ((3, 1), (0, 3), (0, 1), ()),
    ((3, 1, 2), (0, 3, 2), (0, 1, 3), (0, 1, 2)),
)
VDUAL_SECONDARY_ROUTES = {
    (1, 1): ((0,), (3,), (3,), (3,)),
    (1, 2): ((0, 1), (3, 1), (0, 3), (1, 3)),
    (1, 3): ((0, 1, 2), (3, 1, 2), (0, 3, 2), (0, 3, 1)),
    (2, 1): ((0,), (1,), (3,), ()),
    (2, 2): ((0, 2), (1, 2), (2, 3), ()),
    (3, 1): ((0,), (1,), (2,), (3,)),
}
VDUAL_SWIZZLES = (
    (
        ('xxxx', 'yyyx', 'zzzx', 'wwwx', 'xyzx', 'yzwx', 'xxyx', 'xyxx',
         'yyxx', 'yyzx', 'zxyx', 'xzyx', '000x', 'hhhx', '111x', '222x'),
        ('xyyx', 'yxyx', 'xxzx', 'yxxx', 'xy0x', 'x10x', 'xzyx', 'yzxx',
         'zyxx', 'zzyx', 'xy1x', 'hhhh', 'hhhh', 'hhhh', 'hhhh', 'hhhh'),
    ),
    (
        ('xxxx', 'yyyy', 'zzzz', 'wwww', 'xyzw', 'yzww', 'xyzz', 'xxyz',
         'xyxy', 'xywz', 'zxyw', 'zwzw', '0000', 'hhhh', '1111', '2222'),
        ('yzxw', 'zwxy', 'xzwy', 'yyww', 'wyzw', 'wzwz', 'xyzx', 'zzww',
         'xwzx', 'yyyx', 'yyyz', 'zwzw', 'yzxz', 'xxyy', 'xzww', 'xyz1'),
    ),
)
VTST_FLOAT_OPERATIONS = ('add', 'frc', 'rcp', 'rsq', 'log', 'exp', 'dot',
                         'min', 'max', 'dsx', 'dsy', 'mul', 'sub')
VTST_INTEGER_OPERATIONS = (
    {6: ('add', 'i16'), 7: ('sub', 'i16'), 8: ('mul', 'i16'),
     9: ('add', 'u16'), 10: ('sub', 'u16'), 11: ('mul', 'u16'),
     12: ('add', 'i32'), 13: ('add', 'u32'), 14: ('sub', 'i32'), 15: ('sub', 'u32')},
    {0: ('add', 'u8'), 1: ('sub', 'u8'), 2: ('add', 'u8'), 3: ('sub', 'u8'),
     4: ('mul', 'u8'), 5: ('mul', 'u8'), 6: ('mul', 'u8'), 7: ('add', 'u8'),
     8: ('sub', 'u8'), 9: ('sablnd', 'u8')},
    {0: ('and', 'u32'), 1: ('or', 'u32'), 2: ('xor', 'u32'), 3: ('shl', 'u32'),
     4: ('shr', 'u32'), 5: ('rol', 'u32'), 7: ('asr', 'u32')},
)
VTST_COMPARISONS = {
    5: ('le', 'lezero'), 6: ('ge', 'gezero'), 16: (None, 'always'), 17: (None, 'poszero'),
    18: (None, 'negzero'), 20: ('eq', 'eqzero'), 24: ('ne', 'nezero'),
    25: ('lt', 'ltzero'), 26: ('gt', 'gtzero'),
}
VTST_LANES = ('x', 'y', 'z', 'w', 'xyzw', 'xyzw', 'xyzw', 'xy')
VTST_REDUCTIONS = ('', '', '', '', '.andall', '.orall', '', '.or2')
BRANCH_PREDICATES = ('', 'p0', 'p1', 'p2', 'p3', '!p0', '!p1', 'pn')
MAD_PREDICATES = ('', 'p0 ', 'p1 ', '!p0 ')
DIRECT_REGISTER_PREFIXES = ('r', 'o', 'pa', 'sa')
SECONDARY_REGISTER_PREFIXES = ('r', 'o', 'sa', 'sa')
ZERO_REPEAT_OFFSETS = (0, 0, 0, 0)
DEFAULT_REPEAT_OFFSETS = tuple((step,) * 4 for step in range(16))
# The first two words of each SGX543 constant table record.
SGX543_CONSTANT_WORDS = (
    (0x00000000, 0x00000000), (0x00000000, 0x3f800000), (0x3f800000, 0x00000000),
    (0x3f800000, 0x3f800000), (0x40000000, 0x40800000), (0x41000000, 0x41800000),
    (0x42000000, 0x42800000), (0x43000000, 0x43800000), (0x44000000, 0x44800000),
    (0x45000000, 0x45800000), (0x46000000, 0x46800000), (0x47000000, 0x47800000),
    (0x3f000000, 0x3e800000), (0x3e000000, 0x3d800000), (0x3d000000, 0x3c800000),
    (0x3c000000, 0x3b800000), (0x3b000000, 0x3a800000), (0x3a000000, 0x39800000),
    (0x39000000, 0x38800000), (0x38000000, 0x37800000), (0x402df854, 0x3ebc5ab2),
    (0x3fb504f3, 0x3f3504f3), (0x40490fdb, 0x3fc90fdb), (0x3f490fdb, 0x3ec90fdb),
    (0x40c90fdb, 0x41490fdb), (0x41c90fdb, 0x00000000), (0x37800000, 0x38000000),
    (0x37800080, 0x38000100), (0x35d00d01, 0x37b60b61), (0x39888889, 0x3b2aaaab),
    (0x3caaaaab, 0x3e000000), (0x3f000000, 0x3f800000), (0x00000000, 0x3c000000),
    (0x00000000, 0x00000000), (0x3c003c00, 0x3c003c00), (0x44004000, 0x4c004800),
    (0x54005000, 0x5c005800), (0x64006000, 0x6c006800), (0x74007000, 0x00007800),
    (0x34003800, 0x2c003000), (0x24002800, 0x1c002000), (0x14001800, 0x0c001000),
    (0x04000800, 0x00000000), (0x35e2416f, 0x00000000), (0x39a83da8, 0x00000000),
    (0x3e484248, 0x36483a48), (0x4a484648, 0x00004e48), (0x00000000, 0x00000000),
    (0x00000000, 0x19550c44), (0x30002555, 0x3c003800), (0x00000000, 0x00000000),
    (0x00000000, 0x00000000), (0x00000000, 0x00000000), (0x00000000, 0x00000000),
    (0x00000000, 0x00000000), (0x00000000, 0x00000000), (0xffffffff, 0x00000000),
    (0xffffffff, 0x00000000), (0xffffffff, 0x00000000), (0xffffffff, 0x00000000),
    (0x7fff7fff, 0x00000000), (0x7fff7fff, 0x00000000), (0x7fff7fff, 0x00000000),
    (0x7fff7fff, 0x00000000),
)
VMOV_CONSTANT_SWIZZLES = ('xxxx', 'yyyy', 'zzzz', 'wwww', 'xyzw', 'yzww', 'xyzz', 'xxyz',
                          'xyxy', 'xywz', 'zxyw', 'zwzw', 'yzxz', 'xxyy', 'xzww', 'xyz1')
VMOV_DATA_TYPES = ('i8', 'i16', 'i32', 'fx10', 'f16', 'f32')
FLOAT_SWIZZLE_LITERALS = {'-': '0', '0': '0', '1': '1', '2': '2', 'h': '0.5'}
VECTOR_PREDICATES = ('', 'p0', 'p1', 'p2', '!p0', '!p1', '!p2', 'Pn')
VNMAD_OPERATIONS = ('mul', 'add', 'frc', 'dsx', 'dsy', 'min', 'max', 'dot')
VCOMP_OPERATIONS = ('rcp', 'rsq', 'log', 'exp')
VMAD2_PREDICATES = ('', 'p0', '!p0', 'Pn')
VMAD2_SWIZZLES = (
    ('xxxx', 'yyyy', 'zzzz', 'wwww', 'xyzw', 'yzxw', 'xyww', 'zwxy'),
    ('xxxx', 'yyyy', 'zzzz', 'wwww', 'xyzw', 'xyyz', 'yyww', 'wyzw'),
    ('xxxx', 'yyyy', 'zzzz', 'wwww', 'xyzw', 'xzww', 'xxyz', 'xyzz'),
)
# Standard and extended swizzles, in vec3 and vec4 order.
VMAD_SWIZZLES = (
    (
        ('xxxx', 'yyyx', 'zzzx', 'wwwx', 'xyzx', 'yzwx', 'xxyx', 'xyxx',
         'yyxx', 'yyzx', 'zxyx', 'xzyx', 'yzxx', 'zyxx', 'zzyx', 'xy1x'),
        ('xyyx', 'yxyx', 'xxzx', 'yxxx', 'xy0x', 'x10x', '000x', '111x',
         'hhhx', '222x', 'x00x', 'hhhh', 'hhhh', 'hhhh', 'hhhh', 'hhhh'),
    ),
    (
        ('xxxx', 'yyyy', 'zzzz', 'wwww', 'xyzw', 'yzww', 'xyzz', 'xxyz',
         'xyxy', 'xywz', 'zxyw', 'zwzw', 'yzxz', 'xxyy', 'xzww', 'xyz1'),
        ('yzxw', 'zwxy', 'xzwy', 'yyww', 'wyzw', 'wzwz', 'xyzx', 'zzww',
         'xwzx', 'yyyx', 'yyyz', 'xzyw', 'xxxy', 'zyxw', 'yyzz', 'zzzy'),
    ),
)
SGX543_SPECIAL_REGISTERS = tuple(f'g{i}' for i in range(16)) + (
    'backFaceControl', 'pipeNumber', 'outputBase', 'sequenceNumber', 'invalidInstanceMask',
    'taskId', 'slotNumber', 'pixelX', 'pixelY', 'instanceNumberInSlot', 'moeIteration',
    'taskQueue0', 'taskQueue1', 'taskQueue2', 'taskQueue3', 'taskQueue4', 'taskQueue5', 'taskQueue6',
    'taskType', None, 'edgeMask0', 'edgeMask1', 'edgeMask2', 'edgeMask3', 'instanceNumberInTask',
    'secondaryAttributeSize', 'batchNumber', 'tileXY', None, 'coreNumber',
)


def is_stock_scalar_smbo(high):
    # The stock SGX543 profile disables the register-source MOE decoder.
    # A marked SMBO still prints four scalar bases, including when its source bank extensions are set.
    operand_bits = 0xfffff if high & 0x80000 else 0x4ffff
    return high & ~operand_bits == 0xfb100000


def is_direct_smlsi(high):
    return high & ~0x4ffff == 0xfa100000


def is_direct_setfc(low, high):
    return high & ~0x40000 == 0xfd100000 and not low & ~0x101


def operand_rows(text):
    for line in text.splitlines():
        match = OPERAND_LINE.fullmatch(line)
        if match and not match[2].startswith(('error:', 'SPEC category:')):
            yield int(match[1], 16), match[2].rstrip()


def operands_at_offsets(text, primary, secondary):
    positions = defaultdict(list)
    ordered = []
    complex_order = False
    for program, stream in ((1, secondary), (0, primary)):
        for index, (word, decoded) in enumerate(zip(struct.iter_unpack('<Q', stream), operations(stream))):
            if decoded.branch is not None or decoded.issue is None or decoded.name == 'KILL':
                complex_order = True
            key = (program, index)
            raw, = word
            positions[raw].append((key, decoded))
            ordered.append((raw, key))

    evidence = defaultdict(list)
    observed = []
    for raw, row in operand_rows(text):
        if raw in positions:
            evidence[raw].append(row)
            observed.append((raw, row))

    factors = {}
    matched = {}
    for raw, entries in positions.items():
        readings = evidence[raw]
        if not readings:
            continue
        if len(entries) == 1:
            matched[entries[0][0]] = readings
        rows_per_word, remainder = divmod(len(readings), len(entries))
        # Vita3K prints the color and alpha operations of one stored SOP
        # instruction on two lines. Unlike repeats these share its offset.
        split_label = entries[0][1].name + ':'
        split = split_label in SPLIT_SOP and all(row.startswith(split_label) for row in readings)
        if not remainder and rows_per_word and (
                all(rows_per_word in (1, op.repeat) for _, op in entries) or (split and rows_per_word == 2)):
            factors[raw] = rows_per_word

    # For repeated instructions with different decoded register operands,
    # require the complete listing to agree with the stored traversal order.
    # Expanded repeats are separate lines with the same instruction word.
    expected = [(raw, key) for raw, key in ordered for _ in range(factors.get(raw, 0))]
    actual = [(raw, row) for raw, row in observed if raw in factors]
    if [raw for raw, _ in expected] == [raw for raw, _ in actual]:
        groups = defaultdict(list)
        for (_, key), (_, row) in zip(expected, actual):
            groups[key].append(row)
        for raw, entries in positions.items():
            if raw not in factors:
                continue
            lists = {tuple(groups[key]) for key, _ in entries}
            if not complex_order or len(lists) == 1:
                matched.update((key, groups[key]) for key, _ in entries)
    return matched


def captured_analysis_image(data, primary, secondary):
    """Build a private decoder input from captured words and their source metadata."""
    image = bytearray(data)
    for (count, field), stream in zip(((0x3c, 0x40), (0x44, 0x48)), (primary, secondary)):
        if len(stream) % INSTRUCTION.size:
            raise ValueError('Captured USSE stream is not word-aligned')
        if stream:
            image.extend(bytes(-len(image) % INSTRUCTION.size))
            start = len(image)
            image.extend(stream)
        else:
            start = field
        struct.pack_into('<II', image, count, len(stream) // INSTRUCTION.size, start - field)
        if field == 0x48:
            after = start + len(stream) if stream else 0x4c
            struct.pack_into('<I', image, 0x4c, after - 0x4c)
    struct.pack_into('<I', image, 8, len(image))
    return bytes(image)


def run_decoder(executable, file, data):
    file.write_bytes(data)
    return subprocess.run([str(executable), str(file)], capture_output=True, text=True,
                          encoding='utf-8', errors='replace', timeout=15, check=False)


def recover_phase_operands(executable, file, data, listing, primary, secondary, matched):
    if not primary or not secondary or len(data) < 0x50:
        return {}
    words = [[raw for raw, in struct.iter_unpack('<Q', stream)] for stream in (primary, secondary)]
    shared = set(words[0]).intersection(words[1])
    emitted = {raw for raw, _ in operand_rows(listing)}
    if not any((program, index) not in matched and word in shared and word in emitted
               for program, stream in enumerate(words) for index, word in enumerate(stream)):
        return {}
    relative, = struct.unpack_from('<I', data, 0x48)
    if relative < 4:
        return {}

    # Disable one phase at a time in private copies of the decoder input.
    # The two listings are evidence only if their original-order union is
    # byte-for-byte equal to the unmodified program's listing.
    primary_image = bytearray(data)
    secondary_image = bytearray(data)
    struct.pack_into('<I', primary_image, 0x44, 0)
    struct.pack_into('<I', primary_image, 0x4c, relative - 4)
    struct.pack_into('<I', secondary_image, 0x3c, 0)
    try:
        first = run_decoder(executable, file, secondary_image)
        second = run_decoder(executable, file, primary_image)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if first.returncode or second.returncode or first.stdout + second.stdout != listing:
        return {}
    resolved = operands_at_offsets(first.stdout, b'', secondary)
    resolved.update(operands_at_offsets(second.stdout, primary, b''))
    return {key: rows for key, rows in resolved.items() if key not in matched}


def relative_control_labels(stream, words):
    # Stock numbers the visible issues in a single stage. Expanded repeats
    # advance the ordinal, while co-issued parts share one ordinal.
    ordinals = []
    visible = []
    targets = {}
    ordinal = 0
    decoded = operations(stream)
    boundaries = [index for index, op in enumerate(decoded) if op.phase_boundary]
    main_phase = None
    if boundaries:
        boundary = boundaries[0]
        if (len(boundaries) != 1 or boundary < 2 or words[0] != (0, 0xfa442100)
                or words[boundary - 1][1] & 0xff300000 != 0xf9300000
                or words[boundary] != (0, 0xf8040140) or words[boundary + 1] != (0, 0xfa440700)):
            return {}
        main_phase = boundary + 1
    prologue = main_phase is not None or bool(words and words[0] in ((0, 0xfa440100), (0, 0xfa440700)))
    for index, ((low, high), op) in enumerate(zip(words, decoded)):
        family = high >> 27
        if family < 0x16 or family in (0x19, 0x1a, 0x1c, 0x1d, 0x1e):
            if reserved_usse(low, high) or family == 0x11 and sop3_has_alternate_result(high):
                return {}
            count = op.repeat
        elif (index == 0 and prologue) or index == main_phase:
            count = 0
        elif (high & ~0x07800a00 == 0xf8000040 and not low & ~0xfffff):
            target = op.call if high & 0x200 else op.branch
            if target is None or not 0 <= target < len(words) or (prologue and target == 0):
                return {}
            if main_phase is not None and (op.call is not None or (index < main_phase) != (target < main_phase)):
                return {}
            if target != index or not high & 0x200:
                targets[index] = target
            count = 1
        elif (op.name in ('IDF', 'WDF') or is_direct_smlsi(high) or is_stock_scalar_smbo(high)
              or is_direct_setfc(low, high)
              or high & 0xfff0f000 == 0xfb205000 and high & 0x10000 and (low >> 28) & 3 == 2):
            count = 0
        elif (high & ~0x07800800 == 0xf8000080 or is_link_save(low, high) or is_link_restore(low, high)
              or high & 0xf87001c0 == 0xf8000140
              or high & 0xff300000 == 0xf9300000
              or high & 0xff300000 in (0xf8300000, 0xfb300000, 0xfc200000)):
            count = 1
        else:
            return {}
        ordinals.append(ordinal)
        visible.append(count != 0)
        ordinal += count
    labels = {index: ordinals[target] for index, target in targets.items()
              if words[index][1] & 0x200 or visible[target]}
    if main_phase is not None:
        entries = {op.branch for op in decoded if op.branch is not None}
        for index, target in targets.items():
            following = target + 1
            # A lone hidden SMLSI at a block entry shares the next visible ordinal.
            if (not visible[target] and is_direct_smlsi(words[target][1]) and not decoded[target].terminal
                    and following < len(words) and visible[following] and following not in entries
                    and not decoded[following].phase_boundary):
                labels[index] = ordinals[target]
    return labels


def native_special_operands(primary, secondary):
    operands = {}
    for program, stream in enumerate((primary, secondary)):
        prefixes = SECONDARY_REGISTER_PREFIXES if program else DIRECT_REGISTER_PREFIXES
        words = tuple(INSTRUCTION.iter_unpack(stream))
        formats = packed_format_states(stream, words)
        relative_labels = None
        for index, ((low, high), packed_formats) in enumerate(zip(words, formats)):
            nosched = ' nosched' if high & 0x800 else ''
            if low == 0 and high & ~0x803 == 0xf9200000:
                operands[program, index] = [f'WDF drc{high & 3}{nosched}']
            elif high & 0xf87001c0 == 0xf8000140:
                # Stock prints no operand, predicate or flag suffix for NOP.
                operands[program, index] = ['nop']
            elif high & 0xff300000 == 0xf9300000:
                predicate = ('', '!p0 ', '!p1 ', 'p0 ')[(high >> 9) & 3]
                operands[program, index] = [f'{predicate}kill']
            elif high & 0xf87801c0 == 0xf8000000:
                mnemonic = 'ba.savelink' if high & 0x200 else 'ba'
                operands[program, index] = [f'{pc_control_predicate(high)}{mnemonic} {low & 0xfffff:#x}']
            elif high & ~0x07800800 == 0xf8000240 and not low & ~0xfffff:
                if relative_labels is None:
                    relative_labels = relative_control_labels(stream, words)
                if index in relative_labels:
                    operands[program, index] = [f'{pc_control_predicate(high)}call #{relative_labels[index]}']
            elif high & ~0x07800800 == 0xf8000080:
                operands[program, index] = [f'{pc_control_predicate(high)}ret']
            elif is_link_save(low, high):
                dest = integer_destination_register(prefixes, high & 3, (low >> 21) & 127, 0, '',
                                                    extended=bool(high & 0x80000))
                if dest is not None:
                    operands[program, index] = [f'{pc_control_predicate(high)}mov {dest}, lnk0']
            elif is_link_restore(low, high):
                source = integer_mad_register(prefixes, low >> 30, (low >> 7) & 127, 0,
                                              extended=bool(high & 0x20000))
                if source is not None:
                    operands[program, index] = [f'{pc_control_predicate(high)}mov lnk0, {source}']
            elif high & 0xff300000 == 0xf8300000:
                operands[program, index] = ['ptoff' if high & 0x8000 else 'pcoeff']
            elif high & 0xff300000 == 0xfb300000:
                # Stock prints only source0 of the three decoded registers.
                predicate = MAD_PREDICATES[(high >> 9) & 3]
                bank = (0, 2, 1, 3)[((high >> 18) & 2) | ((high >> 2) & 1)]
                source = integer_mad_register(prefixes, bank, (low >> 14) & 127, 0)
                operands[program, index] = [f'{predicate}depthf {source}']
            elif high & 0xff300000 == 0xfc200000:
                if row := native_limm_row(low, high, prefixes):
                    operands[program, index] = [row]
            elif high & 0xfff0f000 == 0xfb205000 and high & 0x10000 and (low >> 28) & 3 == 2:
                # MTE target, vertex mode. Only source 2 is used, and
                # extended source-bank selector 2 encodes an immediate.
                freep = ' freep' if low & 0x200000 else ''
                operands[program, index] = [f'EMITVERTEX incp={high & 3}, #{low & 127}{freep}{nosched}']
            elif high & ~0x07800800 == 0xf8000040 and not low & ~0xfffff:
                # SkipInv and NoSched share the stock display-target spelling.
                displacement = low - (0x100000 if low & 0x80000 else 0)
                if 0 <= index + displacement < len(stream) // INSTRUCTION.size:
                    if relative_labels is None:
                        relative_labels = relative_control_labels(stream, words)
                    if index in relative_labels:
                        operands[program, index] = [f'{pc_control_predicate(high)}br #{relative_labels[index]}']
                    elif not high & 0x00800800:
                        cond = BRANCH_PREDICATES[(high >> 24) & 7]
                        prefix = f'{cond}, ' if cond else ''
                        operands[program, index] = [f'BR {prefix}{displacement:+d}']
            elif is_direct_setfc(low, high):
                # SETFC exposes two control bits. Here bit 18 is NOSCHED.
                schedule = ' nosched' if high & 0x40000 else ''
                operands[program, index] = [f'SETFC #{low & 1}, #{(low >> 8) & 1}{schedule}']
            elif is_stock_scalar_smbo(high):
                bases = ((high >> 4) & 0xfff, ((high & 15) << 8) | (low >> 24),
                         (low >> 12) & 0xfff, low & 0xfff)
                operands[program, index] = ['smbo ' + ', '.join(f'{base:#x}' for base in bases)]
            elif is_direct_smlsi(high):
                operands[program, index] = [smlsi_operand(low, high)]
            elif rows := native_sop2m_rows(low, high, prefixes, packed_formats):
                operands[program, index] = rows
    return operands


def resolve_ldr_destinations(matched, primary, secondary):
    resolved = 0
    for program, stream in enumerate((primary, secondary)):
        for index, (low, high) in enumerate(INSTRUCTION.iter_unpack(stream)):
            key = program, index
            readings = matched.get(key)
            # Use the contiguous word layout of the direct 32-bit load.
            # Address modes, MOE expansion and packed widths are separate.
            if not readings or len(readings) != 1 or high >> 27 != 0x1d or high & 0x200f78:
                continue
            bank = 'pa' if high & 0x80 else 'r'
            if program == 1:
                bank = 'sa'
            start, count = (low >> 21) & 127, ((high >> 12) & 15) + 1
            if start + count > 128:
                continue
            row = readings[0]
            destination, width = LOAD_DESTINATION.search(row), LOAD_WIDTH.search(row)
            register = f'{bank}{start}'
            if (destination is None or destination['register'] != register
                    or width is None or int(width[1]) != 4 * count):
                continue
            span = register if count == 1 else f'{register}..{bank}{start + count - 1}'
            left, right = destination.span('register')
            matched[key] = [row[:left] + span + row[right + 2:]]
            resolved += 1
    return resolved


def direct_register(bank, index, *, internal_limit=124):
    if bank == 0 and index >= internal_limit:
        return None
    return f'{DIRECT_REGISTER_PREFIXES[bank]}{index}'


def execution_flags(high):
    return (' skipinv' if high & 0x800000 else '') + (' nosched' if high & 0x400000 else '')


def vmov_constant_value(number, lane, half):
    if lane in FLOAT_SWIZZLE_LITERALS:
        return FLOAT_SWIZZLE_LITERALS[lane]
    if not 0 <= number < len(SGX543_CONSTANT_WORDS):
        return None
    word_index, part = divmod('xyzw'.index(lane), 2)
    if half:
        word = SGX543_CONSTANT_WORDS[number][word_index]
        bits = (word >> (16 * part)) & 0xffff
        value, = struct.unpack('<e', struct.pack('<H', bits))
    else:
        if number + word_index >= len(SGX543_CONSTANT_WORDS):
            return None
        bits = SGX543_CONSTANT_WORDS[number + word_index][part]
        value, = struct.unpack('<f', struct.pack('<I', bits))
    # Stock VMOV prints five significant digits, rounding ties away from zero.
    decimal = Decimal.from_float(value)
    if not decimal.is_finite():
        # The table contains these two quiet NaNs per width. Stock precision-five
        # formatting spells them QNB and prints the sign from the original bits.
        positive_nan, negative_nan = (0x7fff, 0xffff) if half else (0x7fff7fff, 0xffffffff)
        if bits == positive_nan:
            return '1.#QNB'
        if bits == negative_nan:
            return '-1.#QNB'
        return None
    rounded = decimal.quantize(Decimal(1).scaleb(decimal.adjusted() - 4), rounding=ROUND_HALF_UP)
    exponent = rounded.adjusted()
    scientific = not -4 <= exponent < 5
    text = format(rounded.scaleb(-exponent) if scientific else rounded, 'f')
    if '.' in text:
        text = text.rstrip('0').rstrip('.')
    return f'{text}e{exponent:+03d}' if scientific else text


def vmov_lanes(mask, swizzle):
    return ''.join(lane if mask & (1 << bit) else '-' for bit, lane in enumerate(swizzle[:mask.bit_length()]))


def compact_vector_write_mask(mask, data_type, internal):
    # VMOV and VMAD2 use the default mode of the vector write-mask decoder.
    if internal or data_type < 4:
        return mask
    return 3 * (mask & 5) if data_type == 4 else mask & 3


def indexed_register(prefix, index, displacement, *, doubled=False):
    scale = ' * 2' if doubled else ''
    sign = '-' if displacement < 0 else '+'
    return f'{prefix}[index{index}{scale} {sign} {abs(displacement)}]'


def vmov_register(bank, number, offset, lanes, data_type, prefixes, *, index=0, number_bits=6):
    scale = 2 if data_type >= 3 else 1
    internal_start = (1 << number_bits) - 4
    if index:
        # The displayed index multiplier also applies to i16/i32, whose displacement stays unscaled.
        shift = number_bits - 2
        displacement = scale * ((number & ((1 << shift) - 1)) + offset)
        register = indexed_register(prefixes[number >> shift], index, displacement, doubled=data_type != 0)
    elif bank == 0 and number >= internal_start:
        register = f'i{number - internal_start + offset}'
    else:
        register = f'{prefixes[bank]}{scale * (number + offset)}'
    return register + ('.' + lanes if lanes else '')


def vmov_constant_vector(number, lanes, half):
    values = [vmov_constant_value(number, lane, half) if lane != '-' else '0' for lane in lanes]
    if any(value is None for value in values):
        return None
    return '{' + ', '.join(values) + '}'


def vmov_constant_operand(number, lanes, data_type):
    if data_type >= 4:
        return vmov_constant_vector(number, lanes, data_type == 4)
    if 0 <= number < len(SGX543_CONSTANT_WORDS):
        return str(SGX543_CONSTANT_WORDS[number][0])
    return None


def vmov_candidate(bank, number, extended, offset, lanes, data_type, prefixes):
    fixed_lanes = lanes and all(lane in FLOAT_SWIZZLE_LITERALS for lane in lanes)
    if fixed_lanes:
        return vmov_constant_vector(number + offset, lanes, data_type == 4)
    if extended and bank == 1:
        return vmov_constant_operand(number + offset, lanes, data_type)
    if extended and bank == 2:
        return f'{number:#x}'
    index = (2 if bank == 3 else 1) if extended else 0
    return vmov_register(bank, number, offset, lanes, data_type, prefixes, index=index)


def native_vmov_operand(low, high, offsets, prefixes):
    # MOV, CMOV and CMOV8 ignore unused modifier and operand bits on SGX543.
    data_type = (high >> 8) & 7
    kind = (high >> 14) & 3
    if high >> 27 != 7 or data_type >= len(VMOV_DATA_TYPES) or kind == 3:
        return None

    bank, extended = high & 3, bool(high & 0x80000)
    dest_index = (2 if extended else 1) if bank == 3 else 0
    bank = 3 if extended and bank == 0 else bank
    first_bank, second_bank = low >> 30, (low >> 28) & 3
    first_extended, second_extended = bool(high & 0x20000), bool(high & 0x10000)
    dest_number, mask = (low >> 18) & 63, (low >> 24) & 15
    mask = compact_vector_write_mask(mask, data_type, bank == 0 and dest_number >= 60)
    identity = vmov_lanes(mask, 'xyzw')
    candidate_lanes = vmov_lanes(mask, VMOV_CONSTANT_SWIZZLES[(high >> 3) & 15])
    if extended and bank == 1:
        dest = vmov_constant_operand(dest_number + offsets[0], identity, data_type)
    elif extended and bank == 2:
        # FP and FX10 widen the field. MOE adds an unscaled index-register step.
        scale = 2 if data_type >= 3 else 1
        dest = f'index{scale * dest_number + offsets[0]}'
    else:
        dest = vmov_register(bank, dest_number, offsets[0], identity, data_type, prefixes, index=dest_index)
    operands = [dest]
    mnemonic = 'mov'
    if kind:
        comparison = ('eqzero', 'nezero', 'ltzero', 'lezero')[((high >> 21) & 2) | ((high >> 7) & 1)]
        mnemonic = ('cmov' if kind == 1 else 'cmov8') + '.' + comparison
        # The comparison uses source0 and the unswizzled destination lanes.
        operands.append(vmov_register(2 if high & 4 else 0, (low >> 12) & 63, offsets[1],
                                      identity, data_type, prefixes))
    operands.append(vmov_candidate(first_bank, (low >> 6) & 63, first_extended, offsets[2],
                                   candidate_lanes, data_type, prefixes))
    if kind:
        operands.append(vmov_candidate(second_bank, low & 63, second_extended, offsets[3],
                                       candidate_lanes, data_type, prefixes))
    if any(operand is None for operand in operands):
        return None
    predicate = BRANCH_PREDICATES[(high >> 24) & 7]
    prefix = f'{"Pn" if predicate == "pn" else predicate} ' if predicate else ''
    return f'{prefix}{mnemonic}.{VMOV_DATA_TYPES[data_type]} {", ".join(operands)}'


def vector_operand_modifier(operand, negative, absolute):
    if absolute:
        operand = f'abs({operand})'
    return '-' + operand if negative else operand


def vector_internal_operand(number, lanes):
    if lanes and all(lane in FLOAT_SWIZZLE_LITERALS for lane in lanes):
        return vmov_constant_vector(0, lanes, False)
    return f'i{number}' + ('.' + lanes if lanes else '')


def float_vector_destination(low, high, lanes, prefixes, *, half=False, repeated_mad=False):
    bank, extended = high & 3, bool(high & 0x80000)
    number = (low >> 22) & 63
    extra = 4 if repeated_mad else 0
    if extended and bank == 1:
        return vmov_constant_vector(number + extra, lanes, half)
    if extended and bank == 2:
        return f'index{2 * number + extra}'
    index = (2 if extended else 1) if bank == 3 else 0
    bank = 3 if extended and bank == 0 else bank
    offset = extra // 2
    if repeated_mad and bank == 0 and number >= 60:
        offset = 1
    return vmov_register(bank, number, offset, lanes, 4 if half else 5, prefixes, index=index)


def native_vmad2_row(low, high, prefixes):
    half = bool(high & 0x4000000)
    data_type = 4 if half else 5
    mask = (high >> 7) & 15
    internal_dest = not (high & 0x80003) and ((low >> 22) & 63) >= 60
    mask = compact_vector_write_mask(mask, data_type, internal_dest)
    dest = float_vector_destination(low, high, vmov_lanes(mask, 'xyzw'), prefixes, half=half)

    # Source swizzles are three distinct eight-entry tables, not repeat bits.
    selectors = (((low >> 18) & 3) | ((high >> 19) & 4),
                 ((low >> 20) & 3) | ((high >> 10) & 4), (high >> 13) & 7)
    source0_lanes, source1_lanes, source2_lanes = (
        vmov_lanes(mask, table[selector]) for table, selector in zip(VMAD2_SWIZZLES, selectors))
    source0 = vmov_register(2 if high & 4 else 0, (low >> 12) & 63, 0,
                            source0_lanes, data_type, prefixes)
    source1 = vmov_candidate(low >> 30, (low >> 6) & 63, bool(high & 0x20000), 0,
                             source1_lanes, data_type, prefixes)
    source2 = vmov_candidate((low >> 28) & 3, low & 63, bool(high & 0x10000), 0,
                             source2_lanes, data_type, prefixes)
    if dest is None or source1 is None or source2 is None:
        return None
    source0 = vector_operand_modifier(source0, False, high & 0x40000)
    source1 = vector_operand_modifier(source1, high & 0x20, high & 0x40)
    source2 = vector_operand_modifier(source2, high & 8, high & 0x10)
    predicate = VMAD2_PREDICATES[(high >> 24) & 3]
    prefix = f'{predicate} ' if predicate else ''
    return f'{prefix}mad.{VMOV_DATA_TYPES[data_type]} {dest}, {source0}, {source1}, {source2}'


def native_vnmad_row(low, high, prefixes):
    half = high >> 27 == 2
    data_type = 4 if half else 5
    operation = (low >> 12) & 7
    dest_mask = (high >> 7) & 15
    dest = float_vector_destination(low, high, vmov_lanes(dest_mask, 'xyzw'), prefixes, half=half)
    # The split source1 selectors and source2 table selector are swizzles,
    # including high[15:12]. Neither precision has an expanded repeat field.
    selector = (((low >> 15) & 127) | ((high & 0xc) << 5)
                | ((high & 0x40000) >> 9) | ((high & 0x600000) >> 11))
    first_swizzle = ''.join('xyzw012h'[(selector >> (3 * lane)) & 7] for lane in range(4))
    second_swizzle = VMOV_CONSTANT_SWIZZLES[(high >> 12) & 15]
    source_mask = 15 if operation == 7 else dest_mask
    first = vmov_candidate(low >> 30, (low >> 6) & 63, bool(high & 0x20000), 0,
                           vmov_lanes(source_mask, first_swizzle), data_type, prefixes)
    second = vmov_candidate((low >> 28) & 3, low & 63, bool(high & 0x10000), 0,
                            vmov_lanes(source_mask, second_swizzle), data_type, prefixes)
    if dest is None or first is None or second is None:
        return None
    first = vector_operand_modifier(first, high & 0x20, high & 0x40)
    second = vector_operand_modifier(second, False, high & 0x10)
    predicate = VECTOR_PREDICATES[(high >> 24) & 7]
    prefix = f'{predicate} ' if predicate else ''
    return f'{prefix}{VNMAD_OPERATIONS[operation]}.{VMOV_DATA_TYPES[data_type]} {dest}, {first}, {second}'


def vecmad_dp_source(low, high, step, repeat, mode, repeat_offsets, lanes, prefixes):
    bank, extended = low >> 30, bool(high & 0x20000)
    number = low & 63
    offset = 0
    immediate = extended and bank == 2
    if mode in (0, 2):
        if immediate:
            # The fixed F/H increment applies even to a hexadecimal literal.
            number += 4 * step
        elif extended and bank == 1:
            offset = 4 * step
        elif not extended and bank == 0 and number >= 60:
            offset = step
        else:
            offset = 2 * step
    elif mode == 3 and repeat > 1 and not immediate:
        if repeat_offsets is None:
            return None
        offset = repeat_offsets[step][2]
    return vmov_candidate(bank, number, extended, offset, lanes, 5, prefixes)


def native_vmad_rows(low, high, repeat_offsets, prefixes):
    if high & 0xf8200000 != 0x18200000:
        return None
    mask = (high >> 7) & 15
    tables = VMAD_SWIZZLES[bool(high & 0x100000)]
    swizzles = (tables[bool(low & 0x400)][(low >> 6) & 15],
                tables[bool(high & 4)][(low >> 18) & 15],
                tables[bool(high & 0x400000)][(low >> 14) & 15])
    source_lanes, internal0_lanes, internal1_lanes = (vmov_lanes(mask, swizzle) for swizzle in swizzles)
    repeat, mode = 1 + ((high >> 12) & 3), (high >> 15) & 3
    # Stock offsets the destination on every expanded row, including iteration zero.
    dest = float_vector_destination(low, high, vmov_lanes(mask, 'xyzw'), prefixes, repeated_mad=repeat > 1)
    if dest is None:
        return None
    predicate = VECTOR_PREDICATES[(high >> 24) & 7]
    mnemonic = f'{predicate} mad.f32' if predicate else 'mad.f32'
    rows = []
    for step in range(repeat):
        value = vecmad_dp_source(low, high, step, repeat, mode, repeat_offsets, source_lanes, prefixes)
        if value is None:
            return None
        internal_step = step if mode in (1, 2) else 0
        left = vector_internal_operand(((low >> 28) & 3) + internal_step, internal0_lanes)
        right = vector_internal_operand(((low >> 12) & 3) + internal_step, internal1_lanes)
        first = vector_operand_modifier(value, high & 0x40, high & 0x20)
        # The stock decoder records absolute value on the first internal source.
        second = vector_operand_modifier(left, False, high & 0x4000)
        third = vector_operand_modifier(right, high & 0x10, high & 8)
        rows.append(f'{mnemonic} {dest}, {first}, {second}, {third}')
    return rows


def native_vdp_rows(low, high, repeat_offsets, prefixes):
    if high & 0xf8200000 != 0x18000000:
        return None

    vec4 = bool(high & 0x100000)
    lane_count = 4 if vec4 else 3
    source_lanes = ''.join('xyzw012h'[(low >> (6 + 3 * lane)) & 7] for lane in range(lane_count))
    internal_lanes = VMAD_SWIZZLES[vec4][0][(low >> 18) & 15][:lane_count]
    repeat, mode = 1 + ((high >> 12) & 3), (high >> 15) & 3
    predicate = VECTOR_PREDICATES[(high >> 24) & 7]
    mnemonic = f'{predicate} dot.f32' if predicate else 'dot.f32'
    rows = []
    for step in range(repeat):
        # Every expanded dot prints the same register with a rotating lane.
        mask = 1 << step if repeat > 1 else (high >> 7) & 15
        dest = float_vector_destination(low, high, vmov_lanes(mask, 'xyzw'), prefixes)
        source = vecmad_dp_source(low, high, step, repeat, mode, repeat_offsets, source_lanes, prefixes)
        if dest is None or source is None:
            return None
        internal_step = step if mode in (1, 2) else 0
        internal = vector_internal_operand(((low >> 28) & 3) + internal_step, internal_lanes)
        first = vector_operand_modifier(source, high & 0x40, high & 0x20)
        second = vector_operand_modifier(internal, False, high & 0x4000)
        rows.append(f'{mnemonic} {dest}, {first}, {second}')
    return rows


def vcomp_operand(bank, number, extended, offset, lanes, data_type, prefixes, *, destination=False):
    if extended and bank == 1:
        if number & 64:
            return named_special_register(number, offset, '.' + lanes if lanes else '')
        return vmov_constant_operand(number + offset, lanes, data_type)
    if extended and bank == 2:
        return f'index{2 * number + offset}' if destination else f'{number:#x}'
    if destination:
        index = (2 if extended else 1) if bank == 3 else 0
        bank = 3 if extended and bank == 0 else bank
    else:
        index = (2 if bank == 3 else 1) if extended else 0
    return vmov_register(bank, number, offset, lanes, data_type, prefixes, index=index, number_bits=7)


def native_vcomp_rows(low, high, repeat_offsets, prefixes):
    dest_type, source_type = (high >> 21) & 3, (high >> 7) & 3
    if dest_type == 3 or source_type == 3:
        return None
    repeat = 1 + ((high >> 12) & 15)
    if repeat > 1 and repeat_offsets is None:
        return None
    offsets = repeat_offsets[:repeat] if repeat > 1 else (ZERO_REPEAT_OFFSETS,)
    # The formatter uses the destination precision for both table operands.
    data_type = 5 - dest_type
    predicate = BRANCH_PREDICATES[(high >> 24) & 7]
    prefix = f'{"Pn" if predicate == "pn" else predicate} ' if predicate else ''
    mnemonic = f'{prefix}{VCOMP_OPERATIONS[(high >> 9) & 3]}.{VMOV_DATA_TYPES[data_type]}'
    if dest_type != source_type:
        mnemonic += '.' + VMOV_DATA_TYPES[5 - source_type]
    dest_bank, dest_extended = high & 3, bool(high & 0x80000)
    dest_number, source_number = (low >> 21) & 127, (low >> 7) & 127
    mask = low & 15
    ordinary = dest_bank != 3 and not (dest_extended and dest_bank != 0)
    if dest_type == 0 or not ordinary:
        internal = dest_bank == 0 and not dest_extended and dest_number >= 124
        mask = compact_vector_write_mask(mask, 5 if dest_type == 0 else 4, internal)
    dest_lanes = vmov_lanes(mask, 'xyzw')
    source_lanes = vmov_lanes(1 << ((high >> 3) & 3), 'xyzw')
    source_bank, source_extended = low >> 30, bool(high & 0x20000)
    rows = []
    for step in offsets:
        dest = vcomp_operand(dest_bank, dest_number, dest_extended, step[0], dest_lanes,
                             data_type, prefixes, destination=True)
        source = vcomp_operand(source_bank, source_number, source_extended, step[2], source_lanes,
                               data_type, prefixes)
        if dest is None or source is None:
            return None
        source = vector_operand_modifier(source, high & 0x20, high & 0x40)
        rows.append(f'{mnemonic} {dest}, {source}')
    return rows


def smp_source_operand(bank, number, offset, prefixes, *, extended=False, descriptor=False):
    if not extended:
        if bank == 0 and number >= 124:
            return f'i{number - 124 + offset}'
        return f'{prefixes[bank]}{2 * number + offset}'
    if bank == 2:
        return f'{number:#x}'
    if bank == 1:
        special = special_mad_register(number, offset, '')
        if special is not None and not (descriptor or number & 64):
            # Stock renders a table-backed LOD as a constant with no lane mask.
            return '{}'
        return special
    return indexed_register(prefixes[number >> 5], 1 if bank == 0 else 2, 2 * (number & 31) + offset)


def native_smp_rows(low, high, repeat_offsets, prefixes):
    dim = (high >> 10) & 3
    mode = (high >> 8) & 3
    result = SMP_RESULT_TYPES[(high >> 14) & 3]
    if dim >= len(SMP_DIMENSIONS) or result is None or (high >> 3) & 3 == 3:
        return None
    repeat = 1 + ((high >> 12) & 3)
    if repeat > 1 and repeat_offsets is None:
        return None
    offsets = repeat_offsets[:repeat] if repeat > 1 else (ZERO_REPEAT_OFFSETS,)
    predicate = BRANCH_PREDICATES[(high >> 24) & 7]
    prefix = ('Pn' if predicate == 'pn' else predicate) + ' ' if predicate else ''
    sideband = SMP_SIDEBAND[(high >> 5) & 3]
    minimum_precision = '.minp' if high & 0x80000 else ''
    mnemonic = f'{prefix}tex{SMP_DIMENSIONS[dim]}{SMP_LOD_MODES[mode]}{sideband}{minimum_precision}{result}'
    dest_bank = 2 if high & 0x80 else 0
    coord_bank = (0, 2, 1, 3)[((high >> 17) & 2) | ((high >> 2) & 1)]
    coord_lanes = 'xyz'[:dim + 1]
    dest_num, coord_num = (low >> 21) & 127, (low >> 14) & 127
    sampler_num, lod_num = (low >> 7) & 127, low & 127
    rows = []
    # ShaderPerf applies the destination MOE offset to every displayed SMP
    # register. Immediate sources retain their encoded value.
    for offset, _, _, _ in offsets:
        dest = f'{prefixes[dest_bank]}{dest_num + offset}'
        coord = smp_source_operand(coord_bank, coord_num, offset, prefixes)
        sampler = smp_source_operand(low >> 30, sampler_num, offset, prefixes,
                                     extended=bool(high & 0x20000), descriptor=True)
        if sampler is None:
            return None
        row = f'{mnemonic} {dest}, {coord}.{coord_lanes}, {sampler}'
        if mode:
            lod = smp_source_operand((low >> 28) & 3, lod_num, offset, prefixes, extended=bool(high & 0x10000))
            if lod is None:
                return None
            row += f', {lod}'
        rows.append(row)
    return rows


def vdual_source(low, high, route, source_mask, primary_multiple, vec4, prefixes, *, complex_op=False):
    if route == 2:
        swizzle = 'xyzw'
    else:
        shift = (6, 2, 0, 16)[route]
        extended = (route == 1 and bool(high & 0x100000)
                    or route == 3 and not primary_multiple and bool(low & 0x8000))
        swizzle = VDUAL_SWIZZLES[vec4][extended][(high >> shift) & 15]
    if route == 3:
        bank, number = low >> 30, low & 127
        if bank == 0 and number >= 124:
            source = f'i{number - 124}'
        else:
            source = f'{prefixes[bank]}{number * (2 if source_mask is not None else 1)}'
    else:
        number = (low >> (10 + 2 * route)) & 3
        source = f'i{number if route != 2 or primary_multiple else 2}'
    negate = route == 1 and high & 0x4000000 or route == 3 and high & 0x8000
    absolute = route == 3 and not primary_multiple and low & 0x4000
    if source_mask is not None:
        lanes = vmov_lanes(source_mask, swizzle)
        if lanes and all(lane in FLOAT_SWIZZLE_LITERALS for lane in lanes):
            source = vmov_constant_vector(0, lanes, half=False)
        elif lanes:
            source += '.' + lanes
    else:
        component = 'xyzw012h'.index(swizzle[0]) & 3
        source += '.' + (vmov_lanes(1 << component, 'xyzw') if complex_op else 'xyzw'[component])
    return vector_operand_modifier(source, negate, absolute)


def vdual_row(low, high, opcode, scalar, unified_dest, routes, primary_multiple, vec4, prefixes, *, secondary=False):
    mnemonic = (VDUAL_SCALAR_OPERATIONS if scalar else VDUAL_VECTOR_OPERATIONS)[opcode]
    vector = not scalar and opcode < 6
    wide_dest = vector and opcode not in (1, 2)
    half = bool(high & 0x200000)
    mask = (low >> 7) & 7
    if vec4 and high & 0x400000:
        mask |= 8
    if unified_dest:
        bank, number = high & 3, (low >> 21) & 127
        factor = 2 if wide_dest else 1
        mask = (15 if half else 3) if wide_dest else (3 if half else 1)
        if bank == 3:
            dest = indexed_register(prefixes[number >> 5], 1, factor * (number & 31), doubled=vector)
        elif bank == 0 and number >= 124:
            dest = f'i{number - 124}'
            mask = 15 if vec4 else 7
        else:
            dest = f'{prefixes[bank]}{number * factor}'
    else:
        dest = f'i{(low >> 28) & 3}'
    if lanes := vmov_lanes(mask, 'xyzw'):
        dest += '.' + lanes
    if vector and opcode in (1, 2):
        source_mask = 15 if vec4 else 7
    else:
        source_mask = mask if vector else None
    complex_op = mnemonic in ('exp', 'log', 'rsq', 'rcp')
    sources = [vdual_source(low, high, route, source_mask, primary_multiple, vec4, prefixes, complex_op=complex_op)
               for route in routes]
    if vector and opcode == 2:
        sources.append(sources[0])
    # The paired MOV's formatter reads its own precision flag, whereas
    # arithmetic and complex operations inherit the primary precision.
    precision = 'f16' if half and not (secondary and mnemonic == 'mov') else 'f32'
    return f'{mnemonic}.{precision} {dest}, ' + ', '.join(sources)


def native_vdual_rows(low, high, prefixes):
    family = high >> 27
    if reserved_vdual(low, high, family):
        return None
    vec4 = family == 5
    primary_scalar = not vec4 and bool(high & 0x400000)
    secondary_scalar = bool(high & 0x800)
    primary_opcode, secondary_opcode = (high >> 12) & 7, (low >> 18) & 7
    primary_count = (VDUAL_SCALAR_SOURCES if primary_scalar else VDUAL_VECTOR_SOURCES)[primary_opcode]
    secondary_count = (VDUAL_SCALAR_SOURCES if secondary_scalar else VDUAL_VECTOR_SOURCES)[secondary_opcode]
    route = (low >> 16) & 3
    primary_routes = VDUAL_PRIMARY_ROUTES[primary_count - 1][route]
    secondary_routes = VDUAL_SECONDARY_ROUTES[primary_count, secondary_count][route]
    primary_unified = bool(high & 0x400)
    first = vdual_row(low, high, primary_opcode, primary_scalar, primary_unified, primary_routes,
                      primary_count >= 2, vec4, prefixes)
    second = vdual_row(low, high, secondary_opcode, secondary_scalar, not primary_unified, secondary_routes,
                       primary_count >= 2, vec4, prefixes, secondary=True)
    predicate = VMAD2_PREDICATES[(high >> 24) & 3]
    prefix = predicate + ' ' if predicate else ''
    return [prefix + first, prefix + '+' + second]


def native_load_store_rows(low, high, repeat_offsets, prefixes):
    address_form = (high >> 10) & 3
    if address_form >= len(MEMORY_ADDRESS_FORMS):
        return None
    width = MEMORY_ACCESS_WIDTHS[(high >> 4) & 3]
    store = high >> 27 == 30
    count = 1 + ((high >> 12) & 15)
    fetch = not high & 0x200000
    if not fetch and count > 1 and repeat_offsets is None:
        return None
    offsets = repeat_offsets[:count] if not fetch and count > 1 else (ZERO_REPEAT_OFFSETS,)
    predicate = BRANCH_PREDICATES[(high >> 24) & 7]
    prefix = ('Pn' if predicate == 'pn' else predicate) + ' ' if predicate else ''
    mnemonic = f'{prefix}{"st" if store else "ld"}{MEMORY_ADDRESS_FORMS[address_form]}{width}'
    if fetch:
        mnemonic += f'.fetch{count}'
    update = (high >> 8) & 3
    adjustment = '--' if high & 8 else '++'
    dest_bank = 2 if high & 0x80 else 0
    base_bank = (0, 2, 1, 3)[((high >> 17) & 2) | ((high >> 2) & 1)]
    dest_num, base_num = (low >> 21) & 127, (low >> 14) & 127
    offset_num, value_num = (low >> 7) & 127, low & 127
    rows = []
    # Both forms assign the address base and offset to MOE slots 1 and 2.
    # Loads also use destination slot 0, and stores use value slot 3.
    for dest_step, base_step, offset_step, value_step in offsets:
        base = integer_mad_register(prefixes, base_bank, base_num, base_step)
        offset = integer_mad_register(prefixes, low >> 30, offset_num, offset_step, extended=bool(high & 0x20000))
        if offset is None:
            return None
        if update == 1:
            offset = adjustment + offset
        elif update == 2:
            offset += adjustment
        address = f'[{base}, {offset}]'
        if store:
            value = integer_mad_register(prefixes, (low >> 28) & 3, value_num, value_step,
                                         extended=bool(high & 0x10000))
            if value is None:
                return None
            rows.append(f'{mnemonic} {address}, {value}')
        else:
            dest = f'{prefixes[dest_bank]}{dest_num + dest_step}'
            rows.append(f'{mnemonic} {dest}, {address}')
    return rows


def register_fields(bank, number, *, wide=False, extended=False, destination=False, packed=False):
    # Preserve the decoded bank and register number for the F32 pair checks.
    # Distinct PA and SA banks can have identical labels in a secondary program.
    if extended and bank == 1:
        return (5 if number & 64 else 6), number & 63, 0
    if extended and bank == 2:
        return (8 if destination else 7), number, 0
    if packed:
        # The packed test format bit leaves a six-bit field in these banks.
        number &= 63
    if destination and extended and bank == 0:
        return 3, number, 0
    field = 2 * number if wide else number
    if (destination and bank == 3) or extended:
        shift = 4 if packed else 5
        return field >> shift, field & ((1 << shift) - 1), (2 if bank == 3 and extended else 1)
    internal = 60 if wide or packed else 124
    if bank == 0 and number >= internal:
        return 4, number - internal, 0
    return bank, field, 0


def register_text(register, lanes, fmt, offset, prefixes, *, double_index=False, double_offset=False):
    bank, number, index = register
    lanes = lanes.rstrip('-')
    suffix = '.' + lanes if lanes else ''
    if bank < 4:
        number += 2 * offset if double_offset else offset
        if index:
            return indexed_register(prefixes[bank], index, number, doubled=double_index) + suffix
        return f'{prefixes[bank]}{number}{suffix}'
    if bank == 4:
        return f'i{number + offset}{suffix}'
    if bank == 5:
        return named_special_register(number, offset, suffix)
    if bank == 6:
        return vmov_constant_operand(number + offset, lanes, {5: 4, 6: 5}.get(fmt, 0))
    return f'{number:#x}' if bank == 7 else f'index{number + offset}'


def vpck_source_lanes(low, mask, dest_fmt, source_fmt):
    first = (low & 1) | ((low >> 6) & 2) if source_fmt == 6 else low & 3
    selectors = tuple('xyzw'[lane] for lane in (first, (low >> 16) & 3, (low >> 14) & 3, (low >> 19) & 3))
    float_pair = dest_fmt in (5, 6) or source_fmt in (5, 6)
    if float_pair and (min(dest_fmt, source_fmt) >= 5 or (min(dest_fmt, source_fmt) == 0 and low & 0x40000)):
        return ''.join(lane if mask & (1 << i) else '-' for i, lane in enumerate(selectors))
    if dest_fmt <= 2 and mask == 15:
        # The packed byte form uses the same two selectors in both halves.
        return ''.join(selectors[:2] * 2)
    active = iter(selectors)
    return ''.join(next(active) if mask & (1 << i) else '-' for i in range(4))


def native_vpck_rows(low, high, repeat_offsets, prefixes):
    dest_fmt, source_fmt = (high >> 6) & 7, (high >> 9) & 7
    if min(dest_fmt, source_fmt) < 5 and max(dest_fmt, source_fmt) == 7:
        return None
    repeat = 1 + ((high >> 12) & 15)
    if repeat > 1 and repeat_offsets is None:
        return None
    offsets = repeat_offsets[:repeat] if repeat > 1 else (ZERO_REPEAT_OFFSETS,)
    mask = (high >> 2) & 15
    dest_lanes = vmov_lanes(mask, 'xyzw')
    source_lanes = vpck_source_lanes(low, mask, dest_fmt, source_fmt)
    dest = register_fields(high & 3, (low >> 21) & 127, extended=bool(high & 0x80000), destination=True)
    wide = source_fmt >= 5
    source_number = (low >> 8) & 63 if wide else (low >> 7) & 127
    first = register_fields(low >> 30, source_number, wide=wide, extended=bool(high & 0x20000))
    second = None
    if source_fmt == 6 and any(lane in 'zw' for lane in source_lanes) and first[0] != 4:
        candidate = register_fields((low >> 28) & 3, (low >> 1) & 63, wide=True, extended=bool(high & 0x10000))
        if first[:2] != (candidate[0], candidate[1] - 2):
            if first[:2] == candidate[:2]:
                source_lanes = source_lanes[:2].translate(VPCK_UPPER_PAIR_LANES)
            else:
                second_lanes = source_lanes[1].translate(VPCK_UPPER_PAIR_LANES)
                source_lanes = source_lanes[0]
                second = candidate
    predicate = BRANCH_PREDICATES[(high >> 24) & 7]
    prefix = ('Pn' if predicate == 'pn' else predicate) + ' ' if predicate else ''
    name = f'mov.{VPCK_FORMATS[dest_fmt]}' if dest_fmt == source_fmt else (
        f'pack.{VPCK_FORMATS[dest_fmt]}.{VPCK_FORMATS[source_fmt]}')
    mnemonic = prefix + name + ('.scl' if low & 0x40000 else '')
    # Stock prints the FX10 constant table as F32 for this conversion.
    source_display_format = 6 if (dest_fmt, source_fmt) == (6, 7) else source_fmt
    rows = []
    for step in offsets:
        destination = register_text(dest, dest_lanes, dest_fmt, step[0], prefixes, double_index=dest_fmt >= 5)
        left = register_text(first, source_lanes, source_display_format, step[2], prefixes,
                             double_index=wide, double_offset=wide)
        if destination is None or left is None:
            return None
        if second is not None:
            right = register_text(second, second_lanes, source_fmt, step[3], prefixes,
                                  double_index=True, double_offset=True)
            if right is None:
                return None
            left = f'({left}, {right})'
        rows.append(f'{mnemonic} {destination}, {left}')
    return rows


def vtst_uses_packed_registers(low, high):
    return bool(high & 0x40000) and (low >> 18) & 3 == 2 and (low >> 14) & 15 in (5, 7, 8)


def native_vtst_rows(low, high, repeat_offsets, prefixes):
    mask_form = high >> 27 == 15
    selector = (high >> 4) & (3 if mask_form else 7)
    unit, opcode = (low >> 18) & 3, (low >> 14) & 15
    sign, zero = (high >> 10) & 3, (high >> 8) & 3
    comparison = VTST_COMPARISONS.get(sign | (zero << 2) | ((high >> 3) & 16))
    if comparison is None or (mask_form and selector == 3):
        return None
    repeat = 1 + ((high >> 12) & 3)
    if repeat > 1 and repeat_offsets is None:
        return None
    offsets = repeat_offsets[:repeat] if repeat > 1 else (ZERO_REPEAT_OFFSETS,)
    vector = unit == 0
    packed = vtst_uses_packed_registers(low, high)
    unary = vector and 4 <= opcode <= 7
    dest_bank, dest_extended = high & 3, bool(high & 0x80000)
    if vector:
        if not 2 <= opcode <= 14:
            return None
        alu = VTST_FLOAT_OPERATIONS[opcode - 2]
        precision = 5 if unary or high & 0x8000 else 4
        type_name = VMOV_DATA_TYPES[precision]
        if unary and mask_form and not high & 0x8000:
            type_name += '.f16'
        source_lanes = 'x' if unary else 'xyzw' if mask_form or opcode == 8 else VTST_LANES[selector]
        dest_lanes = 'xyzw' if mask_form and selector == 2 else 'x'
        reduction = '' if mask_form or unary else VTST_REDUCTIONS[selector]
    else:
        operation = VTST_INTEGER_OPERATIONS[unit - 1].get(opcode)
        if operation is None:
            return None
        alu, type_name = operation
        if unit == 2 and mask_form and selector in (1, 2) and high & 0x8000:
            type_name = 'fx10'
        if unit == 3 and high & 0x40000:
            type_name = 'u16'
        source_lanes = dest_lanes = 'xy' if unit == 3 and type_name == 'u16' else 'x'
        reduction = ''
    alias, suffix = comparison
    mnemonic = f'cmp.{alias}' if alu == 'sub' and alias else f'{alu}.{suffix}'
    predicate = BRANCH_PREDICATES[(high >> 24) & 7]
    prefix = ('Pn' if predicate == 'pn' else predicate) + ' ' if predicate else ''
    mnemonic = f'{prefix}{mnemonic}{reduction}.{type_name}'
    dest_num, first_num, second_num = (low >> 21) & 127, (low >> 7) & 127, low & 127
    first_bank, second_bank = low >> 30, (low >> 28) & 3
    if packed:
        dest_register = register_fields(dest_bank, dest_num, extended=dest_extended, destination=True, packed=True)
        first_register = register_fields(first_bank, first_num, extended=bool(high & 0x20000), packed=True)
        second_register = register_fields(second_bank, second_num, extended=bool(high & 0x10000), packed=True)
    # Float and packed tests render the second source from MOE slot 1.
    # Integer and bitwise tests use slot 3.
    second_slot = 1 if unit in (0, 2) else 3
    rows = []
    for step in offsets:
        if not mask_form:
            dest = f'p{((high >> 2) & 3) + (2 if vector else 1) * step[0]}'
        elif packed:
            dest = register_text(dest_register, dest_lanes, 0, step[0], prefixes)
        elif vector:
            dest = vcomp_operand(dest_bank, dest_num, dest_extended, step[0], dest_lanes, precision,
                                 prefixes, destination=True)
        else:
            dest = integer_destination_register(prefixes, dest_bank, dest_num, step[0], '.' + dest_lanes,
                                                extended=dest_extended)
        if vector:
            first = vcomp_operand(first_bank, first_num, bool(high & 0x20000), step[2], source_lanes, precision, prefixes)
            second_lanes = 'x' * len(source_lanes) if high & 0x4000 else source_lanes
            second = None if unary else vcomp_operand(second_bank, second_num, bool(high & 0x10000),
                                                       step[second_slot], second_lanes, precision, prefixes)
            if first is not None and high & 0x40000:
                first = '-' + first
        elif packed:
            first = register_text(first_register, source_lanes, 0, step[2], prefixes)
            second = register_text(second_register, source_lanes, 0, step[second_slot], prefixes)
        else:
            first = integer_mad_register(prefixes, first_bank, first_num, step[2], extended=bool(high & 0x20000),
                                         swizzle='.' + source_lanes)
            second = integer_mad_register(prefixes, second_bank, second_num, step[second_slot],
                                          extended=bool(high & 0x10000), swizzle='.' + source_lanes)
        if dest is None or first is None or (not unary and second is None):
            return None
        row = f'{mnemonic} {dest}, {first}'
        rows.append(row if unary else row + ', ' + second)
    return rows


def indexed_mad_register(prefixes, number, offset, index):
    # SGX543 splits the seven bits into a two-bit bank and a five-bit
    # displacement. Repeat expansion adjusts the displacement only.
    displacement = (number & 31) + offset
    return indexed_register(prefixes[number >> 5], index, displacement)


def named_special_register(number, offset, swizzle):
    index = (number & 63) + offset
    names = SGX543_SPECIAL_REGISTERS
    if 0 <= index < len(names) and names[index] is not None:
        return names[index] + swizzle
    return None


def special_mad_register(number, offset, swizzle):
    if number & 64:
        return named_special_register(number, offset, swizzle)
    index = (number & 63) + offset
    if 0 <= index < len(SGX543_CONSTANT_WORDS):
        # MAD prints the raw word in unsigned decimal, before any operand modifier.
        return str(SGX543_CONSTANT_WORDS[index][0])
    return None


def integer_mad_register(prefixes, bank, number, offset, *, extended=False, swizzle=''):
    if extended:
        if bank in (0, 3):
            return indexed_mad_register(prefixes, number, offset, 1 if bank == 0 else 2) + swizzle
        if bank == 2:
            return f'{number:#x}'
        return special_mad_register(number, offset, swizzle)
    # The SDK resolves the register bank before it adds a repeat offset.
    if bank == 0 and number >= 124:
        return f'i{number - 124 + offset}{swizzle}'
    return f'{prefixes[bank]}{number + offset}{swizzle}'


def integer_destination_register(prefixes, bank, number, offset, swizzle, *, extended=False):
    if bank == 3:
        return indexed_mad_register(prefixes, number, offset, 2 if extended else 1) + swizzle
    if extended and bank == 1:
        return special_mad_register(number, offset, swizzle)
    if extended and bank == 2:
        return f'index{number + offset}'
    return integer_mad_register(prefixes, 3 if extended else bank, number, offset, swizzle=swizzle)


def pc_control_predicate(high):
    predicate = BRANCH_PREDICATES[(high >> 24) & 7]
    return ('Pn' if predicate == 'pn' else predicate) + ' ' if predicate else ''


def native_limm_row(low, high, prefixes):
    dest = integer_destination_register(prefixes, high & 3, (low >> 21) & 127, 0, '.x',
                                        extended=bool(high & 0x80000))
    if dest is None:
        return None
    # The literal fills the bits below the destination, then two high-word fields.
    literal = (low & 0x1fffff) | ((high & 0x1f0) << 17) | ((high & 0x3f000) << 14)
    predicate = BRANCH_PREDICATES[(high >> 9) & 7]
    prefix = ('Pn' if predicate == 'pn' else predicate) + ' ' if predicate else ''
    return f'{prefix}mov.u32 {dest}, {literal:#x}'


def prepare_packed_registers(registers, packed_formats):
    if packed_formats is None and any(number & 64 for _, number, _ in registers):
        return None
    fx10 = packed_formats and bool(registers[0][1] & 64)
    if packed_formats:
        registers = tuple((bank, number & 63, index) for bank, number, index in registers)
    return registers, fx10


def sop_term(source, factor, complement, sources, alpha_sources):
    if factor == 0:
        return source if complement else '0'
    if factor == 2:
        multiplier = f'min({alpha_sources[1]},1.0 - {alpha_sources[2]})'
    elif factor in (4, 5, 6, 24):
        multiplier = sources[2 if factor == 24 else factor - 4]
    elif factor in (7, 8, 9):
        multiplier = alpha_sources[factor - 7]
    else:
        # The stock formatter leaves the factor empty for the half-bias form.
        multiplier = ''
    if complement:
        multiplier = f'(1.0 - {multiplier})'
    suffix = ' -0.5' if factor == 25 else ''
    return f'{multiplier} * {source}{suffix}'.lstrip()


def sop_terms(operation, factors, complements, sources, alpha_sources, *, source_complement=False):
    _, src1, src2 = sources
    left = f'(1.0 - {src1})' if source_complement else src1
    if operation in ('min', 'max'):
        return operation, (left, src2)
    if not source_complement and complements == (False, False) and factors in ((6, 0), (0, 5)):
        return 'mul', (src1, src2)
    return operation, tuple(sop_term(source, factor, complement, sources, alpha_sources)
                            for source, factor, complement in zip((left, src2), factors, complements))


def native_sop2_rows(low, high, repeat_offsets, prefixes, packed_formats):
    color1, color2 = (high >> 6) & 7, (high >> 3) & 7
    if 7 in (color1, color2):
        return None
    count = 1 + ((high >> 12) & 7)
    if count > 1 and repeat_offsets is None:
        return None
    offsets = repeat_offsets[:count] if count > 1 else (ZERO_REPEAT_OFFSETS,)
    prepared = prepare_packed_registers((
        register_fields(high & 3, (low >> 21) & 127, extended=bool(high & 0x80000), destination=True),
        register_fields(low >> 30, (low >> 7) & 127, extended=bool(high & 0x20000)),
        register_fields((low >> 28) & 3, low & 127, extended=bool(high & 0x10000)),
    ), packed_formats)
    if prepared is None:
        return None
    registers, fx10 = prepared
    data_type = 'fx10' if fx10 else 'fx8'
    predicate = MAD_PREDICATES[(high >> 25) & 3]
    color = (SOP2M_OPERATIONS[(low >> 18) & 3],
             (SOP2_COLOR_FACTORS[0][color1], SOP2_COLOR_FACTORS[1][color2]),
             (bool(high & 0x1000000), bool(high & 0x8000)))
    alpha = (SOP2M_OPERATIONS[(low >> 16) & 3],
             (SOP2_ALPHA_FACTORS[0][(high >> 20) & 3], SOP2_ALPHA_FACTORS[1][(high >> 9) & 3]),
             (bool(high & 0x800), bool(high & 4)))
    rows = []
    for step in offsets:
        advance = tuple(delta if reg[0] < 4 else 0 for delta, reg in zip((step[0], step[2], step[3]), registers))
        for continuation, lanes, (operation, factors, complements) in (('', 'xyz', color), ('+', '---w', alpha)):
            dest, src1, src2 = (register_text(reg, lanes, 0, offset, prefixes)
                                for reg, offset in zip(registers, advance))
            if None in (dest, src1, src2):
                return None
            broadcast = '---w' if continuation else 'www'
            alpha_sources = tuple(register_text(reg, broadcast, 0, offset, prefixes)
                                  for reg, offset in zip(registers[1:], advance[1:]))
            operation, terms = sop_terms(
                operation, factors, complements, (None, src1, src2), (None, *alpha_sources),
                source_complement=bool(not continuation and low & 0x100000))
            rows.append(f'{predicate}{continuation}{operation}.{data_type} {dest}, ' + ', '.join(terms))
    return rows


def sop3_has_alternate_result(high):
    # The stock decoder builds alternate interpolation IRs for these selectors.
    # Its formatter takes an internal error path on those rows.
    return bool(high & 0x200c00)


def native_sop3_rows(low, high, prefixes, packed_formats):
    if sop3_has_alternate_result(high):
        return None
    color_op, alpha_op = (high >> 20) & 3, (high >> 9) & 3
    prepared = prepare_packed_registers((
        register_fields(high & 3, (low >> 21) & 127, extended=bool(high & 0x80000), destination=True),
        register_fields(2 if high & 4 else 0, (low >> 14) & 127),
        register_fields(low >> 30, (low >> 7) & 127, extended=bool(high & 0x20000)),
        register_fields((low >> 28) & 3, low & 127, extended=bool(high & 0x10000)),
    ), packed_formats)
    if prepared is None:
        return None
    registers, fx10 = prepared
    data_type = 'fx10' if fx10 else 'fx8'
    predicate = MAD_PREDICATES[(high >> 25) & 3]
    factor2 = SOP3_FACTORS[(high >> 3) & 7]
    complement2 = bool(high & 0x8000)
    color = (SOP2M_OPERATIONS[color_op], SOP3_FACTORS[(high >> 6) & 7], bool(high & 0x1000000))
    alpha = (SOP2M_OPERATIONS[alpha_op], SOP3_ALPHA_FACTORS[(high >> 12) & 3], bool(high & 0x4000))
    rows = []
    for continuation, lanes, broadcast, part in (('', 'xyz', 'www', color), ('+', '---w', '---w', alpha)):
        dest, *sources = (register_text(reg, lanes, 0, 0, prefixes) for reg in registers)
        if dest is None or any(source is None for source in sources):
            return None
        alpha_sources = tuple(register_text(reg, broadcast, 0, 0, prefixes) for reg in registers[1:])
        operation, factor1, complement1 = part
        operation, terms = sop_terms(operation, (factor1, factor2), (complement1, complement2),
                                     sources, alpha_sources)
        rows.append(f'{predicate}{continuation}{operation}.{data_type} {dest}, ' + ', '.join(terms))
    return rows


def native_i8mad_rows(low, high, repeat_offsets, prefixes, packed_formats):
    count = 1 + ((high >> 12) & 7)
    if count > 1 and repeat_offsets is None:
        return None
    offsets = repeat_offsets[:count] if count > 1 else (ZERO_REPEAT_OFFSETS,)
    prepared = prepare_packed_registers((
        register_fields(high & 3, (low >> 21) & 127, extended=bool(high & 0x80000), destination=True),
        register_fields(2 if high & 4 else 0, (low >> 14) & 127),
        register_fields(low >> 30, (low >> 7) & 127, extended=bool(high & 0x20000)),
        register_fields((low >> 28) & 3, low & 127, extended=bool(high & 0x10000)),
    ), packed_formats)
    if prepared is None:
        return None
    registers, fx10 = prepared
    dtype = 'fx10' if fx10 else 'u8'
    predicate = MAD_PREDICATES[(high >> 25) & 3]
    mnemonic = 'mad' + ('.sat' if high & 0x800 else '') + '.' + dtype
    addend = (high >> 20) & 3
    color = ((2, bool(high & 0x20), bool(high & 0x1000000)),
             (3, bool(high & 0x10), bool(high & 0x8000)),
             (1 + (addend & 1), bool(addend & 2), bool(high & 0x400)))
    alpha = ((2, False, bool(high & 0x80)), (3, False, bool(high & 0x100)),
             (1 + bool(high & 0x200), False, bool(high & 0x40)))
    # Stock emits a single four-lane row when the selections match, or
    # separate color and alpha rows for each MOE iteration.
    parts = (('', 'xyzw', color),) if color == alpha else (('', 'xyz', color), ('+', '---w', alpha))
    rows = []
    for step in offsets:
        register_offsets = tuple(offset if reg[0] < 4 else 0 for reg, offset in zip(registers, step))
        for continuation, lanes, terms in parts:
            dest = register_text(registers[0], lanes, 0, register_offsets[0], prefixes)
            if dest is None:
                return None
            rendered = [dest]
            for source, broadcast, complement in terms:
                operand = register_text(registers[source], 'www' if broadcast else lanes, 0,
                                        register_offsets[source], prefixes)
                if operand is None:
                    return None
                if source == 1 and high & 8:
                    operand = '-' + operand
                rendered.append(f'(1.0 - {operand})' if complement else operand)
            rows.append(f'{predicate}{continuation}{mnemonic} ' + ', '.join(rendered))
    return rows


def native_bitwise_rows(low, high, repeat_offsets, prefixes):
    family = high >> 27
    rlp = family == 14
    operation = 'rlp' if rlp else VBW_OPERATIONS[family - 10][(high >> 3) & 1]
    if operation is None:
        return None
    count = 1 + ((high >> 12) & 15)
    if count > 1 and repeat_offsets is None:
        return None
    offsets = repeat_offsets[:count] if count > 1 else (ZERO_REPEAT_OFFSETS,)
    predicate = BRANCH_PREDICATES[(high >> 24) & 7]
    prefix = ('Pn' if predicate == 'pn' else predicate) + ' ' if predicate else ''
    width, swizzle = ('u16', '.xy') if high & 4 else ('u32', '.x')
    mnemonic = f'{prefix}{operation}.{width}'
    dest_num, src1_num, src2_num = (low >> 21) & 127, (low >> 7) & 127, low & 127
    src2_bank = (low >> 28) & 3
    predicate_source = (low >> 14) & 127 if rlp else None
    immediate = None
    if not rlp and high & 0x10000 and src2_bank == 2:
        # Source 2 assembles a 16-bit immediate, then rotates it as 32 bits.
        value = ((high & 0x30) << 10) | ((low >> 7) & 0x3f80) | src2_num
        rotate = (high >> 6) & 31
        rotated = ((value << rotate) | (value >> (32 - rotate))) & 0xffffffff
        immediate = f'{rotated:#x}'
    invert = '~' if not rlp and high & 0x800 else ''
    rows = []
    for dest_step, _, src1_step, src2_step in offsets:
        dest = integer_destination_register(prefixes, high & 3, dest_num, dest_step, swizzle,
                                            extended=bool(high & 0x80000))
        src1 = integer_mad_register(prefixes, low >> 30, src1_num, src1_step, swizzle=swizzle,
                                    extended=bool(high & 0x20000))
        if predicate_source is not None:
            src2 = f'p{predicate_source + src2_step}'
        elif immediate is not None:
            src2 = immediate
        else:
            src2 = integer_mad_register(prefixes, src2_bank, src2_num, src2_step,
                                        swizzle=swizzle, extended=bool(high & 0x10000))
        if None in (dest, src1, src2):
            return None
        rows.append(f'{mnemonic} {dest}, {src1}, {invert}{src2}')
    return rows


def i16mad_operand(low, high, offsets, prefixes):
    if high >> 27 != 0x14:
        return None
    dest = integer_destination_register(prefixes, high & 3, (low >> 21) & 127, offsets[0], '.xy',
                                        extended=bool(high & 0x80000))
    if dest is None:
        return None
    if high & 0x1000000:
        dest = f'abs({dest})'

    src0 = integer_mad_register(prefixes, 2 if high & 4 else 0, (low >> 14) & 127, offsets[1])
    format1, format2 = (high >> 6) & 3, (high >> 8) & 3
    extend1, extend2 = bool(high & 0x20000), bool(high & 0x10000)
    bank1, bank2 = low >> 30, (low >> 28) & 3
    num1, num2 = (low >> 7) & 127, low & 127
    if ((extend1 and bank1 == 1 and num1 & 64 and named_special_register(num1, 0, '') is None)
            or (extend2 and bank2 == 1 and num2 & 64 and named_special_register(num2, 0, '') is None)):
        return None
    src1 = integer_mad_register(prefixes, bank1, num1, offsets[2], extended=extend1)
    src2 = integer_mad_register(prefixes, bank2, num2, offsets[3], extended=extend2, swizzle='.xy')
    if src1 is None or src2 is None:
        return None
    if format1:
        src1 += '.hi8' if high & 0x100000 else '.lo8'
    if format2:
        src2 += '.hi8' if high & 0x20 else '.lo8'
    if high & 0x200000:
        src2 = '-' + src2

    suffix = 'i16' if high & 0x800 else 'u16'
    saturate = '.sat' if high & 0x400 else ''
    return f'{MAD_PREDICATES[(high >> 25) & 3]}mad.{suffix}{saturate} {dest}, {src0}.xy, {src1}, {src2}'


def i32mad_operand(low, high, offsets, prefixes):
    # The standalone formatter displays a full 32-bit destination and
    # addend, plus the selected halves of both multiplicands. Arithmetic
    # control flags and the decoded carry operands have no display fields.
    if (high >> 6) & 3 == 3:
        return None

    dest_bank, dest_number = high & 3, (low >> 21) & 127
    dest = integer_destination_register(prefixes, dest_bank, dest_number, offsets[0], '.x',
                                        extended=bool(high & 0x80000))
    if dest is None:
        return None
    mul0 = integer_mad_register(prefixes, 2 if high & 4 else 0, (low >> 14) & 127, offsets[1])
    mul1 = integer_mad_register(prefixes, low >> 30, (low >> 7) & 127, offsets[2], extended=bool(high & 0x20000))
    if mul1 is None:
        return None
    addend_bank, extend_addend = (low >> 28) & 3, bool(high & 0x10000)
    addend = integer_mad_register(prefixes, addend_bank, low & 127, offsets[3], extended=extend_addend, swizzle='.x')
    if addend is None:
        return None
    signed = 'i32' if high & 0x800 else 'u32'
    saturate = '.sat' if high & 0x400 else ''
    half0 = 'hi16' if high & 0x1000000 else 'lo16'
    half1 = 'hi16' if high & 0x200000 else 'lo16'
    return (f'{MAD_PREDICATES[(high >> 25) & 3]}mad.{signed}{saturate} '
            f'{dest}, {mul0}.{half0}, {mul1}.{half1}, {addend}')


def i32mad2_operand(low, high, offsets, prefixes):
    result_format = (high >> 20) & 3
    if result_format >= 2:
        return None
    bank, number = high & 3, (low >> 21) & 127
    dest = integer_destination_register(prefixes, bank, number, offsets[0], '.x', extended=bool(high & 0x80000))
    # The stock formatter skips an internal operand before the displayed source0.
    source0_bank = (0, 2, 1, 3)[((high >> 14) & 2) | ((high >> 2) & 1)]
    source0 = integer_mad_register(prefixes, source0_bank, (low >> 14) & 127, offsets[1], swizzle='.x')
    source1 = integer_mad_register(prefixes, low >> 30, (low >> 7) & 127, offsets[2],
                                   extended=bool(high & 0x20000), swizzle='.x')
    source2 = integer_mad_register(prefixes, (low >> 28) & 3, low & 127, offsets[3],
                                   extended=bool(high & 0x10000), swizzle='.x')
    if dest is None or source1 is None or source2 is None:
        return None
    source1 = '-' + source1 if high & 0x100 else source1
    source2 = '-' + source2 if high & 0x80 else source2
    predicate = BRANCH_PREDICATES[(high >> 24) & 7]
    prefix = f'{"Pn" if predicate == "pn" else predicate} ' if predicate else ''
    width = 'i32' if high & 0x200 else 'u32'
    return f'{prefix}mad.{width}.s{result_format} {dest}, {source0}, {source1}, {source2}'


def smlsi_slots(low, high):
    for bit in range(3, -1, -1):
        field = (low >> (8 * bit)) & 255
        if high & (1 << bit):
            yield tuple((field >> (2 * step)) & 3 for step in range(4))
        else:
            yield field if field < 128 else field - 256


def smlsi_operand(low, high):
    fields = []
    for slot in smlsi_slots(low, high):
        if isinstance(slot, tuple):
            fields.append(''.join('xyzw'[selector] for selector in slot))
        else:
            fields.append(f'{slot & 0xffffffff:#x}')
    fields.extend(f'{(high >> bit) & 1:#x}' for bit in range(3, -1, -1))
    fields.extend(f'{4 * ((high >> bit) & 15):#x}' for bit in (12, 8, 4))
    return 'smlsi ' + ', '.join(fields)


def smlsi_repeat_offsets(low, high):
    if not is_direct_smlsi(high):
        return None
    # Bank limits are stored separately and do not enter ShaderPerf's
    # expanded operand calculation.
    slots = tuple(smlsi_slots(low, high))
    return tuple(tuple(slot[step & 3] if isinstance(slot, tuple) else slot * step for slot in slots)
                 for step in range(16))


def apply_moe_state(low, high, offsets, packed, unknown_bases):
    if high & 0xf8300000 != 0xf8100000:
        return offsets, packed
    if is_extended_moe(high):
        return None, None
    selector = (high >> 24) & 7
    if selector == 2:
        if is_direct_smlsi(high):
            return (None if unknown_bases else smlsi_repeat_offsets(low, high)), packed
        return None, packed
    if selector == 5:
        if is_direct_setfc(low, high):
            return offsets, bool(low & 0x100)
        return None, None
    if selector in (0, 1, 3, 4):
        return offsets, packed
    return None, None


def propagate_moe_states(stream, words):
    """Propagate SMLSI repeat offsets and SETFC packed-format state like ShaderPerf's CFG worklist."""
    count = len(words)
    if not count:
        return (), ()
    unknown_bases = any(high & 0xfff00000 == 0xfb100000 and not is_stock_scalar_smbo(high) for _, high in words)
    if not any(high & 0xf8300000 == 0xf8100000 for _, high in words):
        return (None if unknown_bases else DEFAULT_REPEAT_OFFSETS,) * count, (True,) * count

    # Mirror fun_BuildStandaloneShaderFlowGraph (0x10008770): collect block entry
    # indices in ascending unsigned order, allocating entry/exit stubs first.
    split_points = {0}
    for index, (low, high) in enumerate(words):
        if instruction_ends(high):
            split_points.add(count)
            split_points.add(index + 1)
        if high & 0xf87801c0 == 0xf8000040:
            displacement = (low & 0xfffff) - (0x100000 if low & 0x80000 else 0)
            split_points.add((index + displacement) & 0xffffffff)
            split_points.add(index + 1)
        elif high & 0xf87001c0 == 0xf8000080:
            split_points.add(index + 1)

    entry_block, exit_block = 0, 1
    block_by_start = {}
    next_id = 2
    for start in sorted(split_points):
        block_by_start[start] = next_id
        next_id += 1
    block_by_start[count] = exit_block

    succs = [[] for _ in range(next_id)]
    block_instrs = [[] for _ in range(next_id)]
    succs[entry_block].append(block_by_start[0])

    current = None
    for index, (low, high) in enumerate(words):
        if index in block_by_start:
            current = block_by_start[index]
        block_instrs[current].append(index)
        if high & 0xf87803c0 == 0xf8000040:
            displacement = (low & 0xfffff) - (0x100000 if low & 0x80000 else 0)
            target = block_by_start[(index + displacement) & 0xffffffff]
            if target not in succs[current]:
                succs[current].append(target)
            if (high >> 24) & 7:
                fallthrough = block_by_start[index + 1]
                if fallthrough not in succs[current]:
                    succs[current].append(fallthrough)
            current = None
        elif high & 0xf87001c0 != 0xf8000080:
            if (index + 1) in block_by_start and block_by_start[index + 1] != current:
                fallthrough = block_by_start[index + 1]
                if fallthrough not in succs[current]:
                    succs[current].append(fallthrough)

    preds = [0] * next_id
    for outs in succs:
        for target in outs:
            preds[target] += 1

    # Mirror fun_PropagateUsseMoeState (0x1000ae70): seed predecessor-free blocks,
    # visit each block at most once in block allocation order, and copy its post-block
    # state into every successor (including already-visited back-edge targets).
    default_state = (None if unknown_bases else DEFAULT_REPEAT_OFFSETS, True)
    block_state = [default_state] * next_id
    worklist = [block for block in range(next_id) if preds[block] == 0]
    heapq.heapify(worklist)
    visited = set()
    while worklist:
        block = heapq.heappop(worklist)
        if block in visited:
            continue
        visited.add(block)
        offsets, packed = block_state[block]
        for index in block_instrs[block]:
            low, high = words[index]
            offsets, packed = apply_moe_state(low, high, offsets, packed, unknown_bases)
        post = offsets, packed
        for target in succs[block]:
            block_state[target] = post
            heapq.heappush(worklist, target)

    # Mirror fun_EmitDisassemblyBlock (0x10009610): start each block from its final
    # recorded state and apply in-block MOE updates sequentially.
    repeat_out = [None] * count
    packed_out = [True] * count
    for block, indices in enumerate(block_instrs):
        if not indices:
            continue
        offsets, packed = block_state[block]
        for index in indices:
            low, high = words[index]
            offsets, packed = apply_moe_state(low, high, offsets, packed, unknown_bases)
            repeat_out[index] = offsets
            packed_out[index] = packed
    return repeat_out, packed_out


def repeat_states(stream, words, *, allow_format_control=False):
    return propagate_moe_states(stream, words)[0]


def repeat_states_with_format_control(stream, words):
    return propagate_moe_states(stream, words)[0]


def repeat_states_from_block_smlsi(stream, words):
    """Recover repeat offsets across control flow via the stock MOE worklist."""
    return propagate_moe_states(stream, words)[0]


def native_repeat_operands(primary, secondary):
    arithmetic, i16, i32, native_fallbacks = {}, {}, {}, {}
    families = {
        7: (native_vmov_operand, arithmetic, 3),
        0x14: (i16mad_operand, i16, 7),
        0x15: (i32mad_operand, i32, 7),
        0x1a: (i32mad2_operand, arithmetic, 7),
    }
    for program, stream in enumerate((primary, secondary)):
        words = tuple(INSTRUCTION.iter_unpack(stream))
        # ShaderPerf prints the decoded register numbers plus the repeat
        # increment. The stock SMBO decode updates only the separate base fields.
        unknown_bases = any(high & 0xfff00000 == 0xfb100000 and not is_stock_scalar_smbo(high) for _, high in words)
        states, packed_formats = propagate_moe_states(stream, words)
        prefixes = SECONDARY_REGISTER_PREFIXES if program else DIRECT_REGISTER_PREFIXES
        for index, ((low, high), repeat_offsets) in enumerate(zip(words, states)):
            opcode = high >> 27
            if opcode in (0, 1, 2):
                vector_row = native_vmad2_row if opcode == 0 else native_vnmad_row
                if row := vector_row(low, high, prefixes):
                    arithmetic[program, index] = [row]
                continue
            if opcode == 3 and not unknown_bases:
                vector_rows = native_vmad_rows if high & 0x200000 else native_vdp_rows
                if rows := vector_rows(low, high, repeat_offsets, prefixes):
                    arithmetic[program, index] = rows
                continue
            if opcode in (4, 5):
                if rows := native_vdual_rows(low, high, prefixes):
                    # The helper's combined row can omit precision and inactive lanes.
                    arithmetic[program, index] = rows
                continue
            if opcode == 6 and not unknown_bases:
                if rows := native_vcomp_rows(low, high, repeat_offsets, prefixes):
                    arithmetic[program, index] = rows
                continue
            if opcode == 0x1c:
                if rows := native_smp_rows(low, high, repeat_offsets, prefixes):
                    native_fallbacks[program, index] = rows
                continue
            if opcode == 8:
                if rows := native_vpck_rows(low, high, repeat_offsets, prefixes):
                    # Preserve decoded table lanes when the helper prints cN.
                    listing = arithmetic if any('{' in row for row in rows) else native_fallbacks
                    listing[program, index] = rows
                continue
            if opcode in (9, 15):
                if rows := native_vtst_rows(low, high, repeat_offsets, prefixes):
                    # The helper can leave a floating predicate test's
                    # constant table operand as a register such as c0.x.
                    listing = arithmetic if opcode == 9 and any('{' in row for row in rows) else native_fallbacks
                    listing[program, index] = rows
                continue
            if opcode in (29, 30):
                if rows := native_load_store_rows(low, high, repeat_offsets, prefixes):
                    native_fallbacks[program, index] = rows
                continue
            if opcode == 0x11:
                if rows := native_sop3_rows(low, high, prefixes, packed_formats[index]):
                    native_fallbacks[program, index] = rows
                continue
            if 10 <= opcode <= 14 or opcode in (0x10, 0x13, 0x19):
                if opcode >= 0x10:
                    packed_rows = native_sop2_rows if opcode == 0x10 else native_i8mad_rows
                    rows = packed_rows(low, high, repeat_offsets, prefixes, packed_formats[index])
                else:
                    rows = native_bitwise_rows(low, high, repeat_offsets, prefixes)
                if rows:
                    # The helper loses the 16-bit lane pair and doubles the bitwise register index.
                    indexed = (high & 3 == 3
                               or high & 0x20000 and low >> 30 in (0, 3)
                               or high & 0x10000 and (low >> 28) & 3 in (0, 3))
                    # Direct index destinations use the whole register in the stock listing.
                    direct_index = high & 0x8f003 == 0x80002 and (low >> 21) & 127 in (1, 2)
                    # Special bank 1 renders named registers and integer table words.
                    special = (high & 0x80003 == 0x80001
                               or high & 0x20000 and low >> 30 == 1
                               or high & 0x10000 and (low >> 28) & 3 == 1)
                    listing = (arithmetic if 10 <= opcode <= 13 and (high & 4 or indexed or direct_index or special)
                               else native_fallbacks)
                    listing[program, index] = rows
                continue
            family = families.get(opcode)
            if family is None:
                continue
            operand, operands, repeat_mask = family
            repeat = 1 + ((high >> 12) & repeat_mask)
            if unknown_bases and (opcode != 7 or repeat != 1):
                continue
            if repeat == 1:
                offsets = (ZERO_REPEAT_OFFSETS,)
            elif repeat_offsets is not None:
                offsets = repeat_offsets[:repeat]
            else:
                continue
            rows = [operand(low, high & ~(repeat_mask << 12), step, prefixes) for step in offsets]
            if all(row is not None for row in rows):
                operands[program, index] = rows
    return arithmetic, i16, i32, native_fallbacks


def packed_format_states(stream, words):
    return propagate_moe_states(stream, words)[1]


def sop2m_row(registers, data_type, operation, mask, factors, complements, prefixes, *, alpha_only=False):
    lanes = vmov_lanes(mask, 'xyzw')
    destination = register_text(registers[0], lanes, 0, 0, prefixes)
    if destination is None:
        return None
    if not lanes:
        destination += '.----'
    alpha_lanes = '---w' if alpha_only else 'www'
    rendered = {}

    def source(index, swizzle):
        key = index, swizzle
        if key not in rendered:
            rendered[key] = register_text(registers[index], swizzle, 0, 0, prefixes)
        return rendered[key]

    if operation in ('min', 'max'):
        terms = source(1, lanes), source(2, lanes)
    elif complements == (False, False) and factors in ((6, 0), (0, 5)):
        operation = 'mul'
        terms = source(1, lanes), source(2, lanes)
    else:
        terms = []
        for idx, factor, complement in zip((1, 2), factors, complements):
            if factor == 0 and not complement:
                terms.append('0')
                continue
            base = source(idx, lanes)
            if base is None:
                return None
            if factor == 0:
                terms.append(base)
                continue
            if factor == 2:
                a1, a2 = source(1, alpha_lanes), source(2, alpha_lanes)
                if a1 is None or a2 is None:
                    return None
                multiplier = f'min({a1},1.0 - {a2})'
            else:
                multiplier = source(1 if factor in (5, 8) else 2, alpha_lanes if factor in (8, 9) else lanes)
                if multiplier is None:
                    return None
            if complement:
                multiplier = f'(1.0 - {multiplier})'
            terms.append(f'{multiplier} * {base}')
    if any(term is None for term in terms):
        return None
    return f'{operation}.{data_type} {destination}, {terms[0]}, {terms[1]}'


def native_sop2m_rows(low, high, prefixes, packed_formats):
    if high >> 27 != 0x12:
        return None
    factors = SOP2M_FACTORS[(high >> 6) & 7], SOP2M_FACTORS[(high >> 3) & 7]
    if None in factors:
        return None
    prepared = prepare_packed_registers((
        register_fields(high & 3, (low >> 21) & 127, extended=bool(high & 0x80000), destination=True),
        register_fields(low >> 30, (low >> 7) & 127, extended=bool(high & 0x20000)),
        register_fields((low >> 28) & 3, low & 127, extended=bool(high & 0x10000)),
    ), packed_formats)
    if prepared is None:
        return None
    registers, fx10 = prepared
    color, alpha = SOP2M_OPERATIONS[(high >> 20) & 3], SOP2M_OPERATIONS[(high >> 9) & 3]
    mask = (high >> 12) & 7
    writes_alpha = bool(high & 0x800)
    complements = bool(high & 0x1000000), bool(high & 0x8000)
    split_alpha = writes_alpha and color != alpha
    predicate = MAD_PREDICATES[(high >> 25) & 3]
    data_type = 'fx10' if fx10 else 'fx8'
    first = sop2m_row(registers, data_type, color, mask | (8 if writes_alpha and not split_alpha else 0),
                      factors, complements, prefixes)
    if first is None:
        return None
    rows = [predicate + first]
    if split_alpha:
        second = sop2m_row(registers, data_type, alpha, 8, factors, complements, prefixes, alpha_only=True)
        if second is None:
            return None
        rows.append(predicate + '+' + second)
    return rows


def sop2m_operands(low, high):
    # The unpredicated form uses direct destination and source1 registers.
    # Extended source2 is supported only as an immediate.
    if high >> 27 != 0x12 or high & 0x060a0000 or high & 3 == 3:
        return None
    destination = direct_register(high & 3, (low >> 21) & 127)
    source1 = direct_register(low >> 30, (low >> 7) & 127)
    bank2 = (low >> 28) & 3
    if high & 0x10000:
        if bank2 != 2:
            return None
        source2 = f'#{low & 127}'
    else:
        source2 = direct_register(bank2, low & 127)
    factor1 = SOP_FACTORS.get((high >> 6) & 7)
    factor2 = SOP_FACTORS.get((high >> 3) & 7)
    mask = ''.join(channel for channel, bit in zip('rgba', (2, 4, 8, 1)) if (high >> 11) & bit)
    if None in (destination, source1, source2, factor1, factor2) or not mask:
        return None
    if high & 0x01000000:
        factor1 = '1' if factor1 == '0' else '1-' + factor1
    if high & 0x8000:
        factor2 = '1-' + factor2
    color, alpha = SOP_OPERATIONS[(high >> 20) & 3], SOP_OPERATIONS[(high >> 9) & 3]
    decoded = (f'SOP2M {destination}, {source1}, {source2} mask={mask} color={color} alpha={alpha}'
               f' factors={factor1},{factor2}{execution_flags(high)}')
    return decoded, [f'SOP2M:{color}', f'SOP2M:{alpha}']


def sample_register(bank, number, program):
    if bank == 0 and number >= 124:
        return f'i{number - 124}'
    return direct_register(3 if program == 1 else bank, 2 * number, internal_limit=248)


def smp_lod_operand(low, high, program, row):
    dim = ((high >> 10) & 3) + 1
    mode = (high >> 8) & 3
    fmt = (high >> 14) & 3
    # Bias or replace, F16/F32 result and F32 coordinates, with a direct
    # SA sampler descriptor and no sideband mode or packed variation.
    if (high >> 27 != 0x1c or dim not in (2, 3) or mode not in (1, 2)
            or fmt not in (2, 3) or high & 0x073f3078):
        return None
    bank = 'r'
    if high & 0x80:
        bank = 'sa' if program == 1 else 'pa'
    dest = f'{bank}{(low >> 21) & 127}'
    coords = sample_register(2 if high & 4 else 0, (low >> 14) & 127, program)
    sampler = sample_register(low >> 30, (low >> 7) & 127, program)
    lod = sample_register((low >> 28) & 3, low & 127, program)
    if not sampler.startswith('sa'):
        return None
    swizzle = 'xy' if dim == 2 else 'xyz'
    fmt_name = 'f16' if fmt == 2 else 'f32'
    decoded = f'SMP{dim}d.{fmt_name}.f32 {dest}.x {coords}.{swizzle} {sampler}'
    if row != decoded + ' INVALID65535.?':
        return None
    lod_mode = 'bias' if mode == 1 else 'replace'
    return f'{decoded} {lod}.x lod={lod_mode} drc{high & 3}{execution_flags(high)}'


def global_test_operand(low, high, row):
    # The SPECIAL source1 bank and its high register bit select GLOBAL.
    # The open helper's compare formatter currently lacks this bank label.
    number = (low >> 7) & 127
    if high >> 27 != 9 or not high & 0x20000 or low >> 30 != 1 or not number & 0x40:
        return None
    index = number & 63
    match = GLOBAL_TEST.search(row)
    if match is None or match['register'] != f'INVALID{index}':
        return None
    start, end = match.span('register')
    return row[:start] + f'global{index}' + row[end:]


def resolve_sop_and_sample_operands(matched, primary, secondary=b''):
    sop, sampler, tests = 0, 0, 0
    for program, stream in enumerate((primary, secondary)):
        for index, (low, high) in enumerate(INSTRUCTION.iter_unpack(stream)):
            key = program, index
            readings = matched.get(key)
            if program == 0 and readings and (result := sop2m_operands(low, high)):
                decoded, legacy = result
                if readings == legacy:
                    matched[key] = [decoded]
                    sop += 1
            elif readings and len(readings) == 1 and (decoded := smp_lod_operand(low, high, program, readings[0])):
                matched[key] = [decoded]
                sampler += 1
            elif program == 0 and readings and len(readings) == 1 and (
                    decoded := global_test_operand(low, high, readings[0])):
                matched[key] = [decoded]
                tests += 1
    return sop, sampler, tests


def helper_uses_generic_pack_operands(primary, secondary, key, readings):
    if not any('VPCK' in row for row in readings):
        return False
    program, index = key
    _, high = INSTRUCTION.unpack_from((primary, secondary)[program], index * INSTRUCTION.size)
    if high >> 27 != 8:
        return False
    destination_format, source_format = (high >> 6) & 7, (high >> 9) & 7
    # The stock opcode table uses a typed move when both formats match.
    if destination_format == source_format:
        return True
    # For F32 packs, the fields and the swizzle select the active pair lanes.
    # The helper can instead print both encoded sources as vector reads.
    return source_format == 6 and any('VPCK' in row and ' (' in row for row in readings)


def helper_mislabels_cube(primary, secondary, key, readings):
    if not any('SMP3d.' in row for row in readings):
        return False
    program, index = key
    _, high = INSTRUCTION.unpack_from((primary, secondary)[program], index * INSTRUCTION.size)
    # SGX543 dimension 2 encodes cube sampling in all four LOD modes.
    return high >> 27 == 0x1c and (high >> 10) & 3 == 2


def helper_omits_gradient_operand(primary, secondary, key, readings):
    if not any('SMP2d.' in row and row.endswith(' INVALID65535.?') for row in readings):
        return False
    program, index = key
    _, high = INSTRUCTION.unpack_from((primary, secondary)[program], index * INSTRUCTION.size)
    # A 2D gradient sample reads the fourth operand even if the helper omits it.
    dimension, mode = (high >> 10) & 3, (high >> 8) & 3
    return high >> 27 == 0x1c and dimension == 1 and mode == 3


def helper_scalarizes_sample_destination(primary, secondary, key, readings):
    if not any(SMP2D_SCALAR_DESTINATION.search(row) for row in readings):
        return False
    program, index = key
    _, high = INSTRUCTION.unpack_from((primary, secondary)[program], index * INSTRUCTION.size)
    # 2D sampling writes a whole texture result register.
    dimension, mode = (high >> 10) & 3, (high >> 8) & 3
    return high >> 27 == 0x1c and dimension == 1 and mode in (0, 1, 2)


def helper_pads_test_component(primary, secondary, key, readings):
    if not any(VTST_PADDED_COMPONENT.search(row) for row in readings):
        return False
    program, index = key
    low, high = INSTRUCTION.unpack_from((primary, secondary)[program], index * INSTRUCTION.size)
    if high >> 27 != 9 or (low >> 18) & 3:
        return False
    # A binary scalar float test prints each selected source component directly.
    channel, alu = (high >> 4) & 7, (low >> 14) & 15
    return channel in (1, 2, 3) and (alu in (2, 3) or 9 <= alu <= 14)


def helper_scalarizes_compare_mask(primary, secondary, key, readings):
    if not any('CMPMSK.' in row for row in readings):
        return False
    program, index = key
    low, high = INSTRUCTION.unpack_from((primary, secondary)[program], index * INSTRUCTION.size)
    unit, alu = (low >> 18) & 3, (low >> 14) & 15
    # Floating compare-mask uses four lanes, including any broadcast lanes.
    return high >> 27 == 15 and unit == 0 and alu == 14


def helper_misdecodes_test_condition(primary, secondary, key, readings):
    program, index = key
    _, high = INSTRUCTION.unpack_from((primary, secondary)[program], index * INSTRUCTION.size)
    if high >> 27 not in (9, 15) or (high >> 8) & 3 or not high & 0x80:
        return False
    # Zero-disabled tests (always, poszero, negzero) are mis-decoded by the
    # helper as ne/lt/gt because it ignores the zero-test enable field.
    comparison = VTST_COMPARISONS.get(((high >> 10) & 3) | 16)
    return comparison is not None and any(f'.{comparison[1]}.' not in row for row in readings)


def helper_uses_unresolved_test_special(primary, secondary, key, readings):
    program, index = key
    low, high = INSTRUCTION.unpack_from((primary, secondary)[program], index * INSTRUCTION.size)
    opcode = high >> 27
    if opcode not in (9, 15):
        return False
    unit, alu = (low >> 18) & 3, (low >> 14) & 15
    unary = unit == 0 and 4 <= alu <= 7
    numbers = []
    if opcode == 15 and high & 0x80003 == 0x80001:
        numbers.append((low >> 21) & 127)
    if high & 0x20000 and low >> 30 == 1:
        numbers.append((low >> 7) & 127)
    if not unary and high & 0x10000 and (low >> 28) & 3 == 1:
        numbers.append(low & 127)
    if not numbers:
        return False
    has_named = any(number & 64 for number in numbers)
    has_constant = any(not number & 64 for number in numbers)
    return any((has_named and HELPER_INVALID_REGISTER.search(row))
               or (has_constant and HELPER_CONSTANT_REGISTER.search(row))
               for row in readings)


def helper_omits_blend_format(primary, secondary, key, readings):
    if not readings or not readings[0].startswith(SPLIT_SOP):
        return False
    program, index = key
    _, high = INSTRUCTION.unpack_from((primary, secondary)[program], index * INSTRUCTION.size)
    # The helper labels color and alpha operations without resolving the
    # packed register format, source terms, or lanes.
    placeholder = PACKED_BLEND_PLACEHOLDERS.get(high >> 27)
    return placeholder is not None and all(row.startswith(placeholder) for row in readings)


def helper_uses_generic_memory_address(primary, secondary, key, readings):
    if not any(row.startswith(('LDR ', 'STR ')) or ' LDR ' in row or ' STR ' in row for row in readings):
        return False
    program, index = key
    low, high = INSTRUCTION.unpack_from((primary, secondary)[program], index * INSTRUCTION.size)
    if high >> 27 not in (0x1d, 0x1e):
        return False
    mode = (high >> 10) & 3
    # Stock preserves the local mode and prints the encoded immediate offset.
    immediate_offset = high & 0x20000 and low >> 30 == 2 and (low >> 7) & 127
    return mode == 1 or (mode == 0 and bool(immediate_offset))


def helper_omits_limm_type(primary, secondary, key, readings):
    if not any(HELPER_IMMEDIATE_MOVE.search(row) for row in readings):
        return False
    program, index = key
    _, high = INSTRUCTION.unpack_from((primary, secondary)[program], index * INSTRUCTION.size)
    return high & 0xff300000 == 0xfc200000


def helper_overstates_depthf_sources(primary, secondary, key, readings):
    if not any(HELPER_DEPTHF_SOURCES.search(row) for row in readings):
        return False
    program, index = key
    _, high = INSTRUCTION.unpack_from((primary, secondary)[program], index * INSTRUCTION.size)
    # The stock listing displays source zero for DEPTHF.
    return high & 0xff300000 == 0xfb300000


def decode_operands(executable, data, primary, secondary):
    count = (len(primary) + len(secondary)) // INSTRUCTION.size
    native = native_special_operands(primary, secondary)
    arithmetic, i16, i32, native_fallbacks = native_repeat_operands(primary, secondary)
    native.update(arithmetic)
    native.update(native_fallbacks)
    mad_operands = (
        ('resolved_i32mad_operands', I32MAD_LINE, i32),
        ('resolved_i16mad_operands', I16MAD_LINE, i16),
    )
    for _, _, rows in mad_operands:
        native.update(rows)
    report = dict(source='native USSE', instructions=count)
    matched = {}
    reason = None
    if executable is None:
        if len(native) < count:
            reason = 'Set --disassembler or install gxp_disasm on PATH'
    elif data is None:
        if len(native) < count:
            reason = 'No matching captured GXP decoder metadata'
    else:
        try:
            with TemporaryDirectory(prefix='gxp-inspection-') as folder:
                file = Path(folder) / 'program.gxp'
                result = run_decoder(executable, file, data)
                if result.returncode:
                    errors = result.stderr.strip().splitlines()
                    reason = errors[-1][:300] if errors else f'Operand decoder exit {result.returncode}'
                else:
                    matched = operands_at_offsets(result.stdout, primary, secondary)
                    recovered = recover_phase_operands(executable, file, data, result.stdout,
                                                       primary, secondary, matched)
                    if recovered:
                        report['recovered_from_phase_listing'] = len(recovered)
                        matched.update(recovered)
                    report['source'] = 'Vita3K gxp_disasm and native USSE' if native else 'Vita3K gxp_disasm'
        except (OSError, subprocess.TimeoutExpired) as error:
            reason = str(error)
    placed_native = {key: rows for key, rows in native.items()
                     if key not in matched or key in arithmetic or rows[0].startswith(('smbo ', 'smlsi '))
                     or STOCK_RELATIVE_BRANCH.match(rows[0]) or STOCK_FRAGMENT_DISCARD.fullmatch(rows[0])
                     or helper_uses_generic_pack_operands(primary, secondary, key, matched[key])
                     or helper_mislabels_cube(primary, secondary, key, matched[key])
                     or helper_omits_gradient_operand(primary, secondary, key, matched[key])
                     or helper_scalarizes_sample_destination(primary, secondary, key, matched[key])
                     or helper_pads_test_component(primary, secondary, key, matched[key])
                     or helper_scalarizes_compare_mask(primary, secondary, key, matched[key])
                     or helper_misdecodes_test_condition(primary, secondary, key, matched[key])
                     or helper_uses_unresolved_test_special(primary, secondary, key, matched[key])
                     or helper_omits_blend_format(primary, secondary, key, matched[key])
                     or helper_omits_limm_type(primary, secondary, key, matched[key])
                     or helper_overstates_depthf_sources(primary, secondary, key, matched[key])
                     or helper_uses_generic_memory_address(primary, secondary, key, matched[key])}
    if placed_native:
        report['native_operands'] = len(placed_native)
        matched.update(placed_native)
    for counter, placeholder, projected in mad_operands:
        repaired = 0
        for key, rows in projected.items():
            current = matched[key]
            if all(placeholder.match(row) for row in current):
                matched[key] = rows
                repaired += 1
        if repaired:
            report[counter] = repaired
    sop, sampler, tests = resolve_sop_and_sample_operands(matched, primary, secondary)
    if sop:
        report['resolved_sop2m_operands'] = sop
    if sampler:
        report['resolved_smp_lod_operands'] = sampler
    if tests:
        report['resolved_global_test_operands'] = tests
    if (sop or sampler or tests) and report['source'] == 'Vita3K gxp_disasm':
        report['source'] = 'Vita3K gxp_disasm and native USSE'
    if resolved := resolve_ldr_destinations(matched, primary, secondary):
        report['resolved_ldr_destination_spans'] = resolved
    report['matched'] = len(matched)
    report['with_unresolved_operands'] = sum(
        any('INVALID' in row or '.?' in row or row.startswith(SPLIT_SOP)
            or I32MAD_LINE.match(row) or I16MAD_LINE.match(row)
            for row in readings)
        for readings in matched.values())
    if reason is not None:
        report['reason'] = reason
    elif len(matched) != count:
        report['reason'] = 'Unmatched, unmodeled, or ambiguous operands retain the stored word and native fields'
    return matched, report


def unique_instruction_offset(needle, stream):
    """Find one exact occurrence at a stored instruction boundary."""
    match = None
    position = stream.find(needle)
    while position >= 0:
        remainder = position % INSTRUCTION.size
        if remainder == 0:
            if match is not None:
                return None
            match = position // INSTRUCTION.size
        position = stream.find(needle, position + INSTRUCTION.size - remainder)
    return match


def stock_source_labels(database, streams):
    """Select source labels for instructions printed by the stock listing."""
    shown = {}
    for (program, index), label in disassembly_sources(database).items():
        if not (0 <= program < len(streams) and 0 <= index < len(streams[program]) // INSTRUCTION.size):
            continue
        low, high = INSTRUCTION.unpack_from(streams[program], index * INSTRUCTION.size)
        # The stock formatter hides these decoded control forms before SDB lookup.
        if low == 0 and (high in (0xfa440100, 0xfa440700) or high & ~0x00c00003 == 0xf9200000):
            continue
        if high & ~0x000e0003 == 0xfb215000 and low & ~0x8020007f == 0x20000000:
            continue
        shown[program, index] = label
    return shown


def align_captured_sources(database, source, captured, *, stock_listing=False):
    windows = {}
    for program, (original, current) in enumerate(zip(source, captured)):
        if (not original or not current or len(original) % INSTRUCTION.size
                or len(current) % INSTRUCTION.size):
            continue
        original_start = current_start = 0
        if len(original) <= len(current):
            current_start = unique_instruction_offset(original, current)
        else:
            original_start = unique_instruction_offset(current, original)
        if original_start is not None and current_start is not None:
            count = min(len(original), len(current)) // INSTRUCTION.size
            windows[program] = original_start, current_start, count
    result = {}
    sources = stock_source_labels(database, source) if stock_listing else disassembly_sources(database)
    for (program, index), line in sources.items():
        if program not in windows:
            continue
        original_start, current_start, count = windows[program]
        relative = index - original_start
        if 0 <= relative < count:
            result[program, current_start + relative] = line
    return result
