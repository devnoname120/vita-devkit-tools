#!/usr/bin/env python3
"""Build registration and patched ARM ELF objects for a Vita DTrace provider."""
from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass, field, replace
from hashlib import blake2s
import operator
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from dtrace_dof import (
    DOF_SECT_PREXPORT, DOF_SECT_XLEXPORT, DOF_SECT_XLMEMBERS, DOF_XLATOR, DOF_XLMEMBER,
    INTEGER, Program, USDT_PROBE as DOF_PROBE,
)
from vita_prof import (
    CTF_K_INTEGER, DEPENDENCIES, DIF_OP_ADD, DIF_OP_CALL, DIF_OP_LDGS, DIF_OP_MOV, DIF_OP_RET, DIF_OP_SETX,
    DIF_TF_BYREF, DIF_TYPE_CTF, DIF_TYPE_STRING, DOF_SECF_LOAD, DOF_SECT_DIF, DOF_SECT_INTTAB, DOF_SECT_STRTAB,
    DOF_SECT_VARTAB, DOF_VARIABLE, STABILITIES, Dof, dif, dif_var,
)


ELF_HEADER = struct.Struct('<16sHHIIIIIHHHHHH')
ELF_SECTION = struct.Struct('<10I')
ELF_SYMBOL = struct.Struct('<IIIBBH')
ELF_REL = struct.Struct('<II')
ELF_RELA = struct.Struct('<IIi')
DOF_HEADER = struct.Struct('<16sIIIIQQQQ')
DOF_SECTION = struct.Struct('<IIIIQQ')
DOF_RELOCATION = struct.Struct('<IIQQ')
CTF_K_POINTER, CTF_K_ARRAY, CTF_K_STRUCT, CTF_K_UNION, CTF_K_ENUM = 3, 4, 6, 7, 8
DIF_VAR_OTHER_UBASE, DIF_VARIABLE_MAX = 0x0500, 0xffff
DIFV_SCOPE_GLOBAL, DIFV_SCOPE_THREAD, DIFV_SCOPE_LOCAL = 0, 1, 2
DIFV_KIND_ARRAY, DIFV_KIND_SCALAR = 0, 1
DIFV_F_REF, DIFV_F_MOD = 0x1, 0x2
DIFV_SCOPE_NAMES = {
    DIFV_SCOPE_GLOBAL: 'global',
    DIFV_SCOPE_THREAD: 'thread-local',
    DIFV_SCOPE_LOCAL: 'local',
}
DTRACE_STRSIZE_DEFAULT = 256
# Vita 3.65 firmware limits (deci4p_dtracep.elf: dtrace_difo_maxsize, dtrace_global_maxsize).
DTRACE_DIFO_MAXSIZE = 256 * 1024
DTRACE_GLOBAL_MAXSIZE = 16 * 1024
STRING_TYPE = 'string'
# Vita 3.65 built-in arrays implemented in dtrace_dif_variable (0x8100e364): id -> (names, widths_or_None).
# DIF_VAR_REGS (0x0001) is absent and faults with CPU_DTRACE_ILLOP on Vita 3.65.
VITA_BUILTIN_ARRAYS = {
    0x0000: (('args',), None),
    0x0002: (('uregs',), (4, 8)),
}
# Vita 3.65 built-in scalars implemented in dtrace_dif_variable (0x8100e364):
# id -> (allowed_names, type_class, allowed_byte_widths).
# Linux-only IDs such as curcpu (0x0121) fault with CPU_DTRACE_ILLOP and are excluded.
VITA_BUILTIN_SCALARS = {
    0x0100: (('curthread',), 'ptr_or_int', (4, 8)),
    0x0101: (('timestamp',), 'int', (8,)),
    0x0102: (('vtimestamp',), 'int', (8,)),
    0x0103: (('ipl',), 'int', (4,)),
    0x0104: (('epid',), 'int', (4,)),
    0x0105: (('id',), 'int', (4,)),
    **{0x0106 + index: ((f'arg{index}',), 'int', (8,)) for index in range(10)},
    0x0110: (('stackdepth',), 'int', (4,)),
    0x0111: (('caller',), 'ptr_or_int', (4, 8)),
    0x0112: (('probeprov',), 'string', ()),
    0x0113: (('probemod',), 'string', ()),
    0x0114: (('probefunc',), 'string', ()),
    0x0115: (('probename',), 'string', ()),
    0x0116: (('pid',), 'int', (4,)),
    0x0117: (('tid',), 'int', (4,)),
    0x0118: (('execname',), 'string', ()),
    0x0119: (('zonename',), 'string', ()),
    0x011a: (('walltimestamp',), 'int', (8,)),
    0x011b: (('ustackdepth',), 'int', (4,)),
    0x011c: (('ucaller',), 'int', (8,)),
    0x011d: (('ppid',), 'int', (4,)),
    0x011e: (('uid',), 'int', (4,)),
    0x011f: (('gid',), 'int', (4,)),
    0x0120: (('errno',), 'int', (4,)),
    # Vita 3.65 __SCE__ built-in variables (0x0200..0x020f).
    0x0200: (('chip',), 'int', (4,)),
    0x0201: (('cpu', 'processor'), 'int', (4,)),
    0x0202: (('threadname',), 'string', ()),
    0x0203: (('priority', 'threadpriority'), 'int', (4,)),
    0x0204: (('affinity', 'threadaffinity'), 'int', (4,)),
    0x0205: (('procname',), 'string', ()),
    0x0206: (('procmaintid',), 'int', (4,)),
    0x0207: (('threadtype',), 'int', (4,)),
    0x0208: (('hparamvdd', 'cpch0'), 'int', (4,)),
    0x0209: (('hparamvdda', 'cpch1'), 'int', (4,)),
    0x020a: (('hparamvddc', 'cpch2'), 'int', (4,)),
    0x020b: (('hparamvddg', 'cpch3'), 'int', (4,)),
    0x020c: (('hparamvin', 'cpch4'), 'int', (4,)),
    0x020d: (('cpch5',), 'int', (4,)),
    0x020e: (('hparamtemp', 'cpch6'), 'int', (4,)),
    0x020f: (('cpch7',), 'int', (4,)),
}
# Verified Vita pure scalar byte-swap subroutines: subr -> byte_width.
ENDIAN_DIF_SUBROUTINES = {
    35: 2,  # htons
    36: 4,  # htonl
    37: 8,  # htonll
    38: 2,  # ntohs
    39: 4,  # ntohl
    40: 8,  # ntohll
}
# Vita 3.65 non-destructive implemented subroutines in dtrace_dif_subr (0x8100ed18):
# subr -> (min_tuple_args, max_tuple_args).
# Excludes Vita-unimplemented/ILLOP/destructive/SDK-unsupported subroutines:
# 1..7 (mutex_*, rw_*), 13..14 (copyout, copyoutstr), 16 (bcopy),
# 18..19 (msgdsize, msgsize), 22 (ddi_pathname), 41..43 (inet_ntop/ntoa/ntoa6), >46.
VITA_DIF_SUBROUTINES = {
    0: (0, 0),   # rand
    8: (2, 2),   # copyin
    9: (1, 2),   # copyinstr
    10: (0, 0),  # speculation
    11: (1, 1),  # progenyof
    12: (1, 1),  # strlen
    15: (1, 1),  # alloca
    17: (3, 3),  # copyinto
    20: (1, 1),  # getmajor
    21: (1, 1),  # getminor
    23: (2, 2),  # strjoin
    24: (1, 1),  # lltostr
    25: (1, 1),  # basename
    26: (1, 1),  # dirname
    27: (1, 1),  # cleanpath
    28: (2, 2),  # strchr
    29: (2, 2),  # strrchr
    30: (2, 2),  # strstr
    31: (2, 2),  # strtok
    32: (2, 3),  # substr
    33: (2, 3),  # index
    34: (2, 3),  # rindex
    **{subr: (1, 1) for subr in ENDIAN_DIF_SUBROUTINES},
    44: (1, 1),  # proc_game
    45: (1, 1),  # proc_system
    46: (1, 1),  # proc_kernel
}
EVOLVING_DIF_SUBROUTINES = frozenset(ENDIAN_DIF_SUBROUTINES) | frozenset({44, 45, 46})
EVOLVING_DIF_VARIABLES = frozenset(range(0x0200, 0x0210))
DIF_TUPLE_REGS = 8
TRANSLATOR_ATTRIBUTE = 0x06060500  # Stable/Stable/Common.
EVOLVING_TRANSLATOR_ATTRIBUTE = 0x05050500  # Evolving/Evolving/Common.
PROVIDER_ATTRIBUTE = 0x01010000  # Private/Private/Unknown.
PROVIDER_COMPONENTS = ('provider', 'module', 'function', 'name', 'args')
ATTRIBUTE_LEVELS = {name.lower(): index for index, name in enumerate(STABILITIES)}
ATTRIBUTE_CLASSES = {name.lower(): index for index, name in enumerate(DEPENDENCIES)}
SIGNED_DIF_DIVISION = frozenset({'sdiv', 'srem'})
UNSIGNED_DIF_DIVISION = frozenset({'udiv', 'urem'})
DIF_DIVISION = SIGNED_DIF_DIVISION | UNSIGNED_DIF_DIVISION
DIF_BITWISE = frozenset({'and', 'or', 'xor', 'not'})
DIF_LOADS = frozenset({
    'ldsb', 'ldsh', 'ldsw', 'ldub', 'lduh', 'lduw', 'ldx',
    'uldsb', 'uldsh', 'uldsw', 'uldub', 'ulduh', 'ulduw', 'uldx',
    'rldsb', 'rldsh', 'rldsw', 'rldub', 'rlduh', 'rlduw', 'rldx',
})
DIF_SCRATCH_STORES = frozenset({'stb', 'sth', 'stw', 'stx'})
DIF_VAR_LOADS = frozenset({'ldga', 'ldgs', 'ldts', 'ldgaa', 'ldtaa', 'ldls'})
DIF_VAR_STORES = frozenset({'stgs', 'stts', 'stgaa', 'sttaa', 'stls'})
DIF_ASSOC_OPS = frozenset({'ldgaa', 'ldtaa', 'stgaa', 'sttaa'})
TUPLE_DIF_OPS = frozenset({'flushts', 'pushtr', 'pushtv', 'popts', 'call'}) | DIF_ASSOC_OPS
INTEGER_DIF_WRITES = (
    frozenset({'sll', 'srl', 'sra', 'add', 'sub', 'mul', 'mov', 'setx', 'sets', 'allocs', 'call'})
    | DIF_DIVISION | DIF_BITWISE | DIF_LOADS | DIF_VAR_LOADS
)
DIF_NONZERO_RD_OPS = INTEGER_DIF_WRITES | DIF_SCRATCH_STORES | {'copys'}
DIF_BRANCHES = frozenset({'ba', 'be', 'bne', 'bg', 'bgu', 'bge', 'bgeu', 'bl', 'blu', 'ble', 'bleu'})
ORDERED_DIF_BRANCHES = DIF_BRANCHES - {'ba', 'be', 'bne'}
# Condition order is Z, N, C, N|Z and C|Z. CMP and TST clear overflow.
DIF_BRANCH_TESTS = {
    'be': (0, True), 'bne': (0, False),
    'bg': (3, False), 'bge': (1, False), 'bl': (1, True), 'ble': (3, True),
    'bgu': (4, False), 'bgeu': (2, False), 'blu': (2, True), 'bleu': (4, True),
}
# Complete Vita 3.65 DIF opcode table (opcodes 1..77 minus ldta=43 which faults with CPU_DTRACE_ILLOP).
TRANSLATOR_DIF = (
    DIF_NONZERO_RD_OPS | DIF_BRANCHES | DIF_VAR_STORES
    | {'cmp', 'scmp', 'tst', 'ret', 'nop', 'flushts', 'pushtr', 'pushtv', 'popts'}
)
DIF_RESERVED_BITS = {
    **dict.fromkeys(('not', 'mov', 'allocs', *DIF_LOADS, *DIF_SCRATCH_STORES), 0xff00),
    'cmp': 0x00ff, 'scmp': 0x00ff,
    'tst': 0xffff,
    'ret': 0xffff00,
    'nop': 0xffffff, 'popts': 0xffffff, 'flushts': 0xffffff,
}
DIF_VAR_ACCESS = {
    'ldga': (DIFV_SCOPE_GLOBAL, DIFV_KIND_ARRAY, DIFV_F_REF, False),
    'ldgs': (DIFV_SCOPE_GLOBAL, DIFV_KIND_SCALAR, DIFV_F_REF, False),
    'stgs': (DIFV_SCOPE_GLOBAL, DIFV_KIND_SCALAR, DIFV_F_MOD, True),
    'ldts': (DIFV_SCOPE_THREAD, DIFV_KIND_SCALAR, DIFV_F_REF, True),
    'stts': (DIFV_SCOPE_THREAD, DIFV_KIND_SCALAR, DIFV_F_MOD, True),
    'ldgaa': (DIFV_SCOPE_GLOBAL, DIFV_KIND_ARRAY, DIFV_F_REF, True),
    'stgaa': (DIFV_SCOPE_GLOBAL, DIFV_KIND_ARRAY, DIFV_F_MOD, True),
    'ldtaa': (DIFV_SCOPE_THREAD, DIFV_KIND_ARRAY, DIFV_F_REF, True),
    'sttaa': (DIFV_SCOPE_THREAD, DIFV_KIND_ARRAY, DIFV_F_MOD, True),
    'ldls': (DIFV_SCOPE_LOCAL, DIFV_KIND_SCALAR, DIFV_F_REF, True),
    'stls': (DIFV_SCOPE_LOCAL, DIFV_KIND_SCALAR, DIFV_F_MOD, True),
}
DIFO_SECTION_SPECS = {
    DOF_SECT_DIF: (4, 4),
    DOF_SECT_INTTAB: (8, 8),
    DOF_SECT_STRTAB: (1, 0),
    DOF_SECT_VARTAB: (4, DOF_VARIABLE.size),
}
IDENTIFIER = r'[A-Za-z_][A-Za-z_0-9]*'
DELIMITER_CLOSE = {'(': ')', '[': ']', '{': '}'}
ELF_FUNCTION_NAME = r'[A-Za-z_.$][A-Za-z_0-9.$]*'
TYPE_QUALIFIER = r'(?:const|volatile|restrict)'
TYPE_QUALIFIERS = re.compile(rf'\b{TYPE_QUALIFIER}\b')
TYPE_QUALIFIER_PREFIX = rf'(?:{TYPE_QUALIFIER}\b\s*)*'
INLINE_TYPE_DEFINITION = rf'(struct|union|enum)(?:\s+({IDENTIFIER}))?\s*(?=\{{)'
ARRAY_SUFFIX = re.compile(r'\s*((?:\[[^\[\]]*\]\s*)+)$')
ARRAY_EXTENT = re.compile(r'(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)(?i:u(?:ll?)?|ll?u?)?')
ARRAY_BOUND_TOKEN = re.compile(rf'\s*({ARRAY_EXTENT.pattern}|{IDENTIFIER}|'
                               r'<<|>>|<=|>=|==|!=|&&|\^\^|\|\||\+\+|--|[()\[\],?:+*/%~!<>&|^-])')
PROVIDER_SOURCE_TOKEN = re.compile(
    r"(?P<character>'(?:\\[^\r\n]|[^'\\\r\n])*')"
    r'|(?P<string>"(?:\\[^\r\n]|[^"\\\r\n])*")|/\*.*?\*/|//[^\n]*', re.S)
CHARACTER_ESCAPE = re.compile(rb'\\(?:[0-7]{1,3}|x[0-9A-Fa-f]*|.)')
CHARACTER_SIMPLE_ESCAPES = {b'a': 7, b'b': 8, b'f': 12, b'n': 10, b'r': 13,
                            b't': 9, b'v': 11, b'"': 34, b'\\': 92}
CPP_LINE_MARKER = re.compile(r'^[ \t]*#[ \t]+\d+[ \t]+"(?:\\.|[^"\\])*"(?:[ \t]+[1-4])*[ \t]*$', re.M)
MAX_PROVIDER_SOURCE = 1024 * 1024
BOUND_PRECEDENCE = {
    symbol: rank for rank, group in enumerate((('||',), ('^^',), ('&&',), ('|',), ('^',), ('&',),
                                              ('==', '!='), ('<', '<=', '>', '>='),
                                              ('<<', '>>'), ('+', '-'), ('*', '/', '%')), 1)
    for symbol in group
}
BOUND_ARITHMETIC = {
    '+': operator.add, '-': operator.sub, '*': operator.mul, '&': operator.and_,
    '|': operator.or_, '^': operator.xor, '<<': operator.lshift, '>>': operator.rshift,
}
BOUND_COMPARE = {
    '==': operator.eq, '!=': operator.ne, '<': operator.lt, '<=': operator.le,
    '>': operator.gt, '>=': operator.ge,
}
UINT64_MASK = (1 << 64) - 1
# The provider metadata describes arg0 through arg9. Firmware reads R0–R3.
MAX_DECLARED_ARGUMENTS = 10
# The ILP32 SDK CTF intrinsics. Pointers have no integer member layout.
ARGUMENT_TYPES = {
    name: (CTF_K_INTEGER, width)
    for width, names in (
        (1, ('char', 'signed char', 'unsigned char', '_Bool')),
        (2, ('short', 'signed short', 'unsigned short')),
        (4, ('signed', 'unsigned', 'int', 'signed int', 'unsigned int', 'long', 'signed long', 'unsigned long')),
        (8, ('long long', 'signed long long', 'unsigned long long')),
    )
    for name in names
}
# Preserve the declared typedef names in CTF metadata and resolve their
# base types for translator lookup and slot validation.
SDK_INTEGER_BASES = {
    'int8_t': 'char', 'int16_t': 'short', 'int32_t': 'int', 'int64_t': 'long long',
    'intptr_t': 'int', 'ssize_t': 'int',
    'uint8_t': 'unsigned char', 'uint16_t': 'unsigned short', 'uint32_t': 'unsigned',
    'uint64_t': 'unsigned long long', 'uchar_t': 'unsigned char', 'ushort_t': 'unsigned short',
    'uint_t': 'unsigned', 'ulong_t': 'unsigned long', 'u_longlong_t': 'unsigned long long',
    'ptrdiff_t': 'int', 'uintptr_t': 'unsigned', 'size_t': 'unsigned',
    'id_t': 'long', 'pid_t': 'long', 'chipid_t': 'int', 'processorid_t': 'int',
}
ARGUMENT_TYPES.update({name: ARGUMENT_TYPES[base] for name, base in SDK_INTEGER_BASES.items()})
INTEGER_SPECIFIER_ORDER = {'signed': 0, 'unsigned': 0, 'short': 1, 'long': 1, 'char': 2, 'int': 2}
UNSIGNED_WORD_TYPES = frozenset({'unsigned char', 'unsigned short', 'unsigned', 'unsigned int', 'unsigned long'})
WIDE_INTEGER_LAYOUT = (CTF_K_INTEGER, 8)
POINTER_LAYOUT = (CTF_K_POINTER, 4)
POINTER_ONLY_BASES = frozenset({'void', 'float', 'double', 'long double'})
FUNCTION_TYPE = 'int ()'
FUNCTION_POINTER = re.compile(r'int \((\*+)((?:\[\d+\])*)\)\(\)')
CHARACTER_ELEMENTS = frozenset({('char', ()), ('signed char', ())})
# D lexer keywords and predeclared ILP32 CTF names cannot be local identifiers.
D_KEYWORDS = set("""auto break case char const continue counter default do double else enum extern
                    float for goto if import inline int long offsetof probe provider register
                    restrict return self short signed sizeof static string stringof struct switch
                    this translator typedef union unsigned void volatile while xlate""".split())
SDK_TYPE_IDENTIFIERS = set("""int8_t int16_t int32_t int64_t intptr_t ssize_t uint8_t uint16_t
                             uint32_t uint64_t uchar_t ushort_t uint_t ulong_t u_longlong_t
                             ptrdiff_t uintptr_t size_t id_t pid_t chipid_t processorid_t stack""".split())
TYPE_NAME_BYTES = 128
CALLS = {1: False, 28: False, 10: True}  # R_ARM_PC24, R_ARM_CALL, R_ARM_THM_CALL.
STB_LOCAL, STB_GLOBAL, STB_WEAK = 0, 1, 2
SHN_SUNW_IGNORE = 0xff3f


@dataclass(frozen=True)
class Section:
    kind: int
    flags: int
    offset: int
    size: int
    link: int
    info: int
    stride: int


@dataclass(frozen=True)
class MappedArguments:
    native: tuple[str, ...]
    translated: tuple[str, ...]
    mapping: tuple[int, ...]
    native_void: bool = False
    translated_void: bool = False
    translator_refs: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class TranslatorMember:
    name: str
    ctf_kind: int
    width: int
    instructions: tuple[int, ...]
    integers: tuple[int, ...]
    strings: bytes | None = b'\0'
    variables: bytes = b''
    dif_kind: int = DIF_TYPE_CTF
    type_flags: int = 0


class CompiledTranslator(tuple):
    """Tuple of TranslatorMember preserving the validated DOF_XLATOR attribute word."""

    def __new__(cls, members, attributes=None):
        instance = super().__new__(cls, members)
        instance.attributes = translator_attribute_word(instance) if attributes is None else attributes
        return instance


def unqualified_declarator(text):
    return ' '.join(TYPE_QUALIFIERS.sub('', text).split())


def argument_type_name(text):
    name = unqualified_declarator(text)
    base = name.rstrip(' *')
    stars = name[len(base):].replace(' ', '')
    words = base.split()
    if len(words) > 1 and all(word in INTEGER_SPECIFIER_ORDER for word in words):
        # Stock dt_decl_type emits the sign before the width regardless of
        # token order and omits an explicit int on short and long types.
        words.sort(key=INTEGER_SPECIFIER_ORDER.__getitem__)
        if words[-1] == 'int' and ('short' in words or 'long' in words):
            words.pop()
        canonical = ' '.join(words)
        if canonical in ARGUMENT_TYPES:
            base = canonical
    return f'{base} {stars}' if stars else base


def is_aggregate_tag(name):
    tag = re.fullmatch(rf'(?:struct|union) ({IDENTIFIER})', name)
    return tag is not None and len(name) < TYPE_NAME_BYTES and tag[1] not in D_KEYWORDS


def is_enum_tag(name):
    tag = re.fullmatch(rf'enum ({IDENTIFIER})', name)
    return tag is not None and len(name) < TYPE_NAME_BYTES and tag[1] not in D_KEYWORDS


def argument_reference(name, reference_typedefs, opaque_typedefs, integer_bases):
    """Resolve a parsed reference type. None marks a pointer layer."""
    if name in reference_typedefs:
        return reference_typedefs[name]
    if function := FUNCTION_POINTER.fullmatch(name):
        dimensions = tuple(map(int, re.findall(r'\[(\d+)\]', function[2])))
        return FUNCTION_TYPE, dimensions + (None,) * len(function[1])
    layers = ()
    if array := ARRAY_SUFFIX.search(name):
        layers = tuple(map(int, re.findall(r'\[(\d+)\]', array[1])))
        name = name[:array.start()]
        if name in reference_typedefs:
            pointee, inner = reference_typedefs[name]
            return pointee, layers + inner
    base, _, stars = name.rpartition(' ')
    if stars and not stars.strip('*'):
        layers += (None,) * len(stars)
    else:
        base = name
    if not layers:
        return None
    if base in reference_typedefs:
        pointee, inner = reference_typedefs[base]
        return pointee, layers + inner
    base = opaque_typedefs.get(base, base)
    return integer_bases.get(base, base), layers


def declare_enum(tag, body, types):
    name = f'enum {tag}' if tag else 'anonymous enum'
    if tag and name in types.forward_enums:
        raise ValueError(f'[D_DECL_TYPERED] type redeclared: {name}')
    if tag and (tag in D_KEYWORDS or name in types.arguments or len(name) >= TYPE_NAME_BYTES):
        raise ValueError(f'Duplicate or invalid Vita enum {tag!r}')
    value = -1
    for declaration in split_declarators(body):
        identifier, separator, expression = declaration.partition('=')
        identifier = identifier.strip()
        if (not re.fullmatch(IDENTIFIER, identifier) or identifier in D_KEYWORDS
                or identifier in SDK_TYPE_IDENTIFIERS or identifier in types.known or identifier in types.constants):
            raise ValueError(f'{name}: duplicate or invalid enumerator {identifier!r}')
        if separator:
            value = signed_u64(ArrayBound(expression.strip(), types).constant().value)
            if not -(1 << 31) <= value < 1 << 31:
                raise ValueError(f'{name}: enumerator {identifier!r} exceeds signed 32-bit range')
        else:
            # Stock increments the last enum value in a signed 32-bit cell.
            value = (value + (1 << 31) + 1) % (1 << 32) - (1 << 31)
        types.constants[identifier] = BoundInteger(value & UINT64_MASK)
    if not body.strip():
        raise ValueError(f'{name}: expected at least one enumerator')
    layout = (CTF_K_ENUM, 4)
    if tag:
        types.arguments[name] = layout
    return layout


def type_and_name(declaration, argument_types):
    type_name = argument_type_name(declaration)
    if type_name not in argument_types:
        match = re.fullmatch(rf'(.+?)(?<!\w)({IDENTIFIER})', declaration.strip(), re.S)
        if match is not None:
            base, name = match.groups()
            return argument_type_name(base), name
    return type_name, None


def split_declarators(text, separator=','):
    if not text.strip():
        return []
    closing = []
    parts = []
    start = 0
    for index, character in enumerate(text):
        if character in DELIMITER_CLOSE:
            closing.append(DELIMITER_CLOSE[character])
        elif character in ')]}':
            if not closing or closing.pop() != character:
                raise ValueError('Unbalanced Vita declarator')
        elif character == separator and not closing:
            parts.append(text[start:index].strip())
            start = index + 1
    if closing:
        raise ValueError('Unbalanced Vita declarator')
    parts.append(text[start:].strip())
    return parts


def array_element_types(argument_types, reference_typedefs, opaque_typedefs, structures):
    complete = argument_types.keys() | structures.keys() | (POINTER_ONLY_BASES - {'void'}) | {STRING_TYPE}
    complete -= {name for name, (_, layers) in reference_typedefs.items() if layers[0] == 0}
    return complete | {name for name, base in opaque_typedefs.items() if base in complete}


@dataclass(frozen=True)
class AggregateType:
    kind: str
    fields: dict
    offsets: dict
    bitfields: frozenset
    size: int
    alignment: int


@dataclass
class DeclaratorTypes:
    arguments: dict
    integer_bases: dict
    references: dict
    opaque: dict
    structures: dict
    constants: dict
    reference_type_names: dict = field(default_factory=dict)
    aggregate_pointer_targets: set = field(default_factory=set)
    forward_enums: set = field(default_factory=set)
    forward_pointer_names: dict = field(default_factory=dict)
    anonymous_tags: dict = field(default_factory=dict)
    anonymous_pointer_names: dict = field(default_factory=dict)
    active_aggregate_tags: set = field(default_factory=set)

    @property
    def known(self):
        return (self.arguments.keys() | self.opaque.keys() | self.structures.keys()
                | POINTER_ONLY_BASES | self.forward_enums | {STRING_TYPE})

    def anonymous_tag(self, kind):
        name = f'\0{kind}{len(self.anonymous_tags)}'
        self.anonymous_tags[name] = kind
        return name

    def integer_type(self, text):
        name = argument_type_name(text)
        layout = self.arguments.get(name)
        if layout is None:
            return None
        base = self.integer_bases.get(name, name)
        signed = not (base.startswith('unsigned') or base == '_Bool')
        return layout[1] * 8, signed

    def pointer_name(self, typename, count, *, render_anonymous=True):
        shape = self.references.get(typename)
        root = shape[0] if shape else self.opaque.get(typename, typename)
        root = self.integer_bases.get(root, root)
        named_enum = (root in self.forward_enums or
                      (root.startswith('enum ') and self.arguments.get(root) == (CTF_K_ENUM, 4)))
        anonymous = self.anonymous_tags.get(root)
        function = root == FUNCTION_TYPE or typename == FUNCTION_TYPE
        if not (function or named_enum or anonymous or root in self.structures or is_aggregate_tag(root)):
            return f'{typename} {"*" * count}'
        if function:
            # Stock initializes one canonical CTF function and its pointer.
            self.aggregate_pointer_targets.add(FUNCTION_TYPE)
        resolved = self.reference_type_names.get(typename)
        if resolved is None and (function or named_enum or anonymous or is_aggregate_tag(root)):
            resolved = root
        resolved = self.forward_pointer_names.get(resolved, resolved)
        for _ in range(count):
            # CTF looks for a pointer to the exact type before consulting
            # its resolved typedef. An inline group can create a pointer
            # to an anonymous base before any individual alias is used.
            if typename not in self.aggregate_pointer_targets and resolved in self.aggregate_pointer_targets:
                typename = resolved
            self.aggregate_pointer_targets.add(typename)
            if typename == FUNCTION_TYPE:
                typename = 'int (*)()'
            elif (function_pointer := FUNCTION_POINTER.fullmatch(typename)) and not function_pointer[2]:
                typename = f'int ({function_pointer[1]}*)()'
            else:
                typename += '*' if typename.endswith('*') else ' *'
            resolved = typename
        if root in self.forward_enums and typename.startswith(root + ' '):
            # The CTF renderer spells every forward tag as "struct". Keep
            # that rendering out of the nominal pointee and pointer cache.
            rendered = 'struct ' + typename[len('enum '):]
            if rendered[:-1].rstrip() in self.aggregate_pointer_targets:
                raise ValueError(f'Ambiguous Vita forward enum pointer spelling {rendered!r}')
            self.forward_pointer_names[rendered] = typename
            self.references[rendered] = root, (None,) * (len(typename) - len(root) - 1)
            return rendered
        if typename in self.forward_pointer_names:
            raise ValueError(f'Ambiguous Vita forward enum pointer spelling {typename!r}')
        if anonymous and render_anonymous and typename.startswith(root + ' '):
            stars = typename[len(root) + 1:]
            rendered = f'{anonymous}  {stars}'
            prior = self.anonymous_pointer_names.setdefault(rendered, typename)
            if prior != typename:
                raise ValueError(f'Ambiguous Vita anonymous pointer spelling {rendered!r}')
            self.references[rendered] = root, (None,) * len(stars)
            return rendered
        return typename

    def layout(self, typename):
        shape = argument_reference(typename, self.references, self.opaque, self.integer_bases)
        count = 1
        if shape:
            typename, layers = shape
            for layer in layers:
                if layer is None:
                    return count * 4, 4
                count *= layer
        base = self.opaque.get(typename, typename)
        if base == STRING_TYPE:
            return count * DTRACE_STRSIZE_DEFAULT, 1
        if aggregate := self.structures.get(base):
            return count * aggregate.size, aggregate.alignment
        integer = self.integer_type(typename)
        width = integer[0] // 8 if integer else {'float': 4, 'double': 8, 'long double': 16}.get(base, 0)
        return count * width, width

    def size(self, text):
        typename, label, _ = argument_declarator(text, self)
        if label is not None:
            raise ValueError('Vita sizeof in an array bound requires a type')
        size, _ = self.layout(typename)
        if not 0 < size <= 0xffffffff:
            raise ValueError(f'Unknown Vita sizeof for array bound type {typename!r}')
        return size

    def offset(self, text):
        parts = split_declarators(text)
        if len(parts) != 2 or not re.fullmatch(IDENTIFIER, parts[1]):
            raise ValueError('Vita offsetof requires an aggregate type and a named member')
        typename = argument_type_name(parts[0])
        aggregate = self.structures.get(self.opaque.get(typename, typename))
        if aggregate is None or parts[1] not in aggregate.offsets:
            raise ValueError(f'Unknown Vita offsetof member {parts[1]!r} in {typename!r}')
        if parts[1] in aggregate.bitfields:
            raise ValueError(f'Vita offsetof cannot take the offset of a bit-field: {parts[1]}')
        return aggregate.offsets[parts[1]]


@dataclass(frozen=True)
class BoundInteger:
    value: int
    bits: int = 32
    signed: bool = True


def signed_u64(value):
    return value - (1 << 64) if value >> 63 else value


def character_escape(match):
    escape = match[0][1:]
    if escape.startswith(b'x'):
        # Stock consumes all hex digits and stores the low byte.
        value = int(escape[1:][-2:] or b'0', 16)
    elif escape[0] in b'01234567':
        value = int(escape, 8)
    else:
        value = CHARACTER_SIMPLE_ESCAPES.get(escape)
        if value is None:
            # Original D keeps unknown escapes, including the backslash.
            return match[0]
    return bytes((value & 255,))


def provider_source_token(match):
    token = match[0]
    if match['string'] is not None:
        return token
    if match['character'] is None:
        return ' ' + '\n' * token.count('\n')
    decoded = CHARACTER_ESCAPE.sub(character_escape, token[1:-1].encode('utf-8'))
    if not 1 <= len(decoded) <= 8:
        raise ValueError('Vita character constant requires one to eight decoded bytes')
    value = int.from_bytes(decoded, 'big')
    if value >= 1 << 63:
        raise ValueError('Vita character constant exceeds signed 64-bit range')
    # The SDK packs bytes most-significant first and cooks the token as a
    # decimal integer. Leave separators on both sides of that one token.
    return f' {value} '


def integer_literal(text):
    digits = text.rstrip('uUlL')
    suffix = text[len(digits):].lower()
    base = 16 if digits.lower().startswith('0x') else 8 if digits.startswith('0') else 10
    value = int(digits, base)
    models = ((32, True), (32, False), (32, True), (32, False), (64, True), (64, False))
    start = 2 * suffix.count('l') + ('u' in suffix)
    step = 2 if base == 10 or 'u' in suffix else 1
    for bits, signed in models[start::step]:
        if value < 1 << (bits - signed):
            return BoundInteger(value, bits, signed)
    raise ValueError('Vita array bound integer literal overflows')


def bound_binary(symbol, lhs, rhs):
    left, right = lhs.value, rhs.value
    promoted = max((lhs, rhs), key=lambda n: n.bits + (not n.signed))
    if symbol in BOUND_COMPARE:
        if symbol not in ('==', '!=') and promoted.signed:
            left, right = signed_u64(left), signed_u64(right)
        return BoundInteger(int(BOUND_COMPARE[symbol](left, right)))
    if symbol in ('&&', '||', '^^'):
        a, b = bool(left), bool(right)
        return BoundInteger(int({'&&': a and b, '||': a or b, '^^': a ^ b}[symbol]))
    if symbol in ('<<', '>>'):
        if right >= 64:
            raise ValueError('Vita array bound shift count must be between 0 and 63')
        promoted = lhs
    if symbol in ('/', '%'):
        if promoted.signed:
            left, right = signed_u64(left), signed_u64(right)
        if right == 0:
            raise ValueError('Vita array bound divides by zero')
        if promoted.signed and left == -(1 << 63) and right == -1:
            raise ValueError('Vita array bound signed division overflows')
        quotient = abs(left) // abs(right)
        if (left < 0) != (right < 0):
            quotient = -quotient
        result = quotient if symbol == '/' else left - quotient * right
    else:
        result = BOUND_ARITHMETIC[symbol](left, right)
    # The SDK folds immediate arithmetic in uintmax_t even for ILP32 int.
    return replace(promoted, value=result & UINT64_MASK)


class ArrayBound:
    """Parse the SDK's integral constant subset without executing source."""

    def __init__(self, text, types):
        tokens = []
        offset = 0
        while offset < len(text):
            match = ARRAY_BOUND_TOKEN.match(text, offset)
            if match is None:
                raise ValueError('Unsupported token in Vita array bound')
            tokens.append(match[1])
            offset = match.end()
        self.tokens = tokens + ['']
        self.index = 0
        self.types = types

    def take(self):
        token = self.tokens[self.index]
        if token:
            self.index += 1
        return token

    def expect(self, token):
        if self.take() != token:
            raise ValueError(f'Expected {token!r} in Vita array bound')

    def group(self):
        self.expect('(')
        first = self.index
        depth = 1
        while token := self.take():
            depth += (token == '(') - (token == ')')
            if not depth:
                return ' '.join(self.tokens[first:self.index - 1])
        raise ValueError('Unbalanced Vita array bound')

    def unary(self):
        token = self.tokens[self.index]
        if token == 'sizeof':
            self.take()
            return BoundInteger(self.types.size(self.group()), 32, False)
        if token == 'offsetof':
            self.take()
            return BoundInteger(self.types.offset(self.group()))
        if token == '(':
            start = self.index
            cast = self.types.integer_type(self.group())
            if cast:
                bits, signed = cast
                operand = self.unary()
                value = operand.value
                if bits < operand.bits or signed != operand.signed:
                    width = min(bits, operand.bits)
                    value &= (1 << width) - 1
                    if signed and value & (1 << (width - 1)):
                        value -= 1 << width
                return BoundInteger(value & UINT64_MASK, bits, signed)
            self.index = start + 1
            value = self.expression()
            self.expect(')')
            return value
        self.take()
        if token in ('+', '-', '~', '!'):
            value = self.unary()
            if token == '-':
                width = 64 if value.signed else value.bits
                return replace(value, value=(-value.value) & ((1 << width) - 1))
            if token == '~':
                return replace(value, value=UINT64_MASK ^ value.value)
            if token == '!':
                return replace(value, value=int(not value.value))
            return value
        if token in self.types.constants:
            return self.types.constants[token]
        if ARRAY_EXTENT.fullmatch(token):
            return integer_literal(token)
        raise ValueError('Expected an integral constant in Vita array bound')

    def expression(self, minimum=1):
        value = self.unary()
        while BOUND_PRECEDENCE.get(self.tokens[self.index], 0) >= minimum:
            symbol = self.take()
            value = bound_binary(symbol, value, self.expression(BOUND_PRECEDENCE[symbol] + 1))
        if minimum == 1 and self.tokens[self.index] == '?':
            self.take()
            positive = self.expression()
            self.expect(':')
            negative = self.expression()
            return positive if value.value else negative
        return value

    def constant(self):
        try:
            value = self.expression()
        except RecursionError as error:
            raise ValueError('Vita array bound nesting exceeds the parser limit') from error
        if self.tokens[self.index]:
            raise ValueError('Expected an integral constant in Vita array bound')
        return value

    def extent(self):
        value = self.constant().value
        if not 0 < value <= 0xffffffff:
            raise ValueError('Vita array dimension must fit an unsigned 32-bit word and be positive')
        return value


@dataclass(eq=False)
class DeclaratorLayer:
    kind: str
    extent: int = 0
    grouped: bool = False


def declarator_group(text):
    closing = []
    for index, character in enumerate(text):
        if character in DELIMITER_CLOSE:
            closing.append(DELIMITER_CLOSE[character])
        elif character in ')]}':
            if not closing or closing.pop() != character:
                break
            if not closing:
                return text[1:index].strip(), text[index + 1:].strip()
    raise ValueError('Unbalanced Vita declarator')


def function_parameters(text, types):
    parameters = split_declarators(text)
    names = set()
    for index, parameter in enumerate(parameters):
        if parameter == '...' and index == len(parameters) - 1:
            continue
        typename, label, reference = argument_declarator(parameter, types)
        if typename == 'void' and (len(parameters) != 1 or label):
            raise ValueError('Void must be the sole unnamed function parameter')
        if typename not in types.known and not reference:
            raise ValueError('Unsupported Vita function pointer parameter type')
        if label is not None:
            if label in D_KEYWORDS or label in types.known or label in names:
                raise ValueError(f'Duplicate or invalid Vita function parameter {label!r}')
            names.add(label)


def skip_type_qualifiers(text):
    return text[re.match(TYPE_QUALIFIER_PREFIX, text).end():]


def declarator_tail(text, layers, types):
    pointer = None
    while text.startswith('*'):
        pointer = DeclaratorLayer('pointer')
        layers.insert(0, pointer)
        text = skip_type_qualifiers(text[1:].strip())
    name = None
    direct = layers[0]
    if text.startswith('('):
        inside, trailing = declarator_group(text)
        grouped_name = (re.fullmatch(IDENTIFIER, inside) and inside not in types.known and inside not in D_KEYWORDS)
        if inside.startswith(('*', '(')) or grouped_name:
            layers[0].grouped = True
            name, direct = declarator_tail(inside, layers, types)
            text = trailing
    elif identifier := re.match(IDENTIFIER, text):
        name = identifier[0]
        text = text[identifier.end():].strip()
    while text:
        if text[0] not in '([':
            raise ValueError('Unsupported Vita declarator')
        opening = text[0]
        inside, text = declarator_group(text)
        if opening == '[':
            extent = ArrayBound(inside, types).extent() if inside else 0
            first_element = next(index for index, layer in enumerate(layers) if layer.kind != 'array')
            layers.insert(first_element, DeclaratorLayer('array', extent))
        else:
            function_parameters(inside, types)
            # Stock inserts the function before the marked return type
            # when the direct declarator returns a parenthesized pointer.
            index = 0
            if direct.kind == 'pointer':
                index = next((i for i in range(layers.index(direct) + 1, len(layers)) if layers[i].grouped), 0)
            layers.insert(index, DeclaratorLayer('function'))
    return name, pointer or direct


def declarator_head(prefix, types):
    specifiers = unqualified_declarator(prefix)
    if is_aggregate_tag(specifiers) or is_enum_tag(specifiers):
        return specifiers, None
    return type_and_name(prefix, types.known)


def argument_declarator(declaration, types, *, render_anonymous=True, allow_function_type=False):
    text = declaration.strip()
    prefix = re.match(r'[^*()\[\]]*', text)[0]
    trailing = text[len(prefix):].strip()
    typename, name = declarator_head(prefix, types)
    # An unresolved enum specifier creates the same nominal forward type
    # as an explicit declaration. It still has no supported value layout.
    if is_enum_tag(typename) and typename not in types.arguments:
        types.forward_enums.add(typename)
    if not trailing:
        return typename, name, False
    if name and trailing.startswith('*'):
        raise ValueError('Unsupported Vita declarator')
    if typename not in types.known and not is_aggregate_tag(typename):
        raise ValueError(f'Expected supported 32-bit arguments with a known Vita base type, got {typename!r}')
    layers = [DeclaratorLayer('base')]
    label, _ = declarator_tail(trailing, layers, types)
    if name and label:
        raise ValueError('Vita declarator has multiple names')
    name = label or name
    function = next((i for i, layer in enumerate(layers) if layer.kind == 'function'), None)
    reference = layers[:function] if function is not None else layers[:-1]
    dimensions = next((i for i, layer in enumerate(reference) if layer.kind != 'array'), len(reference))
    extents = [layer.extent for layer in reference[:dimensions]]
    pointers = reference[dimensions:]
    if any(layer.kind != 'pointer' for layer in pointers):
        raise ValueError('Unsupported nested Vita array and pointer layout')
    if 0 in extents[1:]:
        raise ValueError('Only the outer Vita array dimension may be omitted')
    if extents and not pointers and typename not in array_element_types(
            types.arguments, types.references, types.opaque, types.structures):
        raise ValueError('Unsupported Vita array element type')
    aggregate = types.opaque.get(typename, typename)
    if extents and not pointers and not name and aggregate in types.structures and not is_aggregate_tag(aggregate):
        raise ValueError('A Vita array of an anonymous aggregate typedef requires a named declaration')
    suffix = ''.join(f'[{extent}]' for extent in extents)
    if function is not None:
        # Stock caches one CTF function signature independently of the
        # declared return type and parameter list.
        if not pointers:
            if allow_function_type and name and not extents:
                return FUNCTION_TYPE, name, False
            raise ValueError('Vita function arguments require a function pointer')
        typename = FUNCTION_TYPE
    if pointers:
        pointer_type = types.pointer_name(typename, len(pointers), render_anonymous=render_anonymous)
        if suffix and (function_pointer := FUNCTION_POINTER.fullmatch(pointer_type)):
            return f'int ({function_pointer[1]}{function_pointer[2]}{suffix})()', name, True
        return pointer_type + suffix, name, True
    if not extents:
        return typename, name, False
    return f'{typename} {suffix}', name, True


def probe_arguments(text, argument_types, types, probe, *, translated=False, allow_wide_native=False):
    declarations = split_declarators(text)
    unsupported = f'{probe}: expected up to {MAX_DECLARED_ARGUMENTS} supported 32-bit arguments'
    if len(declarations) > MAX_DECLARED_ARGUMENTS:
        raise ValueError(unsupported)
    names_of_types = []
    names = []
    for declaration in declarations:
        type_name, name, reference = argument_declarator(declaration, types)
        layout = argument_types.get(type_name)
        is_string = types.opaque.get(type_name, type_name) == STRING_TYPE
        if (len(type_name) >= TYPE_NAME_BYTES or (type_name not in argument_types and not reference and not is_string)
                or types.opaque.get(type_name, type_name) in types.forward_enums):
            raise ValueError(unsupported)
        if (not translated and layout is not None and layout[1] > 4
                and not (allow_wide_native and layout == WIDE_INTEGER_LAYOUT)):
            raise ValueError(unsupported + ' (native values occupy one 32-bit word)')
        if name is not None:
            if (name in D_KEYWORDS or name in SDK_TYPE_IDENTIFIERS or name in argument_types
                    or name in types.known or (not translated and name in names)):
                raise ValueError(f'{probe}: duplicate or invalid argument name {name!r}')
        names.append(name)
        names_of_types.append(type_name)
    return tuple(names_of_types), names


def grouped_declarators(declaration, types, scope, kind):
    parts = split_declarators(declaration)
    if len(parts) < 2:
        yield declaration
        return
    first, *remaining = parts
    prefix = re.match(r'[^*()\[\]:{}]*', first)[0]
    base, _ = declarator_head(prefix, types)
    if '{' in first or (base not in types.known and not (is_aggregate_tag(base) or is_enum_tag(base))):
        raise ValueError(f'{scope}: grouped {kind}s require a supported existing base type')
    yield first
    for declarator in remaining:
        if not declarator or TYPE_QUALIFIERS.match(declarator):
            raise ValueError(f'{scope}: expected a declarator after a {kind} comma')
        # Only the shared specifier persists when the next declarator starts.
        yield f'{base} {declarator}'


def define_named_aggregate(kind, tag, body, types):
    name = f'{kind} {tag}'
    if not is_aggregate_tag(name) or name in types.structures or name in types.active_aggregate_tags:
        raise ValueError(f'Duplicate or invalid Vita {kind} {name!r}')
    # The SDK reserves the tag as soon as the body opens. Its layout only
    # becomes available to by-value members after completing the body.
    types.active_aggregate_tags.add(name)
    try:
        types.structures[name] = aggregate_layout(name, kind, body, types)
    finally:
        types.active_aggregate_tags.remove(name)
    return name


def define_anonymous_aggregate(kind, body, types):
    name = types.anonymous_tag(kind)
    types.structures[name] = aggregate_layout(f'{kind} (anonymous)', kind, body, types)
    return name


def define_inline_enum(tag, body, types):
    name = f'enum {tag}' if tag else types.anonymous_tag('enum')
    types.arguments[name] = declare_enum(tag, body, types)
    return name


def aggregate_members(name, body, types):
    declarations = split_declarators(body, ';')
    if not declarations or declarations[-1]:
        raise ValueError(f'{name}: expected semicolon-terminated members')
    for declaration in declarations[:-1]:
        if nested := re.match(rf'{TYPE_QUALIFIER_PREFIX}{INLINE_TYPE_DEFINITION}', declaration):
            kind, tag = nested.groups()
            members, trailing = declarator_group(declaration[nested.end():])
            trailing = skip_type_qualifiers(trailing)
            if not trailing:
                if kind == 'enum':
                    raise ValueError(f'{name}: an inline enum requires a member declarator')
                if tag:
                    raise ValueError(f'{name}: a named inline aggregate requires a member declarator')
                raise ValueError(f'{name}: an anonymous aggregate member requires a name')
            if kind == 'enum':
                base = define_inline_enum(tag, members, types)
            elif tag:
                base = define_named_aggregate(kind, tag, members, types)
            else:
                base = define_anonymous_aggregate(kind, members, types)
            declaration = f'{base} {trailing}'
        yield from grouped_declarators(declaration, types, name, 'member')


def aggregate_layout(name, kind, body, types):
    fields = {}
    offsets = {}
    bitfields = set()
    reserved = D_KEYWORDS | SDK_TYPE_IDENTIFIERS | types.known
    size = alignment = previous_end_bits = 0
    for declaration in aggregate_members(name, body, types):
        width_expr = re.fullmatch(r'([^()[\]:]+):(.*)', declaration, re.S)
        # A field uses its nominal CTF type. Its anonymous pointer
        # spelling is only needed if it appears in probe metadata.
        ctype, field, _ = argument_declarator(width_expr[1] if width_expr else declaration, types,
                                              render_anonymous=False)
        width, member_alignment = types.layout(ctype)
        scalar = types.arguments.get(ctype)
        if scalar is None:
            reference = argument_reference(ctype, types.references, types.opaque, types.integer_bases)
            if reference and reference[1][0] is None:
                scalar = POINTER_LAYOUT
        if width <= 0 or member_alignment <= 0 or (field is None and width_expr is None):
            raise ValueError(f'{name}: expected a named member of complete type')
        member_bits = width * 8
        if width_expr:
            if scalar is None or scalar[0] != CTF_K_INTEGER:
                raise ValueError(f'{name}: bit-field base must be an integer type')
            member_bits = ArrayBound(width_expr[2].strip(), types).constant().value
            if not member_bits and field is None:
                continue
            if not 0 < member_bits <= width * 8:
                raise ValueError(f'{name}: invalid bit-field width for {field!r}')
            width = member_alignment = 1 << (((member_bits + 7) // 8) - 1).bit_length()
            # Stock allows offsetof on an integer encoding with a complete
            # power-of-two byte width, even if declared with bit-field syntax.
            if field and member_bits != width * 8:
                bitfields.add(field)
            # DIF exports the CTF member's byte width. Its bit count does
            # not add a mask to the translator member expression.
            scalar = CTF_K_INTEGER, width
        if field in reserved or field in fields:
            raise ValueError(f'{name}: duplicate or invalid member {field!r}')
        if kind == 'union':
            offset = 0
            size = max(size, width)
            alignment = max(alignment, member_alignment)
        else:
            # CTF aligns from the previous member's encoded bit width and
            # stores a size through the last member's full byte storage.
            end = (previous_end_bits + 7) // 8
            offset = ((end + member_alignment - 1) // member_alignment) * member_alignment
            size = offset + width
            alignment = alignment or member_alignment
            previous_end_bits = offset * 8 + member_bits
        if size > 0xffffffff // 8:
            raise ValueError(f'{name}: member layout exceeds Vita CTF bit offsets')
        if field is not None:
            offsets[field] = offset
            if scalar is not None:
                fields[field] = (DIF_TYPE_CTF, scalar[0], 0, scalar[1])
            elif ctype == STRING_TYPE:
                fields[field] = (DIF_TYPE_STRING, 0, DIF_TF_BYREF, None)
            elif types.opaque.get(ctype) == STRING_TYPE:
                fields[field] = (DIF_TYPE_CTF, CTF_K_ARRAY, DIF_TF_BYREF, None)
            else:
                reference = argument_reference(ctype, types.references, types.opaque, types.integer_bases)
                resolved_base = types.opaque.get(ctype, ctype)
                if reference is not None and reference[1][0] is not None:
                    fields[field] = (DIF_TYPE_CTF, CTF_K_ARRAY, DIF_TF_BYREF, width)
                elif (member_agg := types.structures.get(resolved_base)) is not None:
                    agg_kind = CTF_K_UNION if member_agg.kind == 'union' else CTF_K_STRUCT
                    fields[field] = (DIF_TYPE_CTF, agg_kind, DIF_TF_BYREF, width)
                else:
                    fields[field] = None
    return AggregateType(kind, fields, offsets, frozenset(bitfields), size, alignment)


def validate_typedef_name(name, types):
    if (name is None or name in D_KEYWORDS or name in SDK_TYPE_IDENTIFIERS or name in types.known
            or name in types.constants or len(name) >= TYPE_NAME_BYTES):
        raise ValueError(f'Duplicate or invalid Vita typedef {name!r}')


def declare_typedef(declaration, types):
    base, name, reference = argument_declarator(declaration, types, render_anonymous=False, allow_function_type=True)
    validate_typedef_name(name, types)
    if len(base) >= TYPE_NAME_BYTES:
        raise ValueError(f'Duplicate or invalid Vita typedef {name!r}')
    if base in types.arguments:
        types.arguments[name] = types.arguments[base]
        if base in types.references:
            types.references[name] = types.references[base]
            types.reference_type_names[name] = types.reference_type_names[base]
        else:
            types.integer_bases[name] = types.integer_bases.get(base, base)
    elif reference:
        types.arguments[name] = None
        types.references[name] = argument_reference(base, types.references, types.opaque, types.integer_bases)
        types.reference_type_names[name] = base
    elif (is_aggregate_tag(base) or base in types.structures or base in types.opaque
          or base == STRING_TYPE or base == FUNCTION_TYPE or base in POINTER_ONLY_BASES or base in types.forward_enums):
        types.opaque[name] = types.opaque.get(base, base)
    else:
        raise ValueError(f'{name}: typedef base must be a supported integer type, object pointer or pointee type')


def declare_inline_typedefs(kind, tag, body, aliases, types):
    if kind == 'enum':
        base = define_inline_enum(tag, body, types)
    elif tag:
        base = define_named_aggregate(kind, tag, body, types)
    else:
        base = define_anonymous_aggregate(kind, body, types)
    for alias in aliases:
        if not alias or TYPE_QUALIFIERS.match(alias):
            raise ValueError('Expected a declarator in the inline Vita typedef group')
        declare_typedef(f'{base} {alias}', types)


def declare_inline_constant(declaration, expression, types):
    typename, name = type_and_name(declaration, types.known)
    if types.integer_type(typename) is None or name is None:
        raise ValueError('Expected a named integer inline declaration in Vita provider source')
    if name in D_KEYWORDS or name in types.known or name in types.constants:
        raise ValueError(f'Duplicate or invalid Vita inline constant {name!r}')
    # References in array bounds are cooked from the original integer
    # expression, which can be wider than the declared inline type.
    types.constants[name] = ArrayBound(expression.strip(), types).constant()


def translator_target_key(typename, types):
    root = types.opaque.get(typename, typename)
    layout = types.structures[root]
    # After resolving typedefs, CTF compares aggregate kind, tag name and
    # storage size. Distinct anonymous aggregates have the same empty tag.
    return layout.kind, root if is_aggregate_tag(root) else '', layout.size


def reference_key(typename, types):
    if types.opaque.get(typename, typename) == STRING_TYPE:
        return STRING_TYPE, (STRING_TYPE,)
    reference = argument_reference(typename, types.references, types.opaque, types.integer_bases)
    if reference is None:
        return None
    root, layers = reference
    return (translator_target_key(root, types) if root in types.structures else root), layers


def references_compatible(source, target):
    if source is None or target is None:
        return False
    source_is_string = source == (STRING_TYPE, (STRING_TYPE,))
    target_is_string = target == (STRING_TYPE, (STRING_TYPE,))
    if source_is_string or target_is_string:
        def is_char_or_string(ref):
            return ref == (STRING_TYPE, (STRING_TYPE,)) or (ref[1] == (None,) and ref[0] in ('char', 'signed char'))
        return is_char_or_string(source) and is_char_or_string(target)
    # Compare pointed-to elements. A direct void pointee is generic, and
    # the SDK also applies D string compatibility to signed char elements.
    left, right = (source[0], source[1][1:]), (target[0], target[1][1:])
    return (left == right or ('void', ()) in (left, right) or
            (left in CHARACTER_ELEMENTS and right in CHARACTER_ELEMENTS))


def find_translator(source, target, types, translators, *, exact=False):
    base = types.integer_bases.get(source, source)
    source_is_integer = types.arguments.get(source) is not None
    reference = reference_key(source, types)
    target_key = translator_target_key(target, types)
    fallback = None
    for pair in translators:
        candidate, destination = pair
        if translator_target_key(destination, types) != target_key:
            continue
        if source_is_integer and types.arguments.get(candidate) is not None:
            if types.integer_bases.get(candidate, candidate) == base:
                return pair
            compatible = True
        elif reference is not None:
            candidate_reference = reference_key(candidate, types)
            if candidate_reference == reference:
                return pair
            compatible = references_compatible(reference, candidate_reference)
        else:
            compatible = False
        if fallback is None and compatible:
            fallback = pair
    return None if exact else fallback


def scan_translator_block(text, start):
    """Return (body, end_offset) for a brace-delimited translator block terminated by ';'."""
    if start >= len(text) or text[start] != '{':
        raise ValueError('Expected a Vita translator body')
    depth = 0
    in_string = False
    index = start
    while index < len(text):
        character = text[index]
        if in_string:
            if character == '\\':
                index += 2
                continue
            if character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character == '{':
            depth += 1
        elif character == '}':
            depth -= 1
            if depth == 0:
                end = re.match(r'\s*;', text[index + 1:])
                if end is None:
                    raise ValueError('Expected a semicolon after the Vita translator declaration')
                return text[start + 1:index], index + 1 + end.end()
        index += 1
    raise ValueError('Unbalanced Vita translator body')


def split_translator_statements(body, target):
    statements = []
    closing = []
    in_string = False
    start = 0
    index = 0
    while index < len(body):
        character = body[index]
        if in_string:
            if character == '\\':
                index += 2
                continue
            if character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in DELIMITER_CLOSE:
            closing.append(DELIMITER_CLOSE[character])
        elif character in ')]}':
            if not closing or closing.pop() != character:
                raise ValueError(f'{target}: unbalanced translator member assignment')
        elif character == ';' and not closing:
            statements.append(body[start:index])
            start = index + 1
        index += 1
    if in_string or closing or not statements or body[start:].strip():
        raise ValueError(f'{target}: expected semicolon-terminated translator member assignments')
    return statements


def translator_member_matches_field(declared, member):
    if declared is None:
        return False
    expected_kind, expected_ctf, expected_flags, expected_width = declared
    if (member.dif_kind, member.ctf_kind, member.type_flags) != (expected_kind, expected_ctf, expected_flags):
        return False
    if expected_width is None:
        return member.width > 0
    return member.width == expected_width


def declare_translator(declaration, parameter, body, types, translators, compiled):
    target = argument_type_name(declaration)
    destination = types.opaque.get(target, target)
    if destination not in types.structures:
        if is_aggregate_tag(destination):
            raise ValueError(f'[D_XLATE_SOU] incomplete struct/union/enum {target}')
        raise ValueError('[D_XLATE_SOU] translator output type must be a struct or union')
    fields = types.structures[destination].fields
    # D writes a translator's identifier after its abstract type, including
    # after a complete function-pointer prototype.
    argument = re.fullmatch(rf'(.+?)(?<!\w)({IDENTIFIER})', parameter.strip(), re.S)
    if argument is None:
        raise ValueError('[D_SYNTAX] Expected a Vita translator input type and name')
    declaration, input_name = argument.groups()
    source, embedded_name, _ = argument_declarator(declaration, types)
    if embedded_name is not None:
        raise ValueError('[D_SYNTAX] Expected a Vita translator input type and name')
    reserved = D_KEYWORDS | SDK_TYPE_IDENTIFIERS | types.known
    source_layout = types.arguments.get(source)
    reference = reference_key(source, types)
    pointer_input = reference is not None and reference[1][0] in (None, STRING_TYPE)
    if input_name in reserved or not (pointer_input or (source_layout is not None and source_layout[1] <= 4)):
        raise ValueError(f'{target}: translator requires one named single-word integer input or 32-bit pointer input')
    pair = (source, target)
    if find_translator(source, target, types, translators, exact=True) is not None:
        raise ValueError(f'[D_XLATE_REDECL] translator from {source} to {target} has already been declared')
    # The SDK creates the translator's pointer view when it declares the
    # translator, before later provider prototypes resolve their pointers.
    types.pointer_name(target, 1, render_anonymous=False)
    if compiled is not None:
        members = compiled.get(pair)
        if members:
            assignments = [line.partition('=') for line in split_translator_statements(body, target)]
            if any(not separator or not expression.strip() for _, separator, expression in assignments):
                raise ValueError(f'{target}: expected translator member assignments')
            names = [name.strip() for name, _, _ in assignments]
            if names != [member.name for member in members] or len(names) != len(set(names)):
                raise ValueError(f'{target}: compiler member names disagree with the translator declaration')
            for member in members:
                if not translator_member_matches_field(fields.get(member.name), member):
                    raise ValueError(f'{target}: compiler member {member.name!r} disagrees with the declared type')
        translators[pair] = members
        return
    if pointer_input:
        raise ValueError(f'{target}: pointer translator input requires --compiler or --translator-dof')
    statements = split_translator_statements(body, target)
    assignment = re.compile(
        rf'\s*({IDENTIFIER})\s*=\s*({IDENTIFIER})(?:\s*\+\s*(0|[1-9][0-9]{{0,9}})([uU]?))?\s*')
    members = {}
    for expression in statements:
        field, separator, _ = expression.partition('=')
        layout = fields.get(field.strip())
        if separator and layout == (DIF_TYPE_CTF, *WIDE_INTEGER_LAYOUT[:1], 0, WIDE_INTEGER_LAYOUT[1]):
            raise ValueError(f'{target}: 64-bit translator member {field.strip()!r} requires --compiler')
        if separator and layout == (DIF_TYPE_CTF, *POINTER_LAYOUT[:1], 0, POINTER_LAYOUT[1]):
            raise ValueError(f'{target}: pointer translator member {field.strip()!r} requires '
                             '--compiler or --translator-dof')
        if separator and layout is not None and (layout[0] == DIF_TYPE_STRING or layout[2] != 0):
            raise ValueError(f'{target}: by-reference translator member {field.strip()!r} requires '
                             '--compiler or --translator-dof')
        match = assignment.fullmatch(expression)
        if match is None or match[2] != input_name:
            raise ValueError(f'{target}: expected the translator input name or input plus a decimal integer')
        member, _, literal, unsigned = match.groups()
        if member not in fields:
            raise ValueError(f'[D_XLATE_MEMB] translator member {member} is not a member of {target}')
        if fields[member] is None:
            raise ValueError(f'{target}: translator member {member!r} requires a supported integer result')
        if member in members:
            raise ValueError(f'{target}: duplicate translator member {member!r}')
        value = None if literal is None else int(literal)
        if value is not None and value >= 1 << (32 if unsigned else 31):
            raise ValueError(f'{target}: translator member {member!r} exceeds 32-bit literal range')
        _, ctf_kind, _, width = fields[member]
        # The stock generator reserves R1 for the input and copies it to R2.
        code = [dif(DIF_OP_MOV, r1=1, rd=2)]
        integers = ()
        if value is not None:
            integers = (value,)
            code.extend((dif_var(DIF_OP_SETX, 0, 3), dif(DIF_OP_ADD, 2, 3, 2)))
        code.append(dif(DIF_OP_RET, rd=2))
        members[member] = TranslatorMember(member, ctf_kind, width, tuple(code), integers)
    translators[pair] = tuple(members.values())


def bind_translators(providers, types, translators):
    argument_types, integer_bases, opaque_typedefs = types.arguments, types.integer_bases, types.opaque
    # The SDK cooks probe outputs after parsing the translator declarations.
    for provider, probes in providers.items():
        for name, args in probes.items():
            if not isinstance(args, MappedArguments):
                continue
            bindings = []
            for position, (target, slot) in enumerate(zip(args.translated, args.mapping), 1):
                source = args.native[slot]
                source_is_integer = argument_types.get(source) is not None
                target_layout = argument_types.get(target)
                if target_layout is not None and target_layout[1] > 4:
                    # AAPCS zero-extends narrow unsigned parameters to one
                    # word. Fasttrap forwards that word to the wide view.
                    if integer_bases.get(source, source) not in UNSIGNED_WORD_TYPES or slot >= 4 or position > 5:
                        raise ValueError(f'{name}: 64-bit view requires an unsigned native register argument '
                                         'and one of the first five output slots')
                # The SDK follows one direct pointer reference and resolves
                # its pointee, while the exported translator still names the struct.
                destination = types.anonymous_pointer_names.get(target, target).removesuffix(' *')
                destination = opaque_typedefs.get(destination, destination)
                pair = (find_translator(source, destination, types, translators)
                        if destination in types.structures else None)
                if pair is not None:
                    if not translators[pair]:
                        raise ValueError(f'Compiler omitted the translator export from {pair[0]} to {pair[1]}')
                    bindings.append(pair)
                elif target != source and not (source_is_integer and argument_types.get(target) is not None):
                    if not references_compatible(reference_key(source, types), reference_key(target, types)):
                        if destination in types.structures:
                            raise ValueError(f'[D_PROV_PRXLATOR] translator for {provider}:::{name} output '
                                             f'argument #{position} from {source} to {target} is not defined')
                        raise ValueError(f'[D_PROV_PRXLATOR] {name}: incompatible translated argument '
                                         f'{source} to {target}')
            if bindings:
                probes[name] = replace(args, translator_refs=tuple(dict.fromkeys(bindings)))


def provider_attribute_word(spelling):
    fields = spelling.lower().split('/')
    if not fields[-1]:
        fields.pop()
    if not spelling.isascii() or len(fields) > 3:
        raise ValueError('[D_PRAGMA_INVAL] invalid attributes specified by #pragma attributes')
    name, data, dependency = fields + ['standard', 'standard', 'common'][len(fields):]
    try:
        return ATTRIBUTE_LEVELS[name] << 24 | ATTRIBUTE_LEVELS[data] << 16 | ATTRIBUTE_CLASSES[dependency] << 8
    except KeyError:
        raise ValueError('[D_PRAGMA_INVAL] invalid attributes specified by #pragma attributes') from None


def parse_provider_file(text, *, compiled=None, provider_attrs=None, wide_arguments_as_raw_words=False,
                        allow_inline_constants=False):
    if '\0' in text:
        raise ValueError('Unexpected NUL in Vita provider source')
    text = PROVIDER_SOURCE_TOKEN.sub(provider_source_token, text).strip()
    pattern = re.compile(rf'\s*provider\s+({IDENTIFIER})\s*\{{([^{{}}]*)\}}\s*;', re.S)
    attribute_pragma = re.compile(r'\s*^[ \t]*#[ \t]*pragma[ \t]+D[ \t]+attributes\b([^\n]*)$', re.M)
    typedef = re.compile(r'\s*typedef\s+([^;{}]+)\s*;')
    inline_type = re.compile(rf'\s*{TYPE_QUALIFIER_PREFIX}(?:(typedef)\s+{TYPE_QUALIFIER_PREFIX})?'
                             rf'{INLINE_TYPE_DEFINITION}')
    forward_enum = re.compile(rf'\s*enum\s+({IDENTIFIER})\s*;')
    forward = re.compile(rf'\s*((?:struct|union)\s+{IDENTIFIER})\s*;')
    inline = re.compile(r'\s*inline\s+([^=;{}]+)=([^;{}]+);')
    translator = re.compile(r'\s*translator\s+([^<;{}]+)<([^<>]+)>\s*(?=\{)')
    prototype = re.compile(rf'\s*probe\s+({IDENTIFIER})\s*(.*)', re.S)
    argument_types = ARGUMENT_TYPES.copy()
    integer_bases = SDK_INTEGER_BASES.copy()
    opaque_typedefs = {}
    reference_typedefs = {}
    constants = {}
    structures = {}
    translators = {}
    providers = {}
    attributes = {}
    types = DeclaratorTypes(argument_types, integer_bases, reference_typedefs, opaque_typedefs, structures, constants)
    offset = 0
    while offset < len(text):
        if match := attribute_pragma.match(text, offset):
            fields = match[1].split()
            if len(fields) < 4 or fields[1] != 'provider':
                raise ValueError('[D_PRAGMA_MALFORM] expected #pragma D attributes ATTR provider NAME COMPONENT')
            # The SDK provider handler consumes the first four tokens.
            value, _, provider, component = fields[:4]
            word = provider_attribute_word(value)
            if provider not in providers:
                raise ValueError(f'[D_PRAGMA_UNUSED] attributes for undeclared provider {provider!r}')
            if component not in PROVIDER_COMPONENTS:
                raise ValueError(f'[D_PRAGMA_INVAL] invalid attribute component {component!r} for {provider!r}')
            attributes.setdefault(provider, {})[component] = word
            offset = match.end()
            continue
        if match := typedef.match(text, offset):
            for declaration in grouped_declarators(match[1], types, 'Vita', 'typedef'):
                # The SDK publishes each alias before parsing the next bound.
                declare_typedef(declaration, types)
            offset = match.end()
            continue
        if match := inline_type.match(text, offset):
            definition, kind, tag = match.groups()
            body, trailing = declarator_group(text[match.end():])
            end = re.match(r'([^;{}]*);', trailing)
            declarators = skip_type_qualifiers(end[1].strip()) if end else ''
            if (not end or bool(definition) != bool(declarators)
                    or (tag is None and not definition and kind != 'enum')):
                if kind == 'enum':
                    raise ValueError('Expected a standalone enum definition or at least one typedef name')
                raise ValueError('Expected a named or typedef Vita aggregate definition')
            if definition:
                declare_inline_typedefs(kind, tag, body, split_declarators(declarators), types)
            elif kind == 'enum':
                declare_enum(tag, body, types)
            else:
                define_named_aggregate(kind, tag, body, types)
            offset = len(text) - len(trailing) + end.end()
            continue
        if match := forward_enum.match(text, offset):
            tag = match[1]
            name = f'enum {tag}'
            if tag in D_KEYWORDS or len(name) >= TYPE_NAME_BYTES:
                raise ValueError(f'Invalid Vita enum {tag!r}')
            if name not in argument_types:
                types.forward_enums.add(name)
            offset = match.end()
            continue
        if match := forward.match(text, offset):
            if not is_aggregate_tag(argument_type_name(match[1])):
                raise ValueError(f'Invalid Vita aggregate declaration {match[1]!r}')
            offset = match.end()
            continue
        if match := inline.match(text, offset):
            if not allow_inline_constants:
                raise ValueError('Vita provider inline constants require --compiler')
            declare_inline_constant(*match.groups(), types)
            offset = match.end()
            continue
        if match := translator.match(text, offset):
            body, offset = scan_translator_block(text, match.end())
            declare_translator(match[1], match[2], body, types, translators, compiled)
            continue
        match = pattern.match(text, offset)
        if match is None:
            raise ValueError('Expected a Vita provider declaration')
        provider, body = match.groups()
        if provider in providers or len(provider) >= 64 or '___' in provider:
            raise ValueError(f'Duplicate or invalid Vita provider name {provider!r}')
        # The target receives object pointers in one ILP32 word. A named
        # structure tag can be incomplete because the linker uses its CTF name.
        result_types = dict.fromkeys(structures.keys() | opaque_typedefs.keys()) | argument_types
        probes = {}
        for declaration in body.split(';'):
            if not declaration.strip():
                continue
            probe = prototype.fullmatch(declaration)
            if probe is None:
                raise ValueError('Expected an unqualified probe declaration')
            name = probe[1].replace('__', '-')
            if name in probes or len(name) >= 64:
                raise ValueError(f'Duplicate or oversized probe name {name!r}')
            prototype_parts = split_declarators(probe[2], ':')
            if (not 1 <= len(prototype_parts) <= 2 or
                    any(not part.startswith('(') or not part.endswith(')') for part in prototype_parts)):
                raise ValueError('Expected an unqualified probe declaration')
            native, *views = (part[1:-1].strip() for part in prototype_parts)
            native_void = native == 'void'
            args, native_names = probe_arguments('' if native_void else native, argument_types, types, name,
                                                 allow_wide_native=wide_arguments_as_raw_words)
            if views and any(argument_types.get(kind) == WIDE_INTEGER_LAYOUT for kind in args):
                raise ValueError(f'{name}: --wide-arguments-as-raw-words requires an implicit identity map')
            if not views:
                if native_void:
                    probes[name] = MappedArguments((), (), (), native_void=True, translated_void=True)
                else:
                    probes[name] = args
                continue
            view, = views
            translated_void = view == 'void'
            translated, translated_names = probe_arguments('' if translated_void else view,
                                                           result_types, types, name,
                                                           translated=True)
            if not all(translated_names):
                raise ValueError(f'{name}: translated arguments must name their native parameters')
            native_positions = {arg: index for index, arg in enumerate(native_names) if arg is not None}
            try:
                mapping = tuple(native_positions[arg] for arg in translated_names)
            except KeyError as error:
                raise ValueError(f'{name}: translated argument {error.args[0]!r} needs a native parameter') from None
            probes[name] = MappedArguments(args, translated, mapping, native_void, translated_void)
        if not probes or not body.rstrip().endswith(';'):
            raise ValueError('Expected at least one semicolon-terminated probe declaration')
        providers[provider] = probes
        offset = match.end()
    if not providers:
        raise ValueError('Expected a Vita provider declaration')
    bind_translators(providers, types, translators)
    if provider_attrs is not None:
        provider_attrs.update(attributes)
    return providers, translators


def provider_declarations(text):
    return parse_provider_file(text)[0]


def verify_member_dataflow(name, instructions, local_variables):
    """Prove local initialization, tuple stack discipline, and safe divisors on every reaching path."""
    operations = {insn['mnemonic'] for insn in instructions}
    has_division = bool(operations & DIF_DIVISION)
    has_tuple_ops = bool(operations & TUPLE_DIF_OPS)
    if not local_variables and not has_division and not has_tuple_ops:
        return
    # These disjoint cases cover all bit patterns of the incoming r1 word.
    # Keep each proof separate when a guard materializes and tests a boolean.
    guarded = has_division and operations & DIF_BRANCH_TESTS.keys() and operations & {'cmp', 'tst'}
    sign_bit = 1 << 63
    if guarded and operations & ORDERED_DIF_BRANCHES:
        cases = ((False, (-sign_bit, -2)), (False, (-1, -1)), (True, (0, 0)),
                 (False, (1, sign_bit - 1)))
    elif guarded:
        cases = ((True, (0, 0)), (False, None))
    else:
        cases = ((None, None),)
    for input_zero, bounds in cases:
        _verify_member_paths(name, instructions, local_variables, operations, input_zero, bounds)


def _ordered_cmp_flags(left, right, sign_bit):
    lower, upper = left[0] - right[1], left[1] - right[0]
    equal = True if lower == upper == 0 else False if upper < 0 or lower > 0 else None
    negative = signed_le = None
    # The SDK derives its signed flag from the subtraction's signed word
    # and clears overflow. Do not infer its sign across possible wrap.
    if -sign_bit <= lower and upper < sign_bit:
        negative = True if upper < 0 else False if lower >= 0 else None
        signed_le = True if upper <= 0 else False if lower > 0 else None
    borrow = unsigned_le = None
    # An interval crossing zero is discontinuous in unsigned word order.
    if (left[0] < 0) == (left[1] < 0) and (right[0] < 0) == (right[1] < 0):
        mask = 2 * sign_bit - 1
        if (left[1] & mask) < (right[0] & mask):
            borrow = True
        elif (left[0] & mask) >= (right[1] & mask):
            borrow = False
        if (left[1] & mask) <= (right[0] & mask):
            unsigned_le = True
        elif (left[0] & mask) > (right[1] & mask):
            unsigned_le = False
    return equal, negative, borrow, signed_le, unsigned_le


def _unsigned_interval(bounds, nonnegative, sign_bit):
    """Convert signed DIF word intervals to conservative unsigned bounds."""
    mask = 2 * sign_bit - 1
    if bounds is None or bounds[0] < 0 <= bounds[1]:
        return 0, sign_bit - 1 if nonnegative else mask
    return bounds[0] & mask, bounds[1] & mask


def _shift_interval(operation, left, counts):
    if left is None or counts is None or not 0 <= counts[0] <= counts[1] < 64:
        return None
    # For each endpoint value, varying the shift count is monotonic.
    # The caller converts SRL operands to unsigned order and rejects
    # arithmetic intervals that cannot be represented as signed words.
    if operation == 'sll':
        results = tuple(value << count for value in left for count in counts)
    else:
        results = tuple(value >> count for value in left for count in counts)
    return min(results), max(results)


def _signed_division_interval(operation, left, right, sign_bit):
    if left is None or right is None or right[0] <= 0 <= right[1]:
        return None
    if left[0] == -sign_bit and right[1] == -1:
        return None
    if operation == 'srem':
        # Remainder has the dividend's sign and is smaller in magnitude
        # than the divisor. Zero is possible for either dividend sign.
        limit = max(abs(right[0]), abs(right[1])) - 1
        return max(-limit, min(left[0], 0)), min(limit, max(left[1], 0))
    quotients = []
    for dividend in left:
        for divisor in right:
            # DIF signed division truncates toward zero.
            magnitude = abs(dividend) // abs(divisor)
            quotients.append(-magnitude if (dividend < 0) != (divisor < 0) else magnitude)
    return min(quotients), max(quotients)


def _bitwise_facts(operation, left, right):
    """Return the bits guaranteed to be one and zero in a DIF word."""
    left_ones, left_zeros = left
    right_ones, right_zeros = right
    if operation == 'and':
        return left_ones & right_ones, left_zeros | right_zeros
    if operation == 'or':
        return left_ones | right_ones, left_zeros & right_zeros
    if operation == 'xor':
        return ((left_ones & right_zeros) | (left_zeros & right_ones),
                (left_ones & right_ones) | (left_zeros & right_zeros))
    assert operation == 'not'
    return left_zeros, left_ones


def _shift_facts(operation, bits, counts, sign_bit):
    assert operation in ('sll', 'srl', 'sra')
    if counts is None or not 0 <= counts[0] <= counts[1] < sign_bit.bit_length():
        return None
    word_mask = 2 * sign_bit - 1
    source_ones, source_zeros = bits
    fill_ones = operation == 'sra' and bool(source_ones & sign_bit)
    fill_zeros = operation == 'srl' or bool(source_zeros & sign_bit)
    ones = zeros = word_mask
    for count in range(counts[0], counts[1] + 1):
        # Intersect the known bits for every allowed count.
        if operation == 'sll':
            # Keep only the bits that survive in the raw word. This
            # does not require the signed numerical interval to fit.
            ones &= (source_ones << count) & word_mask
            zeros &= ((source_zeros << count) & word_mask) | ((1 << count) - 1)
        else:
            # SRL zero-fills and SRA extends the known sign bit.
            upper = word_mask ^ (word_mask >> count)
            ones &= (source_ones >> count) | (upper if fill_ones else 0)
            zeros &= (source_zeros >> count) | (upper if fill_zeros else 0)
    return ones, zeros


def _swap_bytes(value, width):
    return int.from_bytes((value & ((1 << (8 * width)) - 1)).to_bytes(width, 'little'), 'big')


def _join_tuple_slot(left, right):
    if left == right:
        return left
    l_nz, l_ss, l_nn, l_z, l_rng, l_bits = left
    r_nz, r_ss, r_nn, r_z, r_rng, r_bits = right
    interval = (min(l_rng[0], r_rng[0]), max(l_rng[1], r_rng[1])) if l_rng is not None and r_rng is not None else None
    bits = (l_bits[0] & r_bits[0], l_bits[1] & r_bits[1]) if l_bits is not None and r_bits is not None else None
    return (l_nz and r_nz, l_ss and r_ss, l_nn and r_nn, l_z and r_z, interval, bits)


def _verify_member_paths(name, instructions, variables, operations, input_zero, input_bounds):
    slots = {identifier: 1 << index for index, identifier in enumerate(variables)}
    byref_locals = frozenset(
        identifier for identifier, var in variables.items() if var['type']['flags'] & DIF_TF_BYREF
    )
    incoming = [None] * len(instructions)
    sign_bit = 1 << 63
    word_mask = 2 * sign_bit - 1
    # Track nonzero values, divisors safe for any signed dividend, and
    # nonnegative values and values bounded to 0..63 in registers and
    # initialized locals. Track known zero registers for shifts by zero.
    # Keep signed intervals and fixed bit facts in separate maps. Register
    # numbers and local variable IDs are disjoint keys in both.
    ranges = {0: (0, 0)} if operations & DIF_DIVISION else None
    bit_facts = {0: (0, word_mask)} if ranges is not None and operations & (DIF_BITWISE | {'call'}) else None
    tuples = (0, 0, ()) if operations & TUPLE_DIF_OPS else None
    known_zero = 3 if input_zero else 1
    if ranges is not None and input_bounds is not None:
        ranges[1] = input_bounds
    if bit_facts is not None and input_zero:
        bit_facts[1] = (0, word_mask)
    initial_nonzero = 2 if input_zero is False else 0
    initial_signed = 2 if input_bounds is not None and (input_bounds[1] < -1 or input_bounds[0] > 0) else 0
    initial_nonnegative = known_zero | (2 if input_bounds is not None and input_bounds[0] >= 0 else 0)
    initial = (initial_nonzero, initial_signed, initial_nonnegative, known_zero, known_zero, 0, 0, 0, 0, 0)
    incoming[0] = (initial, ranges, bit_facts, (None,) * 5, tuples)

    def with_fact(current, key, value):
        if current is None or current.get(key) == value:
            return current
        updated = current.copy()
        if value is None:
            del updated[key]
        else:
            updated[key] = value
        return updated

    def merge(target, state):
        previous = incoming[target]
        if previous is None:
            incoming[target] = state
            return
        # Keep facts shared by all predecessors. A value's interval covers
        # the union, and becomes unknown if either predecessor lacks it.
        old_facts, old, old_bits, old_flags, old_tuples = previous
        new_facts, new, new_bits, new_flags, new_tuples = state
        joined = old if old is new else {
            key: (min(old[key][0], new[key][0]), max(old[key][1], new[key][1]))
            for key in old.keys() & new.keys()
        }
        shared_bits = old_bits if old_bits is new_bits else {
            key: (old_bits[key][0] & new_bits[key][0], old_bits[key][1] & new_bits[key][1])
            for key in old_bits.keys() & new_bits.keys()
        }
        flags = tuple(a if a == b else None for a, b in zip(old_flags, new_flags))
        if old_tuples is new_tuples:
            merged_tuples = old_tuples
        else:
            old_min, old_max, old_slots = old_tuples
            new_min, new_max, new_slots = new_tuples
            merged_min = min(old_min, new_min)
            merged_max = max(old_max, new_max)
            common = min(len(old_slots), len(new_slots))
            if merged_min == merged_max == common:
                merged_slots = tuple(_join_tuple_slot(old_slots[index], new_slots[index]) for index in range(common))
            else:
                merged_slots = ()
            merged_tuples = (merged_min, merged_max, merged_slots)
        incoming[target] = (tuple(a & b for a, b in zip(old_facts, new_facts)),
                            joined, shared_bits, flags, merged_tuples)

    for pc, insn in enumerate(instructions):
        state = incoming[pc]
        incoming[pc] = None  # No later instruction can branch back here.
        operation, operands = insn['mnemonic'], insn['operands']
        if state is None or operation == 'ret':
            continue
        facts, ranges, bit_facts, flags, tuples = state
        (nonzero_regs, signed_regs, nonnegative_regs, zero_regs, bounded_count_regs, initialized,
         nonzero_locals, signed_locals, nonnegative_locals, bounded_count_locals) = facts
        if operation == 'flushts':
            tuples = (0, 0, ())
        elif operation == 'popts':
            min_depth, max_depth, tuple_slots = tuples
            next_min = max(0, min_depth - 1)
            next_max = max(0, max_depth - 1)
            next_slots = tuple_slots[:-1] if next_min == next_max == len(tuple_slots) - 1 else ()
            tuples = (next_min, next_max, next_slots)
        elif operation in ('pushtv', 'pushtr'):
            min_depth, max_depth, tuple_slots = tuples
            if max_depth >= DIF_TUPLE_REGS:
                raise ValueError(f'Translator member {name!r} overflows the DIF tuple stack at {pc}')
            if operation == 'pushtv':
                register = operands[2]['register']
                source = 1 << register
                slot = (
                    bool(nonzero_regs & source),
                    bool(signed_regs & source),
                    bool(nonnegative_regs & source),
                    bool(zero_regs & source),
                    ranges.get(register) if ranges is not None else None,
                    bit_facts.get(register) if bit_facts is not None else None,
                )
            else:
                slot = (False, False, False, False, None, None)
            next_slots = tuple_slots + (slot,) if min_depth == max_depth == len(tuple_slots) else ()
            tuples = (min_depth + 1, max_depth + 1, next_slots)
        if operation in DIF_ASSOC_OPS:
            min_depth, _, _ = tuples
            if min_depth < 1:
                raise ValueError(f'Translator member {name!r} needs at least one DIF tuple key at {pc}')
        if operation == 'scmp':
            flags = (None,) * 5
        elif input_zero is not None and operation in ('cmp', 'tst'):
            tested = 1 << operands[0]['register']
            negative = borrow = False if operation == 'tst' else None
            signed_le = unsigned_le = None
            if operation == 'cmp':
                right = 1 << operands[1]['register']
                if zero_regs & tested:
                    tested = right
                elif not zero_regs & right:
                    tested = 0
            equal = True if zero_regs & tested else False if nonzero_regs & tested else None
            if operation == 'cmp' and ranges is not None:
                left = ranges.get(operands[0]['register'])
                right = ranges.get(operands[1]['register'])
                if left is not None and right is not None:
                    compared_equal, negative, borrow, signed_le, unsigned_le = _ordered_cmp_flags(
                        left, right, sign_bit)
                    if compared_equal is not None:
                        equal = compared_equal
            if equal is True or (negative is False and signed_le is None):
                signed_le = equal
            if equal is True or (borrow is False and unsigned_le is None):
                unsigned_le = equal
            flags = (equal, negative, borrow, signed_le, unsigned_le)
        if operation in DIF_DIVISION:
            dividend = 1 << operands[0]['register']
            divisor = 1 << operands[1]['register']
            if operation in SIGNED_DIF_DIVISION:
                if not (signed_regs & divisor or (nonzero_regs & divisor and nonnegative_regs & dividend)):
                    raise ValueError(f'Translator member {name!r} needs a nonzero signed DIF divisor '
                                     f'at {pc} and a proved nonnegative dividend when the divisor can be -1')
            elif not nonzero_regs & divisor:
                raise ValueError(f'Translator member {name!r} needs a nonzero unsigned DIF divisor at {pc}')
        if operation == 'stls':
            identifier = operands[1]['variable']
            slot = slots[identifier]
            register = operands[0]['register']
            source = 1 << register
            initialized |= slot
            nonzero_locals &= ~slot
            signed_locals &= ~slot
            nonnegative_locals &= ~slot
            bounded_count_locals &= ~slot
            if identifier in byref_locals:
                if ranges is not None:
                    ranges = with_fact(ranges, identifier, None)
                if bit_facts is not None:
                    bit_facts = with_fact(bit_facts, identifier, None)
            else:
                # The SDK stores the full register in a uint64_t by-value local.
                if nonzero_regs & source:
                    nonzero_locals |= slot
                if signed_regs & source:
                    signed_locals |= slot
                if nonnegative_regs & source:
                    nonnegative_locals |= slot
                if bounded_count_regs & source:
                    bounded_count_locals |= slot
                if ranges is not None:
                    ranges = with_fact(ranges, identifier, ranges.get(register))
                if bit_facts is not None:
                    bit_facts = with_fact(bit_facts, identifier, bit_facts.get(register))
        if operation in INTEGER_DIF_WRITES:
            target_register = operands[-1]['register']
            destination = 1 << target_register
            nonzero, signed_safe, nonnegative, zero, bounded_count = False, False, False, False, False
            interval = None
            bits = None
            if operation == 'setx':
                literal = operands[0]['value']
                nonzero = literal != 0
                zero = literal == 0
                bounded_count = literal < 64
                # Signed division and remainder can overflow for INT64_MIN / -1.
                signed_safe = 0 < literal < (1 << 64) - 1
                nonnegative = literal < sign_bit
                if ranges is not None:
                    signed_value = literal if nonnegative else literal - 2 * sign_bit
                    interval = (signed_value, signed_value)
                if bit_facts is not None:
                    bits = (literal, word_mask ^ literal)
            elif operation == 'mov' or (operation in ('sll', 'srl', 'sra') and
                                        zero_regs & (1 << operands[1]['register'])):
                # All three shifts preserve the source bits at count zero.
                register = operands[0]['register']
                source = 1 << register
                nonzero = bool(nonzero_regs & source)
                signed_safe = bool(signed_regs & source)
                nonnegative = bool(nonnegative_regs & source)
                zero = bool(zero_regs & source)
                bounded_count = bool(bounded_count_regs & source)
                if ranges is not None:
                    interval = ranges.get(register)
                if bit_facts is not None:
                    bits = bit_facts.get(register)
            elif operation in ('sll', 'srl', 'sra'):
                count = 1 << operands[1]['register']
                # A logical right shift by 1..63 clears bit 63.
                nonnegative = operation == 'srl' and bool(bounded_count_regs & nonzero_regs & count)
                if ranges is not None:
                    left = ranges.get(operands[0]['register'])
                    right = ranges.get(operands[1]['register'])
                    if right is None and bounded_count_regs & count:
                        right = (1 if nonzero_regs & count else 0, 63)
                    source = 1 << operands[0]['register']
                    if operation == 'srl':
                        left = _unsigned_interval(left, bool(nonnegative_regs & source), sign_bit)
                    elif operation == 'sra' and left is None:
                        # SRA interprets every possible source word as int64.
                        # Its output can be bounded even after SLL truncates
                        # the input for a signed narrowing cast.
                        lower = 0 if nonnegative_regs & source else -sign_bit
                        left = (lower, sign_bit - 1)
                    interval = _shift_interval(operation, left, right)
                    if bit_facts is not None:
                        source_bits = bit_facts.get(operands[0]['register'], (0, 0))
                        bits = _shift_facts(operation, source_bits, right, sign_bit)
            elif operation == 'and':
                # One operand with bit 63 clear is sufficient to clear it
                # in the result, regardless of the other operand's value.
                sources = (1 << operands[0]['register']) | (1 << operands[1]['register'])
                nonnegative = bool(nonnegative_regs & sources)
                bounded_count = bool(bounded_count_regs & sources)
                if ranges is not None:
                    # The result uses a subset of each operand's set bits.
                    masks = [ranges.get(operand['register']) for operand in operands[:2]]
                    maxima = [mask[1] for mask in masks if mask is not None and mask[0] >= 0]
                    if maxima:
                        interval = (0, min(maxima))
            elif operation in ('or', 'xor'):
                sources = (1 << operands[0]['register']) | (1 << operands[1]['register'])
                # Both preserve shared zero bits. XOR may cancel set bits.
                nonzero = operation == 'or' and bool(nonzero_regs & sources)
                nonnegative = (nonnegative_regs & sources) == sources
                bounded_count = (bounded_count_regs & sources) == sources
                # With both facts, the signed result is strictly positive.
                signed_safe = nonzero and nonnegative
                if ranges is not None:
                    left = ranges.get(operands[0]['register'])
                    right = ranges.get(operands[1]['register'])
                    if left is not None and right is not None and min(left[0], right[0]) >= 0:
                        width = max(left[1], right[1]).bit_length()
                        lower = max(left[0], right[0]) if operation == 'or' else 0
                        interval = (lower, (1 << width) - 1)
            elif operation == 'not' and ranges is not None:
                register = operands[0]['register']
                source = 1 << register
                bounds = ranges.get(register)
                if bounds is None and nonnegative_regs & source:
                    bounds = (int(bool(nonzero_regs & source)), sign_bit - 1)
                if bounds is not None:
                    # ~x is -1 - x in the signed view of the DIF word.
                    interval = (~bounds[1], ~bounds[0])
            elif operation in ('add', 'sub', 'mul'):
                sources = (1 << operands[0]['register']) | (1 << operands[1]['register'])
                if operation != 'sub' and (bounded_count_regs & sources) == sources:
                    # Two six-bit operands cannot wrap or set bit 63.
                    nonnegative = True
                    positive = nonzero_regs & sources
                    nonzero = bool(positive) if operation == 'add' else positive == sources
                    signed_safe = nonzero
                if ranges is not None:
                    left = ranges.get(operands[0]['register'])
                    right = ranges.get(operands[1]['register'])
                    if left is not None and right is not None:
                        if operation == 'add':
                            interval = (left[0] + right[0], left[1] + right[1])
                        elif operation == 'sub':
                            interval = (left[0] - right[1], left[1] - right[0])
                        else:
                            products = tuple(a * b for a in left for b in right)
                            interval = (min(products), max(products))
            elif operation in DIF_DIVISION:
                nonnegative = bool(nonnegative_regs & dividend)
                if operation == 'urem':
                    # The unsigned remainder is less than the divisor and
                    # at most the dividend.
                    nonnegative |= bool(nonnegative_regs & divisor)
                elif operation == 'sdiv':
                    nonnegative &= bool(nonnegative_regs & divisor)
                if ranges is not None:
                    left = ranges.get(operands[0]['register'])
                    right = ranges.get(operands[1]['register'])
                    if operation in SIGNED_DIF_DIVISION:
                        interval = _signed_division_interval(operation, left, right, sign_bit)
                    else:
                        left = _unsigned_interval(left, bool(nonnegative_regs & dividend), sign_bit)
                        right = _unsigned_interval(right, bool(nonnegative_regs & divisor), sign_bit)
                        if operation == 'udiv':
                            # The divisor already passed the nonzero proof above.
                            interval = (left[0] // right[1], left[1] // max(1, right[0]))
                        else:
                            interval = (0, min(left[1], right[1] - 1))
            elif operation == 'ldls':
                identifier = operands[0]['variable']
                slot = slots[identifier]
                if not (initialized & slot):
                    raise ValueError(f'Translator member {name!r} reads uninitialized DIF local {identifier} at {pc}')
                if identifier not in byref_locals:
                    nonzero = bool(nonzero_locals & slot)
                    signed_safe = bool(signed_locals & slot)
                    nonnegative = bool(nonnegative_locals & slot)
                    bounded_count = bool(bounded_count_locals & slot)
                    if ranges is not None:
                        interval = ranges.get(identifier)
                    if bit_facts is not None:
                        bits = bit_facts.get(identifier)
            elif operation == 'call':
                subroutine = operands[0]['subroutine']
                min_args, max_args = VITA_DIF_SUBROUTINES[subroutine]
                min_depth, max_depth, tuple_slots = tuples
                if min_depth < min_args or max_depth > max_args:
                    if min_args == max_args == 1:
                        raise ValueError(f'Translator member {name!r} needs exactly one DIF tuple argument at {pc}')
                    raise ValueError(f'Translator member {name!r} has invalid DIF tuple argument count '
                                     f'for subroutine {subroutine} at {pc}')
                width = ENDIAN_DIF_SUBROUTINES.get(subroutine)
                if width is not None:
                    arg_nonzero, arg_signed, _, arg_zero, arg_interval, arg_bits = tuple_slots[0]
                    src_ones, src_zeros = arg_bits if arg_bits is not None else (0, 0)
                    if width < 8:
                        modulus = 1 << (8 * width)
                        low_mask = modulus - 1
                        high_zeros = word_mask ^ low_mask
                        nonnegative = True
                        out_ones = _swap_bytes(src_ones, width)
                        out_zeros = _swap_bytes(src_zeros, width) | high_zeros
                        if bit_facts is not None:
                            bits = (out_ones, out_zeros)
                        if arg_interval is not None and arg_interval[0] == arg_interval[1]:
                            swapped = _swap_bytes(arg_interval[0], width)
                            interval = (swapped, swapped)
                            if bit_facts is not None:
                                bits = (swapped, word_mask ^ swapped)
                        else:
                            zero = arg_zero or (src_zeros & low_mask) == low_mask
                            if zero:
                                if ranges is not None:
                                    interval = (0, 0)
                                if bit_facts is not None:
                                    bits = (0, word_mask)
                            else:
                                in_nonzero_range = (
                                    arg_interval is not None
                                    and (arg_interval[0] % modulus) != 0
                                    and arg_interval[0] // modulus == arg_interval[1] // modulus
                                )
                                nonzero = bool(out_ones) or in_nonzero_range or (
                                    arg_nonzero and (src_zeros & high_zeros) == high_zeros
                                )
                                signed_safe = nonzero
                                if ranges is not None:
                                    upper = low_mask & ~out_zeros
                                    interval = (min(max(int(nonzero), out_ones), upper), upper)
                    else:
                        out_ones = _swap_bytes(src_ones, 8)
                        out_zeros = _swap_bytes(src_zeros, 8)
                        if bit_facts is not None:
                            bits = (out_ones, out_zeros)
                        if arg_interval is not None and arg_interval[0] == arg_interval[1]:
                            swapped = _swap_bytes(arg_interval[0], 8)
                            signed_swapped = swapped if swapped < sign_bit else swapped - 2 * sign_bit
                            interval = (signed_swapped, signed_swapped)
                            if bit_facts is not None:
                                bits = (swapped, word_mask ^ swapped)
                        else:
                            zero = arg_zero or out_zeros == word_mask
                            if zero:
                                if ranges is not None:
                                    interval = (0, 0)
                                if bit_facts is not None:
                                    bits = (0, word_mask)
                            else:
                                nonzero = arg_nonzero or bool(out_ones)
                                signed_safe = arg_signed or (nonzero and bool(out_zeros))
                                nonnegative = bool(out_zeros & sign_bit) or (
                                    arg_interval is not None and 0 <= arg_interval[0] and arg_interval[1] < 128
                                )
            else:
                pass  # Memory loads, sets, allocs, globals, thread-locals, assoc arrays produce runtime values.
            if interval is not None:
                lower, upper = interval
                # A mathematical signed bound describes DIF's bit patterns
                # only when the entire result fits in signed 64 bits.
                if -sign_bit <= lower and upper < sign_bit:
                    nonzero |= upper < 0 or lower > 0
                    signed_safe |= upper < -1 or lower > 0
                    nonnegative |= lower >= 0
                    zero |= lower == upper == 0
                    bounded_count |= 0 <= lower and upper < 64
                else:
                    interval = None
            if bit_facts is not None:
                if operation in DIF_BITWISE:
                    left_bits = bit_facts.get(operands[0]['register'], (0, 0))
                    right_bits = (0, 0) if operation == 'not' else bit_facts.get(operands[1]['register'], (0, 0))
                    bits = _bitwise_facts(operation, left_bits, right_bits)
                if bits is not None:
                    ones, zeros = bits
                    nonzero |= bool(ones)
                    # Any known clear bit excludes the signed divisor -1.
                    signed_safe |= bool(nonzero and zeros)
                    nonnegative |= bool(zeros & sign_bit)
                    zero |= zeros == word_mask
                    bounded_count |= zeros >> 6 == word_mask >> 6
                bit_facts = with_fact(bit_facts, target_register, bits if bits != (0, 0) else None)
            ranges = with_fact(ranges, target_register, interval)
            nonzero_regs &= ~destination
            signed_regs &= ~destination
            nonnegative_regs &= ~destination
            zero_regs &= ~destination
            bounded_count_regs &= ~destination
            if nonzero:
                nonzero_regs |= destination
            if signed_safe:
                signed_regs |= destination
            if nonnegative:
                nonnegative_regs |= destination
            if zero:
                zero_regs |= destination
            if bounded_count:
                bounded_count_regs |= destination
        facts = (nonzero_regs, signed_regs, nonnegative_regs, zero_regs, bounded_count_regs, initialized,
                 nonzero_locals, signed_locals, nonnegative_locals, bounded_count_locals)
        state = (facts, ranges, bit_facts, flags, tuples)
        if operation in DIF_BRANCHES:
            taken = None
            if operation in DIF_BRANCH_TESTS:
                tested, branch_when_set = DIF_BRANCH_TESTS[operation]
                if flags[tested] is not None:
                    taken = flags[tested] == branch_when_set
            if taken is not False:
                merge(operands[0]['target'], state)
            if operation == 'ba' or taken:
                continue
        merge(pc + 1, state)


def is_scalar_dif_type(ctf):
    if ctf['kind'] != DIF_TYPE_CTF or ctf['flags'] != 0:
        return False
    kind, width = ctf['ctf_kind'], ctf['size']
    return ((kind, width) in (POINTER_LAYOUT, WIDE_INTEGER_LAYOUT) or
            (kind in (CTF_K_INTEGER, CTF_K_ENUM) and width in (1, 2, 4)))


def is_valid_dif_type(ctf, *, allow_zero_scalar=False, allow_zero_string=False, max_size=DTRACE_DIFO_MAXSIZE):
    kind, ctf_kind, flags, size = ctf['kind'], ctf['ctf_kind'], ctf['flags'], ctf['size']
    if flags & ~DIF_TF_BYREF:
        return False
    if kind == DIF_TYPE_STRING:
        return ctf_kind == 0 and flags == DIF_TF_BYREF and (
            (allow_zero_string and size == 0) or 0 < size <= max_size
        )
    if kind != DIF_TYPE_CTF:
        return False
    if flags == 0:
        if allow_zero_scalar and size == 0:
            return True
        return is_scalar_dif_type(ctf)
    return ctf_kind in (CTF_K_ARRAY, CTF_K_STRUCT, CTF_K_UNION) and 0 < size <= max_size


def _valid_builtin_variable(var):
    identifier, scope, kind, flags, ctf = (
        var['id'], var['scope'], var['variable_kind'], var['flags'], var['type']
    )
    if scope != DIFV_SCOPE_GLOBAL or flags != DIFV_F_REF:
        return False
    if identifier in VITA_BUILTIN_ARRAYS:
        allowed_names, allowed_sizes = VITA_BUILTIN_ARRAYS[identifier]
        if kind != DIFV_KIND_ARRAY or var['name'] not in allowed_names:
            return False
        if allowed_sizes is not None:
            return (ctf['kind'] == DIF_TYPE_CTF and ctf['ctf_kind'] == CTF_K_INTEGER
                    and ctf['flags'] == 0 and ctf['size'] in allowed_sizes)
        return is_valid_dif_type(ctf, allow_zero_scalar=True, allow_zero_string=True)
    expected = VITA_BUILTIN_SCALARS.get(identifier)
    if expected is None or kind != DIFV_KIND_SCALAR:
        return False
    allowed_names, type_class, allowed_sizes = expected
    if var['name'] not in allowed_names:
        return False
    if type_class == 'string':
        return (ctf['kind'] == DIF_TYPE_STRING and ctf['ctf_kind'] == 0
                and ctf['flags'] == DIF_TF_BYREF and ctf['size'] <= DTRACE_DIFO_MAXSIZE)
    if type_class == 'int':
        return (ctf['kind'] == DIF_TYPE_CTF and ctf['ctf_kind'] == CTF_K_INTEGER
                and ctf['flags'] == 0 and ctf['size'] in allowed_sizes)
    return (ctf['kind'] == DIF_TYPE_CTF and ctf['ctf_kind'] in (CTF_K_INTEGER, CTF_K_POINTER)
            and ctf['flags'] == 0 and ctf['size'] in allowed_sizes)


def translator_variables(name, difo):
    variables = {}
    for var in difo['variables']:
        identifier, scope, kind, flags, ctf = (
            var['id'], var['scope'], var['variable_kind'], var['flags'], var['type']
        )
        if (scope not in DIFV_SCOPE_NAMES or kind not in (DIFV_KIND_ARRAY, DIFV_KIND_SCALAR)
                or identifier > DIF_VARIABLE_MAX or not var['name']
                or not flags or flags & ~(DIFV_F_REF | DIFV_F_MOD)):
            raise ValueError(f'Translator member {name!r} needs a declared by-value integer DIF local, '
                             '32-bit pointer DIF local, or supported Vita DIF variable')
        if identifier < DIF_VAR_OTHER_UBASE:
            if not _valid_builtin_variable(var):
                raise ValueError(f'Translator member {name!r} needs a declared by-value integer DIF local, '
                                 '32-bit pointer DIF local, or supported Vita DIF variable')
        else:
            if scope == DIFV_SCOPE_LOCAL and kind != DIFV_KIND_SCALAR:
                raise ValueError(f'Translator member {name!r} needs a declared by-value integer DIF local, '
                                 '32-bit pointer DIF local, or supported Vita DIF variable')
            max_size = DTRACE_GLOBAL_MAXSIZE if scope == DIFV_SCOPE_GLOBAL else DTRACE_DIFO_MAXSIZE
            if not is_valid_dif_type(ctf, allow_zero_string=True, max_size=max_size):
                raise ValueError(f'Translator member {name!r} needs a declared by-value integer DIF local, '
                                 '32-bit pointer DIF local, or supported Vita DIF variable')
        key = (scope, identifier)
        if key in variables:
            scope_label = DIFV_SCOPE_NAMES[scope]
            raise ValueError(f'Translator member {name!r} declares duplicate DIF {scope_label} {identifier}')
        variables[key] = var
    return variables


def compiled_translator_member(program, member, difo, relocated):
    name = member['name']
    member_type = member['type']
    if member_type != difo['return_type'] or not is_valid_dif_type(member_type):
        raise ValueError(f'Translator member {name!r} needs a by-value integer DIF result of at most 8 bytes, '
                         'a by-value 32-bit pointer, or a supported by-reference Vita DIF result')
    difo_section = program.sections[difo['section']]
    if difo_section.alignment != 4 or not (difo_section.flags & DOF_SECF_LOAD):
        raise ValueError(f'Translator member {name!r} uses unsupported DIF tables')
    links = difo['links']
    by_kind = {}
    total_bytes = 0
    for index in links:
        section = program.sections[index]
        spec = DIFO_SECTION_SPECS.get(section.kind)
        if spec is None or section.kind in by_kind or not (section.flags & DOF_SECF_LOAD):
            raise ValueError(f'Translator member {name!r} uses unsupported DIF tables')
        expected_align, expected_entry = spec
        if section.alignment != expected_align or section.entry != expected_entry:
            if section.kind == DOF_SECT_VARTAB:
                raise ValueError(f'Translator member {name!r} uses an invalid DIF local table')
            raise ValueError(f'Translator member {name!r} uses unsupported DIF tables')
        by_kind[section.kind] = section
        total_bytes += section.size
    if DOF_SECT_DIF not in by_kind or total_bytes > DTRACE_DIFO_MAXSIZE:
        raise ValueError(f'Translator member {name!r} uses unsupported DIF tables')
    strtab = by_kind.get(DOF_SECT_STRTAB)
    strings = bytes(program.body(strtab)) if strtab is not None else None
    if strings is not None and (not strings or strings[-1] != 0):
        raise ValueError(f'Translator member {name!r} uses an unterminated DIF string table')
    vartab = by_kind.get(DOF_SECT_VARTAB)
    variables = translator_variables(name, difo)
    if vartab is not None and (not variables or strtab is None):
        raise ValueError(f'Translator member {name!r} uses an invalid DIF local table')
    if difo['section'] in relocated or relocated.intersection(links):
        raise ValueError(f'Translator member {name!r} needs self-contained integer DIF without relocations')
    instructions = difo['instructions']
    if not instructions or instructions[-1]['mnemonic'] != 'ret':
        raise ValueError(f'Translator member {name!r} has no final DIF return')
    for pc, insn in enumerate(instructions):
        operation = insn['mnemonic']
        if operation not in TRANSLATOR_DIF:
            raise ValueError(f'Translator member {name!r} uses unsupported DIF instruction {operation!r}')
        if operation in DIF_BRANCHES:
            target = insn['operands'][0]['target']
            # DIF labels are instruction indices. Forward targets and the
            # required final RET prevent loops and jumps outside this DIFO.
            if not pc < target < len(instructions):
                raise ValueError(f'Translator member {name!r} has an invalid DIF branch from {pc} to {target}')
            continue
        word = insn['word']
        if word & DIF_RESERVED_BITS.get(operation, 0):
            raise ValueError(f'Translator member {name!r} has nonzero reserved DIF bits at {pc}')
        if operation in DIF_NONZERO_RD_OPS and (word & 0xff) == 0:
            raise ValueError(f'Translator member {name!r} writes the zero DIF register at {pc}')
        if any(operand.get('register', 0) >= 8 or operand.get('indirect', 0) >= 8 for operand in insn['operands']):
            raise ValueError(f'Translator member {name!r} uses an invalid DIF register')
        if operation == 'setx' and 'value' not in insn['operands'][0]:
            raise ValueError(f'Translator member {name!r} references a missing DIF constant')
        if operation == 'sets':
            if strings is None or insn['operands'][0]['string_offset'] >= len(strings):
                raise ValueError(f'Translator member {name!r} references a missing DIF string')
        if operation == 'pushtv':
            if insn['operands'][0]['type'] != DIF_TYPE_CTF:
                raise ValueError(f'Translator member {name!r} uses unsupported DIF tuple type at {pc}')
        if operation == 'pushtr':
            if insn['operands'][0]['type'] not in (DIF_TYPE_CTF, DIF_TYPE_STRING):
                raise ValueError(f'Translator member {name!r} uses unsupported DIF tuple type at {pc}')
        if operation == 'call':
            subroutine = insn['operands'][0]['subroutine']
            if subroutine not in VITA_DIF_SUBROUTINES:
                raise ValueError(f"Translator member {name!r} uses unsupported DIF instruction 'call' "
                                 f"subroutine {subroutine} at {pc}")
        if operation in DIF_VAR_ACCESS:
            scope, required_kind, required_flag, user_only = DIF_VAR_ACCESS[operation]
            scope_label = DIFV_SCOPE_NAMES[scope]
            identifier = next(operand['variable'] for operand in insn['operands'] if 'variable' in operand)
            if (user_only and identifier < DIF_VAR_OTHER_UBASE
                    or (operation == 'ldga' and identifier not in VITA_BUILTIN_ARRAYS)
                    or (operation == 'ldgs' and identifier < 0x100)):
                raise ValueError(f'Translator member {name!r} uses undeclared DIF {scope_label} {identifier}')
            var = variables.get((scope, identifier))
            if var is None:
                raise ValueError(f'Translator member {name!r} uses undeclared DIF {scope_label} {identifier}')
            if var['variable_kind'] != required_kind or not (var['flags'] & required_flag):
                raise ValueError(f'Translator member {name!r} has incompatible DIF {scope_label} access flags')
    local_variables = {identifier: var for (scope, identifier), var in variables.items() if scope == DIFV_SCOPE_LOCAL}
    verify_member_dataflow(name, instructions, local_variables)
    inttab = by_kind.get(DOF_SECT_INTTAB)
    integers = tuple(value for value, in program.entries(inttab, INTEGER)) if inttab is not None else ()
    return TranslatorMember(name, member_type['ctf_kind'], member_type['size'],
                            tuple(insn['word'] for insn in instructions), integers,
                            strings, bytes(program.body(vartab)) if vartab is not None else b'',
                            member_type['kind'], member_type['flags'])


def compile_provider_dof(compiler, source, output, options=()):
    subprocess.run([str(compiler), '-32', '-G', '-x', 'errtags', '-x', 'late=dynamic',
                    '-x', 'linktype=dof', *options, '-s', str(source), '-o', str(output)], check=True)
    translators, _ = decode_translator_dof(output.read_bytes())
    return translators


def compile_translators(compiler, source_text):
    with TemporaryDirectory(prefix='dtrace-compiler-') as temporary:
        source = Path(temporary) / 'providers.d'
        source.write_text(source_text, encoding='utf-8')
        return compile_provider_dof(compiler, source, source.with_suffix('.dof'))


def compile_preprocessed_provider(compiler, source, cpp_options):
    cpp = shutil.which('cpp')
    if cpp is None:
        raise ValueError('Vita provider preprocessing requires cpp on PATH')
    source = source.absolute()
    with TemporaryDirectory(prefix='dtrace-compiler-') as temporary:
        work = Path(temporary)
        wrapper, captured = work / 'cpp', work / 'preprocessed.d'
        # Oracle libdtrace supplies its exact cpp argument vector and stages
        # the input via /dev/stdin. Restore SDK quote-relative includes and
        # retain the exact temporary output handed to its D parser.
        wrapper.write_text(
            '#!/bin/sh\n'
            'for output do :; done\n'
            'case ${output-} in\n'
            '  /dev/fd/[0-9]*) ;;\n'
            '  *) echo "Unsupported libdtrace cpp output descriptor" >&2; exit 1 ;;\n'
            'esac\n'
            f'{shlex.quote(cpp)} -iquote {shlex.quote(str(source.parent))} "$@" || exit $?\n'
            f'cat -- "$output" > {shlex.quote(str(captured))}\n', encoding='utf-8')
        wrapper.chmod(0o700)
        options = ('-C', '-x', f'cpppath={wrapper}', *cpp_options)
        translators = compile_provider_dof(compiler, source, work / 'providers.dof', options)
        if not captured.is_file() or captured.stat().st_size > MAX_PROVIDER_SOURCE:
            raise ValueError('Expected up to 1 MiB of source from the native D preprocessor')
        source_text = CPP_LINE_MARKER.sub('', captured.read_text(encoding='utf-8'))
        return source_text, translators


def translator_attribute_word(members):
    for member in members:
        for word in member.instructions:
            opcode = word >> 24
            operand = (word >> 8) & 0xffff
            if opcode == DIF_OP_CALL and operand in EVOLVING_DIF_SUBROUTINES:
                return EVOLVING_TRANSLATOR_ATTRIBUTE
            if opcode == DIF_OP_LDGS and operand in EVOLVING_DIF_VARIABLES:
                return EVOLVING_TRANSLATOR_ATTRIBUTE
    return TRANSLATOR_ATTRIBUTE


def decode_translator_dof(data):
    program = Program(data)
    if (program.header['model'] != 'ILP32' or program.header['dif_version'] != 2
            or program.header['integer_registers'] != 8 or program.header['tuple_registers'] != 8):
        raise ValueError('Expected a Vita-compatible ILP32 compiler DOF')
    rows = list(program.rows())
    difos = {row['section']: row for row in rows if row['kind'] == 'difo'}
    relocated = {row['target_section'] for row in rows if row['kind'] == 'relocations' and row['records']}
    referenced = {index for row in rows if row['kind'] == 'provider-exports' for index in row['translators']}
    translators = {}
    user_variable_layouts = {}
    for row in rows:
        if row['kind'] != 'translator-export' or row['section'] not in referenced:
            continue
        if len(row['native_types']) != 1:
            raise ValueError('Expected a single-input Vita translator export')
        pair = (row['native_types'][0], row['translated_type'])
        if pair in translators or not row['members']:
            raise ValueError(f'Duplicate or empty compiler translator from {pair[0]} to {pair[1]}')
        members = []
        for member in row['members']:
            difo = difos[member['difo']]
            members.append(compiled_translator_member(program, member, difo, relocated))
            for var in difo['variables']:
                identifier = var['id']
                if identifier < DIF_VAR_OTHER_UBASE:
                    continue
                scope = var['scope']
                ctf = var['type']
                size = ctf['size']
                if ctf['kind'] == DIF_TYPE_STRING and size == 0:
                    size = DTRACE_STRSIZE_DEFAULT
                layout = (var['variable_kind'], ctf['flags'], size)
                key = (scope, identifier)
                previous = user_variable_layouts.setdefault(key, layout)
                if previous[:2] != layout[:2] or (size != 0 and previous[2] != 0 and previous[2] != size):
                    if scope == DIFV_SCOPE_LOCAL and previous[:2] == layout[:2]:
                        raise ValueError(f'DIF local {identifier} changes width between translator members')
                    scope_label = DIFV_SCOPE_NAMES[scope]
                    raise ValueError(f'DIF {scope_label} {identifier} changes layout between translator members')
                if previous[2] == 0 and size != 0:
                    user_variable_layouts[key] = layout
        raw_attribute = DOF_XLATOR.unpack(program.body(program.sections[row['section']]))[5]
        expected_fields = dict(name=raw_attribute >> 24, data=(raw_attribute >> 16) & 0xff,
                               dependency=(raw_attribute >> 8) & 0xff)
        if (raw_attribute & 0xff or row['attributes'] != expected_fields
                or expected_fields['name'] >= len(STABILITIES)
                or expected_fields['data'] >= len(STABILITIES)
                or expected_fields['dependency'] >= len(DEPENDENCIES)):
            raise ValueError('Expected valid Vita translator stability attributes')
        translators[pair] = CompiledTranslator(members, raw_attribute)
    return translators, rows


def validate_saved_translator_bindings(rows, providers):
    compiled_providers = {row['section']: row for row in rows if row['kind'] == 'provider'}
    provider_names = {row['name'] for row in compiled_providers.values()}
    if (any(row['kind'] == 'clause' or (row['kind'] == 'relocations' and row['records']) for row in rows)
            or any(row['probes'] for row in compiled_providers.values())):
        raise ValueError('Expected unlinked provider compiler DOF without executable clauses or probe sites')
    if len(provider_names) != len(compiled_providers) or provider_names != providers.keys():
        raise ValueError('Saved translator DOF provider names disagree with the source')
    exported = {row['section']: row for row in rows if row['kind'] == 'translator-export'}
    observed = {}
    for row in rows:
        if row['kind'] != 'provider-exports':
            continue
        provider = compiled_providers[row['provider_section']]['name']
        exports = [exported[index] for index in row['translators']]
        pairs = {(entry['native_types'][0], entry['translated_type']) for entry in exports}
        if provider in observed or len(pairs) != len(exports):
            raise ValueError(f'Saved translator DOF has duplicate export references for {provider!r}')
        observed[provider] = pairs
    if not observed:
        raise ValueError('Saved translator DOF contains no provider translator exports')
    for provider, probes in providers.items():
        expected = {pair for probe in probes.values() if isinstance(probe, MappedArguments)
                    for pair in probe.translator_refs}
        if observed.get(provider, set()) != expected:
            raise ValueError(f'Saved translator DOF export bindings disagree with provider {provider!r}')


def provider_source(text):
    providers = provider_declarations(text)
    if len(providers) != 1:
        raise ValueError('Expected one provider declaration with a Vita provider name')
    return next(iter(providers.items()))


def instruction_patch(raw, address, thumb, enabled):
    before, = struct.unpack_from('<I', raw, address)
    if thumb:
        first, second = before & 0xffff, before >> 16
        call = (first & 0xf800) == 0xf000 and ((second & 0xd000) == 0xd000 or (second & 0xd001) == 0xc000)
        replacement = 0x20002000 if enabled else 0xbf00bf00
    else:
        call = before >> 24 == 0xeb
        replacement = 0xe3a00000 if enabled else 0xe1a00000
    if not call and before != replacement:
        raise ValueError(f'Expected a relocatable {"Thumb" if thumb else "ARM"} call at file offset {address:#x}')
    struct.pack_into('<I', raw, address, replacement)


def append_aliases(raw, table_start, headers, aliases):
    def write_section(index, data):
        alignment = headers[index][8] or 1
        if alignment > len(raw) or alignment & (alignment - 1):
            raise ValueError('Invalid ELF symbol or string table alignment')
        raw.extend(bytes(-len(raw) % alignment))
        struct.pack_into('<II', raw, table_start + index * ELF_SECTION.size + 16, len(raw), len(data))
        raw.extend(data)

    strings = {}
    for index, entries in aliases.items():
        _, _, _, _, offset, size, names_index, _, _, _ = headers[index]
        if names_index not in strings:
            begin, extent = headers[names_index][4:6]
            strings[names_index] = raw[begin:begin + extent]
        names = strings[names_index]
        symbols = raw[offset:offset + size]
        for alias, value, size, section in entries.values():
            symbols.extend(ELF_SYMBOL.pack(len(names), value, size, 0x12, 2, section))
            names.extend(alias.encode('ascii') + b'\0')
        write_section(index, symbols)
    for index, names in strings.items():
        write_section(index, names)


def patch_provider_sites(data, providers, object_key=b''):
    if len(data) < ELF_HEADER.size:
        raise ValueError('Truncated ARM ELF object')
    header = ELF_HEADER.unpack_from(data)
    if (header[0][:7] != b'\x7fELF\x01\x01\x01' or header[1:4] != (1, 40, 1)
            or header[5] or header[10] or header[8] != ELF_HEADER.size or header[11] != ELF_SECTION.size):
        raise ValueError('Expected a little-endian ARM ELF32 relocatable object')
    begin, count = header[6], header[12]
    stop = begin + count * ELF_SECTION.size
    if count < 2 or begin < ELF_HEADER.size or stop > len(data):
        raise ValueError('Invalid ARM ELF section table')
    headers = list(ELF_SECTION.iter_unpack(data[begin:stop]))
    sections = [Section(kind, flags, offset, size, link, info, stride)
                for _, kind, flags, _, offset, size, link, info, _, stride in headers]
    for section in sections[1:]:
        if section.kind != 8 and section.offset + section.size > len(data):
            raise ValueError('Truncated ARM ELF section')
    raw = bytearray(data)
    sites, used, patched_symbols = [], set(), set()
    aliases = defaultdict(dict)

    for section in sections:
        if section.kind not in (4, 9):
            continue
        record = ELF_REL if section.kind == 9 else ELF_RELA
        if section.stride != record.size or section.size % record.size or not (
                0 < section.link < count and 0 < section.info < count):
            raise ValueError('Invalid ARM ELF relocation section')
        table, text = sections[section.link], sections[section.info]
        if (table.kind != 2 or table.stride != ELF_SYMBOL.size or table.size % ELF_SYMBOL.size
                or not 0 < table.link < count or sections[table.link].kind != 3):
            raise ValueError('Invalid ARM ELF symbol table')
        strings = sections[table.link]
        names = data[strings.offset:strings.offset + strings.size]
        symbols = list(ELF_SYMBOL.iter_unpack(data[table.offset:table.offset + table.size]))

        for index, (location, info, *_) in enumerate(record.iter_unpack(
                data[section.offset:section.offset + section.size])):
            if info >> 8 >= len(symbols):
                raise ValueError('Invalid ARM ELF relocation symbol')
            symbol = symbols[info >> 8]
            name_end = names.find(b'\0', symbol[0])
            if name_end < 0:
                raise ValueError('Invalid ARM ELF symbol name')
            name = names[symbol[0]:name_end]
            stub, _, remainder = name.partition(b'__dtrace')
            if stub or not remainder.startswith((b'_', b'enabled_')):
                continue
            enabled = remainder.startswith(b'enabled_')
            stub = b'__dtraceenabled_' if enabled else b'__dtrace_'
            provider_bytes, separator, probe_bytes = name[len(stub):].partition(b'___')
            provider = provider_bytes.decode('ascii')
            if not separator or provider not in providers:
                raise ValueError(f'No provider declaration for probe symbol {name!r}')
            probe = probe_bytes.decode('ascii').replace('__', '-')
            if probe not in providers[provider]:
                raise ValueError(f'No declaration for probe {probe!r}')
            kind = info & 255
            if kind not in CALLS or text.kind != 1 or not text.flags & 4 or location + 4 > text.size:
                raise ValueError(f'{probe}: expected a supported ARM/Thumb call relocation in executable code')
            thumb = CALLS[kind]
            if location % (2 if thumb else 4) or (section.info, location) in used:
                raise ValueError(f'{probe}: duplicate or unaligned probe call')
            owners = [(i, row) for i, row in enumerate(symbols) if row[5] == section.info and row[3] & 15 == 2
                      and (row[1] & ~1) <= location and location + 4 <= (row[1] & ~1) + row[2]]
            if not owners:
                raise ValueError(f'{probe}: expected a matching function around the probe call')
            # The SDK prefers the first global symbol at a call site,
            # falling back to the last matching non-global symbol.
            owner_index, owner = next(((i, row) for i, row in owners if row[3] >> 4 == STB_GLOBAL), owners[-1])
            binding = owner[3] >> 4
            if binding not in (STB_LOCAL, STB_GLOBAL, STB_WEAK) or bool(owner[1] & 1) != thumb:
                raise ValueError(f'{probe}: expected a matching local, global or weak ARM/Thumb function')
            function_end = names.find(b'\0', owner[0])
            if function_end < 0:
                raise ValueError('Invalid ARM ELF function name')
            function = names[owner[0]:function_end].decode('ascii')
            if re.fullmatch(ELF_FUNCTION_NAME, function) is None or len(function) >= 128:
                raise ValueError(f'{probe}: unsupported containing function name {function!r}')
            target = function
            if binding == STB_LOCAL:
                entries = aliases[section.link]
                if owner_index not in entries:
                    key = blake2s(object_key or data, digest_size=12).digest()
                    unique = int.from_bytes(key + struct.pack('<I', owner_index), 'big')
                    entries[owner_index] = (f'$dtrace{unique}.{function}', owner[1], owner[2], owner[5])
                target = entries[owner_index][0]
            instruction_patch(raw, text.offset + location, thumb, enabled)
            offset = (location - (owner[1] & ~1)) | thumb
            sites.append((provider, probe, function, offset, enabled, target))
            used.add((section.info, location))
            relocation = section.offset + index * record.size
            raw[relocation:relocation + record.size] = bytes(record.size)
            # The SDK retires the unresolved probe symbol after erasing its relocation.
            symbol_offset = table.offset + (info >> 8) * ELF_SYMBOL.size
            if symbol[5] != 0:
                raise ValueError(f'{probe}: expected an undefined probe symbol')
            if symbol_offset not in patched_symbols:
                struct.pack_into('<H', raw, symbol_offset + 14, SHN_SUNW_IGNORE)
                normalized = stub + provider_bytes + b'___' + probe.encode('ascii')
                if normalized != name:
                    offsets = [row[0] for row in symbols]
                    if table.link == header[13]:
                        offsets.extend(row[0] for row in headers)
                    if any(symbol[0] < off < name_end for off in offsets):
                        raise ValueError(f'{probe}: probe symbol shares its string with another ELF name')
                    raw[strings.offset + symbol[0]:strings.offset + name_end] = normalized.ljust(len(name), b'\0')
                patched_symbols.add(symbol_offset)
    append_aliases(raw, begin, headers, aliases)
    return bytes(raw), sites


def patch_object(data, provider, probes):
    updated, sites = patch_provider_sites(data, {provider: probes})
    return updated, [site[1:5] for site in sites]


def add_string(strings, value):
    position = len(strings)
    strings.extend(value.encode('ascii') + b'\0')
    return position


def export_translator(dof, strings, source, target, members):
    records = bytearray()
    for member in members:
        result_type = struct.pack('<BBBBI', member.dif_kind, member.ctf_kind, member.type_flags, 0, member.width)
        difo = dof.difo(member.instructions, member.integers, return_type=result_type,
                        strings=member.strings, variables=member.variables)
        records.extend(DOF_XLMEMBER.pack(difo, add_string(strings, member.name), result_type))
    member_section = dof.add(DOF_SECT_XLMEMBERS, 4, DOF_XLMEMBER.size, records)
    source_name = add_string(strings, source)
    target_name = add_string(strings, target)
    attribute = getattr(members, 'attributes', None)
    if attribute is None:
        attribute = translator_attribute_word(members)
    record = DOF_XLATOR.pack(member_section, 0, source_name, 1, target_name, attribute)
    return dof.add(DOF_SECT_XLEXPORT, 4, 0, record)


def provider_translator_exports(dof, strings, probes, translators, exports):
    references = set()
    for arguments in probes.values():
        if isinstance(arguments, MappedArguments):
            references.update(arguments.translator_refs)
    result = []
    for pair, members in translators.items():
        if pair in references:
            if pair not in exports:
                source, target = pair
                exports[pair] = export_translator(dof, strings, source, target, members)
            result.append(exports[pair])
    return result


def provider_sections(provider, probes, instances, strings, first, attributes):
    records, args, offsets, enabled, relocs = (bytearray() for _ in range(5))
    functions = []

    for name, types in reversed(tuple(probes.items())):
        if not instances[name]:
            continue
        explicit_types = isinstance(types, MappedArguments)
        if explicit_types:
            native_types, translated_types, mapping = types.native, types.translated, types.mapping
            native_strings = ('void',) if types.native_void else native_types
            translated_strings = ('void',) if types.translated_void else translated_types
        else:
            native_types = translated_types = types
            native_strings = translated_strings = types
            mapping = range(len(types))
        label = add_string(strings, name)
        native = len(strings)
        for arg in native_strings:
            add_string(strings, arg)
        translated = len(strings)
        for arg in translated_strings:
            add_string(strings, arg)
        argidx = len(args)
        args.extend(mapping)
        for (function, target), (normal, is_enabled) in reversed(tuple(instances[name].items())):
            func = add_string(strings, function)
            relname = func if function == target else add_string(strings, target)
            functions.append((first, len(records), target))
            relocs.extend(DOF_RELOCATION.pack(relname, 1, len(records), 0))
            records.extend(DOF_PROBE.pack(0, func, label, native if native_types or explicit_types else 0,
                                          translated if translated_types or explicit_types else 0, argidx, len(offsets) // 4,
                                          len(native_types), len(translated_types), len(normal),
                                          len(enabled) // 4, len(is_enabled), 0, 0))
            for field, values in ((offsets, normal), (enabled, is_enabled)):
                field.extend(struct.pack(f'<{len(values)}I', *values))

    contents = [(16, 8, DOF_PROBE.size, records), (17, 1, 1, args), (18, 4, 4, offsets)]
    # Vita's provider reader uses section type NONE (zero) for absent enabled offsets.
    enabled_index = 0
    if enabled:
        enabled_index = first + len(contents)
        contents.append((26, 4, 4, enabled))
    definition = struct.pack('<11I', 0, first, first + 1, first + 2, add_string(strings, provider),
                             *(attributes.get(part, PROVIDER_ATTRIBUTE) for part in PROVIDER_COMPONENTS), enabled_index)
    reloc_index = first + len(contents) + 1
    contents.extend([(15, 4, 0, definition), (10, 8, DOF_RELOCATION.size, relocs),
                     (12, 4, 0, struct.pack('<III', 0, reloc_index, first))])
    return contents, functions


def registration_for_providers(providers, sites, *, translators=None, provider_attrs=None):
    if not sites:
        raise ValueError('No relocatable Vita probe sites were found')
    instances = {provider: defaultdict(dict) for provider in providers}
    for provider, name, function, offset, enabled, target in sites:
        offsets = instances[provider][name].setdefault((function, target), ([], []))
        offsets[enabled].append(offset)
    version = 2 if any(row[4] for row in sites) else 1
    strings = bytearray(b'\0')

    dof = Dof()
    dof.add(8, 1, 0, strings)
    contents = dof.sections
    functions, exports = [], {}
    for provider, probes in providers.items():
        if not instances[provider]:
            continue  # Firmware rejects a provider section with no concrete probes.
        references = provider_translator_exports(dof, strings, probes, translators, exports) if translators else []
        first = len(contents)
        attributes = (provider_attrs or {}).get(provider, {})
        sections, targets = provider_sections(provider, probes, instances[provider], strings, first, attributes)
        contents.extend(sections)
        functions.extend(targets)
        if references:
            provider_index = first + next(index for index, section in enumerate(sections) if section[0] == 15)
            dof.add(DOF_SECT_PREXPORT, 4, 4, struct.pack(f'<{len(references) + 1}I', provider_index, *references))
    size = DOF_HEADER.size + len(contents) * DOF_SECTION.size
    payload = bytearray(size)
    headers = []
    section_starts = [0]
    for kind, alignment, stride, section in [*contents[1:], contents[0]]:
        payload.extend(bytes(-len(payload) % alignment))
        section_starts.append(len(payload))
        headers.append(DOF_SECTION.pack(kind, alignment, 1, stride, len(payload), len(section)))
        payload.extend(section)
    ident = b'\x7fDOF' + bytes((1, 1, version, 2, 8, 8))
    DOF_HEADER.pack_into(payload, 0, ident, 0, DOF_HEADER.size, DOF_SECTION.size,
                         len(headers), DOF_HEADER.size, len(payload), len(payload), 0)
    payload[DOF_HEADER.size:size] = b''.join([headers[-1], *headers[:-1]])
    return payload, [(section_starts[index] + offset, function) for index, offset, function in functions]


def registration_dof(provider, probes, sites):
    return registration_for_providers({provider: probes}, [(provider, *site, site[1]) for site in sites])


REGISTRATION = '''.syntax unified
.thumb
.text
.balign 2
.global sceDTraceDofInit
.type sceDTraceDofInit,%function
.thumb_func
sceDTraceDofInit:
    push {r7, lr}
    mov r7, sp
    movw r0, #:lower16:__SUNW_dof
    movt r0, #:upper16:__SUNW_dof
    bl sceDTraceAddHelperDof
    movw r1, #:lower16:dtrace_dof_token
    movt r1, #:upper16:dtrace_dof_token
    str r0, [r1]
    pop {r7, pc}
.size sceDTraceDofInit, .-sceDTraceDofInit
.data
.balign 4
dtrace_dof_token:
    .word 0
.section .init_array,"aw",%init_array
.balign 4
    .word sceDTraceDofInit
'''

DOF_OBJECT = '''.syntax unified
.section .SUNW_dof,"a",%progbits
.balign 8
.global __SUNW_dof
.type __SUNW_dof,%object
__SUNW_dof:
    .incbin "provider.dof"
.size __SUNW_dof, .-__SUNW_dof
'''


def link_objects(source, destination, objects, assembler=None, *, raw_dof=False, lazyload=False,
                 dynamic_translators=False, compiler=None, translator_dof=None,
                 wide_arguments_as_raw_words=False, preprocess=False, cpp_options=()):
    if not raw_dof and not assembler:
        raise ValueError('An ARM assembler is required for the registration ELF')
    if compiler is not None and translator_dof is not None:
        raise ValueError('Choose a detached compiler or a saved translator DOF')
    if preprocess and compiler is None:
        raise ValueError('Vita provider preprocessing requires -C with --compiler')
    if cpp_options and not preprocess:
        raise ValueError('Vita provider preprocessor options require -C')
    saved_rows = None
    if preprocess:
        source_text, compiled = compile_preprocessed_provider(compiler, source, cpp_options)
    else:
        source_text = source.read_text(encoding='utf-8')
        if translator_dof is not None:
            compiled, saved_rows = decode_translator_dof(translator_dof.read_bytes())
        else:
            compiled = compile_translators(compiler, source_text) if compiler is not None else None
    provider_attrs = {}
    providers, translators = parse_provider_file(source_text, compiled=compiled, provider_attrs=provider_attrs,
                                                wide_arguments_as_raw_words=wide_arguments_as_raw_words,
                                                allow_inline_constants=compiler is not None)
    if saved_rows is not None:
        validate_saved_translator_bindings(saved_rows, providers)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f'USDT output directory already exists at {destination}')
    destination = destination.resolve()
    names = [obj.name for obj in objects]
    if len(set(names)) != len(names) or {'probes.o', 'provider.dof', 'registration.s'}.intersection(names):
        raise ValueError('USDT input basenames must be distinct and differ from the generated files')
    with TemporaryDirectory(prefix='.dtrace-link-', dir=destination.parent) as temporary:
        work = Path(temporary)
        sites = []
        containing_functions = set()
        for obj in objects:
            try:
                data, observed = patch_provider_sites(obj.read_bytes(), providers, os.fsencode(obj.resolve()))
            except ValueError as error:
                raise ValueError(f'{obj}: {error}') from error
            current = {row[5] for row in observed}
            if duplicate := current & containing_functions:
                raise ValueError(f'{obj}: duplicate global probe function {min(duplicate)!r}')
            containing_functions.update(current)
            sites.extend(observed)
            (work / obj.name).write_bytes(data)
        dof, relocs = registration_for_providers(providers, sites,
                                                translators=translators if dynamic_translators else None,
                                                provider_attrs=provider_attrs)
        (work / 'provider.dof').write_bytes(dof)
        artifact = 'provider.dof' if raw_dof else 'probes.o'
        if not raw_dof:
            register = '' if lazyload else REGISTRATION
            (work / 'registration.s').write_text(register + DOF_OBJECT + ''.join(
                f'.type {symbol},%function\n.reloc __SUNW_dof+{offset}, R_ARM_ABS32, {symbol}\n'
                for offset, symbol in relocs) + '.section .note.GNU-stack,"",%progbits\n', encoding='ascii')
            subprocess.run([*assembler, '-o', artifact, 'registration.s'], cwd=work, check=True)
        destination.mkdir()
        published = []
        try:
            for name in [*names, artifact]:
                output = destination / name
                os.link(work / name, output)
                published.append(output)
        except BaseException:
            for file in published:
                file.unlink()
            destination.rmdir()
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('-G', action='store_true', help='generate ARM USDT objects')
    parser.add_argument('-s', required=True, type=Path, metavar='PROVIDERS.d')
    parser.add_argument('-x', dest='translator_mode', choices=('late=static', 'late=dynamic'), default='late=static',
                        help='include translator member DIF in dynamic mode')
    parser.add_argument('-C', dest='preprocess', action='store_true',
                        help='process provider includes and macros with --compiler')
    for flag, metavar, help_text in (
            ('-D', 'NAME[=VALUE]', 'define a preprocessor macro'),
            ('-U', 'NAME', 'undefine a preprocessor macro'),
            ('-I', 'DIR', 'add a preprocessor include directory'),
            ('-X', 'MODE', 'set preprocessor conformance mode')):
        parser.add_argument(flag, metavar=metavar, help=help_text, dest='cpp_options', action='append',
                            type=lambda value, option=flag: (option, value))
    parser.add_argument('--wide-arguments-as-raw-words', action='store_true',
                        help='preserve stock 64-bit metadata for raw 32-bit arg0-arg3 inspection. '
                             'AAPCS can shift following arguments to later registers or the stack')
    compiler = parser.add_mutually_exclusive_group()
    compiler.add_argument('--compiler', help='detached dtrace-compile for translators, inline constants and -C')
    compiler.add_argument('--translator-dof', type=Path, metavar='FILE',
                          help='use validated member DIF from a saved unlinked provider compiler DOF')
    output = parser.add_mutually_exclusive_group()
    output.add_argument('--raw-dof', action='store_true',
                        help='write provider.dof with relocations instead of the registration ELF')
    output.add_argument('--lazyload', action='store_true',
                        help='emit an ELF with no registration initializer')
    tools = parser.add_mutually_exclusive_group()
    tools.add_argument('--assembler', help='GNU arm-vita-eabi-as executable')
    tools.add_argument('--clang', help='Clang with ARM ELF assembly support')
    parser.add_argument('output', type=Path, help='new directory for the patched objects and probes.o')
    parser.add_argument('objects', nargs='+', type=Path, metavar='OBJECT')
    args = parser.parse_args()
    dynamic_translators = args.translator_mode == 'late=dynamic'
    cpp_options = tuple(value for pair in args.cpp_options or () for value in pair)
    if args.raw_dof:
        link_objects(args.s, args.output, args.objects, raw_dof=True,
                     dynamic_translators=dynamic_translators, compiler=args.compiler,
                     translator_dof=args.translator_dof, preprocess=args.preprocess, cpp_options=cpp_options,
                     wide_arguments_as_raw_words=args.wide_arguments_as_raw_words)
        return
    vita = Path(os.environ.get('VITASDK', '/usr/local/vitasdk')) / 'bin' / 'arm-vita-eabi-as'
    command = args.clang or args.assembler or (str(vita) if vita.is_file() else 'arm-vita-eabi-as')
    executable = shutil.which(command)
    if executable is None:
        parser.error('Supply the VitaSDK assembler with --assembler or an ARM-capable --clang')
    command_line = [str(Path(executable).resolve())]
    if args.clang:
        command_line.extend(('--target=armv7a-none-eabi', '-c', '-x', 'assembler'))
    else:
        command_line.append('-march=armv7-a')
    link_objects(args.s, args.output, args.objects, command_line, lazyload=args.lazyload,
                 dynamic_translators=dynamic_translators, compiler=args.compiler,
                 translator_dof=args.translator_dof, preprocess=args.preprocess, cpp_options=cpp_options,
                 wide_arguments_as_raw_words=args.wide_arguments_as_raw_words)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f'dtrace_link: {error}')
