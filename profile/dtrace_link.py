#!/usr/bin/env python3
"""Build registration and patched ARM ELF objects for a Vita DTrace provider."""
import argparse
from collections import defaultdict
from dataclasses import dataclass
from hashlib import blake2s
import os
from pathlib import Path
import re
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
    CTF_K_INTEGER, DIF_OP_ADD, DIF_OP_MOV, DIF_OP_RET, DIF_OP_SETX, DIF_TYPE_CTF,
    DOF_SECT_DIF, DOF_SECT_INTTAB, DOF_SECT_STRTAB, DOF_SECT_VARTAB, DOF_VARIABLE, Dof, dif, dif_var,
)


ELF_HEADER = struct.Struct('<16sHHIIIIIHHHHHH')
ELF_SECTION = struct.Struct('<10I')
ELF_SYMBOL = struct.Struct('<IIIBBH')
ELF_REL = struct.Struct('<II')
ELF_RELA = struct.Struct('<IIi')
DOF_HEADER = struct.Struct('<16sIIIIQQQQ')
DOF_SECTION = struct.Struct('<IIIIQQ')
DOF_RELOCATION = struct.Struct('<IIQQ')
CTF_K_ENUM = 8
DIF_VAR_OTHER_UBASE, DIF_VARIABLE_MAX = 0x0500, 0xffff
DIFV_SCOPE_LOCAL, DIFV_KIND_SCALAR = 2, 1
DIFV_F_REF, DIFV_F_MOD = 0x1, 0x2
TRANSLATOR_ATTRIBUTE = 0x06060500  # Stable/Stable/Common.
SIGNED_DIF_DIVISION = frozenset({'sdiv', 'srem'})
DIF_DIVISION = SIGNED_DIF_DIVISION | {'udiv', 'urem'}
INTEGER_DIF_WRITES = frozenset({'or', 'xor', 'and', 'sll', 'srl', 'sra', 'add', 'sub', 'mul',
                                'not', 'mov', 'setx', 'ldls'}) | DIF_DIVISION
DIF_BRANCHES = frozenset({'ba', 'be', 'bne', 'bg', 'bgu', 'bge', 'bgeu', 'bl', 'blu', 'ble', 'bleu'})
TRANSLATOR_DIF = INTEGER_DIF_WRITES | DIF_BRANCHES | {'cmp', 'tst', 'ret', 'stls'}
DIF_RESERVED_BITS = {'not': 0xff00, 'mov': 0xff00, 'cmp': 0xff, 'tst': 0xffff, 'ret': 0xffff00}
IDENTIFIER = r'[A-Za-z_][A-Za-z_0-9]*'
# The provider metadata describes arg0 through arg9. Firmware reads R0–R3.
MAX_DECLARED_ARGUMENTS = 10
# CTF integer layouts in the Vita ILP32 model. Pointers remain valid native
# arguments and have no integer layout for translator members.
ARGUMENT_TYPES = {
    name: (CTF_K_INTEGER, width)
    for width, names in (
        (1, ('unsigned char', 'uint8_t')),
        (2, ('short', 'unsigned short', 'int16_t')),
        (4, ('int', 'unsigned int', 'long', 'unsigned long', 'int32_t', 'uint32_t', 'uintptr_t')),
    )
    for name in names
}
ARGUMENT_TYPES.update({'char *': None, 'void *': None})
# SDK dt_decl_type uses the CTF integer names and passes an unqualified
# char or void base to the pointer resolver for these declarations.
SDK_ARGUMENT_NAMES = {
    'short int': 'short',
    'unsigned short int': 'unsigned short',
    'const char *': 'char *',
    'char const *': 'char *',
    'const void *': 'void *',
    'void const *': 'void *',
}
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


@dataclass(frozen=True)
class TranslatorMember:
    name: str
    ctf_kind: int
    width: int
    instructions: tuple[int, ...]
    integers: tuple[int, ...]
    strings: bytes = b'\0'
    variables: bytes = b''


def argument_type_name(text):
    name = re.sub(r'\s*\*', ' *', ' '.join(text.split()))
    return SDK_ARGUMENT_NAMES.get(name, name)


def declare_enum(tag, body, argument_types, enumerators):
    name = f'enum {tag}'
    if tag in D_KEYWORDS or name in argument_types or len(name) >= TYPE_NAME_BYTES:
        raise ValueError(f'Duplicate or invalid Vita enum {tag!r}')
    member = re.compile(rf'\s*({IDENTIFIER})(?:\s*=\s*([+-]?(?:0|[1-9][0-9]{{0,9}})))?\s*')
    value = -1
    for declaration in body.split(','):
        match = member.fullmatch(declaration)
        if match is None:
            raise ValueError(f'{name}: expected a name with an optional signed decimal value')
        identifier, literal = match.groups()
        if (identifier in D_KEYWORDS or identifier in SDK_TYPE_IDENTIFIERS
                or identifier in argument_types or identifier in enumerators):
            raise ValueError(f'{name}: duplicate or invalid enumerator {identifier!r}')
        value = value + 1 if literal is None else int(literal)
        if not -(1 << 31) <= value < 1 << 31:
            raise ValueError(f'{name}: enumerator {identifier!r} exceeds signed 32-bit range')
        enumerators.add(identifier)
    argument_types[name] = (CTF_K_ENUM, 4)


def type_and_name(declaration, argument_types):
    type_name = argument_type_name(declaration)
    if type_name not in argument_types:
        match = re.fullmatch(rf'(.+?)(?<!\w)({IDENTIFIER})', declaration.strip(), re.S)
        if match is not None:
            base, name = match.groups()
            return argument_type_name(base), name
    return type_name, None


def probe_arguments(text, argument_types, probe):
    declarations = text.split(',') if text.strip() else ()
    unsupported = f'{probe}: expected up to {MAX_DECLARED_ARGUMENTS} supported 32-bit arguments'
    if len(declarations) > MAX_DECLARED_ARGUMENTS:
        raise ValueError(unsupported)
    types = []
    names = {}
    for declaration in declarations:
        type_name, name = type_and_name(declaration, argument_types)
        if type_name not in argument_types:
            raise ValueError(unsupported)
        if name is not None:
            if name in D_KEYWORDS or name in SDK_TYPE_IDENTIFIERS or name in argument_types or name in names:
                raise ValueError(f'{probe}: duplicate or invalid argument name {name!r}')
            names[name] = len(types)
        types.append(type_name)
    return tuple(types), names


def declare_structure(tag, body, argument_types, structures):
    name = f'struct {tag}'
    if tag in D_KEYWORDS or name in structures or len(name) >= TYPE_NAME_BYTES:
        raise ValueError(f'Duplicate or invalid Vita structure {tag!r}')
    if not body.rstrip().endswith(';'):
        raise ValueError(f'{name}: expected semicolon-terminated integer members')
    fields = {}
    reserved = D_KEYWORDS | SDK_TYPE_IDENTIFIERS | argument_types.keys()
    for declaration in body.rstrip()[:-1].split(';'):
        ctype, field = type_and_name(declaration, argument_types)
        layout = argument_types.get(ctype)
        if layout is None or field is None:
            raise ValueError(f'{name}: expected a named single-word integer member')
        if field in reserved or field in fields:
            raise ValueError(f'{name}: duplicate or invalid member {field!r}')
        fields[field] = layout
    structures[name] = fields


def declare_translator(tag, parameter, body, argument_types, structures, translators, compiled):
    target = f'struct {tag}'
    if target not in structures:
        raise ValueError(f'[D_XLATE_SOU] incomplete struct/union/enum {target}')
    source, input_name = type_and_name(parameter, argument_types)
    reserved = D_KEYWORDS | SDK_TYPE_IDENTIFIERS | argument_types.keys()
    if argument_types.get(source) is None or input_name is None or input_name in reserved:
        raise ValueError(f'{target}: translator requires one named single-word integer input')
    pair = (source, target)
    if pair in translators:
        raise ValueError(f'[D_XLATE_REDECL] translator from {source} to {target} has already been declared')
    if compiled is not None:
        members = compiled.get(pair)
        for member in members or ():
            if structures[target].get(member.name) != (member.ctf_kind, member.width):
                raise ValueError(f'{target}: compiler member {member.name!r} disagrees with the declared type')
        translators[pair] = members
        return
    if not body.rstrip().endswith(';'):
        raise ValueError(f'{target}: expected semicolon-terminated translator member assignments')
    assignment = re.compile(
        rf'\s*({IDENTIFIER})\s*=\s*({IDENTIFIER})(?:\s*\+\s*(0|[1-9][0-9]{{0,9}})([uU]?))?\s*')
    members = {}
    for expression in body.rstrip()[:-1].split(';'):
        match = assignment.fullmatch(expression)
        if match is None or match[2] != input_name:
            raise ValueError(f'{target}: expected the translator input name or input plus a decimal integer')
        member, _, literal, unsigned = match.groups()
        if member not in structures[target]:
            raise ValueError(f'[D_XLATE_MEMB] translator member {member} is not a member of {target}')
        if member in members:
            raise ValueError(f'{target}: duplicate translator member {member!r}')
        value = None if literal is None else int(literal)
        if value is not None and value >= 1 << (32 if unsigned else 31):
            raise ValueError(f'{target}: translator member {member!r} exceeds 32-bit literal range')
        ctf_kind, width = structures[target][member]
        # The stock generator reserves R1 for the input and copies it to R2.
        code = [dif(DIF_OP_MOV, r1=1, rd=2)]
        integers = ()
        if value is not None:
            integers = (value,)
            code.extend((dif_var(DIF_OP_SETX, 0, 3), dif(DIF_OP_ADD, 2, 3, 2)))
        code.append(dif(DIF_OP_RET, rd=2))
        members[member] = TranslatorMember(member, ctf_kind, width, tuple(code), integers)
    translators[pair] = tuple(members.values())


def parse_provider_file(text, *, compiled=None):
    text = re.sub(r'/\*.*?\*/|//[^\n]*', ' ', text, flags=re.S).strip()
    pattern = re.compile(rf'\s*provider\s+({IDENTIFIER})\s*\{{([^{{}}]*)\}}\s*;', re.S)
    typedef = re.compile(rf'\s*typedef\s+([^;{{}}]+?)\s+({IDENTIFIER})\s*;')
    enum = re.compile(rf'\s*enum\s+({IDENTIFIER})\s*\{{([^{{}}]*)\}}\s*;')
    structure = re.compile(rf'\s*struct\s+({IDENTIFIER})\s*\{{([^{{}}]*)\}}\s*;')
    translator = re.compile(rf'\s*translator\s+struct\s+({IDENTIFIER})\s*<([^<>]+)>\s*\{{([^{{}}]*)\}}\s*;')
    prototype = re.compile(rf'\s*probe\s+({IDENTIFIER})\s*\(([^()]*)\)\s*(?::\s*\(([^()]*)\)\s*)?')
    argument_types = ARGUMENT_TYPES.copy()
    enumerators = set()
    structures = {}
    translators = {}
    providers = {}
    offset = 0
    while offset < len(text):
        if match := typedef.match(text, offset):
            base, name = match.groups()
            base = argument_type_name(base)
            if argument_types.get(base) is None:
                raise ValueError(f'{name}: typedef base must be a supported single-word integer type')
            if (name in D_KEYWORDS or name in SDK_TYPE_IDENTIFIERS or name in argument_types
                    or name in enumerators or len(name) >= TYPE_NAME_BYTES):
                raise ValueError(f'Duplicate or invalid Vita typedef {name!r}')
            argument_types[name] = argument_types[base]
            offset = match.end()
            continue
        if match := enum.match(text, offset):
            tag, members = match.groups()
            declare_enum(tag, members, argument_types, enumerators)
            offset = match.end()
            continue
        if match := structure.match(text, offset):
            tag, members = match.groups()
            declare_structure(tag, members, argument_types, structures)
            offset = match.end()
            continue
        if match := translator.match(text, offset):
            tag, parameter, members = match.groups()
            declare_translator(tag, parameter, members, argument_types, structures, translators, compiled)
            offset = match.end()
            continue
        match = pattern.match(text, offset)
        if match is None:
            raise ValueError('Expected a Vita provider declaration')
        provider, body = match.groups()
        if provider in providers or len(provider) >= 64 or '___' in provider:
            raise ValueError(f'Duplicate or invalid Vita provider name {provider!r}')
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
            args, native_names = probe_arguments(probe[2], argument_types, name)
            if probe[3] is None:
                probes[name] = args
                continue
            translated, translated_names = probe_arguments(probe[3], argument_types.keys() | structures.keys(), name)
            if not translated or len(translated_names) != len(translated):
                raise ValueError(f'{name}: translated arguments must name their native parameters')
            try:
                mapping = tuple(native_names[arg] for arg in translated_names)
            except KeyError as error:
                raise ValueError(f'{name}: translated argument {error.args[0]!r} needs a native parameter') from None
            for position, (output_type, index) in enumerate(zip(translated, mapping), 1):
                source_type = args[index]
                pair = source_type, output_type
                if output_type == source_type or translators.get(pair):
                    continue
                if pair in translators:
                    raise ValueError(f'Compiler omitted the translator export from {source_type} to {output_type}')
                if output_type in structures:
                    raise ValueError(f'[D_PROV_PRXLATOR] translator for {provider}:::{name} output '
                                     f'argument #{position} from {source_type} to {output_type} is not defined')
                raise ValueError(f'{name}: translated arguments must retain their native parameter types')
            probes[name] = MappedArguments(args, translated, mapping)
        if not probes or not body.rstrip().endswith(';'):
            raise ValueError('Expected at least one semicolon-terminated probe declaration')
        providers[provider] = probes
        offset = match.end()
    if not providers:
        raise ValueError('Expected a Vita provider declaration')
    return providers, translators


def provider_declarations(text):
    return parse_provider_file(text)[0]


def verify_member_dataflow(name, instructions, variables):
    """Prove local initialization and safe literal divisors on every reaching path."""
    if not variables and not any(insn['mnemonic'] in DIF_DIVISION for insn in instructions):
        return
    slots = {identifier: 1 << index for index, identifier in enumerate(variables)}
    incoming = [None] * len(instructions)
    # Positive and signed divisor facts for registers, initialized locals,
    # then the same two facts for those locals.
    incoming[0] = (0, 0, 0, 0, 0)

    def merge(target, state):
        previous = incoming[target]
        # A fact is proved only when it holds on all predecessors.
        incoming[target] = state if previous is None else tuple(a & b for a, b in zip(previous, state))

    for pc, insn in enumerate(instructions):
        state = incoming[pc]
        operation, operands = insn['mnemonic'], insn['operands']
        if state is None or operation == 'ret':
            continue
        positive_regs, signed_regs, initialized, positive_locals, signed_locals = state
        if operation in DIF_DIVISION:
            divisor = 1 << operands[1]['register']
            if operation in SIGNED_DIF_DIVISION:
                if not signed_regs & divisor:
                    raise ValueError(f'Translator member {name!r} needs a nonzero signed literal DIF divisor '
                                     f'other than -1 at {pc}')
            elif not positive_regs & divisor:
                raise ValueError(f'Translator member {name!r} needs a positive literal DIF divisor at {pc}')
        if operation == 'stls':
            slot = slots[operands[1]['variable']]
            source = 1 << operands[0]['register']
            initialized |= slot
            positive_locals &= ~slot
            signed_locals &= ~slot
            if positive_regs & source:
                positive_locals |= slot
            if signed_regs & source:
                signed_locals |= slot
        if operation in INTEGER_DIF_WRITES:
            destination = 1 << operands[-1]['register']
            positive, signed_safe = False, False
            if operation == 'setx':
                literal = operands[0]['value']
                positive = 0 < literal < (1 << 63)
                # Signed division and remainder can overflow for INT64_MIN / -1.
                signed_safe = 0 < literal < (1 << 64) - 1
            elif operation == 'mov':
                source = 1 << operands[0]['register']
                positive = bool(positive_regs & source)
                signed_safe = bool(signed_regs & source)
            elif operation == 'ldls':
                identifier = operands[0]['variable']
                slot = slots[identifier]
                if not (initialized & slot):
                    raise ValueError(f'Translator member {name!r} reads uninitialized DIF local {identifier} at {pc}')
                positive = bool(positive_locals & slot)
                signed_safe = bool(signed_locals & slot)
            positive_regs &= ~destination
            signed_regs &= ~destination
            if positive:
                positive_regs |= destination
            if signed_safe:
                signed_regs |= destination
        state = (positive_regs, signed_regs, initialized, positive_locals, signed_locals)
        if operation in DIF_BRANCHES:
            merge(operands[0]['target'], state)
            if operation == 'ba':
                continue
        merge(pc + 1, state)


def is_word_integer_type(ctf):
    return (ctf['kind'] == DIF_TYPE_CTF and ctf['ctf_kind'] in (CTF_K_INTEGER, CTF_K_ENUM)
            and ctf['flags'] == 0 and ctf['size'] in (1, 2, 4))


def translator_local_variables(name, difo):
    variables = {}
    for var in difo['variables']:
        identifier, ctf = var['id'], var['type']
        if (not DIF_VAR_OTHER_UBASE <= identifier <= DIF_VARIABLE_MAX
                or var['scope'] != DIFV_SCOPE_LOCAL or var['variable_kind'] != DIFV_KIND_SCALAR
                or not is_word_integer_type(ctf)
                or var['flags'] & ~(DIFV_F_REF | DIFV_F_MOD) or not var['name']):
            raise ValueError(f'Translator member {name!r} needs a declared by-value integer DIF local')
        if identifier in variables:
            raise ValueError(f'Translator member {name!r} declares duplicate DIF local {identifier}')
        variables[identifier] = var
    return variables


def compiled_translator_member(program, member, difo, relocated):
    name = member['name']
    member_type = member['type']
    if member_type != difo['return_type'] or not is_word_integer_type(member_type):
        raise ValueError(f'Translator member {name!r} needs a single-word integer DIF result')
    links = difo['links']
    sections = [program.sections[index] for index in links]
    vartab = sections.pop() if sections and sections[-1].kind == DOF_SECT_VARTAB else None
    kinds = [section.kind for section in sections]
    if kinds not in ([DOF_SECT_DIF, DOF_SECT_STRTAB], [DOF_SECT_DIF, DOF_SECT_INTTAB, DOF_SECT_STRTAB]):
        raise ValueError(f'Translator member {name!r} uses unsupported DIF tables')
    variables = translator_local_variables(name, difo)
    if vartab is not None and (vartab.entry != DOF_VARIABLE.size or vartab.alignment != 4 or not variables):
        raise ValueError(f'Translator member {name!r} uses an invalid DIF local table')
    strings = bytes(program.body(sections[-1]))
    if (difo['section'] in relocated or relocated.intersection(links)
            or (not variables and strings != b'\0')):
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
        if operation in INTEGER_DIF_WRITES and (word & 0xff) == 0:
            raise ValueError(f'Translator member {name!r} writes the zero DIF register at {pc}')
        if any(operand.get('register', 0) >= 8 for operand in insn['operands']):
            raise ValueError(f'Translator member {name!r} uses an invalid DIF register')
        if operation == 'setx' and 'value' not in insn['operands'][0]:
            raise ValueError(f'Translator member {name!r} references a missing DIF constant')
        if operation in ('ldls', 'stls'):
            read = operation == 'ldls'
            identifier = insn['operands'][0 if read else 1]['variable']
            if identifier not in variables:
                raise ValueError(f'Translator member {name!r} uses undeclared DIF local {identifier}')
            if not (variables[identifier]['flags'] & (DIFV_F_REF if read else DIFV_F_MOD)):
                raise ValueError(f'Translator member {name!r} has incompatible DIF local access flags')
    verify_member_dataflow(name, instructions, variables)
    integers = tuple(value for value, in program.entries(sections[1], INTEGER)) if len(sections) == 3 else ()
    return TranslatorMember(name, member_type['ctf_kind'], member_type['size'],
                            tuple(insn['word'] for insn in instructions), integers,
                            strings, bytes(program.body(vartab)) if vartab is not None else b'')


def compile_translators(compiler, source_text):
    with TemporaryDirectory(prefix='dtrace-compiler-') as temporary:
        source = Path(temporary) / 'providers.d'
        output = source.with_suffix('.dof')
        source.write_text(source_text, encoding='utf-8')
        subprocess.run([str(compiler), '-32', '-G', '-x', 'errtags', '-x', 'late=dynamic',
                        '-x', 'linktype=dof', '-s', str(source), '-o', str(output)], check=True)
        program = Program(output.read_bytes())
    if (program.header['model'] != 'ILP32' or program.header['dif_version'] != 2
            or program.header['integer_registers'] != 8 or program.header['tuple_registers'] != 8):
        raise ValueError('Expected a Vita-compatible ILP32 compiler DOF')
    rows = list(program.rows())
    difos = {row['section']: row for row in rows if row['kind'] == 'difo'}
    relocated = {row['target_section'] for row in rows if row['kind'] == 'relocations' and row['records']}
    referenced = {index for row in rows if row['kind'] == 'provider-exports' for index in row['translators']}
    translators = {}
    local_widths = {}
    for row in rows:
        if row['kind'] != 'translator-export' or row['section'] not in referenced:
            continue
        if len(row['native_types']) != 1 or row['attributes'] != dict(name=6, data=6, dependency=5):
            raise ValueError('Expected a local scalar translator with default stability attributes')
        pair = (row['native_types'][0], row['translated_type'])
        if pair in translators or not row['members']:
            raise ValueError(f'Duplicate or empty compiler translator from {pair[0]} to {pair[1]}')
        members = []
        for member in row['members']:
            difo = difos[member['difo']]
            members.append(compiled_translator_member(program, member, difo, relocated))
            for var in difo['variables']:
                identifier, width = var['id'], var['type']['size']
                if local_widths.setdefault(identifier, width) != width:
                    raise ValueError(f'DIF local {identifier} changes width between translator members')
        translators[pair] = tuple(members)
    return translators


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
            if len(owners) != 1:
                raise ValueError(f'{probe}: expected one matching function around the probe call')
            owner_index, owner = owners[0]
            binding = owner[3] >> 4
            if binding not in (STB_LOCAL, STB_GLOBAL, STB_WEAK) or bool(owner[1] & 1) != thumb:
                raise ValueError(f'{probe}: expected a matching local, global or weak ARM/Thumb function')
            function_end = names.find(b'\0', owner[0])
            if function_end < 0:
                raise ValueError('Invalid ARM ELF function name')
            function = names[owner[0]:function_end].decode('ascii')
            if re.fullmatch(IDENTIFIER, function) is None or len(function) >= 128:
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
        result_type = struct.pack('<BBBBI', DIF_TYPE_CTF, member.ctf_kind, 0, 0, member.width)
        difo = dof.difo(member.instructions, member.integers, return_type=result_type,
                        strings=member.strings, variables=member.variables)
        records.extend(DOF_XLMEMBER.pack(difo, add_string(strings, member.name), result_type))
    member_section = dof.add(DOF_SECT_XLMEMBERS, 4, DOF_XLMEMBER.size, records)
    source_name = add_string(strings, source)
    target_name = add_string(strings, target)
    # The translator input and integer constants have the stock default
    # Stable/Stable/Common attributes for this expression subset.
    record = DOF_XLATOR.pack(member_section, 0, source_name, 1, target_name, TRANSLATOR_ATTRIBUTE)
    return dof.add(DOF_SECT_XLEXPORT, 4, 0, record)


def provider_translator_exports(dof, strings, probes, translators, exports):
    references = set()
    for arguments in probes.values():
        if isinstance(arguments, MappedArguments):
            references.update((arguments.native[slot], target)
                              for slot, target in zip(arguments.mapping, arguments.translated))
    result = []
    for pair, members in translators.items():
        if pair in references:
            if pair not in exports:
                source, target = pair
                exports[pair] = export_translator(dof, strings, source, target, members)
            result.append(exports[pair])
    return result


def provider_sections(provider, probes, instances, strings, first):
    records, args, offsets, enabled, relocs = (bytearray() for _ in range(5))
    functions = []

    for name, types in reversed(tuple(probes.items())):
        if not instances[name]:
            continue
        if isinstance(types, MappedArguments):
            native_types, translated_types, mapping = types.native, types.translated, types.mapping
        else:
            native_types = translated_types = types
            mapping = range(len(types))
        label = add_string(strings, name)
        native = len(strings)
        for arg in native_types:
            add_string(strings, arg)
        translated = len(strings)
        for arg in translated_types:
            add_string(strings, arg)
        argidx = len(args)
        args.extend(mapping)
        for (function, target), (normal, is_enabled) in reversed(tuple(instances[name].items())):
            func = add_string(strings, function)
            relname = func if function == target else add_string(strings, target)
            functions.append((first, len(records), target))
            relocs.extend(DOF_RELOCATION.pack(relname, 1, len(records), 0))
            records.extend(DOF_PROBE.pack(0, func, label, native if native_types else 0,
                                          translated if translated_types else 0, argidx, len(offsets) // 4,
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
                             *([0x01010000] * 5), enabled_index)
    reloc_index = first + len(contents) + 1
    contents.extend([(15, 4, 0, definition), (10, 8, DOF_RELOCATION.size, relocs),
                     (12, 4, 0, struct.pack('<III', 0, reloc_index, first))])
    return contents, functions


def registration_for_providers(providers, sites, *, translators=None):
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
        sections, targets = provider_sections(provider, probes, instances[provider], strings, first)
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
                 dynamic_translators=False, compiler=None):
    if not raw_dof and not assembler:
        raise ValueError('An ARM assembler is required for the registration ELF')
    source_text = source.read_text(encoding='utf-8')
    compiled = compile_translators(compiler, source_text) if compiler is not None else None
    providers, translators = parse_provider_file(source_text, compiled=compiled)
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
                                                translators=translators if dynamic_translators else None)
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
    parser.add_argument('--compiler', help='detached dtrace-compile for integer arithmetic translator members')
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
    if args.raw_dof:
        link_objects(args.s, args.output, args.objects, raw_dof=True,
                     dynamic_translators=dynamic_translators, compiler=args.compiler)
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
                 dynamic_translators=dynamic_translators, compiler=args.compiler)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f'dtrace_link: {error}')
