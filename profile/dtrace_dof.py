"""Read the clause, DIF and relocation records in a saved DTrace program."""
import struct
from typing import NamedTuple

from vita_prof import (
    DOF_HEADER, DOF_SECTION, DOF_SECF_LOAD, DOF_SECIDX_NONE, DOF_SECT_ACTDESC,
    DOF_SECT_DIF, DOF_SECT_DIFOHDR, DOF_SECT_ECBDESC, DOF_SECT_INTTAB,
    DOF_SECT_OPTDESC, DOF_SECT_PROBEDESC, DOF_SECT_STRTAB, DOF_SECT_URELHDR,
    DOF_SECT_VARTAB, DOF_VARIABLE as VARIABLE,
)


TYPE = struct.Struct('<BBBBI')
PROBE = struct.Struct('<6I')
ACTION = struct.Struct('<4I2Q')
CLAUSE = struct.Struct('<4IQ')
OPTION = struct.Struct('<IIq')
RELOCATION_HEADER = struct.Struct('<3I')
RELOCATION = struct.Struct('<IIQQ')
PROVIDER_V1 = struct.Struct('<10I')
PROVIDER_V2 = struct.Struct('<11I')
USDT_PROBE_V1 = struct.Struct('<Q6IBBH')
USDT_PROBE = struct.Struct('<Q6IBBHIHHI')
DOF_XLMEMBER = struct.Struct('<II8s')
DOF_XLATOR = struct.Struct('<6I')
BYTE = struct.Struct('<B')
WORD = struct.Struct('<I')
INTEGER = struct.Struct('<Q')
DOF_SECT_RELTAB, DOF_SECT_KRELHDR = 10, 13
DOF_SECT_PROVIDER, DOF_SECT_PROBES, DOF_SECT_PRARGS, DOF_SECT_PROFFS = 15, 16, 17, 18
DOF_SECT_XLMEMBERS, DOF_SECT_XLEXPORT, DOF_SECT_PREXPORT = 22, 24, 25
DOF_SECT_PRENOFFS = 26


def attribute_fields(raw):
    return dict(name=raw >> 24, data=(raw >> 16) & 255, dependency=(raw >> 8) & 255)

OPTION_NAMES = (
    'bufsize', 'bufpolicy', 'dynvarsize', 'aggsize', 'specsize', 'nspec', 'strsize',
    'cleanrate', 'cpu', 'bufresize', 'grabanon', 'flowindent', 'quiet', 'stackframes',
    'ustackframes', 'aggrate', 'switchrate', 'statusrate', 'destructive', 'stackindent',
    'rawbytes', 'jstackframes', 'jstackstrsize', 'aggsortkey', 'aggsortrev', 'aggsortpos',
    'aggsortkeypos',
)
OPTION_TOKENS = {
    'bufpolicy': {0: 'ring', 1: 'fill', 2: 'switch', 3: 'fill_hw'},
    'bufresize': {0: 'auto', 1: 'manual'},
}

MNEMONICS = (
    'illegal or xor and sll srl sub add mul sdiv udiv srem urem not mov cmp tst '
    'ba be bne bg bgu bge bgeu bl blu ble bleu ldsb ldsh ldsw ldub lduh lduw ldx '
    'ret nop setx sets scmp ldga ldgs stgs ldta ldts stts sra call pushtr pushtv popts flushts '
    'ldgaa ldtaa stgaa sttaa ldls stls allocs copys stb sth stw stx '
    'uldsb uldsh uldsw uldub ulduh ulduw uldx rldsb rldsh rldsw rldub rlduh rlduw rldx '
    'xlate xlarg'
).split()


class Section(NamedTuple):
    kind: int
    alignment: int
    flags: int
    entry: int
    offset: int
    size: int


def dif_type(fields):
    kind, ctf_kind, flags, _, size = fields
    return dict(kind=kind, ctf_kind=ctf_kind, flags=flags, size=size)


def dof_string(table, offset):
    end = table.find(b'\0', offset)
    if end < 0:
        raise ValueError(f'Invalid DTrace DOF string offset {offset}')
    return table[offset:end].decode('utf-8', 'replace'), end + 1


def type_strings(table, offset, count):
    names = []
    for _ in range(count):
        name, offset = dof_string(table, offset)
        names.append(name)
    return names


def table_slice(values, first, count, label):
    if first + count > len(values):
        raise ValueError(f'Invalid DTrace {label} table span')
    return values[first:first + count]


def dif_instruction(offset, word, integers, string, variables):
    opcode = word >> 24
    name = MNEMONICS[opcode] if opcode < len(MNEMONICS) else 'unknown'
    first, second, dest = (word >> 16) & 255, (word >> 8) & 255, word & 255
    operand = (word >> 8) & 0xffff
    source, middle, result = dict(register=first), dict(register=second), dict(register=dest)
    if opcode in range(1, 13) or name in ('sra', 'copys'):
        args = [source, middle, result]
    elif name in ('not', 'mov', 'allocs'):
        args = [source, result]
    elif name in ('cmp', 'scmp'):
        args = [source, middle]
    elif name == 'tst':
        args = [source]
    elif 17 <= opcode <= 27:
        args = [dict(target=word & 0xffffff)]
    elif name.startswith(('lds', 'ldu', 'ldx', 'rld', 'uld')):
        args = [dict(indirect=first), result]
    elif name in ('stb', 'sth', 'stw', 'stx'):
        args = [source, dict(indirect=dest)]
    elif name == 'ret':
        args = [result]
    elif name == 'setx':
        item = dict(integer_index=operand)
        if operand < len(integers):
            item['value'] = integers[operand]
        args = [item, result]
    elif name == 'sets':
        args = [dict(string_offset=operand, value=string(operand)), result]
    elif name == 'call':
        args = [dict(subroutine=operand), result]
    elif name in ('pushtr', 'pushtv'):
        args = [dict(type=first), middle, result]
    elif name in ('xlate', 'xlarg'):
        args = [dict(translator_member=operand), result]
    elif name.startswith(('ld', 'st')) and name[2] in 'gtl':
        scope = 'gtl'.index(name[2])
        variable = first if name in ('ldga', 'ldta') else operand
        item = dict(variable=variable, scope=scope)
        if (scope, variable) in variables:
            item['name'] = variables[scope, variable]
        if name.startswith('st'):
            args = [result, item]
        else:
            args = [item, middle, result] if name in ('ldga', 'ldta') else [item, result]
    else:
        args = []
    return dict(offset=offset, word=word, opcode=opcode, mnemonic=name, operands=args)


class Program:
    def __init__(self, data):
        self.data = memoryview(data)
        if len(data) < DOF_HEADER.size:
            raise ValueError('Truncated DTrace DOF')
        ident, flags, head, extent, count, start, loaded, total, _ = DOF_HEADER.unpack_from(data)
        end = start + count * extent
        if (ident[:4] != b'\x7fDOF' or ident[4] not in (1, 2) or ident[5] != 1
                or ident[6] not in (1, 2) or flags or head != DOF_HEADER.size
                or extent != DOF_SECTION.size or total != len(data) or not head <= start <= end <= loaded <= total):
            raise ValueError('Expected little-endian ILP32 or LP64 DOF version 1 or 2')
        self.sections = []
        self.string_tables = {}
        for values in DOF_SECTION.iter_unpack(self.data[start:end]):
            section = Section(*values)
            maximum = loaded if section.flags & DOF_SECF_LOAD else total
            alignment = section.alignment
            if (not alignment or alignment & (alignment - 1) or section.offset % alignment
                    or section.offset + section.size > maximum or section.size and section.offset < end):
                raise ValueError('Invalid DTrace DOF section extent')
            self.sections.append(section)
        self.header = dict(kind='program', model='ILP32' if ident[4] == 1 else 'LP64', dof_version=ident[6],
                           dif_version=ident[7], integer_registers=ident[8], tuple_registers=ident[9])

    def section(self, index, kind):
        if not 0 <= index < len(self.sections) or self.sections[index].kind != kind:
            raise ValueError(f'Invalid DTrace DOF section reference {index} for type {kind}')
        return self.sections[index]

    def body(self, section):
        return self.data[section.offset:section.offset + section.size]

    def entries(self, section, layout):
        if section.entry < layout.size or section.size % section.entry:
            raise ValueError('Invalid DTrace DOF table extent')
        return (layout.unpack_from(self.data, offset)
                for offset in range(section.offset, section.offset + section.size, section.entry))

    def string_table(self, index):
        if index not in self.string_tables:
            self.string_tables[index] = bytes(self.body(self.section(index, DOF_SECT_STRTAB)))
        return self.string_tables[index]

    def strings(self, index):
        table = self.string_table(index)
        return lambda offset: dof_string(table, offset)[0]

    def option_entries(self, section):
        # The stock type-14 table uses 16-byte entries for both data models.
        if not section.flags & DOF_SECF_LOAD or section.entry != OPTION.size:
            raise ValueError('Invalid DOF option section')
        return self.entries(section, OPTION)

    def option_table(self, index, section):
        records = []
        for option, strtab, value in self.option_entries(section):
            name = OPTION_NAMES[option] if option < len(OPTION_NAMES) else None
            record = dict(id=option, name=name, string_table=strtab, value=value,
                          raw_value=f'{value & ((1 << 64) - 1):#018x}')
            if strtab == DOF_SECIDX_NONE:
                token = OPTION_TOKENS.get(name, {}).get(value)
                if token is not None:
                    record['token'] = token
                if name == 'cpu' and value == -1:
                    record['all_cpus'] = True
            records.append(record)
        return dict(kind='option-table', section=index, alignment=section.alignment,
                    flags=section.flags, entry_size=section.entry, options=records)

    def clause(self, index, section):
        if section.size != CLAUSE.size:
            raise ValueError('Invalid DTrace clause extent')
        probe, predicate, actions, _, user_arg = CLAUSE.unpack(self.body(section))
        descriptor = self.section(probe, DOF_SECT_PROBEDESC)
        if descriptor.size != PROBE.size:
            raise ValueError('Invalid DTrace probe descriptor extent')
        strings, provider, module, function, name, probe_id = PROBE.unpack(self.body(descriptor))
        lookup = self.strings(strings)
        result = []
        if predicate != DOF_SECIDX_NONE:
            self.section(predicate, DOF_SECT_DIFOHDR)
        if actions != DOF_SECIDX_NONE:
            table = self.section(actions, DOF_SECT_ACTDESC)
            for difo, strings, kind, tuples, argument, action_user in self.entries(table, ACTION):
                if difo != DOF_SECIDX_NONE:
                    self.section(difo, DOF_SECT_DIFOHDR)
                item = dict(action=kind, tuples=tuples, argument=argument,
                            difo=None if difo == DOF_SECIDX_NONE else difo, user_arg=action_user)
                if strings != DOF_SECIDX_NONE:
                    item['format'] = self.strings(strings)(argument)
                result.append(item)
        return dict(kind='clause', section=index, predicate=None if predicate == DOF_SECIDX_NONE else predicate,
                    probe=dict(id=probe_id, provider=lookup(provider), module=lookup(module),
                               function=lookup(function), name=lookup(name)), user_arg=user_arg, actions=result)

    def difo(self, index, section):
        body = self.body(section)
        if len(body) < TYPE.size or (len(body) - TYPE.size) % WORD.size:
            raise ValueError('Invalid DTrace DIFO header extent')
        links = [link for link, in WORD.iter_unpack(body[TYPE.size:])]
        parts = {}
        for link in links:
            if link >= len(self.sections):
                raise ValueError(f'Invalid DTrace DIFO section reference {link}')
            kind = self.sections[link].kind
            if kind in parts:
                raise ValueError(f'Duplicate DTrace DIFO section type {kind}')
            parts[kind] = link

        def linked_entries(kind, layout):
            if kind not in parts:
                return ()
            return self.entries(self.section(parts[kind], kind), layout)

        def no_strings(offset):
            raise ValueError(f'DTrace DIFO uses string offset {offset} without a string table')

        string = self.strings(parts[DOF_SECT_STRTAB]) if DOF_SECT_STRTAB in parts else no_strings
        integers = [integer for integer, in linked_entries(DOF_SECT_INTTAB, INTEGER)]
        variables = [
            dict(name=string(name), id=ident, scope=scope, variable_kind=kind, flags=flags, type=dif_type(fields))
            for name, ident, kind, scope, flags, *fields in linked_entries(DOF_SECT_VARTAB, VARIABLE)
        ]
        names = {(entry['scope'], entry['id']): entry['name'] for entry in variables}
        instructions = [dif_instruction(offset, word, integers, string, names)
                        for offset, (word,) in enumerate(linked_entries(DOF_SECT_DIF, WORD))]
        return dict(kind='difo', section=index, links=links, return_type=dif_type(TYPE.unpack_from(body)),
                    instructions=instructions, variables=variables, integers=integers)

    def relocations(self, index, section):
        if section.size != RELOCATION_HEADER.size:
            raise ValueError('Invalid DTrace relocation header extent')
        strings, table, target = RELOCATION_HEADER.unpack(self.body(section))
        if target >= len(self.sections):
            raise ValueError(f'Invalid DTrace relocation target {target}')
        lookup = self.strings(strings)
        entries = [
            dict(name=lookup(name), type=kind, offset=offset, data=data)
            for name, kind, offset, data in self.entries(self.section(table, DOF_SECT_RELTAB), RELOCATION)
        ]
        return dict(kind='relocations', section=index, target_section=target,
                    scope='kernel' if section.kind == DOF_SECT_KRELHDR else 'user', records=entries)

    def provider(self, index, section):
        version2 = self.header['dof_version'] == 2
        minimum = PROVIDER_V2.size if version2 else PROVIDER_V1.size
        if section.size not in (minimum, PROVIDER_V2.size):
            raise ValueError('Invalid DTrace provider descriptor extent')
        strings, probes, arguments, offsets, provider, *raw_attrs = PROVIDER_V1.unpack_from(self.body(section))
        attributes = {
            field: attribute_fields(raw)
            for field, raw in zip(('provider', 'module', 'function', 'name', 'args'), raw_attrs)
        }
        probe_layout = USDT_PROBE if version2 else USDT_PROBE_V1
        probe_table = self.section(probes, DOF_SECT_PROBES)
        text = self.string_table(strings)
        argument_map = [byte for byte, in self.entries(self.section(arguments, DOF_SECT_PRARGS), BYTE)]
        sites = [word for word, in self.entries(self.section(offsets, DOF_SECT_PROFFS), WORD)]
        enabled_sites = None
        records = []
        for data in self.entries(probe_table, probe_layout):
            address, function, name, native, translated, arg_start, first, nargs, xargs, count, *enabled = data
            enabled_first, enabled_count = enabled[:2] if enabled else (0, 0)
            enabled_offsets = []
            if enabled_count:
                if enabled_sites is None:
                    enabled_index, = WORD.unpack_from(self.body(section), PROVIDER_V1.size)
                    enabled_sites = [word for word, in self.entries(
                        self.section(enabled_index, DOF_SECT_PRENOFFS), WORD)]
                enabled_offsets = table_slice(enabled_sites, enabled_first, enabled_count, 'is-enabled offset')
            records.append(dict(
                address=address, function=dof_string(text, function)[0], name=dof_string(text, name)[0],
                native_types=type_strings(text, native, nargs), translated_types=type_strings(text, translated, xargs),
                argument_map=table_slice(argument_map, arg_start, xargs, 'argument mapping'),
                offsets=table_slice(sites, first, count, 'probe offset'), enabled_offsets=enabled_offsets,
            ))
        return dict(kind='provider', section=index, probe_section=probes, name=dof_string(text, provider)[0],
                    attributes=attributes, probes=records)

    def translator_export(self, index, section):
        if section.size != DOF_XLATOR.size:
            raise ValueError('Invalid DTrace translator export extent')
        members, strings, native, argc, output, attribute = DOF_XLATOR.unpack(self.body(section))
        names = self.string_table(strings)
        records = []
        for difo, name, ctf in self.entries(self.section(members, DOF_SECT_XLMEMBERS), DOF_XLMEMBER):
            self.section(difo, DOF_SECT_DIFOHDR)
            records.append(dict(difo=difo, name=dof_string(names, name)[0], type=dif_type(TYPE.unpack(ctf))))
        return dict(kind='translator-export', section=index, member_section=members,
                    native_types=type_strings(names, native, argc), translated_type=dof_string(names, output)[0],
                    attributes=attribute_fields(attribute), members=records)

    def provider_exports(self, index, section):
        links = [word for word, in self.entries(section, WORD)]
        if len(links) < 2:
            raise ValueError('Expected a provider and at least one translator export')
        provider, *exports = links
        self.section(provider, DOF_SECT_PROVIDER)
        for exported in exports:
            self.section(exported, DOF_SECT_XLEXPORT)
        return dict(kind='provider-exports', section=index, provider_section=provider, translators=exports)

    def rows(self):
        yield self.header
        for index, section in enumerate(self.sections):
            if section.kind == DOF_SECT_ECBDESC:
                yield self.clause(index, section)
            elif section.kind == DOF_SECT_DIFOHDR:
                yield self.difo(index, section)
            elif section.kind == DOF_SECT_PROVIDER:
                yield self.provider(index, section)
            elif section.kind == DOF_SECT_XLEXPORT:
                yield self.translator_export(index, section)
            elif section.kind == DOF_SECT_PREXPORT:
                yield self.provider_exports(index, section)
            elif section.kind == DOF_SECT_OPTDESC:
                yield self.option_table(index, section)
            elif section.kind in (DOF_SECT_KRELHDR, DOF_SECT_URELHDR):
                yield self.relocations(index, section)
