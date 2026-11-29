from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'profile'))
from dtrace_link import (DOF_HEADER, DOF_PROBE, DOF_RELOCATION, DOF_SECTION, ELF_HEADER, ELF_REL, ELF_SECTION, ELF_SYMBOL,
                         SHN_SUNW_IGNORE, TranslatorMember, compile_translators, compiled_translator_member, link_objects,
                         parse_provider_file, patch_object, patch_provider_sites, provider_declarations,
                         provider_source, registration_dof, registration_for_providers)
from dtrace_dof import Program
from vita_prof import DOF_VARIABLE


def object_file(*, thumb=False, enabled=False, invalid_call=False, provider='fixture', binding=1):
    stem = '__dtraceenabled' if enabled else '__dtrace'
    probe = f'{stem}_{provider}___phase__start'.encode()
    names = b'\0callsite\0' + probe + b'\0'
    sites = b'\x00\x00\x00\x00' if invalid_call else (b'\xff\xf7\xfe\xff' if thumb else b'\xfe\xff\xff\xeb')
    symbols = (bytes(16) + ELF_SYMBOL.pack(1, int(thumb), 4, binding << 4 | 2, 0, 1)
               + ELF_SYMBOL.pack(10, 0, 0, 0x10, 0, 0))
    relocation = ELF_REL.pack(0, 2 << 8 | (10 if thumb else 28))
    text_offset = ELF_HEADER.size
    symbol_offset = text_offset + len(sites)
    reloc_offset = symbol_offset + len(symbols)
    strings_offset = reloc_offset + len(relocation)
    table_offset = (strings_offset + len(names) + 3) & ~3
    sections = [(0,) * 10, (0, 1, 6, 0, text_offset, len(sites), 0, 0, 4, 0),
                (0, 2, 0, 0, symbol_offset, len(symbols), 4, 2 if binding == 0 else 1, 4, 16),
                (0, 9, 0, 0, reloc_offset, len(relocation), 2, 1, 4, 8),
                (0, 3, 0, 0, strings_offset, len(names), 0, 0, 1, 0)]
    ident = b'\x7fELF\x01\x01\x01'
    header = ELF_HEADER.pack(ident, 1, 40, 1, 0, 0, table_offset, 0x5000000, ELF_HEADER.size,
                             0, 0, ELF_SECTION.size, len(sections), 0)
    data = (header + sites + symbols + relocation + names).ljust(table_offset, b'\0')
    data += b''.join(ELF_SECTION.pack(*section) for section in sections)
    return data, (text_offset, symbol_offset + 2 * ELF_SYMBOL.size, reloc_offset)


class DtraceLinkTests(unittest.TestCase):
    def test_arm_and_thumb_relocations_set_the_sdk_patch_and_offset_bits(self):
        provider, probes = provider_source('provider fixture { probe phase__start(int, long); };')
        for thumb, enabled, replacement in (
                (False, False, 0xe1a00000), (True, False, 0xbf00bf00),
                (False, True, 0xe3a00000), (True, True, 0x20002000)):
            data, (text, symbol, reloc) = object_file(thumb=thumb, enabled=enabled)
            patched, sites = patch_object(data, provider, probes)
            self.assertEqual(sites, [('phase-start', 'callsite', thumb, enabled)])
            self.assertEqual(struct.unpack_from('<I', patched, text)[0], replacement)
            self.assertEqual(ELF_SYMBOL.unpack_from(patched, symbol)[-1], SHN_SUNW_IGNORE)
            self.assertEqual(ELF_REL.unpack_from(patched, reloc), (0, 0))
            self.assertIn(b'phase-start\0\0', patched)
            self.assertNotEqual(data, patched)
        bad, _ = object_file(thumb=True, invalid_call=True)
        with self.assertRaisesRegex(ValueError, 'relocatable Thumb call'):
            patch_object(bad, provider, probes)

    def test_weak_probe_owners_keep_their_public_name_and_binding(self):
        provider, probes = provider_source('provider fixture { probe phase__start(int); };')
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                data, (_, stub, _) = object_file(thumb=thumb, binding=2)
                patched, sites = patch_provider_sites(data, {provider: probes})
                self.assertEqual(sites, [('fixture', 'phase-start', 'callsite', int(thumb), False, 'callsite')])
                self.assertEqual(ELF_SYMBOL.unpack_from(patched, stub - ELF_SYMBOL.size)[3] >> 4, 2)
                dof, _ = registration_for_providers({provider: probes}, sites)
                rows = list(Program(dof).rows())
                relocations, = [row for row in rows if row['kind'] == 'relocations']
                self.assertEqual([row['name'] for row in relocations['records']], ['callsite'])

    def test_registration_dof_records_normal_and_enabled_offsets_separately(self):
        provider, probes = provider_source('provider fixture { probe phase__start(int); };')
        sites = [('phase-start', 'callsite', 9, False), ('phase-start', 'callsite', 5, True)]
        dof, relocations = registration_dof(provider, probes, sites)
        header = DOF_HEADER.unpack_from(dof)
        self.assertEqual(header[0][:8], b'\x7fDOF\x01\x01\x02\x02')
        self.assertEqual(header[6:8], (len(dof), len(dof)))
        sections = [DOF_SECTION.unpack_from(dof, header[5] + i * header[3]) for i in range(header[4])]
        self.assertEqual([row[0] for row in sections], [8, 16, 17, 18, 26, 15, 10, 12])
        record = DOF_PROBE.unpack_from(dof, sections[1][4])
        self.assertEqual(record[7:12], (1, 1, 1, 0, 1))
        self.assertEqual(relocations, [(sections[1][4], 'callsite')])
        self.assertEqual(struct.unpack_from('<I', dof, sections[3][4])[0], 9)
        self.assertEqual(struct.unpack_from('<I', dof, sections[4][4])[0], 5)

    def test_provider_declarations_refuse_types_and_argument_counts_outside_subset(self):
        too_many = ', '.join(['int'] * 11)
        for declaration in ('probe hit(uint64_t);', f'probe hit({too_many});'):
            with self.assertRaisesRegex(ValueError, 'up to 10 supported 32-bit arguments'):
                provider_source(f'provider fixture {{ {declaration} }};')
        _, probes = provider_source('provider fixture { probe hit(unsigned char, short, char*, void *); };')
        self.assertEqual(probes['hit'], ('unsigned char', 'short', 'char *', 'void *'))

    def test_sdk_type_spellings_preserve_exact_provider_metadata_and_relocations(self):
        canonical = provider_declarations(
            'provider fixture { probe phase__start(short, unsigned short, char *, void *); };')
        data, _ = object_file()
        _, sites = patch_provider_sites(data, canonical)
        expected = registration_for_providers(canonical, sites)
        for chars, voids in (('const char*', 'const void *'), ('char const *', 'void const*')):
            with self.subTest(chars=chars, voids=voids):
                variant = provider_declarations(
                    f'provider fixture {{ probe phase__start(short int, unsigned short int, {chars}, {voids}); }};')
                self.assertEqual(variant, canonical)
                self.assertEqual(registration_for_providers(variant, sites), expected)

    def test_local_named_types_preserve_arm_probe_names_mapping_and_relocations(self):
        providers = provider_declarations("""
            typedef unsigned int fixture_word_t;
            enum fixture_state { FIXTURE_IDLE = 0, FIXTURE_ACTIVE = 7 };
            provider fixture { probe phase__start(fixture_word_t, enum fixture_state); };
        """)
        data, (text, _, relocation) = object_file()
        patched, sites = patch_provider_sites(data, providers)
        self.assertEqual(struct.unpack_from('<I', patched, text)[0], 0xe1a00000)
        self.assertEqual(ELF_REL.unpack_from(patched, relocation), (0, 0))
        dof, fixups = registration_for_providers(providers, sites)
        program = Program(dof)
        rows = list(program.rows())
        provider, = [row for row in rows if row['kind'] == 'provider']
        probe, = provider['probes']
        self.assertEqual(probe['native_types'], ['fixture_word_t', 'enum fixture_state'])
        self.assertEqual(probe['translated_types'], probe['native_types'])
        self.assertEqual(probe['argument_map'], [0, 1])
        self.assertEqual(probe['offsets'], [0])
        relocations, = [row for row in rows if row['kind'] == 'relocations']
        self.assertEqual(relocations['records'], [dict(name='callsite', type=1, offset=0, data=0)])
        self.assertEqual(fixups, [(program.sections[provider['probe_section']].offset, 'callsite')])

    def test_local_named_types_reject_unsupported_bases_and_bad_declarations(self):
        for declarations, expected in (
                ('typedef uint64_t word;', 'single-word integer type'),
                ('typedef unknown_t word;', 'single-word integer type'),
                ('typedef unsigned int word; typedef int word;', 'invalid Vita typedef'),
                ('typedef unsigned int uint32_t;', 'invalid Vita typedef'),
                ('enum state { UNREACHABLE = 2147483648 };', 'exceeds signed 32-bit range'),
                ('enum state { LAST = 2147483647, OVERFLOW };', 'exceeds signed 32-bit range'),
                ('enum state { SAME, SAME };', 'invalid enumerator'),
                ('enum state { COMPLEX = 1 << 4 };', 'optional signed decimal value'),
                ('enum state { IDLE }; enum state { ACTIVE };', 'invalid Vita enum')):
            with self.subTest(declarations=declarations), self.assertRaisesRegex(ValueError, expected):
                provider_declarations(declarations + ' provider fixture { probe hit(int); };')
        with self.assertRaisesRegex(ValueError, 'up to 10 supported 32-bit arguments'):
            provider_declarations('provider fixture { probe hit(enum undeclared); };')

    def test_named_argument_prototypes_emit_stock_reorder_and_subset_maps(self):
        plain = provider_declarations(
            'provider fixture { probe phase__start(unsigned int, int); };')
        named = 'provider fixture { probe phase__start(unsigned int count, int state)'
        self.assertEqual(provider_declarations(named + '; };'), plain)
        data, (text, _, relocation) = object_file()
        for outputs, translated, expected_map in (
                ('int state, unsigned int count', ['int', 'unsigned int'], [1, 0]),
                ('int state', ['int'], [1])):
            with self.subTest(outputs=outputs):
                providers = provider_declarations(f'{named} : ({outputs}); }};')
                patched, sites = patch_provider_sites(data, providers)
                self.assertEqual(struct.unpack_from('<I', patched, text)[0], 0xe1a00000)
                self.assertEqual(ELF_REL.unpack_from(patched, relocation), (0, 0))
                dof, fixups = registration_for_providers(providers, sites)
                program = Program(dof)
                rows = list(program.rows())
                provider, = [row for row in rows if row['kind'] == 'provider']
                probe, = provider['probes']
                self.assertEqual(probe['native_types'], ['unsigned int', 'int'])
                self.assertEqual(probe['translated_types'], translated)
                self.assertEqual(probe['argument_map'], expected_map)
                arguments, = [section for section in program.sections if section.kind == 17]
                self.assertEqual(program.body(arguments), bytes(expected_map))
                self.assertEqual(fixups, [(program.sections[provider['probe_section']].offset, 'callsite')])

    def test_named_argument_prototypes_reject_invalid_maps_and_type_conversion(self):
        for native, translated, expected in (
                ('int x, int x', 'int x', 'duplicate or invalid argument name'),
                ('int x', 'int x, int x', 'duplicate or invalid argument name'),
                ('int x', 'int y', 'needs a native parameter'),
                ('int x', 'unsigned int x', 'retain their native parameter types'),
                ('int x', 'int', 'must name their native parameters'),
                ('int x', '', 'must name their native parameters'),
                ('uint64_t x', 'int x', 'supported 32-bit arguments')):
            with self.subTest(native=native, translated=translated), self.assertRaisesRegex(ValueError, expected):
                provider_declarations(f'provider fixture {{ probe hit({native}) : ({translated}); }};')

    def test_static_scalar_to_structure_translator_emits_provider_metadata(self):
        providers = provider_declarations("""
            struct mapped_value { unsigned int amount; };
            translator struct mapped_value <unsigned int input> {
                amount = input + 1U;
            };
            provider fixture {
                probe phase__start(unsigned int value) : (struct mapped_value value);
            };
        """)
        data, _ = object_file()
        _, sites = patch_provider_sites(data, providers)
        dof, fixups = registration_for_providers(providers, sites)
        program = Program(dof)
        rows = list(program.rows())
        provider, = [row for row in rows if row['kind'] == 'provider']
        probe, = provider['probes']
        self.assertEqual(probe['native_types'], ['unsigned int'])
        self.assertEqual(probe['translated_types'], ['struct mapped_value'])
        self.assertEqual(probe['argument_map'], [0])
        self.assertEqual([section.kind for section in program.sections], [8, 16, 17, 18, 15, 10, 12])
        self.assertEqual(fixups, [(program.sections[provider['probe_section']].offset, 'callsite')])

    def test_static_translator_rejects_missing_bindings_and_invalid_members(self):
        structure = 'struct mapped_value { unsigned int amount; };'
        provider = 'provider fixture { probe hit(unsigned int value) : (struct mapped_value value); };'
        heading = 'translator struct mapped_value <unsigned int input>'
        with self.assertRaisesRegex(ValueError, 'D_PROV_PRXLATOR.*fixture:::hit output argument #1'):
            provider_declarations(structure + provider)
        for body, expected in (
                ('unknown = input;', 'D_XLATE_MEMB'),
                ('amount = outside;', 'translator input name'),
                ('amount = input + 4294967296U;', 'exceeds 32-bit literal range'),
                ('amount = input; amount = input;', 'duplicate translator member'),
                ('amount = input * 2;', 'translator input name')):
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, expected):
                provider_declarations(structure + f'{heading} {{ {body} }};' + provider)
        with self.assertRaisesRegex(ValueError, 'supported 32-bit arguments'):
            provider_declarations(structure + 'provider fixture { probe hit(struct mapped_value); };')

    def test_dynamic_translator_matches_stock_export_and_member_dif(self):
        providers, translators = parse_provider_file("""
            struct mapped_value { unsigned int amount; };
            translator struct mapped_value <unsigned int input> { amount = input + 1U; };
            provider fixture {
                probe phase__start(unsigned int value) : (struct mapped_value value);
            };
        """)
        data, _ = object_file()
        _, sites = patch_provider_sites(data, providers)
        dof, fixups = registration_for_providers(providers, sites, translators=translators)
        program = Program(dof)
        rows = {row['kind']: row for row in program.rows()}
        self.assertEqual([section.kind for section in program.sections],
                         [8, 7, 19, 8, 6, 22, 24, 16, 17, 18, 15, 10, 12, 25])
        export = rows['translator-export']
        self.assertEqual(export['native_types'], ['unsigned int'])
        self.assertEqual(export['translated_type'], 'struct mapped_value')
        self.assertEqual(export['members'], [dict(difo=4, name='amount',
                                                  type=dict(kind=0, ctf_kind=1, flags=0, size=4))])
        self.assertEqual(rows['provider-exports']['provider_section'], rows['provider']['section'])
        self.assertEqual(rows['provider-exports']['translators'], [export['section']])
        self.assertEqual(rows['difo']['links'], [1, 2, 3])
        self.assertEqual([insn['word'] for insn in rows['difo']['instructions']],
                         [0x0e010002, 0x25000003, 0x07020302, 0x23000002])
        self.assertEqual(program.body(program.sections[2]), struct.pack('<Q', 1))
        self.assertEqual(fixups, [(program.sections[7].offset, 'callsite')])

    def test_dynamic_translator_copies_members_and_reuses_shared_export(self):
        providers, translators = parse_provider_file("""
            typedef unsigned short word_t;
            enum phase { READY };
            struct mapped_value { word_t low; enum phase code; };
            translator struct mapped_value <unsigned int input> {
                low = input;
                code = input;
            };
            provider first {
                probe phase__start(unsigned int value) : (struct mapped_value value);
            };
            provider second {
                probe phase__start(unsigned int value) : (struct mapped_value value);
            };
        """)
        sites = [(provider, 'phase-start', f'{provider}_site', 0, False, f'{provider}_site')
                 for provider in providers]
        dof, _ = registration_for_providers(providers, sites, translators=translators)
        program = Program(dof)
        rows = list(program.rows())
        export, = [row for row in rows if row['kind'] == 'translator-export']
        links = [row for row in rows if row['kind'] == 'provider-exports']
        self.assertEqual([row['translators'] for row in links], [[export['section']]] * 2)
        self.assertEqual([row['type'] for row in export['members']],
                         [dict(kind=0, ctf_kind=1, flags=0, size=2), dict(kind=0, ctf_kind=8, flags=0, size=4)])
        difos = {row['section']: row for row in rows if row['kind'] == 'difo'}
        self.assertEqual(len(difos), 2)
        for member in export['members']:
            difo = difos[member['difo']]
            self.assertEqual(difo['return_type'], member['type'])
            self.assertEqual([insn['word'] for insn in difo['instructions']], [0x0e010002, 0x23000002])
            self.assertEqual([program.sections[index].kind for index in difo['links']], [7, 8])

    def test_detached_compiler_members_are_imported_without_recompiling_expressions(self):
        simple = """
            struct mapped_value { unsigned int amount; };
            translator struct mapped_value <unsigned int input> { amount = input + 1U; };
            provider fixture {
                probe phase__start(unsigned int value) : (struct mapped_value value);
            };
        """
        source_text = simple.replace('input + 1U', 'input * 3U + 5U')
        providers, _ = parse_provider_file(simple)
        member_words = (0x0e010002, 0x25000003, 0x08020302, 0x25000103, 0x07020302, 0x23000002)
        translators = {('unsigned int', 'struct mapped_value'):
                       (TranslatorMember('amount', 1, 4, member_words, (3, 5)),)}
        original, _ = object_file()
        _, sites = patch_provider_sites(original, providers)
        compiled, _ = registration_for_providers(providers, sites, translators=translators)
        parsed = Program(compiled)
        code, = [section for section in parsed.sections if section.kind == 7]
        integers, = [index for index, section in enumerate(parsed.sections) if section.kind == 19]
        relocation, = [section for section in parsed.sections if section.kind == 12]
        call = bytearray(compiled)
        struct.pack_into('<I', call, code.offset, 0x2f000002)
        relocated = bytearray(compiled)
        struct.pack_into('<I', relocated, relocation.offset + 8, integers)
        cases = (
            ('accepted', compiled, None),
            ('call', call, "unsupported DIF instruction 'call'"),
            ('relocated', relocated, 'needs self-contained integer DIF without relocations'),
        )

        with TemporaryDirectory() as temporary:
            work = Path(temporary)
            source, obj = work / 'fixture.d', work / 'calls.o'
            source.write_text(source_text)
            obj.write_bytes(original)
            for label, artifact, error in cases:
                output = work / label

                def run(command, *, check):
                    self.assertTrue(check)
                    self.assertEqual(command[1:9], ['-32', '-G', '-x', 'errtags', '-x', 'late=dynamic',
                                                    '-x', 'linktype=dof'])
                    self.assertEqual(Path(command[-3]).read_text(), source_text)
                    Path(command[-1]).write_bytes(artifact)

                with self.subTest(label=label), patch('dtrace_link.subprocess.run', side_effect=run):
                    if error is None:
                        link_objects(source, output, [obj], raw_dof=True, dynamic_translators=True,
                                     compiler='dtrace-compile')
                        self.assertEqual((output / 'provider.dof').read_bytes(), compiled)
                    else:
                        with self.assertRaisesRegex(ValueError, error):
                            link_objects(source, output, [obj], raw_dof=True, dynamic_translators=True,
                                         compiler='dtrace-compile')
                        self.assertFalse(output.exists())

    def test_compiler_conditional_dif_requires_forward_in_range_branches(self):
        providers = provider_declarations("""
            struct mapped_value { unsigned int adjusted; };
            translator struct mapped_value <unsigned int input> { adjusted = input; };
            provider fixture {
                probe phase__start(unsigned int value) : (struct mapped_value value);
            };
        """)
        # Stock DIF for input < 10U ? input + 4U : input - 3U.
        words = (0x0e010002, 0x25000003, 0x0f020300, 0x19000006, 0x0e000002, 0x11000007,
                 0x25000102, 0x10020000, 0x1200000e, 0x0e010002, 0x25000203, 0x07020302,
                 0x0e020002, 0x11000011, 0x0e010002, 0x25000303, 0x06020302, 0x23000002)
        member = TranslatorMember('adjusted', 1, 4, words, (10, 1, 4, 3))
        translators = {('unsigned int', 'struct mapped_value'): (member,)}
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        compiled, _ = registration_for_providers(providers, sites, translators=translators)

        def resolve(data):
            program = Program(data)
            rows = {row['kind']: row for row in program.rows()}
            descriptor, = rows['translator-export']['members']
            return compiled_translator_member(program, descriptor, rows['difo'], set())

        self.assertEqual(resolve(compiled), member)
        code, = [section for section in Program(compiled).sections if section.kind == 7]
        for index, word, diagnostic in (
                (3, 0x19000002, 'invalid DIF branch from 3 to 2'),
                (3, 0x19000003, 'invalid DIF branch from 3 to 3'),
                (3, 0x19000012, 'invalid DIF branch from 3 to 18'),
                (2, 0x0f020301, 'nonzero reserved DIF bits at 2'),
                (0, 0x0e010000, 'writes the zero DIF register at 0')):
            with self.subTest(index=index, word=hex(word)), self.assertRaisesRegex(ValueError, diagnostic):
                malformed = bytearray(compiled)
                struct.pack_into('<I', malformed, code.offset + index * 4, word)
                resolve(malformed)

    def test_compiler_division_requires_positive_literals_on_all_paths(self):
        providers = provider_declarations("""
            struct mapped_value { unsigned int quotient; };
            translator struct mapped_value <unsigned int input> { quotient = input; };
            provider fixture {
                probe phase__start(unsigned int value) : (struct mapped_value value);
            };
        """)
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        # Stock DIF for input / 3U.
        move, setx, divide, ret = 0x0e010002, 0x25000003, 0x0a020302, 0x23000002
        stock_words = (move, setx, divide, ret)

        def resolve(words, constants):
            member = TranslatorMember('quotient', 1, 4, words, constants)
            translators = {('unsigned int', 'struct mapped_value'): (member,)}
            compiled, _ = registration_for_providers(providers, sites, translators=translators)
            program = Program(compiled)
            rows = {row['kind']: row for row in program.rows()}
            descriptor, = rows['translator-export']['members']
            return compiled_translator_member(program, descriptor, rows['difo'], set())

        self.assertEqual(resolve(stock_words, (3,)).instructions, stock_words)
        branch_to_load = (move, 0x11000002, setx, divide, ret)
        self.assertEqual(resolve(branch_to_load, (3,)).instructions, branch_to_load)

        # Stock DIF for input / ((input & 1U) != 0U ? 3U : 7U).
        joined = (0x0e010002, 0x0e010003, 0x25000004, 0x03030403, 0x25000104, 0x0f030400,
                  0x13000009, 0x0e000003, 0x1100000a, 0x25000003, 0x10030000, 0x1200000f,
                  0x25000203, 0x0e030003, 0x11000010, 0x25000303, 0x0a020302, 0x23000002)
        constants = (1, 0, 3, 7)
        self.assertEqual(resolve(joined, constants).instructions, joined)
        copy = joined[:12] + (0x25000204, 0x0e040003) + joined[14:]
        self.assertEqual(resolve(copy, constants).instructions, copy)
        for label, words, values in (
                ('zero', stock_words, (0,)),
                ('nonpositive', stock_words, (1 << 63,)),
                ('computed', (move, 0x0e010003, divide, ret), (3,)),
                ('wrong register', (move, 0x25000004, divide, ret), (3,)),
                ('branch bypass', (move, 0x11000003, setx, divide, ret), (3,)),
                ('zero on one arm', joined, (1, 0, 3, 0)),
                ('unknown on one arm', joined[:12] + (0x0e010003,) + joined[13:], constants),
                ('overwritten on one arm', joined[:13] + (0x07020303,) + joined[14:], constants)):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'needs a positive literal DIF divisor'):
                resolve(words, values)

    def test_compiler_local_slot_requires_declaration_and_initialization_on_both_arms(self):
        providers = provider_declarations("""
            struct mapped_value { unsigned int quotient; };
            translator struct mapped_value <unsigned int input> { quotient = input; };
            provider fixture {
                probe phase__start(unsigned int value) : (struct mapped_value value);
            };
        """)
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        # Stock DIF for assigning a local divisor on each arm before using it.
        words = (0x0e010002, 0x25000003, 0x03020302, 0x25000103, 0x0f020300, 0x13000008,
                 0x0e000002, 0x11000009, 0x25000002, 0x10020000, 0x1200000f, 0x25000202,
                 0x39050102, 0x0e020002, 0x11000011, 0x25000302, 0x39050102, 0x0e010002,
                 0x38050103, 0x0a020302, 0x23000002)
        constants = (1, 0, 3, 7)

        def variable(scope=2, kind=1, flags=3, type_flags=0, width=4):
            return DOF_VARIABLE.pack(1, 1281, kind, scope, flags, 0, 1, type_flags, 0, width)

        def resolve(code, integers, table):
            member = TranslatorMember('quotient', 1, 4, code, integers, b'\0divisor\0', table)
            translators = {('unsigned int', 'struct mapped_value'): (member,)}
            compiled, _ = registration_for_providers(providers, sites, translators=translators)
            program = Program(compiled)
            rows = {row['kind']: row for row in program.rows()}
            descriptor, = rows['translator-export']['members']
            return compiled_translator_member(program, descriptor, rows['difo'], set())

        accepted = resolve(words, constants, variable())
        self.assertEqual(accepted.instructions, words)
        self.assertEqual(accepted.strings, b'\0divisor\0')
        self.assertEqual(accepted.variables, variable())
        mixed_literals = (1, 0, (1 << 64) - 5, 3)
        for operation in (0x09020302, 0x0b020302):
            signed_words = words[:19] + (operation,) + words[20:]
            self.assertEqual(resolve(signed_words, mixed_literals, variable()).instructions, signed_words)
            for invalid in (0, (1 << 64) - 1):
                with self.subTest(operation=operation, invalid=invalid), self.assertRaisesRegex(
                        ValueError, 'needs a nonzero signed literal DIF divisor other than -1'):
                    resolve(signed_words, (1, 0, invalid, 3), variable())
            unknown_operand = signed_words[:18] + (0x0e010003,) + signed_words[19:]
            with self.assertRaisesRegex(ValueError, 'needs a nonzero signed literal DIF divisor'):
                resolve(unknown_operand, mixed_literals, variable())
        with self.assertRaisesRegex(ValueError, 'needs a positive literal DIF divisor'):
            resolve(words, mixed_literals, variable())
        for code, integers, table, diagnostic in (
                (words[:12] + (0x0e020002,) + words[13:], constants, variable(), 'reads uninitialized DIF local'),
                (words[:18] + (0x38050203,) + words[19:], constants, variable(), 'uses undeclared DIF local'),
                (words, (1, 0, 0, 7), variable(), 'needs a positive literal DIF divisor'),
                (words, constants, variable(scope=0), 'needs a declared by-value integer DIF local'),
                (words, constants, variable(kind=0), 'needs a declared by-value integer DIF local'),
                (words, constants, variable(type_flags=1), 'needs a declared by-value integer DIF local'),
                (words, constants, variable(flags=1), 'has incompatible DIF local access flags')):
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(ValueError, diagnostic):
                resolve(code, integers, table)

        other = TranslatorMember('other', 1, 4, words, constants, accepted.strings, variable(width=2))
        translators = {('unsigned int', 'struct mapped_value'): (accepted, other)}
        conflicting, _ = registration_for_providers(providers, sites, translators=translators)

        def run(command, *, check):
            Path(command[-1]).write_bytes(conflicting)

        with patch('dtrace_link.subprocess.run', side_effect=run), self.assertRaisesRegex(
                ValueError, 'DIF local 1281 changes width between translator members'):
            compile_translators('dtrace-compile', '')

    def test_registration_preserves_all_declared_argument_slots(self):
        data, _ = object_file()
        for arity in (4, 10):
            with self.subTest(arity=arity):
                arguments = ', '.join(['uint32_t'] * arity)
                provider, probes = provider_source(f'provider fixture {{ probe phase__start({arguments}); }};')
                _, sites = patch_object(data, provider, probes)
                dof, _ = registration_dof(provider, probes, sites)
                header = DOF_HEADER.unpack_from(dof)
                sections = [DOF_SECTION.unpack_from(dof, header[5] + i * header[3]) for i in range(header[4])]
                record = DOF_PROBE.unpack_from(dof, sections[1][4])
                self.assertEqual(record[7:9], (arity, arity))
                start, size = sections[2][4:6]
                self.assertEqual(dof[start:start + size], bytes(range(arity)))

    def test_two_providers_keep_same_named_probes_and_optional_enabled_sites_independent(self):
        source = 'provider first { probe phase__start(int); }; '
        source += '/* split section */ provider second { probe phase__start(uint32_t); };'
        source += 'provider unused { probe unused(); };'
        providers = provider_declarations(source)
        first, _ = object_file(provider='first')
        second, _ = object_file(provider='second', thumb=True, enabled=True)
        _, first_sites = patch_provider_sites(first, providers)
        _, second_sites = patch_provider_sites(second, providers)
        self.assertEqual(first_sites, [('first', 'phase-start', 'callsite', 0, False, 'callsite')])
        self.assertEqual(second_sites, [('second', 'phase-start', 'callsite', 1, True, 'callsite')])
        dof, relocations = registration_for_providers(providers, first_sites + second_sites)
        header = DOF_HEADER.unpack_from(dof)
        self.assertEqual(header[0][:8], b'\x7fDOF\x01\x01\x02\x02')
        sections = [DOF_SECTION.unpack_from(dof, header[5] + i * header[3]) for i in range(header[4])]
        start = sections[0][4]
        self.assertEqual(list(row[0] for row in sections).count(15), 2)
        for provider, first, enabled_index in (('first', 1, 0), ('second', 7, 10)):
            definition = first + 3 + bool(enabled_index)
            name = struct.unpack_from('<11I', dof, sections[definition][4])
            self.assertEqual(name[:4], (0, first, first + 1, first + 2))
            self.assertEqual(name[-1], enabled_index)
            self.assertEqual(bytes(dof[start + name[4]:]).split(b'\0', 1)[0], provider.encode())
            self.assertIn((sections[first][4], 'callsite'), relocations)
            self.assertEqual(struct.unpack_from('<III', dof, sections[definition + 2][4]), (0, definition + 1, first))
        self.assertEqual(struct.unpack_from('<I', dof, sections[10][4])[0], 1)

    def test_local_functions_keep_their_display_name_and_get_distinct_relocation_symbols(self):
        providers = provider_declarations('provider fixture { probe phase__start(); };')
        data, _ = object_file(thumb=True, binding=0)
        sites, names = [], []
        for file in (b'a.o', b'b.o'):
            patched, found = patch_provider_sites(data, providers, file)
            self.assertEqual(found[0][:5], ('fixture', 'phase-start', 'callsite', 1, False))
            name = found[0][-1]
            raw_header = ELF_HEADER.unpack_from(patched)
            sections = list(ELF_SECTION.iter_unpack(patched[raw_header[6]:raw_header[6] + 5 * ELF_SECTION.size]))
            table, strings = (sections[index][4:6] for index in (2, 4))
            records = list(ELF_SYMBOL.iter_unpack(patched[table[0]:table[0] + table[1]]))
            self.assertEqual(records[1], (1, 1, 4, 2, 0, 1))
            self.assertEqual(records[-1][1:], (1, 4, 0x12, 2, 1))
            self.assertTrue(patched[strings[0] + records[-1][0]:].startswith(name.encode() + b'\0'))
            names.append(name)
            sites.extend(found)
        self.assertNotEqual(names[0], names[1])
        dof, targets = registration_for_providers(providers, sites)
        header = DOF_HEADER.unpack_from(dof)
        sections = [DOF_SECTION.unpack_from(dof, header[5] + i * header[3]) for i in range(header[4])]
        strings = dof[sections[0][4]:]
        probes = sections[1]
        relocations = sections[5]
        self.assertEqual([target for _, target in targets], list(reversed(names)))
        self.assertEqual([strings[row[1]:].split(b'\0', 1)[0] for row in DOF_PROBE.iter_unpack(
            dof[probes[4]:probes[4] + probes[5]])], [b'callsite'] * 2)
        self.assertEqual([strings[row[0]:].split(b'\0', 1)[0].decode() for row in DOF_RELOCATION.iter_unpack(
            dof[relocations[4]:relocations[4] + relocations[5]])], list(reversed(names)))
