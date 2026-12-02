from itertools import permutations
import os
from pathlib import Path
import shutil
import struct
from subprocess import CalledProcessError, run
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'profile'))
from dtrace_link import (DOF_HEADER, DOF_PROBE, DOF_RELOCATION, DOF_SECTION, ELF_HEADER, ELF_REL, ELF_SECTION, ELF_SYMBOL,
                         SHN_SUNW_IGNORE, TranslatorMember, compile_translators, compiled_translator_member,
                         decode_translator_dof, link_objects,
                         parse_provider_file, patch_object, patch_provider_sites, provider_declarations,
                         provider_source, registration_dof, registration_for_providers)
from dtrace_dof import DOF_XLATOR, Program
from vita_prof import (DIF_OP_CALL, DIF_OP_FLUSHTS, DIF_OP_LDGS, DIF_OP_PUSHTV, DOF_VARIABLE, dif, dif_var)


def object_file(*, thumb=False, enabled=False, invalid_call=False, provider='fixture', binding=1, alias=None):
    stem = '__dtraceenabled' if enabled else '__dtrace'
    probe = f'{stem}_{provider}___phase__start'.encode()
    names = b'\0callsite\0' + probe + b'\0'
    sites = b'\x00\x00\x00\x00' if invalid_call else (b'\xff\xf7\xfe\xff' if thumb else b'\xfe\xff\xff\xeb')
    symbols = (bytes(16) + ELF_SYMBOL.pack(1, int(thumb), 4, binding << 4 | 2, 0, 1)
               + ELF_SYMBOL.pack(10, 0, 0, 0x10, 0, 0))
    if alias is not None:
        name, alias_binding = alias
        symbols += ELF_SYMBOL.pack(len(names), int(thumb), 4, alias_binding << 4 | 2, 0, 1)
        names += name.encode() + b'\0'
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

    def test_probe_owners_follow_stock_global_alias_precedence(self):
        providers = provider_declarations('provider fixture { probe phase__start(uint32_t); };')
        clone = 'callsite.isra.0'
        for thumb in (False, True):
            for binding, alias_binding, chosen in ((0, 1, clone), (2, 2, clone), (1, 1, 'callsite')):
                with self.subTest(thumb=thumb, binding=binding, alias_binding=alias_binding):
                    data, (text, _, reloc) = object_file(thumb=thumb, binding=binding,
                                                        alias=(clone, alias_binding))
                    patched, sites = patch_provider_sites(data, providers)
                    self.assertEqual(sites, [('fixture', 'phase-start', chosen, int(thumb), False, chosen)])
                    dof, fixups = registration_for_providers(providers, sites)
                    rows = list(Program(dof).rows())
                    provider, = [row for row in rows if row['kind'] == 'provider']
                    self.assertEqual(provider['probes'][0]['function'], chosen)
                    self.assertEqual(provider['probes'][0]['offsets'], [int(thumb)])
                    self.assertEqual(fixups, [(Program(dof).sections[provider['probe_section']].offset, chosen)])
                    self.assertEqual(struct.unpack_from('<I', patched, text)[0], 0xbf00bf00 if thumb else 0xe1a00000)
                    self.assertEqual(ELF_REL.unpack_from(patched, reloc), (0, 0))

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

    def test_linker_preserves_provider_stability_components_and_source_overrides(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'providers.d'
            source.write_text("""
                provider fixture { probe phase__start(int); };
                #pragma D attributes Evolving/Stable/Common provider fixture provider
                #pragma D attributes Internal/Internal/CPU provider fixture module
                #pragma D attributes Stable/Unstable/ISA provider fixture function
                #pragma D attributes Obsolete/Private/Group provider fixture name
                #pragma D attributes unstable/external/Platform provider fixture args
                #pragma D attributes Stable/External provider fixture args extra

                provider isolated { probe phase__start(int); };
                #pragma D attributes Standard/Stable provider isolated name
            """)
            call = root / 'call.o'
            call.write_bytes(object_file()[0])
            output = root / 'linked'
            link_objects(source, output, [call], raw_dof=True)
            provider, = [row for row in Program((output / 'provider.dof').read_bytes()).rows()
                         if row['kind'] == 'provider']
            self.assertEqual(provider['name'], 'fixture')
            self.assertEqual(provider['attributes'], {
                'provider': dict(name=5, data=6, dependency=5),
                'module': dict(name=0, data=0, dependency=1),
                'function': dict(name=6, data=4, dependency=4),
                'name': dict(name=2, data=1, dependency=3),
                'args': dict(name=6, data=3, dependency=5),
            })

    def test_linker_rejects_invalid_and_unused_provider_attribute_pragmas(self):
        declaration = 'provider fixture { probe phase__start(int); };\n'
        for source, diagnostic in (
                ('#pragma D attributes Stable provider fixture args\n' + declaration, 'D_PRAGMA_UNUSED'),
                (declaration + '#pragma D attributes Stable provider absent args', 'D_PRAGMA_UNUSED'),
                (declaration + '#pragma D attributes Public/Stable/Common provider fixture args', 'D_PRAGMA_INVAL'),
                (declaration + '#pragma D attributes Stable provider fixture arguments', 'D_PRAGMA_INVAL'),
                (declaration + '#pragma D attributes Stable provider fixture', 'D_PRAGMA_MALFORM')):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, diagnostic):
                provider_declarations(source)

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

    def test_typed_pointer_arguments_preserve_names_and_reordered_slots(self):
        providers = provider_declarations("""
            typedef unsigned int packet_id_t;
            enum fixture_state { IDLE = 0, ACTIVE = 7 };
            struct fixture_packet { unsigned int sequence; int status_word; };
            provider fixture {
                probe phase__start(const struct fixture_packet *packet, uint64_t *wide,
                                   packet_id_t const *identifier, enum fixture_state *state)
                                    : (enum fixture_state *state, struct fixture_packet *packet);
            };
        """)
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                data, (text, _, relocation) = object_file(thumb=thumb)
                patched, sites = patch_provider_sites(data, providers)
                dof, fixups = registration_for_providers(providers, sites)
                program = Program(dof)
                provider, = [row for row in program.rows() if row['kind'] == 'provider']
                probe, = provider['probes']
                self.assertEqual(probe['native_types'], ['struct fixture_packet *', 'uint64_t *',
                                                         'packet_id_t *', 'enum fixture_state *'])
                self.assertEqual(probe['translated_types'], ['enum fixture_state *', 'struct fixture_packet *'])
                self.assertEqual(probe['argument_map'], [3, 0])
                self.assertEqual(fixups, [(program.sections[provider['probe_section']].offset, 'callsite')])
                self.assertEqual(ELF_REL.unpack_from(patched, relocation), (0, 0))
                self.assertEqual(struct.unpack_from('<I', patched, text)[0], 0xbf00bf00 if thumb else 0xe1a00000)
        for invalid in ('uint64_t', 'struct unknown', 'unknown_t *'):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, 'supported 32-bit arguments'):
                provider_declarations(f'provider fixture {{ probe phase__start({invalid}); }};')

    def test_opaque_handles_and_indirect_pointers_keep_ctf_typedef_names(self):
        types = ("struct private_context; typedef struct private_context opaque_t; "
                 "typedef opaque_t*handle_t; typedef handle_t handle_copy_t; ")
        providers = provider_declarations(types + """
            provider fixture {
                probe phase__start(handle_copy_t handle, handle_t *output,
                                   const struct private_context * *native, struct implicit_context *catalog)
                                    : (struct implicit_context *catalog, handle_t *output, handle_copy_t handle);
            };
        """)
        original, _ = object_file()
        _, sites = patch_provider_sites(original, providers)
        dof, _ = registration_for_providers(providers, sites)
        provider, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
        probe, = provider['probes']
        self.assertEqual(probe['native_types'], ['handle_copy_t', 'handle_t *', 'struct private_context **',
                                                 'struct implicit_context *'])
        self.assertEqual(probe['translated_types'], ['struct implicit_context *', 'handle_t *', 'handle_copy_t'])
        self.assertEqual(probe['argument_map'], [3, 1, 0])
        for argument in ('opaque_t', 'struct private_context'):
            with self.subTest(argument=argument), self.assertRaisesRegex(ValueError, 'supported 32-bit arguments'):
                provider_declarations(types + f'provider fixture {{ probe hit({argument}); }};')

    def test_compatible_pointer_views_resolve_typedefs_and_preserve_declared_metadata(self):
        providers, translators = parse_provider_file("""
            struct context;
            typedef struct context context_t;
            typedef context_t *context_handle;
            typedef context_handle copied_handle;
            typedef copied_handle *context_list;
            typedef void *address_t;
            provider fixture {
                probe phase__start(copied_handle item, context_list list, address_t raw)
                   : (context_t *raw, struct context **list, void *item);
            };
        """)
        self.assertEqual(translators, {})
        for thumb in (False, True):
            data, _ = object_file(thumb=thumb)
            _, sites = patch_provider_sites(data, providers)
            dof, _ = registration_for_providers(providers, sites)
            provider, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
            probe, = provider['probes']
            self.assertEqual(probe['native_types'], ['copied_handle', 'context_list', 'address_t'])
            self.assertEqual(probe['translated_types'], ['context_t *', 'struct context **', 'void *'])
            self.assertEqual(probe['argument_map'], [2, 1, 0])
        incompatible = (('unsigned *', 'unsigned int *'), ('void **', 'int **'), ('int', 'void *'))
        for source, target in incompatible:
            with self.subTest(source=source, target=target), self.assertRaisesRegex(ValueError, 'D_PROV_PRXLATOR'):
                provider_declarations(f'provider fixture {{ probe hit({source} value) : ({target} value); }};')

    def test_grouped_typedefs_keep_alias_names_layers_and_left_to_right_layout(self):
        source = """
            typedef unsigned short count_t, *count_ptr_t, bins_t[sizeof(count_t) + 1];
            struct context { uint32_t marker; };
            typedef struct context *context_handle_t, context_object_t, **context_list_t;
            typedef context_object_t *later_handle_t, *context_array_t[2];
            struct reading { count_t count; count_ptr_t address; bins_t bins; uint32_t tail; };
            translator struct reading <count_t input> {
                count = input; address = (count_ptr_t)(uintptr_t)input; tail = input + 2;
            };
            provider fixture {
                probe phase__start(count_t value) : (struct reading value);
                probe identities(count_t, count_ptr_t, bins_t, context_handle_t, context_list_t,
                                 later_handle_t, context_array_t);
                probe layout(int[sizeof(struct reading)], int[1 + offsetof(struct reading, address)],
                             int[1 + offsetof(struct reading, bins)], int[1 + offsetof(struct reading, tail)],
                             int[sizeof(bins_t)], int[sizeof(context_array_t)], int[sizeof(context_object_t)]);
            };
        """
        pair = ('count_t', 'struct reading')
        members = (TranslatorMember('count', 1, 2, (0x0e010002, 0x23000002), ()),
                   TranslatorMember('address', 3, 4, (0x0e010002, 0x23000002), ()),
                   TranslatorMember('tail', 1, 4, (0x0e010002, 0x25000003, 0x07020302, 0x23000002), (2,)))
        providers, translators = parse_provider_file(source, compiled={pair: members})
        identities = ('count_t', 'count_ptr_t', 'bins_t', 'context_handle_t', 'context_list_t',
                      'later_handle_t', 'context_array_t')
        layout = ('int [20]', 'int [5]', 'int [9]', 'int [17]', 'int [6]', 'int [8]', 'int [4]')
        self.assertEqual(providers['fixture']['identities'], identities)
        self.assertEqual(providers['fixture']['layout'], layout)
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                sites.extend(('fixture', probe, probe, int(thumb), False, probe)
                             for probe in ('identities', 'layout'))
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(saved[pair], members)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probes = {probe['name']: probe for probe in provider['probes']}
                self.assertEqual(probes['identities']['native_types'], list(identities))
                self.assertEqual(probes['layout']['native_types'], list(layout))
                self.assertEqual(probes['phase-start']['translated_types'], ['struct reading'])

    def test_grouped_typedefs_refuse_invalid_and_not_yet_visible_names(self):
        suffix = 'provider fixture { probe hit(int); };'
        for declaration, diagnostic in (
                ('typedef uint16_t first_t[sizeof(second_t)], second_t;', 'Unknown Vita sizeof'),
                ('typedef uint16_t first_t, *first_t;', 'invalid Vita typedef'),
                ('typedef uint16_t first_t, uint32_t;', 'invalid Vita typedef'),
                ('typedef uint16_t first_t, ;', 'expected a declarator'),
                ('typedef uint16_t first_t, const *second_t;', 'expected a declarator'),
                ('typedef uint16_t first_t, int second_t;', 'typedef base must be a supported integer type')):
            with self.subTest(declaration=declaration), self.assertRaisesRegex(ValueError, diagnostic):
                provider_declarations(declaration + suffix)
        with self.assertRaisesRegex(ValueError, 'supported 32-bit arguments'):
            provider_declarations('typedef void *pointer_t, incomplete_t; '
                                  'provider fixture { probe hit(incomplete_t); };')

    def test_inline_typedef_groups_keep_stock_named_and_anonymous_pointer_metadata(self):
        for kind, fields in (('struct', 'uint32_t code;'), ('union', 'uint32_t code; uint16_t other;'),
                             ('enum', 'One = 1, Two = 2')):
            for tag in ('', ' record'):
                wire_base = f'{kind} record' if tag else f'{kind} '
                for aliases in ('node_t, *handle_t, rows_t[Two]' if kind == 'enum' else
                                'node_t, *handle_t, rows_t[2]',
                                '*handle_t, node_t, rows_t[2]', 'rows_t[2], *handle_t, node_t'):
                    source = f'typedef {kind}{tag} {{ {fields} }} {aliases};' + """
                        provider fixture { probe hit(handle_t, rows_t, node_t *, node_t **,
                            int[sizeof(node_t)], int[sizeof(rows_t)], int[sizeof(handle_t)]); };
                    """
                    with self.subTest(kind=kind, tag=tag, aliases=aliases):
                        self.assertEqual(provider_declarations(source)['fixture']['hit'],
                                         ('handle_t', 'rows_t', wire_base + ' *', wire_base + ' **',
                                          'int [4]', 'int [8]', 'int [4]'))

    def test_inline_typedef_groups_bind_anonymous_pointer_translator_exports(self):
        source = """
            typedef struct { uint8_t lane; uint32_t total; } *reading_handle_t, reading_t, reading_rows_t[2];
            typedef enum { Idle = 2, Busy = 4 } *phase_handle_t, phase_t, phase_rows_t[2];
            translator reading_t <phase_t input> { lane = input; total = input + 2; };
            provider fixture {
                probe phase__start(phase_t input) : (reading_t *input);
                probe layout(int[sizeof(reading_rows_t)], int[sizeof(phase_rows_t)], int[1 + offsetof(reading_t, total)]);
            };
        """
        pair = ('phase_t', 'reading_t')
        members = (TranslatorMember('lane', 1, 1, (0x0e010002, 0x23000002), ()),
                   TranslatorMember('total', 1, 4, (0x0e010002, 0x25000003, 0x07020302, 0x23000002), (2,)))
        providers, translators = parse_provider_file(source, compiled={pair: members})
        self.assertEqual(providers['fixture']['layout'], ('int [16]', 'int [8]', 'int [5]'))
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(saved[pair], members)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probe, = provider['probes']
                self.assertEqual(probe['native_types'], ['phase_t'])
                self.assertEqual(probe['translated_types'], ['struct  *'])

    def test_inline_typedef_groups_keep_distinct_anonymous_types_and_reject_invalid_siblings(self):
        definitions = ('typedef struct { int x; } *one_ptr_t, one_t; '
                       'typedef struct { int x; } *two_ptr_t, two_t; ')
        result = provider_declarations(definitions + 'provider fixture { probe hit(one_ptr_t, two_ptr_t); };')
        self.assertEqual(result['fixture']['hit'], ('one_ptr_t', 'two_ptr_t'))
        with self.assertRaisesRegex(ValueError, 'Ambiguous Vita anonymous pointer spelling'):
            provider_declarations(definitions + 'provider fixture { probe hit(one_t *, two_t *); };')
        view = 'provider fixture { probe hit(one_ptr_t value) : (two_ptr_t value); };'
        self.assertEqual(provider_declarations(definitions + view)['fixture']['hit'].translated, ('two_ptr_t',))
        with self.assertRaisesRegex(ValueError, 'D_PROV_PRXLATOR'):
            provider_declarations(definitions.replace('int x; } *two_ptr_t', 'short x; } *two_ptr_t') + view)
        for declaration, diagnostic in (
                ('typedef struct point { int x; } first_t, *first_t;', 'invalid Vita typedef'),
                ('typedef struct point { int x; } first_t[sizeof(second_t)], second_t;', 'Unknown Vita sizeof'),
                ('typedef struct point { int x; } first_t, second_t[0];', 'array dimension'),
                ('typedef enum point { One } first_t, ;', 'Expected a declarator'),
                ('enum point { Zero }; typedef enum point { One } first_t, second_t;', 'invalid Vita enum')):
            with self.subTest(declaration=declaration), self.assertRaisesRegex(ValueError, diagnostic):
                provider_declarations(declaration + ' provider fixture { probe hit(int); };')

    def test_qualified_inline_definitions_preserve_native_layout_and_translator_descriptors(self):
        source = """
            typedef const struct slot { uint16_t small; uint32_t total; }
                volatile slot_t, *restrict slot_ptr_t, slot_rows_t[2];
            typedef const union { uint32_t code; uint16_t flags; } *volatile opaque_link_t;
            typedef enum phase { Quiet = 1, Levels = 3 } const phase_rows_t[Levels];
            struct report {
                uint8_t prefix;
                volatile union cell { uint16_t low; uint32_t wide; } const nested, *restrict selected, history[2];
                const volatile enum label { Cold = 1, Hot = 2 } phase, *volatile phase_link, steps[Hot];
                slot_ptr_t address;
                opaque_link_t opaque_ref;
            };
            translator struct report <uint32_t input> {
                selected = (void *)(uintptr_t)input; phase = input + 1;
                phase_link = (void *)(uintptr_t)(input + 2); address = (void *)(uintptr_t)(input + 3);
                opaque_ref = (void *)(uintptr_t)(input + 4);
            };
            provider fixture {
                probe phase__start(uint32_t word) : (struct report word);
                probe layout(slot_t *, union cell *, enum label *, opaque_link_t, phase_rows_t,
                             int[sizeof(struct report)], int[sizeof(slot_rows_t)], int[sizeof(phase_rows_t)],
                             int[1 + offsetof(struct report, phase)], int[1 + offsetof(struct report, opaque_ref)]);
            };
        """
        pair = ('uint32_t', 'struct report')
        field_kinds = [('selected', 3), ('phase', 8), ('phase_link', 3), ('address', 3), ('opaque_ref', 3)]
        compiled = {pair: tuple(TranslatorMember(name, kind, 4, (0x0e010002, 0x23000002), ())
                                for name, kind in field_kinds)}
        providers, translators = parse_provider_file(source, compiled=compiled)
        layout = ('struct slot *', 'union cell *', 'enum label *', 'opaque_link_t', 'phase_rows_t',
                  'int [44]', 'int [16]', 'int [12]', 'int [21]', 'int [41]')
        self.assertEqual(providers['fixture']['layout'], layout)
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                sites.append(('fixture', 'layout', 'layout_site', int(thumb), False, 'layout_site'))
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(saved, compiled)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probes = {probe['name']: probe for probe in provider['probes']}
                self.assertEqual(probes['layout']['native_types'], list(layout))
                self.assertEqual(probes['phase-start']['translated_types'], ['struct report'])

    def test_single_inline_derived_typedefs_keep_alias_names_at_each_qualifier_position(self):
        for declaration, arguments, expected in (
                ('typedef struct { uint16_t value; } *handle_t;', 'handle_t, int[sizeof(handle_t)]',
                 ('handle_t', 'int [4]')),
                ('typedef union { uint32_t wide; uint16_t low; } rows_t[2];', 'rows_t, int[sizeof(rows_t)]',
                 ('rows_t', 'int [8]')),
                ('typedef enum { One=1, Many=3 } *links_t[Many];', 'links_t, int[sizeof(links_t)]',
                 ('links_t', 'int [12]')),
                ('const typedef struct node { uint16_t value; } volatile **handle_t;',
                 'handle_t, struct node **, int[sizeof(handle_t)]', ('handle_t', 'struct node **', 'int [4]')),
                ('typedef const struct { uint8_t value; } node_t;', 'node_t *, int[sizeof(node_t)]',
                 ('node_t *', 'int [1]')),
                ('const struct node { uint16_t value; } volatile; enum phase { Begin=1 } const;',
                 'struct node *, enum phase, int[sizeof(struct node)]', ('struct node *', 'enum phase', 'int [2]'))):
            with self.subTest(declaration=declaration):
                result = provider_declarations(declaration + f' provider fixture {{ probe hit({arguments}); }};')
                self.assertEqual(result['fixture']['hit'], expected)
        for declaration, diagnostic in (
                ('typedef const union node { uint16_t low; } node_t, volatile *handle_t;', 'Expected a declarator'),
                ('struct outer { const struct { uint8_t field; }; };', 'aggregate member requires a name'),
                ('typedef enum { One } const;', 'at least one typedef name')):
            with self.subTest(declaration=declaration), self.assertRaisesRegex(ValueError, diagnostic):
                provider_declarations(declaration + ' provider fixture { probe hit(int); };')

    def test_function_typedefs_preserve_callback_layout_and_registered_pointer_members(self):
        source = """
            typedef int callback_t(uint32_t value), completion_t(void);
            typedef callback_t alternate_t;
            typedef callback_t *callback_ptr_t, *callbacks_t[3];
            typedef callback_ptr_t *callback_chain_t;
            struct reading { callback_ptr_t selected; callbacks_t rows; callback_chain_t next; uint16_t flags; };
            translator struct reading <uint32_t input> {
                selected = (callback_ptr_t)(uintptr_t)input;
                next = (callback_chain_t)(uintptr_t)(input + 1);
                flags = input + 2;
            };
            provider fixture {
                probe phase__start(uint32_t word) : (struct reading word);
                probe identities(callback_t *, callback_ptr_t *, alternate_t **, callback_ptr_t *, completion_t *[2],
                                 callbacks_t, callback_chain_t, int[sizeof(callbacks_t)], int[sizeof(struct reading)],
                                 int[1 + offsetof(struct reading, next)]);
            };
        """
        pair = ('uint32_t', 'struct reading')
        fields = [('selected', 3, 4), ('next', 3, 4), ('flags', 1, 2)]
        compiled = {pair: tuple(TranslatorMember(*field, (0x0e010002, 0x23000002), ()) for field in fields)}
        providers, translators = parse_provider_file(source, compiled=compiled)
        identities = ('int (*)()', 'callback_ptr_t *', 'int (**)()', 'callback_ptr_t *', 'int (*[2])()',
                      'callbacks_t', 'callback_chain_t', 'int [12]', 'int [22]', 'int [17]')
        self.assertEqual(providers['fixture']['identities'], identities)
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                sites.append(('fixture', 'identities', 'types_site', int(thumb), False, 'types_site'))
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(saved, compiled)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probes = {probe['name']: probe for probe in provider['probes']}
                self.assertEqual(probes['identities']['native_types'], list(identities))
                self.assertEqual(probes['phase-start']['translated_types'], ['struct reading'])

    def test_function_typedef_aliases_reuse_stock_pointer_types_in_source_order(self):
        definitions = 'typedef void (callback_t)(uint32_t value); typedef callback_t *pointer_t; '
        for signature, expected in (
                ('pointer_t *, callback_t **, pointer_t *, callback_t ***, pointer_t **',
                 ('pointer_t *', 'int (**)()', 'pointer_t *', 'int (***)()', 'pointer_t **')),
                ('int (**seed)(int), pointer_t *, callback_t **, pointer_t **',
                 ('int (**)()', 'int (**)()', 'int (**)()', 'int (***)()')),
                ('callback_t *[3], callback_t **[4]', ('int (*[3])()', 'int (**[4])()'))):
            with self.subTest(signature=signature):
                providers = provider_declarations(definitions + f'provider fixture {{ probe hit({signature}); }};')
                self.assertEqual(providers['fixture']['hit'], expected)
        extra = provider_declarations('typedef uint32_t (plain_t); struct holder { uint16_t (value); }; '
                                      'provider fixture { probe hit(plain_t, int[sizeof(struct holder)]); };')
        self.assertEqual(extra['fixture']['hit'], ('plain_t', 'int [2]'))
        for tail, diagnostic in (
                ('provider fixture { probe hit(callback_t); };', 'supported 32-bit arguments'),
                ('struct holder { callback_t value; }; provider fixture { probe hit(int); };', 'complete type'),
                ('typedef callback_t rows_t[2]; provider fixture { probe hit(rows_t); };', 'array element type'),
                ('typedef int invalid_t(int value, void); provider fixture { probe hit(int); };', 'sole unnamed')):
            with self.subTest(tail=tail), self.assertRaisesRegex(ValueError, diagnostic):
                provider_declarations(definitions + tail)

    def test_abstract_callback_translator_inputs_bind_raw_and_typedef_pointer_slots(self):
        source = """
            typedef int callback_t(uint32_t);
            typedef callback_t *callback_ptr_t;
            typedef callback_t **callback_chain_t;
            struct output { uintptr_t bits; callback_ptr_t retained; uint32_t adjusted; };
            struct nested { uintptr_t bits; callback_chain_t retained; };
            translator struct output <int (*)(uint32_t) input> {
                bits = (uintptr_t)input; retained = input; adjusted = (uintptr_t)input + 2;
            };
            translator struct nested <void (**)(unsigned long, ...) input> {
                bits = (uintptr_t)input + 1; retained = input;
            };
            provider fixture {
                probe phase__start(callback_ptr_t word) : (struct output word);
                probe chain(callback_chain_t word) : (struct nested word);
                probe types(callback_t *, int (**raw)(uint32_t), int[sizeof(callback_ptr_t)],
                            int[sizeof(callback_chain_t)]);
            };
        """
        output, nested = ('int (*)()', 'struct output'), ('int (**)()', 'struct nested')
        layouts = {output: [('bits', 1), ('retained', 3), ('adjusted', 1)],
                   nested: [('bits', 1), ('retained', 3)]}
        compiled = {pair: tuple(TranslatorMember(name, kind, 4, (0x0e010002, 0x23000002), ())
                                for name, kind in members) for pair, members in layouts.items()}
        providers, translators = parse_provider_file(source, compiled=compiled)
        self.assertEqual(providers['fixture']['phase-start'].translator_refs, (output,))
        self.assertEqual(providers['fixture']['chain'].translator_refs, (nested,))
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                sites.extend(('fixture', probe, probe, int(thumb), False, probe) for probe in ('chain', 'types'))
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(saved, compiled)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probes = {probe['name']: probe for probe in provider['probes']}
                self.assertEqual(probes['types']['native_types'], ['int (*)()', 'int (**)()', 'int [4]', 'int [4]'])
                self.assertEqual(probes['phase-start']['native_types'], ['callback_ptr_t'])
                self.assertEqual(probes['chain']['native_types'], ['callback_chain_t'])

    def test_abstract_callback_translators_keep_name_and_single_word_guards(self):
        source = ('struct output {{ uintptr_t bits; }}; '
                  'translator struct output <{parameter}> {{ bits=(uintptr_t)input; }}; '
                  'provider fixture {{ probe hit(int value); }};')
        with self.assertRaisesRegex(ValueError, 'pointer translator input requires --compiler'):
            parse_provider_file(source.format(parameter='const int (* const)(const char *, ...) input'))
        for parameter, expected in (
                ('int (*input)(uint32_t)', 'translator input type and name'),
                ('int (*named)(uint32_t) input', 'translator input type and name'),
                ('int (*)(uint32_t)', 'translator input type and name'),
                ('int (*[2])(uint32_t) input', 'single-word integer input or 32-bit pointer'),
                ('int (*)(int, void) input', 'sole unnamed function parameter')):
            with self.subTest(parameter=parameter), self.assertRaisesRegex(ValueError, expected):
                parse_provider_file(source.format(parameter=parameter), compiled={})

    def test_floating_pointees_use_pointer_slots_and_preserve_typedef_names(self):
        declarations = """
            typedef float sample_t;
            typedef sample_t *sample_pointer;
            typedef double weight_t;
        """
        providers = provider_declarations(declarations + """
            provider fixture {
                probe phase__start(sample_pointer lane, weight_t **weights, long double *series)
                        : (double **weights, float *lane, void *series);
            };
        """)
        data, _ = object_file(thumb=True)
        _, sites = patch_provider_sites(data, providers)
        dof, _ = registration_for_providers(providers, sites)
        provider, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
        probe, = provider['probes']
        self.assertEqual(probe['native_types'], ['sample_pointer', 'weight_t **', 'long double *'])
        self.assertEqual(probe['translated_types'], ['double **', 'float *', 'void *'])
        self.assertEqual(probe['argument_map'], [1, 0, 2])
        for invalid in ('float', 'sample_t', 'double', 'long double'):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, 'supported 32-bit arguments'):
                provider_declarations(declarations + f'provider fixture {{ probe hit({invalid}); }};')

    def test_qualified_arrays_and_callbacks_use_stock_ctf_names_and_maps(self):
        providers, translators = parse_provider_file("""
            typedef volatile unsigned int word_t;
            typedef unsigned int vector_t[4];
            typedef void (*notify_t)(const int *, unsigned int);
            provider fixture {
                probe phase__start(vector_t samples, notify_t ready, word_t *const *slots)
                     : (int (*ready)(unsigned int, const int *), unsigned int *samples,
                        unsigned int **slots);
            };
        """)
        self.assertEqual(translators, {})
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                data, _ = object_file(thumb=thumb)
                _, sites = patch_provider_sites(data, providers)
                dof, _ = registration_for_providers(providers, sites)
                provider, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
                probe, = provider['probes']
                self.assertEqual(probe['native_types'], ['vector_t', 'notify_t', 'word_t **'])
                self.assertEqual(probe['translated_types'], ['int (*)()', 'unsigned int *', 'unsigned int **'])
                self.assertEqual(probe['argument_map'], [1, 0, 2])

    def test_array_dimensions_and_function_pointer_depth_are_preserved(self):
        providers = provider_declarations("""
            provider fixture {
                probe phase__start(uint32_t *volatile *area, int grid[][0x2U], int (*matrix)[3],
                                   void (**callbacks)(int, long));
            };
        """)
        data, _ = object_file()
        _, sites = patch_provider_sites(data, providers)
        dof, _ = registration_for_providers(providers, sites)
        row, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
        probe, = row['probes']
        types = ['uint32_t **', 'int [0][2]', 'int *[3]', 'int (**)()']
        self.assertEqual(probe['native_types'], types)
        self.assertEqual(probe['translated_types'], types)
        self.assertEqual(probe['argument_map'], [0, 1, 2, 3])
        for unsupported in ('int row[4][]', 'int row[-1]', 'int row[4294967296]',
                            'int row[string]', 'void (*fn)(void, int)', 'int (*fn)(int x, long x)'):
            with self.subTest(unsupported=unsupported), self.assertRaises(ValueError):
                provider_declarations(f'provider fixture {{ probe hit({unsupported}); }};')
        for source in ('typedef void elem_t;', 'typedef int elem_t[];', 'typedef struct missing elem_t;'):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, 'Unsupported Vita array element'):
                provider_declarations(source + 'provider fixture { probe hit(elem_t items[4]); };')

    def test_array_views_ignore_only_the_outer_extent(self):
        providers, _ = parse_provider_file('provider fixture { probe hit(int grid[3][2]) : (int grid[0x4][2]); };')
        self.assertEqual(providers['fixture']['hit'].mapping, (0,))
        for native, output in (('int grid[3][2]', 'int grid[4][3]'),
                               ('int grid[3][2]', 'int *grid'),
                               ('int (**fn)(int)', 'int (*fn)(int)')):
            with self.subTest(native=native, output=output), self.assertRaisesRegex(ValueError, 'D_PROV_PRXLATOR'):
                provider_declarations(f'provider fixture {{ probe hit({native}) : ({output}); }};')

    def test_array_bounds_use_stock_integral_constant_folding(self):
        provider, probes = provider_source("""
            enum limits { LOW = 3, HIGH = 5 };
            typedef unsigned int storage_t[1U << LOW];
            provider fixture {
                probe phase__start(int plus[2 + 3 * 4], int shift[(1U << 3) | 2],
                    int select[(LOW < HIGH) ? HIGH : 2], int bits[(~0U >> 63) + 1],
                    int sizes[sizeof(uint32_t) + sizeof(int *)], int narrow[(unsigned char)258],
                    int alias_size[sizeof(storage_t)], int signed_cast[((long long)0xffffffffU) + 3],
                    int nested_size[sizeof(int[1 + 2])]);
            };
        """)
        dof, _ = registration_dof(provider, probes, [('phase-start', 'callsite', 0, False)])
        row, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
        expected = [14, 10, 5, 2, 8, 2, 32, 2, 12]
        self.assertEqual(row['probes'][0]['native_types'], [f'int [{extent}]' for extent in expected])
        for invalid in ('1 / 0', '1 << 64', '0xffffffffU + 1', 'unknown(4)', 'sizeof(int *[]) + 1',
                        '-1', '1--2', '++3', '2 + const 3', '18446744073709551616ULL'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                provider_declarations(f'provider fixture {{ probe hit(int array[{invalid}]); }};')

    def test_callback_arrays_and_nested_declarators_preserve_sdk_type_names(self):
        providers = provider_declarations("""
            typedef int (*handler_t)(int, const int *);
            typedef int (*handler_vector[2 + 1])(int);
            provider fixture {
                probe phase__start(int (*item[2 + 1])(int), void (**table[2])(long),
                                  handler_t aliased[1U << 1], handler_vector saved,
                                  int (*items[][2])(int), int (*matrix[2])[3],
                                  int (*(*generate)(int))(long));
            };
        """)
        inputs = ['int (*[3])()', 'int (**[2])()', 'handler_t [2]', 'handler_vector',
                  'int (*[0][2])()', 'int *[2][3]', 'int (*)()']
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                data, _ = object_file(thumb=thumb)
                _, sites = patch_provider_sites(data, providers)
                dof, _ = registration_for_providers(providers, sites)
                row, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
                probe, = row['probes']
                self.assertEqual(probe['native_types'], inputs)
                self.assertEqual(probe['translated_types'], inputs)
                self.assertEqual(probe['argument_map'], list(range(len(inputs))))
        for native, expected in (('int (*parts[2])(int)', (1, 0)),
                                 ('int (*parts[2][3])(int)', None)):
            source = ('provider fixture { probe hit(' + native + ', int bounds[2 * 2]) '
                      ': (int *bounds, int (**parts)(long)); };')
            if expected is None:
                with self.assertRaisesRegex(ValueError, 'D_PROV_PRXLATOR'):
                    provider_declarations(source)
            else:
                self.assertEqual(provider_declarations(source)['fixture']['hit'].mapping, expected)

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
                ('typedef unknown_t word;', 'supported integer type'),
                ('typedef unsigned int word; typedef int word;', 'invalid Vita typedef'),
                ('typedef unsigned int uint32_t;', 'invalid Vita typedef'),
                ('enum state { UNREACHABLE = 2147483648 };', 'exceeds signed 32-bit range'),
                ('enum state { LAST = 2147483647, OVERFLOW = LAST + 1 };', 'exceeds signed 32-bit range'),
                ('enum state { SAME, SAME };', 'invalid enumerator'),
                ('enum state { COMPLEX = unknown_value + 4 };', 'Expected an integral constant'),
                ('enum state { IDLE }; enum state { ACTIVE };', 'invalid Vita enum')):
            with self.subTest(declarations=declarations), self.assertRaisesRegex(ValueError, expected):
                provider_declarations(declarations + ' provider fixture { probe hit(int); };')
        with self.assertRaisesRegex(ValueError, 'up to 10 supported 32-bit arguments'):
            provider_declarations('provider fixture { probe hit(enum undeclared); };')

    def test_character_constants_match_sdk_integer_tokens_without_consuming_delimiters(self):
        for literal, value in (
                ("'A'", 65), ("'AB'", 0x4142), ("'ABCDEFGH'", 0x4142434445464748),
                ("'{'", 123), ("';'", 59), ("','", 44), ("'//'", 0x2f2f), ("'/*'", 0x2f2a),
                (r"'\n'", 10), (r"'\377'", 255), (r"'\x4142'", 66), (r"'\x'", 0),
                (r"'\e'", 0x5c65), (r"'\''", 0x5c27), ("'é'", 0xc3a9)):
            with self.subTest(literal=literal):
                source = (f"/* Ignore 'bad' here. */ provider fixture {{ probe hit(int[1+({literal} == {value}ull)]); }};"
                          " // Ignore another 'bad' literal.")
                self.assertEqual(provider_declarations(source)['fixture']['hit'], ('int [2]',))
        for literal, error in (("''", 'one to eight'), ("'ABCDEFGHI'", 'one to eight'),
                               (r"'\377ABCDEFG'", 'signed 64-bit'), ("'A''B'", 'integral constant')):
            with self.subTest(literal=literal), self.assertRaisesRegex(ValueError, error):
                provider_declarations(f'provider fixture {{ probe hit(int[{literal}]); }};')
        with self.assertRaisesRegex(ValueError, 'signed 32-bit range'):
            provider_declarations("enum tag { Wide='ABCDE' }; provider fixture { probe hit(int); };")

    def test_character_bounds_preserve_enum_and_translator_layout_in_saved_registration(self):
        source = r"""
            enum event { Open = 'OP', Close = 'CL', Delimiter = ',', Break = '\n', Marker = '}' };
            typedef uint8_t byte_t[1 + (Delimiter & 3)];
            struct bucket { uint8_t tag; byte_t row[1 + (';' & 3)]; uint16_t key; uint32_t flags; };
            translator struct bucket <uint32_t input> { key = input + ('AB' & 255); flags = input + ('/*' & 255); };
            provider fixture {
                probe phase__start(uint32_t word) : (struct bucket word);
                probe layout(enum event, int[sizeof(struct bucket)], int[1 + offsetof(struct bucket, key)],
                             int['{' - 'A'], int[1 + ('//' & 15)], int[1 + (',' & 31)], int[1 + ('\e' & 255)]);
            };
        """
        pair = ('uint32_t', 'struct bucket')
        words = (0x0e010002, 0x25000003, 0x07020302, 0x23000002)
        compiled = {pair: (TranslatorMember('key', 1, 2, words, (66,)),
                           TranslatorMember('flags', 1, 4, words, (42,)))}
        providers, translators = parse_provider_file(source, compiled=compiled)
        expected = ('enum event', 'int [12]', 'int [7]', 'int [58]', 'int [16]', 'int [13]', 'int [102]')
        self.assertEqual(providers['fixture']['layout'], expected)
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                sites.append(('fixture', 'layout', 'layout_site', int(thumb), False, 'layout_site'))
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(saved, compiled)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probes = {probe['name']: probe for probe in provider['probes']}
                self.assertEqual(probes['layout']['native_types'], list(expected))
                self.assertEqual(probes['phase-start']['translated_types'], ['struct bucket'])

    def test_sdk_ilp32_integer_spellings_keep_declared_types_and_one_word_slots(self):
        providers = provider_declarations("""
            typedef intptr_t object_id;
            provider fixture {
                probe phase__start(const signed short int lane, unsigned long int word,
                                   size_t size, pid_t pid, int8_t byte, uint16_t flags, object_id id);
            };
        """)
        data, _ = object_file()
        _, sites = patch_provider_sites(data, providers)
        dof, _ = registration_for_providers(providers, sites)
        provider, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
        probe, = provider['probes']
        types = ['signed short', 'unsigned long', 'size_t', 'pid_t', 'int8_t', 'uint16_t', 'object_id']
        self.assertEqual(probe['native_types'], types)
        self.assertEqual(probe['translated_types'], types)
        self.assertEqual(probe['argument_map'], list(range(len(types))))

    def test_integer_specifiers_follow_sdk_type_order_without_changing_the_abi(self):
        for spelling, expected in (
                ('unsigned int', 'unsigned int'), ('signed int', 'signed int'),
                ('signed char', 'signed char'), ('unsigned char', 'unsigned char'),
                ('short int', 'short'), ('long int', 'long'),
                ('unsigned long int', 'unsigned long'), ('signed short int', 'signed short'),
                ('unsigned long long int', 'unsigned long long'), ('signed long long int', 'signed long long'),
                ('unsigned short', 'unsigned short'), ('signed long', 'signed long')):
            for words in sorted(set(permutations(spelling.split()))):
                source = ' '.join(words)
                with self.subTest(source=source):
                    probes = provider_declarations(f'provider fixture {{ probe hit({source} *); }};')
                    self.assertEqual(probes['fixture']['hit'], (expected + ' *',))

        for spelling in ('short long', 'signed unsigned int', 'char int', 'int int', 'long long long',
                         'short char', 'uint32_t unsigned', 'unsigned long double', 'void int', 'float int'):
            with self.subTest(spelling=spelling), self.assertRaisesRegex(ValueError, 'known Vita base type|declarator'):
                provider_declarations(f'provider fixture {{ probe hit({spelling} *); }};')
        with self.assertRaisesRegex(ValueError, 'native values occupy one 32-bit word'):
            provider_declarations('provider fixture { probe hit(int long signed long); };')

    def test_reordered_integer_type_tags_bind_fresh_and_saved_scalar_translators(self):
        source = """
            typedef int unsigned long counter_word;
            struct reading { char signed low; int unsigned short flags; long int unsigned count; };
            translator struct reading <long unsigned int input> {
                low = (char signed)input; flags = (short int unsigned)input; count = input + 3;
            };
            provider fixture {
                probe phase__start(counter_word value) : (struct reading value);
                probe layout(int[sizeof(struct reading)], int[1 + offsetof(struct reading, flags)],
                             int[1 + offsetof(struct reading, count)]);
            };
        """
        pair = ('unsigned long', 'struct reading')
        compiled = {pair: tuple(TranslatorMember(name, 1, width, (0x0e010002, 0x23000002), ())
                                for name, width in (('low', 1), ('flags', 2), ('count', 4)))}
        providers, translators = parse_provider_file(source, compiled=compiled)
        self.assertEqual(providers['fixture']['layout'], ('int [8]', 'int [3]', 'int [5]'))
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(saved, compiled)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probe, = provider['probes']
                self.assertEqual(probe['native_types'], ['counter_word'])
                self.assertEqual(probe['translated_types'], ['struct reading'])

    def test_wide_metadata_view_uses_only_one_available_unsigned_register_word(self):
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                providers = provider_declarations("""
                    typedef uint64_t reported_size;
                    typedef size_t size_word;
                    provider fixture {
                        probe phase__start(uint32_t sample, size_word sz, ulong_t tag)
                                : (reported_size sz, uint64_t sample, long long int tag);
                    };
                """)
                data, _ = object_file(thumb=thumb)
                _, sites = patch_provider_sites(data, providers)
                dof, _ = registration_for_providers(providers, sites)
                provider, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
                probe, = provider['probes']
                self.assertEqual(probe['native_types'], ['uint32_t', 'size_word', 'ulong_t'])
                self.assertEqual(probe['translated_types'], ['reported_size', 'uint64_t', 'long long'])
                self.assertEqual(probe['argument_map'], [1, 0, 2])
        for native, results, error in (
                ('reported_size x', 'reported_size x', 'native values occupy one 32-bit word'),
                ('int32_t x', 'uint64_t x', '64-bit view requires an unsigned native register argument'),
                ('int16_t x', 'uint64_t x', '64-bit view requires an unsigned native register argument'),
                ('int8_t x', 'int64_t x', '64-bit view requires an unsigned native register argument'),
                ('uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t x', 'uint64_t x',
                 '64-bit view requires an unsigned native register argument'),
                ('uint32_t x', 'uint32_t x, uint32_t x, uint32_t x, uint32_t x, uint32_t x, uint64_t x',
                 'one of the first five output slots')):
            with self.subTest(native=native, results=results), self.assertRaisesRegex(ValueError, error):
                provider_declarations('typedef uint64_t reported_size; '
                                      f'provider fixture {{ probe hit({native}) : ({results}); }};')

    def test_unsigned_subword_register_arguments_can_widen(self):
        providers = provider_declarations("""
            provider fixture {
                probe phase__start(uint32_t head, uint8_t byte, uint16_t half, unsigned char tail)
                    : (int64_t half, uint64_t tail, uint64_t byte, uint32_t head);
            };
        """)
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                raw, _ = object_file(thumb=thumb)
                _, sites = patch_provider_sites(raw, providers)
                dof, _ = registration_for_providers(providers, sites)
                row, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
                probe, = row['probes']
                self.assertEqual(probe['native_types'], ['uint32_t', 'uint8_t', 'uint16_t', 'unsigned char'])
                self.assertEqual(probe['translated_types'], ['int64_t', 'uint64_t', 'uint64_t', 'uint32_t'])
                self.assertEqual(probe['argument_map'], [2, 3, 1, 0])

    def test_aggregate_size_and_compound_enum_bounds_use_sdk_ctf_layout(self):
        declarations = """
            struct record { uint8_t lead; uint32_t word; uint8_t tail; };
            struct nested { uint8_t lead; struct record item; uint8_t tail; };
            union alternatives { uint64_t word; uint8_t area[9]; };
            struct combined { uint8_t lead; union alternatives values; uint8_t tail; };
            typedef struct combined combined_t;
            typedef struct record records_t[2];
            enum limits { LAST = 2147483647, WRAPPED, COUNT = (WRAPPED < 0 ? 1 : 2) + sizeof(records_t) };
            provider fixture {
                probe phase__start(int[sizeof(struct record)], int[sizeof(struct nested)],
                    int[sizeof(struct combined)], int[COUNT], union alternatives *,
                    int[offsetof(combined_t, tail)], int[offsetof(union alternatives, area) + 1],
                    int[((1 - offsetof(struct record, word)) / 2) < 0 ? 3 : 4]);
            };
        """
        providers = provider_declarations(declarations)
        expected = ['int [9]', 'int [11]', 'int [18]', 'int [19]', 'union alternatives *',
                    'int [17]', 'int [1]', 'int [3]']
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                dof, _ = registration_for_providers(providers, sites)
                row, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
                probe, = row['probes']
                self.assertEqual(probe['native_types'], expected)
                self.assertEqual(probe['offsets'], [int(thumb)])
        for malformed, expected in (
                ('struct nested { struct opaque value; };', 'named member of complete type'),
                ('struct nested { uint32_t values[]; };', 'named member of complete type'),
                ('enum offset { BAD = offsetof(struct record, missing) };', 'Unknown Vita offsetof member'),
                ('provider noabi { probe rejected(struct record); };', 'supported 32-bit arguments')):
            with self.subTest(malformed=malformed), self.assertRaisesRegex(ValueError, expected):
                provider_declarations('struct record { uint32_t value; }; ' + malformed)

    def test_bitfields_use_encoded_ctf_width_and_previous_bit_end(self):
        declarations = """
            enum widths { SHORT_WIDTH = 1 + 2, WIDE_WIDTH = 16 + 1 };
            struct bits {
                uint8_t prefix;
                unsigned int low : SHORT_WIDTH;
                unsigned int wide : WIDE_WIDTH;
                unsigned int : 0;
                unsigned int : SHORT_WIDTH > 0 ? 5 : 1;
                unsigned int exact : 8;
                uint16_t tail;
            };
            union words { unsigned int small : 3; unsigned int big : 17; uint8_t tail; };
            provider fixture {
                probe phase__start(int[sizeof(struct bits)], int[1 + offsetof(struct bits, exact)],
                    int[1 + offsetof(struct bits, tail)], int[sizeof(union words)], struct bits *);
            };
        """
        providers = provider_declarations(declarations)
        self.assertEqual(providers['fixture']['phase-start'],
                         ('int [12]', 'int [9]', 'int [11]', 'int [4]', 'struct bits *'))
        for text, expected in (
                ('unsigned int value : 0', 'invalid bit-field width'),
                ('uint8_t value : 9', 'invalid bit-field width'),
                ('long double value : 4', 'bit-field base must be an integer type')):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, expected):
                provider_declarations(f'struct bits {{ {text}; }}; provider fixture {{ probe hit(int); }};')
        for field in ('low', 'wide'):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'offset of a bit-field'):
                provider_declarations(declarations + f'provider other {{ probe hit(int[offsetof(struct bits, {field})]); }};')

    def test_inline_enum_typedefs_preserve_probe_names_and_scalar_translation(self):
        definitions = """
            typedef enum { Idle = 3, Running, Halted = Running + 7 } phase_t;
            typedef enum public_phase { Cold = 5, Warm, Ready = Warm + 12 } public_phase_t;
            enum { AnonymousCount = 7, AnonymousSlots = AnonymousCount + 2 };
            struct counters { phase_t phase; public_phase_t public_state; int marker; };
        """
        source = definitions + """
            translator struct counters <unsigned int input> {
                phase = input;
                public_state = input + 1;
                marker = input + 9;
            };
            provider fixture {
                probe phase__start(unsigned int value) : (struct counters value);
                probe enums(phase_t, public_phase_t, enum public_phase,
                            int[sizeof(phase_t)], int[sizeof(public_phase_t)], int[AnonymousSlots]);
            };
        """
        providers, translators = parse_provider_file(source)
        expected_types = ['phase_t', 'public_phase_t', 'enum public_phase', 'int [4]', 'int [4]', 'int [9]']
        self.assertEqual(providers['fixture']['enums'], tuple(expected_types))
        pair = ('unsigned int', 'struct counters')
        self.assertEqual([(member.name, member.ctf_kind, member.width) for member in translators[pair]],
                         [('phase', 8, 4), ('public_state', 8, 4), ('marker', 1, 4)])
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                data, _ = object_file(thumb=thumb)
                _, sites = patch_provider_sites(data, providers)
                sites.append(('fixture', 'enums', 'enum_site', int(thumb), False, 'enum_site'))
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                decoded, rows = decode_translator_dof(dof)
                self.assertEqual(decoded[pair], translators[pair])
                provider, = [row for row in rows if row['kind'] == 'provider']
                probes = {probe['name']: probe for probe in provider['probes']}
                self.assertEqual(probes['enums']['native_types'], expected_types)
                self.assertEqual(probes['enums']['argument_map'], list(range(6)))
                self.assertEqual(probes['phase-start']['translated_types'], ['struct counters'])

        aliased, _ = parse_provider_file(definitions + """
            translator struct counters <phase_t value> { marker = value; };
            translator struct counters <enum public_phase value> { marker = value + 1; };
            provider fixture { probe exact(public_phase_t value) : (struct counters value); };
        """)
        self.assertEqual(aliased['fixture']['exact'].translator_refs, (('enum public_phase', 'struct counters'),))

        wrapped = provider_declarations("""
            typedef enum { Last = 2147483647, Wrapped, Next } wrap_t;
            provider fixture {
                probe hit(wrap_t, int[(Wrapped < 0 ? 2 : 3)],
                          int[(Next == -2147483647 ? 4 : 5)]);
            };
        """)
        self.assertEqual(wrapped['fixture']['hit'], ('wrap_t', 'int [2]', 'int [4]'))
        for declaration, diagnostic in (
                ('typedef enum { MissingAlias = 1 };', 'one typedef name'),
                ('enum { Value = 1 } variable;', 'one typedef name'),
                ('typedef enum { Trailing = 1, } trailing_t;', 'invalid enumerator'),
                ('typedef enum { Duplicate = 1, Duplicate = 2 } duplicate_t;', 'invalid enumerator'),
                ('typedef enum { same_t = 1 } same_t;', 'invalid Vita typedef'),
                ('typedef enum { Outside = 2147483648 } overflow_t;', 'exceeds signed 32-bit range'),
                ('enum limits { TooSmall = -2147483649 };', 'exceeds signed 32-bit range')):
            with self.subTest(declaration=declaration), self.assertRaisesRegex(ValueError, diagnostic):
                provider_declarations(declaration + ' provider fixture { probe hit(int); };')

    def test_inline_enum_members_preserve_struct_union_layout_and_dif_types(self):
        source = """
            struct counters {
                uint8_t prefix;
                enum motor_state { ModeIdle = 5, ModeRun = 12 } mode;
                enum { CodeCold = 3, CodeHot, CodeBound = CodeHot + 5 } state;
                uint16_t tail;
            };
            union choices {
                uint8_t prefix;
                enum union_status { UnionIdle = 6, UnionRun } status;
                enum { UnionCold = 8, UnionHot } state;
            };
            translator struct counters <unsigned int input> { mode = input; state = input + 1; };
            translator union choices <unsigned int input> { status = input; state = input + 2; };
            provider fixture {
                probe phase__start(unsigned int value) : (struct counters value);
                probe select(unsigned int value) : (union choices value);
                probe sizes(enum motor_state, enum union_status,
                    int[sizeof(struct counters)], int[1 + offsetof(struct counters, mode)],
                    int[1 + offsetof(struct counters, state)], int[1 + offsetof(struct counters, tail)],
                    int[sizeof(union choices)], int[1 + offsetof(union choices, state)], int[CodeBound]);
            };
        """
        providers, translators = parse_provider_file(source)
        sizes = ('enum motor_state', 'enum union_status', 'int [14]', 'int [5]', 'int [9]',
                 'int [13]', 'int [4]', 'int [1]', 'int [9]')
        self.assertEqual(providers['fixture']['sizes'], sizes)
        self.assertEqual({target: [(m.name, m.ctf_kind, m.width) for m in members]
                          for (_, target), members in translators.items()},
                         {'struct counters': [('mode', 8, 4), ('state', 8, 4)],
                          'union choices': [('status', 8, 4), ('state', 8, 4)]})
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                data, _ = object_file(thumb=thumb)
                _, sites = patch_provider_sites(data, providers)
                sites.extend(('fixture', probe, name, int(thumb), False, name)
                             for probe, name in (('select', 'union_site'), ('sizes', 'size_site')))
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probes = {probe['name']: probe for probe in provider['probes']}
                self.assertEqual(probes['sizes']['native_types'], list(sizes))
                self.assertEqual(probes['phase-start']['translated_types'], ['struct counters'])
                self.assertEqual(probes['select']['translated_types'], ['union choices'])

        pair = ('unsigned int', 'struct counters')
        mode, state = translators[pair]
        for wrong_kind, wrong_size in ((1, 4), (8, 8)):
            invalid = TranslatorMember(mode.name, wrong_kind, wrong_size, mode.instructions, mode.integers)
            with self.assertRaisesRegex(ValueError, 'compiler member .* disagrees with the declared type'):
                parse_provider_file(source, compiled={**translators, pair: (invalid, state)})
        for members, expected in (
                ('enum { NoField = 1 };', 'requires a member declarator'),
                ('enum { EnumArray = 1 } values[0];', 'array dimension'),
                ('enum { EnumBits = 1 } value : 1;', 'bit-field base must be an integer type'),
                ('enum { First = 1 } value; enum { Second = 2 } value;', 'invalid member'),
                ('enum { Same = 1 } left; enum { Same = 2 } right;', 'invalid enumerator'),
                ('enum { Outside = 2147483648 } value;', 'exceeds signed 32-bit range')):
            with self.subTest(members=members), self.assertRaisesRegex(ValueError, expected):
                provider_declarations(f'struct fixture_type {{ {members} }}; provider fixture {{ probe hit(int); }};')

    def test_inline_enum_member_groups_keep_distinct_types_and_exact_translator_widths(self):
        source = """
            struct envelope {
                uint8_t prefix;
                enum state { Init = 1, Slots = 3 } first, *owner, grid[2][Slots];
                enum { Idle = 2, Busy = 5 } *anonymous, phase, rows[2];
                uint16_t tail;
            };
            union mixed {
                enum flag { Cold = 1, Hot = 2 } *known, single, pair[Hot];
                enum { Clean = 3, Dirty = 5 } *hidden, mark, stairs[2][Clean];
                uint8_t fallback;
            };
            struct follower { enum state remembered; enum flag carry; };
            translator struct envelope <uint32_t input> {
                first = input; owner = (void *)(uintptr_t)input;
                anonymous = (void *)(uintptr_t)(input + 1); phase = input + 2; tail = input + 3;
            };
            translator union mixed <uint32_t input> {
                known = (void *)(uintptr_t)input; single = input + 4;
                hidden = (void *)(uintptr_t)(input + 5); mark = input + 6;
            };
            provider fixture {
                probe phase__start(uint32_t word) : (struct envelope word);
                probe mix(uint32_t word) : (union mixed word);
                probe layout(enum state *, enum flag, int[sizeof(struct envelope)], int[sizeof(union mixed)],
                             int[sizeof(struct follower)], int[1 + offsetof(struct envelope, owner)],
                             int[1 + offsetof(struct envelope, grid)], int[1 + offsetof(struct envelope, anonymous)],
                             int[1 + offsetof(struct envelope, phase)], int[1 + offsetof(struct envelope, tail)]);
            };
        """
        fields = {'struct envelope': [('first', 8, 4), ('owner', 3, 4), ('anonymous', 3, 4),
                                      ('phase', 8, 4), ('tail', 1, 2)],
                  'union mixed': [('known', 3, 4), ('single', 8, 4), ('hidden', 3, 4), ('mark', 8, 4)]}
        compiled = {('uint32_t', name): tuple(TranslatorMember(*field, (0x0e010002, 0x23000002), ())
                                             for field in members) for name, members in fields.items()}
        providers, translators = parse_provider_file(source, compiled=compiled)
        layout = ('enum state *', 'enum flag', 'int [54]', 'int [24]', 'int [8]', 'int [9]', 'int [13]',
                  'int [37]', 'int [41]', 'int [53]')
        self.assertEqual(providers['fixture']['layout'], layout)
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                sites.extend(('fixture', probe, probe, int(thumb), False, probe) for probe in ('mix', 'layout'))
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(saved, compiled)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probes = {probe['name']: probe for probe in provider['probes']}
                self.assertEqual(probes['layout']['native_types'], list(layout))
                self.assertEqual(probes['mix']['translated_types'], ['union mixed'])
                self.assertEqual(probes['phase-start']['translated_types'], ['struct envelope'])

    def test_inline_enum_member_groups_refuse_duplicate_tags_and_malformed_siblings(self):
        for declarations, error in (
                ('struct outer { enum { Idle } first, *first; };', 'duplicate or invalid member'),
                ('struct outer { enum { Idle } first, ; };', 'expected a declarator'),
                ('struct outer { enum { Idle } first, const *owner; };', 'expected a declarator'),
                ('struct first { enum state { Idle } one; }; struct second { enum state { Ready } two; };',
                 'Duplicate or invalid Vita enum'),
                ('enum state; struct outer { enum state { Idle } first, *owner; };', 'D_DECL_TYPERED')):
            with self.subTest(declarations=declarations), self.assertRaisesRegex(ValueError, error):
                provider_declarations(declarations + ' provider fixture { probe hit(int); };')

    def test_forward_enum_pointer_spelling_keeps_the_nominal_type_for_saved_exports(self):
        source = """
            enum open_code;
            typedef enum open_code open_code_t;
            struct address { uintptr_t word; };
            translator struct address <open_code_t *input> { word = (uintptr_t)input; };
            provider fixture { probe phase__start(enum open_code *p) : (struct address p); };
        """
        member = TranslatorMember('word', 1, 4, (0x0e010002, 0x23000002), ())
        for first, input_type in (('', 'open_code_t *'),
                                  ('provider seed { probe hit(enum open_code *); };', 'struct open_code *')):
            declarations = source.replace('struct address {', first + ' struct address {')
            pair = (input_type, 'struct address')
            providers, translators = parse_provider_file(declarations, compiled={pair: (member,)})
            probe = providers['fixture']['phase-start']
            self.assertEqual(probe.native, ('struct open_code *',))
            self.assertEqual(probe.translator_refs, (pair,))
            for thumb in (False, True):
                with self.subTest(input_type=input_type, thumb=thumb):
                    _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                    dof, _ = registration_for_providers(providers, sites, translators=translators)
                    saved, rows = decode_translator_dof(dof)
                    self.assertEqual(saved[pair], (member,))
                    self.assertEqual(parse_provider_file(declarations, compiled=saved), (providers, translators))
                    provider, = [row for row in rows if row['kind'] == 'provider']
                    self.assertEqual(provider['probes'][0]['native_types'], ['struct open_code *'])
            unrelated = declarations.replace('probe phase__start(enum open_code *p)',
                                              'probe phase__start(enum unrelated *p)')
            unrelated = 'enum unrelated; ' + unrelated
            with self.assertRaisesRegex(ValueError, 'D_PROV_PRXLATOR'):
                parse_provider_file(unrelated, compiled={pair: (member,)})

    def test_implicit_forward_enum_pointer_declarations_bind_native_translator_exports(self):
        source = """
            typedef enum reason reason_t;
            struct output { uintptr_t word; uint32_t tag; };
            translator struct output <reason_t *value> { word=(uintptr_t)value; tag=(uintptr_t)value + 3; };
            struct info { enum reason *echo; uintptr_t raw; };
            translator struct info <enum reason *value> { echo=value; raw=(uintptr_t)value + 1; };
            provider fixture {
                probe phase__start(enum reason *word) : (struct output word);
                probe alt(reason_t *word) : (struct info word);
                probe layout(enum reason **, reason_t *, enum reason *[3], int[sizeof(struct output)],
                             int[sizeof(enum reason *[3])], int[1+offsetof(struct info,raw)]);
            };
        """
        output, info = ('reason_t *', 'struct output'), ('struct reason *', 'struct info')
        layouts = {output: [('word', 1), ('tag', 1)], info: [('echo', 3), ('raw', 1)]}
        compiled = {pair: tuple(TranslatorMember(name, kind, 4, (0x0e010002, 0x23000002), ())
                                for name, kind in members) for pair, members in layouts.items()}
        providers, translators = parse_provider_file(source, compiled=compiled)
        layout = ('struct reason **', 'reason_t *', 'struct reason *[3]', 'int [8]', 'int [12]', 'int [5]')
        self.assertEqual(providers['fixture']['layout'], layout)
        self.assertEqual(providers['fixture']['phase-start'].translator_refs, (output,))
        self.assertEqual(providers['fixture']['alt'].translator_refs, (info,))
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                sites.extend(('fixture', probe, probe, int(thumb), False, probe) for probe in ('alt', 'layout'))
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(saved, compiled)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probes = {probe['name']: probe for probe in provider['probes']}
                self.assertEqual(probes['phase-start']['native_types'], ['struct reason *'])
                self.assertEqual(probes['alt']['native_types'], ['reason_t *'])
                self.assertEqual(probes['layout']['native_types'], list(layout))

    def test_implicit_forward_enum_scope_and_pointer_name_guards(self):
        direct = provider_declarations('provider fixture { probe hit(enum reason *, enum reason **); };')
        self.assertEqual(direct['fixture']['hit'], ('struct reason *', 'struct reason **'))
        grouped = provider_declarations('typedef enum reason reason_t, *pointer_t; '
                                        'provider fixture { probe hit(reason_t *, pointer_t, enum reason *); };')
        self.assertEqual(grouped['fixture']['hit'], ('struct reason *', 'pointer_t', 'struct reason *'))
        callback = provider_declarations('provider fixture { probe hit(int (*cb)(enum reason), enum reason *); };')
        self.assertEqual(callback['fixture']['hit'], ('int (*)()', 'struct reason *'))
        for declarations, diagnostic in (
                ('typedef enum reason reason_t; enum reason { Ready=1 };', 'D_DECL_TYPERED'),
                ('typedef int handle_t(enum reason value); enum reason { Ready=1 };', 'D_DECL_TYPERED'),
                ('provider prior { probe seed(enum reason *); }; enum reason { Ready=1 };', 'D_DECL_TYPERED'),
                ('struct holder { enum reason value; };', 'complete type')):
            with self.subTest(declarations=declarations), self.assertRaisesRegex(ValueError, diagnostic):
                provider_declarations(declarations + ' provider fixture { probe hit(int); };')
        for arguments, diagnostic in (
                ('enum reason', 'supported 32-bit arguments'),
                ('int[sizeof(enum reason)]', 'Unknown Vita sizeof'),
                ('enum reason *, struct reason *', 'Ambiguous Vita forward enum pointer spelling')):
            with self.subTest(arguments=arguments), self.assertRaisesRegex(ValueError, diagnostic):
                provider_declarations(f'provider fixture {{ probe hit({arguments}); }};')

    def test_forward_enum_declarations_preserve_completed_layout_and_refuse_incomplete_values(self):
        declarations = 'enum open_code; typedef enum open_code open_code_t;'
        providers = provider_declarations(declarations + """
            provider fixture { probe hit(enum open_code *, open_code_t *, open_code_t **, enum open_code **); };
        """)
        self.assertEqual(providers['fixture']['hit'], ('struct open_code *', 'struct open_code *',
                                                      'struct open_code **', 'struct open_code **'))
        completed = 'enum open_code { Waiting = 2, Open = 5 };' + declarations
        providers = provider_declarations(completed + """
            provider fixture { probe hit(open_code_t, enum open_code *, open_code_t *, int[sizeof(open_code_t)]); };
        """)
        self.assertEqual(providers['fixture']['hit'], ('open_code_t', 'enum open_code *', 'enum open_code *', 'int [4]'))
        for tail, diagnostic in (
                ('enum open_code { Waiting = 2 }; provider fixture { probe hit(int); };', 'D_DECL_TYPERED'),
                ('provider fixture { probe hit(open_code_t); };', 'supported 32-bit arguments'),
                ('provider fixture { probe hit(int p) : (open_code_t p); };', 'supported 32-bit arguments'),
                ('provider fixture { probe hit(int[sizeof(enum open_code)]); };', 'Unknown Vita sizeof'),
                ('struct open_code { int value; }; provider fixture { probe hit(struct open_code *, enum open_code *); };',
                 'Ambiguous Vita forward enum pointer'),
                ('struct open_code { int value; }; provider fixture { probe hit(enum open_code *, struct open_code *); };',
                 'Ambiguous Vita forward enum pointer')):
            with self.subTest(tail=tail), self.assertRaisesRegex(ValueError, diagnostic):
                provider_declarations(declarations + tail)

    def test_grouped_aggregate_members_keep_each_ctf_type_and_layout(self):
        source = """
            struct counters {
                uint8_t prefix, bins[2];
                uint16_t first, second;
                uintptr_t *address, saved;
                unsigned int lane : 3, flags : 9;
            };
            union snapshot { uint16_t first, second; uintptr_t *word, saved; };
            translator struct counters <uintptr_t input> {
                second = input; address = (uintptr_t *)input; saved = input; lane = input; flags = input;
            };
            translator union snapshot <uintptr_t input> { second = input; word = (uintptr_t *)input; };
            provider fixture {
                probe phase__start(uintptr_t word) : (struct counters word);
                probe narrow(uintptr_t word) : (union snapshot word);
                probe identities(int[sizeof(struct counters)], int[1 + offsetof(struct counters, bins)],
                                 int[1 + offsetof(struct counters, first)], int[1 + offsetof(struct counters, second)],
                                 int[1 + offsetof(struct counters, address)], int[1 + offsetof(struct counters, saved)],
                                 int[sizeof(union snapshot)]);
            };
        """
        layouts = {
            'struct counters': [('second', 1, 2), ('address', 3, 4), ('saved', 1, 4), ('lane', 1, 1), ('flags', 1, 2)],
            'union snapshot': [('second', 1, 2), ('word', 3, 4)],
        }
        compiled = {('uintptr_t', target): tuple(TranslatorMember(*member, (0x0e010002, 0x23000002), ())
                                                  for member in members)
                    for target, members in layouts.items()}
        providers, translators = parse_provider_file(source, compiled=compiled)
        expected = ('int [20]', 'int [2]', 'int [5]', 'int [7]', 'int [9]', 'int [13]', 'int [4]')
        self.assertEqual(providers['fixture']['identities'], expected)
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                sites.extend(('fixture', probe, probe, int(thumb), False, probe) for probe in ('narrow', 'identities'))
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(saved, compiled)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                row, = [row for row in rows if row['kind'] == 'provider']
                probes = {probe['name']: probe for probe in row['probes']}
                self.assertEqual(probes['identities']['native_types'], list(expected))
                self.assertEqual(probes['phase-start']['translated_types'], ['struct counters'])
                self.assertEqual(probes['narrow']['translated_types'], ['union snapshot'])

        pair = ('uintptr_t', 'struct counters')
        second, address, *tail = compiled[pair]
        wrong_type = TranslatorMember(address.name, 1, 4, address.instructions, address.integers)
        with self.assertRaisesRegex(ValueError, 'compiler member .* disagrees with the declared type'):
            parse_provider_file(source, compiled={**compiled, pair: (second, wrong_type, *tail)})

    def test_grouped_aggregate_members_refuse_invalid_declarators(self):
        suffix = 'provider fixture { probe hit(int); };'
        for group, diagnostic in (
                ('uint32_t first, first;', 'duplicate or invalid member'),
                ('uint32_t first, ;', 'expected a declarator'),
                ('uint32_t first, const *second;', 'expected a declarator'),
                ('uint32_t first, int second;', 'expected a named member of complete type'),
                ('uint32_t first, second[];', 'expected a named member of complete type'),
                ('void *first, second;', 'expected a named member of complete type')):
            with self.subTest(group=group), self.assertRaisesRegex(ValueError, diagnostic):
                provider_declarations('struct counters { ' + group + ' }; ' + suffix)

    def test_anonymous_aggregate_typedefs_and_named_members_register_on_arm_and_thumb(self):
        declarations = """
            typedef struct { unsigned int code : 4; uint8_t tail; } fields_t;
            typedef union { fields_t payload; uint16_t raw; } body_t;
            typedef fields_t aliases_t;
            struct holder {
                uint8_t leading;
                union { uint32_t wide; struct { uint8_t tag; uint16_t sample; } row; } mixed;
                uint8_t tail;
            };
            struct packed_holder {
                uint8_t leading;
                struct { unsigned int flag : 3; uint16_t sample; } bit_members;
                uint8_t tail;
            };
        """
        providers = provider_declarations(declarations + """
            provider fixture {
                probe phase__start(int[sizeof(struct holder)], int[1 + offsetof(struct holder, mixed)],
                    int[1 + offsetof(aliases_t, tail)], int[sizeof(body_t)], fields_t *, body_t *, fields_t items[2],
                    int[sizeof(struct packed_holder)], int[1 + offsetof(struct packed_holder, bit_members)]);
            };
        """)
        expected = ['int [9]', 'int [5]', 'int [2]', 'int [2]', 'fields_t *', 'body_t *', 'fields_t [2]',
                    'int [6]', 'int [2]']
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                dof, _ = registration_for_providers(providers, sites)
                row, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
                probe, = row['probes']
                self.assertEqual(probe['native_types'], expected)
                self.assertEqual(probe['offsets'], [int(thumb)])
        for extra, error in (
                ('provider fixture { probe hit(fields_t); };', 'supported 32-bit arguments'),
                ('provider fixture { probe hit(fields_t[2]); };', 'requires a named declaration'),
                ('struct bad { struct { uint8_t promoted; }; };', 'anonymous aggregate member requires a name')):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, error):
                provider_declarations(declarations + extra)

    def test_nested_named_aggregates_keep_fixed_layout_and_translator_pointer_types(self):
        source = """
            struct envelope {
                uint8_t prefix;
                struct node {
                    uint16_t low;
                    union payload { uint16_t code; uint32_t wide; } payloads[2][3], once;
                    struct node *next;
                } nodes[2], *selected;
                uint16_t tail;
            };
            struct follower { struct node copy; union payload extra; };
            translator struct envelope <uint32_t input> {
                prefix = input; selected = (struct node *)(uintptr_t)input; tail = input + 5;
            };
            translator struct node <uint32_t input> { low = input; next = (struct node *)(uintptr_t)(input + 4); };
            provider fixture {
                probe phase__start(uint32_t word) : (struct envelope word);
                probe node(uint32_t word) : (struct node word);
                probe layout(struct node *, union payload *, int[sizeof(union payload)], int[sizeof(struct node)],
                             int[sizeof(struct envelope)], int[sizeof(struct follower)],
                             int[1 + offsetof(struct node, payloads)], int[1 + offsetof(struct node, next)],
                             int[1 + offsetof(struct envelope, selected)], int[1 + offsetof(struct envelope, tail)]);
            };
        """
        members = {'struct envelope': [('prefix', 1, 1), ('selected', 3, 4), ('tail', 1, 2)],
                   'struct node': [('low', 1, 2), ('next', 3, 4)]}
        compiled = {('uint32_t', name): tuple(TranslatorMember(*field, (0x0e010002, 0x23000002), ())
                                             for field in fields) for name, fields in members.items()}
        providers, translators = parse_provider_file(source, compiled=compiled)
        layout = ('struct node *', 'union payload *', 'int [4]', 'int [36]', 'int [82]', 'int [40]',
                  'int [5]', 'int [33]', 'int [77]', 'int [81]')
        self.assertEqual(providers['fixture']['layout'], layout)
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                sites.extend(('fixture', probe, probe, int(thumb), False, probe) for probe in ('node', 'layout'))
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(saved, compiled)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probes = {probe['name']: probe for probe in provider['probes']}
                self.assertEqual(probes['layout']['native_types'], list(layout))
                self.assertEqual(probes['node']['translated_types'], ['struct node'])
                self.assertEqual(probes['phase-start']['translated_types'], ['struct envelope'])

    def test_nested_named_aggregates_refuse_redeclaration_and_incomplete_values(self):
        for declarations, error in (
                ('struct outer { struct outer { int value; } field; };', 'Duplicate or invalid Vita struct'),
                ('typedef union outer { union outer { int value; } field; } a_t, b_t;', 'Duplicate or invalid Vita union'),
                ('struct first { struct inner { int value; } field; }; '
                 'struct second { struct inner { int value; } field; };', 'Duplicate or invalid Vita struct'),
                ('struct inner { int value; }; struct outer { struct inner { short value; } field; };',
                 'Duplicate or invalid Vita struct'),
                ('struct outer { struct inner { struct inner value; int tag; } field; };', 'complete type'),
                ('struct outer { struct inner { int value; }; };', 'requires a member declarator')):
            with self.subTest(declarations=declarations), self.assertRaisesRegex(ValueError, error):
                provider_declarations(declarations + ' provider fixture { probe hit(int); };')

    def test_anonymous_member_groups_keep_array_layout_and_distinct_pointer_fields(self):
        source = """
            struct envelope {
                uint8_t prefix;
                struct {
                    uint16_t low;
                    union { uint16_t code; uint32_t wide; } cells[2][3], once;
                } rows[2], *selected, single;
                union { uint8_t low; uint32_t wide; } *other, overlap[2], choice;
                struct { uint8_t lane; } *preview, marker;
                uint16_t tail;
            };
            translator struct envelope <uint32_t input> {
                prefix = input; selected = (void *)(uintptr_t)input;
                other = (void *)(uintptr_t)(input + 1); preview = (void *)(uintptr_t)(input + 2); tail = input + 3;
            };
            provider fixture {
                probe phase__start(uint32_t word) : (struct envelope word);
                probe layout(int[sizeof(struct envelope)], int[1 + offsetof(struct envelope, rows)],
                             int[1 + offsetof(struct envelope, selected)], int[1 + offsetof(struct envelope, single)],
                             int[1 + offsetof(struct envelope, other)], int[1 + offsetof(struct envelope, overlap)],
                             int[1 + offsetof(struct envelope, choice)], int[1 + offsetof(struct envelope, preview)],
                             int[1 + offsetof(struct envelope, marker)], int[1 + offsetof(struct envelope, tail)]);
            };
        """
        pair = ('uint32_t', 'struct envelope')
        fields = [('prefix', 1, 1), ('selected', 3, 4), ('other', 3, 4), ('preview', 3, 4), ('tail', 1, 2)]
        compiled = {pair: tuple(TranslatorMember(*field, (0x0e010002, 0x23000002), ()) for field in fields)}
        providers, translators = parse_provider_file(source, compiled=compiled)
        sizes = tuple(f'int [{n}]' for n in (128, 3, 69, 73, 105, 109, 117, 121, 125, 127))
        self.assertEqual(providers['fixture']['layout'], sizes)
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                sites.append(('fixture', 'layout', 'layout_site', int(thumb), False, 'layout_site'))
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                saved, rows = decode_translator_dof(dof)
                self.assertEqual(saved, compiled)
                self.assertEqual(parse_provider_file(source, compiled=saved), (providers, translators))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probes = {probe['name']: probe for probe in provider['probes']}
                self.assertEqual(probes['layout']['native_types'], list(sizes))
                self.assertEqual(probes['phase-start']['translated_types'], ['struct envelope'])

    def test_anonymous_member_group_in_typedef_keeps_the_outer_raw_pointer_name(self):
        result = provider_declarations("""
            typedef struct { struct { uint16_t word; } parts[2], *saved; uint8_t last; } outer_t, *outer_ptr_t;
            provider fixture {
                probe hit(outer_t *, outer_ptr_t, int[sizeof(outer_t)], int[1 + offsetof(outer_t, saved)],
                          int[1 + offsetof(outer_t, last)]);
            };
        """)
        self.assertEqual(result['fixture']['hit'], ('struct  *', 'outer_ptr_t', 'int [9]', 'int [5]', 'int [9]'))

    def test_anonymous_member_groups_refuse_malformed_declarators(self):
        for declaration, error in (
                ('struct { int code; };', 'aggregate member requires a name'),
                ('union { int code; } left, *left;', 'duplicate or invalid member'),
                ('union { int code; } left, rows[0];', 'array dimension'),
                ('struct { int code; } left, ;', 'expected a declarator'),
                ('struct { int code; } left, const *right;', 'expected a declarator'),
                ('struct { int code; } left, int right;', 'complete type')):
            with self.subTest(declaration=declaration), self.assertRaisesRegex(ValueError, error):
                provider_declarations(f'struct outer {{ {declaration} }}; provider fixture {{ probe hit(int); }};')

    def test_aggregate_pointer_interning_uses_exact_then_resolved_type_in_source_order(self):
        source = """
            struct item { uint32_t amount; };
            typedef struct item item_t;
            typedef item_t later_t;
            typedef struct item *handle_t;
            typedef handle_t copy_t;
        """
        providers = provider_declarations(source + """
            provider first { probe seed(struct item **); };
            provider fixture {
                probe phase__start(item_t *a, later_t **b, copy_t *c) : (handle_t *c, later_t *a, item_t **b);
            };
        """)
        expected = ['struct item *', 'struct item **', 'struct item **']
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                dof, _ = registration_for_providers(providers, sites)
                row, = [row for row in Program(dof).rows() if row['kind'] == 'provider']
                probe, = row['probes']
                self.assertEqual(probe['native_types'], expected)
                self.assertEqual(probe['translated_types'], [expected[2], expected[0], expected[1]])
                self.assertEqual(probe['argument_map'], [2, 0, 1])
        source = source.replace('typedef struct item *handle_t;', 'typedef item_t *handle_t;')
        providers = provider_declarations(source + """
            provider fixture { probe hit(item_t *, later_t *, struct item *, item_t *, later_t *); };
        """)
        self.assertEqual(providers['fixture']['hit'],
                         ('item_t *', 'later_t *', 'struct item *', 'item_t *', 'later_t *'))

    def test_aggregate_pointer_interning_observes_declaration_scopes(self):
        prefix = 'struct item { int value; }; typedef struct item alias_t;'
        for seeded, unseeded in (
                ('struct carrier { struct item *member; };', ''),
                ('enum size { WIDTH = sizeof(struct item *) };', ''),
                ('provider prior { probe declared(int (*cb)(struct item *)); };',
                 'provider prior { probe declared(struct item *(*cb)(void)); };')):
            suffix = 'provider fixture { probe hit(alias_t *); };'
            with self.subTest(declaration=seeded):
                self.assertEqual(provider_declarations(prefix + seeded + suffix)['fixture']['hit'],
                                 ('struct item *',))
                self.assertEqual(provider_declarations(prefix + unseeded + suffix)['fixture']['hit'],
                                 ('alias_t *',))
        anonymous = 'typedef struct { int value; } item_t; typedef item_t alias_t;'
        self.assertEqual(provider_declarations(anonymous + 'provider fixture { probe hit(item_t *, alias_t *); };')
                         ['fixture']['hit'], ('item_t *', 'alias_t *'))

    def test_inline_integer_bounds_match_compiler_without_truncating_the_initializer(self):
        source_text = """
            inline uint8_t pushed = 258;
            inline int number = pushed + sizeof(uint32_t);
            provider fixture { probe phase__start(int[pushed + 1], int[number]); };
        """
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source, obj, output = root / 'fixture.d', root / 'caller.o', root / 'probe'
            source.write_text(source_text)
            obj.write_bytes(object_file()[0])
            with self.assertRaisesRegex(ValueError, 'inline constants require --compiler'):
                link_objects(source, output, [obj], raw_dof=True)
            self.assertFalse(output.exists())
            with patch('dtrace_link.compile_translators', return_value={}) as compile_provider:
                link_objects(source, output, [obj], compiler='dtrace-compile', raw_dof=True)
            compile_provider.assert_called_once_with('dtrace-compile', source_text)
            row, = [row for row in Program((output / 'provider.dof').read_bytes()).rows() if row['kind'] == 'provider']
            self.assertEqual(row['probes'][0]['native_types'], ['int [259]', 'int [262]'])

    @unittest.skipUnless(os.getenv('PSP2_DTRACE_COMPILER') and shutil.which('cpp'),
                         'requires the native libdtrace adapter and cpp')
    def test_cli_link_preprocesses_includes_and_macros_with_the_native_compiler(self):
        compiler = Path(os.environ['PSP2_DTRACE_COMPILER']).resolve()
        linker = Path(__file__).resolve().parents[2] / 'profile' / 'dtrace_link.py'
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source_dir, include_dir = root / 'source space', root / 'include space'
            source_dir.mkdir()
            include_dir.mkdir()
            source = source_dir / 'providers.d'
            source.write_text('''
                #include "adjacent.h"
                #include <configuration.h>
                #if CHOICE == 5 && defined(__SUNW_D_VERSION)
                provider fixture { probe phase__start(unsigned int[COUNT(BASE)], uint32_t); };
                #else
                #error Unexpected libdtrace cpp selection
                #endif
                #pragma D attributes Stable/Stable/Common provider fixture args
            ''')
            (root / 'adjacent.h').write_text('#error Quoted includes are relative to the provider source\n')
            (source_dir / 'adjacent.h').write_text('#define COUNT(value) ((value) * 2 + CHOICE)\n')
            configuration = include_dir / 'configuration.h'
            configuration.write_text('#define BASE 4\n')
            arm, thumb = root / 'arm.o', root / 'thumb.o'
            arm.write_bytes(object_file()[0])
            thumb.write_bytes(object_file(thumb=True)[0])
            output = root / 'registered'
            command = [sys.executable, '-B', str(linker), '-G', '-C', '--compiler', str(compiler),
                       '-DCHOICE=1', '-UCHOICE', '-DCHOICE=5', '-I', str(include_dir),
                       '-s', str(source), '--raw-dof']
            # Both objects define the same test function, so register separately.
            for obj, expected in ((arm, 0), (thumb, 1)):
                destination = output.with_name(obj.stem + '-registered')
                run([*command, str(destination), str(obj)], cwd=root, check=True, capture_output=True)
                rows = list(Program((destination / 'provider.dof').read_bytes()).rows())
                provider, = [row for row in rows if row['kind'] == 'provider']
                probe, = provider['probes']
                self.assertEqual(probe['native_types'], ['unsigned int [13]', 'uint32_t'])
                self.assertEqual(probe['argument_map'], [0, 1])
                self.assertEqual(probe['offsets'], [expected])
                self.assertEqual(provider['attributes']['args'], dict(name=6, data=6, dependency=5))
            configuration.unlink()
            refused = run([*command, str(output), str(arm)], cwd=root, capture_output=True, text=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn('configuration.h', refused.stderr)
            self.assertFalse(output.exists())

    def test_opt_in_wide_native_metadata_keeps_the_stock_identity_slots(self):
        declaration = 'provider fixture { probe phase__start(uint32_t before, uint64_t wide, uint32_t after); };'
        explicit_view = declaration.replace(');', ') : (uint32_t after, uint64_t wide);')
        with self.assertRaisesRegex(ValueError, 'implicit identity map'):
            parse_provider_file(explicit_view, wide_arguments_as_raw_words=True)
        for native in ('float', 'double', 'struct record'):
            with self.subTest(native=native), self.assertRaisesRegex(ValueError, 'supported 32-bit arguments'):
                parse_provider_file(f'provider fixture {{ probe hit({native}); }};',
                                    wide_arguments_as_raw_words=True)
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'fixture.d'
            source.write_text(declaration)
            for thumb in (False, True):
                with self.subTest(thumb=thumb):
                    obj = root / 'fixture.o'
                    obj.write_bytes(object_file(thumb=thumb)[0])
                    output = root / ('thumb' if thumb else 'arm')
                    with self.assertRaisesRegex(ValueError, 'native values occupy one 32-bit word'):
                        link_objects(source, output, [obj], raw_dof=True)
                    self.assertFalse(output.exists())
                    link_objects(source, output, [obj], raw_dof=True, wide_arguments_as_raw_words=True)
                    row, = [row for row in Program((output / 'provider.dof').read_bytes()).rows()
                            if row['kind'] == 'provider']
                    probe, = row['probes']
                    kinds = ['uint32_t', 'uint64_t', 'uint32_t']
                    self.assertEqual(probe['native_types'], kinds)
                    self.assertEqual(probe['translated_types'], kinds)
                    self.assertEqual(probe['argument_map'], [0, 1, 2])
                    self.assertEqual(probe['offsets'], [int(thumb)])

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

    def test_named_argument_prototypes_reject_invalid_maps_and_incompatible_types(self):
        for native, translated, expected in (
                ('int x, int x', 'int x', 'duplicate or invalid argument name'),
                ('int x', 'int y', 'needs a native parameter'),
                ('int x', 'void *x', 'D_PROV_PRXLATOR'),
                ('int x', 'int', 'must name their native parameters'),
                ('int x', 'void, int x', 'supported 32-bit arguments'),
                ('uint64_t x', 'int x', 'supported 32-bit arguments')):
            with self.subTest(native=native, translated=translated), self.assertRaisesRegex(ValueError, expected):
                provider_declarations(f'provider fixture {{ probe hit({native}) : ({translated}); }};')

    def test_named_integer_views_can_repeat_and_retype_native_slots(self):
        providers = provider_declarations("""
            typedef unsigned int word_t;
            enum fixture_state { IDLE, ACTIVE };
            provider fixture {
                probe phase__start(int code, unsigned short lane, enum fixture_state state, word_t flags)
                     : (uint32_t code, unsigned int state, int code, unsigned short lane);
            };
        """)
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                data, (text, _, relocation) = object_file(thumb=thumb)
                patched, sites = patch_provider_sites(data, providers)
                dof, _ = registration_for_providers(providers, sites)
                program = Program(dof)
                provider, = [row for row in program.rows() if row['kind'] == 'provider']
                probe, = provider['probes']
                self.assertEqual(probe['native_types'], ['int', 'unsigned short', 'enum fixture_state', 'word_t'])
                self.assertEqual(probe['translated_types'], ['uint32_t', 'unsigned int', 'int', 'unsigned short'])
                self.assertEqual(probe['argument_map'], [0, 2, 0, 1])
                self.assertEqual(ELF_REL.unpack_from(patched, relocation), (0, 0))
                self.assertEqual(struct.unpack_from('<I', patched, text)[0], 0xbf00bf00 if thumb else 0xe1a00000)

    def test_explicit_void_prototypes_keep_zero_argument_counts_and_ctf_names(self):
        for spelling, native_types, void_strings in (
                ('(int code) : ()', ['int'], 0), ('(int code) : (void)', ['int'], 1), ('(void)', [], 2)):
            with self.subTest(spelling=spelling):
                providers = provider_declarations(f'provider fixture {{ probe phase__start{spelling}; }};')
                data, _ = object_file()
                _, sites = patch_provider_sites(data, providers)
                dof, _ = registration_for_providers(providers, sites)
                program = Program(dof)
                provider, = [row for row in program.rows() if row['kind'] == 'provider']
                probe, = provider['probes']
                self.assertEqual(probe['native_types'], native_types)
                self.assertEqual((probe['translated_types'], probe['argument_map']), ([], []))
                strings, = (section for section in program.sections if section.kind == 8)
                self.assertEqual(bytes(program.body(strings)).split(b'\0').count(b'void'), void_strings)

    def test_bitfield_translator_matches_ctf_storage_width_without_masking_input(self):
        source = """
            struct view { unsigned int low : 3; int lane : 9; unsigned int middle : 18; };
            translator struct view <uint32_t input> { low = input; lane = input + 2U; middle = input; };
            provider fixture { probe phase__start(uint32_t word) : (struct view word); };
        """
        providers, translators = parse_provider_file(source)
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                rows = list(Program(dof).rows())
                export, = [row for row in rows if row['kind'] == 'translator-export']
                difos = {row['section']: row for row in rows if row['kind'] == 'difo'}
                for member, name, size in zip(export['members'], ('low', 'lane', 'middle'), (1, 2, 4)):
                    self.assertEqual(member['name'], name)
                    self.assertEqual(member['type'], dict(kind=0, ctf_kind=1, flags=0, size=size))
                    difo = difos[member['difo']]
                    self.assertEqual(difo['return_type'], member['type'])
                    self.assertEqual([insn['mnemonic'] for insn in difo['instructions']],
                                     ['mov', 'setx', 'add', 'ret'] if name == 'lane' else ['mov', 'ret'])
                    self.assertEqual(difo['integers'], [2] if name == 'lane' else [])
        wide = source.replace('unsigned int middle : 18', 'unsigned long long middle : 40')
        with self.assertRaisesRegex(ValueError, '64-bit translator member .* requires --compiler'):
            parse_provider_file(wide)
        members = translators['uint32_t', 'struct view']
        with self.assertRaisesRegex(ValueError, 'compiler member .* disagrees with the declared type'):
            parse_provider_file(wide, compiled={('uint32_t', 'struct view'): members})

    def test_compiled_pointer_translator_results_keep_the_by_value_ilp32_type(self):
        source = """
            struct object { uint32_t tag; };
            typedef struct object *object_ptr;
            struct view { object_ptr address; };
            translator struct view <uintptr_t input> { address = (object_ptr)input; };
            provider fixture { probe phase__start(uintptr_t word) : (struct view word); };
        """
        pair = ('uintptr_t', 'struct view')
        member = TranslatorMember('address', 3, 4, (0x0e010002, 0x23000002), ())
        with self.assertRaisesRegex(ValueError, 'pointer translator member .* requires --compiler'):
            parse_provider_file(source)
        arrays = source.replace('object_ptr address;', 'object_ptr address[1];')
        with self.assertRaisesRegex(ValueError, 'compiler member .* disagrees with the declared type'):
            parse_provider_file(arrays, compiled={pair: (member,)})
        providers, translators = parse_provider_file(source, compiled={pair: (member,)})
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                decoded, rows = decode_translator_dof(dof)
                self.assertEqual(decoded[pair], (member,))
                provider, = [row for row in rows if row['kind'] == 'provider']
                probe, = provider['probes']
                self.assertEqual(probe['native_types'], ['uintptr_t'])
                self.assertEqual(probe['argument_map'], [0])
        for size, flags in ((8, 0), (4, 1)):
            wrong_type = dict(kind=0, ctf_kind=3, size=size, flags=flags)
            with self.subTest(size=size, flags=flags), self.assertRaisesRegex(ValueError, 'by-value 32-bit pointer'):
                compiled_translator_member(None, dict(name='address', type=wrong_type),
                                           dict(return_type=wrong_type), set())

    def test_compiled_pointer_translator_bindings_prefer_exact_types(self):
        prefix = """
            struct record { uint32_t tag; };
            struct other { uint32_t tag; };
            typedef struct record *record_t;
            struct view { uintptr_t address; };
        """
        member = TranslatorMember('address', 1, 4, (0x0e010002, 0x23000002), ())
        candidates = ('uint32_t', 'void *', 'record_t')
        source = prefix + '\n'.join(f'translator struct view <{name} input> {{ address = (uintptr_t)input; }};'
                                   for name in candidates) + """
            provider fixture {
                probe phase__start(uint32_t prefix, struct record *word) : (struct view word, uint32_t prefix);
                probe generic(struct other *word) : (struct view word);
                probe scalar(uint16_t word) : (struct view word);
            };
        """
        compiled = {(name, 'struct view'): (member,) for name in candidates}
        providers, _ = parse_provider_file(source, compiled=compiled)
        probes = providers['fixture']
        self.assertEqual(probes['phase-start'].translator_refs, (('record_t', 'struct view'),))
        self.assertEqual(probes['phase-start'].mapping, (1, 0))
        self.assertEqual(probes['generic'].translator_refs, (('void *', 'struct view'),))
        self.assertEqual(probes['scalar'].translator_refs, (('uint32_t', 'struct view'),))
        with self.assertRaisesRegex(ValueError, 'pointer translator input requires --compiler'):
            parse_provider_file(prefix + 'translator struct view <void *input> { address = (uintptr_t)input; };')
        with self.assertRaisesRegex(ValueError, 'D_PROV_PRXLATOR'):
            parse_provider_file(prefix + """
                translator struct view <void **input> { address = (uintptr_t)input; };
                provider fixture { probe hit(struct record **word) : (struct view word); };
            """, compiled={('void **', 'struct view'): (member,)})
        chars = prefix + """
            translator struct view <char *input> { address = (uintptr_t)input; };
            provider fixture { probe hit(signed char *word) : (struct view word); };
        """
        compiled_chars = {('char *', 'struct view'): (member,)}
        providers, _ = parse_provider_file(chars, compiled=compiled_chars)
        self.assertEqual(providers['fixture']['hit'].translator_refs, (('char *', 'struct view'),))
        with self.assertRaisesRegex(ValueError, 'D_PROV_PRXLATOR'):
            parse_provider_file(chars.replace('signed char *word', 'unsigned char *word'), compiled=compiled_chars)

    def test_pointer_translators_are_selected_before_direct_view_compatibility(self):
        prefix = 'struct view { uintptr_t address; };'
        binding = 'provider fixture { probe hit(struct view *word) : (struct view *word); };'
        member = TranslatorMember('address', 1, 4, (0x0e010002, 0x23000002), ())
        direct = provider_declarations(prefix + binding)['fixture']['hit']
        self.assertEqual(direct.translator_refs, ())
        providers, _ = parse_provider_file(prefix +
            'translator struct view <struct view *input> { address = (uintptr_t)input; };' + binding,
            compiled={('struct view *', 'struct view'): (member,)})
        self.assertEqual(providers['fixture']['hit'].translator_refs, (('struct view *', 'struct view'),))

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

    def test_compiler_wide_member_results_keep_full_dif_width_with_native_word_input(self):
        source = """
            struct counters { uint64_t wide; int64_t signed_wide; uint32_t ordinary; };
            translator struct counters <unsigned int input> {
                wide = (uint64_t)input + 4294967296ULL;
                signed_wide = (int64_t)input - 4294967296LL;
                ordinary = input + 1U;
            };
            provider fixture { probe phase__start(unsigned int value) : (struct counters value); };
        """
        unsigned = TranslatorMember('wide', 1, 8, (0x0e010002, 0x25000003, 0x07020302, 0x23000002), (1 << 32,))
        signed = TranslatorMember('signed_wide', 1, 8,
                                  (0x0e010002, 0x25000003, 0x04020302, 0x2e020302,
                                   0x25000103, 0x06020302, 0x23000002), (32, 1 << 32))
        ordinary = TranslatorMember('ordinary', 1, 4, unsigned.instructions, (1,))
        compiled = {('unsigned int', 'struct counters'): (unsigned, signed, ordinary)}
        providers, translators = parse_provider_file(source, compiled=compiled)
        data, _ = object_file()
        _, sites = patch_provider_sites(data, providers)
        dof, _ = registration_for_providers(providers, sites, translators=translators)
        program = Program(dof)
        rows = list(program.rows())
        export, = (r for r in rows if r['kind'] == 'translator-export')
        provider, = (r for r in rows if r['kind'] == 'provider')
        probe, = provider['probes']
        self.assertEqual((probe['native_types'], probe['argument_map']), (['unsigned int'], [0]))
        self.assertEqual([descriptor['type']['size'] for descriptor in export['members']], [8, 8, 4])
        difos = {row['section']: row for row in rows if row['kind'] == 'difo'}
        self.assertEqual(tuple(compiled_translator_member(program, descriptor, difos[descriptor['difo']], set())
                               for descriptor in export['members']), (unsigned, signed, ordinary))
        wide = export['members'][0]
        for change in ({'flags': 1}, {'ctf_kind': 8}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'by-value integer DIF result'):
                invalid = dict(wide['type'], **change)
                compiled_translator_member(program, dict(wide, type=invalid),
                                           dict(difos[wide['difo']], return_type=invalid), set())
        with self.assertRaisesRegex(ValueError, '64-bit translator member.*requires --compiler'):
            parse_provider_file(source)
        with self.assertRaisesRegex(ValueError, 'supported 32-bit arguments'):
            parse_provider_file('provider fixture { probe phase__start(uint64_t value); };')
        with self.assertRaisesRegex(ValueError, 'requires one named single-word integer input'):
            parse_provider_file(source.replace('<unsigned int input>', '<uint64_t input>'), compiled=compiled)

    def test_translator_binding_prefers_resolved_types_then_first_compatible_declaration(self):
        providers, translators = parse_provider_file("""
            typedef unsigned int counter_word;
            typedef counter_word counter_alias;
            struct view { unsigned int amount; };
            struct late_view { unsigned int amount; };
            struct pc_view { unsigned int amount; };
            translator struct view <int input> { amount = input + 5U; };
            translator struct view <unsigned int input> { amount = input + 11U; };
            translator struct pc_view <int input> { amount = input + 7U; };
            translator struct pc_view <uint32_t input> { amount = input + 23U; };
            provider alias { probe hit(counter_alias value) : (struct view value); };
            provider fallback { probe hit(unsigned short value) : (struct view value); };
            provider builtin { probe hit(uint32_t value) : (struct view value); };
            provider latebound { probe hit(uint32_t value) : (struct late_view value); };
            provider pointerword { probe hit(uintptr_t value) : (struct pc_view value); };
            translator struct late_view <unsigned int input> { amount = input + 17U; };
        """)
        sites = [(provider, 'hit', f'{provider}_site', 0, False, f'{provider}_site') for provider in providers]
        dof, _ = registration_for_providers(providers, sites, translators=translators)
        rows = list(Program(dof).rows())
        definitions = {row['section']: row for row in rows if row['kind'] == 'provider'}
        exports = {row['section']: row for row in rows if row['kind'] == 'translator-export'}
        difos = {row['section']: row for row in rows if row['kind'] == 'difo'}
        bound = {}
        for row in rows:
            if row['kind'] != 'provider-exports':
                continue
            provider = definitions[row['provider_section']]
            export, = (exports[index] for index in row['translators'])
            self.assertEqual(provider['probes'][0]['argument_map'], [0])
            bound[provider['name']] = (provider['probes'][0]['native_types'], export['native_types'],
                                       difos[export['members'][0]['difo']]['integers'])
        self.assertEqual(bound, {
            'alias': (['counter_alias'], ['unsigned int'], [11]),
            'fallback': (['unsigned short'], ['int'], [5]),
            'builtin': (['uint32_t'], ['int'], [5]),
            'latebound': (['uint32_t'], ['unsigned int'], [17]),
            'pointerword': (['uintptr_t'], ['uint32_t'], [23]),
        })
        self.assertEqual(len(exports), 4)

    def test_translator_binding_rejects_alias_redeclaration_and_missing_selected_export(self):
        prefix = 'typedef unsigned int counter_word; struct view { unsigned int amount; };'
        unsigned = 'translator struct view <unsigned int input> { amount = input; };'
        with self.assertRaisesRegex(ValueError, 'D_XLATE_REDECL'):
            parse_provider_file(prefix + unsigned + 'translator struct view <counter_word input> { amount = input; };')
        fallback = 'translator struct view <int input> { amount = input + 5U; };'
        source = prefix + fallback + unsigned + 'provider fixture { probe hit(uint32_t value) : (struct view value); };'
        oracle = {('unsigned int', 'struct view'): (TranslatorMember('amount', 1, 4, (), ()),)}
        with self.assertRaisesRegex(ValueError, 'Compiler omitted the translator export from int to struct view'):
            parse_provider_file(source, compiled=oracle)

    def test_pointer_and_alias_outputs_reference_the_underlying_structure_translator(self):
        prefix = """
            struct view { unsigned int amount; };
            typedef struct view view_t;
            typedef view_t view_alias;
            typedef struct view *view_pointer;
            translator struct view <unsigned int input> { amount = input + 29U; };
        """
        types = {'direct': 'struct view *', 'alias': 'view_alias *', 'valuealias': 'view_alias'}
        source = prefix + '\n'.join(
            f'provider {name} {{ probe hit(unsigned int value) : ({result} value); }};'
            for name, result in types.items())
        providers, translators = parse_provider_file(source)
        sites = [(provider, 'hit', f'{provider}_site', 0, False, f'{provider}_site') for provider in providers]
        dof, _ = registration_for_providers(providers, sites, translators=translators)
        rows = list(Program(dof).rows())
        export, = (row for row in rows if row['kind'] == 'translator-export')
        self.assertEqual(export['translated_type'], 'struct view')
        self.assertEqual([row['translators'] for row in rows if row['kind'] == 'provider-exports'],
                         [[export['section']]] * len(types))
        for row in (row for row in rows if row['kind'] == 'provider'):
            probe, = row['probes']
            self.assertEqual(probe['native_types'], ['unsigned int'])
            expected = 'struct view *' if row['name'] == 'alias' else types[row['name']]
            self.assertEqual(probe['translated_types'], [expected])
            self.assertEqual(probe['argument_map'], [0])

        for invalid in ('view_pointer', 'struct view **', 'struct unknown *'):
            with self.subTest(type=invalid), self.assertRaisesRegex(ValueError, 'D_PROV_PRXLATOR'):
                parse_provider_file(prefix + f'provider rejected {{ probe hit(unsigned int value) : ({invalid} value); }};')
        with self.assertRaisesRegex(ValueError, 'supported 32-bit arguments'):
            parse_provider_file(prefix + 'provider rejected { probe hit(view_alias); };')
        identity, _ = parse_provider_file(prefix + 'provider identity { '
                                          'probe hit(struct view *value) : (struct view *value); };')
        self.assertEqual(identity['identity']['hit'].translator_refs, ())

    def test_union_translators_keep_declared_targets_and_intern_pointer_views(self):
        prefix = """
            union value { uint32_t wide; int narrow : 7; };
            typedef union value alias_t;
            typedef alias_t copy_t;
        """
        for target, view, expected in (
                ('union value', 'copy_t *', 'union value *'),
                ('alias_t', 'union value', 'union value'),
                ('copy_t', 'alias_t', 'alias_t')):
            source = prefix + f"""
                translator {target} <uint32_t input> {{ wide = input + 13U; narrow = input; }};
                provider fixture {{ probe phase__start(uint32_t word) : ({view} word); }};
            """
            with self.subTest(target=target, view=view):
                providers, translators = parse_provider_file(source)
                _, sites = patch_provider_sites(object_file()[0], providers)
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                rows = list(Program(dof).rows())
                provider, = [row for row in rows if row['kind'] == 'provider']
                probe, = provider['probes']
                self.assertEqual(probe['native_types'], ['uint32_t'])
                self.assertEqual(probe['translated_types'], [expected])
                self.assertEqual(probe['argument_map'], [0])
                export, = [row for row in rows if row['kind'] == 'translator-export']
                self.assertEqual(export['translated_type'], target)
                self.assertEqual([member['type']['size'] for member in export['members']], [4, 1])
        duplicate = """
            translator alias_t <uint32_t input> { wide = input; };
            translator union value <uint32_t input> { wide = input; };
            provider fixture { probe hit(uint32_t word) : (copy_t word); };
        """
        with self.assertRaisesRegex(ValueError, 'D_XLATE_REDECL'):
            parse_provider_file(prefix + duplicate)
        with self.assertRaisesRegex(ValueError, 'D_XLATE_SOU.*must be a struct or union'):
            parse_provider_file(prefix + duplicate.replace('translator alias_t', 'translator alias_t *', 1))

    def test_anonymous_translator_targets_match_ctf_kind_and_size(self):
        prefix = 'typedef union { uint32_t value; } output_t;'
        suffix = """
            translator output_t <uint32_t input> { value = input; };
            provider fixture { probe hit(uint32_t word) : (view_t word); };
        """
        providers, translators = parse_provider_file(prefix + 'typedef union { int another; } view_t;' + suffix)
        self.assertIn(('uint32_t', 'output_t'), translators)
        self.assertEqual(providers['fixture']['hit'].translator_refs, (('uint32_t', 'output_t'),))
        for mismatch in ('typedef struct { int another; } view_t;',
                         'typedef union { uint64_t another; } view_t;'):
            with self.subTest(mismatch=mismatch), self.assertRaisesRegex(ValueError, 'D_PROV_PRXLATOR'):
                parse_provider_file(prefix + mismatch + suffix)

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
        struct.pack_into('<I', call, code.offset, 0x2f000102)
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

    def test_saved_provider_compiler_dof_reuses_validated_dif_with_matching_bindings(self):
        source_text = """
            struct view { unsigned int amount; unsigned int extra; };
            translator struct view <int input> { amount = input + 5U; };
            translator struct view <unsigned int input> { amount = input + 11U; };
            provider fixture { probe phase__start(int value) : (struct view value); };
            provider other { probe phase__start(unsigned int value) : (struct view value); };
        """
        providers, translators = parse_provider_file(source_text)
        sites = [(provider, 'phase-start', f'{provider}_site', 0, False, f'{provider}_site') for provider in providers]
        linked, _ = registration_for_providers(providers, sites, translators=translators)
        sections = Program(linked).sections
        unlinked = bytearray(linked)
        for index, section in enumerate(sections):
            if section.kind in (16, 10):
                struct.pack_into('<Q', unlinked, DOF_HEADER.size + index * DOF_SECTION.size + 24, 0)
        wrong = bytearray(unlinked)
        first, second = [section.offset + 4 for section in sections if section.kind == 25]
        one, = struct.unpack_from('<I', wrong, first)
        two, = struct.unpack_from('<I', wrong, second)
        struct.pack_into('<I', wrong, first, two)
        struct.pack_into('<I', wrong, second, one)

        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            src, artifact, obj = (root / name for name in ('providers.d', 'saved.dof', 'calls.o'))
            obj.write_bytes(object_file()[0])
            with patch('dtrace_link.subprocess.run') as subprocess_run:
                for case, data, source, diagnostic in (
                    ('matching', unlinked, source_text, None),
                    ('wrong-binding', wrong, source_text, 'export bindings disagree'),
                    ('wrong-provider', unlinked, source_text.replace('provider other', 'provider alternate'),
                     'provider names disagree'),
                    ('wrong-member', unlinked, source_text.replace('amount = input + 5U', 'extra = input + 5U'),
                     'compiler member names disagree'),
                    ('already-linked', linked, source_text, 'Expected unlinked provider compiler DOF'),
                ):
                    with self.subTest(case=case):
                        artifact.write_bytes(data)
                        src.write_text(source)
                        output = root / case
                        if diagnostic:
                            with self.assertRaisesRegex(ValueError, diagnostic):
                                link_objects(src, output, [obj], raw_dof=True, dynamic_translators=True,
                                             translator_dof=artifact)
                            self.assertFalse(output.exists())
                        else:
                            link_objects(src, output, [obj], raw_dof=True, dynamic_translators=True,
                                         translator_dof=artifact)
                            rows = list(Program((output / 'provider.dof').read_bytes()).rows())
                            difo, = (row for row in rows if row['kind'] == 'difo')
                            self.assertEqual(difo['integers'], [5])
                subprocess_run.assert_not_called()

            def failed_compiler(command, *, check):
                self.assertTrue(check)
                Path(command[-1]).write_bytes(unlinked)
                raise CalledProcessError(1, command)

            failed = root / 'failed'
            with patch('dtrace_link.subprocess.run', side_effect=failed_compiler), self.assertRaises(CalledProcessError):
                link_objects(src, failed, [obj], raw_dof=True, dynamic_translators=True, compiler='dtrace-compile')
            self.assertFalse(failed.exists())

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

    def test_compiler_division_requires_proven_nonzero_divisors_on_all_paths(self):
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
        for operation in (divide, 0x0c020302):
            for literal in (1 << 63, (1 << 64) - 1):
                with self.subTest(operation=operation, literal=literal):
                    member = resolve((move, setx, operation, ret), (literal,))
                    self.assertEqual(member.integers, (literal,))
                    self.assertEqual(member.instructions, (move, setx, operation, ret))
            computed = (move, setx, 0x01010303, operation, ret)  # input | 1
            self.assertEqual(resolve(computed, (1,)).instructions, computed)
            with self.assertRaisesRegex(ValueError, 'needs a nonzero unsigned DIF divisor'):
                resolve(computed, (0,))
        branch_to_load = (move, 0x11000002, setx, divide, ret)
        self.assertEqual(resolve(branch_to_load, (3,)).instructions, branch_to_load)

        # Stock DIF for input / ((input & 1U) != 0U ? 3U : 7U).
        joined = (0x0e010002, 0x0e010003, 0x25000004, 0x03030403, 0x25000104, 0x0f030400,
                  0x13000009, 0x0e000003, 0x1100000a, 0x25000003, 0x10030000, 0x1200000f,
                  0x25000203, 0x0e030003, 0x11000010, 0x25000303, 0x0a020302, 0x23000002)
        constants = (1, 0, 3, 7)
        self.assertEqual(resolve(joined, constants).instructions, joined)
        high_literals = (1, 0, 1 << 63, (1 << 64) - 1)
        self.assertEqual(resolve(joined, high_literals).integers, high_literals)
        copy = joined[:12] + (0x25000204, 0x0e040003) + joined[14:]
        self.assertEqual(resolve(copy, constants).instructions, copy)
        # The input arm is reachable only when input & 1 is nonzero.
        guarded_input = joined[:12] + (0x0e010003,) + joined[13:]
        self.assertEqual(resolve(guarded_input, constants).instructions, guarded_input)
        for label, words, values in (
                ('zero', stock_words, (0,)),
                ('computed', (move, 0x0e010003, divide, ret), (3,)),
                ('wrong register', (move, 0x25000004, divide, ret), (3,)),
                ('branch bypass', (move, 0x11000003, setx, divide, ret), (3,)),
                ('zero on one arm', joined, (1, 0, 1 << 63, 0)),
                ('unknown on one arm', joined[:12] + (0x0e050003,) + joined[13:], constants),
                ('overwritten on one arm', joined[:13] + (0x07020303,) + joined[14:], constants)):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'needs a nonzero unsigned DIF divisor'):
                resolve(words, values)

    def test_compiler_signed_divisor_proof_requires_known_safe_operands(self):
        source = """
            struct mapped_value { int64_t quotient; };
            translator struct mapped_value <unsigned int input> { quotient = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')
        move, set_mask, mask, set_divisor, ret = (0x0e010002, 0x25000003, 0x03020302, 0x25000103, 0x23000002)
        constants = (0x7fffffff, (1 << 64) - 1)
        variable = DOF_VARIABLE.pack(1, 1280, 1, 2, 3, 0, 1, 0, 0, 8)

        def resolve(words, integers, local=False):
            member = TranslatorMember('quotient', 1, 8, words, integers,
                                      b'\0numerator\0' if local else b'\0', variable if local else b'')
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        for operation in (0x09020302, 0x0b020302):
            with self.subTest(operation=operation):
                words = (move, set_mask, mask, set_divisor, operation, ret)
                resolve(words, constants)
                resolve(words[:3] + (0x39050002, 0x38050002) + words[3:], constants, local=True)
                # Input zero already proves the unmasked dividend nonnegative.
                resolve(words[:2] + (0x10010000, 0x12000005) + words[2:], constants)
                for code, values in ((words[:2] + words[3:], constants),
                                     (words, (1 << 63, constants[1])), (words, (constants[0], 0)),
                                     (words[:3] + (move,) + words[3:], constants),
                                     (words[:2] + (0x10010000, 0x13000005) + words[2:], constants)):
                    with self.assertRaisesRegex(ValueError, 'needs a nonzero signed DIF divisor'):
                        resolve(code, values)
                odd = (move, set_mask, 0x03010303, 0x25000104, 0x01030403, operation, ret)
                resolve(odd, (0x7fffffff, 1))
                resolve(odd[:5] + (0x39050003, 0x38050003) + odd[5:], (0x7fffffff, 1), local=True)
                # XOR preserves the clear sign bit when both inputs have it.
                mixed = odd[:4] + (0x02030403, 0x25000204) + odd[4:]
                resolve(mixed, (0x7fffffff, 63, 1))
                # The sign can be set while other clear bits still exclude -1.
                resolve(mixed, (0x7fffffff, 1 << 63, 1))
                for code, values in ((odd, (0x7fffffff, 0)),
                                     (odd[:2] + (0x0e010003,) + odd[3:], (0x7fffffff, 1)),
                                     (mixed, (0x7fffffff, 63, 0)),
                                     (mixed[:3] + (0x0e010004,) + mixed[4:], (0x7fffffff, 63, 1))):
                    with self.assertRaisesRegex(ValueError, 'needs a nonzero signed DIF divisor'):
                        resolve(code, values)

    def test_compiler_quotient_and_remainder_sign_proofs_survive_full_width_casts(self):
        source = """
            struct mapped_value { int64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        # Signed outer -12345 / (inner_result | 1). The compiler's cast
        # from full-width unsigned to signed uses SLL and SRA by zero.
        load_dividend, move = 0x25000002, 0x0e010003
        set_first, set_second, set_third, set_fourth = 0x25000104, 0x25000204, 0x25000304, 0x25000404
        sll, sra, bit_and, bit_or = 0x04030403, 0x2e030403, 0x03030403, 0x01030403
        udiv, urem, sdiv, srem = 0x0a030403, 0x0c030403, 0x09030403, 0x0b030403
        outer, ret = 0x09020302, 0x23000002
        prefix = (load_dividend, move, set_first)
        suffix = (set_fourth, bit_or, outer, ret)
        dividend = (1 << 64) - 12345
        cast = (set_third, sll, sra)
        unsigned_rem = prefix + (sll, set_second, urem) + cast + suffix
        unsigned_div = prefix + (bit_and, set_second, udiv) + cast + suffix
        signed_prefix = prefix + (sll, sra, set_second, bit_and, set_third)
        signed_div = signed_prefix + (sdiv,) + suffix
        signed_rem = signed_prefix + (srem,) + suffix
        for operation, words, constants in (
                ('urem', unsigned_rem, (dividend, 48, 65521, 0, 1)),
                ('udiv', unsigned_div, (dividend, 0x7fffffff, 7, 0, 1)),
                ('sdiv', signed_div, (dividend, 32, 0x7fffffff, 9, 1)),
                ('srem', signed_rem, (dividend, 32, 0x7fffffff, (1 << 64) - 41, 1))):
            with self.subTest(operation=operation):
                resolve(words, constants)
        # Require proof of the inner divisor and cast count, or bounds
        # sufficient to keep the result's high bit clear for the outer divide.
        for label, words, constants, diagnostic in (
                ('zero inner divisor', unsigned_rem, (dividend, 48, 0, 0, 1), 'unsigned'),
                ('wide unsigned remainder', unsigned_rem, (dividend, 48, (1 << 64) - 1, 0, 1), 'signed'),
                ('nonzero cast shift', unsigned_rem, (dividend, 48, 65521, 63, 1), 'signed'),
                ('negative signed quotient', signed_div, (dividend, 32, 0x7fffffff, (1 << 64) - 9, 1), 'signed'),
                ('negative signed remainder', signed_rem, (dividend, 32, (1 << 64) - 1, 41, 1), 'signed')):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, f'nonzero {diagnostic} DIF divisor'):
                resolve(words, constants)

    def test_compiler_logical_shift_proves_sign_for_bounded_nonzero_counts(self):
        source = """
            struct mapped_value { int64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        # Compiler DIF for -12345 / ((int64_t)(((uint64_t)input << 48) >> 1U) | 1LL).
        prefix = (0x25000002, 0x0e010003, 0x25000104, 0x04030403)
        shifted = (0x05030403, 0x25000304, 0x04030403, 0x2e030403)
        suffix = (0x25000204, 0x01030403, 0x09020302, 0x23000002)
        literal = prefix + (0x25000204,) + shifted + suffix
        dividend = (1 << 64) - 12345
        resolve(literal, (dividend, 48, 1, 0))
        # The literal count and the OR bit have separate entries for 63.
        last = literal[:-4] + (0x25000404, 0x01030403, 0x0b020302, 0x23000002)
        resolve(last, (dividend, 48, 63, 0, 1))
        arithmetic = literal[:5] + (0x2e030403,) + literal[6:]
        # The earlier SLL's zero fill can also exclude -1 after these shifts.
        resolve(last, (dividend, 48, 0, 0, 1))
        resolve(arithmetic, (dividend, 48, 1, 0))
        unshifted = 0x0e030003
        # Both paths of the compiler's input-dependent count yield 1..63.
        selected = (prefix + (0x0e010004, 0x25000205, 0x03040504, 0x10040000, 0x1200000c,
                              0x25000304, 0x0e040004, 0x1100000d, 0x25000204)
                    + (shifted[0], 0x25000404, *shifted[2:]) + suffix)
        resolve(selected, (dividend, 48, 1, 63, 0))
        # AND proves the count fits in six bits, and OR proves it is nonzero.
        masked = (prefix + (0x0e010004, 0x25000205, 0x03040504, 0x25000305, 0x01040504)
                  + (shifted[0], 0x25000404, *shifted[2:]) + (0x25000304, *suffix[1:]))
        resolve(masked, (dividend, 48, 63, 1, 0))
        mixed_count = masked[:7] + (0x25000505, 0x02040504) + masked[7:]
        resolve(mixed_count, (dividend, 48, 63, 1, 0, 42))
        for label, words, constants in (
                ('zero count', last[:3] + (unshifted,) + last[4:], (dividend, 48, 0, 0, 1)),
                ('out of range', last, (dividend, 48, 64, 0, 1)),
                ('wrapped negative', last, (dividend, 48, (1 << 64) - 1, 0, 1)),
                ('one invalid path', selected, (dividend, 48, 1, 64, 0)),
                ('wide count mask', masked, (dividend, 48, 127, 1, 0)),
                ('count may be zero', masked[:7] + masked[9:], (dividend, 48, 63, 1, 0)),
                ('wide XOR operand', mixed_count, (dividend, 48, 63, 1, 0, 64)),
                ('unknown count', literal[:4] + (0x0e010004,) + literal[5:], (dividend, 48, 1, 0)),
                ('arithmetic shift', arithmetic[:3] + (unshifted,) + arithmetic[4:], (dividend, 48, 1, 0)),
                ('missing nonzero bit', literal[:-4] + literal[-2:], (dividend, 48, 1, 0))):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(words, constants)

    def test_compiler_bounded_sums_and_products_prove_nonzero_divisors(self):
        source = """
            struct mapped_value { int64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        # Compiler DIF for -12345 / (((int64_t)input & 63LL) + 1LL).
        prefix = (0x25000002, 0x0e010003, 0x25000104, 0x04030403, 0x2e030403, 0x25000204, 0x03030403)
        load, load_extra, add, multiply = 0x25000304, 0x25000404, 0x07030403, 0x08030403
        bit_or, ret = 0x01030403, 0x23000002
        mask = (1 << 64) - 1
        dividend = (-12345) & mask
        for operation in (0x09020302, 0x0b020302, 0x0a020302, 0x0c020302):
            kind = 'signed' if operation in (0x09020302, 0x0b020302) else 'unsigned'
            sum_words = prefix + (load, add, operation, ret)
            mixed_sum = prefix + (load_extra, 0x02030403, load, add, operation, ret)
            product_words = prefix + (load, bit_or, load_extra, multiply, operation, ret)
            with self.subTest(operation=hex(operation)):
                resolve(sum_words, (dividend, 32, 63, 1))
                resolve(sum_words, (dividend, 32, 63, 63))
                resolve(sum_words, (dividend, 32, 1023, 7))
                resolve(mixed_sum, (dividend, 32, 63, 1, 13))
                resolve(product_words, (dividend, 32, 63, 1, 63))
                resolve(product_words, (dividend, 32, 16383, 1, 256))
                for label, words, constants in (
                        ('sum could be zero', sum_words, (dividend, 32, 63, 0)),
                        ('sum could wrap', sum_words, (dividend, 32, 63, (1 << 64) - 1)),
                        ('sum exceeds signed range', sum_words, (dividend, 32, (1 << 63) - 1, 1)),
                        ('XOR sum could be zero', mixed_sum, (dividend, 32, 63, 0, 13)),
                        ('product could be zero', product_words, (dividend, 32, 63, 1, 0)),
                        ('product factor can be zero', product_words, (dividend, 32, 63, 0, 3)),
                        ('product could wrap', product_words, (dividend, 32, 63, 1, 1 << 63))):
                    with self.subTest(label=label), self.assertRaisesRegex(ValueError, f'nonzero {kind} DIF divisor'):
                        resolve(words, constants)

        # The compiler joins two independent conditional operands before MUL.
        product = (0x25000002, 0x0e010003, 0x25000104, 0x03030403, 0x10030000, 0x12000009,
                   0x25000203, 0x0e030003, 0x1100000a, 0x25000303, 0x0e010004, 0x25000405,
                   0x03040504, 0x10040000, 0x12000012, 0x25000504, 0x0e040004, 0x11000013,
                   0x25000604, multiply, 0x09020302, ret)
        resolve(product, (dividend, 8, -257 & mask, -1025 & mask, 16, 2, 512))
        resolve(product, (dividend, 8, -257 & mask, -1025 & mask, 16, -2 & mask, -512 & mask))
        for label, operands in (
                ('zero factor', (-257, -1025, 0, 512)),
                ('minus one possible', (-1, -1025, 1, 512)),
                ('opposite endpoint overflow', (-(1 << 62), -257, 2, 512))):
            left_first, left_second, right_first, right_second = operands
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(product, (dividend, 8, left_first & mask, left_second & mask, 16,
                                  right_first, right_second))

    def test_compiler_subtraction_proves_divisor_ranges_on_all_predecessors(self):
        source = """
            struct mapped_value { int quotient; };
            translator struct mapped_value <int input> { quotient = input; };
            provider fixture { probe phase__start(int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('quotient', 1, 4, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        # Stock DIF for input / (((input & 4) != 0 ? 9 : 13) - 2).
        words = (0x0e010002, 0x0e010003, 0x25000004, 0x03030403, 0x25000104, 0x0f030400,
                 0x13000009, 0x0e000003, 0x1100000a, 0x25000203, 0x10030000, 0x1200000f,
                 0x25000303, 0x0e030003, 0x11000010, 0x25000403, 0x25000504, 0x06030403,
                 0x09020302, 0x23000002)
        mask = (1 << 64) - 1
        sign = 1 << 63
        prefix = (4, 0, 1)
        for operation, kind in ((0x09020302, 'signed'), (0x0b020302, 'signed'),
                                (0x0a020302, 'unsigned'), (0x0c020302, 'unsigned')):
            code = words[:-2] + (operation, words[-1])
            with self.subTest(operation=hex(operation)):
                resolve(code, (*prefix, 9, 13, 2))
                resolve(code, (*prefix, (-3) & mask, (-7) & mask, 2))
                resolve(code, (*prefix, sign + 2, sign + 3, 2))
                for label, changed, constants in (
                        ('zero possible', code, (*prefix, 2, 13, 2)),
                        ('range crosses zero', code, (*prefix, 1, 3, 2)),
                        ('negative overflow', code, (*prefix, sign, sign + 2, 2)),
                        ('positive overflow', code, (*prefix, sign - 1, sign - 2, mask)),
                        ('unknown input path', code[:12] + (0x0e010003,) + code[13:], (*prefix, 9, 13, 2))):
                    with self.subTest(label=label), self.assertRaisesRegex(ValueError, f'nonzero {kind} DIF divisor'):
                        resolve(changed, constants)
        maybe_minus_one = (*prefix, 1, (-3) & mask, 2)
        with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
            resolve(words, maybe_minus_one)
        resolve((0x25000602,) + words[1:], (*maybe_minus_one, 12345))
        resolve(words[:-2] + (0x0a020302, words[-1]), maybe_minus_one)

    def test_compiler_narrow_casts_preserve_proven_divisor_ranges(self):
        source = """
            struct mapped_value { int64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        # Native DIF for -12345 / (int64_t)(int8_t)((input & 63U) | 1U).
        prefix = (0x25000002, 0x0e010003, 0x25000104, 0x03030403, 0x25000204, 0x01030403)
        sll, sra, srl, sdiv, srem = 0x04030403, 0x2e030403, 0x05030403, 0x09020302, 0x0b020302
        ret = 0x23000002
        signed_cast = prefix + (0x25000304, sll, sra, sdiv, ret)
        unsigned_view = signed_cast[:-2] + (sll, srl, 0x0c020302, ret)
        dividend = (1 << 64) - 12345
        for maximum, shift in ((127, 56), (32767, 48)):
            with self.subTest(maximum=maximum):
                resolve(signed_cast, (dividend, maximum, 1, shift))
                resolve(unsigned_view, (dividend, maximum, 1, shift))
        for label, constants in (('no positive lower bound', (dividend, 127, 0, 56)),
                                 ('sign can change', (dividend, 255, 1, 56)),
                                 ('shift outside register width', (dividend, 63, 1, 64))):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(signed_cast, constants)

        # Compiler-generated branches select signed values within the narrow type.
        negative = (0x25000002, 0x0e010003, 0x25000104, 0x03030403, 0x10030000, 0x12000009,
                    0x25000203, 0x0e030003, 0x1100000a, 0x25000303, 0x25000404, sll, sra, srem, ret)
        mask = (1 << 64) - 1
        resolve(negative, (dividend, 4, (-128) & mask, (-3) & mask, 56))
        for label, words, constants in (
                ('minus one possible', negative, (dividend, 4, (-1) & mask, (-3) & mask, 56)),
                ('narrowing may truncate to zero', negative, (dividend, 4, 256, (-3) & mask, 56)),
                ('unknown predecessor', negative[:6] + (0x0e010003,) + negative[7:],
                 (dividend, 4, (-7) & mask, (-3) & mask, 56))):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(words, constants)

    def test_compiler_complement_proves_nonzero_and_distinguishes_minus_one(self):
        source = """
            struct mapped_value { int64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        mask = (1 << 64) - 1
        dividend = (-12345) & mask
        complement, ret = 0x0d030003, 0x23000002
        sdiv, srem, udiv, urem = 0x09020302, 0x0b020302, 0x0a020302, 0x0c020302
        base = (0x25000002, 0x0e010003, 0x25000104, 0x04030403, 0x2e030403,
                0x25000204, 0x03030403, 0x25000304, 0x01030403, complement)
        for operation in (sdiv, srem):
            words = base + (operation, ret)
            resolve(words, (dividend, 32, 1023, 1))
            with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(words, (dividend, 32, 1023, 0))
            # Negative divisor -1 is safe with a proven nonnegative dividend.
            resolve(words, (12345, 32, 1023, 0))
        for operation in (udiv, urem):
            resolve(base + (operation, ret), (dividend, 32, 1023, 0))

        branches = (0x25000002, 0x0e010003, 0x25000104, 0x03030403, 0x10030000, 0x12000009,
                    0x25000203, 0x0e030003, 0x1100000a, 0x25000303, complement)
        resolve(branches + (srem, ret), (dividend, 1, -17 & mask, -33 & mask))
        for operation, kind in ((srem, 'signed'), (urem, 'unsigned')):
            words = branches + (operation, ret)
            with self.assertRaisesRegex(ValueError, f'nonzero {kind} DIF divisor'):
                resolve(words, (dividend, 1, mask, -33 & mask))
            unknown = words[:6] + (0x0e010003,) + words[7:]
            with self.assertRaisesRegex(ValueError, f'nonzero {kind} DIF divisor'):
                resolve(unknown, (dividend, 1, -17 & mask, -33 & mask))

        # A proven nonnegative UREM can supply the bound even without an exact interval.
        remainder = (0x25000002, 0x0e010003, 0x25000104, 0x04030403, 0x25000204, 0x0c030403,
                     0x25000304, 0x04030403, 0x2e030403, 0x25000404, 0x01030403, complement, srem, ret)
        resolve(remainder, (dividend, 48, 79, 0, 1))
        with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
            resolve(remainder, (dividend, 48, 79, 0, 0))

    def test_compiler_zero_guards_prove_both_input_partitions(self):
        source = """
            struct mapped_value { uint64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        # Compiled direct truth test for input ? input : 1.
        direct = (0x0e010002, 0x25000003, 0x04020302, 0x0e010003, 0x10030000, 0x12000009,
                  0x0e010003, 0x0e030003, 0x1100000a, 0x25000103, 0x0a020302, 0x23000002)
        resolve(direct, (16, 1))
        # An explicit equality first constructs a boolean and then tests it.
        explicit = (0x0e010002, 0x25000003, 0x04020302, 0x0e010003, 0x25000104, 0x0f030400,
                    0x12000009, 0x0e000003, 0x1100000a, 0x25000203, 0x10030000, 0x1200000f,
                    0x25000303, 0x0e030003, 0x11000010, 0x0e010003, 0x0c020302, 0x23000002)
        resolve(explicit, (48, 0, 1, 17))
        clobbered = direct[:5] + (0x1200000a, 0x0e000001) + direct[6:8] + (0x1100000b,) + direct[9:]
        for label, words, constants in (
                ('zero fallback', direct, (16, 0)),
                ('wrong direction', direct[:5] + (0x13000009,) + direct[6:], (16, 1)),
                ('unrelated test', direct[:4] + (0x10050000,) + direct[5:], (16, 1)),
                ('overwritten input', clobbered, (16, 1)),
                ('new unknown comparison', explicit[:10] + (0x0f040500,) + explicit[11:], (48, 0, 1, 17))):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
                resolve(words, constants)

        signed = (0x25000202, direct[1], 0x0e020002) + direct[3:-2] + (0x09020302, direct[-1])
        resolve(signed, (16, (1 << 64) - 1, 12345))
        with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
            resolve(signed, (16, (1 << 64) - 1, 1 << 63))

    def test_compiler_ordered_divisor_guards_use_native_flags_and_both_branches(self):
        source = """
            struct mapped_value { int64_t ratio; };
            translator struct mapped_value <int input> { ratio = input; };
            provider fixture { probe phase__start(int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        sign = 1 << 63
        word_mask = (1 << 64) - 1
        move_input, fallback, ret = 0x0e010003, 0x25000303, 0x23000002
        sdiv, udiv = 0x09020302, 0x0a020302
        prefix = (0x25000002, move_input, 0x25000104, 0x0f030400)
        boolean = (0x0e000003, 0x11000008, 0x25000203, 0x10030000, 0x1200000d)

        # The compiler materializes ordered comparisons before selecting a divisor.
        def ordered(branch, use_input_if_true, operation):
            first, second = (move_input, fallback) if use_input_if_true else (fallback, move_input)
            return prefix + (branch,) + boolean + (first, 0x0e030003, 0x1100000e, second, operation, ret)

        for branch, bound, use_input_if_true, operation in (
                (0x14000007, 0, True, sdiv), (0x1a000007, 0, False, sdiv),
                (0x18000007, word_mask, True, sdiv), (0x16000007, word_mask, False, sdiv),
                (0x15000007, 0, True, udiv), (0x1b000007, 0, False, udiv),
                (0x17000007, 1, True, udiv), (0x19000007, 1, False, udiv)):
            with self.subTest(branch=hex(branch)):
                words = ordered(branch, use_input_if_true, operation)
                resolve(words, (sign, bound, 1, 13))
                for invalid, constants in (
                        (words, (sign, bound, 1, 0)),
                        (ordered(branch, not use_input_if_true, operation), (sign, bound, 1, 13))):
                    with self.assertRaisesRegex(ValueError, 'nonzero .* DIF divisor'):
                        resolve(invalid, constants)
        with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
            resolve(ordered(0x18000007, True, sdiv), (sign, 0, 1, 13))

        # CMP 0, INT64_MIN wraps its signed difference. Guessing that BG
        # takes the safe arm from mathematical order would miss division by zero.
        direct = (0x25000002, 0x25000103, 0x25000204, 0x0f030400, 0x14000007,
                  0x0e000003, 0x11000008, 0x25000303, udiv, ret)
        with self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
            resolve(direct, (12345, 0, sign, 13))
        unsigned = direct[:4] + (0x15000007,) + direct[5:]
        resolve(unsigned, (12345, word_mask, 1, 13))
        with self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
            resolve(direct, (12345, word_mask, 1, 13))

        # TST clears the prior CMP's negative and borrow flags.
        after_test = (0x25000002, 0x25000104, 0x0f000400, 0x10040000, 0x18000007,
                      0x0e000003, 0x11000008, 0x25000203, udiv, ret)
        for branch in (0x18000007, 0x19000007):
            with self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
                resolve(after_test[:4] + (branch,) + after_test[5:], (12345, 1, 13))

    def test_compiler_unsigned_quotient_bounds_feed_outer_divisors_and_guards(self):
        source = """
            struct mapped_value { uint64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        # A bounded inner UREM or UDIV, cast to int64, offset by one,
        # and used as the outer signed divisor.
        setup = (0x25000002, 0x0e010003, 0x25000104, 0x04030403, 0x25000204)
        rest = (0x25000304, 0x04030403, 0x2e030403, 0x25000404, 0x07030403, 0x09020302, 0x23000002)
        dividend = (1 << 64) - 12345
        for inner in (0x0c030403, 0x0a030403):
            code = setup + (inner,) + rest
            resolve(code, (dividend, 48, 257, 0, 1))
            with self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
                resolve(code, (dividend, 48, 0, 0, 1))
            with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(code, (dividend, 48, 257, 0, 0))
        # Even the top of the possible quotient must allow the offset.
        with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
            resolve(setup + (0x0a030403,) + rest, (dividend, 48, 2, 0, 1))

        # The actual compiler's inclusive guard is true for every UREM
        # result up to 256. A lower cutoff leaves the zero fallback reachable.
        guarded = (0x0e010002, 0x25000003, 0x04020302, 0x0e010003, 0x25000004, 0x04030403,
                   0x25000104, 0x0c030403, 0x25000204, 0x0f030400, 0x1b00000d, 0x0e000003,
                   0x1100000e, 0x25000303, 0x10030000, 0x12000019, 0x0e010003, 0x25000004,
                   0x04030403, 0x25000104, 0x0c030403, 0x25000304, 0x07030403, 0x0e030003,
                   0x1100001a, 0x25000403, 0x0a020302, 0x23000002)
        for branch in (0x1b00000d, 0x1a00000d):  # BLEU and BLE
            code = guarded[:10] + (branch,) + guarded[11:]
            resolve(code, (48, 257, 256, 1, 0))
            with self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
                resolve(code, (48, 257, 255, 1, 0))
        with self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
            resolve(guarded[:10] + (0x1500000d,) + guarded[11:], (48, 257, 256, 1, 0))

    def test_compiler_signed_quotient_and_remainder_bounds_feed_outer_divisors(self):
        source = """
            struct mapped_value { int64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        sign_bit, mask = 1 << 63, (1 << 64) - 1
        negative = (-12345) & mask
        prefix = (0x25000002, 0x0e010003, 0x25000104, 0x04030403, 0x2e030403, 0x25000204, 0x03030403)
        sdiv, srem, sdiv_outer, ret = 0x09030403, 0x0b030403, 0x09020302, 0x23000002
        quotient = prefix + (0x25000304, sdiv, 0x25000404, 0x07030403, sdiv_outer, ret)
        resolve(quotient, (negative, 32, 65535, 17, 7))
        negative_quotient = quotient[:-3] + (0x06030403, sdiv_outer, ret)
        resolve(negative_quotient, (negative, 32, 65535, -17 & mask, 17))
        remainder = prefix + (0x06000303, 0x25000304, srem, 0x25000404, 0x06030403, sdiv_outer, ret)
        for inner in (257, -257):
            resolve(remainder, (negative, 32, 65535, inner & mask, 2))
        for words, constants in (
                (quotient, (negative, 32, 65535, 0, 7)),
                (quotient, (negative, 32, 65535, 17, 0)),
                (remainder, (negative, 32, 65535, 257, 0)),
                (remainder, (sign_bit, 32, 65535, 257, 1)),
                (remainder, (negative, 32, mask, 257, 2))):
            with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(words, constants)

        # Both signs and endpoints of independently selected operands
        # participate in a signed quotient. The divisor range stays negative.
        variable = (0x25000002, 0x0e010003, 0x25000104, 0x03030403, 0x10030000, 0x12000009,
                    0x25000203, 0x0e030003, 0x1100000a, 0x25000303, 0x0e010004, 0x25000405,
                    0x03040504, 0x10040000, 0x12000012, 0x25000504, 0x0e040004, 0x11000013,
                    0x25000604, sdiv, sdiv_outer, ret)
        resolve(variable, (negative, 1, -25 & mask, -33 & mask, 2, -11 & mask, -5 & mask))
        for constants in ((negative, 1, sign_bit, -33 & mask, 2, -1 & mask, -5 & mask),
                          (negative, 1, -25 & mask, -33 & mask, 2, 5, -5 & mask)):
            with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(variable, constants)

        # The compiler compares the negative SREM result before branching on
        # its materialized boolean. Moving the cutoff leaves a zero fallback.
        guarded = (prefix + (0x06000303, 0x25000304, srem, 0x25000404, 0x0f030400, 0x1600000f,
                             0x0e000003, 0x11000010, 0x25000503, 0x10030000, 0x1200001f)
                   + prefix[1:] + (0x06000303, 0x25000304, srem, 0x25000604, 0x06030403, 0x0e030003,
                                  0x11000020, 0x25000703, sdiv_outer, ret))
        resolve(guarded, (negative, 32, 65535, 257, -256 & mask, 1, 2, 0))
        with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
            resolve(guarded, (negative, 32, 65535, 257, -255 & mask, 1, 2, 0))

    def test_compiler_variable_shift_bounds_prove_outer_divisors(self):
        source = """
            struct mapped_value { uint64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        sign, mask = 1 << 63, (1 << 64) - 1
        dividend = (-12345) & mask
        sll, sra, srl, ret = 0x04030403, 0x2e030403, 0x05030403, 0x23000002
        logical = (0x25000002, 0x0e010003, 0x25000104, sll, 0x0e010004, 0x25000205,
                   0x03040504, 0x25000305, 0x01040504, srl, 0x25000404, sll, sra,
                   0x25000504, 0x07030403, 0x09020302, ret)
        resolve(logical, (dividend, 48, 7, 2, 0, 1))
        for label, constants in (('unknown upper count', (dividend, 48, 128, 2, 0, 1)),
                                 ('negative count', (dividend, 48, 7, mask, 0, 1)),
                                 ('offset may exceed signed range', (dividend, 48, 7, 1, 0, 1)),
                                 ('outer zero', (dividend, 48, 7, 2, 0, 0))):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(logical, constants)

        prefix = (0x25000002, 0x0e010003, 0x25000104, sll, sra, 0x25000204, 0x03030403)
        count = (0x0e010004, 0x25000305, 0x03040504, 0x25000405)
        positive = prefix + count + (0x07040504, sra, 0x25000404, 0x07030403, 0x0b020302, ret)
        negative = (prefix + (0x06000303,) + count +
                    (0x01040504, sra, 0x25000504, 0x06030403, 0x09020302, ret))
        resolve(positive, (dividend, 32, 65535, 3, 1))
        resolve(negative, (dividend, 32, 65535, 3, 1, 2))
        for label, constants in (('unsafe -1', (sign, 32, 65535, 3, 1, 1)),
                                 ('unproved shifted value', (dividend, 32, mask, 3, 1, 2)),
                                 ('wide bound on shift count', (dividend, 32, 65535, 127, 1, 2))):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(negative, constants)

        left = (0x0e010002, 0x25000003, 0x04020302, 0x0e010003, 0x25000104, 0x03030403,
                0x25000204, 0x07030403, 0x0e010004, 0x25000305, 0x03040504, 0x25000205,
                0x07040504, sll, 0x0a020302, ret)
        resolve(left, (48, 65535, 1, 7))
        for label, constants in (('wrapped value', (48, (1 << 62) - 1, 1, 7)),
                                 ('count may reach 64', (48, 65535, 1, 63)),
                                 ('zero shifted value', (48, 65535, 0, 7))):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
                resolve(left, constants)

    def test_compiler_signed_width_bounds_after_truncating_casts(self):
        source = """
            struct mapped_value { int64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        mask, sign = (1 << 64) - 1, 1 << 63
        dividend = (-12345) & mask
        cast = (0x0e010003, 0x25000104, 0x04030403, 0x2e030403)
        prefix = (0x25000002,) + cast
        positive = prefix + (0x25000204, 0x07030403, 0x09020302, 0x23000002)
        negative = prefix + (0x25000204, 0x06030403, 0x0b020302, 0x23000002)
        for width in (8, 16, 32):
            nearest = 1 << (width - 1)
            shift = 64 - width
            with self.subTest(width=width):
                resolve(positive, (dividend, shift, nearest + 1))
                resolve(negative, (dividend, shift, nearest + 2))
                with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                    resolve(positive, (dividend, shift, nearest))
                with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                    resolve(negative, (sign, shift, nearest))
        for constants in ((dividend, 64, 129), (dividend, 56, sign - 1)):
            with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(positive, constants)

        # Native signed-byte BGE is inclusive at -128, its exact lower bound.
        guarded = (prefix + (0x25000204, 0x0f030400, 0x1600000a, 0x0e000003, 0x1100000b,
                             0x25000303, 0x10030000, 0x12000015)
                   + cast + (0x25000404, 0x07030403, 0x0e030003, 0x11000016, 0x25000503,
                             0x09020302, 0x23000002))
        resolve(guarded, (dividend, 56, -128 & mask, 1, 129, 0))
        with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
            resolve(guarded, (dividend, 56, -127 & mask, 1, 129, 0))

    def test_compiler_bit_masks_prove_nonzero_and_exclude_minus_one(self):
        source = """
            struct mapped_value { int64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers, *, local=False):
            strings = b'\0masked\0' if local else b'\0'
            variables = DOF_VARIABLE.pack(1, 1280, 1, 2, 3, 0, 1, 0, 0, 8) if local else b''
            member = TranslatorMember('ratio', 1, 8, words, integers, strings, variables)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        sign, mask = 1 << 63, (1 << 64) - 1
        dividend = (-12345) & mask
        and_word, or_word, xor_word, not_word = 0x03030403, 0x01030403, 0x02030403, 0x0d030003
        sdiv, srem, udiv, ret = 0x09020302, 0x0b020302, 0x0a020302, 0x23000002
        prefix = (0x25000002, 0x0e010003, 0x25000104, 0x04030403, 0x2e030403, 0x25000204)
        masked = prefix + (or_word, 0x25000304, and_word, sdiv, ret)
        resolve(masked, (dividend, 32, 1, 255))
        resolve(masked[:-2] + (udiv, ret), (dividend, 32, 256, 511))
        resolve(masked[:-2] + (srem, ret), (sign, 32, -32768 & mask, -2 & mask))
        flipped = prefix + (and_word, 0x25000304, xor_word, srem, ret)
        resolve(flipped, (dividend, 32, 255, 256))
        resolve(prefix + (and_word, not_word, 0x25000304, and_word, sdiv, ret), (dividend, 32, 255, 256))
        for code, constants in ((masked, (dividend, 32, 1, 254)),
                                (masked, (sign, 32, -32768 & mask, mask)),
                                (flipped, (dividend, 32, 255, 128))):
            with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(code, constants)

        # Both paths set bit zero before masking, so a by-value local can
        # carry that proof. A branch without it makes the divisor unsafe.
        joined = (0x25000002, 0x0e010003, 0x25000104, and_word, 0x10030000, 0x12000008,
                  0x25000203, 0x11000009, 0x25000303, 0x25000404, and_word, sdiv, ret)
        constants = (dividend, 4, 1, 3, 1)
        resolve(joined, constants)
        through_local = joined[:9] + (0x39050003, 0x38050003) + joined[9:]
        resolve(through_local, constants, local=True)
        with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
            resolve(through_local, (dividend, 4, 1, 2, 1), local=True)
        with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
            resolve(joined[:10] + (0x07030403,) + joined[10:], constants)

    def test_compiler_right_shift_bits_cover_exact_and_variable_counts(self):
        source = """
            struct mapped_value { int64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        sign, mask = 1 << 63, (1 << 64) - 1
        dividend = (-12345) & mask
        sll, srl, sra = 0x04030403, 0x05030403, 0x2e030403
        udiv, sdiv, srem, ret = 0x0a020302, 0x09020302, 0x0b020302, 0x23000002
        raw = (0x0e010002, 0x25000003, 0x04020302, 0x0e010003, 0x25000004, sll, 0x25000104, 0x01030403)
        logical = raw + (0x25000204, srl, udiv, ret)
        resolve(logical, (48, 256, 8))
        resolve(logical, (48, sign, 63))
        for constants in ((48, 128, 8), (48, 256, 64), (48, 256, mask)):
            with self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
                resolve(logical, constants)

        signed = (0x25000002, 0x0e010003, 0x25000104, sll, sra, 0x25000204, 0x01030403,
                  0x25000304, sra, 0x25000404, 0x03030403, sdiv, ret)
        resolve(signed, (dividend, 32, 65536, 16, 255))
        with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
            resolve(signed, (dividend, 32, 65536, 16, 254))

        # Each count 4..7 shifts a different forced bit into bit zero.
        variable = raw + (0x0e010004, 0x25000205, 0x03040504, 0x25000305, 0x01040504, srl, udiv, ret)
        resolve(variable, (48, 240, 3, 4))
        independent_value = variable[:3] + (0x0e000003,) + variable[4:]
        resolve(independent_value, (48, 240, 3, 4))
        for constants in ((48, 112, 3, 4), (48, 240, 127, 4)):
            with self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
                resolve(independent_value, constants)

        # SRA retains the known negative sign and the guaranteed clear bit;
        # SRL instead clears the sign even for an all-ones input word.
        negative = (signed[:7] + (0x25000304, 0x03030403, 0x0e010004, 0x25000405, 0x03040504,
                                  0x25000505, 0x01040504, sra, srem, ret))
        resolve(negative, (sign, 32, -65536 & mask, -16 & mask, 3, 1))
        all_ones_possible = (sign, 32, -65536 & mask, mask, 3, 1)
        with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
            resolve(negative, all_ones_possible)
        resolve(negative[:-3] + (srl, srem, ret), all_ones_possible)

    def test_compiler_left_shift_bits_survive_wrapping_and_narrowing(self):
        source = """
            struct mapped_value { int64_t ratio; };
            translator struct mapped_value <unsigned int input> { ratio = input; };
            provider fixture { probe phase__start(unsigned int value) : (struct mapped_value value); };
        """
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        pair = ('unsigned int', 'struct mapped_value')

        def resolve(words, integers):
            member = TranslatorMember('ratio', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        sign, mask = 1 << 63, (1 << 64) - 1
        dividend = (-12345) & mask
        sll, sra, or_word, and_word = 0x04030403, 0x2e030403, 0x01030403, 0x03030403
        udiv, sdiv, srem, ret = 0x0a020302, 0x09020302, 0x0b020302, 0x23000002
        raw = (0x0e010002, 0x25000003, 0x04020302, 0x0e010003, 0x25000004, sll, 0x25000104, or_word)
        fixed = raw + (0x25000204, sll, udiv, ret)
        resolve(fixed, (48, 1, 16))
        for constants in ((48, sign, 16), (48, 1, 64), (48, 1, mask)):
            with self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
                resolve(fixed, constants)

        signed_top = (0x25000002, 0x0e010003, 0x25000104, sll, sra,
                      0x25000204, or_word, 0x25000304, sll, srem, ret)
        resolve(signed_top, (sign, 32, 1, 63))
        with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
            resolve(signed_top, (dividend, 32, 2, 63))

        variable = raw + (0x0e010004, 0x25000205, 0x03040504, 0x25000305, 0x01040504, sll, udiv, ret)
        resolve(variable, (48, 15, 3, 1))
        independent_value = variable[:3] + (0x0e000003,) + variable[4:]
        with self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
            resolve(independent_value, (48, 1 << 62, 3, 1))
        with self.assertRaisesRegex(ValueError, 'nonzero unsigned DIF divisor'):
            resolve(variable, (48, 15, 127, 1))

        # The cast retains the set low bit and a clear bit that excludes -1.
        byte = (0x25000002, 0x0e010003, 0x25000104, and_word, 0x25000204, or_word,
                0x25000304, sll, sra, sdiv, ret)
        resolve(byte, (sign, 253, 1, 56))
        for constants in ((sign, 255, 1, 56), (dividend, 253, 512, 56)):
            with self.assertRaisesRegex(ValueError, 'nonzero signed DIF divisor'):
                resolve(byte, constants)

    def test_compiler_pointer_locals_preserve_by_value_storage_and_validation(self):
        source = """
            struct view { uintptr_t address; };
            translator struct view <void *input> {
                address = ((this->pointer = input), (uintptr_t)this->pointer);
            };
            provider fixture { probe phase__start(void *word) : (struct view word); };
        """
        words = (0x0e010002, 0x39050002, 0x38050002, 0x23000002)
        pair = ('void *', 'struct view')

        def resolve(code=words, *, width=4, type_flags=0, access_flags=3, scope=2):
            row = DOF_VARIABLE.pack(1, 1280, 1, scope, access_flags, 0, 3, type_flags, 0, width)
            member = TranslatorMember('address', 1, 4, code, (), b'\0pointer\0', row)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
            data, _ = registration_for_providers(providers, sites, translators=translators)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[pair], (member,))

        resolve()
        for changes, problem in (
                ({'width': 8}, 'declared by-value'),
                ({'type_flags': 1}, 'declared by-value'),
                ({'scope': 1}, 'undeclared DIF local'),
                ({'access_flags': 2}, 'incompatible DIF local access flags'),
                ({'code': words[:1] + words[2:]}, 'reads uninitialized DIF local'),
                ({'code': words[:2] + (0x4e000002, words[-1])}, "unsupported DIF instruction 'xlate'")):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, problem):
                resolve(**changes)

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
        # Stock translator code also adds an offset to the loaded local.
        local_sum = words[:19] + (0x25000404, 0x07030403) + words[19:]
        self.assertEqual(resolve(local_sum, (*constants, 2), variable()).instructions, local_sum)
        with self.assertRaisesRegex(ValueError, 'needs a nonzero unsigned DIF divisor'):
            resolve(local_sum, (1, 0, 3, 1 << 63, 2), variable())
        overwritten = local_sum[:18] + (0x0e010003, 0x39050103) + local_sum[18:]
        with self.assertRaisesRegex(ValueError, 'needs a nonzero unsigned DIF divisor'):
            resolve(overwritten, (*constants, 2), variable())
        # Negative branch-selected local minus two, followed by signed REM.
        local_difference = local_sum[:-3] + (0x06030403, 0x0b020302, local_sum[-1])
        negative_bases = (1, 0, (1 << 64) - 3, (1 << 64) - 7, 2)
        self.assertEqual(resolve(local_difference, negative_bases, variable()).instructions, local_difference)
        for bases in ((1, 0, 1, (1 << 64) - 7, 2), (1, 0, 2, (1 << 64) - 7, 2)):
            with self.assertRaisesRegex(ValueError, 'needs a nonzero signed DIF divisor'):
                resolve(local_difference, bases, variable())
        overwritten = local_difference[:18] + (0x0e010003, 0x39050103) + local_difference[18:]
        with self.assertRaisesRegex(ValueError, 'needs a nonzero signed DIF divisor'):
            resolve(overwritten, negative_bases, variable())
        wide_literals = (1, 0, (1 << 32) + 1, (1 << 33) + 2)
        wide = resolve(words, wide_literals, variable(width=8))
        self.assertEqual(wide.integers, wide_literals)
        self.assertEqual(wide.variables, variable(width=8))
        wide_signed_literals = (1, 0, (1 << 64) - ((1 << 32) + 1), (1 << 33) + 2)
        wide_signed_words = words[:19] + (0x09020302,) + words[20:]
        self.assertEqual(resolve(wide_signed_words, wide_signed_literals, variable(width=8)).integers,
                         wide_signed_literals)
        with self.assertRaisesRegex(ValueError, 'reads uninitialized DIF local'):
            resolve(words[:12] + (0x0e020002,) + words[13:], wide_literals, variable(width=8))
        mixed_literals = (1, 0, (1 << 64) - 5, 3)
        for operation in (0x09020302, 0x0b020302):
            signed_words = words[:19] + (operation,) + words[20:]
            self.assertEqual(resolve(signed_words, mixed_literals, variable()).instructions, signed_words)
            for invalid in (0, (1 << 64) - 1):
                with self.subTest(operation=operation, invalid=invalid), self.assertRaisesRegex(
                        ValueError, 'needs a nonzero signed DIF divisor'):
                    resolve(signed_words, (1, 0, invalid, 3), variable())
            unknown_operand = signed_words[:18] + (0x0e010003,) + signed_words[19:]
            with self.assertRaisesRegex(ValueError, 'needs a nonzero signed DIF divisor'):
                resolve(unknown_operand, mixed_literals, variable())
        for operation in (0x0a020302, 0x0c020302):
            unsigned_words = words[:19] + (operation,) + words[20:]
            self.assertEqual(resolve(unsigned_words, mixed_literals, variable(width=8)).integers, mixed_literals)
        for code, integers, table, diagnostic in (
                (words[:12] + (0x0e020002,) + words[13:], constants, variable(), 'reads uninitialized DIF local'),
                (words[:18] + (0x38050203,) + words[19:], constants, variable(), 'uses undeclared DIF local'),
                (words, (1, 0, 0, 7), variable(), 'needs a nonzero unsigned DIF divisor'),
                (words, constants, variable(scope=0), 'uses undeclared DIF local'),
                (words, constants, variable(kind=0), 'needs a declared by-value integer DIF local'),
                (words, constants, variable(type_flags=1), 'needs a declared by-value integer DIF local'),
                (words, constants, variable(flags=1), 'has incompatible DIF local access flags')):
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(ValueError, diagnostic):
                resolve(code, integers, table)

        other = TranslatorMember('other', 1, 4, words, constants, accepted.strings, variable(width=8))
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

    def test_compiler_probe_context_scalars_validate_and_round_trip(self):
        source = """
            struct reading {
                uint64_t arrival;
                uint64_t current;
                uint32_t process;
                uint32_t thread;
                uint32_t error;
                uint32_t local;
                uint32_t bounded;
                int64_t signed_bounded;
            };
            translator struct reading <uint32_t input> {
                arrival = timestamp + input;
                current = vtimestamp;
                process = (uint32_t)pid;
                thread = (uint32_t)tid + 1;
                error = (uint32_t)errno;
                local = ((this->cached = (uint32_t)pid + input), this->cached);
                bounded = input / ((uint32_t)pid | 1);
                signed_bounded = -12345LL / ((int64_t)(uint32_t)tid | 1LL);
            };
            provider fixture { probe phase__start(uint32_t value) : (struct reading value); };
        """
        pair = ('uint32_t', 'struct reading')

        def builtin_var(name_offset, identifier, width):
            return DOF_VARIABLE.pack(name_offset, identifier, 1, 0, 1, 0, 1, 0, 0, width)

        def local_var(name_offset, identifier, width, flags=3):
            return DOF_VARIABLE.pack(name_offset, identifier, 1, 2, flags, 0, 1, 0, 0, width)

        ret = 0x23000002
        members = (
            TranslatorMember('arrival', 1, 8,
                             (dif_var(DIF_OP_LDGS, 0x101, 2), 0x0e010003, 0x07020302, ret),
                             (), b'\0timestamp\0', builtin_var(1, 0x101, 8)),
            TranslatorMember('current', 1, 8,
                             (dif_var(DIF_OP_LDGS, 0x102, 2), ret),
                             (), b'\0vtimestamp\0', builtin_var(1, 0x102, 8)),
            TranslatorMember('process', 1, 4,
                             (dif_var(DIF_OP_LDGS, 0x116, 2), 0x25000003, 0x04020302, 0x05020302, ret),
                             (32,), b'\0pid\0', builtin_var(1, 0x116, 4)),
            TranslatorMember('thread', 1, 4,
                             (dif_var(DIF_OP_LDGS, 0x117, 2), 0x25000003, 0x04020302, 0x05020302,
                              0x25000103, 0x07020302, ret),
                             (32, 1), b'\0tid\0', builtin_var(1, 0x117, 4)),
            TranslatorMember('error', 1, 4,
                             (dif_var(DIF_OP_LDGS, 0x120, 2), 0x25000003, 0x04020302, 0x05020302, ret),
                             (32,), b'\0errno\0', builtin_var(1, 0x120, 4)),
            TranslatorMember('local', 1, 4,
                             (dif_var(DIF_OP_LDGS, 0x116, 2), 0x25000003, 0x04020302, 0x05020302,
                              0x0e010003, 0x07020302, 0x39050002, 0x38050002, ret),
                             (32,), b'\0pid\0cached\0',
                             builtin_var(1, 0x116, 4) + local_var(5, 0x500, 4)),
            TranslatorMember('bounded', 1, 4,
                             (0x0e010002, dif_var(DIF_OP_LDGS, 0x116, 3), 0x25000004, 0x04030403,
                              0x05030403, 0x25000104, 0x01030403, 0x0a020302, ret),
                             (32, 1), b'\0pid\0', builtin_var(1, 0x116, 4)),
            TranslatorMember('signed_bounded', 1, 8,
                             (0x25000002, dif_var(DIF_OP_LDGS, 0x117, 3), 0x25000104, 0x04030403,
                              0x05030403, 0x25000204, 0x01030403, 0x09020302, ret),
                             ((1 << 64) - 12345, 32, 1), b'\0tid\0', builtin_var(1, 0x117, 4)),
        )
        providers, translators = parse_provider_file(source, compiled={pair: members})
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                decoded, rows = decode_translator_dof(dof)
                self.assertEqual(decoded[pair], members)
                export, = [row for row in rows if row['kind'] == 'translator-export']
                self.assertEqual(export['attributes'], dict(name=6, data=6, dependency=5))
                program = Program(dof)
                raw_attr = DOF_XLATOR.unpack(program.body(program.sections[export['section']]))[5]
                self.assertEqual(raw_attr, 0x06060500)

        # Changing a DIF local's width across members still fails even with scope-0 builtins present.
        widened_local = TranslatorMember('bounded', 1, 4,
                                         (dif_var(DIF_OP_LDGS, 0x116, 2), 0x39050002, 0x38050002, ret),
                                         (), b'\0pid\0cached\0',
                                         builtin_var(1, 0x116, 4) + local_var(5, 0x500, 8))
        bad_translators = {pair: (*members[:6], widened_local, members[7])}
        _, sites = patch_provider_sites(object_file()[0], providers)
        bad_dof, _ = registration_for_providers(providers, sites, translators=bad_translators)
        with self.assertRaisesRegex(ValueError, 'DIF local 1280 changes width between translator members'):
            decode_translator_dof(bad_dof)

    def test_compiler_probe_context_scalars_reject_invalid_globals_writes_and_unsafe_divisors(self):
        source = """
            struct reading { int64_t value; };
            translator struct reading <uint32_t input> { value = input; };
            provider fixture { probe phase__start(uint32_t word) : (struct reading word); };
        """
        pair = ('uint32_t', 'struct reading')
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        ret = 0x23000002

        def var_row(name_off=1, ident=0x116, kind=1, scope=0, flags=1,
                    type_kind=0, ctf_kind=1, type_flags=0, width=4):
            return DOF_VARIABLE.pack(name_off, ident, kind, scope, flags, type_kind, ctf_kind, type_flags, 0, width)

        def build(words, integers=(), strings=b'\0pid\0', variables=None, *, xlator_attr=None):
            if variables is None:
                variables = var_row()
            member = TranslatorMember('value', 1, 8, words, integers, strings, variables)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            dof, _ = registration_for_providers(providers, sites, translators=translators)
            if xlator_attr is not None:
                dof = bytearray(dof)
                prog = Program(dof)
                export, = [row for row in prog.rows() if row['kind'] == 'translator-export']
                struct.pack_into('<I', dof, prog.sections[export['section']].offset + 20, xlator_attr)
                dof = bytes(dof)
            return decode_translator_dof(dof)

        valid_ldgs = (dif_var(DIF_OP_LDGS, 0x116, 2), ret)
        build(valid_ldgs)

        # Reject invalid scope=0 global declarations.
        for label, strings, table, diagnostic in (
                ('regs array id', b'\0regs\0', var_row(ident=0x0001, kind=0, width=8), 'declared by-value'),
                ('curcpu id', b'\0curcpu\0', var_row(ident=0x121, width=4), 'declared by-value'),
                ('unimplemented builtin 0x122', b'\0x\0', var_row(ident=0x122, width=4), 'declared by-value'),
                ('unimplemented builtin 0x210', b'\0x\0', var_row(ident=0x210, width=4), 'declared by-value'),
                ('oversized global byref', b'\0big\0',
                 var_row(ident=0x500, flags=3, ctf_kind=4, type_flags=1, width=16385), 'declared by-value'),
                ('mismatched name', b'\0tid\0', var_row(ident=0x116, width=4), 'declared by-value'),
                ('empty name', b'\0', var_row(name_off=0, ident=0x116, width=4), 'declared by-value'),
                ('pid wrong size 8', b'\0pid\0', var_row(ident=0x116, width=8), 'declared by-value'),
                ('timestamp wrong size 4', b'\0timestamp\0', var_row(ident=0x101, width=4), 'declared by-value'),
                ('array kind', b'\0pid\0', var_row(kind=0), 'declared by-value'),
                ('flags zero', b'\0pid\0', var_row(flags=0), 'declared by-value'),
                ('flags mod', b'\0pid\0', var_row(flags=2), 'declared by-value'),
                ('flags ref+mod', b'\0pid\0', var_row(flags=3), 'declared by-value'),
                ('flags extra', b'\0pid\0', var_row(flags=5), 'declared by-value'),
                ('string dif type', b'\0pid\0', var_row(type_kind=1), 'declared by-value'),
                ('pointer ctf kind', b'\0pid\0', var_row(ctf_kind=3), 'declared by-value'),
                ('enum ctf kind', b'\0pid\0', var_row(ctf_kind=8), 'declared by-value'),
                ('byref type flag', b'\0pid\0', var_row(type_flags=1), 'declared by-value'),
                ('duplicate builtin', b'\0pid\0', var_row() + var_row(), 'duplicate DIF global 278')):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, diagnostic):
                build(valid_ldgs, strings=strings, variables=table)

        # Reject bad ldgs/stgs/cross-scope instructions.
        local_only = var_row(ident=0x500, scope=2, flags=3)
        for label, words, strings, table, diagnostic in (
                ('undeclared builtin', (dif_var(DIF_OP_LDGS, 0x116, 2), ret), b'\0', b'', 'undeclared DIF global 278'),
                ('ldgs on local id', (dif_var(DIF_OP_LDGS, 0x500, 2), ret), b'\0x\0', local_only,
                 'undeclared DIF global 1280'),
                ('ldls on global id', (0x38011602, ret), b'\0pid\0', var_row(), 'undeclared DIF local 278'),
                ('stls on global id', (0x39011602, ret), b'\0pid\0', var_row(), 'undeclared DIF local 278'),
                ('ldgs writes r0', (dif_var(DIF_OP_LDGS, 0x116, 0), ret), b'\0pid\0', var_row(),
                 'writes the zero DIF register'),
                ('ldgs writes r8', (dif_var(DIF_OP_LDGS, 0x116, 8), ret), b'\0pid\0', var_row(),
                 'invalid DIF register'),
                ('stgs on builtin rejected', ((42 << 24) | (0x116 << 8) | 2, ret), b'\0pid\0', var_row(),
                 'undeclared DIF global 278')):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, diagnostic):
                build(words, strings=strings, variables=table)

        # Reject unsafe division using probe-context scalars and clobbered registers.
        ts_var = var_row(ident=0x101, width=8)
        errno_var = var_row(ident=0x120, width=4)
        # Unsigned division by timestamp | 1 is safe; signed division with negative dividend is unsafe (could be -1).
        build((0x0e010002, dif_var(DIF_OP_LDGS, 0x101, 3), 0x25000004, 0x01030403, 0x0a020302, ret),
              (1,), b'\0timestamp\0', ts_var)
        build((0x25000002, dif_var(DIF_OP_LDGS, 0x101, 3), 0x25000104, 0x03030403,
               0x25000204, 0x01030403, 0x09020302, ret),
              ((1 << 64) - 12345, (1 << 63) - 1, 1), b'\0timestamp\0', ts_var)
        for label, words, ints, strings, table, diagnostic in (
                ('raw pid divisor', (0x0e010002, dif_var(DIF_OP_LDGS, 0x116, 3), 0x0a020302, ret),
                 (), b'\0pid\0', var_row(), 'nonzero unsigned DIF divisor'),
                ('ldgs clobbers nonzero reg',
                 (0x0e010002, 0x25000003, dif_var(DIF_OP_LDGS, 0x120, 3), 0x0a020302, ret),
                 (5,), b'\0errno\0', errno_var, 'nonzero unsigned DIF divisor'),
                ('signed timestamp | 1 may be -1',
                 (0x25000002, dif_var(DIF_OP_LDGS, 0x101, 3), 0x25000104, 0x01030403, 0x09020302, ret),
                 ((1 << 64) - 12345, 1), b'\0timestamp\0', ts_var, 'nonzero signed DIF divisor')):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, diagnostic):
                build(words, ints, strings, table)

        # Reject malformed stability attributes (nonzero pad or out-of-range levels).
        for attr in (0x06060501, 0x08060500, 0x06080500, 0x06060600):
            with self.subTest(attr=hex(attr)), self.assertRaisesRegex(ValueError, 'valid Vita translator stability'):
                build(valid_ldgs, xlator_attr=attr)

    def test_compiler_endian_subroutines_round_trip_with_evolving_attributes_and_safe_divisors(self):
        source = """
            struct reading {
                uint16_t host16;
                uint16_t net16;
                uint32_t host32;
                uint32_t net32;
                uint64_t host64;
                uint64_t net64;
                uint32_t roundtrip;
                uint32_t joined;
                uint32_t quotient32;
                uint32_t quotient16;
                uint32_t shifted16;
                int64_t signed64;
                uint64_t guarded64;
                uint32_t zero_reg_push;
                uint32_t net_pid;
            };
            translator struct reading <uint32_t input> {
                host16 = ntohs((uint16_t)input);
                net16 = htons(input);
                host32 = ntohl(input);
                net32 = htonl(input);
                host64 = ntohll(((uint64_t)input << 32) | 0x01020304);
                net64 = htonll(((uint64_t)input << 32) | 0x05060708);
                roundtrip = ntohl(htonl(input));
                joined = (input & 1) ? ntohl(input) : ntohl(input + 1);
                quotient32 = input / ntohl(input | 1);
                quotient16 = input / htons((uint16_t)input | 1);
                shifted16 = input / (htons((uint16_t)input | 1) >> 8);
                signed64 = -12345LL / (int64_t)htonll(((uint64_t)input << 32) | 0x01020384);
                guarded64 = input ? input / ntohll(input) : 0;
                zero_reg_push = ntohl(0);
                net_pid = htonl((uint32_t)pid);
            };
            provider fixture { probe phase__start(uint32_t value) : (struct reading value); };
        """
        pair = ('uint32_t', 'struct reading')
        flushts = dif(DIF_OP_FLUSHTS)
        pushtv_3_2 = dif(DIF_OP_PUSHTV, 0, 3, 2)
        pushtv_4_3 = dif(DIF_OP_PUSHTV, 0, 4, 3)
        ret = 0x23000002
        pid_var = DOF_VARIABLE.pack(1, 0x116, 1, 0, 1, 0, 1, 0, 0, 4)
        members = (
            TranslatorMember('host16', 1, 2,
                             (0x0e010002, 0x25000003, 0x04020302, 0x05020302,
                              flushts, 0x25000103, pushtv_3_2, dif_var(DIF_OP_CALL, 38, 2), ret),
                             (48, 2)),
            # Stock htons(uint32_t) pushes size 4 after sll 48; srl 48.
            TranslatorMember('net16', 1, 2,
                             (0x0e010002, flushts, 0x25000003, 0x04020302, 0x05020302,
                              0x25000103, pushtv_3_2, dif_var(DIF_OP_CALL, 35, 2), ret),
                             (48, 4)),
            TranslatorMember('host32', 1, 4,
                             (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 39, 2), ret),
                             (4,)),
            TranslatorMember('net32', 1, 4,
                             (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 36, 2), ret),
                             (4,)),
            TranslatorMember('host64', 1, 8,
                             (0x0e010002, 0x25000003, 0x04020302, 0x25000103, 0x01020302,
                              flushts, 0x25000203, pushtv_3_2, dif_var(DIF_OP_CALL, 40, 2), ret),
                             (32, 0x01020304, 8)),
            TranslatorMember('net64', 1, 8,
                             (0x0e010002, 0x25000003, 0x04020302, 0x25000103, 0x01020302,
                              flushts, 0x25000203, pushtv_3_2, dif_var(DIF_OP_CALL, 37, 2), ret),
                             (32, 0x05060708, 8)),
            TranslatorMember('roundtrip', 1, 4,
                             (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 36, 2),
                              flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 39, 2), ret),
                             (4,)),
            TranslatorMember('joined', 1, 4,
                             (0x0e010002, 0x25000003, 0x03020302, 0x10020000, 0x1200000c,
                              0x0e010002, flushts, 0x25000103, pushtv_3_2, dif_var(DIF_OP_CALL, 39, 2),
                              0x0e020002, 0x11000013,
                              0x0e010002, 0x25000003, 0x07020302, flushts, 0x25000103, pushtv_3_2,
                              dif_var(DIF_OP_CALL, 39, 2), ret),
                             (1, 4)),
            TranslatorMember('quotient32', 1, 4,
                             (0x0e010002, 0x0e010003, 0x25000004, 0x01030403,
                              flushts, 0x25000104, pushtv_4_3, dif_var(DIF_OP_CALL, 39, 3), 0x0a020302, ret),
                             (1, 4)),
            TranslatorMember('quotient16', 1, 4,
                             (0x0e010002, 0x0e010003, 0x25000004, 0x04030403, 0x05030403,
                              0x25000104, 0x01030403, flushts, 0x25000004, 0x04030403, 0x05030403,
                              0x25000204, pushtv_4_3, dif_var(DIF_OP_CALL, 35, 3), 0x0a020302, ret),
                             (48, 1, 4)),
            TranslatorMember('shifted16', 1, 4,
                             (0x0e010002, 0x0e010003, 0x25000004, 0x04030403, 0x05030403,
                              0x25000104, 0x01030403, flushts, 0x25000204, pushtv_4_3,
                              dif_var(DIF_OP_CALL, 35, 3), 0x25000304, 0x05030403, 0x0a020302, ret),
                             (48, 1, 4, 8)),
            TranslatorMember('signed64', 1, 8,
                             (0x25000002, 0x0e010003, 0x25000104, 0x04030403, 0x25000204, 0x01030403,
                              flushts, 0x25000304, pushtv_4_3, dif_var(DIF_OP_CALL, 37, 3), 0x09020302, ret),
                             ((1 << 64) - 12345, 32, 0x01020384, 8)),
            TranslatorMember('guarded64', 1, 8,
                             (0x0e010002, 0x10020000, 0x1200000a,
                              0x0e010003, flushts, 0x25000004, pushtv_4_3, dif_var(DIF_OP_CALL, 40, 3),
                              0x0a020302, 0x1100000b, 0x0e000002, ret),
                             (8,)),
            # pushtv permits %r0 for both size and value registers.
            TranslatorMember('zero_reg_push', 1, 4,
                             (flushts, dif(DIF_OP_PUSHTV, 0, 0, 0), dif_var(DIF_OP_CALL, 39, 2), ret),
                             ()),
            TranslatorMember('net_pid', 1, 4,
                             (dif_var(DIF_OP_LDGS, 0x116, 2), 0x25000003, 0x04020302, 0x05020302,
                              flushts, 0x25000103, pushtv_3_2, dif_var(DIF_OP_CALL, 36, 2), ret),
                             (32, 4), b'\0pid\0', pid_var),
        )
        providers, translators = parse_provider_file(source, compiled={pair: members})
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                decoded, rows = decode_translator_dof(dof)
                self.assertEqual(decoded[pair], members)
                export, = [row for row in rows if row['kind'] == 'translator-export']
                self.assertEqual(export['attributes'], dict(name=5, data=5, dependency=5))
                program = Program(dof)
                raw_attr = DOF_XLATOR.unpack(program.body(program.sections[export['section']]))[5]
                self.assertEqual(raw_attr, 0x05050500)

        # Also verify interval, constant, signed dividend, and branch-merged tuple stack proofs.
        div_source = """
            struct ratio { int64_t value; };
            translator struct ratio <uint32_t input> { value = input; };
            provider fixture { probe phase__start(uint32_t word) : (struct ratio word); };
        """
        div_pair = ('uint32_t', 'struct ratio')
        div_sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]

        def check_div(words, integers):
            member = TranslatorMember('value', 1, 8, words, integers)
            p, t = parse_provider_file(div_source, compiled={div_pair: (member,)})
            data, _ = registration_for_providers(p, div_sites, translators=t)
            decoded, _ = decode_translator_dof(data)
            self.assertEqual(decoded[div_pair], (member,))

        # Interval proof across 16-bit swap: (-12345) / htons((input & 0xff) + 1)
        check_div((0x25000002, 0x0e010003, 0x25000104, 0x03030403, 0x25000204, 0x07030403,
                   flushts, 0x25000304, pushtv_4_3, dif_var(DIF_OP_CALL, 35, 3), 0x09020302, ret),
                  ((1 << 64) - 12345, 0xff, 1, 2))
        # Constant swap: input / htons(256) and shift-by-htons(256)
        check_div((0x0e010002, 0x25000003, flushts, 0x25000104, pushtv_4_3,
                   dif_var(DIF_OP_CALL, 35, 3), 0x09020302, ret),
                  (256, 2))
        # Nonnegative dividend from 64-bit swap of [1, 64] divided by -1.
        check_div((0x0e010002, 0x25000003, 0x03020302, 0x25000103, 0x07020302,
                   flushts, 0x25000203, pushtv_3_2, dif_var(DIF_OP_CALL, 40, 2),
                   0x25000303, 0x09020302, ret),
                  (0x3f, 1, 8, (1 << 64) - 1))
        # Branch-merged tuple stack: both arms push 1 nonzero value, shared call + udiv.
        check_div((0x0e010002, 0x25000003, 0x03020302, 0x10020000, 0x1200000a,
                   flushts, 0x25000103, 0x25000204, pushtv_4_3, 0x1100000e,
                   flushts, 0x25000303, 0x25000204, pushtv_4_3,
                   0x0e010002, dif_var(DIF_OP_CALL, 39, 3), 0x0a020302, ret),
                  (1, 3, 4, 7))

    def test_compiler_endian_subroutines_reject_invalid_tuple_ops_attributes_and_unsafe_divisors(self):
        source = """
            struct ratio { int64_t value; };
            translator struct ratio <uint32_t input> { value = input; };
            provider fixture { probe phase__start(uint32_t word) : (struct ratio word); };
        """
        pair = ('uint32_t', 'struct ratio')
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        flushts = dif(DIF_OP_FLUSHTS)
        pushtv_3_2 = dif(DIF_OP_PUSHTV, 0, 3, 2)
        pushtv_4_3 = dif(DIF_OP_PUSHTV, 0, 4, 3)
        call39_2 = dif_var(DIF_OP_CALL, 39, 2)
        ret = 0x23000002

        def build(words, integers=(), *, xlator_attr=None):
            member = TranslatorMember('value', 1, 8, words, integers)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            dof, _ = registration_for_providers(providers, sites, translators=translators)
            if xlator_attr is not None:
                dof = bytearray(dof)
                prog = Program(dof)
                export, = [row for row in prog.rows() if row['kind'] == 'translator-export']
                struct.pack_into('<I', dof, prog.sections[export['section']].offset + 20, xlator_attr)
                dof = bytes(dof)
            return decode_translator_dof(dof)

        valid = (0x0e010002, flushts, 0x25000003, pushtv_3_2, call39_2, ret)
        build(valid, (4,))

        # Reject Vita-unsupported subroutines, registers, reserved bits, tuple types, and unsupported opcodes.
        for label, words, ints, diagnostic in (
                ('subr mutex_owned', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 1, 2), ret),
                 (4,), "unsupported DIF instruction 'call'"),
                ('subr rw_read_held', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 5, 2), ret),
                 (4,), "unsupported DIF instruction 'call'"),
                ('subr copyout', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 13, 2), ret),
                 (4,), "unsupported DIF instruction 'call'"),
                ('subr copyoutstr', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 14, 2), ret),
                 (4,), "unsupported DIF instruction 'call'"),
                ('subr bcopy', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 16, 2), ret),
                 (4,), "unsupported DIF instruction 'call'"),
                ('subr msgdsize', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 18, 2), ret),
                 (4,), "unsupported DIF instruction 'call'"),
                ('subr ddi_pathname', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 22, 2), ret),
                 (4,), "unsupported DIF instruction 'call'"),
                ('subr inet_ntop', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 41, 2), ret),
                 (4,), "unsupported DIF instruction 'call'"),
                ('subr inet_ntoa', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 42, 2), ret),
                 (4,), "unsupported DIF instruction 'call'"),
                ('subr inet_ntoa6', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 43, 2), ret),
                 (4,), "unsupported DIF instruction 'call'"),
                ('subr 47 oob', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 47, 2), ret),
                 (4,), "unsupported DIF instruction 'call'"),
                ('call writes r0', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 39, 0), ret),
                 (4,), 'writes the zero DIF register'),
                ('call writes r8', (0x0e010002, flushts, 0x25000003, pushtv_3_2, dif_var(DIF_OP_CALL, 39, 8), ret),
                 (4,), 'invalid DIF register'),
                ('flushts reserved r1', (0x0e010002, dif(DIF_OP_FLUSHTS, 1, 0, 0), pushtv_3_2, call39_2, ret),
                 (), 'nonzero reserved DIF bits'),
                ('flushts reserved r2', (0x0e010002, dif(DIF_OP_FLUSHTS, 0, 1, 0), pushtv_3_2, call39_2, ret),
                 (), 'nonzero reserved DIF bits'),
                ('flushts reserved rd', (0x0e010002, dif(DIF_OP_FLUSHTS, 0, 0, 1), pushtv_3_2, call39_2, ret),
                 (), 'nonzero reserved DIF bits'),
                ('pushtv string type', (0x0e010002, flushts, dif(DIF_OP_PUSHTV, 1, 0, 2), call39_2, ret),
                 (), 'unsupported DIF tuple type'),
                ('pushtv unknown type', (0x0e010002, flushts, dif(DIF_OP_PUSHTV, 2, 0, 2), call39_2, ret),
                 (), 'unsupported DIF tuple type'),
                ('pushtv size reg 8', (0x0e010002, flushts, dif(DIF_OP_PUSHTV, 0, 8, 2), call39_2, ret),
                 (), 'invalid DIF register'),
                ('pushtv value reg 8', (0x0e010002, flushts, dif(DIF_OP_PUSHTV, 0, 0, 8), call39_2, ret),
                 (), 'invalid DIF register'),
                ('pushtr unknown type', (0x0e010002, flushts, dif(48, 2, 0, 2), call39_2, ret),
                 (), 'unsupported DIF tuple type'),
                ('popts reserved bits', (0x0e010002, flushts, pushtv_3_2, dif(50, 0, 0, 1), ret),
                 (), 'nonzero reserved DIF bits')):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, diagnostic):
                build(words, ints)

        # Reject tuple stack discipline violations.
        for label, words, ints, diagnostic in (
                ('empty stack no pushtv', (0x0e010002, call39_2, ret), (), 'exactly one DIF tuple argument'),
                ('empty stack after flushts', (0x0e010002, flushts, call39_2, ret), (), 'exactly one DIF tuple argument'),
                ('two tuples before call', (0x0e010002, flushts, pushtv_3_2, pushtv_3_2, call39_2, ret),
                 (), 'exactly one DIF tuple argument'),
                ('second call missing flushts',
                 (0x0e010002, flushts, pushtv_3_2, call39_2, pushtv_3_2, call39_2, ret),
                 (), 'exactly one DIF tuple argument'),
                ('branch depth 0 vs 1 at call',
                 (0x0e010002, 0x10020000, 0x12000005, flushts, pushtv_3_2, call39_2, ret),
                 (), 'exactly one DIF tuple argument'),
                ('branch depth 1 vs 2 at call',
                 (0x0e010002, flushts, pushtv_3_2, 0x10020000, 0x12000006, pushtv_3_2, call39_2, ret),
                 (), 'exactly one DIF tuple argument'),
                ('tuple stack overflow', (0x0e010002, flushts) + (pushtv_3_2,) * 9 + (ret,),
                 (), 'overflows the DIF tuple stack')):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, diagnostic):
                build(words, ints)

        # Reject unsafe divisors involving endian swaps.
        for label, words, ints, diagnostic in (
                ('raw ntohl(input)',
                 (0x0e010002, 0x0e010003, flushts, 0x25000004, pushtv_4_3,
                  dif_var(DIF_OP_CALL, 39, 3), 0x0a020302, ret),
                 (4,), 'nonzero unsigned DIF divisor'),
                ('htons truncates bit 16 with shifts',
                 (0x0e010002, 0x0e010003, 0x25000004, 0x01030403, 0x25000104, 0x04030403, 0x05030403,
                  flushts, 0x25000204, pushtv_4_3, dif_var(DIF_OP_CALL, 35, 3), 0x0a020302, ret),
                 (0x10000, 48, 4), 'nonzero unsigned DIF divisor'),
                ('htons truncates bit 16 without shifts',
                 (0x0e010002, 0x0e010003, 0x25000004, 0x01030403,
                  flushts, 0x25000104, pushtv_4_3, dif_var(DIF_OP_CALL, 35, 3), 0x0a020302, ret),
                 (0x10000, 4), 'nonzero unsigned DIF divisor'),
                ('htons(0x10000) constant truncates to 0',
                 (0x0e010002, 0x25000003, flushts, 0x25000104, pushtv_4_3,
                  dif_var(DIF_OP_CALL, 35, 3), 0x0a020302, ret),
                 (0x10000, 2), 'nonzero unsigned DIF divisor'),
                ('ntohl(0) constant is 0',
                 (0x0e010002, flushts, dif(DIF_OP_PUSHTV, 0, 0, 0),
                  dif_var(DIF_OP_CALL, 39, 3), 0x0a020302, ret),
                 (), 'nonzero unsigned DIF divisor'),
                ('htons((input & 0xffff) + 1) crosses 65536',
                 (0x0e010002, 0x0e010003, 0x25000004, 0x03030403, 0x25000104, 0x07030403,
                  flushts, 0x25000204, pushtv_4_3, dif_var(DIF_OP_CALL, 35, 3), 0x0a020302, ret),
                 (0xffff, 1, 2), 'nonzero unsigned DIF divisor'),
                ('raw ntohll(input)',
                 (0x0e010002, 0x0e010003, flushts, 0x25000004, pushtv_4_3,
                  dif_var(DIF_OP_CALL, 40, 3), 0x0a020302, ret),
                 (8,), 'nonzero unsigned DIF divisor'),
                ('signed htonll(input | 1) may be -1',
                 (0x25000002, 0x0e010003, 0x25000104, 0x01030403, flushts, 0x25000204, pushtv_4_3,
                  dif_var(DIF_OP_CALL, 37, 3), 0x09020302, ret),
                 ((1 << 64) - 12345, 1, 8), 'nonzero signed DIF divisor'),
                ('htonll(0x80) dividend is INT64_MIN divided by -1',
                 (0x25000002, flushts, 0x25000103, pushtv_3_2, dif_var(DIF_OP_CALL, 37, 2),
                  0x25000203, 0x09020302, ret),
                 (0x80, 8, (1 << 64) - 1), 'nonzero signed DIF divisor'),
                ('htonll((input & 0xff) + 1) dividend can be INT64_MIN divided by -1',
                 (0x0e010002, 0x25000003, 0x03020302, 0x25000103, 0x07020302,
                  flushts, 0x25000203, pushtv_3_2, dif_var(DIF_OP_CALL, 37, 2),
                  0x25000303, 0x09020302, ret),
                 (0xff, 1, 8, (1 << 64) - 1), 'nonzero signed DIF divisor'),
                ('branch-merged pushtv has zero arm',
                 (0x0e010002, 0x25000003, 0x03020302, 0x10020000, 0x1200000a,
                  flushts, 0x25000103, 0x25000204, pushtv_4_3, 0x1100000e,
                  flushts, 0x25000303, 0x25000204, pushtv_4_3,
                  0x0e010002, dif_var(DIF_OP_CALL, 39, 3), 0x0a020302, ret),
                 (1, 3, 4, 0), 'nonzero unsigned DIF divisor')):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, diagnostic):
                build(words, ints)

        # Reject malformed stability attributes (nonzero pad or out-of-range levels).
        for attr in (0x05050501, 0x08050500, 0x05080500, 0x05050600):
            with self.subTest(attr=hex(attr)), self.assertRaisesRegex(ValueError, 'valid Vita translator stability'):
                build(valid, (4,), xlator_attr=attr)

    @unittest.skipUnless(os.getenv('PSP2_DTRACE_COMPILER'), 'requires the native libdtrace adapter')
    def test_native_compiler_links_probe_context_and_endian_translators(self):
        compiler = Path(os.environ['PSP2_DTRACE_COMPILER']).resolve()
        probe_context_source = """
            struct reading {
                uint64_t arrival;
                uint64_t current;
                uint32_t process;
                uint32_t thread;
                uint32_t error;
                uint32_t bounded;
            };
            translator struct reading <uint32_t input> {
                arrival = timestamp + input;
                current = vtimestamp;
                process = (uint32_t)pid;
                thread = (uint32_t)tid + 1;
                error = (uint32_t)errno;
                bounded = input / ((uint32_t)pid | 1);
            };
            provider fixture { probe phase__start(uint32_t value) : (struct reading value); };
        """
        endian_source = """
            struct reading {
                uint16_t host16;
                uint16_t net16;
                uint32_t host32;
                uint32_t net32;
                uint64_t host64;
                uint64_t net64;
                uint32_t roundtrip;
                uint32_t joined;
                uint32_t quotient;
                uint32_t net_pid;
            };
            translator struct reading <uint32_t input> {
                host16 = ntohs((uint16_t)input);
                net16 = htons(input);
                host32 = ntohl(input);
                net32 = htonl(input);
                host64 = ntohll(((uint64_t)input << 32) | 0x01020304);
                net64 = htonll(((uint64_t)input << 32) | 0x05060708);
                roundtrip = ntohl(htonl(input));
                joined = (input & 1) ? ntohl(input) : ntohl(input + 1);
                quotient = input / ntohl(input | 1);
                net_pid = htonl((uint32_t)pid);
            };
            provider fixture { probe phase__start(uint32_t value) : (struct reading value); };
        """
        with TemporaryDirectory() as folder:
            root = Path(folder)
            for label, source_text, expected_attr in (
                    ('probe-context', probe_context_source, dict(name=6, data=6, dependency=5)),
                    ('endian', endian_source, dict(name=5, data=5, dependency=5))):
                src = root / f'{label}.d'
                src.write_text(source_text)
                saved_dof = root / f'{label}.saved.dof'
                run([str(compiler), '-32', '-G', '-x', 'errtags', '-x', 'late=dynamic',
                     '-x', 'linktype=dof', '-s', str(src), '-o', str(saved_dof)], check=True)
                for thumb in (False, True):
                    obj = root / f'{label}-{thumb}.o'
                    obj.write_bytes(object_file(thumb=thumb)[0])
                    out_fresh = root / f'{label}-{thumb}-fresh'
                    out_saved = root / f'{label}-{thumb}-saved'
                    link_objects(src, out_fresh, [obj], raw_dof=True, dynamic_translators=True, compiler=compiler)
                    link_objects(src, out_saved, [obj], raw_dof=True, dynamic_translators=True, translator_dof=saved_dof)
                    fresh_bytes = (out_fresh / 'provider.dof').read_bytes()
                    saved_bytes = (out_saved / 'provider.dof').read_bytes()
                    self.assertEqual(fresh_bytes, saved_bytes)
                    decoded, rows = decode_translator_dof(fresh_bytes)
                    self.assertEqual(decoded, decode_translator_dof(saved_dof.read_bytes())[0])
                    export, = [row for row in rows if row['kind'] == 'translator-export']
                    self.assertEqual(export['attributes'], expected_attr)

            # Negative native controls: unsafe divisors rejected by dtrace_link, cpu rejected by compiler.
            for label, expr, diagnostic in (
                    ('raw-pid-div', 'value / pid', 'nonzero unsigned DIF divisor'),
                    ('raw-ntohl-div', 'value / ntohl(value)', 'nonzero unsigned DIF divisor'),
                    ('truncated-htons-div', 'value / htons(value | 0x10000)', 'nonzero unsigned DIF divisor')):
                bad = (f'struct r {{ uint32_t x; }}; translator struct r <uint32_t value> {{ x = {expr}; }}; '
                       'provider fixture { probe phase__start(uint32_t v) : (struct r v); };')
                with self.subTest(label=label), self.assertRaisesRegex(ValueError, diagnostic):
                    compile_translators(compiler, bad)
            cpu_src = ('struct r { uint32_t x; }; translator struct r <uint32_t value> { x = cpu + value; }; '
                       'provider fixture { probe phase__start(uint32_t v) : (struct r v); };')
            with self.assertRaises(CalledProcessError):
                compile_translators(compiler, cpu_src)

    def test_vita_difo_general_opcodes_variables_subroutines_and_types_round_trip(self):
        source = """
            struct pair { uint32_t a; uint32_t b; };
            union mix { uint32_t u; uint64_t w; };
            typedef string label_t;
            struct out {
                string literal;
                string custom_str;
                label_t aliased;
                struct pair nested;
                union mix tagged;
                char fixed[16];
                uint64_t loads;
                uint64_t scratch;
                uint64_t builtins;
                uint64_t vars;
                uint64_t subrs;
                uint32_t no_strtab;
            };
            translator struct out <uint32_t input> {
                literal = "a;b{c}";
                custom_str = "short";
                aliased = "alias";
                nested = *(struct pair *)alloca(8);
                tagged = *(union mix *)alloca(8);
                fixed = "hi";
                loads = input;
                scratch = input;
                builtins = input;
                vars = input;
                subrs = input;
                no_strtab = 0;
            };
            provider fixture { probe phase__start(uint32_t value) : (struct out *value); };
        """
        pair = ('uint32_t', 'struct out')
        flushts = dif(DIF_OP_FLUSHTS)
        popts = dif(50)
        nop = dif(36)
        pushtv_0_2 = dif(DIF_OP_PUSHTV, 0, 0, 2)
        pushtr_ctf = dif(48, 0, 0, 2)
        pushtr_str = dif(48, 1, 0, 2)
        ret2 = 0x23000002
        ret0 = 0x23000000

        def var_row(name_off, ident, kind, scope, flags, tk, tck, tf, width):
            return DOF_VARIABLE.pack(name_off, ident, kind, scope, flags, tk, tck, tf, 0, width)

        # Exercise every load opcode (ldsb..ldx 28..34, uldsb..uldx 64..70, rldsb..rldx 71..77) + scmp + nop.
        load_ops = tuple(dif(op, 1, 0, 2) for op in (*range(28, 35), *range(64, 78)))
        loads_code = (nop,) + load_ops + (dif(39, 2, 2, 0), ret2)

        # Exercise allocs (58), copys (59), stb..stx (60..63), popts (50), pushtr (48).
        scratch_code = (
            dif_var(0x25, 0, 2), dif(58, 2, 0, 3), dif(59, 1, 2, 3),
            dif(60, 1, 0, 3), dif(61, 1, 0, 3), dif(62, 1, 0, 3), dif(63, 1, 0, 3),
            flushts, pushtr_ctf, pushtr_str, popts, popts, ret2,
        )

        # Exercise ldga (args=0, uregs=2) and diverse Vita 3.65 built-ins including 0x200..0x20f __SCE__ vars.
        builtin_specs = (
            ('args', 0x0000, 0, 0, 1, 0, 1, 0, 4),
            ('uregs', 0x0002, 0, 0, 1, 0, 1, 0, 8),
            ('curthread', 0x0100, 1, 0, 1, 0, 3, 0, 4),
            ('ipl', 0x0103, 1, 0, 1, 0, 1, 0, 4),
            ('epid', 0x0104, 1, 0, 1, 0, 1, 0, 4),
            ('id', 0x0105, 1, 0, 1, 0, 1, 0, 4),
            ('arg0', 0x0106, 1, 0, 1, 0, 1, 0, 8),
            ('arg9', 0x010f, 1, 0, 1, 0, 1, 0, 8),
            ('stackdepth', 0x0110, 1, 0, 1, 0, 1, 0, 4),
            ('caller', 0x0111, 1, 0, 1, 0, 1, 0, 4),
            ('probeprov', 0x0112, 1, 0, 1, 1, 0, 1, 256),
            ('probemod', 0x0113, 1, 0, 1, 1, 0, 1, 256),
            ('probefunc', 0x0114, 1, 0, 1, 1, 0, 1, 256),
            ('probename', 0x0115, 1, 0, 1, 1, 0, 1, 256),
            ('execname', 0x0118, 1, 0, 1, 1, 0, 1, 256),
            ('zonename', 0x0119, 1, 0, 1, 1, 0, 1, 0),
            ('walltimestamp', 0x011a, 1, 0, 1, 0, 1, 0, 8),
            ('ustackdepth', 0x011b, 1, 0, 1, 0, 1, 0, 4),
            ('ucaller', 0x011c, 1, 0, 1, 0, 1, 0, 8),
            ('ppid', 0x011d, 1, 0, 1, 0, 1, 0, 4),
            ('uid', 0x011e, 1, 0, 1, 0, 1, 0, 4),
            ('gid', 0x011f, 1, 0, 1, 0, 1, 0, 4),
            ('chip', 0x0200, 1, 0, 1, 0, 1, 0, 4),
            ('cpu', 0x0201, 1, 0, 1, 0, 1, 0, 4),
            ('threadname', 0x0202, 1, 0, 1, 1, 0, 1, 256),
            ('priority', 0x0203, 1, 0, 1, 0, 1, 0, 4),
            ('affinity', 0x0204, 1, 0, 1, 0, 1, 0, 4),
            ('procname', 0x0205, 1, 0, 1, 1, 0, 1, 256),
            ('procmaintid', 0x0206, 1, 0, 1, 0, 1, 0, 4),
            ('threadtype', 0x0207, 1, 0, 1, 0, 1, 0, 4),
            ('hparamvdd', 0x0208, 1, 0, 1, 0, 1, 0, 4),
            ('cpch5', 0x020d, 1, 0, 1, 0, 1, 0, 4),
            ('hparamtemp', 0x020e, 1, 0, 1, 0, 1, 0, 4),
            ('cpch7', 0x020f, 1, 0, 1, 0, 1, 0, 4),
        )
        b_strings = bytearray(b'\0')
        b_vars = bytearray()
        b_code = []
        for bname, bid, bkind, bscope, bflags, btk, btck, btf, bsz in builtin_specs:
            off = len(b_strings)
            b_strings.extend(bname.encode() + b'\0')
            b_vars.extend(var_row(off, bid, bkind, bscope, bflags, btk, btck, btf, bsz))
            if bkind == 0:
                b_code.append(dif(40, bid, 0, 2))
            else:
                b_code.append(dif_var(DIF_OP_LDGS, bid, 2))
        b_code.append(ret2)

        # Exercise user global/thread/local scalars, global/thread associative arrays, and by-ref local string.
        v_strings = b'\0gvar\0tvar\0gmap\0tmap\0lstr\0'
        v_vars = (
            var_row(1, 0x500, 1, 0, 3, 0, 1, 0, 4)     # global scalar
            + var_row(6, 0x500, 1, 1, 3, 0, 1, 0, 4)   # thread-local scalar (same id, distinct scope)
            + var_row(11, 0x501, 0, 0, 3, 0, 1, 0, 8)  # global assoc array
            + var_row(16, 0x501, 0, 1, 3, 0, 1, 0, 8)  # thread-local assoc array
            + var_row(21, 0x502, 1, 2, 3, 1, 0, 1, 0)  # by-ref clause-local string (size 0 -> 256)
        )
        v_code = (
            0x0e010002,
            dif_var(42, 0x500, 2), dif_var(41, 0x500, 2),  # stgs / ldgs
            dif_var(45, 0x500, 0), dif_var(44, 0x500, 2),  # stts (%r0 allowed) / ldts
            flushts, pushtv_0_2,
            dif_var(54, 0x501, 2), dif_var(52, 0x501, 2),  # stgaa / ldgaa
            dif_var(55, 0x501, 2), dif_var(53, 0x501, 2),  # sttaa / ldtaa
            dif_var(57, 0x502, 2), dif_var(56, 0x502, 2),  # stls / ldls (by-ref string)
            ret2,
        )

        # Exercise every allowed Vita 3.65 subroutine at every supported arity.
        subr_code = [0x0e010002]
        for subr, arities in (
                (0, (0,)), (8, (2,)), (9, (1, 2)), (10, (0,)), (11, (1,)), (12, (1,)),
                (15, (1,)), (17, (3,)), (20, (1,)), (21, (1,)), (23, (2,)), (24, (1,)),
                (25, (1,)), (26, (1,)), (27, (1,)), (28, (2,)), (29, (2,)), (30, (2,)),
                (31, (2,)), (32, (2, 3)), (33, (2, 3)), (34, (2, 3)),
                (35, (1,)), (36, (1,)), (37, (1,)), (38, (1,)), (39, (1,)), (40, (1,)),
                (44, (1,)), (45, (1,)), (46, (1,))):
            for arity in arities:
                subr_code.append(flushts)
                subr_code.extend([pushtv_0_2] * arity)
                subr_code.append(dif_var(DIF_OP_CALL, subr, 2))
        subr_code.append(ret2)

        members = (
            TranslatorMember('literal', 0, 256, (dif_var(38, 1, 2), ret2), (), b'\0a;b{c}\0', b'', 1, 1),
            TranslatorMember('custom_str', 0, 64, (dif_var(38, 1, 2), ret2), (), b'\0short\0', b'', 1, 1),
            TranslatorMember('aliased', 4, 256, (dif_var(38, 1, 2), ret2), (), b'\0alias\0', b'', 0, 1),
            TranslatorMember('nested', 6, 8, (0x0e010002, ret2), (), b'\0', b'', 0, 1),
            TranslatorMember('tagged', 7, 8, (0x0e010002, ret2), (), b'\0', b'', 0, 1),
            TranslatorMember('fixed', 4, 16, (dif_var(38, 1, 2), ret2), (), b'\0hi\0', b'', 0, 1),
            TranslatorMember('loads', 1, 8, loads_code, ()),
            TranslatorMember('scratch', 1, 8, scratch_code, (8,)),
            TranslatorMember('builtins', 1, 8, tuple(b_code), (), bytes(b_strings), bytes(b_vars)),
            TranslatorMember('vars', 1, 8, v_code, (), v_strings, v_vars),
            TranslatorMember('subrs', 1, 8, tuple(subr_code), ()),
            TranslatorMember('no_strtab', 1, 4, (ret0,), (), None, b''),
        )
        providers, translators = parse_provider_file(source, compiled={pair: members})
        for thumb in (False, True):
            with self.subTest(thumb=thumb):
                _, sites = patch_provider_sites(object_file(thumb=thumb)[0], providers)
                dof, _ = registration_for_providers(providers, sites, translators=translators)
                decoded, rows = decode_translator_dof(dof)
                self.assertEqual(decoded[pair], members)
                export, = [row for row in rows if row['kind'] == 'translator-export']
                self.assertEqual(export['attributes'], dict(name=5, data=5, dependency=5))
                # Verify arbitrary valid DOF_XLATOR stability attributes round-trip verbatim.
                for custom_attr in (0x07070500, 0x06060500, 0x05050500, 0x04040500, 0x01010000):
                    patched = bytearray(dof)
                    prog = Program(patched)
                    exp_row, = [row for row in prog.rows() if row['kind'] == 'translator-export']
                    struct.pack_into('<I', patched, prog.sections[exp_row['section']].offset + 20, custom_attr)
                    redecoded, _ = decode_translator_dof(bytes(patched))
                    re_providers, re_translators = parse_provider_file(source, compiled=redecoded)
                    re_dof, _ = registration_for_providers(re_providers, sites, translators=re_translators)
                    re_prog = Program(re_dof)
                    re_exp, = [row for row in re_prog.rows() if row['kind'] == 'translator-export']
                    observed = DOF_XLATOR.unpack(re_prog.body(re_prog.sections[re_exp['section']]))[5]
                    self.assertEqual(observed, custom_attr)

        # Verify string translator input compatibility (string, char *, signed char * vs unsigned char *).
        str_src = """
            struct info { uint32_t len; };
            translator struct info <string s> { len = strlen(s); };
            provider fixture {
                probe from__str(string text) : (struct info *text);
                probe from__cstr(char *text) : (struct info *text);
            };
        """
        str_member = TranslatorMember('len', 1, 4, (0x0e010002, flushts, pushtr_str, dif_var(DIF_OP_CALL, 12, 2), ret2), ())
        str_providers, _ = parse_provider_file(str_src, compiled={('string', 'struct info'): (str_member,)})
        self.assertEqual(str_providers['fixture']['from-str'].translator_refs, (('string', 'struct info'),))
        self.assertEqual(str_providers['fixture']['from-cstr'].translator_refs, (('string', 'struct info'),))
        with self.assertRaisesRegex(ValueError, 'D_PROV_PRXLATOR'):
            parse_provider_file(str_src.replace('char *text', 'unsigned char *text'),
                                compiled={('string', 'struct info'): (str_member,)})

    def test_vita_difo_general_rejects_unsupported_opcodes_subroutines_variables_and_tables(self):
        source = """
            struct view { int64_t value; };
            translator struct view <uint32_t input> { value = input; };
            provider fixture { probe phase__start(uint32_t word) : (struct view word); };
        """
        pair = ('uint32_t', 'struct view')
        sites = [('fixture', 'phase-start', 'callsite', 0, False, 'callsite')]
        flushts = dif(DIF_OP_FLUSHTS)
        popts = dif(50)
        pushtv_0_2 = dif(DIF_OP_PUSHTV, 0, 0, 2)
        ret2 = 0x23000002

        def var_row(name_off=1, ident=0x500, kind=1, scope=0, flags=3, tk=0, tck=1, tf=0, width=4):
            return DOF_VARIABLE.pack(name_off, ident, kind, scope, flags, tk, tck, tf, 0, width)

        def build(words, integers=(), strings=b'\0', variables=b''):
            member = TranslatorMember('value', 1, 8, words, integers, strings, variables)
            providers, translators = parse_provider_file(source, compiled={pair: (member,)})
            dof, _ = registration_for_providers(providers, sites, translators=translators)
            return decode_translator_dof(dof)

        # Reject all Vita-unsupported opcodes (illegal=0, ldta=43, xlate=78, xlarg=79, unknown=80).
        for op, label in ((0, 'illegal'), (43, 'ldta'), (78, 'xlate'), (79, 'xlarg'), (80, 'unknown')):
            with self.subTest(opcode=label), self.assertRaisesRegex(ValueError, 'unsupported DIF instruction'):
                build((dif(op, 1, 0, 2), ret2))

        # Reject every Vita-unimplemented/ILLOP/destructive/SDK-unsupported subroutine.
        for subr in (*range(1, 8), 13, 14, 16, 18, 19, 22, 41, 42, 43, 47):
            with self.subTest(subr=subr), self.assertRaisesRegex(ValueError, "unsupported DIF instruction 'call'"):
                build((0x0e010002, flushts, pushtv_0_2, dif_var(DIF_OP_CALL, subr, 2), ret2))

        # Reject invalid registers and reserved bits across newly allowed opcodes.
        for label, words, strings, variables, diagnostic in (
                ('ldx r1=8', (dif(34, 8, 0, 2), ret2), b'\0', b'', 'invalid DIF register'),
                ('ldx r2!=0', (dif(34, 1, 1, 2), ret2), b'\0', b'', 'nonzero reserved DIF bits'),
                ('ldx rd=0', (dif(34, 1, 0, 0), ret2), b'\0', b'', 'writes the zero DIF register'),
                ('uldx r1=8', (dif(70, 8, 0, 2), ret2), b'\0', b'', 'invalid DIF register'),
                ('rldx rd=0', (dif(77, 1, 0, 0), ret2), b'\0', b'', 'writes the zero DIF register'),
                ('stx rd=0', (dif(63, 1, 0, 0), ret2), b'\0', b'', 'writes the zero DIF register'),
                ('stx rd=8', (dif(63, 1, 0, 8), ret2), b'\0', b'', 'invalid DIF register'),
                ('stx r2!=0', (dif(63, 1, 1, 2), ret2), b'\0', b'', 'nonzero reserved DIF bits'),
                ('copys rd=0', (dif(59, 1, 2, 0), ret2), b'\0', b'', 'writes the zero DIF register'),
                ('allocs r2!=0', (dif(58, 1, 1, 2), ret2), b'\0', b'', 'nonzero reserved DIF bits'),
                ('allocs rd=0', (dif(58, 1, 0, 0), ret2), b'\0', b'', 'writes the zero DIF register'),
                ('scmp rd!=0', (dif(39, 1, 2, 1), ret2), b'\0', b'', 'nonzero reserved DIF bits'),
                ('nop reserved', (dif(36, 0, 0, 1), ret2), b'\0', b'', 'nonzero reserved DIF bits'),
                ('ldga r2=8', (dif(40, 2, 8, 2), ret2), b'\0uregs\0', var_row(1, 2, 0, 0, 1, 0, 1, 0, 8),
                 'invalid DIF register'),
                ('ldga rd=0', (dif(40, 2, 0, 0), ret2), b'\0uregs\0', var_row(1, 2, 0, 0, 1, 0, 1, 0, 8),
                 'writes the zero DIF register'),
                ('ldga regs id=1', (dif(40, 1, 0, 2), ret2), b'\0uregs\0', var_row(1, 2, 0, 0, 1, 0, 1, 0, 8),
                 'undeclared DIF global 1'),
                ('sets without strtab', (dif_var(38, 0, 2), ret2), None, b'', 'without a string table'),
                ('unterminated strtab', (0x0e010002, ret2), b'\0abc', b'', 'unterminated DIF string table'),
                ('stts below ubase', (dif_var(45, 0x116, 2), ret2), b'\0pid\0', var_row(1, 0x116, 1, 0, 1),
                 'undeclared DIF thread-local 278'),
                ('ldgaa on scalar global', (flushts, pushtv_0_2, dif_var(52, 0x500, 2), ret2),
                 b'\0g\0', var_row(1, 0x500, 1, 0, 3), 'incompatible DIF global access flags')):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, diagnostic):
                build(words, strings=strings, variables=variables)

        # Reject tuple stack arity mismatches across general subroutines and associative arrays.
        gmap_row = var_row(1, 0x501, 0, 0, 3, 0, 1, 0, 8)
        tmap_row = var_row(1, 0x501, 0, 1, 3, 0, 1, 0, 8)
        for label, words, strings, variables, diagnostic in (
                ('rand with 1 arg', (0x0e010002, flushts, pushtv_0_2, dif_var(DIF_OP_CALL, 0, 2), ret2),
                 b'\0', b'', 'invalid DIF tuple argument count'),
                ('copyin with 1 arg', (0x0e010002, flushts, pushtv_0_2, dif_var(DIF_OP_CALL, 8, 2), ret2),
                 b'\0', b'', 'invalid DIF tuple argument count'),
                ('copyin with 3 args', (0x0e010002, flushts, pushtv_0_2, pushtv_0_2, pushtv_0_2,
                                        dif_var(DIF_OP_CALL, 8, 2), ret2),
                 b'\0', b'', 'invalid DIF tuple argument count'),
                ('copyinstr with 0 args', (flushts, dif_var(DIF_OP_CALL, 9, 2), ret2),
                 b'\0', b'', 'invalid DIF tuple argument count'),
                ('copyinstr with 3 args', (0x0e010002, flushts, pushtv_0_2, pushtv_0_2, pushtv_0_2,
                                           dif_var(DIF_OP_CALL, 9, 2), ret2),
                 b'\0', b'', 'invalid DIF tuple argument count'),
                ('copyinto with 2 args', (0x0e010002, flushts, pushtv_0_2, pushtv_0_2,
                                          dif_var(DIF_OP_CALL, 17, 2), ret2),
                 b'\0', b'', 'invalid DIF tuple argument count'),
                ('lltostr with 2 args', (0x0e010002, flushts, pushtv_0_2, pushtv_0_2,
                                         dif_var(DIF_OP_CALL, 24, 2), ret2),
                 b'\0', b'', 'exactly one DIF tuple argument'),
                ('substr with 1 arg', (0x0e010002, flushts, pushtv_0_2, dif_var(DIF_OP_CALL, 32, 2), ret2),
                 b'\0', b'', 'invalid DIF tuple argument count'),
                ('popts drops below arity', (0x0e010002, flushts, pushtv_0_2, pushtv_0_2, popts,
                                             dif_var(DIF_OP_CALL, 23, 2), ret2),
                 b'\0', b'', 'invalid DIF tuple argument count'),
                ('ldgaa empty tuple', (flushts, dif_var(52, 0x501, 2), ret2),
                 b'\0g\0', gmap_row, 'needs at least one DIF tuple key'),
                ('sttaa empty tuple', (flushts, dif_var(55, 0x501, 2), ret2),
                 b'\0t\0', tmap_row, 'needs at least one DIF tuple key')):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, diagnostic):
                build(words, strings=strings, variables=variables)

        # Dataflow soundness: scmp clears prior cmp flags; by-ref local does not propagate nonzero scalar;
        # loads and non-endian calls clobber proved nonzero registers.
        byref_local = var_row(1, 0x500, 1, 2, 3, 1, 0, 1, 256)
        for label, words, ints, strings, variables, diagnostic in (
                ('scmp invalidates prior cmp guard',
                 (0x0e010002, 0x0f020000, dif(39, 2, 2, 0), 0x12000005, 0x0a020202, ret2),
                 (), b'\0', b'', 'nonzero unsigned DIF divisor'),
                ('byref local does not prove nonzero divisor',
                 (0x25000002, dif_var(57, 0x500, 2), dif_var(56, 0x500, 3), 0x0a020302, ret2),
                 (7,), b'\0s\0', byref_local, 'nonzero unsigned DIF divisor'),
                ('lduw clobbers nonzero reg',
                 (0x0e010002, 0x25000003, dif(33, 2, 0, 3), 0x0a020302, ret2),
                 (5,), b'\0', b'', 'nonzero unsigned DIF divisor'),
                ('rand clobbers nonzero reg',
                 (0x0e010002, 0x25000003, flushts, dif_var(DIF_OP_CALL, 0, 3), 0x0a020302, ret2),
                 (5,), b'\0', b'', 'nonzero unsigned DIF divisor')):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, diagnostic):
                build(words, ints, strings, variables)

        # Cross-member global variable layout mismatch must fail.
        m1 = TranslatorMember('a', 1, 8, (dif_var(41, 0x500, 2), ret2), (), b'\0g\0', var_row(1, 0x500, 1, 0, 1, 0, 1, 0, 4))
        m2 = TranslatorMember('b', 1, 8, (dif_var(41, 0x500, 2), ret2), (), b'\0g\0', var_row(1, 0x500, 1, 0, 1, 0, 1, 0, 8))
        two_src = """
            struct two { int64_t a; int64_t b; };
            translator struct two <uint32_t input> { a = input; b = input; };
            provider fixture { probe phase__start(uint32_t word) : (struct two word); };
        """
        two_providers, two_translators = parse_provider_file(two_src, compiled={('uint32_t', 'struct two'): (m1, m2)})
        bad_dof, _ = registration_for_providers(two_providers, sites, translators=two_translators)
        with self.assertRaisesRegex(ValueError, 'DIF global 1280 changes layout between translator members'):
            decode_translator_dof(bad_dof)

        # Uncompiled static fallback refuses by-ref members and string translator inputs.
        for bad_src, diagnostic in (
                ('struct s { string label; }; translator struct s <uint32_t v> { label = "x"; }; '
                 'provider p { probe hit(uint32_t v) : (struct s *v); };',
                 'by-reference translator member .* requires --compiler'),
                ('struct s { uint32_t n; }; translator struct s <string v> { n = 1; }; '
                 'provider p { probe hit(string v) : (struct s *v); };',
                 'pointer translator input requires --compiler')):
            with self.subTest(bad_src=bad_src), self.assertRaisesRegex(ValueError, diagnostic):
                parse_provider_file(bad_src)

    @unittest.skipUnless(os.getenv('PSP2_DTRACE_COMPILER'), 'requires the native libdtrace adapter')
    def test_native_compiler_links_general_vita_translators(self):
        compiler = Path(os.environ['PSP2_DTRACE_COMPILER']).resolve()
        general_source = """
            struct raw {
                uint64_t addr;
                uint32_t count;
                int32_t signed_val;
                uint16_t port;
            };
            struct pair { uint32_t x; uint32_t y; };
            union mix { uint32_t u; uint64_t w; };
            typedef string label_t;
            struct out {
                string label;
                string punct;
                string joined;
                string base;
                string dir;
                string clean;
                string sub;
                string numstr;
                string ustr;
                string found;
                string rfound;
                string subfind;
                string tok;
                label_t aliased;
                uint64_t len;
                int64_t idx;
                int64_t ridx;
                uint32_t rnd;
                uint32_t swapped;
                uint32_t loaded;
                uint32_t prog;
                uint64_t ctx_wall;
                uint32_t ctx_ppid;
                string ctx_pfunc;
                uint32_t ureg0;
                uint64_t ternary;
                uint64_t global_acc;
                uint64_t thread_acc;
                uint64_t assoc_acc;
                uint64_t tassoc_acc;
                int32_t cmp_str;
                uint64_t const_only;
                struct pair sub_struct;
                union mix sub_union;
                char fixed[16];
            };
            translator struct out <struct raw *r> {
                label = "hello";
                punct = "a;b{c}";
                joined = strjoin("a/", "b");
                base = basename("/a/b/c");
                dir = dirname("/a/b/c");
                clean = cleanpath("/a//b/../c");
                sub = substr("abcdef", 1, 3);
                numstr = lltostr(r->count);
                ustr = copyinstr(r->addr);
                found = strchr("abcdef", 99);
                rfound = strrchr("abcbef", 98);
                subfind = strstr("abcdef", "cd");
                tok = strtok("a;b;c", ";");
                aliased = "alias";
                len = strlen("hello");
                idx = index("abcdef", "cd");
                ridx = rindex("abcdefcd", "cd");
                rnd = rand();
                swapped = htons(r->port);
                loaded = *(uint32_t *)copyin(r->addr, 4);
                prog = progenyof(r->count);
                ctx_wall = walltimestamp;
                ctx_ppid = ppid;
                ctx_pfunc = probefunc;
                ureg0 = uregs[0];
                ternary = r->count > 10 ? r->addr : (uint64_t)r->count;
                global_acc = (gvar = r->count, gvar + 1);
                thread_acc = (self->tvar = r->count, self->tvar + 2);
                assoc_acc = (gmap[r->count] = r->addr, gmap[r->count]);
                tassoc_acc = (self->tmap[r->count] = r->addr, self->tmap[r->count]);
                cmp_str = ("ab" == "cd");
                const_only = 42;
                sub_struct = *(struct pair *)copyin(r->addr, sizeof(struct pair));
                sub_union = *(union mix *)copyin(r->addr, sizeof(union mix));
                fixed = "hi";
            };
            provider fixture { probe phase__start(struct raw *r) : (struct out *r); };
        """
        scratch_source = """
            struct raw { uint64_t addr; uint32_t count; };
            struct scratch_out { uint32_t val; string local_str; };
            translator struct scratch_out <struct raw *r> {
                val = (gbuf = alloca(8), copyinto(r->addr, 4, gbuf), *(uint32_t *)gbuf);
                local_str = (self->s = strjoin("p:", "q"), self->s);
            };
            provider fixture { probe phase__start(struct raw *r) : (struct scratch_out *r); };
        """
        strsize_source = """
            struct out { string msg; };
            translator struct out <string s> { msg = strjoin(s, "!"); };
            provider fixture { probe phase__start(string s) : (struct out *s); };
        """
        with TemporaryDirectory() as folder:
            root = Path(folder)
            for label, source_text, expected_attr in (
                    ('general', general_source, dict(name=5, data=5, dependency=5)),
                    ('scratch', scratch_source, dict(name=6, data=6, dependency=5))):
                src = root / f'{label}.d'
                src.write_text(source_text)
                saved_dof = root / f'{label}.saved.dof'
                run([str(compiler), '-32', '-G', '-x', 'errtags', '-x', 'late=dynamic',
                     '-x', 'linktype=dof', '-s', str(src), '-o', str(saved_dof)], check=True)
                for thumb in (False, True):
                    obj = root / f'{label}-{thumb}.o'
                    obj.write_bytes(object_file(thumb=thumb)[0])
                    out_fresh = root / f'{label}-{thumb}-fresh'
                    out_saved = root / f'{label}-{thumb}-saved'
                    link_objects(src, out_fresh, [obj], raw_dof=True, dynamic_translators=True, compiler=compiler)
                    link_objects(src, out_saved, [obj], raw_dof=True, dynamic_translators=True, translator_dof=saved_dof)
                    fresh_bytes = (out_fresh / 'provider.dof').read_bytes()
                    saved_bytes = (out_saved / 'provider.dof').read_bytes()
                    self.assertEqual(fresh_bytes, saved_bytes)
                    decoded, rows = decode_translator_dof(fresh_bytes)
                    self.assertEqual(decoded, decode_translator_dof(saved_dof.read_bytes())[0])
                    export, = [row for row in rows if row['kind'] == 'translator-export']
                    self.assertEqual(export['attributes'], expected_attr)

            # Custom -x strsize=64 with string translator input via saved translator DOF.
            str_src = root / 'strsize.d'
            str_src.write_text(strsize_source)
            str_dof = root / 'strsize.dof'
            run([str(compiler), '-32', '-G', '-x', 'errtags', '-x', 'late=dynamic', '-x', 'linktype=dof',
                 '-x', 'strsize=64', '-s', str(str_src), '-o', str(str_dof)], check=True)
            obj = root / 'strsize.o'
            obj.write_bytes(object_file()[0])
            out_str = root / 'strsize-out'
            link_objects(str_src, out_str, [obj], raw_dof=True, dynamic_translators=True, translator_dof=str_dof)
            decoded_str, _ = decode_translator_dof((out_str / 'provider.dof').read_bytes())
            msg_member, = decoded_str['string', 'struct out']
            self.assertEqual((msg_member.dif_kind, msg_member.type_flags, msg_member.width), (1, 1, 64))

            # Native compiler refusal controls for Vita-unsupported subroutines.
            for label, prefix, expr, subr in (
                    ('bcopy', '', '(gbuf = alloca(8), bcopy((void *)r, gbuf, 4), *(uint32_t *)gbuf)', 16),
                    ('copyout', '', '(copyout((void *)r, (uintptr_t)r, 4), 1)', 13),
                    ('copyoutstr', '', '(copyoutstr((char *)r, (uintptr_t)r, 4), 1)', 14),
                    ('inet_ntoa', 'typedef uint32_t ipaddr_t;', 'strlen(inet_ntoa((ipaddr_t *)r))', 42)):
                bad = (f'{prefix} struct out {{ uint32_t x; }}; '
                       f'translator struct out <uint32_t *r> {{ x = {expr}; }}; '
                       'provider fixture { probe phase__start(uint32_t *r) : (struct out *r); };')
                with self.subTest(label=label), self.assertRaisesRegex(
                        ValueError, f"unsupported DIF instruction 'call' subroutine {subr}"):
                    compile_translators(compiler, bad)
