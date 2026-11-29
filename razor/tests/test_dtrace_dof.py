from io import StringIO
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'profile'))
from dtrace_dof import Program, USDT_PROBE
from dtrace_link import registration_for_providers
from dtrace_script import main, options_dof, verify_program
from vita_prof import DOF_HEADER, DOF_SECTION, Dof


def program_image():
    dof = Dof()
    strings = b'\0dtrace\0BEGIN\0fmt %d\0external\0pid\0'
    names = dof.add(8, 1, 0, strings)
    reference = lambda value: strings.index(value)
    probe = dof.add(4, 4, 24, struct.pack('<6I', names, reference(b'dtrace'), 0, 0, reference(b'BEGIN'), 1))
    dif = dof.add(7, 4, 4, struct.pack('<5I', 0x29011601, 0x25000002, 0x12000001, 0x23000002, 0xff000000))
    integers = dof.add(19, 8, 8, struct.pack('<Q', 17))
    variable = dof.add(9, 4, 20, struct.pack('<IIBBHBBBBI', reference(b'pid'), 0x116, 1, 0, 1, 0, 1, 0, 0, 4))
    difo = dof.add(6, 4, 0, struct.pack('<BBBB5I', 0, 1, 0, 0, 4, dif, integers, names, variable))
    rels = dof.add(10, 8, 24, struct.pack('<IIQQ', reference(b'external'), 1, 0, 0))
    dof.add(12, 4, 0, struct.pack('<3I', names, rels, integers))
    actions = dof.add(5, 8, 32, struct.pack('<4I2Q', difo, names, 3, 0, reference(b'fmt'), 31))
    dof.add(3, 8, 0, struct.pack('<4IQ', probe, difo, actions, 0, 1))
    return dof.image(), difo


class DtraceDofTests(unittest.TestCase):
    def test_registration_preserves_argument_translation_and_enabled_site_indices(self):
        providers = {'sample': {'work': ('int', 'const char *')}}
        sites = [('sample', 'work', 'sample_fn', 9, False, 'sample_fn'),
                 ('sample', 'work', 'sample_fn', 3, True, 'sample_fn')]
        data, _ = registration_for_providers(providers, sites)
        original = next(row for row in Program(data).rows() if row['kind'] == 'provider')
        self.assertEqual(original['name'], 'sample')
        self.assertEqual(original['attributes']['args'], dict(name=1, data=1, dependency=0))
        self.assertEqual(original['probes'], [
            dict(address=0, function='sample_fn', name='work', native_types=['int', 'const char *'],
                 translated_types=['int', 'const char *'], argument_map=[0, 1], offsets=[9],
                 enabled_offsets=[3])])

        # The mapping table has one entry per translated argument, not per native one.
        program = Program(data)
        probe = program.sections[original['probe_section']]
        args, = [section for section in program.sections if section.kind == 17]
        record = list(USDT_PROBE.unpack_from(data, probe.offset))
        record[4] = record[3] + len(b'int\0')
        record[8] = 1
        USDT_PROBE.pack_into(data, probe.offset, *record)
        data[args.offset] = 1
        translated = next(row for row in Program(data).rows() if row['kind'] == 'provider')['probes'][0]
        self.assertEqual(translated['native_types'], ['int', 'const char *'])
        self.assertEqual(translated['translated_types'], ['const char *'])
        self.assertEqual(translated['argument_map'], [1])

        record[10] = 1
        USDT_PROBE.pack_into(data, probe.offset, *record)
        with self.assertRaisesRegex(ValueError, 'is-enabled offset table span'):
            list(Program(data).rows())

    def test_saved_program_keeps_native_explicit_clause_and_dif_links(self):
        data, difo = program_image()
        header, code, relocation, clause = list(Program(data).rows())
        self.assertEqual(header['model'], 'ILP32')
        self.assertEqual(code['section'], difo)
        self.assertEqual(code['return_type'], dict(kind=0, ctf_kind=1, flags=0, size=4))
        self.assertEqual([record['mnemonic'] for record in code['instructions']],
                         ['ldgs', 'setx', 'be', 'ret', 'unknown'])
        self.assertEqual(code['instructions'][0]['operands'], [
            dict(variable=0x116, scope=0, name='pid'), dict(register=1)])
        self.assertEqual(code['instructions'][1]['operands'],
                         [dict(integer_index=0, value=17), dict(register=2)])
        self.assertEqual(code['instructions'][2]['operands'], [dict(target=1)])
        self.assertEqual(code['instructions'][4]['word'], 0xff000000)
        self.assertEqual(relocation['scope'], 'user')
        self.assertEqual(relocation['records'], [dict(type=1, name='external', offset=0, data=0)])
        self.assertEqual(clause['probe'], dict(id=1, provider='dtrace', module='', function='', name='BEGIN'))
        self.assertEqual(clause['predicate'], difo)
        self.assertEqual(clause['actions'], [
            dict(difo=difo, action=3, tuples=0, argument=14, user_arg=31, format='fmt %d')])

    def test_reader_checks_a_bad_difo_reference_before_writing_a_report(self):
        data, difo = program_image()
        image = bytearray(data)
        _, _, _, stride, count, start, *_ = DOF_HEADER.unpack_from(image)
        offset = DOF_SECTION.unpack_from(image, start + difo * stride)[4]
        struct.pack_into('<I', image, offset + 8, count)
        with TemporaryDirectory() as work:
            source = Path(work) / 'program.dof'
            destination = Path(work) / 'report.jsonl'
            source.write_bytes(image)
            argv = ['dtrace_script.py', '--read-program', str(source), '--out', str(destination)]
            with patch.object(sys, 'argv', argv), patch('dtrace_script.Dtracep') as transport, \
                    self.assertRaisesRegex(ValueError, 'Invalid DTrace DIFO section reference'):
                main()
            transport.assert_not_called()
            self.assertFalse(destination.exists())

    def test_lp64_program_is_a_local_report_source(self):
        data, _ = program_image()
        with TemporaryDirectory() as work:
            source = Path(work) / 'program.dof'
            source.write_bytes(data[:4] + bytes((2,)) + data[5:])
            output = StringIO()
            with patch.object(sys, 'argv', ['dtrace_script.py', '--read-program', str(source)]), \
                    patch.object(sys, 'stdout', output), patch('dtrace_script.Dtracep') as transport:
                main()
            transport.assert_not_called()
            self.assertEqual(json.loads(output.getvalue().splitlines()[0])['model'], 'LP64')

    def test_option_table_keeps_native_order_bits_and_unknown_ids(self):
        data = options_dof({8: (1 << 64) - 1, 1: 1, 99: (1 << 63) + 17})
        _, table = list(Program(data).rows())
        self.assertEqual((table['kind'], table['section'], table['alignment'], table['entry_size']),
                         ('option-table', 0, 8, 16))
        self.assertEqual(table['options'], [
            dict(id=8, name='cpu', value=-1, string_table=0xffffffff, raw_value='0xffffffffffffffff',
                 all_cpus=True),
            dict(id=1, name='bufpolicy', value=1, string_table=0xffffffff, raw_value='0x0000000000000001',
                 token='fill'),
            dict(id=99, name=None, value=-(1 << 63) + 17, string_table=0xffffffff,
                 raw_value='0x8000000000000011'),
        ])

    def test_option_reader_keeps_a_non_numeric_descriptor_opaque(self):
        dof = Dof()
        strings = dof.add(8, 1, 0, b'\0value\0')
        dof.add(14, 8, 16, struct.pack('<IIq', 1, strings, 1))
        _, table = list(Program(dof.image()).rows())
        self.assertEqual(table['options'], [
            dict(id=1, name='bufpolicy', string_table=strings, value=1, raw_value='0x0000000000000001'),
        ])

    def test_lp64_option_readback_is_local_and_preserves_absence(self):
        data = bytearray(options_dof({}))
        data[4] = 2
        header, table = list(Program(data).rows())
        self.assertEqual(header['model'], 'LP64')
        self.assertEqual(table['options'], [])
        with TemporaryDirectory() as work:
            source = Path(work, 'options.dof')
            source.write_bytes(data)
            args = ['dtrace_script.py', '--read-options', str(source), '--option', 'bufsize']
            output = StringIO()
            with patch.object(sys, 'argv', args), patch.object(sys, 'stdout', output), \
                    patch('dtrace_script.Dtracep') as transport:
                main()
            transport.assert_not_called()
            self.assertEqual(json.loads(output.getvalue()),
                             dict(kind='option', id=0, name='bufsize', value=-2, present=False))
        with self.assertRaisesRegex(ValueError, 'Expected Vita ILP32'):
            verify_program(data, options_only=True)
