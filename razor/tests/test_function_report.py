from contextlib import closing
import importlib.util
import sqlite3
import struct
import sys
from pathlib import Path
from types import SimpleNamespace
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from function_report import function_drilldown, function_ranking, marker_ranking, project_archived_functions
from cpu_static import (StaticSources, add_static_source_tables, dwarf_function_extents,
                        dwarf_symbol_ranges, executable_code, read_static)
from pft import ELF_SYMBOL
from occam import read_rzr, read_sqlite, read_xml, write_sqlite, write_xml
from rzr import Document
from rzr_write import Executable, cpu_document


class FunctionReportTests(unittest.TestCase):
    def test_placed_obj_stock_addresses_are_separate_from_code_lookup(self):
        strings = b'\0first_arm\0later_thumb\0'
        labels = b'\0.text.first\0.text.later\0.strtab\0.symtab\0.shstrtab\0'
        elf_ident = b'\x7fELF\x01\x01\x01'.ljust(16, b'\0')
        code = bytes.fromhex('1eff2fe100207047')
        first = ELF_SYMBOL.pack(strings.index(b'first_arm'), 0, 4, 0x12, 0, 1)
        second = ELF_SYMBOL.pack(strings.index(b'later_thumb'), 1, 4, 0x12, 0, 2)

        def placed_object(extra_symbols=0):
            symbols = bytes(ELF_SYMBOL.size) + first + bytes(ELF_SYMBOL.size * extra_symbols) + second
            name_offset = 52 + len(code)
            symbol_offset = name_offset + len(strings)
            label_offset = symbol_offset + len(symbols)
            section_offset = (label_offset + len(labels) + 3) & ~3
            header = struct.pack('<16sHHIIIIIHHHHHH', elf_ident, 1, 40, 1, 0, 0, section_offset,
                                 0, 52, 0, 0, 40, 6, 5)
            sections = b'\0' * 40 + b''.join(struct.pack('<10I', *row) for row in (
                (labels.index(b'.text.first'), 1, 6, 0, 52, 4, 0, 0, 4, 0),
                (labels.index(b'.text.later'), 1, 6, 0x40, 56, 4, 0, 0, 2, 0),
                (labels.index(b'.strtab'), 3, 0, 0, name_offset, len(strings), 0, 0, 1, 0),
                (labels.index(b'.symtab'), 2, 0, 0, symbol_offset, len(symbols), 3, 1, 4, ELF_SYMBOL.size),
                (labels.index(b'.shstrtab'), 3, 0, 0, label_offset, len(labels), 0, 0, 1, 0),
            ))
            return (header + code + strings + symbols + labels).ljust(section_offset, b'\0') + sections

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'placed.o'
            path.write_bytes(placed_object())
            exported = {}
            direct = read_static(path, stock_obj_export=exported)
            self.assertEqual([(row['FunctionAddress'], row['FunctionName']) for row in direct['Function']],
                             [(0, 'first_arm'), (0x40, 'later_thumb')])
            function, = exported['Function']
            self.assertEqual((function['FunctionAddress'], function['FunctionName'], function['FunctionSize']),
                             (0, 'later_thumb', 4))
            with self.assertRaisesRegex(ValueError, 'Supply one matching ELF symbol'):
                function_drilldown(dict(direct, **exported), 'later_thumb', elf_specs=[str(path)])

            path.write_bytes(placed_object(extra_symbols=512))
            with self.assertRaisesRegex(ValueError, 'parallel SDK batches'):
                read_static(path, stock_obj_export={})
            self.assertEqual([(row['FunctionAddress'], row['FunctionName']) for row in read_static(path)['Function']],
                             [(0, 'first_arm'), (0x40, 'later_thumb')])

    @unittest.skipUnless(importlib.util.find_spec('elftools'), 'pyelftools is needed for linked DWARF')
    def test_split_dwarf_sources_keep_sized_elf_boundary_and_skip_holes(self):
        from elftools.dwarf.ranges import RangeEntry

        base = 0x81000000
        die = SimpleNamespace(tag='DW_TAG_subprogram', offset=1, attributes={
            'DW_AT_name': SimpleNamespace(value=b'split'),
            'DW_AT_ranges': SimpleNamespace(value=12),
            'DW_AT_low_pc': SimpleNamespace(value=base),
            'DW_AT_high_pc': SimpleNamespace(form='DW_FORM_addr', value=base + 20),
        })
        top = SimpleNamespace(attributes={'DW_AT_low_pc': SimpleNamespace(value=base)})
        unit = SimpleNamespace(get_top_DIE=lambda: top, iter_DIEs=lambda: iter((die,)))
        entries = [RangeEntry(0, 8, 0, 4, False), RangeEntry(8, 8, 16, 20, False)]
        table = SimpleNamespace(get_range_list_at_offset=lambda *_: entries)
        debug = SimpleNamespace(range_lists=lambda: table, iter_CUs=lambda: iter((unit,)))
        segments = [SimpleNamespace(address=base, filesz=32)]
        ranges = dwarf_symbol_ranges(debug, {'split': {base}}, segments)
        self.assertEqual(ranges, {base: ((base, base + 4), (base + 16, base + 20))})
        self.assertEqual(dwarf_symbol_ranges(debug, {}, segments), {})
        self.assertEqual(dwarf_symbol_ranges(debug, {'split': {base, base + 16}}, segments), {})
        self.assertEqual(list(dwarf_function_extents(debug)), [])
        unbound = {}
        self.assertEqual(dwarf_symbol_ranges(debug, {}, segments, unbound), {})
        self.assertEqual(unbound, {base: {('split', ranges[base])}})

        functions = [dict(FunctionAddress=base, FunctionSize=4),
                     dict(FunctionAddress=base + 8, FunctionSize=4)]
        tables = dict(Function=functions)
        sources = StaticSources(statements=[(base + i, i + 1, 'fixture.c') for i in (0, 6, 8, 16)],
                                ranges=ranges)
        add_static_source_tables(tables, sources, 1)
        self.assertEqual([row['FunctionSize'] for row in functions], [4, 4])
        self.assertEqual([(row['FunctionAddress'], row['LineAddress']) for row in tables['FunctionSource']],
                         [(base, base), (base, base + 16), (base + 8, base + 8)])

        def stock_source(_path, source):
            source.unbound.update(unbound)
            source.statements.extend(sources.statements)
            return []

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'split.elf'
            path.write_bytes(b'\x7fELF')
            exported = {}
            with patch('cpu_static.static_functions', side_effect=stock_source):
                direct = read_static(path, stock_export=exported)
        self.assertNotIn('Function', direct)
        bound, = exported['Function']
        self.assertEqual((bound['FunctionAddress'], bound['FunctionSize']), (base, 20))
        self.assertEqual([row['LineAddress'] for row in exported['FunctionSource']], [base, base + 16])

    def test_ranked_samples_use_the_same_executable_owner_as_the_native_export(self):
        base = 0x81000000
        actual = Executable('title', 'title', 42, 1, ((base, bytes(64)),), ((base, 'sampled', 8),))
        other = Executable('other', 'other', 7, 1, ((base + 0x1000, bytes(64)),),
                           ((base, 'foreign', 8), (base + 0x1000, 'foreign_extra', 4)))
        config = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1000)
        capture = cpu_document(0x10009, 'Title', 100, 100, {}, config, (other, actual), 1,
                               hits={base: 27, base + 0x1000: 5})
        native_catalog = Document.cpu_executables

        def with_separate_process(document):
            for blob, image in native_catalog(document):
                yield blob, dict(image, process='Other') if image['id'] == other.module_id else image

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'sample.rzr'
            path.write_bytes(capture)
            with patch.object(Document, 'cpu_executables', with_separate_process):
                normal, _ = read_rzr(path)
                images = []
                ranked, _ = read_rzr(path, function_catalog=True, function_images=images)
        self.assertEqual(ranked['Function'], normal['Function'])
        summary = function_ranking(ranked, 'hits')
        record, = summary['functions']
        self.assertEqual(summary['total_sample_hits'], 32)
        self.assertEqual((record['ModuleId'], record['FunctionName'], record['HitCount']), (42, 'sampled', 27))
        self.assertEqual([image['id'] for _, image in images], [42])

    def test_pc_sample_images_keep_archived_prx_modules_when_prx_name_differs_from_title_id(self):
        base = 0x81000000
        main_elf = Executable('razor_test.elf', 'razor_test.elf', 101, 1, ((base, bytes(64)),),
                              ((base, 'hot_loop', 16),))
        extra_prx = Executable('extra_module', '/extra_module', 102, 1, ((base + 0x2000, bytes(64)),),
                               ((base + 0x2000, 'helper_fn', 12),))
        config = dict(etmcr=0, mode=6, timestamp_period=0, counter_period=1000)
        capture = cpu_document(0x50b24d1, 'NPXS10999', 100, 100, {}, config, (main_elf, extra_prx), 1,
                               hits={base: 19, base + 0x2000: 7})
        native_catalog = Document.cpu_executables

        def with_prx_names(document):
            mapping = {101: 'razor_test', 102: 'extra_module'}
            for blob, image in native_catalog(document):
                extra = dict(regions=()) if image['id'] == 102 else {}
                yield blob, dict(image, process=mapping[image['id']], **extra)

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'official_style.rzr'
            path.write_bytes(capture)
            with patch.object(Document, 'cpu_executables', with_prx_names):
                tables, _ = read_rzr(path)
        self.assertEqual({row['FunctionName'] for row in tables['Function']}, {'hot_loop', 'helper_fn'})
        ranking = function_ranking(tables, 'hits')
        self.assertEqual([(row['FunctionName'], row['HitCount']) for row in ranking['functions']],
                         [('hot_loop', 19), ('helper_fn', 7)])

    def test_symbol_only_catalog_never_shadows_another_images_mapped_code(self):
        def image(identity, name, symbols, regions=()):
            return b'', dict(id=identity, name=name, path=name, symbols=symbols, regions=regions,
                             function_files={}, sources=(), lines=())

        catalog = image(1, 'catalog', ((0x1000, 'stale', 4), (0x1008, 'unowned', 4),
                                       (0x2000, 'saved', 4), (0x3000, 'ambiguous', 4)))
        recorded = image(2, 'recorded', ((0x1000, 'correct', 4),), (dict(address=0x1000, bytes=32),))
        ambiguous = image(3, 'other', ((0x3000, 'same_address', 4),))
        tables = {}
        project_archived_functions(tables, (catalog, recorded, ambiguous))
        self.assertEqual({row['FunctionAddress']: (row['ModuleId'], row['FunctionName']) for row in tables['Function']},
                         {0x1000: (2, 'correct'), 0x2000: (1, 'saved')})

    def test_sqlite_syscall_view_remains_usable_without_an_object_table(self):
        pid = 0x50001
        thread = (pid << 32) | 0x40010005
        tables = dict(CpuCapture=[dict(CaptureId=1, ExportSchemaVersion=5)],
                      Process=[dict(ProcessId=pid, ProcessName='Game')],
                      Syscall=[dict(SyscallId=7, SyscallName='read')],
                      SyscallBar=[dict(SyscallBarId=1, ProcessThreadId=thread, SyscallId=7, Start=3, Stop=4)])
        with TemporaryDirectory() as tmp:
            database = Path(tmp) / 'view.db'
            write_sqlite(tables, database)
            with closing(sqlite3.connect(database)) as db:
                result = db.execute('SELECT SyscallName, Start, Stop, ReturnValueKernelObject '
                                    'FROM SyscallBarVerbose').fetchall()
            self.assertEqual(result, [('read', 3, 4, None)])
            self.assertEqual(read_sqlite(database), tables)

    def test_static_code_reads_only_declared_unencrypted_fself_storage(self):
        code = bytes.fromhex('00487047') * 0x4000
        header_bytes, logical_offset, base = 0x100, 0x54, 0x81000000
        ident = b'\x7fELF\x01\x01\x01'.ljust(16, b'\0')
        elf = struct.pack('<16sHHIIIIIHHHHHH', ident, 0xfe04, 40, 1, 0, 52, 0, 0,
                          52, 32, 1, 0, 0, 0)
        program = struct.pack('<8I', 1, logical_offset, base, 0, len(code), len(code), 5, 4)

        def container(payload, compression, encryption=2):
            header = bytearray(header_bytes)
            struct.pack_into('<4sIHH', header, 0, b'SCE\0', 3, 0xc0, 1)
            struct.pack_into('<3Q', header, 16, header_bytes, logical_offset + len(code), header_bytes + len(payload))
            struct.pack_into('<4Q', header, 0x40, 0x80, 0xb4, 0, 0xd4)
            header[0x80:0xb4] = elf
            header[0xb4:0xd4] = program
            struct.pack_into('<4Q', header, 0xd4, header_bytes, len(payload), compression, encryption)
            return header + payload

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'fixture.self'
            path.write_bytes(container(zlib.compress(code), 2))
            self.assertEqual(executable_code(path, base + len(code) - 8, base + len(code)), code[-8:])
            function = dict(FunctionAddress=base, FunctionSize=4, FunctionName='main', ModuleId=1)
            tables = dict(StaticAnalysisCapture=[{}], Function=[function])
            with patch('function_report.image_for_function', return_value=(None, 0, [(base, bytes(4))], [])):
                with self.assertRaisesRegex(ValueError, 'ELF bytes differ.*SELF'):
                    function_drilldown(tables, 'main', elf_specs=['stale.elf'], static_self=path)
            with self.assertRaisesRegex(ValueError, 'file-backed'):
                executable_code(path, base + len(code) - 8, base + len(code) + 2)
            path.write_bytes(container(code, 1, 1))
            with self.assertRaisesRegex(ValueError, 'unencrypted'):
                executable_code(path, base, base + 4)
            path.write_bytes(container(zlib.compress(code)[:-3], 2))
            with self.assertRaisesRegex(ValueError, 'zlib'):
                executable_code(path, base, base + 4)

    @unittest.skipUnless(importlib.util.find_spec('capstone'), 'capstone is optional')
    @unittest.skipUnless(importlib.util.find_spec('elftools'), 'pyelftools is needed for linked DWARF')
    def test_static_linked_dwarf_supplies_missing_function_extents(self):
        ident = b'\x7fELF\x01\x01\x01'.ljust(16, b'\0')
        base = 0x81000000
        code = bytes.fromhex('070080e21eff2fe1')
        names = b'\0.text\0.debug_abbrev\0.debug_info\0.debug_line\0.shstrtab\0'
        # DWARF 4 compile unit with named subprograms and constant high-PC offsets.
        abbreviations = bytes.fromhex('01110110171b080000022e00030811011206000000')
        unit = struct.pack('<HIB', 4, 0, 4) + b'\x01' + struct.pack('<I', 0) + b'/src\0'
        unit += b'\x02work\0' + struct.pack('<II', base, 8)
        unit += b'\x02outside\0' + struct.pack('<II', base + 4, 8) + b'\0'
        debug = struct.pack('<I', len(unit)) + unit
        line_header = struct.pack('<BBBbBB', 1, 1, 1, -5, 14, 13)
        line_header += bytes((0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1)) + b'\0fixture.c\0\0\0\0\0'
        line_ops = b'\0\x05\x02' + struct.pack('<I', base)
        # Two statements, followed by a nonstatement row and a statement outside the function.
        line_ops += bytes.fromhex('030201020403010106030101020406030101000101')
        line_program = struct.pack('<HI', 4, len(line_header)) + line_header + line_ops
        lines = struct.pack('<I', len(line_program)) + line_program
        program_offset, code_offset = 52, 84
        abbrev_offset = code_offset + len(code)
        debug_offset = abbrev_offset + len(abbreviations)
        line_offset = debug_offset + len(debug)
        name_offset = line_offset + len(lines)
        section_offset = (name_offset + len(names) + 3) & ~3
        header = struct.pack('<16sHHIIIIIHHHHHH', ident, 2, 40, 1, base, program_offset,
                             section_offset, 0, 52, 32, 1, 40, 6, 5)
        program = struct.pack('<8I', 1, code_offset, base, base, len(code), len(code), 5, 4)
        sections = b'\0' * 40 + b''.join(struct.pack('<10I', *row) for row in (
            (names.index(b'.text'), 1, 6, base, code_offset, len(code), 0, 0, 4, 0),
            (names.index(b'.debug_abbrev'), 1, 0, 0, abbrev_offset, len(abbreviations), 0, 0, 1, 0),
            (names.index(b'.debug_info'), 1, 0, 0, debug_offset, len(debug), 0, 0, 1, 0),
            (names.index(b'.debug_line'), 1, 0, 0, line_offset, len(lines), 0, 0, 1, 0),
            (names.index(b'.shstrtab'), 3, 0, 0, name_offset, len(names), 0, 0, 1, 0),
        ))
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'debug.elf'
            path.write_bytes((header + program + code + abbreviations + debug + lines + names)
                             .ljust(section_offset, b'\0') + sections)
            tables = read_static(path)
            function, = tables['Function']
            self.assertEqual((function['FunctionAddress'], function['FunctionName'], function['FunctionSize']),
                             (base, 'work', 8))
            self.assertEqual(function['SourceFileName'], '/src/fixture.c')
            module_source, = tables['ModuleSource']
            self.assertEqual((module_source['ModuleSourceId'], module_source['SourceFileName']),
                             (1, '/src/fixture.c'))
            self.assertEqual([(row['FunctionSourceId'], row['LineAddress'], row['LineNumber'])
                              for row in tables['FunctionSource']], [(2, base, 3), (3, base + 4, 4)])
            database, xml = Path(tmp) / 'static.db', Path(tmp) / 'static.xml'
            write_sqlite(tables, database)
            with xml.open('wb') as stream:
                write_xml(tables, stream)
            for exported in (read_sqlite(database), read_xml(xml)):
                self.assertEqual(exported['FunctionSource'], tables['FunctionSource'])
                self.assertEqual(exported['ModuleSource'], tables['ModuleSource'])
            if importlib.util.find_spec('capstone'):
                with self.assertRaisesRegex(ValueError, 'No ARM or Thumb mapping'):
                    function_drilldown(read_static(path), 'work', elf_specs=[str(path)], decode=True)
            self.assertEqual(executable_code(path, base, base + 8), code)

    @unittest.skipUnless(importlib.util.find_spec('capstone'), 'capstone is required to disassemble ARM/Thumb')
    def test_static_object_disassembles_section_relative_mixed_modes_and_data(self):
        names = b'\0$t\0$d\0$a\0thumb_sample\0arm_sample\0'
        symbols = ELF_SYMBOL.pack(0, 0, 0, 0, 0, 0) + b''.join(
            ELF_SYMBOL.pack(names.index(name), value, size, info, 0, 1)
            for name, value, size, info in ((b'$t', 0, 0, 0), (b'$d', 4, 0, 0), (b'$a', 8, 0, 0),
                                            (b'thumb_sample', 1, 8, 0x12), (b'arm_sample', 8, 8, 0x12)))
        code = bytes.fromhex('0048704701024380030080e21eff2fe1')
        code_offset = 52
        symbol_offset = code_offset + len(code)
        name_offset = symbol_offset + len(symbols)
        section_offset = (name_offset + len(names) + 3) & ~3
        elf_id = b'\x7fELF\x01\x01\x01'.ljust(16, b'\0')
        header = struct.pack('<16sHHIIIIIHHHHHH', elf_id, 1, 40, 1, 0, 0, section_offset, 0,
                             code_offset, 0, 0, 40, 4, 0)
        sections = b'\0' * 40 + b''.join(struct.pack('<10I', *row) for row in (
            (0, 1, 6, 0, code_offset, len(code), 0, 0, 4, 0),
            (0, 2, 0, 0, symbol_offset, len(symbols), 3, 4, 4, ELF_SYMBOL.size),
            (0, 3, 0, 0, name_offset, len(names), 0, 0, 1, 0),
        ))
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'mixed.o'
            path.write_bytes((header + code + symbols + names).ljust(section_offset, b'\0') + sections)
            tables = read_static(path)
            for name, expected in (
                ('thumb_sample', [(0, 'thumb', '0048'), (2, 'thumb', '7047'), (4, 'data', '01024380')]),
                ('arm_sample', [(8, 'arm', '030080e2'), (12, 'arm', '1eff2fe1')]),
            ):
                report = function_drilldown(tables, name, elf_specs=[str(path)], decode=True)
                rows = report['disassembly']
                self.assertEqual([(row['address'], row['kind'], row['bytes']) for row in rows], expected)
                self.assertIsNone(report['source_mapping'])
            labels = b'\0.text\0.symtab\0.strtab\0.shstrtab\0.debug_line\0'
            name_table_offset, line_offset = name_offset + len(names), name_offset + len(names) + len(labels)
            table_offset = (line_offset + 4) & ~3
            header = struct.pack('<16sHHIIIIIHHHHHH', elf_id, 1, 40, 1, 0, 0, table_offset, 0,
                                 code_offset, 0, 0, 40, 6, 4)
            sections = b'\0' * 40 + b''.join(struct.pack('<10I', *row) for row in (
                (labels.index(b'.text'), 1, 6, 0x1000, code_offset, len(code), 0, 0, 4, 0),
                (labels.index(b'.symtab'), 2, 0, 0, symbol_offset, len(symbols), 3, 4, 4, ELF_SYMBOL.size),
                (labels.index(b'.strtab'), 3, 0, 0, name_offset, len(names), 0, 0, 1, 0),
                (labels.index(b'.shstrtab'), 3, 0, 0, name_table_offset, len(labels), 0, 0, 1, 0),
                (labels.index(b'.debug_line'), 1, 0, 0, line_offset, 1, 0, 0, 1, 0),
            ))
            path.write_bytes((header + code + symbols + names + labels + b'\0').ljust(table_offset, b'\0') + sections)
            with (patch('function_report.shutil.which', return_value='addr2line'),
                  patch('function_report.subprocess.run', return_value=SimpleNamespace(
                      stdout='fixture.S:7\nfixture.S:8\n')) as lookup):
                report = function_drilldown(read_static(path), 'thumb_sample', elf_specs=[str(path)], decode=True)
            self.assertEqual(lookup.call_args.args[0], ['addr2line', '-e', str(path), '-j', '.text'])
            self.assertEqual(lookup.call_args.kwargs['input'], '0x0\n0x2\n')
            self.assertEqual(report['source_mapping'], 'elf_dwarf')
            self.assertEqual([(row['address'], row.get('line')) for row in report['disassembly']],
                             [(0x1000, 7), (0x1002, 8), (0x1004, None)])

    def test_marker_ranks_sum_stock_game_owned_rows_by_name(self):
        tables = {
            'CpuCapture': [dict(GameProcessId=10, ClockRate=333_000_000)],
            'ScheduledObject': [dict(ProcessId=pid, ObjectId=owner)
                                for pid, owner in ((10, 10), (10, 13), (11, 99))],
            'UserMarkerRecord': [
                dict(ObjectName='leaf', ScheduledObjectId=13, InclusiveTime=30,
                     ExclusiveTime=10, ExclusiveCallCount=2),
                dict(ObjectName='leaf', ScheduledObjectId=13, InclusiveTime=40,
                     ExclusiveTime=25, ExclusiveCallCount=3),
                dict(ObjectName='leaf', ScheduledObjectId=10, InclusiveTime=300,
                     ExclusiveTime=150, ExclusiveCallCount=8),
                dict(ObjectName='leaf', ScheduledObjectId=99, InclusiveTime=400,
                     ExclusiveTime=150, ExclusiveCallCount=8),
            ],
        }
        report = marker_ranking(tables, 'inclusive-time')
        self.assertEqual(report['markers'], [dict(UserMarkerName='leaf', InclusiveTime=70,
                                                  ExclusiveTime=35, CallCount=5)])

    def test_summary_marker_ranks_count_inclusive_time_on_scope_changes(self):
        rows = [dict(UserMarkerRecordId=1, ParentUserMarkerRecordId=0, ObjectTypeId=1, ObjectName='Processes')]
        for scope, inclusive, exclusive in ((3, 100, 10), (3, 300, 20), (4, 200, 30), (3, 50, 40)):
            identifier = len(rows) + 1
            rows.append(dict(UserMarkerRecordId=identifier, ParentUserMarkerRecordId=1,
                             ObjectTypeId=3, ObjectName='thread'))
            rows.append(dict(UserMarkerRecordId=identifier + 1, ParentUserMarkerRecordId=identifier,
                             ObjectTypeId=7, ObjectName='draw', ScheduledObjectId=(0x50001 << 32) | scope,
                             InclusiveTime=inclusive, ExclusiveTime=exclusive, ExclusiveCallCount=1))
        tables = {'CpuCapture': [dict(GameProcessId=0x50001, ClockRate=333000000)], 'UserMarkerRecord': rows}
        report = marker_ranking(tables, 'inclusive-time', view='summary')
        self.assertEqual(report['markers'], [dict(UserMarkerName='draw', InclusiveTime=350,
                                                  ExclusiveTime=100, CallCount=4)])

    def test_sampling_uses_independent_half_open_function_ranges(self):
        tables = {
            'Function': [
                dict(FunctionAddress=0x100, FunctionName='outer', ModuleId=1, FunctionSize=16),
                dict(FunctionAddress=0x104, FunctionName='inner', ModuleId=1, FunctionSize=4),
            ],
            'HitCount': [dict(Address=address, HitCount=count) for address, count in
                         ((0x100, 10), (0x104, 3), (0x108, 5), (0x10e, 7), (0x110, 9))],
            'FunctionSource': [
                dict(FunctionAddress=0x100, SourceFileName='a.c', LineAddress=0x100, LineNumber=2),
                dict(FunctionAddress=0x100, SourceFileName='a.c', LineAddress=0x104, LineNumber=2),
                dict(FunctionAddress=0x100, SourceFileName='b.h', LineAddress=0x108, LineNumber=5),
                dict(FunctionAddress=0x100, SourceFileName='b.h', LineAddress=0x10e, LineNumber=6),
                dict(FunctionAddress=0x100, SourceFileName='a.c', LineAddress=0x10e, LineNumber=9),
            ],
        }
        ranking = function_ranking(tables, 'small-hot')
        self.assertEqual(ranking['total_sample_hits'], 34)
        self.assertEqual([(row['FunctionName'], row['HitCount']) for row in ranking['functions']],
                         [('inner', 3), ('outer', 25)])
        drilldown = function_drilldown(tables, 'outer')
        self.assertEqual([row['waypoint_hits'] for row in drilldown['source_lines']], [13, 0, 5, 0])
        self.assertEqual(drilldown['unresolved_waypoint_hits'], 7)

    def test_invocation_ranking_counts_scoped_exclusive_calls_and_known_times(self):
        tables = {
            'CpuCapture': [dict(GameProcessId=10, ClockRate=333_000_000)],
            'Function': [dict(FunctionAddress=0x100, FunctionName='leaf', ModuleId=1, FunctionSize=4)],
            'ScheduledObject': [dict(ProcessId=pid, ObjectId=key) for pid, key in ((10, 10), (10, 13), (11, 99))],
            'FunctionRecord': [
                dict(ObjectId=0x100, ScheduledObjectId=13, ExclusiveCallCount=3, InclusiveCallCount=70,
                     InclusiveTime=300, ExclusiveTime=15),
                dict(ObjectId=0x100, ScheduledObjectId=13, ExclusiveCallCount=2),
                dict(ObjectId=0x100, ScheduledObjectId=10, ExclusiveCallCount=1000, ExclusiveTime=1000),
                dict(ObjectId=0x100, ScheduledObjectId=99, ExclusiveCallCount=2000, ExclusiveTime=2000),
            ],
        }
        row, = function_ranking(tables, 'small-hot-calls')['functions']
        self.assertEqual((row['CallCount'], row['InclusiveTime'], row['ExclusiveTime']), (5, 300, 15))
        self.assertNotIn('SyscallCount', row)
