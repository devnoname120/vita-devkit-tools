import gzip
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shader_perf import analyze_gxp
from shader_debug import cached_sdb, extract_sources, read_sdb, standalone_cached_sdb
from usse import INSTRUCTION, captured_program, prepare_for_timing


PHASE = (0, 0xfa440700)
TERMINAL_MOVE = (0x83000000, 0x38840541)


def shader_bytes(*instructions):
    return b''.join(INSTRUCTION.pack(*instruction) for instruction in instructions)


def shader_model_fixture():
    code = shader_bytes(PHASE, TERMINAL_MOVE)
    header = bytearray(0x94)
    header[:6] = b'GXP\0\x01\x05'
    struct.pack_into('<I', header, 8, len(header) + len(code))
    struct.pack_into('<4H', header, 0x30, 3, 7, 2, 9)
    struct.pack_into('<H', header, 0x38, 1)
    struct.pack_into('<2I', header, 0x3c, 2, len(header) - 0x40)
    return bytes(header) + code


class ShaderPerfTests(unittest.TestCase):
    def test_shader_debug_reads_compiler_namespace_and_preserves_source_references(self):
        data = br'''
<sdb xmlns="http://sce/sdb" binFileName="fixture.gxp">
  <guid src="0xaabbccdd" bin="0x11223344"/>
  <compileOptions><option name="mainfilename" value="shader.cg"/></compileOptions>
  <allFiles>
    <file fileID="3" primary="1" userSpecifiedFileName="..\shaders\shader.cg">
      <fileInfo creationTime="1" modificationTime="2"/>
      <includeReference refFileID="4" refLineNumber="1" includeText="defs.cg"/>
      <fileSource><![CDATA[float4 f(float x) { return x < 1 ? 0 : 1; }]]></fileSource>
    </file>
  </allFiles>
  <compilerDiagnostics><warning code="7">fixture diagnostic</warning></compilerDiagnostics>
</sdb>'''.lstrip()
        report = read_sdb(gzip.compress(data))
        self.assertEqual(report, read_sdb(data))
        self.assertEqual((report['binary_guid'], report['source_guid']), ('0x11223344', '0xaabbccdd'))
        self.assertEqual(report['compile_options'], [dict(name='mainfilename', value='shader.cg')])
        entry, = report['files']
        self.assertEqual(entry['include_references'][0]['refLineNumber'], '1')
        self.assertEqual(report['compilerDiagnostics']['children'][0]['text'], 'fixture diagnostic')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'sources'
            extracted, = extract_sources(root, report)
            self.assertEqual(extracted['file'], '000-shader.cg')
            self.assertIn('x < 1', (root / extracted['file']).read_text())
        with self.assertRaisesRegex(ValueError, 'Invalid compressed'):
            read_sdb(gzip.compress(data)[:-5])

    def test_host_shader_preparation(self):
        setup = [(0, 0xf8000940), (0xa00c0000, 0x48830282), (0xa0000000, 0xe9833084),
                 (0, 0xf9200000), (0, 0xf8040140)]
        ignored = (0xfffff, 0xfa440200)
        data = shader_bytes(PHASE, *setup, TERMINAL_MOVE, (1, 0), PHASE, TERMINAL_MOVE)
        expected = shader_bytes(PHASE, *([ignored] * 5), TERMINAL_MOVE, ignored, PHASE, TERMINAL_MOVE)
        self.assertEqual(prepare_for_timing(data), expected)

    def test_compiled_span_and_link_metadata(self):
        data = shader_bytes(PHASE, (0xfffff, 0xf9000040), PHASE, TERMINAL_MOVE,
                            (0xdeadc0de, 0x5454110f), (0x81001234, 0xa50c0002))
        self.assertEqual(captured_program(data, 8), (0, 32, (0x81001234, 0x5454110f)))
        with self.assertRaisesRegex(ValueError, 'no reachable end'):
            captured_program(data[:24], 8)

    def test_shader_debug_flattens_witnessed_include_lines_and_duplicate_sources(self):
        xml = b'''<sdb><allFiles>
          <file fileID="1" userSpecifiedFileName="main.cg"><fileSource><![CDATA[#include "common.cg"
float4 main();
#include <dup.cg>
]]></fileSource></file>
          <file fileID="2" userSpecifiedFileName="common.cg">
            <includeReference refFileID="1" refLineNumber="1" includeText="&quot;common.cg&quot;"/>
            <fileSource>#define COLOR 1
</fileSource></file>
          <file fileID="3" userSpecifiedFileName="dup.cg" duplicateID="2">
            <includeReference refFileID="1" refLineNumber="3" includeText="&lt;dup.cg&gt;"/>
          </file>
        </allFiles></sdb>'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            extract_sources(path / 'flat', read_sdb(xml), flatten=True)
            self.assertEqual((path / 'flat/000-main.cg').read_text(),
                             '#include "001-common.cg"\nfloat4 main();\n#include "002-dup.cg"\n')
            self.assertEqual((path / 'flat/002-dup.cg').read_bytes(), (path / 'flat/001-common.cg').read_bytes())
            with self.assertRaisesRegex(ValueError, 'disagrees'):
                extract_sources(path / 'rejected', read_sdb(xml.replace(b'refLineNumber="3"', b'refLineNumber="2"')),
                                flatten=True)
            self.assertFalse((path / 'rejected').exists())

    def test_shader_debug_cache_rejects_mismatches_and_keeps_distinct_candidates(self):
        xml = b'<sdb><guid bin="0x11223344" src="0xaabbccdd"/></sdb>'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'a_11223344aabbccdd.sdb').write_bytes(gzip.compress(xml))
            (path / 'b_11223344aabbccdd.SDB').write_bytes(xml)
            (path / 'bad_11223344aabbccdd.sdb').write_bytes(xml.replace(b'aabbccdd', b'aabbccdc'))
            got = cached_sdb(path, 0x11223344, 0xaabbccdd)
            self.assertEqual(Path(got['file']).name, 'a_11223344aabbccdd.sdb')
            self.assertEqual(got['database'], read_sdb(xml))
            self.assertIn('error', got['candidates'][-1])
            (path / 'b_11223344aabbccdd.SDB').write_bytes(xml.replace(b'</sdb>', b'<allFiles/></sdb>'))
            ambiguous = cached_sdb(path, 0x11223344, 0xaabbccdd)
            self.assertTrue(ambiguous['ambiguous'])
            self.assertIsNone(ambiguous['file'])

    def test_standalone_shader_debug_cache_uses_native_directory_precedence(self):
        xml = b'<sdb><guid bin="0x11223344" src="0xaabbccdd"/></sdb>'
        with tempfile.TemporaryDirectory() as directory:
            cache, local, working = (Path(directory) / name for name in ('cache', 'local', 'working'))
            for folder in (cache, local, working):
                folder.mkdir()
            program = local / 'shader.gxp'
            with patch.object(Path, 'cwd', return_value=working):
                suffix = '_11223344aabbccdd.sdb'
                for folder in (working, local, cache):
                    file = folder / (folder.name + suffix)
                    file.write_bytes(xml)
                    found = standalone_cached_sdb(program, cache, 0x11223344, 0xaabbccdd)
                    self.assertEqual(Path(found['file']), file.resolve())
                    self.assertEqual(found['database'], read_sdb(xml))
                (cache / ('cache' + suffix)).write_bytes(b'invalid')
                malformed = standalone_cached_sdb(program, cache, 0x11223344, 0xaabbccdd)
                self.assertIsNone(malformed['file'])
                self.assertIn('error', malformed['candidates'][0])

    @unittest.skipUnless(os.environ.get('RAZOR_SHADER_PERF_DLL'), 'requires the PSP2 SDK 3.60 shader DLL and Unicorn')
    def test_sdk_compiler_and_capture_analysis_methods(self):
        from shader_sdk import ShaderModel

        fixture = shader_model_fixture()
        code = fixture[0x94:]
        model = ShaderModel(Path(os.environ['RAZOR_SHADER_PERF_DLL']))
        report = analyze_gxp(model, fixture)
        fields = ('primary_registers', 'secondary_registers', 'temporary_registers', 'estimated_cycles',
                  'modeled_instructions')
        self.assertEqual(tuple(report[key] for key in fields), (3, 7, 3, 1.0, 1))
        self.assertEqual(report['alternate_path_cycles'], [])
        self.assertEqual(report['stage'], 'vertex')

        metadata = [0] * 32
        metadata[22:25] = [3, 7, 2]
        metadata[6] = 1
        compiled = model.captured(metadata, code, b'', 0, 0x1d00, True)
        self.assertEqual(tuple(compiled[key] for key in fields), (3, 7, 3, 1.0, 1))
        self.assertEqual(compiled['native_values'][9], 0x1d00)

    @unittest.skipUnless(os.environ.get('RAZOR_STANDALONE_SHADER_PERF_DLL'),
                         'requires the PSP2 SDK 3.570 standalone shader DLL and Unicorn')
    def test_standalone_shader_perf_localizes_text_without_changing_measurements(self):
        from shader_standalone import StandaloneShaderModel

        model = StandaloneShaderModel(Path(os.environ['RAZOR_STANDALONE_SHADER_PERF_DLL']))
        fixture = shader_model_fixture()
        en = model.gxp(fixture, language='en', disasm=True, stats=True)
        jp = model.gxp(fixture, language='jp', disasm=True, stats=True)
        for row in (en, jp):
            self.assertEqual((row['estimated_cycles'], row['primary_registers'],
                              row['secondary_registers'], row['temporary_registers']), (1.0, 3, 7, 2))
        self.assertTrue(en['disassembly'].isascii())
        self.assertFalse(jp['disassembly'].isascii())
        self.assertNotEqual(en['performance_warnings'], jp['performance_warnings'])
        counts = dict(alu=1, memory=0, texture=0, float=0, integer=0, pack=0, move=1, nop=0)
        self.assertEqual(en['instruction_statistics'], counts)
        self.assertEqual(jp['instruction_statistics'], counts)
        self.assertIn('Number of mov ops: 1\n', en['instruction_statistics_text'])
        self.assertFalse(jp['instruction_statistics_text'].isascii())
        debug = read_sdb(br'<sdb><allFiles><file fileID="3" userSpecifiedFileName="src\fixture.cg">'
                         b'<fileSource><![CDATA[start\n    return x;    \n]]></fileSource></file></allFiles>'
                         b'<debuglocations><debugloc progid="0" instrid="1" location="3:2:5"/>'
                         b'</debuglocations></sdb>')
        annotated = model.gxp(fixture, disasm=True, debug=debug)
        self.assertIn('// fixture.cg:2 return x;\n', annotated['disassembly'])

        older = fixture[:5] + b'\x03' + fixture[6:]
        for language in ('en', 'jp'):
            with self.assertRaisesRegex(ValueError, r'1\.4.+1\.3') as failure:
                model.gxp(older, language=language)
            self.assertEqual(str(failure.exception).isascii(), language == 'en')


if __name__ == '__main__':
    unittest.main()
