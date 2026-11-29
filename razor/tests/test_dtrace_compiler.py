import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


def comparable_dof(path):
    data = bytearray(path.read_bytes())
    count, start = struct.unpack_from('<IQ', data, 28)
    section = struct.Struct('<4I2Q')
    groups = {}
    for index in range(count):
        kind, _, _, entry, offset, length = section.unpack_from(data, start + index * section.size)
        if kind == 5 and entry == 32:  # DOF_SECT_ACTDESC
            for action in range(offset, offset + length, entry):
                # libdtrace can use host addresses as its opaque statement IDs.
                identifier, = struct.unpack_from('<Q', data, action + 24)
                if identifier:
                    group = groups.setdefault(identifier, len(groups) + 1)
                    struct.pack_into('<Q', data, action + 24, group)
    return data


@unittest.skipUnless(os.environ.get('PSP2_DTRACE_COMPILER'), 'requires the built libdtrace adapter')
class DtraceCompilerTests(unittest.TestCase):
    def test_detached_compiler_model_and_native_host_module_inventory(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'model.d'
            source.write_text('BEGIN { trace(sizeof(void *)); trace(sizeof(long)); }\n')
            for option, model, size in (('-32', 1, 4), ('-64', 2, 8)):
                with self.subTest(option=option):
                    artifact = root / f'model-{size}.dof'
                    report = subprocess.run([compiler, '-S', option, '-s', source.name, artifact.name],
                                            cwd=root, capture_output=True, text=True, check=True)
                    self.assertEqual(artifact.read_bytes()[:6], b'\x7fDOF' + bytes((model, 1)))
                    self.assertEqual(report.stderr.count(f'! 0x{size}'), 2)
            refused = subprocess.run([compiler, '-64', '-A', '-s', source.name, '-o', 'anonymous.conf'],
                                     cwd=root, capture_output=True, text=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertFalse((root / 'anonymous.conf').exists())
            modules = subprocess.check_output([compiler, '--provider-modules'], cwd=root, text=True)
            self.assertEqual(json.loads(modules), [])
            options = subprocess.check_output([compiler, '-w', '--getopt', 'destructive'], cwd=root, text=True)
            self.assertEqual(json.loads(options), dict(name='destructive', value=0, set=True))
            subprocess.run([compiler, '--error-dof', '-64'], cwd=root, check=True)
            self.assertEqual((root / '-64').read_bytes()[:6], b'\x7fDOF\x01\x01')

    @unittest.skipIf(os.name == 'nt', 'uses the native Linux preprocessor')
    def test_target_macro_binds_d_values_without_changing_quoted_text(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'target-value.h').write_text('#define PROCESS $target\n')
            (root / 'target.d').write_text('#include "target-value.h"\n'
                                            'BEGIN { trace(PROCESS); trace("$target"); }\n')
            report = subprocess.run([compiler, '-S', '-C', '-I', '.', '-D', '$target=175521',
                                     '-s', 'target.d'], cwd=root, text=True, capture_output=True, check=True)
            self.assertIn('! 0x2ada1', report.stderr)
            self.assertIn('! "$target"', report.stderr)

    def test_user_link_modes_and_definition_policy_emit_expected_relocations(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'external.d'
            source.write_text('extern unsigned int fixture_symbol;\n'
                              'BEGIN { trace((uintptr_t)&D``fixture_symbol); }\n')
            for mode in ('dynamic', 'kernel', 'static'):
                with self.subTest(mode=mode):
                    artifact = root / (mode + '.dof')
                    command = [compiler, '-x', f'linkmode={mode}', '-x']
                    subprocess.run(command + ['unodefs', str(source), str(artifact)], check=True)
                    raw = artifact.read_bytes()
                    count, start = struct.unpack_from('<IQ', raw, 28)
                    kinds = [struct.unpack_from('<I', raw, start + i * 32)[0] for i in range(count)]
                    self.assertEqual(kinds.count(12), int(mode != 'static'))
                    refused = subprocess.run(command + ['udefs', '-e', '-s', str(source)],
                                             capture_output=True, text=True)
                    if mode == 'static':
                        self.assertEqual(refused.returncode, 0)
                    else:
                        self.assertNotEqual(refused.returncode, 0)
                        self.assertIn('relocation remains against user symbol', refused.stderr)

    def test_detached_inputs_compile_in_order_on_one_handle(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'first.d').write_text('#pragma D option aggrate=40ms\n'
                                         'inline int first_value = 41;\n'
                                         'BEGIN { trace($0); trace(first_value + $1); }\n')
            (root / 'second.d').write_text('#pragma D option aggrate=65ms\n'
                                          'END { trace($0); trace(first_value - $1); }\n')
            sources = ['-s', 'first.d', '-s', 'second.d']
            for macros in (['7'], ['--', '7']):
                result = subprocess.run([compiler, '-e', '-S', *sources, *macros], cwd=root,
                                        capture_output=True, text=True, check=True)
                self.assertEqual(re.findall(r'^Disassembly of :::(\w+)', result.stderr, re.M),
                                 ['BEGIN', 'END'])
                self.assertEqual(re.findall(r'! ("[^"]+"|0x[0-9a-f]+)', result.stderr),
                                 ['"first.d"', '0x30', '"second.d"', '0x22'])
            query = subprocess.check_output([compiler, '--getopt', 'aggrate', *sources, '7'],
                                            cwd=root, text=True)
            self.assertEqual(json.loads(query), dict(name='aggrate', value=65_000_000, set=True))
            subprocess.run([compiler, '--statements', *sources, '-o', 'list.jsonl', '7'],
                           cwd=root, check=True)
            rows = [json.loads(line) for line in (root / 'list.jsonl').read_text().splitlines()]
            self.assertEqual([(row['statement'], row['enabling'], row['probe']['name']) for row in rows],
                             [(0, 0, 'BEGIN'), (1, 0, 'BEGIN'), (2, 1, 'END'), (3, 1, 'END')])
            mixed = subprocess.check_output(
                [compiler, '--program-info', '-s', 'first.d',
                 '-n', 'END { @samples = count(); trace(first_value - $1); }', '--', '7'],
                cwd=root, text=True)
            self.assertEqual([json.loads(line)['aggregations'] for line in mixed.splitlines()], [0, 1])
            failed = subprocess.run(
                [compiler, '--statements', '-s', 'second.d', '-s', 'first.d', '-o', 'failed.jsonl', '7'],
                cwd=root, capture_output=True, text=True)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('first_value', failed.stderr)
            self.assertFalse((root / 'failed.jsonl').exists())

    def test_emits_ordered_dofs_and_one_companion_from_the_shared_handle(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        inspector = Path(__file__).resolve().parents[2] / 'profile' / 'dtrace_script.py'
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'first.d').write_text('#pragma D option aggrate=40ms\n'
                                         'inline int first_value = 41;\n'
                                         'BEGIN { trace($0); trace(first_value + $1); }\n')
            (root / 'second.d').write_text('#pragma D option aggrate=65ms\n'
                                          'END { trace($0); trace(first_value - $1); }\n')
            command = [compiler, '--emit-programs', 'programs', '-s', 'first.d', '-s', 'second.d', '--', '7']
            subprocess.run(command, cwd=root, check=True)
            outputs = sorted((root / 'programs').iterdir())
            self.assertEqual([path.name for path in outputs], ['0001.dof', '0002.dof', 'options.dof'])

            def read_dof(path):
                report = subprocess.check_output([sys.executable, '-B', str(inspector), '--read-program', str(path)],
                                                 cwd=root, text=True)
                return list(map(json.loads, report.splitlines()))

            for path, probe, values in zip(outputs, ('BEGIN', 'END'), (('first.d', 48), ('second.d', 34))):
                program = read_dof(path)
                self.assertEqual(program[0]['model'], 'ILP32')
                clause, = [row for row in program if row['kind'] == 'clause']
                self.assertEqual(clause['probe']['name'], probe)
                self.assertEqual([row['instructions'][0]['operands'][0]['value']
                                  for row in program if row['kind'] == 'difo'], list(values))
            _, table = read_dof(outputs[-1])
            self.assertEqual({opt['name']: opt['value'] for opt in table['options']}['aggrate'], 65_000_000)

            original = [path.read_bytes() for path in outputs]
            duplicate = subprocess.run(command, cwd=root, capture_output=True)
            self.assertNotEqual(duplicate.returncode, 0)
            self.assertEqual([path.read_bytes() for path in outputs], original)
            bad = subprocess.run([compiler, '--emit-programs', 'failed', '-s', 'second.d',
                                  '-s', 'first.d', '--', '7'], cwd=root, capture_output=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse((root / 'failed').exists())

    def test_program_info_keeps_native_counts_and_minimum_attributes(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        command = [compiler, '--program-info', '-n', 'BEGIN { trace(41); @w = count(); }']
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        self.assertEqual(result.stderr, '')
        self.assertEqual(json.loads(result.stdout), {
            'probe_attributes': dict(name='Unstable', data='Unstable', dependency='Common'),
            'statement_attributes': dict(name='Stable', data='Stable', dependency='Common'),
            'aggregations': 1, 'record_generators': 2, 'matched_probes': 0, 'speculations': 0,
        })

    def test_getopt_reports_native_values_from_settings_and_compilation(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'options.d'
            source.write_text('#pragma D option bufsize=2k\nBEGIN { trace(41); }\n')
            query = [compiler, '--getopt', 'bufsize', '--getopt', 'stackindent',
                     '--getopt', 'rawbytes', '-x', 'bufsize=1k', '-x', 'rawbytes']
            report = subprocess.run(query, cwd=root, capture_output=True, text=True, check=True)
            rows = [json.loads(line) for line in report.stdout.splitlines()]
            self.assertEqual(rows, [dict(name='bufsize', value=1024, set=True),
                                    dict(name='stackindent', value=-2, set=False),
                                    dict(name='rawbytes', value=0, set=True)])
            subprocess.run(query + ['-s', source.name, '-o', 'options.jsonl', 'options.dof'],
                           cwd=root, check=True)
            self.assertEqual([json.loads(line) for line in (root / 'options.jsonl').read_text().splitlines()],
                             [dict(name='bufsize', value=2048, set=True), *rows[1:]])
            self.assertTrue((root / 'options.dof').read_bytes().startswith(b'\x7fDOF\x01\x01'))
            refused = subprocess.run([compiler, '--getopt', 'version', '-o', 'invalid.jsonl'],
                                     cwd=root, capture_output=True, text=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn('version:', refused.stderr)
            self.assertFalse((root / 'invalid.jsonl').exists())
            version = subprocess.check_output([compiler, '-V'], cwd=root)
            self.assertEqual(subprocess.check_output([compiler, '--version'], cwd=root), version)

    def test_statement_report_preserves_each_native_statement_and_its_actions(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'statements.d'
            source.write_text('BEGIN /pid != 0/ { trace(41); printf("%d:%d", 1, 2); }\n'
                              'BEGIN { @count[pid] = count(); }\n'
                              'END {}\n')
            command = [compiler, '--statements', '-s', source.name]
            report = subprocess.run(command, cwd=root, capture_output=True, text=True, check=True)
            rows = [json.loads(line) for line in report.stdout.splitlines()]
            self.assertEqual(report.stderr, '')
            self.assertEqual([row['statement'] for row in rows], [0, 1, 2, 3])
            self.assertEqual([row['enabling'] for row in rows], [0, 0, 1, 2])
            self.assertEqual([row['probe']['name'] for row in rows], ['BEGIN', 'BEGIN', 'BEGIN', 'END'])
            self.assertEqual([row['predicate'] for row in rows], [True, True, False, False])
            self.assertEqual([[action['kind'] for action in row['actions']] for row in rows],
                             [[1], [3, 3], [1, 1, 0x701], []])
            self.assertEqual(rows[2]['actions'][-1], dict(kind=0x701, tuple_size=2, has_dif=False))
            self.assertEqual(rows[0]['probe_attributes'], dict(name='Unstable', data='Unstable', dependency='Common'))
            self.assertEqual(rows[0]['statement_attributes'], dict(name='Stable', data='Stable', dependency='Common'))
            self.assertEqual(list(root.iterdir()), [source])
            with_dof = subprocess.run(command + ['-o', 'statements.jsonl', 'program.dof'],
                                      cwd=root, capture_output=True, text=True, check=True)
            self.assertEqual(with_dof.stdout + with_dof.stderr, '')
            self.assertEqual((root / 'statements.jsonl').read_text(), report.stdout)
            self.assertTrue((root / 'program.dof').read_bytes().startswith(b'\x7fDOF\x01\x01'))
            empty = subprocess.run([compiler, '--statements', '-x', 'empty', '-n', ''],
                                   cwd=root, capture_output=True, text=True, check=True)
            self.assertEqual(empty.stdout + empty.stderr, '')

    def test_verbose_program_report_uses_native_statement_and_probe_types(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'report.d'
            source.write_text('provider fixture { probe hit(int, long); };\n'
                              'fixture:::hit { trace(args[0]); trace(args[1]); }\n'
                              'BEGIN { trace(41); }\n')
            command = [compiler, '-v', '-s', source.name]
            result = subprocess.run(command, cwd=root, capture_output=True, text=True, check=True)
            self.assertEqual(result.stderr, '')
            self.assertTrue(result.stdout.startswith('\nStability attributes for script report.d:\n'))
            self.assertIn('Minimum Probe Description Attributes', result.stdout)
            self.assertIn('Minimum Statement Attributes', result.stdout)
            self.assertEqual(result.stdout.count('\nfixture:::hit\n'), 1)
            self.assertIn('\t\targs[0]: int\n\t\targs[1]: long\n', result.stdout)
            self.assertTrue(result.stdout.endswith('\n:::BEGIN\n'))
            self.assertEqual(list(root.iterdir()), [source])
            result_with_dof = subprocess.run(command + ['report.dof'], cwd=root,
                                             capture_output=True, text=True, check=True)
            self.assertEqual(result_with_dof.stdout, result.stdout)
            self.assertEqual((root / 'report.dof').read_bytes()[:6], b'\x7fDOF\x01\x01')
            named = command + ['-o', 'report.txt']
            report = subprocess.run(named, cwd=root, capture_output=True, text=True, check=True)
            self.assertEqual(report.stdout + report.stderr, '')
            self.assertEqual((root / 'report.txt').read_text(), result.stdout)
            retry = subprocess.run(named, cwd=root, capture_output=True)
            self.assertEqual(retry.returncode, 1)
            self.assertEqual((root / 'report.txt').read_text(), result.stdout)
            clause = subprocess.run([compiler, '-v', '-n', 'BEGIN'], cwd=root,
                                    capture_output=True, text=True, check=True)
            self.assertTrue(clause.stdout.startswith('\nStability attributes for description BEGIN:\n'))
            self.assertTrue(clause.stdout.endswith('\n:::BEGIN\n'))

    def test_raw_link_dof_contains_pre_link_provider_metadata(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'providers.d'
            source.write_text('provider fixture { probe hit(int, long); };\n')
            output = root / 'provider.dof'
            command = [compiler, '-G', '-x', 'linktype=dof', '-s', source.name, '-o', output.name]
            subprocess.run(command, cwd=root, check=True)
            data = output.read_bytes()
            self.assertEqual(data[:6], b'\x7fDOF\x01\x01')
            count, start, load_size, file_size = struct.unpack_from('<IQQQ', data, 28)
            self.assertEqual(file_size, len(data))
            self.assertLess(load_size, file_size)
            sections = {kind: (flags, offset, size) for kind, _, flags, _, offset, size in
                        struct.iter_unpack('<4I2Q', data[start:start + 32 * count])}
            self.assertEqual(sections[16][2], 0)  # no patched probe sites yet
            self.assertEqual(sections[17][2], 2)  # declared probe arguments
            self.assertIn(15, sections)  # provider declaration
            self.assertEqual(sections[1][0], 0)  # unstripped compiler comments
            retry = subprocess.run(command, cwd=root, capture_output=True)
            self.assertEqual(retry.returncode, 1)
            self.assertEqual(output.read_bytes(), data)
            self.assertEqual({p.name for p in root.iterdir()}, {source.name, output.name})

    def test_native_macro_defaults_unused_arguments_and_error_tags(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'macros.d').write_text('BEGIN { trace($1); trace($$2); }\n')
            (root / 'literals.d').write_text('BEGIN { trace(0); trace(""); }\n')
            subprocess.run([compiler, '-x', 'defaultargs', 'macros.d', 'defaults.dof'], cwd=root, check=True)
            subprocess.run([compiler, 'literals.d', 'literals.dof'], cwd=root, check=True)
            self.assertEqual(comparable_dof(root / 'defaults.dof'), comparable_dof(root / 'literals.dof'))
            missing = subprocess.run([compiler, '-e', '-x', 'errtags', 'macros.d'],
                                     cwd=root, capture_output=True, text=True)
            self.assertEqual(missing.returncode, 1)
            self.assertIn('[D_MACRO_UNDEF]', missing.stderr)
            args = ['macros.d', '--', '0', '', 'extra']
            unused = subprocess.run([compiler, '-e', '-x', 'errtags', *args],
                                    cwd=root, capture_output=True, text=True)
            self.assertEqual(unused.returncode, 1)
            self.assertIn('[D_MACRO_UNUSED]', unused.stderr)
            subprocess.run([compiler, '-x', 'argref', 'macros.d', 'extra.dof', *args[1:]],
                           cwd=root, check=True)
            self.assertEqual(comparable_dof(root / 'extra.dof'), comparable_dof(root / 'literals.dof'))

    def test_empty_program_and_compiler_limits_use_native_metadata(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'empty.d').write_text('/* no probe clauses */\n')
            (root / 'basic.d').write_text('BEGIN { trace(41); }\n')
            rejected = subprocess.run([compiler, '-e', '-x', 'errtags', 'empty.d'],
                                      cwd=root, capture_output=True, text=True)
            self.assertEqual(rejected.returncode, 1)
            self.assertIn('[D_EMPTY]', rejected.stderr)
            subprocess.run([compiler, '-x', 'empty', 'empty.d', 'empty.dof'], cwd=root, check=True)
            data = (root / 'empty.dof').read_bytes()
            count, start = struct.unpack_from('<IQ', data, 28)
            self.assertEqual(data[:6], b'\x7fDOF\x01\x01')
            self.assertEqual([kind for kind, *_ in struct.iter_unpack('<4I2Q', data[start:start + 32 * count])], [8])

            subprocess.run([compiler, '-x', 'iregs=6', '-x', 'tregs=4',
                            '-x', 'version=1.0', '-x', 'strip', 'basic.d', 'limited.dof'],
                           cwd=root, check=True)
            data = (root / 'limited.dof').read_bytes()
            self.assertEqual(data[4:10], bytes((1, 1, 1, 2, 6, 4)))
            self.assertEqual(struct.unpack_from('<QQ', data, 40), (len(data), len(data)))
            minimum = subprocess.run([compiler, '-e', '-x', 'amin=Stable/Stable/Common', 'basic.d'],
                                     cwd=root, capture_output=True, text=True)
            self.assertEqual(minimum.returncode, 1)
            self.assertIn('predefined minimum', minimum.stderr)
            unsupported = subprocess.run([compiler, '-e', '-x', 'version=1.999', 'basic.d'],
                                         cwd=root, capture_output=True, text=True)
            self.assertEqual(unsupported.returncode, 2)
            self.assertIn('version:', unsupported.stderr)

    def test_tree_ctf_and_verbose_are_standalone_native_reports(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'types.d'
            source.write_text('typedef int custom_scalar;\nBEGIN { trace((custom_scalar)41); }\n')
            command = [compiler, '-x', 'tree=3', '-x', 'ctypes=c.ctf', '-x', 'dtypes=d.ctf', '-s', source.name]
            report = subprocess.run(command, cwd=root, capture_output=True, text=True, check=True)
            self.assertIn('PROGRAM attr=', report.stderr)
            self.assertIn('PDESC :::BEGIN', report.stderr)
            self.assertIn('type=<custom_scalar>', report.stderr)
            for name in ('c.ctf', 'd.ctf'):
                self.assertIn((root / name).read_bytes()[:2], (b'\xf1\xcf', b'\xf2\xdf'))
            self.assertIn(b'custom_scalar\0', (root / 'd.ctf').read_bytes())
            self.assertEqual({path.name for path in root.iterdir()}, {'types.d', 'c.ctf', 'd.ctf'})
            before = (root / 'c.ctf').read_bytes()
            existing = subprocess.run(command, cwd=root, capture_output=True)
            self.assertEqual(existing.returncode, 2)
            self.assertEqual((root / 'c.ctf').read_bytes(), before)
            verbose = subprocess.run([compiler, '-x', 'verbose', '-s', source.name],
                                     cwd=root, capture_output=True, text=True, check=True)
            self.assertIn('! 0x29', verbose.stderr)
            self.assertEqual({path.name for path in root.iterdir()}, {'types.d', 'c.ctf', 'd.ctf'})

    def test_named_library_paths_and_nolibs_control_native_loading(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'lib').mkdir()
            (root / 'lib' / 'external.d').write_text('inline int local_number = 29;\n')
            (root / 'input.d').write_text('BEGIN { trace(local_number); }\n')
            for option in ('libdir', 'syslibdir'):
                with self.subTest(option=option):
                    report = subprocess.run([compiler, '-S', '-x', f'{option}=lib', 'input.d'],
                                            cwd=root, capture_output=True, text=True, check=True)
                    self.assertIn('! 0x1d', report.stderr)
                    skipped = subprocess.run([compiler, '-e', '-x', f'{option}=lib', '-x', 'nolibs', 'input.d'],
                                             cwd=root, capture_output=True, text=True)
                    self.assertEqual(skipped.returncode, 1)
                    self.assertIn('Unknown variable name', skipped.stderr)

    def test_anonymous_file_contains_program_error_and_options_in_sdk_order(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'input.d').write_text('#pragma D option aggsize=64k\nBEGIN { trace(41); }\n')
            command = [compiler, '-A', '-b', '4k', '-s', 'input.d', '-o', 'anon.conf']
            subprocess.run(command, cwd=root, check=True)
            path = root / 'anon.conf'
            properties = path.read_bytes()
            lines = properties.splitlines(keepends=True)
            self.assertEqual(len(lines), 3)
            images = []
            for index, line in enumerate(lines):
                prefix = f'dof-data-{index}='.encode()
                self.assertTrue(line.startswith(prefix))
                self.assertTrue(line.endswith(b';\n'))
                image = bytes(int(token, 16) for token in line[len(prefix):-2].split(b','))
                self.assertEqual(line, prefix + ','.join(f'{byte:#x}' for byte in image).encode() + b';\n')
                self.assertEqual(image[:6], b'\x7fDOF\x01\x01')
                size, file_size = struct.unpack_from('<QQ', image, 40)
                self.assertEqual(size, len(image))
                self.assertGreaterEqual(file_size, size)
                images.append(image)

            self.assertIn(b'BEGIN\0', images[0])
            self.assertIn(b'ERROR\0', images[1])
            error_count, start = struct.unpack_from('<IQ', images[1], 28)
            sections = struct.Struct('<4I2Q')
            error_sections = list(sections.iter_unpack(images[1][start:start + error_count * sections.size]))
            ecbs = [offset for kind, _, _, _, offset, _ in error_sections if kind == 3]
            self.assertEqual(len(ecbs), 1)
            self.assertEqual(struct.unpack_from('<Q', images[1], ecbs[0] + 16)[0], 1)
            self.assertEqual([struct.unpack_from('<I', images[1], offset + 4)[0]
                              for kind, _, _, _, offset, _ in error_sections if kind == 6], [4] * 5)
            self.assertEqual([struct.unpack_from('<I', images[1], offset + 16)[0]
                              for kind, _, _, _, offset, _ in error_sections if kind == 9], [4] * 5)
            kind, _, _, stride, offset, size = sections.unpack_from(images[2], 64)
            self.assertEqual((kind, stride), (14, 16))
            options = {option: value for option, _, value in struct.iter_unpack('<IIQ', images[2][offset:offset + size])}
            self.assertEqual({option: options[option] for option in (0, 2, 3)}, {0: 4096, 2: 131072, 3: 65536})
            for args in (command[1:], ['-A', '-o', 'anon.conf'], ['-A', '-s', 'input.d']):
                retry = subprocess.run([compiler, *args], cwd=root, capture_output=True)
                self.assertNotEqual(retry.returncode, 0)
                self.assertEqual(path.read_bytes(), properties)
            self.assertEqual({entry.name for entry in root.iterdir()}, {'input.d', 'anon.conf'})
            error = root / 'error.dof'
            standalone = [compiler, '--error-dof', error.name]
            result = subprocess.run(standalone, cwd=root, capture_output=True, check=True)
            self.assertEqual(result.stdout + result.stderr, b'')
            native = error.read_bytes()
            load_size, file_size = struct.unpack_from('<QQ', native, 40)
            self.assertEqual((load_size, file_size), (len(images[1]), len(native)))
            anonymous_error = root / 'anonymous-error.dof'
            anonymous_error.write_bytes(images[1])
            self.assertEqual(comparable_dof(error)[:load_size], comparable_dof(anonymous_error))
            retry = subprocess.run(standalone, cwd=root, capture_output=True)
            self.assertNotEqual(retry.returncode, 0)
            self.assertEqual(error.read_bytes(), native)

    def test_report_compiler_api_version_without_source_or_target(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        version = subprocess.run([compiler, '-V'], capture_output=True, text=True, check=True)
        self.assertRegex(version.stdout, r'\ASun D [0-9]+(?:\.[0-9]+)+\n\Z')
        self.assertEqual(version.stderr, '')

    def test_standalone_dif_and_compile_reports_do_not_create_outputs(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'report.d'
            source.write_text('BEGIN { trace($1); trace($$2); }\n')
            instructions = re.compile(r'(?mi)^[ \t]*(?:\d+ )?[0-9a-f]+: ([0-9a-f]{8})[ \t]+(.+)$')
            expected = ['25000001', '23000001', '26000101', '23000001']
            for args in (['-s', source.name], [source.name], ['-n', source.read_text()]):
                with self.subTest(args=args):
                    report = subprocess.run([compiler, '-S', *args, '--', '231705', 'hello world'],
                                            cwd=root, capture_output=True, text=True, check=True)
                    rows = instructions.findall(report.stderr + report.stdout)
                    self.assertEqual([opcode for opcode, _ in rows], expected)
                    self.assertIn('0x38919', rows[0][1])
                    self.assertIn('"hello world"', rows[2][1])
            quiet = subprocess.run([compiler, '-e', '-s' + source.name, '--', '231705', 'hello world'],
                                   cwd=root, capture_output=True, text=True, check=True)
            self.assertEqual(quiet.stdout + quiet.stderr, '')
            self.assertEqual(list(root.iterdir()), [source])
            source.write_text('BEGIN { trace(; }\n')
            invalid = subprocess.run([compiler, '-S', '-s', source.name],
                                     cwd=root, capture_output=True, text=True)
            self.assertEqual(invalid.returncode, 1)
            self.assertIn('syntax error', invalid.stderr)
            self.assertEqual(list(root.iterdir()), [source])

    def test_inline_probe_clauses_keep_their_native_field(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            for flag, value, expected in (
                ('-P', 'syscall', 'syscall:::'),
                ('-m', 'SceLibKernel', ':SceLibKernel::'),
                ('-f', 'sceKernelDelayThread', '::sceKernelDelayThread:'),
                ('-n', 'syscall::sceKernelDelayThread:entry', 'syscall::sceKernelDelayThread:entry'),
            ):
                with self.subTest(flag=flag):
                    inline, source, literal = [root / (flag[1:] + suffix)
                                               for suffix in ('.dof', '.d', '-literal.dof')]
                    clause = ' / arg0 == $1 / { trace(arg0); }'
                    source.write_text(expected + ' / arg0 == 65000 / { trace(arg0); }\n')
                    subprocess.run([compiler, '-32', '-e', '-Z', flag, value + clause,
                                    str(inline), '--', '65000'], check=True)
                    subprocess.run([compiler, str(source), str(literal)], check=True)
                    self.assertEqual(comparable_dof(inline), comparable_dof(literal))

    def test_generate_probe_header_with_native_names_and_types(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source, output = root / 'providers.d', root / 'fixture.h'
            source.write_text('provider fixture { probe phase__start(int, long); };\n')
            command = [compiler, '-h', str(source), str(output)]
            subprocess.run(command, check=True)
            header = output.read_bytes()
            self.assertIn(b'FIXTURE_PHASE_START(arg0, arg1)', header)
            self.assertIn(b'extern void __dtrace_fixture___phase__start(int, long);', header)
            retry = subprocess.run(command, capture_output=True)
            self.assertEqual(retry.returncode, 1)
            self.assertEqual(output.read_bytes(), header)
            named = root / 'named' / 'fixture.h'
            named.parent.mkdir()
            subprocess.run([compiler, '-h', '-s', str(source), '-o', str(named)], check=True)
            self.assertEqual(named.read_text(), '/*\n * Generated by dtrace(1M).\n */\n\n' + output.read_text())

    def test_preprocessor_and_positional_macros_match_explicit_dif(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            includes = root / 'includes'
            includes.mkdir()
            (includes / 'fixture.h').write_text('#define HEADER_NUMBER 23\n')
            (root / 'input.d').write_text('''\
#include <fixture.h>
#ifndef MULTIPLIER
#error expected a defined macro
#endif
#ifdef REMOVE_ME
#error expected an undefined macro
#endif
#pragma D option bufsize=4k
BEGIN { trace(HEADER_NUMBER * 10000 + MULTIPLIER * 100 + $1); trace($$2); }
''')
            (root / 'explicit.d').write_text('BEGIN { trace(231705); trace("hello world"); }\n')
            compiled = subprocess.run([compiler, '-C', '-S', '-H', '-Xa', '-I', 'includes', '-DMULTIPLIER=17',
                                       '-DREMOVE_ME', '-UREMOVE_ME', 'input.d', 'output.dof',
                                       'options.dof', '--', '5', 'hello world'], cwd=root,
                                      capture_output=True, text=True, check=True)
            disassembly = compiled.stderr + compiled.stdout
            self.assertIn('setx DT_INTEGER[0]', disassembly)
            self.assertIn('sets DT_STRING[1]', disassembly)
            if os.name != 'nt':
                self.assertIn('fixture.h', compiled.stderr)
            subprocess.run([compiler, 'explicit.d', 'expected.dof'], cwd=root, check=True)
            self.assertEqual(comparable_dof(root / 'output.dof'), comparable_dof(root / 'expected.dof'))
            options = (root / 'options.dof').read_bytes()
            kind, _, _, entry, offset, length = struct.unpack_from('<4I2Q', options, 64)
            self.assertEqual((kind, entry, length), (14, 16, 16))
            self.assertEqual(struct.unpack_from('<IIQ', options, offset), (0, 0xffffffff, 4096))
            if os.name != 'nt' and (cpp := shutil.which('cpp')):
                named = subprocess.run([compiler, '-x', 'cpp', '-x', f'cpppath={cpp}', '-x', 'incdir=includes',
                                        '-x', 'define=MULTIPLIER=17', '-x', 'define=REMOVE_ME',
                                        '-x', 'undef=REMOVE_ME', 'input.d', 'named.dof', '--', '5', 'hello world'],
                                       cwd=root, capture_output=True, text=True, check=True)
                self.assertEqual(named.stderr, '')
                self.assertEqual(comparable_dof(root / 'named.dof'), comparable_dof(root / 'expected.dof'))
            invalid_mode = subprocess.run([compiler, '-C', '-Xsilly', 'input.d', 'invalid.dof'],
                                          cwd=root, capture_output=True, text=True)
            self.assertEqual(invalid_mode.returncode, 2)
            self.assertIn('stdc:', invalid_mode.stderr)
            self.assertFalse((root / 'invalid.dof').exists())


if __name__ == '__main__':
    unittest.main()
