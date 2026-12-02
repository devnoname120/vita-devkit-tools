import ctypes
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

    def test_plain_char_casts_use_stock_signed_dif_in_both_models(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        inspector = Path(__file__).resolve().parents[2] / 'profile' / 'dtrace_script.py'
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'char.d'
            source.write_text('BEGIN { trace((char)arg0 + 1); trace((signed char)arg0 + 1); '
                              'trace((unsigned char)arg0 + 1); }\n')
            for model in ('-32', '-64'):
                with self.subTest(model=model):
                    artifact = root / f'{model[1:]}.dof'
                    subprocess.run([compiler, model, str(source), str(artifact)], check=True)
                    report = subprocess.check_output([sys.executable, str(inspector), '--read-program', str(artifact)],
                                                     text=True)
                    rows = [json.loads(line) for line in report.splitlines()]
                    difos = {row['section']: row for row in rows if row['kind'] == 'difo'}
                    clause, = (row for row in rows if row['kind'] == 'clause')
                    plain, signed, unsigned = (difos[action['difo']]['instructions'] for action in clause['actions'])
                    self.assertEqual(plain, signed)
                    self.assertEqual([insn['mnemonic'] for insn in signed],
                                     ['ldgs', 'setx', 'sll', 'sra', 'setx', 'add', 'ret'])
                    self.assertIn('srl', [insn['mnemonic'] for insn in unsigned])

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

    def test_primary_link_mode_matches_stock_user_relocations_or_refuses_unpatched_backend(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'external.d'
            source.write_text('extern unsigned int fixture_symbol;\n'
                              'BEGIN { trace((uintptr_t)&D``fixture_symbol); }\n')
            pragma = root / 'primary-pragma.d'
            pragma.write_text('#pragma D option linkmode=primary\n' + source.read_text())

            probe = subprocess.run([compiler, '-e', '-x', 'linkmode=primary', '-n', 'BEGIN { trace(1); }'],
                                   cwd=root, capture_output=True, text=True)
            if probe.returncode != 0:
                self.assertEqual(probe.returncode, 1)
                self.assertIn('Invalid value for specified option', probe.stderr)
                for args in (['-x', 'linkmode=primary', '-s', source.name], ['-s', pragma.name]):
                    refused = subprocess.run([compiler, '-x', 'errtags', *args, 'refused.dof'],
                                             cwd=root, capture_output=True, text=True)
                    self.assertEqual(refused.returncode, 1)
                    self.assertIn('Invalid value for specified option', refused.stderr)
                    self.assertFalse((root / 'refused.dof').exists())
                return

            baseline = root / 'dynamic.dof'
            subprocess.run([compiler, '-x', 'linkmode=dynamic', '-x', 'kdefs', '-x', 'unodefs',
                            str(source), str(baseline)], cwd=root, check=True)
            for label, args in (
                ('cli-kdefs', ['-x', 'linkmode=primary', '-x', 'kdefs', '-x', 'unodefs', '-s', source.name]),
                ('cli-knodefs', ['-x', 'linkmode=primary', '-x', 'knodefs', '-x', 'unodefs', '-s', source.name]),
                ('pragma-kdefs', ['-x', 'kdefs', '-x', 'unodefs', '-s', pragma.name]),
                ('pragma-knodefs', ['-x', 'knodefs', '-x', 'unodefs', '-s', pragma.name]),
            ):
                with self.subTest(label=label):
                    artifact = root / f'{label}.dof'
                    subprocess.run([compiler, *args, artifact.name], cwd=root, check=True)
                    raw = artifact.read_bytes()
                    count, start = struct.unpack_from('<IQ', raw, 28)
                    kinds = [struct.unpack_from('<I', raw, start + i * 32)[0] for i in range(count)]
                    self.assertEqual(kinds.count(12), 1)
                    self.assertEqual(kinds.count(13), 0)
                    self.assertEqual(comparable_dof(artifact), comparable_dof(baseline))

            for label, args in (
                ('cli-udefs', ['-x', 'linkmode=primary', '-x', 'udefs', '-s', source.name]),
                ('pragma-udefs', ['-x', 'udefs', '-s', pragma.name]),
            ):
                with self.subTest(label=label):
                    refused = subprocess.run([compiler, '-x', 'errtags', *args, 'refused.dof'],
                                             cwd=root, capture_output=True, text=True)
                    self.assertEqual(refused.returncode, 1)
                    self.assertIn('[D_ASRELO] relocation remains against user symbol D``fixture_symbol (offset 0x1)',
                                  refused.stderr)
                    self.assertFalse((root / 'refused.dof').exists())

            invalid_pragma = root / 'invalid-pragma.d'
            invalid_pragma.write_text('#pragma D option linkmode=invalid\nBEGIN { trace(1); }\n')
            for args in (['-x', 'linkmode=invalid', '-s', source.name], ['-s', invalid_pragma.name]):
                refused = subprocess.run([compiler, '-x', 'errtags', *args, 'invalid.dof'],
                                         cwd=root, capture_output=True, text=True)
                self.assertEqual(refused.returncode, 1)
                self.assertIn('Invalid value for specified option', refused.stderr)
                self.assertFalse((root / 'invalid.dof').exists())

    @unittest.skipUnless(sys.platform.startswith('linux'), 'requires Linux libdtrace-ctf')
    def test_primary_kernel_classification_matches_sony_48_case_matrix(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        probe = subprocess.run([compiler, '-e', '-x', 'linkmode=primary', '-x', 'primarymods=',
                                '-n', 'BEGIN { trace(1); }'], capture_output=True, text=True)
        if probe.returncode != 0:
            return

        ctf_candidate = Path(compiler).parent / 'libdtrace-ctf.so.1'
        libctf = ctypes.CDLL(str(ctf_candidate) if ctf_candidate.exists() else 'libdtrace-ctf.so.1')

        class CtfEncoding(ctypes.Structure):
            _fields_ = [('cte_format', ctypes.c_uint32), ('cte_offset', ctypes.c_uint32), ('cte_bits', ctypes.c_uint32)]

        libctf.ctf_create.argtypes = [ctypes.POINTER(ctypes.c_int)]
        libctf.ctf_create.restype = ctypes.c_void_p
        libctf.ctf_close.argtypes = [ctypes.c_void_p]
        libctf.ctf_setmodel.argtypes = [ctypes.c_void_p, ctypes.c_int]
        libctf.ctf_setmodel.restype = ctypes.c_int
        libctf.ctf_add_integer.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p,
                                           ctypes.POINTER(CtfEncoding)]
        libctf.ctf_add_integer.restype = ctypes.c_long
        libctf.ctf_import.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        libctf.ctf_import.restype = ctypes.c_int
        libctf.ctf_parent_name_set.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        libctf.ctf_lookup_by_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        libctf.ctf_lookup_by_name.restype = ctypes.c_long
        libctf.ctf_add_variable.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long]
        libctf.ctf_add_variable.restype = ctypes.c_int
        libctf.ctf_update.argtypes = [ctypes.c_void_p]
        libctf.ctf_update.restype = ctypes.c_int
        libctf.ctf_arc_write.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_size_t,
                                         ctypes.POINTER(ctypes.c_char_p), ctypes.c_size_t]
        libctf.ctf_arc_write.restype = ctypes.c_int

        def build_ctfa(path):
            err = ctypes.c_int(0)
            shared = libctf.ctf_create(ctypes.byref(err))
            self.assertTrue(shared)
            libctf.ctf_setmodel(shared, 1)
            enc = CtfEncoding(0, 0, 32)
            self.assertNotEqual(libctf.ctf_add_integer(shared, 1, b'unsigned int', ctypes.byref(enc)), -1)
            self.assertEqual(libctf.ctf_update(shared), 0)
            mods = []
            for mod_name, var_name in ((b'AuditPrimary', b'primary_word'), (b'AuditLoadable', b'loadable_word')):
                fp = libctf.ctf_create(ctypes.byref(err))
                self.assertTrue(fp)
                libctf.ctf_setmodel(fp, 1)
                self.assertEqual(libctf.ctf_import(fp, shared), 0)
                libctf.ctf_parent_name_set(fp, b'shared_ctf')
                u32 = libctf.ctf_lookup_by_name(fp, b'unsigned int')
                self.assertNotEqual(u32, -1)
                self.assertEqual(libctf.ctf_add_variable(fp, var_name, u32), 0)
                self.assertEqual(libctf.ctf_update(fp), 0)
                mods.append((mod_name, fp))
            files = (ctypes.c_void_p * 3)(shared, mods[0][1], mods[1][1])
            names = (ctypes.c_char_p * 3)(b'shared_ctf', mods[0][0], mods[1][0])
            rc = libctf.ctf_arc_write(str(path).encode(), files, 3, names, 0)
            for _, fp in reversed(mods):
                libctf.ctf_close(fp)
            libctf.ctf_close(shared)
            self.assertEqual(rc, 0)

        def dof_int_and_relocs(path):
            raw = path.read_bytes()
            count, start = struct.unpack_from('<IQ', raw, 28)
            sections = [struct.unpack_from('<4I2Q', raw, start + i * 32) for i in range(count)]
            ints = [list(struct.unpack_from(f'<{sz // 8}Q', raw, off))
                    for kind, _, _, _, off, sz in sections if kind == 19]
            krels = [i for i, (kind, *_) in enumerate(sections) if kind == 13]
            urels = [i for i, (kind, *_) in enumerate(sections) if kind == 12]
            return ints, len(krels), len(urels)

        with TemporaryDirectory() as folder:
            root = Path(folder)
            ctfa = root / 'audit.ctfa'
            ksym = root / 'audit.kallmodsyms'
            build_ctfa(ctfa)
            ksym.write_text(
                '12340000 4 D primary_word [AuditPrimary]\n'
                '20000000 4 B _end\n'
                '23450000 4 D loadable_word [AuditLoadable]\n'
            )
            sources = {
                'user': ('extern unsigned int user_word;\nBEGIN { trace((uintptr_t)&D``user_word); }\n',
                         'D', '``', 'user_word', 0),
                'primary kernel': ('BEGIN { trace((uintptr_t)&AuditPrimary`primary_word); }\n',
                                   'AuditPrimary', '`', 'primary_word', 0x12340000),
                'loadable kernel': ('BEGIN { trace((uintptr_t)&AuditLoadable`loadable_word); }\n',
                                    'AuditLoadable', '`', 'loadable_word', 0x23450000),
            }
            for cls, (text, *_) in sources.items():
                (root / f'{cls.replace(" ", "-")}.d').write_text(text)

            policy = {
                'kernel': {'user': 'UREL', 'primary kernel': 'fixed', 'loadable kernel': 'fixed'},
                'primary': {'user': 'UREL', 'primary kernel': 'fixed', 'loadable kernel': 'KREL'},
                'dynamic': {'user': 'UREL', 'primary kernel': 'KREL', 'loadable kernel': 'KREL'},
                'static': {'user': 'fixed', 'primary kernel': 'fixed', 'loadable kernel': 'fixed'},
            }
            env = dict(os.environ, DTRACE_KALLMODSYMS=str(ksym), DTRACE_PRIMARY_MODULES='AuditPrimary')
            for mode, table in policy.items():
                for cls, (_, owner, sep, sym_name, value) in sources.items():
                    src_name = f'{cls.replace(" ", "-")}.d'
                    decision = table[cls]
                    for kflag, has_k in (('kdefs', False), ('knodefs', True)):
                        for uflag, has_u in (('udefs', False), ('unodefs', True)):
                            out_name = f'{mode}-{cls.replace(" ", "-")}-{kflag}-{uflag}.dof'
                            res = subprocess.run(
                                [compiler, '-32', '-x', 'errtags', '-x', f'ctfpath={ctfa}',
                                 '-x', f'linkmode={mode}', '-x', kflag, '-x', uflag, '-s', src_name, out_name],
                                cwd=root, env=env, capture_output=True, text=True,
                            )
                            expect_fail = (decision == 'KREL' and not has_k) or (decision == 'UREL' and not has_u)
                            if expect_fail:
                                self.assertEqual(res.returncode, 1, (mode, cls, kflag, uflag, res.stderr))
                                self.assertIn(
                                    f'[D_ASRELO] relocation remains against {cls} symbol {owner}{sep}{sym_name} (offset 0x1)',
                                    res.stderr,
                                )
                                self.assertFalse((root / out_name).exists())
                            else:
                                self.assertEqual(res.returncode, 0, (mode, cls, kflag, uflag, res.stderr))
                                ints, nk, nu = dof_int_and_relocs(root / out_name)
                                self.assertEqual(ints, [[value]])
                                self.assertEqual((nk, nu), (int(decision == 'KREL'), int(decision == 'UREL')))

            # Verify -x primarymods override (without env var), #pragma primary, inline propagation, and -A defaults
            mixed = root / 'mixed.d'
            mixed.write_text('#pragma D option linkmode=primary\n'
                             'extern unsigned int user_word;\n'
                             'inline unsigned int prim_alias = AuditPrimary`primary_word;\n'
                             'BEGIN { trace(prim_alias); trace((uintptr_t)&AuditLoadable`loadable_word); '
                             'trace((uintptr_t)&D``user_word); }\n')
            override_env = dict(os.environ, DTRACE_KALLMODSYMS=str(ksym))
            override_env.pop('DTRACE_PRIMARY_MODULES', None)
            subprocess.run([compiler, '-32', '-x', f'ctfpath={ctfa}', '-x', 'primarymods=AuditPrimary',
                            '-x', 'knodefs', '-x', 'unodefs', '-s', mixed.name, 'mixed.dof'],
                           cwd=root, env=override_env, check=True)
            ints, nk, nu = dof_int_and_relocs(root / 'mixed.dof')
            self.assertEqual(ints, [[0x12340000], [0x23450000], [0]])
            self.assertEqual((nk, nu), (1, 1))

            # Verify primarymods option error handling
            missing_val = subprocess.run([compiler, '-e', '-x', 'primarymods', '-n', 'BEGIN { trace(1); }'],
                                         cwd=root, capture_output=True, text=True)
            self.assertEqual(missing_val.returncode, 1)
            self.assertIn('Invalid value for specified option', missing_val.stderr)
            pragma_pm = root / 'pragma-pm.d'
            pragma_pm.write_text('#pragma D option primarymods=AuditPrimary\nBEGIN { trace(1); }\n')
            bad_ctx = subprocess.run([compiler, '-e', '-x', 'errtags', '-s', pragma_pm.name],
                                     cwd=root, capture_output=True, text=True)
            self.assertEqual(bad_ctx.returncode, 1)
            self.assertIn('Option cannot be used from within a D program', bad_ctx.stderr)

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

    def test_source_host_option_companion_uses_accepted_pragmas(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            sidecar = root / 'host-options'
            env = dict(os.environ, PSP2_DTRACE_HOST_OPTIONS_OUT=str(sidecar))
            first, second = root / 'first.d', root / 'second.d'
            first.write_text('#pragma D option droptags=off\nBEGIN { @samples = count(); }\n')
            second.write_text('#pragma D option aggpercpu\nEND { printa(@samples); }\n')
            subprocess.run([compiler, str(first), 'first.dof'], cwd=root, env=env, check=True)
            self.assertEqual(sidecar.read_bytes(), b'droptags\n')
            sidecar.unlink()
            subprocess.run([compiler, '--emit-programs', 'compiled', '-s', str(first), '-s', str(second)],
                           cwd=root, check=True)
            self.assertEqual((root / 'compiled' / 'host-options').read_bytes(), b'droptags\naggpercpu\n')
            first.write_text('/* #pragma D option droptags */\nBEGIN { trace(41); }\n')
            subprocess.run([compiler, str(first), 'comment.dof'], cwd=root, env=env, check=True)
            self.assertFalse(sidecar.exists())
            first.write_text('#pragma D option droptags\n#pragma D option aggpercpu=1\nBEGIN { trace(41); }\n')
            result = subprocess.run([compiler, str(first), 'rejected.dof'], cwd=root, env=env,
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("failed to set option 'aggpercpu' to '1': Invalid value for specified option", result.stderr)
            self.assertFalse(sidecar.exists())
            self.assertFalse((root / 'rejected.dof').exists())

    def test_host_option_companion_records_the_final_accepted_language_version(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            sidecar = root / 'host-options'
            env = dict(os.environ, PSP2_DTRACE_HOST_OPTIONS_OUT=str(sidecar))
            (root / 'first.d').write_text('#pragma D option version=1.4.1\nBEGIN { trace(41); }\n')
            (root / 'second.d').write_text('#pragma D option version=1.2.2\nEND { trace(42); }\n')
            subprocess.run([compiler, '-x', 'version=1.6.2', 'first.d', 'first.dof'], cwd=root, env=env, check=True)
            self.assertEqual(sidecar.read_bytes(), b'version=1.4.1\n')
            sidecar.unlink()
            subprocess.run([compiler, '-x', 'version=1.6.2', '--emit-programs', 'compiled',
                            '-s', 'first.d', '-s', 'second.d'], cwd=root, check=True)
            self.assertEqual((root / 'compiled' / 'host-options').read_bytes(), b'version=1.2.2\n')
            failed = subprocess.run([compiler, '-x', 'version=1.2.2', 'first.d', 'rejected.dof'], cwd=root, env=env,
                                    capture_output=True, text=True)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('Requested version conflicts with earlier setting', failed.stderr)
            self.assertFalse(sidecar.exists())
            (root / 'plain.d').write_text('BEGIN { trace(43); }\n')
            subprocess.run([compiler, '-x', 'version=4294967297.0.0', 'plain.d', 'plain.dof'], cwd=root, env=env,
                           check=True)
            self.assertEqual(sidecar.read_bytes(), b'version=1.0.0\n')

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

    def test_display_shorthands_match_named_options_and_source_resets(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            program = ('#pragma D option aggrate=40ms\n'
                       'BEGIN { trace(41); }\n'
                       'profile:::tick-10hz { @ticks = count(); }\n')
            (root / 'timer.d').write_text(program)
            for short, option in (('-q', 'quiet'), ('-F', 'flowindent')):
                with self.subTest(option=option):
                    reset = f'{option}-reset.d'
                    (root / reset).write_text(f'#pragma D option {option}=unset\n' + program)
                    for name, flags in (('short', [short]), ('named', ['-x', option])):
                        prefix = f'{option}-{name}'
                        subprocess.run([compiler, *flags, '-s', 'timer.d', f'{prefix}.dof',
                                        f'{prefix}.options.dof'], cwd=root, capture_output=True, check=True)
                    self.assertEqual(comparable_dof(root / f'{option}-short.dof'),
                                     comparable_dof(root / f'{option}-named.dof'))
                    self.assertEqual((root / f'{option}-short.options.dof').read_bytes(),
                                     (root / f'{option}-named.options.dof').read_bytes())

                    for source, value in (('timer.d', 0), (reset, -2)):
                        report = subprocess.check_output([compiler, short, '--getopt', option,
                                                          '--getopt', 'aggrate', '-s', source], cwd=root, text=True)
                        self.assertEqual([json.loads(line) for line in report.splitlines()],
                                         [dict(name=option, value=value, set=value == 0),
                                          dict(name='aggrate', value=40_000_000, set=True)])

    def test_hardware_buffer_policy_preserves_stock_companion_and_source_order(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        inspector = Path(__file__).resolve().parents[2] / 'profile' / 'dtrace_script.py'
        with TemporaryDirectory() as folder:
            root = Path(folder)
            body = 'BEGIN { trace(41); }\n'
            (root / 'base.d').write_text(body)
            for policy in ('fill_hw', 'switch', 'fill', 'unset', 'FILL_HW'):
                (root / f'{policy}.d').write_text(f'#pragma D option bufpolicy={policy}\n' + body)

            def policy_value(path):
                report = subprocess.check_output([sys.executable, '-B', str(inspector), '--read-program', str(path)],
                                                 cwd=root, text=True)
                _, table = list(map(json.loads, report.splitlines()))
                return [(row['id'], row['value']) for row in table['options']]

            for model in ('-32', '-64'):
                for i, (prefix, source, expected) in enumerate((('fill_hw', 'base', 3), ('ring', 'fill_hw', 3),
                                                               ('fill_hw', 'switch', 2), ('fill_hw', 'fill', 1))):
                    with self.subTest(model=model, prefix=prefix, source=source):
                        program, companion = f'program{i}{model}.dof', f'options{i}{model}.dof'
                        report = subprocess.check_output([compiler, model, '--getopt', 'bufpolicy',
                                                          '-x', f'bufpolicy={prefix}', '-s', f'{source}.d',
                                                          program, companion], cwd=root, text=True)
                        self.assertEqual(json.loads(report), dict(name='bufpolicy', value=expected, set=True))
                        self.assertEqual(policy_value(root / companion), [(1, expected)])
            for source in ('unset', 'FILL_HW'):
                with self.subTest(source=source):
                    refused = subprocess.run([compiler, '-x', 'errtags', '-x', 'bufpolicy=fill_hw',
                                              '-s', f'{source}.d', 'refused.dof', 'refused-options.dof'],
                                             cwd=root, capture_output=True, text=True)
                    self.assertEqual(refused.returncode, 1)
                    self.assertIn('[D_PRAGMA_OPTSET]', refused.stderr)
                    self.assertFalse((root / 'refused.dof').exists())
                    self.assertFalse((root / 'refused-options.dof').exists())
            for name, first, second, expected in (('hw-last', 'switch', 'fill_hw', 3),
                                                  ('hw-first', 'fill_hw', 'switch', 2)):
                subprocess.run([compiler, '--emit-programs', name, '-s', f'{first}.d', '-s', f'{second}.d'],
                               cwd=root, check=True)
                self.assertEqual(policy_value(root / name / 'options.dof'), [(1, expected)])

    def test_grouped_detached_flags_match_separate_flags_for_both_models(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'timer.d').write_text('#pragma D option aggrate=40ms\n'
                                          'BEGIN { trace(sizeof(void *)); }\n'
                                          'profile:::tick-10hz { @ticks = count(); }\n')
            forms = {
                'split': ['-e', '-F', '-q', '-w', '-S', '-Z', '-s', 'timer.d'],
                'no-argument-group': ['-eFqwSZ', '-s', 'timer.d'],
                'following-source': ['-eFqwSZs', 'timer.d'],
                'attached-source': ['-eFqwSZstimer.d'],
            }
            for model, identifier in (('-32', 1), ('-64', 2)):
                for form, flags in forms.items():
                    with self.subTest(model=model, form=form):
                        prefix = f'{form}{model}'
                        result = subprocess.run([compiler, *flags, model,
                                                 f'{prefix}.dof', f'{prefix}.options.dof'],
                                                cwd=root, capture_output=True, text=True, check=True)
                        self.assertIn('Disassembly of :::BEGIN', result.stderr)
                        self.assertEqual((root / f'{prefix}.dof').read_bytes()[4], identifier)
                        self.assertEqual(comparable_dof(root / f'{prefix}.dof'),
                                         comparable_dof(root / f'split{model}.dof'))
                        self.assertEqual((root / f'{prefix}.options.dof').read_bytes(),
                                         (root / f'split{model}.options.dof').read_bytes())

    def test_detached_cli_distinguishes_setter_rejections_from_missing_operands(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'timer.d'
            source.write_text('tick-10hz { @ticks = count(); }\n')
            invalid_name = 'Invalid option name'
            invalid_value = 'Invalid value for specified option'
            cases = (
                (('-x', ''), '-x ', invalid_name),
                (('-x', '=tail'), '-x ', invalid_name),
                (('-x', '--'), '-x --', invalid_name),
                (('-x', '-q'), '-x -q', invalid_name),
                (('-x', 'unknown-safe-option=first=second'), '-x unknown-safe-option', invalid_name),
                (('-x', 'cleanrate=bad'), '-x cleanrate', invalid_value),
                (('-xcleanrate=bad',), '-x cleanrate', invalid_value),
                (('-q', '-x', 'cleanrate=bad'), '-x cleanrate', invalid_value),
                (('-x', 'cleanrate=100ms', '-x', 'cleanrate=bad'), '-x cleanrate', invalid_value),
                (('-x', 'late='), '-x late', invalid_value),
                (('-x', 'late'), '-x late', invalid_value),
                (('-b', 'invalid'), '-b invalid', invalid_value),
                (('-b', '--'), '-b --', invalid_value),
                (('-Xsilly',), '-X silly', invalid_value),
                (('-X', '--'), '-X --', invalid_value),
            )
            for args, operand, error in cases:
                with self.subTest(args=args):
                    rejected = subprocess.run([compiler, '-e', *args, '-s', source.name, 'output.dof'],
                                              cwd=root, capture_output=True, text=True)
                    self.assertEqual(rejected.returncode, 1)
                    self.assertEqual(rejected.stderr, f'dtrace-compile: failed to set {operand}: {error}\n')
                    self.assertEqual(rejected.stdout, '')
                    self.assertFalse((root / 'output.dof').exists())
            for flag in ('b', 'D', 'I', 'L', 'U', 'x', 'X'):
                with self.subTest(missing=flag):
                    missing = subprocess.run([compiler, '-e', f'-{flag}'], cwd=root, capture_output=True, text=True)
                    self.assertEqual(missing.returncode, 2)
                    self.assertEqual(missing.stderr.splitlines()[0],
                                     f'dtrace-compile: option requires an argument -- {flag}')
                    self.assertIn('Usage: dtrace-compile', missing.stderr)
                    self.assertEqual(missing.stdout, '')
            source.write_text('#pragma D option bufpolicy=wrong\n' + source.read_text())
            pragma = subprocess.run([compiler, '-x', 'errtags', '-e', '-s', source.name],
                                    cwd=root, capture_output=True, text=True)
            self.assertEqual(pragma.returncode, 1)
            self.assertIn("[D_PRAGMA_OPTSET] failed to set option 'bufpolicy' to 'wrong'", pragma.stderr)
            self.assertNotIn('Usage: dtrace-compile', pragma.stderr)

    def test_grouped_operand_controls_model_scan_and_long_options(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            clause = 'BEGIN { trace(sizeof(void *)); }'
            reports = [['-e', '-Z', '-n', clause], ['-eZn', clause], ['-eZn' + clause]]
            baseline = None
            for selectors in reports:
                with self.subTest(selectors=selectors):
                    output = subprocess.check_output([compiler, *selectors, '-64', '--statements'],
                                                     cwd=root, text=True)
                    rows = [json.loads(line) for line in output.splitlines()]
                    self.assertEqual(rows[0]['probe']['name'], 'BEGIN')
                    if baseline is None:
                        baseline = rows
                    self.assertEqual(rows, baseline)
            (root / '-64').write_text(clause + '\n')
            subprocess.run([compiler, '-eZs', '-64', 'operand.dof'], cwd=root, check=True)
            self.assertEqual((root / 'operand.dof').read_bytes()[4], 1)
            for tail in ([], ['--', '-64']):
                with self.subTest(tail=tail):
                    missing = subprocess.run([compiler, '-eZs', *tail], cwd=root, capture_output=True)
                    self.assertEqual(missing.returncode, 2)

    def test_grouped_model_switches_take_exact_operands(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'model.d').write_text('BEGIN { trace(sizeof(void *)); trace(sizeof(long)); }\n')
            options = (
                (['-eZ32'], 1, 4), (['-eZ64'], 2, 8),
                (['-eZ3', '2'], 1, 4), (['-eZ6', '4'], 2, 8),
                (['-eZ64', '-3', '2'], 1, 4), (['-eZ32', '-6', '4'], 2, 8),
            )
            for i, (flags, model, size) in enumerate(options):
                with self.subTest(flags=flags):
                    artifact = root / f'grouped-model-{i}.dof'
                    result = subprocess.run([compiler, *flags, '-S', '-smodel.d', artifact.name],
                                            cwd=root, capture_output=True, text=True, check=True)
                    self.assertEqual(artifact.read_bytes()[4], model)
                    self.assertEqual(result.stderr.count(f'! 0x{size}'), 2)
            for flags in (['-eZ68'], ['-eZ6', '8'], ['-eZ32smodel.d'], ['-eZ3', '--']):
                with self.subTest(flags=flags):
                    refused = root / 'invalid.dof'
                    result = subprocess.run([compiler, *flags, '-smodel.d', refused.name],
                                            cwd=root, capture_output=True)
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse(refused.exists())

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
            grouped = [compiler, '-eZGxlinktype=dof', f'-s{source.name}', f'-o{output.name}']
            retry = subprocess.run(grouped, cwd=root, capture_output=True)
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
            self.assertEqual(unsupported.returncode, 1)
            self.assertIn('failed to set -x version:', unsupported.stderr)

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
            self.assertEqual(existing.returncode, 1)
            self.assertEqual((root / 'c.ctf').read_bytes(), before)
            verbose = subprocess.run([compiler, '-x', 'verbose', '-s', source.name],
                                     cwd=root, capture_output=True, text=True, check=True)
            self.assertIn('! 0x29', verbose.stderr)
            self.assertEqual({path.name for path in root.iterdir()}, {'types.d', 'c.ctf', 'd.ctf'})

    @unittest.skipUnless(sys.platform.startswith('linux'), 'requires the Linux compiler adapter')
    def test_ctf_report_destinations_apply_to_cli_source_and_preprocessed_source(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        body = 'typedef int report_marker;\nBEGIN { trace((report_marker)41); }\n'
        for option in ('ctypes', 'dtypes'):
            expected = None
            origins = ('cli', 'source', 'cpp') if shutil.which('cpp') else ('cli', 'source')
            for origin in origins:
                with self.subTest(option=option, origin=origin), TemporaryDirectory() as folder:
                    root = Path(folder)
                    script, include = root / 'report.d', root / 'type-report.inc'

                    def compile_report(destination):
                        spelling = f'{option}={destination}'
                        flags = ['-e', '-x', 'errtags']
                        if origin == 'cli':
                            flags += ['-x', spelling]
                            script.write_text(body)
                        elif origin == 'source':
                            script.write_text(f'#pragma D option {spelling}\n' + body)
                        else:
                            flags += ['-C', '-I', '.']
                            include.write_text(f'#pragma D option {spelling}\n')
                            script.write_text('#include "type-report.inc"\n' + body)
                        return subprocess.run([compiler, *flags, '-s', script.name], cwd=root,
                                              capture_output=True, text=True)

                    created = compile_report('new.ctf')
                    self.assertEqual((created.returncode, created.stderr), (0, ''))
                    report = (root / 'new.ctf').read_bytes()
                    self.assertIn(report[:2], (b'\xf1\xcf', b'\xf2\xdf'))
                    if expected is None:
                        expected = report
                    self.assertEqual(report, expected)

                    sentinel = root / 'existing.ctf'
                    sentinel.write_bytes(b'preserve this file\n')
                    link = root / 'linked.ctf'
                    link.symlink_to(sentinel.name)
                    for path in (sentinel.name, link.name, 'missing/out.ctf'):
                        rejected = compile_report(path)
                        self.assertEqual(rejected.returncode, 1)
                        error = 'No such file or directory' if path.startswith('missing/') else 'File exists'
                        if origin == 'cli':
                            self.assertEqual(rejected.stderr,
                                             f'dtrace-compile: failed to set -x {option}: {error}\n')
                        else:
                            self.assertIn('[D_PRAGMA_OPTSET]', rejected.stderr)
                            self.assertIn(f"failed to set option '{option}' to '{path}': {error}", rejected.stderr)
                            if origin == 'cpp':
                                self.assertIn('type-report.inc", line 1:', rejected.stderr)
                        self.assertNotIn('Usage:', rejected.stderr)
                    self.assertEqual(sentinel.read_bytes(), b'preserve this file\n')
                    self.assertEqual(link.readlink(), Path(sentinel.name))
                    self.assertFalse((root / 'missing').exists())

    @unittest.skipUnless(sys.platform.startswith('linux'), 'requires the Linux compiler adapter')
    def test_ctf_duplicate_reports_clean_empty_reservations_and_keep_completed_output(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'input.d'
            source.write_text('#pragma D option dtypes=second.ctf\nBEGIN { trace(41); }\n')
            reference = root / 'reference.d'
            reference.write_text('BEGIN { trace(41); }\n')
            subprocess.run([compiler, '-e', '-x', 'ctypes=reference-c.ctf', '-x', 'dtypes=reference-d.ctf',
                            '-s', reference.name], cwd=root, capture_output=True, check=True)
            expected_c = (root / 'reference-c.ctf').read_bytes()
            expected_d = (root / 'reference-d.ctf').read_bytes()

            command = [compiler, '-e', '-x', 'errtags', '-x', 'dtypes=first.ctf', '-s', source.name]
            duplicate = subprocess.run(command, cwd=root, capture_output=True, text=True)
            self.assertEqual(duplicate.returncode, 1)
            self.assertIn("[D_PRAGMA_OPTSET] failed to set option 'dtypes' to 'second.ctf': specify one report file",
                          duplicate.stderr)
            self.assertEqual((root / 'first.ctf').read_bytes(), expected_d)
            self.assertFalse((root / 'second.ctf').exists())

            cli_duplicate = subprocess.run([compiler, '-e', '-x', 'dtypes=empty.ctf', '-x', 'dtypes=second.ctf',
                                            '-s', source.name], cwd=root, capture_output=True, text=True)
            self.assertEqual(cli_duplicate.returncode, 1)
            self.assertEqual(cli_duplicate.stderr, 'dtrace-compile: failed to set -x dtypes: specify one report file\n')
            self.assertFalse((root / 'empty.ctf').exists())
            self.assertFalse((root / 'second.ctf').exists())

            first = root / 'first.d'
            first.write_text('#pragma D option dtypes=finished.ctf\nBEGIN { trace(41); }\n')
            duplicate = subprocess.run([compiler, '-e', '-x', 'errtags', '-s', first.name, '-s', source.name],
                                       cwd=root, capture_output=True, text=True)
            self.assertEqual(duplicate.returncode, 1)
            self.assertIn("[D_PRAGMA_OPTSET] failed to set option 'dtypes' to 'second.ctf': specify one report file",
                          duplicate.stderr)
            completed = root / 'finished.ctf'
            self.assertEqual(completed.read_bytes(), expected_d)
            self.assertFalse((root / 'second.ctf').exists())

            previous = b'preserve the existing report\n'
            (root / 'second.ctf').write_bytes(previous)
            rejected = subprocess.run([compiler, '-e', '-x', 'errtags', '-x', 'ctypes=pending.ctf',
                                       '-s', source.name], cwd=root, capture_output=True, text=True)
            self.assertEqual(rejected.returncode, 1)
            self.assertIn("[D_PRAGMA_OPTSET] failed to set option 'dtypes' to 'second.ctf': File exists",
                          rejected.stderr)
            self.assertEqual((root / 'pending.ctf').read_bytes(), expected_c)
            self.assertEqual((root / 'second.ctf').read_bytes(), previous)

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
            command = [compiler, '-eAb4k', '-sinput.d', '-oanon.conf']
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
            for modes in ('-AG', '-Ah', '-AA'):
                rejected = subprocess.run([compiler, modes, '-sinput.d', '-oambiguous.conf'],
                                          cwd=root, capture_output=True)
                self.assertEqual(rejected.returncode, 2)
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
            subprocess.run([compiler, '-eZhs', str(source), '-o', str(named)], check=True)
            self.assertEqual(named.read_text(), '/*\n * Generated by dtrace(1M).\n */\n\n' + output.read_text())

    def test_vita_header_matches_stock_macros_and_ndtrace_branch(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source, output = root / 'providers.d', root / 'probes.h'
            source.write_text('provider fixture { probe phase__start(int, long); probe phase__finish(uint32_t); };\n')
            command = [compiler, '--vita-header', '-h', '-s', str(source), '-o', str(output)]
            subprocess.run(command, check=True)
            self.assertEqual(output.read_text(), (
                '/*\n * Generated by dtrace(1M).\n */\n\n'
                '#ifndef\t_PROBES_H\n#define\t_PROBES_H\n\n'
                '#ifdef\t__cplusplus\nextern "C" {\n#endif\n\n'
                '#ifndef NDTRACE\n\n'
                '#define\tFIXTURE_PHASE_FINISH(arg0) \\\n\t__dtrace_fixture___phase__finish(arg0)\n'
                '#define\tFIXTURE_PHASE_START(arg0, arg1) \\\n\t__dtrace_fixture___phase__start(arg0, arg1)\n'
                '\n\nextern void __dtrace_fixture___phase__finish(uint32_t);\n'
                'extern void __dtrace_fixture___phase__start(int, long);\n\n'
                '#else\n\n#define\tFIXTURE_PHASE_FINISH(arg0)\n#define\tFIXTURE_PHASE_START(arg0, arg1)\n\n'
                '#endif\n\n\n#ifdef\t__cplusplus\n}\n#endif\n\n#endif\t/* _PROBES_H */\n'
            ))
            refused = subprocess.run([compiler, '--vita-header', str(source), str(root / 'invalid.dof')],
                                     capture_output=True, text=True)
            self.assertEqual(refused.returncode, 2)
            self.assertIn('--vita-header requires -h', refused.stderr)
            self.assertFalse((root / 'invalid.dof').exists())

    def test_vita_header_preserves_real_enabled_named_probes_and_nested_types(self):
        compiler = str(Path(os.environ['PSP2_DTRACE_COMPILER']).resolve())
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source, output = root / 'providers.d', root / 'probes.h'
            source.write_text('provider first { probe phase(); probe phase__enabled(); };\n'
                              'provider second { probe callback(int (*handler)(int), int samples[4]); };\n')
            subprocess.run([compiler, '-h', '--vita-header', str(source), str(output)], check=True)
            header = output.read_text()
            self.assertEqual(header.count('#ifndef NDTRACE\n'), 2)
            self.assertIn('extern void __dtrace_first___phase__enabled(void);', header)
            self.assertIn('#define\tFIRST_PHASE_ENABLED() \\\n\t__dtrace_first___phase__enabled()\n', header)
            self.assertIn('#define\tFIRST_PHASE_ENABLED()\n', header)
            self.assertIn('extern void __dtrace_second___callback(int (*)(), int [4]);', header)
            self.assertNotIn('__dtraceenabled_', header)
            self.assertNotIn('_DTRACE_VERSION', header)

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
            self.assertEqual(invalid_mode.returncode, 1)
            self.assertEqual(invalid_mode.stderr,
                             'dtrace-compile: failed to set -X silly: Invalid value for specified option\n')
            self.assertFalse((root / 'invalid.dof').exists())


if __name__ == '__main__':
    unittest.main()
