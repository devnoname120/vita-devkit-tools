from io import BytesIO, StringIO
from contextlib import contextmanager, nullcontext
from argparse import ArgumentTypeError
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import signal
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'profile'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dtrace_script import (Formatter, StackSymbols, address_text, bind_user_symbols, capture_source, compiled_string_sizes,
                           drop_message, elf_search_paths,
                           event_fields, fault_message, find_process_symbols, flow_annotation, interrupt_capture,
                           list_probes, main, options_dof,
                           override_layout_options, pin_probe_ids, probe_display, probe_report,
                           probe_report_attributes, profile_selectors, saved_option_rows, selector_program,
                           trace, trace_option, user_symbol_binding, verify_program)
from dtrace_hw import HardwareCapture, decode_hardware
from vita_prof import (AGGDESC, BUFDESC, CMD_UPLOAD, DOF_HEADER, DOF_SECTION, Dof, DTRACEOPT_AGGSIZE, DtraceError,
                       DtraceIoctlError, Dtracep, DtraceStatus, IOC_AGGDESC, IOC_AGGSNAP, IOC_BUFSNAP, IOC_CONF, IOC_ENABLE,
                       IOC_GO, IOC_STATUS, IOC_STOP, RECDESC,
                       RecordDescriptor, error_dof, ioctl_cmd, profile_dof)


def data_reply(command, data, result=0, more=0):
    return struct.pack('<B15xIII', command, result, more, len(data)) + data


def pa_block(sequence, *slots):
    tags = [tag << 8 for tag, _ in slots] + [0] * (7 - len(slots))
    body = b''.join(struct.pack('<4I', *values) for _, values in slots)
    return struct.pack('<8H', sequence, *tags) + body.ljust(112, b'\0')


def symbol_velf():
    data = bytearray(0x680)
    sections = b'\0.shstrtab\0.text\0.hot\0.sceModuleInfo.rodata\0.strtab\0.symtab\0'
    struct.pack_into('<16sHHIIIIIHHHHHH', data, 0, b'\x7fELF\x01\x01\x01', 0xfe04, 40, 1,
                     0x20, 52, 0x500, 0, 52, 32, 2, 40, 7, 1)
    struct.pack_into('<8I', data, 52, 1, 0x100, 0x81000000, 0, 0x40, 0x40, 5, 4)
    struct.pack_into('<8I', data, 84, 1, 0x200, 0x81020000, 0, 0x20, 0x20, 5, 4)
    data[0x124:0x130] = b'fixture.elf\0'
    data[0x300:0x300 + len(sections)] = sections
    names = b'\0first\0second\0'
    data[0x380:0x380 + len(names)] = names
    struct.pack_into('<IIIBBH', data, 0x410, 1, 0x81000001, 8, 0x12, 0, 2)
    struct.pack_into('<IIIBBH', data, 0x420, 7, 0x81020001, 8, 0x12, 0, 3)
    for index, (section, kind, flags, address, offset, size, link, entry_size) in enumerate((
        (b'.shstrtab', 3, 0, 0, 0x300, len(sections), 0, 0),
        (b'.text', 1, 6, 0x81000000, 0x100, 0x20, 0, 0),
        (b'.hot', 1, 6, 0x81020000, 0x200, 0x20, 0, 0),
        (b'.sceModuleInfo.rodata', 1, 2, 0x81000020, 0x120, 0x20, 0, 0),
        (b'.strtab', 3, 0, 0, 0x380, len(names), 0, 0),
        (b'.symtab', 2, 0, 0, 0x400, 0x30, 5, 16),
    ), 1):
        struct.pack_into('<10I', data, 0x500 + 40 * index, sections.index(section), kind, flags,
                         address, offset, size, link, 0, 4, entry_size)
    return data


class DtraceRuntimeTests(unittest.TestCase):
    def test_address_actions_use_captured_process_and_symbol_scope(self):
        base = 0x81000250
        symbols = StackSymbols(
            [(base, base + 8, 'kernel', 'entry')],
            [(14, base, base + 8, 'first', 'mark'), (23, base, base + 8, 'next', 'test')],
        )
        kernel = struct.pack('<Q', base + 4)
        first = struct.pack('<QQ', 14, base + 4)
        next_pid = struct.pack('<QQ', 23, base + 4)
        absent = struct.pack('<QQ', 24, base + 4)
        for action, raw, expected in (
            (0x402, kernel, 'kernel`entry'),
            (0x403, kernel, 'kernel'),
            (0x103, first, 'first`mark'),
            (0x104, first, 'first'),
            (0x105, next_pid, 'next`test+0x4'),
            (0x105, absent, '0x81000254'),
        ):
            with self.subTest(action=action, expected=expected):
                self.assertEqual(address_text(action, raw, symbols), f'  {expected:<50}')
        with self.assertRaisesRegex(DtraceError, 'address record extent'):
            address_text(0x105, kernel, symbols)

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_address_actions_keep_vita_record_metadata_in_buffered_reports(self):
        base = 0x81000250
        probe = dict(provider='syscall', module='Module', function='func', name='entry')
        output, callbacks = BytesIO(), []
        fields = [(0x402, struct.pack('<Q', base + 4)),
                  (0x104, struct.pack('<QQ', 14, base + 4))]
        layout = [RecordDescriptor(0x402, 8, 8, 8, 0, 0, 0),
                  RecordDescriptor(0x104, 16, 16, 8, 0, 0, 0)]
        with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter:
            formatter.symbols([(base, base + 8, 'kernel', 'entry')],
                              scoped=[(14, base, base + 8, 'user', 'mark')])
            formatter.start_buffered(output, None, None, handler=callbacks.append)
            formatter.buffered_probe = probe
            rows = event_fields(9, 32, layout, fields, None, formatter, buffered=True)
        self.assertEqual([(row['address'], row.get('pid')) for row in rows], [(base + 4, None), (base + 4, 14)])
        self.assertEqual([row['text'].strip() for row in rows], ['kernel`entry', 'user'])
        self.assertEqual([(row['record']['size'], row['record']['offset']) for row in callbacks], [(8, 8), (16, 16)])
        self.assertTrue(all(row['record']['sample'] == bytes(8) for row in callbacks))
        self.assertEqual([row['probe'] for row in callbacks], [probe, probe])
        self.assertIn(b'dtrd_offset => 16', output.getvalue())

    def test_occam_search_uses_exact_package_only_with_captured_executable_ranges(self):
        from runtime_maps import local_elf_specs

        image = symbol_velf()
        digest = sha256(image).digest()
        fingerprint = int.from_bytes(sha256(digest).digest()[:4], 'big')
        base = 0x81041000
        module = dict(name='fixture.elf', fingerprint=fingerprint,
                      segments=[dict(permissions=5, address=base, size=0x40),
                                dict(permissions=5, address=base + 0x20000, size=0x20)])
        saved = [dict(module=module['name'], address=row['address'], bytes=row['size']) for row in module['segments']]
        manifest = dict(module_identity=[module], executable=saved)
        with TemporaryDirectory() as scratch:
            wrong, right = (Path(scratch) / name for name in ('wrong', 'right'))
            wrong.mkdir()
            right.mkdir()
            corrupt = bytearray(image)
            corrupt[0x103] ^= 1
            (wrong / 'fixture.velf').write_bytes(corrupt)
            exact = right / 'fixture.velf'
            exact.write_bytes(image)
            expected = {f'{exact.resolve()}={base:#x}': digest.hex()}
            self.assertEqual(local_elf_specs(manifest, [wrong, right], base | 1), expected)
            self.assertEqual(local_elf_specs(manifest, [exact], base | 1), expected)
            self.assertEqual(local_elf_specs(manifest, [wrong], base | 1), {})
            self.assertEqual(local_elf_specs(manifest, [right], base | 1, explicit_ranges=[(base, base + 1)]), {})
            self.assertEqual(local_elf_specs(dict(manifest, executable=saved[1:]), [right], base | 1), {})
            saved[1]['address'] += 0x50000
            module['segments'][1]['address'] += 0x50000
            self.assertEqual(local_elf_specs(manifest, [right], base | 1), {})

    def test_local_velf_discovery_requires_fingerprint_and_uses_each_runtime_text_base(self):
        image = symbol_velf()
        digest = sha256(image).digest()
        fingerprint = int.from_bytes(sha256(digest).digest()[:4], 'big')
        module = dict(id=0x40010001, name='fixture.elf', path='host0:/app/fixture.self', fingerprint=fingerprint,
                      segments=[dict(permissions=5, address=0x81041000, size=0x40),
                                dict(permissions=0x200005, address=0x81080000, size=0x20)])
        pid = 0x51
        dt = Mock()
        dt.module_info.return_value = [module]
        dt.process_info.return_value = dict(fingerprint=fingerprint, path=module['path'])
        with TemporaryDirectory() as scratch:
            first, second = Path(scratch) / 'first', Path(scratch) / 'second'
            first.mkdir()
            second.mkdir()
            overwritten = bytearray(image)
            overwritten[0x102] = 0x99
            (first / 'fixture.velf').write_bytes(overwritten)
            correct = second / 'fixture.velf'
            correct.write_bytes(image)
            roots = elf_search_paths([first], {'SCE_PSP2_DTRACE_SELF_DIR': f'{first};{second}'})
            self.assertEqual(roots, (first, second))
            rows, provenance = find_process_symbols(dt, [(pid, None), (pid, 'fixture.self')], roots)
            self.assertEqual(len(rows), 2)
            self.assertEqual(provenance, [dict(pid=pid, module_id=module['id'], module=module['name'],
                                               elf=str(correct.resolve()), sha256=digest.hex(),
                                               fingerprint=fingerprint, text_base=0x81041000)])
            labels = StackSymbols(processes=rows)
            self.assertEqual(labels.label(pid, 0x81041001), 'fixture.velf`first')
            self.assertEqual(labels.label(pid, 0x81080001), 'fixture.velf`second')
            self.assertIsNone(labels.label(pid + 1, 0x81041001))
            dt.module_info.assert_called_once_with(pid)
            dt.process_info.assert_called_once_with(pid)
            with self.assertRaisesRegex(DtraceError, 'No symbol-bearing VitaSDK VELF'):
                find_process_symbols(dt, [(pid, 'fixture.elf')], (first,))
            with self.assertRaisesRegex(DtraceError, 'no unique loaded module'):
                find_process_symbols(dt, [(pid, 'different')], roots)
            module['path'] = 'ux0:/test/fixture.suprx'
            uprx_roots = elf_search_paths([], {'SCE_PSP2_DTRACE_UPRX_DIR': str(second)})
            self.assertEqual(find_process_symbols(dt, [(pid, 'fixture.suprx')], uprx_roots), (rows, provenance))
            manual = [(pid, 0x81041000, 0x81041008, 'explicit.elf', 'first')]
            self.assertEqual(find_process_symbols(dt, [(pid, 'fixture.elf')], roots, explicit=manual), ([], []))
            module['segments'][1]['size'] += 1
            with self.assertRaisesRegex(DtraceError, 'loaded segment sizes'):
                find_process_symbols(dt, [(pid, 'fixture.elf')], roots)

    def test_find_user_elf_arguments_pass_verified_modules_into_capture(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            program = root / 'script.dof'
            program.write_bytes(Dof().image())
            argv = ['dtrace_script.py', '--socket', '/tmp/test.sock', '--dof', str(program),
                    '--find-user-elf', '0x51:fixture', '--elf-path', folder]
            module = dict(pid=0x51, module_id=27, elf='fixture.velf')
            scoped = [(0x51, 0x81001000, 0x81001010, 'fixture.velf', 'main')]
            with patch.object(sys, 'argv', argv), patch('dtrace_script.os.environ', {}), \
                    patch('dtrace_script.Dtracep') as target, \
                    patch('dtrace_script.find_process_symbols', return_value=(scoped, [module])) as resolve, \
                    patch('dtrace_script.trace') as capture:
                main()
            dt = target.return_value
            dt.hello.assert_called_once_with()
            dt.sock.close.assert_called_once_with()
            resolve.assert_called_once_with(dt, [(0x51, 'fixture')], (root,), explicit=[])
            self.assertEqual(capture.call_args.kwargs['symbol_modules'], [module])

    def test_target_pid_binds_compile_macro_after_native_process_lookup(self):
        with TemporaryDirectory() as folder:
            source = Path(folder) / 'input.d'
            source.write_text('BEGIN { trace($target); }\n')
            argv = ['dtrace_script.py', '--socket', '/unused', '--script', str(source),
                    '--compiler', 'dtrace-compile', '--target-pid', '0x2ada1']
            descriptor = dict(pid=175521, path='host0:/input.self')
            output = StringIO()
            with patch.object(sys, 'argv', argv), patch.object(sys, 'stdout', output), \
                    patch('dtrace_script.Dtracep') as target, patch('dtrace_script.trace') as capture, \
                    patch('dtrace_script.subprocess.run') as compiler:
                def compile_program(command, **_):
                    Path(command[-1]).write_bytes(Dof().image())

                target.return_value.process_info.return_value = descriptor
                compiler.side_effect = compile_program
                main()
                self.assertEqual(compiler.call_args.args[0][:-1],
                                 ['dtrace-compile', '-C', '-D', '$target=175521', str(source.resolve())])
                target.return_value.process_info.assert_called_once_with(175521)
                target.return_value.sock.close.assert_called_once_with()
                capture.assert_called_once()
                self.assertEqual(json.loads(output.getvalue()), dict(kind='target_process', **descriptor))
                target.return_value.process_info.return_value = None
                compiler.reset_mock()
                with self.assertRaisesRegex(DtraceError, 'No DTrace process 0x2ada1'):
                    main()
                compiler.assert_not_called()

    def test_source_companion_applies_numeric_options_before_source_pragma(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'options.d'
            source.write_text('#pragma D option aggsize=64k\n#pragma D option cleanrate=40hz\n'
                              '#pragma D option aggrate=25hz\n#pragma D option switchrate=8hz\n'
                              '#pragma D option statusrate=5hz\nBEGIN { trace(41); }\n')
            argv = ['dtrace_script.py', '--socket', '/unused', '--script', str(source),
                    '--compiler', 'dtrace-compile', '--compiler-options',
                    '-b', '4k', '-x', 'dynvarsize=128k', '-x', 'aggsize=128k',
                    '-x', 'aggrate=20hz', '-x', 'switchrate=10hz', '-x', 'statusrate=4hz',
                    '-x', 'cleanrate=20hz']
            effective = {0: 4096, 2: 131072, 3: 65536, 7: 25_000_000,
                         15: 40_000_000, 16: 125_000_000, 17: 200_000_000}

            def compile_program(command, *, check, env):
                self.assertTrue(check)
                self.assertEqual(command[:-2], ['dtrace-compile', '-x', 'bufsize=4096',
                                                '-x', 'dynvarsize=131072', '-x', 'aggsize=131072',
                                                '-x', 'cleanrate=50000000ns', '-x', 'aggrate=50000000ns',
                                                '-x', 'switchrate=100000000ns', '-x', 'statusrate=250000000ns',
                                                str(source.resolve())])
                Path(command[-2]).write_bytes(Dof().image())
                Path(command[-1]).write_bytes(options_dof(effective))

            with patch.object(sys, 'argv', argv), patch('dtrace_script.Dtracep') as target, \
                    patch('dtrace_script.trace') as capture, \
                    patch('dtrace_script.subprocess.run', side_effect=compile_program):
                main()
                self.assertEqual(capture.call_args.args[6], effective)

                explicit = Path(directory) / 'runtime-options.dof'
                imported = {3: 8192, 7: 75_000_000, 15: 75_000_000, 16: 140_000_000, 17: 300_000_000}
                explicit.write_bytes(options_dof(imported))
                with patch.object(sys, 'argv', [*argv, '--options-dof', str(explicit)]):
                    main()
                self.assertEqual(capture.call_args.args[6], {**effective, **imported})

                del effective[3]
                target.reset_mock()
                capture.reset_mock()
                with self.assertRaisesRegex(ValueError, 'Compiler options DOF is missing forwarded settings: aggsize'):
                    main()
                target.assert_not_called()
                capture.assert_not_called()

    def test_bare_source_options_reach_the_compiler_only(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'program.d'
            source.write_text('BEGIN { trace(41); }\n')
            for name in ('errtags', 'defaultargs', 'argref'):
                self.assertEqual(trace_option(name), (name, True))
                for value in ('1', ''):
                    option = f'{name}={value}'
                    with self.subTest(option=option), self.assertRaisesRegex(ArgumentTypeError, f'{name} takes no value'):
                        trace_option(option)
                argv = ['dtrace_script.py', '--socket', '/unused', '--script', str(source),
                        '--compiler', 'dtrace-compile', '-x', name]

                def compile_program(command, *, check, env):
                    self.assertTrue(check)
                    self.assertEqual(command[:-1], ['dtrace-compile', '-x', name, str(source.resolve())])
                    Path(command[-1]).write_bytes(Dof().image())

                with self.subTest(flag=name), patch.object(sys, 'argv', argv), patch('dtrace_script.Dtracep'), \
                        patch('dtrace_script.subprocess.run', side_effect=compile_program), \
                        patch('dtrace_script.trace') as capture:
                    main()
                self.assertEqual(capture.call_args.args[6], {})

    def test_source_macros_keep_argument_boundaries_and_follow_the_outputs(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'program.d'
            source.write_text('BEGIN { trace($1); trace($$2); }\n')
            extras = ['41', 'vita phase', '-q']
            argv = ['dtrace_script.py', '--socket', '/unused', '--script', str(source),
                    '--compiler', 'dtrace-compile', '--compiler-options', '-x', 'argref', '--', *extras]

            def compile_program(command, *, check, env):
                self.assertTrue(check)
                boundary = command.index('--')
                self.assertEqual(command[:boundary - 2], ['dtrace-compile', '-x', 'argref', str(source.resolve())])
                self.assertEqual(command[boundary + 1:], extras)
                Path(command[boundary - 2]).write_bytes(Dof().image())
                Path(command[boundary - 1]).write_bytes(options_dof({}))

            with patch.object(sys, 'argv', argv), patch('dtrace_script.Dtracep'), \
                    patch('dtrace_script.subprocess.run', side_effect=compile_program), \
                    patch('dtrace_script.trace') as capture:
                main()
            self.assertEqual(capture.call_args.args[6], {})

            with patch.object(sys, 'argv', ['dtrace_script.py', '--socket', '/unused', '--dof',
                                            'unused.dof', '--', '41']), patch('dtrace_script.Dtracep') as target, \
                    patch.object(sys, 'stderr', StringIO()) as error, self.assertRaises(SystemExit):
                main()
            target.assert_not_called()
            self.assertIn('D macro arguments require --compiler and D source', error.getvalue())

    def test_valued_source_options_reach_the_compiler_only(self):
        with self.assertRaisesRegex(ArgumentTypeError, 'amin requires an attribute value'):
            trace_option('amin')
        with self.assertRaisesRegex(ArgumentTypeError, 'version requires a language version'):
            trace_option('version')
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'program.d'
            source.write_text('BEGIN { trace(41); }\n')
            for option in ('amin=Private/Private/Unknown', 'amin=', 'version=1.1', 'version='):
                argv = ['dtrace_script.py', '--socket', '/unused', '--script', str(source),
                        '--compiler', 'dtrace-compile', '--compiler-options', '-x', option]

                def compile_program(command, *, check, env):
                    self.assertTrue(check)
                    self.assertEqual(command[:-2], ['dtrace-compile', '-x', option, str(source.resolve())])
                    Path(command[-2]).write_bytes(Dof().image())
                    Path(command[-1]).write_bytes(options_dof({}))

                with self.subTest(option=option), patch.object(sys, 'argv', argv), patch('dtrace_script.Dtracep'), \
                        patch('dtrace_script.subprocess.run', side_effect=compile_program), \
                        patch('dtrace_script.trace') as capture:
                    main()
                self.assertEqual(capture.call_args.args[6], {})

    def test_source_compiler_options_keep_input_order_repetition_and_argument_boundaries(self):
        with self.assertRaisesRegex(ArgumentTypeError, 'libdir requires a library directory'):
            trace_option('libdir')
        with self.assertRaisesRegex(ArgumentTypeError, 'syslibdir requires a system library directory'):
            trace_option('syslibdir')
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'program.d'
            source.write_text('BEGIN { trace(41); }\n')
            flags = ['-x', 'libdir=first library', '-x', 'version=1.1', '-x', 'errtags',
                     '-x', 'syslibdir=system library', '-x', 'libdir=second library', '-x', 'version=1.0']
            argv = ['dtrace_script.py', '--socket', '/unused', '--script', str(source),
                    '--compiler', 'dtrace-compile', '--compiler-options', *flags]

            def compile_program(command, *, check, env):
                self.assertTrue(check)
                self.assertEqual(command[:-2], ['dtrace-compile', *flags, str(source.resolve())])
                Path(command[-2]).write_bytes(Dof().image())
                Path(command[-1]).write_bytes(options_dof({}))

            with patch.object(sys, 'argv', argv), patch('dtrace_script.Dtracep'), \
                    patch('dtrace_script.subprocess.run', side_effect=compile_program), \
                    patch('dtrace_script.trace') as capture:
                main()
            self.assertEqual(capture.call_args.args[6], {})

    def test_source_companion_applies_speculation_and_resize_before_source_pragma(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'buffers.d'
            source.write_text('#pragma D option specsize=4k\n#pragma D option nspec=1\n'
                              '#pragma D option bufresize=auto\nBEGIN { trace(41); }\n')
            explicit = Path(directory) / 'imported.dof'
            explicit.write_bytes(options_dof({4: 2048, 9: 1}))
            argv = ['dtrace_script.py', '--socket', '/unused', '--script', str(source),
                    '--compiler', 'dtrace-compile', '--compiler-options',
                    '-x', 'specsize=8k', '-x', 'nspec=2', '-x', 'bufresize=manual']
            effective = {4: 4096, 5: 1, 9: 0}

            def compile_program(command, *, check, env):
                self.assertTrue(check)
                self.assertEqual(command[:-2], ['dtrace-compile', '-x', 'specsize=8192', '-x', 'nspec=2',
                                                '-x', 'bufresize=manual', str(source.resolve())])
                Path(command[-2]).write_bytes(Dof().image())
                Path(command[-1]).write_bytes(options_dof(effective))

            with patch('dtrace_script.Dtracep') as target, \
                    patch('dtrace_script.subprocess.run', side_effect=compile_program):
                with patch('dtrace_script.trace') as capture:
                    with patch.object(sys, 'argv', argv):
                        main()
                    self.assertEqual(capture.call_args.args[6], effective)
                    with patch.object(sys, 'argv', [*argv, '--options-dof', str(explicit)]):
                        main()
                    self.assertEqual(capture.call_args.args[6], {4: 2048, 5: 1, 9: 1})

                # The individually valid fields reserve 32 bytes above the total limit.
                effective.update({4: 16385, 5: 32})
                with patch.object(sys, 'argv', argv), self.assertRaisesRegex(
                        ValueError, 'speculation exceeds 32 streams or 512 KiB per CPU'):
                    main()
                target.return_value.hello.assert_not_called()

    def test_source_companion_applies_and_resets_presentation_settings(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'presentation.d'
            source.write_text('#pragma D option stackindent=9\n#pragma D option aggsortkey=7\n'
                              '#pragma D option aggsortrev=2\n#pragma D option aggsortpos=0\n'
                              '#pragma D option aggsortkeypos=0\nBEGIN { @sum[1] = sum(4); }\n')
            precompiled = Path(directory) / 'program.dof'
            precompiled.write_bytes(Dof().image())
            explicit = Path(directory) / 'runtime-options.dof'
            explicit.write_bytes(options_dof({19: 5, 25: 2}))
            numeric = ['-x', 'stackindent=3', '-x', 'aggsortkey=0', '-x', 'aggsortrev=0',
                       '-x', 'aggsortpos=1', '-x', 'aggsortkeypos=1']
            common = ['dtrace_script.py', '--socket', '/unused']
            source_args = [*common, '--script', str(source), '--compiler', 'dtrace-compile',
                           '--compiler-options']
            expected_cli = numeric
            effective = {19: 9, 23: 7, 24: 2, 25: 0, 26: 0}

            def compile_program(command, *, check, env):
                self.assertTrue(check)
                self.assertEqual(command[:-2], ['dtrace-compile', *expected_cli, str(source.resolve())])
                Path(command[-2]).write_bytes(precompiled.read_bytes())
                Path(command[-1]).write_bytes(options_dof(effective))

            with patch('dtrace_script.Dtracep'), patch('dtrace_script.trace') as capture, \
                    patch('dtrace_script.subprocess.run', side_effect=compile_program) as compiler:
                with patch.object(sys, 'argv', [*source_args, *numeric]):
                    main()
                self.assertEqual(capture.call_args.args[6], effective)

                resets = dict.fromkeys(effective, -2)
                effective.clear()
                source.write_text(''.join(f'#pragma D option {name}=unset\n' for name in
                                          ('stackindent', 'aggsortkey', 'aggsortrev', 'aggsortpos', 'aggsortkeypos'))
                                  + 'BEGIN { @sum[1] = sum(4); }\n')
                with patch.object(sys, 'argv', [*source_args, *numeric, '--options-dof', str(explicit)]):
                    main()
                self.assertEqual(capture.call_args.args[6], {**resets, 19: 5, 25: 2})

                expected_cli = ['-x', 'stackindent=', '-x', 'aggsortrev=']
                with patch.object(sys, 'argv', [*source_args, '-x', 'stackindent=off', '-x', 'aggsortrev=unset']):
                    main()
                self.assertEqual(capture.call_args.args[6], {19: -2, 24: -2})

                compiler.reset_mock()
                with patch.object(sys, 'argv', [*common, '--dof', str(precompiled), '--options-dof', str(explicit),
                                               *numeric]):
                    main()
                compiler.assert_not_called()
                self.assertEqual(capture.call_args.args[6], {19: 3, 23: 0, 24: 0, 25: 1, 26: 1})

    def test_source_companion_preserves_display_flag_presence_and_resets(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'display.d'
            source.write_text('#pragma D option quiet=7\n#pragma D option flowindent=unset\n'
                              '#pragma D option rawbytes=off\nBEGIN { trace(41); }\n')
            program = Path(directory) / 'program.dof'
            program.write_bytes(Dof().image())
            imported = Path(directory) / 'runtime-options.dof'
            imported.write_bytes(options_dof({11: 0, 12: 0, 20: 0}))
            settings = {12: 7}
            names = ('flowindent', 'quiet', 'rawbytes')
            common = ['dtrace_script.py', '--socket', '/unused']
            source_args = [*common, '--script', str(source), '--compiler', 'dtrace-compile', '--compiler-options']
            expected = ['-x', 'flowindent=0', '-x', 'quiet=0', '-x', 'rawbytes=0']

            def compile_program(command, *, check, env):
                self.assertTrue(check)
                self.assertEqual(command[:-2], ['dtrace-compile', *expected, str(source.resolve())])
                Path(command[-2]).write_bytes(program.read_bytes())
                Path(command[-1]).write_bytes(options_dof(settings))

            with patch('dtrace_script.Dtracep'), patch('dtrace_script.trace') as capture, \
                    patch('dtrace_script.subprocess.run', side_effect=compile_program) as compiler:
                with patch.object(sys, 'argv', [*source_args, '-F', '-q', '-x', 'rawbytes']):
                    main()
                self.assertEqual(capture.call_args.args[6], {11: 0, 12: 1, 20: 0})
                self.assertEqual(capture.call_args.kwargs['display_overrides'], {11: -2, 12: 7, 20: -2})

                expected = ['-x', 'flowindent=0', '-x', 'quiet=3', '-x', 'rawbytes=0']
                with patch.object(sys, 'argv', [*source_args, '-F', '-x', 'quiet=3', '-x', 'rawbytes']):
                    main()
                self.assertEqual(capture.call_args.kwargs['display_overrides'], {11: -2, 12: 7, 20: -2})

                source.write_text('#pragma D option flowindent=0\n#pragma D option quiet=4\n'
                                  '#pragma D option rawbytes=7\nBEGIN { trace(41); }\n')
                expected = [arg for name in names for arg in ('-x', f'{name}=')]
                settings.update({11: 0, 12: 4, 20: 7})
                disabled = [arg for name in names for arg in ('-x', f'{name}=off')]
                with patch.object(sys, 'argv', [*source_args, *disabled]):
                    main()
                self.assertEqual(capture.call_args.args[6], {11: 1, 12: 1, 20: 1})
                self.assertEqual(capture.call_args.kwargs['display_overrides'], {11: 0, 12: 4, 20: 7})
                with patch.object(sys, 'argv', [*source_args, *disabled, '--options-dof', str(imported)]):
                    main()
                self.assertEqual(capture.call_args.kwargs['display_overrides'], {11: 0, 12: 0, 20: 0})

                compiler.reset_mock()
                with patch.object(sys, 'argv', [*common, '--dof', str(program), '--options-dof', str(imported),
                                               *disabled]):
                    main()
                compiler.assert_not_called()
                self.assertEqual(capture.call_args.args[6], {11: 0, 12: 0, 20: 0})
                self.assertEqual(capture.call_args.kwargs['display_overrides'], {11: -2, 12: -2, 20: -2})
                with patch.object(sys, 'argv', [*common, '--dof', str(program), '-x', 'quiet=7']):
                    main()
                self.assertEqual(capture.call_args.kwargs['display_overrides'], {12: 7})

    def test_source_companion_applies_and_clears_cpu_and_stack_defaults(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'native-options.d'
            source.write_text('#pragma D option cpu=1\n#pragma D option ustackframes=5\nBEGIN { trace(41); }\n')
            program = Path(directory) / 'program.dof'
            program.write_bytes(Dof().image())
            imported = Path(directory) / 'options.dof'
            imported.write_bytes(options_dof({8: 2, 14: 7}))
            common = ['dtrace_script.py', '--socket', '/unused']
            source_args = [*common, '--script', str(source), '--compiler', 'dtrace-compile', '--compiler-options']
            requested = ['-x', 'cpu=3', '-x', 'ustackframes=3']
            expected = requested
            effective = {8: 1, 14: 5}

            def compile_program(command, *, check, env):
                self.assertTrue(check)
                self.assertEqual(command[:-2], ['dtrace-compile', *expected, str(source.resolve())])
                Path(command[-2]).write_bytes(program.read_bytes())
                Path(command[-1]).write_bytes(options_dof(effective))

            with patch('dtrace_script.Dtracep'), patch('dtrace_script.trace') as capture, \
                    patch('dtrace_script.subprocess.run', side_effect=compile_program) as compiler:
                with patch.object(sys, 'argv', [*source_args, *requested]):
                    main()
                self.assertEqual(capture.call_args.args[6], effective)

                source.write_text('#pragma D option cpu=unset\n#pragma D option ustackframes=5\n'
                                  'BEGIN { trace(41); }\n')
                del effective[8]
                with patch.object(sys, 'argv', [*source_args, *requested]):
                    main()
                self.assertEqual(capture.call_args.args[6], {14: 5})

                expected = ['-x', 'cpu=', '-x', 'ustackframes=']
                effective.clear()
                source.write_text('BEGIN { trace(41); }\n')
                with patch.object(sys, 'argv', [*source_args, '-x', 'cpu=unset', '-x', 'ustackframes=']):
                    main()
                self.assertEqual(capture.call_args.args[6], {})
                with patch.object(sys, 'argv', [*source_args, '--options-dof', str(imported), *expected]):
                    main()
                self.assertEqual(capture.call_args.args[6], {8: 2, 14: 7})

                compiler.reset_mock()
                with patch.object(sys, 'argv', [*common, '--dof', str(program), '--options-dof', str(imported),
                                                *requested]):
                    main()
                compiler.assert_not_called()
                self.assertEqual(capture.call_args.args[6], {8: 3, 14: 3})

            for invalid in ('cpu=4', 'ustackframes=0x100000000'):
                with self.assertRaises(ArgumentTypeError):
                    trace_option(invalid)

    def test_source_companion_sets_compiled_string_width_before_runtime_overrides(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'strings.d'
            source.write_text('#pragma D option strsize=64\nBEGIN { trace("hello"); }\n')
            explicit = Path(directory) / 'options.dof'
            explicit.write_bytes(options_dof({6: 96}))
            dof = Dof()
            dof.add(6, 4, 0, struct.pack('<BBBBI', 1, 0, 1, 0, 64))
            program = dof.image()
            argv = ['dtrace_script.py', '--socket', '/unused', '--script', str(source),
                    '--compiler', 'dtrace-compile', '--compiler-options', '-x', 'strsize=128']

            def compile_program(command, *, check, env):
                self.assertTrue(check)
                self.assertEqual(command[:-2], ['dtrace-compile', '-x', 'strsize=128', str(source.resolve())])
                Path(command[-2]).write_bytes(program)
                Path(command[-1]).write_bytes(options_dof({6: 64}))

            with patch('dtrace_script.Dtracep'), patch('dtrace_script.trace') as capture, \
                    patch('dtrace_script.subprocess.run', side_effect=compile_program):
                for imported, expected in (([], 64), (['--options-dof', str(explicit)], 96)):
                    with self.subTest(runtime_size=expected), patch.object(sys, 'argv', [*argv, *imported]):
                        main()
                    self.assertEqual(capture.call_args.args[1], program)
                    self.assertEqual(compiled_string_sizes(capture.call_args.args[1]), [64])
                    self.assertEqual(capture.call_args.args[6], {6: expected})

    def test_source_companion_applies_ordinary_buffer_policy_before_source_pragma(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'options.d'
            explicit = Path(directory) / 'runtime-options.dof'
            argv = ['dtrace_script.py', '--socket', '/unused', '--script', str(source),
                    '--compiler', 'dtrace-compile', '--compiler-options']

            def compile_program(command, *, check, env):
                self.assertTrue(check)
                self.assertEqual(command[:-2],
                                 ['dtrace-compile', '-x', f'bufpolicy={requested}', str(source.resolve())])
                Path(command[-2]).write_bytes(Dof().image())
                Path(command[-1]).write_bytes(options_dof(companion))

            cases = (
                ('ring', 'fill', {1: 1}, None, {1: 1}),
                ('fill', 'switch', {1: 2}, None, {1: 2}),
                ('switch', 'ring', {1: 0}, None, {1: 0}),
                ('ring', 'fill', {1: 1}, {1: 2}, {1: 2}),
                ('ring', 'fill', {1: 1}, {0: 4096}, {0: 4096, 1: 1}),
                ('ring', 'fill_hw', {1: 3}, None, {1: 0}),
                ('ring', 'switch', {1: 2}, {1: 3}, {1: 0}),
            )
            with patch('dtrace_script.Dtracep') as target, patch('dtrace_script.trace') as capture, \
                    patch('dtrace_script.subprocess.run', side_effect=compile_program):
                for requested, pragma, companion, imported, expected in cases:
                    with self.subTest(requested=requested, pragma=pragma, imported=imported):
                        source.write_text(f'#pragma D option bufpolicy={pragma}\nBEGIN {{ trace(41); }}\n')
                        arguments = [*argv, '-x', f'bufpolicy={requested}']
                        if imported is not None:
                            explicit.write_bytes(options_dof(imported))
                            arguments.extend(('--options-dof', str(explicit)))
                        with patch.object(sys, 'argv', arguments):
                            main()
                        self.assertEqual(capture.call_args.args[6], expected)
                        self.assertIsNone(capture.call_args.kwargs['hardware_context'])

                companion = {}
                target.reset_mock()
                capture.reset_mock()
                explicit.write_bytes(options_dof({1: 2}))
                for extra in ([], ['--options-dof', str(explicit)]):
                    with patch.object(sys, 'argv', [*argv, '-x', f'bufpolicy={requested}', *extra]), \
                            self.assertRaisesRegex(
                                ValueError, 'Compiler options DOF is missing forwarded settings: bufpolicy'):
                        main()
                target.assert_not_called()
                capture.assert_not_called()

    def test_precompiled_capture_options_remain_runtime_overrides(self):
        with TemporaryDirectory() as directory:
            program, companion = (Path(directory) / name for name in ('program.dof', 'options.dof'))
            dof = Dof()
            dof.add(6, 4, 0, struct.pack('<BBBBI', 1, 0, 1, 0, 64))
            program.write_bytes(dof.image())
            companion.write_bytes(
                options_dof({0: 4096, 1: 1, 2: 131072, 3: 65536, 4: 4096, 5: 1, 6: 64, 7: 25_000_000, 9: 0,
                             15: 40_000_000, 16: 125_000_000, 17: 200_000_000}))
            argv = ['dtrace_script.py', '--socket', '/unused', '--dof', str(program),
                    '--options-dof', str(companion), '-x', 'aggsize=128k', '-x', 'bufpolicy=ring',
                    '-x', 'specsize=8k', '-x', 'nspec=2', '-x', 'strsize=128', '-x', 'bufresize=manual',
                    '-x', 'cleanrate=20hz', '-x', 'aggrate=20hz', '-x', 'switchrate=10hz', '-x', 'statusrate=4hz']
            with patch.object(sys, 'argv', argv), patch('dtrace_script.Dtracep'), \
                    patch('dtrace_script.trace') as capture, patch('dtrace_script.subprocess.run') as compiler:
                main()
                compiler.assert_not_called()
                self.assertEqual(compiled_string_sizes(capture.call_args.args[1]), [64])
                self.assertEqual(capture.call_args.args[6],
                                 {0: 4096, 1: 0, 2: 131072, 3: 131072, 4: 8192, 5: 2, 6: 128,
                                  7: 50_000_000, 9: 1, 15: 50_000_000, 16: 100_000_000, 17: 250_000_000})

    def test_user_symbol_binding_patches_only_the_declared_integer_slot(self):
        dof = Dof()
        labels = dof.add(8, 1, 0, b'\0entry_point\0already_bound\0')
        ints = dof.add(19, 8, 8, struct.pack('<2Q', 0x80123000, 0))
        rels = dof.add(10, 8, 24, struct.pack('<IIQQIIQQ', 1, 1, 8, 0, 13, 1, 0, 0))
        dof.add(12, 4, 0, struct.pack('<III', labels, rels, ints))
        source = dof.image()
        self.assertEqual(user_symbol_binding('entry_point=0x81011001'), ('entry_point', 0x81011001))
        header = DOF_HEADER.unpack_from(source)
        _, _, _, _, offset, _ = DOF_SECTION.unpack_from(source, header[5] + ints * header[3])
        expected = bytearray(source)
        struct.pack_into('<Q', expected, offset + 8, 0x81011001)
        before = verify_program(source)
        bound = bind_user_symbols(source, {'entry_point': 0x81011001})
        self.assertEqual(bound, bytes(expected))
        self.assertEqual(before, verify_program(bound))
        with self.assertRaisesRegex(ValueError, 'No DTrace user SETX relocation for missing'):
            bind_user_symbols(source, {'missing': 0x81011001})
        with self.assertRaises(ArgumentTypeError):
            user_symbol_binding('entry_point=0x100000000')
        target = Dtracep.__new__(Dtracep)
        target.request = Mock(return_value=bytes(24))
        self.assertEqual(target.enable(bound), 0)
        self.assertEqual(target.request.call_args_list, [
            call(CMD_UPLOAD, struct.pack('<II', len(bound), len(bound)) + bound),
            call(ioctl_cmd(IOC_ENABLE), bytes(4 + DOF_HEADER.size)),
        ])

    def test_anonymous_request_reports_the_firmware_limit_before_opening_transport(self):
        for flags in (['-a'], ['-x', 'grabanon'], ['-x', 'grabanon=0', '--socket', '/unused']):
            with self.subTest(flags=flags), patch.object(sys, 'argv', ['dtrace_script.py', *flags]), \
                    patch('dtrace_script.Dtracep') as transport:
                with self.assertRaisesRegex(DtraceError, 'No anonymous tracing state on Vita 3\\.65'):
                    main()
                transport.assert_not_called()
        self.assertEqual(trace_option('grabanon=off'), ('grabanon', False))
        with self.assertRaisesRegex(ArgumentTypeError, 'Invalid DTrace option'):
            trace_option('grabanon=maybe')
        with self.assertRaisesRegex(ValueError, 'No anonymous tracing state'):
            verify_program(options_dof({10: 0}), options_only=True)

    def test_probe_report_uses_literal_components_and_translated_argument_types(self):
        attrs = dict(provider=dict(name='Stable', data='Standard', dependency='Common'),
                     module=dict(name='Internal', data='Internal', dependency='Unknown'),
                     function=dict(name='Private', data='Evolving', dependency='Platform'),
                     name=dict(name='Evolving', data='Unstable', dependency='ISA'),
                     args=dict(name='External', data='Stable', dependency='Common'))
        probe = dict(id=41, provider='fixture', module='', function='run', name='begin',
                     provider_info=dict(attributes=attrs),
                     arguments=[dict(index=0, mapping=2, native_type='int', translated_type='long'),
                                dict(index=1, mapping=0, native_type='uint32_t', translated_type='')])
        description, arguments = probe_report_attributes(probe)
        self.assertEqual(description, dict(name='Private', data='Unstable', dependency='Platform'))
        self.assertEqual(arguments, attrs['args'])
        types = Mock(side_effect=lambda declaration: declaration)
        report = probe_report(probe, types)
        self.assertEqual(types.call_args_list, [call('long'), call('uint32_t')])
        self.assertIn('\tProbe Description Attributes\n\t\tIdentifier Names: Private\n', report)
        self.assertIn('\tArgument Attributes\n\t\tIdentifier Names: External\n', report)
        self.assertTrue(report.endswith('\tArgument Types\n\t\targs[0]: long\n\t\targs[1]: uint32_t\n\n'))
        probe['provider'] = 'fixture*'
        fallback, _ = probe_report_attributes(probe)
        self.assertEqual(fallback, dict(name='Unstable', data='Unstable', dependency='Common'))

    def test_stock_l_prints_probe_rows_without_metadata_queries(self):
        probes = [dict(id=3767, provider='syscall', module='SceThreadmgr',
                       function='sceKernelDelayThread', name='entry'),
                  dict(id=4073, provider='fixture339397', module='', function='trace_thumb', name='phase-finish')]

        def capture(*options):
            client = Mock()
            client.handle = 1
            client.probes.return_value = iter(probes)
            output = StringIO()
            argv = ['dtrace_script.py', '--socket', '/tmp/test.sock', *options]
            with patch.object(sys, 'argv', argv), patch.object(sys, 'stdout', output), \
                    patch('dtrace_script.Dtracep', return_value=client):
                main()
            return output.getvalue(), client.mock_calls

        report, requests = capture('-l')
        plain_json, json_requests = capture('--list')
        self.assertEqual(requests, json_requests)
        self.assertEqual(requests, [call.hello(), call.open(), call.probes(':::'), call.close(), call.sock.close()])
        self.assertEqual([json.loads(row) for row in plain_json.splitlines()], probes)
        self.assertEqual(report, '%5s %10s %17s %33s %s\n' % ('ID', 'PROVIDER', 'MODULE', 'FUNCTION', 'NAME') +
                         '%5d %10s %17s %33s %s\n' % (3767, 'syscall', 'SceThreadmgr', 'sceKernelDelayThread', 'entry') +
                         '%5d %10s %17s %33s %s\n' % (4073, 'fixture339397', '', 'trace_thumb', 'phase-finish'))

    def test_stock_lv_combination_prints_named_arguments_and_native_heading(self):
        client = Mock()
        client.handle = 7
        client.probes.return_value = iter([dict(id=41, provider='dtrace', module='', function='', name='BEGIN')])
        client.provider.return_value = dict(attributes={name: dict(name='Private', data='Private', dependency='Unknown')
                                                        for name in ('provider', 'module', 'function', 'name', 'args')})
        client.probe_arguments.return_value = iter([])
        output = StringIO()
        with patch.object(sys, 'argv', ['dtrace_script.py', '--socket', '/tmp/test.sock', '-lv']), \
                patch.object(sys, 'stdout', output), patch('dtrace_script.Dtracep', return_value=client):
            main()
        client.probes.assert_called_once_with(':::')
        self.assertTrue(output.getvalue().startswith(f'{"ID":>5} {"PROVIDER":>10} {"MODULE":>17} {"FUNCTION":>33} NAME\n'))
        self.assertIn('\tArgument Types\n\t\tNone\n', output.getvalue())
        client.close.assert_called_once_with()
        client.sock.close.assert_called_once_with()

    def test_list_preserves_rows_when_native_probe_metadata_is_unavailable(self):
        probes = [dict(id=40, provider='gone', module='', function='', name='old'),
                  dict(id=41, provider='live', module='', function='', name='raced'),
                  dict(id=42, provider='live', module='', function='', name='noargs')]
        info = dict(attributes={name: dict(name='Private', data='Private', dependency='Unknown')
                                for name in ('provider', 'module', 'function', 'name', 'args')})
        for verbose in (False, True):
            with self.subTest(verbose=verbose):
                client = Mock()
                client.all_probes.return_value = iter(dict(probe) for probe in probes)
                client.provider.side_effect = [DtraceIoctlError('PROVIDER gone', 0x80010003), info]
                client.probe_arguments.side_effect = [DtraceIoctlError('PROBE_ARG 41[0]', 0x80010016), iter(())]
                output = StringIO()
                list_probes(client, ':::', output, bulk=True, probe_info=not verbose, verbose_report=verbose)
                client.all_probes.assert_called_once_with(':::')
                self.assertEqual(client.provider.call_args_list, [call('gone'), call('live')])
                self.assertEqual(client.probe_arguments.call_args_list, [call(41), call(42)])
                client.sock.close.assert_called_once_with()
                if verbose:
                    lines = output.getvalue().splitlines()
                    self.assertEqual([line.split() for line in lines[1:4]],
                                     [['40', 'gone', 'old'], ['41', 'live', 'raced'], ['42', 'live', 'noargs']])
                    self.assertEqual(lines.count('\tArgument Types'), 1)
                    self.assertIn('\t\tNone', lines)
                else:
                    self.assertEqual([json.loads(row) for row in output.getvalue().splitlines()], [
                        dict(probes[0], provider_info_error=0x80010003),
                        dict(probes[1], provider_info=info, arguments_error=0x80010016),
                        dict(probes[2], provider_info=info, arguments=[]),
                    ])

    def test_list_surfaces_malformed_probe_metadata(self):
        client = Mock()
        client.probes.return_value = iter([dict(id=41, provider='p', module='', function='', name='n')])
        client.probe_arguments.side_effect = DtraceError('Invalid DTRACEP probe-argument descriptor')
        with self.assertRaisesRegex(DtraceError, 'Invalid DTRACEP probe-argument descriptor'):
            list_probes(client, ':::', StringIO(), probe_info=True)
        client.sock.close.assert_called_once_with()

    def test_stackindent_parses_zero_and_stock_unset(self):
        self.assertEqual(trace_option('stackindent'), (19, 0))
        self.assertEqual(trace_option('stackindent=0'), (19, 0))
        self.assertEqual(trace_option('stackindent=unset'), (19, -2))
        self.assertEqual(trace_option('stackindent='), (19, -2))

    def test_mixed_probe_specs_keep_order_and_predicates(self):
        source, requested = selector_program([
            ('P', 'sched'),
            ('m', 'syscall:SceThreadmgr'),
            ('f', 'SceThreadmgr:sceKernelDelayThread /arg0 / 2 > 1/'),
            ('n', 'dtrace:::BEGIN, syscall::svc[1,2]:entry { trace("}"); } /* comment */'),
        ])
        self.assertEqual(source, 'sched::: \n{}\nsyscall:SceThreadmgr:: \n{}\n'
                                 ':SceThreadmgr:sceKernelDelayThread: /arg0 / 2 > 1/\n{}\n'
                                 'dtrace:::BEGIN, syscall::svc[1,2]:entry { trace("}"); } /* comment */\n')
        self.assertEqual(requested, [None] * 5)
        with self.assertRaisesRegex(ValueError, 'Too many selector components'):
            selector_program([('P', 'syscall:SceThreadmgr')])

    def test_numeric_selectors_use_one_native_lookup_per_id_and_keep_exact_id_in_dof(self):
        socket = Path('/tmp/fixture.sock')
        fields = ('dtrace', '', '', 'BEGIN')
        with patch('dtrace_script.Dtracep') as client:
            dt = client.return_value
            dt.probe.return_value = dict(id=1, provider='dtrace', module='', function='', name='BEGIN')
            source, requested = capture_source(socket, [('i', '1 {trace(41);}'), ('n', 'BEGIN'), ('i', '0x1')])
        self.assertIn('dtrace:::BEGIN {trace(41);}', source)
        self.assertEqual(requested, [(fields, 1), None, (fields, 1)])
        dt.probe.assert_called_once_with(1)
        dt.close.assert_called_once_with()
        dt.sock.close.assert_called_once_with()

        dof = Dof()
        strings = dof.add(8, 1, 0, b'\0dtrace\0BEGIN\0')
        for _ in requested:
            probe = dof.add(4, 4, 0, struct.pack('<6I', strings, 1, 0, 0, 8, 0))
            dof.add(3, 8, 0, struct.pack('<IIIIQ', probe, 0xffffffff, 0xffffffff, 0, 0))
        program = dof.image()
        patched = pin_probe_ids(program, requested)
        _, _, _, stride, count, start, *_ = DOF_HEADER.unpack_from(patched)
        sections = [DOF_SECTION.unpack_from(patched, start + i * stride) for i in range(count)]
        ids = [struct.unpack_from('<I', patched, s[4] + 20)[0] for s in sections if s[0] == 4]
        self.assertEqual(ids, [1, 0, 1])
        self.assertIs(pin_probe_ids(program, [None] * 3), program)
        with self.assertRaisesRegex(DtraceError, 'changed the selector'):
            pin_probe_ids(program, [(('dtrace', '', '', 'END'), 2), None, (fields, 1)])

    def test_test_notification_reports_token_and_value_independently_of_reply(self):
        dt = Dtracep.__new__(Dtracep)
        dt.handle, dt.verbose = 7, False
        dt.send = Mock()
        dt.on_notification = Mock()
        raw = struct.pack('<B3xi8xiI', 0x80, -1, 123, 14) + b'ZOMG! Ponies!!\0'
        padded = raw + bytes((-len(raw)) % 8)
        response = struct.pack('<B15xI', 0x21, 0)
        dt.receive = Mock(side_effect=(padded, response))
        self.assertEqual(dt.request(0x20), response)
        expected = dict(token=-1, value=123, message='ZOMG! Ponies!!')
        dt.on_notification.assert_called_once_with(expected)
        self.assertEqual(Dtracep.notification(raw), expected)
        dt.send.assert_called_once_with(0x20, 7, b'')
        for invalid in (raw[:-1] + b'!', padded[:-1] + b'!', padded + bytes(8),
                        raw[:25] + b'\0' + raw[26:]):
            with self.assertRaisesRegex(DtraceError, 'string extent'):
                Dtracep.notification(invalid)

    def test_dynamic_profile_queries_precede_remote_enable(self):
        program = profile_dof(2931, None, 128 * 1024)
        self.assertEqual(profile_selectors(program), ['profile:::profile-2931'])
        dt = Mock()
        dt.handle = 1
        dt.check.side_effect = lambda _, result: result
        dt.enable.side_effect = (1, 0)
        dt.probes.return_value = iter([dict(id=4130, name='profile-2931')])
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.snapshot.return_value = (0, b'', 0, 0)
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            trace(dt, program, 1, StringIO())
        self.assertLess(dt.mock_calls.index(call.probes('profile:::profile-2931')),
                        dt.mock_calls.index(call.enable(program)))

    def test_ordered_dof_cli_enables_all_images_with_one_handle_and_option_table(self):
        programs = tuple(override_layout_options(profile_dof(hz, None, size), {2: size})
                         for hz, size in ((2931, 4096), (1732, 8192), (2931, 16384)))
        dt = Mock(handle=1)
        dt.check.side_effect = lambda _, result: result
        dt.enable.side_effect = (0, 2, 3, 1, 0)
        dt.probes.side_effect = lambda name: iter([dict(id=4130, name=name)])
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.snapshot.return_value = (0, b'', 0, 0)
        with TemporaryDirectory() as folder:
            first, second, third = (Path(folder) / f'program {index}.dof' for index in range(3))
            for path, program in zip((first, second, third), programs):
                path.write_bytes(program)
            settings = Path(folder) / 'options.dof'
            settings.write_bytes(options_dof({0: 32768, 6: 64}))
            argv = ['dtrace_script.py', '--socket', '/unused', '--dof', str(first), '--dof', str(second),
                    '--dof', str(third), '--options-dof', str(settings), '--bufsize', '4096']
            output = StringIO()
            with (patch.object(sys, 'argv', argv), patch.object(sys, 'stdout', output),
                  patch('dtrace_script.Dtracep', return_value=dt) as transport,
                  patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000))):
                self.assertEqual(main(), 0)
        transport.assert_called_once()
        dt.open.assert_called_once()
        dt.close.assert_called_once()
        self.assertEqual(dt.probes.call_args_list, [call('profile:::profile-1732'), call('profile:::profile-2931')])
        early, *images, final = [request.args[0] for request in dt.enable.call_args_list]
        self.assertEqual(verify_program(early)[1], {6: 64})
        self.assertEqual(tuple(images), programs)
        runtime = verify_program(final)[1]
        self.assertEqual((runtime[0], runtime[2], runtime[6]), (4096, 16384, 64))
        self.assertLess(dt.mock_calls.index(call.probes('profile:::profile-2931')),
                        dt.mock_calls.index(call.enable(programs[0])))
        self.assertEqual(dt.ioctl.call_args_list, [call(IOC_CONF, bytes(0x30)), call(IOC_GO, bytes(4)),
                                                   call(IOC_STOP, bytes(4))])
        self.assertEqual(json.loads(output.getvalue())['matched_probes'], 6)

    def test_all_program_images_are_validated_before_enabling(self):
        valid = Dof().image()
        larger_register_file = valid[:8] + bytes((9,)) + valid[9:]
        for following, message, error in (
                (valid[:-1], 'Invalid DTrace program image 2', ValueError),
                (larger_register_file, 'different DIF or CTF models', DtraceError)):
            with self.subTest(message=message):
                dt = Mock(handle=0)
                dt.check.side_effect = lambda _, result: result
                dt.ioctl.return_value = 0, struct.pack('<4I', 2, 8, 8, 1)
                with self.assertRaisesRegex(error, message):
                    trace(dt, (valid, following), 1, StringIO())
                dt.enable.assert_not_called()
                dt.sock.close.assert_called_once()
                if error is ValueError:
                    dt.open.assert_not_called()

    def test_zero_total_matches_across_programs_requires_the_stock_z_flag(self):
        programs = (Dof().image(), Dof().image())
        dt = Mock(handle=1)
        dt.check.side_effect = lambda _, result: result
        dt.enable.side_effect = (0, 0)
        dt.ioctl.return_value = 0, struct.pack('<4I', 2, 8, 8, 1)
        with self.assertRaisesRegex(DtraceError, 'No probes matched any program image'):
            trace(dt, programs, 1, StringIO())
        self.assertEqual(dt.enable.call_args_list, [call(image) for image in programs])
        self.assertEqual(dt.ioctl.call_args_list, [call(IOC_CONF, bytes(0x30))])
        dt.close.assert_called_once()
        dt.sock.close.assert_called_once()

        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.snapshot.return_value = (0, b'', 0, 0)
        for matches, allow_unmatched in ((1, False), (0, True)):
            with self.subTest(matches=matches), patch('dtrace_script.time.monotonic_ns',
                                                      side_effect=(0, 1_000_000_000)):
                dt.enable.side_effect = (0, matches, 0)
                output = StringIO()
                self.assertEqual(trace(dt, programs, 1, output, allow_unmatched=allow_unmatched), 0)
                self.assertEqual(json.loads(output.getvalue())['matched_probes'], matches)

    def test_multiple_dofs_do_not_change_offline_reports_or_symbol_binding_scope(self):
        argv = ['dtrace_script.py', '--socket', '/unused', '--dof', 'first.dof', '--dof', 'second.dof']
        for option, value, message in (
                ('--read-program', 'saved.dof', 'not allowed with argument --dof'),
                ('--user-symbol', 'fixture=1', 'requires a single DTrace program image')):
            with self.subTest(option=option), patch.object(sys, 'argv', [*argv, option, value]), \
                    patch.object(sys, 'stderr', StringIO()) as errors, patch('dtrace_script.Dtracep') as transport:
                with self.assertRaises(SystemExit) as failure:
                    main()
                self.assertEqual(failure.exception.code, 2)
                self.assertIn(message, errors.getvalue())
                transport.assert_not_called()

    def test_zero_matches_require_the_stock_z_flag(self):
        dt = Mock()
        dt.handle = 1
        dt.check.side_effect = lambda _, result: result
        dt.enable.return_value = 0
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.snapshot.return_value = (0, b'', 0, 0)
        with self.assertRaisesRegex(DtraceError, 'No probes matched'):
            trace(dt, Dof().image(), 1, StringIO())
        self.assertNotIn(call(IOC_GO, bytes(4)), dt.ioctl.call_args_list)
        output = StringIO()
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            result = trace(dt, Dof().image(), 1, output, allow_unmatched=True)
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue())['matched_probes'], 0)
        self.assertIn(call(IOC_GO, bytes(4)), dt.ioctl.call_args_list)

    def test_wire_overrides_layout_options_before_action_sizes_are_calculated(self):
        dt = Mock()
        dt.handle = 1
        dt.check.side_effect = lambda _, result: result
        dt.enable.side_effect = (0, 1, 0)
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.snapshot.return_value = (0, b'', 0, 0)
        program = options_dof({6: 256, 14: 8})
        self.assertIs(override_layout_options(program, {6: 256}), program)
        options = {6: 96, 14: 4}
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            trace(dt, program, 1, StringIO(), overrides=options)
        first, enabled, final = [verify_program(c.args[0])[1] for c in dt.enable.call_args_list]
        self.assertEqual(first, options)
        self.assertEqual(enabled, options)
        self.assertEqual({option: final[option] for option in options}, options)
        self.assertEqual(verify_program(program)[1], {6: 256, 14: 8})

    def test_option_readback_distinguishes_compiled_string_widths(self):
        dof = Dof()
        for kind, size in ((1, 256), (1, 64), (1, 0), (0, 32), (1, 256)):
            dof.add(6, 4, 0, struct.pack('<BBBBI', kind, 0, 1, 0, size))
        program = dof.image()
        dt = Mock()
        dt.handle = 1
        dt.check.side_effect = lambda _, result: result
        dt.enable.side_effect = (0, 1, 0)
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.snapshot.return_value = (0, b'', 0, 0)
        raw_options = options_dof({6: 128})
        dt.option_dof.return_value = raw_options
        output, saved = StringIO(), BytesIO()
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            trace(dt, program, 1, output, overrides={6: 128}, show_options=True, option_output=saved)
        summary = json.loads(output.getvalue())
        self.assertEqual(summary['options']['strsize'], 128)
        self.assertEqual(summary['compiled_string_sizes'], [64, 256])
        self.assertEqual(dt.enable.call_args_list[1], call(program))
        self.assertEqual(saved.getvalue(), raw_options)
        dt.option_dof.assert_called_once_with()

    def test_saved_options_keep_native_signed_values_and_absence_without_transport(self):
        data = options_dof({8: (1 << 64) - 1, 10: (1 << 64) - 2, 99: 42})
        self.assertEqual(list(saved_option_rows(data)), [
            dict(kind='option', id=8, name='cpu', value=-1, present=True),
            dict(kind='option', id=10, name='grabanon', value=-2, present=True),
            dict(kind='option', id=99, name='99', value=42, present=True),
        ])
        with TemporaryDirectory() as work:
            path = Path(work) / 'options.dof'
            path.write_bytes(data)
            argv = ['dtrace_script.py', '--read-options', str(path),
                    '--option', 'cpu', '--option', 'quiet', '--option', 'cpu']
            output = StringIO()
            with patch.object(sys, 'argv', argv), patch.object(sys, 'stdout', output), \
                    patch('dtrace_script.Dtracep') as transport:
                main()
            transport.assert_not_called()
            self.assertEqual(list(map(json.loads, output.getvalue().splitlines())), [
                dict(kind='option', id=8, name='cpu', value=-1, present=True),
                dict(kind='option', id=12, name='quiet', value=-2, present=False),
            ])

    def test_error_helper_has_stock_user_tag_and_five_64_bit_arguments(self):
        dof = error_dof()
        self.assertEqual(verify_program(dof)[0], bytes((2, 8, 8)))
        _, _, _, stride, count, offset, *_ = struct.unpack_from('<16sIIIIQQQQ', dof)
        sections = [struct.unpack_from('<4I2Q', dof, offset + i * stride) for i in range(count)]
        actions, = [item for item in sections if item[0] == 5]
        ecb, = [item for item in sections if item[0] == 3]
        probe, predicate, action, _, user_arg = struct.unpack_from('<IIIIQ', dof, ecb[4])
        self.assertEqual((predicate, user_arg), (0xffffffff, 1))
        self.assertEqual(sections[action], actions)
        strings, provider, module, function, name, _ = struct.unpack_from('<6I', dof, sections[probe][4])
        start = sections[strings][4]
        self.assertEqual(dof[start + provider:start + name + 5], b'dtrace\0ERROR')
        self.assertEqual((module, function), (0, 0))
        for i in range(5):
            difo, _, kind, _, _, _ = struct.unpack_from('<IIIIQQ', dof, actions[4] + 32 * i)
            size, dif = struct.unpack_from('<2I', dof, sections[difo][4] + 4)
            self.assertEqual((kind, size), (1, 8))
            self.assertEqual(struct.unpack_from('<2I', dof, sections[dif][4]),
                             (0x29010701 + (i << 8), 0x23000001))

    def test_diagnostics_preserve_user_error_clauses_and_report_faults_and_drops(self):
        dt = Mock()
        dt.handle = 1
        dt.check.side_effect = lambda _, result: result
        dt.enable.side_effect = (3, 0, 1)
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.side_effect = [
            DtraceStatus(1, 0, 0, 0, 0, 0, 1, 0, 0, 0, False, False),
            DtraceStatus(1, 0, 0, 0, 0, 0, 1, 0, 0, 2, False, False),
        ]
        desc = [RecordDescriptor(1, 4, 4, 4, 0, 0, 0)]
        fault = [RecordDescriptor(1, 8, i * 8, 8, 0, 0, 0) for i in range(1, 6)]
        dt.all_eprobes.return_value = {
            2: (42, 8, desc, 0), 3: (42, 48, fault, 1), 4: (43, 8, desc, 0),
            5: (41, 8, desc, 0),
        }
        dt.probe.side_effect = lambda probe: dict(provider='dtrace', id=probe,
                                                 name={41: 'BEGIN', 42: 'ERROR', 43: 'END'}[probe])

        def snapshot(cpu, aggregation=False):
            if cpu:
                return 0, b'', 0, 0
            if aggregation:
                return 0, b'', 0, 3
            return (0, struct.pack('<III4x5QII', 2, 99, 3, 5, 2, 0xffffffff, 4, 0, 4, 29), 1, 4)

        dt.snapshot.side_effect = snapshot
        output, drops, faults = StringIO(), StringIO(), StringIO()
        drop_callbacks, fault_callbacks = [], []
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            trace(dt, Dof().image(), 1, output, show_enabled=True,
                  drop_output=drops, drop_tags=True, fault_output=faults,
                  drop_handler=drop_callbacks.append, fault_handler=fault_callbacks.append)
        rows = list(map(json.loads, output.getvalue().splitlines()))
        enabled = [row for row in rows if row['kind'] == 'enabled_probe']
        self.assertEqual([(row['epid'], row['user_arg']) for row in enabled],
                         [(2, 0), (3, 1), (4, 0), (5, 0)])
        self.assertEqual(enabled[1]['records'][0]['offset'], 8)
        fault, = [row for row in rows if row['kind'] == 'fault']
        self.assertEqual((fault['tag'], fault['epid'], fault['probe']['name'], fault['action'],
                          fault['dif_offset'], fault['address']), ('DTRACEFLT_DIVZERO', 5, 'BEGIN', 2, -1, 0))
        self.assertEqual([(row['probe']['name'], row['fields'][0]['value']) for row in rows
                          if row['kind'] == 'event'], [('ERROR', 99), ('END', 29)])
        self.assertEqual([(row['kind'], row['probe']['name']) for row in rows
                          if row['kind'] in ('event', 'fault')],
                         [('fault', 'BEGIN'), ('event', 'ERROR'), ('event', 'END')])
        self.assertEqual([(row['tag'], row['count']) for row in rows if row['kind'] == 'drop'],
                         [('DTRACEDROP_DYNAMIC', 1), ('DTRACEDROP_DBLERROR', 2),
                          ('DTRACEDROP_AGGREGATION', 3), ('DTRACEDROP_PRINCIPAL', 4)])
        self.assertEqual(drop_callbacks, [row for row in rows if row['kind'] == 'drop'])
        self.assertEqual(fault_callbacks, [fault])
        self.assertEqual(rows[-1]['events'], 2)
        self.assertEqual(dt.enable.call_args.args, (error_dof(),))
        self.assertEqual(faults.getvalue(),
                         'dtrace: error on enabled probe ID 5 (ID 41: dtrace:::BEGIN): divide-by-zero in action #2\n')
        self.assertEqual(drops.getvalue().splitlines(), [
            'dtrace: [DTRACEDROP_DYNAMIC] 1 dynamic variable drop',
            'dtrace: [DTRACEDROP_DBLERROR] 2 errors in ERROR probe enabling',
            'dtrace: [DTRACEDROP_AGGREGATION] 3 aggregation drops on CPU 0',
            'dtrace: [DTRACEDROP_PRINCIPAL] 4 drops on CPU 0',
        ])

    def test_sdk_fault_text_uses_the_probe_predicate_address_and_native_offset(self):
        probe = dict(provider='syscall', module='SceThreadmgr', function='sceKernelDelayThread', name='entry')
        base = dict(epid=17, probe_id=3767, probe=probe, address=0x8123456789, action=0, dif_offset=-1)
        prefix = 'dtrace: error on enabled probe ID 17 (ID 3767: syscall:SceThreadmgr:sceKernelDelayThread:entry): '
        self.assertEqual(fault_message(dict(base, fault=1)),
                         prefix + 'invalid address (0x8123456789) in predicate\n')
        self.assertEqual(fault_message(dict(base, fault=9, action=3, dif_offset=8)),
                         prefix + 'bad stack (0x8123456789) in action #3 at DIF offset 8\n')
        self.assertEqual(fault_message(dict(base, fault=999, action=2)),
                         prefix + 'unknown fault in action #2\n')
        self.assertEqual(fault_message(dict(base, fault=1000, action=-1, message='library explanation')),
                         prefix + 'library explanation\n')

    def test_cli_prints_fault_text_when_diagnostics_are_enabled(self):
        with TemporaryDirectory() as folder:
            program = Path(folder) / 'program.dof'
            program.write_bytes(Dof().image())
            for options in ([], ['--diagnostics'], ['--fault-text']):
                with self.subTest(options=options), patch('dtrace_script.Dtracep') as client, \
                        patch('dtrace_script.trace') as runner:
                    argv = ['dtrace_script.py', '--socket', '/unused', '--dof', str(program), *options]
                    with patch.object(sys, 'argv', argv):
                        main()
                    diagnostic = bool(options)
                    self.assertIs(runner.call_args.kwargs['diagnostics'], diagnostic)
                    self.assertIs(runner.call_args.kwargs['fault_output'], sys.stderr if diagnostic else None)
                    self.assertEqual(client.call_args.kwargs['on_notification'] is not None, diagnostic)

    def test_droptags_is_a_host_display_option(self):
        self.assertEqual(trace_option('droptags'), ('droptags', True))
        self.assertEqual(trace_option('droptags=no'), ('droptags', True))
        with TemporaryDirectory() as folder:
            program = Path(folder) / 'program.dof'
            program.write_bytes(Dof().image())
            argv = ['dtrace_script.py', '--socket', '/unused', '--dof', str(program), '-x', 'droptags']
            with patch.object(sys, 'argv', argv), patch('dtrace_script.Dtracep'), \
                    patch('dtrace_script.trace') as runner:
                main()
            self.assertEqual(runner.call_args.args[6], {})
            self.assertTrue(runner.call_args.kwargs['drop_tags'])
            self.assertIs(runner.call_args.kwargs['drop_output'], sys.stderr)

    def test_aggregate_description_can_report_its_native_enabled_probe(self):
        dt = Dtracep.__new__(Dtracep)
        body = AGGDESC.pack(0, 0, 0, 3, 27, 24, 2, 0) + \
            RECDESC.pack(1, 0, 8, 8, 8, 0, 0, 5) + RECDESC.pack(0x701, 0, 8, 16, 8, 0, 0, 0)
        dt.ioctl_data = Mock(return_value=(0, b'', body))
        layout = dt.aggdesc(3, metadata=True)
        self.assertEqual(dt.aggdesc(3, metadata=True, include_epid=True), (*layout, 27))
        self.assertEqual(dt.ioctl_data.call_args.args[0], IOC_AGGDESC)

    def test_buffered_mode_preserves_stock_drop_wording(self):
        for tag, count, cpu, expected in (
            ('PRINCIPAL', 1, 3, '1 drop on CPU 3'),
            ('AGGREGATION', 4, 2, '4 aggregation drops on CPU 2'),
            ('DYNRINSE', 2, None, '2 dynamic variable drops with non-empty rinsing list'),
            ('SPECBUSY', 1, None, '1 failed speculation (available buffer(s) still busy)'),
            ('DBLERROR', 3, None, '3 errors in ERROR probe enabling'),
        ):
            with self.subTest(tag=tag):
                self.assertEqual(drop_message(tag, count, cpu), f'dtrace: {expected}\n')

    def test_stability_and_typed_argument_wire_requests(self):
        dt = Dtracep.__new__(Dtracep)
        provider = struct.pack('<64s15BxIIi', b'sched', *[4, 5, 5] * 5, 1, 2, -1)
        argument = struct.pack('<Iii128s128s', 40, 0, 2, b'uintptr_t', b'translated_t')
        end = struct.pack('<Iii128s128s', 40, -1, 0, b'', b'')
        dt.request = Mock(side_effect=[bytes(20) + item for item in (provider, argument, end)])
        info = dt.provider('sched')
        self.assertEqual(info['attributes']['args'], dict(name='Unstable', data='Evolving', dependency='Common'))
        self.assertEqual(info['privileges'], dict(flags=1, uid=2, zone=-1))
        self.assertEqual(list(dt.probe_arguments(40)),
                         [dict(index=0, mapping=2, native_type='uintptr_t', translated_type='translated_t')])
        self.assertEqual(dt.request.call_args_list, [
            call(0x20, b'sched' + bytes(87)),
            call(0x2e, struct.pack('<II', 40, 0) + bytes(260)),
            call(0x2e, struct.pack('<II', 40, 1) + bytes(260)),
        ])

    def test_probe_argument_enumeration_stops_at_stock_limit(self):
        dt = Dtracep.__new__(Dtracep)
        dt.request = Mock(side_effect=[bytes(20) + struct.pack('<Iii128s128s', 40, i, i, b'int', b'')
                                       for i in range(32)])
        self.assertEqual([arg['index'] for arg in dt.probe_arguments(40)], list(range(32)))
        self.assertEqual(dt.request.call_args_list,
                         [call(0x2e, struct.pack('<II', 40, i) + bytes(260)) for i in range(32)])

    def test_probe_argument_rejects_malformed_mapping_or_type_extents(self):
        dt = Dtracep.__new__(Dtracep)
        for mapping, native, translated in ((-1, b'int', b''), (0, b'n' * 128, b''), (0, b'int', b't' * 128)):
            with self.subTest(mapping=mapping, native=native[:4], translated=translated[:4]):
                dt.request = Mock(return_value=bytes(20) +
                                  struct.pack('<Iii128s128s', 40, 0, mapping, native, translated))
                with self.assertRaisesRegex(DtraceError, 'Invalid DTRACEP probe-argument descriptor'):
                    dt.probe_argument(40, 0)
        dt.request = Mock(return_value=bytes(16) + struct.pack('<I', 0x80010016))
        with self.assertRaisesRegex(DtraceIoctlError, r'PROBE_ARG 40\[0\]: 0x80010016') as refused:
            dt.probe_argument(40, 0)
        self.assertEqual(refused.exception.result, 0x80010016)

    def test_bulk_probes_read_native_retry_count_and_continuation(self):
        dt = Dtracep.__new__(Dtracep)
        probe = struct.Struct('<I64s64s128s64s')
        entry = probe.pack(40, b'syscall', b'', b'sceKernelDelayThread', b'entry')
        leave = probe.pack(41, b'syscall', b'', b'sceKernelDelayThread', b'return')
        layout = struct.pack('<I', 2) + entry + leave
        dt.request = Mock(side_effect=[
            data_reply(0x43, layout[:328], 0x80010007),
            data_reply(0x43, layout[:487], more=1),
            data_reply(0x07, layout[487:]),
        ])
        rows = list(dt.all_probes('syscall::sceKernelDelayThread:*'))
        self.assertEqual([(row['id'], row['name']) for row in rows], [(40, 'entry'), (41, 'return')])
        selector = probe.pack(0, b'syscall', b'', b'sceKernelDelayThread', b'*')
        self.assertEqual(dt.request.call_args_list, [
            call(0x42, struct.pack('<I', 0) + selector),
            call(0x42, struct.pack('<I', 2) + selector),
            call(0x06),
        ])

    def test_bulk_unfiltered_probe_inventory_spans_more_than_one_mib(self):
        dt = Dtracep.__new__(Dtracep)
        count = 4096
        probe = struct.Struct('<I64s64s128s64s')
        data = struct.pack('<I', count) + b''.join(
            probe.pack(i, b'syscall', b'module', b'function', b'entry') for i in range(1, count + 1))
        chunks = [data[:0xfe8c]] + [data[i:i + 0xffd4] for i in range(0xfe8c, len(data), 0xffd4)]
        dt.request = Mock(side_effect=[data_reply(0x41, data[:328], 0x80010007)] + [
            data_reply(0x07 if i else 0x41, raw, more=(i + 1 < len(chunks)))
            for i, raw in enumerate(chunks)
        ])
        probes = list(dt.all_probes())
        self.assertEqual(len(probes), count)
        self.assertEqual((probes[0]['id'], probes[-1]['id']), (1, count))
        self.assertEqual(dt.request.call_args_list[:2],
                         [call(0x40, bytes(328)), call(0x40, struct.pack('<I', count) + bytes(324))])

    def test_bulk_enabled_probes_include_dummy_record_for_empty_clauses(self):
        dt = Dtracep.__new__(Dtracep)
        layout = (struct.pack('<II', 2, 1)
                  + struct.pack('<IIQIi', 1, 40, 0, 4, 0) + bytes(0x20)
                  + struct.pack('<IIQIi', 2, 41, 0, 8, 1)
                  + struct.pack('<HHIIHHQQ', 1, 0, 4, 4, 4, 0, 0, 0))
        dt.request = Mock(side_effect=[
            data_reply(0x45, layout[:64], 0x80010007),
            data_reply(0x45, layout),
        ])
        self.assertEqual(dt.all_eprobes(), {1: (40, 4, []), 2: (41, 8, [(1, 4, 4)])})
        self.assertEqual(dt.request.call_args_list,
                         [call(0x44, bytes(64)), call(0x44, struct.pack('<II', 2, 1) + bytes(56))])

    def test_dof_get_uses_native_size_discovery_and_reports_signed_options(self):
        dt = Dtracep.__new__(Dtracep)
        data = options_dof({0: 128 * 1024, 8: 2**64 - 1, 10: 2**64 - 2})
        dt.request = Mock(side_effect=[data_reply(0x3d, data[:64]), data_reply(0x3d, data)])
        self.assertEqual(verify_program(dt.option_dof(), options_only=True, readback=True)[1],
                         {0: 128 * 1024, 8: -1, 10: -2})
        self.assertEqual(dt.request.call_args_list, [
            call(0x3c, bytes(40) + struct.pack('<Q', 64) + bytes(16)),
            call(0x3c, bytes(40) + struct.pack('<Q', len(data)) + bytes(16)),
        ])

    def test_process_and_module_replies_use_token_zero_and_ordered_paths(self):
        dt = Dtracep.__new__(Dtracep)
        pid = 0x1002c
        path = b'app0:eboot.bin'
        process = bytes(16) + struct.pack('<7I32sI', pid, 4, 0x10005, 7, 8, 9, 0x81000100,
                                          b'fixture', len(path)) + path + b'\0'
        mod = struct.pack('<4IBxH4I28s4I', 116, 0x100aa, 0x3650000, 0x0100, 0x20, 2, 3,
                          0, 4, 5, b'fixture', 0, 6, 7, 1)
        segment = struct.pack('<5I', 20, 5, 0x81000000, 4096, 4)
        unwind = struct.pack('<4I', 11, 12, 13, 14)
        path_record = struct.pack('<II', 24, len(path)) + path + bytes(2)
        module = bytes(16) + struct.pack('<II', pid, 1) + mod + segment + unwind + path_record
        dt.request = Mock(side_effect=[process, module])
        self.assertEqual(dt.process_info(pid),
                         dict(pid=pid, state=4, parent_pid=0x10005, fingerprint=7, cpu_affinity=8,
                              parameter=9, entry=0x81000100, name='fixture', path=path.decode()))
        result, = dt.module_info(pid)
        self.assertEqual(result['id'], 0x100aa)
        self.assertEqual(result['segments'], [dict(permissions=5, address=0x81000000, size=4096, alignment=4)])
        self.assertEqual(result['unwind'], dict(exidx_start=11, exidx_end=12, extab_start=13, extab_end=14))
        self.assertEqual(result['path'], path.decode())
        self.assertEqual(dt.request.call_args_list,
                         [call(0x52, struct.pack('<I', pid), tag=0), call(0x50, struct.pack('<I', pid), tag=0)])

    def test_open_matches_stock_packet_and_routes_followup_by_native_handle(self):
        dt = Dtracep.__new__(Dtracep)
        dt.handle, dt.sock = 0, Mock()
        dt.receive = Mock(side_effect=[
            bytes.fromhex('01000000 00000000 00000000 00000000 00000000 02000000'),
            bytes.fromhex('03000000 ffffffff 00000000 00000000 25000000 00000000'),
            bytes.fromhex('05000000 25000000 00000000 00000000 00000000 00000000'),
        ])
        self.assertEqual(dt.hello(), 2)
        self.assertEqual(dt.open(), 37)
        self.assertEqual(dt.close(), 0)
        self.assertEqual(dt.sock.sendall.call_args_list, [
            call(bytes.fromhex('18000000 00000000 00000000 00000000 00000000 01000000 00000000')),
            call(bytes.fromhex('2c000000 02000000 ffffffff 00000000 00000000 02800000 13000000 '
                               '2f646576 2f647472 6163652f 64747261 63650000')),
            call(bytes.fromhex('18000000 04000000 25000000 00000000 00000000 00000000 00000000')),
        ])

    def test_open_bounds_the_path_and_reports_a_truncated_reply(self):
        dt = Dtracep.__new__(Dtracep)
        dt.handle, dt.sock = 0, Mock()
        dt.receive = Mock(return_value=bytes.fromhex('03000000 ffffffff 00000000 00000000'))
        for path in ('é' * 128, '/dev/dtrace\0/dtrace'):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    dt.open(path)
        dt.sock.sendall.assert_not_called()
        with self.assertRaisesRegex(DtraceError, 'Truncated DTRACEP OPEN reply'):
            dt.open()
        dt.sock.sendall.assert_called_once()
        self.assertEqual(dt.handle, 0)

    def test_truncated_data_and_bad_continuation_are_rejected(self):
        dt = Dtracep.__new__(Dtracep)
        dt.request = Mock(return_value=data_reply(0x41, b'1234')[:-1])
        with self.assertRaisesRegex(DtraceError, 'data extent'):
            list(dt.all_probes())
        dt.request = Mock(side_effect=[data_reply(0x41, b'1234', more=1), bytes(12)])
        with self.assertRaisesRegex(DtraceError, 'continuation failed'):
            list(dt.all_probes())

    def test_rate_options_and_interrupt_drain(self):
        dt = Mock(spec=Dtracep)
        dt.handle, dt.sock = 1, Mock()
        dt.enable.return_value = 1
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.snapshot.return_value = (0, b'', 0, 0)
        overrides = dict(map(trace_option, ('aggrate=20hz', 'switchrate=100msec', 'statusrate=250ms',
                                           'cleanrate=5us', 'bufresize=manual', 'cpu=2')))
        self.assertEqual(overrides, {15: 50_000_000, 16: 100_000_000, 17: 250_000_000,
                                     7: 5000, 9: 1, 8: 2})
        output = StringIO()
        stop = Mock(side_effect=[False, False, True])
        now = 0

        def sleep(seconds):
            nonlocal now
            now += round(seconds * 10**9)

        with patch('dtrace_script.time.monotonic_ns', side_effect=lambda: now), \
                patch('dtrace_script.time.sleep', side_effect=sleep):
            result = trace(dt, Dof().image(), 1, output, overrides=overrides, stop_requested=stop)
        self.assertEqual(result, 130)
        self.assertEqual(json.loads(output.getvalue())['stop_reason'], 'interrupt')
        self.assertEqual(dt.status.call_count, 2)
        self.assertEqual([(c.args[0], c.kwargs.get('aggregation', False)) for c in dt.snapshot.call_args_list],
                         [(cpu, aggregation) for aggregation in (True, False, True, True)
                          for cpu in range(4)] + [(cpu, False) for cpu in (1, 2, 3, 0)])
        native = verify_program(dt.enable.call_args.args[0], options_only=True)[1]
        self.assertEqual({option: native.get(option) for option in overrides},
                         overrides)
        self.assertEqual(dt.ioctl.call_args, call(IOC_STOP, bytes(4)))

    def test_interrupt_handlers_keep_the_first_signal_and_restore_dispositions(self):
        original = signal.signal(signal.SIGTERM, signal.SIG_DFL)
        try:
            prior_int = signal.getsignal(signal.SIGINT)
            with interrupt_capture() as requested:
                self.assertIsNone(requested())
                signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
                signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
                self.assertIs(requested(), signal.SIGTERM)
            self.assertEqual(signal.getsignal(signal.SIGINT), prior_int)
            self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            with interrupt_capture() as requested:
                self.assertEqual(signal.getsignal(signal.SIGTERM), signal.SIG_IGN)
                signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
                self.assertIs(requested(), signal.SIGINT)
        finally:
            signal.signal(signal.SIGTERM, original)

    def test_interrupt_drains_end_and_text_preserving_native_exit_status(self):
        cases = ((signal.SIGINT, None, 130, False), (signal.SIGTERM, None, 143, False),
                 (signal.SIGTERM, 17, 17, False), (signal.SIGINT, 0, 0, False),
                 (signal.SIGTERM, None, 143, True))
        for requested, script_exit, expected, buffered in cases:
            with self.subTest(requested=requested, script_exit=script_exit, buffered=buffered):
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 1
                dt.check.side_effect = Dtracep.check.__get__(dt)
                stopped = False

                def ioctl(command, data):
                    nonlocal stopped
                    if command == IOC_STOP:
                        stopped = True
                    return 0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4)

                dt.ioctl.side_effect = ioctl
                initial = DtraceStatus(*([0] * 10), False, False)
                dt.status.side_effect = (initial, initial._replace(dynamic_drops=2))
                scalar = RecordDescriptor(1, 4, 4, 4, 0, 0, 0)
                status_record = RecordDescriptor(2, 4, 8, 4, 0, 0, 0)
                end = [scalar] if script_exit is None else [scalar, status_record]
                dt.eprobe.side_effect = lambda epid, **options: {1: (10, 4 + 4 * len(end), end),
                                                               2: (11, 8, [scalar])}[epid]
                dt.probe.side_effect = lambda identifier: dict(
                    id=identifier, provider='dtrace', module='', function='',
                    name='END' if identifier == 10 else 'BEGIN')
                end_values = (1, 42) if script_exit is None else (1, 42, script_exit)
                packets = {0: struct.pack(f'<{len(end_values)}I', *end_values), 1: struct.pack('<2I', 2, 41)}

                def snapshot(cpu, aggregation=False):
                    self.assertTrue(stopped)
                    return 0, b'' if aggregation else packets.get(cpu, b''), 0, 0

                dt.snapshot.side_effect = snapshot
                formatter = Mock()
                output = StringIO()
                display = BytesIO() if buffered else StringIO()

                def render(_, __, raw, **options):
                    value = str(raw[-4])
                    if buffered:
                        display.write(value.encode())
                    return 1, value

                formatter.render.side_effect = render
                formatter.aggregation_rows.return_value = ()
                if buffered:
                    formatter.print_aggregations.side_effect = lambda: display.write(b'aggregates')
                display_option = {'buffered_output' if buffered else 'text_output': display}
                result = trace(dt, Dof().image(), 1, output, formatter, overrides={12: 1},
                               stop_requested=lambda: requested, **display_option)
                begin, end_event, summary = map(json.loads, output.getvalue().splitlines())
                self.assertEqual([begin['probe']['name'], end_event['probe']['name']], ['BEGIN', 'END'])
                self.assertEqual((summary['exit_status'], summary['stop_reason'], result),
                                 (script_exit, 'interrupt', expected))
                self.assertEqual(summary['native_status']['dynamic_drops'], 2)
                self.assertEqual(display.getvalue(), b'4142aggregates' if buffered else '\n4142\n')
                dt.close.assert_called_once_with()
                dt.sock.close.assert_called_once_with()

    def test_program_exit_refreshes_status_and_drains_before_returning(self):
        for trigger, code, buffered in (('BEGIN', 7, False), ('BEGIN', 0, False), ('tick-10', 9, True)):
            with self.subTest(trigger=trigger, code=code, buffered=buffered):
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 1
                dt.check.side_effect = Dtracep.check.__get__(dt)
                dt.ioctl.side_effect = lambda command, _: (
                    0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
                exiting = DtraceStatus(*([0] * 10), False, True)
                dt.status.side_effect = (exiting, exiting._replace(dynamic_drops=2))

                scalar = RecordDescriptor(1, 4, 4, 4, 0, 0, 0)
                result = RecordDescriptor(2, 4, 8, 4, 0, 0, 0)
                begin = [scalar, result] if trigger == 'BEGIN' else [scalar]
                layouts = {1: (10, 4 + 4 * len(begin), begin), 2: (11, 8, [scalar]),
                           3: (12, 12, [scalar, result])}
                probe_names = {10: ('dtrace', 'BEGIN'), 11: ('dtrace', 'END'), 12: ('profile', 'tick-10')}
                dt.eprobe.side_effect = lambda epid, **_: layouts[epid]

                def probe(identifier):
                    provider, name = probe_names[identifier]
                    return dict(id=identifier, provider=provider, module='', function='', name=name)

                dt.probe.side_effect = probe
                payload = (struct.pack('<3I', 1, 41, code) if trigger == 'BEGIN' else
                           struct.pack('<5I', 1, 41, 3, 43, code))
                packets = {0: struct.pack('<2I', 2, 42), 1: payload}

                def snapshot(cpu, aggregation=False):
                    self.assertEqual(dt.ioctl.call_args, call(IOC_STOP, bytes(4)))
                    self.assertEqual(dt.status.call_count, 2)
                    return 0, b'' if aggregation else packets.get(cpu, b''), 0, 0

                dt.snapshot.side_effect = snapshot
                formatter = Mock()
                formatter.aggregation_rows.return_value = ()
                output = StringIO()
                display = BytesIO() if buffered else StringIO()

                def render(_, __, raw, **options):
                    value = str(struct.unpack_from('<i', raw, 8)[0])
                    if buffered:
                        display.write(value.encode())
                    return 1, value

                formatter.render.side_effect = render
                formatter.print_aggregations.side_effect = lambda: display.write(b'aggregates')
                display_option = {'buffered_output' if buffered else 'text_output': display}
                self.assertEqual(trace(dt, Dof().image(), 1, output, formatter, overrides={12: 1},
                                       **display_option), code)
                *events, summary = map(json.loads, output.getvalue().splitlines())
                expected_probes = ['BEGIN', 'tick-10', 'END'] if buffered else ['BEGIN', 'END']
                self.assertEqual([row['probe']['name'] for row in events], expected_probes)
                self.assertEqual((summary['stop_reason'], summary['exit_status']), ('exit', code))
                self.assertEqual(summary['native_status']['dynamic_drops'], 2)
                self.assertEqual(display.getvalue(), b'414342aggregates' if buffered else '4142\n')
                self.assertEqual(formatter.render.call_count, len(events))
                dt.close.assert_called_once_with()
                dt.sock.close.assert_called_once_with()

    def test_native_killed_status_aborts_before_consuming_buffers(self):
        opcode = ioctl_cmd(IOC_STATUS)

        def status_reply(killed, exiting, drops=0):
            header = struct.pack('<B15xi', opcode + 1, 0)
            return header + struct.pack('<10QBB6x', drops, *([0] * 9), killed, exiting)

        for policy, after_stop in (('switch', False), ('switch', True), ('fill_hw', False)):
            with self.subTest(policy=policy, after_stop=after_stop):
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 1
                dt.check.side_effect = Dtracep.check.__get__(dt)
                dt.ioctl.side_effect = lambda command, _: (
                    0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
                killed = status_reply(0x80, 1, drops=5)
                dt.request.side_effect = (status_reply(0, 1), killed) if after_stop else (killed,)
                dt.status.side_effect = Dtracep.status.__get__(dt)
                dt.close.side_effect = OSError('close pipe interrupted')
                hardware = Mock()

                @contextmanager
                def capture_hardware():
                    try:
                        yield hardware
                    finally:
                        hardware.stop()
                        raise DtraceError('PAMP cleanup interrupted')

                output, drops = StringIO(), StringIO()
                hardware_context = capture_hardware if policy == 'fill_hw' else None
                with self.assertRaisesRegex(
                    DtraceError, '^processing aborted: Abort due to systemic unresponsiveness$',
                ):
                    trace(dt, Dof().image(), 1, output, drop_output=drops,
                          overrides=dict([trace_option(f'bufpolicy={policy}')]), hardware_context=hardware_context)
                self.assertEqual(output.getvalue(), '')
                self.assertEqual(drops.getvalue(), '')
                dt.snapshot.assert_not_called()
                dt.close.assert_called_once_with()
                dt.sock.close.assert_called_once_with()
                io = [item for item in dt.mock_calls if item[0] in ('ioctl', 'request', 'close', 'sock.close')]
                expected = [call.ioctl(IOC_CONF, bytes(0x30)), call.ioctl(IOC_GO, bytes(4)),
                            call.request(opcode, bytes(4))]
                if after_stop:
                    expected.extend((call.ioctl(IOC_STOP, bytes(4)), call.request(opcode, bytes(4))))
                self.assertEqual(io, [*expected, call.close(), call.sock.close()])
                hardware.read.assert_not_called()
                if policy == 'fill_hw':
                    hardware.start.assert_called_once_with()
                    hardware.stop.assert_called_once_with()

    def test_native_rate_anchors_survive_slow_status_and_snapshot_calls(self):
        dt = Mock(spec=Dtracep)
        dt.handle, dt.sock = 1, Mock()
        dt.enable.return_value = 1
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        now = 0
        visits = {'status': [], 'agg': [], 'buf': []}
        sleeps = []

        def status():
            nonlocal now
            visits['status'].append(now)
            if len(visits['status']) == 1:
                now += 30_000_000
            # Stock ignores a filled report under switch policy.
            return DtraceStatus(0, 0, 0, 0, 0, 0, 0, 1, 0, 0, False, False)

        def snapshot(cpu, aggregation=False):
            nonlocal now
            if cpu == 0:
                group = 'agg' if aggregation else 'buf'
                visits[group].append(now)
                if aggregation and len(visits[group]) == 1:
                    now += 70_000_000
            return 0, b'', 0, 0

        def sleep(seconds):
            nonlocal now
            delay = round(seconds * 10**9)
            sleeps.append(delay)
            now += delay

        dt.status.side_effect = status
        dt.snapshot.side_effect = snapshot
        options = dict(map(trace_option, ('aggrate=50ms', 'switchrate=80ms', 'statusrate=100ms')))
        output = StringIO()
        with patch('dtrace_script.time.monotonic_ns', side_effect=lambda: now), \
                patch('dtrace_script.time.sleep', side_effect=sleep):
            self.assertEqual(trace(dt, Dof().image(), 0.25, output, overrides=options), 0)
        self.assertEqual(visits, {'status': [0, 100_000_000, 200_000_000],
                                  'agg': [30_000_000, 100_000_000, 130_000_000, 180_000_000,
                                          230_000_000, 250_000_000],
                                  'buf': [100_000_000, 180_000_000, 250_000_000]})
        self.assertEqual(sleeps, [0, 30_000_000, 50_000_000, 20_000_000, 30_000_000, 20_000_000])
        self.assertEqual(json.loads(output.getvalue())['stop_reason'], 'timeout')

    def test_stock_aggregation_refresh_follows_each_principal_pass(self):
        cases = ((False, 4096, 1), (True, 4096, 6), (True, 0, 0))
        for refresh, aggsize, aggregate_sweeps in cases:
            with self.subTest(refresh=refresh, aggsize=aggsize):
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 1
                dt.check.side_effect = Dtracep.check.__get__(dt)
                dt.ioctl.side_effect = lambda opcode, _: (0, {
                    IOC_CONF: struct.pack('<4I', 2, 8, 8, 1),
                    IOC_GO: struct.pack('<i', 3), IOC_STOP: struct.pack('<i', 3),
                }.get(opcode, bytes(4)))
                dt.option_dof.return_value = options_dof({DTRACEOPT_AGGSIZE: aggsize})
                dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
                dt.aggdesc.return_value = (24, [RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                                                RecordDescriptor(0x701, 8, 16, 8, 0, 0, 0)])
                calls = []

                def snapshot(cpu, aggregation=False):
                    calls.append((cpu, aggregation))
                    # This snapshot contributes a single count, once per sweep.
                    data = struct.pack('<I4xQQ', 1, 77, 1) if aggregation and cpu == 0 else b''
                    return 0, data, 0, 0

                dt.snapshot.side_effect = snapshot
                output = StringIO()
                with patch('dtrace_script.time.monotonic_ns', return_value=1):
                    self.assertEqual(trace(dt, Dof().image(), 1, output, stop_requested=lambda: True,
                                           stock_aggregation_refresh=refresh), 130)
                aggregation_order = [(cpu, True) for cpu in range(4)]
                principal_order = [(cpu, False) for cpu in (3, 0, 1, 2)]
                if aggregate_sweeps == 6:
                    expected = (aggregation_order + [call for slot in principal_order
                                                     for call in [slot, *aggregation_order]]
                                + aggregation_order)
                else:
                    expected = aggregation_order * aggregate_sweeps + principal_order
                self.assertEqual(calls, expected)
                rows = [row for row in map(json.loads, output.getvalue().splitlines())
                        if row['kind'] == 'aggregation']
                self.assertEqual([row['value'] for row in rows], [aggregate_sweeps] if aggregate_sweeps else [])
                self.assertEqual(dt.option_dof.call_count, int(refresh))
                dt.close.assert_called_once()

    def test_switch_drains_begin_cpu_first_and_end_cpu_last(self):
        dt = Mock(spec=Dtracep)
        dt.handle, dt.sock = 1, Mock()
        dt.enable.return_value = 1
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.ioctl.side_effect = lambda command, _: (0, {
            IOC_CONF: struct.pack('<4I', 2, 8, 8, 1),
            IOC_GO: struct.pack('<I', 3), IOC_STOP: struct.pack('<I', 1),
        }.get(command, bytes(4)))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        scalar = RecordDescriptor(1, 4, 4, 4, 0, 0, 0)
        dt.eprobe.side_effect = lambda epid, **_: (epid, 8, [scalar])
        probe_names = {1: ('dtrace', 'BEGIN'), 2: ('proc', 'exit'),
                       3: ('profile', 'tick-10'), 4: ('dtrace', 'END')}

        def probe(identifier):
            provider, name = probe_names[identifier]
            return dict(id=identifier, provider=provider, module='', function='', name=name)

        dt.probe.side_effect = probe
        now = 0
        visits = []
        events = {
            0: {3: (1, 41)},
            100_000_000: {2: (2, 401645), 3: (3, 42)},
            200_000_000: {0: (3, 60), 1: (3, 61, 4, 43), 2: (3, 62), 3: (3, 63)},
        }

        def snapshot(cpu, aggregation=False):
            if aggregation:
                return 0, b'', 0, 0
            visits.append(cpu)
            fields = events[now].get(cpu, ())
            return 0, struct.pack(f'<{len(fields)}I', *fields), 0, 0

        def sleep(seconds):
            nonlocal now
            now += round(seconds * 10**9)

        dt.snapshot.side_effect = snapshot
        output = StringIO()
        options = dict(map(trace_option, ('aggrate=100ms', 'switchrate=100ms', 'statusrate=100ms')))
        with patch('dtrace_script.time.monotonic_ns', side_effect=lambda: now), \
                patch('dtrace_script.time.sleep', side_effect=sleep):
            self.assertEqual(trace(dt, Dof().image(), 0.2, output, overrides=options), 0)
        self.assertEqual(visits, [3, 0, 1, 2, 0, 1, 2, 3, 0, 2, 3, 1])
        *rows, summary = map(json.loads, output.getvalue().splitlines())
        self.assertEqual([(row['cpu'], row['probe']['name'], row['fields'][0]['value']) for row in rows],
                         [(3, 'BEGIN', 41), (2, 'exit', 401645), (3, 'tick-10', 42),
                          (0, 'tick-10', 60), (2, 'tick-10', 62), (3, 'tick-10', 63),
                          (1, 'tick-10', 61), (1, 'END', 43)])
        self.assertEqual(summary['stop_reason'], 'timeout')

    def test_early_stop_drains_begin_before_other_cores_and_preserves_end(self):
        cases = ((3, [3, 0, 1, 2], [41, 42, 50, 51, 52, 53, 43]),
                 (1, [3, 0, 2, 1], [41, 42, 53, 50, 52, 51, 43]))
        for policy, (end_cpu, cpu_order, values) in product(('switch', 'ring', 'fill'), cases):
            with self.subTest(policy=policy, end_cpu=end_cpu):
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 3
                dt.check.side_effect = Dtracep.check.__get__(dt)
                dt.ioctl.side_effect = lambda command, _: (0, {
                    IOC_CONF: struct.pack('<4I', 2, 8, 8, 1),
                    IOC_GO: struct.pack('<i', 3), IOC_STOP: struct.pack('<i', end_cpu),
                }.get(command, bytes(4)))
                filled = policy == 'fill'
                status = DtraceStatus(*([0] * 10), False, False)._replace(
                    filled_buffers=int(filled))
                dt.status.side_effect = (status, status._replace(dynamic_drops=2))
                scalar = RecordDescriptor(1, 4, 4, 4, 0, 0, 0)
                dt.eprobe.side_effect = lambda epid, **_: (epid, 8, [scalar])
                probe_names = {1: ('dtrace', 'BEGIN'), 2: ('profile', 'profile-79'), 3: ('dtrace', 'END')}

                def probe(identifier):
                    provider, name = probe_names[identifier]
                    return dict(id=identifier, provider=provider, module='', function='', name=name)

                dt.probe.side_effect = probe
                packets = {cpu: struct.pack('<2I', 2, 50 + cpu) for cpu in range(4)}
                packets[3] = struct.pack('<4I', 1, 41, 1, 42) + packets[3]
                packets[end_cpu] += struct.pack('<2I', 3, 43)
                visited = []

                def snapshot_reply(command, argument, *, echo):
                    self.assertTrue(echo)
                    self.assertEqual(dt.ioctl.call_args, call(IOC_STOP, bytes(4)))
                    self.assertEqual(dt.status.call_count, 2)
                    _, cpu, *_ = BUFDESC.unpack(argument)
                    if command == IOC_AGGSNAP:
                        return 0, BUFDESC.pack(0, cpu, 0, 0, 0, 0, 0), b''
                    self.assertEqual(command, IOC_BUFSNAP)
                    visited.append(cpu)
                    data = packets[cpu]
                    oldest = len(data) - 8 if policy == 'ring' and cpu == 3 else 0
                    if oldest:
                        data = data[-oldest:] + data[:-oldest]
                    drops = 2 if cpu == 3 else 0
                    return 0, BUFDESC.pack(len(data), cpu, 0, drops, 0, 0, oldest), data

                dt.ioctl_data.side_effect = snapshot_reply
                dt.snapshot.side_effect = Dtracep.snapshot.__get__(dt)
                output = StringIO()
                with patch('dtrace_script.time.monotonic_ns', return_value=0):
                    result = trace(dt, Dof().image(), 1, output, overrides=dict([trace_option(f'bufpolicy={policy}')]),
                                   stop_requested=lambda: signal.SIGINT)
                self.assertEqual(result, 0 if filled else 130)
                *rows, summary = map(json.loads, output.getvalue().splitlines())
                self.assertEqual(visited, cpu_order)
                self.assertEqual([row['fields'][0]['value'] for row in rows], values)
                self.assertEqual([row['probe']['name'] for row in rows],
                                 ['BEGIN'] * 2 + ['profile-79'] * 4 + ['END'])
                self.assertEqual((summary['drops'], summary['stop_reason']), (2, 'filled' if filled else 'interrupt'))
                self.assertEqual(summary['native_status']['dynamic_drops'], 2)
                dt.close.assert_called_once()

    def test_flow_indents_once_for_consecutive_clauses_of_the_same_probe(self):
        entry = dict(id=13, provider='syscall', name='entry')
        leave = dict(id=14, provider='syscall', name='return')
        expected = [('entry', 0, ' => '), ('none', 2, '| '),
                    ('none', 2, '| '), ('return', 0, ' <= ')]
        indent = 0
        for data, reference in zip([
            (entry, 1, None, (2, 13)),
            (entry, 2, (1, 13), (3, 14)),
            (leave, 3, (2, 13), (4, 14)),
            (leave, 4, (3, 14), None),
        ], expected):
            row, indent = flow_annotation(*data, indent)
            self.assertEqual((row['kind'], row['indent'], row['prefix']), reference)
        self.assertEqual(indent, 0)

    def test_flow_heading_and_labels_follow_sdk_quiet_semantics(self):
        probe = dict(id=52, provider='syscall', function='sceKernelDelayThread', name='entry')
        flow = dict(kind='entry', indent=0, prefix=' => ')
        heading, row = probe_display(0, probe, flow, first=True, quiet=True)
        self.assertEqual(heading, 'CPU FUNCTION' + ' ' * 33 + '\n')
        self.assertEqual(row, '  0  => sceKernelDelayThread' + ' ' * 18)
        flow = dict(kind='none', indent=2, prefix='| ')
        _, duplicate = probe_display(0, probe, flow, first=False, quiet=False)
        self.assertEqual(duplicate, '  0   | sceKernelDelayThread:entry' + ' ' * 12)
        self.assertEqual(probe_display(0, probe, None, first=True, quiet=True), ('', ''))

    def test_flow_and_quiet_flags_use_stock_option_presence_and_argv_order(self):
        self.assertEqual(trace_option('flowindent=0'), (11, 1))
        self.assertEqual(trace_option('quiet=0'), (12, 1))
        self.assertEqual(trace_option('flowindent='), (11, 0))
        self.assertEqual(verify_program(options_dof({11: 0, 12: 0}), options_only=True)[1], {11: 1, 12: 1})
        with TemporaryDirectory() as name:
            program = Path(name) / 'test.dof'
            program.write_bytes(Dof().image())
            argv = ['dtrace_script.py', '--socket', '/tmp/test.sock', '--dof', str(program),
                    '-F', '-q', '-x', 'flowindent=off']
            with patch.object(sys, 'argv', argv), patch('dtrace_script.Dtracep'), patch('dtrace_script.trace') as runner:
                main()
            self.assertEqual(runner.call_args.args[6], {11: 0, 12: 1})

    def test_aggpercpu_is_a_bare_host_option(self):
        self.assertEqual(trace_option('aggpercpu'), ('aggpercpu', True))
        with self.assertRaisesRegex(ArgumentTypeError, 'takes no value'):
            trace_option('aggpercpu=1')
        with TemporaryDirectory() as name:
            program = Path(name) / 'test.dof'
            program.write_bytes(Dof().image())
            argv = ['dtrace_script.py', '--socket', '/tmp/test.sock', '--dof', str(program),
                    '-x', 'aggpercpu', '-x', 'aggsize=64k', '--formatter', '/tmp/dtrace-format']
            with patch.object(sys, 'argv', argv), patch('dtrace_script.Dtracep'), \
                    patch('dtrace_script.Formatter') as formatter, patch('dtrace_script.trace') as runner:
                main()
            self.assertEqual(runner.call_args.args[6], {3: 65536})
            self.assertIs(runner.call_args.kwargs['aggpercpu'], True)
            formatter.assert_called_once_with(Path('/tmp/dtrace-format'), aggpercpu=True)

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_aggpercpu_uses_the_native_cpu_slots_and_preserves_combined_values(self):
        first = RecordDescriptor(1, 8, 8, 8, 0, 0, 0)
        actions = {1: 0x701, 2: 0x702, 3: 0x703, 4: 0x706}

        def layout(identifier):
            size = 32 if identifier == 4 else 8
            return 16 + size, [first, first._replace(action=actions[identifier], offset=16, size=size)]

        snapshots = {}
        for cpu, values in ((0, (2, 7, -5)), (1, (3, 3, -3)), (3, (4, 2, -1))):
            snapshots[cpu] = b''.join(struct.pack('<I4xQq', identifier, identifier, value)
                                      for identifier, value in enumerate(values, 1))
        snapshots[0] += struct.pack('<I4xQ4q', 4, 4, 1, 0, -1, 0)
        snapshots[1] += struct.pack('<I4xQ4q', 4, 4, 1, 0, 1, 0)

        def run(aggpercpu):
            dt = Mock()
            dt.handle = 1
            dt.enable.return_value = 1
            dt.check.side_effect = lambda _, result: result
            dt.ioctl.side_effect = lambda command, _: (
                0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
            dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
            dt.aggdesc.side_effect = lambda identifier, **_: layout(identifier)
            dt.snapshot.side_effect = lambda cpu, aggregation=False: (
                0, snapshots.get(cpu, b'') if aggregation else b'', 0, 0)
            output = StringIO()
            with Formatter(Path(os.environ['DTRACE_FORMATTER']), aggpercpu=aggpercpu) as formatter, \
                    patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
                trace(dt, Dof().image(), 1, output, formatter, aggpercpu=aggpercpu)
            return [row for row in map(json.loads, output.getvalue().splitlines()) if row['kind'] == 'aggregation']

        rows = run(True)
        values = [[slot['value'] for slot in row['per_cpu']] for row in rows[:3]]
        self.assertEqual([row['value'] for row in rows[:3]], [9, 2, -1])
        self.assertEqual(values, [[2, 3, 0, 4], [7, 0, 0, 0], [-5, 0, 0, 0]])
        self.assertEqual([slot['cpu'] for slot in rows[0]['per_cpu']], [0, 1, 2, 3])
        self.assertEqual(rows[3]['sum_squares'], 1 << 64)
        self.assertEqual([slot['sum_squares'] for slot in rows[3]['per_cpu']], [(1 << 64) - 1, 1, 0, 0])
        self.assertEqual([{key: value for key, value in row.items() if key != 'per_cpu'} for row in rows],
                         run(False))

    def test_wrapped_ring_uses_first_probe_for_final_return_lookahead(self):
        dt = Mock()
        dt.handle = 1
        dt.enable.return_value = 1
        dt.check.side_effect = lambda _, result: result
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.eprobe.side_effect = lambda epid, metadata: (10 if epid == 2 else 11, 4, [])
        dt.probe.side_effect = lambda id: dict(id=id, provider='syscall', module='SceThreadmgr',
                                               function='sceKernelDelayThread', name='entry' if id == 10 else 'return')

        def snapshot(cpu, aggregation=False, *, include_oldest=False):
            if aggregation:
                return 0, b'', 0, 0
            self.assertTrue(include_oldest)
            return (0, struct.pack('<4I', 4, 2, 0, 5), 0, 0, 4) if cpu == 0 else (0, b'', 0, 0, 0)

        dt.snapshot.side_effect = snapshot
        result = StringIO()
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            trace(dt, Dof().image(), 1, result, overrides=dict(map(trace_option,
                                                                  ('bufpolicy=ring', 'flowindent'))))
        rows = list(map(json.loads, result.getvalue().splitlines()))
        self.assertEqual([(r['epid'], r['flow']['kind'], r['flow']['indent']) for r in rows[:-1]],
                         [(4, 'return', 0), (2, 'entry', 0), (5, 'none', 2)])

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_text_output_renders_scalar_fields_with_and_without_quiet(self):
        for quiet in (0, 1):
            with self.subTest(quiet=quiet), Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter:
                dt = Mock()
                dt.handle = 1
                dt.enable.return_value = 1
                dt.check.side_effect = lambda _, result: result
                dt.ioctl.side_effect = lambda command, _: (
                    0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
                dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
                dt.eprobe.return_value = (10, 8, [RecordDescriptor(1, 0, 4, 1, 0, 0, 0),
                                                 RecordDescriptor(1, 4, 4, 4, 0, 0, 0)])
                dt.probe.return_value = dict(id=10, provider='syscall', module='SceThreadmgr',
                                             function='sceKernelDelayThread', name='entry')
                dt.snapshot.side_effect = lambda cpu, aggregation=False: (
                    0, struct.pack('<2I', 2, 41) if cpu == 0 and not aggregation else b'', 0, 0)
                result, display = StringIO(), StringIO()
                with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
                    trace(dt, Dof().image(), 1, result, formatter, overrides={11: 1, 12: quiet},
                          text_output=display)
                event, _ = map(json.loads, result.getvalue().splitlines())
                self.assertEqual([field['value'] for field in event['fields']], ['', 41])
                self.assertNotIn('text', event['fields'][0])
                payload = '41' if quiet else '       41\n'
                self.assertEqual(display.getvalue(), event['flow']['heading'] + event['flow']['text'] + payload + '\n')

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_plain_display_prints_remaining_aggregates_without_extra_target_calls(self):
        layout = [RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                  RecordDescriptor(1, 4, 16, 4, 0, 0, 0),
                  RecordDescriptor(0x701, 8, 24, 8, 0, 0, 0)]
        # Exercise both an ordinary snapshot and one beyond the host formatter's
        # per-request limit. Each contains a single distinct aggregate row.
        for copies in (1, 9000):
            with self.subTest(copies=copies):
                data = struct.pack('<I4xQi4xq', 1, 7, 11, 13) * copies

                def capture(formatter=None, text=None):
                    dt = Mock(spec=Dtracep)
                    dt.handle, dt.sock = 1, Mock()
                    dt.enable.return_value = 1
                    dt.check.side_effect = Dtracep.check.__get__(dt)
                    dt.ioctl.side_effect = lambda command, _: (
                        0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
                    dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
                    dt.aggdesc.return_value = 32, layout
                    dt.snapshot.side_effect = lambda cpu, aggregation=False: (
                        0, data if cpu == 0 and aggregation else b'', 0, 0)
                    result = StringIO()
                    with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
                        trace(dt, Dof().image(), 1, result, formatter, text_output=text)
                    return dt.mock_calls, result.getvalue()

                display = StringIO()
                with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter:
                    self.assertEqual(capture(formatter, display), capture())
                self.assertEqual(display.getvalue(), f'\n {11:8d} {13 * copies:16d}\n')

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_buffered_capture_keeps_json_and_emits_native_record_and_aggregate_callbacks(self):
        scalar = RecordDescriptor(1, 4, 4, 4, 0, 0, 0)
        printf = RecordDescriptor(3, 4, 8, 4, 1, 0, 77)
        printa = RecordDescriptor(4, 8, 16, 8, 3, 7, 78)
        layout = [scalar, printf, printf._replace(offset=12, format_id=2), printa]
        agg = [scalar._replace(size=8, offset=8, alignment=8), scalar._replace(offset=16),
               RecordDescriptor(0x701, 8, 24, 8, 0, 0, 0)]
        event_data = struct.pack('<4IQ', 2, 41, 5, 6, 7)
        agg_data = struct.pack('<I4xQi4xqI4xQi4xq', 1, 7, 11, 13, 2, 8, 17, 19)

        def capture(debug=None, drops=None, callback=None, dt=None, text=None):
            if dt is None:
                dt = Mock()
            dt.handle = 1
            dt.enable.return_value = 1
            dt.check.side_effect = lambda _, result: result
            dt.ioctl.side_effect = lambda command, _: (
                0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
            dt.status.return_value = DtraceStatus(2, *([0] * 9), False, False)
            dt.eprobe.side_effect = lambda epid, **_: (10, 24, layout) if epid == 2 else (11, 4, [])
            dt.probe.side_effect = lambda identifier: dict(
                id=identifier, provider='syscall', module='SceThreadmgr',
                function='delay' if identifier == 10 else 'counts', name='entry')
            dt.aggdesc.side_effect = lambda _, include_epid=False, **kwargs: (32, agg, 7) if include_epid else (32, agg)
            dt.format_string.side_effect = {1: b'pair=%d:%d\n', 2: b'pair=%d:%d\n',
                                             3: b'key=%d count=%@d\n'}.__getitem__
            dt.snapshot.side_effect = lambda cpu, aggregation=False: (
                (0, agg_data, 0, 1) if aggregation else (0, event_data, 0, 3)) if not cpu else (0, b'', 0, 0)
            result = StringIO()
            with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter, \
                    patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)), \
                    patch('dtrace_script.uses_aggregation_consumer', return_value=True):
                trace(dt, Dof().image(), 1, result, formatter, buffered_output=debug, drop_output=drops,
                      buffered_handler=callback, text_output=text)
            return result.getvalue()

        report, drops = BytesIO(), StringIO()
        callbacks = []
        self.assertEqual(capture(report, drops), capture(callback=callbacks.append))
        blocks = report.getvalue().split(b'dtrace: >>> Called buffer handler:\n')[1:]
        self.assertEqual((len(blocks), len(callbacks)), (10, 10))
        self.assertEqual(callbacks[0]['data'], b'       41')
        self.assertEqual(callbacks[0]['record']['offset'], 4)
        self.assertEqual(callbacks[3]['probe']['function'], 'counts')
        self.assertEqual(callbacks[3]['record']['sample'], bytes.fromhex('0b 00 00 00'))
        self.assertEqual(callbacks[3]['aggregate'], dict(id=1, variable=7, records=3))
        self.assertEqual(callbacks[5]['flags'], 2)
        self.assertIn(b'dtbda_buffered => "       41\0"', blocks[0])
        self.assertIn(b'dtrd_offset => 4\n', blocks[0])
        self.assertIn(b'dtpd_func => "delay\0"', blocks[0])
        self.assertIn(b'dtbda_buffered => "pair=5:6\\n\0"', blocks[1])
        self.assertIn(b'dtrd_offset => 8\n', blocks[1])
        self.assertIn(b'dtbda_flags => 0x4 (AGGFORMAT)', blocks[2])
        self.assertIn(b'dtbda_flags => 0x1 (AGGKEY)', blocks[3])
        self.assertIn(b'dtrd_offset => 16 (data: 0b 00 00 00)', blocks[3])
        self.assertIn(b'dtpd_func => "counts\0"', blocks[3])
        self.assertIn(b'dtbda_flags => 0x2 (AGGVAL)', blocks[5])
        self.assertIn(b'dtagd_varid => 7', blocks[5])
        self.assertIn(b'dtbda_flags => 0xc (AGGFORMAT | AGGLAST)', blocks[6])
        self.assertIn(b'dtagd_id => 2', blocks[-1])
        self.assertEqual(drops.getvalue(), 'dtrace: 2 dynamic variable drops\n'
                         'dtrace: 1 aggregation drop on CPU 0\ndtrace: 3 drops on CPU 0\n')
        plain = StringIO()
        capture(text=plain)
        self.assertEqual(plain.getvalue().count('key=11 count=13\n'), 1)
        self.assertNotIn(f' {11:8d} {13:16d}\n', plain.getvalue())
        self.assertTrue(plain.getvalue().endswith(f'\n {17:8d} {19:16d}\n'))
        target = Mock()
        callback = Mock(return_value=1)
        with self.assertRaisesRegex(DtraceError, 'buffered callback requested abort'):
            capture(callback=callback, dt=target)
        callback.assert_called_once_with(callbacks[0])
        target.ioctl.assert_called_with(IOC_STOP, bytes(4))
        target.close.assert_called_once_with()
        target.sock.close.assert_called_once_with()

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_buffered_string_extent_keeps_complete_formatted_json_text(self):
        report = BytesIO()
        field = RecordDescriptor(3, 4, 4, 4, 1, 0, 3)
        with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter:
            formatter.start_buffered(report, None, None)
            formatter.buffered_probe = dict(provider='dtrace', module='', function='', name='BEGIN')
            result = formatter.render(b'value=%cZ', [field], struct.pack('<2I', 2, 0), event=(2, 0))
        self.assertEqual(result, (1, 'value=\0Z'))
        self.assertIn(b'dtbda_buffered => "value=\0"\n', report.getvalue())

    def test_setopt_applies_at_the_action_boundary_for_both_compiler_ids(self):
        for action_id in (74, 75):
            for text, enabled, native_value in ((b'true', 1, 1), (b'0', 1, 0), (b'7', 1, 7), (b'off', 0, -2)):
                with self.subTest(action_id=action_id, text=text):
                    layout = [RecordDescriptor(5, 16, 4, 4, 0, action_id, 91),
                              RecordDescriptor(5, 16, 20, 4, 0, action_id, 91),
                              RecordDescriptor(1, 4, 36, 4, 0, 0, 92)]
                    fields = [(5, b'quiet\0'.ljust(16, b'\0')), (5, text.ljust(16, b'\0')),
                              (1, struct.pack('<i', -7))]
                    settings = {}
                    formatter = Mock()
                    formatter.render.return_value = (1, '-7')
                    callback = Mock(return_value=None)
                    rows = event_fields(9, 40, layout, fields, None, formatter, runtime_options=settings,
                                        render_trace=True, on_option=callback)
                    expected = dict(name='quiet', previous=None, value=enabled, native_previous=-2,
                                    native_value=native_value)
                    self.assertEqual(settings, {12: enabled})
                    self.assertEqual(rows[0]['setopt'], expected)
                    self.assertEqual(rows[2]['text'], '-7')
                    formatter.option.assert_called_once_with(12, enabled)
                    self.assertEqual(formatter.mock_calls[0], call.option(12, enabled))
                    callback.assert_called_once_with(expected)

    def test_setopt_callback_preserves_previous_raw_value_and_logical_state(self):
        layout = [RecordDescriptor(5, 16, 4, 4, 0, 74, 91), RecordDescriptor(5, 16, 20, 4, 0, 74, 91)]
        settings, native = {12: 1}, {12: 7}
        observed = []
        for text in (b'0', b'off', b'true'):
            fields = [(5, b'quiet'.ljust(16, b'\0')), (5, text.ljust(16, b'\0'))]
            event_fields(9, 36, layout, fields, None, None, runtime_options=settings,
                         display_values=native, on_option=observed.append)
        self.assertEqual(observed, [
            dict(name='quiet', previous=1, value=1, native_previous=7, native_value=0),
            dict(name='quiet', previous=1, value=0, native_previous=0, native_value=-2),
            dict(name='quiet', previous=0, value=1, native_previous=-2, native_value=1),
        ])

    def test_option_callback_abort_honors_sdk_and_legacy_values(self):
        for callback_result in (-1, 1):
            with self.subTest(callback_result=callback_result):
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 1
                dt.check.side_effect = Dtracep.check.__get__(dt)
                dt.ioctl.side_effect = lambda command, _: (
                    0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
                dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
                layout = [RecordDescriptor(5, 16, 4, 4, 0, 74, 91),
                          RecordDescriptor(5, 16, 20, 4, 0, 74, 91),
                          RecordDescriptor(1, 4, 36, 4, 0, 0, 92)]
                event = (struct.pack('<I', 1) + b'quiet'.ljust(16, b'\0')
                         + b'0'.ljust(16, b'\0') + struct.pack('<I', 41))
                dt.eprobe.return_value = (10, len(event), layout)
                probe = dict(id=10, provider='dtrace', module='', function='', name='BEGIN')
                dt.probe.return_value = probe
                dt.snapshot.side_effect = lambda cpu, aggregation=False: (
                    0, event if cpu == 0 and not aggregation else b'', 0, 0)
                handler = Mock(return_value=callback_result)
                formatter = Mock()
                output = StringIO()
                now = iter((0, 0, 0, 0, 0, 1_000_000_000))
                with patch('dtrace_script.time.monotonic_ns', side_effect=lambda: next(now, 1_000_000_000)), \
                        self.assertRaisesRegex(DtraceError, 'option_change callback requested abort'):
                    trace(dt, Dof().image(), 1, output, formatter, option_handler=handler)
                handler.assert_called_once_with(dict(kind='option_change', cpu=0, epid=1, probe_id=10,
                                                     probe=probe, name='quiet', previous=None, value=1,
                                                     native_previous=-2, native_value=0))
                formatter.option.assert_called_once_with(12, 1)
                formatter.render.assert_not_called()
                self.assertEqual(output.getvalue(), '')
                self.assertEqual(dt.ioctl.call_args_list.count(call(IOC_STOP, bytes(4))), 1)
                dt.close.assert_called_once_with()
                dt.sock.close.assert_called_once_with()

    def test_sample_drop_output_reports_drops_without_extra_status_request(self):
        dt = Mock(spec=Dtracep)
        dt.handle, dt.sock = 1, Mock()
        dt.enable.return_value = 1
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)._replace(dynamic_drops=12)
        snapshot_drops = {(3, True): 4, (1, False): 1}
        dt.snapshot.side_effect = lambda cpu, aggregation=False: (
            0, b'', 0, snapshot_drops.get((cpu, aggregation), 0))
        output, warnings = StringIO(), StringIO()
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            self.assertEqual(trace(dt, Dof().image(), 1, output, overrides={12: 1},
                                   sample_drop_output=warnings), 0)
        dt.status.assert_called_once_with()
        self.assertEqual(dt.snapshot.call_count, 8)
        self.assertEqual(warnings.getvalue(), 'dtrace: 12 dynamic variable drops\n'
                         'dtrace: 4 aggregation drops on CPU 3\n'
                         'dtrace: 1 drop on CPU 1\n')
        summary = json.loads(output.getvalue())
        self.assertEqual((summary['drops'], summary['aggregation_drops']), (1, 4))
        self.assertEqual(summary['stop_reason'], 'timeout')

    def test_drop_callback_can_abort_without_requesting_display_diagnostics(self):
        dt = Mock()
        dt.handle = 1
        dt.enable.return_value = 1
        dt.check.side_effect = lambda _, result: result
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)._replace(dynamic_drops=3)
        callback = Mock(return_value=1)
        output = StringIO()
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)), \
                self.assertRaisesRegex(DtraceError, 'drop callback requested abort'):
            trace(dt, Dof().image(), 1, output, drop_handler=callback)
        callback.assert_called_once_with(dict(kind='drop', tag='DTRACEDROP_DYNAMIC', count=3, total=3))
        self.assertEqual(output.getvalue(), '')
        dt.ioctl.assert_called_with(IOC_STOP, bytes(4))
        dt.close.assert_called_once_with()
        dt.sock.close.assert_called_once_with()

    def test_rawbytes_requires_a_formatter_to_change_display(self):
        self.assertEqual(trace_option('rawbytes=0'), (20, 1))
        self.assertEqual(trace_option('rawbytes=off'), (20, 0))
        self.assertEqual(verify_program(options_dof({20: (1 << 64) - 2}))[1], {20: 0})
        dt = Mock()
        dt.handle = None
        with self.assertRaisesRegex(ValueError, 'rawbytes requires --formatter'):
            trace(dt, Dof().image(), 1, StringIO(), overrides={20: 1})
        dt.hello.assert_not_called()
        dt.open.assert_not_called()

    def test_destructive_option_preserves_the_stock_zero_valued_opt_in(self):
        self.assertEqual(trace_option('destructive'), (18, 0))
        self.assertEqual(trace_option('destructive=0'), (18, 0))
        self.assertEqual(verify_program(options_dof({18: 0}))[1], {18: 0})
        with self.assertRaisesRegex(ArgumentTypeError, 'Omit destructive'):
            trace_option('destructive=off')

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_rawbytes_changes_at_the_action_boundary_and_keeps_explicit_printf(self):
        string = b'saved trace sample\0'.ljust(24, b'\0')
        names = [(1, string), (5, b'rawbytes'), (5, b'true'), (1, string),
                 (5, b'rawbytes'), (5, b'off'), (1, string), (3, struct.pack('<i', -7))]
        fields = [(action, raw.ljust(24, b'\0') if action == 5 else raw) for action, raw in names]
        layout = [RecordDescriptor(action, len(raw), 4 + 24 * index, 4, int(action == 3),
                                   74 if action == 5 else 0, 90 + index // 3)
                  for index, (action, raw) in enumerate(fields)]
        for first in (1, 4):
            layout[first + 1] = layout[first + 1]._replace(uarg=layout[first].uarg)
        with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter:
            rows = event_fields(9, 176, layout, fields, lambda _: b'num=%d', formatter,
                                runtime_options={}, render_trace=True)
        self.assertEqual(rows[0]['text'], '  ' + 'saved trace sample'.ljust(33))
        self.assertEqual(rows[0]['text'], rows[6]['text'])
        self.assertIn('61 76 65 64 20 74 72 61', rows[3]['text'])
        self.assertIn('0123456789abcdef', rows[3]['text'])
        self.assertEqual(rows[7]['text'], 'num=-7')

    def test_optional_library_fault_handler_continues_after_invalid_setopt(self):
        layout = [RecordDescriptor(5, 16, 4, 4, 0, 74, 91),
                  RecordDescriptor(5, 16, 20, 4, 0, 74, 91),
                  RecordDescriptor(1, 4, 36, 4, 0, 0, 92)]
        fields = [(5, b'bufsize\0'.ljust(16, b'\0')), (5, b'4k\0'.ljust(16, b'\0')),
                  (1, struct.pack('<I', 23))]
        with self.assertRaisesRegex(DtraceError, 'cannot change'):
            event_fields(9, 40, layout, fields, None, None, runtime_options={})
        report = Mock()
        settings = {}
        rows = event_fields(9, 40, layout, fields, None, None, runtime_options=settings,
                            on_library_fault=report)
        report.assert_called_once_with("DTrace setopt() cannot change 'bufsize' during capture")
        self.assertEqual(settings, {})
        self.assertEqual(rows[2]['value'], 23)

    def test_aggregate_sort_flags_and_positions_accept_stock_runtime_values(self):
        for name, option in (('aggsortkey', 23), ('aggsortrev', 24), ('aggsortpos', 25), ('aggsortkeypos', 26)):
            with self.subTest(name=name):
                self.assertEqual(trace_option(name), (option, 0))
                self.assertEqual(trace_option(f'{name}=0'), (option, 0))
                self.assertEqual(trace_option(f'{name}=yes'), (option, 1))
                self.assertEqual(trace_option(f'{name}=off'), (option, -2))
                self.assertEqual(trace_option(f'{name}='), (option, -2))
                self.assertEqual(trace_option(f'{name}=0x7fffffffffffffff'), (option, 2**63 - 1))
                for invalid in ('-2', '0x8000000000000000'):
                    with self.assertRaises(ArgumentTypeError):
                        trace_option(f'{name}={invalid}')
        native = options_dof({23: 0, 24: 2**64 - 2, 25: 1, 26: 2**63 - 1})
        self.assertEqual(verify_program(native, options_only=True)[1], {23: 0, 24: -2, 25: 1, 26: 2**63 - 1})

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_trace_emits_aggregation_snapshots_in_requested_native_order(self):
        keys = [RecordDescriptor(1, 8, 8, 8, 0, 0, 0), RecordDescriptor(1, 4, 16, 4, 0, 0, 0),
                RecordDescriptor(1, 4, 20, 4, 0, 0, 0), RecordDescriptor(0x705, 8, 24, 8, 0, 0, 0)]
        sample = b''.join(struct.pack('<I4xQIIq', 1, 4, left, right, value)
                          for left, right, value in [(3, 2, 5), (2, 3, 5), (1, 1, 4)])

        def run(*options):
            dt = Mock()
            dt.handle = 1
            dt.enable.return_value = 1
            dt.check.side_effect = lambda _, result: result
            dt.ioctl.side_effect = lambda command, _: (
                0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
            dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
            dt.aggdesc.return_value = 32, keys
            dt.snapshot.side_effect = lambda cpu, aggregation=False: (
                0, sample if cpu == 0 and aggregation else b'', 0, 0)
            output = StringIO()
            with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter, \
                    patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
                trace(dt, Dof().image(), 1, output, formatter, overrides=dict(map(trace_option, options)))
            runtime_options = dt.enable.call_args.args[0]
            self.assertTrue({23, 24, 25, 26}.isdisjoint(verify_program(runtime_options, options_only=True)[1]))
            return [(row['keys'][0]['value'], row['value']) for row in map(json.loads, output.getvalue().splitlines())
                    if row['kind'] == 'aggregation']

        self.assertEqual(run(), [(1, 4), (2, 5), (3, 5)])
        self.assertEqual(run('aggsortpos=1'), run())
        self.assertEqual(run('aggsortkey=0', 'aggsortkeypos=1', 'aggsortrev=0'), [(2, 5), (3, 5), (1, 4)])
        self.assertEqual(run('aggsortkeypos=1'), [(1, 4), (3, 5), (2, 5)])
        self.assertEqual(run('aggsortkey=0', 'aggsortkeypos=2147483647'), run())
        self.assertEqual(run('aggsortrev=off'), run())

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_native_formatter_applies_joined_sort_positions_and_stack_indent(self):
        key = RecordDescriptor(1, 4, 16, 4, 0, 0, 0)
        aggregate = [RecordDescriptor(1, 8, 8, 8, 0, 0, 0), key, key._replace(offset=20),
                     RecordDescriptor(0x705, 8, 24, 8, 0, 0, 0)]
        samples = [(3, 2, 4, 60), (2, 3, 5, 40), (1, 1, 1, 50)]
        data = b''.join(struct.pack('<I4xQiiq', agg, agg + 6, first, second, value)
                        for first, second, left, right in samples for agg, value in ((1, left), (2, right)))
        action = RecordDescriptor(4, 8, 8, 8, 1, 7, 123)
        group = [action, action._replace(offset=16, arg=8)]
        value = struct.pack('<I4xQQ', 3, 7, 8)
        with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter:
            formatter.snapshot(data, {1, 2}, lambda _: (32, aggregate))
            formatter.option(23, 0)  # aggsortkey is enabled by numeric zero.
            formatter.option(26, 1)  # aggsortkeypos
            formatter.option(24, 0)  # aggsortrev is enabled by numeric zero.
            consumed, text = formatter.render(b'%d %d %@d %@d\n', group, value, event=(3, 0))
            self.assertEqual(consumed, 2)
            self.assertEqual(text.splitlines(), ['2 3 5 40', '3 2 4 60', '1 1 1 50'])

            formatter.option(23, -2)
            formatter.option(24, -2)
            formatter.option(25, 1)  # aggsortpos
            _, text = formatter.render(b'%d %d %@d %@d\n', group, value, event=(3, 1))
            self.assertEqual(text.splitlines(), ['2 3 5 40', '1 1 1 50', '3 2 4 60'])
            formatter.option(25, 2**63 - 1)
            _, text = formatter.render(b'%d %d %@d %@d\n', group, value, event=(3, 2))
            self.assertEqual(text.splitlines(), ['1 1 1 50', '3 2 4 60', '2 3 5 40'])

            formatter.option(19, 3)  # stackindent
            stack = RecordDescriptor(0x101, 24, 8, 8, 0, 2, 0)
            result = formatter.render_stack(stack, struct.pack('<3Q', 0x10006, 0x81000109, 0), event=(4, 0))
            self.assertEqual([line for line in result.splitlines() if line.strip()], ['   0x81000109'])

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_native_type_names_and_stackindent_reset(self):
        with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter:
            self.assertEqual(formatter.type_name('uint32_t'), 'uint32_t')
            self.assertEqual(formatter.type_name('undocumented_vita_argument'), '(unknown)')
            stack = RecordDescriptor(0x101, 24, 8, 8, 0, 2, 0)
            raw = struct.pack('<3Q', 0x10006, 0x81000109, 0)
            for i, (option, expected) in enumerate(((0, 0), (17, 17), (-2, 14))):
                formatter.option(19, option)
                text = formatter.render_stack(stack, raw, event=(5, i))
                self.assertEqual(text, '\n' + ' ' * expected + '0x81000109\n')

    def test_hardware_buffer_interleaves_cores_and_preserves_the_complete_prefix(self):
        core1 = 0x80400000
        core2 = 0x80600000
        unrelated = 0xb8400000
        prefix = pa_block(
            65535, (0x7e, (200, 0, core1, 0xa0000005)),
            (0x7d, (core2, 0xa0000004, core1, 0x44434241)),
            (0x7d, (unrelated, 0x11111111, core2, 0x33323130)),
        )
        second = pa_block(0, (0x7c, (core1, 0xbbaa9945, 0, 0)),
                          (0x7c, (core2, 0xa0000018, 0, 0)))
        buffers, details = decode_hardware(prefix + second, 4096)
        self.assertEqual(tuple(map(bytes, buffers)), (b'', b'ABCDE', b'0123', b''))
        self.assertEqual(details, dict(gaps=0, incomplete_cpus=[2], cpu_bytes=[0, 5, 4, 0]))
        _, details = decode_hardware(prefix + pa_block(1), 4096)
        self.assertEqual(details, dict(gaps=1, incomplete_cpus=[0, 1, 2, 3],
                                       cpu_bytes=[0, 0, 4, 0]))

    def test_hardware_policy_uses_stock_pamp_order_and_records(self):
        pamp = Mock()
        pamp.stopped = 0
        values = (((2, 50),), ((2, 51), (3, 99)), ((2, 52),), ((1, 39), (2, 53)))
        blocks = []
        for cpu, records in enumerate(values):
            source = 0x80200000 + cpu * 0x200000
            blocks.append(pa_block(cpu, (0x7e, (100, 0, source, 0xa0000000 | (len(records) * 8))),
                                   *((0x7d, (source, epid, source, value)) for epid, value in records)))
        raw = b''.join(blocks)
        pamp.words.side_effect = [(len(raw),), (0, len(raw), 0)]
        pamp.download.side_effect = lambda output, _: output.write(raw)
        hw = HardwareCapture(pamp)
        dt = Mock(spec=Dtracep)
        dt.sock, dt.handle = Mock(), 1
        dt.enable.return_value = 1
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.ioctl.side_effect = lambda command, _: (0, {
            IOC_CONF: struct.pack('<4I', 2, 8, 8, 1),
            IOC_GO: struct.pack('<i', 3), IOC_STOP: struct.pack('<i', 1),
        }[command])
        exiting = DtraceStatus(*([0] * 10), False, True)
        final = exiting._replace(errors=2)
        dt.status.side_effect = (exiting, final)
        dt.snapshot.return_value = (0, b'', 0, 0)
        dt.eprobe.side_effect = lambda epid, **_: (epid, 8, [RecordDescriptor(1, 4, 4, 4, 0, 0, 0)])
        dt.probe.side_effect = {
            1: dict(provider='dtrace', name='BEGIN'), 2: dict(provider='profile', name='profile-79'),
            3: dict(provider='dtrace', name='END'),
        }.__getitem__
        ordered = Mock()
        ordered.attach_mock(dt, 'dt')
        ordered.attach_mock(pamp, 'pamp')
        output = StringIO()
        with patch('dtrace_script.time.monotonic_ns', return_value=0):
            result = trace(dt, Dof().image(), 1, output, overrides=dict([trace_option('bufpolicy=fill_hw')]),
                           hardware_context=lambda: nullcontext(hw))
        self.assertEqual(result, 0)
        *events, summary = map(json.loads, output.getvalue().splitlines())
        self.assertEqual([(row['cpu'], row['fields'][0]['value']) for row in events],
                         [(0, 50), (2, 52), (3, 39), (3, 53), (1, 51), (1, 99)])
        self.assertEqual(summary['hardware_trace']['cpu_bytes'], [8, 16, 8, 16])
        self.assertEqual(summary['native_status'], final._asdict())
        self.assertEqual(summary['errors'], 2)
        self.assertIsNone(summary['drops'])
        self.assertEqual(pamp.request.call_args_list, [call(3, 0, 0, len(raw), 0, 0, 0),
                                                       call(12, 0xffff, 0xffff, 0, 0, 0, 0), call(6)])
        self.assertEqual(dt.snapshot.call_args_list, [call(cpu, aggregation=True) for cpu in range(4)])
        entries = ordered.mock_calls
        initial_status, final_status = [i for i, entry in enumerate(entries) if entry == call.dt.status()]
        checkpoints = [entries.index(call.pamp.request(6)), entries.index(call.dt.ioctl(IOC_GO, bytes(4))),
                       initial_status, entries.index(call.dt.ioctl(IOC_STOP, bytes(4))),
                       entries.index(call.pamp.stop()), final_status, entries.index(call.dt.snapshot(
                           0, aggregation=True))]
        download = next(i for i, entry in enumerate(entries) if entry[0] == 'pamp.download')
        self.assertEqual(checkpoints + [download], sorted(checkpoints + [download]))

    def test_hardware_compact_packet_uses_capture_relative_word(self):
        raw = pa_block(0, (0x7f, (0, 0, 0, 0x0b434241)))
        buffers, details = decode_hardware(raw, 4096)
        self.assertEqual(tuple(map(bytes, buffers)), (b'', b'', b'ABC', b''))
        self.assertEqual(details, dict(gaps=0, incomplete_cpus=[], cpu_bytes=[0, 0, 3, 0]))


if __name__ == '__main__':
    unittest.main()
