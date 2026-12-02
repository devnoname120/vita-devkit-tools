from io import BytesIO, StringIO
from contextlib import contextmanager, nullcontext
from argparse import ArgumentTypeError
import errno
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import shlex
import signal
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'profile'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dtrace_script import (ActiveCompilerVersion, ActiveCtfFiles, AggregationOrder, Aggregations, CaptureOptionUnresolved,
                           DTRACEACT_SYSTEM, Formatter,
                           PollSchedule, StackSymbols,
                           address_text, bind_user_symbols, capture_source,
                           compiled_aggregation_tokens, compiled_string_sizes, drop_message, elf_search_paths,
                           event_fields, fault_message, find_process_symbols, flow_annotation, interrupt_capture,
                           list_probes, main, matches_aggregation_key, options_dof,
                           override_layout_options, pin_probe_ids, probe_display, probe_report,
                           probe_report_attributes, profile_selectors, read_host_options, saved_option_rows, selector_program,
                           runtime_setting, trace, trace_option, user_symbol_binding, verify_program)
from dtrace_hw import HardwareCapture, decode_hardware
from vita_prof import (AGGDESC, BUFDESC, CMD_UPLOAD, CTF_K_INTEGER, DIF_OP_RET, DIF_OP_SETX, DIF_TF_BYREF,
                       DIF_TYPE_CTF, DIF_TYPE_STRING,
                       DOF_HEADER, DOF_SECTION,
                       DOF_SECT_ACTDESC, DOF_SECT_ECBDESC, DOF_SECT_PROBEDESC, DOF_SECT_STRTAB, DOF_SECIDX_NONE,
                       Dof, DTRACEOPT_AGGSIZE, DtraceError,
                       DtraceIoctlError, Dtracep, DtraceStatus, IOC_AGGDESC, IOC_AGGSNAP, IOC_BUFSNAP, IOC_CONF, IOC_ENABLE,
                       IOC_GO, IOC_STATUS, IOC_STOP, RECDESC,
                       RecordDescriptor, dif, error_dof, ioctl_cmd, profile_dof)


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
    def test_system_records_are_inert_and_keep_following_trace(self):
        pattern = b'record metadata: %d %s'
        formats = {1: b'output %d', 2: pattern, 3: pattern, 4: b'literal label %%'}
        layout = [
            RecordDescriptor(3, 4, 4, 4, 1, 0, 81),
            RecordDescriptor(DTRACEACT_SYSTEM, 4, 8, 4, 2, 0, 82),
            RecordDescriptor(DTRACEACT_SYSTEM, 16, 12, 4, 3, 0, 82),
            RecordDescriptor(DTRACEACT_SYSTEM, 8, 32, 8, 4, 0, 83),
            RecordDescriptor(1, 4, 40, 4, 0, 0, 84),
        ]
        payload = [struct.pack('<I', 17), struct.pack('<I', 41), b'data\x00padding\xff'.ljust(16, b'\0'),
                   bytes(8), struct.pack('<I', 42)]
        fields = [(desc.action, raw) for desc, raw in zip(layout, payload)]

        mock_formatter = Mock()
        for formatter in (None, mock_formatter):
            with self.subTest(formatted=formatter is not None):
                mock_formatter.render.side_effect = [(1, 'output 17'), (1, '42')]
                mock_formatter.render_system.side_effect = [
                    (2, 'record metadata: 41 data'),
                    (1, 'literal label %'),
                ]
                rows = event_fields(9, 44, layout, fields, formats.get, formatter,
                                    render_trace=formatter is not None)
                self.assertEqual([row['action'] for row in rows], [desc.action for desc in layout])
                one = rows[1]
                self.assertEqual(one['format'], pattern.decode())
                expected_one = dict(format_hex=pattern.hex(), records=[
                    dict(value=41, raw_hex=payload[1].hex()),
                    dict(value=payload[2].hex(), raw_hex=payload[2].hex()),
                ])
                expected_two = dict(format_hex=formats[4].hex(),
                                    records=[dict(value=0, raw_hex=bytes(8).hex())])
                if formatter is not None:
                    expected_one['command'] = 'record metadata: 41 data'
                    expected_two['command'] = 'literal label %'
                self.assertEqual(one['system'], expected_one)
                self.assertNotIn('system', rows[2])
                self.assertEqual(rows[2]['value'], payload[2].hex())
                self.assertEqual(rows[3]['system'], expected_two)
                self.assertNotIn('text', one)
                self.assertNotIn('text', rows[3])
                self.assertEqual(rows[4]['value'], 42)

        printf, scalar = mock_formatter.render.call_args_list
        self.assertEqual(printf.args[:2], (formats[1], layout[:1]))
        self.assertEqual(printf.args[2][8:40], bytes(32))
        self.assertEqual((scalar.args[1][0].action, scalar.args[2][8:]), (1, payload[-1]))
        self.assertEqual(rows[-1]['text'], '42')
        first_sys, second_sys = mock_formatter.render_system.call_args_list
        self.assertEqual(first_sys.args[:2], (pattern, layout[1:3]))
        self.assertEqual(first_sys.args[2][4:8], bytes(4))
        self.assertEqual(first_sys.args[2][8:28], payload[1] + payload[2])
        self.assertEqual(first_sys.args[2][28:], bytes(16))
        self.assertEqual(second_sys.args[:2], (formats[4], layout[3:4]))
        self.assertEqual(second_sys.args[2][4:32], bytes(28))

    def test_system_records_refuse_malformed_formats_and_operands(self):
        first = RecordDescriptor(DTRACEACT_SYSTEM, 4, 4, 4, 1, 0, 42)
        second = RecordDescriptor(DTRACEACT_SYSTEM, 4, 8, 4, 2, 0, 42)
        descriptors = [first, second]
        field = DTRACEACT_SYSTEM, b'data'
        cases = (
            ([first._replace(format_id=0), second], [field, field], {}, 'Invalid DTrace system'),
            (descriptors, [field, field], {1: b'bad\0format'}, 'Invalid DTrace system'),
            (descriptors, [field, field], {1: b'one', 2: b'two'}, 'Inconsistent DTrace system'),
            (descriptors, [field], {1: b'same', 2: b'same'}, 'Truncated DTrace system'),
            (descriptors, [field, (DTRACEACT_SYSTEM, b'x')], {1: b'same', 2: b'same'}, 'Invalid DTrace system'),
        )
        for layout, fields, formats, error in cases:
            with self.subTest(error=error, formats=formats):
                formatter = Mock()
                with self.assertRaisesRegex(DtraceError, error):
                    event_fields(9, 12, layout, fields, formats.get, formatter)
                self.assertEqual(formatter.mock_calls, [])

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

    def test_address_actions_resolve_verified_module_padding_without_borrowing_process_symbols(self):
        base = 0x81000250
        gap = base + 0x10
        symbols = StackSymbols(
            [(base, base + 8, 'kernel', 'entry')],
            [(14, base, base + 8, 'first', 'mark')],
            module_ranges=[(None, base, base + 0x28, 'kernel'),
                           (14, base, base + 0x28, 'first'), (23, base, base + 0x28, 'second'),
                           (24, base, base + 0x28, 'unproven'), (24, base, base + 0x20, 'overlap')],
        )
        cases = (
            (0x402, struct.pack('<Q', gap), f'kernel`{gap:#x}'),
            (0x403, struct.pack('<Q', gap), 'kernel'),
            (0x103, struct.pack('<QQ', 14, gap), f'first`{gap:#x}'),
            (0x104, struct.pack('<QQ', 23, gap), 'second'),
            (0x105, struct.pack('<QQ', 23, gap), f'second`{gap:#x}'),
        )
        for action, raw, expected in cases:
            with self.subTest(action=action):
                desc = RecordDescriptor(action, len(raw), 8, 8, 0, 0, 0)
                row, = event_fields(9, 8 + len(raw), [desc], [(action, raw)], None, None, symbols)
                self.assertEqual(row['text'], f'  {expected:<50}')
                self.assertEqual(row['address'], gap)
        for pid in (0, 24, 25):
            raw = struct.pack('<QQ', pid, gap)
            self.assertEqual(address_text(0x105, raw, symbols), f'  {gap:#x}'.ljust(52))

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_linked_address_aggregation_renders_module_only_ranges_with_native_fallback(self):
        base = 0x81000250
        gap = base + 0x10
        payload = bytearray()
        layouts = {}
        for identifier, action, key in ((1, 0x402, struct.pack('<Q', gap)),
                                        (2, 0x403, struct.pack('<Q', gap)),
                                        (3, 0x105, struct.pack('<QQ', 23, gap))):
            extent = 24 + len(key)
            layouts[identifier] = extent, [
                RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                RecordDescriptor(action, len(key), 16, 8, 0, 0, 0),
                RecordDescriptor(0x701, 8, 16 + len(key), 8, 0, 0, 0),
            ]
            payload.extend(struct.pack('<I4xQ', identifier, identifier) + key + struct.pack('<Q', 1))
        with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter:
            formatter.symbols([(base, base + 8, 'kernel', 'entry')],
                              scoped=[[23, base, base + 8, 'second', 'mark']],
                              module_ranges=[(None, base, base + 0x28, 'kernel'),
                                             (23, base, base + 0x28, 'second')])
            formatter.snapshot(bytes(payload), set(layouts), layouts.__getitem__)
            for variable, pattern, expected in ((1, None, f'kernel`{gap:#x}'),
                                                 (2, None, 'kernel'),
                                                 (3, b'%A %@llu\n', f'second`{gap:#x}')):
                action = RecordDescriptor(4, 8, 8, 8, variable if pattern else 0, 0, variable)
                _, rendered = formatter.render(pattern, [action], struct.pack('<I4xQ', 7, variable),
                                               event=(7, variable))
                self.assertEqual(rendered.split(), [expected, '1'])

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
            module_ranges = []
            rows, provenance = find_process_symbols(dt, [(pid, None), (pid, 'fixture.self')], roots,
                                                    module_ranges=module_ranges)
            self.assertEqual(len(rows), 2)
            self.assertEqual(provenance, [dict(pid=pid, module_id=module['id'], module=module['name'],
                                               elf=str(correct.resolve()), sha256=digest.hex(),
                                               fingerprint=fingerprint, text_base=0x81041000)])
            labels = StackSymbols(processes=rows, module_ranges=module_ranges)
            self.assertEqual(labels.label(pid, 0x81041001), 'fixture.velf`first')
            self.assertEqual(labels.label(pid, 0x81080001), 'fixture.velf`second')
            self.assertIsNone(labels.label(pid + 1, 0x81041001))
            self.assertIsNone(labels.label(pid, 0x8104103f))
            self.assertEqual(labels.module(pid, 0x8104103f), 'fixture.velf')
            self.assertIsNone(labels.module(pid + 1, 0x8104103f))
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
            resolve.assert_called_once_with(dt, [(0x51, 'fixture')], (root,), explicit=[], module_ranges=[])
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
            flags = ['-x', 'cpp', '-x', 'incdir=include directory', '-x', 'define=PHASE=1',
                     '-x', 'undef=PHASE', '-x', 'define=PHASE=2',
                     '-x', 'linkmode=dynamic', '-x', 'iregs=8', '-x', 'tregs=8', '-x', 'strip',
                     '-x', 'libdir=first library', '-x', 'version=1.1', '-x', 'errtags',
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

    def test_capture_options_obey_stock_value_spellings_and_setup_limits(self):
        for spec, expected in (
                ('bufresize=manual', (9, 1)), ('aggsize=010k', (3, 8192)), ('aggsize', (3, 0)),
                ('cpu= +0x2', (8, 2)), ('nspec', (5, 0)), ('quiet=-0', (12, 1)),
                ('stackindent= +010', (19, 8))):
            with self.subTest(spec=spec):
                self.assertEqual(trace_option(spec), expected)
        for spec in ('bufresize=MANUAL', 'bufpolicy=FILL', 'bufsize=1_024', 'quiet=0b1',
                     'stackindent=1_2', 'nspec=8 '):
            with self.subTest(spec=spec), self.assertRaisesRegex(ArgumentTypeError, 'Invalid value for specified option'):
                trace_option(spec)
        with self.assertRaisesRegex(ArgumentTypeError, '512 KiB'):
            trace_option('bufsize=1m')
        for spec in ('ldpath=/unused', 'ctypes=unused', 'linktype=elf'):
            with self.subTest(spec=spec), self.assertRaisesRegex(ArgumentTypeError, 'a detached compiler option'):
                trace_option(spec)

    def test_host_companion_selects_display_and_per_cpu_before_opening_capture(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'program.d'
            source.write_text('#pragma D option aggpercpu\n#pragma D option droptags\n'
                              'BEGIN { @samples = count(); }\n')
            options = root / 'host-options'
            program = root / 'program.dof'
            program.write_bytes(Dof().image())
            options.write_bytes(b'droptags\naggpercpu\nversion=1.4.1\n')
            base = ['dtrace_script.py', '--socket', '/unused']
            script = [*base, '--script', str(source), '--compiler', 'dtrace-compile']
            precompiled = [*base, '--dof', str(program), '--host-options', str(options)]

            def compile_program(command, *, check, env):
                self.assertTrue(check)
                Path(command[-1]).write_bytes(program.read_bytes())
                Path(env['PSP2_DTRACE_HOST_OPTIONS_OUT']).write_bytes(options.read_bytes())

            for argv in (script, precompiled):
                with (self.subTest(argv=argv), patch.object(sys, 'argv', [*argv, '--formatter', '/unused/formatter']),
                      patch('dtrace_script.Dtracep'), patch('dtrace_script.Formatter') as formatter,
                      patch('dtrace_script.atexit.register') as register,
                      patch('dtrace_script.subprocess.run', side_effect=compile_program),
                      patch('dtrace_script.trace') as capture):
                    main()
                formatter.assert_called_once_with(Path('/unused/formatter'), aggpercpu=True)
                register.assert_not_called()
                self.assertEqual(capture.call_args.args[6], {})
                self.assertTrue(capture.call_args.kwargs['aggpercpu'])
                self.assertTrue(capture.call_args.kwargs['drop_tags'])
                self.assertEqual(capture.call_args.kwargs['initial_language_version'], (1, 4, 1))
            with (patch.object(sys, 'argv', script), patch.object(sys, 'stderr', StringIO()) as error,
                  patch('dtrace_script.Dtracep') as target,
                  patch('dtrace_script.subprocess.run', side_effect=compile_program), self.assertRaises(SystemExit)):
                main()
            self.assertIn('Source option aggpercpu requires --formatter', error.getvalue())
            target.assert_not_called()
            for invalid in (b'aggpercpu', b'droptags\nextra\n', b'core\ncore\n',
                            b'version=1.0.0\nversion=1.1.0\n', b'version=1.4\n'):
                options.write_bytes(invalid)
                with (self.subTest(invalid=invalid), patch.object(sys, 'argv', precompiled),
                      patch('dtrace_script.Dtracep') as target, patch('dtrace_script.atexit.register') as register,
                      self.assertRaisesRegex(ValueError, 'Invalid DTrace host options')):
                    main()
                target.assert_not_called()
                register.assert_not_called()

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

    def test_saved_probes_render_stock_tables_without_target_access(self):
        attributes = dict(name='Private', data='Private', dependency='Unknown')
        provider = dict(attributes={field: attributes for field in ('provider', 'module', 'function', 'name', 'args')})
        first = dict(id=40, provider='fixture', module='', function='trace', name='start', provider_info=provider,
                     arguments=[dict(index=0, mapping=1, native_type='int', translated_type='fixture_t')])
        second = dict(first, id=41, name='end', arguments=[])
        missing = dict(id=42, provider='fixture', module='', function='trace', name='missing', provider_info=provider,
                       arguments_error=0x80010016)
        rows = [first, second, missing]
        heading = '%5s %10s %17s %33s %s\n' % ('ID', 'PROVIDER', 'MODULE', 'FUNCTION', 'NAME')
        row = '%5d %10s %17s %33s %s\n'
        lines = [row % (probe['id'], 'fixture', '', 'trace', probe['name']) for probe in rows]
        details = ('\n\tProbe Description Attributes\n'
                   '\t\tIdentifier Names: Private\n\t\tData Semantics:   Private\n\t\tDependency Class: Unknown\n'
                   '\n\tArgument Attributes\n'
                   '\t\tIdentifier Names: Private\n\t\tData Semantics:   Private\n\t\tDependency Class: Unknown\n'
                   '\n\tArgument Types\n')
        with TemporaryDirectory() as folder:
            source = Path(folder) / 'probes.jsonl'
            source.write_text(''.join(json.dumps(probe) + '\n' for probe in rows))
            argv = ['dtrace_script.py', '--read-probes', str(source)]
            formatter = Mock()
            formatter.type_name.return_value = 'unsigned long'
            verbose = heading + lines[0] + details + '\t\targs[0]: unsigned long\n\n' + \
                lines[1] + details + '\t\tNone\n\n' + lines[2]
            for flags, expected in (([], heading + ''.join(lines)),
                                    (['-v'], verbose.replace('unsigned long', 'fixture_t')),
                                    (['-v', '--formatter', '/unused'], verbose)):
                with self.subTest(flags=flags), patch.object(sys, 'argv', argv + flags), \
                        patch.object(sys, 'stdout', StringIO()) as output, \
                        patch('dtrace_script.Dtracep') as transport, \
                        patch('dtrace_script.Formatter', return_value=nullcontext(formatter)):
                    main()
                    transport.assert_not_called()
                    self.assertEqual(output.getvalue(), expected)
            formatter.type_name.assert_called_once_with('fixture_t')

    def test_saved_probe_report_rejects_bad_metadata_before_creating_output(self):
        with TemporaryDirectory() as folder:
            source = Path(folder) / 'probes.jsonl'
            output = Path(folder) / 'probes.txt'
            probe = dict(id=40, provider='dtrace', module='', function='', name='BEGIN')
            malformed = dict(probe, provider_info={}, arguments='not a descriptor array')
            source.write_text(json.dumps(probe) + '\n\n' + json.dumps(malformed) + '\n')
            argv = ['dtrace_script.py', '--read-probes', str(source), '-v', '--out', str(output)]
            with patch.object(sys, 'argv', argv), patch('dtrace_script.Dtracep') as transport:
                with self.assertRaisesRegex(ValueError, 'line 3.*argument descriptors'):
                    main()
                transport.assert_not_called()
            self.assertFalse(output.exists())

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

    def test_unqualified_and_patterned_timer_names_are_provided_before_enable(self):
        dof = Dof()
        clauses = (('', '', '', 'tick-17ms', 0), ('profile', '', '', 'tick-17ms', 0),
                   ('*', '*', '*', 'profile-71hz', 0), ('prof*', '', '', 'tick-31ms', 0),
                   ('pro?ile', '', '', 'tick-37ms', 0), ('[p]rofile', '**', '***', 'tick-41ms', 0),
                   ('pro\\file', '', '', 'tick-31ms', 0), ('proc', '', '', 'tick-19ms', 0),
                   ('profile', 'unused', '', 'tick-20ms', 0), ('profile', '', '', 'tick-*', 0),
                   ('prof*', 'name*', '', 'tick-22ms', 0), ('profile', '', '', 'tick-23ms', 4130))
        for provider, module, function, name, identifier in clauses:
            strings = bytearray(b'\0')
            offsets = []
            for field in (provider, module, function, name):
                offsets.append(len(strings) if field else 0)
                if field:
                    strings.extend(field.encode() + b'\0')
            table = dof.add(8, 1, 0, bytes(strings))
            probe = dof.add(4, 4, 0, struct.pack('<6I', table, *offsets, identifier))
            dof.add(3, 8, 0, struct.pack('<IIIIQ', probe, 0xffffffff, 0xffffffff, 0, 0))
        program = dof.image()

        expected = ['profile:::profile-71hz', 'profile:::tick-17ms', 'profile:::tick-31ms',
                    'profile:::tick-37ms', 'profile:::tick-41ms']
        self.assertEqual(profile_selectors(program), expected)
        dt = Mock(spec=Dtracep)
        dt.handle, dt.sock = 1, Mock()
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.probes.side_effect = lambda name: iter([dict(id=4141, name=name)])
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.snapshot.return_value = (0, b'', 0, 0)

        def enable(data):
            if data != program:
                return 0  # Runtime options DOF.
            self.assertEqual(dt.probes.call_args_list, [call(name) for name in expected])
            return len(expected)

        dt.enable.side_effect = enable
        output = StringIO()
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            self.assertEqual(trace(dt, program, 1, output), 0)
        self.assertEqual(json.loads(output.getvalue())['matched_probes'], len(expected))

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

    def test_active_droptags_changes_later_drop_text_without_target_option_write(self):
        dt = Mock(spec=Dtracep)
        dt.handle, dt.sock = 1, Mock()
        dt.enable.return_value = 1
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.ioctl.side_effect = lambda command, _: (0, {
            IOC_CONF: struct.pack('<4I', 2, 8, 8, 1),
            IOC_GO: struct.pack('<i', 0), IOC_STOP: struct.pack('<i', 3),
        }.get(command, bytes(4)))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.option_dof.return_value = options_dof({DTRACEOPT_AGGSIZE: 0})
        layout = [RecordDescriptor(5, 16, 4, 4, 0, 75, 91), RecordDescriptor(5, 16, 20, 4, 0, 75, 91)]
        event = struct.pack('<I', 1) + b'droptags'.ljust(16, b'\0') + b'off'.ljust(16, b'\0')
        dt.eprobe.return_value = (40, len(event), layout, 0)
        dt.probe.return_value = dict(id=40, provider='profile', module='', function='', name='tick-10hz')

        def snapshot(cpu, aggregation=False):
            if aggregation:
                return 0, b'', 0, 0
            return (0, event if cpu == 1 else b'', 0, 1 if cpu <= 1 else 0)

        output, drops, callbacks = StringIO(), StringIO(), []
        dt.snapshot.side_effect = snapshot
        with patch('dtrace_script.time.monotonic_ns', return_value=1):
            self.assertEqual(trace(dt, Dof().image(), 1, output, stop_requested=lambda: True,
                                   show_options=True, sample_drop_output=drops, option_handler=callbacks.append), 130)
        before = drop_message('PRINCIPAL', 1, 0)
        after = drop_message('PRINCIPAL', 1, 1, tagged=True)
        self.assertEqual(drops.getvalue(), before + after)
        self.assertEqual([(row['name'], row['previous'], row['value']) for row in callbacks], [('droptags', 0, 0)])
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertTrue(rows[-1]['host_options']['droptags'])
        self.assertNotIn('droptags', rows[-1]['options'])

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

    def test_dynamic_rate_records_update_later_polls_on_the_existing_phase(self):
        dt = Mock(spec=Dtracep)
        dt.handle, dt.sock = 1, Mock()
        dt.enable.return_value = 1
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        options = dict(map(trace_option, ('aggrate=80ms', 'switchrate=100ms', 'statusrate=100ms')))
        dt.option_dof.return_value = options_dof(options)
        dt.aggdesc.return_value = (24, [RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                                        RecordDescriptor(0x701, 8, 16, 8, 0, 0, 0)])
        dt.probe.return_value = dict(id=40, provider='profile', module='', function='', name='tick-10hz')
        changes = ((b'aggrate', b' \t+0x1eMS'), (b'switchrate', b'+40Hz'), (b'statusrate', b'10ms'),
                   (b'stackframes', b'8'), (b'aggpercpu', b'1'), (b'no_such_option', b'1'))
        tokens = [text for pair in changes for text in pair]
        layout = [RecordDescriptor(5, 32, 4 + index * 32, 4, 0, 75, 90 + index // 2)
                  for index in range(len(tokens))]
        event = struct.pack('<I', 1) + b''.join(token.ljust(32, b'\0') for token in tokens)
        dt.eprobe.return_value = (40, len(event), layout, 0)
        now_ms = 0
        visits = {'status': [], 'agg': [], 'buf': []}

        def status():
            visits['status'].append(now_ms)
            return DtraceStatus(*([0] * 10), False, False)

        def snapshot(cpu, aggregation=False):
            if cpu:
                return 0, b'', 0, 0
            visits['agg' if aggregation else 'buf'].append(now_ms)
            if aggregation:
                return 0, struct.pack('<I4xQQ', 1, 77, 1), 0, 0
            return 0, event if now_ms == 100 else b'', 0, 0

        def sleep(seconds):
            nonlocal now_ms
            now_ms += round(seconds * 1000)

        dt.status.side_effect, dt.snapshot.side_effect = status, snapshot
        output, callbacks = StringIO(), []
        with patch('dtrace_script.time.monotonic_ns', side_effect=lambda: now_ms * 10**6), \
                patch('dtrace_script.time.sleep', side_effect=sleep):
            self.assertEqual(trace(dt, Dof().image(), 0.245, output, overrides=options,
                                   diagnostics=True, show_options=True, option_handler=callbacks.append), 0)
        # The timeout drain also reads STATUS for the diagnostic counters.
        self.assertEqual(visits, {'status': [0, 100, 200, 245], 'agg': [0, 80, 110, 140, 170, 200, 230, 245],
                                  'buf': [0, 100, 125, 150, 175, 200, 225, 245]})
        self.assertEqual([(row['name'], row['previous'], row['value']) for row in callbacks],
                         [('aggrate', 80_000_000, 30_000_000), ('switchrate', 100_000_000, 25_000_000)])
        rows = list(map(json.loads, output.getvalue().splitlines()))
        self.assertEqual([row['value'] for row in rows if row['kind'] == 'aggregation'], [8])
        self.assertEqual([row['message'] for row in rows if row['kind'] == 'fault'],
                         ['couldn\'t set option "statusrate" to "10ms": Operation illegal when tracing is active',
                          'couldn\'t set option "stackframes" to "8": Operation illegal when tracing is active',
                          'couldn\'t set option "aggpercpu" to "1": Invalid value for specified option',
                          'couldn\'t set option "no_such_option" to "1": Invalid option name'])
        self.assertEqual(rows[-1]['host_options'],
                         dict(statusrate=100_000_000, aggrate=30_000_000, switchrate=25_000_000))

    def test_wrapped_negative_rates_preserve_words_and_bound_snapshot_catchup(self):
        dt = Mock(spec=Dtracep)
        dt.handle, dt.sock = 1, Mock()
        dt.enable.return_value = 1
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.probe.return_value = dict(id=40, provider='profile', module='', function='', name='tick-10hz')
        layout = [RecordDescriptor(5, 32, 4 + index * 32, 4, 0, 74, 90 + index // 2) for index in range(4)]

        def record(aggregation_rate, switch_rate):
            fields = (b'aggrate', aggregation_rate, b'switchrate', switch_rate)
            return struct.pack('<I', 1) + b''.join(field.ljust(32, b'\0') for field in fields)

        wrapped = b'18446744073709551us'
        captured = {0: record(wrapped, wrapped), 100_000_000: record(b'150ms', b'20ms')}
        dt.eprobe.return_value = (40, len(captured[0]), layout)
        now, sleeps = 0, []
        visits = {True: [], False: []}

        def snapshot(cpu, aggregation=False):
            if cpu:
                return 0, b'', 0, 0
            visits[aggregation].append(now)
            return 0, b'' if aggregation else captured.pop(now, b''), 0, 0

        def sleep(seconds):
            nonlocal now
            self.assertGreaterEqual(seconds, 0)
            self.assertLess(len(sleeps), 20)
            delay = round(seconds * 10**9)
            now += delay
            sleeps.append(delay)

        dt.snapshot.side_effect = snapshot
        output, callbacks = StringIO(), []
        with patch('dtrace_script.time.monotonic_ns', side_effect=lambda: now), \
                patch('dtrace_script.time.sleep', side_effect=sleep):
            self.assertEqual(trace(dt, Dof().image(), 0.245, output, option_handler=callbacks.append), 0)
        self.assertEqual(visits[True], [0, 100_000_000, 149_999_384, 245_000_000])
        self.assertEqual(visits[False], [0] + [100_000_000] * 6 +
                         [119_999_384, 139_999_384, 159_999_384, 179_999_384, 199_999_384,
                          219_999_384, 239_999_384, 245_000_000])
        self.assertEqual(sleeps.count(0), 5)
        self.assertEqual([(row['name'], row['previous'], row['value']) for row in callbacks], [
            ('aggrate', 100_000_000, -616), ('switchrate', 100_000_000, -616),
            ('aggrate', -616, 150_000_000), ('switchrate', -616, 20_000_000),
        ])

    def test_wrapped_rate_recovery_uses_the_current_interval(self):
        poll = PollSchedule()
        poll.reanchor(0)
        now = 100_000_000
        self.assertTrue(poll.ready(now, -616))
        for restored, expected in ((150_000_000, 149_999_384), (50_000_308, 100_000_000), (1, 100_000_000),
                                   (0, 200_000_000), (100_000_617, 100_000_001)):
            with self.subTest(restored=restored):
                self.assertEqual(poll.next_poll(now, restored), expected)
        self.assertTrue(poll.ready(104_000_000, 100_000_617))
        self.assertEqual(poll.last, 100_000_001)
        self.assertEqual(poll.next_poll(104_000_000, 100_000_617), 200_000_618)

    def test_wrapped_rate_keeps_each_positive_phase_after_a_late_poll(self):
        controls = ((100_000_616, 100_000_000, (100_000_000,)),
                    (100_000_615, 100_000_000, (99_999_999,)),
                    (150_000_000, 160_000_000, (149_999_384,)),
                    (100_000_616, 400_000_000, (100_000_000, 200_000_616, 300_001_232)))
        for restored, poll_time, phases in controls:
            with self.subTest(restored=restored, poll_time=poll_time):
                schedule = PollSchedule()
                schedule.reanchor(0)
                self.assertTrue(schedule.ready(100_000_000, -616))
                for phase in phases:
                    self.assertTrue(schedule.ready(poll_time, restored))
                    self.assertEqual(schedule.last, phase)
                self.assertFalse(schedule.ready(poll_time, restored))
                self.assertEqual(schedule.next_poll(poll_time, restored), phases[-1] + restored)

    def test_wrapped_rate_exact_positive_recovery_ends_at_the_first_future_phase(self):
        now = 100_000_000
        for count in (2, 3, 8, 9, 17, 64):
            restored = (now + 616) // count
            with self.subTest(count=count):
                schedule = PollSchedule()
                schedule.reanchor(0)
                self.assertTrue(schedule.ready(now, -616))
                for ordinal in range(1, count + 1):
                    self.assertEqual(schedule.next_poll(now, restored), now)
                    self.assertTrue(schedule.ready(now, restored))
                    self.assertEqual(schedule.last, -616 + ordinal * restored)
                    if ordinal < count:
                        self.assertEqual(schedule.next_poll(now, 0), 2 * now)
                self.assertFalse(schedule.ready(now, restored))
                self.assertEqual(schedule.next_poll(now, restored), -616 + (count + 1) * restored)
                self.assertEqual(schedule.next_poll(now, 0), now)

        for rate in (0, -616):
            with self.subTest(nonpositive=rate):
                schedule = PollSchedule()
                schedule.reanchor(0)
                self.assertTrue(schedule.ready(now, -616))
                self.assertTrue(schedule.ready(now, 11_111_179))
                phase = schedule.last
                self.assertEqual(schedule.next_poll(now, rate), 2 * now)
                self.assertFalse(schedule.ready(2 * now - 1, rate))
                self.assertTrue(schedule.ready(2 * now, rate))
                self.assertEqual(schedule.last, phase + rate)
                self.assertEqual(schedule.next_poll(2 * now, rate), 3 * now)
                self.assertTrue(schedule.ready(2 * now, 11_111_179))
                self.assertEqual(schedule.last, phase + rate + 11_111_179)

    def test_overdue_rate_sweeps_preserve_work_order_and_stop_conditions(self):
        cases = (
            ('status-agg', 33_333_333, 50_000_308, 150_000_000, (('status', 'agg'),) * 2),
            ('status-buf', 33_333_333, 150_000_000, 50_000_308, (('status', 'buf'),) * 2),
            ('agg-buf', 100_000_000, 50_000_308, 33_333_538, (('agg', 'buf'),) * 2 + (('buf',),)),
            ('all', 33_333_333, 50_000_308, 33_333_538, (('status', 'agg', 'buf'),) * 2 + (('buf',),)),
        )
        cases += tuple((end, *cases[-1][1:]) for end in ('interrupt', 'exit', 'error'))
        cases += (('extended', 12_500_000, 6_250_038, 11_111_179,
                   (('status', 'agg', 'buf'),) * 7 + (('agg', 'buf'),) * 2 + (('agg',),) * 7),)
        for scenario, status_rate, aggregation_rate, switch_rate, sweeps in cases:
            with self.subTest(scenario=scenario):
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 1
                dt.check.side_effect = Dtracep.check.__get__(dt)
                dt.probe.return_value = dict(id=40, provider='profile', module='', function='', name='tick-10hz')
                layout = [RecordDescriptor(5, 32, 4 + index * 32, 4, 0, 74, 90 + index // 2)
                          for index in range(4)]
                layout.append(RecordDescriptor(1, 4, 132, 4, 0, 0, 92))

                def record(agg, switch):
                    fields = (b'aggrate', agg, b'switchrate', switch)
                    return struct.pack('<I', 1) + b''.join(field.ljust(32, b'\0') for field in fields) + struct.pack('<I', 41)

                wrapped = b'18446744073709551us'
                boundary = 100_000_000
                captured = {0: record(wrapped, wrapped),
                            boundary: record(f'{aggregation_rate}ns'.encode(), f'{switch_rate}ns'.encode())}
                dt.eprobe.return_value = (40, len(captured[0]), layout)
                now, visits, sleeps = 0, [], []

                def ioctl(opcode, _):
                    if opcode == IOC_STOP:
                        visits.append((now, 'stop'))
                    return 0, struct.pack('<4I', 2, 8, 8, 1) if opcode == IOC_CONF else bytes(4)

                def native_status():
                    visits.append((now, 'status'))
                    if now == boundary and visits.count((boundary, 'status')) >= 2:
                        if scenario == 'error':
                            raise DtraceError('fixture status failure')
                        if scenario == 'exit':
                            return DtraceStatus(*([0] * 10), False, True)
                    return DtraceStatus(*([0] * 10), False, False)

                def snapshot(cpu, aggregation=False):
                    if cpu:
                        return 0, b'', 0, 0
                    visits.append((now, 'agg' if aggregation else 'buf'))
                    return 0, b'' if aggregation else captured.pop(now, b''), 0, 0

                def sleep(seconds):
                    nonlocal now
                    self.assertLess(len(sleeps), len(sweeps) + 3)
                    delay = round(seconds * 10**9)
                    sleeps.append(delay)
                    # Simulate a delayed worker so the setup-only status
                    # deadline can be overdue at the restore boundary.
                    now = boundary if now == 0 else now + delay

                def stop_requested():
                    # The first boundary visit supplies the restore, followed by two replays.
                    return scenario == 'interrupt' and visits.count((boundary, 'buf')) == 3

                dt.ioctl.side_effect, dt.status.side_effect, dt.snapshot.side_effect = ioctl, native_status, snapshot
                output = StringIO()
                expected_error = (self.assertRaisesRegex(DtraceError, 'fixture status failure')
                                  if scenario == 'error' else nullcontext())
                end = 101_000_000 if scenario == 'extended' else 120_000_000
                with patch('dtrace_script.time.monotonic_ns', side_effect=lambda: now), \
                        patch('dtrace_script.time.sleep', side_effect=sleep), expected_error:
                    result = trace(dt, Dof().image(), end / 10**9, output, stop_requested=stop_requested,
                                   overrides={17: status_rate})
                common = [(0, 'status'), (0, 'agg'), (0, 'buf'), (boundary, 'status')]
                common += [(boundary, 'agg'), (boundary, 'buf')]
                if scenario == 'error':
                    self.assertEqual(visits, common + [(boundary, 'status'), (boundary, 'stop')])
                elif scenario == 'exit':
                    self.assertEqual(result, 0)
                    self.assertEqual(visits, common + [(boundary, 'status'), (boundary, 'stop'),
                                                       (boundary, 'status'), (boundary, 'agg'), (boundary, 'buf')])
                elif scenario == 'interrupt':
                    self.assertEqual(result, 130)
                    first_steps = [(boundary, step) for sweep in sweeps[:2] for step in sweep]
                    self.assertEqual(visits, common + first_steps + [(boundary, 'stop'), (boundary, 'status'),
                                                                     (boundary, 'agg'), (boundary, 'buf')])
                else:
                    self.assertEqual(result, 0)
                    due_steps = [(boundary, step) for sweep in sweeps for step in sweep]
                    self.assertEqual(visits, common + due_steps + [(end, 'stop'), (end, 'agg'), (end, 'buf')])
                self.assertEqual(sleeps.count(0), 1 if scenario in ('exit', 'error') else len(sweeps))
                rows = list(map(json.loads, output.getvalue().splitlines()))
                self.assertEqual([row['fields'][-1]['value'] for row in rows if row['kind'] == 'event'], [41, 41])

    def test_positive_backlog_checks_stop_and_errors_between_sweeps(self):
        boundary, cutoff = 100_000_000, 100_004_000
        wrapped = b'18446744073709551us'
        layout = [RecordDescriptor(5, 32, 4 + index * 32, 4, 0, 74, 90 + index // 2)
                  for index in range(4)]

        def record(rate):
            fields = (b'aggrate', rate, b'switchrate', rate)
            return struct.pack('<I', 1) + b''.join(field.ljust(32, b'\0') for field in fields)

        for outcome in ('interrupt', 'timeout', 'snapshot-error'):
            with self.subTest(outcome=outcome):
                now, sleeps, calls = 0, [], []
                events = {0: record(wrapped), boundary: record(b'1ns')}
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 1
                dt.check.side_effect = Dtracep.check.__get__(dt)
                dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
                dt.eprobe.return_value = (40, len(events[0]), layout)
                dt.probe.return_value = dict(id=40, provider='profile', module='', function='', name='tick-10hz')

                def ioctl(opcode, _):
                    if opcode == IOC_STOP:
                        calls.append((now, 'stop'))
                    return 0, struct.pack('<4I', 2, 8, 8, 1) if opcode == IOC_CONF else bytes(4)

                def snapshot(cpu, aggregation=False):
                    if cpu:
                        return 0, b'', 0, 0
                    calls.append((now, 'agg' if aggregation else 'buf'))
                    if outcome == 'snapshot-error' and aggregation and now == cutoff - 1_000:
                        raise DtraceError('fixture snapshot failure')
                    return 0, b'' if aggregation else events.pop(now, b''), 0, 0

                def sleep(seconds):
                    nonlocal now
                    sleeps.append(round(seconds * 10**9))
                    self.assertLessEqual(len(sleeps), 5)
                    # The clock advances faster than a 1 ns phase can catch up.
                    now = boundary if now == 0 else now + 1_000

                def stop_requested():
                    return outcome == 'interrupt' and now >= cutoff

                dt.ioctl.side_effect, dt.snapshot.side_effect = ioctl, snapshot
                expected_error = (self.assertRaisesRegex(DtraceError, 'fixture snapshot failure')
                                  if outcome == 'snapshot-error' else nullcontext())
                seconds = cutoff / 10**9 if outcome == 'timeout' else 0.2
                with patch('dtrace_script.time.monotonic_ns', side_effect=lambda: now), \
                        patch('dtrace_script.time.sleep', side_effect=sleep), expected_error:
                    result = trace(dt, Dof().image(), seconds, StringIO(), stop_requested=stop_requested)

                expected = [(tick, step) for tick in (0, boundary, boundary + 1_000, boundary + 2_000)
                            for step in ('agg', 'buf')]
                if outcome == 'snapshot-error':
                    expected.extend(((cutoff - 1_000, 'agg'), (cutoff - 1_000, 'stop')))
                    self.assertEqual(sleeps, [boundary, 0, 0, 0])
                else:
                    expected.extend(((cutoff - 1_000, 'agg'), (cutoff - 1_000, 'buf'),
                                     (cutoff, 'stop'), (cutoff, 'agg'), (cutoff, 'buf')))
                    self.assertEqual(sleeps, [boundary, 0, 0, 0, 0])
                    self.assertEqual(result, 130 if outcome == 'interrupt' else 0)
                self.assertEqual(calls, expected)
                dt.close.assert_called_once()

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

    def test_json_aggregation_clear_resets_count_and_retains_histogram_parameters(self):
        counts = (32, [RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                       RecordDescriptor(1, 8, 16, 8, 0, 0, 0),
                       RecordDescriptor(0x701, 8, 24, 8, 0, 0, 0)])
        histogram = (40, [RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                          RecordDescriptor(0x708, 24, 16, 8, 0, 0, 0)])
        parameters = 0x0001000A0000F7BC
        before = (struct.pack('<I4xQQq', 1, 1, 11, 6) + struct.pack('<I4xQQq', 1, 1, 22, 14)
                  + struct.pack('<I4xQQq', 2, 2, 11, 9) + struct.pack('<I4xQ3q', 3, 3, parameters, 4, 3))
        after = (struct.pack('<I4xQQq', 1, 1, 22, 2) + struct.pack('<I4xQQq', 2, 2, 11, 1)
                 + struct.pack('<I4xQ3q', 3, 3, parameters, 0, 5))
        for clear in (61, 62):
            with self.subTest(clear=clear):
                event_layout = [RecordDescriptor(5, 8, 8, 8, 0, clear, 101),
                                RecordDescriptor(5, 8, 16, 8, 0, clear + 1, 102),
                                RecordDescriptor(5, 4, 24, 4, 0, clear + 1, 102),
                                RecordDescriptor(5, 8, 32, 8, 0, clear, 103)]
                event = struct.pack('<I4xQQI4xQ', 1, 1, 2, 2, 3)
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 1
                dt.check.side_effect = Dtracep.check.__get__(dt)
                dt.ioctl.side_effect = lambda command, _: (
                    0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
                dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
                dt.aggdesc.side_effect = lambda identifier, **_: histogram if identifier == 3 else counts
                dt.eprobe.return_value = (40, len(event), event_layout)
                dt.probe.return_value = dict(id=40, provider='profile', module='', function='', name='tick-10hz')
                now = 0

                def snapshot(cpu, aggregation=False):
                    if cpu:
                        return 0, b'', 0, 0
                    if aggregation:
                        return 0, {0: before, 100_000_000: after}.get(now, b''), 0, 0
                    return 0, event if now == 0 else b'', 0, 0

                def sleep(seconds):
                    nonlocal now
                    now += round(seconds * 10**9)

                dt.snapshot.side_effect = snapshot
                output = StringIO()
                with patch('dtrace_script.time.monotonic_ns', side_effect=lambda: now), \
                        patch('dtrace_script.time.sleep', side_effect=sleep):
                    self.assertEqual(trace(dt, Dof().image(), 0.15, output), 0)
                rows = [row for row in map(json.loads, output.getvalue().splitlines())
                        if row['kind'] == 'aggregation']
                self.assertEqual([(row['variable'], row['keys'][0]['value'], row['value'])
                                  for row in rows if row['operation'] == 'count'],
                                 [(1, 11, 0), (1, 22, 2), (2, 11, 10)])
                self.assertEqual([row['buckets'] for row in rows if row['operation'] == 'lquantize'],
                                 [[parameters, 0, 5]])

    def test_json_aggregation_normalization_tracks_existing_keys_and_unsigned_divisors(self):
        def add_count(aggregations, variable, key, count):
            fields = [(1, struct.pack('<Q', variable)), (1, struct.pack('<Q', key)),
                      (0x701, struct.pack('<q', count))]
            aggregations.update(variable, fields)

        def consume(aggregations, action, variable, divisor=None, width=8):
            layout = [RecordDescriptor(5, 8, 8, 8, 0, action, 60)]
            fields = [(5, struct.pack('<Q', variable))]
            if divisor is not None:
                layout.append(RecordDescriptor(5, width, 16, width, 0, action, 60))
                fields.append((5, divisor.to_bytes(width, 'little')))
            event_fields(1, 24, layout, fields, None, None, aggregations=aggregations)

        def rows(aggregations):
            return {(row['variable'], row['keys'][0]['value']): row for row in aggregations.results()}

        for normalize in (62, 63):
            with self.subTest(normalize=normalize):
                aggregations = Aggregations()
                add_count(aggregations, 1, 11, 6)
                add_count(aggregations, 1, 22, 14)
                add_count(aggregations, 2, 11, 9)
                consume(aggregations, normalize, 2, 3)

                for width in (1, 2, 4, 8):
                    divisor = (1 << (width * 8)) - 1
                    consume(aggregations, normalize, 1, divisor, width)
                    self.assertEqual(rows(aggregations)[(1, 11)]['normalization'], divisor)

                consume(aggregations, normalize, 1, 2)
                add_count(aggregations, 1, 11, 1)
                add_count(aggregations, 1, 33, 3)
                current = rows(aggregations)
                self.assertEqual(current[(1, 11)]['value'], 7)
                self.assertEqual(current[(1, 11)]['normalization'], 2)
                self.assertNotIn('normalization', current[(1, 33)])

                consume(aggregations, normalize, 1, 7)
                consume(aggregations, normalize, 1, 0)
                current = rows(aggregations)
                self.assertNotIn('normalization', current[(1, 33)])
                self.assertEqual([current[(1, key)]['normalization'] for key in (11, 22)], [7, 7])

                consume(aggregations, normalize + 1, 1)
                current = rows(aggregations)
                self.assertTrue(all('normalization' not in current[(1, key)] for key in (11, 22, 33)))
                self.assertEqual([current[(1, key)]['value'] for key in (11, 22, 33)], [7, 14, 3])
                self.assertEqual(current[(2, 11)]['normalization'], 3)

    def test_json_printa_snapshots_single_aggregation_at_each_action(self):
        counts = (32, [RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                       RecordDescriptor(1, 8, 16, 8, 0, 0, 0),
                       RecordDescriptor(0x701, 8, 24, 8, 0, 0, 0)])
        initial = b''.join(struct.pack('<I4xQQq', variable, variable, key, count)
                           for variable, key, count in ((1, 11, 6), (1, 22, 2), (1, 256, 6), (2, 99, 1)))
        # Each tuple supplies the native action, format, action argument,
        # statement ID and raw value. printa snapshots bracket later mutations.
        controls = [(4, 0, 0, 101, 1), (5, 0, 63, 102, 1), (5, 0, 63, 102, 2),
                    (4, 0, 0, 103, 1), (5, 0, 62, 104, 1), (4, 0, 0, 105, 1),
                    (4, 0, 0, 106, 99), (4, 0, 0, 107, 1), (4, 0, 0, 107, 2), (4, 1, 0, 108, 1)]
        layout = [RecordDescriptor(action, 8, 8 + index * 8, 8, fmt, argument, group)
                  for index, (action, fmt, argument, group, _) in enumerate(controls)]
        event = struct.pack(f'<I4x{len(controls)}Q', 1, *(row[-1] for row in controls))
        dt = Mock(spec=Dtracep)
        dt.handle, dt.sock = 1, Mock()
        dt.enable.return_value = 1
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.aggdesc.return_value = counts
        dt.eprobe.return_value = (40, len(event), layout)
        dt.probe.return_value = dict(id=40, provider='profile', module='', function='', name='tick-10hz')
        dt.format_string.return_value = b'count=%@d'
        now = 0

        def snapshot(cpu, aggregation=False):
            if cpu or now:
                return 0, b'', 0, 0
            return 0, initial if aggregation else event, 0, 0

        def sleep(seconds):
            nonlocal now
            now += round(seconds * 10**9)

        dt.snapshot.side_effect = snapshot
        output = StringIO()
        with patch('dtrace_script.time.monotonic_ns', side_effect=lambda: now), \
                patch('dtrace_script.time.sleep', side_effect=sleep):
            self.assertEqual(trace(dt, Dof().image(), 0.1, output), 0)
        rows = list(map(json.loads, output.getvalue().splitlines()))
        event, = (row for row in rows if row['kind'] == 'event')
        fields = event['fields']

        def counts_at(index):
            return [(row['variable'], row['keys'][0]['value'], row['value'], row.get('normalization', 1))
                    for row in fields[index]['aggregations']]

        self.assertEqual(counts_at(0), [(1, 22, 2, 1), (1, 11, 6, 1), (1, 256, 6, 1)])
        self.assertEqual(counts_at(3), [(1, 22, 2, 2), (1, 11, 6, 2), (1, 256, 6, 2)])
        self.assertEqual(counts_at(5), [(1, 11, 0, 2), (1, 22, 0, 2), (1, 256, 0, 2)])
        self.assertEqual(fields[6]['aggregations'], [])
        self.assertTrue(all('aggregations' not in fields[index] for index in (7, 8)))
        joined = fields[7]['joined_aggregations']
        self.assertEqual([row['keys'][0]['value'] for row in joined], [11, 22, 256, 99])
        self.assertEqual([[column['value'] for column in row['columns']] for row in joined],
                         [[0, 0], [0, 0], [0, 0], [0, 1]])
        self.assertEqual(joined[-1]['columns'][0]['normalization'], 2)
        self.assertTrue(joined[-1]['columns'][0]['missing'])
        self.assertNotIn('joined_aggregations', fields[8])
        self.assertEqual(fields[9]['format'], 'count=%@d')
        self.assertEqual(counts_at(9), counts_at(5))
        self.assertEqual([row['value'] for row in rows if row['kind'] == 'aggregation' and row['variable'] == 2], [1])

    def test_formatted_json_printa_uses_native_low_word_variable_filter(self):
        aggregates = Aggregations()
        high = (1 << 32) + 7
        for variable, key, count in ((7, 11, 6), (7, 22, 2), (8, 44, 5), (high, 33, 1)):
            aggregates.update(1, [(1, struct.pack('<Q', variable)), (1, struct.pack('<Q', key)),
                                  (0x701, struct.pack('<q', count))])
        fields = [(4, struct.pack('<Q', high))]
        formatted = [RecordDescriptor(4, 8, 8, 8, 1, 0, 1)]
        unformatted = [formatted[0]._replace(format_id=0)]

        record, = event_fields(1, 16, formatted, fields, lambda _: b'count=%@lld', None,
                               aggregations=aggregates)
        self.assertEqual(record['format'], 'count=%@lld')
        self.assertEqual(record['value'], high)
        self.assertEqual([(row['variable'], row['keys'][0]['value'], row['value'])
                          for row in record['aggregations']], [(7, 22, 2), (7, 11, 6), (high, 33, 1)])

        plain, = event_fields(1, 16, unformatted, fields, None, None, aggregations=aggregates)
        self.assertEqual([row['variable'] for row in plain['aggregations']], [high])

    def test_json_joined_printa_preserves_caller_columns_and_stock_missing_cells(self):
        aggregates = Aggregations()
        for variable, key, operation, value, normal in (
                (1, 11, 0x701, 4, 1), (2, 22, 0x705, 10, 1), (1, 22, 0x701, 2, 2),
                (1, 2, 0x701, 4, 5), (1, 256, 0x701, 4, 2),
                (2, 33, 0x705, 20, 3), (2, 11, 0x705, 80, 4)):
            aggregates.update(variable, [(1, struct.pack('<Q', variable)), (1, struct.pack('<Q', key)),
                                         (operation, struct.pack('<q', value))], normal=normal,
                              per_cpu=tuple(struct.pack('<q', current) for current in (value, 0, 0, 0)))

        def printa(variables, format_id):
            descriptors = [RecordDescriptor(4, 8, 8 + i * 8, 8, format_id, 0, 1)
                           for i in range(len(variables))]
            fields = [(4, struct.pack('<Q', var)) for var in variables]
            return event_fields(1, 8 + len(variables) * 8, descriptors, fields, lambda _: b'%u %@d %@d', None,
                                aggregations=aggregates)[0]

        expected = {
            33: [(0, 2, True), (20, 3, False)],
            22: [(2, 2, False), (10, 1, False)],
            2: [(4, 5, False), (0, 4, True)],
            256: [(4, 2, False), (0, 4, True)],
            11: [(4, 1, False), (80, 4, False)],
        }
        for variables, format_id, order in (((1, 2), 1, [33, 22, 2, 256, 11]),
                                             ((2, 1), 0, [2, 256, 22, 33, 11])):
            with self.subTest(variables=variables):
                output = printa(variables, format_id)
                rows = output['joined_aggregations']
                self.assertEqual([row['keys'][0]['value'] for row in rows], order)
                if format_id:
                    self.assertEqual(output['format'], '%u %@d %@d')
                for key, row in zip(order, rows):
                    self.assertEqual([column['variable'] for column in row['columns']], list(variables))
                    cells = [(cell['value'], cell.get('normalization', 1), cell.get('missing', False))
                             for cell in row['columns']]
                    wanted = expected[key] if variables == (1, 2) else list(reversed(expected[key]))
                    self.assertEqual(cells, wanted)
                    for cell in row['columns']:
                        if cell.get('missing'):
                            self.assertNotIn('per_cpu', cell)
                        else:
                            self.assertEqual(cell['per_cpu'][0]['value'], cell['value'])
        repeated = printa((1, 2, 2), 0)['joined_aggregations']
        self.assertEqual([row['keys'][0]['value'] for row in repeated], [33, 22, 2, 256, 11])
        self.assertTrue(all(row['columns'][1] == row['columns'][2] for row in repeated))
        self.assertTrue(repeated[3]['columns'][1]['missing'])
        self.assertNotIn('joined_aggregations', printa((1, 99), 0))
        self.assertNotIn('joined_aggregations', printa((1, (1 << 32) + 2), 0))

    def test_json_joined_printa_resolves_unseen_column_from_compiler_and_native_descriptors(self):
        linear = 0x1000a0000f7bc

        def compiled_program(operation, extra_tuple_width):
            dof = Dof()
            names = b'\0dtrace\0BEGIN\0profile\0tick-27ms\0'
            strings = dof.add(DOF_SECT_STRTAB, 1, 0, names)

            def constant(number, width=8):
                return dof.difo([dif(DIF_OP_SETX, rd=1), dif(DIF_OP_RET, rd=1)], (number,),
                                return_type=struct.pack('<BBBBI', DIF_TYPE_CTF, CTF_K_INTEGER, 0, 0, width))

            def statement(variable, token, kind, expression, extra_width=None):
                members = [(constant(variable), 1, 0), (constant(11), 1, 0)]
                if extra_width is not None:
                    members.append((constant(3, extra_width), 1, 0))
                return b''.join(struct.pack('<4I2Q', difo, DOF_SECIDX_NONE, action, tuples,
                                            linear if action == 0x708 else 0, token)
                                for difo, action, tuples in (*members, (expression, kind, len(members))))

            for provider, name, body in ((b'dtrace', b'BEGIN', statement(1, 101, 0x701, DOF_SECIDX_NONE)),
                                         (b'profile', b'tick-27ms',
                                          statement(2, 102, operation, constant(57), extra_tuple_width))):
                probe = dof.add(DOF_SECT_PROBEDESC, 4, 0,
                                struct.pack('<6I', strings, names.index(provider), 0, 0, names.index(name), 0))
                actions = dof.add(DOF_SECT_ACTDESC, 8, 32, body)
                dof.add(DOF_SECT_ECBDESC, 8, 0, struct.pack('<4IQ', probe, DOF_SECIDX_NONE, actions, 0, 0))
            return dof.image()

        initial = struct.pack('<I4xQQqI4xQQq', 1, 1, 11, 4, 1, 1, 22, 2)
        layout = [RecordDescriptor(4, 8, 8 + index * 8, 8, 0, 0, group)
                  for index, group in enumerate((201, 201, 202, 202))]
        event = struct.pack('<I4x4Q', 1, 1, 2, 2, 1)

        quantized_zero = {'buckets': [0] * 127}
        linear_zero = {'buckets': [linear] + [0] * 12}
        for opcode, name, empty, width, token, parameter, extra_width in (
                (0x705, 'sum', {'value': 0}, 8, 102, 0, None), (0x702, 'min', {'value': 0}, 8, 102, 0, None),
                (0x703, 'max', {'value': 0}, 8, 102, 0, None),
                (0x704, 'avg', {'count': 0, 'sum': 0}, 16, 102, 0, None),
                (0x704, 'avg', None, 16, 999, 0, None), (0x704, 'avg', None, 8, 102, 0, None),
                (0x707, 'quantize', quantized_zero, 1016, 102, 0, None),
                (0x708, 'lquantize', linear_zero, 104, 102, linear, None),
                (0x708, 'lquantize', None, 104, 102, 0, None), (0x708, 'lquantize', None, 96, 102, linear, None),
                (0x707, 'quantize', quantized_zero, 1016, 102, 0, 0),
                (0x708, 'lquantize', linear_zero, 104, 102, linear, 0),
                (0x708, 'lquantize', None, 104, 102, linear, 8),
                (0x705, 'sum', None, 8, 102, 0, 0), (0x709, 'llquantize', None, 104, 102, linear, 0)):
            with self.subTest(action=name, size=width, native_statement_token=token, argument=parameter,
                              extra_tuple_width=extra_width):
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 1
                dt.check.side_effect = Dtracep.check.__get__(dt)
                dt.ioctl.side_effect = lambda command, _: (
                    0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
                dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
                dt.eprobe.return_value = 40, len(event), layout
                dt.probe.return_value = dict(id=40, provider='dtrace', module='', function='', name='BEGIN')
                dt.probes.side_effect = lambda _: iter(())
                now = 0

                def descriptor(identifier, *, metadata):
                    if identifier == 3:
                        raise DtraceIoctlError('AGGDESC', 0x80010016)
                    statement_token = 101 if identifier == 1 else token
                    size, operation = (8, 0x701) if identifier == 1 else (width, opcode)
                    return 24 + size, [RecordDescriptor(action, extent, offset, 8, 0,
                                                        parameter if action == 0x708 else 0, statement_token)
                                       for offset, action, extent in ((8, 1, 8), (16, 1, 8), (24, operation, size))]

                def snapshot(cpu, aggregation=False):
                    data = (initial if aggregation else event) if not (cpu or now) else b''
                    return 0, data, 0, 0

                def sleep(seconds):
                    nonlocal now
                    now += round(seconds * 10**9)

                dt.aggdesc.side_effect = descriptor
                dt.snapshot.side_effect = snapshot
                output = StringIO()
                with patch('dtrace_script.time.monotonic_ns', side_effect=lambda: now), \
                        patch('dtrace_script.time.sleep', side_effect=sleep):
                    self.assertEqual(trace(dt, compiled_program(opcode, extra_width), 0.1, output), 0)
                rows = list(map(json.loads, output.getvalue().splitlines()))
                rendered, = (row for row in rows if row['kind'] == 'event')
                if empty is None:
                    requests = (1,) if name in ('llquantize', 'sum') else (1, 2, 3, 3)
                    self.assertEqual(dt.aggdesc.call_args_list, [call(n, metadata=True) for n in requests])
                    self.assertTrue(all('joined_aggregations' not in row for row in rendered['fields']))
                    continue
                self.assertEqual(dt.aggdesc.call_args_list, [call(n, metadata=True) for n in (1, 2)])
                missing = dict(kind='aggregation', variable=2, operation=name, missing=True, **empty)
                for field, missing_column in zip(rendered['fields'][::2], (1, 0)):
                    joined = field['joined_aggregations']
                    self.assertEqual([row['keys'][0]['value'] for row in joined], [22, 11])
                    self.assertEqual([row['columns'][missing_column] for row in joined], [missing] * 2)
                    self.assertEqual([row['columns'][1 - missing_column]['value'] for row in joined], [2, 4])
                self.assertTrue(all('joined_aggregations' not in field for field in rendered['fields'][1::2]))
                self.assertEqual([row['variable'] for row in rows if row['kind'] == 'aggregation'], [1, 1])

    def test_compiled_aggregation_keys_use_native_types_extents_and_arguments(self):
        dof = Dof()
        strings = dof.add(DOF_SECT_STRTAB, 1, 0, b'\0dtrace\0BEGIN\0')
        probe = dof.add(DOF_SECT_PROBEDESC, 4, 0, struct.pack('<6I', strings, 1, 0, 0, 8, 0))

        def constant(value, width, *, kind=DIF_TYPE_CTF, flags=0):
            ctf_kind = CTF_K_INTEGER if kind == DIF_TYPE_CTF else 0
            return dof.difo([dif(DIF_OP_SETX, rd=1), dif(DIF_OP_RET, rd=1)], (value,),
                            return_type=struct.pack('<BBBBI', kind, ctf_kind, flags, 0, width))

        packed = bytearray()

        def aggregate(variable, opcode, keys):
            token = variable + 100
            layout = [(1, 0, constant(variable, 8)), *keys, (opcode, 0, DOF_SECIDX_NONE)]
            for action, argument, difo in layout:
                packed.extend(struct.pack('<4I2Q', difo, DOF_SECIDX_NONE, action,
                                          len(keys) + 1 if action == opcode else 0, argument, token))

        aggregate(1, 0x701, [(0x101, 4, DOF_SECIDX_NONE)])
        aggregate(2, 0x701, [(0x101, 0, DOF_SECIDX_NONE)])
        aggregate(3, 0x701, [(0x401, 4, DOF_SECIDX_NONE)])
        aggregate(4, 0x701, [(0x105, 0, constant(0x81000064, 8))])
        aggregate(5, 0x701, [(1, 0, constant(11, 2))])
        aggregate(6, 0x707, [(0x101, 4, DOF_SECIDX_NONE),
                             (1, 0, constant(0, 0, kind=DIF_TYPE_STRING, flags=DIF_TF_BYREF)),
                             (1, 0, constant(3, 0))])
        aggregate(7, 0x701, [(0x102, 4, DOF_SECIDX_NONE)])
        acts = dof.add(DOF_SECT_ACTDESC, 8, 32, packed)
        dof.add(DOF_SECT_ECBDESC, 8, 0, struct.pack('<4IQ', probe, DOF_SECIDX_NONE, acts, 0, 0))
        identities = compiled_aggregation_tokens([dof.image()], include_key_layout=True)
        self.assertEqual(identities, {
            101: (1, 0x701, ((0x101, 40, 4),)), 102: (2, 0x701, ((0x101, 0, 0),)),
            103: (3, 0x701, ((0x401, 16, 4),)), 104: (4, 0x701, ((0x105, 16, 0),)),
            105: (5, 0x701, ((1, 2, 0),)), 106: (6, 0x707, ((0x101, 40, 4), (1, 0, 0))),
        })
        for token, action, width, argument in ((101, 0x101, 40, 4), (102, 0x101, 40, 4),
                                              (103, 0x401, 16, 4), (104, 0x105, 16, 0),
                                              (105, 1, 2, 0)):
            expected, = identities[token][2]
            field = RecordDescriptor(action, width, 16, 8, 0, argument, token)
            self.assertTrue(matches_aggregation_key(field, expected))
            self.assertFalse(matches_aggregation_key(field._replace(size=width + 8), expected))
            self.assertFalse(matches_aggregation_key(field._replace(arg=argument + 1), expected))
        self.assertTrue(matches_aggregation_key(RecordDescriptor(1, 64, 56, 8, 0, 0, 106), identities[106][2][1]))

    def test_json_joined_printa_orders_min_max_and_average_using_raw_native_values(self):
        aggregations = Aggregations()
        for variable, action, rows in (
                (1, 0x702, ((11, (-5,), 2), (22, (7,), 1), (44, (0,), 4), (256, (-5,), 3))),
                (2, 0x703, ((11, (9,), 1), (22, (4,), 2), (33, (-10,), 4), (44, (0,), 1))),
                (3, 0x704, ((11, (2, -11), 7), (22, (2, -4), 2), (33, (1, 7), 1),
                            (50, (0, 0), 5), (256, (4, -21), 9)))):
            for key, words, divisor in rows:
                aggregations.update(variable, [(1, struct.pack('<Q', variable)), (1, struct.pack('<Q', key)),
                                               (action, struct.pack(f'<{len(words)}q', *words))], normal=divisor)

        for variables, expected in (((1, 2, 3), [256, 11, 33, 44, 50, 22]),
                                    ((3, 2, 1), [256, 11, 22, 44, 50, 33])):
            descriptors = [RecordDescriptor(4, 8, 8 + index * 8, 8, 0, 0, 101)
                           for index in range(len(variables))]
            fields = [(4, struct.pack('<Q', variable)) for variable in variables]
            action, *_ = event_fields(1, 32, descriptors, fields, None, None, aggregations=aggregations)
            ordered = {row['keys'][0]['value']: dict(zip(variables, row['columns']))
                       for row in action['joined_aggregations']}
            self.assertEqual(list(ordered), expected)
            self.assertEqual(ordered[33][1], dict(kind='aggregation', variable=1, operation='min',
                                                  value=0, normalization=3, missing=True))
            self.assertEqual(ordered[256][2], dict(kind='aggregation', variable=2, operation='max',
                                                   value=0, missing=True))
            self.assertEqual(ordered[44][3], dict(kind='aggregation', variable=3, operation='avg',
                                                  count=0, sum=0, normalization=9, missing=True))
            self.assertEqual(ordered[11][3], dict(kind='aggregation', variable=3, operation='avg',
                                                  count=2, sum=-11, normalization=7))
            self.assertFalse(ordered[50][3].get('missing', False))

    def test_json_joined_printa_preserves_histogram_geometry_and_ranks_valid_deviations(self):
        aggregations = Aggregations()
        linear = 0x1000a0000f7bc

        def update(variable, key, kind, words, divisor=1):
            aggregations.update(variable, [(1, struct.pack('<Q', variable)), (1, struct.pack('<Q', key)),
                                           (kind, struct.pack(f'<{len(words)}q', *words))], normal=divisor)

        for key, moments in ((11, (1, 7, 49, 0)), (22, (2, 10, 100, 0)),
                             (33, (2, -5, 17, 0)), (44, (3, 6, 14, 0))):
            update(1, key, 0x706, moments, 2)
        for key, index, value in ((11, 66, 1), (22, 63, 4), (33, 62, 2)):
            buckets = [0] * 127
            buckets[index] = value
            update(2, key, 0x707, buckets, 7)
        for key, index, value in ((11, 9, 4), (22, 1, 1), (44, 2, 1)):
            buckets = [linear] + [0] * 12
            buckets[index + 1] = value
            update(3, key, 0x708, buckets, 3)

        def printa(variables):
            descriptors = [RecordDescriptor(4, 8, 8 + index * 8, 8, 0, 0, 101)
                           for index in range(len(variables))]
            fields = [(4, struct.pack('<Q', variable)) for variable in variables]
            return event_fields(1, 8 + 8 * len(variables), descriptors, fields, None, None,
                                aggregations=aggregations)[0]

        for variables, order in (((1, 2, 3), [44, 11, 33, 22]), ((3, 2, 1), [33, 22, 44, 11])):
            joined = printa(variables)['joined_aggregations']
            cells = {row['keys'][0]['value']: dict(zip(variables, row['columns'])) for row in joined}
            self.assertEqual(list(cells), order)
            self.assertEqual(cells[11][1], dict(kind='aggregation', variable=1, operation='stddev',
                                               count=1, sum=7, sum_squares=49, normalization=2))
            self.assertEqual(cells[44][2], dict(kind='aggregation', variable=2, operation='quantize',
                                               buckets=(0,) * 127, normalization=7, missing=True))
            self.assertEqual(cells[33][3], dict(kind='aggregation', variable=3, operation='lquantize',
                                               buckets=(linear,) + (0,) * 12, normalization=3, missing=True))
            self.assertEqual(cells[11][3]['buckets'][10], 4)
        aggregations.clear(1)
        self.assertNotIn('joined_aggregations', printa((1, 2, 3)))
        aggregations.truncate(1, 0)
        self.assertNotIn('joined_aggregations', printa((1, 2, 3)))
        update(1, 11, 0x706, (1, 7, 49, 0))
        self.assertNotIn('joined_aggregations', printa((1, 2, 3)))

    def test_json_aggregation_truncates_using_stock_signed_limits_and_raw_values(self):
        def run(action, values, limit, width, truncate, late=()):
            def aggregation_layout(action, extent):
                return (24 + extent, [RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                                     RecordDescriptor(1, 8, 16, 8, 0, 0, 0),
                                     RecordDescriptor(action, extent, 24, 8, 0, 0, 0)])

            def snapshot_data(values):
                return b''.join(struct.pack('<I4xQQ', 1, 1, key)
                                + struct.pack(f'<{len(words)}q', *words) for key, words in values)

            def control(epid, argument, operand, width):
                row = struct.pack('<I4xQ', epid, 1) + operand.to_bytes(width, 'little', signed=True)
                return row.ljust(24, b'\0'), [RecordDescriptor(5, 8, 8, 8, 0, argument, epid),
                                             RecordDescriptor(5, width, 16, width, 0, argument, epid)]

            normal, normal_layout = control(1, truncate - 2, 100, 4)
            trim, trim_layout = control(2, truncate, limit, width)
            initial = snapshot_data(values[:2]) + struct.pack('<I4xQQq', 2, 2, 99, 1)
            snapshots = {0: initial, 100_000_000: snapshot_data(values[2:]), 150_000_000: snapshot_data(late)}
            dt = Mock(spec=Dtracep)
            dt.handle, dt.sock = 1, Mock()
            dt.enable.return_value = 1
            dt.check.side_effect = Dtracep.check.__get__(dt)
            dt.ioctl.side_effect = lambda command, _: (
                0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
            dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
            layouts = {1: aggregation_layout(action, len(values[0][1]) * 8), 2: aggregation_layout(0x701, 8)}
            dt.aggdesc.side_effect = lambda identifier, **_: layouts[identifier]
            dt.eprobe.side_effect = lambda epid, **_: (40, 24, normal_layout if epid == 1 else trim_layout)
            dt.probe.return_value = dict(id=40, provider='profile', module='', function='', name='tick-10hz')
            now = 0

            def snapshot(cpu, aggregation=False):
                if cpu:
                    return 0, b'', 0, 0
                records = snapshots if aggregation else {0: normal, 100_000_000: trim}
                return 0, records.get(now, b''), 0, 0

            def sleep(seconds):
                nonlocal now
                now += round(seconds * 10**9)

            dt.snapshot.side_effect = snapshot
            output = StringIO()
            with patch('dtrace_script.time.monotonic_ns', side_effect=lambda: now), \
                    patch('dtrace_script.time.sleep', side_effect=sleep):
                self.assertEqual(trace(dt, Dof().image(), 0.15, output), 0)
            rows = [row for row in map(json.loads, output.getvalue().splitlines()) if row['kind'] == 'aggregation']
            self.assertEqual([row['value'] for row in rows if row['variable'] == 2], [1])
            return {row['keys'][0]['value']: row for row in rows if row['variable'] == 1}

        counts = [(2, (9,)), (256, (9,)), (11, (3,)), (22, (6,))]
        for truncate in (64, 65):
            for limit, width, expected in ((1, 1, {256}), (-2, 1, {11, 22}), (2, 2, {2, 256}),
                                           (-3, 4, {2, 11, 22}), (0, 8, set()),
                                           (-(1 << 63), 8, {2, 11, 22, 256})):
                with self.subTest(truncate=truncate, limit=limit, width=width):
                    selected = run(0x701, counts, limit, width, truncate)
                    self.assertEqual(set(selected), expected)
                    self.assertEqual({key: row['value'] for key, row in selected.items()},
                                     {key: raw[0] for key, raw in counts if key in expected})
                    if 256 in selected:
                        self.assertEqual(selected[256]['normalization'], 100)
            repopulated = run(0x701, counts, 1, 8, truncate, late=[(2, (1,))])
            self.assertEqual(set(repopulated), {2, 256})
            self.assertEqual(repopulated[2]['value'], 1)
            self.assertNotIn('normalization', repopulated[2])

        encoded = (2 << 48) | (3 << 32) | 0xfffffffe
        histograms = [(11, (encoded, 0, 0, 4, 0, 0)), (22, (encoded, 0, 1, 1, 1, 0)),
                      (33, (encoded, 0, 0, 0, 0, 2)), (44, (encoded, 0, 1, 0, 0, 0))]
        for limit, expected in ((2, {11, 33}), (-2, {22, 44})):
            selected = run(0x708, histograms, limit, 8, 65)
            self.assertEqual({key: row['buckets'] for key, row in selected.items()},
                             {key: list(raw) for key, raw in histograms if key in expected})

        signed = [(1, (-5,)), (2, (1,)), (3, (2,))]
        self.assertEqual(set(run(0x705, signed, -1, 4, 65)), {1})
        self.assertEqual(set(run(0x705, signed, 1, 4, 65)), {3})

        averages = [(33, (1, 7)), (256, (2, 7)), (2, (3, 11)),
                    (11, (2, -6)), (44, (2, -7)), (50, (0, 0))]
        for truncate in (64, 65):
            for limit, expected in ((2, {33, 256}), (-1, {11}), (-3, {11, 44, 50})):
                with self.subTest(avg_limit=limit, truncate=truncate):
                    selected = run(0x704, averages, limit, 2, truncate)
                    self.assertEqual({key: (row['count'], row['sum']) for key, row in selected.items()},
                                     {key: words for key, words in averages if key in expected})
                    if 33 in selected:
                        self.assertEqual(selected[33]['normalization'], 100)

        minimum, maximum = -(1 << 63), (1 << 63) - 1
        boundaries = [(1, (-1, minimum)), (2, (1, minimum)), (3, (-1, maximum)),
                      (4, (minimum, minimum)), (5, (1, maximum))]
        self.assertEqual(set(run(0x704, boundaries, -3, 8, 65)), {1, 2, 3})
        self.assertEqual(set(run(0x704, boundaries, 2, 8, 65)), {4, 5})

        deviations = [(33, (1, 7, 49, 0)), (256, (2, -5, 17, 0)),
                      (2, (2, -5, 25, 0)), (44, (2, 10, 100, 0))]
        for truncate in (64, 65):
            for limit, expected in ((2, {44, 256}), (-2, {2, 33}), (3, {2, 44, 256})):
                with self.subTest(stddev_limit=limit, truncate=truncate):
                    selected = run(0x706, deviations, limit, 2, truncate)
                    self.assertEqual({key: (row['count'], row['sum'], row['sum_squares'])
                                      for key, row in selected.items()},
                                     {key: words[:3] for key, words in deviations if key in expected})
                    if 256 in selected:
                        self.assertEqual(selected[256]['normalization'], 100)

        high_words = [(1, (2, -1, 1, maximum)), (2, (2, 1 << 50, 0, 1 << 36)),
                      (3, (1, minimum, 0, 1 << 62))]
        selected = run(0x706, high_words, 1, 8, 65)
        self.assertEqual(set(selected), {1})
        self.assertEqual(selected[1]['sum_squares'], (maximum << 64) | 1)
        self.assertEqual(set(run(0x706, high_words, -1, 8, 65)), {3})
        with self.assertRaisesRegex(DtraceError, 'requires positive sample counts'):
            run(0x706, [(1, (0, 0, 0, 0)), (2, (1, 7, 49, 0))], 1, 8, 65)
        with self.assertRaisesRegex(DtraceError, 'Invalid DTrace stddev aggregation moments'):
            run(0x706, [(1, (1, 7, 0, 0)), (2, (1, 7, 49, 0))], 1, 8, 65)

        def buckets(frequencies):
            return tuple(frequencies.get(index, 0) for index in range(127))

        quantized = [(33, buckets({66: 1})), (256, buckets({63: 4})), (11, buckets({63: 4})),
                     (22, buckets({61: 1, 63: 1, 65: 1})), (44, buckets({64: -2}))]
        for limit, expected in ((2, {33, 256}), (-2, {22, 44}), (3, {11, 33, 256}), (0, set())):
            with self.subTest(quantize_limit=limit):
                selected = run(0x707, quantized, limit, 2, 65)
                self.assertEqual({key: row['buckets'] for key, row in selected.items()},
                                 {key: list(raw) for key, raw in quantized if key in expected})
                if 33 in selected:
                    self.assertEqual(selected[33]['normalization'], 100)

        wide_quantized = [(11, buckets({66: 1})), (22, buckets({124: 3})), (33, buckets({2: 3})),
                          (44, buckets({2: 3, 63: 4, 124: 3})), (55, buckets({2: 2, 64: 512, 124: 2})),
                          (66, buckets({63: 1}))]
        self.assertEqual(set(run(0x707, wide_quantized, 2, 8, 65)), {22, 55})
        self.assertEqual(set(run(0x707, wide_quantized, -4, 8, 65)), {11, 33, 44, 66})

        linear_parameters = 0x1000a0000f7bc
        linear = [(key, (linear_parameters,) + tuple(bins.get(index, 0) for index in range(12)))
                  for key, bins in ((11, {9: 4}), (22, {1: 1 << 56}), (33, {1: -(1 << 56)}),
                                    (44, {1: 63421 << 47, 2: -(63420 << 47)}),
                                    (55, {1: 1 << 56, 2: 1 << 56}))]
        for limit, expected in ((2, {22, 55}), (-2, {33, 44})):
            selected = run(0x708, linear, limit, 8, 65)
            self.assertEqual({key: row['buckets'] for key, row in selected.items()},
                             {key: list(words) for key, words in linear if key in expected})

        for control, frequencies in (('sum', {64: 1, 124: 1}), ('prefix', {2: 1, 64: 1, 124: 1}),
                                     ('product', {84: (1 << 54) + 2})):
            with self.subTest(inexact_operation=control):
                inexact = [(1, buckets(frequencies)), (2, buckets({124: 1}))]
                with self.assertRaisesRegex(DtraceError, r'quantize trunc\(\) comparison requires --formatter'):
                    run(0x707, inexact, 1, 8, 65)
        linear_base_one = (1 << 48) | (3 << 32) | 1
        with self.assertRaisesRegex(DtraceError, r'lquantize trunc\(\) comparison requires --formatter'):
            run(0x708, [(1, (linear_base_one, 0, (1 << 54) + 2, 0, 0, 0)),
                        (2, (linear_base_one, 1, 1 << 54, 0, 0, 0))], 1, 8, 65)

    def test_json_histogram_coalescing_wraps_native_signed_bucket_words(self):
        minimum, maximum = -(1 << 63), (1 << 63) - 1
        linear_parameters = 0x1000a0000f7bc
        for action, prefix, bucket_count in ((0x707, (), 127), (0x708, (linear_parameters,), 12)):
            with self.subTest(action=action):
                reducer = Aggregations()
                for counters in ((maximum, minimum, 3), (1, -1, -4)):
                    words = (*prefix, *counters, *(0,) * (bucket_count - len(counters)))
                    reducer.update(1, [(1, struct.pack('<Q', 1)), (1, struct.pack('<I', 11)),
                                       (action, struct.pack(f'<{len(words)}q', *words))])
                row, = reducer.results()
                self.assertEqual(row['buckets'], (*prefix, minimum, maximum, -1, *(0,) * (bucket_count - 3)))

    def test_json_mixed_stack_key_widths_follow_native_order_and_truncation(self):
        def aggregate():
            reducer = Aggregations()
            for depth, tag, count in ((2, 9, 10), (2, 1, 2), (4, 5, 1), (4, 0, 6)):
                stack = struct.pack('<QQ', 20, 0x81000200) + bytes((depth - 1) * 8)
                width = len(stack)
                layout = [RecordDescriptor(action, size, offset, 8, 0, argument, 0)
                          for action, size, offset, argument in (
                              (1, 8, 8, 0), (0x101, width, 16, depth), (1, 4, 16 + width, 0),
                              (0x701, 8, 24 + width, 0))]
                fields = [(1, struct.pack('<Q', 1)), (0x101, stack), (1, struct.pack('<I', tag)),
                          (0x701, struct.pack('<q', count))]
                reducer.update(depth, fields, descriptors=layout, normal=tag + 2)
            return reducer

        layout = [RecordDescriptor(4, 8, 8, 8, 0, 0, 1)]
        fields = [(4, struct.pack('<Q', 1))]
        reducer = aggregate()
        for options, tags in (({}, [1, 9, 5, 0]), ({26: 1}, [1, 9, 5, 0]),
                              ({24: 0, 26: 1}, [0, 5, 9, 1]), ({23: 0}, [1, 9, 0, 5]),
                              ({23: 0, 26: 1}, [0, 1, 5, 9]), ({23: 0, 24: 0, 26: 1}, [9, 5, 1, 0])):
            with self.subTest(options=options):
                action, = event_fields(1, 16, layout, fields, None, None, runtime_options=options,
                                       aggregations=reducer)
                rows = action['aggregations']
                self.assertEqual([row['keys'][1]['value'] for row in rows], tags)
                self.assertTrue(all(row['keys'][0]['stack']['depth'] == (2 if tag in (1, 9) else 4)
                                    and row['normalization'] == tag + 2 for row, tag in zip(rows, tags)))
                self.assertEqual(reducer.ordered_rows(reducer.rows, AggregationOrder(options)), rows)
        for limit, expected in ((1, {0}), (-1, {1}), (2, {0, 5}), (-2, {1, 9})):
            reducer = aggregate()
            reducer.truncate(1, limit)
            self.assertEqual({row['keys'][1]['value'] for row in reducer.results()}, expected)

    def test_json_mixed_widths_with_overlapping_record_extents_still_require_formatter(self):
        reducer = Aggregations()
        for width, key in ((2, b'\x01\0'), (4, b'\x01\0\0\0')):
            layout = [RecordDescriptor(action, size, offset, 8, 0, 0, 0)
                      for action, size, offset in ((1, 8, 8), (1, width, 16), (0x701, 8, 24))]
            reducer.update(width, [(1, struct.pack('<Q', 1)), (1, key), (0x701, struct.pack('<q', 1))],
                           descriptors=layout)
        self.assertIsNone(reducer.printa_rows(1))
        with self.assertRaisesRegex(DtraceError, 'mixed aggregation layouts requires --formatter'):
            reducer.truncate(1, 1)
        self.assertEqual(len(list(reducer.results())), 2)

    def test_json_joined_mixed_stack_widths_use_native_offsets_and_missing_templates(self):
        empty = {2: ('sum', ((0x101, 40), (1, 4)), (0,))}
        reducer = Aggregations(describe_variable=empty.get)

        def add(variable, depth, tag, count, normal):
            stack = struct.pack('<QQ', 20, 0x81000200) + bytes((depth - 1) * 8)
            width = len(stack)
            opcode = 0x705 if variable == 2 else 0x701
            layout = [RecordDescriptor(action, size, offset, 8, 0, argument, 0)
                      for action, size, offset, argument in ((1, 8, 8, 0), (0x101, width, 16, depth),
                          (1, 4, 16 + width, 0), (opcode, 8, 24 + width, 0))]
            fields = [(1, struct.pack('<Q', variable)), (0x101, stack), (1, struct.pack('<I', tag)),
                      (opcode, struct.pack('<q', count))]
            reducer.update(variable, fields, descriptors=layout, normal=normal)

        def event(variables, options):
            layout = [RecordDescriptor(4, 8, 8 + index * 8, 8, 0, 0, 1)
                      for index in range(len(variables))]
            fields = [(4, struct.pack('<Q', variable)) for variable in variables]
            action, *_ = event_fields(1, 8 + 8 * len(variables), layout, fields, None, None,
                                      runtime_options=options, aggregations=reducer)
            return action

        def row_keys(rows):
            return [(row['keys'][0]['stack']['depth'], row['keys'][1]['value']) for row in rows]

        add(1, 2, 9, 10, 2)
        add(1, 2, 1, 2, 4)
        unseen = event((1, 2), {})['joined_aggregations']
        self.assertEqual(row_keys(unseen), [(2, 1), (2, 9)])
        self.assertEqual([row['columns'][1] for row in unseen],
                         [dict(kind='aggregation', variable=2, operation='sum', value=0, missing=True)] * 2)
        for row in ((1, 4, 5, 1, 3), (2, 2, 9, 7, 2), (2, 4, 5, 8, 6), (2, 4, 0, 6, 5)):
            add(*row)
        for variables, options, expected in (
                ((1, 2), {}, [(2, 1), (2, 9), (4, 0), (4, 5)]),
                ((2, 1), {}, [(2, 9), (2, 1), (4, 0), (4, 5)]),
                ((1, 2), {25: 1}, [(2, 9), (2, 1), (4, 0), (4, 5)]),
                ((1, 2), {23: 0, 26: 1}, [(4, 0), (2, 1), (4, 5), (2, 9)])):
            with self.subTest(variables=variables, options=options):
                rows = event(variables, options)['joined_aggregations']
                self.assertEqual(row_keys(rows), expected)
                self.assertTrue(all([cell['variable'] for cell in row['columns']] == list(variables) for row in rows))
        rows = event((1, 2, 2), {})['joined_aggregations']
        self.assertTrue(all(row['columns'][1] == row['columns'][2] for row in rows))
        self.assertEqual(rows[0]['columns'][1]['normalization'], 5)
        self.assertEqual(rows[2]['columns'][0]['normalization'], 3)
        repeated = event((1, 2, 2), {25: 1})
        self.assertNotIn('joined_aggregations', repeated)
        self.assertEqual(repeated['value'], 1)
        add(3, 2, 9, 10, 2)
        add(3, 2, 1, 2, 4)
        self.assertNotIn('joined_aggregations', event((1, 2, 3), {25: 1}))

    def test_json_joined_skips_irrelevant_histogram_comparisons_and_keeps_precision_fallback(self):
        linear = (1 << 48) | (3 << 32) | 1
        counts = {64: 1, 124: 1}
        tied_counts = {63: 1, 124: 1}
        power_a = tuple(counts.get(index, 0) for index in range(127))
        power_b = tuple(tied_counts.get(index, 0) for index in range(127))
        linear_a = (linear, 0, (1 << 54) + 2, 0, 0, 0)
        linear_b = (linear, 1, 1 << 54, 0, 0, 0)
        layout = [RecordDescriptor(4, 8, 8, 8, 0, 0, 1), RecordDescriptor(4, 8, 16, 8, 0, 0, 1)]
        fields = [(4, struct.pack('<Q', 1)), (4, struct.pack('<Q', 2))]

        def add(reducer, variable, key, action, words):
            data = struct.pack(f'<{len(words)}q', *words)
            reducer.update(variable, [(1, struct.pack('<Q', variable)), (1, struct.pack('<Q', key)), (action, data)])

        def event(reducer, options):
            action, *_ = event_fields(1, 24, layout, fields, None, None, runtime_options=options,
                                      aggregations=reducer)
            return action

        def keys(action):
            return [row['keys'][0]['value'] for row in action['joined_aggregations']]

        for opcode, first, second in ((0x707, power_a, power_b), (0x708, linear_a, linear_b)):
            with self.subTest(action=opcode):
                reducer = Aggregations()
                for key, count, raw in ((11, 2, first), (22, 1, second)):
                    add(reducer, 1, key, 0x701, (count,))
                    add(reducer, 2, key, opcode, raw)
                self.assertEqual(keys(event(reducer, {})), [22, 11])
                self.assertEqual(keys(event(reducer, {23: 0})), [11, 22])
                reverse = event(reducer, {23: 0, 24: 0, 25: 1})
                self.assertEqual(keys(reverse), [22, 11])
                self.assertEqual([row['columns'][1]['buckets'] for row in reverse['joined_aggregations']],
                                 [second, first])
                self.assertNotIn('joined_aggregations', event(reducer, {25: 1}))

                add(reducer, 1, 22, 0x701, (1,))
                self.assertNotIn('joined_aggregations', event(reducer, {}))
                self.assertEqual(keys(event(reducer, {23: 0})), [11, 22])

                reducer.truncate(2, 0)
                for key in (11, 22):
                    add(reducer, 2, key, opcode, first)
                self.assertEqual(keys(event(reducer, {})), [11, 22])
                self.assertEqual(keys(event(reducer, {25: 1})), [11, 22])

        for action, invalid in ((0x707, power_a[:-1]), (0x708, linear_a[:-1]), (0x706, (0, 0, 0, 0))):
            reducer = Aggregations()
            add(reducer, 1, 11, 0x701, (1,))
            add(reducer, 2, 11, action, invalid)
            self.assertNotIn('joined_aggregations', event(reducer, {23: 0}))

    def test_json_singleton_and_trunc_skip_unneeded_wide_histogram_ranks(self):
        power_a = tuple(int(index in (64, 124)) for index in range(127))
        power_b = tuple(int(index in (63, 124)) for index in range(127))
        linear = ((1 << 48) | (3 << 32) | 1, 0, (1 << 54) + 2, 0, 0, 0)

        def add(reducer, opcode, action, arg, key, words):
            data = struct.pack(f'<{len(words)}q', *words)
            desc = [RecordDescriptor(1, 8, 8, 8, 0, 0, 0), RecordDescriptor(action, len(key), 16, 8, 0, arg, 0),
                    RecordDescriptor(opcode, len(data), 16 + len(key), 8, 0, 0, 0)]
            reducer.update(1, [(1, struct.pack('<Q', 1)), (action, key), (opcode, data)], descriptors=desc)

        for opcode, words in ((0x707, power_a), (0x708, linear)):
            for limit, retained in ((-1, 11), (1, 22)):
                with self.subTest(action=opcode, limit=limit):
                    reducer = Aggregations()
                    for key in (22, 11):
                        add(reducer, opcode, 1, 0, struct.pack('<Q', key), words)
                    self.assertEqual([row['keys'][0]['value'] for row in reducer.printa_rows(1)], [11, 22])
                    reducer.truncate(1, limit)
                    row, = reducer.results()
                    self.assertEqual(row['keys'][0]['value'], retained)
                    self.assertEqual(row['buckets'], words)

        reducer = Aggregations()
        stack = struct.pack('<QQ', 20, 0x81000200) + bytes(24)
        add(reducer, 0x707, 0x101, 4, stack, power_a)
        add(reducer, 0x707, 0x101, 2, stack[:24], power_b)
        self.assertEqual([row['keys'][0]['stack']['depth'] for row in reducer.printa_rows(1)], [2, 4])
        reducer.truncate(1, 1)
        row, = reducer.results()
        self.assertEqual(row['keys'][0]['stack']['depth'], 4)
        self.assertEqual(row['buckets'], power_a)

        reducer = Aggregations()
        add(reducer, 0x707, 1, 0, struct.pack('<Q', 11), power_a)
        add(reducer, 0x707, 1, 0, struct.pack('<Q', 22), power_b)
        self.assertIsNone(reducer.printa_rows(1))
        with self.assertRaisesRegex(DtraceError, 'comparison requires --formatter'):
            reducer.truncate(1, 1)
        self.assertEqual(len(list(reducer.results())), 2)

    def test_json_scalar_count_merging_uses_native_wire_prefixes_and_latest_alias(self):
        reducer = Aggregations()

        def record(width, slot, count, *, normal=1):
            fields = [(1, struct.pack('<Q', 1)), (1, slot[:width]), (0x701, struct.pack('<q', count))]
            descriptors = [RecordDescriptor(action, size, offset, size, 0, 0, 0)
                           for action, size, offset in ((1, 8, 8), (1, width, 16), (0x701, 8, 24))]
            wire = struct.pack('<I4xQ', width, 1) + slot + fields[-1][1]
            reducer.update(width, fields, descriptors=descriptors, normal=normal, wire_record=wire)

        def counts():
            return {row['keys'][0]['value']: row['value'] for row in reducer.results()}

        small = struct.pack('<Q', 2)
        padded = bytes.fromhex('0200ff0100000000')
        wide_value, = struct.unpack('<I', padded[:4])
        record(2, padded, 5, normal=7)
        record(4, padded, 3)
        self.assertEqual(counts(), {2: 8})
        result, = reducer.results()
        self.assertEqual(result['normalization'], 7)
        reducer.truncate(1, 0)

        record(4, small, 5)
        record(4, padded, 8)
        record(2, small, 3)
        self.assertEqual(counts(), {2: 5, wide_value: 11})
        reducer.truncate(1, -1)
        record(2, small, 1)
        self.assertEqual(counts(), {2: 6})
        reducer.truncate(1, 0)

        different_hash = bytes.fromhex('0200010000000000')
        different_value, = struct.unpack('<I', different_hash[:4])
        record(2, different_hash, 9)
        record(4, different_hash, 1)
        self.assertEqual(counts(), {2: 9, different_value: 1})
        self.assertEqual([row['keys'][0]['value'] for row in reducer.printa_rows(1)], [different_value, 2])
        key_first = reducer.printa_rows(1, order=AggregationOrder({23: 0}))
        self.assertEqual([row['keys'][0]['value'] for row in key_first], [2, different_value])
        reducer.truncate(1, 1)
        self.assertEqual(counts(), {2: 9})
        reducer.truncate(1, 0)
        record(1, small, (1 << 63) - 1)
        record(8, small, 1)
        self.assertEqual(counts(), {2: -(1 << 63)})

    def test_json_scalar_key_aliases_use_operation_specific_native_merges(self):
        def add(reducer, opcode, width, key, words, *, value_offset=24):
            data = struct.pack(f'<{len(words)}q', *words)
            slot = key.to_bytes(8, 'little')
            fields = [(1, struct.pack('<Q', 1)), (1, slot[:width]), (opcode, data)]
            desc = [RecordDescriptor(action, size, offset, min(size, 8), 0, 0, 0)
                    for action, size, offset in ((1, 8, 8), (1, width, 16), (opcode, len(data), value_offset))]
            wire = struct.pack('<I4xQ', width, 1) + slot + bytes(value_offset - 24) + data
            reducer.update(width, fields, descriptors=desc, wire_record=wire)

        for opcode, first, second, equal, expected in (
                (0x705, (5,), (-2,), (3,), {'value': 3}),
                (0x702, (8,), (-5,), (-5,), {'value': -5}),
                (0x703, (-9,), (4,), (4,), {'value': 4}),
                (0x704, (2, 10), (1, -1), (1, 3), {'count': 3, 'sum': 9})):
            for widths, order in (((2, 4), [1, 0]), ((4, 2), [0, 1])):
                with self.subTest(action=opcode, widths=widths):
                    reducer = Aggregations()
                    add(reducer, opcode, widths[0], 1, first)
                    add(reducer, opcode, widths[1], 1, second)
                    merged, = reducer.results()
                    self.assertEqual({field: merged[field] for field in expected}, expected)
                    add(reducer, opcode, 4, 0, equal)
                    self.assertEqual([row['keys'][0]['value'] for row in reducer.printa_rows(1)], order)
                    reducer.truncate(1, 1)
                    kept, = reducer.results()
                    self.assertEqual(kept['keys'][0]['value'], order[-1])

        minimum, maximum = -(1 << 63), (1 << 63) - 1
        for opcode, first, second, expected in (
                (0x705, (maximum,), (1,), {'value': minimum}),
                (0x704, (maximum, minimum), (1, -1), {'count': minimum, 'sum': maximum})):
            reducer = Aggregations()
            add(reducer, opcode, 2, 1, first)
            add(reducer, opcode, 4, 1, second)
            merged, = reducer.results()
            self.assertEqual({field: merged[field] for field in expected}, expected)

        reducer = Aggregations()
        add(reducer, 0x705, 2, 1, (5,))
        add(reducer, 0x702, 4, 1, (-4,))
        add(reducer, 0x705, 4, 1, (9,), value_offset=32)
        self.assertEqual({(row['operation'], row['value']) for row in reducer.results()},
                         {('sum', 5), ('min', -4), ('sum', 9)})

    def test_json_native_structured_values_merge_across_scalar_key_widths(self):
        linear = 0x1000a0000f7bc

        def buckets(count, index, frequency):
            return tuple(frequency if bucket == index else 0 for bucket in range(count))

        def add(reducer, opcode, width, words, *, descriptor_arg=None):
            data = struct.pack(f'<{len(words)}q', *words)
            key = (1).to_bytes(8, 'little')
            fields = [(1, struct.pack('<Q', 1)), (1, key[:width]), (opcode, data)]
            arg = (words[0] if opcode == 0x708 else 0) if descriptor_arg is None else descriptor_arg
            desc = [RecordDescriptor(1, 8, 8, 8, 0, 0, 0), RecordDescriptor(1, width, 16, width, 0, 0, 0),
                    RecordDescriptor(opcode, len(data), 24, 8, 0, arg, 0)]
            wire = struct.pack('<I4xQ', width, 1) + key + data
            reducer.update(width, fields, descriptors=desc, wire_record=wire)

        for widths in ((2, 4), (4, 2)):
            for opcode, first, second, expected in (
                    (0x707, buckets(127, 66, 1), buckets(127, 66, 3), {'buckets': buckets(127, 66, 4)}),
                    (0x708, (linear, *buckets(12, 9, 4)), (linear, *buckets(12, 9, 3)),
                     {'buckets': (linear, *buckets(12, 9, 7))}),
                    (0x706, (2, 0, -1, 1), (1, 0, 1, 1), {'count': 3, 'sum': 0, 'sum_squares': 2 << 64})):
                with self.subTest(action=opcode, widths=widths):
                    reducer = Aggregations()
                    add(reducer, opcode, widths[0], first)
                    add(reducer, opcode, widths[1], second)
                    merged, = reducer.results()
                    self.assertEqual({field: merged[field] for field in expected}, expected)

        for different, arg in ((linear + 1, linear + 1), (linear, linear + 1)):
            reducer = Aggregations()
            add(reducer, 0x708, 2, (linear, *buckets(12, 9, 4)))
            add(reducer, 0x708, 4, (different, *buckets(12, 9, 3)), descriptor_arg=arg)
            self.assertEqual(len(list(reducer.results())), 2)
            self.assertIsNone(reducer.printa_rows(1))

    def test_json_compound_numeric_keys_use_native_offsets_and_retained_padding(self):
        aligned_short = ((16, 2), (20, 4))
        aligned_wide = ((16, 4), (20, 4))
        shifted_short = ((16, 2), (18, 2))
        shifted_wide = ((16, 4), (20, 2))

        def add(reducer, layout, slot, count, opcode=0x701):
            data = struct.pack('<q', count)
            value_offset = 16 + len(slot)
            desc = [RecordDescriptor(1, 8, 8, 8, 0, 0, 0),
                    *(RecordDescriptor(1, width, offset, width, 0, 0, 0) for offset, width in layout),
                    RecordDescriptor(opcode, 8, value_offset, 8, 0, 0, 0)]
            wire = struct.pack('<I4xQ', 1, 1) + slot + data
            fields = [(field.action, wire[field.offset:field.offset + field.size]) for field in desc]
            reducer.update(1, fields, descriptors=desc, wire_record=wire)

        clear = bytes.fromhex('0100000002000000')
        shifted = bytes.fromhex('0100020000000000')
        signed_padding = bytes.fromhex('0100ff0102000000')
        reducer = Aggregations()
        add(reducer, aligned_wide, clear, 5)
        add(reducer, aligned_wide, signed_padding, 8)
        add(reducer, aligned_short, clear, 3)
        self.assertEqual([row['value'] for row in reducer.results(native_order=True)], [5, 11])
        reducer.truncate(1, -1)
        add(reducer, aligned_short, clear, 1)
        self.assertEqual([row['value'] for row in reducer.results()], [6])
        reducer.truncate(1, 0)
        add(reducer, aligned_short, clear, 5)
        add(reducer, aligned_wide, clear, 3)
        self.assertEqual([row['value'] for row in reducer.results()], [8])

        reducer = Aggregations()
        add(reducer, shifted_short, shifted, 5, 0x705)
        add(reducer, shifted_wide, clear, 3, 0x705)
        rows = reducer.printa_rows(1)
        self.assertEqual([row['value'] for row in rows], [5, 3])
        self.assertEqual([[key['value'] for key in row['keys']] for row in rows], [[1, 2], [1, 2]])

        reducer = Aggregations()
        zero_second = struct.pack('<Q', 1)
        add(reducer, shifted_short, zero_second, 5)
        add(reducer, shifted_wide, zero_second, 3)
        add(reducer, shifted_wide, bytes(8), 1)
        self.assertEqual([row['value'] for row in reducer.printa_rows(1)], [8, 1])
        reducer.truncate(1, 1)
        self.assertEqual([row['value'] for row in reducer.results()], [1])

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

        def run(aggpercpu, *, use_native_merge=False):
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
                trace(dt, Dof().image(), 1, output, formatter, aggpercpu=aggpercpu,
                      overrides={23: 0} if use_native_merge else None)
            return [row for row in map(json.loads, output.getvalue().splitlines()) if row['kind'] == 'aggregation']

        rows = run(True)
        values = [[slot['value'] for slot in row['per_cpu']] for row in rows[:3]]
        self.assertEqual([row['value'] for row in rows[:3]], [9, 2, -1])
        self.assertEqual(values, [[2, 3, 0, 4], [7, 0, 0, 0], [-5, 0, 0, 0]])
        self.assertEqual([slot['cpu'] for slot in rows[0]['per_cpu']], [0, 1, 2, 3])
        self.assertEqual(rows[3]['sum_squares'], 0)
        self.assertEqual([slot['sum_squares'] for slot in rows[3]['per_cpu']], [(1 << 64) - 1, 1, 0, 0])
        combined = [{key: value for key, value in row.items() if key != 'per_cpu'} for row in rows]
        self.assertEqual(combined, run(False))
        self.assertEqual(combined, run(False, use_native_merge=True))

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

    def test_setopt_pairs_operands_by_the_native_action_and_argument(self):
        raw_name = b'aggrate'.ljust(16, b'\0')
        raw_value = b'20hz'.ljust(16, b'\0')
        scalar = RecordDescriptor(1, 4, 36, 4, 0, 0, 0)
        for action in (74, 75):
            with self.subTest(action=action):
                name = RecordDescriptor(5, 16, 4, 4, 0, action, 10)
                operand = RecordDescriptor(5, 16, 20, 4, 0, action, 11)
                fields = [(5, raw_name), (5, raw_value), (1, struct.pack('<I', 41))]
                settings, changes = {}, []
                rows = event_fields(9, 40, [name, operand, scalar], fields, None, None,
                                    runtime_options=settings, on_option=changes.append)
                self.assertEqual(changes, [dict(name='aggrate', previous=100_000_000, value=50_000_000)])
                self.assertEqual(rows[-1]['value'], 41)
                for invalid in (operand._replace(action=1),
                                operand._replace(arg=73),
                                operand._replace(arg=action | (1 << 32))):
                    settings = {}
                    with self.assertRaisesRegex(DtraceError, 'Invalid DTrace setopt'):
                        event_fields(9, 40, [name, invalid, scalar], fields, None, None, runtime_options=settings)
                    self.assertEqual(settings, {})
                with self.assertRaisesRegex(DtraceError, 'missing its value record'):
                    event_fields(9, 20, [name], fields[:1], None, None, runtime_options={})

    def test_setopt_runtime_integer_spellings_match_native_values(self):
        layout = [RecordDescriptor(5, 32, 4, 4, 0, 75, 91), RecordDescriptor(5, 32, 36, 4, 0, 75, 91)]
        for name, option, text, value, raw_value in (
                ('quiet', 12, b' \t+017', 1, 15),
                ('rawbytes', 20, b'-0', 1, 0),
                ('flowindent', 11, b'Disabled', 0, -2),
                ('stackindent', 19, b' +010', 8, None),
                ('aggsortkeypos', 26, b' +0x2', 2, None),
                ('quiet', 12, b'-18446744073709551615', 1, 1)):
            with self.subTest(name=name, text=text):
                fields = [(5, name.encode().ljust(32, b'\0')), (5, text.ljust(32, b'\0'))]
                formatter, settings, callbacks = Mock(), {}, []
                rows = event_fields(9, 68, layout, fields, None, formatter, runtime_options=settings,
                                    on_option=callbacks.append)
                self.assertEqual(settings, {option: value})
                self.assertEqual(callbacks, [rows[0]['setopt']])
                self.assertEqual(callbacks[0]['value'], value)
                if raw_value is not None:
                    self.assertEqual(callbacks[0]['native_value'], raw_value)
                if name != 'flowindent':
                    formatter.option.assert_called_once_with(option, value)

    def test_invalid_dynamic_integer_reports_native_fault_without_changing_option(self):
        layout = [RecordDescriptor(5, 32, 4, 4, 0, 74, 91), RecordDescriptor(5, 32, 36, 4, 0, 74, 91),
                  RecordDescriptor(1, 4, 68, 4, 0, 0, 92)]
        for text in (b'1_2', b'42 ', b'0b101', b'08', b'-1', b'9223372036854775808', b'18446744073709551616'):
            with self.subTest(text=text):
                fields = [(5, b'quiet'.ljust(32, b'\0')), (5, text.ljust(32, b'\0')), (1, struct.pack('<I', 23))]
                settings, native, callbacks, faults = {12: 1}, {12: 7}, [], []
                rows = event_fields(9, 72, layout, fields, None, None, runtime_options=settings,
                                    on_option=callbacks.append, display_values=native, on_library_fault=faults.append)
                self.assertEqual(settings, {12: 1})
                self.assertEqual(native, {12: 7})
                self.assertEqual(callbacks, [])
                self.assertEqual(faults, [f'couldn\'t set option "quiet" to "{text.decode()}": '
                                          'Invalid value for specified option'])
                self.assertNotIn('setopt', rows[0])
                self.assertEqual(rows[2]['value'], 23)

    def test_active_compiler_setopt_matches_stock_callbacks_and_refusals(self):
        cases = (
            ('amin', 'Stable/Unstable/ISA/', True), ('amin', '', True),
            ('amin', 'Stable//ISA', False), ('amin', 'Stable/Stable/ISA//', False),
            ('late', 'dynamic', True), ('late', 'Dynamic', False),
            ('linkmode', 'primary', True), ('linkmode', 'elf', False),
            ('linktype', 'DoF', True), ('linktype', 'DoF ', False),
            ('stdc', 't', True), ('stdc', 'T', False),
            ('evaltime', 'postinit', True), ('evaltime', 'start', False),
            ('iregs', ' +010tail', True), ('iregs', '0x8', False),
            ('pgmax', '-0', True), ('pgmax', 'invalid', True), ('pgmax', '-3', False),
            ('tregs', '9 ', True), ('tregs', '-1', False),
            ('tree', '2147483647', True), ('tree', '', False),
            ('lazyload', 'ignored', True), ('debug', '1', False),
            ('cpppath', 'dir with spaces/cpp', True), ('ldpath', '', True),
            ('define', 'COUNT=17', True), ('undef', 'COUNT', True),
            ('incdir', 'include fixtures', True), ('libdir', 'library fixtures', True),
            ('syslibdir', '', True),
        )
        for action in (74, 75):
            layout = [RecordDescriptor(5, 32, 4, 4, 0, action, 91), RecordDescriptor(5, 32, 36, 4, 0, action, 91),
                      RecordDescriptor(1, 4, 68, 4, 0, 0, 92)]
            for name, text, accepted in cases:
                with self.subTest(action=action, name=name, text=text):
                    fields = [(5, name.encode().ljust(32, b'\0')), (5, text.encode().ljust(32, b'\0')),
                              (1, struct.pack('<I', 23))]
                    settings, callbacks, faults = {15: 50_000_000}, [], []
                    formatter = Mock()
                    rows = event_fields(9, 72, layout, fields, None, formatter, runtime_options=settings,
                                        on_option=callbacks.append, on_library_fault=faults.append)
                    self.assertEqual(settings, {15: 50_000_000})
                    formatter.option.assert_not_called()
                    self.assertEqual(rows[2]['value'], 23)
                    if accepted:
                        self.assertEqual(callbacks, [dict(name=name, previous=0, value=0)])
                        self.assertEqual(rows[0]['setopt'], callbacks[0])
                        self.assertEqual(faults, [])
                    else:
                        self.assertEqual(callbacks, [])
                        self.assertNotIn('setopt', rows[0])
                        self.assertEqual(faults, [f'couldn\'t set option "{name}" to "{text}": '
                                                  'Invalid value for specified option'])

    def test_active_version_setopt_preserves_known_and_legacy_starting_state(self):
        conflict = 'Requested version conflicts with earlier setting'
        unknown = 'Initial D language version is unknown for this capture'
        sequences = (
            ((1, 6, 2), (('1.4.1', None), ('1.6.1', conflict), ('01.003.', None),
                        ('1.2.3', 'Requested version is not supported by compiler'),
                        ('1.0x0', 'Version is not properly formatted or is too large'),
                        ('1.3', None), ('1.2147483648.2147483648', None), ('1.1', conflict))),
            (None, (('1.4.1', unknown), ('1.5', conflict), ('1.4', unknown),
                    ('4294967297.0.0', None), ('1.1', conflict), ('1', None))),
        )
        for action in (74, 75):
            layout = [RecordDescriptor(5, 32, 4, 4, 0, action, 91), RecordDescriptor(5, 32, 36, 4, 0, action, 91),
                      RecordDescriptor(1, 4, 68, 4, 0, 0, 92)]
            for initial, sequence in sequences:
                version = ActiveCompilerVersion(initial)
                settings = {15: 50_000_000}
                for text, reason in sequence:
                    with self.subTest(action=action, initial=initial, text=text):
                        fields = [(5, b'version'.ljust(32, b'\0')), (5, text.encode().ljust(32, b'\0')),
                                  (1, struct.pack('<I', 23))]
                        callbacks, faults = [], []
                        rows = event_fields(9, 72, layout, fields, None, None, runtime_options=settings,
                                            compiler_version=version, on_option=callbacks.append,
                                            on_library_fault=faults.append)
                        self.assertEqual(settings, {15: 50_000_000})
                        self.assertEqual(rows[2]['value'], 23)
                        if reason == unknown:
                            self.assertFalse(faults)
                            self.assertFalse(callbacks)
                            self.assertNotIn('setopt', rows[0])
                            self.assertEqual(rows[0]['setopt_compatibility'],
                                             dict(name='version', operand=text, message=unknown))
                        elif reason:
                            self.assertEqual(faults, [f'couldn\'t set option "version" to "{text}": {reason}'])
                            self.assertFalse(callbacks)
                            self.assertNotIn('setopt', rows[0])
                        else:
                            self.assertEqual(callbacks, [dict(name='version', previous=0, value=0)])
                            self.assertEqual(rows[0]['setopt'], callbacks[0])
                            self.assertFalse(faults)

    def test_active_version_requires_a_complete_explicit_string_before_inferring_state(self):
        for action in (74, 75):
            state = ActiveCompilerVersion((1, 6, 2))

            def replay(raw):
                last = (36 + len(raw) + 3) & ~3
                descriptors = [RecordDescriptor(5, 32, 4, 4, 0, action, 91),
                               RecordDescriptor(5, len(raw), 36, 4, 0, action, 91),
                               RecordDescriptor(1, 4, last, 4, 0, 0, 92)]
                fields = [(5, b'version'.ljust(32, b'\0')), (5, raw), (1, struct.pack('<I', 41))]
                faults = []
                rows = event_fields(9, last + 4, descriptors, fields, None, None, runtime_options={},
                                    on_library_fault=faults.append, compiler_version=state)
                self.assertEqual(rows[2]['value'], 41)
                return rows[0], faults

            with self.subTest(action=action):
                row, faults = replay(b'1.badprefix')
                self.assertFalse(faults)
                self.assertNotIn('setopt', row)
                self.assertEqual((state.lowest, state.highest), ((1, 6, 2), (1, 6, 2)))
                row, faults = replay(b'001.002.001')
                self.assertFalse(faults)
                self.assertNotIn('setopt', row)
                self.assertIn('terminator', row['setopt_compatibility']['message'])
                self.assertEqual((state.lowest, state.highest), ((1, 2, 0), (1, 6, 2)))
                row, faults = replay(b'1.4.1'.ljust(16, b'\0'))
                self.assertFalse(faults)
                self.assertIn('unknown', row['setopt_compatibility']['message'])
                row, faults = replay(b'1.1'.ljust(16, b'\0'))
                self.assertFalse(faults)
                self.assertEqual(row['setopt'], dict(name='version', previous=0, value=0))
                self.assertEqual((state.lowest, state.highest), ((1, 1, 0), (1, 1, 0)))
                row, faults = replay(bytes(8))
                self.assertFalse(faults)
                self.assertEqual(row['setopt'], dict(name='version', previous=0, value=0))
                self.assertEqual((state.lowest, state.highest), ((1, 0, 0), (1, 0, 0)))
                _, faults = replay(b'1.2.2'.ljust(16, b'\0'))
                self.assertEqual(faults, ['couldn\'t set option "version" to "1.2.2": '
                                          'Requested version conflicts with earlier setting'])

    def test_active_preallocate_uses_a_bounded_local_allocation_and_halves_on_failure(self):
        self.assertEqual(runtime_setting('preallocate', '4k'), (None, 0, None))
        self.assertEqual(runtime_setting('preallocate', '1M'), (None, 0, None))
        with patch('dtrace_script.bytearray', create=True, side_effect=(MemoryError(), bytearray(2048))) as allocate:
            self.assertEqual(runtime_setting('preallocate', ' 0x4K'), (None, 0, None))
            self.assertEqual(allocate.call_args_list, [call(4096), call(2048)])
        with patch('dtrace_script.bytearray', create=True, side_effect=MemoryError) as allocate:
            with self.assertRaisesRegex(CaptureOptionUnresolved, 'zero-size allocation'):
                runtime_setting('preallocate', '512K')
            self.assertEqual(allocate.call_args_list, [call(1 << bits) for bits in range(19, -1, -1)] + [call(0)])
        with patch('dtrace_script.bytearray', create=True) as allocate:
            for value in ('08', '4k ', '4 kb', '4K', ' K', '-1', '9007199254740992K', '18446744073709551616K'):
                with self.subTest(value=value), self.assertRaisesRegex(DtraceError, 'Invalid value for specified option'):
                    runtime_setting('preallocate', value)
            allocate.assert_not_called()

    def test_active_preallocate_retains_the_native_halving_sequence_above_the_host_bound(self):
        cases = (('524289', (262144,)), ('513K', (262656, 131328)), ('1048577', (524288,)),
                 ('4294967295', (524287,)), ('4G', (524287, 262143)),
                 ('9223372036854775807', (524287,)), ('18014398509481984K', (0,)),
                 ('18014398509481985K', (1024,)))
        for text, sizes in cases:
            attempts = [MemoryError()] * (len(sizes) - 1) + [bytearray(sizes[-1])]
            with self.subTest(text=text), patch('dtrace_script.bytearray', create=True, side_effect=attempts) as allocate:
                self.assertEqual(runtime_setting('preallocate', text), (None, 0, None))
                self.assertEqual(allocate.call_args_list, [call(size) for size in sizes])

    def test_active_setopt_does_not_report_an_unobserved_host_outcome(self):
        for name, text, reason in (
                ('ctypes', 'types.ctf', 'CTF file open result is unavailable'),
                ('dtypes', 'types.ctf', 'CTF file open result is unavailable'),
                ('ctypes', '', 'CTF file open result is unavailable'),
                ('dtypes', '', 'CTF file open result is unavailable'),
                ('preallocate', '', 'depends on CRT conversion'),
                ('preallocate', 'K', 'depends on CRT conversion')):
            descriptors = [RecordDescriptor(5, 32, 4, 4, 0, 74, 91), RecordDescriptor(5, 32, 36, 4, 0, 74, 91)]
            fields = [(5, name.encode().ljust(32, b'\0')), (5, text.encode().ljust(32, b'\0'))]
            callbacks = Mock()
            with self.subTest(option=name, text=text), \
                    patch('dtrace_script.bytearray', create=True) as allocate, patch('builtins.open') as open_file:
                rows = event_fields(9, 68, descriptors, fields, None, None, runtime_options={}, on_option=callbacks)
                result = rows[0]['setopt_compatibility']
                self.assertEqual((result['name'], result['operand']), (name, text))
                self.assertIn(reason, result['message'])
                self.assertNotIn('setopt', rows[0])
                callbacks.assert_not_called()
                allocate.assert_not_called()
                open_file.assert_not_called()

    def test_active_preallocate_uses_only_recorded_operand_context(self):
        cases = ((bytes(16), b'K', 0, 'fault'), (bytes(16), b'K', 4, 'adjacent bytes'),
                 (bytes(16), b'\0', 0, 'CRT conversion'), (b'0000004096', b'\0', 0, 'terminator'),
                 (bytes(8), b'\0', 0, 'accepted'))
        for action in (74, 75):
            for raw, preceding, gap, expected in cases:
                name = b'preallocate'.ljust(31, b'\0') + preceding
                offset = 36 + gap
                end = (offset + len(raw) + 3) & ~3
                descriptors = [RecordDescriptor(5, 32, 4, 4, 0, action, 91),
                               RecordDescriptor(5, len(raw), offset, 4, 0, action, 91),
                               RecordDescriptor(1, 4, end, 4, 0, 0, 92)]
                fields = [(5, name), (5, raw), (1, struct.pack('<I', 41))]
                faults, settings = [], {15: 50_000_000}
                with self.subTest(action=action, outcome=expected), patch('dtrace_script.bytearray', create=True) as alloc:
                    rows = event_fields(9, end + 4, descriptors, fields, None, None,
                                        runtime_options=settings, on_library_fault=faults.append)
                    if expected == 'accepted':
                        alloc.assert_called_once_with(1)
                        self.assertEqual(rows[0]['setopt'], dict(name='preallocate', previous=0, value=0))
                        self.assertFalse(faults)
                    else:
                        alloc.assert_not_called()
                        self.assertNotIn('setopt', rows[0])
                        if expected == 'fault':
                            self.assertEqual(faults, ['couldn\'t set option "preallocate" to "": '
                                                      'Invalid value for specified option'])
                        else:
                            self.assertFalse(faults)
                            self.assertIn(expected, rows[0]['setopt_compatibility']['message'])
                self.assertEqual(settings, {15: 50_000_000})
                self.assertEqual(rows[2]['value'], 41)

    def test_active_ctf_setopt_with_omitted_operand_uses_native_filename_one(self):
        for action in (74, 75):
            descriptors = [RecordDescriptor(5, 32, 8, 8, 0, action, 91),
                           RecordDescriptor(5, 8, 40, 8, 0, action, 91),
                           RecordDescriptor(1, 4, 48, 4, 0, 0, 92)]
            for name in ('ctypes', 'dtypes'):
                fields = [(5, name.encode().ljust(32, b'\0')), (5, bytes(8)), (1, struct.pack('<I', 41))]
                settings, callbacks, faults = {15: 50_000_000}, [], []
                with self.subTest(action=action, name=name), patch('builtins.open') as open_file:
                    rows = event_fields(9, 52, descriptors, fields, None, None, runtime_options=settings,
                                        on_option=callbacks.append, on_library_fault=faults.append)
                    open_file.assert_not_called()
                self.assertEqual(rows[0]['setopt_compatibility'], dict(
                    name=name, operand='1', message='Original host CTF file open result is unavailable in this capture'))
                self.assertEqual(settings, {15: 50_000_000})
                self.assertEqual(rows[2]['value'], 41)
                self.assertFalse(callbacks)
                self.assertFalse(faults)

    def test_initial_language_version_applies_to_cli_capture(self):
        with TemporaryDirectory() as directory:
            dof = Path(directory) / 'program.dof'
            dof.write_bytes(Dof().image())
            args = ['dtrace_script.py', '--socket', '/unused', '--dof', str(dof),
                    '--initial-language-version', '1.4.1']
            dt = Mock(spec=Dtracep)
            dt.handle, dt.sock = 1, Mock()
            dt.enable.return_value = 1
            dt.check.side_effect = Dtracep.check.__get__(dt)
            dt.ioctl.side_effect = lambda command, _: (
                0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
            dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
            layout = [RecordDescriptor(5, 16, 4, 4, 0, 74, 91), RecordDescriptor(5, 16, 20, 4, 0, 74, 91)]
            event = struct.pack('<I', 1) + b'version'.ljust(16, b'\0') + b'1.4.1'.ljust(16, b'\0')
            dt.eprobe.return_value = (10, len(event), layout)
            dt.probe.return_value = dict(id=10, provider='dtrace', module='', function='', name='BEGIN')
            first = iter((event,))
            dt.snapshot.side_effect = lambda cpu, aggregation=False: (
                0, next(first, b'') if cpu == 0 and not aggregation else b'', 0, 0)
            output, ticks = StringIO(), iter((0, 0, 0, 0, 0, 1_000_000_000))
            with patch.object(sys, 'argv', args), patch.object(sys, 'stdout', output), \
                    patch('dtrace_script.Dtracep', return_value=dt), \
                    patch('dtrace_script.time.monotonic_ns', side_effect=lambda: next(ticks, 1_000_000_000)):
                self.assertEqual(main(), 0)
            row, = (row for row in map(json.loads, output.getvalue().splitlines()) if row['kind'] == 'event')
            self.assertEqual(row['fields'][0]['setopt'], dict(name='version', previous=0, value=0))
            args[-1] = '1.9'
            errors = StringIO()
            with patch.object(sys, 'argv', args), patch.object(sys, 'stderr', errors), \
                    patch('dtrace_script.Dtracep') as target, self.assertRaises(SystemExit) as rejected:
                main()
            self.assertEqual(rejected.exception.code, 2)
            self.assertIn('--initial-language-version', errors.getvalue())
            target.assert_not_called()

    def test_host_companion_language_version_preserves_legacy_and_newer_compiler_metadata(self):
        with TemporaryDirectory() as directory:
            options = Path(directory) / 'host-options'
            for metadata, expected in ((b'', None), (b'version=1.6.4\n', None), (b'version=1.6.2\n', (1, 6, 2))):
                options.write_bytes(b'droptags\n' + metadata)
                self.assertEqual(read_host_options(options), {'droptags'})
                self.assertEqual(read_host_options(options, include_version=True), ({'droptags'}, expected))

    def test_dynamic_rate_boundaries_preserve_signed_results_and_keep_faults_local(self):
        layout = [RecordDescriptor(5, 32, 4, 4, 0, 75, 91), RecordDescriptor(5, 32, 36, 4, 0, 75, 91),
                  RecordDescriptor(1, 4, 68, 4, 0, 0, 92)]
        cases = [('0x1d', 29, None), ('-18446744073709551615ns', 1, None),
                 ('9223372036854775807ns', (1 << 63) - 1, None), ('18446744073739552us', 30_000_384, None),
                 ('9223372036854776us', -(1 << 63) + 192, None), ('18446744073709551us', -616, None)]
        for text in ('08ms', '20 ms', '20ms ', '20fsec', '1.5ms', '-1ns', '9223372036854775808hz',
                     '18446744073709551616ns'):
            cases.append((text, None, f'couldn\'t set option "aggrate" to "{text}": '
                                       'Invalid value for specified option'))
        for text, expected, message in cases:
            with self.subTest(text=text):
                fields = [(5, b'aggrate'.ljust(32, b'\0')), (5, text.encode().ljust(32, b'\0')),
                          (1, struct.pack('<I', 23))]
                settings, callbacks, faults = {15: 80_000_000}, [], []
                rows = event_fields(9, 72, layout, fields, None, None, runtime_options=settings,
                                    on_option=callbacks.append, on_library_fault=faults.append)
                self.assertEqual(rows[2]['value'], 23)
                if message is not None:
                    self.assertEqual(settings, {15: 80_000_000})
                    self.assertEqual(callbacks, [])
                    self.assertEqual(faults, [message])
                else:
                    self.assertEqual(settings, {15: expected})
                    self.assertEqual(faults, [])
                    self.assertEqual(callbacks, [dict(name='aggrate', value=expected, previous=80_000_000)])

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

    def test_initial_rawbytes_requires_a_formatter_to_change_display(self):
        self.assertEqual(trace_option('rawbytes=0'), (20, 1))
        self.assertEqual(trace_option('rawbytes=off'), (20, 0))
        self.assertEqual(verify_program(options_dof({20: (1 << 64) - 2}))[1], {20: 0})
        dt = Mock()
        dt.handle = None
        with self.assertRaisesRegex(ValueError, 'rawbytes requires --formatter'):
            trace(dt, Dof().image(), 1, StringIO(), overrides={20: 1})
        dt.hello.assert_not_called()
        dt.open.assert_not_called()

    def test_json_only_capture_retains_active_display_option_outcomes(self):
        option, _ = trace_option('stackindent=3')
        for action in (74, 75):
            with self.subTest(action=action):
                layout, fields = [], []
                offset = 4
                changes = ((b'rawbytes', b'0'), (b'stackindent', b'3'), (b'stackindent', b'0b1'),
                           (b'rawbytes', b'off'), (b'stackindent', b'unset'))
                for cookie, operands in enumerate(changes, 81):
                    for raw in operands:
                        layout.append(RecordDescriptor(5, 16, offset, 4, 0, action, cookie))
                        fields.append((5, raw.ljust(16, b'\0')))
                        offset += 16
                layout.append(RecordDescriptor(1, 4, offset, 4, 0, 0, 90))
                fields.append((1, struct.pack('<I', 41)))
                settings, display, callbacks, faults = {option: -2}, {}, [], []
                rows = event_fields(9, offset + 4, layout, fields, None, None, runtime_options=settings,
                                    display_values=display, on_option=callbacks.append, on_library_fault=faults.append)
                self.assertEqual(callbacks, [
                    dict(name='rawbytes', previous=None, value=1, native_previous=-2, native_value=0),
                    dict(name='stackindent', previous=-2, value=3),
                    dict(name='rawbytes', previous=1, value=0, native_previous=0, native_value=-2),
                    dict(name='stackindent', previous=3, value=-2),
                ])
                self.assertEqual([row['setopt'] for row in rows if 'setopt' in row], callbacks)
                self.assertEqual(faults, ['couldn\'t set option "stackindent" to "0b1": '
                                          'Invalid value for specified option'])
                self.assertEqual(rows[-1], dict(action=1, value=41))
                self.assertEqual(settings, {option: -2, 20: 0})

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
        with self.assertRaisesRegex(DtraceError, 'Operation illegal when tracing is active'):
            event_fields(9, 40, layout, fields, None, None, runtime_options={})
        report = Mock()
        settings = {}
        rows = event_fields(9, 40, layout, fields, None, None, runtime_options=settings,
                            on_library_fault=report)
        report.assert_called_once_with('couldn\'t set option "bufsize" to "4k": '
                                       'Operation illegal when tracing is active')
        self.assertEqual(settings, {})
        self.assertEqual(rows[2]['value'], 23)

    def test_default_cli_drains_records_after_a_library_setopt_fault(self):
        dt = Mock(spec=Dtracep)
        dt.handle, dt.sock = 1, Mock()
        dt.enable.return_value = 1
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        fields = [RecordDescriptor(5, 16, 4, 4, 0, 74, 81),
                  RecordDescriptor(5, 16, 20, 4, 0, 74, 81),
                  RecordDescriptor(1, 4, 36, 4, 0, 0, 82)]
        data = struct.pack('<I', 1) + b'bufsize'.ljust(16, b'\0') + b'4k'.ljust(16, b'\0') + struct.pack('<I', 41)
        dt.eprobe.return_value = (10, len(data), fields)
        dt.probe.return_value = dict(id=10, provider='dtrace', module='', function='', name='BEGIN')
        packets = iter((data, b''))
        dt.snapshot.side_effect = lambda cpu, aggregation=False: (
            0, next(packets, b'') if not cpu and not aggregation else b'', 0, 0)
        now = 0

        def sleep(seconds):
            nonlocal now
            now += round(seconds * 10**9)

        with TemporaryDirectory() as temporary:
            image = Path(temporary) / 'capture.dof'
            image.write_bytes(Dof().image())
            argv = ['dtrace_script.py', '--socket', str(Path(temporary) / 'fixture.sock'),
                    '--dof', str(image), '--seconds', '0.05']
            out, err = StringIO(), StringIO()
            with (patch.object(sys, 'argv', argv), patch.object(sys, 'stdout', out), patch.object(sys, 'stderr', err),
                  patch('dtrace_script.Dtracep', return_value=dt),
                  patch('dtrace_script.time.monotonic_ns', side_effect=lambda: now),
                  patch('dtrace_script.time.sleep', side_effect=sleep)):
                self.assertEqual(main(), 0)

        event, summary = map(json.loads, out.getvalue().splitlines())
        self.assertEqual((event['kind'], event['fields'][-1]['value']), ('event', 41))
        self.assertEqual((summary['kind'], summary['stop_reason'], summary['library_faults']), ('summary', 'timeout', 1))
        self.assertEqual(err.getvalue(), 'dtrace: error on enabled probe ID 1 (ID 10: dtrace:::BEGIN): '
                         'couldn\'t set option "bufsize" to "4k": Operation illegal when tracing is active\n')
        self.assertNotIn(call(error_dof()), dt.enable.call_args_list)
        dt.close.assert_called_once()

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

    def test_json_trace_applies_native_join_sort_options_at_each_action(self):
        aggregation = [RecordDescriptor(action, width, offset, width, 0, 0, 0)
                       for action, width, offset in ((1, 8, 8), (1, 4, 16), (1, 4, 20), (0x705, 8, 24))]
        samples = ((3, 2, 4, 60, 1), (2, 3, 5, 40, 4), (1, 1, 1, 50, 2),
                   (3, 1, 4, 60, 3), (1, 3, 4, 20, 3))
        snapshot = b''.join(struct.pack('<I4xQIIq', variable, variable, first, second, value)
                            for first, second, *values in samples for variable, value in enumerate(values, 1))
        principal = bytearray(struct.pack('<I4x', 1))
        layout = []

        def statement(action, argument, fields):
            group = len(layout) + 1
            for raw in fields:
                layout.append(RecordDescriptor(action, len(raw), len(principal), 8, 0, argument, group))
                principal.extend(raw)

        def printa(*variables):
            statement(4, 0, [struct.pack('<Q', variable) for variable in variables])

        def setopt(name, raw):
            statement(5, 74, [value.encode().ljust(16, b'\0') for value in (name, raw)])

        printa(1, 2, 3)
        setopt('aggsortkeypos', '1')
        setopt('aggsortkey', '0')
        setopt('aggsortrev', '0')
        printa(1, 2, 3)
        printa(1)
        setopt('aggsortkey', 'off')
        printa(1, 2, 3)
        setopt('aggsortrev', 'off')
        printa(1, 2, 3)
        setopt('aggsortpos', '2')
        printa(1, 2, 3)

        dt = Mock(spec=Dtracep)
        dt.handle, dt.sock = 1, Mock()
        dt.enable.return_value = 1
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.aggdesc.return_value = 32, aggregation
        dt.eprobe.return_value = 40, len(principal), layout
        dt.probe.return_value = dict(id=40, provider='dtrace', module='', function='', name='BEGIN')
        dt.snapshot.side_effect = lambda cpu, aggregation=False: (
            0, (snapshot if aggregation else bytes(principal)) if cpu == 0 else b'', 0, 0)
        output = StringIO()
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            result = trace(dt, Dof().image(), 1, output, overrides=dict([trace_option('aggsortpos=1')]))
        self.assertEqual(result, 0)
        sent = verify_program(dt.enable.call_args.args[0], options_only=True)[1]
        self.assertTrue({23, 24, 25, 26}.isdisjoint(sent))
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        action, = [row for row in rows if row['kind'] == 'event']

        def keys(group):
            return [tuple(key['value'] for key in entry['keys']) for entry in group]

        joins = [row['joined_aggregations'] for row in action['fields'] if 'joined_aggregations' in row]
        value_first = [(1, 3), (2, 3), (1, 1), (3, 2), (3, 1)]
        key_reverse = [(2, 3), (1, 3), (3, 2), (3, 1), (1, 1)]
        tail_first = [(3, 2), (1, 1), (1, 3), (3, 1), (2, 3)]
        self.assertEqual([keys(group) for group in joins],
                         [value_first, key_reverse, list(reversed(value_first)), value_first, tail_first])
        for group in joins:
            self.assertTrue(all([cell['variable'] for cell in row['columns']] == [1, 2, 3] for row in group))
        singleton, = [row['aggregations'] for row in action['fields'] if 'aggregations' in row]
        self.assertEqual(keys(singleton), key_reverse)
        final = [row for row in rows if row['kind'] == 'aggregation']
        self.assertEqual([row['variable'] for row in final], [1] * 5 + [2] * 5 + [3] * 5)
        self.assertEqual(keys(final[:5]), [(1, 1), (3, 1), (3, 2), (1, 3), (2, 3)])
        self.assertEqual([row['setopt'] for row in action['fields'] if 'setopt' in row], [
            dict(name='aggsortkeypos', previous=-2, value=1), dict(name='aggsortkey', previous=-2, value=0),
            dict(name='aggsortrev', previous=-2, value=0), dict(name='aggsortkey', previous=0, value=-2),
            dict(name='aggsortrev', previous=0, value=-2), dict(name='aggsortpos', previous=1, value=2),
        ])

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

    def test_stackindent_accepts_64bit_range_unset_and_default_previous(self):
        for spec, expected in (
            ('stackindent=4294967296', (19, 4294967296)),
            ('stackindent=4294967299', (19, 4294967299)),
            ('stackindent=0x7fffffffffffffff', (19, (1 << 63) - 1)),
            ('stackindent=unset', (19, -2)),
            ('stackindent=off', (19, -2)),
            ('stackindent=', (19, -2)),
        ):
            with self.subTest(spec=spec):
                self.assertEqual(trace_option(spec), expected)
        for invalid in ('stackindent=-1', 'stackindent=-2', 'stackindent=0x8000000000000000'):
            with self.subTest(invalid=invalid), self.assertRaises(ArgumentTypeError):
                trace_option(invalid)
        self.assertEqual(verify_program(options_dof({19: (1 << 64) - 2}), options_only=True)[1], {19: -2})
        self.assertEqual(verify_program(options_dof({19: (1 << 63) - 1}), options_only=True)[1],
                         {19: (1 << 63) - 1})
        with self.assertRaisesRegex(ValueError, 'stackindent exceeds the DTrace integer range'):
            verify_program(options_dof({19: 1 << 63}), options_only=True)

        for action in (74, 75):
            with self.subTest(action=action):
                layout = [RecordDescriptor(5, 32, 4, 4, 0, action, 1),
                          RecordDescriptor(5, 32, 36, 4, 0, action, 1)]
                settings, callbacks, faults = {}, [], []
                formatter = Mock()
                for operand in ('3', '4294967299', '9223372036854775807', '9223372036854775808', 'unset'):
                    fields = [(5, b'stackindent'.ljust(32, b'\0')),
                              (5, operand.encode().ljust(32, b'\0'))]
                    event_fields(9, 68, layout, fields, None, formatter, runtime_options=settings,
                                 on_option=callbacks.append, on_library_fault=faults.append)
                self.assertEqual(callbacks, [
                    dict(name='stackindent', previous=-2, value=3),
                    dict(name='stackindent', previous=3, value=4294967299),
                    dict(name='stackindent', previous=4294967299, value=(1 << 63) - 1),
                    dict(name='stackindent', previous=(1 << 63) - 1, value=-2),
                ])
                self.assertEqual(faults, [
                    'couldn\'t set option "stackindent" to "9223372036854775808": '
                    'Invalid value for specified option',
                ])
                self.assertEqual(formatter.option.call_args_list, [
                    call(19, 3), call(19, 4294967299), call(19, (1 << 63) - 1), call(19, -2),
                ])

    def test_active_compiler_atoi_overflow_reports_compatibility_without_fault(self):
        overflows = ('2147483648', '+2147483648', '-2147483649', '99999999999999999999', '  0002147483648tail')
        for action in (74, 75):
            layout = [RecordDescriptor(5, 32, 4, 4, 0, action, 1),
                      RecordDescriptor(5, 32, 36, 4, 0, action, 1),
                      RecordDescriptor(1, 4, 68, 4, 0, 0, 2)]
            for name in ('iregs', 'pgmax', 'tregs', 'tree'):
                for operand in overflows:
                    with self.subTest(action=action, name=name, operand=operand):
                        fields = [(5, name.encode().ljust(32, b'\0')),
                                  (5, operand.encode().ljust(32, b'\0')),
                                  (1, struct.pack('<I', 41))]
                        callbacks, faults = [], []
                        rows = event_fields(9, 72, layout, fields, None, None, runtime_options={},
                                            on_option=callbacks.append, on_library_fault=faults.append)
                        self.assertEqual(callbacks, [])
                        self.assertEqual(faults, [])
                        self.assertNotIn('setopt', rows[0])
                        self.assertEqual(rows[0]['setopt_compatibility']['name'], name)
                        self.assertEqual(rows[0]['setopt_compatibility']['operand'], operand)
                        self.assertIn('atoi range', rows[0]['setopt_compatibility']['message'])
                        self.assertEqual(rows[2]['value'], 41)
                for malformed in ('spam', '', ' +', '0x8'):
                    with self.subTest(action=action, name=name, malformed=malformed):
                        fields = [(5, name.encode().ljust(32, b'\0')),
                                  (5, malformed.encode().ljust(32, b'\0')),
                                  (1, struct.pack('<I', 41))]
                        callbacks, faults = [], []
                        rows = event_fields(9, 72, layout, fields, None, None, runtime_options={},
                                            on_option=callbacks.append, on_library_fault=faults.append)
                        self.assertNotIn('setopt_compatibility', rows[0])
                        if name == 'pgmax':
                            self.assertEqual(callbacks, [dict(name=name, previous=0, value=0)])
                            self.assertEqual(faults, [])
                        else:
                            self.assertEqual(callbacks, [])
                            self.assertEqual(faults, [
                                f'couldn\'t set option "{name}" to "{malformed}": '
                                'Invalid value for specified option',
                            ])

    def test_unterminated_setopt_strings_report_compatibility_for_all_options(self):
        cases = (
            (b'quiet'.ljust(16, b'\0'), b'0000000000'),
            (b'stackindent'.ljust(16, b'\0'), b'0000000003'),
            (b'aggrate'.ljust(16, b'\0'), b'000000010'),
            (b'bufsize'.ljust(16, b'\0'), b'0000004096'),
            (b'iregs'.ljust(16, b'\0'), b'0000000008'),
            (b'quiet12345678901', b'1'.ljust(16, b'\0')),
            (b'vers', b'1.4.1'.ljust(16, b'\0')),
        )
        for action in (74, 75):
            for name_raw, val_raw in cases:
                with self.subTest(action=action, name=name_raw, value=val_raw):
                    last = (4 + len(name_raw) + len(val_raw) + 3) & ~3
                    layout = [RecordDescriptor(5, len(name_raw), 4, 4, 0, action, 1),
                              RecordDescriptor(5, len(val_raw), 4 + len(name_raw), 4, 0, action, 1),
                              RecordDescriptor(1, 4, last, 4, 0, 0, 2)]
                    fields = [(5, name_raw), (5, val_raw), (1, struct.pack('<I', 41))]
                    settings, callbacks, faults = {}, [], []
                    version = ActiveCompilerVersion((1, 6, 2))
                    rows = event_fields(9, last + 4, layout, fields, None, None, runtime_options=settings,
                                        on_option=callbacks.append, on_library_fault=faults.append,
                                        compiler_version=version)
                    self.assertEqual(settings, {})
                    self.assertEqual(callbacks, [])
                    self.assertEqual(faults, [])
                    self.assertNotIn('setopt', rows[0])
                    self.assertIn('terminator', rows[0]['setopt_compatibility']['message'])
                    self.assertEqual(rows[2]['value'], 41)
                    if name_raw == b'vers':
                        self.assertEqual((version.lowest, version.highest), ((1, 4, 1), (1, 6, 2)))

        # Omitted operands (<= 8 bytes) never inspect record bytes and stay accepted.
        layout = [RecordDescriptor(5, 16, 4, 4, 0, 74, 1), RecordDescriptor(5, 8, 20, 8, 0, 74, 1)]
        fields = [(5, b'stackindent'.ljust(16, b'\0')), (5, b'ABCDEFGH')]
        settings, callbacks = {}, []
        rows = event_fields(9, 28, layout, fields, None, None, runtime_options=settings,
                            on_option=callbacks.append)
        self.assertEqual(settings, {19: 1})
        self.assertEqual(callbacks, [dict(name='stackindent', previous=-2, value=1)])
        self.assertNotIn('setopt_compatibility', rows[0])

    def test_trace_option_ascii_unit_guard_destructive_range_and_rate_units(self):
        for invalid in ('aggsize=4\u212a', 'bufsize=4\u212a', 'strsize=4\u212a',
                        'aggsize=k', 'bufsize=k', 'specsize=m', 'strsize=g'):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(
                    ArgumentTypeError, 'Invalid value for specified option'):
                trace_option(invalid)
        for bad_rate in ('aggrate=20fsec', 'cleanrate=4\u212a'):
            with self.subTest(bad_rate=bad_rate), self.assertRaisesRegex(
                    ArgumentTypeError, 'Invalid DTrace interval'):
                trace_option(bad_rate)
        self.assertEqual(trace_option('aggsize=0k'), (3, 0))
        self.assertEqual(trace_option('destructive=yes'), (18, 1))
        self.assertEqual(trace_option('destructive=2'), (18, 2))
        self.assertEqual(trace_option('destructive=0x7fffffffffffffff'), (18, (1 << 63) - 1))
        self.assertEqual(verify_program(options_dof({18: 2}), options_only=True)[1], {18: 2})
        self.assertEqual(verify_program(options_dof({18: (1 << 63) - 1}), options_only=True)[1],
                         {18: (1 << 63) - 1})
        with self.assertRaisesRegex(ValueError, 'Invalid DTrace destructive setting'):
            verify_program(options_dof({18: 1 << 63}), options_only=True)

    def test_system_handler_and_text_flush_ordering_stay_inert_by_default(self):
        class RecordingStream:
            def __init__(self, log):
                self.log = log
                self.parts = []

            def write(self, chunk):
                if chunk:
                    self.parts.append(chunk)
                    self.log.append(('write', chunk))
                return len(chunk)

            def flush(self):
                self.log.append(('flush', ''.join(self.parts)))

            def getvalue(self):
                return ''.join(self.parts)

        probe = dict(id=10, provider='dtrace', module='', function='', name='BEGIN')
        layout = [
            RecordDescriptor(3, 4, 4, 4, 1, 0, 81),
            RecordDescriptor(DTRACEACT_SYSTEM, 4, 8, 4, 2, 0, 82),
            RecordDescriptor(3, 8, 16, 8, 3, 0, 83),
        ]
        event_data = struct.pack('<Iii4xQ', 1, 17, 41, 0)
        formats = {1: b'before %d|', 2: b'echo %d', 3: b'|after'}

        def make_dt():
            dt = Mock(spec=Dtracep)
            dt.handle, dt.sock = 1, Mock()
            dt.enable.return_value = 1
            dt.check.side_effect = Dtracep.check.__get__(dt)
            dt.ioctl.side_effect = lambda command, _: (
                0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
            dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
            dt.eprobe.return_value = (10, len(event_data), layout)
            dt.probe.return_value = probe
            dt.format_string.side_effect = formats.__getitem__
            packets = iter((event_data, b''))
            dt.snapshot.side_effect = lambda cpu, aggregation=False: (
                0, next(packets, b'') if cpu == 0 and not aggregation else b'', 0, 0)
            return dt

        # Default (no system_handler): flushes text_output at system() boundary, never executes host shell.
        log = []
        stream = RecordingStream(log)
        formatter = Mock()
        formatter.render.side_effect = [(1, 'before 17|'), (1, '|after')]
        formatter.render_system.return_value = (1, 'echo 41')
        out = StringIO()
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)), \
                patch('os.system', side_effect=AssertionError('os.system must never be called')), \
                patch('subprocess.run', side_effect=AssertionError('subprocess.run must never be called')):
            self.assertEqual(trace(make_dt(), Dof().image(), 1, out, formatter, text_output=stream), 0)
        heading = f'{"CPU":>3} {"ID":>6} {"FUNCTION:NAME":>32}\n'
        label = f'{0:3d} {10:6d} {":BEGIN":>32} '
        self.assertEqual(log, [
            ('write', heading + label),
            ('write', 'before 17|'),
            ('flush', heading + label + 'before 17|'),
            ('write', '|after'),
            ('write', '\n'),
            ('write', '\n'),
        ])
        event, _ = map(json.loads, out.getvalue().splitlines())
        self.assertEqual(event['fields'][1]['system']['command'], 'echo 41')

        # With system_handler: invoked strictly after flush and before later actions; supports abort.
        for abort_code in (None, -1, 1):
            with self.subTest(abort_code=abort_code):
                log = []
                stream = RecordingStream(log)
                received = []

                def handler(row):
                    log.append(('system', row['command']))
                    received.append(row)
                    return abort_code

                formatter = Mock()
                formatter.render.side_effect = [(1, 'before 17|'), (1, '|after')]
                formatter.render_system.return_value = (1, 'echo 41')
                dt = make_dt()
                out = StringIO()
                with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
                    if abort_code is None:
                        self.assertEqual(trace(dt, Dof().image(), 1, out, formatter,
                                               text_output=stream, system_handler=handler), 0)
                    else:
                        with self.assertRaisesRegex(DtraceError, 'system callback requested abort'):
                            trace(dt, Dof().image(), 1, out, formatter,
                                  text_output=stream, system_handler=handler)
                self.assertEqual(received, [dict(
                    kind='system', cpu=0, epid=1, probe_id=10, probe=probe,
                    format_hex=formats[2].hex(),
                    records=[dict(value=41, raw_hex=struct.pack('<i', 41).hex())],
                    command='echo 41',
                )])
                if abort_code is None:
                    self.assertEqual(log[2:5], [
                        ('flush', heading + label + 'before 17|'),
                        ('system', 'echo 41'),
                        ('write', '|after'),
                    ])
                else:
                    self.assertEqual(log, [
                        ('write', heading + label),
                        ('write', 'before 17|'),
                        ('flush', heading + label + 'before 17|'),
                        ('system', 'echo 41'),
                    ])
                    self.assertEqual(out.getvalue(), '')
                    dt.ioctl.assert_called_with(IOC_STOP, bytes(4))
                    dt.close.assert_called_once_with()

        # JSON-only mode (no formatter) still delivers system_handler without 'command'.
        received = []
        out = StringIO()
        with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            self.assertEqual(trace(make_dt(), Dof().image(), 1, out, system_handler=received.append), 0)
        self.assertEqual(received, [dict(
            kind='system', cpu=0, epid=1, probe_id=10, probe=probe,
            format_hex=formats[2].hex(),
            records=[dict(value=41, raw_hex=struct.pack('<i', 41).hex())],
        )])

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_native_formatter_handles_64bit_stackindent_and_aggsort_options(self):
        with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter:
            stack = RecordDescriptor(0x101, 24, 8, 8, 0, 2, 0)
            raw = struct.pack('<3Q', 0x10006, 0x81000109, 0)
            for idx, (opt_val, spaces) in enumerate((
                (4294967296, 0),
                (4294967299, 3),
                (8589934590, 2),
                (-2, 14),
            )):
                formatter.option(19, opt_val)
                text = formatter.render_stack(stack, raw, event=(9, idx))
                self.assertEqual(text, '\n' + ' ' * spaces + '0x81000109\n')
            for option in (23, 24, 25, 26):
                formatter.option(option, (1 << 63) - 1)
                formatter.option(option, -2)

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_native_formatter_renders_system_commands_with_strsize_and_symbols(self):
        base = 0x81000250
        with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter:
            formatter.symbols([(base, base + 0x20, 'kernel', 'entry')])
            cases = (
                (256, b'echo hello world', [RecordDescriptor(DTRACEACT_SYSTEM, 8, 8, 8, 1, 0, 1)],
                 struct.pack('<I4xQ', 1, 0), 'echo hello world'),
                (256, b'literal %% check', [RecordDescriptor(DTRACEACT_SYSTEM, 8, 8, 8, 1, 0, 2)],
                 struct.pack('<I4xQ', 1, 0), 'literal % check'),
                (256, b'%%', [RecordDescriptor(DTRACEACT_SYSTEM, 8, 8, 8, 1, 0, 3)],
                 struct.pack('<I4xQ', 1, 0), '%'),
                (256, b'cmd %d %s %a [%*d] [%.*s] %%', [
                    RecordDescriptor(DTRACEACT_SYSTEM, 4, 4, 4, 1, 0, 4),
                    RecordDescriptor(DTRACEACT_SYSTEM, 16, 8, 1, 1, 0, 4),
                    RecordDescriptor(DTRACEACT_SYSTEM, 8, 24, 8, 1, 0, 4),
                    RecordDescriptor(DTRACEACT_SYSTEM, 4, 32, 4, 1, 0, 4),
                    RecordDescriptor(DTRACEACT_SYSTEM, 4, 36, 4, 1, 0, 4),
                    RecordDescriptor(DTRACEACT_SYSTEM, 4, 40, 4, 1, 0, 4),
                    RecordDescriptor(DTRACEACT_SYSTEM, 8, 44, 1, 1, 0, 4),
                ], (struct.pack('<Ii', 1, -42) + b'val\0tail'.ljust(16, b'\0')
                    + struct.pack('<Qiii', base + 4, 6, 7, 4) + b'abcdef\0\0'),
                 'cmd -42 val kernel`entry+0x4 [     7] [abcd] %'),
                (16, b'command=%s-%d', [
                    RecordDescriptor(DTRACEACT_SYSTEM, 16, 4, 1, 1, 0, 5),
                    RecordDescriptor(DTRACEACT_SYSTEM, 4, 20, 4, 1, 0, 5),
                ], struct.pack('<I', 1) + b'abcdefghijklmno\0' + struct.pack('<i', 99),
                 'command=abcdefg'),
                (1, b'nonempty %d', [RecordDescriptor(DTRACEACT_SYSTEM, 4, 4, 4, 1, 0, 6)],
                 struct.pack('<Ii', 1, 7), ''),
                (256, b'ab%ccd', [RecordDescriptor(DTRACEACT_SYSTEM, 4, 4, 4, 1, 0, 7)],
                 struct.pack('<II', 1, 0), 'abcd'),
            )
            for strsize, pattern, layout, raw_buf, expected in cases:
                with self.subTest(pattern=pattern, strsize=strsize):
                    formatter.option(6, strsize)
                    fields = [(d.action, raw_buf[d.offset:d.offset + d.size]) for d in layout]
                    rows = event_fields(1, len(raw_buf), layout, fields, lambda _, p=pattern: p, formatter)
                    self.assertEqual(rows[0]['system']['command'], expected)
                    self.assertNotIn('text', rows[0])

        # Verify trace() forwards strsize to Formatter and flushes text_output before system_handler.
        probe = dict(id=10, provider='dtrace', module='', function='', name='BEGIN')
        layout = [
            RecordDescriptor(3, 4, 4, 4, 1, 0, 10),
            RecordDescriptor(DTRACEACT_SYSTEM, 4, 8, 4, 2, 0, 11),
            RecordDescriptor(3, 8, 16, 8, 3, 0, 12),
        ]
        event_data = struct.pack('<Iii4xQ', 1, 17, 41, 0)
        formats = {1: b'before %d|', 2: b'command=%d', 3: b'|after'}
        dt = Mock(spec=Dtracep)
        dt.handle, dt.sock = 1, Mock()
        dt.enable.return_value = 1
        dt.check.side_effect = Dtracep.check.__get__(dt)
        dt.ioctl.side_effect = lambda command, _: (
            0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
        dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
        dt.eprobe.return_value = (10, len(event_data), layout)
        dt.probe.return_value = probe
        dt.format_string.side_effect = formats.__getitem__
        packets = iter((event_data, b''))
        dt.snapshot.side_effect = lambda cpu, aggregation=False: (
            0, next(packets, b'') if cpu == 0 and not aggregation else b'', 0, 0)

        events = []
        buffered_log = []
        text = StringIO()
        orig_flush = text.flush

        def tracked_flush():
            events.append(('flush', text.getvalue()))
            orig_flush()

        text.flush = tracked_flush
        out = StringIO()
        with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter, \
                patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            rc = trace(dt, Dof().image(), 1, out, formatter,
                       overrides={6: 9, 12: 1},
                       text_output=text,
                       system_handler=lambda row: events.append(('system', row['command'])))
        self.assertEqual(rc, 0)
        self.assertEqual(events, [('flush', 'before 17|'), ('system', 'command=')])
        self.assertEqual(text.getvalue(), 'before 17||after\n')

        # Buffered mode (-B) formats system() safely without emitting buffered frames for it.
        dt.snapshot.side_effect = lambda cpu, aggregation=False: (
            0, event_data if cpu == 0 and not aggregation else b'', 0, 0)
        out2 = StringIO()
        with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter, \
                patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
            rc = trace(dt, Dof().image(), 1, out2, formatter,
                       buffered_handler=buffered_log.append)
        self.assertEqual(rc, 0)
        event_row = next(row for row in map(json.loads, out2.getvalue().splitlines()) if row['kind'] == 'event')
        self.assertEqual(event_row['fields'][1]['system']['command'], 'command=41')
        self.assertTrue(all(item['record']['action'] != DTRACEACT_SYSTEM for item in buffered_log if item['record']))

        # Ordinary render() still strictly refuses DTRACEACT_SYSTEM records.
        with self.assertRaises(DtraceError), Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter:
            formatter.render(b'echo hi', [RecordDescriptor(DTRACEACT_SYSTEM, 8, 8, 8, 1, 0, 1)],
                             struct.pack('<I4xQ', 1, 0))

    def test_destructive_system_executes_host_shell_after_flush_and_ignores_nonzero_exit(self):
        probe = dict(id=10, provider='dtrace', module='', function='', name='BEGIN')
        layout = [
            RecordDescriptor(3, 4, 4, 4, 1, 0, 81),
            RecordDescriptor(DTRACEACT_SYSTEM, 8, 8, 8, 2, 0, 82),
            RecordDescriptor(DTRACEACT_SYSTEM, 8, 16, 8, 3, 0, 83),
            RecordDescriptor(3, 8, 24, 8, 4, 0, 84),
        ]
        event_data = struct.pack('<IiQQQ', 1, 17, 0, 0, 0)

        with TemporaryDirectory() as directory:
            root = Path(directory)
            display_path = root / 'display.txt'
            snapshot_path = root / 'snapshot.txt'
            untouched_path = root / 'untouched.txt'
            capture_cmd = (f'"{sys.executable}" -c "import shutil,sys;shutil.copyfile(sys.argv[1],sys.argv[2])"'
                           f' "{display_path}" "{snapshot_path}" 0')
            touch_cmd = (f'"{sys.executable}" -c "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text(\'ran\')"'
                         f' "{untouched_path}" 0')
            formats = {1: b'before %d|', 2: capture_cmd.encode(), 3: b'exit 7', 4: b'|after'}

            def make_dt(override_formats=None):
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 1
                dt.check.side_effect = Dtracep.check.__get__(dt)
                dt.ioctl.side_effect = lambda command, _: (
                    0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
                dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
                dt.eprobe.return_value = (10, len(event_data), layout)
                dt.probe.return_value = probe
                dt.format_string.side_effect = (override_formats or formats).__getitem__
                packets = iter((event_data, b''))
                dt.snapshot.side_effect = lambda cpu, aggregation=False: (
                    0, next(packets, b'') if cpu == 0 and not aggregation else b'', 0, 0)
                return dt

            # With destructive (-w / option 18) + formatter: flushes display.txt before executing,
            # ignores nonzero exit status (exit 7), and completes following printf("|after").
            formatter = Mock()
            formatter.render.side_effect = [(1, 'before 17|'), (1, '|after')]
            formatter.render_system.side_effect = [(1, capture_cmd), (1, 'exit 7')]
            out = StringIO()
            with display_path.open('w', encoding='utf-8') as display, \
                    patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
                rc = trace(make_dt(), Dof().image(), 1, out, formatter,
                           overrides={18: 0, 12: 1}, text_output=display)
            self.assertEqual(rc, 0)
            self.assertEqual(snapshot_path.read_text(encoding='utf-8'), 'before 17|')
            self.assertEqual(display_path.read_text(encoding='utf-8'), 'before 17||after\n')
            event_row = next(row for row in map(json.loads, out.getvalue().splitlines()) if row['kind'] == 'event')
            self.assertEqual(event_row['fields'][1]['system']['command'], capture_cmd)
            self.assertEqual(event_row['fields'][2]['system']['command'], 'exit 7')

            # Shell spawn failure (OSError -> stock system() == -1) aborts consumption and stops target.
            dt_err = make_dt()
            formatter_err = Mock()
            formatter_err.render.side_effect = [(1, 'before 17|'), (1, '|after')]
            formatter_err.render_system.side_effect = [(1, capture_cmd), (1, 'exit 7')]
            with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)), \
                    patch('dtrace_script.subprocess.run', side_effect=OSError(2, 'No such shell')):
                with self.assertRaisesRegex(DtraceError, 'DTrace system\\(\\) failed'):
                    trace(dt_err, Dof().image(), 1, StringIO(), formatter_err,
                          overrides={18: 0, 12: 1}, text_output=StringIO())
            dt_err.ioctl.assert_called_with(IOC_STOP, bytes(4))
            dt_err.close.assert_called_once_with()

            # Safety boundary: inert without -w, inert without --formatter even with -w,
            # inert in offline event_fields() even with destructive option, and overridable by system_handler.
            safe_formats = {1: b'before %d|', 2: touch_cmd.encode(), 3: b'exit 7', 4: b'|after'}
            for label, kwargs in (
                ('no_destructive', dict(formatter=Mock(), overrides={12: 1}, text_output=StringIO())),
                ('destructive_no_formatter', dict(formatter=None, overrides={18: 0})),
                ('destructive_custom_handler', dict(formatter=Mock(), overrides={18: 0},
                                                    system_handler=lambda _: 0)),
            ):
                with self.subTest(label=label):
                    if kwargs['formatter'] is not None:
                        kwargs['formatter'].render.side_effect = [(1, 'before 17|'), (1, '|after')]
                        kwargs['formatter'].render_system.side_effect = [(1, touch_cmd), (1, 'exit 7')]
                    with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)), \
                            patch('dtrace_script.subprocess.run',
                                  side_effect=AssertionError('host shell must stay inert')):
                        self.assertEqual(trace(make_dt(safe_formats), Dof().image(), 1, StringIO(), **kwargs), 0)
                    self.assertFalse(untouched_path.exists())

            offline_fmt = Mock()
            offline_fmt.render.side_effect = [(1, 'before 17|'), (1, '|after')]
            offline_fmt.render_system.side_effect = [(1, touch_cmd), (1, 'exit 7')]
            fields = [(d.action, event_data[d.offset:d.offset + d.size]) for d in layout]
            with patch('dtrace_script.subprocess.run',
                       side_effect=AssertionError('offline decode must stay inert')):
                rows = event_fields(1, len(event_data), layout, fields, safe_formats.get,
                                    offline_fmt, runtime_options={18: 0})
            self.assertEqual(rows[1]['system']['command'], touch_cmd)
            self.assertFalse(untouched_path.exists())

            # Malformed system() format aborts before flush and executes 0 host commands.
            bad_formats = {1: b'before %d|', 2: b'bad\0format', 3: b'exit 7', 4: b'|after'}
            bad_fmt = Mock()
            bad_fmt.render.side_effect = [(1, 'before 17|')]
            flush_spy = Mock()
            bad_stream = StringIO()
            bad_stream.flush = flush_spy
            with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)), \
                    patch('dtrace_script.subprocess.run',
                          side_effect=AssertionError('malformed system() must not execute')):
                with self.assertRaisesRegex(DtraceError, 'Invalid DTrace system'):
                    trace(make_dt(bad_formats), Dof().image(), 1, StringIO(), bad_fmt,
                          overrides={18: 0, 12: 1}, text_output=bad_stream)
            flush_spy.assert_not_called()

    @unittest.skipUnless(os.getenv('DTRACE_FORMATTER'), 'requires the built native libdtrace formatter')
    def test_native_formatter_destructive_system_executes_clamped_command_and_flushes(self):
        probe = dict(id=10, provider='dtrace', module='', function='', name='BEGIN')
        with TemporaryDirectory() as directory:
            root = Path(directory)
            display_path = root / 'display.txt'
            snapshot_path = root / 'snapshot.txt'
            clamped_marker = root / 'clamped.txt'
            ignored_marker = root / 'truncated_tail.txt'

            # 1. Real dtrace-format renders %s/%d command; -w flushes display_path before shell runs,
            #    continues past nonzero exit status (exit 9), and appends "|after".
            src_arg = str(display_path).encode() + b'\0'
            dst_arg = str(snapshot_path).encode() + b'\0'
            src_len = (len(src_arg) + 7) & ~7
            dst_len = (len(dst_arg) + 7) & ~7
            off_dst = 8 + src_len
            off_exit = off_dst + dst_len
            off_after = off_exit + 8
            total_size = off_after + 8
            layout = [
                RecordDescriptor(3, 4, 4, 4, 1, 0, 10),
                RecordDescriptor(DTRACEACT_SYSTEM, src_len, 8, 1, 2, 0, 11),
                RecordDescriptor(DTRACEACT_SYSTEM, dst_len, off_dst, 1, 2, 0, 11),
                RecordDescriptor(DTRACEACT_SYSTEM, 4, off_exit, 4, 3, 0, 12),
                RecordDescriptor(3, 8, off_after, 8, 4, 0, 13),
            ]
            event_data = bytearray(total_size)
            struct.pack_into('<Ii', event_data, 0, 1, 17)
            event_data[8:8 + len(src_arg)] = src_arg
            event_data[off_dst:off_dst + len(dst_arg)] = dst_arg
            struct.pack_into('<i', event_data, off_exit, 9)
            formats = {1: b'before %d|', 2: b'cat %s > %s', 3: b'exit %d', 4: b'|after'}

            def make_dt(ev_layout, ev_bytes, ev_formats):
                dt = Mock(spec=Dtracep)
                dt.handle, dt.sock = 1, Mock()
                dt.enable.return_value = 1
                dt.check.side_effect = Dtracep.check.__get__(dt)
                dt.ioctl.side_effect = lambda command, _: (
                    0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
                dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
                dt.eprobe.return_value = (10, len(ev_bytes), ev_layout)
                dt.probe.return_value = probe
                dt.format_string.side_effect = ev_formats.__getitem__
                packets = iter((bytes(ev_bytes), b''))
                dt.snapshot.side_effect = lambda cpu, aggregation=False: (
                    0, next(packets, b'') if cpu == 0 and not aggregation else b'', 0, 0)
                return dt

            with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter, \
                    display_path.open('w', encoding='utf-8') as display, \
                    patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
                rc = trace(make_dt(layout, event_data, formats), Dof().image(), 1, StringIO(), formatter,
                           overrides={18: 0, 12: 1}, text_output=display)
            self.assertEqual(rc, 0)
            self.assertEqual(snapshot_path.read_text(encoding='utf-8'), 'before 17|')
            self.assertEqual(display_path.read_text(encoding='utf-8'), 'before 17||after\n')

            # 2. strsize clamping truncates command before host shell execution (tail never runs);
            #    strsize=1 clamps to empty string "" and still succeeds cleanly.
            prefix_cmd = f'touch {clamped_marker}'
            full_cmd = f'{prefix_cmd}; touch {ignored_marker}'
            clamp_layout = [RecordDescriptor(DTRACEACT_SYSTEM, 8, 8, 8, 1, 0, 20)]
            clamp_bytes = struct.pack('<I4xQ', 1, 0)
            clamp_formats = {1: full_cmd.encode()}
            with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter, \
                    patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
                rc = trace(make_dt(clamp_layout, clamp_bytes, clamp_formats), Dof().image(), 1, StringIO(),
                           formatter, overrides={18: 0, 6: len(prefix_cmd) + 1})
            self.assertEqual(rc, 0)
            self.assertTrue(clamped_marker.exists())
            self.assertFalse(ignored_marker.exists())

            empty_out = StringIO()
            with Formatter(Path(os.environ['DTRACE_FORMATTER'])) as formatter, \
                    patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
                rc = trace(make_dt(clamp_layout, clamp_bytes, clamp_formats), Dof().image(), 1, empty_out,
                           formatter, overrides={18: 0, 6: 1})
            self.assertEqual(rc, 0)
            self.assertFalse(ignored_marker.exists())
            empty_event = next(row for row in map(json.loads, empty_out.getvalue().splitlines())
                               if row['kind'] == 'event')
            self.assertEqual(empty_event['fields'][0]['system']['command'], '')

    def test_live_mid_trace_ctf_setopt_opens_files_reports_faults_and_stays_offline_safe(self):
        probe = dict(id=10, provider='dtrace', module='', function='', name='BEGIN')
        with TemporaryDirectory() as directory:
            root = Path(directory)
            existing_dir = root / 'existing_dir'
            existing_dir.mkdir()
            readonly_file = root / 'readonly.ctf'
            readonly_file.write_bytes(b'readonly')
            readonly_file.chmod(0o444)
            try:
                for action in (74, 75):
                    for name in ('ctypes', 'dtypes'):
                        with self.subTest(action=action, name=name):
                            first_path = root / f'{name}-{action}-first.ctf'
                            second_path = root / f'{name}-{action}-second.ctf'
                            second_path.write_bytes(b'preserved-bytes')
                            missing_path = root / 'missing_parent' / f'{name}.ctf'

                            steps = [
                                (str(first_path), None),
                                (str(second_path), None),
                                (str(missing_path), os.strerror(errno.ENOENT)),
                                (str(existing_dir), os.strerror(errno.EACCES if os.name == 'nt' else errno.EISDIR)),
                                ('', os.strerror(errno.ENOENT)),
                            ]
                            if getattr(os, 'geteuid', lambda: 1)() != 0:
                                steps.append((str(readonly_file), os.strerror(errno.EACCES)))

                            ctf = ActiveCtfFiles()
                            opened_fds = []
                            try:
                                for path_text, expected_err in steps:
                                    encoded = path_text.encode('utf-8')
                                    extent = max(32, (len(encoded) + 8) & ~7)
                                    layout = [
                                        RecordDescriptor(5, 32, 4, 4, 0, action, 1),
                                        RecordDescriptor(5, extent, 36, 4, 0, action, 1),
                                        RecordDescriptor(1, 4, 36 + extent, 4, 0, 0, 2),
                                    ]
                                    fields = [
                                        (5, name.encode().ljust(32, b'\0')),
                                        (5, encoded.ljust(extent, b'\0')),
                                        (1, struct.pack('<I', 41)),
                                    ]
                                    settings, callbacks, faults = {15: 50_000_000}, [], []
                                    prior_fd = ctf.fds[name]
                                    rows = event_fields(
                                        9, 40 + extent, layout, fields, None, None,
                                        runtime_options=settings, on_option=callbacks.append,
                                        on_library_fault=faults.append, ctf_files=ctf,
                                    )
                                    self.assertEqual(settings, {15: 50_000_000})
                                    self.assertEqual(rows[2]['value'], 41)
                                    self.assertNotIn('setopt_compatibility', rows[0])
                                    if expected_err is None:
                                        self.assertEqual(callbacks, [dict(name=name, previous=0, value=0)])
                                        self.assertEqual(rows[0]['setopt'], callbacks[0])
                                        self.assertEqual(faults, [])
                                        self.assertIsNotNone(ctf.fds[name])
                                        self.assertNotEqual(ctf.fds[name], prior_fd)
                                        opened_fds.append(ctf.fds[name])
                                        if prior_fd is not None:
                                            with self.assertRaises(OSError):
                                                os.fstat(prior_fd)
                                    else:
                                        self.assertEqual(callbacks, [])
                                        self.assertNotIn('setopt', rows[0])
                                        self.assertEqual(faults, [
                                            f'couldn\'t set option "{name}" to "{path_text}": {expected_err}',
                                        ])
                                        self.assertEqual(ctf.fds[name], prior_fd)
                                self.assertTrue(first_path.exists())
                                self.assertEqual(second_path.read_bytes(), b'preserved-bytes')
                            finally:
                                last_fd = ctf.fds[name]
                                ctf.close()
                                self.assertIsNone(ctf.fds[name])
                                if last_fd is not None:
                                    with self.assertRaises(OSError):
                                        os.fstat(last_fd)

                # Live trace() enables ActiveCtfFiles by default, delivers DTRACEFLT_LIBRARY on error,
                # retains subsequent TRACE values, and closes fds on exit; ctf_outputs=False stays inert.
                live_ok = root / 'trace-live.ctf'
                live_bad = root / 'no-such-dir' / 'trace-bad.ctf'
                offline_path = root / 'offline-untouched.ctf'

                def build_event(pairs):
                    buf = bytearray(struct.pack('<I', 1))
                    layout = []
                    for opt_name, val_text in pairs:
                        encoded = val_text.encode('utf-8')
                        extent = max(32, (len(encoded) + 8) & ~7)
                        layout.append(RecordDescriptor(5, 32, len(buf), 4, 0, 74, len(layout) + 1))
                        buf.extend(opt_name.encode().ljust(32, b'\0'))
                        layout.append(RecordDescriptor(5, extent, len(buf), 4, 0, 74, len(layout)))
                        buf.extend(encoded.ljust(extent, b'\0'))
                    layout.append(RecordDescriptor(1, 4, len(buf), 4, 0, 0, 99))
                    buf.extend(struct.pack('<I', 77))
                    return bytes(buf), layout

                def make_dt(ev_bytes, ev_layout):
                    dt = Mock(spec=Dtracep)
                    dt.handle, dt.sock = 1, Mock()
                    dt.enable.return_value = 1
                    dt.check.side_effect = Dtracep.check.__get__(dt)
                    dt.ioctl.side_effect = lambda command, _: (
                        0, struct.pack('<4I', 2, 8, 8, 1) if command == IOC_CONF else bytes(4))
                    dt.status.return_value = DtraceStatus(*([0] * 10), False, False)
                    dt.eprobe.return_value = (10, len(ev_bytes), ev_layout)
                    dt.probe.return_value = probe
                    packets = iter((ev_bytes, b''))
                    dt.snapshot.side_effect = lambda cpu, aggregation=False: (
                        0, next(packets, b'') if cpu == 0 and not aggregation else b'', 0, 0)
                    return dt

                live_bytes, live_layout = build_event([('ctypes', str(live_ok)), ('dtypes', str(live_bad))])
                out, faults_out, callbacks = StringIO(), StringIO(), []
                with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
                    rc = trace(make_dt(live_bytes, live_layout), Dof().image(), 1, out,
                               option_handler=callbacks.append, library_fault_output=faults_out)
                self.assertEqual(rc, 0)
                self.assertTrue(live_ok.exists())
                self.assertEqual(len(callbacks), 1)
                self.assertEqual((callbacks[0]['name'], callbacks[0]['previous'], callbacks[0]['value']),
                                 ('ctypes', 0, 0))
                self.assertIn(f'couldn\'t set option "dtypes" to "{live_bad}": {os.strerror(errno.ENOENT)}',
                              faults_out.getvalue())
                event_row, summary = map(json.loads, out.getvalue().splitlines())
                self.assertEqual(event_row['fields'][-1]['value'], 77)
                self.assertEqual(summary['library_faults'], 1)

                # Deterministic EACCES verification regardless of effective UID (e.g. root in Docker).
                perm_bytes, perm_layout = build_event([('ctypes', str(readonly_file))])
                perm_faults = StringIO()
                with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)), \
                        patch('dtrace_script.os.open',
                              side_effect=PermissionError(errno.EACCES, os.strerror(errno.EACCES))):
                    rc = trace(make_dt(perm_bytes, perm_layout), Dof().image(), 1, StringIO(),
                               library_fault_output=perm_faults)
                self.assertEqual(rc, 0)
                self.assertIn(f'couldn\'t set option "ctypes" to "{readonly_file}": {os.strerror(errno.EACCES)}',
                              perm_faults.getvalue())

                # Offline/saved-capture replay boundary: ctf_outputs=False & default event_fields() never touch disk.
                off_bytes, off_layout = build_event([('ctypes', str(offline_path))])
                off_out = StringIO()
                with patch('dtrace_script.time.monotonic_ns', side_effect=(0, 1_000_000_000)):
                    rc = trace(make_dt(off_bytes, off_layout), Dof().image(), 1, off_out, ctf_outputs=False)
                self.assertEqual(rc, 0)
                self.assertFalse(offline_path.exists())
                off_event = next(row for row in map(json.loads, off_out.getvalue().splitlines())
                                 if row['kind'] == 'event')
                self.assertIn('CTF file open result', off_event['fields'][0]['setopt_compatibility']['message'])
            finally:
                readonly_file.chmod(0o644)


if __name__ == '__main__':
    unittest.main()
